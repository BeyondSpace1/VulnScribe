import os
import stat
from pathlib import Path

import typer
from pydantic import ValidationError

from vulnscribe.models import CodeScanRequest, HttpScanRequest
from vulnscribe.reporting import to_json, to_markdown
from vulnscribe.security.limits import AnalysisLimitError
from vulnscribe.services import ScanService

app = typer.Typer(help="VulnScribe security analysis CLI", pretty_exceptions_show_locals=False)
service = ScanService()


def require_local_identity() -> None:
    if os.name == "posix" and (
        os.getuid() != os.geteuid() or os.getgid() != os.getegid()
    ):
        raise typer.BadParameter("Run with matching real and effective user and group IDs")


def read_artifact(file: Path) -> str:
    require_local_identity()
    try:
        expected = file.stat()
        if not stat.S_ISREG(expected.st_mode):
            raise typer.BadParameter("Artifact must be a regular file")
        fd = os.open(file, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
        with os.fdopen(fd, "rb") as stream:
            opened = os.fstat(stream.fileno())
            if not os.path.samestat(expected, opened):
                raise typer.BadParameter("Artifact changed before reading")
            if not stat.S_ISREG(opened.st_mode):
                raise typer.BadParameter("Artifact must be a regular file")
            data = stream.read(1_048_577)
    except OSError:
        raise typer.BadParameter("Unable to read artifact") from None
    if len(data) > 1_048_576:
        raise typer.BadParameter("Artifact exceeds byte limit")
    return data.decode("utf-8", errors="replace")


def write_result(result, out: Path, fmt: str):
    require_local_identity()
    content = to_markdown(result) if fmt == "markdown" else to_json(result)
    try:
        out.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
    except FileExistsError:
        raise typer.BadParameter("Report already exists; choose a new output path") from None
    except OSError:
        raise typer.BadParameter("Unable to write report") from None
    typer.echo("Report written.")
    typer.echo(f"Findings: {len(result.findings)}")


@app.command("scan-code")
def scan_code(file: Path = typer.Argument(..., exists=True, readable=True),
              out: Path = typer.Option(Path("reports/report.json"), "--out", "-o"),
              language: str | None = typer.Option(None, "--language", "-l"),
              format: str = typer.Option("json", "--format")):
    if format not in {"json", "markdown"}:
        raise typer.BadParameter("format must be json or markdown")
    try:
        request = CodeScanRequest(filename=file.name, source=read_artifact(file), language=language)
    except ValidationError:
        raise typer.BadParameter("Invalid source artifact") from None
    try:
        result = service.scan_code(request)
    except AnalysisLimitError:
        raise typer.BadParameter("Input exceeds analysis limits") from None
    write_result(result, out, format)


@app.command("scan-http")
def scan_http(
    file: Path = typer.Argument(..., exists=True, readable=True),
    out: Path = typer.Option(Path("reports/report.md"), "--out", "-o"),
    format: str = typer.Option("markdown", "--format"),
    transport_scheme: str | None = typer.Option(
        None,
        "--transport-scheme",
        help="Transport scheme for the captured response (http or https); required to evaluate HSTS.",
    ),
):
    if format not in {"json", "markdown"}:
        raise typer.BadParameter("format must be json or markdown")
    if transport_scheme is not None:
        transport_scheme = transport_scheme.lower()
        if transport_scheme not in {"http", "https"}:
            raise typer.BadParameter("transport-scheme must be http or https")
    try:
        request = HttpScanRequest(
            target_label=file.name,
            raw_response=read_artifact(file),
            transport_scheme=transport_scheme,
        )
    except ValidationError:
        raise typer.BadParameter("Invalid HTTP artifact") from None
    try:
        result = service.scan_http(request)
    except AnalysisLimitError:
        raise typer.BadParameter("Input exceeds analysis limits") from None
    write_result(result, out, format)


if __name__ == "__main__":
    app()
