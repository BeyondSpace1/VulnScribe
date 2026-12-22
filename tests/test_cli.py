import json
import os
import stat

from typer.testing import CliRunner

from vulnscribe.cli.main import app

runner = CliRunner()


def test_scan_http_without_transport_context_warns_and_skips_hsts(tmp_path):
    response_path = tmp_path / "synthetic-response.txt"
    response_path.write_text(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
        encoding="utf-8",
    )
    report_path = tmp_path / "report.json"

    result = runner.invoke(
        app,
        [
            "scan-http",
            str(response_path),
            "--format",
            "json",
            "--out",
            str(report_path),
        ],
    )

    assert result.exit_code == 0, result.output
    data = json.loads(report_path.read_text(encoding="utf-8"))
    rule_ids = {finding["rule_id"] for finding in data["findings"]}

    assert data["target"]["transport_scheme"] == "unknown"
    assert "VS-HTTP-STRICTTRANSPORTSECURITY" not in rule_ids
    assert any(
        "HSTS applicability was not evaluated because transport_scheme is unknown"
        in warning
        for warning in data["warnings"]
    )


def test_scan_http_explicit_https_reports_missing_hsts(tmp_path):
    response_path = tmp_path / "synthetic-response.txt"
    response_path.write_text(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
        encoding="utf-8",
    )
    report_path = tmp_path / "report.json"

    result = runner.invoke(
        app,
        [
            "scan-http",
            str(response_path),
            "--transport-scheme",
            "https",
            "--format",
            "json",
            "--out",
            str(report_path),
        ],
    )

    assert result.exit_code == 0, result.output
    data = json.loads(report_path.read_text(encoding="utf-8"))
    rule_ids = {finding["rule_id"] for finding in data["findings"]}

    assert data["target"]["transport_scheme"] == "https"
    assert "VS-HTTP-STRICTTRANSPORTSECURITY" in rule_ids


def test_cli_rejects_oversized_artifact(tmp_path):
    source = tmp_path / "large.py"
    source.write_bytes(b"x" * 1_048_577)
    report = tmp_path / "report.json"
    result = runner.invoke(app, ["scan-code", str(source), "--out", str(report)])
    assert result.exit_code != 0
    assert not report.exists()


def test_cli_rejects_blank_artifact(tmp_path):
    source = tmp_path / "blank.py"
    source.write_text("   ", encoding="utf-8")
    report = tmp_path / "report.json"
    result = runner.invoke(app, ["scan-code", str(source), "--out", str(report)])
    assert result.exit_code != 0
    assert not report.exists()


def test_cli_never_overwrites_existing_report(tmp_path):
    source = tmp_path / "source.py"
    source.write_text("x = 1", encoding="utf-8")
    report = tmp_path / "report.json"
    report.write_text("preserve this", encoding="utf-8")
    result = runner.invoke(app, ["scan-code", str(source), "--out", str(report)])
    assert result.exit_code != 0
    assert report.read_text(encoding="utf-8") == "preserve this"


def test_cli_report_private_mode_on_posix(tmp_path):
    source = tmp_path / "source.py"
    source.write_text("x = 1", encoding="utf-8")
    report = tmp_path / "report.json"
    result = runner.invoke(app, ["scan-code", str(source), "--out", str(report)])
    assert result.exit_code == 0, result.output
    if os.name == "posix":
        assert stat.S_IMODE(report.stat().st_mode) & 0o077 == 0


def test_cli_rejects_nonregular_artifact(tmp_path):
    result = runner.invoke(app, ["scan-code", str(tmp_path), "--out", str(tmp_path / "report.json")])
    assert result.exit_code != 0
