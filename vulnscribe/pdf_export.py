"""Optional, text-only PDF export. No HTML parser, URLs, or external assets."""

import os
from io import BytesIO
from pathlib import Path

_MAX_TEXT_CHARS = 1_000_000
_MAX_PAGES = 250
_LINE_WIDTH = 86
_LINES_PER_PAGE = 58
_DISPLAY_NOTICE = (
    "PDF display: backslashes doubled; Unicode and controls shown as escapes."
)


def _display_line(line: str) -> str:
    # Printable ASCII with the standard Courier font; do not lose code points
    # or permit control/bidirectional characters to change the visual evidence.
    parts = []
    for char in line:
        code = ord(char)
        if char == "\\":
            parts.append("\\\\")
        elif 32 <= code <= 126:
            parts.append(char)
        elif code <= 0xFFFF:
            parts.append(f"\\u{code:04x}")
        else:
            parts.append(f"\\U{code:08x}")
    return "".join(parts)


def _report_lines(markdown: str) -> list[str]:
    if len(markdown) > _MAX_TEXT_CHARS:
        raise ValueError("PDF report exceeds the text limit; use JSON or Markdown")
    lines = [_DISPLAY_NOTICE, ""]
    for line in markdown.split("\n"):
        visible = _display_line(line)
        for offset in range(0, max(1, len(visible)), _LINE_WIDTH):
            if len(lines) >= _MAX_PAGES * _LINES_PER_PAGE:
                raise ValueError("PDF report exceeds the page limit; use JSON or Markdown")
            lines.append(visible[offset:offset + _LINE_WIDTH])
    return lines


def write_text_pdf(markdown: str, path: Path) -> Path:
    try:
        import pydyf
    except ImportError as exc:
        raise RuntimeError(
            "PDF export requires optional dependencies: pip install '.[pdf]'"
        ) from exc

    lines = _report_lines(markdown)
    document = pydyf.PDF()
    document.info["Title"] = pydyf.String("VulnScribe Security Analysis Report")
    font = pydyf.Dictionary({
        "Type": "/Font", "Subtype": "/Type1", "BaseFont": "/Courier",
        "Encoding": "/WinAnsiEncoding",
    })
    document.add_object(font)
    for offset in range(0, len(lines), _LINES_PER_PAGE):
        stream = pydyf.Stream()
        stream.begin_text()
        stream.set_font_size("F1", 10)
        for index, line in enumerate(lines[offset:offset + _LINES_PER_PAGE]):
            stream.set_text_matrix(1, 0, 0, 1, 36, 798 - index * 13)
            # The library escapes PDF string delimiters. No user text becomes
            # a PDF name, dictionary, resource, or content-stream operator.
            stream.show_text_string(line.encode("ascii"))
        stream.end_text()
        document.add_object(stream)
        document.add_page(pydyf.Dictionary({
            "Type": "/Page",
            "Parent": document.pages.reference,
            "MediaBox": pydyf.Array([0, 0, 595, 842]),
            "Contents": stream.reference,
            "Resources": pydyf.Dictionary({
                "Font": pydyf.Dictionary({"F1": font.reference}),
            }),
        }))

    # Finish rendering before touching the destination. Use the same exclusive,
    # owner-only creation policy as the CLI; never replace an existing file.
    buffer = BytesIO()
    document.write(buffer)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as output:
        output.write(buffer.getbuffer())
    return path
