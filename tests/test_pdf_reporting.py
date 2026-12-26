"""Synthetic fixtures only; PDF text must never be interpreted as markup."""

import os
import re
import shutil
import stat
import subprocess
import sys

import pytest

from vulnscribe import pdf_export
from vulnscribe.models import ScanResult
from vulnscribe.reporting import to_pdf


@pytest.fixture
def renderer():
    if os.environ.get("VULNSCRIBE_REQUIRE_PDF_READER") == "1":
        import pydyf

        return pydyf
    return pytest.importorskip("pydyf")


def example(**kwargs):
    return ScanResult(
        target={"filename": "sample.py", "type": "source_code"},
        findings=[], summary={}, **kwargs,
    )


def test_optional_dependency_missing(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "pydyf", None)
    out = tmp_path / "report.pdf"
    with pytest.raises(RuntimeError, match="optional dependencies"):
        to_pdf(example(), out)
    assert not out.exists()


def test_pdf_structure_and_private_creation(tmp_path, renderer):
    out = tmp_path / "reports" / "report.pdf"
    assert to_pdf(example(), out) == out
    data = out.read_bytes()
    assert data.startswith(b"%PDF-")
    assert data.rstrip().endswith(b"%%EOF")
    assert b"/Type /Page" in data
    assert b"VulnScribe Security Analysis Report" in data
    if os.name == "posix":
        assert stat.S_IMODE(out.stat().st_mode) == 0o600


def test_existing_output_not_overwritten(tmp_path, renderer):
    out = tmp_path / "report.pdf"
    out.write_bytes(b"existing report")
    with pytest.raises(FileExistsError):
        to_pdf(example(), out)
    assert out.read_bytes() == b"existing report"


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlink fixture")
def test_symlink_destination_not_followed(tmp_path, renderer):
    original = tmp_path / "private.txt"
    original.write_bytes(b"keep")
    link = tmp_path / "report.pdf"
    link.symlink_to(original)
    with pytest.raises(FileExistsError):
        to_pdf(example(), link)
    assert original.read_bytes() == b"keep"
    assert link.is_symlink()


def test_limits_leave_no_output(tmp_path, renderer, monkeypatch):
    out = tmp_path / "report.pdf"
    monkeypatch.setattr(pdf_export, "_MAX_TEXT_CHARS", 1)
    with pytest.raises(ValueError, match="text limit"):
        to_pdf(example(), out)
    assert not out.exists()
    monkeypatch.setattr(pdf_export, "_MAX_TEXT_CHARS", 1_000_000)
    monkeypatch.setattr(pdf_export, "_MAX_PAGES", 1)
    with pytest.raises(ValueError, match="page limit"):
        to_pdf(example(warnings=["x" * 10_000]), out)
    assert not out.exists()


def test_untrusted_text_is_literal_and_unicode_is_visible(tmp_path, renderer):
    out = tmp_path / "report.pdf"
    payload = r") Tj /OpenAction ( \ https://example.invalid/"
    result = example(warnings=[payload, "Hindi: \u0928; bidi: \u202e; emoji: \U0001f600"])
    to_pdf(result, out)
    data = out.read_bytes()
    streams = re.findall(rb"\nstream\n(.*?)\nendstream", data, re.DOTALL)
    assert streams
    for stream in streams:
        assert stream.startswith(b"BT\n")
        assert stream.endswith(b"\nET")
        for line in stream.splitlines()[1:-1]:
            if line.endswith(b" Tj"):
                # A single PDF literal string; all delimiters inside must be escaped.
                assert re.fullmatch(rb"\((?:[^()\\]|\\.)*\) Tj", line)
            else:
                assert re.fullmatch(rb"(?:/F1 10 Tf|1 0 0 1 36 \d+ Tm)", line)
    assert b"\\\\u0928" in data
    assert b"\\\\u202e" in data
    assert b"\\\\U0001f600" in data
    outer = re.sub(rb"\nstream\n.*?\nendstream", b"", data, flags=re.DOTALL)
    for key in (b"/OpenAction", b"/JavaScript", b"/Annots", b"/EmbeddedFiles", b"/AA"):
        assert key not in outer


def test_multipage_pdf_independent_reader(tmp_path, renderer):
    reader = shutil.which("pdftotext")
    if reader is None:
        if os.environ.get("VULNSCRIBE_REQUIRE_PDF_READER") == "1":
            pytest.fail("Required independent PDF reader not installed")
        pytest.skip("Optional local Poppler text reader unavailable")
    out = tmp_path / "report.pdf"
    result = example(warnings=[
        f"Synthetic evidence line {i:03d}" for i in range(180)
    ] + ["Unicode \u0928 \U0001f600", "Final marker after page breaks"])
    to_pdf(result, out)
    completed = subprocess.run(
        [reader, "-layout", str(out), "-"],
        capture_output=True, text=True, encoding="utf-8", check=True, timeout=15,
    )
    assert completed.stdout.count("\f") >= 3
    assert "VulnScribe Security Analysis Report" in completed.stdout
    assert "Authenticity:" in completed.stdout
    assert "Final marker after page breaks" in completed.stdout
    assert "Synthetic evidence line 000" in completed.stdout
    assert "Synthetic evidence line 179" in completed.stdout
    assert r"\u0928" in completed.stdout
    assert r"\U0001f600" in completed.stdout
