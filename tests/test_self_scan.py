"""Check tracked sources through ScanService without logging input or evidence."""

import hashlib
import subprocess
import unittest
from collections import Counter
from pathlib import Path

from vulnscribe.models import CodeScanRequest
from vulnscribe.scanners.static_code import StaticCodeScanner
from vulnscribe.services import ScanService

ROOT = Path(__file__).resolve().parents[1]
SCOPES = ("vulnscribe", "scripts", "tests")
REGRESSION = "tests/test_scanner_regression.py"
EXPECTED = Counter([
    (REGRESSION, "VS-PY-004",
     "f94d6636cd7754fce1f258a33e19a8aa72b04ad335893aa468f8e75926d6b5e3"),
    (REGRESSION, "VS-PY-004",
     "c52312232501b68820d56aaa88fee234c86c4501c191493d526eb947a527c5c2"),
    ("tests/test_report_security.py", "VS-PY-004",
     "6492a2c0ef5ebf53272150cd4fece4dcf1f5d803d83c9494951748a94498051f"),
])


def _scan(service, name, source):
    request = CodeScanRequest(filename=name, source=source)
    lines = source.splitlines()
    result = service.scan_code(request)
    return [
        (name, item.rule_id, item.line_start,
         hashlib.sha256(lines[item.line_start - 1].strip().encode()).hexdigest())
        for item in result.findings
    ]


class SelfScanTests(unittest.TestCase):
    def test_tracked_sources(self):
        listing = subprocess.check_output(
            ["git", "ls-files", "-z", "--", *SCOPES], cwd=ROOT
        ).decode("utf-8")
        service = ScanService()
        remaining = EXPECTED.copy()
        errors = []
        scanned = Counter()
        for name in listing.split("\0"):
            path = ROOT / name
            if path.suffix.lower() not in StaticCodeScanner.EXTENSIONS:
                continue
            if path.resolve() != path or not path.is_file():
                self.fail(f"Missing or linked source: {name!r}")
            try:
                if path.stat().st_size > 2_000_003:
                    raise ValueError
                source = path.read_text(encoding="utf-8-sig")
                if not source.strip():
                    continue
                findings = _scan(service, name, source)
            except (OSError, ValueError, RuntimeError, IndexError, TypeError) as exc:
                errors.append(f"{name!r} scan failed ({type(exc).__name__})")
                continue
            scanned[Path(name).parts[0]] += 1
            for file, rule, line, digest in findings:
                key = (file, rule, digest)
                if remaining[key]:
                    remaining[key] -= 1
                else:
                    errors.append(f"{file!r} line {line} unexpected {rule}")
        for (file, rule, _), count in remaining.items():
            if count:
                errors.append(f"{file!r} missing reviewed {rule} fixture")
        print(f"Self-scan counts {dict(scanned)}")
        self.assertEqual(set(scanned), set(SCOPES))
        if errors:
            self.fail("\n".join(errors))
