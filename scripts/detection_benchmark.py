"""Score fixed, inert examples through ScanService. No external inputs."""

import json
from pathlib import Path

from vulnscribe.models import CodeScanRequest, HttpScanRequest
from vulnscribe.services import ScanService

FIXTURES = Path(__file__).resolve().parents[1] / "tests/fixtures/detection_v1.json"
HEADERS = {
    "Content-Security-Policy": "default-src 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=()",
    "Strict-Transport-Security": "max-age=31536000",
}


def cases():
    for language, rule, first, second, safe, example in json.loads(
        FIXTURES.read_text(encoding="utf-8")
    ):
        for index, text in enumerate((first, second, safe, example)):
            key = f"{language}/{rule}/{index + 1}"
            request = CodeScanRequest(language=language, source=text)
            yield key, request, {rule} if index < 2 else set()

    for missing in [*HEADERS, None]:
        lines = [f"{k}: {v}" for k, v in HEADERS.items() if k != missing]
        response = "HTTP/1.1 200 OK\r\n" + "\r\n".join(lines) + "\r\n\r\n"
        for scheme in ("https", "http"):
            expected = set()
            if missing and (scheme == "https" or missing != "Strict-Transport-Security"):
                expected.add("VS-HTTP-" + missing.upper().replace("-", ""))
            yield (
                f"{scheme}/{missing or 'complete'}",
                HttpScanRequest(raw_response=response, transport_scheme=scheme),
                expected,
            )


def _metrics(tp, fp, fn):
    return {
        "tp": tp, "fp": fp, "fn": fn,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
    }


def score(rows):
    seen = set()
    counts = {}
    errors = []
    for key, expected, actual in rows:
        if key in seen:
            raise ValueError("Duplicate benchmark case")
        seen.add(key)
        for rule in sorted(expected | actual):
            bucket = counts.setdefault(rule, [0, 0, 0])
            index = 0 if rule in expected and rule in actual else 1 if rule in actual else 2
            bucket[index] += 1
            if index:
                errors.append({"case": key, "rule": rule, "error": "fp" if index == 1 else "fn"})
    if not seen:
        raise ValueError("Empty benchmark")
    totals = [sum(row[i] for row in counts.values()) for i in range(3)]
    return {
        "version": 1, "cases": len(seen), "micro": _metrics(*totals),
        "rules": {rule: _metrics(*values) for rule, values in counts.items()},
        "errors": errors,
    }


def benchmark():
    service = ScanService()

    def observations():
        for key, request, expected in cases():
            if isinstance(request, CodeScanRequest):
                result = service.scan_code(request)
            else:
                result = service.scan_http(request)
            yield key, expected, {item.rule_id for item in result.findings}

    return score(observations())


if __name__ == "__main__":
    print(json.dumps(benchmark(), sort_keys=True, indent=2))
