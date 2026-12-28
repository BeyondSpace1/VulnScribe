# VulnScribe — Local Preview

> **Secure Preview candidate:** `0.2.0-alpha.2` (Python package version `0.2.0a2`). Published preview remains alpha.1 until owner-approved release.

**Product direction** — VulnScribe aims to become a Unified Security Assessment and Remediation Framework. The [project context](docs/PROJECT_CONTEXT.md#product-intent) separates that goal from today's supported features.

Local-first, evidence-first vulnerability analysis preview. Use the browser interface or CLI to scan supported source snippets and supplied raw HTTP responses, review candidate findings, and export JSON/Markdown reports. Secure Preview adds local access checks, shared scan admission, best-effort evidence masking and report-origin labels.

**Safety boundary:** this version does not contact live targets, execute uploaded code, clone repositories, or perform active tests. Only analyze artifacts you are authorized to handle. Findings are candidates, not proof of exploitability.

## Requirements
Python 3.11+

## Install (Windows PowerShell)
```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev]"
python -m vulnscribe.launcher
```

The launcher opens a protected local page. Check that the address matches the
terminal, enter the one-time code there and select **Connect** within two
minutes. If the browser stays closed, open the displayed address manually.
Keep the terminal private. The session lasts up to 15 minutes from startup.
Press Ctrl+C to stop. Restart after a reload, disconnect or expired code.
Close the tab to remove displayed results. Use a trusted local device.

### Alternative developer preview without session authentication

Run separately, never alongside the protected launcher.

```powershell
uvicorn vulnscribe.api.main:app --host 127.0.0.1 --no-proxy-headers --limit-concurrency 16
```
Open the local web interface at http://127.0.0.1:8000/ or the local API schema at http://127.0.0.1:8000/openapi.json. Remote-asset interactive API documentation is disabled. The server binds to loopback by default; do not expose it publicly.

## Local web interface

The home page provides source and raw HTTP-response scan forms, evidence-backed candidate findings, and JSON/Markdown export. Files selected in the browser are read as text and sent only to the local VulnScribe API. The interface does not upload artifacts to a third-party service or run submitted code.

The **Report a bug** link opens the repository's GitHub Issue Form in a browser. Issues may be public: do not submit source code, secrets, tokens, private reports, or unredacted diagnostics.

## CLI
```powershell
vulnscribe scan-code .\samples\unsafe_example.php --out reports/report.json
vulnscribe scan-http .\samples\http_response.txt --format markdown --out reports/report.md
pytest
```

For HTTP-response scans, pass `--transport-scheme https` only when the captured response is known to have been received over HTTPS. Use `--transport-scheme http` when the transport was HTTP. If omitted, transport is treated as unknown, missing-HSTS findings are suppressed, and the report includes a warning. The scheme is supplied capture metadata; VulnScribe does not infer it from the raw response or contact the target.

## API
- `GET /health`
- `POST /api/v1/scans/code` JSON: `{"filename":"app.php","source":"...","language":"php"}`
- `POST /api/v1/scans/http` JSON: `{"raw_response":"HTTP/1.1 200 OK\\r\\n...","transport_scheme":"https"}` (`transport_scheme` is optional; only use `https` when known from capture context)

CLI defaults to the ignored `reports/` directory. CLI output files are created exclusively (choose a new name if one exists). On POSIX, new reports use owner-only permissions; on Windows use an access-controlled directory. Do not store private reports in a shared or synced folder.

## Optional PDF export (Python helper)

Install `pip install '.[pdf]'` in the project environment and call
`vulnscribe.reporting.to_pdf(result, output_path)` with a local ScanResult and
an unused output path. The plain-text PDF uses a standard font, visible escapes
for non-ASCII/control characters and doubled backslashes; preserve JSON or
Markdown for original evidence. PDF is not exposed by the preview CLI or web UI.
Review private reports before sharing; PDF output is not encrypted.

## Preview limitations
- This is a local preview, not a stable or production-hardened release.
- Findings are deterministic candidates, not confirmed vulnerabilities or proof of exploitability.
- No source is executed, no live target is contacted, and no AI analysis is performed.
- The HSTS check requires an explicit transport scheme; unknown transport suppresses the missing-HSTS candidate and reports a warning.
- Scanner precision/recall has not been established by the synthetic regression suite.

Evidence masking is incomplete; inspect all report fields before sharing. Origin labels do not establish authenticity. Request admission, body-receive and scanner work budgets bound common resource risks. Oversized source lines, complex syntax or more than 200 candidate findings are rejected instead of silently returning a partial report. These are per-process controls, not hard execution deadlines. See SECURITY.md for confidential reporting guidance.

## Important design choices
- Deterministic rules create candidate findings; AI is not required for V1.
- CVSS score/vector remain unset until a verified vector and scoring calculator are implemented.
- OWASP mapping uses 2025 taxonomy where justified.
- This is not a replacement for mature SAST/DAST/SCA tools or manual review.
- Do not expose the development server publicly.

See `docs/OOAD.md` and `docs/SECURITY.md` for design and security details.
