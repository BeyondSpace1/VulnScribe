# VulnScribe

![VulnScribe — Unified Security Assessment and Remediation](assets/branding/banner.svg)

**Privacy-first security assessment. Evidence you can review. Remediation you can verify.**

[Quick start](#requirements) · [What works today](#current-capabilities) · [Architecture](docs/OOAD.md) · [Roadmap](docs/ROADMAP.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

> [!IMPORTANT]
> **Development preview — release promotion blocked.** The published preview is [v0.2.0-alpha.1](https://github.com/BeyondSpace1/VulnScribe/releases/tag/v0.2.0-alpha.1); `0.2.0-alpha.2` (`0.2.0a2`) is an unpublished development candidate. [PR #17](https://github.com/BeyondSpace1/VulnScribe/pull/17) and [Issue #19](https://github.com/BeyondSpace1/VulnScribe/issues/19) remain the native-runtime release hold. Phase 1.4 ([PR #18](https://github.com/BeyondSpace1/VulnScribe/pull/18)) cannot clear it. No production readiness or release authorization is implied.

## Purpose

VulnScribe's approved [product direction](docs/PROJECT_CONTEXT.md#product-intent) (D-015 in the [decision log](docs/DECISIONS.md)) is a **Unified Security Assessment and Remediation Framework**. Its modular, local-first architecture aims to make authorized digital-asset assessment and remediation evidence-driven, reproducible and resource-aware.

**Assess → understand → recommend → verify.** Today the preview identifies deterministic candidate findings and suggests remediation. Comprehensive verification and platform coverage are future work; no automatic fixes or proof of exploitability is claimed.

## Current capabilities

| Area | Current development branch |
| --- | --- |
| Source review | Limited deterministic PHP, Python, JavaScript/TypeScript and Go checks |
| Web security | Passive inspection of user-supplied raw HTTP responses |
| Interfaces | Local browser, CLI and API |
| Reports | JSON and Markdown; optional Python-helper PDF export |
| Local access | Shared admission and input budgets, local authority/origin checks, best-effort evidence masking; opt-in session and pairing launcher |
| Research intelligence | Rule-based candidates; no AI, automated exploitation or independent accuracy benchmark |

**Planned only:** Windows, Linux and macOS host adapters; dependencies and broader asset analysis; authenticated intelligence updates; ACRE migration policy and providers; hard worker isolation; optional AI and a separately contained research laboratory. No platform-wide coverage, quantum-resistance, hardened deployment or certification is claimed. See [Zero Trust design](docs/ZERO_TRUST_DESIGN.md) and the [work queue](docs/WORK_QUEUE.md).

**Safety boundary:** this version does not contact live targets, execute uploaded code, clone repositories, or perform active tests. Only analyze artifacts you are authorized to handle. Findings are candidates, not proof of exploitability. Keep the preview on loopback; never expose it publicly.

## Architecture at a glance

```mermaid
flowchart LR
    A["Authorized artifacts"] --> B["Local CLI / Web / API"]
    B --> C["Shared scan service"]
    C --> D["Deterministic scanners"]
    D --> E["Candidate finding model"]
    E --> F["Private evidence review"]
    F --> G["JSON / Markdown / optional PDF helper"]
    H["Future: isolated adapters, intelligence, ACRE"] -.-> C
```

The dashed relationship is a design direction, not an implemented runtime isolation boundary. Read the [security model](docs/SECURITY.md) for limitations.

## Requirements
Python 3.11–3.15 (3.14 preferred for development; see [runtime security policy](docs/RUNTIME_SECURITY.md) for exact Linux CI baselines and current native release blocker).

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

## Project governance

| Document | Purpose |
| --- | --- |
| [Project context](docs/PROJECT_CONTEXT.md) | Approved product intent and scope |
| [Decision log](docs/DECISIONS.md) | Architectural decisions (including D-015) |
| [Roadmap](docs/ROADMAP.md) · [Work queue](docs/WORK_QUEUE.md) | Milestones, approval state and evidence |
| [Release record](docs/RELEASES.md) | Published versions and verification limitations |
| [Security reporting](SECURITY.md) · [Security model](docs/SECURITY.md) · [Restricted storage design](docs/RESTRICTED_STORAGE.md) | Safe disclosure and operating boundaries; storage design not provisioned |
| [Contribution guide](CONTRIBUTING.md) · [Code of conduct](CODE_OF_CONDUCT.md) | Review and collaboration |
| [Support](SUPPORT.md) · [Dependency inventory](docs/DEPENDENCIES.md) | Help and supply-chain scope |

## Project team and acknowledgements

Maintained by [@BeyondSpace1](https://github.com/BeyondSpace1). ChatGPT (OpenAI) is acknowledged for AI-assisted architecture, engineering analysis, and documentation; human review remains authoritative. See [contributors](CONTRIBUTORS.md).

## Licensing status

An explicit first-party repository license has not been identified in the reviewed revisions. No new license, subscription terms or copyright assignment is introduced here. Public visibility is not a general permission to redistribute; third-party materials retain their respective terms. See the [licensing review](docs/LICENSING_REVIEW.md) before reuse or redistribution.
