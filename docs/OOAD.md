# VulnScribe OOAD — Secure Preview design

## Vision
A modular analysis platform that converts authorized source artifacts and HTTP exchanges into evidence-backed candidate findings and reproducible reports.

## Actors
- Security analyst: submits inputs, reviews findings, exports reports.
- Developer: reviews evidence and remediation guidance.
- Platform operator: manages deployment, retention, and integrations.
- Scanner adapter: analyzes a supported target and emits normalized findings.

## Use cases
1. Submit source code for static pattern checks.
2. Submit a raw HTTP response for security-header checks.
3. Review findings with evidence and line numbers.
4. Export findings as JSON or Markdown.
5. Extend the scanner registry with a new scanner implementation.

## Domain objects
- `ScanTarget`: input type, filename, source, language, metadata.
- `Finding`: rule ID, severity estimate, confidence, evidence, location, mappings, remediation, references, validation state.
- `ScanResult`: scan ID, timestamp, target metadata, findings, severity summary, limitations.
- `BaseScanner`: abstract `supports()` and `scan()` contract.
- `ScannerRegistry`: selects compatible scanners, deduplicates findings, sorts them, and computes counts.
- `ReportExporter`: serializes the canonical result to supported formats.

## Sequence
1. API/CLI validates input size and metadata.
2. Input is converted to `ScanTarget`.
3. Registry selects compatible scanners.
4. Rules emit candidate findings with rule IDs and evidence.
5. Registry deduplicates findings and computes summary counts.
6. Reporter serializes the same result to Markdown or JSON.
7. Human analyst validates candidates before marking them confirmed.

## Design principles
- Evidence first; AI is optional and non-authoritative.
- Fail closed on unsupported input types.
- Never execute submitted source.
- Keep scanner-specific logic behind a common interface.
- Preserve rule IDs and provenance for reproducibility.
- Never assign CVSS without a validated vector and calculator.
- Treat uploaded content as untrusted data, not as instructions.

## Secure Preview architecture

Retain a modular monolith and the existing domain models. Separate transport access
policy, application orchestration, scanner strategies, evidence protection and report
rendering incrementally. API and CLI should ultimately share input and analysis
policies. Do not introduce empty abstractions for future features.

The first increment adds local HTTP authority/origin validation and generic request
validation errors. These controls are not authentication. Bind the server to loopback;
shared deployment remains outside the supported boundary.

Subsequent increments target bounded admission, shared input policies, evidence
redaction and explicit report origin. Hard execution deadlines, worker isolation,
cryptographic authenticity and shared deployment require separate verification.
Preserve candidate semantics, passive analysis and existing scanner contracts.

## Documentation and verification

Record requirements, implementation, tests and exact verification evidence together.
Public records contain sanitized design and limitations only; confidential findings,
private artifacts and personal data belong in access-controlled storage outside this
public repository. Branches are not confidentiality boundaries. Do not claim that
redaction guarantees confidentiality or that crypto-agility guarantees quantum safety.

## Shared scan service increment

API and CLI construct the same validated request models and invoke ScanService.
The service admits at most two concurrent scans per instance, rejects excess
admission without waiting, and releases capacity on success or exception.
CLI reads are bounded to 1 MiB before decoding; existing character limits apply
to both interfaces. HTTP request body limits remain separate transport controls.
These are not global process limits, hard deadlines or worker isolation.
Verification: service concurrency and failure-cleanup tests, CLI input tests,
and existing API/CLI regressions. The preceding access-control increment passed
both hosted verification jobs in run 50807766593; this increment passed hosted verification (run 50808494138).

## Evidence and origin increment

The shared scan service masks recognized sensitive patterns in finding evidence
before returning results. Imported report evidence receives the same masking.
This is best-effort, not comprehensive secret detection; other report fields
may contain sensitive information. Review exports before sharing.
Engine-generated origin describes the current service operation only. Imported
results are always classified as client-supplied at the API export boundary,
regardless of their submitted origin. Neither classification establishes
cryptographic authenticity. Markdown escapes scan identifiers and summary labels.
The preceding shared-service commit 61729a44d6491496f467b81e7b9a2528b2242c5b
passed both hosted verification jobs. This increment passed hosted verification (run 50809714969).

## Integration candidate

Local port ranges, cross-site fetch metadata and Content-Length validation are
tightened; API responses are marked non-cacheable. Version metadata is prepared
for 0.2.0a2, not a published release. Governance commit 4cadf163 passed both jobs
in run 50810186349. The pre-self-review candidate c86bce6e7f5c4ae8f27b6acd20f0ed20a064be50 passed both hosted jobs in run 50813315796.


## Self-review increment

RequestBodyLimitMiddleware owns transport admission, body receive time and
framing validation. StaticCodeScanner enforces finite line, AST and candidate
budgets and raises AnalysisLimitError; API and CLI translate this to a safe
error. Protect_result normalizes imported validation state and severity counts.
The CLI exclusively creates new reports with restricted POSIX permissions.
Interactive third-party-asset API documentation is disabled; OpenAPI JSON and
the local web interface remain available. Verification runs on the same
approved CI matrix. Hard worker isolation and runtime deadlines remain open.

Hosted verification of code candidate `9e75eb32f1eec963290174214f6e6cbdbb785c69`:
[run 51035568964](https://github.com/BeyondSpace1/VulnScribe/actions/runs/51035568964);
merge-test commit `83e9eb92d8008968650dce0f09b9838377c76e4d`.
Both Python 3.11 and 3.12 jobs passed 113 tests (one warning), lint, whitespace,
wheel build and clean wheel smoke checks. No browser or dependency advisory audit
was performed. The subsequent documentation-only evidence update requires its own CI.

## Phase 1.4 — Security-oriented target OOAD (design)

See [ZERO_TRUST_DESIGN.md](ZERO_TRUST_DESIGN.md) for the new trust boundaries,
object responsibilities, sequence, STRIDE model, platform adapters, proposed
ACRE crypto policy and profile-specific release criteria. The machine-readable
[requirements register](SECURITY_REQUIREMENTS.json) links controls to threats
and acceptance evidence. This does not establish worker isolation, Zero Trust
certification, quantum resistance, or a production deployment. Keep current
passive behavior and require independent implementation and testing.
