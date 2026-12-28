# VulnScribe Work Queue

This is the ordered list of candidate tasks. New items are **PROPOSED** until explicitly approved. Status describes evidence-backed task state; it is not a confidence label or a release declaration.

## Status vocabulary

Use only: `PROPOSED`, `APPROVED`, `IN_PROGRESS`, `IMPLEMENTED`, `VERIFIED`, `RELEASED`, `BLOCKED`, `DEFERRED`.

- **PROPOSED:** awaiting owner approval or prioritization.
- **APPROVED:** scope and acceptance criteria were explicitly approved.
- **IN_PROGRESS:** work has started on the approved task.
- **IMPLEMENTED:** implementation is complete, but not necessarily verified.
- **VERIFIED:** required checks passed and evidence is recorded.
- **RELEASED:** included in an explicitly recorded release.
- **BLOCKED:** cannot proceed; record the blocker.
- **DEFERRED:** intentionally postponed; record why if known.

A status must be supported by a reviewable record or actual check output. Do not mark work VERIFIED merely because it appears implemented or because a related check passed.

## Proposed order

| ID | Task | Status | Acceptance evidence |
|---|---|---|---|
| VS-001 | Verify the merged application baseline | VERIFIED | At `9a5543726353f7cef4ad49561842b25f805e8326`: API tests 16 passed; full applicable suite 16 passed; Ruff and `git diff --check` passed. One Starlette/httpx deprecation warning; no scanner-accuracy tests were present in that baseline. |
| VS-002 | Establish scanner evaluation fixtures and labeling | PROPOSED | Reviewed authorized fixture provenance, expected findings and non-findings, and documented limitations. |
| VS-003 | Build scanner regression and accuracy tests | VERIFIED | 44 focused synthetic scanner regression cases passed; API tests 16 passed; full suite 60 passed; Ruff and whitespace check passed on `test/scanner-regression`. Covers rule candidates, safe controls, language routing, evidence, and known false-positive limitations. This is not a precision/recall or accuracy claim. The repository verification script invocation was blocked by PowerShell execution policy; equivalent direct checks used existing executables. |
| VS-004 | Normalize finding and report behavior | PROPOSED | Agreed output contract and regression tests for evidence, validation state, report escaping, and warnings. |
| VS-005 | Document supported languages/rules and known gaps | PROPOSED | Documentation matches inspected implementation and explicitly describes unsupported cases. |
| VS-006 | Decide intended deployment audience and security gate | PROPOSED | Recorded owner decision, scoped threat model, and verifiable controls for that audience. |
| VS-007 | Define release/support policy before V1.0 | PROPOSED | Owner-approved SemVer, compatibility, support, artifact, and security-fix policy. |
| VS-008 | Make HSTS evaluation depend on explicit transport context | VERIFIED | Verified in commit `24551b80f881e1ec4dd4d3b47aaf17a2daec55e0`: API, CLI, and scanner regression cases covered unknown/HTTP/HTTPS context; 71 tests passed and Ruff passed. |
| VS-009 | Reduce Python eval/exec false positives with AST detection | VERIFIED | Verified in commit `24551b80f881e1ec4dd4d3b47aaf17a2daec55e0`: 71 tests passed, Ruff passed; comment/string false positives suppressed, direct eval/exec candidates retain evidence and locations, malformed Python does not fall back to regex. |
| VS-010 | Deliver a local browser-based scan and report preview | RELEASED | Local UI supports source/HTTP scans, evidence review, safe DOM rendering, JSON/Markdown downloads, and local-only processing; API/UI tests pass. |
| VS-011 | Add structured bug reporting and alpha-candidate metadata | RELEASED | GitHub Issue Form warns against sharing secrets; package/API version strings agree; release notes and limitations are documented; Published in `v0.2.0-alpha.1`; see release record. |
| VS-012 | Publish the `0.2.0-alpha.1` preview | RELEASED | GitHub pre-release and tag verified; verification gaps documented in RELEASES.md. |
| AUTO-001 | Establish hosted verification and automation policy | VERIFIED | Merged PR #9; main push run 50787649317 succeeded. |
| AUTO-002 | Configure required checks and branch protection | VERIFIED | Live ruleset 30540462 active, eight exact GitHub Actions checks, no bypass, current-base required; protected main confirmed. Effective PR merge behavior and Code Quality service still require verification. |

## Secure Preview (approved Phase 1)

| ID | Task | Status | Acceptance evidence |
|---|---|---|---|
| VS-013 | Local access and safe validation errors | VERIFIED | Run 50807766593, both Python jobs. |
| VS-014 | Shared validation and bounded admission | VERIFIED | Commit 61729a44d6491496f467b81e7b9a2528b2242c5b, both jobs passed. |
| VS-015 | Recognized evidence masking and report origin | VERIFIED | Run 50809714969, both jobs; limited scope, not authenticity or complete redaction. |
| VS-016 | Documentation and disclosure policy | IMPLEMENTED | Policy files; private reporting channel not verified. |
| VS-017 | Direct dependency inventory and crypto policy | IMPLEMENTED | Declaration inventory only; resolved SBOM and audit outstanding. |
| VS-018 | Secure Preview integration and release preparation | VERIFIED | Code candidate passed both Python jobs in run 51035568964; release remains separate. |
| VS-019 | Secure Preview self-review hardening | VERIFIED | Commit `9e75eb32f1eec963290174214f6e6cbdbb785c69`, run 51035568964: 113 tests per Python version, Ruff, whitespace, wheel build and clean wheel smoke passed. |

## Phase 1.1 — Secure Development Lifecycle

| ID | Task | Status | Acceptance evidence |
|---|---|---|---|
| SEC-001 | Dependency security workflow and resolved SBOM | VERIFIED | Merged main run 51894448105: all six scopes passed, six validated SBOM artifacts. |
| SEC-002 | Automated dependency update configuration | VERIFIED | Dependabot opened PRs #12, #13 and #14 after merge; no automatic merges authorized. |
| SEC-003 | Private vulnerability reporting | APPROVED | Verify live repository setting; no sensitive report submitted. |
| SEC-004 | Confidential documentation governance | IMPLEMENTED | Public policy; private access-controlled storage not provisioned. |
| SEC-006 | Replace optional PDF dependency stack | VERIFIED | Main runs 51894448036 and 51894448105: 128 tests per Python version, independent PDF reader and wheel smoke, six clean audits. |
| SEC-005 | Hash-locked dependencies and container/native security audit | IN_PROGRESS | PR #15 merged after 140 tests per version, six clean audits and hash replays. PR #16 merged at f0b7d78e0456afc5aebb2ec9b4ce1cf949b20fe3: main runs 51921530338 and 51921530388 passed all eight gates. Linux CI wheel lock enforcement verified; native/container analysis remains open. |

## Phase 1.3 — Artifact provenance

| ID | Task | Status | Acceptance evidence |
|---|---|---|---|
| SEC-007 | Keyless candidate wheel provenance and signature verification | IN_PROGRESS | PR read-only candidate inspection, protected-main signing and independent exact-commit verification; modified wheel must fail. No release authorization. See docs/PROVENANCE.md. |

## Phase 1.3A — Runtime modernization

| ID | Task | Status | Acceptance evidence |
|---|---|---|---|
| SEC-008 | Reviewed CPython patch baseline, modern locks and grammar compatibility | IN_PROGRESS | Runtime candidate run 51922900737 all nine jobs passed; final enforced CI pending. |
| SEC-009 | Native release readiness | BLOCKED | OpenSSL 3.5.5 reported in all nine candidate inventories; verify patched distribution and native libraries before signing/promotion. See docs/RUNTIME_SECURITY.md. |

## Phase 1.3B — Trusted runtime and native hardening

| ID | Task | Status | Acceptance evidence |
|---|---|---|---|
| SEC-010 | Bind native runtime identity to exact candidate and workflow | IN_PROGRESS | Native evidence, approval policy and regression tests; exact-head CI verification pending. |
| SEC-011 | Independently verified patched primary runtime | BLOCKED | OpenSSL 3.5.11 not yet released as of 2026-12-26; no approved runtime fingerprint. Review trusted provider or verified backports and native/OS advisories. No merge. |

## Phase 1.4 — Zero Trust architecture

| ID | Task | Status | Acceptance evidence |
|---|---|---|---|
| ZT-DES-001 | Security requirements, STRIDE, revised OOAD and acceptance conditions | IMPLEMENTED | ZERO_TRUST_DESIGN.md and SECURITY_REQUIREMENTS.json; design consistency and existing CI passed at 02c3447f9f517d0bca1b0585899c442ff64c99e3 (runs 51931785155 and 51931785168). No runtime control verified by this status. |
| ZT-DES-002 | First enforceable identity/capability policy and crypto inventory | IN_PROGRESS | Scoped crypto inventory and read-only runtime observation implemented; optional single-session API and browser enforcement added (see SECURITY.md and tests/test_session.py). Default preview and CLI remain outside this adapter. Opt-in loopback launcher added with single-use browser pairing. CLI checks POSIX credential consistency and opened file identity. Application-level CLI authorization and Windows token checks remain pending. |
| ZT-DES-003 | Restricted storage and independent recovery design review | IN_PROGRESS | [Design draft](RESTRICTED_STORAGE.md) covers access, retention, recovery authority and synthetic drills. Independent review, provisioning and drill evidence pending. No confidential material in Git. |
| ZT-DES-004 | Native prerequisite (PR #17 / SEC-011) | BLOCKED | [Issue #19](https://github.com/BeyondSpace1/VulnScribe/issues/19) is the persistent release blocker. Experimental backport run 51928673791 passed OpenSSL tests, failed Python version tuple check; application backport tests not run. Review weekly and before any integration/release; close only after documented evidence and owner approval. |
| ZT-WRK-001 | Phase 1.5 worker isolation pilot | IN_PROGRESS | [Scope and acceptance](WORKER_ISOLATION.md). Synthetic child transport and refusal tests added. No scan worker enabled. Platform review and measured containment remain pending. |

## Working rules

- Work on one prioritized task at a time; do not start multiple branches for separate assistants.
- Each approved task needs a bounded scope and acceptance criteria before implementation.
- Preserve user data and local-only files; don't publish fixtures or artifacts with unverified provenance.
- Report exact changed files, commands, exit codes, warnings, and checks not run.
- Update task status only when the evidence supports it.
