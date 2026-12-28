# VulnScribe Decision Log

This file separates documented baseline choices from proposals and unresolved questions. “Documented baseline” means a choice is reflected in current project materials or code; it does not imply a separate approval event unless one is recorded.

## Documented baseline

### D-001 — Evidence-first candidate findings

**Status:** DOCUMENTED BASELINE

**Decision:** Scanner output is a candidate for human review, not proof of exploitability.

**Basis:** `README.md`, `docs/OOAD.md`, and current result/warning behavior.

**Consequence:** Preserve evidence and limitations; do not automatically confirm findings.

### D-002 — Narrow, passive MVP inputs

**Status:** DOCUMENTED BASELINE

**Decision:** Current inputs are authorized source artifacts and supplied raw HTTP responses.

**Basis:** README and current API/CLI/scanner implementation.

**Consequence:** Live-target contact, arbitrary repository cloning, submitted-code execution, and active testing are outside the current MVP.

### D-003 — No automatic CVSS assignment

**Status:** DOCUMENTED BASELINE

**Decision:** CVSS score/vector remain unset unless a validated vector and scoring implementation are introduced.

**Basis:** README, design, and finding model.

**Consequence:** Do not infer a CVSS score from heuristic severity.

### D-004 — AI is optional and non-authoritative

**Status:** DOCUMENTED BASELINE

**Decision:** The current deterministic MVP does not require AI. Any future AI should assist, not override evidence or human validation.

**Basis:** README, OOAD, and security notes.

**Consequence:** AI work remains proposed until the evidence baseline, user value, and security controls are reviewed.

### D-005 — Shared/public deployment requires a separate security gate

**Status:** DOCUMENTED BASELINE

**Decision:** The development MVP must not be represented as hardened for shared/public exposure.

**Basis:** README and `docs/SECURITY.md`.

**Consequence:** Required controls must be implemented and verified for a specified deployment audience before exposure.

## Open decisions

### Q-001 — Original product brief and detailed success criteria

**Status:** OPEN

The canonical context captures the intent supported by the current repository materials. If the original ideation contained additional concrete requirements, incorporate only after locating/reviewing those source notes.

**Decision needed:** Confirm whether any essential product goal is missing; do not fill this gap with assumptions.

### Q-002 — Scanner evaluation and fixture provenance

**Status:** OPEN

The project needs a defensible evaluation set, clear fixture provenance, and criteria for handling credential-shaped examples.

**Decision needed:** Approve the data source, labeling/review method, and acceptable evaluation claims before publishing accuracy numbers.

### Q-003 — Deployment audience

**Status:** OPEN

The intended first deployment audience (local individual use, controlled team, or public service) has not been established in the reviewed baseline.

**Decision needed:** Select the intended audience before choosing deployment architecture and security acceptance gates.

### Q-004 — Release support policy

**Status:** OPEN

The release support window, compatibility promises, and security-fix policy are not established.

**Decision needed:** Define these before V1.0, rather than inventing them now.

### Q-005 — Historic privacy material

**Status:** OPEN

The current `docs/CHATGPT_PROJECT_CONTEXT.md` is a concise project-only handoff after PR #3. Earlier versions may remain in Git history.

**Decision needed:** Decide separately whether history rewriting is warranted after assessing exposure, repository consumers, and disruption. Do not rewrite history without explicit authorization.

## Recording new decisions

Add a dated entry only when the date and decision are known. Each entry should include status, decision/question, rationale/evidence, consequences, and the approving authority where approval occurred. Distinguish PROPOSED from APPROVED; never invent approval dates or consensus.

## Secure Preview decisions — 2026-12-21

**D-006 — APPROVED:** Owner authorized Phase 1 Secure Preview. Preserve passive
local-first modular analysis; incrementally separate shared orchestration and
security policies. Merge and release remain separately approved.

**D-007 — APPROVED:** Documentation is integral to development; confidential
assessments stay outside public repository history. See DOCUMENTATION_POLICY.md.

**D-008 — DOCUMENTED BASELINE:** Report origin is distinct from authenticity.
Imported origin is overridden at the export boundary. Evidence masking is best-effort.

**D-009 — DOCUMENTED BASELINE:** Crypto-agility policy precedes implementation;
no custom primitives or unsupported quantum-resistance claims.

Q-001 through Q-005 remain open except that local individual preview is the
approved current scope; future deployment audience remains unresolved.


## Secure Preview decisions — 2026-12-22

**D-010 — APPROVED:** Owner authorized self-security review, scoped fixes,
committing and merging after verification. Publication remains separate.
Maintain the existing passive, local-only product boundary.


## Phase 1.1 — 2026-12-22

**D-011 — APPROVED:** Owner approved Secure Development Lifecycle work:
repository protection, dependency auditing, confidential documentation and
continuous self-review. Owner separately authorized main protection and
private vulnerability reporting where available, and merge after required
checks pass. No release or deployment approval was given.

## Phase 1.1 — 2026-12-26

**D-012 — APPROVED:** Retain optional PDF support and investigate a secure
alternative to the existing HTML renderer. Keep integration blocked until
all required checks verify the replacement. PDF is a local text export;
privileged or public rendering remains outside scope.

## Phase 1.2 — 2026-12-26

**D-013 — APPROVED:** Owner authorized proceeding with the supply-chain work
following live ruleset verification. Begin with candidate wheel locks and offline
hash-checked replay. Preserve existing CI gates; merges, release publication,
and new administrative settings require separate authorization.

## Phase 1.4 — 2026-12-26

**D-014 — APPROVED:** Owner authorized Phase 1.4 Zero Trust and adaptive
cryptographic design. Start from verified main on a separate short-lived
design branch because PR #17 remains blocked on native security. Do not
inherit or merge the blocked runtime. The target is a modular monolith with
future OS-isolated workers and independently tested platform adapters.
Requirements, STRIDE model, control register and OOAD are the first increment;
future release profiles and implementation remain subject to their respective
security gates. No private data, new external scanning, public deployment,
new crypto provider, repository settings change, merge or release is authorized.
See ZERO_TRUST_DESIGN.md and SECURITY_REQUIREMENTS.json.

**D-015 — APPROVED:** Unified Security Assessment and Remediation Framework

The owner approved Option B as the product direction. Source review, passive
web evidence and future platform assessments need a common way to trace a
finding through remediation and verification. Share the evidence model and
policy checks while keeping collection and validation specific to each adapter.
This adds adapter testing and isolation costs. It also lets reviewers identify
unsupported coverage and reproduce the evidence behind a recommendation.

Approval covers the vision only. Preserve D-014, all approved tasks and existing
security requirements. Active testing, automated changes, remote processing and
new platform permissions require separate review and authorization. AI remains
optional and advisory. PR #17 remains blocked by [issue #19](https://github.com/BeyondSpace1/VulnScribe/issues/19).
No merge, publication or release is authorized by this decision.
