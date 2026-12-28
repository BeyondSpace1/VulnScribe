# Phase 1.4 — Zero Trust and cryptographic resilience design

Owner authorized Phase 1.4 on 2026-12-26. This is the design and requirements
increment on a separate branch from verified main
`f0b7d78e0456afc5aebb2ec9b4ce1cf949b20fe3`. It does not approve deployment,
a product release, or merge of PR #17. The native security gate is not relaxed.
Only sanitized design material belongs here. Confidential findings, actual keys,
customer artifacts and exploit reproduction details belong in an approved,
access-controlled channel outside Git and public CI. Such storage is not yet
provisioned or verified.

## Scope and requirements

The current scope remains local passive analysis of authorized source and
supplied HTTP responses, with human-reviewed candidate findings and JSON,
Markdown and optional local PDF output. Do not execute input, clone arbitrary
repositories, fetch targets, or perform active tests. Desktop, shared service,
mobile, plugins, AI research and binary/document analysis are prospective
profiles, not implemented or approved deployment modes.

The canonical requirement and threat register is
[`SECURITY_REQUIREMENTS.json`](SECURITY_REQUIREMENTS.json). Each control has a
stable ID, applicable profile, current baseline/status, linked threats, target
phase and measurable acceptance condition. PARTIAL is not VERIFIED; PLANNED is
not IMPLEMENTED; BLOCKED cannot be waived by passing an unrelated test. The
register consistency test verifies design traceability only, not the security
properties themselves. Profiles: local (current and future local releases),
release (every distribution), shared (additional multi-user controls), and
research (isolated optional research, separately authorized). All applicable
requirements compose; release controls do not replace local controls.

[Restricted evidence and independent recovery](RESTRICTED_STORAGE.md) specifies
proposed access rules, retention decisions and recovery exercises for ZT-DES-003.

## Trust boundaries and data flow

```mermaid
flowchart TD
    A[Operator / local UI / CLI] -->|B1: request or file| B[Transport adapter]
    B --> C[Shared use case and future policy decision]
    C -->|B2: bounded job| D[Worker broker - proposed]
    D -->|B3: restricted IPC| E[Isolated scanner - proposed]
    E --> D
    D --> C
    C --> F[Evidence normalizer and report renderer]
    F -->|B4: review / export / audit| G[Operator-controlled storage]
    H[Verified update and rule source] -->|B5: verify before activation| I[Update verifier - proposed]
    I --> C
    J[Crypto policy and approved providers - proposed] <-->|B6: scoped cryptographic operations| C
    K[Independent recovery trust root - proposed] --> J
```

B1 is the caller boundary: local Host/Origin checks are not authentication.
B2 is the application/job boundary: validate metadata, bound admission and
derive job authority from the use case, not supplied fields.
B3 is the future OS execution boundary: workers receive only the bounded job
input and scoped result channel; no access to unrelated files, credentials,
network, provider registry or update authority. In-process library calls
are not a sandbox. B4 is the export/storage/audit boundary: review source
sensitivity, explicitly choose destination and retention, protect records.
B5 is the supply-chain boundary: rule metadata, updates and artifacts are
untrusted until eligible publisher, digest, review, freshness and signature
checks pass, including native dependencies. B6 is the cryptographic and
recovery boundary: policy, keys, providers and recovery authority are
separate from scanners. Hash identity alone does not establish authenticity.

## STRIDE threat model

Threats T-01 through T-12 are listed with the boundary, STRIDE category,
scenario and mitigation in the register. Model assets: authorized source,
reports/evidence, rules, code/runtime/build artifacts, configuration, credentials,
cryptographic keys, audit metadata and service availability. Actors:
operator, unauthorized local process, remote caller in a future service,
malformed or hostile artifact, compromised dependency/update source, and
hypothetical advanced classical or quantum adversary. Trust assumptions:
reviewed OS and hardware, verified application distribution, controlled
operator account, and independent trust-root management where implemented.
A hostile OS or privileged attacker can defeat ordinary process isolation;
explicitly do not claim protection from such a compromise. Review threats
and acceptance evidence on any new interface, provider or rule authority.

## OOAD changes (target, not implemented)

| Existing design | Target responsibility and boundary |
|---|---|
| API and CLI adapters | Input validation; derive identity from verified local/session adapter; no client-supplied identity grants |
| ScanService | Shared use case; future PolicyDecisionPoint checks capability, resource, profile and context before broker dispatch |
| ScannerRegistry and BaseScanner | Deterministic rule selection; future bounded WorkerBroker/WorkerAdapter with a versioned JobRequest and JobResult |
| ScanTarget | Keep untrusted content and metadata separate from immutable server-generated JobContext (identity, scope, limits, expiry) |
| ScanResult and Finding | Keep candidate semantics, evidence origin and review state; future EvidenceManifest binds byte identity, rule version and engine version |
| Markdown/JSON/PDF reporters | Render data safely; future ExportPolicy checks authorization and classification; no implied encryption or authenticated report |
| Security policies | Future audit, crypto and update ports are narrow interfaces; OS adapters supply isolation and credential handling |

Proposed sequence: adapter verifies request and identity -> decision point
checks action/resource/profile/expiry -> use case creates immutable JobContext
-> broker admits and launches a restricted worker -> worker returns bounded
data -> parent validates schema, redacts recognized secrets, records origin
and limitations -> authorized exporter renders -> operator reviews. Invalid
identity, unknown action, unsupported profile, worker failure, timeout or
invalid result must deny/abort without returning misleading partial success.
Diagnostic messages must not reveal private data. The decision is enforced
where authority is exercised; UI visibility is not a policy enforcement point.

No empty abstractions or new runtime policy are introduced by this design
increment. Implement each interface with a concrete consumer and negative
tests in its own reviewed increment; existing public APIs remain unchanged.

## Cryptographic agility — proposed ACRE

ACRE is the proposed Adaptive Cryptographic Resilience Engine, not a new
cryptographic algorithm. Start with inventory and purpose-specific policy:
record provider, version, algorithm, parameters, usage, platform, data lifetime,
key owner and migration state; never store actual keys. Define narrow interfaces
for CryptoPolicyEngine (versioned allow/deny decisions), CryptoProviderRegistry
(reviewed implementations only), KeyLifecycleManager (handle-based key
generation, storage, rotation, revocation), CryptoInventoryService (CBOM),
TrustAnchorManager and MigrationOrchestrator. An EmergencyCryptoController
halts affected capabilities and coordinates separately authorized recovery.
No untrusted input, AI output or ordinary worker can change this policy.

For future confidential communication, evaluate ML-KEM (FIPS 203) for key
establishment and approved symmetric AEAD for data; ML-DSA (FIPS 204) and
SLH-DSA (FIPS 205) for signatures in supported protocols. Hash-based and
lattice-based schemes provide diversity, not a forever-security guarantee;
do not invent hybrid constructions or assume a draft algorithm is approved.
No real PQC provider adoption yet. Retain format and algorithm identifiers,
authenticated context, minimum versions, key lifecycle and migration tests.
Reject unknown algorithms, deprecated policies, signature downgrade and
silent insecure fallback. Recovery trust roots must be independently
protected, not only trusted through the compromised signature scheme; drill
offline trust-root distribution, revocation and restoration with synthetic data.
No autonomous AI provider installation or self-authorized cryptographic
research publication. Advanced quantum/AI capabilities and fundamental
cryptanalytic breakthroughs are uncertain; design for containment and migration.
Already-exposed data cannot be made confidential again by re-encryption.

The [worker isolation pilot](WORKER_ISOLATION.md) defines the proposed B3
boundary, failure handling and evidence required before enabling it.

## Platform adapters and acceptance

| Prospective platform | Required adapter responsibilities (not implemented) |
|---|---|
| Linux | Package signature and native audit; dedicated least-privileged worker identity; namespaces/seccomp or verified equivalent; restrictive file permissions and network denial |
| Windows | Authenticode and installer validation; restricted tokens/job objects and verified filesystem/network restrictions; OS-protected keys and DLL loading policy |
| macOS | Developer ID/notarization where applicable; hardened runtime and verified sandbox; Keychain-scoped key access |
| Android/iOS | App sandbox/permission minimization; platform keystore; capability subset, signed store/managed distribution; mobile-specific testing |
| Container and service | Non-root, read-only restrictions, explicit egress policy, resource quotas, identity and per-resource tenant authorization, scoped credentials, access-controlled logs and backups |

These are selection criteria, not proof of platform isolation. Verify negative
cases on each supported OS; fail closed for unsupported modes. Local wheel
tests on Linux do not certify installers or other OSes. Product audience,
mobile capability subset, hardware trust model and confidential storage
choice remain open decisions. No new network service is authorized.

## Release acceptance checklist (must be evidenced per applicable profile)

1. Confirm immutable source revision, approved audience and scope.
2. Verify threat/control coverage and negative tests against the register.
3. Verify locked dependencies, native/runtime and OS advisories, artifact
   provenance and approved runtime identity; retain native blocker if absent.
4. Verify native/worker confinement, platform-specific package signature,
   installer/update rejection, rollback/recovery and privacy controls where
   applicable. Review any residual risk; mandatory failed or missing checks
   are not accepted by a design review or a version-string change.
5. Record exact test runs, actor/reviewer, public sanitized evidence and
   restricted evidence references without disclosing private details.
6. Owner separately approves merge and release; keep signing and publication
   distinct. Do not merge PR #17 while the native gate remains unresolved.

Status on 2026-12-26: PR #17 experimental run 51928673791 passed source
signature and both upstream patch application steps, OpenSSL suite
(349 files, 4528 tests) and both mapped-library SHA comparisons. A later Python
numeric version assertion failed despite a 3.5.10 runtime display string.
Application regression/smoke checks under that backport did not execute;
the cause has not yet been verified. The regular native gate remains failed,
and no runtime fingerprint is approved. See the blocked branch for evidence;
do not inherit its runtime or promote it via this design PR.

## References and non-claims

- NIST SP 800-207: https://doi.org/10.6028/NIST.SP.800-207
- NIST SP 800-218: https://doi.org/10.6028/NIST.SP.800-218
- NIST CSWP 39-upd1: https://doi.org/10.6028/NIST.CSWP.39-upd1
- FIPS 203/204/205: https://csrc.nist.gov/Projects/Post-Quantum-Cryptography
- OWASP ASVS: https://asvs.owasp.org/
- OWASP MASVS: https://mas.owasp.org/

These are engineering references; no NIST, OWASP, FIPS, SLSA, legal or
enterprise compliance certification is claimed.
