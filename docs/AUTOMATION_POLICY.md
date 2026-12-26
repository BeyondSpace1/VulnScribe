# Development automation policy

Owner authorization: Phase 0 approved in project chat on 2026-12-21. This policy records the approved scope, not a claim that repository settings enforce it.

Routine authorized work: inspect repository and CI evidence; implement approved tasks on one short-lived branch; add tests; commit, open PRs, and correct scoped failures. Stop after three unsuccessful correction attempts or sooner if scope or security changes. Never weaken tests to obtain a pass.

Explicit approval remains required for merges, releases, security-setting changes, secret access, destructive operations, history rewriting, public deployment, material scope changes, and CI changes beyond the approved verification baseline. Dependency installation is authorized only in ephemeral CI for approved verification and dependency-security workflows; local environments are not modified.

CI uses read-only repository permissions by default, ephemeral hosted runners, pinned action revisions, no repository secrets, no privileged pull_request_target trigger, and bounded job duration. Treat PR content and logs as untrusted. Review action pins and dependencies before upgrades. Phase 1.2 introduces reviewed Linux CI wheel locks; exact-head enforcement verification is required. Non-CI installs and native/build bootstrap components are not locked or proven reproducible.

Verification baseline: pytest, Ruff, PR whitespace, wheel build, clean wheel install, packaged assets/version checks and CLI help on Python 3.11 and 3.12. Phase 1.1 adds the separately approved dependency-security workflow, periodic known-advisory checks and resolved SBOM artifacts. Browser automation and fuzzing remain follow-up proposals. Phase 1.3 adds owner-approved candidate provenance: only the protected-main push signing job has id-token and attestation write permissions, no package/release write or persistent secrets. The independent verification job uses read-only permissions. Signing and post-merge verification must be evidenced before candidate promotion; new required ruleset gates need separate approval. No check is verified until actual run evidence is available.

Record the exact tested revision (including PR merge-test SHA where applicable), run links, results and limitations. Do not merge on missing or failed checks. Owner approval and branch protection are separate controls; this policy alone does not enforce them.

Phase 1.3A expands verification and dependency audits to reviewed CPython patches across Linux Python 3.11–3.15; 3.14 is the primary wheel candidate. Native version floor and runtime evidence are prerequisites for signing; no bypass of a failed native gate, no alternative interpreter publisher without review, and no claim of full native vulnerability coverage. Owner approval remains required for merges.
