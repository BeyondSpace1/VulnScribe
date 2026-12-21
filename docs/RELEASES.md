# VulnScribe Release Record and Policy

## Current release state

**Published pre-release:** `v0.2.0-alpha.1` on 2026-10-24, tag resolves to `20665687971783ecab45432a61aff953a36e62fe`. Python version `0.2.0a1`. GitHub release has no uploaded binary assets. Verification: 75 tests and wheel build passed at `b0c28d47b4e3f8e9a622f8a2df8116c28e9c939b`; Ruff and whitespace passed at style-only follow-up `efe7fe1d62a1ce38ab8d2fb99cdafcc6befbd9a3`. Full tests were not repeated after that follow-up; browser automation and clean wheel installation were not performed. Local-use alpha, not stable or shared-deployment ready.

The previous package metadata version `0.1.0` and merge commits were development state, not proof of a published release.

## Proposed release policy

The following policy is **PROPOSED**, not yet an approved support commitment:

- Use Semantic Versioning for actual releases once public compatibility guarantees are defined.
- Increment patch for compatible fixes, minor for backward-compatible capabilities, and major for incompatible public-interface changes.
- Record each release with its exact source commit, version/tag, summary, verification evidence, known limitations, artifact provenance, and security notes where relevant.
- A version string, commit, PR, roadmap milestone, or successful test run is not by itself a release.
- Do not create release tags or publish artifacts without explicit approval and release-specific verification.

Before V1.0, define supported interfaces, compatibility guarantees, support window, security-fix policy, build provenance, and rollback/recovery expectations.

## Release record template

For each actual release, record:

- Version and release date.
- Immutable source commit and tag.
- User-visible changes and compatibility/migration notes.
- Commands and checks run, with actual results.
- Artifact names and provenance, if artifacts are distributed.
- Known issues, unsupported inputs, and security limitations.
- Approver and publication reference.

Record publication facts separately from verification gaps.
