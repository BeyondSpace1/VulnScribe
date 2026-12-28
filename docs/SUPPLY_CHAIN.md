# Phase 1.2 — Supply chain integrity

## Increment 1: Candidate dependency locks

The owner authorized work to proceed on 2026-12-26. Preserve all eight required
CI job names, both Python versions and all three dependency scopes. Begin with
an auditable wheel-lock candidate, not a change to the public install contract.

After a successful advisory audit and SBOM comparison, each of the six Linux
dependency jobs downloads binary wheels for every exact public distribution in
the resolved inventory, validates wheel package metadata against the inventory,
computes SHA-256 hashes and generates a pip-compatible candidate lock. It then
replays the lock offline in a new empty environment with hash checking, no
dependency resolution, no index and no source distributions. The replay must
match the audited distribution inventory exactly and pass pip check. Failure
blocks the existing dependency job. Only the lock text and public inventory/SBOM
are uploaded; downloaded wheels are not published.

This is a candidate-generation and replay step, not an assertion that initial
resolution used reviewed artifacts, that the build is reproducible or that a
package is trustworthy. A lock records the downloaded wheel bytes, not the
original install's artifact bytes. Hashes protect integrity relative to the
candidate, not publisher identity. Initial resolution, audit tooling, build
isolation, OS/native dependencies and Windows/macOS remain separate risks.

Next increment: review candidate versions and hashes, select platform-specific
committed locks, enforce reviewed locks from clean environments, and define
the update process (including Dependabot and intentional regeneration). Then
address build tools, container base provenance, signed releases, attestation
verification and cryptographic agility. No signing keys generated or released,
no public deployment, no private reports stored here.

## Increment 2: Enforced reviewed Linux locks (2026-12-26)

Owner approved merging PR #15 and proceeding with enforced reviewed locks.
PR #15 main merge: ae1886c771b1eee99e97bfb21d6a3ff02c1eceb1. Six candidates
were retrieved from dependency run 51898788061 at PR head
8731dbddbef06603b0522ab8aaf6fc798da187ca, merge-test revision
932641c13f0393d42765c4ce0b06fec143d5ddd7. Each matched its resolved inventory
and advisory-clean CycloneDX SBOM. Shared versions/hashes agree across scopes
within each Python version; both versions have the same package versions.
Commit these six Linux x86-64 wheel locks, retaining distinct Python scopes
where compiled wheel hashes differ. This is a review of the audit evidence
and lock consistency, not a full upstream code or publisher review.

The existing eight Python CI jobs now install third-party wheels with exact
versions, mandatory SHA-256 hashes, no dependency re-resolution and no source
packages. First-party install uses no index or dependency installation and no build isolation;
verify requested extras and active dependency closure from installed metadata,
installed inventory and pip check, including clean core/PDF wheel smoke. Audit
jobs re-download only hash-matching wheels, compare the candidate to the checked-in
lock, and replay offline. Build backend, pip and wheel are included in the locks;
bootstrap interpreter/pip, separate auditor environment, native libraries,
container images, Windows/macOS and public pip installs are not covered.
Verification of the new enforcement is pending exact-head CI.

Update policy: review Dependabot proposals independently; regenerate affected
platform/scope locks in ephemeral CI, re-audit and review exact version/hash
diffs, then commit them in the same PR. Do not use unreviewed automatic lock
updates or bypass a failed hash, missing wheel, advisory or test gate. Direct
requirement upgrades that remain compatible with existing pinned packages may
not change the lock until an intentional update is reviewed. No release yet.

## Phase 1.3A: reviewed modern interpreter candidate locks

Nine candidate Linux locks from runtime evaluation run 51922900737 were reviewed and added to the previous six. Compatibility checks now span five standard CPython versions, retaining the eight existing required job names. See RUNTIME_SECURITY.md for reviewed exact interpreter patches, native inventory and the native release blocker. The native runtime is not cleared merely by successful hash-locked package audits.
