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
