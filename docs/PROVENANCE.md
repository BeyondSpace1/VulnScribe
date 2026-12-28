# Phase 1.3 — Verified artifact provenance

Status: implemented for review; genuine signing and verification remain pending
a protected-main push. This does not authorize a release or a deployment.

## Trust boundary and acceptance criteria

- Keep all eight existing required CI gates unchanged. All five Python versions
  must pass the existing test, wheel install and PDF smoke steps. The same
  Python 3.14 wheel that passed those checks is uploaded as a short-lived
  unsigned candidate; the other supported Python builds remain separate compatibility tests.
- A read-only job retrieves only the candidate from the same workflow run
  and attempt, rejects archive digest mismatch, requires exactly one regular
  VulnScribe wheel, and records its SHA-256. PRs rehearse this flow but do not
  sign. Do not promote PR artifacts into a release.
- On pushes to the protected main branch of BeyondSpace1/VulnScribe only, a
  separate hosted job (also requiring the native release baseline to pass) receives scoped OIDC and attestation write permissions;
  it downloads the same candidate, matches its SHA-256, and creates a
  keyless SLSA build-provenance attestation. It does not check out or execute
  repository code or install the wheel. No persistent secret/signing key
  or package publishing permission is introduced.
- A third, read-only job verifies the downloaded bundle and the GitHub-served
  attestation with an exact source repository, source commit, main ref,
  signing workflow, hosted runner and SLSA predicate policy. It must reject
  a modified wheel against the same bundle. These new jobs are not yet
  required branch checks; first inspect the actual PR and protected-main runs.
- No tag, release, PyPI upload or registry push is performed. Only public
  project wheel bytes and the signing bundle are retained in CI artifacts
  for seven days. Public-repository attestations include build identity and
  digest in the Sigstore transparency system. Never include private scan
  reports, customer files, secrets or proprietary fixtures.
- Re-run the entire workflow if artifacts are missing in a partial rerun:
  run-attempt isolation deliberately prevents stale artifact reuse.

## Consumer verification (after a real successful protected-main run)

Obtain the wheel and bundle from that exact workflow run. Replace
`WHEEL_PATH` and `EXPECTED_COMMIT_SHA` with the downloaded wheel file and
independently approved exact main commit. Use an up-to-date trusted GitHub CLI:

```bash
gh attestation verify WHEEL_PATH --repo BeyondSpace1/VulnScribe \
  --signer-workflow BeyondSpace1/VulnScribe/.github/workflows/ci.yml \
  --source-ref refs/heads/main --source-digest EXPECTED_COMMIT_SHA \
  --deny-self-hosted-runners --predicate-type https://slsa.dev/provenance/v1 \
  --bundle bundle.json
```

Remove the bundle flag to check the GitHub-served attestation online. Fail
closed if verification fails; do not install a candidate by merely checking
its filename or a checksum supplied alongside it. Before any future release,
independently confirm all eight required gates at the tested revision, the
two protected-main workflow results, successful provenance checks, and owner
approval. Promote only the identical verified bytes, never a rebuilt wheel.
Signed provenance alone is not an advisory audit or code-quality guarantee.

## Limitations and residual risks

This is hosted-runner provenance for one Python wheel build, not a reproducible
build, independent publisher identity, signed commits/tags, signed SBOM,
SLSA level 3 claim, or quantum-safe signature system. The issuer, GitHub,
reviewed workflow and action/runtime dependencies remain trust anchors.
Collaborators who can modify workflow code are a trust boundary; accepted
attestations must be from protected main, not feature branches. The public
transparency record is not confidential storage. Native/OS, bootstrap and
auditor dependencies remain outside the enforced wheel locks. The separate
dependency audit is not a prerequisite of the signing job itself; release
review must independently validate those results. A post-merge failure or
unavailable attestation service blocks promotion, not the already completed
merge. A separate approval is needed before making new checks mandatory.

Action revisions reviewed against upstream release records:
- https://github.com/actions/download-artifact/releases/tag/v8.0.2
- https://github.com/actions/attest/releases/tag/v4.2.2

References:
- https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations
- https://cli.github.com/manual/gh_attestation_verify

Phase 1.3A: the primary wheel changes to CPython 3.14.11; the actual build runtime inventory is checked before signing. See docs/RUNTIME_SECURITY.md for the native OpenSSL blocker. No signing until the native gate passes and no candidate promotion without verified native provenance and security review.

Phase 1.3B: the native gate additionally binds the primary build's observed
runtime fingerprint to the same wheel digest and workflow run, attempt and
checkout revision. No runtime fingerprint is approved yet. This is CI
runtime identity evidence, not a signed native SBOM or independent runtime
publisher attestation. See docs/RUNTIME_SECURITY.md for the approval process.
