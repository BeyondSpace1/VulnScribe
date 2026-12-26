# Secure development lifecycle — Phase 1.1

## Scope and security gate

The owner approved the Phase 1.1 security lifecycle on 2026-12-22. Keep the
local-first passive preview scope. The application baseline on main is
553dce816ecde9429f8539ab3ffc534d94b50053 (113 tests on both Python versions).
Release publication and shared deployment remain separate decisions.

Require a pull request and successful Verification and Dependency security
checks before merging into main. Prevent branch deletion and force pushes;
require current base integration. A mandatory approving reviewer is not
required for the solo-maintainer model, but independent review remains desirable.
Verify live settings instead of treating this document as enforcement.

## Supply-chain checks

Dependency security runs on pull requests to main, main pushes, weekly
schedules and manual dispatch. Six jobs cover Python 3.11/3.12 and three
isolated scopes: runtime, development (including build), optional PDF.
The auditor runs in a separate environment; it checks exact installed
third-party package/version pairs without resolving them again. Failed or incomplete
audits block integration. No advisory ignores are configured. First-party
VulnScribe is excluded from the third-party advisory lookup, not from self-review.

Successful audits produce a resolved inventory, a CycloneDX SBOM verified
against it and the run context. These public-package artifacts are retained for
seven days. Never upload private reports, customer inputs, credentials or
confidential assessments; a public repository's Actions artifacts are not a
confidential store. Failed audit results are not uploaded. A failure diagnostic lists affected
public package/version pairs only; it does not disclose advisory descriptions,
exploit details or private artifacts. Review the advisory details in an
authorized environment before disclosing them.
The workflow has only read repository permissions; no secrets, privileged PR
trigger or automatic remediation is used. Action revisions and the audit tool
are pinned. Review automated dependency PRs; never auto-merge them.

The SBOM describes the independently resolved Linux CI environment, not every
possible deployment or the exact wheel smoke-test environment. The inventory is
not a hash-locked install file. Python build-isolation tools, audit-tool
dependencies, native PDF libraries, OS/container packages and Windows resolution
are not comprehensively audited. No malware, license, reproducible-build,
provenance or zero-day assurance is implied. Next: reviewed hash-locked
constraints per platform/scope, audited build tooling and container image,
and verified release provenance.

## Confidential documentation workflow

Use public Git for sanitized requirements, architectural decisions, synthetic
tests, published limitations and verification references. Use a confirmed
private vulnerability-reporting channel for unresolved vulnerabilities;
use a separately approved access-controlled store for confidential design
assessments and restricted artifacts. Record only sanitized identifiers and
status in public Git. Preserve integrity with immutable source references,
review and restricted write permissions. Do not put actual secrets in any
report. A private report channel is not a general document repository.
Approval, access controls, retention and recovery of the private store
must be verified before storing private material.

## Owner-controlled settings

Verify main protection, required checks, force-push/deletion restrictions
and private vulnerability reporting using the live GitHub settings. Record
their confirmed status separately. Do not submit a test advisory or a
real vulnerability publicly. Dependabot version-update configuration does
not by itself prove that alerts, security updates or private reporting are enabled.

Initial audit evidence (run 51045002064): both runtime jobs passed; development
and optional PDF jobs failed closed on advisory findings. Upstream dependency
constraints were updated, and exact-head re-verification is required.

The updated constraints cleared both development jobs in run 51046120523;
the optional PDF jobs remain blocked by a remaining advisory. Do not merge
until all scopes pass without ignores.

## PDF renderer replacement (approved 2026-12-26)

Retain optional PDF generation through `to_pdf` and `[pdf]`; replace the HTML
renderer with a text-only pydyf adapter. Keep the three-scope audit matrix and
verify that the isolated PDF environment contains neither Pillow nor WeasyPrint.
No HTML parsing, image processing, URL requests, external fonts, or PDF input
parsing is used by the adapter. Printable ASCII uses a standard PDF font;
backslashes and non-ASCII/control code points are represented explicitly in text.
JSON/Markdown remain canonical for original Unicode evidence. PDF exports are
bounded in text length/page count, created exclusively with POSIX mode 0600,
and cannot replace an existing destination. Windows ACLs remain operator-managed.
CI verifies hostile synthetic text, multipage reader extraction, file creation
and limits; Poppler is a test-only OS tool, not a product dependency or audited
by pip-audit. This is not a general PDF sanitization or sandboxing claim.
Exact-head verification remains required before merge.

## Verified integration and live safeguards (2026-12-26)

Main commit f8fd482317efed42f8cd265d87e269ce9512019e passed verification run
51894448036 (128 tests per Python version, PDF wheel smoke) and dependency run
51894448105 (six scopes, six validated SBOMs). Both repository rulesets are active:
30540462 protects the default branch with PRs and eight separate GitHub Actions
checks (integration 15368), strict base updates, no force push/deletion and no
bypass; 30540539 protects version tag updates/deletion. The branch Code Quality
gate is set to errors; service operation and actual protected PR merge remain
unverified. Private vulnerability reporting remains unverified due to access.
Dependabot PRs #12–14 confirm update configuration is active. Follow-up supply
chain work begins in SUPPLY_CHAIN.md; do not treat these settings as a release.
