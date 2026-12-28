# Phase 1.3A — Interpreter security modernization

Owner approved 2026-12-26; PR #17 stays unmerged pending explicit approval and
evidence. Primary candidate construction moves to standard CPython 3.14 on
Linux x86-64. Compatibility CI retains 3.11–3.13, evaluates 3.15 as forward
compatibility, and excludes untested 3.16+ in package metadata.

## Reviewed interpreter patch baseline

| Series | CI patch | Role | Upstream end of support |
|---|---|---|---|
| 3.11 | 3.11.18 | Temporary compatibility | 2027-10 |
| 3.12 | 3.12.16 | Compatibility | 2028-10 |
| 3.13 | 3.13.18 | Compatibility | 2029-10 |
| 3.14 | 3.14.11 | Primary build candidate | 2030-10 |
| 3.15 | 3.15.3 | Forward compatibility | 2031-10 |

Pin exact patch versions in both workflows, validate standard final CPython
and Linux x86-64 before locked dependency installation, record loaded OpenSSL,
SQLite and Expat versions. Reject unreviewed patches in CI, not merely major
versions. Review upstream releases at least weekly and expedite security
patches; review new exact patch, full locks and all regression results in a
PR. Plan 3.11 retirement by April 2027 (proposed, not yet dropped). Never
use an end-of-life interpreter for official builds. These CI checks do not
enforce patch versions on arbitrary end-user machines. The original eight
required gate names are retained: the owner must separately approve making
new gates mandatory. No rule change, signing, tag or release authorized.

## Candidate evidence and locks

Runtime candidate evaluation run 51922900737, PR head
31e29f81c8ac6368a69f895d5e64ade4f9e55d9d, merge-test revision
96d1d4642e332a0c32d4ed5cae961f56a3aabc69. All nine candidate jobs passed:
runtime 32, development 46, optional PDF 33 distributions for each of 3.13,
3.14, 3.15. Existing 3.12 exact versions were used; no version upgrades.
Independently retrieved all nine artifacts; validated archive digests,
candidate lock syntax, exact inventory, clean CycloneDX SBOM, tested
revision and interpreter metadata, and consistency of shared hashes across
scopes. This is lock evidence review, not a full upstream publisher audit.
The temporary candidate-generation workflow is removed after review; future
updates need a reviewed isolated regeneration. All five versions will use
committed hash locks for verification, clean wheels/PDF and dependency audits.

## Native security blocker — do not promote

All nine candidate jobs reported OpenSSL 3.5.5 (2026-01-27), SQLite 3.46.1;
Expat 2.9.0 for 3.13 and 2.11.0 for 3.14/3.15. Upstream OpenSSL 3.5.6 and
subsequent releases fix security issues; December 22 advisories list fixes
in 3.5.11. Expat 2.10 and 2.11 are security releases. Version strings alone
do not prove that a distributor has or has not backported a fix.

Require an upstream OpenSSL 3.5.11+ on the reviewed 3.5 branch and Expat
2.11.0+ for release candidate signing. At review time, 3.5.11 is a listed
fix target, not a confirmed available release; no unverified alternative
binary or patch is installed. An independently verified vendor backport
would require a reviewed policy amendment and evidence; no implicit
exception. The new read-only native baseline job checks the actual primary
build's runtime record and fails closed on the observed 3.5.5; signing
depends on it. Preserve compatibility testing under ephemeral CI only.
Do not merge this candidate or publish anything while release readiness
fails. SQLite 3.46.1 also predates later upstream fixes; verify distribution
backports and applicability before promotion. The native floor is not a
complete OS/native CVE audit or provenance proof.

Next remediation: investigate trusted, patched CPython distributions or a
reviewed reproducible build from verified CPython and native-library source.
Validate actual linkage, provenance, bootstrap, and relevant advisories
before promotion. Do not substitute an unreviewed runtime source merely to
obtain a green check. Native libraries, pip bootstrap, isolated audit tools,
OS images, Windows/macOS and end-user installs remain separate coverage gaps.

## Scanner grammar and remaining limitations

Regression cases use synthetic strings for type aliases on 3.12+ and
template string interpolations on 3.14+, with explicit skips on older
interpreters. Scanner `ast.parse` follows the running Python grammar;
unsupported syntax suppresses AST rules. Compatibility tests do not prove
full Python 3.15 language coverage or scanner accuracy. Explicit incomplete
analysis reporting and further parser isolation/resource tests remain
follow-ups, as do vulnerability research from new syntax.

Sources reviewed:
- https://devguide.python.org/versions/
- https://www.python.org/downloads/release/python-31118/
- https://www.python.org/downloads/release/python-31216/
- https://www.python.org/downloads/release/python-31318/
- https://www.python.org/downloads/release/python-31411/
- https://www.python.org/downloads/release/python-3153/
- https://www.openssl-library.org/news/openssl-3.5-notes/
- https://openssl-library.org/news/timeline/index.html
- https://libexpat.github.io/
- https://www.sqlite.org/chronology.html

## Phase 1.3B — Trusted runtime and native identity

Reviewed 2026-12-26. OpenSSL's December 22 advisory states that fixes are
available in public Git, but the releases containing them are scheduled for
2027-01-26. The previously reviewed 3.5.11 floor remains in effect. The
December Astral python-build-standalone CPython 3.14.11 distribution improves
the reported versions (OpenSSL 3.5.10, Expat 2.11.0, SQLite 3.55.0), but it
does not satisfy the December OpenSSL advisory floor. Do not install it as
a release-runtime replacement. No vendor backport or custom source build
has yet been verified against all applicable advisories and publisher
evidence. Do not infer vulnerability exploitability from a version string.

The primary wheel build now captures an additional schema-versioned native
record using the interpreter in the build environment immediately after
wheel construction. It binds the wheel digest to the actual CI checkout
revision, run and attempt; identifies the interpreter and native extension
files by SHA-256; records runtime-reported OpenSSL, SQLite (including
sqlite_source_id), and Expat versions; and hashes recognized loaded shared
library backing files from Linux process mappings, checking device/inode
identity and refusing ambiguous or deleted mappings. No absolute host file
paths are saved in the record. An empty mapping is an observation, not
proof of static linkage; nonstandard library names and other transitive
native/OS dependencies are outside this inventory.

The downstream read-only gate uses the separately calculated candidate
wheel digest and same-attempt artifact with download digest enforcement.
It refuses a stale or malformed record, an insufficient version floor or
a runtime fingerprint absent from the committed approval policy
`locks/primary-native-fingerprints.json`. The list is intentionally empty:
no candidate has been verified yet. A fingerprint is a canonical SHA-256
of the captured runtime identity, not a publisher signature or an advisory
audit. It cannot substitute for independent review of trusted source and
distribution provenance. CI itself and reviewed code remain trust anchors.

To approve a fingerprint in a future reviewed PR:

1. Select a supported CPython distribution with an immutable release asset
   or official reviewed source, not a mutable download URL; verify publisher
   signature/attestation, asset digest and trust root before execution.
2. Resolve the December OpenSSL issues with a published patched release or
   separately reviewed exact vendor/source backports. For a backport,
   document the specific upstream fixes and applicability and amend the
   version policy explicitly only after independent verification. Review
   Expat, SQLite, other loaded libraries, OS, compiler and bootstrap
   components against relevant advisories; do not waive unknown CVEs.
3. Verify the actual runtime linkage and match the observed binaries to
   that provenance (including static-link evidence where mappings are
   absent). Capture the runtime fingerprint with no private input.
4. Run all five compatibility jobs and fifteen locked dependency audits,
   including independent PDF and clean wheel smokes. Review evidence and
   commit the approved fingerprint with immutable source references,
   asset digests, advisory dispositions and verification run IDs.
5. Re-run the full workflow after policy changes; require the exact
   candidate native, digest and existing security gates to pass. Obtain
   explicit merge approval; protected-main signing and release approval
   remain separate.

No change to repository rulesets or release authorization. PR #17 remains
unmerged. Plan the next upstream re-evaluation on or after 2027-01-26,
or earlier if a fully verified patched distribution becomes available.

Additional public references:
- https://openssl-library.org/news/timeline/index.html
- https://github.com/astral-sh/python-build-standalone/releases
- https://www.sqlite.org/releaselog/3_55_0.html
