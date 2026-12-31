# Restricted evidence and independent recovery

**ZT-DES-003 — proposed design for review.** No restricted store, key custody,
recovery authority or restore drill is established by this document. The current
preview can export files chosen by the user. Those files remain under the user's
control. The CLI file checks do not provide encryption or lifecycle management.

## Access and retention (ZT-001, ZT-006, ZT-014, ZT-017)

Keep managed persistence off by default. Until an approved private destination
and its access policy are verified, refuse managed saves. Keep private material
out of Git, issue comments, CI, logs and build artifacts. Use synthetic fixtures
for engineering work. Confirm the private reporting channel before accepting
confidential submissions.

| Record | Permitted access | Retention and disposal |
| --- | --- | --- |
| Raw input and temporary output | Broker and assigned worker for this job only | Release on completion, cancellation or failure. Exclude from backups. Clean abandoned temporary files before admitting new jobs. |
| Managed report | Verified owner for that job. Named reviewers get read-only access until grant expiry. | Require an approved expiry before saving. Deny reads at expiry, revoke shares and queue deletion. |
| Private incident record | Assigned incident handlers in the approved private channel | Require a case owner, review date and disposal date. Any hold needs recorded authority, scope and expiry. |
| Audit events | Separate append-only writer and authorized audit reviewers | Apply a separately approved schedule. Retain minimal event metadata only. |
| Backup | Backup service writes encrypted copies. Authorized recovery operator restores into quarantine only. | Require bounded rotation and a deletion ledger. Apply deletions and expired grants before restored records become accessible. |

The owner must approve retention limits and backup rotation before provisioning.
Missing limits disable the affected storage operation. Record deletion failures
and retry under access denial. Track residual copies until backup expiry.
User downloads cannot be recalled by deleting a managed record.

Resolve identity from a verified platform or session binding. A bearer session
alone does not establish durable ownership. Check owner, job, operation and
expiry on every read, export, share, restore and deletion. Use opaque record
identifiers and a broker-controlled storage root. Reject path escapes, links
and unsupported permission models. Validate Windows ACLs and POSIX owner and
directory permissions independently. Require approved encryption at rest and
separate key custody before persistence. Workers receive no store credentials.

## Independent recovery (ZT-007, ZT-009, ZT-013)

Separate routine release signing, data decryption and recovery authorization.
Provision a recovery trust anchor through an independently verified channel
before an incident. Keep recovery authority outside routine CI and release
accounts. Record custody, rotation and revocation in the restricted register.
Require a second authorized reviewer for recovery. Recovery approval does not
itself grant access to plaintext.

1. Suspend affected writes, exports and updates. Revoke affected sessions and
   credentials. Preserve minimal incident evidence and the last independently
   verified audit checkpoint.
2. Verify recovery authority out of band against the previously enrolled anchor.
   If it is unavailable or suspect, remain suspended pending independent
   re-enrollment. Never accept a replacement solely from the affected channel.
3. Verify the approved runtime, provider, backup integrity and freshness using
   independent records. Reject revoked or stale metadata. Restore to a clean,
   isolated destination with access disabled.
4. Rotate affected keys and credentials. Reconcile deletion records, ownership,
   permissions and audit continuity. Quarantine unverifiable records. If data
   keys are unavailable, report the loss and keep the affected records closed.
5. Have the independent reviewer verify the checks below before reopening
   affected operations. If interrupted, resume in quarantine. Record the
   decision and unresolved losses in the private incident log.

## Evidence required before activation (ZT-018)

Use two synthetic users and distinct jobs on each supported platform.

| Exercise | Required observation |
| --- | --- |
| Access and export | Owner succeeds. Another user, wrong job, revoked reviewer and expired grant fail. No private payload appears in audit output. |
| Storage failure | Missing key, unsafe directory permissions, link substitution or missing retention policy blocks saving without plaintext fallback. |
| Cleanup | Cancel a job and simulate a restart. Temporary artifacts disappear. A failed deletion remains inaccessible and is retried. |
| Restore | Restore an older backup after deletion and grant expiry. Neither deleted records nor expired access returns. |
| Trust failure | Revoke a provider, alter an audit event and present stale recovery metadata. Each failure prevents reopening. |
| Recovery drill | Interrupt restoration, resume in quarantine, rotate credentials and verify access with both users against an independent checkpoint. |

Record revision, platform, reviewer, date, expected and observed outcomes and
unresolved failures privately. Publish only sanitized status. Provisioning,
independent review and drills remain pending. This design cannot clear the
[release hold](https://github.com/BeyondSpace1/VulnScribe/issues/19).

## Phase 1.6 synthetic decision model

Run python -m unittest discover -s tests -p test_evidence_policy.py from a
trusted checkout. The model in scripts/evidence_policy.py accepts an opaque
job ID and a fixed operation. Its three interfaces separate trusted current
metadata, provider verification and audit acknowledgement. Test doubles
supply all decisions. There is no data path, default provider, persistent
writer, user-facing endpoint or connection to the CLI or preview.

A SAVE tests eligibility for an already prepared revision. A reviewer grant
permits READ only for the exact record while both expiries remain valid.
DELETE represents an owner request to mark a record for disposal even when
a key is lost. REOPEN evaluates quarantine release only. It requires two
distinct approved identities and an independently verified checkpoint.
Neither operation changes state. Simulated audit events contain the operation,
job ID, revision and policy decision. A positive decision without a successful
audit acknowledgement still denies the operation.

Before integration, bind each provider decision to the actual evidence bytes
and trusted revision, verify storage handles and key custody, enforce trusted
time, and commit state changes and audit outcomes atomically. A previously
returned decision cannot authorize a later operation. Keep all managed
operations disabled until recovery drills and independent review are complete.

### Volatile lifecycle drill

The separate scripts/evidence_drill.py exercise handles one literal synthetic
report per instance. No file, CLI, API, scanner or managed destination is
connected. The optional local cryptography provider uses AES-256-GCM with
fresh per-write keys and nonces. Associated data binds owner, job, revision
and expiry. The snapshot holds only nonce and ciphertext. A separate
in-memory custody object must survive recovery. A successful drill checks
the fixture, rotates its key and requires a separate quarantine release.

The journal recomputes an HMAC-SHA-256 chain against the live verifier's
head and count. This detects edited, reordered and truncated entries while
that verifier remains trusted. It cannot detect rollback of the whole
process. Events describe policy decisions, not successful storage outcomes.
Disposal sets a tombstone before dropping key references and removing the
live copy. Expiry disposal requires an explicit call. Python cannot guarantee
memory erasure. No durable audit, scheduling, crash recovery, independent
key service or production encryption is provided.

Run the policy tests above in an environment with cryptography installed
to exercise the three provider cases. Without it, these tests skip and
encryption has no plaintext fallback. Dependency locks remain unchanged.
