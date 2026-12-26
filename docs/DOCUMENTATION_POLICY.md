# Documentation governance

Public records: sanitized architecture, requirements, decisions, tests, limitations
and release evidence. Internal records: engineering planning. Confidential records:
unresolved security assessments and disclosure correspondence. Restricted records:
credentials, private keys and private artifacts. The last three categories require
appropriate access-controlled storage outside public Git history. No such storage
is established by this policy alone.

For each substantive change record requirement, decision, component, regression
test, exact verified commit/run, limitations and release status. Update records
with implementation, not retrospectively. Use synthetic fixtures. Review diffs
for confidentiality before pushing; do not include private conversation transcripts.
A Git branch is not a confidentiality boundary. Hashes establish integrity only
against trusted references; access controls and review remain necessary.


Phase 1.1: use SECURE_DEVELOPMENT.md for the public workflow and acceptance
gates. Private reporting availability and confidential storage access, retention
and integrity controls must be verified before private information is placed
there. Use synthetic records for all public examples and preserve exact run
references for verification.
