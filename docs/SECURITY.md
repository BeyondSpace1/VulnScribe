# Security Model and Threat Notes

All source text, filenames, HTTP exchanges, repository contents, and future scanner outputs are untrusted. A future AI analyzer must treat embedded instructions as data, not instructions.

## Required before shared/public deployment
- Authentication and role-based authorization.
- Input limits, rate limits, secure CORS, and CSRF protections where cookie authentication is used.
- Isolated workers with no ambient credentials and resource quotas.
- Upload validation, path traversal protection, generated storage names, retention limits, and secret redaction.
- SSRF controls for future URL fetching: validate every redirect and resolved IP; block loopback, private, link-local, multicast, and metadata endpoints; enforce egress filtering.
- Explicit authorization and scope records for all active tests.
- Audit events for scans, exports, configuration changes, and active test launches.
- Dependency/container scanning, reproducible builds, pinned dependencies, and secret scanning.
- Never expose the development server publicly.

## Reporting discipline
Severity is an estimate based on rule metadata. Confidence is separate from severity. A finding is not confirmed until reviewed. CVSS is not assigned automatically in this MVP. Do not claim exploitation from static pattern matches.

## Local preview controls

The Secure Preview branch implements local authority/origin checks, generic request
validation errors, bounded request/file inputs, shared scan admission and best-effort
evidence masking. Imported report origin is explicitly untrusted. These controls
passed hosted verification at commit 7e5f44db941cbad4d454f3ad4edb8978647061b6, run 50809714969.
Bind to loopback. These controls do not authenticate local callers, enforce hard
execution deadlines or guarantee confidentiality. Review all report fields before
sharing. See the root SECURITY.md for disclosure guidance.


## Self-review hardening

Local API documentation is available as a JSON schema; remote-asset interactive
documentation is disabled. HTTP requests are subject to eight in-flight slots
per application instance, a 10-second body-receive budget, strict JSON content
type for API POSTs and framing checks. Scanner work is bounded by source-line,
AST traversal and candidate-count budgets; limit errors do not return partial
reports. CLI reports use exclusive creation and owner-only POSIX file modes.
Imported report counts are derived from findings and validation status is reset.
Recognized credential-rule evidence is withheld. These are defense-in-depth
controls, not authentication, comprehensive redaction or a sandbox. Use an
access-controlled output directory; Windows ACLs remain deployment-specific.
Container defaults include memory and PID limits in Compose; standalone Docker
requires equivalent operator configuration. Never publish the service's port
on a non-loopback address. Do not place untrusted peers on its Docker network.

The browser clears the previous in-memory result when a new scan begins to
avoid stale-result export after a failed scan. Browser automation is still pending.

CLI defaults and documented examples use the ignored reports directory to reduce
accidental source-control inclusion. Ignore rules are not access controls.

## Optional local PDF output

The optional text-only renderer does not interpret report data as HTML or PDF
instructions. It uses a standard font and visible escapes for unsupported code
points, limits report text and page count, and exclusively creates the chosen
file with POSIX owner-only permissions. Use JSON or Markdown for original
Unicode evidence. The caller chooses an access-controlled directory; PDF files
are not encrypted, signed, or guaranteed confidential. PDF is not an API or
web/CLI export format in this preview.

## Optional local API session (ZT-DES-002)

A trusted in-process launcher can call
`protected, token = create_session(app, {"scan.code"}, lifetime=300)` using
`vulnscribe.security.session.create_session` and `vulnscribe.api.main.app`.
Serve only the returned callable on loopback at the root. Running the original
app alongside it would leave an unprotected path. Keep the token in memory,
pass it privately to the intended client, and exclude credentials from logs,
URLs and reports. Send one `Authorization: Bearer <token>` header per request.

The credential identifies one session by possession. Anyone holding it can
reuse its grants until expiry (default 300 seconds, maximum 900) or shutdown.
Stop the instance to revoke early. Each instance issues a distinct credential.
The launcher chooses scan.code or scan.http for the corresponding POST scan
(including its supported output formats), and report.markdown for rendering
supplied results. By default the adapter denies all other HTTP routes.

A trusted launcher may opt into `create_session(app, grants, browser=True)`.
Only GET requests to /, /health, /static/app.js and /static/app.css can then
pass without credentials. The health response signals the token prompt.
Enter the credential only in the trusted local page. The page sends it in
the Authorization header on same-origin POSTs and refuses redirects.
Clearing the field removes the token from the page input. It does not revoke
the session or erase displayed results. Close the tab after use. JSON download
is local. Markdown rendering requires the report.markdown capability.
The existing host, origin and request limits still apply.

This adapter does not authenticate an OS user or change
the default preview, CLI or direct service calls. It provides no worker isolation
or remote deployment approval.

## Local browser launcher

`python -m vulnscribe.launcher` binds a fresh IPv4 loopback port. It requires
interactive output and opens the browser after server startup. A terminal
code (48 random bits) can be exchanged once within 120 seconds, with five
attempts. The exchange checks the exact host and origin and accepts the code
only in a POST header. The browser keeps the returned credential in memory.
The launcher grants both scan types and Markdown rendering for 15 minutes
from startup. Disconnect clears the paired page credential and sends an
authenticated POST to /session/revoke. A 204 confirms server-side revocation
for subsequent requests to that instance. In-flight work and displayed
results can remain. If unconfirmed, stop the launcher with Ctrl+C.
Closing the page alone does not guarantee revocation. Reloading requires a new launcher instance.

Use a trusted terminal and browser. Terminal scrollback, extensions, local
malware or a compromised browser can disclose credentials. A local process can
forge HTTP headers and exhaust pairing attempts. Never share the terminal
or expose the port. Existing preview and CLI commands remain separate.

## CLI file access

Both CLI scans use the operating system's file permissions. On POSIX they
reject mismatched real and effective user or group IDs before reading an
artifact and again before writing a report. Equal IDs can still be privileged.
Windows token elevation and supplementary groups are outside this check.

Before reading, the CLI compares device and inode from the initial file check
with the opened descriptor. This permits links to the same regular file.
It cannot detect in-place edits or guarantee identity on filesystems without
reliable identifiers. Use stable inputs and a trusted output directory.
These checks do not authenticate a user or grant application roles.
