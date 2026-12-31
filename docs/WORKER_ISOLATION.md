# Worker isolation pilot for scoped review

**Phase 1.5 pilot in progress.** No scan worker is enabled. This review covers the
local code and saved HTTP response paths only. Keep D-015 and all release
holds in force. No new scanner, active request or execution of input is in scope.

## Implemented synthetic transport

The Linux-only probe in `vulnscribe/security/worker_probe.py` launches a fixed
Python child with isolated imports, empty inherited environment and closed
unrelated descriptors. It exchanges only a generated job identifier and
ping/pong messages. Run `python -c "from vulnscribe.security.worker_probe import probe; probe()"`
in a trusted checkout. Success returns silently. No user data is accepted.

Experimental probe limits are 256 payload bytes, five seconds wall time,
two CPU seconds, 128 MiB address space, 16 descriptors and no core dumps.
The child sets its limits after interpreter startup. These values apply
only to this smoke test. On failure with a live child, the parent signals
its private process group and reaps the child. This does not prove cleanup
of detached descendants or provide cgroup accounting.

The fixed child requires the host's libseccomp.so.2. After interpreter
startup and before reading the ping, it installs a default-deny syscall
filter. Missing library, unresolved rules or failed installation stop the
probe. Linux tests check denial of opening /dev/null, socket creation and
fork in a disposable process. The filter permits reads and writes on existing
descriptors. Startup still uses the caller's identity and host runtime.
Neither the library nor its provenance is verified by Python wheel locks.
Independent native review, a distinct identity, mount restrictions and
delegated resource limits remain required. Never use this smoke test to
process user data.

The separate require_confinement check always rejects real dispatch, even
if controller names exist. There is no scan adapter or fallback from this
pilot. Existing preview scans still execute in process. Measure and verify
all platform gates below before connecting a broker.

## Measuring the synthetic probe

Run `python -m scripts.worker_benchmark` from a trusted Linux checkout.
The child keeps stricter inherited resource limits and verifies both limits
before installing its filter. Any mismatch aborts setup.

Each sample runs one fixed ping in a fresh measuring interpreter. Wall time
includes worker startup and cleanup. CPU time sums child user and system
time. Peak resident memory is per child in KiB. The five single samples run
first, then three pairs. Positive overlap measures intersecting probe calls.
It does not establish simultaneous CPU execution. Do not sum individual
peaks to estimate concurrent peak usage or infer speedup from this short run.

This is a transport baseline. Real workload sizes, host-wide accounting,
descriptor peaks and enforcement under load still require a dedicated host.

## Read-only worker preflight

The standalone check_worker_snapshot helper in worker_preflight.py expects
a trusted broker to supply its paused direct child and independently selected
worker account IDs. It checks the Linux procfs view of all four user and
group IDs, supplementary groups, capability sets, no-new-privileges flag,
distinct network and mount namespaces and restrictive read-only mount flags.
Missing access to the child's procfs entries fails the check. Do not elevate
the broker to work around inspection failures.

The helper neither provisions an account nor creates mounts. It is not wired
to the synthetic transport. A snapshot cannot establish safe mount contents,
prevent subsequent changes, prove network denial or replace cgroup controls.
A dedicated test host must still demonstrate successful inspection with
trusted procfs, a reviewed mount allowlist, controlled child startup and
lifetime enforcement. Real dispatch remains disabled.

## Windows Job Object configuration probe

On a trusted 64-bit Windows checkout, run
`python -m vulnscribe.security.windows_job`. The probe creates an empty
unnamed Job Object, sets limits, verifies the returned structure and closes
the handle. Success exits silently. The experimental settings request one
active process, two seconds of user CPU time per process, 128 MiB of job
commit and termination on last handle close. These values are provisional.

The [Microsoft structure reference](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_extended_limit_information)
defines the layout. On other platforms the tests exercise simulated API
responses and the platform guard only. Native execution must be recorded
separately. No process is assigned. This does not establish enforcement.

Before any real dispatch, verify restricted token and filesystem permissions,
network denial, assignment before execution, inheritance constraints and
cleanup on cancellation. Exercise limit boundaries with disposable synthetic
jobs on a dedicated Windows runner. Record OS build, architecture, Python
version, revision, observed limits and cleanup evidence.

## Windows primary token preflight

The standalone windows_token.check_worker_token helper takes a borrowed
64-bit Windows process handle from the trusted broker. The caller must keep
the handle open, verify its association with the suspended worker and prevent
handle reuse. An integer range check alone cannot establish provenance.

The helper requests TOKEN_QUERY only and closes the acquired token. The
provisional policy requires restricting SIDs and AppContainer membership,
with elevation and UI access disabled. Unavailable or inconsistent responses
stop the check. See the [token information classes](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ne-winnt-token_information_class).

Tests simulate API results. No native restricted token has been created
or validated. This snapshot cannot establish the expected package SID,
individual capabilities, privilege set, thread impersonation state, ACLs
or network denial. Verify those independently with a dedicated Windows
fixture before integration. The helper cannot enable dispatch.

## Windows CI scope

The Windows worker pilot runs synthetic unittest cases on a standard
windows-2022 x64 runner under Python 3.12. It checks the empty native Job
Object and the rejection of the runner's ordinary process identity.
Two additional native cases use CPython's Windows process API to launch a
fixed synthetic child suspended with handle inheritance disabled. Job limits
and membership must be verified before resuming. One case checks a known
exit code. The other keeps the child suspended and checks termination after
closing the job. Both use the runner identity. No restricted token is issued,
no input is accepted and no real scanner is connected.
Other token responses are simulated. A passing job cannot qualify a
restricted worker, demonstrate process confinement or clear the release hold.
No scan input, uploaded artifact or repository secret is required.

## Suspended restricted-token fixture

A separate Windows test creates a restricted primary token with maximum
privileges disabled, Administrators marked deny-only and Builtin Users as
a restricting SID. The fixed System32 image remains suspended. The test checks
job membership, restricting SID presence and enabled privileges on the
child token, allowing only the traversal privilege. It requires termination
on job closure. No ordinary-token retry is permitted.

This is a filtered version of the runner identity. It does not establish
AppContainer membership, a separate account, filesystem or network denial,
or successful execution under the restricted token.

## AppContainer identity and access fixtures

The helper creates a random profile, then starts a cleanup process for
that name only. It waits for readiness before returning the SID and watcher
PID over the private channel. Controller loss closes the first channel.
Helper loss closes the second. The watcher retries deletion for up to 50
attempts and reports failure if deletion remains unconfirmed. The native
disconnect tests use idle profiles after handoff. Loss before handoff,
simultaneous loss of the watcher, or a host crash can leave profile data.
There is no automatic deletion of unknown profiles on restart.
The fixture checks the child identity before resume. It requests no capabilities and checks the suspended child's actual
AppContainer flag, package SID, capability count, elevation and UI access.
The identity case stays suspended. Two additional cases compile a fixed local
MSVC test program. Only after job and token checks may that program run.
Both cases reserve 136 MiB and commit and touch 8 MiB. The file-only
control requires a job peak of 8 to 128 MiB. The network case also attempts
a 128 MiB commit while retaining the original pages. It requires rejection,
checks with VirtualQuery that the entire extra region remains MEM_RESERVE,
and verifies the original pages before releasing the region. Both cases
require unchanged job limits at exit. On Windows CI the peak counter rose
to about 136.5 MiB despite a failed commit. In this stress case the peak
is diagnostic, bounded by the job limit plus one attempted allocation.
It cannot establish sustained memory use or independently identify the
reason for rejection. The configured job limit remains 128 MiB.
The child must receive access denied on read and write opens of a synthetic marker.
The network case requires WSAEACCES or an explicit Windows Filtering
Platform classifyDrop event with a nonzero filter ID matching the child
source and listener destination ports. The event query restricts both
addresses to IPv4 loopback and the protocol to TCP. A broker-side native helper reads at most 4096 events
from the interval beginning immediately before child resume. It checks its
matcher on synthetic records first. No host event XML is written. Status 14
means no matching drop in the bounded query. Other nonzero statuses indicate
helper or API errors. A timeout alone,
initialization failure or refused connection fails the test. A listener-side
drop proves enforcement for that flow, not which policy caused it. This does not cover external networks,
IPv6 or general filesystem policy. No scanner or user input runs here.

## Additional checks before integration

The Windows token check requires an empty TokenCapabilities list. An
unreadable list or unexpected length fails the check. This restrictive
pilot policy does not verify package identity, resource ACLs, loopback
exceptions or actual network isolation. Test those with a restricted
native fixture before connecting the scanner.

The standalone Linux check_cgroup reads a trusted, broker-created cgroup
v2 directory under /sys/fs/cgroup. Supply a paused child and its dedicated
leaf. The provisional synthetic profile permits one task, up to 128 MiB
memory, no swap and at most one CPU worth of quota per period of at most
100 ms. This rate limit differs from the child's total CPU time limit.
The check rejects unlimited values and rechecks membership before returning.

Run `python -m scripts.worker_cgroup_probe` on a dedicated Linux test
host with a delegated systemd user manager and cgroup v2. The transient
unit requests a one-task limit, 25% CPU, 128 MiB memory and zero swap.
The synthetic child verifies task rejection and CPU throttling using
kernel counters. The child also measures memory charged during a bounded allocation.

The Ubuntu CI job runs the same child in a temporary system service
as the unprivileged runner, with a private network and read-only system
directories. It checks kernel counters for task denial and CPU throttling.
Swap is checked by readback only. This synthetic job does
not establish a production worker identity or authorize scan dispatch.

The portable test suite simulates cgroup files. The broker must still provision and
own the hierarchy, prevent worker changes, verify the mount and delegation,
and demonstrate kernel enforcement and cleanup on a dedicated host.
Neither snapshot authorizes dispatch.

## Existing behavior and limits

Each ScanService instance admits up to two jobs by default. Both scan methods
use the same semaphore on that instance. Target creation precedes admission.
The registry and result protection run in the caller process. Separate CLI
invocations and server processes do not share that semaphore. A stalled call
can occupy a slot indefinitely. A thread timeout cannot establish confinement.

The synthetic tests in tests/test_scan_admission.py exercise a one-slot
instance, contention in either direction and release after exceptions.
They provide no evidence of memory, CPU, network or filesystem isolation.

## Proposed broker contract (ZT-001, ZT-003, ZT-004, ZT-005)

1. Authorize the operation and reserve capacity before expensive parsing.
   The broker owns the job ID, deadline, profile and limits. Reject unsupported
   profiles and excess work. Keep input size and analysis checks in both layers.
2. Start one disposable worker per admitted job. Verify confinement before
   transferring input. Give it only the required read-only runtime, one bounded
   input channel and one bounded result channel. Exclude inherited secrets,
   unrelated handles, report destinations and credentials.
3. Send a versioned, length-prefixed UTF-8 JSON message. Cap length before
   allocation. Require one matching job ID, a known operation and a strict
   schema. Reject duplicate fields, unknown versions, malformed data, extra
   frames and incomplete output. Never deserialize executable objects.
4. Require clean exit and complete validated output before returning a report.
   The broker owns origin, redaction, counts and export. On timeout, cancellation,
   resource exhaustion or protocol failure, discard output, terminate the
   containment group and reap it. Release capacity only after confirmed cleanup.
   Quarantine a failed slot and stop admission if cleanup cannot be verified.
   Never retry a failed isolated job inside the broker.

## Platform and measurement gates (ZT-014, ZT-018)

Proposed first target is Linux on a dedicated test host. Verify a distinct
unprivileged identity, restricted mounts, network denial, syscall restrictions
and delegated cgroup limits. Reject missing controls before dispatch.
For Windows, separately verify restricted identity, filesystem ACLs, network
denial and Job Object limits. For macOS, require a reviewed sandbox and
independent resource accounting. A successful Linux run cannot qualify either.

Before activation, measure cold start and peak usage for empty, typical and
maximum supported synthetic inputs, alone and concurrently. Record CPU time,
wall time, peak memory, process count, file descriptors and encoded message
sizes. Review explicit limits for each platform and aggregate host capacity.
Do not infer a hard ceiling from an observed peak.

| Synthetic exercise | Required evidence |
| --- | --- |
| Each limit at boundary and one unit over | Valid job completes at limit. Excess is rejected or terminated without partial results. |
| Network, child process, unrelated file and environment sentinel | Each prohibited access fails. No sentinel reaches output or logs. |
| Wrong job, malformed frame and oversized output | Broker rejects before export and retains no raw payload in diagnostics. |
| Timeout, cancellation and crash | No surviving process or open channel. A subsequent valid job succeeds. |
| Cleanup failure or missing platform control | Admission stops without fallback. Recovery requires confirmed cleanup. |
| Two independent clients | No shared job data. Combined use stays within the approved host budget. |

Record the exact revision, platform, limits, measurements and reviewer.
Use only synthetic data. Keep sensitive host evidence in approved restricted
storage. This proposal does not authorize provisioning or release.

## Shared synthetic pilot

The existing Linux transient service child and Windows loopback test call
`scripts.worker_pilot.run_pilot`. The caller must name the current platform.
The dispatcher accepts no artifact, command or callback. It rejects overlapping
calls within one interpreter and propagates native failures without fallback.
On Linux keep using `python -m scripts.worker_cgroup_probe` for service setup.
On Windows use the existing AppContainer test suite with the native compiler.
A returned exercise name records completion only. It grants no scan permission.
Separate processes still require aggregate resource controls before activation.

## Service admission and security review

Both ScanService entry points support `require_isolation=True`. This blocks
registry execution even after a successful synthetic probe. Existing API and
CLI defaults continue in process. No endpoint accepts a worker command.
The Linux transport admits two probes per interpreter and rejects a third
without waiting. Tests verify child exit, pipe closure and renewed admission.
The existing deadline test covers forced process group termination.

### Linux transport measurements

Local Linux 6.18.64, Python 3.12.16, working changes based on 8778948.
The benchmark runs five singles and three pairs per size. Size zero selects
an unpadded ping. Larger requests add JSON whitespace only. Wire counts include
the four-byte header. Every reply used 71 bytes. Times are medians in ms.

| Request bytes | Single wall | Single CPU | Paired wall | Paired CPU | Max child RSS KiB |
| --- | --- | --- | --- | --- | --- |
| 71 | 83.11 | 81.26 | 63.04 | 59.69 | 12544 |
| 132 | 81.97 | 80.15 | 129.27 | 124.54 | 12544 |
| 260 | 119.75 | 118.46 | 125.62 | 122.40 | 12544 |

All nine pairs overlapped by at least 52 ms. These measurements cover
transport only and cannot establish an artifact capacity or host budget.

### Activation decision

Keep real dispatch disabled. The Linux service now checks task rejection and
a maximum 25% CPU quota, then applies process limits and seccomp in that
same worker. File opens and TCP socket creation must succeed before filtering
and return EPERM afterward. The worker reads preopened CPU counters before and after
a bounded spin under the filter. The same process touches 8 MiB of private pages and requires at least
4 MiB growth in memory.current, allowing for accounting variation. A mapping
larger than the 128 MiB address-space limit must fail with ENOMEM. This
verifies RLIMIT_AS and cgroup accounting. The cgroup OOM threshold and swap
limit remain readback checks. No intentional OOM kill is requested.

Separate Linux transport tests interrupt the broker during response polling
and simulate a worker terminated by SIGKILL after writing a complete reply.
They require pipe closure, child reaping and a successful subsequent job.
A fixed transient service name limits this launcher to one active unit per
systemd user manager. CI launches the child directly in a system unit and does not test this naming policy.
Other accounts and the standalone transport are outside
that boundary. Windows denial evidence covers the fixed fixture only.
Neither establishes confinement of a scanner with its dependencies.
Per-process slots cannot enforce machine-wide admission. Before activation,
verify aggregate limits, cancellation, crash and uncertain cleanup handling
in the actual worker boundary, measure descriptor and process peaks and
representative artifact loads on each platform, and obtain independent review.

## Shared pilot admission

The Linux cgroup exercise holds a non-listening abstract Unix socket during
the exercise. The same address is reserved across UIDs in one network
namespace. A second nonblocking file lock serializes callers sharing the installed
admission module inode across private network namespaces. The Windows controller holds a global named mutex handle across
AppContainer creation, execution and cleanup. An existing name or a failed
reservation stops admission. No worker input travels through either object.
Both pilots use one slot, a conservative synthetic limit.

These cooperative reservations cannot enforce a machine-wide resource budget
on their own. The Linux service starts before reservation and a private
network namespace has its own address space. Windows controller death can
release the name before job teardown is confirmed. A name collision can
deny service. Standalone transport tests are separate. The process contention
test uses one account. Before real dispatch require a trusted shared broker,
aggregate kernel limits, cross-account tests and verified cleanup after failure.

### Linux broker batch failures

After initial admission, the synthetic batch rechecks task count, membership
and budgets after executor shutdown and after each peer and pressure exercise, including when a job raises or the
controller unwinds on interruption. A failed check takes precedence over
the job error. Passing this check never converts a failed batch into success.
Abrupt controller death can bypass Python cleanup. Service teardown still
requires separate verification.

### Linux transport controller death

The peer, ping and pressure fixtures supply the controller PID.
Before reading input, the child requests SIGKILL on death of its creating
thread via PR_SET_PDEATHSIG, then checks its parent PID to catch reparenting
during startup. Registration failure or a mismatch aborts the child.

The Linux regression test uses a disposable subreaper. It keeps the input
pipe open, waits for the child to reach its read, and verifies SIGKILL exit
status for the controller and adopted child. This covers a direct child
after registration. It does not bound interpreter startup, verify whole-unit
teardown, cover other fixtures or establish Windows job cleanup.

### Windows last-handle cleanup

The native budget test transfers the sole handle of a separate kill-on-close
job to a suspended fixture acting as controller. The observer retains process
handles, waits for the assigned holder to signal readiness, and terminates
only the controller. It checks both exits before the holder's eight-second
timeout, rejects fixture errors and then runs the aggregate recovery exercise.
The fixed probes request job membership through PROC_THREAD_ATTRIBUTE_JOB_LIST
during suspended creation. They check actual membership before resume and
never retry without the attribute. Only a quota error from CreateProcessW
counts as the expected third-process rejection. The observer does not
demonstrate Windows service restart or cleanup of temporary fixture files
after host failure.

### Linux service and account check

The disposable Ubuntu workflow runs scripts/worker_service_check.sh. A runner
service reserves admission and creates a separate-session sleeper. A second
service as nobody joins that private network namespace and must report
PilotBusy. Repeat in an independent private network using the same installation.
Only the first main process receives SIGKILL from the observer.
Require removal of its two-task cgroup and successful reuse of the unit
name by nobody. Recovery uses a fresh namespace. This check covers cooperative
admission across two UIDs sharing the installed file. Separate installations
or replacement inodes do not establish a machine-wide quota.

### In-process workload baseline

Run python -B -m scripts.worker_workloads from the checkout on Linux with
project dependencies. Each row uses one fresh process and one or two threads.
Measurements include construction and serialization. RSS includes imports.
Python 3.12.16 local sample against scanner revision a1269b6, one trial per
case. Sizes are JSON bytes per job. Three descriptors remained in each case.

| Fixture characters | Jobs | Wall ms | CPU ms | Peak RSS KiB | Request / response |
| --- | ---: | ---: | ---: | ---: | ---: |
| Python 5,000 | 1 | 2.88 | 2.91 | 21696 | 5157 / 429 |
| Python 5,000 | 2 | 4.14 | 4.16 | 21824 | 5157 / 429 |
| Python 500,000 | 1 | 132.52 | 132.62 | 49324 | 510057 / 429 |
| Python 500,000 | 2 | 291.00 | 291.95 | 64612 | 510057 / 429 |
| HTTP 2,000 | 1 | 5.33 | 5.35 | 21312 | 2087 / 3594 |
| HTTP 2,000 | 2 | 1.82 | 1.88 | 21304 | 2087 / 3594 |
| HTTP 200,000 | 1 | 1.36 | 1.39 | 22080 | 200087 / 3594 |
| HTTP 200,000 | 2 | 2.99 | 2.98 | 22708 | 200087 / 3594 |

These are generated assignments and saved response text. Input size alone
does not cover complex parsing, worst-case findings, descriptor peaks or
isolated scanner costs. The transport still accepts only synthetic frames.

### Independent containment review pending

Record reviewer identity, tested commit, native run links, exceptions and
decision in the restricted review record. Review the service lifetime and
reservation gap, aliasing of kernel handles, assignment before resume,
identity and mount boundaries, and failed cleanup before retry. Verify both
service entry points still refuse isolated scan requests. Keep dispatch
disabled until the remaining platform evidence and independent decision exist.

### Provisioned Linux host reservation and generated workloads

The disposable runner provisions a single root-owned, read-only reservation
file under /run and binds it at the same path for two distinct application
copies. Both services require the host lock. An error opening or inspecting
the file stops the exercise. Only contention at the nonblocking flock call
can confirm denial. The holder and contender use different private networks.
After the holder stops the same reservation must admit the generated cases.

Each case uses a fresh transient systemd service. The system privilege
dropper clears supplementary groups and capabilities before Python runs.
The benchmark checks the dynamic identity, empty capability sets, no new
privileges, read-only working tree, inaccessible marker and denial of an
IPv4 socket before and after analysis. The workflow uses five hash-locked
Python dependencies. Measurements cover the same eight generated cases as
the baseline. They exclude service startup and include no source or results.

Limits are 256 MiB, zero swap, six tasks, 50% CPU and 30 seconds per service.
This is cooperative admission within one provisioned run. It requires a
common stable lock inode, does not aggregate independent cgroups and does
not prevent an uncooperative client starting its own service. The checks
do not certify every mount, runtime dependency or platform. No deployment,
real artifact ingestion or change to the isolation refusal path is included.

[Linux run 52898410624](https://github.com/BeyondSpace1/VulnScribe/actions/runs/52898410624)
tested ba577bd. Separate-installation admission was denied while held.
All eight cases completed. Four descriptors remained with the lock held.
Single-trial measurements exclude service startup and are not ceilings.

| Generated input | Jobs | Wall ms | CPU ms | Peak RSS KiB |
| --- | ---: | ---: | ---: | ---: |
| Python 5,000 | 1 | 3.08 | 3.16 | 33412 |
| Python 5,000 | 2 | 56.26 | 5.02 | 33640 |
| Python 500,000 | 1 | 227.05 | 125.47 | 61120 |
| Python 500,000 | 2 | 501.68 | 250.39 | 76308 |
| HTTP 2,000 | 1 | 1.12 | 0.95 | 33260 |
| HTTP 2,000 | 2 | 1.65 | 1.83 | 33292 |
| HTTP 200,000 | 1 | 1.41 | 1.48 | 34080 |
| HTTP 200,000 | 2 | 2.55 | 2.78 | 34448 |
