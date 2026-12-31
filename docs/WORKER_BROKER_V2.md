# Synthetic broker v2

This opt-in experiment builds on the existing Linux transport. The broker
revision is independent of the package version, release tags and v1 wire
format. It leaves the existing single-worker pilot and scanner unchanged.

On a dedicated Linux test host with delegated cgroup v2 controllers and
a systemd user manager, run `python -E -S -m scripts.worker_broker_v2`
from a trusted checkout as an unprivileged user. No workload arguments are
accepted. The transient unit contains a single fixed batch. The broker
holds the existing pilot reservation while running two synthetic jobs.
Each worker exchanges only generated ping and pong messages.

| Provisional control | Shared budget |
| --- | --- |
| Tasks | 5 including the coordinator, two threads and two children |
| Memory | 320 MiB including 64 MiB allowance for the broker |
| Swap | 0 |
| CPU | 50% of one logical CPU |
| Service runtime | 15 seconds |

The broker inspects membership, limits, task count and memory events before
dispatch and after worker cleanup. It reports success only for both expected
replies. The service manager owns group termination. A missing service or
failed check stops the run. There is no unrestricted retry.

The tests cover simulated accounting, real synthetic Linux transport, failed
admission, residual tasks and invalid output. A separate Linux CI step runs the fixed
verification mode under an unprivileged UID in a transient system service.
It checks two child PIDs, two dispatch threads and one coordinator, rejection
of a sixth task with a pids.events increment, CPU throttling, positive memory
growth, both replies and cleanup. A second pair must then succeed before
service teardown. The memory ceiling and swap settings are read back only.
This does not exercise the user manager launcher or induce an OOM kill. The budget covers one service, excludes
other accounts' services and is not a machine-wide quota. No trusted host service, real scan activation or release is included.

## Linux peer file check

The v2 verification service creates two anonymous memory files. Each child
inherits its own file plus standard streams and installs the existing resource
limits and syscall filter before signaling readiness. The broker checks each
live descriptor table and compares the owner file identity to its original.
Both children stay alive while each reads and appends to its own marker and
attempts read-only and write-only opens of its peer's live procfs descriptor
path. Only EPERM counts as denial. Wrong bytes, unexpected handles, incomplete
handshakes or failed exits stop verification. The broker checks idle membership
again before pressure testing. No marker contents are logged.

This verifies descriptor separation and filtered file opens for synthetic
workers under one UID. It does not prove general cross-account isolation,
peer memory isolation or confinement of a real scanner.

## Windows x64 budget fixture

Run `python -E -S -m scripts.windows_broker_v2` on the Windows pilot host
with the existing MSVC toolchain. The fixed test uses a separate unnamed
Job Object with two active processes, 48 MiB per process, 56 MiB shared,
two seconds of user CPU time per process and termination on last handle close.
These small test budgets exercise rejection without exhausting host memory.
The broker and compiler are outside the job.

One worker holds 32 MiB while a second is assigned suspended. The third
creation must fail with a quota error at CreateProcessW.
The second worker's 32 MiB commit must fail and leave its region reserved.
After the holder exits, a fresh worker in the same job must commit and touch
32 MiB successfully. The broker reads limits before and after the exercise.

The standalone pressure fixture uses the runner account. A separate Windows
test calls `verify_containers()` with the same two-process policy. It creates
two distinct package identities without persistent profiles. Both processes
join the shared job at creation while suspended.
Each must pass the existing token, package SID, capability and job checks.
Neither resumes before the broker sees distinct SIDs and rechecks limits.
Each then performs the fixed memory, file and loopback denial checks against
its own marker and listener. Cleanup must finish before releasing admission.
The peak counter includes attempted commits and is diagnostic only.

The v2 pair also shares a temporary root containing two distinct
one-byte test files in separate directories. Each package receives read and
traverse permissions on its own directory. The runner user and the owning package SID receive
file-specific data access. The peer package receives no grant. Only those two disposable files receive low
integrity labels for the owner write control. Both grants and labels precede
the admission barrier.
Each child must read and update its own byte and receive ERROR_ACCESS_DENIED
on independent read and write opens of the other file. Missing files and
sharing violations fail. The broker checks both final values and lengths
before deleting the temporary directory. No peer contents are read or logged.

This tests these two files under the runner account. It does not establish
general filesystem isolation, cross-account containment,
aggregate CPU throttling or safe execution of real scan inputs.
