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
other accounts' services and is not a machine-wide quota. No Windows broker,
trusted host service, real scan activation or release is included.
