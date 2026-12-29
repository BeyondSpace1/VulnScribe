"""Synthetic Linux test inside a new transient user service. No external inputs."""

import os
import subprocess
import sys
import time
from pathlib import Path

from scripts.worker_pilot import run_pilot
from vulnscribe.security.worker_preflight import check_cgroup
from vulnscribe.security.worker_probe import PilotError


def _counter(leaf, file, key):
    rows = (leaf / file).read_text(encoding="ascii").splitlines()
    return int(dict(row.split() for row in rows)[key])


class _Self:
    pid = os.getpid()

    @staticmethod
    def poll():
        return None


def _exercise():
    path = Path("/proc/self/cgroup").read_text().strip()
    if not path.startswith("0::/") or "\n" in path:
        raise PilotError("Unified cgroup required")
    leaf = Path("/sys/fs/cgroup") / path[4:]
    check_cgroup(_Self(), leaf)
    denied = _counter(leaf, "pids.events", "max")
    try:
        pid = os.fork()
    except BlockingIOError:
        if _counter(leaf, "pids.events", "max") <= denied:
            raise PilotError("Task ceiling unconfirmed") from None
    else:
        if pid == 0:
            os._exit(0)
        os.waitpid(pid, 0)
        raise PilotError("Task ceiling failed")
    throttled = _counter(leaf, "cpu.stat", "nr_throttled")
    end = time.monotonic() + 0.6
    while time.monotonic() < end:
        pass
    if _counter(leaf, "cpu.stat", "nr_throttled") <= throttled:
        raise PilotError("CPU throttling unconfirmed")
    check_cgroup(_Self(), leaf)
    print("Task rejection and CPU throttling observed. Memory and swap settings verified.")


def main():
    if sys.platform != "linux" or not Path("/sys/fs/cgroup/cgroup.controllers").is_file():
        raise PilotError("Linux cgroup v2 required")
    if sys.argv[1:] == ["--child"]:
        print(run_pilot("linux"))
        return
    if sys.argv[1:] or os.geteuid() == 0:
        raise PilotError("Run without arguments as an unprivileged user")
    subprocess.run([
        "/usr/bin/systemd-run", "--user", "--wait", "--collect", "--pipe",
        "--working-directory=" + str(Path.cwd()), "-p", "TasksMax=1",
        "-p", "MemoryMax=128M", "-p", "MemorySwapMax=0", "-p", "CPUQuota=25%",
        "-p", "RuntimeMaxSec=10", "-p", "NoNewPrivileges=yes",
        sys.executable, "-E", "-S", "-m", "scripts.worker_cgroup_probe", "--child",
    ], check=True, timeout=20)


if __name__ == "__main__":
    main()
