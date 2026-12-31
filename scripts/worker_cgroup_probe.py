"""Synthetic Linux test inside a new transient user service. No external inputs."""

import errno
import mmap
import os
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

from scripts.worker_admission import pilot_slot
from scripts.worker_pilot import run_pilot
from vulnscribe.security.worker_preflight import check_cgroup
from vulnscribe.security.worker_probe import PilotError, _apply_limits, _restrict_child

UNIT = "vulnscribe-isolation-pilot.service"


def _counter(leaf, file, key):
    rows = (leaf / file).read_text(encoding="ascii").splitlines()
    return int(dict(row.split() for row in rows)[key])


class _Self:
    pid = os.getpid()

    @staticmethod
    def poll():
        return None


def _access_checks():
    """Require working controls before installing the irreversible child filter."""
    def open_file():
        os.close(os.open("/dev/null", os.O_RDONLY))

    def open_socket():
        socket.socket(socket.AF_INET, socket.SOCK_STREAM).close()

    checks = (open_file, open_socket)
    for check in checks:
        check()
    _apply_limits()
    _restrict_child()
    for check in checks:
        try:
            check()
        except OSError as exc:
            if exc.errno != errno.EPERM:
                raise PilotError("Unexpected denial reason") from None
        else:
            raise PilotError("Access unexpectedly allowed")


@contextmanager
def _memory_checks():
    """Touch a bounded private mapping, then require address-space rejection."""
    with mmap.mmap(-1, 8 << 20, flags=mmap.MAP_PRIVATE) as pages:
        for offset in range(0, len(pages), mmap.PAGESIZE):
            pages[offset] = 1
        try:
            excess = mmap.mmap(-1, (128 << 20) + mmap.PAGESIZE, flags=mmap.MAP_PRIVATE)
        except OSError as exc:
            if exc.errno != errno.ENOMEM:
                raise PilotError("Unexpected mapping failure") from None
        else:
            excess.close()
            raise PilotError("Oversized mapping accepted")
        if pages[0] != 1 or pages[-mmap.PAGESIZE] != 1:
            raise PilotError("Mapping lost after rejection")
        yield


def _exercise():
    with pilot_slot():
        _bounded_exercise()


def _bounded_exercise():
    path = Path("/proc/self/cgroup").read_text().strip()
    if not path.startswith("0::/") or "\n" in path:
        raise PilotError("Unified cgroup required")
    leaf = Path("/sys/fs/cgroup") / path[4:]
    check_cgroup(_Self(), leaf)
    quota, period = map(int, (leaf / "cpu.max").read_text(encoding="ascii").split())
    if quota * 4 > period:
        raise PilotError("CPU quota exceeds pilot budget")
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
    check_cgroup(_Self(), leaf)
    # Two independent read offsets avoid opening or seeking after seccomp.
    with (
        (leaf / "cpu.stat").open("rb", buffering=0) as before,
        (leaf / "cpu.stat").open("rb", buffering=0) as after,
        (leaf / "memory.current").open("rb", buffering=0) as idle,
        (leaf / "memory.current").open("rb", buffering=0) as loaded,
    ):
        _access_checks()
        baseline = int(idle.read(64))
        with _memory_checks():
            delta = int(loaded.read(64)) - baseline
            if delta < 4 << 20:
                raise PilotError("Memory charge unconfirmed")
        initial = dict(row.split() for row in before.read(4096).splitlines())
        end = time.monotonic() + 0.6
        while time.monotonic() < end:
            pass
        counters = dict(row.split() for row in after.read(4096).splitlines())
        if int(counters[b"nr_throttled"]) <= int(initial[b"nr_throttled"]):
            raise PilotError("CPU throttling unconfirmed")
    print(f"Memory charge increase {delta} bytes. Oversized address mapping denied.")
    print("Task rejection and CPU throttling observed. Memory and swap settings verified.")
    print("Same worker verified file and socket denial under resource limits.")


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
        "--unit=" + UNIT, "--working-directory=" + str(Path.cwd()), "-p", "TasksMax=1",
        "-p", "MemoryMax=128M", "-p", "MemorySwapMax=0", "-p", "CPUQuota=25%",
        "-p", "RuntimeMaxSec=10", "-p", "NoNewPrivileges=yes",
        sys.executable, "-E", "-S", "-m", "scripts.worker_cgroup_probe", "--child",
    ], check=True, timeout=20)


if __name__ == "__main__":
    main()
