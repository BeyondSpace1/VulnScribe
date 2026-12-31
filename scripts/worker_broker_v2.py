"""Opt-in Linux aggregate pilot. Fixed synthetic pair only, no scan input."""

import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from scripts.worker_admission import pilot_slot
from vulnscribe.security.worker_probe import PilotError, probe

UNIT = "vulnscribe-broker-v2.service"
WORKERS = 2
TASKS = 1 + 2 * WORKERS  # coordinator, dispatch threads and children
MEMORY_MIB = 64 + 128 * WORKERS
ROOT = Path("/sys/fs/cgroup")


def _check_limits(read):
    if read("cgroup.type") != "domain" or read("cgroup.procs") != str(os.getpid()):
        raise PilotError("Unexpected broker membership")
    if read("pids.max") != str(TASKS) or read("pids.current") != "1":
        raise PilotError("Unexpected task budget or residual tasks")
    if read("memory.max") != str(MEMORY_MIB << 20) or read("memory.swap.max") != "0":
        raise PilotError("Unexpected memory budget")
    fields = read("cpu.max").split()
    if len(fields) != 2 or not all(x.isascii() and x.isdecimal() for x in fields):
        raise PilotError("Invalid CPU budget")
    quota, period = map(int, fields)
    if not 0 < period <= 100_000 or quota * 2 != period:
        raise PilotError("Unexpected CPU budget")
    events = dict(row.split() for row in read("memory.events").splitlines())
    if any(events.get(key) != "0" for key in ("max", "oom", "oom_kill")):
        raise PilotError("Memory pressure or missing counters")


def _inspect():
    status = Path("/proc/self/status").read_text(encoding="utf-8").splitlines()
    if not any(line.split() == ["NoNewPrivs:", "1"] for line in status):
        raise PilotError("Missing no-new-privileges control")
    membership = Path("/proc/self/cgroup").read_text(encoding="ascii").strip()
    if not membership.startswith("0::/") or "\n" in membership:
        raise PilotError("Unified cgroup required")
    leaf = ROOT / membership[4:]
    if leaf.name != UNIT or not leaf.is_relative_to(ROOT) or leaf.resolve(strict=True) != leaf:
        raise PilotError("Unexpected broker cgroup")
    _check_limits(lambda name: (leaf / name).read_text(encoding="ascii").strip())
    return leaf


def _batch():
    leaf = _inspect()
    try:
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            jobs = [pool.submit(probe, frame_size=size) for size in (128, 256)]
            replies = [job.result() for job in jobs]
    finally:
        _confirm_idle(leaf)
    if replies != [(132, 71), (260, 71)]:
        raise PilotError("Broker batch unconfirmed")
    return len(replies)


def _confirm_idle(leaf):
    # A joined thread may still be disappearing from kernel task accounting.
    deadline = time.monotonic() + 0.5
    while (leaf / "pids.current").read_text().strip() != "1":
        if time.monotonic() >= deadline:
            raise PilotError("Broker cleanup unconfirmed")
        time.sleep(0.01)
    if _inspect() != leaf:
        raise PilotError("Broker membership changed")


def main():
    if sys.platform != "linux" or os.geteuid() == 0:
        raise PilotError("Unprivileged Linux required")
    if sys.argv[1:] in (["--child"], ["--verify"]):
        with pilot_slot():
            if sys.argv[1:] == ["--verify"]:
                from scripts.worker_peers_v2 import verify_peers
                from scripts.worker_pressure_v2 import verify_pressure

                leaf = _inspect()
                try:
                    verify_peers()
                finally:
                    _confirm_idle(leaf)
                try:
                    verify_pressure(leaf)
                finally:
                    _confirm_idle(leaf)
            completed = _batch()
        print(f"Broker v2 verified {completed} synthetic replies and cleanup")
        return
    if sys.argv[1:]:
        raise PilotError("External inputs prohibited")
    command = [
        "/usr/bin/systemd-run", "--user", "--wait", "--collect", "--pipe",
        "--unit=" + UNIT, "--working-directory=" + str(Path(__file__).resolve().parents[1]),
        "-p", f"TasksMax={TASKS}", "-p", f"MemoryMax={MEMORY_MIB}M",
        "-p", "MemorySwapMax=0", "-p", "CPUQuota=50%", "-p", "CPUQuotaPeriodSec=100ms",
        "-p", "RuntimeMaxSec=15", "-p", "TimeoutStopSec=2", "-p", "KillMode=control-group",
        "-p", "NoNewPrivileges=yes", sys.executable, "-B", "-E", "-S", "-m",
        "scripts.worker_broker_v2", "--child",
    ]
    try:
        subprocess.run(command, stdin=subprocess.DEVNULL, timeout=22, check=True)
    except (OSError, subprocess.SubprocessError):
        raise PilotError("Bounded broker service unavailable or failed") from None


if __name__ == "__main__":
    main()
