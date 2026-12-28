"""Read-only Linux checks for a broker-owned, paused worker before dispatch."""

import os
import sys
from pathlib import Path

from vulnscribe.security.worker_probe import PilotError

_CAPS = ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")


def _identity(status, uid, gid, broker_uids, broker_groups):
    if (
        type(uid) is not int or type(gid) is not int
        or not 0 < uid < 2**32 - 1 or not 0 < gid < 2**32 - 1
        or uid in {*broker_uids, 65534} or gid in {*broker_groups, 65534}
    ):
        raise PilotError("Dedicated worker account required")
    fields = {}
    for line in status.splitlines():
        key, sep, value = line.partition(":")
        if key in ("Uid", "Gid", "Groups", "NoNewPrivs", *_CAPS):
            if not sep or key in fields:
                raise PilotError("Ambiguous worker status")
            fields[key] = value.split()
    if (
        fields.get("Uid") != [str(uid)] * 4
        or fields.get("Gid") != [str(gid)] * 4
        or fields.get("Groups") != []
        or fields.get("NoNewPrivs") != ["1"]
        or any(fields.get(cap) != ["0000000000000000"] for cap in _CAPS)
    ):
        raise PilotError("Worker credentials unverified")


def _mounts(info):
    roots = 0
    for line in info.splitlines():
        left, sep, right = line.partition(" - ")
        parts = left.split()
        if not sep or len(parts) < 6 or len(right.split()) < 3:
            raise PilotError("Invalid mount record")
        roots += parts[4] == "/"
        flags = set(parts[5].split(","))
        if (
            not {"ro", "nosuid", "nodev"} <= flags
            or "rw" in flags
            or set(parts[6:]) - {"unbindable"}
        ):
            raise PilotError("Worker mounts insufficiently restricted")
    if roots != 1:
        raise PilotError("Worker root unverified")


def check_worker_snapshot(child, *, uid, gid):
    """Check a live direct child. A passing snapshot never authorizes dispatch."""
    if sys.platform != "linux" or child.poll() is not None:
        raise PilotError("Live Linux worker required")
    worker = Path("/proc") / str(child.pid)
    try:
        _identity(
            (worker / "status").read_text(), uid, gid, os.getresuid(),
            {*os.getresgid(), *os.getgroups()},
        )
        for name in ("mnt", "net"):
            if (worker / "ns" / name).samefile(Path("/proc/self/ns") / name):
                raise PilotError("Shared worker namespace")
        _mounts((worker / "mountinfo").read_text())
    except (OSError, UnicodeError):
        raise PilotError("Worker inspection unavailable") from None
    if child.poll() is not None:
        raise PilotError("Worker exited during inspection")


def _limit(raw, maximum):
    if not raw.isascii() or not raw.isdecimal() or len(raw) > 20 or not 0 < int(raw) <= maximum:
        raise PilotError("Invalid or excessive cgroup limit")
    return int(raw)


def check_cgroup(child, directory):
    """Inspect a trusted broker-selected cgroup v2 leaf for one stopped worker."""
    if sys.platform != "linux" or child.poll() is not None:
        raise PilotError("Live Linux worker required")
    root = Path("/sys/fs/cgroup")
    try:
        leaf = directory.resolve(strict=True)
        if leaf == root or not leaf.is_relative_to(root) or leaf != directory:
            raise PilotError("Invalid worker cgroup")

        def read(name):
            return (leaf / name).read_text(encoding="ascii").strip()

        if read("cgroup.type") != "domain" or read("cgroup.procs") != str(child.pid):
            raise PilotError("Unexpected cgroup membership")
        _limit(read("pids.max"), 1)
        _limit(read("memory.max"), 128 << 20)
        if read("memory.swap.max") != "0":
            raise PilotError("Worker swap must be disabled")
        fields = read("cpu.max").split()
        if len(fields) != 2:
            raise PilotError("Invalid CPU budget")
        period = _limit(fields[1], 100_000)
        _limit(fields[0], period)
        if read("cgroup.procs") != str(child.pid) or child.poll() is not None:
            raise PilotError("Worker membership changed")
    except (OSError, UnicodeError, RuntimeError) as exc:
        if isinstance(exc, PilotError):
            raise
        raise PilotError("Cgroup inspection unavailable") from None
