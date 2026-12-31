"""Fixed generated cases only, inside the CI system service."""

import errno
import json
import os
import socket
import sys
from pathlib import Path

from scripts.worker_admission import host_slot
from vulnscribe.security.worker_preflight import _identity
from vulnscribe.security.worker_probe import PilotError


def _check_boundary():
    uid, gid = os.getuid(), os.getgid()
    if not (61184 <= uid <= 65519 and uid == gid):
        raise PilotError("Expected a transient identity")
    _identity(Path("/proc/self/status").read_text(), uid, gid, {0}, {0})
    if not os.statvfs(".").f_flag & os.ST_RDONLY:
        raise PilotError("Fixture tree writable")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM):
            raise PilotError("Internet socket available")
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EAFNOSUPPORT):
            raise PilotError("Socket denial unconfirmed") from None
    try:
        Path("/opt/vulnscribe/hidden/probe").stat()
    except PermissionError:
        pass
    else:
        raise PilotError("Private marker visible")


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in tuple(map(str, range(8))):
        raise PilotError("Unknown case")
    with host_slot():
        _check_boundary()
        from scripts.worker_workloads import _sample

        index = int(sys.argv[1])
        result = _sample(("python", "http")[index // 4], bool(index & 2), 1 + index % 2)
        _check_boundary()
        print(json.dumps(result))


if __name__ == "__main__":
    main()
