"""Bidirectional Linux file isolation check using two ephemeral memory files."""

import errno
import os
import runpy
import select
import subprocess
import sys
from contextlib import ExitStack
from pathlib import Path


def _child():
    # Isolated interpreter, fixed trusted module and no caller-selected path.
    module = Path(__file__).resolve().parents[1] / "vulnscribe/security/worker_probe.py"
    controls = runpy.run_path(str(module))
    controls["_bind_parent"](int(sys.argv[3]))
    own = int(sys.argv[1])
    index = int(sys.argv[2])
    if own < 3 or index not in (0, 1):
        return 10
    controls["_apply_limits"]()
    controls["_restrict_child"]()
    if os.write(1, b"R") != 1:
        return 11
    row = os.read(0, 64).split()
    if len(row) != 2 or not all(field.isdigit() for field in row):
        return 12
    peer = b"/proc/" + row[0] + b"/fd/" + row[1]
    if os.read(own, 2) != (b"A", b"B")[index]:
        return 13
    if os.write(own, (b"a", b"b")[index]) != 1:
        return 14
    for mode in (os.O_RDONLY, os.O_WRONLY):
        try:
            handle = os.open(peer, mode)
        except OSError as exc:
            if exc.errno != errno.EPERM:
                return 15
        else:
            os.close(handle)
            return 16
    if os.write(1, b"D") != 1 or os.read(0, 1) != b"X":
        return 17
    return 0


def _receive(child, expected):
    if not select.select([child.stdout], [], [], 3)[0] or child.stdout.read(1) != expected:
        raise RuntimeError("Peer verification handshake failed")


def _stop(child):
    if child.poll() is None:
        child.kill()
    child.wait(timeout=2)


def _check_descriptors(pid, own):
    directory = Path("/proc") / str(pid) / "fd"
    if {int(entry.name) for entry in directory.iterdir()} != {0, 1, 2, own}:
        raise RuntimeError("Unexpected inherited descriptor")
    if not os.path.samestat(os.fstat(own), (directory / str(own)).stat()):
        raise RuntimeError("Incorrect owner descriptor")


def verify_peers():
    if sys.platform != "linux":
        raise RuntimeError("Linux required")
    with ExitStack() as stack:
        files = []
        children = []
        for marker in (b"A", b"B"):
            fd = os.memfd_create("synthetic-peer", os.MFD_CLOEXEC)
            stack.callback(os.close, fd)
            if fd < 3 or os.pwrite(fd, marker, 0) != 1:
                raise RuntimeError("Invalid peer fixture")
            files.append(fd)
        for index, fd in enumerate(files):
            child = stack.enter_context(subprocess.Popen(
                [sys.executable, "-I", "-S", str(Path(__file__).resolve()),
                 str(fd), str(index), str(os.getpid())],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                pass_fds=(fd,), close_fds=True, bufsize=0, env={}, cwd="/", start_new_session=True,
            ))
            stack.callback(_stop, child)
            children.append(child)
        for child, fd in zip(children, files, strict=True):
            _receive(child, b"R")
            _check_descriptors(child.pid, fd)
        for index, child in enumerate(children):
            other = 1 - index
            child.stdin.write(f"{children[other].pid} {files[other]}".encode("ascii"))
        for child in children:
            _receive(child, b"D")
        # Neither peer may exit until both have attempted both access modes.
        for child in children:
            child.stdin.write(b"X")
        for child in children:
            if child.wait(timeout=3) != 0 or child.stdout.read(1):
                raise RuntimeError("Invalid peer completion")
        if [os.pread(fd, 3, 0) for fd in files] != [b"Aa", b"Bb"]:
            raise RuntimeError("Owner updates unconfirmed")
    print("Linux v2 verified distinct owner handles, both updates and four peer denials")


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.platform != "linux":
        raise SystemExit("Run through the Linux broker v2 verification service")
    raise SystemExit(_child())

