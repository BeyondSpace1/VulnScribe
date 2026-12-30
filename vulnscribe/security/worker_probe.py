"""Linux transport pilot. Only synthetic ping/pong messages are supported."""

import json
import os
import re
import secrets
import selectors
import signal
import subprocess
import sys
import time
from pathlib import Path
from threading import BoundedSemaphore

MAX_FRAME = 256


class PilotError(RuntimeError):
    """No usable worker response."""


def require_confinement():
    """Deny real work until an independently verified platform adapter exists."""
    if sys.platform != "linux":
        raise PilotError("Linux required")
    try:
        available = Path("/sys/fs/cgroup/cgroup.controllers").read_text().split()
    except OSError:
        raise PilotError("cgroup v2 controllers unavailable") from None
    if not {"cpu", "memory", "pids"}.issubset(available):
        raise PilotError("Required controllers unavailable")
    raise PilotError("Delegation and worker confinement unverified")


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise PilotError("Duplicate key")
    return obj


def _frame(job, kind):
    raw = json.dumps({"v": 1, "job": job, "kind": kind}).encode()
    if len(raw) > MAX_FRAME:
        raise PilotError("Oversized frame")
    return len(raw).to_bytes(4, "big") + raw


def _decode(data, kind, expected=None):
    size = int.from_bytes(data[:4], "big")
    if not 0 < size <= MAX_FRAME or len(data) != size + 4:
        raise PilotError("Invalid length")
    try:
        obj = json.loads(data[4:].decode("utf-8"), object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        raise PilotError("Invalid encoding") from None
    if (
        type(obj) is not dict
        or set(obj) != {"v", "job", "kind"}
        or type(obj["v"]) is not int
        or obj["v"] != 1
        or obj["kind"] != kind
        or not isinstance(obj["job"], str)
        or not re.fullmatch("[a-f0-9]{32}", obj["job"])
        or (expected is not None and obj["job"] != expected)
    ):
        raise PilotError("Invalid message")
    return obj["job"]


def _remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise PilotError("Worker deadline expired")
    return seconds


_slots = BoundedSemaphore(2)


def probe(*, frame_size=0):
    """Bound concurrent transport jobs within this interpreter."""
    if type(frame_size) is not int or frame_size not in (0, 128, MAX_FRAME):
        raise PilotError("Invalid synthetic size")
    if not _slots.acquire(blocking=False):
        raise PilotError("Probe capacity unavailable")
    try:
        return _exchange(frame_size)
    finally:
        _slots.release()


def _child_command():
    return [sys.executable, "-I", "-S", str(Path(__file__).resolve()), str(os.getpid())]


def _bind_parent(expected):
    """Fail closed if the controller died before registration."""
    import ctypes

    pr_set_pdeathsig = 1
    libc = ctypes.CDLL(None)
    if libc.prctl(pr_set_pdeathsig, int(signal.SIGKILL), 0, 0, 0) != 0:
        raise PilotError("Parent death signal unavailable")
    if os.getppid() != expected:
        raise PilotError("Controller changed")


def _exchange(frame_size):
    """Run a fixed child without accepting any artifact, command or user parameters."""
    if sys.platform != "linux":
        raise PilotError("Linux required")
    job = secrets.token_hex(16)
    deadline = time.monotonic() + 5
    with subprocess.Popen(
        _child_command(),
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        close_fds=True, env={}, cwd="/", start_new_session=True,
    ) as child:
        try:
            request = _frame(job, "ping")
            if frame_size:
                request = frame_size.to_bytes(4, "big") + request[4:].ljust(frame_size)
            child.stdin.write(request)
            child.stdin.close()
            data = bytearray()
            with selectors.DefaultSelector() as poll:
                poll.register(child.stdout, selectors.EVENT_READ)
                while True:
                    if not poll.select(_remaining(deadline)):
                        raise PilotError("Worker deadline expired")
                    chunk = os.read(child.stdout.fileno(), MAX_FRAME + 5 - len(data))
                    if not chunk:
                        break
                    data.extend(chunk)
                    if len(data) > MAX_FRAME + 4:
                        raise PilotError("Oversized reply")
            if child.wait(timeout=_remaining(deadline)) != 0:
                raise PilotError("Worker failed")
            _decode(data, "pong", job)
            return len(request), len(data)
        except (OSError, subprocess.TimeoutExpired):
            raise PilotError("Transport failed") from None
        finally:
            if child.poll() is None:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                finally:
                    child.kill()
                    child.wait()


def _restrict_child():
    """Install a non-removable allowlist in the disposable Linux child only."""
    import ctypes
    import errno

    lib = ctypes.CDLL("libseccomp.so.2")
    pointer = ctypes.c_void_p
    action = ctypes.c_uint32
    lib.seccomp_init.argtypes = [action]
    lib.seccomp_init.restype = pointer
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_rule_add.argtypes = [pointer, action, ctypes.c_int, ctypes.c_uint]
    lib.seccomp_load.argtypes = [pointer]
    lib.seccomp_release.argtypes = [pointer]
    lib.seccomp_release.restype = None
    deny = 0x00050000 | errno.EPERM
    allow = 0x7FFF0000
    context = lib.seccomp_init(deny)
    if not context:
        raise PilotError("Filter allocation failed")
    try:
        names = (
            b"read write close exit exit_group rt_sigreturn rt_sigaction rt_sigprocmask "
            b"brk mmap munmap mremap madvise futex clock_gettime getpid gettid"
        )
        for name in names.split():
            number = lib.seccomp_syscall_resolve_name(name)
            if number < 0 or lib.seccomp_rule_add(context, allow, number, 0):
                raise PilotError("Filter rule unavailable")
        if lib.seccomp_load(context):
            raise PilotError("Filter installation failed")
    finally:
        lib.seccomp_release(context)


def _apply_limits():
    import resource

    limits = (
        (resource.RLIMIT_CORE, 0),
        (resource.RLIMIT_CPU, 2),
        (resource.RLIMIT_AS, 128 << 20),
        (resource.RLIMIT_NOFILE, 16),
    )
    for key, maximum in limits:
        soft, hard = resource.getrlimit(key)
        cap = min(n for n in (maximum, soft, hard) if n != resource.RLIM_INFINITY)
        resource.setrlimit(key, (cap, cap))
        if resource.getrlimit(key) != (cap, cap):
            raise PilotError("Resource limit verification failed")


if __name__ == "__main__":
    _bind_parent(int(sys.argv[1]))
    _apply_limits()
    _restrict_child()
    request = sys.stdin.buffer.read(MAX_FRAME + 5)
    sys.stdout.buffer.write(_frame(_decode(request, "ping"), "pong"))
