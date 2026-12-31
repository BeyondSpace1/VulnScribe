"""Single live synthetic pilot per Linux network namespace or Windows host."""

import ctypes as ct
import errno
import socket
import sys
from contextlib import ExitStack, contextmanager

from vulnscribe.security.worker_probe import PilotError


class PilotBusy(PilotError):
    """An existing reservation blocks this pilot."""


@contextmanager
def _installation_slot():
    """Also serialize private namespaces sharing the same installed file."""
    import fcntl

    with ExitStack() as stack:
        try:
            lease = stack.enter_context(open(__file__, "rb"))
        except OSError:
            raise PilotError("Installation reservation unavailable") from None
        try:
            fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise PilotBusy("Installation slot occupied") from None
        except OSError:
            raise PilotError("Installation lock failed") from None
        yield


@contextmanager
def _linux_slot():
    # Abstract addresses have no filesystem entry. Never listen or exchange data.
    try:
        lease = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    except OSError:
        raise PilotError("Local admission unavailable") from None
    with lease:
        try:
            lease.bind(b"\0vulnscribe.isolation.pilot.v1")
        except OSError as exc:
            if exc.errno == errno.EADDRINUSE:
                raise PilotBusy("Pilot slot occupied") from None
            raise PilotError("Local reservation failed") from None
        with _installation_slot():
            yield


@contextmanager
def _windows_slot():
    # Exclusivity is by object lifetime, never by waiting on a mutex owner.
    api = ct.WinDLL("kernel32.dll", use_last_error=True)
    api.CreateMutexW.argtypes = [ct.c_void_p, ct.c_int, ct.c_wchar_p]
    api.CreateMutexW.restype = ct.c_void_p
    api.CloseHandle.argtypes = [ct.c_void_p]
    ct.set_last_error(0)
    handle = api.CreateMutexW(None, False, r"Global\VulnScribe.Isolation.Pilot.v1")
    status = ct.get_last_error()
    if not handle:
        raise PilotError("Global reservation unavailable")
    try:
        if status == 183:  # ERROR_ALREADY_EXISTS
            raise PilotBusy("Pilot slot occupied")
        if status:
            raise PilotError("Unexpected reservation status")
        yield
    finally:
        if not api.CloseHandle(handle):
            raise PilotError("Reservation cleanup failed")


def pilot_slot():
    if sys.platform == "linux":
        return _linux_slot()
    if sys.platform == "win32":
        return _windows_slot()
    raise PilotError("Unsupported admission platform")


@contextmanager
def host_slot():
    """Mandatory shared lock for the separately provisioned system pilot."""
    import fcntl
    import os
    import stat

    with ExitStack() as stack:
        try:
            fd = os.open("/run/vulnscribe-pilot.lock",
                         os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
            stack.callback(os.close, fd)
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                    or info.st_mode & 0o222 or info.st_nlink != 1):
                raise PilotError("Untrusted host reservation")
        except OSError:
            raise PilotError("Host reservation open failed") from None
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise PilotBusy("Host slot occupied") from None
        except OSError:
            raise PilotError("Host reservation unavailable") from None
        yield
