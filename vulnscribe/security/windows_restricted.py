"""Windows x64 synthetic child. Inspect the primary token without resuming."""

import ctypes as ct
import os
import subprocess
from contextlib import ExitStack

from vulnscribe.security.windows_job import _assign, _job, _kernel
from vulnscribe.security.worker_probe import PilotError

_H = ct.c_void_p
_D = ct.c_uint32
_P = ct.POINTER


class _Sid(ct.Structure):
    _fields_ = [("sid", _H), ("attributes", _D)]


class _Process(ct.Structure):
    _fields_ = [("process", _H), ("thread", _H), ("pid", _D), ("tid", _D)]


class _Startup(ct.Structure):
    _fields_ = [
        ("size", _D), ("reserved", _H), ("desktop", _H), ("title", _H),
        ("dimensions_and_flags", _D * 8), ("show", ct.c_uint16),
        ("reserved_size", ct.c_uint16), ("reserved_data", _H),
        ("stdin", _H), ("stdout", _H), ("stderr", _H),
    ]


def _check_privileges(raw, size, allowed):
    if not 4 <= size <= len(raw):
        raise PilotError("Invalid privilege length")
    count = int.from_bytes(raw[:4], "little")
    if size != 4 + 12 * count:
        raise PilotError("Invalid privilege count")
    for offset in range(4, size, 12):
        luid = int.from_bytes(raw[offset:offset + 8], "little")
        flags = int.from_bytes(raw[offset + 8:offset + 12], "little")
        if flags & 2 and luid != allowed:
            raise PilotError("Unexpected enabled privilege")


class _Groups(ct.Structure):
    _fields_ = [("count", _D), ("first", _Sid)]


def _verify_sid(buffer, size, expected):
    if not ct.sizeof(_Groups) <= size <= ct.sizeof(buffer):
        raise PilotError("Invalid group length")
    groups = _Groups.from_buffer(buffer)
    if groups.count != 1 or not groups.first.sid:
        raise PilotError("Expected one restricting SID")
    offset = groups.first.sid - ct.addressof(buffer)
    if not ct.sizeof(_Groups) <= offset <= size - len(expected):
        raise PilotError("Invalid restricting SID offset")
    if buffer.raw[offset:offset + len(expected)] != expected:
        raise PilotError("Unexpected restricting SID")


def _directory(query):
    path = ct.create_unicode_buffer(32768)
    length = query(path, len(path))
    if not 0 < length < len(path) or length != len(path.value):
        raise PilotError("System directory unavailable")
    return path.value


def _cleanup(win, process):
    state = win.WaitForSingleObject(process, 0)
    if state == win.WAIT_TIMEOUT:
        win.TerminateProcess(process, 1)
        state = win.WaitForSingleObject(process, 5000)
    if state != 0:
        raise PilotError("Cleanup unconfirmed")


def _bind(api, kernel):
    kernel.GetSystemDirectoryW.argtypes = [_P(ct.c_wchar), _D]
    kernel.GetSystemWindowsDirectoryW.argtypes = [_P(ct.c_wchar), _D]
    kernel.GetCurrentProcess.restype = _H
    kernel.AssignProcessToJobObject.argtypes = [_H, _H]
    kernel.IsProcessInJob.argtypes = [_H, _H, _P(ct.c_int)]
    api.OpenProcessToken.argtypes = [_H, _D, _P(_H)]
    api.CreateWellKnownSid.argtypes = [ct.c_int, _H, _H, _P(_D)]
    api.CreateRestrictedToken.argtypes = [
        _H, _D, _D, _P(_Sid), _D, _H, _D, _P(_Sid), _P(_H),
    ]
    api.CreateProcessAsUserW.argtypes = [
        _H, ct.c_wchar_p, ct.c_wchar_p, _H, _H, ct.c_int, _D, _H,
        ct.c_wchar_p, _P(_Startup), _P(_Process),
    ]
    api.IsTokenRestricted.argtypes = [_H]
    api.GetTokenInformation.argtypes = [_H, ct.c_int, _H, _D, _P(_D)]
    api.LookupPrivilegeValueW.argtypes = [ct.c_wchar_p, ct.c_wchar_p, _P(ct.c_uint64)]


def _require(ok):
    if not ok:
        raise ct.WinError(ct.get_last_error())


def probe_restricted_child():
    kernel = _kernel()
    import _winapi

    api = ct.WinDLL("advapi32.dll", use_last_error=True)
    _bind(api, kernel)
    with ExitStack() as stack:
        def close(handle):
            _require(kernel.CloseHandle(handle))

        def token(process, rights):
            result = _H()
            _require(api.OpenProcessToken(process, rights, ct.byref(result)))
            stack.callback(close, result)
            return result

        # The restricted handle inherits assignment, duplication and query rights.
        source = token(kernel.GetCurrentProcess(), 0x0001 | 0x0002 | 0x0008)
        admin, users = ct.create_string_buffer(68), ct.create_string_buffer(68)
        for kind, buf in ((26, admin), (27, users)):
            _require(api.CreateWellKnownSid(kind, None, buf, ct.byref(_D(len(buf)))))
        deny = _Sid(ct.addressof(admin), 0)
        restrict = _Sid(ct.addressof(users), 0)
        limited = _H()
        _require(api.CreateRestrictedToken(
            source, 1, 1, ct.byref(deny), 0, None, 1, ct.byref(restrict), ct.byref(limited)
        ))
        stack.callback(close, limited)
        info = _Process()
        startup = _Startup(ct.sizeof(_Startup))
        system = _directory(kernel.GetSystemDirectoryW)
        root = _directory(kernel.GetSystemWindowsDirectoryW)
        executable = os.path.join(system, "whoami.exe")
        cmd = ct.create_unicode_buffer(subprocess.list2cmdline([executable]))
        env = ct.create_unicode_buffer("SystemRoot=" + root + "\0")
        with _job(kernel) as job:
            _require(api.CreateProcessAsUserW(
                limited, executable, cmd, None, None, False,
                0x00000004 | 0x00000400 | subprocess.CREATE_NO_WINDOW,
                env, system, ct.byref(startup), ct.byref(info),
            ))
            stack.callback(close, info.process)
            stack.callback(close, info.thread)

            stack.callback(_cleanup, _winapi, info.process)
            _assign(kernel, job, info.process)
            actual = token(info.process, 8)
            if not api.IsTokenRestricted(actual):
                raise PilotError("Child lacks restricting SIDs")
            allowed = ct.c_uint64()
            _require(api.LookupPrivilegeValueW(None, "SeChangeNotifyPrivilege", ct.byref(allowed)))
            raw, size = ct.create_string_buffer(4096), _D()
            _require(api.GetTokenInformation(actual, 11, raw, len(raw), ct.byref(size)))
            # S-1-5-32-545 has two subauthorities, hence 16 bytes.
            _verify_sid(raw, size.value, users.raw[:16])
            _require(api.GetTokenInformation(actual, 3, raw, len(raw), ct.byref(size)))
            _check_privileges(raw.raw, size.value, allowed.value)
            if _winapi.WaitForSingleObject(info.process, 0) != _winapi.WAIT_TIMEOUT:
                raise PilotError("Child exited before job closure")
        if _winapi.WaitForSingleObject(info.process, 5000) != 0:
            raise PilotError("Job cleanup unconfirmed")
