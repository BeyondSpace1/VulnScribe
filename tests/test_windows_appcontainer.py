"""Synthetic Windows AppContainer identity test. Never resumes the child."""

import ctypes as ct
import os
import secrets
import subprocess
import sys
import unittest
from contextlib import ExitStack

from vulnscribe.security.windows_job import _assign, _job, _kernel
from vulnscribe.security.windows_restricted import (
    _D, _H, _P, _Process, _Startup, _bind, _cleanup, _directory, _require,
)
from vulnscribe.security.windows_token import _flag
from vulnscribe.security.worker_probe import PilotError


class _Extended(ct.Structure):
    _fields_ = [("startup", _Startup), ("attributes", _H)]


class _Security(ct.Structure):
    _fields_ = [("sid", _H), ("capabilities", _H), ("count", _D), ("reserved", _D)]


def _verify_identity(api, token, expected):
    if not _flag(api, token, 29) or _flag(api, token, 20) or _flag(api, token, 26):
        raise PilotError("Expected non-elevated AppContainer")
    size = _D()
    buf = ct.create_string_buffer(4096)
    _require(api.GetTokenInformation(token, 31, buf, len(buf), ct.byref(size)))
    pointer = _H.from_buffer(buf).value
    offset = (pointer or 0) - ct.addressof(buf)
    if size.value > len(buf) or not ct.sizeof(_H) <= offset <= size.value - len(expected):
        raise PilotError("Invalid AppContainer SID bounds")
    if buf.raw[offset:offset + len(expected)] != expected:
        raise PilotError("Unexpected AppContainer SID")
    groups = ct.create_string_buffer(4096)
    _require(api.GetTokenInformation(token, 30, groups, len(groups), ct.byref(size)))
    if size.value not in (4, 8) or _D.from_buffer(groups).value:
        raise PilotError("Unexpected capabilities")


def probe_appcontainer():
    kernel = _kernel()
    import _winapi

    api = ct.WinDLL("advapi32.dll", use_last_error=True)
    userenv = ct.WinDLL("userenv.dll")
    _bind(api, kernel)
    create = userenv.CreateAppContainerProfile
    create.argtypes = [ct.c_wchar_p, ct.c_wchar_p, ct.c_wchar_p, _H, _D, _P(_H)]
    remove = userenv.DeleteAppContainerProfile
    remove.argtypes = [ct.c_wchar_p]

    def cleanup_profile(name):
        if remove(name) != 0:
            raise PilotError("Temporary profile cleanup failed")
    api.FreeSid.argtypes = [_H]
    api.FreeSid.restype = _H
    api.GetLengthSid.argtypes = [_H]
    init = kernel.InitializeProcThreadAttributeList
    init.argtypes = [_H, _D, _D, _P(ct.c_size_t)]
    kernel.DeleteProcThreadAttributeList.argtypes = [_H]
    kernel.DeleteProcThreadAttributeList.restype = None
    update = kernel.UpdateProcThreadAttribute
    update.argtypes = [_H, _D, ct.c_size_t, _H, ct.c_size_t, _H, _H]
    kernel.CreateProcessW.argtypes = [
        ct.c_wchar_p, ct.c_wchar_p, _H, _H, ct.c_int, _D, _H, ct.c_wchar_p,
        _P(_Extended), _P(_Process),
    ]
    def close(handle):
        _require(kernel.CloseHandle(handle))

    with ExitStack() as stack:
        sid = _H()
        name = "VulnScribe.Probe." + secrets.token_hex(12)
        result = create(name, name, name, None, 0, ct.byref(sid))
        if result != 0:
            raise PilotError(f"Profile creation failed: {result:#x}")
        stack.callback(cleanup_profile, name)
        if not sid.value:
            raise PilotError("Missing profile SID")
        stack.callback(api.FreeSid, sid)
        length = api.GetLengthSid(sid)
        if not 8 <= length <= 68:
            raise PilotError("Invalid derived SID")
        expected = ct.string_at(sid, length)
        size = ct.c_size_t()
        init(None, 1, 0, ct.byref(size))
        if not 0 < size.value <= 65536:
            raise PilotError("Invalid attribute size")
        attrs = ct.create_string_buffer(size.value)
        _require(init(attrs, 1, 0, ct.byref(size)))
        stack.callback(kernel.DeleteProcThreadAttributeList, attrs)
        security = _Security(sid.value, None, 0, 0)
        _require(update(attrs, 0, 0x20009, ct.byref(security), ct.sizeof(security), None, None))
        startup = _Extended(_Startup(ct.sizeof(_Extended)), ct.addressof(attrs))
        info = _Process()
        system = _directory(kernel.GetSystemDirectoryW)
        executable = os.path.join(system, "whoami.exe")
        cmd = ct.create_unicode_buffer(subprocess.list2cmdline([executable]))
        root = _directory(kernel.GetSystemWindowsDirectoryW)
        paths = {key: os.environ[key] for key in (
            "APPDATA", "LOCALAPPDATA", "ProgramData", "TEMP", "TMP", "USERPROFILE",
        )}
        paths.update(SystemRoot=root, windir=root, SystemDrive=os.path.splitdrive(root)[0])
        entries = [f"{key}={paths[key]}" for key in sorted(paths, key=str.casefold)]
        env = ct.create_unicode_buffer("\0".join(entries) + "\0")
        with _job(kernel) as job:
            _require(kernel.CreateProcessW(
                executable, cmd, None, None, False, 0x00080404 | subprocess.CREATE_NO_WINDOW,
                env, system, ct.byref(startup), ct.byref(info),
            ))
            stack.callback(close, info.process)
            stack.callback(close, info.thread)
            stack.callback(_cleanup, _winapi, info.process)
            _assign(kernel, job, info.process)
            token = _H()
            _require(api.OpenProcessToken(info.process, 8, ct.byref(token)))
            stack.callback(close, token)
            _verify_identity(api, token, expected)
            if _winapi.WaitForSingleObject(info.process, 0) != _winapi.WAIT_TIMEOUT:
                raise PilotError("Unexpected child exit")
        if _winapi.WaitForSingleObject(info.process, 5000) != 0:
            raise PilotError("Job cleanup unconfirmed")


@unittest.skipUnless(sys.platform == "win32", "Windows only")
class AppContainerTests(unittest.TestCase):
    def test_suspended_appcontainer_identity(self):
        probe_appcontainer()
