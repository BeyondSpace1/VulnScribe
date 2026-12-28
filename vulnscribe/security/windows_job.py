"""Windows x64 Job Object configuration probe. No process is assigned."""

import ctypes as ct
import sys

from vulnscribe.security.worker_probe import PilotError

_EXTENDED = 9
_PROCESS_TIME = 0x0002
_ACTIVE_PROCESS = 0x0008
_JOB_MEMORY = 0x0200
_KILL_ON_CLOSE = 0x2000
_FLAGS = _PROCESS_TIME | _ACTIVE_PROCESS | _JOB_MEMORY | _KILL_ON_CLOSE
_CPU_TICKS = 20_000_000
_MEMORY = 128 << 20


class _Basic(ct.Structure):
    _fields_ = [
        ("process_time", ct.c_int64), ("job_time", ct.c_int64),
        ("flags", ct.c_uint32), ("minimum_ws", ct.c_size_t),
        ("maximum_ws", ct.c_size_t), ("active", ct.c_uint32),
        ("affinity", ct.c_size_t), ("priority", ct.c_uint32),
        ("scheduling", ct.c_uint32),
    ]


class _Limits(ct.Structure):
    _fields_ = [
        ("basic", _Basic), ("io_counters", ct.c_uint64 * 6),
        ("process_memory", ct.c_size_t), ("job_memory", ct.c_size_t),
        ("peak_process", ct.c_size_t), ("peak_job", ct.c_size_t),
    ]


def _configure(api):
    handle = api.CreateJobObjectW(None, None)
    if not handle:
        raise PilotError("Job creation failed")
    try:
        requested = _Limits()
        requested.basic.flags = _FLAGS
        requested.basic.process_time = _CPU_TICKS
        requested.basic.active = 1
        requested.job_memory = _MEMORY
        size = ct.sizeof(_Limits)
        if not api.SetInformationJobObject(handle, _EXTENDED, ct.pointer(requested), size):
            raise PilotError("Job limit configuration failed")
        actual = _Limits()
        length = ct.c_uint32()
        if not api.QueryInformationJobObject(
            handle, _EXTENDED, ct.pointer(actual), size, ct.pointer(length)
        ):
            raise PilotError("Job query failed")
        if (
            length.value != size or actual.basic.flags != _FLAGS
            or actual.basic.active != 1 or actual.basic.process_time != _CPU_TICKS
            or actual.job_memory != _MEMORY
        ):
            raise PilotError("Job limit readback mismatch")
    finally:
        if not api.CloseHandle(handle):
            raise PilotError("Job cleanup failed")


def probe():
    if sys.platform != "win32" or ct.sizeof(ct.c_void_p) != 8 or ct.sizeof(_Limits) != 144:
        raise PilotError("64-bit Windows required")
    api = ct.WinDLL("kernel32.dll", use_last_error=True)
    handle = ct.c_void_p
    word = ct.c_uint32
    api.CreateJobObjectW.argtypes = [ct.c_void_p, ct.c_wchar_p]
    api.CreateJobObjectW.restype = handle
    args = [handle, ct.c_int, ct.POINTER(_Limits), word]
    api.SetInformationJobObject.argtypes = args
    api.QueryInformationJobObject.argtypes = [*args, ct.POINTER(word)]
    api.CloseHandle.argtypes = [handle]
    _configure(api)


if __name__ == "__main__":
    probe()
