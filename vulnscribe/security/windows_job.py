"""Windows x64 Job Object configuration and synthetic process probes."""

import ctypes as ct
import os
import subprocess
import sys
from contextlib import contextmanager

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


@contextmanager
def _job(api):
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
        _read_limits(api, handle)
        yield handle
    finally:
        if not api.CloseHandle(handle):
            raise PilotError("Job cleanup failed")


def _read_limits(api, handle):
    size = ct.sizeof(_Limits)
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
    return actual


def _verify_memory_peak(api, handle):
    actual = _read_limits(api, handle)
    if not (8 << 20) <= actual.peak_job <= _MEMORY:
        raise PilotError(f"Job peak outside bounds: {actual.peak_job}, process: {actual.peak_process}")
    return actual.peak_job


def _kernel():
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
    return api


def _configure(api):
    with _job(api):
        pass


def probe():
    _configure(_kernel())


def _assign(api, job, process):
    member = ct.c_int()
    if not api.AssignProcessToJobObject(job, process):
        raise PilotError("Job assignment failed")
    if not api.IsProcessInJob(process, job, ct.byref(member)) or not member.value:
        raise PilotError("Job membership unverified")


def probe_process(*, resume):
    """Exercise only a fixed interpreter exit under a verified Job Object."""
    api = _kernel()
    import _winapi

    handle = ct.c_void_p
    api.AssignProcessToJobObject.argtypes = [handle, handle]
    api.IsProcessInJob.argtypes = [handle, handle, ct.POINTER(ct.c_int)]
    api.ResumeThread.argtypes = [handle]
    api.ResumeThread.restype = ct.c_uint32
    command = subprocess.list2cmdline([sys.executable, "-I", "-S", "-c", "raise SystemExit(37)"])
    process = thread = None
    try:
        with _job(api) as job:
            process, thread, _, _ = _winapi.CreateProcess(
                sys.executable, command, None, None, False,
                0x00000004 | subprocess.CREATE_NO_WINDOW,
                {"SystemRoot": os.environ["SystemRoot"]},
                os.path.dirname(sys.executable), subprocess.STARTUPINFO(),
            )
            _assign(api, job, process)
            if resume:
                if api.ResumeThread(thread) != 1:
                    raise PilotError("Unexpected thread suspension state")
                if _winapi.WaitForSingleObject(process, 5000) != 0:
                    raise PilotError("Synthetic worker timeout")
                if _winapi.GetExitCodeProcess(process) != 37:
                    raise PilotError("Unexpected synthetic result")
            elif _winapi.WaitForSingleObject(process, 0) != _winapi.WAIT_TIMEOUT:
                raise PilotError("Suspended worker exited early")
        if _winapi.WaitForSingleObject(process, 5000) != 0:
            raise PilotError("Job close failed to terminate worker")
    finally:
        if process is not None:
            try:
                if _winapi.WaitForSingleObject(process, 0) == _winapi.WAIT_TIMEOUT:
                    _winapi.TerminateProcess(process, 1)
                    if _winapi.WaitForSingleObject(process, 5000) != 0:
                        raise PilotError("Worker cleanup unconfirmed")
            finally:
                try:
                    _winapi.CloseHandle(thread)
                finally:
                    _winapi.CloseHandle(process)


if __name__ == "__main__":
    probe()
