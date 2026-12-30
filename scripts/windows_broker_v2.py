"""Windows x64 synthetic budget verification. No artifact or command input."""

import ctypes as ct
import os
import secrets
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
from threading import Barrier, BrokenBarrierError, Lock

from scripts.windows_appcontainer_probe import _run_container
from scripts.worker_admission import pilot_slot
from vulnscribe.security import windows_job as jobs
from vulnscribe.security.windows_restricted import _cleanup
from vulnscribe.security.worker_probe import PilotError

_PROCESS_MEMORY = 0x0100
_POLICY = jobs._FLAGS | _PROCESS_MEMORY


def _validate(limits):
    if (
        limits.basic.flags != _POLICY or limits.basic.active != 2
        or limits.basic.process_time != jobs._CPU_TICKS
        or limits.process_memory != 48 << 20 or limits.job_memory != 56 << 20
    ):
        raise PilotError("Aggregate job policy mismatch")


def _verify(api, job):
    actual = jobs._Limits()
    length = ct.c_uint32()
    if not api.QueryInformationJobObject(
        job, jobs._EXTENDED, ct.byref(actual), ct.sizeof(actual), ct.byref(length)
    ) or length.value != ct.sizeof(actual):
        raise PilotError("Aggregate job query failed")
    _validate(actual)
    return actual


def _configure(api, job):
    limits = jobs._Limits()
    limits.basic.flags = _POLICY
    limits.basic.active = 2
    limits.basic.process_time = jobs._CPU_TICKS
    limits.process_memory = 48 << 20
    limits.job_memory = 56 << 20
    if not api.SetInformationJobObject(job, jobs._EXTENDED, ct.byref(limits), ct.sizeof(limits)):
        raise PilotError("Aggregate job configuration failed")
    _verify(api, job)


def _build(work):
    vc = (Path(os.environ["ProgramFiles"]) / "Microsoft Visual Studio/2022/Enterprise"
          / "VC/Auxiliary/Build/vcvars64.bat")
    if not vc.is_file():
        raise PilotError("MSVC unavailable")
    fixture = Path(__file__).resolve().parents[1] / "tests/fixtures/windows_budget_v2.c"
    (work / "budget.c").write_bytes(fixture.read_bytes())
    (work / "build.cmd").write_text(
        f'@call "{vc}" >nul || exit /b 1\ncl /nologo /MT /W4 budget.c /Fe:budget.exe\n',
        encoding="ascii",
    )
    command = Path(os.environ["SystemRoot"]) / "System32/cmd.exe"
    subprocess.run([str(command), "/d", "/c", "build.cmd"], check=True, cwd=work, timeout=60)
    return str(work / "budget.exe")


def _check_death(win, controller, worker):
    # The controller owns the sole job handle. Never signal the worker here.
    if win.WaitForSingleObject(controller, 0) != win.WAIT_TIMEOUT:
        raise PilotError("Controller lost before termination")
    if win.WaitForSingleObject(worker, 0) != win.WAIT_TIMEOUT:
        raise PilotError("Worker lost before controller termination")
    win.TerminateProcess(controller, 71)
    if win.WaitForSingleObject(controller, 2000) != 0 or win.GetExitCodeProcess(controller) != 71:
        raise PilotError("Controller termination unconfirmed")
    if win.WaitForSingleObject(worker, 2000) != 0:
        raise PilotError("Worker survived controller termination")
    # The holder reports 13 on its own timeout and 10-15 on fixture errors.
    if win.GetExitCodeProcess(worker) in range(10, 16):
        raise PilotError("Worker exited through fixture failure")


def _exercise(api, executable):
    import _winapi as win

    handle = ct.c_void_p
    api.CreateEventW.argtypes = [handle, ct.c_int, ct.c_int, ct.c_wchar_p]
    api.CreateEventW.restype = handle
    api.SetEvent.argtypes = [handle]
    api.AssignProcessToJobObject.argtypes = [handle, handle]
    api.IsProcessInJob.argtypes = [handle, handle, ct.POINTER(ct.c_int)]
    api.ResumeThread.argtypes = [handle]
    api.ResumeThread.restype = ct.c_uint32

    with ExitStack() as stack:
        job = api.CreateJobObjectW(None, None)
        if not job:
            raise PilotError("Aggregate job creation failed")
        stack.callback(win.CloseHandle, job)
        _configure(api, job)

        def event():
            name = "Local\\VulnScribeV2-" + secrets.token_hex(16)
            ct.set_last_error(0)
            obj = api.CreateEventW(None, True, False, name)
            error = ct.get_last_error()
            if not obj:
                raise PilotError("Control event unavailable")
            stack.callback(win.CloseHandle, obj)
            if error:
                raise PilotError("Control event collision")
            return obj, name

        def spawn(*names):
            process, thread, _, _ = win.CreateProcess(
                executable, subprocess.list2cmdline([executable, *names]), None, None,
                False, 4 | subprocess.CREATE_NO_WINDOW, {"SystemRoot": os.environ["SystemRoot"]},
                os.path.dirname(executable), subprocess.STARTUPINFO(),
            )
            stack.callback(win.CloseHandle, process)
            stack.callback(win.CloseHandle, thread)
            stack.callback(_cleanup, win, process)
            return process, thread

        def start(child):
            jobs._assign(api, job, child[0])
            if api.ResumeThread(child[1]) != 1:
                raise PilotError("Worker resume failed")

        def expect(child, code):
            if win.WaitForSingleObject(child[0], 4000) != 0:
                raise PilotError("Budget worker timeout")
            actual = win.GetExitCodeProcess(child[0])
            if actual != code:
                raise PilotError(f"Unexpected budget worker status {actual}, expected {code}")

        # Use a separate job so the observer cannot keep it alive. The
        # suspended controller is outside this job and runs no fixture code.
        controller = spawn()[0]
        armed, armed_name = event()
        _, blocked_name = event()
        blocked = spawn(armed_name, blocked_name)
        with ExitStack() as owner:
            transient = api.CreateJobObjectW(None, None)
            if not transient:
                raise PilotError("Controller job creation failed")
            owner.callback(_close_job, api, transient)
            _configure(api, transient)
            jobs._assign(api, transient, blocked[0])
            win.DuplicateHandle(
                win.GetCurrentProcess(), transient, controller, 0, False, win.DUPLICATE_SAME_ACCESS,
            )
        if api.ResumeThread(blocked[1]) != 1 or win.WaitForSingleObject(armed, 4000) != 0:
            raise PilotError("Controller fixture readiness unconfirmed")
        _check_death(win, controller, blocked[0])
        print("Windows v2 confirmed worker exit after sole job owner termination")

        ready, ready_name = event()
        release, release_name = event()
        holder = spawn(ready_name, release_name)
        start(holder)
        if win.WaitForSingleObject(ready, 4000) != 0:
            raise PilotError("First allocation unconfirmed")
        contender = spawn()
        jobs._assign(api, job, contender[0])
        excess = spawn()
        if api.AssignProcessToJobObject(job, excess[0]):
            raise PilotError("Third process admitted")
        error = ct.get_last_error()
        _cleanup(win, excess[0])
        if error != 1816:  # ERROR_NOT_ENOUGH_QUOTA
            raise PilotError(f"Unexpected third assignment error {error}")
        if api.ResumeThread(contender[1]) != 1:
            raise PilotError("Second worker resume failed")
        expect(contender, 41)
        if win.WaitForSingleObject(holder[0], 0) != win.WAIT_TIMEOUT or not api.SetEvent(release):
            raise PilotError("Holder lost before release")
        expect(holder, 0)
        recovery = spawn()
        start(recovery)
        expect(recovery, 0)
        _verify(api, job)
    print("Windows v2 rejected third assignment and excess commit, then recovered")


class _PeerFiles:
    """Two synthetic files kept alive until both worker profiles are closed."""

    def __init__(self, root):
        self.paths = (root / "first" / "marker.bin", root / "second" / "marker.bin")
        for path, value in zip(self.paths, (b"A", b"B"), strict=True):
            path.parent.mkdir()
            with path.open("xb") as stream:
                stream.write(value)

    def arguments(self, index):
        if type(index) is not int or index not in (0, 1):
            raise PilotError("Invalid peer index")
        return [str(self.paths[index]), str(self.paths[1 - index]), str(index)]

    def verify(self):
        for path, value in zip(self.paths, (b"a", b"b"), strict=True):
            with path.open("rb") as stream:
                if stream.read(2) != value:
                    raise PilotError("Peer marker integrity check failed")


class _ContainerPair:
    """One-shot gate for already assigned, identity-checked suspended children."""

    def __init__(self, api, job):
        self.api = api
        self.job = job
        self._identities = set()
        self._lock = Lock()
        self._ready = Barrier(2, action=self.check_limits, timeout=75)

    def check_limits(self):
        return _verify(self.api, self.job)

    def admit(self, sid):
        with self._lock:
            if not sid or sid in self._identities or len(self._identities) >= 2:
                self._ready.abort()
                raise PilotError("Distinct AppContainer identities required")
            self._identities.add(sid)
        try:
            self._ready.wait()
        except BrokenBarrierError:
            raise PilotError("AppContainer pair incomplete") from None

    def run(self, files, index):
        try:
            _run_container(exercise=True, network=True, pair=self, peers=files.arguments(index))
        except BaseException:
            self._ready.abort()
            raise


def verify_containers():
    api = jobs._kernel()
    with pilot_slot(), ExitStack() as stack:
        job = api.CreateJobObjectW(None, None)
        if not job:
            raise PilotError("Shared AppContainer job unavailable")
        stack.callback(_close_job, api, job)
        _configure(api, job)
        pair = _ContainerPair(api, job)
        files = _PeerFiles(Path(stack.enter_context(tempfile.TemporaryDirectory())))
        with ThreadPoolExecutor(max_workers=2) as pool:
            workers = [pool.submit(pair.run, files, i) for i in range(2)]
            for result in workers:
                result.result()
        files.verify()
        peak = pair.check_limits().peak_job
        if not (8 << 20) <= peak <= (184 << 20):
            raise PilotError("Unexpected shared memory counter")
    print("Windows v2 verified both owner writes, peer read/write denials and cleanup")


def _close_job(api, job):
    if not api.CloseHandle(job):
        raise PilotError("Shared job cleanup failed")


def verify():
    api = jobs._kernel()
    with pilot_slot(), tempfile.TemporaryDirectory() as folder:
        _exercise(api, _build(Path(folder)))


if __name__ == "__main__":
    if sys.argv[1:]:
        raise SystemExit("No inputs accepted")
    verify()
