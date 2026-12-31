"""Synthetic Windows AppContainer identity test. Only the fixed denial fixture may run."""

import ctypes as ct
import multiprocessing
import os
import secrets
import socket
import subprocess
import tempfile
import time
from contextlib import ExitStack, contextmanager, nullcontext
from pathlib import Path

from scripts.worker_admission import pilot_slot
from vulnscribe.security.windows_job import (
    _job,
    _kernel,
    _read_limits,
    _verify_member,
    _verify_memory_peak,
)
from vulnscribe.security.windows_restricted import (
    _D,
    _H,
    _P,
    _bind,
    _cleanup,
    _directory,
    _Process,
    _require,
    _startup,
)
from vulnscribe.security.windows_token import _flag
from vulnscribe.security.worker_probe import PilotError


class _Security(ct.Structure):
    _fields_ = [("sid", _H), ("capabilities", _H), ("count", _D), ("reserved", _D)]


def _verify_identity(api, token, expected):
    for kind, required in ((29, 1), (20, 0), (26, 0)):
        if _flag(api, token, kind) != required:
            raise PilotError(f"Unexpected token flag {kind}")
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


def _delete_profile(name, *, retry=False):
    remove = ct.WinDLL("userenv.dll").DeleteAppContainerProfile
    remove.argtypes = [ct.c_wchar_p]
    for _ in range(50):
        result = remove(name)
        if result == 0 or (retry and result in (-2147024894, -2147024893)):
            return
        time.sleep(0.1)
    raise PilotError("Temporary profile cleanup failed")


def _profile_watch(channel, name):
    # Spawned only after successful creation. Never accept a name over IPC.
    with channel:
        try:
            channel.send_bytes(b"R")
            channel.recv_bytes(1)
        except (EOFError, BrokenPipeError):
            pass
        finally:
            _delete_profile(name)


def _serve_profile(channel):
    """Hand cleanup to a separate process before exposing the identity."""
    userenv = ct.WinDLL("userenv.dll")
    api = ct.WinDLL("advapi32.dll")
    create = userenv.CreateAppContainerProfile
    create.argtypes = [ct.c_wchar_p, ct.c_wchar_p, ct.c_wchar_p, _H, _D, _P(_H)]
    api.FreeSid.argtypes = [_H]
    api.FreeSid.restype = _H
    api.GetLengthSid.argtypes = [_H]
    name = "VulnScribe.Probe." + secrets.token_hex(12)
    sid = _H()
    with channel:
        if create(name, name, name, None, 0, ct.byref(sid)) != 0:
            raise PilotError("Temporary profile creation failed")
        watcher = None
        try:
            length = api.GetLengthSid(sid) if sid.value else 0
            if not 8 <= length <= 68:
                raise PilotError("Invalid profile identity")
            ctx = multiprocessing.get_context("spawn")
            owner, cleanup = ctx.Pipe()
            with owner, cleanup:
                process = ctx.Process(target=_profile_watch, args=(cleanup, name))
                process.start()
                watcher = process
                cleanup.close()
                if not owner.poll(10) or owner.recv_bytes(1) != b"R":
                    raise PilotError("Profile recovery unavailable")
                channel.send_bytes(watcher.pid.to_bytes(4, "little") + ct.string_at(sid, length))
                try:
                    channel.recv_bytes(1)
                except EOFError:
                    pass
        finally:
            if sid.value:
                api.FreeSid(sid)
            if watcher is None:
                _delete_profile(name)
            else:
                _finish_profile(watcher, fallback=name)


@contextmanager
def _profile_lease():
    ctx = multiprocessing.get_context("spawn")
    parent, child = ctx.Pipe()
    with parent, child:
        guard = ctx.Process(target=_serve_profile, args=(child,))
        guard.start()
        child.close()
        try:
            if not parent.poll(15):
                raise PilotError("Profile helper unavailable")
            message = parent.recv_bytes(72)
            identity = message[4:]
            if not 8 <= len(identity) <= 68:
                raise PilotError("Missing profile identity")
            yield identity, int.from_bytes(message[:4], "little")
        finally:
            parent.close()
            _finish_profile(guard)


@contextmanager
def _profile():
    with _profile_lease() as (identity, _):
        yield identity


def _finish_profile(guard, *, fallback=None):
    # The outer controller must allow the helper to finish its own 10 s
    # wait, 5 s termination check and 5 s deletion retries plus scheduling.
    guard.join(30 if fallback is None else 10)
    if guard.exitcode is None:
        guard.terminate()
        guard.join(5)
        if guard.exitcode is None:
            raise PilotError("Profile helper termination unconfirmed")
        guard.close()
        if fallback is not None:
            _delete_profile(fallback, retry=True)
        raise PilotError("Profile cleanup timed out")
    status = guard.exitcode
    guard.close()
    if status != 0:
        if fallback is not None:
            _delete_profile(fallback, retry=True)
        raise PilotError("Profile cleanup unconfirmed")


def probe_appcontainer(*, exercise=False, network=False):
    with pilot_slot():
        _run_container(exercise=exercise, network=network)


def _run_container(*, exercise, network, pair=None, peers=None):
    if (pair is None) != (peers is None):
        raise PilotError("Missing paired file controls")
    if pair is not None and not (exercise and network):
        raise PilotError("Paired workers require full access checks")
    kernel = _kernel()
    import _winapi

    api = ct.WinDLL("advapi32.dll", use_last_error=True)
    _bind(api, kernel)
    api.IsValidSid.argtypes = [_H]
    api.GetLengthSid.argtypes = [_H]

    def close(handle):
        _require(kernel.CloseHandle(handle))

    with ExitStack() as stack:
        source, filtered = _H(), _H()
        _require(api.OpenProcessToken(kernel.GetCurrentProcess(), 0x000B, ct.byref(source)))
        stack.callback(close, source)
        # LUA_TOKEN plus DISABLE_MAX_PRIVILEGE. No unrestricted retry.
        _require(api.CreateRestrictedToken(
            source, 0x0005, 0, None, 0, None, 0, None, ct.byref(filtered)
        ))
        stack.callback(close, filtered)
        expected = stack.enter_context(_profile())
        sid_buffer = ct.create_string_buffer(expected, 68)
        sid = _H(ct.addressof(sid_buffer))
        if not api.IsValidSid(sid) or api.GetLengthSid(sid) != len(expected):
            raise PilotError("Invalid profile identity")
        security = _Security(sid.value, None, 0, 0)
        info = _Process()
        system = _directory(kernel.GetSystemDirectoryW)
        executable = os.path.join(system, "whoami.exe")
        args = [executable]
        if exercise:
            work = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            marker = work / "private.txt"
            marker.write_bytes(b"synthetic")
            with marker.open("r+b") as control:
                if control.read() != b"synthetic":
                    raise PilotError("Missing marker")
            source = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "windows_access.c"
            (work / "check.c").write_bytes(source.read_bytes())
            if network:
                (work / "drop.c").write_bytes(source.with_name("windows_drop.c").read_bytes())
            tools = Path(os.environ["ProgramFiles"]) / "Microsoft Visual Studio/2022/Enterprise"
            vc = tools / "VC/Auxiliary/Build/vcvars64.bat"
            if not vc.is_file():
                raise PilotError("MSVC environment unavailable")
            (work / "build.cmd").write_text(
                f'@call "{vc}" >nul || exit /b 1\n'
                'if exist drop.c cl /nologo /MT /W4 drop.c fwpuclnt.lib /Fe:drop.exe || exit /b 1\n'
                'cl /nologo /MT /W4 check.c ws2_32.lib delayimp.lib /Fe:check.exe /link /SUBSYSTEM:WINDOWS /ENTRY:wmainCRTStartup /DELAYLOAD:ws2_32.dll\n', encoding="ascii"
            )
            subprocess.run([os.path.join(system, "cmd.exe"), "/d", "/c", "build.cmd"],
                           cwd=work, check=True, timeout=60)
            if network:
                subprocess.run([str(work / "drop.exe")], check=True, timeout=5)
            program = work / "program"
            program.mkdir()
            executable = str((work / "check.exe").rename(program / "check.exe"))
            sid_text = ct.c_wchar_p()
            api.ConvertSidToStringSidW.argtypes = [_H, _P(ct.c_wchar_p)]
            _require(api.ConvertSidToStringSidW(sid, ct.byref(sid_text)))
            kernel.LocalFree.argtypes = [_H]
            kernel.LocalFree.restype = _H
            stack.callback(kernel.LocalFree, sid_text)
            subprocess.run([os.path.join(system, "icacls.exe"), str(program), "/grant",
                            f"*{sid_text.value}:(OI)(CI)(RX)"], check=True, timeout=10)
            listener = stack.enter_context(socket.socket())
            listener.bind(("127.0.0.1", 0))
            listener.listen(2)
            listener.settimeout(3)
            with socket.create_connection(listener.getsockname(), timeout=3):
                listener.accept()[0].close()
            args = [executable, str(marker), str(listener.getsockname()[1] if network else 0)]
            if pair is not None:
                # Restricted access checks require both the ordinary user and
                # package SID. The parent may have created files as admin.
                user = ct.create_string_buffer(4096)
                user_size = _D()
                _require(api.GetTokenInformation(filtered, 1, user, len(user), ct.byref(user_size)))
                user_text = ct.c_wchar_p()
                _require(api.ConvertSidToStringSidW(_H.from_buffer(user), ct.byref(user_text)))
                stack.callback(kernel.LocalFree, user_text)
                subprocess.run([
                    os.path.join(system, "icacls.exe"), str(Path(peers[0]).parent), "/grant",
                    f"*{sid_text.value}:(RX)", f"*{user_text.value}:(RX)",
                ], check=True, timeout=10, stdout=subprocess.DEVNULL)
                subprocess.run([
                    os.path.join(system, "icacls.exe"), peers[0], "/grant",
                    f"*{sid_text.value}:(RD,WD,RA,S)", f"*{user_text.value}:(RD,WD,RA,S)",
                ], check=True, timeout=10, stdout=subprocess.DEVNULL)
                # A low-integrity worker needs a matching label as well as its
                # package grant. Never relabel the directory or broker marker.
                subprocess.run([
                    os.path.join(system, "icacls.exe"), peers[0], "/setintegritylevel", "L",
                ], check=True, timeout=10, stdout=subprocess.DEVNULL)
                args.extend(peers)
        cmd = ct.create_unicode_buffer(subprocess.list2cmdline(args))
        root = _directory(kernel.GetSystemWindowsDirectoryW)
        paths = {key: os.environ[key] for key in (
            "APPDATA", "LOCALAPPDATA", "ProgramData", "TEMP", "TMP", "USERPROFILE",
        )}
        paths.update(SystemRoot=root, windir=root, SystemDrive=os.path.splitdrive(root)[0])
        entries = [f"{key}={paths[key]}" for key in sorted(paths, key=str.casefold)]
        env = ct.create_unicode_buffer("\0".join(entries) + "\0")
        scope = _job(kernel) if pair is None else nullcontext(pair.job)
        with scope as job, _startup(kernel, job, security) as startup:
            _require(api.CreateProcessAsUserW(
                filtered,
                executable, cmd, None, None, False, 0x00080404 | (0 if exercise else subprocess.CREATE_NO_WINDOW),
                env, str(program) if exercise else system, ct.byref(startup), ct.byref(info),
            ))
            stack.callback(close, info.process)
            stack.callback(close, info.thread)
            def confirm_exit():
                if pair is not None or _winapi.WaitForSingleObject(info.process, 5000) != 0:
                    _cleanup(_winapi, info.process)

            stack.callback(confirm_exit)
            _verify_member(kernel, job, info.process)
            token = _H()
            _require(api.OpenProcessToken(info.process, 8, ct.byref(token)))
            stack.callback(close, token)
            _verify_identity(api, token, expected)
            if _winapi.WaitForSingleObject(info.process, 0) != _winapi.WAIT_TIMEOUT:
                raise PilotError("Unexpected child exit")
            if pair is not None:
                pair.admit(expected)
            if exercise:
                kernel.ResumeThread.argtypes = [_H]
                # Convert Unix nanoseconds to Windows FILETIME ticks.
                started = time.time_ns() // 100 + 116444736000000000
                if kernel.ResumeThread(info.thread) != 1:
                    raise PilotError("Unexpected suspension count")
                if _winapi.WaitForSingleObject(info.process, 35000 if network else 8000) != 0:
                    raise PilotError("Access probe timed out")
                code = _winapi.GetExitCodeProcess(info.process)
                if network and 65536 < code < 131072:
                    source_port = code - 65536
                    dest_port = listener.getsockname()[1]
                    _require_drop(work, dest_port, source_port, started)
                    print("Windows filtering drop confirmed for exact loopback TCP tuple")
                elif code != (73 if network else 74):
                    raise PilotError(f"Access check failed: {code}")
                if pair is not None:
                    pair.check_limits()
                elif network:
                    # The failed commit can raise the peak counter. The child
                    # verifies that the entire requested region stayed reserved.
                    peak = _read_limits(kernel, job).peak_job
                    if peak < (8 << 20) or peak > (256 << 20):
                        raise PilotError("Unexpected peak during rejected commit")
                    print(f"Excess commit denied, region still reserved. Recorded peak {peak}.")
                else:
                    peak = _verify_memory_peak(kernel, job)
                    print(f"Job peak {peak} bytes in allocation control.")
                listener.setblocking(False)
                try:
                    peer, _ = listener.accept()
                except BlockingIOError:
                    pass
                else:
                    peer.close()
                    raise PilotError("Unexpected loopback connection")
        if _winapi.WaitForSingleObject(info.process, 5000) != 0:
            raise PilotError("Job cleanup unconfirmed")


def _require_drop(work, destination, source, started):
    """Query the current probe window without writing host events to disk."""
    try:
        result = subprocess.run(
            [str(work / "drop.exe"), str(destination), str(source), str(started)],
            check=False, timeout=7, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise PilotError("Windows event query unavailable") from None
    if result.returncode:
        raise PilotError(f"Windows filtering evidence unconfirmed ({result.returncode})")
