"""Native aggregate check for the bounded Linux broker v2 service only."""

import os
import secrets
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
from threading import Barrier, Event, Thread

from vulnscribe.security import worker_probe as worker


def _counter(leaf, name, key):
    rows = (leaf / name).read_text(encoding="ascii").splitlines()
    return int(dict(row.split() for row in rows)[key])


def _check_capacity(leaf, children):
    members = {int(pid) for pid in (leaf / "cgroup.procs").read_text().split()}
    if members != {os.getpid(), *(child.pid for child in children)}:
        raise worker.PilotError("Unexpected aggregate membership")
    if (leaf / "pids.current").read_text().strip() != "5":
        raise worker.PilotError("Full task budget unconfirmed")
    initial = _counter(leaf, "pids.events", "max")
    extra = Thread(target=lambda: None)
    try:
        extra.start()
    except RuntimeError:
        if _counter(leaf, "pids.events", "max") <= initial:
            raise worker.PilotError("No kernel task rejection evidence") from None
    else:
        extra.join()
        raise worker.PilotError("Sixth task accepted")


def _exchange(child, ready, release):
    job = secrets.token_hex(16)
    ready.wait(timeout=3)
    if not release.wait(timeout=4):
        raise worker.PilotError("Pressure check timed out")
    child.stdin.write(worker._frame(job, "ping"))
    child.stdin.close()
    if child.wait(timeout=3):
        raise worker.PilotError("Pressure worker failed")
    worker._decode(child.stdout.read(worker.MAX_FRAME + 5), "pong", job)


def _stop(child):
    if child.poll() is None:
        child.kill()
    child.wait(timeout=2)


def verify_pressure(leaf):
    baseline = int((leaf / "memory.current").read_text())
    ready = Barrier(3)
    release = Event()
    with ExitStack() as stack:
        children = []
        for _ in range(2):
            child = stack.enter_context(subprocess.Popen(
                [sys.executable, "-I", "-S", str(Path(worker.__file__).resolve())],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                close_fds=True, env={}, cwd="/", start_new_session=True,
            ))
            stack.callback(_stop, child)
            children.append(child)
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs = [pool.submit(_exchange, child, ready, release) for child in children]
            try:
                ready.wait(timeout=3)
                _check_capacity(leaf, children)
                initial = _counter(leaf, "cpu.stat", "nr_throttled")
                end = time.monotonic() + 0.8
                while time.monotonic() < end:
                    pass
                throttled = _counter(leaf, "cpu.stat", "nr_throttled") - initial
                growth = int((leaf / "memory.current").read_text()) - baseline
                if throttled <= 0 or growth <= 0:
                    raise worker.PilotError("Aggregate load unconfirmed")
            finally:
                release.set()
            for job in jobs:
                job.result()
    print(f"Broker v2 rejected task six, throttled {throttled} periods, memory +{growth} bytes")
