"""Fixed synthetic checks only. Linux callers must already be in the bounded service."""

import sys
from threading import Lock

from vulnscribe.security.worker_probe import PilotError

_active = Lock()


def run_pilot(expected_platform: str) -> str:
    """Report the completed exercise only after the native adapter returns."""
    if type(expected_platform) is not str or expected_platform != sys.platform:
        raise PilotError("Pilot platform mismatch")
    if not _active.acquire(blocking=False):
        raise PilotError("Pilot already active in this process")
    try:
        if expected_platform == "linux":
            from scripts.worker_cgroup_probe import _exercise

            _exercise()
            return "cgroup-limits"
        if expected_platform == "win32":
            from scripts.windows_appcontainer_probe import probe_appcontainer

            probe_appcontainer(exercise=True, network=True)
            return "appcontainer-denials"
        raise PilotError("Unsupported pilot platform")
    finally:
        _active.release()
