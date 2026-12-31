"""Shared process admission checks also collected by the native Windows suite."""

import errno
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.worker_admission import PilotBusy, PilotError, _linux_slot, pilot_slot

CLIENT = """
from scripts.worker_admission import PilotBusy, pilot_slot
try:
    with pilot_slot():
        pass
except PilotBusy:
    raise SystemExit(23)
"""


class AdmissionTests(unittest.TestCase):
    def test_socket_denial_is_not_busy_or_success(self):
        with patch("scripts.worker_admission.socket") as sockets:
            sockets.socket.side_effect = OSError(errno.EPERM, "")
            with self.assertRaises(PilotError) as caught, _linux_slot():
                self.fail("unexpected admission")
            self.assertNotIsInstance(caught.exception, PilotBusy)

    @unittest.skipUnless(sys.platform in ("linux", "win32"), "Native pilot only")
    def test_process_contention_and_exception_recovery(self):
        def client():
            return subprocess.run(
                [sys.executable, "-E", "-S", "-c", CLIENT],
                cwd=Path(__file__).resolve().parents[1], timeout=10, check=False,
            ).returncode

        with self.assertRaisesRegex(RuntimeError, "simulate cancellation"), pilot_slot():
            self.assertEqual(client(), 23)
            raise RuntimeError("simulate cancellation")
        self.assertEqual(client(), 0)

    @unittest.skipUnless(sys.platform == "linux", "Linux file reservation")
    def test_installation_lock_release_and_failure(self):
        from scripts.worker_admission import _installation_slot

        with _installation_slot(), self.assertRaises(PilotBusy), _installation_slot():
            self.fail("duplicate lock")
        with _installation_slot():
            pass
        with patch("fcntl.flock", side_effect=OSError(errno.EPERM, "")):
            with self.assertRaises(PilotError) as caught, _installation_slot():
                self.fail("unverified admission")
            self.assertNotIsInstance(caught.exception, PilotBusy)
