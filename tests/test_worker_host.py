import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from scripts.worker_admission import PilotBusy, PilotError, host_slot


@unittest.skipUnless(sys.platform == "linux", "Linux lock")
class HostTests(unittest.TestCase):
    def test_host_lock_fails_closed(self):
        import fcntl

        for uid, mode, links in ((1000, 0o100444, 1), (0, 0o100644, 1),
                                 (0, 0o040444, 1), (0, 0o100444, 2)):
            info = SimpleNamespace(st_uid=uid, st_mode=mode, st_nlink=links)
            with (
                patch("os.open", return_value=77),
                patch("os.close") as close,
                patch("os.fstat", return_value=info),
                patch.object(fcntl, "flock") as lock,
                self.assertRaises(PilotError),
                host_slot(),
            ):
                self.fail("untrusted lock")
            close.assert_called_once_with(77)
            lock.assert_not_called()

    def test_missing_host_lock_is_not_contention(self):
        with (
            patch("os.open", side_effect=FileNotFoundError),
            self.assertRaises(PilotError) as error,
            host_slot(),
        ):
            self.fail("missing host lock")
        self.assertNotIsInstance(error.exception, PilotBusy)
