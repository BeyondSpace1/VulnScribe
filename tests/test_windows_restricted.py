import ctypes as ct
import struct
import sys
import unittest
from unittest.mock import Mock

from vulnscribe.security import windows_restricted as worker


class RestrictedTests(unittest.TestCase):
    def test_allowed_and_disabled_privileges(self):
        raw = struct.pack("<IQIQI", 2, 17, 2, 18, 0)
        worker._check_privileges(raw, len(raw), 17)

    def test_unexpected_privilege_or_bad_size(self):
        raw = struct.pack("<IQI", 1, 18, 2)
        for size in (0, 4, len(raw), len(raw) + 1):
            with self.assertRaises(worker.PilotError):
                worker._check_privileges(raw, size, 17)

    def test_exact_sid_and_bounds(self):
        raw = ct.create_string_buffer(64)
        groups = worker._Groups.from_buffer(raw)
        groups.count = 1
        groups.first.sid = ct.addressof(raw) + 32
        raw[32:48] = b"a" * 16
        worker._verify_sid(raw, 48, b"a" * 16)
        for size, expected in ((47, b"a"), (48, b"b"), (65, b"a")):
            with self.assertRaises(worker.PilotError):
                worker._verify_sid(raw, size, expected * 16)
        groups.count = 2
        with self.assertRaises(worker.PilotError):
            worker._verify_sid(raw, 48, b"a" * 16)

    def test_missing_or_truncated_directory(self):
        for result in (0, 32768, 32769):
            with self.assertRaises(worker.PilotError):
                worker._directory(Mock(return_value=result))

    def test_cleanup_requires_confirmed_exit(self):
        win = Mock(WAIT_TIMEOUT=258)
        win.WaitForSingleObject.side_effect = [258, 258]
        with self.assertRaises(worker.PilotError):
            worker._cleanup(win, 80)
        win.TerminateProcess.assert_called_once_with(80, 1)
        win.WaitForSingleObject.side_effect = [0]
        worker._cleanup(win, 80)
        win.TerminateProcess.assert_called_once_with(80, 1)

    @unittest.skipUnless(sys.platform == "win32", "Windows only")
    def test_restricted_suspended_child(self):
        self.assertEqual(ct.sizeof(worker._Startup), 104)
        worker.probe_restricted_child()
