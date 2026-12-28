import ctypes as ct
import struct
import sys
import unittest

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

    @unittest.skipUnless(sys.platform == "win32", "Windows only")
    def test_restricted_suspended_child(self):
        self.assertEqual(ct.sizeof(worker._Startup), 104)
        worker.probe_restricted_child()
