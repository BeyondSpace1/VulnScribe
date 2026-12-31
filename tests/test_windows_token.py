import ctypes as ct
import os
import sys
import unittest
from unittest.mock import Mock, patch

from vulnscribe.security import windows_token as token


class TokenTests(unittest.TestCase):
    def setUp(self):
        self.api = Mock()
        self.kernel = Mock()
        self.flags = {20: 0, 26: 0, 29: 1}
        self.size = 4
        self.count = 0

        def acquire(process, access, out):
            self.assertEqual((process, access), (80, 8))
            out.contents.value = 96
            return True

        def query(handle, kind, value, capacity, length):
            if kind == 30:
                self.assertEqual(capacity, 8)
                value[0] = self.count
                length.contents.value = 8
                return True
            self.assertEqual((handle.value, capacity), (96, 4))
            value.contents.value = self.flags[kind]
            length.contents.value = self.size
            return True

        self.api.OpenProcessToken.side_effect = acquire
        self.api.GetTokenInformation.side_effect = query

    def inspect(self):
        token._inspect(self.api, self.kernel, 80)

    def test_restricted_snapshot_closes_only_token(self):
        self.inspect()
        self.kernel.CloseHandle.assert_called_once()
        self.assertEqual(self.kernel.CloseHandle.call_args.args[0].value, 96)
        self.assertEqual(self.api.GetTokenInformation.call_count, 4)

    def test_rejects_unsafe_flags(self):
        for kind, value in ((20, 1), (26, 1), (29, 0), (29, 2)):
            with (
                self.subTest(kind=kind, value=value),
                patch.dict(self.flags, {kind: value}),
                self.assertRaises(token.PilotError),
            ):
                self.inspect()
        self.assertEqual(self.kernel.CloseHandle.call_count, 4)

    def test_capabilities_refused(self):
        self.count = 1
        with self.assertRaisesRegex(token.PilotError, "capability"):
            self.inspect()
        self.kernel.CloseHandle.assert_called_once()

    def test_unrestricted(self):
        self.api.IsTokenRestricted.return_value = 0
        with self.assertRaises(token.PilotError):
            self.inspect()
        self.kernel.CloseHandle.assert_called_once()

    def test_unavailable(self):
        self.api.OpenProcessToken.side_effect = None
        self.api.OpenProcessToken.return_value = False
        with self.assertRaises(token.PilotError):
            self.inspect()
        self.kernel.CloseHandle.assert_not_called()

    def test_failed_or_short_query(self):
        self.size = 3
        with self.assertRaises(token.PilotError):
            self.inspect()
        self.api.GetTokenInformation.side_effect = None
        self.api.GetTokenInformation.return_value = False
        with self.assertRaises(token.PilotError):
            self.inspect()
        self.assertEqual(self.kernel.CloseHandle.call_count, 2)

    def test_cleanup_failure(self):
        self.kernel.CloseHandle.return_value = False
        with self.assertRaisesRegex(token.PilotError, "cleanup"):
            self.inspect()

    def test_platform_and_handle_guard(self):
        with patch.object(sys, "platform", "linux"), self.assertRaises(token.PilotError):
            token.check_worker_token(80)
        for invalid in (0, -1, True, 2**64 - 1):
            with patch.object(sys, "platform", "win32"), self.assertRaises(token.PilotError):
                token.check_worker_token(invalid)


@unittest.skipUnless(sys.platform == "win32" and ct.sizeof(ct.c_void_p) == 8, "Windows x64")
class NativeIdentityTests(unittest.TestCase):
    def test_ordinary_process_is_not_a_worker(self):
        kernel = ct.WinDLL("kernel32.dll", use_last_error=True)
        kernel.OpenProcess.argtypes = [ct.c_uint32, ct.c_int, ct.c_uint32]
        kernel.OpenProcess.restype = ct.c_void_p
        kernel.CloseHandle.argtypes = [ct.c_void_p]
        process = kernel.OpenProcess(0x1000, False, os.getpid())
        self.assertTrue(process)
        try:
            with self.assertRaisesRegex(token.PilotError, "Restricting SIDs required"):
                token.check_worker_token(process)
        finally:
            self.assertTrue(kernel.CloseHandle(process))
