"""Confirm cleanup independently of the controller's Python exit handlers."""

import multiprocessing
import sys
import unittest
from unittest.mock import Mock, call


def _controller(channel):
    from scripts.windows_appcontainer_probe import _profile

    with _profile():
        (guard,) = multiprocessing.active_children()
        channel.send_bytes(guard.pid.to_bytes(4, "little"))
        channel.recv_bytes(1)


@unittest.skipUnless(sys.platform == "win32", "Windows required")
class ProfileTests(unittest.TestCase):
    def test_profile_helper_outlives_abrupt_controller_exit(self):
        import _winapi as win

        ctx = multiprocessing.get_context("spawn")
        observer, child = ctx.Pipe()
        with observer, child:
            controller = ctx.Process(target=_controller, args=(child,))
            controller.start()
            child.close()
            try:
                self.assertTrue(observer.poll(25))
                pid = int.from_bytes(observer.recv_bytes(4), "little")
                handle = win.OpenProcess(0x00101000, False, pid)
                try:
                    self.assertEqual(win.WaitForSingleObject(handle, 0), win.WAIT_TIMEOUT)
                    controller.terminate()
                    controller.join(5)
                    self.assertIsNotNone(controller.exitcode)
                    self.assertNotEqual(controller.exitcode, 0)
                    self.assertEqual(win.WaitForSingleObject(handle, 10000), 0)
                    self.assertEqual(win.GetExitCodeProcess(handle), 0)
                finally:
                    win.CloseHandle(handle)
            finally:
                observer.close()
                controller.join(5)
                if controller.is_alive():
                    controller.terminate()
                    controller.join(5)
                controller.close()


class ProfileTimeoutTests(unittest.TestCase):
    def test_hung_guard_never_confirms_cleanup(self):
        from scripts.windows_appcontainer_probe import PilotError, _finish_profile

        guard = Mock(exitcode=None)
        guard.terminate.side_effect = lambda: setattr(guard, "exitcode", 1)
        with self.assertRaisesRegex(PilotError, "timed out"):
            _finish_profile(guard)
        guard.terminate.assert_called_once_with()
        self.assertEqual(guard.join.call_args_list, [call(10), call(5)])
        guard.close.assert_called_once_with()
