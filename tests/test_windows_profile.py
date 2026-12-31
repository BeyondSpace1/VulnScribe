"""Confirm cleanup independently of the controller's Python exit handlers."""

import multiprocessing
import sys
import unittest
from unittest.mock import Mock, call, patch


def _controller(channel):
    from scripts.windows_appcontainer_probe import _profile_lease

    with _profile_lease() as (_, watcher):
        (guard,) = multiprocessing.active_children()
        channel.send_bytes(guard.pid.to_bytes(4, "little") + watcher.to_bytes(4, "little"))
        channel.recv_bytes(1)


@unittest.skipUnless(sys.platform == "win32", "Windows required")
class ProfileTests(unittest.TestCase):
    def test_profile_helper_outlives_abrupt_controller_exit(self):
        self._exercise(False)

    def test_cleanup_after_controller_and_helper_loss(self):
        self._exercise(True)

    def _exercise(self, stop_helper):
        import _winapi as win

        ctx = multiprocessing.get_context("spawn")
        observer, child = ctx.Pipe()
        with observer, child:
            controller = ctx.Process(target=_controller, args=(child,))
            controller.start()
            child.close()
            try:
                self.assertTrue(observer.poll(25))
                message = observer.recv_bytes(8)
                pid = int.from_bytes(message[:4], "little")
                watcher = int.from_bytes(message[4:], "little")
                handle = win.OpenProcess(0x00101000, False, watcher if stop_helper else pid)
                try:
                    self.assertEqual(win.WaitForSingleObject(handle, 0), win.WAIT_TIMEOUT)
                    if stop_helper:
                        helper = win.OpenProcess(0x00100001, False, pid)
                        try:
                            win.TerminateProcess(helper, 72)
                            self.assertEqual(win.WaitForSingleObject(helper, 5000), 0)
                        finally:
                            win.CloseHandle(helper)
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
        self.assertEqual(guard.join.call_args_list, [call(30), call(5)])
        guard.close.assert_called_once_with()

    def test_failed_watcher_start_retries_cleanup_without_admission(self):
        from scripts import windows_appcontainer_probe as pilot

        watcher = Mock(exitcode=1)
        with (
            patch.object(pilot, "_delete_profile") as delete,
            self.assertRaises(pilot.PilotError),
        ):
            pilot._finish_profile(watcher, fallback="fixture")
        watcher.close.assert_called_once_with()
        delete.assert_called_once_with("fixture", retry=True)

    def test_controller_allows_nested_watcher_timeout_and_deletion(self):
        from scripts import windows_appcontainer_probe as pilot

        helper = Mock(exitcode=None)
        watcher = Mock(exitcode=None)
        watcher.terminate.side_effect = lambda: setattr(watcher, "exitcode", 1)

        def finish_inner(timeout):
            with self.assertRaisesRegex(pilot.PilotError, "timed out"):
                pilot._finish_profile(watcher, fallback="fixture")
            elapsed = sum(item.args[0] for item in watcher.join.call_args_list) + 5
            self.assertGreater(timeout, elapsed)
            helper.exitcode = 1

        helper.join.side_effect = finish_inner
        with (
            patch.object(pilot, "_delete_profile") as delete,
            self.assertRaisesRegex(pilot.PilotError, "unconfirmed"),
        ):
            pilot._finish_profile(helper)
        helper.terminate.assert_not_called()
        delete.assert_called_once_with("fixture", retry=True)
