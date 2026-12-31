import sys
import unittest
from unittest.mock import patch

from scripts.worker_pilot import PilotError, run_pilot


class PilotTests(unittest.TestCase):
    def test_reject_unknown_mismatch_and_payload(self):
        with patch.object(sys, "platform", "other"):
            for value in ("other", "linux", "win32", {"target": "fixture"}):
                with self.assertRaises(PilotError):
                    run_pilot(value)

    def test_failure_propagates_and_reentry_is_rejected(self):
        def nested():
            with self.assertRaisesRegex(PilotError, "already active"):
                run_pilot("linux")
            raise PilotError("control unavailable")

        with (
            patch("scripts.worker_cgroup_probe._exercise") as exercise,
            patch.object(sys, "platform", "linux"),
        ):
            exercise.side_effect = nested
            with self.assertRaisesRegex(PilotError, "control unavailable"):
                run_pilot("linux")
            exercise.side_effect = None
            self.assertEqual(run_pilot("linux"), "cgroup-limits")
            self.assertEqual(exercise.call_count, 2)

    def test_fixed_windows_options(self):
        with (
            patch("scripts.windows_appcontainer_probe.probe_appcontainer") as probe,
            patch.object(sys, "platform", "win32"),
        ):
            self.assertEqual(run_pilot("win32"), "appcontainer-denials")
            probe.assert_called_once_with(exercise=True, network=True)
