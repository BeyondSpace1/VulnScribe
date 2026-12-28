import sys
import unittest
from unittest.mock import patch

from vulnscribe.security import worker_probe


@unittest.skipUnless(sys.platform == "linux", "Linux probe")
class WorkerLimitTests(unittest.TestCase):
    def test_preserves_stricter_inherited_limits(self):
        import resource

        with (
            patch.object(resource, "getrlimit", side_effect=[
                (-1, -1), (0, 0), (1, 3), (1, 1),
                (-1, -1), (128 << 20, 128 << 20), (12, 14), (12, 12),
            ]),
            patch.object(resource, "setrlimit") as apply,
        ):
            worker_probe._apply_limits()
        self.assertEqual([call.args[1] for call in apply.call_args_list], [
            (0, 0), (1, 1), (128 << 20, 128 << 20), (12, 12),
        ])

    def test_readback_mismatch_stops_setup(self):
        import resource

        with (
            patch.object(resource, "getrlimit", return_value=(1, 1)),
            patch.object(resource, "setrlimit"),
            self.assertRaisesRegex(worker_probe.PilotError, "verification failed"),
        ):
            worker_probe._apply_limits()

    def test_measurement_has_resource_data(self):
        from scripts.worker_benchmark import _fresh

        row = _fresh()
        self.assertGreater(row["wall_ms"], 0)
        self.assertGreater(row["cpu_ms"], 0)
        self.assertGreater(row["peak_rss_kib"], 0)
        self.assertGreater(row["end_ns"], row["start_ns"])
