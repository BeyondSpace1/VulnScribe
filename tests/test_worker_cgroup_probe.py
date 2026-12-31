import errno
import subprocess
import sys
import unittest
from unittest.mock import patch

from scripts import worker_cgroup_probe as probe


@unittest.skipUnless(sys.platform == "linux", "Linux only")
class ServiceTests(unittest.TestCase):
    def test_no_host_support(self):
        with (
            patch.object(probe.Path, "is_file", return_value=False),
            patch.object(probe.subprocess, "run") as run,
            self.assertRaises(probe.PilotError),
        ):
            probe.main()
        run.assert_not_called()

    def test_user_service_bounds(self):
        with (
            patch.object(probe.Path, "is_file", return_value=True),
            patch.object(probe.os, "geteuid", return_value=1000),
            patch.object(sys, "argv", ["probe"]),
            patch.object(probe.subprocess, "run") as run,
        ):
            probe.main()
        command = run.call_args.args[0]
        self.assertIn("--unit=vulnscribe-isolation-pilot.service", command)
        for arg in ("--user", "--collect", "TasksMax=1", "CPUQuota=25%", "MemoryMax=128M",
                    "MemorySwapMax=0", "NoNewPrivileges=yes", "RuntimeMaxSec=10"):
            self.assertIn(arg, command)
        self.assertTrue(run.call_args.kwargs["check"])

    def test_filter_in_disposable_process(self):
        subprocess.run([
            sys.executable, "-E", "-S", "-c",
            ("from scripts.worker_cgroup_probe import _access_checks, _memory_checks\n"
             "_access_checks()\nwith _memory_checks(): pass"),
        ], check=True, timeout=10, cwd=probe.Path(__file__).resolve().parents[1])

    def test_missing_filter_or_unrelated_failure_cannot_pass(self):
        for failure in (None, OSError(errno.ENOENT, "missing")):
            with (
                patch.object(probe, "_apply_limits"),
                patch.object(probe, "_restrict_child"),
                patch.object(probe.os, "open", side_effect=[42, failure if failure else 42]),
                patch.object(probe.os, "close"),
                patch.object(probe.socket, "socket"),
                self.assertRaises(probe.PilotError),
            ):
                probe._access_checks()
