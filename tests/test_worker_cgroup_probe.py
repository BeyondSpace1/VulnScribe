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
        for arg in ("--user", "--collect", "TasksMax=1", "CPUQuota=25%", "MemoryMax=128M",
                    "MemorySwapMax=0", "NoNewPrivileges=yes", "RuntimeMaxSec=10"):
            self.assertIn(arg, command)
        self.assertTrue(run.call_args.kwargs["check"])
