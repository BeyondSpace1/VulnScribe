"""Native Windows pilot and drop evidence tests."""

import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.windows_appcontainer_probe import _require_drop, probe_appcontainer
from scripts.worker_pilot import run_pilot
from vulnscribe.security.worker_probe import PilotError


class DropEvidenceTests(unittest.TestCase):
    def test_exact_query_arguments(self):
        with patch("scripts.windows_appcontainer_probe.subprocess.run") as run:
            run.return_value.returncode = 0
            _require_drop(Path("work"), 1234, 5678, 999)
            self.assertEqual(run.call_args.args[0][1:], ["1234", "5678", "999"])
            self.assertEqual(run.call_args.kwargs["timeout"], 7)

    def test_missing_evidence_or_error_stops_probe(self):
        with patch("scripts.windows_appcontainer_probe.subprocess.run") as run:
            for status in (12, 13, 14, 15, 16, 17):
                run.return_value.returncode = status
                with self.assertRaises(PilotError):
                    _require_drop(Path("work"), 1234, 5678, 999)
            for failure in (OSError(), subprocess.TimeoutExpired("drop", 7)):
                run.side_effect = failure
                with self.assertRaises(PilotError):
                    _require_drop(Path("work"), 1234, 5678, 999)


@unittest.skipUnless(sys.platform == "win32", "Windows only")
class AppContainerTests(unittest.TestCase):
    def test_suspended_appcontainer_identity(self):
        probe_appcontainer()

    def test_file_denials(self):
        probe_appcontainer(exercise=True)

    def test_loopback_denial(self):
        self.assertEqual(run_pilot("win32"), "appcontainer-denials")
