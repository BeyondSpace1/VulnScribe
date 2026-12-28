import subprocess
import sys
import unittest
from unittest.mock import patch

from vulnscribe.security import worker_probe as pilot

JOB = "a" * 32


class ProtocolTests(unittest.TestCase):
    def test_invalid_frames(self):
        valid = pilot._frame(JOB, "pong")
        self.assertEqual(pilot._decode(valid, "pong", JOB), JOB)
        for bad in (
            b"", valid[:-1], valid + valid, pilot._frame(JOB, "ping"),
            pilot._frame("b" * 32, "pong"), (pilot.MAX_FRAME + 1).to_bytes(4, "big"),
        ):
            with self.assertRaises(pilot.PilotError):
                pilot._decode(bad, "pong", JOB)

    def test_invalid_schema(self):
        raw = pilot._frame(JOB, "pong")[4:]
        for body in (
            b"\xff", b"null", b"[]", raw.replace(b": 1", b": true"),
            raw.replace(b": 1", b": 2"), b'{"v":1,' + raw[1:],
            b'{"extra":1,' + raw[1:],
        ):
            with self.assertRaises(pilot.PilotError):
                pilot._decode(len(body).to_bytes(4, "big") + body, "pong", JOB)

    def test_no_real_work_even_with_controllers(self):
        with (
            patch.object(sys, "platform", "linux"),
            patch.object(pilot.Path, "read_text", return_value="cpu memory pids"),
            self.assertRaisesRegex(pilot.PilotError, "unverified"),
        ):
            pilot.require_confinement()

    def test_missing_controllers(self):
        with (
            patch.object(sys, "platform", "linux"),
            patch.object(pilot.Path, "read_text", side_effect=OSError),
            self.assertRaisesRegex(pilot.PilotError, "unavailable"),
        ):
            pilot.require_confinement()


@unittest.skipUnless(sys.platform == "linux", "Linux transport pilot")
class LinuxTests(unittest.TestCase):
    def test_fixed_child_round_trip(self):
        pilot.probe()

    def test_deadline_reaps_child(self):
        children = []
        spawn = subprocess.Popen

        def record(*args, **kwargs):
            children.append(spawn(*args, **kwargs))
            return children[-1]

        with (
            patch.object(subprocess, "Popen", side_effect=record),
            patch.object(pilot, "time", **{"monotonic.side_effect": [0, 6]}),
            self.assertRaisesRegex(pilot.PilotError, "deadline"),
        ):
            pilot.probe()
        self.assertEqual(len(children), 1)
        self.assertIsNotNone(children[0].returncode)
