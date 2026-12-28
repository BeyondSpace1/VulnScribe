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

    def test_filter_denies_external_access_in_disposable_child(self):
        script = """
import errno
import os
import runpy
import socket
import sys

restrict = runpy.run_path(sys.argv[1])["_restrict_child"]
restrict()
for operation in (lambda: os.open("/dev/null", os.O_RDONLY), socket.socket, os.fork):
    try:
        result = operation()
    except OSError as error:
        if error.errno != errno.EPERM:
            sys.exit(2)
    else:
        if operation is os.fork and result == 0:
            os._exit(3)
        sys.exit(4)
"""
        subprocess.run(
            [sys.executable, "-I", "-S", "-c", script, pilot.__file__],
            check=True, timeout=5, env={}, stdin=subprocess.DEVNULL,
        )

    def test_missing_filter_library_stops_setup(self):
        with (
            patch("ctypes.CDLL", side_effect=OSError("unavailable")),
            self.assertRaises(OSError),
        ):
            pilot._restrict_child()

    def test_deadline_reaps_child(self):
        children = []
        spawn = subprocess.Popen

        def record(*args, **kwargs):
            children.append(spawn(*args, **kwargs))
            return children[-1]

        with (
            patch.object(subprocess, "Popen", side_effect=record),
            patch.object(pilot.os, "killpg", wraps=pilot.os.killpg) as terminate,
            patch.object(pilot, "time", **{"monotonic.side_effect": [0, 6]}),
            self.assertRaisesRegex(pilot.PilotError, "deadline"),
        ):
            pilot.probe()
        self.assertEqual(len(children), 1)
        terminate.assert_called_once_with(children[0].pid, pilot.signal.SIGKILL)
        self.assertIsNotNone(children[0].returncode)
