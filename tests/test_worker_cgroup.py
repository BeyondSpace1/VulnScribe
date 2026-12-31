import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from vulnscribe.security.worker_preflight import PilotError, check_cgroup


class CgroupTests(unittest.TestCase):
    def setUp(self):
        self.child = Mock(pid=123)
        self.child.poll.return_value = None
        self.path = Path("/sys/fs/cgroup/pilot")
        self.files = {
            "cgroup.type": "domain", "cgroup.procs": "123", "pids.max": "1",
            "memory.max": "134217728", "memory.swap.max": "0", "cpu.max": "50000 100000",
        }

    def inspect(self):
        def read(path, encoding):
            return self.files[path.name]

        with (
            patch("sys.platform", "linux"),
            patch.object(Path, "resolve", return_value=self.path),
            patch.object(Path, "read_text", read),
        ):
            check_cgroup(self.child, self.path)

    def test_bounded_leaf(self):
        self.inspect()
        self.files["memory.max"] = "67108864"
        self.inspect()

    def test_reject_limits_and_membership(self):
        for key, value in (
            ("memory.max", "max"), ("memory.max", "134217729"), ("memory.swap.max", "1"),
            ("cpu.max", "100001 100000"), ("cpu.max", "max 100000"), ("cpu.max", "1"),
            ("pids.max", "2"), ("cgroup.procs", "123\n124"), ("cgroup.type", "threaded"),
        ):
            with (
                self.subTest(key=key, value=value),
                patch.dict(self.files, {key: value}),
                self.assertRaises(PilotError),
            ):
                self.inspect()

    def test_exit_during_inspection(self):
        self.child.poll.side_effect = [None, 0]
        with self.assertRaises(PilotError):
            self.inspect()
