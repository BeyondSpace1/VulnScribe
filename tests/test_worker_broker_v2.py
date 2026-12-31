import os
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from scripts import worker_broker_v2 as broker
from scripts import worker_pressure_v2 as pressure


class BrokerTests(unittest.TestCase):
    def test_limits(self):
        valid = {
            "cgroup.type": "domain", "cgroup.procs": str(os.getpid()),
            "pids.max": "5", "pids.current": "1", "memory.swap.max": "0",
            "memory.max": "335544320", "cpu.max": "50000 100000",
            "memory.events": "max 0\noom 0\noom_kill 0",
        }
        broker._check_limits(valid.__getitem__)
        for key, value in (
            ("cgroup.type", "threaded"), ("cgroup.procs", "0"),
            ("pids.max", "6"), ("pids.current", "2"), ("memory.swap.max", "1"),
            ("memory.max", "335544321"), ("cpu.max", "50001 100000"),
            ("cpu.max", "max 100000"), ("memory.events", "max 0\noom 0"),
            ("memory.events", "max 0\noom 0\noom_kill 1"),
        ):
            with self.subTest(key=key), self.assertRaises(broker.PilotError):
                broker._check_limits({**valid, key: value}.__getitem__)

    def test_no_dispatch_without_accounting(self):
        with (
            patch.object(broker, "_inspect", side_effect=broker.PilotError),
            patch.object(broker, "probe") as probe,
            self.assertRaises(broker.PilotError),
        ):
            broker._batch()
        probe.assert_not_called()

    @unittest.skipUnless(sys.platform == "linux", "Linux transport")
    def test_real_pair_with_simulated_accounting(self):
        with TemporaryDirectory() as folder:
            leaf = Path(folder)
            (leaf / "pids.current").write_text("1")
            with patch.object(broker, "_inspect", return_value=leaf) as inspect:
                self.assertEqual(broker._batch(), 2)
                self.assertEqual(inspect.call_count, 2)

    def test_failure_and_cancellation_still_check_idle(self):
        leaf = Path("fixture")
        for error in (broker.PilotError, KeyboardInterrupt):
            with (
                self.subTest(error=error),
                patch.object(broker, "_inspect", return_value=leaf),
                patch.object(broker, "probe", side_effect=error),
                patch.object(broker, "_confirm_idle") as idle,
            ):
                with self.assertRaises(error):
                    broker._batch()
                idle.assert_called_once_with(leaf)

    def test_residual_tasks_after_failure_take_priority(self):
        with TemporaryDirectory() as folder:
            leaf = Path(folder)
            (leaf / "pids.current").write_text("2")
            with (
                patch.object(broker, "_inspect", return_value=leaf),
                patch.object(broker, "probe", side_effect=RuntimeError),
                patch.object(broker.time, "monotonic", side_effect=[0, 1]),
                self.assertRaisesRegex(broker.PilotError, "cleanup unconfirmed"),
            ):
                broker._batch()

    def test_bad_reply_or_cleanup_never_reports_success(self):
        with TemporaryDirectory() as folder:
            leaf = Path(folder)
            for tasks in ("1", "2"):
                (leaf / "pids.current").write_text(tasks)
                with (
                    patch.object(broker, "_inspect", return_value=leaf),
                    patch.object(broker, "probe", return_value=(0, 0)),
                    patch.object(broker.time, "monotonic", side_effect=[0, 1]),
                    self.assertRaises(broker.PilotError),
                ):
                    broker._batch()

    @unittest.skipUnless(sys.platform == "linux", "Linux service")
    def test_launcher(self):
        with (
            patch.object(broker.os, "geteuid", return_value=1000),
            patch.object(sys, "argv", ["pilot"]),
            patch.object(broker.subprocess, "run") as run,
        ):
            broker.main()
        command = run.call_args.args[0]
        for flag in ("TasksMax=5", "MemoryMax=320M", "CPUQuota=50%", "MemorySwapMax=0",
                     "NoNewPrivileges=yes", "KillMode=control-group", "RuntimeMaxSec=15"):
            self.assertIn(flag, command)
        self.assertTrue(run.call_args.kwargs["check"])

    @unittest.skipUnless(sys.platform == "linux", "Linux service")
    def test_unavailable_service_never_falls_back(self):
        with (
            patch.object(broker.os, "geteuid", return_value=1000),
            patch.object(sys, "argv", ["pilot"]),
            patch.object(broker.subprocess, "run", side_effect=OSError),
            patch.object(broker, "_batch") as batch,
            self.assertRaises(broker.PilotError),
        ):
            broker.main()
        batch.assert_not_called()

    def test_task_failure_requires_kernel_evidence(self):
        with TemporaryDirectory() as folder:
            leaf = Path(folder)
            pid = os.getpid()
            children = [Mock(pid=pid + 1), Mock(pid=pid + 2)]
            (leaf / "cgroup.procs").write_text(f"{pid}\n{pid + 1}\n{pid + 2}")
            (leaf / "pids.current").write_text("5")
            with (
                patch.object(pressure, "Thread") as thread,
                patch.object(pressure, "_counter", side_effect=[3, 3, 3, 4]),
            ):
                thread.return_value.start.side_effect = RuntimeError
                with self.assertRaisesRegex(broker.PilotError, "kernel task rejection"):
                    pressure._check_capacity(leaf, children)
                pressure._check_capacity(leaf, children)

    @unittest.skipUnless(sys.platform == "linux", "Linux service")
    def test_each_failed_exercise_checks_idle_before_release(self):
        for index in (1, 2):
            for error in (RuntimeError, KeyboardInterrupt):
                with (
                    self.subTest(index=index, error=error),
                    patch.object(broker.os, "geteuid", return_value=1000),
                    patch.object(sys, "argv", ["pilot", "--verify"]),
                    patch.object(broker, "pilot_slot") as slot,
                    patch.object(broker, "_inspect", return_value=Path("fixture")),
                    patch.object(broker, "_confirm_idle") as idle,
                    patch.object(broker, "_batch") as batch,
                    patch("scripts.worker_peers_v2.verify_peers") as peers,
                    patch("scripts.worker_pressure_v2.verify_pressure") as pressure,
                ):
                    idle.side_effect = lambda _: slot.return_value.__exit__.assert_not_called()
                    (peers if index == 1 else pressure).side_effect = error
                    with self.assertRaises(error):
                        broker.main()
                    self.assertEqual(idle.call_count, index)
                    batch.assert_not_called()
