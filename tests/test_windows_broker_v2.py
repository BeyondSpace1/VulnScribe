import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from scripts import windows_broker_v2 as broker


class BudgetTests(unittest.TestCase):
    def test_controller_death_requires_both_exits(self):
        for waits, codes, success in (
            ([258, 258, 0, 0], [71, 0], True),
            ([0], [], False),
            ([258, 0], [], False),
            ([258, 258, 258], [], False),
            ([258, 258, 0], [1], False),
            ([258, 258, 0, 258], [71], False),
            ([258, 258, 0, 0], [71, 13], False),
        ):
            with self.subTest(waits=waits, codes=codes):
                win = Mock(WAIT_TIMEOUT=258)
                win.WaitForSingleObject.side_effect = waits
                win.GetExitCodeProcess.side_effect = codes
                if success:
                    broker._check_death(win, 100, 200)
                    win.TerminateProcess.assert_called_once_with(100, 71)
                else:
                    with self.assertRaises(broker.PilotError):
                        broker._check_death(win, 100, 200)

    def test_each_budget_field_required(self):
        limits = broker.jobs._Limits()
        limits.basic.flags = 0x230A
        limits.basic.active = 2
        limits.basic.process_time = 20_000_000
        limits.process_memory = 48 << 20
        limits.job_memory = 56 << 20
        broker._validate(limits)
        for obj, name in (
            (limits.basic, "flags"), (limits.basic, "active"),
            (limits.basic, "process_time"), (limits, "process_memory"), (limits, "job_memory"),
        ):
            original = getattr(obj, name)
            setattr(obj, name, original + 1)
            with self.subTest(field=name), self.assertRaises(broker.PilotError):
                broker._validate(limits)
            setattr(obj, name, original)

    def test_peer_paths_and_exact_owner_writes(self):
        with TemporaryDirectory() as folder:
            files = broker._PeerFiles(Path(folder))
            first, second = files.arguments(0), files.arguments(1)
            self.assertNotEqual(first[0], first[1])
            self.assertEqual(first[:2], second[1::-1])
            with self.assertRaises(broker.PilotError):
                files.arguments(-1)
            with self.assertRaises(broker.PilotError):
                files.verify()
            Path(first[0]).write_bytes(b"a")
            Path(second[0]).write_bytes(b"bx")
            with self.assertRaises(broker.PilotError):
                files.verify()
            Path(second[0]).write_bytes(b"b")
            files.verify()

    def test_duplicate_identity_rejects_both(self):
        pair = broker._ContainerPair(None, None)
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs = [pool.submit(pair.admit, b"same") for _ in range(2)]
            for job in jobs:
                with self.assertRaises(broker.PilotError):
                    job.result(timeout=3)

    def test_policy_failure_blocks_both(self):
        with patch.object(broker, "_verify", side_effect=broker.PilotError):
            pair = broker._ContainerPair(None, None)
            with ThreadPoolExecutor(max_workers=2) as pool:
                jobs = [pool.submit(pair.admit, sid) for sid in (b"a", b"b")]
                for job in jobs:
                    with self.assertRaises(broker.PilotError):
                        job.result(timeout=3)

    @unittest.skipUnless(sys.platform == "win32", "Windows x64 required")
    def test_two_containers_share_one_job(self):
        broker.verify_containers()

    @unittest.skipUnless(sys.platform == "win32", "Windows x64 required")
    def test_native_aggregate_rejection_and_recovery(self):
        broker.verify()
