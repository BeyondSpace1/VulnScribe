import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from scripts import windows_broker_v2 as broker


class BudgetTests(unittest.TestCase):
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
