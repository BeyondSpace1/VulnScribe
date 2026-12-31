import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event
from unittest.mock import Mock, patch

from vulnscribe.security import worker_probe as pilot


class AdmissionTests(unittest.TestCase):
    def test_service_never_falls_back(self):
        from vulnscribe.services import IsolationUnavailable, ScanService

        registry = Mock()
        service = ScanService(registry, max_concurrent=1, require_isolation=True)
        for scan in (service.scan_code, service.scan_http):
            with (
                patch("vulnscribe.services.code_target"),
                patch("vulnscribe.services.http_target"),
                self.assertRaises(IsolationUnavailable),
            ):
                scan(Mock())
        registry.run.assert_not_called()
        with self.assertRaises(ValueError):
            ScanService(require_isolation=0)

    def test_invalid_sizes_do_not_spawn(self):
        with patch.object(pilot.subprocess, "Popen") as spawn:
            for size in (-1, 257, False, "128"):
                with self.assertRaises(pilot.PilotError):
                    pilot.probe(frame_size=size)
            spawn.assert_not_called()

    @unittest.skipUnless(sys.platform == "linux", "Linux transport")
    def test_two_children_reject_third_then_recover(self):
        ready = Barrier(3, timeout=5)
        release = Event()
        children = []
        spawn = pilot.subprocess.Popen

        def hold(*args, **kwargs):
            child = spawn(*args, **kwargs)
            children.append(child)
            try:
                ready.wait()
                release.wait(5)
                return child
            except BaseException:
                child.kill()
                child.communicate()
                raise

        with (
            patch.object(pilot.subprocess, "Popen", side_effect=hold),
            ThreadPoolExecutor(max_workers=2) as pool,
        ):
            jobs = [pool.submit(pilot.probe, frame_size=n) for n in (128, 256)]
            try:
                ready.wait()
                with self.assertRaisesRegex(pilot.PilotError, "capacity"):
                    pilot.probe()
            finally:
                release.set()
            self.assertEqual([j.result()[0] for j in jobs], [132, 260])
        self.assertEqual(len(children), 2)
        for child in children:
            self.assertEqual(child.returncode, 0)
            self.assertTrue(child.stdin.closed and child.stdout.closed)
        pilot.probe()
