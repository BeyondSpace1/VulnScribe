import ctypes as ct
import sys
import unittest
from unittest.mock import Mock, patch

from vulnscribe.security import windows_job as job


def readback(handle, kind, pointer, size, length):
    limits = pointer.contents
    limits.basic.flags = 0x220A
    limits.basic.active = 1
    limits.basic.process_time = 20_000_000
    limits.job_memory = 134_217_728
    length.contents.value = size
    return True


class WindowsJobTests(unittest.TestCase):
    def setUp(self):
        self.api = Mock()
        self.api.CreateJobObjectW.return_value = 42
        self.api.QueryInformationJobObject.side_effect = readback

    def test_configuration(self):
        job._configure(self.api)
        self.api.CreateJobObjectW.assert_called_once_with(None, None)
        handle, kind, pointer, size = self.api.SetInformationJobObject.call_args.args
        self.assertEqual((handle, kind, size), (42, 9, ct.sizeof(job._Limits)))
        requested = pointer.contents
        self.assertEqual(requested.basic.flags, 0x220A)
        self.assertEqual(requested.basic.active, 1)
        self.assertEqual(requested.basic.process_time, 20_000_000)
        self.assertEqual(requested.job_memory, 134_217_728)
        self.api.CloseHandle.assert_called_once_with(42)

    def test_memory_peak_requires_verified_limits_and_bounded_usage(self):
        for peak in (0, (8 << 20) - 1, 8 << 20, 128 << 20, (128 << 20) + 1):
            def measured(handle, kind, pointer, size, length, value=peak):
                pointer.contents.peak_job = value
                return readback(handle, kind, pointer, size, length)

            self.api.QueryInformationJobObject.side_effect = measured
            if (8 << 20) <= peak <= (128 << 20):
                self.assertEqual(job._verify_memory_peak(self.api, 42), peak)
            else:
                with self.assertRaises(job.PilotError):
                    job._verify_memory_peak(self.api, 42)

    def test_no_handle(self):
        self.api.CreateJobObjectW.return_value = None
        with self.assertRaises(job.PilotError):
            job._configure(self.api)
        self.api.CloseHandle.assert_not_called()

    def test_api_failures(self):
        for method in ("SetInformationJobObject", "QueryInformationJobObject", "CloseHandle"):
            api = Mock()
            api.CreateJobObjectW.return_value = 42
            api.QueryInformationJobObject.side_effect = readback
            getattr(api, method).side_effect = None
            getattr(api, method).return_value = False
            with self.assertRaises(job.PilotError):
                job._configure(api)
            api.CloseHandle.assert_called_once_with(42)

    def test_missing_kill_flag(self):
        def mismatch(*args):
            readback(*args)
            args[2].contents.basic.flags &= ~0x2000
            return True

        self.api.QueryInformationJobObject.side_effect = mismatch
        with self.assertRaisesRegex(job.PilotError, "mismatch"):
            job._configure(self.api)
        self.api.CloseHandle.assert_called_once_with(42)

    def test_platform_gate_or_native_probe(self):
        if sys.platform == "win32" and ct.sizeof(ct.c_void_p) == 8:
            job.probe()
        else:
            with self.assertRaises(job.PilotError):
                job.probe()


class JobProcessTests(unittest.TestCase):
    def test_assignment_failure(self):
        api = Mock()
        api.AssignProcessToJobObject.return_value = False
        with self.assertRaisesRegex(job.PilotError, "assignment"):
            job._assign(api, 1, 2)
        api.IsProcessInJob.assert_not_called()

    def test_unconfirmed_membership(self):
        api = Mock()
        with self.assertRaisesRegex(job.PilotError, "membership"):
            job._assign(api, 1, 2)

    @unittest.skipUnless(sys.platform == "win32", "Windows only")
    def test_assigned_process_exits(self):
        job.probe_process(resume=True)

    @unittest.skipUnless(sys.platform == "win32", "Windows only")
    def test_close_terminates_suspended_process(self):
        job.probe_process(resume=False)

    def test_creation_attributes_keep_job_and_optional_identity(self):
        from vulnscribe.security.windows_restricted import _startup

        def initialize(buffer, count, flags, size):
            ct.cast(size, ct.POINTER(ct.c_size_t)).contents.value = 512
            return buffer is not None

        self.api = Mock()
        self.api.InitializeProcThreadAttributeList.side_effect = initialize
        for security in (None, ct.c_uint32(7)):
            self.api.reset_mock()
            with _startup(self.api, 42, security):
                calls = self.api.UpdateProcThreadAttribute.call_args_list
                expected = [0x2000D] if security is None else [0x2000D, 0x20009]
                self.assertEqual([call.args[2] for call in calls], expected)
                self.assertEqual(calls[0].args[3][0], 42)
                self.api.DeleteProcThreadAttributeList.assert_not_called()
            self.api.DeleteProcThreadAttributeList.assert_called_once()

    def test_quota_only_classified_at_creation(self):
        from vulnscribe.security import windows_restricted as worker

        kernel = Mock()
        kernel.CreateProcessW.return_value = False
        with (
            patch.dict(worker.os.environ, {"SystemRoot": "fixture"}),
            patch.object(worker, "_startup") as startup,
            patch.object(ct, "get_last_error", return_value=1816, create=True),
        ):
            startup.return_value.__enter__.side_effect = OSError(1816, "setup")
            with self.assertRaises(OSError):
                worker._spawn_suspended(kernel, 42, "fixture", "fixture")
            kernel.CreateProcessW.assert_not_called()
            startup.return_value.__enter__.side_effect = None
            startup.return_value.__enter__.return_value = worker._Extended()
            with (
                patch.object(worker.subprocess, "CREATE_NO_WINDOW", 0, create=True),
                self.assertRaises(worker.CreationQuotaError),
            ):
                worker._spawn_suspended(kernel, 42, "fixture", "fixture")
            kernel.CreateProcessW.assert_called_once()
