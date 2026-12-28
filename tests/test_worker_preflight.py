import os
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

from vulnscribe.security import worker_preflight as check
from vulnscribe.security.worker_probe import PilotError

STATUS = (
    "Uid: 2100 2100 2100 2100\nGid: 2200 2200 2200 2200\nGroups:\nNoNewPrivs: 1\n"
    + "".join(f"{key}: 0000000000000000\n" for key in check._CAPS)
)
ROOT = "10 1 0:9 / / ro,nodev,nosuid - tmpfs tmpfs rw"


class SnapshotTests(unittest.TestCase):
    def test_identity(self):
        check._identity(STATUS, 2100, 2200, (1000,), {1000})
        for status in (
            STATUS.replace("2100", "0", 1), STATUS.replace("2200", "0", 1),
            STATUS.replace("Groups:", "Groups: 7"), STATUS.replace("Privs: 1", "Privs: 0"),
            STATUS + "Uid: 2100 2100 2100 2100", STATUS.replace("CapAmb:", "Absent:"),
            STATUS.replace("0000000000000000", "0000000000000001", 1),
        ):
            with self.assertRaises(PilotError):
                check._identity(status, 2100, 2200, (1000,), {1000})
        with self.assertRaises(PilotError):
            check._identity(STATUS, 2100, 2200, (2100,), {1000})
        with self.assertRaises(PilotError):
            check._identity(STATUS, 2100, 2200, (1000,), {2200})

    def test_all_mounts_checked(self):
        check._mounts(ROOT)
        for info in (
            "", "invalid", ROOT.replace("ro,", "rw,"), ROOT.replace(",nodev", ""),
            ROOT.replace(" - ", " shared:1 - "), ROOT + "\n" + ROOT,
            ROOT + "\n" + ROOT.replace("/ / ", "/ /data ").replace("ro,", "rw,"),
        ):
            with self.assertRaises(PilotError):
                check._mounts(info)

    @unittest.skipUnless(sys.platform == "linux", "Linux only")
    def test_shared_namespace_and_unreadable_proc(self):
        child = Mock(pid=1234)
        child.poll.return_value = None
        with (
            patch.object(check.Path, "read_text", return_value=STATUS) as read,
            patch.object(check, "_identity"),
            patch.object(check.Path, "samefile", side_effect=[False, True]),
        ):
            with self.assertRaisesRegex(PilotError, "Shared"):
                check.check_worker_snapshot(child, uid=2100, gid=2200)
            read.side_effect = PermissionError()
            with self.assertRaisesRegex(PilotError, "unavailable"):
                check.check_worker_snapshot(child, uid=2100, gid=2200)

    @unittest.skipUnless(sys.platform == "linux", "Linux only")
    def test_same_account_child_is_refused(self):
        with subprocess.Popen(
            [sys.executable, "-I", "-S", "-c", "import sys; sys.stdin.read()"],
            stdin=subprocess.PIPE, env={},
        ) as child:
            try:
                with self.assertRaisesRegex(PilotError, "Dedicated"):
                    check.check_worker_snapshot(child, uid=os.geteuid(), gid=os.getegid())
            finally:
                child.kill()
