"""Native Windows pilot and drop evidence tests."""

import sys
import unittest
import xml.etree.ElementTree as ET

from scripts.windows_appcontainer_probe import _confirmed_drop, probe_appcontainer
from scripts.worker_pilot import run_pilot


class DropEvidenceTests(unittest.TestCase):
    def test_exact_flow_required(self):
        root = ET.fromstring(
            "<netEvents><item><header><localAddrV4>127.0.0.1</localAddrV4>"
            "<remoteAddrV4>127.0.0.1</remoteAddrV4><localPort>1234</localPort>"
            "<remotePort>5678</remotePort></header>"
            "<classifyDrop><filterId>55</filterId></classifyDrop></item></netEvents>"
        )
        self.assertTrue(_confirmed_drop(root, 1234, 5678))
        self.assertFalse(_confirmed_drop(root, 1234, 5679))
        self.assertFalse(_confirmed_drop(root, 1235, 5678))
        self.assertFalse(_confirmed_drop(ET.fromstring("<netEvents/>"), 1234, 5678))


@unittest.skipUnless(sys.platform == "win32", "Windows only")
class AppContainerTests(unittest.TestCase):
    def test_suspended_appcontainer_identity(self):
        probe_appcontainer()

    def test_file_denials(self):
        probe_appcontainer(exercise=True)

    def test_loopback_denial(self):
        self.assertEqual(run_pilot("win32"), "appcontainer-denials")
