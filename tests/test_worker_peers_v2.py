import sys
import unittest
from unittest.mock import patch

from scripts import worker_peers_v2 as peers


@unittest.skipUnless(sys.platform == "linux", "Linux only")
class PeerTests(unittest.TestCase):
    def test_owner_updates_and_peer_denials(self):
        peers.verify_peers()

    def test_extra_inherited_descriptor_blocks_release(self):
        with (
            patch.object(peers.Path, "iterdir", return_value=[
                peers.Path(str(i)) for i in range(5)
            ]),
            self.assertRaisesRegex(RuntimeError, "inherited descriptor"),
        ):
            peers._check_descriptors(123, 3)

    def test_bad_final_marker_fails_and_releases_handles(self):
        with (
            patch.object(peers.os, "pread", return_value=b"wrong"),
            self.assertRaisesRegex(RuntimeError, "Owner updates"),
        ):
            peers.verify_peers()
        peers.verify_peers()
