import io
import unittest

from p2pool import data as p2pool_data, networks
from p2pool.bitcoin import data as bitcoin_data, p2p
from p2pool.util import pack


class TestFB(unittest.TestCase):
    def setUp(self):
        self.net = networks.nets['fb']

    def test_subsidy_fip102(self):
        s = self.net.PARENT.SUBSIDY_FUNC
        self.assertEqual(s(2), 25 * 10**8)
        self.assertEqual(s(2099999), 25 * 10**8)
        self.assertEqual(s(2100000), 625 * 10**6)
        self.assertEqual(s(4199999), 625 * 10**6)
        self.assertEqual(s(4200000), 3125 * 10**5)
        self.assertEqual(s(6300000), 15625 * 10**4)

    def test_v36_disabled(self):
        self.assertIs(p2pool_data.get_share_class(self.net, 35), p2pool_data.Share)
        self.assertIsNone(p2pool_data.get_share_class(self.net, 36))
        self.assertFalse(self.net.V36_ENABLED)
        self.assertEqual(self.net.SEGWIT_ACTIVATION_VERSION, 35)
        self.assertEqual(self.net.BLOCK_MAX_WEIGHT, 4000000)
        self.assertEqual(self.net.PARENT.GBT_RULES, ['segwit'])

    def test_indexer_header_parse(self):
        # pure 80-byte header + 168-byte CIndexerProof
        hdr = dict(version=0x20260100, previous_block=1, merkle_root=2,
                   timestamp=1700000000, bits=bitcoin_data.FloatingInteger(0x1d00ffff), nonce=7)
        raw_header = bitcoin_data.block_header_type.pack(hdr)
        raw = raw_header + bytes(range(168))
        f = io.BytesIO(raw)
        got = p2p._FBHeaderType().read(f)
        self.assertEqual(f.tell(), 248)
        self.assertEqual(bitcoin_data.block_header_type.pack(got), raw_header)
        self.assertEqual(got['version'], 0x20260100)

    def test_legacy_header_parse(self):
        hdr = dict(version=0x20000000, previous_block=3, merkle_root=4,
                   timestamp=1700000000, bits=bitcoin_data.FloatingInteger(0x19056066), nonce=9)
        raw_header = bitcoin_data.block_header_type.pack(hdr)
        f = io.BytesIO(raw_header + b'\x00')  # txn_count
        got = p2p._FBHeaderType().read(f)
        self.assertEqual(f.tell(), 80)
        self.assertEqual(bitcoin_data.block_header_type.pack(got), raw_header)


if __name__ == '__main__':
    unittest.main()
