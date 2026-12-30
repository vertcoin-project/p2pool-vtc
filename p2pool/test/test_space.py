import unittest

from p2pool import data as p2pool_data, networks
from p2pool.bitcoin import data as bitcoin_data


OLD_SPACE_SHARE_HEX = '23fd6e01fe00e07221402b8e17c28212984e50184f4167ed48d248970f128752ff1b00000000000000d897126bb4af5b19f20980ab04529affd2aa4b73c90c5a2e35e1150771d9adf144dbab9d8fc60d00000000003c03a213032cfabe6d6d55beeb053fd19dc173ff6769169b073e67cb8e7b14076fbf5b0ef360ec6abf3e10000000000000007032702d7370622e78797a3e8ad33f2231356b467336357839385847594e54656473575458316d537678673278637657684579bd814a000000008f02002360f7113c3a388da10f50a6054e410885fac1a09de6526103595c0100000000009371061c5efc361be797126b852b03002e0648471e9ef0dba4000000000000000000000000d70000015b6ca481f6ccd410ec7f3aad6ae8aff3c3efdbd123287ea49550d625e9cbb390fd060102b715acb326014afc028486d8b91e46c182ab6ea1bcc1d7bc4caef0be070146a8922a0a91a8bd522b5f5c7d61eb9d77513d62bf9c542bf31dfba8877a6c0f6895'


class TestSpace(unittest.TestCase):
    def setUp(self):
        self.net = networks.nets['space']

    def test_subsidy_exact(self):
        s = self.net.PARENT.SUBSIDY_FUNC
        self.assertEqual(s(0), 50 * 10**8)
        self.assertEqual(s(1), 1365000000000000)
        self.assertEqual(s(2), 25 * 10**8)
        self.assertEqual(s(147000), 25 * 10**8)
        self.assertEqual(s(147001), 125 * 10**7)
        self.assertEqual(s(294000), 125 * 10**7)
        self.assertEqual(s(294001), 625 * 10**6)

    def test_profile_compat(self):
        self.assertEqual(self.net.IDENTIFIER, bytes.fromhex('4B62545B1A631A58'))
        self.assertEqual(self.net.PREFIX, bytes.fromhex('1c08e070c63bcd68'))
        self.assertEqual(self.net.SHARE_PERIOD, 60)
        self.assertEqual(self.net.CHAIN_LENGTH, 1440)
        self.assertEqual(self.net.P2P_PORT, 9353)
        self.assertEqual(self.net.WORKER_PORT, 9354)
        self.assertTrue(self.net.PERSIST)
        self.assertFalse(self.net.V36_ENABLED)
        self.assertIs(p2pool_data.get_share_class(self.net, 35), p2pool_data.Share)
        self.assertIsNone(p2pool_data.get_share_class(self.net, 36))
        self.assertEqual(self.net.BLOCK_MAX_SIZE, 4000000000)
        self.assertEqual(self.net.PARENT.P2P_PORT, 9883)
        self.assertEqual(self.net.PARENT.RPC_PORT, 9882)
        self.assertEqual(self.net.PARENT.SYMBOL, 'SPACE')
        self.assertEqual(self.net.PARENT.BLOCK_PERIOD, 600)

    def test_donation_and_old_share(self):
        self.assertEqual(p2pool_data.donation_script_to_address(self.net), '16u9nxBzh9XYtcN9CTUs6QjCsDpusiG2JY')
        sh = p2pool_data.share_type.unpack(bytes.fromhex(OLD_SPACE_SHARE_HEX))
        s = p2pool_data.load_share(sh, self.net, None)
        self.assertEqual(s.VERSION, 35)
        self.assertEqual(s.address, '15kFs65x98XGYNTedsWTX1mSvxg2xcvWhE')
        self.assertEqual(s.share_data['donation'], 655)
        self.assertLessEqual(s.pow_hash, s.target)
        self.assertEqual(s.gentx_hash, 0x3c1640ec2731344230b3d96d7cf7587fa9bc841172066c8d8188f9ec1d4456b5)


if __name__ == '__main__':
    unittest.main()
