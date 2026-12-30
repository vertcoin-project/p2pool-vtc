import unittest

import p2pool
p2pool.BENCH = False
p2pool.DEBUG = False

from p2pool import data, networks, p2p
from p2pool.bitcoin import data as bitcoin_data, helper

BTC = networks.nets['bitcoin']
BCH = networks.nets['bitcoincash']
XEC = networks.nets['ecash']


class TestUnifiedNetwork(unittest.TestCase):
    def test_genesis_share_types(self):
        self.assertIs(data.get_genesis_share_type(BTC), data.Share)
        self.assertIs(data.get_genesis_share_type(BCH), data.Share)
        self.assertIs(data.get_genesis_share_type(XEC), data.ECashShare)

    def test_share_type_network_isolation(self):
        # v35 stays obsolete on eCash; unknown v37 is rejected everywhere; v36 is
        # ECashShare on eCash and V36Share on BTC/BCH (network-specific classes).
        with self.assertRaisesRegex(p2p.PeerMisbehavingError, 'share type'):
            data.load_share(dict(type=35, contents=b''), XEC, None)
        for net in (BTC, BCH, XEC):
            with self.assertRaises((ValueError, p2p.PeerMisbehavingError)):
                data.load_share(dict(type=37, contents=b''), net, None)
        self.assertIs(data.get_share_class(BTC, 35), data.Share)
        self.assertIs(data.get_share_class(BCH, 35), data.Share)
        self.assertIs(data.get_share_class(BTC, 36), data.V36Share)
        self.assertIs(data.get_share_class(BCH, 36), data.V36Share)
        self.assertIs(data.get_share_class(XEC, 36), data.ECashShare)
        self.assertIsNone(data.get_share_class(XEC, 35))
        self.assertIs(data.Share.SUCCESSOR, data.V36Share)
        self.assertEqual(data.V36Share.VOTING_VERSION, 36)
        self.assertEqual(data.V36Share.MINIMUM_PROTOCOL_VERSION, 3503)

    def test_addresses_for_all_three_coins(self):
        # BTC: bech32 + base58; BCH and XEC: cashaddr.
        btc_script = bitcoin_data.address_to_script2('bc1q6p59gmv34yzqrjrm06gk9dhcmd0fpfq2yc0t5h', BTC.PARENT)
        self.assertEqual(btc_script.hex(), '0014d068546d91a90401c87b7e9162b6f8db5e90a40a')
        btc_legacy = bitcoin_data.address_to_script2('18AodViVkHDyB4fso3446KCgFLbhCjDrpM', BTC.PARENT)
        self.assertTrue(btc_legacy.startswith(b'\x76\xa9\x14'))

        bch_script = bitcoin_data.address_to_script2('bitcoincash:qpkkfys874f5vjcphqwlhn54jaqaccxqkguta6zzru', BCH.PARENT)
        self.assertTrue(bch_script.startswith(b'\x76\xa9\x14'))
        xec_script = bitcoin_data.address_to_script2('ecash:qzlwnska6xt40acqe9y493j90vecsv8u2qas6z2atz', XEC.PARENT)
        self.assertTrue(xec_script.startswith(b'\x76\xa9\x14'))

    def test_cashaddr_encode_roundtrip_py3(self):
        # Regression for Python 3 integer-division bug in util.cash_addr.encode.
        script = bitcoin_data.address_to_script2('ecash:qzlwnska6xt40acqe9y493j90vecsv8u2qas6z2atz', XEC.PARENT)
        pubkey_hash = int.from_bytes(script[3:23], 'big')
        address = bitcoin_data.pubkey_hash_to_address(pubkey_hash, -1, 0, XEC.PARENT)
        self.assertTrue(address.startswith('ecash:'))
        self.assertEqual(bitcoin_data.address_to_script2(address, XEC.PARENT), script)

    def test_ecash_network_constants(self):
        self.assertEqual(XEC.GENESIS_SHARE_VERSION, 36)
        self.assertEqual(XEC.MINIMUM_PROTOCOL_VERSION, 3600)
        self.assertEqual(XEC.SHARE_PERIOD, 60)
        self.assertEqual(XEC.TARGET_LOOKBEHIND, 200)
        self.assertEqual(XEC.PARENT.SATS_PER_COIN, 100)
        self.assertTrue(XEC.PARENT.ECASH_RULES)
        self.assertEqual(XEC.PARENT.MINER_FUND_RATIO, 32)
        self.assertEqual(XEC.PARENT.STAKING_REWARD_RATIO, 10)

    def test_btc_bch_still_select_share_v35(self):
        # These networks must keep using ECash-free v35 share encoding.
        self.assertEqual(data.Share.VERSION, 35)
        self.assertEqual(data.ECashShare.VERSION, 36)
        btc_fields = data.Share.get_dynamic_types(BTC)['share_info_type'].fields[0][1].field_names
        xec_fields = data.ECashShare.get_dynamic_types(XEC)['share_info_type'].fields[0][1].field_names
        self.assertNotIn('reserved_outputs', btc_fields)
        self.assertIn('reserved_outputs', xec_fields)

    def test_dynamic_types_are_cached_per_network(self):
        # Calling BTC then BCH must not return the BTC segwit-enabled share_type for BCH.
        btc_fields = data.Share.get_dynamic_types(BTC)['share_info_type'].field_names
        bch_fields = data.Share.get_dynamic_types(BCH)['share_info_type'].field_names
        self.assertIn('segwit_data', btc_fields)
        self.assertNotIn('segwit_data', bch_fields)

    def test_gbt_rules_per_network(self):
        self.assertEqual(getattr(BTC, 'GBT_RULES', None), ['segwit', 'taproot'])
        self.assertEqual(getattr(BCH, 'GBT_RULES', None), [])
        self.assertEqual(getattr(XEC, 'GBT_RULES', None), [])

    def test_softfork_parser_old_deployment_and_v32_script_flags(self):
        self.assertEqual(helper.parse_supported_softforks({'softforks': {'bip65': {'active': True}, 'csv': {'active': True}}}),
                         {'bip65', 'csv'})
        self.assertEqual(helper.parse_supported_softforks({}, {'deployments': {
            'bip65': {'active': True}, 'csv': {'active': True}, 'segwit': {'active': True}, 'taproot': {'active': True}}}),
            {'bip65', 'csv', 'segwit', 'taproot'})
        # Core v32 shape: taproot absent from deployments, present only in script_flags
        v32 = {'deployments': {'bip34': {'active': True}, 'bip66': {'active': True}, 'bip65': {'active': True},
                               'csv': {'active': True}, 'segwit': {'active': True}},
               'script_flags': ['WITNESS', 'TAPROOT', 'CHECKLOCKTIMEVERIFY', 'CHECKSEQUENCEVERIFY', 'DERSIG']}
        self.assertTrue({'bip65', 'csv', 'segwit', 'taproot'} <= helper.parse_supported_softforks({}, v32))

    def test_ecash_subsidy_halving_boundaries(self):
        f = XEC.PARENT.SUBSIDY_FUNC
        self.assertEqual(f(209999), 50 * 10**8)
        self.assertEqual(f(210000), 25 * 10**8)
        self.assertEqual(f(839999), 625000000)
        self.assertEqual(f(840000), 312500000)
        self.assertEqual(f(1049999), 312500000)
        self.assertEqual(f(1050000), 156250000)

    def test_v36_btc_taproot_payout_generation_and_v35_rejects_it(self):
        bc1p = 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr'
        class BTCTestNet(object):
            def __getattr__(self, name):
                return getattr(BTC, name)
            MAX_TARGET = 2**256 - 1
        net = BTCTestNet()
        tracker = data.OkayTracker(net)

        def gen_share(cls, addr):
            share_info, gentx, _, get_share = cls.generate_transaction(
                tracker=tracker,
                share_data=dict(previous_share_hash=None, coinbase=b'\x03\x40\x42\x0f' + b'p2pool-btc',
                    nonce=0, address=addr, subsidy=312500000, donation=0, stale_info=None,
                    desired_version=data.V36Share.VOTING_VERSION),
                block_target=2**220, desired_timestamp=1700000000, desired_target=2**256 - 1,
                ref_merkle_link=dict(branch=[], index=0),
                desired_other_transaction_hashes_and_fees=[], net=net, known_txs={}, base_subsidy=312500000)
            header = dict(version=0x20000000, previous_block=0x1234,
                merkle_root=bitcoin_data.check_merkle_link(
                    bitcoin_data.hash256(bitcoin_data.tx_id_type.pack(gentx)), dict(branch=[], index=0)),
                timestamp=1700000000,
                bits=bitcoin_data.FloatingInteger.from_target_upper_bound(2**220), nonce=0)
            return get_share(header)

        with self.assertRaises(ValueError):
            gen_share(data.Share, bc1p)
        try:
            share36 = gen_share(data.V36Share, bc1p)
            self.assertEqual(share36.VERSION, 36)
            self.assertEqual(share36.address, bc1p)
            loaded = data.load_share(share36.as_share(), net, None)
            self.assertIsInstance(loaded, data.V36Share)
            self.assertEqual(loaded.address, bc1p)
        finally:
            BTC.PARENT.ALLOW_TAPROOT_PAYOUTS = False
        self.assertNotIn('reserved_outputs', data.V36Share.get_dynamic_types(BTC)['share_info_type'].fields[0][1].field_names)
        # BCH test-net V35 shares automatically vote for V36 via Share.SUCCESSOR.
        self.assertEqual((data.Share.SUCCESSOR if data.Share.SUCCESSOR is not None else data.Share).VOTING_VERSION, 36)

    def test_v35_bch_share_loads_and_is_rejected_on_ecash(self):
        class BCHTestNet(object):
            def __getattr__(self, name):
                return getattr(BCH, name)
            MAX_TARGET = 2**256 - 1
        net = BCHTestNet()
        tracker = data.OkayTracker(net)
        address = 'bitcoincash:qpkkfys874f5vjcphqwlhn54jaqaccxqkguta6zzru'
        share_info, gentx, _, get_share = data.Share.generate_transaction(
            tracker=tracker,
            share_data=dict(previous_share_hash=None, coinbase=b'\x03\x40\x42\x0f' + b'p2pool-bch',
                nonce=0, address=address, subsidy=312500000, donation=0, stale_info=None,
                desired_version=data.Share.VOTING_VERSION),
            block_target=2**220, desired_timestamp=1700000000, desired_target=2**256 - 1,
            ref_merkle_link=dict(branch=[], index=0),
            desired_other_transaction_hashes_and_fees=[], net=net, known_txs={}, base_subsidy=312500000)
        header = dict(version=0x20000000, previous_block=0x1234,
            merkle_root=bitcoin_data.check_merkle_link(
                bitcoin_data.hash256(bitcoin_data.tx_id_type.pack(gentx)), dict(branch=[], index=0)),
            timestamp=1700000000,
            bits=bitcoin_data.FloatingInteger.from_target_upper_bound(2**220), nonce=0)
        share = get_share(header)
        loaded = data.load_share(share.as_share(), net, None)
        self.assertEqual(loaded.VERSION, 35)
        self.assertEqual(loaded.address, address)
        with self.assertRaisesRegex(p2p.PeerMisbehavingError, 'share type'):
            data.load_share(share.as_share(), XEC, None)


if __name__ == '__main__':
    unittest.main()
