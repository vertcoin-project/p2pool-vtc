from types import SimpleNamespace
import unittest

import p2pool
p2pool.BENCH = False
p2pool.DEBUG = False

from p2pool import data, networks, p2p, work
from p2pool.bitcoin import data as bitcoin_data, stratum


BTC = networks.nets['bitcoin']


def make_fake_btc_net(max_target=None):
    class Parent(object):
        def __getattr__(self, n):
            if n == 'POW_FUNC':
                return lambda h: 0
            return getattr(BTC.PARENT, n)

    class Net(object):
        PARENT = Parent()
        MAX_TARGET = BTC.MAX_TARGET if max_target is None else max_target
        def __getattr__(self, n):
            if n == 'PARENT':
                return self.PARENT
            return getattr(BTC, n)
    return Net()


def make_btc_share(net, tracker, previous_share_hash=None, prev_share=None,
                   desired_target=2**230, timestamp=1700000000, subsidy=312500000):
    addr = 'bc1q6p59gmv34yzqrjrm06gk9dhcmd0fpfq2yc0t5h'
    share_info, gentx, _, get_share = data.V36Share.generate_transaction(
        tracker=tracker,
        share_data=dict(previous_share_hash=previous_share_hash,
                        coinbase=b'\x03\x40\x42\x0f' + b'p2pool-btc',
                        nonce=0, address=addr, subsidy=subsidy, donation=0,
                        stale_info=None, desired_version=data.V36Share.VOTING_VERSION),
        block_target=2**220, desired_timestamp=timestamp,
        desired_target=desired_target,
        ref_merkle_link=dict(branch=[], index=0),
        desired_other_transaction_hashes_and_fees=[], net=net, known_txs={},
        base_subsidy=subsidy)
    header = dict(version=0x20000000, previous_block=0x1234,
                  merkle_root=bitcoin_data.check_merkle_link(
                      bitcoin_data.hash256(bitcoin_data.tx_id_type.pack(gentx)),
                      dict(branch=[], index=0)),
                  timestamp=timestamp,
                  bits=bitcoin_data.FloatingInteger.from_target_upper_bound(2**220),
                  nonce=0)
    return get_share(header)


class TestKnownP2PoolBugs(unittest.TestCase):
    def test_share_target_above_max_target_rejected(self):
        # Regression for the p2pool classic missing target<=max_target guard
        # (frstrtr/p2pool-merged-v36 changelog, v36-0.14-alpha).  Before the
        # fix load_share() accepted such a share and only check() rejected it.
        net = make_fake_btc_net(max_target=2**241)
        tracker = data.OkayTracker(net)
        share = make_btc_share(net, tracker)
        max_bits = share.share_info['max_bits']
        bad_bits = bitcoin_data.FloatingInteger(max_bits.bits + 1)
        self.assertGreater(bad_bits.target, share.max_target)
        net.MAX_TARGET = bad_bits.target  # isolate the new max_target check
        share.contents['share_info']['bits'] = bad_bits
        with self.assertRaisesRegex(p2p.PeerMisbehavingError, 'exceeds max_target'):
            data.load_share(share.as_share(), net, None)

    def test_bootstrap_uses_hardest_existing_target(self):
        # Regression for the bootstrap MAX_TARGET bug: a node joining a young
        # chain must use the hardest (lowest) existing target, not the easiest
        # possible MAX_TARGET.
        net = make_fake_btc_net()
        tracker = data.OkayTracker(net)
        s0 = make_btc_share(net, tracker, previous_share_hash=None,
                            desired_target=net.MAX_TARGET, timestamp=1700000000)
        tracker.add(s0)
        s1 = make_btc_share(net, tracker, previous_share_hash=s0.hash,
                            prev_share=s0, desired_target=s0.max_target // 100,
                            timestamp=1700000061)
        tracker.add(s1)
        s2 = make_btc_share(net, tracker, previous_share_hash=s1.hash,
                            prev_share=s1, desired_target=net.MAX_TARGET,
                            timestamp=1700000122)
        self.assertLess(s1.target, s0.max_target)
        # Bootstrap max target for the third share must follow s1 (hardest),
        # not net.MAX_TARGET.
        self.assertLessEqual(s2.max_target, s1.target)
        self.assertLess(s2.max_target, net.MAX_TARGET // 10)

    def test_aur_profiles_define_immutable_blocks(self):
        # Regression for jtoomim #67 / missing IMMUTABLE_BLOCKS: build_tx_plan
        # evaluates net.IMMUTABLE_BLOCKS only when a full block is assembled.
        for suffix in ('sha', 'scr', 'qub', 'sk', 'gr'):
            net = networks.nets['auroracoin_' + suffix]
            self.assertTrue(hasattr(net, 'IMMUTABLE_BLOCKS'), suffix)
            self.assertFalse(net.IMMUTABLE_BLOCKS, suffix)
            known_txs = {b'\x11' * 32: {'data': '00' * 100, 'weight': 10_000_000}}
            plan = data.Share.build_tx_plan([(b'\x11' * 32, 1000)], known_txs, net)
            self.assertEqual(plan['other_transaction_hashes'], [])
            known_small = {b'\x22' * 32: {'data': '00' * 100, 'weight': 400,
                                         'txid': '22' * 32, 'hash': '22' * 32}}
            plan2 = data.Share.build_tx_plan([(b'\x22' * 32, 1000)], known_small, net)
            self.assertEqual(plan2['other_transaction_hashes'], [b'\x22' * 32])

    def test_scrypt_sane_target_range_not_15k_capped(self):
        # Regression for jtoomim's Jan 2018 Litecoin cap (old SANE_TARGET_RANGE
        # lower bound 2**256//1e9 => ~15k max stratum difficulty).  Litecoin
        # and its scrypt profile copies should allow high pseudoshare diff.
        for name in ('litecoin', 'auroracoin_scr', 'digibyte_scr'):
            net = networks.nets[name]
            pnet = net.PARENT
            lo = pnet.SANE_TARGET_RANGE[0]
            max_diff = bitcoin_data.target_to_difficulty(lo) * pnet.DUMB_SCRYPT_DIFF
            self.assertGreater(max_diff, 10**9, (name, max_diff))
            self.assertGreater(pnet.SANE_TARGET_RANGE[0], 0)
            self.assertLess(pnet.SANE_TARGET_RANGE[0], pnet.SANE_TARGET_RANGE[1])

    def test_pseudoshare_rate_is_one_per_second(self):
        # Regression for jtoomim be975b4: 10 pseudoshares/s caused BCH
        # intermittent hashrate loss; target must correspond to 1/s.
        rate = 10**12
        target = work.pseudoshare_target_for_rate(rate)
        attempts = bitcoin_data.target_to_average_attempts(target)
        self.assertGreater(attempts, rate * 0.5)
        self.assertLess(attempts, rate * 1.5)

    def test_username_decimal_diff_is_not_parsed_as_worker(self):
        # Regression for jtoomim #34 / 72c72f5: "address+16.999" must parse
        # 16.999 as pseudoshare difficulty, not split ".999" into a worker.
        addr = 'bc1q6p59gmv34yzqrjrm06gk9dhcmd0fpfq2yc0t5h'
        fake = SimpleNamespace(
            args=SimpleNamespace(address=addr),
            worker_fee=0,
            address=addr,
            node=SimpleNamespace(tracker=data.OkayTracker(BTC),
                                 best_share_var=SimpleNamespace(value=None),
                                 net=BTC),
        )
        user, address, share_target, pseudo_target = \
            work.WorkerBridge.get_user_details(fake, addr + '+16.999')
        self.assertEqual(user, addr)
        self.assertEqual(address, addr)
        self.assertEqual(pseudo_target, bitcoin_data.difficulty_to_target(16.999))
        user2, address2, _, pseudo2 = \
            work.WorkerBridge.get_user_details(fake, addr + '.rig+16.999')
        self.assertEqual(user2, addr + '.rig')
        self.assertEqual(address2, addr)
        self.assertEqual(pseudo2, bitcoin_data.difficulty_to_target(16.999))

    def test_version_rolling_without_min_bit_count(self):
        # Regression for jtoomim #41 / 335369c7: Braiins-style mining.configure
        # omits version-rolling.min-bit-count and uses version-rolling.bit-count.
        fake = SimpleNamespace(pool_version_mask=0x1fffe000,
                               negotiated_version_mask=None)
        result = stratum.StratumRPCMiningProvider.rpc_configure(
            fake, ['version-rolling'],
            {'version-rolling.bit-count': 2, 'version-rolling.mask': 'ffffffff'})
        self.assertTrue(result['version-rolling'])
        self.assertNotIn('version-rolling.min-bit-count', result)
        self.assertEqual(result['version-rolling.mask'], '1fffe000')


if __name__ == '__main__':
    unittest.main()
