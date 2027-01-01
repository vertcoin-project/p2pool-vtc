import glob
import os
import tempfile
import unittest
from types import SimpleNamespace

import p2pool
p2pool.BENCH = False
p2pool.DEBUG = False

from twisted.internet import defer

from p2pool import data, networks
from p2pool.bitcoin import data as bitcoin_data, helper, verthash
from p2pool.util import block_spool, deferral


VTC = networks.nets['vertcoin']

# Vertcoin block 2739577 header and verthash vector (from Vertcoin Core)
VTC_HDR = '00000020c8a0cb8d11977d7c8be56511f88ef00aa3d7a16a0a6528301189ca0798074891fc966f5103ef5282fd4e6f1f397ff684a585566281ad606a34c696daf18636a06d712f6b10ce0c1c34700900'
VTC_POW = '0000000009aa2e7c61b7a787933cae558f78a9dc5540a9a0aee0a8c9e34b3483'
VTC_ADDR = 'vtc1qhyn8jcfsa09q3wwwqpj8kgx78ggl5w6m073zvr'


class FakeVTCNet(object):
    def __init__(self):
        self.PARENT = SimpleNamespace(
            POW_FUNC=lambda header: 0,
            SUBSIDY_FUNC=VTC.PARENT.SUBSIDY_FUNC,
            ADDRESS_VERSION=VTC.PARENT.ADDRESS_VERSION,
            ADDRESS_P2SH_VERSION=VTC.PARENT.ADDRESS_P2SH_VERSION,
            HUMAN_READABLE_PART=VTC.PARENT.HUMAN_READABLE_PART,
            ALLOW_TAPROOT_PAYOUTS=False,
            DUST_THRESHOLD=VTC.PARENT.DUST_THRESHOLD,
            DUMB_SCRYPT_DIFF=VTC.PARENT.DUMB_SCRYPT_DIFF,
            SANE_TARGET_RANGE=VTC.PARENT.SANE_TARGET_RANGE,
            SYMBOL='VTC',
        )
        self.DONATION_SCRIPT = VTC.DONATION_SCRIPT
        self.MAX_TARGET = VTC.MAX_TARGET
        self.MIN_TARGET = VTC.MIN_TARGET
        self.SHARE_PERIOD = VTC.SHARE_PERIOD
        self.CHAIN_LENGTH = VTC.CHAIN_LENGTH
        self.REAL_CHAIN_LENGTH = VTC.REAL_CHAIN_LENGTH
        self.TARGET_LOOKBEHIND = VTC.TARGET_LOOKBEHIND
        self.SPREAD = VTC.SPREAD
        self.IDENTIFIER = VTC.IDENTIFIER
        self.PREFIX = VTC.PREFIX
        self.SEGWIT_ACTIVATION_VERSION = VTC.SEGWIT_ACTIVATION_VERSION
        self.BLOCK_MAX_WEIGHT = VTC.BLOCK_MAX_WEIGHT
        self.BLOCK_MAX_SIZE = VTC.BLOCK_MAX_SIZE
        self.IMMUTABLE_BLOCKS = VTC.IMMUTABLE_BLOCKS
        self.NAME = 'vertcoin_fake'


def make_share(net, tracker, prev=None, desired_target=2**220, timestamp=1700000000):
    share_info, gentx, _, get_share = data.Share.generate_transaction(
        tracker=tracker,
        share_data=dict(
            previous_share_hash=prev.hash if prev is not None else None,
            coinbase=b'\x03\x40\x42\x0f' + b'p2pool-vtc',
            nonce=0, address=VTC_ADDR, subsidy=312500000, donation=0,
            stale_info=None, desired_version=data.Share.VOTING_VERSION),
        block_target=2**220,
        desired_timestamp=timestamp,
        desired_target=desired_target,
        ref_merkle_link=dict(branch=[], index=0),
        desired_other_transaction_hashes_and_fees=[],
        net=net, known_txs={}, base_subsidy=312500000)
    header = dict(
        version=0x20000000,
        previous_block=prev.hash if prev is not None else 0x1234,
        merkle_root=bitcoin_data.check_merkle_link(
            bitcoin_data.hash256(bitcoin_data.tx_id_type.pack(gentx)),
            dict(branch=[], index=0)),
        timestamp=timestamp,
        bits=bitcoin_data.FloatingInteger.from_target_upper_bound(2**220),
        nonce=0)
    return get_share(header)


class TestVertcoinProfile(unittest.TestCase):
    def test_network_and_sharechain_parameters(self):
        net = VTC
        self.assertEqual(net.PARENT.SYMBOL, 'VTC')
        self.assertEqual(net.PARENT.P2P_PORT, 5889)
        self.assertEqual(net.PARENT.RPC_PORT, 5888)
        self.assertEqual(net.PARENT.ADDRESS_VERSION, 71)
        self.assertEqual(net.PARENT.ADDRESS_P2SH_VERSION, 5)
        self.assertEqual(net.PARENT.HUMAN_READABLE_PART, 'vtc')
        self.assertEqual(net.PARENT.P2P_VERSION, 70016)
        self.assertEqual(net.P2P_PORT, 9346)
        self.assertEqual(net.WORKER_PORT, 9171)
        self.assertEqual(net.SHARE_PERIOD, 30)
        self.assertEqual(net.CHAIN_LENGTH, 2880)
        self.assertEqual(net.REAL_CHAIN_LENGTH, 2880)
        self.assertEqual(net.TARGET_LOOKBEHIND, 100)
        self.assertEqual(net.IDENTIFIER, bytes.fromhex('4B62545B1A631A5C'))
        self.assertEqual(net.PREFIX, bytes.fromhex('1c0c1c71cc197bc1'))
        self.assertEqual(net.MINIMUM_PROTOCOL_VERSION, 3501)
        self.assertEqual(net.P2P_PROTOCOL_VERSION, 3501)
        self.assertEqual(net.SEGWIT_ACTIVATION_VERSION, 35)
        self.assertEqual(net.GENESIS_SHARE_VERSION, 35)
        self.assertEqual(data.Share.VERSION, 35)
        self.assertEqual(net.MIN_BLOCK_VERSION, 0x20000000)
        self.assertEqual(net.BLOCK_MAX_SIZE, 1000000)
        self.assertEqual(net.BLOCK_MAX_WEIGHT, 4000000)
        self.assertEqual(net.PARENT.SUBSIDY_FUNC(2739537), 625000000)

    @unittest.skipUnless(os.access(os.path.expanduser(os.environ.get('VERTHASH_DAT', '~/.vertcoin/verthash.dat')), os.R_OK),
                         'verthash.dat is not readable')
    def test_verthash_live_vector(self):
        h = VTC.PARENT.POW_FUNC(bytes.fromhex(VTC_HDR))
        self.assertEqual(format(h, '064x'), VTC_POW)

    def test_address_validation(self):
        # bech32 P2WPKH
        self.assertEqual(networks.nets['vertcoin'].PARENT.HUMAN_READABLE_PART, 'vtc')
        self.assertIsInstance(bitcoin_data.address_to_script2(VTC_ADDR, VTC.PARENT), bytes)
        # legacy P2PKH from deployment docs
        legacy = 'VhKkXrq2zChgP7RPjiZQkumiK4UwwE2bQX'
        self.assertIsInstance(bitcoin_data.address_to_script2(legacy, VTC.PARENT), bytes)
        with self.assertRaises(Exception):
            bitcoin_data.address_to_script2('1BoatSLRHtKNngkdXEeobR76b53LETtpyT', VTC.PARENT)

    def test_share_v35_generation_load_and_bootstrap_target(self):
        net = FakeVTCNet()
        tracker = data.OkayTracker(net)
        s0 = make_share(net, tracker, prev=None, desired_target=net.MAX_TARGET)
        tracker.add(s0)
        s1 = make_share(net, tracker, prev=s0, desired_target=s0.max_target // 100, timestamp=1700000030)
        tracker.add(s1)
        s2 = make_share(net, tracker, prev=s1, desired_target=net.MAX_TARGET, timestamp=1700000060)
        self.assertEqual(s0.VERSION, 35)
        self.assertEqual(s0.address, VTC_ADDR)
        self.assertLess(s1.target, s0.max_target)
        # core p2pool rule: first TARGET_LOOKBEHIND shares use MAX_TARGET
        self.assertEqual(s2.max_target, s0.max_target)
        loaded = data.load_share(s2.as_share(), net, None)
        self.assertEqual(loaded.VERSION, 35)
        self.assertEqual(loaded.hash, s2.hash)

    def test_no_ltc_merged_module_or_merged_hooks(self):
        with self.assertRaises(ImportError):
            __import__('p2pool.ltc_merged')
        import p2pool.work as work
        self.assertNotIn('merged_work', work.WorkerBridge.__dict__)
        self.assertNotIn('_start_ltc_merged_work', work.WorkerBridge.__dict__)


class TestBlockSubmitSpool(unittest.TestCase):
    def test_submit_rpc_retries_past_old_10_attempt_limit(self):
        class Bitcoind(object):
            def __init__(self):
                self.attempts = 0
                self.saw_spool = []
            def rpc_submitblock(self, hexed):
                self.attempts += 1
                self.saw_spool.append(len(glob.glob(os.path.join(block_spool.pending_dir('vertcoin'), 'primary-*.json'))))
                if self.attempts < 16:
                    return defer.fail(RuntimeError('daemon restarting'))
                return defer.succeed(None)
        old_sleep = deferral.sleep
        deferral.sleep = lambda t: defer.succeed(None)
        try:
            header = dict(
                version=0x20000004, previous_block=0x1234, merkle_root=0,
                timestamp=1700000000,
                bits=bitcoin_data.FloatingInteger.from_target_upper_bound(2**240),
                nonce=0)
            block = dict(header=header, txs=[])
            bitcoind = Bitcoind()
            bitcoind_work = SimpleNamespace(value={'rules': ['segwit', 'taproot'], 'use_getblocktemplate': True})
            fake_net = SimpleNamespace(PARENT=SimpleNamespace(POW_FUNC=lambda b: 0), NAME='vertcoin')
            d = helper.submit_block_rpc(block, False, bitcoind, bitcoind_work, fake_net)
            self.assertTrue(d.called)
            self.assertEqual(d.result, None)
            self.assertEqual(bitcoind.attempts, 16)
            self.assertTrue(all(n >= 1 for n in bitcoind.saw_spool[0:5]))
            self.assertEqual(glob.glob(os.path.join(block_spool.pending_dir('vertcoin'), 'primary-*.json')), [])
        finally:
            deferral.sleep = old_sleep


if __name__ == '__main__':
    unittest.main()
