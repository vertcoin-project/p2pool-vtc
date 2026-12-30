import unittest

import p2pool
p2pool.BENCH = False
p2pool.DEBUG = False

from p2pool import data, networks, p2p
from p2pool.bitcoin import data as bitcoin_data, helper

ecash_net = networks.nets['ecash']


class TestNet(object):
    '''The eCash share chain with a trivial share target, so shares need no mining.'''
    def __getattr__(self, name):
        return getattr(ecash_net, name)
    MAX_TARGET = 2**256 - 1


SUBSIDY = 312500000 + 12345  # 3,125,000 XEC block subsidy plus fees, in sats
MINER_FUND_SCRIPT = list(ecash_net.PARENT.MINER_FUND_SCRIPTS)[0]
STAKER_SCRIPT = bytes.fromhex('76a914' + '11' * 20 + '88ac')
MINER_ADDRESS = bitcoin_data.pubkey_hash_to_address(0x00ab * 2**144 + 0x1234, -1, 0, ecash_net.PARENT)


def make_share(reserved_outputs):
    net = TestNet()
    tracker = data.OkayTracker(net)
    share_info, gentx, other_tx_hashes, get_share = data.ECashShare.generate_transaction(
        tracker=tracker,
        share_data=dict(
            previous_share_hash=None,
            coinbase=b'\x03\x40\x42\x0f' + b'p2pool-ecash',
            nonce=0,
            address=MINER_ADDRESS,
            subsidy=SUBSIDY,
            donation=0,
            stale_info=None,
            desired_version=data.ECashShare.VOTING_VERSION,
            reserved_outputs=reserved_outputs,
        ),
        block_target=2**220,
        desired_timestamp=1700000000,
        desired_target=2**256 - 1,
        ref_merkle_link=dict(branch=[], index=0),
        desired_other_transaction_hashes_and_fees=[],
        net=net,
        known_txs={},
        base_subsidy=312500000,
    )
    header = dict(
        version=0x20000000,
        previous_block=0x1234,
        merkle_root=bitcoin_data.check_merkle_link(
            bitcoin_data.hash256(bitcoin_data.tx_id_type.pack(gentx)), dict(branch=[], index=0)
        ),
        timestamp=1700000000,
        bits=bitcoin_data.FloatingInteger.from_target_upper_bound(2**220),
        nonce=0,
    )
    share = get_share(header)
    received = data.load_share(share.as_share(), net, None)
    return gentx, received, tracker


GOOD_OUTPUTS = [
    dict(value=SUBSIDY * 32 // 100, script=MINER_FUND_SCRIPT),
    dict(value=SUBSIDY * 10 // 100, script=STAKER_SCRIPT),
]


class TestECashShare(unittest.TestCase):
    def tearDown(self):
        helper.staking_winners.clear()

    def test_coinbase_pays_reserved_outputs_first(self):
        gentx, share, tracker = make_share(GOOD_OUTPUTS)
        outs = gentx['tx_outs']
        self.assertEqual([(o['value'], o['script']) for o in outs[:2]], [(o['value'], o['script']) for o in GOOD_OUTPUTS])
        self.assertEqual(outs[-1]['value'], 0)  # p2pool ref hash commitment stays last
        self.assertEqual(sum(o['value'] for o in outs), SUBSIDY)
        miner = bitcoin_data.address_to_script2(MINER_ADDRESS, ecash_net.PARENT)
        self.assertTrue(any(o['script'] == miner and o['value'] > 0 for o in outs[2:-1]))

    def test_peer_accepts_valid_share(self):
        gentx, share, tracker = make_share(GOOD_OUTPUTS)
        self.assertEqual(share.check(tracker), gentx)
        self.assertFalse(share.naughty)

    def test_peer_rejects_missing_miner_fund(self):
        self.assertRaises(ValueError, make_share, GOOD_OUTPUTS[1:])
        gentx, share, tracker = make_share(GOOD_OUTPUTS)
        share.share_info['share_data']['reserved_outputs'] = GOOD_OUTPUTS[1:]
        self.assertRaises(ValueError, share.check, tracker)

    def test_peer_rejects_underpaid_miner_fund(self):
        gentx, share, tracker = make_share(GOOD_OUTPUTS)
        share.share_info['share_data']['reserved_outputs'][0]['value'] -= 1
        self.assertRaises(ValueError, share.check, tracker)

    def test_creation_normalizes_reserved_output_values(self):
        # Values passed by the fee/template layer are normalized to the exact ratios
        # of the final share subsidy (so fee-plan adjustments stay deterministic).
        bad = [
            dict(value=SUBSIDY * 33 // 100, script=MINER_FUND_SCRIPT),
            dict(value=SUBSIDY * 11 // 100, script=STAKER_SCRIPT),
        ]
        gentx, share, tracker = make_share(bad)
        outs = share.share_data['reserved_outputs']
        self.assertEqual(outs[0]['value'], SUBSIDY * 32 // 100)
        self.assertEqual(outs[1]['value'], SUBSIDY * 10 // 100)
        self.assertEqual(share.check(tracker), gentx)

    def test_peer_rejects_extra_attacker_reserved_output(self):
        attacker = bytes.fromhex('76a914' + '22' * 20 + '88ac')
        extra = GOOD_OUTPUTS + [dict(value=SUBSIDY * 58 // 100, script=attacker)]
        self.assertRaises(ValueError, make_share, extra)
        gentx, share, tracker = make_share(GOOD_OUTPUTS)
        share.share_info['share_data']['reserved_outputs'] = extra
        self.assertRaises(ValueError, share.check, tracker)

    def test_peer_rejects_overpaid_staking_and_duplicate_miner_fund(self):
        gentx, share, tracker = make_share(GOOD_OUTPUTS)
        share.share_info['share_data']['reserved_outputs'] = [
            GOOD_OUTPUTS[0], dict(GOOD_OUTPUTS[1], value=GOOD_OUTPUTS[1]['value'] + 1)]
        self.assertRaises(ValueError, share.check, tracker)
        gentx, share, tracker = make_share(GOOD_OUTPUTS)
        share.share_info['share_data']['reserved_outputs'] = [GOOD_OUTPUTS[0], GOOD_OUTPUTS[0]]
        self.assertRaises(ValueError, share.check, tracker)
        gentx, share, tracker = make_share(GOOD_OUTPUTS)
        share.share_info['share_data']['reserved_outputs'] = [GOOD_OUTPUTS[0]]
        self.assertRaises(ValueError, share.check, tracker)

    def test_check_ecash_outputs_rules_directly(self):
        # Directly exercise validation rules used by peers (in addition to the
        # generate_transaction reconstruction path).
        gentx, share, tracker = make_share(GOOD_OUTPUTS)
        orig = list(share.share_data['reserved_outputs'])
        attacker = bytes.fromhex('76a914' + '22' * 20 + '88ac')
        share.share_data['reserved_outputs'] = orig + [dict(value=SUBSIDY * 58 // 100, script=attacker)]
        self.assertRaises(ValueError, share.check_ecash_outputs)
        share.share_data['reserved_outputs'] = orig[:1]
        self.assertRaises(ValueError, share.check_ecash_outputs)
        share.share_data['reserved_outputs'] = [orig[0], orig[0]]
        self.assertRaises(ValueError, share.check_ecash_outputs)
        share.share_data['reserved_outputs'] = [dict(orig[0], value=orig[0]['value'] + 1), orig[1]]
        self.assertRaises(ValueError, share.check_ecash_outputs)
        share.share_data['reserved_outputs'] = [dict(orig[0], value=orig[0]['value'] - 1), orig[1]]
        self.assertRaises(ValueError, share.check_ecash_outputs)
        share.share_data['reserved_outputs'] = [orig[0], dict(orig[1], value=orig[1]['value'] + 1)]
        self.assertRaises(ValueError, share.check_ecash_outputs)
        share.share_data['reserved_outputs'] = [orig[0], dict(orig[1], value=orig[1]['value'] - 1)]
        self.assertRaises(ValueError, share.check_ecash_outputs)
        share.share_data['reserved_outputs'] = orig
        share.check_ecash_outputs()

    def test_staking_winner_known_to_our_node(self):
        helper.staking_winners[0x1234] = frozenset([b'\x51', STAKER_SCRIPT])
        gentx, share, tracker = make_share(GOOD_OUTPUTS)
        share.check(tracker)
        self.assertFalse(share.naughty)

    def test_staking_winner_unknown_to_our_node_is_naughty(self):
        helper.staking_winners[0x1234] = frozenset([b'\x51'])
        gentx, share, tracker = make_share(GOOD_OUTPUTS)
        share.check(tracker)
        self.assertEqual(share.naughty, 1)

    def test_staking_reward_not_judged_on_other_blocks(self):
        helper.staking_winners[0x9999] = frozenset([b'\x51'])
        gentx, share, tracker = make_share(GOOD_OUTPUTS)
        share.check(tracker)
        self.assertFalse(share.naughty)

    def test_share_types_are_network_specific(self):
        gentx, share, tracker = make_share(GOOD_OUTPUTS)
        # eCash v36 (ECashShare) must not be accepted as BTC/BCH V36Share: same
        # numeric version, different network class/wire layout.
        with self.assertRaises(Exception):
            data.load_share(share.as_share(), networks.nets['bitcoincash'], None)
        with self.assertRaisesRegex(p2p.PeerMisbehavingError, 'share type'):
            data.load_share(dict(type=35, contents=b''), ecash_net, None)
        self.assertIs(data.get_share_class(ecash_net, 36), data.ECashShare)
        self.assertIs(data.get_share_class(networks.nets['bitcoincash'], 36), data.V36Share)

    def test_reserved_outputs_cannot_exceed_subsidy(self):
        self.assertRaises(ValueError, make_share, [dict(value=SUBSIDY + 1, script=MINER_FUND_SCRIPT)])


class TestGetblocktemplate(unittest.TestCase):
    work = dict(
        coinbasevalue=SUBSIDY,
        coinbasetxn=dict(
            minerfund=dict(addresses=['ecash:prfhcnyqnl5cgrnmlfmms675w93ld7mvvqd0y8lz07'], minimumvalue=SUBSIDY * 32 // 100),
            stakingrewards=dict(payoutscript=dict(hex=STAKER_SCRIPT.hex(), asm='', type='pubkeyhash'), minimumvalue=SUBSIDY * 10 // 100),
        ),
        rtt=dict(nexttarget='1d00ffff'),
    )

    def test_parse(self):
        r = helper.get_ecash_work(self.work, ecash_net)
        self.assertEqual(r['reserved_outputs'], GOOD_OUTPUTS)
        self.assertEqual(r['payout_subsidy'], SUBSIDY - SUBSIDY * 32 // 100 - SUBSIDY * 10 // 100)
        self.assertEqual(r['rtt_target'], 0xffff * 2**208)

    def test_parse_live_0343_rtt_shape(self):
        # Real xecd 0.34.3 rtt shape (5 header times + prevbits + nodetime + nexttarget).
        work = dict(self.work, rtt=dict(
            prevheadertime=[1798205699, 1798205600, 1798204264, 1798199508, 1798195676],
            prevbits='19009d9b', nodetime=1798206050, nexttarget='19008995'))
        r = helper.get_ecash_work(work, ecash_net)
        self.assertEqual(r['rtt_target'], 0x8995 * 2**176)
        self.assertEqual(r['reserved_outputs'], GOOD_OUTPUTS)

    def test_unknown_miner_fund_address(self):
        work = dict(self.work, coinbasetxn=dict(minerfund=dict(addresses=[MINER_ADDRESS], minimumvalue=1), stakingrewards=self.work['coinbasetxn']['stakingrewards']))
        self.assertRaises(ValueError, helper.get_ecash_work, work, ecash_net)

    def test_not_an_ecash_node(self):
        self.assertRaises(ValueError, helper.get_ecash_work, dict(coinbasevalue=SUBSIDY), ecash_net)

    def test_underpaid_or_empty_miner_fund_rejected(self):
        work = dict(self.work, coinbasetxn=dict(self.work['coinbasetxn'],
            minerfund=dict(addresses=['ecash:prfhcnyqnl5cgrnmlfmms675w93ld7mvvqd0y8lz07'], minimumvalue=SUBSIDY * 8 // 100)))
        self.assertRaises(ValueError, helper.get_ecash_work, work, ecash_net)
        work = dict(self.work, coinbasetxn=dict(self.work['coinbasetxn'],
            minerfund=dict(addresses=[], minimumvalue=SUBSIDY * 32 // 100)))
        self.assertRaises(ValueError, helper.get_ecash_work, work, ecash_net)

    def test_missing_or_underpaid_staking_rejected(self):
        work = dict(self.work, height=900000, coinbasetxn=dict(minerfund=self.work['coinbasetxn']['minerfund']))
        self.assertRaises(ValueError, helper.get_ecash_work, work, ecash_net)
        work = dict(self.work, height=900000, coinbasetxn=dict(self.work['coinbasetxn'],
            stakingrewards=dict(payoutscript=dict(hex=STAKER_SCRIPT.hex()), minimumvalue=SUBSIDY * 9 // 100)))
        self.assertRaises(ValueError, helper.get_ecash_work, work, ecash_net)

    def test_simplegbt_shape_parses_identically(self):
        mf_script = list(ecash_net.PARENT.MINER_FUND_SCRIPTS)[0].hex()
        work = dict(self.work, height=900000,
            coinbasetxn={},
            minerfund=dict(script=mf_script, amount=SUBSIDY * 32 // 100),
            stakingrewards=dict(script=STAKER_SCRIPT.hex(), amount=SUBSIDY * 10 // 100))
        r = helper.get_ecash_work(work, ecash_net)
        self.assertEqual(r['reserved_outputs'], GOOD_OUTPUTS)
        self.assertEqual(r['payout_subsidy'], SUBSIDY - SUBSIDY * 32 // 100 - SUBSIDY * 10 // 100)

    def test_pre_staking_height_allows_missing_staking(self):
        work = dict(self.work, height=700000, coinbasetxn=dict(minerfund=self.work['coinbasetxn']['minerfund']))
        r = helper.get_ecash_work(work, ecash_net)
        self.assertEqual(len(r['reserved_outputs']), 1)


if __name__ == '__main__':
    unittest.main()
