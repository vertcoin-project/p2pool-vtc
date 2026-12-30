import json
import os
import time
import unittest

from p2pool import data as p2pool_data, ltc_merged
from p2pool.bitcoin import data as bitcoin_data, script
from p2pool.util import pack

GOLDEN_DIR = os.environ.get('P2POOL_GOLDEN_DIR', os.path.join(os.path.dirname(__file__), 'golden'))
NET = __import__('p2pool.networks.litecoin_v36', fromlist=['dummy'])


class LtcMergedTests(unittest.TestCase):
    def test_decay_and_shared_helpers(self):
        self.assertEqual(ltc_merged.decay_per(4320), 1098805958160)
        self.assertEqual(len(ltc_merged.GENTX_BEFORE_REFHASH), 35)
        self.assertEqual(ltc_merged.GENTX_BEFORE_REFHASH.hex(),
                         '17a9148c6272621d89e8fa526dd86acff60c7136be8e8587'
                         '00000000000000002a6a28')
        self.assertEqual(ltc_merged.merged_height_push(100).hex(), '0164')
        self.assertEqual(ltc_merged.canonical_merged_script_sig(100),
                         b'\x01\x64/P2Pool v36/')

    def test_golden_gentx_vectors(self):
        if not os.path.isdir(GOLDEN_DIR):
            self.skipTest('golden fixtures not present')
        for name in ('empty_difftest_p2wpkh', 'empty_difftest_p2pkh',
                     'twotx_difftest_p2wpkh', 'threetx_difftest_p2pkh'):
            c = json.load(open(os.path.join(
                GOLDEN_DIR, 'ltc_gentx_%s.json' % name)))
            fix = c['artifact']
            sdf = fix['share_info']['share_data']
            txs = []
            tx_map = {}
            for rh, fee in zip(c['gbt_transactions'], c['gbt_transaction_fees']):
                raw = bytes.fromhex(rh)
                h = bitcoin_data.hash256(raw)
                hx = '%064x' % h
                tx = dict(data=rh, txid=hx, hash=hx, fee=fee, weight=len(raw) * 4)
                txs.append(tx)
                tx_map[bitcoin_data.hex_to_hash(hx)] = tx
            sd = dict(previous_share_hash=None,
                      coinbase=bytes.fromhex(sdf['coinbase']['__hex__']),
                      nonce=sdf['nonce'], pubkey_hash=sdf['pubkey_hash'],
                      pubkey_type=sdf['pubkey_type'], subsidy=sdf['subsidy'],
                      donation=sdf['donation'], stale_info=None,
                      desired_version=36)
            hashes = [bitcoin_data.hex_to_hash(h)
                      for h in c['gbt_transaction_hashes']]
            tracker = p2pool_data.OkayTracker(NET)
            si, gentx, other, get_share = ltc_merged.LtcMergedShare36.generate_transaction(
                tracker, sd, int(c['block_target_hex'], 16), int(c['frozen_epoch']),
                2**256 - 1, dict(branch=[], index=0),
                list(zip(hashes, c['gbt_transaction_fees'])), NET,
                known_txs=tx_map, base_subsidy=c['subsidy'])
            self.assertEqual(bitcoin_data.tx_type.pack(gentx).hex(),
                             fix['gentx_hex'])
            self.assertEqual(other, hashes)
            si_type = ltc_merged.LtcMergedShare36.get_dynamic_types(NET)['share_info_type']
            self.assertEqual(si_type.pack(si).hex(),
                             fix['share_info_packed_hex'])

    def test_aux_commitment_multi(self):
        base = dict(
            version=0x620004, previous_block=1, merkle_root=2,
            timestamp=1700000000, bits=bitcoin_data.FloatingInteger(0x1a009aa3),
            nonce=0)
        doge = dict(
            chain_id=98, block_hash=bitcoin_data.hash256(
                bitcoin_data.block_header_type.pack(base)),
            target=10**9, info=dict(chain_id=98))
        other_hdr = dict(base, version=0x320004)  # chain id 50 in nVersion>>16
        other = dict(
            chain_id=50,
            block_hash=bitcoin_data.hash256(
                bitcoin_data.block_header_type.pack(other_hdr)),
            target=10**9, info=dict(chain_id=50))
        entries = [doge, other]
        mm = ltc_merged.build_aux_commitment(entries)
        self.assertEqual(len(mm), 44)
        self.assertEqual(mm[:4], b'\xfa\xbemm')
        root = pack.IntType(256, 'big').unpack(mm[4:36])
        size = pack.IntType(32).unpack(mm[36:40])
        self.assertGreaterEqual(size, 2)
        self.assertNotEqual(doge['aux_index'], other['aux_index'])
        why = ltc_merged.check_merged_aux_commitment(
            [(e['chain_id'], bitcoin_data.block_header_type.pack(
                base if e['chain_id'] == 98 else other_hdr)) for e in entries],
            root, size)
        self.assertEqual(why, '')
        bad = ltc_merged.check_merged_aux_commitment(
            [(98, bitcoin_data.block_header_type.pack(dict(base, nonce=1))),
             (50, bitcoin_data.block_header_type.pack(other_hdr))],
            root, size)
        self.assertIn('aux root', bad)

    def test_doge_block_builder(self):
        tpl = dict(version=0x620004, height=100,
                   coinbasevalue=1000000000, previousblockhash='%064x' % 123,
                   curtime=1700000000, bits='1a009aa3',
                   target='0000000000000071e667' + '0' * 52,
                   auxpow=dict(chainid=98, target='0000000000000071e667' + '0' * 52),
                   transactions=[])
        tracker = p2pool_data.OkayTracker(NET)
        b = ltc_merged.build_merged_block_from_template(tpl, tracker, None)
        self.assertEqual(b['info']['chain_id'], 98)
        self.assertEqual(b['header']['version'] >> 16, 98)
        self.assertEqual(len(b['info']['block_header']), 80)


if __name__ == '__main__':
    unittest.main()
