import os
import unittest

import p2pool
p2pool.BENCH = False
p2pool.DEBUG = False

from p2pool import data, networks
from p2pool.bitcoin import helper as bitcoin_helper
from p2pool.bitcoin import alt_pow, data as bitcoin_data


def D(x):
    return bytes.fromhex(x)


GLC_HDR = '00000020d1940f4029a5169e7334c5b6e56cd67a84e0a29a3bebc06e0728a747c379d3e824f18c379f517f6c9d4c6489cbff187206a02fd04e0ca497c2351126af9a3e71436b2f6b46bf0a1c5e00773f'
GLC_BITS = '1c0abf46'
GLC_POW = '0000000009af4e4f788841b66104515a5c4cf6e0bb66bbe796a2e59095df6319'
GLC_HASH = '5b758572eb0e048f55f45d52cd4674cd75e1cb0316cc0d41b673b58c4a83dcc0'
GRLC_HDR = '00000020f9b27ebf1b01bf5ada6410930d08062ada50e527ab5f22e6377dd7f37d2e84b6cc72775811e290d255491c4b1c0458c0355b5d372a743a1b20ada579b34502d8886f2f6be5fc001d00d4bfa0'
GRLC_BITS = '1d00fce5'
GRLC_POW = '00000000679e5090f9c17a4d2de3a50bb799ca60734e71c07f0a24dbe527d077'
GRLC_HASH = '91686f11a258b254b15d92067d863e03476fb2b684e078a9e833f30179f13f4f'
VTC_HDR = '00000020c8a0cb8d11977d7c8be56511f88ef00aa3d7a16a0a6528301189ca0798074891fc966f5103ef5282fd4e6f1f397ff684a585566281ad606a34c696daf18636a06d712f6b10ce0c1c34700900'
VTC_BITS = '1c0cce10'
VTC_POW = '0000000009aa2e7c61b7a787933cae558f78a9dc5540a9a0aee0a8c9e34b3483'
VTC_HASH = 'cc6b64dfd299739e2248f901cf24629e1025193109f5d156c5d8f55d3b042512'
LCC_SHA_HDR = '00000000815a0514fbd573c1f7c748afe963d1f3cf9df92f669b2b649e030000000000008e999cc5f4fc31989d3f3b20135a141eee6f7c7a8fb893bd4a030da3b05b8014a3712f6ba349041ac75db135'
LCC_SHA_BITS = '1a0449a3'
LCC_SHA_POW = '00000000000000ff32934c4764c0b8805a3e0b185648d9704d76a7a0ad72f163'
LCC_SHA_HASH = '00000000000000ff32934c4764c0b8805a3e0b185648d9704d76a7a0ad72f163'
LCC_MX_HDR = '00000100ada3db8b0160142d009a4144b3dfad0a658bd19278987eb42c02000000000000e239e9d1b6c46d8bdea7911727190710126f51df2905b8f90cd3db6d9f86e407e56f2f6b67041b1d0ee4638e'
LCC_MX_BITS = '1d1b0467'
LCC_MX_POW = '0000001451967449a9b6e58709c2f32832185a210b564e8f83cdc78582041b66'
LCC_MX_HASH = 'a24fa59c90ada53a2a928eb8d77773d8832e17080d4bdd0c794189f3dea12904'
BTX_HDR = '0000002014d932f53f775b535908a5a837db4173d7257b62af4136d6ca41b552d274ee0b9103de5e1173dab8d26f9655d8c1140e87124a18671c9781eb047531c3f27911fa722f6b7b22181c07d77db7'
BTX_BITS = '1c18227b'
BTX_POW = '0000000007b80a965fd441eb6537bbbd24f3d89d01bc4ee5111aa3557ec36c4a'
BTX_HASH = 'b19f4da0719e44655feb731a5061c5035d42bc581edadac0b9f94d3b3c44abd2'
AVN_X16_HDR = '00000032b1b31bfccefb6432e8a916edfff243e454c5f2ef2ec0d14c3863212600000000559f475a716cb7d5cd37218af7b43ee82238f9e5feedd39bffd92b584251d6f2ef7b2f6b0a9c3d1c01f7a41c'
AVN_X16_BITS = '1c3d9c0a'
AVN_X16_POW = '0000000018dc10b9cbfec216095b7e48f8acc11c7dab0c416cfaef70f47ed20b'
AVN_MX_HDR = '000001326b5d6662e8124c5759cef50c3f374b7eb5f83e9f76ed29f5b00be21901000000f89014563cb61ed1c9d4ca683dbe3a36bd504303b5262b9c97d8e7fdb53416bc3d7c2f6b0ca5001e8e0b2200'
AVN_MX_BITS = '1e00a50c'
AVN_MX_POW = '0000004a23cc356745b42979c79ef9ac9fa17ef320d897723f9c2d6f0bcd572d'


def target_from_bits(bits_hex):
    return bitcoin_data.FloatingIntegerType().unpack(bytes.fromhex(bits_hex)[::-1]).target


class TestNewCoinProfiles(unittest.TestCase):
    def test_profiles(self):
        expect = {
            'glc': ('glc', 70015, [], None, 0x20000000, None, 'glc'),
            'bitcore': ('bitcore', 80008, ['segwit'], None, 0x20000000, 34, 'btx'),
            'vertcoin': ('vertcoin', 70016, ['segwit', 'taproot'], None, 0x20000004, 35, 'vtc'),
            'garli': ('garli', 70016, ['segwit'], None, 0x20000004, 35, 'grlc'),
            'avian_mx': ('avian_mx', 70033, ['segwit'], {'powalgo': 'minotaurx'}, 0x02010000, None, 'avn'),
            'avian_x16rt': ('avian_x16rt', 70033, ['segwit'], {'powalgo': 'x16rt'}, 0x20000000, 34, 'avn'),
            'lcc': ('lcc', 70015, ['segwit'], {'powalgo': 'sha256d'}, 0x00000000, 34, 'lcc'),
            'lcc_mx': ('lcc_mx', 70015, ['segwit'], {'powalgo': 'minotaurx'}, 0x00010000, 34, 'lcc'),
        }
        for name, (pname, p2pver, rules, params, minver, segwit_ver, hrp) in expect.items():
            net = networks.nets[name]
            self.assertEqual(net.PARENT.NAME, pname)
            self.assertEqual(net.PARENT.P2P_VERSION, p2pver)
            self.assertEqual(net.GBT_RULES, rules)
            self.assertEqual(getattr(net, 'GBT_PARAMS', None), params)
            self.assertEqual(net.MIN_BLOCK_VERSION, minver)
            self.assertEqual(getattr(net, 'SEGWIT_ACTIVATION_VERSION', None), segwit_ver)
            self.assertEqual(net.PARENT.HUMAN_READABLE_PART, hrp)
            self.assertFalse(net.V36_ENABLED)

    def test_genesis_share_versions(self):
        for name in ['glc', 'bitcore', 'vertcoin', 'garli']:
            net = networks.nets[name]
            self.assertEqual(net.GENESIS_SHARE_VERSION, 35)
            self.assertFalse(getattr(net, 'LEGACY_SHARE_V34', False))
            self.assertIs(data.get_share_class(net, 35), data.Share)
        for name in ['avian_mx', 'avian_x16rt', 'lcc', 'lcc_mx']:
            net = networks.nets[name]
            self.assertEqual(net.GENESIS_SHARE_VERSION, 34)
            self.assertTrue(net.LEGACY_SHARE_V34)
            self.assertIs(data.get_share_class(net, 34), data.Share34)

    def test_donation_scripts_match_legacy_sharechains(self):
        expect = {
            'glc': '41042fa752ccd59d6cfb3cfe926db71e4fb04c36df89318605f45938dca048278afc7eb1f114e84fd7509a3bc99bd870578aaaee65c2516959c5ff8487286e19db4bac',
            'bitcore': '4104c91dd116e25cb005af0429fb350b9dbe69cc568ab227b911d5cc6eac4cef4e0b3b56847f00484af124085e738a45f4680d54705027210e93c7668ee9ca44580cac',
            'vertcoin': '410440f12d23d1936729d7a27ad3915fd94f38a995b1ebbf327f3cab14367497dcd04545c207eec3e757e56542493cd64aad9cc61605df29f1da0e0fbff4747d27faac',
            'garli': '4104e7c5c53f31c259bb4b55586e66ceedc8f021d28d4d044de6ec648ae44635054077d4bd13f0a243c06e1de8df8d0855882bf718d13551072a8b2da54e2747165eac',
            'avian_mx': '41043a3682f03a20ed7f7f287ccf3370dfb4b72fe5f96024b23fc86ebe020b8b82e9dcb75f8983ba60675e9e153e475488a6baa378aef939f002337fb39d3e4d1e20ac',
            'avian_x16rt': '41043a3682f03a20ed7f7f287ccf3370dfb4b72fe5f96024b23fc86ebe020b8b82e9dcb75f8983ba60675e9e153e475488a6baa378aef939f002337fb39d3e4d1e20ac',
        }
        for name, script in expect.items():
            self.assertEqual(data.get_donation_script(networks.nets[name]), bytes.fromhex(script))
        self.assertEqual(data.get_donation_script(networks.nets['lcc']), data.DONATION_SCRIPT)

    def test_subsidy_functions_match_live_gbt(self):
        self.assertEqual(networks.nets['glc'].PARENT.SUBSIDY_FUNC(2654347), 300000000)
        self.assertEqual(networks.nets['garli'].PARENT.SUBSIDY_FUNC(6845890), 9765625)
        self.assertEqual(networks.nets['vertcoin'].PARENT.SUBSIDY_FUNC(2739537), 625000000)
        self.assertEqual(networks.nets['lcc'].PARENT.SUBSIDY_FUNC(4610928), 78125000)
        self.assertEqual(networks.nets['lcc'].PARENT.SUBSIDY_FUNC(4200000), 78125000)
        self.assertEqual(networks.nets['lcc'].PARENT.SUBSIDY_FUNC(4199999), 156250000)
        self.assertEqual(networks.nets['bitcore'].PARENT.SUBSIDY_FUNC(1910364), 78125000)
        self.assertEqual(networks.nets['bitcore'].PARENT.SUBSIDY_FUNC(10001), 312500000)
        self.assertEqual(networks.nets['bitcore'].PARENT.SUBSIDY_FUNC(1), 1628733750000000)

    def test_pow_vectors(self):
        for hdr, bits, powhex, bh, fn in [
            (GLC_HDR, GLC_BITS, GLC_POW, GLC_HASH, alt_pow.hash_scrypt),
            (GRLC_HDR, GRLC_BITS, GRLC_POW, GRLC_HASH, alt_pow.hash_allium),
            (LCC_SHA_HDR, LCC_SHA_BITS, LCC_SHA_POW, LCC_SHA_HASH, lambda x: bitcoin_data.hash256(x)),
            (LCC_MX_HDR, LCC_MX_BITS, LCC_MX_POW, LCC_MX_HASH, alt_pow.hash_minotaurx),
            (BTX_HDR, BTX_BITS, BTX_POW, BTX_HASH, alt_pow.hash_megabtx),
        ]:
            raw = D(hdr)
            self.assertEqual(format(fn(raw), '064x'), powhex)
            self.assertLessEqual(int(powhex, 16), target_from_bits(bits))
            self.assertEqual(format(bitcoin_data.hash256(raw), '064x'), bh)


    def test_myr_arg_profile_pow_and_subsidy(self):
        # Myriadcoin Core 0.18.1.0, Argon2d algo, height 3740919 block.
        MYR_HDR = '000c5a206d6738d895357c2a0ec2688b29e7f05b807b4c9a396e35a59e8c7d49d801e6923e2372190bd5b5d73a098d8b267abb5811a5b76a76e787925fecb17b6e325d61d08b2f6b9b16211d0004d809'
        MYR_POW = '0000000ad7f89fa50a3dfa7a4f0015d1bb78ded0def8d40244a7eec8fd519616'
        MYR_BLOCK = 'e8fea8f7fc34a076413ac2af63f237f1c78ac6f5d0428347993173fa0d432d67'
        raw = D(MYR_HDR)
        self.assertEqual(format(alt_pow.hash_argon2d(raw), '064x'), MYR_POW)
        self.assertEqual(format(bitcoin_data.hash256(raw), '064x'), MYR_BLOCK)
        net = networks.nets['myr-arg']
        self.assertEqual(net.SHARE_PERIOD, 60)
        self.assertEqual(net.P2P_PORT, 6001)
        self.assertEqual(net.WORKER_PORT, 6002)
        self.assertEqual(net.SOFTFORKS_REQUIRED, set(['csv','segwit','legbit','reservealgo','longblocks','argon2d']))
        self.assertEqual(net.PARENT.SUBSIDY_FUNC(1), 1000 * 10**8)
        for h in (2903040, 3386880, 3628800, 3740920):
            self.assertEqual(net.PARENT.SUBSIDY_FUNC(h), 25 * 10**9)
        self.assertIs(net.PARENT.POW_FUNC, net.PARENT.POW_FUNC)

    def test_avn_pow_vectors_and_blockhash_func(self):
        # Avian's block/share hash is the PoW hash (x16rt or minotaurx), not SHA256d.
        for hdr, bits, powhex, fn in [
            (AVN_X16_HDR, AVN_X16_BITS, AVN_X16_POW, alt_pow.hash_x16rt),
            (AVN_MX_HDR, AVN_MX_BITS, AVN_MX_POW, alt_pow.hash_minotaurx),
        ]:
            raw = D(hdr)
            self.assertEqual(format(fn(raw), '064x'), powhex)
            self.assertLessEqual(int(powhex, 16), target_from_bits(bits))
        for netname, fn in [('avian_x16rt', alt_pow.hash_x16rt), ('avian_mx', alt_pow.hash_minotaurx)]:
            net = networks.nets[netname]
            self.assertIs(net.PARENT.BLOCKHASH_FUNC, net.PARENT.POW_FUNC)

    @unittest.skipUnless(os.access(os.path.expanduser('~/.vertcoin/verthash.dat'), os.R_OK), 'verthash.dat not readable')
    def test_verthash_vector(self):
        raw = D(VTC_HDR)
        h = alt_pow.hash_verthash(raw)
        self.assertEqual(format(h, '064x'), VTC_POW)
        self.assertLessEqual(h, target_from_bits(VTC_BITS))
        self.assertEqual(format(bitcoin_data.hash256(raw), '064x'), VTC_HASH)

    def test_btx_share_schema_carries_payments(self):
        net = networks.nets['bitcore']
        f = data.Share.get_dynamic_types(net)['share_info_type'].fields[0][1].fields
        names = [x[0] for x in f]
        self.assertEqual(names[names.index('desired_version') + 1:names.index('desired_version') + 3],
                         ['payment_amount', 'packed_payments'])
        self.assertIn('segwit_data', [x[0] for x in data.Share.get_dynamic_types(net)['share_info_type'].fields])

    def test_avn_founder_and_lcc_display_scale(self):
        for n in ['avian_mx', 'avian_x16rt']:
            p = networks.nets[n].PARENT
            self.assertEqual(p.FOUNDER_ADDRESS, 'rPC7kPCNPAVnUvQs4fWEvnFwJ4yfKvArXM')
            self.assertEqual(p.FOUNDER_PERCENT, 5)
            self.assertEqual(p.SUBSIDY_FUNC(4200001), 62500000000)
        self.assertEqual(networks.nets['lcc'].PARENT.SATS_PER_COIN, 10**7)
        self.assertEqual(networks.nets['lcc_mx'].PARENT.SATS_PER_COIN, 10**7)

    def test_lcc_softforks_and_btx_gbt_rules(self):
        for name in ['lcc', 'lcc_mx']:
            self.assertIn('minotaurx_and_hive_1_2', networks.nets[name].SOFTFORKS_REQUIRED)
        self.assertEqual(bitcoin_helper.clean_gbt_rules(['testdummy', 'csv', 'segwit', '!bad']),
                         ['csv', 'segwit', '!bad'])


class TestLegacyNetworkOutputs(unittest.TestCase):
    def _make_share(self, netname, share_data, target=2**220, version=0x20000000):
        net = networks.nets[netname]
        class TestNet(object):
            def __getattr__(self, name):
                return getattr(net, name)
            MAX_TARGET = 2**256 - 1
        tn = TestNet()
        tracker = data.OkayTracker(tn)
        share_type = data.get_genesis_share_type(tn)
        share_data = dict(share_data, previous_share_hash=None)
        share_info, gentx, other_tx_hashes, get_share = share_type.generate_transaction(
            tracker=tracker,
            share_data=share_data,
            block_target=target,
            desired_timestamp=1700000000,
            desired_target=2**256 - 1,
            ref_merkle_link=dict(branch=[], index=0),
            desired_other_transaction_hashes_and_fees=[],
            net=tn,
            known_txs={},
            base_subsidy=share_data['subsidy'],
        )
        segwit = data.is_segwit_activated(share_type.VERSION, tn)
        ml = share_info['segwit_data']['txid_merkle_link'] if segwit else dict(branch=[], index=0)
        root = bitcoin_data.check_merkle_link(bitcoin_data.hash256(bitcoin_data.tx_id_type.pack(gentx)), ml)
        header = dict(version=version, previous_block=0x1234, merkle_root=root,
            timestamp=1700000000,
            bits=bitcoin_data.FloatingInteger.from_target_upper_bound(target), nonce=0)
        share = get_share(header)
        got = data.load_share(share.as_share(), tn, None)
        self.assertEqual(got.check(tracker), gentx)
        return gentx, got, tracker, tn

    def test_avn_founder_output(self):
        net = networks.nets['avian_mx']
        addr = 'RJRsZ51pqRmJZ8UKKSgH4XHjg2c4mjXhGp'
        subsidy = 62500000000
        gentx, share, tracker, tn = self._make_share('avian_mx', dict(
            coinbase=b'\x03\x40\x42\x0f' + b'p2p-avn', nonce=0, address=addr,
            subsidy=subsidy, donation=0, stale_info=None, desired_version=34), version=0x02010000)
        outs = gentx['tx_outs']
        founder_script = bitcoin_data.address_to_script2(net.PARENT.FOUNDER_ADDRESS, net.PARENT)
        founder_outs = [o for o in outs if o['script'] == founder_script]
        self.assertEqual(len(founder_outs), 1)
        self.assertEqual(founder_outs[0]['value'], subsidy * 5 // 100)
        self.assertEqual(sum(o['value'] for o in outs), subsidy)
        self.assertEqual(share.share_data['subsidy'], subsidy)

    def test_btx_payments_output(self):
        net = networks.nets['bitcore']
        addr = '2EG3VLMpWrkYHjJHKczxYpo7FttL4HJo3c'
        payee = bitcoin_data.pubkey_hash_to_address(0x1234567890abcdef, net.PARENT.ADDRESS_VERSION, -1, net.PARENT)
        subsidy = 78125000
        pay = 39062500
        gentx, share, tracker, tn = self._make_share('bitcore', dict(
            coinbase=b'\x03\x40\x42\x0f' + b'p2p-btx', nonce=0, address=addr,
            subsidy=subsidy, donation=0, stale_info=None, desired_version=35,
            payment_amount=pay, packed_payments=[dict(payee=payee, amount=pay)]), version=0x20000000)
        outs = gentx['tx_outs']
        pay_script = bitcoin_data.address_to_script2(payee, net.PARENT)
        pay_outs = [o for o in outs if o['script'] == pay_script]
        self.assertEqual(len(pay_outs), 1)
        self.assertEqual(pay_outs[0]['value'], pay)
        self.assertEqual(sum(o['value'] for o in outs), subsidy)
        self.assertEqual(share.share_data['payment_amount'], pay)


if __name__ == '__main__':
    unittest.main()
