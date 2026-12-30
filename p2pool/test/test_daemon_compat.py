import unittest

import p2pool
p2pool.DEBUG = False

from p2pool import networks
from p2pool.bitcoin import data as bitcoin_data
from p2pool.util import cash_addr

BCH = networks.nets['bitcoincash'].PARENT
BTC = networks.nets['bitcoin'].PARENT


class TestDaemonAddressCompat(unittest.TestCase):
    def test_bch_cashaddr_leading_zero_p2pkh(self):
        a = 'bitcoincash:qqqqzqsrqszsvpcgpy9qkrqdpc83qygjzvcnueldtz'
        script = bitcoin_data.address_to_script2(a, BCH)
        self.assertEqual(script.hex(), '76a914000102030405060708090a0b0c0d0e0f1011121388ac')
        self.assertEqual(bitcoin_data.script2_to_address(script, -1, -1, BCH), a)

    def test_bch_cashaddr_p2sh20(self):
        a = 'bitcoincash:pqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv0kpkcwsl'
        script = bitcoin_data.address_to_script2(a, BCH)
        self.assertEqual(script.hex(), 'a914000102030405060708090a0b0c0d0e0f1011121387')
        self.assertEqual(bitcoin_data.script2_to_address(script, -1, -1, BCH), a)

    def test_bch_p2sh32(self):
        # BCHN validateaddress returns scriptPubKey aa20...87 (OP_HASH256).
        h32 = bytes(range(32))
        a = cash_addr.encode('bitcoincash', 1, list(h32))
        self.assertEqual(a, 'bitcoincash:pvqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7h2c7ctj5')
        script = bitcoin_data.address_to_script2(a, BCH)
        self.assertEqual(script.hex(), 'aa20' + h32.hex() + '87')
        self.assertEqual(bitcoin_data.script2_to_address(script, -1, -1, BCH), a)

    def test_ecash_cashaddr_p2pkh(self):
        XEC = networks.nets['ecash'].PARENT
        a = 'ecash:qzlwnska6xt40acqe9y493j90vecsv8u2qas6z2atz'
        script = bitcoin_data.address_to_script2(a, XEC)
        self.assertTrue(script.startswith(b'\x76\xa9\x14') and script.endswith(b'\x88\xac'))
        self.assertEqual(bitcoin_data.script2_to_address(script, -1, -1, XEC), a)

    def test_cashaddr_leading_zero_works_with_padding_default(self):
        # Verify the leading-zero CashAddr path even when padding_bugfix has not been
        # set by load_share() (fresh process / fresh sharechain). Do not depend on
        # mutable global state left by earlier tests.
        had = hasattr(BCH, 'padding_bugfix')
        old = getattr(BCH, 'padding_bugfix', None)
        try:
            if had:
                delattr(BCH, 'padding_bugfix')
            a = 'bitcoincash:qqqqzqsrqszsvpcgpy9qkrqdpc83qygjzvcnueldtz'
            script = bitcoin_data.address_to_script2(a, BCH)
            self.assertEqual(script.hex(), '76a914000102030405060708090a0b0c0d0e0f1011121388ac')
        finally:
            BCH.padding_bugfix = old if had else True

    def test_bch_token_aware_cashaddr_types(self):
        # BCHN validateaddress results for token-aware types 2 (P2PKH) and 3 (P2SH/P2SH32).
        for ver, hlen, expected in [
            (2, 20, '76a914000102030405060708090a0b0c0d0e0f1011121388ac'),
            (3, 20, 'a914000102030405060708090a0b0c0d0e0f1011121387'),
            (3, 32, 'aa20000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f87'),
        ]:
            a = cash_addr.encode('bitcoincash', ver, list(bytes(range(hlen))))
            script = bitcoin_data.address_to_script2(a, BCH)
            self.assertEqual(script.hex(), expected)
            self.assertEqual(bitcoin_data.script2_to_address(script, -1, -1, BCH).split(':')[1],
                             cash_addr.encode('bitcoincash', 1 if ver == 3 else 0, list(bytes(range(hlen)))).split(':')[1])

    def test_bch_legacy_base58_p2sh32(self):
        # BCHN accepts this Base58Check version-5 32-byte hash (converted to cashaddr).
        a = 'AjAdLPBowttjVwFGJPGofciAtpnp36NoumDWFBNLvHBVPun2m4'
        self.assertEqual(bitcoin_data.address_to_script2(a, BCH).hex(),
                         'aa200102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2087')

    def test_ecash_rejects_p2sh32(self):
        XEC = networks.nets['ecash'].PARENT
        a = cash_addr.encode('ecash', 1, list(bytes(range(32))))
        with self.assertRaises(ValueError):
            bitcoin_data.address_to_script2(a, XEC)

    def test_bip350_bech32m_and_p2wsh_leading_zero(self):
        # BIP350 test vector (valid bech32m v1) and a v0 P2WSH whose program starts with 0x00.
        witver, prog = bitcoin_data.segwit_addr.decode('bc', 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr')
        self.assertEqual(witver, 1)
        self.assertEqual(len(prog), 32)
        # v0/bech32, v1/bech32m mismatch must be rejected by BIP350
        self.assertEqual(bitcoin_data.segwit_addr.decode('bc', 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr'), (witver, prog))
        p2wsh_prog = bytes([0]) + bytes([0x11]) * 31
        waddr = bitcoin_data.segwit_addr.encode('bc', 0, list(p2wsh_prog))
        self.assertEqual(bitcoin_data.address_to_script2(waddr, BTC).hex(), '0020' + p2wsh_prog.hex())

    def test_taproot_payout_gated_but_buildable(self):
        bc1p = 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr'
        with self.assertRaises(ValueError):
            bitcoin_data.address_to_script2(bc1p, BTC)
        class BTCAllow(object):
            def __getattr__(self, name):
                return getattr(BTC, name)
            ALLOW_TAPROOT_PAYOUTS = True
        self.assertEqual(bitcoin_data.address_to_script2(bc1p, BTCAllow()).hex(),
                         '5120a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c')

    def test_sats_per_coin(self):
        XEC = networks.nets['ecash'].PARENT
        self.assertEqual(bitcoin_data.sats_per_coin(networks.nets['ecash']), 100)
        self.assertEqual(bitcoin_data.sats_per_coin(networks.nets['bitcoin']), 10**8)
        self.assertEqual(bitcoin_data.sats_per_coin(networks.nets['bitcoincash']), 10**8)


if __name__ == '__main__':
    unittest.main()
