import unittest
from p2pool import data as p2pool_data, networks
from p2pool.bitcoin import dgb_pow

HEADER_VECTORS = {
    'odo': ('020e0020bd71c85ae7ac6ec8b029578d14656c9f9fb175d6ff74f66b7c61e6c10ff7b0ec5112dadded44ed44c985a97d9416080b735f7ce00e122c4ca63129326b7b330ceec82e6b643b2e1aa8cfbb0f', 0x0000000000000ba63a23b2673bd498eaa6940410715b8317fb77d92e89513885, '1a2e3b64'),
    'skein': ('02060020d7594ff247d5e6868a2c02eedae87b5caca6c14685f3755f5ec773effc5f178654f6e2e4a3658f28b7d6088db5a64a45b3b35b2d21fc9c7d6781d0aefc37de8137c92e6bfc55011a067fca5b', 0x000000000000007ad1d71b842964e33c8ad1e35c021fe41ecff03310cc0e5079, '1a0155fc'),
    'sha256d': ('02826428e24e3c802874fa876aa8e6dc4b43c298bee80d2f1c07e8da04000000000000003a71d1a878960cab4b7f6e896469f09e8a6abb5f30fa0f00cbb01fb10690a755d8c82e6bbb85041968e23342', 0x0000000000000003ab5d6a6fd38c3d71dcf8dbce952b19cca2a4f70f36bf7dad, '190485bb'),
    'scrypt': ('02000020f50bd8f21908b9ec8f96d1e5a5b4f24f3d34a4a1d3d06c7503000000000000000cbc584fce015ec8ca4fc4840eb0b4bad471f29792ad967f9feb4395ce93052cc4c82e6bb836571a0ab7a1fe', 0x00000000000037b57a60b36a1216f9a36dc11cb07f45d7032128b65e3e66a4b7, '1a5736b8'),
    'qubit': ('02080020183b2dfc4fa9665e6e36d364ebeafcdf82f816b7e2707f7e000000000000000047870076ca5876bf868d8d393ea951b9571fe874ac0f5bcd4887e2c61ae5e6f59fc82e6b14b92d1a4c16d959', 0x0000000000001f7316d8add64829d1714291b643030d581e361ee67b34f336cd, '1a2db914'),
}

FIXED_VECTORS = {
    'scrypt': 0xd2a91baa45263cfd16c4fef0fb0776382d0e011ec70530496ef91d801a0a54bc,
    'skein': 0xe8bb967a651a0912e4541208a8ca743aa3cf62024705aa7fbdf5dd3e4241e84d,
    'qubit': 0x157c17db4331cd2ace34975ee741a201e8c9ce0b586d0ce1f95a7a27c95f445f,
    'odo': 0x257168982fc976682c2b77ce6bb6bab90802782827ce85fa8a6fc4e1ecc370ad,
}

LEGACY_SHARES = {
    'sha': ('23fd5001fe02025625f025f20c74efbea816f9a808a8c9e42cb58be90e2185b943c92d72db45dfa9f6ea182d6b7932051962026111c4047b25c3651fca6b53327b0061b1edecc7ece6f90776acbd4a0400000000003d04294e7a012cfabe6d6d870e37d499583f4dd3093f74cfb8be40657c34619f0a5577ff72ebea20ce319f10000000000000007032702d7370622e78797adcb32baf2244386f56367143486965586d584d437657644c463346736737563138374b4a38664521c4faa405000000000000230000000000000000000000000000000000000000000000000000000000000000002ff0c53d79771da760f8cc68fed4f2f1ff6c6e7d38d2d57313c50300000000000947011c3882251bf8182d6bb3f83e004e64ddbca35e54304c06000000000000000000000020000001874b71de0a8367c3fcbe1b7f8ab3ff676aefd710520f7f2976f979a332620de3fdd70100', 35, 'D8oV6qCHieXmXMCvWdLF3Fsg7V187KJ8fE', 0, 0x511d1d947e6fba531f303f1e17ff46de12dead2effaada63ffa32c9658ffea4b),
    'scr': ('23fd5001fe02000020e5306c16901437e2fb29d28302c0d9907bae49ce6aa43a6409000000000000000265676a8ddf461a9ea1162b17b70d187da53eba614ace72cac2212bccd3bca6aa02083493ba011333ae59623d04161a6d012cfabe6d6d284582c6be84eeff53b495d9a93e8a296f6a8b7c1562333dfefb8d028e6bdbe302000000000000007032702d7370622e78797abda10c8e224437626e65786b6975556f4b455470574858544e324870416831436e5552355a686df97b61f8050000000000fe2300000000000000000000000000000000000000000000000000000000000000000008c1bbc2eb213586e3ad2d05e362032176454b91378f784f1842480a6d6884dc6384601d9c37031d1c65676acb260700edb32e0b3d1b2500000000000000000000b716f7800300000085774b1c9bc871d2d8dd8185965394b64c257372fce86b134ecdcbfd79d747c3fd360100', 35, 'D7bnexkiuUoKETpWHXTN2HpAh1CnUR5Zhm', 0, 0xdd9f7357ece172d17b543fbb3d2bfba45307765ca59c756de7cf8c3aabde791a),
    'qub': ('23fd2301fe02080020242af6ad26a67bad4f002bf9e6adb4fe9c6b9381e89611ffb074960710b6cc843ef72a6b42a2211a646648a198eddbd52561a7c4b55d24f44b11a3caab431651d0f0f024e1ac9ef35d1b1d251004be297a017032702d7370622e78797aa95fe97e224451674b6555504d6e4667324d55464354645037384858386241526d5174536a6d4521c4faa4050000008f0200230000000000000000000000000000000000000000000000000000000000000000007366458c78eb2c52ad62989f683c31c94e52070be257a10d289a3a60ff595c61751c031c708c1a1b3ff72a6b10bb3f00d7482f8c485233d400000000000000000047e9d55d0a0000008fc4792141bf5bf0cce87fd48caac7fe16d02da239ac631cf28d2f419f42f5a7fd060100', 35, 'DQgKeUPMnFg2MUFCTdP78HX8bARmQtSjmE', 655, 0x5085a25b5ef6a1c204569a0d8cf090854e570177874afef8abf107ee61046c36),
    'sk': ('22fd2401fe02060020475ee81ed8669161f1dd16bf0964cd6c214e60501dd834883b73a09c10bae3f32b1e276b2cd8021a4254579c2f6b919cda347d97e8423f808011b498af85970c6cf19a86321133e840d856e9110418e879012f7032706f6f6c2d4447422fb5dab10b2244367738384b4e39367a426d4c724b436956486543485270466a6868467a4c48517421c4faa405000000000000220000000000000000000000000000000000000000000000000000000000000000000d6bc802d9ae0031857f36d3a2bd03a74a916aebcb7ed8bc3f5bd49c1b8c64465b407e1cf7a7081c2c1e276b932c10000664435238f8e103000000000000000000000000001f000000512869ba48d84c97c53dccb2c4b3af7f543218ba7ada97781e3109f2107f5d69fd0a0100', 34, 'D6w88KN96zBmLrKCiVHeCHRpFjhhFzLHQt', 0, 0x456c446046e9f5afd492c106421dc16c942434be006db0e882bb8e18ddadc08e),
}

class TestDGB(unittest.TestCase):
    def test_profiles(self):
        expected = {
            'sha': ('sha256d', '4b62545b1a631a50', '1c0553f23ebfcf00', 5026, 5027, 3501, 3502, 35, 35, True),
            'scr': ('scrypt', '4b62545b1a631afe', '1c0553f23ebfcffe', 5024, 5025, 3501, 3501, 35, 35, True),
            'qub': ('qubit', '4b62545b1a631a5c', '1c0c664ba42cb70d', 5022, 5023, 3501, 3501, 35, 35, True),
            'sk': ('skein', '4b62545b1a631a5c', '1c0553f23ebfcf0d', 5028, 5029, 3301, 3301, 33, 34, True),
            'odo': ('odo', '4b62545b1a631a5c', '1c0553f23ebfcf0d', 5030, 5031, 3501, 3501, 35, 35, False),
        }
        for k, e in expected.items():
            net = networks.nets['digibyte_' + k]
            self.assertEqual(net.PARENT.GBT_ALGO, e[0])
            self.assertEqual(net.IDENTIFIER.hex(), e[1])
            self.assertEqual(net.PREFIX.hex(), e[2])
            self.assertEqual((net.P2P_PORT, net.WORKER_PORT), (e[3], e[4]))
            self.assertEqual((net.MINIMUM_PROTOCOL_VERSION, net.P2P_PROTOCOL_VERSION), (e[5], e[6]))
            self.assertEqual((net.SEGWIT_ACTIVATION_VERSION, net.GENESIS_SHARE_VERSION), (e[7], e[8]))
            self.assertEqual(net.PERSIST, e[9])
            self.assertFalse(net.V36_ENABLED)
            self.assertEqual(net.SHARE_PERIOD, 15)
            self.assertEqual(net.CHAIN_LENGTH, 2880)
            self.assertEqual(net.BLOCK_MAX_WEIGHT, 4000000)
            self.assertEqual(net.PARENT.BLOCK_PERIOD, 75)
            self.assertEqual(net.PARENT.SYMBOL, 'DGB')
            self.assertIn('digidollar', net.SOFTFORKS_REQUIRED)
            self.assertIn('algolock', net.SOFTFORKS_REQUIRED)
        self.assertTrue(networks.nets['digibyte_sk'].LEGACY_SHARE_V34)
        self.assertIs(p2pool_data.get_share_class(networks.nets['digibyte_sk'], 34), p2pool_data.Share34)
        self.assertIs(p2pool_data.get_share_class(networks.nets['digibyte_sha'], 35), p2pool_data.Share)
        self.assertIsNone(p2pool_data.get_share_class(networks.nets['digibyte_sha'], 36))

    def test_donation_scripts(self):
        don = {'sha': 'DQ8AwqR2XJE9G5dSEfspJYH7Spre85dj6L', 'scr': 'DQ8AwqR2XJE9G5dSEfspJYH7Spre85dj6L', 'qub': 'D8oV6qCHieXmXMCvWdLF3Fsg7V187KJ8fE', 'sk': 'DQ8AwqR2XJE9G5dSEfspJYH7Spre85dj6L', 'odo': 'D8oV6qCHieXmXMCvWdLF3Fsg7V187KJ8fE'}
        for k, addr in don.items():
            self.assertEqual(p2pool_data.donation_script_to_address(networks.nets['digibyte_' + k]), addr)
        self.assertEqual(p2pool_data.get_donation_script(networks.nets['digibyte_qub']).hex().upper(),
                         '41049165EC5B3FBC7D98CA4D9D024C3D2D1D918796C001C2ADE5A3ED61CA5BC30ED683FC5231701D863BF4FF372D67C3920E65FEE20F5315D2F1409E787DF643EDACAC')

    def test_subsidy(self):
        s = networks.nets['digibyte_sha'].PARENT.SUBSIDY_FUNC
        self.assertEqual(s(0), 72000 * 10**8)
        self.assertEqual(s(1439), 72000 * 10**8)
        self.assertEqual(s(1440), 16000 * 10**8)
        self.assertEqual(s(5760), 8000 * 10**8)
        self.assertEqual(s(1430000), 2157 * 10**8 // 2)
        self.assertEqual(s(24800000), 24242734113)
        self.assertEqual(s(24799940), 24242734113)

    def test_pow_vectors_validate_blocks(self):
        fns = {'sha256d': None, 'scrypt': dgb_pow.hash_scrypt, 'skein': dgb_pow.hash_skein,
               'qubit': dgb_pow.hash_qubit, 'odo': dgb_pow.hash_odocrypt}
        for algo, (hdr_hex, expected_hash, bits_hex) in HEADER_VECTORS.items():
            hdr = bytes.fromhex(hdr_hex)
            if fns[algo] is None:
                from p2pool.bitcoin import data as bitcoin_data
                h = bitcoin_data.hash256(hdr)
            else:
                h = fns[algo](hdr)
            self.assertEqual(h, expected_hash, algo)
            bits = int(bits_hex, 16)
            exp, man = bits >> 24, bits & 0xffffff
            target = man << (8 * (exp - 3))
            self.assertLessEqual(h, target, algo)

    def test_fixed_hash_vectors(self):
        self.assertEqual(dgb_pow.hash_scrypt(bytes(range(80))), FIXED_VECTORS['scrypt'])
        self.assertEqual(dgb_pow.hash_skein(bytes(range(80))), FIXED_VECTORS['skein'])
        self.assertEqual(dgb_pow.hash_qubit(bytes(range(80))), FIXED_VECTORS['qubit'])
        self.assertEqual(dgb_pow.hash_odocrypt(bytes(range(80))), FIXED_VECTORS['odo'])

    def test_legacy_share_chains(self):
        for k, (hx, ver, addr, donation, gentx) in LEGACY_SHARES.items():
            net = networks.nets['digibyte_' + k]
            s = p2pool_data.load_share(p2pool_data.share_type.unpack(bytes.fromhex(hx)), net, None)
            self.assertEqual(s.VERSION, ver)
            self.assertEqual(s.address, addr)
            self.assertEqual(s.share_data['donation'], donation)
            self.assertEqual(s.gentx_hash, gentx)
            self.assertLessEqual(s.pow_hash, s.target)


if __name__ == '__main__':
    unittest.main()
