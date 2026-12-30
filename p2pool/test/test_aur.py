import unittest
from p2pool import data as p2pool_data, networks
from p2pool.bitcoin import aur_pow, data as bitcoin_data

HEADER_VECTORS = {
    'sha256d': ('0282d82848cc43d45460cb10eb4f68afdd179d51bfdbb5d739733d2e1d7a97bcb669dcb797f5489821bfa9f432e6db0e76280007b146c81509cf3252a88a6fbeccbec07fc6632f6bf1d4011a3701616f', 829704552711772802968219546222347583557823743213658440025930, '1a01d4f1'),
    'scrypt': ('020000200155796d1becd060716037c98a0c3d405849dae3cf87b3289c377c5a09447240575e8adfea5c73364c49fa9fb9ef4f16a5db4843fdcaa9f162faf697b081d61d05642f6be229551b53c2c9e5', 4082034613461672045446995064082727476156061743280454136533917827, '1b5529e2'),
    'groestl': ('02040020b057955f30420bf61026c80315bf4046ca08db2517e49057e4f090acfd20113dee3fe3541a57ea93b9cda1b5f007a8fc573402684f33d462af3115e2bda2d898f6632f6b82700d1b54d42be7', 4632090079680934181263784315326498214722550784593631385174420449, '1b0d7082'),
    'skein': ('020600203ac6b762e5756237833416705bbbd8f98f547a1b54ddde55e4527f02ceed30787be30d82de44e107005430b8db36df247871ff85f1271fc144e822e0d0e9349320632f6be7550b1b56667b5a', 2506454332483945564391233125757654520414735075666527128207905858, '1b0b55e7'),
    'qubit': ('0208002008f57e40ab6dbe58a26cf960ce49bd3e1c00baedecc21329d1493a0b12c686e9b649d74922c0309675d3c167e152110b7d7741174b2a4b8af148c8cd40af1df50e642f6bcfe80f1b93915394', 3630581974829270977604778330480879914766826779536859138141410923, '1b0fe8cf'),
}

FIXED_VECTORS = {
    'sha256d': 0xe40105b4d7aff1df002bf704c28f346695527bda3bf62f120705b04f04982c85,
    'scrypt': 0xd2a91baa45263cfd16c4fef0fb0776382d0e011ec70530496ef91d801a0a54bc,
    'groestl': 0x167471fd997416ac031868940343045488ef09e9940f352523ecbc52c49685f2,
    'skein': 0xe8bb967a651a0912e4541208a8ca743aa3cf62024705aa7fbdf5dd3e4241e84d,
    'qubit': 0x157c17db4331cd2ace34975ee741a201e8c9ce0b586d0ce1f95a7a27c95f445f,
}

LEGACY_SHARES = {
    'sha': '22fd4f01fe02025b28a99789dfb74be443cb188577a68fd37839a88cbc123366b1684c8e002d7aa39f04662f6be421021a68209e768a61a5d29b2fb4050e2bb98e0ebee897e237cf8202f2d728806a0000000000003c033e955b2cfabe6d6dc29e88666b1628a54753636224def1d51fedbc0ad585f7c6d0bfc9508a58e89504000000000000007032702d7370622e78797a0e81885e22414a69674a6a37794c64566e5a73575252685574664c79316b41563170716b744351a0acb9030000000000000022000000000000000000000000000000000000000000000000000000000000000000d4c49b01668efcfad9c2db8a62a1e437ef8e1602046b51b821d8000000000000bea4231b2830011b04662f6bc3e11d00942e79c6fc7e288c60000000000000000000000000200000000c204e4d0da92a9d041ebd9678b49127504febd4b7c8bf83d8913d772451ce9ffd570100',
    'scr': '22fd4f01fe0200002001849d96866109114ae534fdd7f8ce165c6dedc068d584b5af4a36b5aaf167ffbe2b276b13992b1bb12fff72dbdd49445371705685d251cc2371ee1ee7e7e3fcde40f07b7f72b98db6d5bf363c0385725b2cfabe6d6d7039679dee9f96f4558689bac3083c9591569da96ec234fcc76d59748eac9c9802000000000000007032702d7370622e78797a85642e2a22414676526f4d7150584b655a736a705566744a6d716f4a5439757270486a37706473a0acb90300000000000000220000000000000000000000000000000000000000000000000000000000000000000a5038314cd06eda670493341d7bc070fb72a4013d87a5f0530ddd0373707067d89d051d9ded2f1cc62b276b44840e00431d3b516b625c000000000000000000000100000012000000a3690a8bff8e52e9655301fcf3ed24bd3cc4d1420a0d15f8d1f84f1647a9df9ffd350100',
    'qub': '22fd2201fe0208002076d5f4a66fc58073d0a029ad14b4c203a016937ce4fdef64f9bf22afba8ba030ecc0196b9b8c0b1b802085c1f71f42707afce4a5cc7037814d041af231377b009dbea55d6c9ca2867c2e453a0f03f0395b7032702d7370622e78797aaa81a1bc22416438795a696a765a3255595537364b71614a576a6a54734d347948467078386271a0acb9030000000000000022000000000000000000000000000000000000000000000000000000000000000000e8d1bac145a46e3795638ecd913ff117c210e2e42ff96db9154c67c7c747f1b338e6401da341051decc0196b7a450a00942f9f00be3aa50700000000000000000000000000000000006d70013c75e5cabd1c376e523eeab79c156c26c47413e69b440feace529fb3d9fd2a0100',
    'sk': '22fd2201fe02060020dbc8cb0b7bd62080aa03f12727449a88c46558cb7d470b3976359e0a4ba7bebd2e662f6bba330e1be692570671d8f923de100dd2293fe553e5d2fa7c38e6899b1b919688cdb8d465a87e51360f033f955b7032702d7370622e78797ab08a3f28224162396a5552345a7a4568347a707068674157567a5a4e6646797242574346386258a0acb90300000000000000220000000000000000000000000000000000000000000000000000000000000000000144e2053b6932091f35399e43403efd7b3d179c2dd985c8c9064bccbede05b4583d1f1c940a011c2f662f6b75c62000c53c07c27c1629510000000000000000000400000025000000723a653f53fbbdd0a97d6cc287523ed7a01a4809a9eecd8a1ec7bbb2705bd46afd080100',
    'gr': '22fd2201fe020400209c8d62f14339d650c771a763191007f3d76f37de28c056ed074c1e48459d969f2a7edb6a2d8c031b25ef40e3bedfc5d4d71320f24fd8fe9b8ce5bb14208511e352e25df773acef0093217c350f03e4315a7032702d7370622e78797a58145f44224148383547646669665a37594e374c564369656a4d36634270414a4a5363316f3267a0acb903000000000000fd220000000000000000000000000000000000000000000000000000000000000000004f964586a7b0206c54f1cf8d7546bfe10dc05b763c6bb9328d4efad3bf78427b7219641d2e56031d2d7edb6a2728050050921a371c9ce25900000000000000000000000000100000004810ca3eeb788f152b478c31e71c37af0d751f15d8ff160f6749146a296cf367fd2a0100',
}

class TestAUR(unittest.TestCase):
    def test_profiles(self):
        expected = {
            'sha': ('sha256d', '1c0538c09bb3396d', 12350, 12349, '2**32'),
            'scr': ('scrypt', '1c0538c09bb3396c', 12348, 12347, '2**20'),
            'qub': ('qubit', '1c0538c09bb3396a', 12356, 12355, '2**20'),
            'sk': ('skein', '1c0538c09bb3396e', 12354, 12353, '2**20'),
            'gr': ('groestl', '1c0538c09bb3396b', 12352, 12351, '2**20'),
        }
        for k, e in expected.items():
            net = networks.nets['auroracoin_' + k]
            self.assertEqual(net.PARENT.GBT_ALGO, e[0])
            self.assertEqual(net.IDENTIFIER.hex(), '4b62545b1a631a5c')
            self.assertEqual(net.PREFIX.hex(), e[1])
            self.assertEqual((net.P2P_PORT, net.WORKER_PORT), (e[2], e[3]))
            self.assertEqual(net.MAX_TARGET, 2**256//(2**32 if k == 'sha' else 2**20) - 1)
            self.assertEqual(net.PARENT.SYMBOL, 'AUR')
            self.assertEqual(net.PARENT.BLOCK_PERIOD, 305)
            self.assertEqual(net.SHARE_PERIOD, 61)
            self.assertEqual(net.CHAIN_LENGTH, 12*60*60//61)
            self.assertEqual(net.REAL_CHAIN_LENGTH, 12*60*60//61)
            self.assertEqual(net.SPREAD, 6)
            self.assertEqual((net.MINIMUM_PROTOCOL_VERSION, net.P2P_PROTOCOL_VERSION), (3301, 3301))
            self.assertEqual((net.SEGWIT_ACTIVATION_VERSION, net.GENESIS_SHARE_VERSION), (34, 34))
            self.assertEqual(net.BLOCK_MAX_SIZE, 1000000)
            self.assertEqual(net.BLOCK_MAX_WEIGHT, 4000000)
            self.assertEqual(net.GBT_RULES, ['segwit'])
            self.assertEqual(net.SOFTFORKS_REQUIRED, {'bip65'})
            self.assertFalse(net.V36_ENABLED)
            self.assertTrue(net.LEGACY_SHARE_V34)
            self.assertTrue(net.PERSIST)
            self.assertIs(p2pool_data.get_share_class(net, 34), p2pool_data.Share34)
            self.assertIs(p2pool_data.get_share_class(net, 35), p2pool_data.Share)
            self.assertEqual(p2pool_data.donation_script_to_address(net), 'Aakx45L1Z2z1Y3eq4jYaufNc3J439Xyegb')

    def test_subsidy(self):
        s = networks.nets['auroracoin_sha'].PARENT.SUBSIDY_FUNC
        self.assertEqual(s(0), 25 * 10**8)
        self.assertEqual(s(1), 10500000 * 10**8)
        self.assertEqual(s(5450), 25 * 10**8)
        self.assertEqual(s(5451), 12 * 10**8 + 50 * 10**6)
        self.assertEqual(s(225000), 12 * 10**8 + 50 * 10**6)
        self.assertEqual(s(225001), 2 * 10**8 + 50 * 10**6)
        self.assertEqual(s(2099999), 2 * 10**8 + 50 * 10**6)
        self.assertEqual(s(2100000), 125000000)
        self.assertEqual(s(4200000), 62500000)
        self.assertEqual(s(6001974), 62500000)
        self.assertEqual(s(6300000), 31250000)

    def test_pow_vectors_validate_blocks(self):
        fns = {'sha256d': aur_pow.hash_sha256d, 'scrypt': aur_pow.hash_scrypt,
               'skein': aur_pow.hash_skein, 'qubit': aur_pow.hash_qubit,
               'groestl': aur_pow.hash_groestl}
        for algo, (hdr_hex, expected_hash, bits_hex) in HEADER_VECTORS.items():
            hdr = bytes.fromhex(hdr_hex)
            h = fns[algo](hdr)
            self.assertEqual(h, expected_hash, algo)
            bits = int(bits_hex, 16)
            exp, man = bits >> 24, bits & 0xffffff
            target = man << (8 * (exp - 3))
            self.assertLessEqual(h, target, algo)

    def test_fixed_hash_vectors(self):
        for algo, expected in FIXED_VECTORS.items():
            self.assertEqual(getattr(aur_pow, 'hash_' + algo)(bytes(range(80))), expected, algo)

    def test_legacy_share_chains(self):
        for k, hx in LEGACY_SHARES.items():
            net = networks.nets['auroracoin_' + k]
            s = p2pool_data.load_share(p2pool_data.share_type.unpack(bytes.fromhex(hx)), net, None)
            self.assertEqual(s.VERSION, 34)
            self.assertEqual(s.share_data['subsidy'], 62500000)
            self.assertEqual(s.share_data['donation'], 0)
            self.assertLessEqual(s.pow_hash, s.target)


if __name__ == '__main__':
    unittest.main()
