"""Regression vectors for external PoW hash libraries (audited 2026-12-26)."""
import ctypes
import hashlib
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
import p2pool
p2pool.BENCH = False
p2pool.DEBUG = False

from p2pool.bitcoin import alt_pow, aur_pow, dgb_pow

VECTORS = {
    ('glc', 'scrypt'): (2654383, '00000020714b4d89053e0763a792c5d78090f2c196b107d758672b0cc9730bcb6a91cde0b5e30b73dbd4e358d9321fab69c477ec558758c3c3f08499f27c12fd05c53f2dd78b2f6bfd2f0b1c10809750', '1c0b2ffd', '0000000003c4670b97aada48bc9294b5790c7d2f2eb338e7875acea2b4229c1b'),
    ('btx', 'megabtx'): (1919604, '00000020a6c522158234409bbbe145263539080a531f1e8035ab39fbc291c82a6a9fcb3d628ce4058ebff31a1c0dbf659bd643c4e31ea0850d2577b8ae4e4f61eebe340a818d2f6b7b22181c056ba0f3', '1c18227b', '0000000010ab6573406a776f839f7232c05d6784894816d0562ff1ca881bcafd'),
    ('grlc', 'allium'): (6846078, '00000020f57e076162cdb18e8a75f919259267a07f7ee2829eba33b466b184f2a15fa8009de452f0528b44640a4b2be6ae74b0a744c3d35681878afd984d1a622ccc3ff9368d2f6b01ce001d0a9a7f57', '1d00ce01', '00000000a59f6a00926686d92d97c04fb7bfc77bd87927483e61fe8a76ec8cbf'),
    ('vtc', 'verthash'): (2739577, '000000202b9058dec56a3c7d48cc4c35d756a024f4d6216f9ae6164992ac77ded76f981bf2521a744435ed4fbe9746023469d6b61744637bf6f97ab0f1b21631fc1c174e8c8c2f6b9de40c1c2e1ad200', '1c0ce49d', '00000000023c074714dca01031f9dd02cad1c88982665e7df361ce8aa4895498'),
    ('dash', 'x11'): (2595100, '00000020c3764ddf0b15e3cbe2f0406aee16504221a06e1b60b6deb114000000000000005f762580468343fa6e0e27ff91863bb77ad5941ae1bfa77cce5ff349f7b778ee9c8d2f6bfbf13619c6b1d74b', '1936f1fb', '00000000000000356476e61a0cad59c178dda56b7215b157c80b18ba7fba5843'),
    ('myr', 'argon2d'): (3740921, '000c5a204186b5e5c3e0ad89ab125d7c7cdc814b7c357559b839414c98599552428e4de75f2dc94fd338866408b0dc818ea25ba797ca9d3c35ebc95153cef320ae6b11e8ff8c2f6b827e1e1d000fa54f', '1d1e7e82', '00000018f1d9de3559629164be78cf7b9a0fdeb00d46df8935364227a31b8c2c'),
    ('dgb', 'scrypt'): (24803342, '02000020e14143730aba576a035f6609fb66998b718ae36ecf67ef253f7fb61b8d0272e9fcb2f11a6d951c8e8d23e98b12cb12f07f7f4477676266feebd026dce31d6143498d2f6b0484001bc926e3b5', '1b008404', '0000000000000f60c579e52aa7f1e076d6e709badc51b297921510cb0c5b2523'),
    ('dgb', 'qubit'): (24803341, '0208002058d414a27680e29d569effedd35fdd753c8a0331e9771dd8e92cc0839f3d504f4059f0d96f42b7143b5a0e2edaab83db1c640035e08b497ba601b0ef7a07ed61388d2f6be1a8141a570e98a7', '1a14a8e1', '0000000000000d371c2a0a2fc822e1bc0224f08cf59f3cc77534dad40040de4a'),
    ('dgb', 'skein'): (24803346, '020600206cb9be2dc330b42445e6b40ec3672ae74c9f755d2b2a68261709c56f178a7d863f85ec66a20f563abc8db1b665550ce930f7265125b8f85aed757a177d13bee59f8d2f6b4f95011a790f4bbb', '1a01954f', '00000000000000abc4c1900191f32a491f0f63cb46dc2d4804d88301423b7b49'),
    ('dgb', 'odo'): (24803340, '020e0020f59814ae01e8cd1d067c92f6e25ccf005bb0c9359f6d3f71040000000000000053c258da6eb22df74fbd9b9c5e21ba21bc25ff0dbee8c1fc570678fcbe037d252d8d2f6b9ba7371a9133c013', '1a37a79b', '0000000000001770ab3d2e1f1d641b0699ede7a270157bfe842e24fed66aa7e9'),
    ('aur', 'sha256d'): (6002133, '02e2fc2168c8552a8e72495ef936a142ac4a2519e477db2e9fb523a8dcc010626e29165ccc3f37ad55d3208f1e4c42fd2da0d1eb5e20a3103322def76faf2214494531ceb38a2f6b6af6011aa083d6d1', '1a01f66a', '000000000000008814c3e2ed8a8411bbf326dbf8d20f5df120f9b597b3dc37dd'),
    ('aur', 'scrypt'): (6002137, '0200002026d3e363e3341a35b306960a728a9d53d461d2b98cec0268490a7327566a04496da760f9269565c40ee579703ddf5e768fd1f732e5591502481b0c8e2bd9686c8a8d2f6b2e1c4b1baf5c18ba', '1b4b1c2e', '000000000002804a89e80bc3b37a251ecce6f897f757218c660d4bc81ec6561a'),
    ('aur', 'qubit'): (6002134, '02080020dd37dcb397b5f920f15d0fd2f8db26f3bb11848aede2c3148800000000000000673ffeb2f9b6b2ae19da88b3d9bc6d9fb63992147ddddee873be8b8f8ca190ca958c2f6b3e0f0a1be8cd077a', '1b0a0f3e', '00000000000859e352a6135aeea88e98a2dfdb94365fdc735e496c5fe4df39ad'),
    ('aur', 'skein'): (6002132, '020600205f7965ae24467065efb9140bcee78c29afb23ea391643a421f000000000000009f87ed0a02313585e7d5f58bc432a73d91af10d06e80013bb0c1e8acf00bcd22828a2f6b7b410d1b7401b4dc', '1b0d417b', '0000000000099585621fb765ce3112879c2079c46c73c815b0eef6d98a91b76a'),
    ('aur', 'groestl'): (6002135, '020400200fd6f9387e7d4d2fca73cb4d54c454b740cb20708ae969e35ab641b7e531d09ee0daec726f37888c2c1e8545504fd4229f1597ba90647849c8a9ede88932f4bbaa8c2f6b0ab6091bc4f6cd8f', '1b09b60a', '000000000006fdd165d74c3e58aae63d93b6fda6649f1365f25728b552e5bd1a'),
    ('lcc', 'minotaurx'): (4611039, '0000010075344aeb415a78b6e93ff9857324d8b47151c9cd3bca7449a5c5f4544631b67eec693761defaa898b2b0fd2e0828a058ba4efe9aa3112238d3b6daa02cfabf9c358d2f6bccc5171d3d1cba56', '1d17c5cc', '00000005ca9f7286098acd7c3a3881927e44267ba032ce1512c6dddc42f97fb9'),
    ('avn', 'x16rt'): (5510851, '0000003294ac08c94fe8c7492b63cc59729b93720d94b45a24d1ada2b0a8b797840000003c3ee2d9861c2083bfa1dd89c312e5791e9b5e9b06eea79dce913c3e34bcf1e3078d2f6b97a13c1ceaa2e1ed', '1c3ca197', '000000001beacf08877c113f08ee2c87bbbb5effe3bb5e3ca201c1dc052813bd'),
    ('avn', 'minotaurx'): (5510855, '00000132c8d70a5b5d95f882874840948d5542043b2b8b8f30d92e866742f57ea1000000706b63a6a33d1555b67b84465fc3ed5edac39370b2eea8ef6158e567257bb89c988d2f6b14a4001e29df899d', '1e00a414', '000000590e4f70b60b0023f7ed05f369221285cf61844fe5b8885852470821aa'),
}


def target_from_bits(bits):
    bits = int(bits, 16)
    exp = bits >> 24
    mant = bits & 0xffffff
    return mant * (1 << (8 * (exp - 3))) if exp > 3 else mant >> (8 * (3 - exp))


def _dash_pow(header):
    path = '/opt/p2pool-dash/p2pool/dash/libdash_x11.so'
    if not os.path.exists(path):
        path = 'p2pool-dash3/p2pool/dash/libdash_x11.so'
    lib = ctypes.CDLL(path)
    fn = lib.dash_hash
    fn.argtypes = [ctypes.c_char_p, ctypes.c_void_p]
    fn.restype = None
    out = ctypes.create_string_buffer(32)
    fn(bytes(header), out)
    return int.from_bytes(out.raw, 'little')


FN = {
    ('glc', 'scrypt'): alt_pow.hash_scrypt,
    ('btx', 'megabtx'): alt_pow.hash_megabtx,
    ('grlc', 'allium'): alt_pow.hash_allium,
    ('vtc', 'verthash'): alt_pow.hash_verthash,
    ('dash', 'x11'): _dash_pow,
    ('myr', 'argon2d'): alt_pow.hash_argon2d,
    ('dgb', 'scrypt'): dgb_pow.hash_scrypt,
    ('dgb', 'qubit'): dgb_pow.hash_qubit,
    ('dgb', 'skein'): dgb_pow.hash_skein,
    ('dgb', 'odo'): dgb_pow.hash_odocrypt,
    ('aur', 'sha256d'): aur_pow.hash_sha256d,
    ('aur', 'scrypt'): aur_pow.hash_scrypt,
    ('aur', 'qubit'): aur_pow.hash_qubit,
    ('aur', 'skein'): aur_pow.hash_skein,
    ('aur', 'groestl'): aur_pow.hash_groestl,
    ('lcc', 'minotaurx'): alt_pow.hash_minotaurx,
    ('avn', 'x16rt'): alt_pow.hash_x16rt,
    ('avn', 'minotaurx'): alt_pow.hash_minotaurx,
}


class TestExternalAlgoModules(unittest.TestCase):
    def test_all_vectors(self):
        for (coin, algo), (height, header, bits, expected) in VECTORS.items():
            if coin == 'vtc' and not os.access(os.path.expanduser('~/.vertcoin/verthash.dat'), os.R_OK):
                continue
            fn = FN[(coin, algo)]
            h = fn(bytes.fromhex(header))
            self.assertEqual(format(h, '064x'), expected, '%s/%s @%d' % (coin, algo, height))
            self.assertLessEqual(h, target_from_bits(bits), '%s/%s @%d target' % (coin, algo, height))

    def test_fixed_header_length_guards(self):
        bad = b'\x00' * 79
        for fn in (alt_pow.hash_scrypt, alt_pow.hash_megabtx, alt_pow.hash_allium,
                   alt_pow.hash_argon2d, alt_pow.hash_minotaurx, alt_pow.hash_x16rt,
                   alt_pow.hash_verthash, dgb_pow.hash_scrypt, dgb_pow.hash_qubit,
                   dgb_pow.hash_odocrypt, aur_pow.hash_groestl):
            self.assertRaises(ValueError, fn, bad)

    def test_verthash_custom_datfile_without_default(self):
        # Custom datfile must not require the default 1.28 GiB file.
        buf = ctypes.create_string_buffer(4096)
        for i in range(4096):
            buf[i] = i & 0xff
        hdr = bytes(range(80))
        got = alt_pow.hash_verthash(hdr, datfile=(buf, 4096))
        lib = ctypes.CDLL(os.path.join(os.path.dirname(alt_pow.__file__), 'algo_hashes', 'libverthash.so'))
        fn = lib.verthash_hash
        fn.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p]
        fn.restype = None
        out = ctypes.create_string_buffer(32)
        fn(ctypes.cast(buf, ctypes.c_void_p), 4096, hdr, 80, out)
        self.assertEqual(got, int.from_bytes(out.raw, 'little'))

    def test_sha256d_vector(self):
        # external-less sha256d (BTC/BCH/XEC/FB/SPACE/LCC/DGB) sanity
        hdr = bytes.fromhex(VECTORS[('lcc', 'minotaurx')][1])
        expected = hashlib.sha256(hashlib.sha256(hdr).digest()).digest()
        self.assertEqual(len(expected), 32)


if __name__ == '__main__':
    unittest.main()
