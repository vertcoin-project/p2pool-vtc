import os
import platform

from twisted.internet import defer

from .. import data, helper


P2P_PREFIX = bytes.fromhex('d99e94b9')
P2P_PORT = 8341
ADDRESS_VERSION = 0
ADDRESS_P2SH_VERSION = 5
HUMAN_READABLE_PART = 'bc'
RPC_PORT = 8340
RPC_CHECK = defer.inlineCallbacks(lambda bitcoind: defer.returnValue(
            (yield helper.check_block_header(bitcoind, '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f')) and # genesis block
            (yield bitcoind.rpc_getblockchaininfo())['chain'] == 'main'
        ))


def SUBSIDY_FUNC(height):
    """Fractal subsidy, including FIP-102 (activated at height 2,100,000).

    FIP-102 advances the second scheduled halving to the first one: at
    2,100,000 the subsidy goes 25 -> 12.5 -> 6.25 FB and every later
    halving is shifted by one interval.  Block 1 is the premine.
    """
    if height == 1:
        return 210000000 * 100000000 // 2
    halvings = height // 2100000
    if halvings != 0:
        halvings += 1
    if halvings >= 64:
        return 0
    return 25 * 100000000 >> halvings


POW_FUNC = data.hash256
BLOCK_PERIOD = 45 # s (legacy/permissionless target spacing)
SYMBOL = 'FB'
CONF_FILE_FUNC = lambda: os.path.join(os.path.join(os.environ['APPDATA'], 'Bitcoin') if platform.system() == 'Windows' else os.path.expanduser('~/Library/Application Support/Bitcoin/') if platform.system() == 'Darwin' else os.path.expanduser('~/.bitcoin'), 'bitcoin.conf')
BLOCK_EXPLORER_URL_PREFIX = 'https://fractal.unisat.io/explorer/block/'
ADDRESS_EXPLORER_URL_PREFIX = 'https://fractal.unisat.io/explorer/address/'
TX_EXPLORER_URL_PREFIX = 'https://fractal.unisat.io/explorer/tx/'
SANE_TARGET_RANGE = (2**256 // 2**32 // 100000000 - 1, 2**256 // 2**32 - 1)
DUMB_SCRYPT_DIFF = 1
DUST_THRESHOLD = 0.001e8

# fbd 0.4.0 (Core 29 based) uses protocol 70016.
P2P_VERSION = 70016
# FB taproot deployment failed; only segwit is required.
GBT_RULES = ['segwit']
# FB CBlockHeader is variable-length: AuxPoW (0x2024) / Indexer (0x2026)
# append proof data after the 80-byte pure header.
FB_BLOCK_FORMAT = True
