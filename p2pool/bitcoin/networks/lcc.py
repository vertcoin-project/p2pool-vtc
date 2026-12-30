"""LitecoinCash (LCC) SHA256d parent network profile (LitecoinCash Core 0.16.4)."""
import os
import platform

from twisted.internet import defer

from .. import data, helper

P2P_PORT = 62458
P2P_PREFIX = bytes.fromhex('c7e4baf8')
RPC_PORT = 62457
ADDRESS_VERSION = 28
ADDRESS_P2SH_VERSION = 50
HUMAN_READABLE_PART = 'lcc'
P2P_VERSION = 70015
GBT_RULES = ['segwit']
GBT_PARAMS = {'powalgo': 'sha256d'}
SATS_PER_COIN = 10**7  # LCC COIN_SCALE=10: 1 LCC = 10,000,000 base units

RPC_CHECK = defer.inlineCallbacks(lambda bitcoind: defer.returnValue(
        (yield helper.check_block_header(bitcoind, '12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2')) and
        (yield helper.check_block_header(bitcoind, '00000000de1e4e93317241177b5f1d72fc151c6e76815e9b0be4961dfd309d60')) and
        (yield bitcoind.rpc_getblockchaininfo())['chain'] != 'test'
))

def SUBSIDY_FUNC(height):
    """LitecoinCash 0.16.4 PoW subsidy in base units (live formula; see report).

    Daemon source uses 50*COIN*COIN_SCALE with COIN=1e8/COIN_SCALE; the compiled
    0.16.4 daemon at height 3.5M/4.2M/4.61M matches 2_500_000_000 >> (height//840000).
    """
    if height == 1371112:
        return 550000 * 100000000
    if height >= 6215968:
        return 0
    halvings = height // 840000
    if halvings >= 64:
        return 0
    nSubsidy = 2500000000 >> halvings
    blocksSinceFork = height - 1371111
    if 0 < blocksSinceFork < 2000:
        nSubsidy = blocksSinceFork * (nSubsidy // 2000)
    return nSubsidy

POW_FUNC = data.hash256
BLOCK_PERIOD = 300
SYMBOL = 'LCC'
CONF_FILE_FUNC = lambda: os.path.join(os.path.join(os.environ['APPDATA'], 'Litecoincash') if platform.system() == 'Windows' else os.path.expanduser('~/Library/Application Support/Litecoincash/') if platform.system() == 'Darwin' else os.path.expanduser('~/.litecoincash'), 'litecoincash.conf')
BLOCK_EXPLORER_URL_PREFIX = 'https://chainz.cryptoid.info/lcc/block.dws?'
ADDRESS_EXPLORER_URL_PREFIX = 'https://chainz.cryptoid.info/lcc/address.dws?'
TX_EXPLORER_URL_PREFIX = 'https://chainz.cryptoid.info/lcc/tx.dws?'
SANE_TARGET_RANGE = (2**256//2**32//100000000 - 1, 2**256//2**32 - 1)
DUMB_SCRYPT_DIFF = 1
DUST_THRESHOLD = 0.001e7
