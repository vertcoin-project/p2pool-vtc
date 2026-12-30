"""LitecoinCash (LCC) MinotaurX parent network profile (LitecoinCash Core 0.16.4)."""
import os
import platform

from twisted.internet import defer

from .. import alt_pow, helper
from .lcc import SUBSIDY_FUNC, SATS_PER_COIN, DUST_THRESHOLD

P2P_PORT = 62458
P2P_PREFIX = bytes.fromhex('c7e4baf8')
RPC_PORT = 62457
ADDRESS_VERSION = 28
ADDRESS_P2SH_VERSION = 50
HUMAN_READABLE_PART = 'lcc'
P2P_VERSION = 70015
GBT_RULES = ['segwit']
GBT_PARAMS = {'powalgo': 'minotaurx'}

RPC_CHECK = defer.inlineCallbacks(lambda bitcoind: defer.returnValue(
        (yield helper.check_block_header(bitcoind, '12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2')) and
        (yield helper.check_block_header(bitcoind, '00000000de1e4e93317241177b5f1d72fc151c6e76815e9b0be4961dfd309d60')) and
        (yield bitcoind.rpc_getblockchaininfo())['chain'] != 'test'
))

POW_FUNC = lambda data: alt_pow.hash_minotaurx(data)
BLOCK_PERIOD = 300
SYMBOL = 'LCC'
CONF_FILE_FUNC = lambda: os.path.join(os.path.join(os.environ['APPDATA'], 'Litecoincash') if platform.system() == 'Windows' else os.path.expanduser('~/Library/Application Support/Litecoincash/') if platform.system() == 'Darwin' else os.path.expanduser('~/.litecoincash'), 'litecoincash.conf')
BLOCK_EXPLORER_URL_PREFIX = 'https://chainz.cryptoid.info/lcc/block.dws?'
ADDRESS_EXPLORER_URL_PREFIX = 'https://chainz.cryptoid.info/lcc/address.dws?'
TX_EXPLORER_URL_PREFIX = 'https://chainz.cryptoid.info/lcc/tx.dws?'
SANE_TARGET_RANGE = (2**256//1000000000 - 1, 2**256//500 - 1)
DUMB_SCRYPT_DIFF = 1
