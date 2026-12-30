"""BitCore (BTX) parent network profile (BitCore Core 0.90.9.10, Mega-BTX PoW)."""
import os
import platform

from twisted.internet import defer

from .. import alt_pow, helper

P2P_PREFIX = bytes.fromhex('f9beb4d9')
P2P_PORT = 8555
ADDRESS_VERSION = 3
ADDRESS_P2SH_VERSION = 125
HUMAN_READABLE_PART = 'btx'
RPC_PORT = 9469
P2P_VERSION = 80008
GBT_RULES = ['segwit']
PAYMENTS_IN_SHARE_DATA = True  # legacy BTX pypool v35 carries masternode/superblock payments


def SUBSIDY_FUNC(height):
    """BitCore Core 0.90.9.10 GetBlockSubsidy (src/validation.cpp)."""
    COIN = 100000000
    nSubsidy = 12.5 * COIN
    if height == 1:
        return int(16287337.5 * COIN)
    if height <= 10000:
        return int(nSubsidy)
    nSubsidy = int(nSubsidy) // 4
    BTXFullblock = (42987 + 10000) * 4
    halvings = (height + BTXFullblock) // 840000
    if halvings >= 256:
        return 0
    return nSubsidy >> halvings


RPC_CHECK = defer.inlineCallbacks(lambda bitcoind: defer.returnValue(
        (yield helper.check_block_header(bitcoind, '604148281e5c4b7f2487e5d03cd60d8e6f69411d613f6448034508cea52e9574')) and
        (yield bitcoind.rpc_getblockchaininfo())['chain'] == 'main'
))

POW_FUNC = lambda data: alt_pow.hash_megabtx(data)
BLOCK_PERIOD = 150
SYMBOL = 'BTX'
CONF_FILE_FUNC = lambda: os.path.join(os.path.join(os.environ['APPDATA'], 'Bitcore') if platform.system() == 'Windows' else os.path.expanduser('~/Library/Application Support/Bitcore/') if platform.system() == 'Darwin' else os.path.expanduser('~/.bitcore'), 'bitcore.conf')
BLOCK_EXPLORER_URL_PREFIX = 'https://chainz.cryptoid.info/btx/block.dws?'
ADDRESS_EXPLORER_URL_PREFIX = 'https://chainz.cryptoid.info/btx/address.dws?'
TX_EXPLORER_URL_PREFIX = 'https://chainz.cryptoid.info/btx/tx.dws?'
SANE_TARGET_RANGE = (2**256//10000000000000000000 - 1, 2**256//20000000 - 1)
DUMB_SCRYPT_DIFF = 256
DUST_THRESHOLD = 0.001e8
GBT_RULES = ['segwit']
