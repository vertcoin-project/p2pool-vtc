"""Goldcoin (GLC) parent network profile (Goldcoin Core 0.15.0.0, scrypt PoW)."""
import os
import platform

from twisted.internet import defer

from .. import alt_pow, data, helper

P2P_PREFIX = bytes.fromhex('fdc2b4dd')
P2P_PORT = 8121
ADDRESS_VERSION = 32
ADDRESS_P2SH_VERSION = 50
HUMAN_READABLE_PART = 'glc'
RPC_PORT = 8122
P2P_VERSION = 70015

RPC_CHECK = defer.inlineCallbacks(lambda bitcoind: defer.returnValue(
        (yield helper.check_block_header(bitcoind, 'dced3542896ed537cb06f9cb064319adb0da615f64dd8c5e5bad974398f44b24')) and
        (yield bitcoind.rpc_getblockchaininfo())['chain'] == 'main'
))

def SUBSIDY_FUNC(height):
    """Goldcoin Core 0.15.0.0 GetBlockSubsidy (julyFork=45000, febFork=372000, sbHeight=1905100)."""
    COIN = 100000000
    julyFork, febFork = 45000, 372000
    if height == 1905100:
        return 1100000000 * COIN
    if 0 < height <= 200:
        return 10000 * COIN
    if 200 < height <= 2200:
        return 1000 * COIN
    if 2200 < height < julyFork:
        return 500 * COIN
    if julyFork <= height <= 26325000:
        if height >= febFork:
            n = int(50.0 / (1.1 + 0.49 * ((height + 4884000 - julyFork) / 262800)))
        else:
            n = int(50.0 / (1.1 + 0.49 * ((height - julyFork) / 262800)))
        return n * COIN
    return 0

POW_FUNC = lambda data: alt_pow.hash_scrypt(data)
BLOCK_PERIOD = 120
SYMBOL = 'GLC'
CONF_FILE_FUNC = lambda: os.path.join(os.path.join(os.environ['APPDATA'], 'Goldcoin') if platform.system() == 'Windows' else os.path.expanduser('~/Library/Application Support/Goldcoin/') if platform.system() == 'Darwin' else os.path.expanduser('~/.goldcoin'), 'goldcoin.conf')
BLOCK_EXPLORER_URL_PREFIX = 'https://chainz.cryptoid.info/glc/block.dws?'
ADDRESS_EXPLORER_URL_PREFIX = 'https://chainz.cryptoid.info/glc/address.dws?'
TX_EXPLORER_URL_PREFIX = 'https://chainz.cryptoid.info/glc/tx.dws?'
SANE_TARGET_RANGE = (2**256//100000000000 - 1, 2**256//1000 - 1)
DUMB_SCRYPT_DIFF = 2**16
DUST_THRESHOLD = 0.03e8
