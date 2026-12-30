"""Auroracoin parent network profile (scr)."""
import os
import platform

from twisted.internet import defer

from .. import aur_pow, helper

P2P_PREFIX = bytes.fromhex('fda4dc6c')
P2P_PORT = 12340
ADDRESS_VERSION = 23
ADDRESS_P2SH_VERSION = 5
RPC_PORT = 12341
P2P_VERSION = 3020221
GBT_ALGO = 'scrypt'

RPC_CHECK = defer.inlineCallbacks(lambda bitcoind: defer.returnValue(
            (yield helper.check_block_header(bitcoind, '2a8e100939494904af825b488596ddd536b3a96226ad02e0f7ab7ae472b27a8e')) and
            (yield bitcoind.rpc_getblockchaininfo())['chain'] == 'main'
        ))


def SUBSIDY_FUNC(height):
    """Auroracoin v2022.06.1.0 GetBlockSubsidy (COIN=1e8)."""
    COIN = 100000000
    nSubsidy = 25 * COIN
    if height > 5450:
        if height > 225000:
            nSubsidy = COIN * 5 // 2
        else:
            nSubsidy = COIN * 25 // 2
    if height == 1:
        nSubsidy = 10500000 * COIN
    nSubsidy >>= (height // 2100000)
    return nSubsidy


POW_FUNC = aur_pow.hash_scrypt
BLOCK_PERIOD = 305
SYMBOL = 'AUR'
CONF_FILE_FUNC = lambda: os.path.join(os.path.join(os.environ['APPDATA'], 'auroracoin') if platform.system() == 'Windows' else os.path.expanduser('~/Library/Application Support/auroracoin/') if platform.system() == 'Darwin' else os.path.expanduser('~/.auroracoin'), 'auroracoin.conf')
BLOCK_EXPLORER_URL_PREFIX = 'https://chainz.cryptoid.info/aur/block.dws?'
ADDRESS_EXPLORER_URL_PREFIX = 'https://chainz.cryptoid.info/aur/address.dws?'
TX_EXPLORER_URL_PREFIX = 'https://chainz.cryptoid.info/aur/tx.dws?'
SANE_TARGET_RANGE = (2**256//1000000000000000 - 1, 2**256//1000 - 1)
DUMB_SCRYPT_DIFF = 2**16
DUST_THRESHOLD = 0.03e8
