"""DigiByte parent network profile (scrypt)."""
import os
import platform

from twisted.internet import defer

from .. import data, helper, dgb_pow

P2P_PREFIX = bytes.fromhex('fac3b6da')
P2P_PORT = 12029
ADDRESS_VERSION = 30
ADDRESS_P2SH_VERSION = 63
HUMAN_READABLE_PART = 'dgb'
RPC_PORT = 14029
P2P_VERSION = 70019
GBT_ALGO = 'scrypt'

RPC_CHECK = defer.inlineCallbacks(lambda bitcoind: defer.returnValue(
        (yield helper.check_block_header(bitcoind, '7497ea1b465eb39f1c8f507bc877078fe016d6fcb6dfad3a64c98dcc6e1e8496')) and
        (yield bitcoind.rpc_getblockchaininfo())['chain'] == 'main'
))


def SUBSIDY_FUNC(height):
    """DigiByte v9.26.7 GetBlockSubsidy (COIN=1e8, 15s blocks, monthly decay)."""
    COIN = 100000000
    nDiffChangeTarget = 67200
    alwaysUpdateDiffChangeTarget = 400000
    patchBlockRewardDuration = 10080
    workComputationChangeTarget = 1430000
    patchBlockRewardDuration2 = 80160
    if height < nDiffChangeTarget:
        nSubsidy = 8000 * COIN
        if height < 1440:
            nSubsidy = 72000 * COIN
        elif height < 5760:
            nSubsidy = 16000 * COIN
    elif height < alwaysUpdateDiffChangeTarget:
        nSubsidy = 8000 * COIN
        blocks = height - nDiffChangeTarget
        weeks = (blocks // patchBlockRewardDuration) + 1
        for _ in range(weeks):
            nSubsidy -= nSubsidy // 200
    elif height < workComputationChangeTarget:
        nSubsidy = 2459 * COIN
        blocks = height - alwaysUpdateDiffChangeTarget
        weeks = (blocks // patchBlockRewardDuration2) + 1
        for _ in range(weeks):
            nSubsidy -= nSubsidy // 100
    else:
        nSubsidy = 2157 * COIN // 2
        blocks = height - workComputationChangeTarget
        months = blocks * 15 // (60 * 60 * 24 * 365 // 12)
        for _ in range(months):
            nSubsidy = nSubsidy * 98884 // 100000
    if nSubsidy < COIN:
        nSubsidy = 0
    return nSubsidy


POW_FUNC = dgb_pow.hash_scrypt
BLOCK_PERIOD = 75  # seconds per algorithm (15s overall / 5 active algos)
SYMBOL = 'DGB'
CONF_FILE_FUNC = lambda: os.path.join(os.path.join(os.environ['APPDATA'], 'digibyte') if platform.system() == 'Windows' else os.path.expanduser('~/Library/Application Support/digibyte/') if platform.system() == 'Darwin' else os.path.expanduser('~/.digibyte'), 'digibyte.conf')
BLOCK_EXPLORER_URL_PREFIX = 'https://chainz.cryptoid.info/dgb/block.dws?'
ADDRESS_EXPLORER_URL_PREFIX = 'https://chainz.cryptoid.info/dgb/address.dws?'
TX_EXPLORER_URL_PREFIX = 'https://chainz.cryptoid.info/dgb/tx.dws?'
SANE_TARGET_RANGE = (2**256//1000000000000000 - 1, 2**256//1000 - 1)
DUMB_SCRYPT_DIFF = 2**16
DUST_THRESHOLD = 0.001e8
