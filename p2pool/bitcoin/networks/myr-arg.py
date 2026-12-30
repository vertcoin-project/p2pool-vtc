"""Myriadcoin (XMY) parent profile, Argon2d algorithm (Myriadcoin Core 0.18.1.0)."""
import os
import platform

from twisted.internet import defer

from .. import alt_pow, helper

P2P_PORT = 10891
P2P_PREFIX = bytes.fromhex('af4576ee')
RPC_PORT = 10890
ADDRESS_VERSION = 50
ADDRESS_P2SH_VERSION = 9
HUMAN_READABLE_PART = 'my'
P2P_VERSION = 70015
GBT_RULES = ['segwit']


def SUBSIDY_FUNC(height):
    """Myriadcoin Core 0.18.1.0 GetBlockSubsidy (src/validation.cpp), integer math."""
    COIN = 100000000
    nSubsidyHalvingInterval = 967680
    nLongblocks_StartV1a = 2903040
    nLongblocks_StartV1b = 3386880
    nLongblocks_StartV1c = 3628800
    nSubsidyHalvingIntervalV2c = 120960

    halvings = height // nSubsidyHalvingInterval
    if height >= nLongblocks_StartV1a:
        halvings = nLongblocks_StartV1a // nSubsidyHalvingInterval
    if height >= nLongblocks_StartV1b:
        halvings += 1
    if height >= nLongblocks_StartV1c:
        halvings += 1
        halvings += (height - nLongblocks_StartV1c) // nSubsidyHalvingIntervalV2c
    if halvings >= 13:
        return 1 * COIN

    nSubsidy = 1000 * COIN
    if height >= nLongblocks_StartV1c:
        nSubsidy *= 8
    elif height >= nLongblocks_StartV1b:
        nSubsidy *= 4
    elif height >= nLongblocks_StartV1a:
        nSubsidy *= 2
    nSubsidy >>= halvings
    return nSubsidy


RPC_CHECK = defer.inlineCallbacks(lambda bitcoind: defer.returnValue(
        (yield helper.check_block_header(bitcoind, '00000ffde4c020b5938441a0ea3d314bf619eff0b38f32f78f7583cffa1ea485')) and
        (yield bitcoind.rpc_getblockchaininfo())['chain'] != 'test'
    ))

POW_FUNC = lambda data: alt_pow.hash_argon2d(data)
BLOCK_PERIOD = 300
SYMBOL = 'XMY'
CONF_FILE_FUNC = lambda: os.path.join(os.path.join(os.environ['APPDATA'], 'Myriadcoin') if platform.system() == 'Windows' else os.path.expanduser('~/Library/Application Support/Myriadcoin/') if platform.system() == 'Darwin' else os.path.expanduser('~/.myriadcoin'), 'myriadcoin.conf')
BLOCK_EXPLORER_URL_PREFIX = 'http://insight-myr.cryptap.us/block/'
ADDRESS_EXPLORER_URL_PREFIX = 'http://insight-myr.cryptap.us/address/'
TX_EXPLORER_URL_PREFIX = 'http://insight-myr.cryptap.us/tx/'
SANE_TARGET_RANGE = (2**256//1000000000 - 1, 2**256//500 - 1)
DUMB_SCRYPT_DIFF = 2**16
DUST_THRESHOLD = 0.001e8
