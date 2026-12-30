"""Garlicoin (GRLC) parent network profile (Garlicoin Core 0.18.0, Allium PoW)."""
import os
import platform

from twisted.internet import defer

from .. import alt_pow, helper

P2P_PREFIX = bytes.fromhex('d2c6b6db')
P2P_PORT = 42069
ADDRESS_VERSION = 38
ADDRESS_P2SH_VERSION = 50
HUMAN_READABLE_PART = 'grlc'
RPC_PORT = 42068
P2P_VERSION = 70016
GBT_RULES = ['segwit']
SOFTFORKS_REQUIRED = set(['csv', 'segwit'])

RPC_CHECK = defer.inlineCallbacks(lambda bitcoind: defer.returnValue(
        (yield helper.check_block_header(bitcoind, '2ada80bf415a89358d697569c96eb98cdbf4c3b8878ac5722c01284492e27228')) and
        (yield bitcoind.rpc_getblockchaininfo())['chain'] == 'main'
))

SUBSIDY_FUNC = lambda height: 50 * 100000000 >> (height + 1) // 690000
POW_FUNC = lambda data: alt_pow.hash_allium(data)
BLOCK_PERIOD = 40
SYMBOL = 'GRLC'
CONF_FILE_FUNC = lambda: os.path.join(os.path.join(os.environ['APPDATA'], 'Garlicoin') if platform.system() == 'Windows' else os.path.expanduser('~/Library/Application Support/Garlicoin/') if platform.system() == 'Darwin' else os.path.expanduser('~/.garlicoin'), 'garlicoin.conf')
BLOCK_EXPLORER_URL_PREFIX = 'https://garli.co.in/block/'
ADDRESS_EXPLORER_URL_PREFIX = 'https://garli.co.in/address/'
TX_EXPLORER_URL_PREFIX = 'https://garli.co.in/tx/'
SANE_TARGET_RANGE = (2**256//1000000000000000000 - 1, 2**256//100000 - 1)
DUMB_SCRYPT_DIFF = 256
DUST_THRESHOLD = 0.001e8
