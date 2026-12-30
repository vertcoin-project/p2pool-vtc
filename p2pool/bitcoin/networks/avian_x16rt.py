"""Avian (AVN) X16RT parent network profile (Avian Core 4.2.0)."""
import os
import platform

from twisted.internet import defer

from .. import alt_pow, data, helper

P2P_PORT = 7895
P2P_PREFIX = bytes.fromhex('52564c4d')
RPC_PORT = 7896
ADDRESS_VERSION = 60
ADDRESS_P2SH_VERSION = 122
HUMAN_READABLE_PART = 'avn'
P2P_VERSION = 70033
GBT_RULES = ['segwit']
GBT_PARAMS = {'powalgo': 'x16rt'}
FOUNDER_ADDRESS = 'rPC7kPCNPAVnUvQs4fWEvnFwJ4yfKvArXM'
FOUNDER_PERCENT = 5

RPC_CHECK = defer.inlineCallbacks(lambda bitcoind: defer.returnValue(
        (yield helper.check_block_header(bitcoind, '000000cdb10fc01df7fba251f2168ef7cd7854b571049db4902c315694461dd0')) and
        (yield bitcoind.rpc_getblockchaininfo())['chain'] != 'test'
))

SUBSIDY_FUNC = lambda height: 2500 * 100000000 >> (height + 1) // 2100000
POW_FUNC = lambda data: alt_pow.hash_x16rt(data)
BLOCKHASH_FUNC = POW_FUNC
BLOCK_PERIOD = 60
SYMBOL = 'AVN'
CONF_FILE_FUNC = lambda: os.path.join(os.path.join(os.environ['APPDATA'], 'Avian') if platform.system() == 'Windows' else os.path.expanduser('~/Library/Application Support/Avian/') if platform.system() == 'Darwin' else os.path.expanduser('~/.avian'), 'avian.conf')
BLOCK_EXPLORER_URL_PREFIX = 'https://explorer-eu.avn.network/block/'
ADDRESS_EXPLORER_URL_PREFIX = 'https://explorer-eu.avn.network/address/'
TX_EXPLORER_URL_PREFIX = 'https://explorer-eu.avn.network/tx/'
SANE_TARGET_RANGE = (2**256//10000000000000000000 - 1, 2**256//20000000 - 1)
DUMB_SCRYPT_DIFF = 256
DUST_THRESHOLD = 0.001e8
