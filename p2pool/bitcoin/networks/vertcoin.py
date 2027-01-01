"""Vertcoin (VTC) parent network profile (Vertcoin Core 23.2, Verthash PoW)."""
import os
import platform

from twisted.internet import defer

from .. import verthash, helper

P2P_PREFIX = bytes.fromhex('fabfb5da')  # new net magic
P2P_PORT = 5889
ADDRESS_VERSION = 71
ADDRESS_P2SH_VERSION = 5
HUMAN_READABLE_PART = 'vtc'
RPC_PORT = 5888
P2P_VERSION = 70016
GBT_RULES = ['segwit', 'taproot']
SOFTFORKS_REQUIRED = set(['bip34', 'bip66', 'bip65', 'csv', 'segwit', 'taproot'])

RPC_CHECK = defer.inlineCallbacks(lambda bitcoind: defer.returnValue(
        (yield helper.check_block_header(bitcoind, '4d96a915f49d40b1e5c2844d1ee2dccb90013a990ccea12c492d22110489f0c4')) and
        (yield bitcoind.rpc_getblockchaininfo())['chain'] == 'main'
))

SUBSIDY_FUNC = lambda height: 50 * 100000000 >> (height + 1) // 840000
POW_FUNC = lambda data: verthash.hash_verthash(data)
BLOCK_PERIOD = 150
SYMBOL = 'VTC'
CONF_FILE_FUNC = lambda: os.path.join(os.path.join(os.environ['APPDATA'], 'Vertcoin') if platform.system() == 'Windows' else os.path.expanduser('~/Library/Application Support/Vertcoin/') if platform.system() == 'Darwin' else os.path.expanduser('~/.vertcoin'), 'vertcoin.conf')
BLOCK_EXPLORER_URL_PREFIX = 'https://chainz.cryptoid.info/vtc/block.dws?'
ADDRESS_EXPLORER_URL_PREFIX = 'https://chainz.cryptoid.info/vtc/address.dws?'
TX_EXPLORER_URL_PREFIX = 'https://chainz.cryptoid.info/vtc/tx.dws?'
SANE_TARGET_RANGE = (2**256//100000000000000000 - 1, 2**256//100000 - 1)
DUMB_SCRYPT_DIFF = 256
DUST_THRESHOLD = 0.001e8
