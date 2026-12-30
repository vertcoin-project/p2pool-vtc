import os
import platform

from twisted.internet import defer

from .. import data, helper


P2P_PREFIX = bytes.fromhex('529b6896')  # MVC mainnet new net magic
P2P_PORT = 9883
ADDRESS_VERSION = 0
ADDRESS_P2SH_VERSION = 5
HUMAN_READABLE_PART = 'bc'
RPC_PORT = 9882
RPC_CHECK = defer.inlineCallbacks(lambda bitcoind: defer.returnValue(
            (yield helper.check_block_header(bitcoind, '000000000000000001d956714215d96ffc00e0afda4cd0a96c96f8d802b1662b')) and # genesis block
            (yield bitcoind.rpc_getblockchaininfo())['chain'] == 'main'
        ))


def SUBSIDY_FUNC(height):
    """MicroVisionChain SPACE block subsidy.

    Consensus (GetBlockSubsidy in mvcd):
      * height 0: genesis, never mined through p2pool
      * height 1: firstBlockReward = 13,650,000 SPACE (foundation genesis lock)
      * height >= 2: 25 SPACE >> ((height - 1) // 147000)
    The first PoW halving is after block 147,000 (12.5 SPACE from 147,001).
    """
    if height <= 0:
        return 50 * 100000000
    if height == 1:
        return 1365000000000000
    halvings = (height - 1) // 147000
    if halvings >= 64:
        return 0
    return 2500000000 >> halvings


POW_FUNC = data.hash256
BLOCK_PERIOD = 600  # s
SYMBOL = 'SPACE'
CONF_FILE_FUNC = lambda: os.path.join(os.path.join(os.environ['APPDATA'], 'mvc') if platform.system() == 'Windows' else os.path.expanduser('~/Library/Application Support/mvc/') if platform.system() == 'Darwin' else os.path.expanduser('~/.mvc'), 'mvc.conf')
BLOCK_EXPLORER_URL_PREFIX = 'https://www.mvcscan.com/block/'
ADDRESS_EXPLORER_URL_PREFIX = 'https://www.mvcscan.com/address/'
TX_EXPLORER_URL_PREFIX = 'https://www.mvcscan.com/tx/'
SANE_TARGET_RANGE = (2**256 // 2**32 // 100000000 - 1, 2**256 // 2**32 - 1)
DUMB_SCRYPT_DIFF = 1
DUST_THRESHOLD = 0.001e8

# MVC v0.3.0 uses protocol 70016; no segwit/taproot softforks are active.
P2P_VERSION = 70016
GBT_RULES = []
