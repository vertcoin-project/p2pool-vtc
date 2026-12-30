from p2pool.bitcoin import networks

# LitecoinCash (LCC) MinotaurX sharechain profile (legacy py2 pypool v34 chain).
PARENT = networks.nets['lcc_mx']

SHARE_PERIOD = 45
CHAIN_LENGTH = 12*60*60//30
REAL_CHAIN_LENGTH = 12*60*60//30
TARGET_LOOKBEHIND = 100
SPREAD = 8
IDENTIFIER = bytes.fromhex('4B62545B1A631A5C')
PREFIX = bytes.fromhex('1c055cad6bd04531')
P2P_PORT = 15557
MIN_TARGET = 0
MAX_TARGET = 2**256//500 - 1
PERSIST = False
WORKER_PORT = 5557
BOOTSTRAP_ADDRS = [
        ]
ANNOUNCE_CHANNEL = '#p2pool-lcc'
VERSION_CHECK = lambda v: None if v >= 120100 else 'LitecoinCash version too old!'
VERSION_WARNING = lambda v: None
SOFTFORKS_REQUIRED = set(['csv', 'segwit', 'hive', 'hive_1_1', 'minotaurx_and_hive_1_2'])
MINIMUM_PROTOCOL_VERSION = 3301
SEGWIT_ACTIVATION_VERSION = 34
BLOCK_MAX_SIZE = 1000000
BLOCK_MAX_WEIGHT = 4000000
IMMUTABLE_BLOCKS = False
GBT_RULES = ['segwit']
GBT_PARAMS = {'powalgo': 'minotaurx'}
V36_ENABLED = False
GENESIS_SHARE_VERSION = 34
LEGACY_SHARE_V34 = True
P2P_PROTOCOL_VERSION = 3301
P2P_VERSION = 70015
MIN_BLOCK_VERSION = 0x00010000
