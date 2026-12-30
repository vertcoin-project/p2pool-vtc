from p2pool.bitcoin import networks

# DigiByte scrypt + Dogecoin multi-address merged mining (V36 share format, mm-adapter)
PARENT = networks.nets['digibyte_scr']
SHARE_PERIOD = 15
CHAIN_LENGTH = 8640
REAL_CHAIN_LENGTH = 8640
TARGET_LOOKBEHIND = 200
SPREAD = 24
IDENTIFIER = bytes.fromhex('7c4a9e21b6d35f08')
PREFIX = bytes.fromhex('3e91c7a45b2d8f16')
P2P_PORT = 5024
MIN_TARGET = 0
MAX_TARGET = 2**256 // 2**20 - 1
PERSIST = False
WORKER_PORT = 5025
BOOTSTRAP_ADDRS = [
    'p2p-spb.xyz',
    'ekb.p2p-spb.xyz',
    'usa.p2p-spb.xyz',
    'rov.p2p-spb.xyz',
    'dgb.voidbind.com:9435',
]
ANNOUNCE_CHANNEL = '#p2pool-dgb'
VERSION_CHECK = lambda v: None if 92602 <= v else 'DigiByte Core v9.26.2 or newer is required (v9.26.7 recommended)!'
VERSION_WARNING = lambda v: None
SOFTFORKS_REQUIRED = set(['bip65', 'csv', 'segwit', 'taproot', 'digidollar', 'algolock'])
MINIMUM_PROTOCOL_VERSION = 3601
P2P_PROTOCOL_VERSION = 3601
SEGWIT_ACTIVATION_VERSION = 35
BLOCK_MAX_SIZE = 4000000
BLOCK_MAX_WEIGHT = 4000000
IMMUTABLE_BLOCKS = False
FILL_BUDGETS_ENABLED = False
GBT_RULES = ['segwit', 'taproot']
# Generic V36 multi-address merged mining path (historically named LTC_V36_MERGED)
LTC_V36_MERGED = True
GENESIS_SHARE_VERSION = 3601
V36_ENABLED = True
