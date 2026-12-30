from p2pool.bitcoin import networks

PARENT = networks.nets['litecoin']
SHARE_PERIOD = 15  # seconds
CHAIN_LENGTH = 8640
REAL_CHAIN_LENGTH = 8640
TARGET_LOOKBEHIND = 200  # shares
SPREAD = 3  # blocks
IDENTIFIER = bytes.fromhex('e037d5b8c6923410')
PREFIX = bytes.fromhex('7208c1a53ef629b0')
P2P_PORT = 9326
MIN_TARGET = 0
MAX_TARGET = 2**256 // 2**20 - 1
PERSIST = True
WORKER_PORT = 9327
BOOTSTRAP_ADDRS = [
    'p2p-spb.xyz',
    'ekb.p2p-spb.xyz',
    'usa.p2p-spb.xyz',
    'rov.p2p-spb.xyz',
    'ltc.voidbind.com',
    '109.123.238.32',
]
ANNOUNCE_CHANNEL = '#p2pool-ltc'
VERSION_CHECK = lambda v: None if 210400 <= v else 'Litecoin version too old. Upgrade to 0.21.4 or newer!'
VERSION_WARNING = lambda v: None
SOFTFORKS_REQUIRED = set(['bip65', 'csv', 'segwit', 'taproot', 'mweb'])
MINIMUM_PROTOCOL_VERSION = 3601
P2P_PROTOCOL_VERSION = 3601
SEGWIT_ACTIVATION_VERSION = 17
BLOCK_MAX_SIZE = 1000000
BLOCK_MAX_WEIGHT = 4000000
IMMUTABLE_BLOCKS = True
FILL_BUDGETS_ENABLED = False

# p2pool-ltc3 (c2pool-compatible V36/3601 merged mining)
LTC_V36_MERGED = True
GENESIS_SHARE_VERSION = 3601
V36_ENABLED = True
