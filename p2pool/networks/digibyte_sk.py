from p2pool.bitcoin import networks

# DigiByte skein sharechain profile (port of legacy py2 pypool fork).
PARENT = networks.nets['digibyte_sk']

SHARE_PERIOD = 15
CHAIN_LENGTH = 12*60*60//15
REAL_CHAIN_LENGTH = 12*60*60//15
TARGET_LOOKBEHIND = 100
SPREAD = 24
IDENTIFIER = bytes.fromhex('4B62545B1A631A5C')
PREFIX = bytes.fromhex('1c0553f23ebfcf0d')
P2P_PORT = 5028
MIN_TARGET = 0
MAX_TARGET = 2**256//2**20 - 1
PERSIST = True
WORKER_PORT = 5029
BOOTSTRAP_ADDRS = [
        'p2p-south.xyz',
        'p2p-ekb.xyz',
        'p2p-usa.xyz',
        ]
ANNOUNCE_CHANNEL = '#p2pool-dgb'
VERSION_CHECK = lambda v: None if 92602 <= v else 'DigiByte Core v9.26.2 or newer is required (v9.26.7 recommended)!'
VERSION_WARNING = lambda v: None
SOFTFORKS_REQUIRED = set(['bip65', 'csv', 'segwit', 'taproot', 'digidollar', 'algolock'])
MINIMUM_PROTOCOL_VERSION = 3301
SEGWIT_ACTIVATION_VERSION = 33
BLOCK_MAX_SIZE = 4000000
BLOCK_MAX_WEIGHT = 4000000
IMMUTABLE_BLOCKS = False
V36_ENABLED = False
GENESIS_SHARE_VERSION = 34
GBT_RULES = ['segwit', 'taproot']
P2P_PROTOCOL_VERSION = 3301

# Old skein chain is share version 34; accept/continue v34 shares.
LEGACY_SHARE_V34 = True
