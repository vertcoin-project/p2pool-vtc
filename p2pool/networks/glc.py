from p2pool.bitcoin import networks

# Goldcoin (GLC) sharechain profile (legacy py2 pypool v35 chain).
DONATION_SCRIPT = bytes.fromhex('41042fa752ccd59d6cfb3cfe926db71e4fb04c36df89318605f45938dca048278afc7eb1f114e84fd7509a3bc99bd870578aaaee65c2516959c5ff8487286e19db4bac')
PARENT = networks.nets['glc']

SHARE_PERIOD = 24
CHAIN_LENGTH = 12*60*60//10
REAL_CHAIN_LENGTH = 12*60*60//10
TARGET_LOOKBEHIND = 100
SPREAD = 15
IDENTIFIER = bytes.fromhex('4B62545B1A631A5C')
PREFIX = bytes.fromhex('1c0c6505adda9181')
P2P_PORT = 8123
MIN_TARGET = 0
MAX_TARGET = 2**256//2**20 - 1
PERSIST = True
WORKER_PORT = 8124
BOOTSTRAP_ADDRS = [
        'p2p-south.xyz',
        'p2p-ekb.xyz',
        'p2p-usa.xyz',
        ]
ANNOUNCE_CHANNEL = '#p2pool-glc'
VERSION_CHECK = lambda v: None if 100400 <= v else 'Goldcoin version too old. Upgrade to 0.15.0 or newer!'
VERSION_WARNING = lambda v: None
SOFTFORKS_REQUIRED = set(['bip65', 'csv'])
MINIMUM_PROTOCOL_VERSION = 3501
NEW_MINIMUM_PROTOCOL_VERSION = 3501
BLOCK_MAX_SIZE = 1000000
BLOCK_MAX_WEIGHT = 4000000
IMMUTABLE_BLOCKS = False
GBT_RULES = []
SOFTFORKS_REQUIRED = set(['bip65', 'csv'])
V36_ENABLED = False
GENESIS_SHARE_VERSION = 35
P2P_PROTOCOL_VERSION = 3501
P2P_VERSION = 70015
MIN_BLOCK_VERSION = 0x20000000
