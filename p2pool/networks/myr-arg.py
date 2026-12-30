from p2pool.bitcoin import networks

# Myriadcoin XMY Argon2d sharechain profile (legacy py2 pypool v34 chain).
PARENT = networks.nets['myr-arg']

SHARE_PERIOD = 60
CHAIN_LENGTH = 12*60*60//60
REAL_CHAIN_LENGTH = 12*60*60//60
TARGET_LOOKBEHIND = 100
SPREAD = 6
IDENTIFIER = bytes.fromhex('4B62545B1A631A5C')
PREFIX = bytes.fromhex('1c05524f26ef98ad')
P2P_PORT = 6001
MIN_TARGET = 0
MAX_TARGET = 2**256//500 - 1
PERSIST = True
WORKER_PORT = 6002
BOOTSTRAP_ADDRS = [
        'p2p-south.xyz',
        'p2p-ekb.xyz',
        ]
VERSION_CHECK = lambda v: None if v >= 120100 else 'Myriadcoin version too old!'
VERSION_WARNING = lambda v: None
SOFTFORKS_REQUIRED = set(['csv', 'segwit', 'legbit', 'reservealgo', 'longblocks', 'argon2d'])
MINIMUM_PROTOCOL_VERSION = 3301
NEW_MINIMUM_PROTOCOL_VERSION = 3301
SEGWIT_ACTIVATION_VERSION = 34
BLOCK_MAX_SIZE = 32000000
BLOCK_MAX_WEIGHT = 128000000
IMMUTABLE_BLOCKS = False
GBT_RULES = ['segwit']
V36_ENABLED = False
GENESIS_SHARE_VERSION = 34
LEGACY_SHARE_V34 = True
P2P_PROTOCOL_VERSION = 3301
P2P_VERSION = 70015
MIN_BLOCK_VERSION = 0x20000000
