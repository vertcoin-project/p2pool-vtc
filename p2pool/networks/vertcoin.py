from p2pool.bitcoin import networks

# Vertcoin (VTC) sharechain profile (legacy py2 pypool v35 chain).
DONATION_SCRIPT = bytes.fromhex('410440f12d23d1936729d7a27ad3915fd94f38a995b1ebbf327f3cab14367497dcd04545c207eec3e757e56542493cd64aad9cc61605df29f1da0e0fbff4747d27faac')
PARENT = networks.nets['vertcoin']

SHARE_PERIOD = 30
CHAIN_LENGTH = 24*60*60//30
REAL_CHAIN_LENGTH = 24*60*60//30
TARGET_LOOKBEHIND = 100
SPREAD = 12
IDENTIFIER = bytes.fromhex('4B62545B1A631A5C')
PREFIX = bytes.fromhex('1c0c1c71cc197bc1')
P2P_PORT = 9346
MIN_TARGET = 0
MAX_TARGET = 2**256//2**20 - 1
PERSIST = False
WORKER_PORT = 9171
BOOTSTRAP_ADDRS = [
    'p2p-spb.xyz',
    'ekb.p2p-spb.xyz',
    'usa.p2p-spb.xyz',
    'rov.p2p-spb.xyz',
]
ANNOUNCE_CHANNEL = '#p2pool'
VERSION_CHECK = lambda v: None
VERSION_WARNING = lambda v: None
SOFTFORKS_REQUIRED = set(['bip34', 'bip66', 'bip65', 'csv', 'segwit', 'taproot'])
MINIMUM_PROTOCOL_VERSION = 3501
SEGWIT_ACTIVATION_VERSION = 35
BLOCK_MAX_SIZE = 8000000
BLOCK_MAX_WEIGHT = 32000000
IMMUTABLE_BLOCKS = False
GBT_RULES = ['segwit', 'taproot']
V36_ENABLED = False
GENESIS_SHARE_VERSION = 35
P2P_PROTOCOL_VERSION = 3501
P2P_VERSION = 70016
MIN_BLOCK_VERSION = 0x20000004
