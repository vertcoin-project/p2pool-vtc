from p2pool.bitcoin import networks

# Avian (AVN) MinotaurX sharechain profile (legacy py2 pypool v34 chain).
DONATION_SCRIPT = bytes.fromhex('41043a3682f03a20ed7f7f287ccf3370dfb4b72fe5f96024b23fc86ebe020b8b82e9dcb75f8983ba60675e9e153e475488a6baa378aef939f002337fb39d3e4d1e20ac')
PARENT = networks.nets['avian_mx']

SHARE_PERIOD = 6
CHAIN_LENGTH = 12*60*60//6
REAL_CHAIN_LENGTH = 24*60*60//6
TARGET_LOOKBEHIND = 100
SPREAD = 60
IDENTIFIER = bytes.fromhex('4B62545B1A631A5C')
PREFIX = bytes.fromhex('1c0c7707b977feed')
P2P_PORT = 6105
MIN_TARGET = 0
MAX_TARGET = 2**256//500 - 1
PERSIST = False
WORKER_PORT = 6106
BOOTSTRAP_ADDRS = [
        'p2p-south.xyz',
        'p2p-ekb.xyz',
        'p2p-usa.xyz',
        ]
ANNOUNCE_CHANNEL = '#p2pool-avn'
VERSION_CHECK = lambda v: None if v >= 120100 else 'Avian version too old!'
VERSION_WARNING = lambda v: None
MINIMUM_PROTOCOL_VERSION = 3301
NEW_MINIMUM_PROTOCOL_VERSION = 3301
BLOCK_MAX_SIZE = 1000000
BLOCK_MAX_WEIGHT = 4000000
IMMUTABLE_BLOCKS = False
GBT_RULES = ['segwit']
GBT_PARAMS = {'powalgo': 'minotaurx'}
SOFTFORKS_REQUIRED = set()
V36_ENABLED = False
GENESIS_SHARE_VERSION = 34
LEGACY_SHARE_V34 = True
P2P_PROTOCOL_VERSION = 3301
P2P_VERSION = 70033
MIN_BLOCK_VERSION = 0x02010000
