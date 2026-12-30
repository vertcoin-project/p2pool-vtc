from p2pool.bitcoin import networks

# FB (Fractal Bitcoin) v2 sharechain profile.
# A clean sharechain is required: the old py2 FB chain contained shares built
# with the pre-FIP-102 12.5 FB subsidy (real consensus subsidy is 6.25 FB).
# Fast blocks: all FB block types average ~29 s, Legacy target is 45 s.

PARENT = networks.nets['fb']
SHARE_PERIOD = 10 # seconds; tested against 15s candidate
CHAIN_LENGTH = 24*60*60//10 # shares (24 hours at 10s)
REAL_CHAIN_LENGTH = 24*60*60//10 # shares
TARGET_LOOKBEHIND = 100 # shares
SPREAD = 40 # blocks
IDENTIFIER = bytes.fromhex('fb02000000000001')
PREFIX = bytes.fromhex('f0b2000000000002')
P2P_PORT = 8111
MIN_TARGET = 0
MAX_TARGET = int((0xffff0000 * 2**(256-64) + 1) / 4096 - 1 + 0.5)  # diff 4096: safe bootstrap for FB ASICs (old pool ~1.8 TH/s)
PERSIST = False
WORKER_PORT = 8112
BOOTSTRAP_ADDRS = [
        ]
ANNOUNCE_CHANNEL = '#p2pool'
VERSION_CHECK = lambda v: None if 400 <= v else 'Fractal Bitcoin Core 0.4.0 or newer is required!'
VERSION_WARNING = lambda v: None
SOFTFORKS_REQUIRED = set(['csv', 'segwit'])
MINIMUM_PROTOCOL_VERSION = 3501
SEGWIT_ACTIVATION_VERSION = 35
BLOCK_MAX_SIZE = 4000000
BLOCK_MAX_WEIGHT = 4000000
# FB Legacy (permissionless) block template is the only template GBT returns;
# AuxPoW/Indexer blocks are not mined by this sharechain.
IMMUTABLE_BLOCKS = True
# Keep the sharechain at v35: do not advertise/vote for the BTC/BCH V36
# successor on FB and reject v36 shares.
V36_ENABLED = False
GENESIS_SHARE_VERSION = 35

GBT_RULES = ['segwit']

P2P_PROTOCOL_VERSION = 3502
