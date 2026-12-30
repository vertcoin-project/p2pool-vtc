from p2pool.bitcoin import networks

# MicroVisionChain (SPACE) sharechain profile.
# Preserves the existing py2 SPACE sharechain/peers: same IDENTIFIER/PREFIX,
# SHARE_PERIOD, CHAIN_LENGTH, TARGET_LOOKBEHIND, SPREAD and share v35.
# MVC has 10-minute blocks, ASERT DAA, SHA256d, no segwit.

PARENT = networks.nets['space']
SHARE_PERIOD = 60  # seconds -- one minute
CHAIN_LENGTH = 24 * 60  # shares -- one day
REAL_CHAIN_LENGTH = 24 * 60  # shares -- one day
TARGET_LOOKBEHIND = 100  # shares
SPREAD = 3  # blocks
IDENTIFIER = bytes.fromhex('4B62545B1A631A58')
PREFIX = bytes.fromhex('1c08e070c63bcd68')
P2P_PORT = 9353
MIN_TARGET = 0
MAX_TARGET = 2**256 // 2**32 - 1
PERSIST = True
WORKER_PORT = 9354
BOOTSTRAP_ADDRS = [
        ]
ANNOUNCE_CHANNEL = '#p2pool'
VERSION_CHECK = lambda v: None if 100000 <= v else 'MicroVisionChain version too old. Upgrade to v0.1.2 or newer!'
VERSION_WARNING = lambda v: None
SOFTFORKS_REQUIRED = set(['bip65', 'csv'])
MINIMUM_PROTOCOL_VERSION = 3501
# MVC v0.2.0 raised max block size to 4 GB (4,000,000,000 bytes); weight is 4x
# for this non-segwit chain.  Shares themselves stay far smaller.
BLOCK_MAX_SIZE = 4000000000
BLOCK_MAX_WEIGHT = 16000000000
IMMUTABLE_BLOCKS = False

# Preserve the old SPACE v35 sharechain: no v36 vote/successor on SPACE.
V36_ENABLED = False
GENESIS_SHARE_VERSION = 35

GBT_RULES = []

P2P_PROTOCOL_VERSION = 3502

# Legacy SPACE p2pool donation script (old chain uses give-author 1 and this
# payout script; must match the running py2 SPACE peers).
DONATION_SCRIPT = bytes.fromhex('41048034B81C1D198B531E4B2758D0EEF95F10C51D4B06E179882D178116BA431A44251890C9E72DEF08785935A260C1F83D017BD7FD40DB4B7ED259570A93EF612DAC')
