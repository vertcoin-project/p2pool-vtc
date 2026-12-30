from p2pool.bitcoin import networks

# DigiByte qubit sharechain profile (port of legacy py2 pypool fork).
PARENT = networks.nets['digibyte_qub']

SHARE_PERIOD = 15
CHAIN_LENGTH = 12*60*60//15
REAL_CHAIN_LENGTH = 12*60*60//15
TARGET_LOOKBEHIND = 100
SPREAD = 24
IDENTIFIER = bytes.fromhex('4B62545B1A631A5C')
PREFIX = bytes.fromhex('1c0c664ba42cb70d')
P2P_PORT = 5022
MIN_TARGET = 0
MAX_TARGET = 2**256//2**20 - 1
PERSIST = True
WORKER_PORT = 5023
BOOTSTRAP_ADDRS = [
        'p2p-south.xyz',
        'p2p-ekb.xyz',
        'p2p-usa.xyz',
        ]
ANNOUNCE_CHANNEL = '#p2pool-dgb'
VERSION_CHECK = lambda v: None if 92602 <= v else 'DigiByte Core v9.26.2 or newer is required (v9.26.7 recommended)!'
VERSION_WARNING = lambda v: None
SOFTFORKS_REQUIRED = set(['bip65', 'csv', 'segwit', 'taproot', 'digidollar', 'algolock'])
MINIMUM_PROTOCOL_VERSION = 3501
SEGWIT_ACTIVATION_VERSION = 35
BLOCK_MAX_SIZE = 4000000
BLOCK_MAX_WEIGHT = 4000000
IMMUTABLE_BLOCKS = False
V36_ENABLED = False
GENESIS_SHARE_VERSION = 35
GBT_RULES = ['segwit', 'taproot']
P2P_PROTOCOL_VERSION = 3501

# Legacy qubit donation payout script (must match old py2 peers/shares).
DONATION_SCRIPT = bytes.fromhex('41049165EC5B3FBC7D98CA4D9D024C3D2D1D918796C001C2ADE5A3ED61CA5BC30ED683FC5231701D863BF4FF372D67C3920E65FEE20F5315D2F1409E787DF643EDACAC')
