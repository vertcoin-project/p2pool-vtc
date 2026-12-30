

import hashlib
import random
import warnings
import binascii

import p2pool
from p2pool.util import math, pack, segwit_addr, cash_addr
try:
    from p2pool.util import fastcrypto as _fastcrypto
except Exception:
    _fastcrypto = None
import struct
from functools import reduce

mask = (1<<64) - 1

def hash256(data):
    return pack.IntType(256).unpack(hashlib.sha256(hashlib.sha256(data).digest()).digest())

def pack256(data):
    if data is None:
        data = 0
    return struct.pack("<QQQQ", data & mask, data>>64 & mask, data>>128 & mask,
                        data>>192 & mask)

def unpack256(data):
    raw = struct.unpack("<QQQQ", data)
    return (raw[3]<<192) + (raw[2]<<128) + (raw[1]<<64) + raw[0]

def hash256d(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()

def hash160(data):
    if data == bytes.fromhex('04ffd03de44a6e11b9917f3a29f9443283d9871c9d743ef30d5eddcd37094b64d1b3d8090496b53256786bf5c82932ec23c3b74d9f05a6f95a8b5529352656664b'):
        return 0x384f570ccc88ac2e7e00b026d1690a3fca63dd0 # hack for people who don't have openssl - this is the only value that p2pool ever hashes
    return pack.IntType(160).unpack(hashlib.new('ripemd160', hashlib.sha256(data).digest()).digest())

def hex_to_hash(data):
    return unpack256(bytes.fromhex(data)[::-1])

class ChecksummedType(pack.Type):
    def __init__(self, inner, checksum_func=lambda data: hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4]):
        self.inner = inner
        self.checksum_func = checksum_func
    
    def read(self, file):
        start = file.tell()
        obj = self.inner.read(file)
        end = file.tell()
        file.seek(start)
        data = file.read(end - start)
        
        calculated_checksum = self.checksum_func(data)
        checksum = file.read(len(calculated_checksum))
        if checksum != calculated_checksum:
            raise ValueError('invalid checksum')
        
        return obj
    
    def write(self, file, item):
        data = self.inner.pack(item)
        file.write(data)
        file.write(self.checksum_func(data))
        #return (file, data), self.checksum_func(data)

class FloatingInteger(object):
    __slots__ = ['bits', '_target']
    
    @classmethod
    def from_target_upper_bound(cls, target):
        n = math.natural_to_string(target)
        if n and n[0] >= 128:
            n = b'\x00' + n
        bits2 = (bytes([len(n)]) + (n + b'\x00\x00\x00')[:3])[::-1]
        bits = pack.IntType(32).unpack(bits2)
        return cls(bits)
    
    def __init__(self, bits, target=None):
        self.bits = bits
        self._target = None
        if target is not None and self.target != target:
            raise ValueError('target does not match')
    
    @property
    def target(self):
        res = self._target
        if res is None:
            res = self._target = math.shift_left(self.bits & 0x00ffffff, 8 * ((self.bits >> 24) - 3))
        return res
    
    def __hash__(self):
        return hash(self.bits)
    
    def __eq__(self, other):
        return self.bits == other.bits
    
    def __ne__(self, other):
        return not (self == other)
    
    def __cmp__(self, other):
        assert False
    
    def __repr__(self):
        return 'FloatingInteger(bits=%s, target=%s)' % (hex(self.bits), hex(self.target))

class FloatingIntegerType(pack.Type):
    _inner = pack.IntType(32)
    
    def read(self, file):
        bits = self._inner.read(file)
        return FloatingInteger(bits)
    
    def write(self, file, item):
        return self._inner.write(file, item.bits)

address_type = pack.ComposedType([
    ('services', pack.IntType(64)),
    ('address', pack.IPV6AddressType()),
    ('port', pack.IntType(16, 'big')),
])

def is_segwit_tx(tx):
    return tx.get('marker', -1) == 0 and tx.get('flag', -1) >= 1

tx_in_type = pack.ComposedType([
    ('previous_output', pack.PossiblyNoneType(dict(hash=0, index=2**32 - 1), pack.ComposedType([
        ('hash', pack.IntType(256)),
        ('index', pack.IntType(32)),
    ]))),
    ('script', pack.VarStrType()),
    ('sequence', pack.PossiblyNoneType(2**32 - 1, pack.IntType(32))),
])

tx_out_type = pack.ComposedType([
    ('value', pack.IntType(64)),
    ('script', pack.VarStrType()),
])

tx_id_type = pack.ComposedType([
    ('version', pack.IntType(32)),
    ('tx_ins', pack.ListType(tx_in_type)),
    ('tx_outs', pack.ListType(tx_out_type)),
    ('lock_time', pack.IntType(32))
])

def get_size(tx):
    if not 'size' in tx:
        tx['size'] = tx_id_type.packed_size(tx)
    return tx['size']

def get_stripped_size(tx):
    if not 'stripped_size' in tx:
        tx['stripped_size'] = tx_id_type.packed_size(tx)
    return tx['stripped_size']

class TransactionType(pack.Type):
    _int_type = pack.IntType(32)
    _varint_type = pack.VarIntType()
    _witness_type = pack.ListType(pack.VarStrType())
    _wtx_type = pack.ComposedType([
        ('flag', pack.IntType(8)),
        ('tx_ins', pack.ListType(tx_in_type)),
        ('tx_outs', pack.ListType(tx_out_type))
    ])
    _ntx_type = pack.ComposedType([
        ('tx_outs', pack.ListType(tx_out_type)),
        ('lock_time', _int_type)
    ])
    _write_type = pack.ComposedType([
        ('version', _int_type),
        ('marker', pack.IntType(8)),
        ('flag', pack.IntType(8)),
        ('tx_ins', pack.ListType(tx_in_type)),
        ('tx_outs', pack.ListType(tx_out_type))
    ])

    def read(self, file):
        version = self._int_type.read(file)
        marker = self._varint_type.read(file)
        if marker == 0:
            next = self._wtx_type.read(file)
            witness = [None]*len(next['tx_ins'])
            for i in range(len(next['tx_ins'])):
                witness[i] = self._witness_type.read(file)
            locktime = self._int_type.read(file)
            return dict(version=version, marker=marker, flag=next['flag'], tx_ins=next['tx_ins'], tx_outs=next['tx_outs'], witness=witness, lock_time=locktime)
        else:
            tx_ins = [None]*marker
            for i in range(marker):
                tx_ins[i] = tx_in_type.read(file)
            next = self._ntx_type.read(file)
            return dict(version=version, tx_ins=tx_ins, tx_outs=next['tx_outs'], lock_time=next['lock_time'])
    
    def write(self, file, item):
        if is_segwit_tx(item):
            assert len(item['tx_ins']) == len(item['witness'])
            self._write_type.write(file, item)
            for w in item['witness']:
                self._witness_type.write(file, w)
            self._int_type.write(file, item['lock_time'])
            return
        return tx_id_type.write(file, item)

tx_type = TransactionType()

merkle_link_type = pack.ComposedType([
    ('branch', pack.ListType(pack.IntType(256))),
    ('index', pack.IntType(32)),
])

merkle_tx_type = pack.ComposedType([
    ('tx', tx_id_type), # used only in aux_pow_type
    ('block_hash', pack.IntType(256)),
    ('merkle_link', merkle_link_type),
])

block_header_type = pack.ComposedType([
    ('version', pack.IntType(32)),
    ('previous_block', pack.PossiblyNoneType(0, pack.IntType(256))),
    ('merkle_root', pack.IntType(256)),
    ('timestamp', pack.IntType(32)),
    ('bits', FloatingIntegerType()),
    ('nonce', pack.IntType(32)),
])

block_type = pack.ComposedType([
    ('header', block_header_type),
    ('txs', pack.ListType(tx_type)),
])

stripped_block_type = pack.ComposedType([
    ('header', block_header_type),
    ('txs', pack.ListType(tx_id_type)),
])

# merged mining

aux_pow_type = pack.ComposedType([
    ('merkle_tx', merkle_tx_type),
    ('merkle_link', merkle_link_type),
    ('parent_block_header', block_header_type),
])

aux_pow_coinbase_type = pack.ComposedType([
    ('merkle_root', pack.IntType(256, 'big')),
    ('size', pack.IntType(32)),
    ('nonce', pack.IntType(32)),
])

def make_auxpow_tree(chain_ids):
    for size in (2**i for i in range(31)):
        if size < len(chain_ids):
            continue
        res = {}
        for chain_id in chain_ids:
            pos = (1103515245 * chain_id + 1103515245 * 12345 + 12345) % size
            if pos in res:
                break
            res[pos] = chain_id
        else:
            return res, size
    raise AssertionError()

# merkle trees

merkle_record_type = pack.ComposedType([
    ('left', pack.IntType(256)),
    ('right', pack.IntType(256)),
])

class MerkleNode(object):
    """Class for building a merkle tree."""

    __slots__ = ('hash', 'parent', 'left', 'right')

    def __init__(self, hash, left=None, right=None, parent=None):
        if hash is None:
            self.hash = '0'
        else:
            self.hash = hash
        self.left = left
        self.right = right
        self.parent = parent

    def get_sibling(self):
        """Get the hash's sibling.

        Args:
            None

        Returns:
            The sibling MerkleNode of hash.
        """
        if not self.parent:
            raise ValueError("There is no sibling of this node.")
        if self == self.parent.left:
            return self.parent.right
        return self.parent.left

    def __hash__(self):
        return self.hash

    def __str__(self, level=0):
        ret = "%s%s\n" % ('\t'*level, self.hash)
        if self.left:
            ret += self.left.__str__(level=level+1)
        if self.right:
            ret += self.right.__str__(level=level+1)
        return ret

def merkle_hash(hashes):
    if not hashes:
        return 0
    hash_list = list(hashes)
    if _fastcrypto is not None:
        return _fastcrypto.merkle_root(hash_list)
    while len(hash_list) > 1:
        hash_list = [hash256(merkle_record_type.pack(dict(left=left, right=right)))
            for left, right in zip(hash_list[::2], hash_list[1::2] + [hash_list[::2][-1]])]
    return hash_list[0]

def build_merkle_tree(nodes):
    """Build a merkle tree from a list of hashes

    Args:
        nodes: A list of merkle nodes already part of the tree.

    Returns:
        The root merkle node.
    """
    if len(nodes) < 1:
        raise ValueError("No nodes in list to build a merkle tree with.")
    if len(nodes) == 1:
        return nodes[0]
    new_nodes = []
    for i in range(0, len(nodes), 2):
        try:
            right = nodes[i+1]
        except IndexError:
            right = nodes[i]
        new_node = MerkleNode(hash=hash256d(nodes[i].hash + right.hash),
                              left=nodes[i], right=right)
        nodes[i].parent = new_node
        try:
            nodes[i+1].parent = new_node
        except IndexError:
            pass
        new_nodes.append(new_node)
    return build_merkle_tree(new_nodes)

def calculate_merkle_link(hashes, index):
    assert index < len(hashes)
    if _fastcrypto is not None:
        return {'index': index, 'branch': _fastcrypto.merkle_branch(list(hashes), index)}
    merkle_nodes = [MerkleNode(pack256(x)) for x in hashes]
    merkle_tree = build_merkle_tree(merkle_nodes)
    merkle_branch = []
    index_node = merkle_nodes[index]
    while index_node.parent:
        merkle_branch.append(unpack256(index_node.get_sibling().hash))
        index_node = index_node.parent
    return {'index': index, 'branch': merkle_branch}

def check_merkle_link(tip_hash, link):
    if link['index'] >= 2**len(link['branch']):
        raise ValueError('index too large')
    return reduce(lambda c, ih: hash256(merkle_record_type.pack(
        dict(left=ih[1], right=c) if (link['index'] >> ih[0]) & 1 else
        dict(left=c, right=ih[1])
    )), enumerate(link['branch']), tip_hash)

# targets

def target_to_average_attempts(target):
    assert 0 <= target and isinstance(target, int), target
    if target >= 2**256: warnings.warn('target >= 2**256!')
    return 2**256//(target + 1)

def average_attempts_to_target(average_attempts):
    assert average_attempts > 0
    return min(int(2**256/average_attempts - 1 + 0.5), 2**256-1)

def target_to_difficulty(target):
    assert 0 <= target and isinstance(target, int), target
    if target >= 2**256: warnings.warn('target >= 2**256!')
    return (0xffff0000 * 2**(256-64) + 1)/(target + 1)

def difficulty_to_target(difficulty):
    assert difficulty >= 0
    if difficulty == 0: return 2**256-1
    return min(int((0xffff0000 * 2**(256-64) + 1)/difficulty - 1 + 0.5), 2**256-1)

# human addresses

base58_alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'

def base58_encode(bindata):
    if isinstance(bindata, str):
        bindata = bindata.encode('latin1')
    bindata2 = bindata.lstrip(b'\x00')
    n = int.from_bytes(bindata2, 'big') if bindata2 else 0
    res = []
    while n:
        n, x = divmod(n, 58)
        res.append(base58_alphabet[x])
    res.reverse()
    return base58_alphabet[0]*(len(bindata) - len(bindata2)) + ''.join(res)

def base58_decode(b58data):
    if isinstance(b58data, bytes):
        b58data = b58data.decode('ascii')
    b58data2 = b58data.lstrip(base58_alphabet[0])
    n = 0
    for ch in b58data2:
        n = n*58 + base58_alphabet.index(ch)
    raw = n.to_bytes((n.bit_length()+7)//8, 'big') if n else b''
    return b'\x00'*(len(b58data) - len(b58data2)) + raw

human_address_type = ChecksummedType(pack.ComposedType([
    ('version', pack.IntType(8)),
    ('pubkey_hash', pack.IntType(160)),
]))
human_address_type32 = ChecksummedType(pack.ComposedType([
    ('version', pack.IntType(8)),
    ('pubkey_hash', pack.IntType(256)),
]))

def sats_per_coin(net):
    """Atomic sats per displayed coin unit (XEC=100 since redenomination, BTC/BCH=1e8)."""
    return getattr(getattr(net, 'PARENT', net), 'SATS_PER_COIN', 10**8)

def pubkey_hash_to_address(pubkey_hash, addr_ver, bech32_ver, net):
    if addr_ver == -1:
        kind = bech32_ver & 0xff
        hash32 = bool(bech32_ver & 0x100)
        if getattr(net, 'padding_bugfix', True) or hash32:
            thash = ('{:0%dx}' % (64 if hash32 else 40)).format(pubkey_hash)
        else:
            thash = '{:x}'.format(pubkey_hash)
            if len(thash) % 2 == 1:
                thash = '0%s' % thash
        data = [int(x) for x in bytearray.fromhex(thash)]
        if getattr(net, 'CASHADDR', net.SYMBOL.lower() in ['bch', 'tbch', 'bsv', 'tbsv']):
            if kind in (2, 3) and not getattr(net, 'CASHADDR_TOKEN_AWARE', False):
                return None
            if hash32 and not getattr(net, 'CASHADDR_P2SH32', False):
                return None
            return cash_addr.encode(net.HUMAN_READABLE_PART, kind, data)
        else:
            return segwit_addr.encode(net.HUMAN_READABLE_PART, kind, data)
    wif_flag = 0
    if getattr(net, 'CASHADDR_P2SH32', False) and addr_ver == net.ADDRESS_P2SH_VERSION and bech32_ver is not None and bech32_ver >= 0 and (bech32_ver & 0x100):
        return base58_encode(human_address_type32.pack(dict(version=addr_ver, pubkey_hash=pubkey_hash)))
    return base58_encode(human_address_type.pack(dict(version=addr_ver, pubkey_hash=pubkey_hash)))
def pubkey_to_address(pubkey, net):
    return pubkey_hash_to_address(hash160(pubkey), net.ADDRESS_VERSION, -1, net)

class AddrError(Exception):
    __slots__ = ()

def address_to_script2(address, net):
    res = address_to_pubkey_hash(address, net)
    return pubkey_hash_to_script2(res[0], res[1], res[2], net)

def address_to_pubkey_hash(address, net):
    if isinstance(address, bytes):
        address = address.decode('ascii')
    try:
        return get_legacy_pubkey_hash(address, net)
    except AddrError:
        pass

    if not getattr(net, 'CASHADDR', net.SYMBOL.lower() in ['bch', 'tbch', 'bsv', 'tbsv']):
        try:
            return get_bech32_pubkey_hash(address, net)
        except AddrError:
            pass
    else:
        try:
            return get_cashaddr_pubkey_hash(address, net)
        except AddrError:
            pass
    raise ValueError('invalid addr')

def get_legacy_pubkey_hash(address, net):
    # P2PKH (20B) or P2SH (20B, and BCH P2SH32 32B) base58 address
    try:
        base_decode = base58_decode(address)
    except Exception:
        raise AddrError
    if len(base_decode) == 25:
        try:
            x = human_address_type.unpack(base_decode)
        except Exception:
            raise AddrError
        if x['version'] != net.ADDRESS_VERSION and x['version'] != net.ADDRESS_P2SH_VERSION:
            raise ValueError('address not for this net!')
        return x['pubkey_hash'], x['version'], -1
    if len(base_decode) == 37 and getattr(net, 'CASHADDR_P2SH32', False):
        try:
            x = human_address_type32.unpack(base_decode)
        except Exception:
            raise AddrError
        if x['version'] != net.ADDRESS_P2SH_VERSION:
            raise ValueError('address not for this net!')
        return x['pubkey_hash'], x['version'], 0x100
    raise AddrError

def get_bech32_pubkey_hash(address, net):
    try:
        witver, witprog = segwit_addr.decode(net.HUMAN_READABLE_PART, address)
        if witver is None or witprog is None:
            raise ValueError
        if witver >= 1 and not getattr(net, 'ALLOW_TAPROOT_PAYOUTS', False):
            # BIP350 decoding works, but V35 commits payout address strings:
            # enabling bc1p on a V35 sharechain needs a peer-wide upgrade/V36.
            raise AddrError
    except AddrError:
        raise
    except Exception:
        raise AddrError
    else:
        prog = bytes(witprog)
        return int.from_bytes(prog, 'big'), -1, witver | (0x100 if len(prog) == 32 else 0)

def get_cashaddr_pubkey_hash(address, net):
    try:
        ver, data = cash_addr.decode(net.HUMAN_READABLE_PART, address)
        if ver is None or data is None:
            raise ValueError
    except Exception as e:
        raise AddrError
    else:
        h = bytes(data)
        ca_type = ver & 0x0f
        if len(h) == 32 and ca_type not in (1, 3):
            raise AddrError
        allowed = (0, 1) + ((2, 3) if getattr(net, 'CASHADDR_TOKEN_AWARE', False) else ())
        if ca_type not in allowed:
            raise AddrError
        if len(h) == 32 and not getattr(net, 'CASHADDR_P2SH32', False):
            raise AddrError
        if len(h) not in (20, 32):
            raise AddrError
        flag = 0x100 if len(h) == 32 else 0
        return int.from_bytes(h, 'big'), -1, ca_type | flag
# transactions

def get_witness_commitment_hash(witness_root_hash, witness_reserved_value):
    return hash256(merkle_record_type.pack(dict(left=witness_root_hash, right=witness_reserved_value)))

def get_txid(tx):
    return hash256(tx_id_type.pack(tx))

def pubkey_to_script2(pubkey):
    assert len(pubkey) <= 75
    return (bytes([len(pubkey)]) + pubkey) + b'\xac'

def pubkey_hash_to_script2(pubkey_hash, version, bech32_version, net):
    if version == -1 and bech32_version >= 0:
        kind = bech32_version & 0xff
        hash32 = bool(bech32_version & 0x100)
        if getattr(net, 'padding_bugfix', True) or hash32:
            decoded = ('{:0%dx}' % (64 if hash32 else 40)).format(pubkey_hash)
        else:
            decoded = '{:x}'.format(pubkey_hash)
            if len(decoded) % 2 == 1:
                decoded = '0' + decoded
        ehash = binascii.unhexlify(decoded)
        hsize = bytes([len(ehash)])
        if getattr(net, 'CASHADDR', net.SYMBOL.lower() in ['bch', 'tbch', 'bsv', 'tbsv']):
            if kind in (2, 3) and not getattr(net, 'CASHADDR_TOKEN_AWARE', False):
                raise NotImplementedError("token-aware cashaddr type %d not supported on %s" % (kind, getattr(net, 'NAME', 'this net')))
            if kind in (0, 2) and len(ehash) == 20:
                return b'\x76\xa9' + hsize + ehash + b'\x88\xac'
            elif kind in (1, 3) and len(ehash) == 20:
                return b'\xa9' + hsize + ehash + b'\x87'
            elif kind in (1, 3) and len(ehash) == 32 and getattr(net, 'CASHADDR_P2SH32', False):
                return b'\xaa' + hsize + ehash + b'\x87'
            else:
                raise NotImplementedError("Invalid cashaddr type %d / hash length %d" % (kind, len(ehash)))
        else:
            witver = kind
            if witver >= 1 and not getattr(net, 'ALLOW_TAPROOT_PAYOUTS', False):
                raise NotImplementedError("taproot/bech32m payout requires V36/share activation")
            if witver == 0 and len(ehash) not in (20, 32):
                raise NotImplementedError("Invalid witness v0 program length %d" % (len(ehash),))
            if witver > 0 and len(ehash) != 32:
                raise NotImplementedError("Invalid witness v%d program length %d" % (witver, len(ehash)))
            opcode = b'\x00' if witver == 0 else bytes([0x50 + witver])
            return opcode + hsize + ehash
    if version == net.ADDRESS_P2SH_VERSION:
        if bech32_version is not None and bech32_version >= 0 and (bech32_version & 0x100):
            if not getattr(net, 'CASHADDR_P2SH32', False):
                raise NotImplementedError("P2SH32 address not supported on %s" % (getattr(net, 'NAME', 'this net'),))
            return b'\xaa\x20' + pack.IntType(256).pack(pubkey_hash) + b'\x87'
        return (b'\xa9\x14' + pack.IntType(160).pack(pubkey_hash)) + b'\x87'
    return b'\x76\xa9' + (b'\x14' + pack.IntType(160).pack(pubkey_hash)) + b'\x88\xac'
def script2_to_address(script2, addr_ver, bech32_ver, net):
    try:
        return script2_to_pubkey_address(script2, net)
    except AddrError:
        pass
    for func in [script2_to_pubkey_hash_address, script2_to_bech32_address,
                 script2_to_p2sh_address, script2_to_cashaddress]:
        try:
            res = func(script2, addr_ver, bech32_ver, net)
            if res is not None:
                return res
        except AddrError:
            pass
    raise ValueError("Invalid script2 hash %s" % binascii.hexlify(script2))

def script2_to_pubkey_address(script2, net):
    try:
        pubkey = script2[1:-1]
        res = pubkey_to_script2(pubkey)
        if res != script2:
            raise ValueError
    except:
        raise AddrError
    return pubkey_to_address(pubkey, net)
    
def script2_to_pubkey_hash_address(script2, addr_ver, bech32_ver, net):
    # TODO: Check for BCH and BSV length, could be longer than 20 bytes
    try:
        pubkey_hash = pack.IntType(160).unpack(script2[3:-2])
        res = pubkey_hash_to_script2(pubkey_hash, addr_ver, bech32_ver, net)
        if res != script2:
            raise ValueError
    except Exception as e:
        raise AddrError
    return pubkey_hash_to_address(pubkey_hash, addr_ver, bech32_ver, net)

def script2_to_cashaddress(script2, addr_ver, ca_ver, net):
    try:
        if len(script2) == 25 and script2.startswith(b'\x76\xa9\x14') and script2.endswith(b'\x88\xac'):
            sub_hash = script2[3:-2]
            flag = 0
            ca_type = 0
        elif len(script2) == 23 and script2.startswith(b'\xa9\x14') and script2.endswith(b'\x87'):
            sub_hash = script2[2:-1]
            flag = 0
            ca_type = 1
        elif len(script2) == 35 and script2.startswith(b'\xaa\x20') and script2.endswith(b'\x87'):
            sub_hash = script2[2:-1]
            flag = 0x100
            ca_type = 1
        else:
            raise ValueError
        pubkey_hash = int.from_bytes(sub_hash, 'big')
        enc_ver = ca_type | flag
        res = pubkey_hash_to_script2(pubkey_hash, addr_ver, enc_ver, net)
        if res != script2:
            raise ValueError
    except Exception:
        raise AddrError
    return pubkey_hash_to_address(pubkey_hash, addr_ver, enc_ver, net)
def script2_to_bech32_address(script2, addr_ver, bech32_ver, net):
    try:
        if getattr(net, 'CASHADDR', False) or len(script2) < 4 or len(script2) > 42:
            raise ValueError
        op = script2[0]
        if op == 0:
            witver = 0
        elif 0x51 <= op <= 0x60:
            witver = op - 0x50
        else:
            raise ValueError
        if script2[1] != len(script2) - 2:
            raise ValueError
        prog = script2[2:]
        if witver == 0 and len(prog) not in (20, 32):
            raise ValueError
        if witver > 0 and len(prog) != 32:
            raise ValueError
        enc_ver = witver | (0x100 if len(prog) == 32 else 0)
        pubkey_hash = int.from_bytes(prog, 'big')
        res = pubkey_hash_to_script2(pubkey_hash, -1, enc_ver, net)
        if res != script2:
            raise ValueError
        addr = pubkey_hash_to_address(pubkey_hash, -1, enc_ver, net)
        if addr is None:
            raise ValueError
        return addr
    except Exception:
        raise AddrError

def script2_to_p2sh_address(script2, addr_ver, bech32_ver, net):
    # TODO: Check for BCH and BSV length, could be longer than 20 bytes
    try:
        pubkey_hash = pack.IntType(160).unpack(script2[2:-1])
        res = pubkey_hash_to_script2(pubkey_hash, addr_ver, bech32_ver, net)
        if res != script2:
            raise ValueError
    except Exception as e:
        raise AddrError
    return pubkey_hash_to_address(pubkey_hash, addr_ver, bech32_ver, net)

def script2_to_human(script2, net):
    try:
        pubkey = script2[1:-1]
        script2_test = pubkey_to_script2(pubkey)
    except:
        pass
    else:
        if script2_test == script2:
            return 'Pubkey. Address: %s' % (pubkey_to_address(pubkey, net),)
    
    try:
        pubkey_hash = pack.IntType(160).unpack(script2[3:-2])
        script2_test2 = pubkey_hash_to_script2(pubkey_hash)
    except:
        pass
    else:
        if script2_test2 == script2:
            return 'Address. Address: %s' % (pubkey_hash_to_address(pubkey_hash, net),)
    
    return 'Unknown. Script: %s'  % (binascii.hexlify(script2).decode(),)

def is_segwit_script(script):
    if len(script) < 4 or len(script) > 42:
        return False
    if script[0] == 0 or 0x51 <= script[0] <= 0x60:
        return script[1] == len(script) - 2
    return False
