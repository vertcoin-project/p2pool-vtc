'''
Implementation of Bitcoin's p2p protocol
'''

import io
import random
import sys
import time

from twisted.internet import protocol

import p2pool
from . import data as bitcoin_data
from p2pool.util import deferral, p2protocol, pack, variable


class _FBHeaderType(pack.Type):
    """Pure 80-byte header reader for Fractal Bitcoin.

    FB serialises CBlockHeader as 80-byte CPureBlockHeader followed by proof
    data for AuxPoW (chain id 0x2024) or Indexer (chain id 0x2026) blocks.
    p2pool only needs the pure header for block hashing/height tracking, so
    we consume and discard the proof before returning the 80-byte record.
    """
    def read(self, file):
        header = bitcoin_data.block_header_type.read(file)
        version = header['version']
        if version & 0x100:
            chain_id = version // 65536
            if chain_id == 0x2026:
                # CIndexerProof::SIZE == 32 + 4 + 2 + 2 + 64 + 64
                file.read(168)
            elif chain_id == 0x2024:
                # CAuxPow: coinbase tx (with witness), hashBlock, merkle
                # branches, indexes, then the parent pure header (80 bytes).
                bitcoin_data.tx_type.read(file)
                file.read(32)  # hashBlock
                n = pack.VarIntType().read(file)
                file.read(32 * n)  # vMerkleBranch
                file.read(4)  # nIndex
                n = pack.VarIntType().read(file)
                file.read(32 * n)  # vChainMerkleBranch
                file.read(4)  # nChainIndex
                bitcoin_data.block_header_type.read(file)  # parentBlock
            else:
                raise ValueError('unknown Fractal block chain id %x' % chain_id)
        return header

    def write(self, file, item):
        bitcoin_data.block_header_type.write(file, item)

    def unpack(self, data, ignore_trailing=False):
        if not isinstance(data, io.IOBase):
            data = io.BytesIO(data)
        obj = self.read(data)
        if not ignore_trailing and pack.remaining(data):
            raise pack.LateEnd()
        return obj


class _FBBlockType(pack.Type):
    """Fractal full block: variable-length header + transaction list."""
    def read(self, file):
        header = _FBHeaderType().read(file)
        txs = pack.ListType(bitcoin_data.tx_type).read(file)
        return dict(header=header, txs=txs)

    def write(self, file, item):
        _FBHeaderType().write(file, item['header'])
        pack.ListType(bitcoin_data.tx_type).write(file, item['txs'])

    def unpack(self, data, ignore_trailing=False):
        if not isinstance(data, io.IOBase):
            data = io.BytesIO(data)
        obj = self.read(data)
        if not ignore_trailing and pack.remaining(data):
            raise pack.LateEnd()
        return obj


class Protocol(p2protocol.Protocol):
    def __init__(self, net):
        self.net = net
        p2protocol.Protocol.__init__(self, net.P2P_PREFIX, 32000000, ignore_trailing_payload=True)
        if getattr(net, 'FB_BLOCK_FORMAT', False):
            # Instance attributes shadow the fixed-width class message types
            # in p2protocol.Protocol.dataReceiver().
            self.message_block = pack.ComposedType([
                ('block', _FBBlockType()),
            ])
            self.message_headers = pack.ComposedType([
                ('headers', pack.ListType(pack.ComposedType([
                    ('header', _FBHeaderType()),
                    ('txn_count', pack.VarIntType()),
                ]))),
            ])
    
    def connectionMade(self):
        try:
            self.transport.setTcpNoDelay(True)
        except Exception:
            pass
        self.send_version(
            version=getattr(self.net, 'P2P_VERSION', 70016),
            services=1,
            time=int(time.time()),
            addr_to=dict(
                services=1,
                address=self.transport.getPeer().host,
                port=self.transport.getPeer().port,
            ),
            addr_from=dict(
                services=1,
                address=self.transport.getHost().host,
                port=self.transport.getHost().port,
            ),
            nonce=random.randrange(2**64),
            sub_version_num=('/P2Pool:%s/' % (p2pool.__version__,)).encode(),
            start_height=0,
        )
    
    message_version = pack.ComposedType([
        ('version', pack.IntType(32)),
        ('services', pack.IntType(64)),
        ('time', pack.IntType(64)),
        ('addr_to', bitcoin_data.address_type),
        ('addr_from', bitcoin_data.address_type),
        ('nonce', pack.IntType(64)),
        ('sub_version_num', pack.VarStrType()),
        ('start_height', pack.IntType(32)),
    ])
    def handle_version(self, version, services, time, addr_to, addr_from, nonce, sub_version_num, start_height):
        self.send_verack()
    
    message_verack = pack.ComposedType([])
    def handle_verack(self):
        self.get_block = deferral.ReplyMatcher(lambda hash: self.send_getdata(requests=[dict(type='block', hash=hash)]))
        self.get_block_header = deferral.ReplyMatcher(lambda hash: self.send_getheaders(version=1, have=[], last=hash))
        
        if hasattr(self.factory, 'resetDelay'):
            self.factory.resetDelay()
        if hasattr(self.factory, 'gotConnection'):
            self.factory.gotConnection(self)
        
        self.pinger = deferral.RobustLoopingCall(self.send_ping, nonce=1234)
        self.pinger.start(30)
    
    message_inv = pack.ComposedType([
        ('invs', pack.ListType(pack.ComposedType([
            ('type', pack.EnumType(pack.IntType(32), {1: 'tx', 2: 'block'}, tolerant=True)),
            ('hash', pack.IntType(256)),
        ]))),
    ])
    _logged_unknown_inv_types = set()
    def handle_inv(self, invs):
        for inv in invs:
            if inv['type'] == 'tx':
                self.send_getdata(requests=[inv])
            elif inv['type'] == 'block':
                self.factory.new_block.happened(inv['hash'])
            else:
                if inv['type'] not in self._logged_unknown_inv_types:
                    self._logged_unknown_inv_types.add(inv['type'])
                    print('Unknown inv type %r - ignoring (will not log again for this code)' % (inv['type'],))
    
    message_getdata = pack.ComposedType([
        ('requests', pack.ListType(pack.ComposedType([
            ('type', pack.EnumType(pack.IntType(32), {1: 'tx', 2: 'block'}, tolerant=True)),
            ('hash', pack.IntType(256)),
        ]))),
    ])
    message_getblocks = pack.ComposedType([
        ('version', pack.IntType(32)),
        ('have', pack.ListType(pack.IntType(256))),
        ('last', pack.PossiblyNoneType(0, pack.IntType(256))),
    ])
    message_getheaders = pack.ComposedType([
        ('version', pack.IntType(32)),
        ('have', pack.ListType(pack.IntType(256))),
        ('last', pack.PossiblyNoneType(0, pack.IntType(256))),
    ])
    message_getaddr = pack.ComposedType([])
    
    message_addr = pack.ComposedType([
        ('addrs', pack.ListType(pack.ComposedType([
            ('timestamp', pack.IntType(32)),
            ('address', bitcoin_data.address_type),
        ]))),
    ])
    def handle_addr(self, addrs):
        for addr in addrs:
            pass
    
    message_tx = pack.ComposedType([
        ('tx', bitcoin_data.tx_type),
    ])
    def handle_tx(self, tx):
        self.factory.new_tx.happened(tx)
    
    message_block = pack.ComposedType([
        ('block', bitcoin_data.block_type),
    ])
    def _block_hash(self, header):
        fn = getattr(self.net, 'BLOCKHASH_FUNC', None) or getattr(getattr(self.net, 'PARENT', None), 'BLOCKHASH_FUNC', None) or bitcoin_data.hash256
        return fn(bitcoin_data.block_header_type.pack(header))

    def handle_block(self, block):
        block_hash = self._block_hash(block['header'])
        self.get_block.got_response(block_hash, block)
        self.get_block_header.got_response(block_hash, block['header'])
    
    message_headers = pack.ComposedType([
        ('headers', pack.ListType(pack.ComposedType([
            ('header', bitcoin_data.block_header_type),
            ('txn_count', pack.VarIntType()),
        ]))),
    ])
    def handle_headers(self, headers):
        hs = []
        for item in headers:
            header = item['header']
            hs.append(header)
            self.get_block_header.got_response(self._block_hash(header), header)
        self.factory.new_headers.happened(hs)
    
    message_ping = pack.ComposedType([
        ('nonce', pack.IntType(64)),
    ])
    def handle_ping(self, nonce):
        self.send_pong(nonce=nonce)
    
    message_pong = pack.ComposedType([
        ('nonce', pack.IntType(64)),
    ])
    def handle_pong(self, nonce):
        pass
    
    message_alert = pack.ComposedType([
        ('message', pack.VarStrType()),
        ('signature', pack.VarStrType()),
    ])
    def handle_alert(self, message, signature):
        pass # print 'ALERT:', (message, signature)

    message_reject = pack.ComposedType([
        ('message', pack.VarStrType()),
        ('ccode', pack.IntType(8)),
        ('reason', pack.VarStrType()),
        ('data', pack.IntType(256)),
    ])
    def handle_reject(self, message, ccode, reason, data):
        if p2pool.DEBUG:
            print('Received reject message (%s): %s' % (message, reason), file=sys.stderr)
    
    def connectionLost(self, reason):
        if hasattr(self.factory, 'gotConnection'):
            self.factory.gotConnection(None)
        if hasattr(self, 'pinger'):
            self.pinger.stop()
        if p2pool.DEBUG:
            print('Bitcoin connection lost. Reason:', reason.getErrorMessage(), file=sys.stderr)

class ClientFactory(protocol.ReconnectingClientFactory):
    protocol = Protocol
    
    maxDelay = 1
    
    def __init__(self, net):
        self.net = net
        self.conn = variable.Variable(None)
        
        self.new_block = variable.Event()
        self.new_headers = variable.Event()
        self.new_tx = variable.Event()
    
    def buildProtocol(self, addr):
        p = self.protocol(self.net)
        p.factory = self
        return p
    
    def gotConnection(self, conn):
        self.conn.set(conn)
    
    def getProtocol(self):
        return self.conn.get_not_none()
