

import hashlib
import os
import random
import sys
import time
import array
import traceback

from twisted.python import log

import p2pool
from p2pool.bitcoin import data as bitcoin_data, script, sha256
import binascii
from p2pool.util import math, forest, pack

def parse_bip0034(coinbase):
    _, opdata = next(script.parse(coinbase))
    bignum = pack.IntType(len(opdata)*8).unpack(opdata)
    if opdata[-1] & 0x80:
        bignum = -bignum
    return (bignum,)

# hashlink

hash_link_type = pack.ComposedType([
    ('state', pack.FixedStrType(32)),
    ('extra_data', pack.FixedStrType(0)), # bit of a hack, but since the donation script is at the end, const_ending is long enough to always make this empty
    ('length', pack.VarIntType()),
])

def prefix_to_hash_link(prefix, const_ending=''):
    assert prefix.endswith(const_ending), (prefix, const_ending)
    x = sha256.sha256(prefix)
    return dict(state=x.state, extra_data=x.buf[:max(0, len(x.buf)-len(const_ending))], length=x.length//8)

def check_hash_link(hash_link, data, const_ending=''):
    extra_length = hash_link['length'] % (512//8)
    assert len(hash_link['extra_data']) == max(0, extra_length - len(const_ending))
    extra = (hash_link['extra_data'] + const_ending)[len(hash_link['extra_data']) + len(const_ending) - extra_length:]
    assert len(extra) == extra_length
    return pack.IntType(256).unpack(hashlib.sha256(sha256.sha256(data, (hash_link['state'], extra, 8*hash_link['length'])).digest()).digest())

# shares

share_type = pack.ComposedType([
    ('type', pack.VarIntType()),
    ('contents', pack.VarStrType()),
])

def get_share_class(net, version):
    """Resolve share class by network. Version 36 is ECashShare on eCash and
    V36Share (BTC/BCH successor) elsewhere; the sharechains never interconnect."""
    if getattr(net, 'LTC_V36_MERGED', False):
        from p2pool import ltc_merged
        cls = ltc_merged.get_share_class(version)
        if cls is not None:
            return cls
        if version == 35:
            return globals().get('Share')
        if version == 34:
            return globals().get('Share34')
        return None
    ecash = getattr(getattr(net, 'PARENT', None), 'ECASH_RULES', False)
    if ecash:
        return ECashShare if version == ECashShare.VERSION else None
    if not getattr(net, 'V36_ENABLED', True):
        if getattr(net, 'LEGACY_SHARE_V34', False):
            return {Share34.VERSION: Share34, Share.VERSION: Share}.get(version)
        return Share if version == Share.VERSION else None
    return {Share.VERSION: Share, V36Share.VERSION: V36Share}.get(version)

def load_share(share, net, peer_addr):
    assert peer_addr is None or isinstance(peer_addr, tuple)
    cls = get_share_class(net, share['type'])
    ecash = getattr(getattr(net, 'PARENT', None), 'ECASH_RULES', False)
    if ecash and share['type'] != ECashShare.VERSION:
        from p2pool import p2p
        raise p2p.PeerMisbehavingError('share type %i not allowed on this network' % (share['type'],))
    if not getattr(net, 'V36_ENABLED', True) and cls is None:
        from p2pool import p2p
        raise p2p.PeerMisbehavingError('share type %i not allowed on this network' % (share['type'],))
    if cls is not None:
        net.PARENT.padding_bugfix = (share['type'] >= 35)
        sd = cls.get_dynamic_types(net)['share_type'].unpack(share['contents'])
        if isinstance(sd.get('share_data', {}).get('address'), bytes):
            sd['share_data']['address'] = sd['share_data']['address'].decode('ascii')
        return cls(net, peer_addr, sd)

    elif share['type'] < Share.VERSION:
        from p2pool import p2p
        raise p2p.PeerMisbehavingError('sent an obsolete share')
    else:
        raise ValueError('unknown share type: %r' % (share['type'],))

def get_next_share_type(tracker, best_share_hash, net):
    if best_share_hash is None:
        return get_genesis_share_type(net)
    previous_share = tracker.items[best_share_hash]
    previous_share_type = type(previous_share)
    if (not getattr(net, 'V36_ENABLED', True) or previous_share_type.SUCCESSOR is None
            or tracker.get_height(best_share_hash) < net.CHAIN_LENGTH):
        return previous_share_type
    successor_type = previous_share_type.SUCCESSOR
    counts = get_desired_version_counts(tracker,
        tracker.get_nth_parent_hash(best_share_hash, net.CHAIN_LENGTH*9//10),
        net.CHAIN_LENGTH//10)
    total = sum(counts.values())
    if total and counts.get(successor_type.VERSION, 0) > total*95//100:
        return successor_type
    return previous_share_type

def get_genesis_share_type(net):
    return get_share_class(net, getattr(net, 'GENESIS_SHARE_VERSION', Share.VERSION)) or Share

def is_segwit_activated(version, net):
    assert not(version is None or net is None)
    segwit_activation_version = getattr(net, 'SEGWIT_ACTIVATION_VERSION', 0)
    return version >= segwit_activation_version and segwit_activation_version > 0

DONATION_SCRIPT = bytes.fromhex('4104ffd03de44a6e11b9917f3a29f9443283d9871c9d743ef30d5eddcd37094b64d1b3d8090496b53256786bf5c82932ec23c3b74d9f05a6f95a8b5529352656664bac')

def get_donation_script(net):
    """Per-network donation script override (old sharechains may use the
    legacy p2pool payout script; keep it stable for compat)."""
    return getattr(net, 'DONATION_SCRIPT', DONATION_SCRIPT)

def donation_script_to_address(net):
    _script = get_donation_script(net)
    try:
        return bitcoin_data.script2_to_address(
                _script, net.PARENT.ADDRESS_VERSION, -1, net.PARENT)
    except ValueError:
        return bitcoin_data.script2_to_address(
                _script, net.PARENT.ADDRESS_P2SH_VERSION, -1, net.PARENT)

_ADDR2SCRIPT_CACHE = {}
_DONATION_ADDR_CACHE = {}
_TARGET_CACHE = {}
_CUMWEIGHTS_CACHE = {}

class BaseShare(object):
    VERSION = 0
    VOTING_VERSION = 0
    SUCCESSOR = None
    MINIMUM_PROTOCOL_VERSION = 1400
    
    small_block_header_type = pack.ComposedType([
        ('version', pack.VarIntType()),
        ('previous_block', pack.PossiblyNoneType(0, pack.IntType(256))),
        ('timestamp', pack.IntType(32)),
        ('bits', bitcoin_data.FloatingIntegerType()),
        ('nonce', pack.IntType(32)),
    ])
    share_info_type = None
    share_type = None
    ref_type = None

    @classmethod
    def get_gentx_before_refhash(cls, net):
        return pack.VarStrType().pack(get_donation_script(net)) + pack.IntType(64).pack(0) + pack.VarStrType().pack(b'\x6a\x28' + pack.IntType(256).pack(0) + pack.IntType(64).pack(0))[:3]

    gentx_size = 50000 # conservative estimate, will be overwritten during execution
    gentx_weight = 200000
    cached_types = {}
    @classmethod
    def get_dynamic_types(cls, net):
        cache_key = (getattr(net, 'NAME', None), getattr(net, 'IDENTIFIER', None), is_segwit_activated(cls.VERSION, net), getattr(getattr(net, 'PARENT', None), 'NAME', None), getattr(net, 'DONATION_SCRIPT', None))
        if cache_key in cls.cached_types:
            return cls.cached_types[cache_key]
        t = dict(share_info_type=None, share_type=None, ref_type=None)
        segwit_data = ('segwit_data', pack.PossiblyNoneType(dict(txid_merkle_link=dict(branch=[], index=0), wtxid_merkle_root=2**256-1), pack.ComposedType([
            ('txid_merkle_link', pack.ComposedType([
                ('branch', pack.ListType(pack.IntType(256))),
                ('index', pack.IntType(0)), # it will always be 0
            ])),
            ('wtxid_merkle_root', pack.IntType(256))
        ])))
        t['share_info_type'] = pack.ComposedType([
            ('share_data', pack.ComposedType([
                ('previous_share_hash', pack.PossiblyNoneType(0, pack.IntType(256))),
                ('coinbase', pack.VarStrType()),
                ('nonce', pack.IntType(32)),
                ] + ([('address', pack.VarStrType())]
                        if cls.VERSION >= 34
                            else [('pubkey_hash', pack.IntType(160))]) + [
                ('subsidy', pack.IntType(64)),
                ('donation', pack.IntType(16)),
                ('stale_info', pack.EnumType(pack.IntType(8), dict((k, {0: None, 253: 'orphan', 254: 'doa'}.get(k, 'unk%i' % (k,))) for k in range(256)))),
                ('desired_version', pack.VarIntType()),
                ] + ([
                    ('payment_amount', pack.IntType(64)),
                    ('packed_payments', pack.ListType(pack.ComposedType([
                        ('payee', pack.PossiblyNoneType('', pack.VarStrType())),
                        ('amount', pack.PossiblyNoneType(0, pack.IntType(64))),
                    ]))),
                ] if getattr(getattr(net, 'PARENT', None), 'PAYMENTS_IN_SHARE_DATA', False) else []) + ([
                    ('reserved_outputs', pack.ListType(pack.ComposedType([ # paid before the PPLNS split, e.g. eCash miner fund and staking reward
                        ('value', pack.IntType(64)),
                        ('script', pack.VarStrType()),
                    ])))
                ] if (cls.VERSION >= 36 and getattr(net.PARENT, 'ECASH_RULES', False)) else [])))] + ([segwit_data] if is_segwit_activated(cls.VERSION, net) else []) + ([
            ('new_transaction_hashes', pack.ListType(pack.IntType(256))),
            ('transaction_hash_refs', pack.ListType(pack.VarIntType(), 2)), # pairs of share_count, tx_count
            ] if cls.VERSION < 34 else []) + [
            ('far_share_hash', pack.PossiblyNoneType(0, pack.IntType(256))),
            ('max_bits', bitcoin_data.FloatingIntegerType()),
            ('bits', bitcoin_data.FloatingIntegerType()),
            ('timestamp', pack.IntType(32)),
            ('absheight', pack.IntType(32)),
            ('abswork', pack.IntType(128)),
        ])
        t['share_type'] = pack.ComposedType([
            ('min_header', cls.small_block_header_type),
            ('share_info', t['share_info_type']),
            ('ref_merkle_link', pack.ComposedType([
                ('branch', pack.ListType(pack.IntType(256))),
                ('index', pack.IntType(0)),
            ])),
            ('last_txout_nonce', pack.IntType(64)),
            ('hash_link', hash_link_type),
            ('merkle_link', pack.ComposedType([
                ('branch', pack.ListType(pack.IntType(256))),
                ('index', pack.IntType(0)), # it will always be 0
            ])),
        ])
        t['ref_type'] = pack.ComposedType([
            ('identifier', pack.FixedStrType(64//8)),
            ('share_info', t['share_info_type']),
        ])
        cls.cached_types[cache_key] = t
        return t

    @staticmethod
    def _get_txid_pair(tx):
        if isinstance(tx, dict) and 'data' in tx:
            return bitcoin_data.hex_to_hash(tx['txid']), bitcoin_data.hex_to_hash(tx['hash'])
        return bitcoin_data.get_txid(tx), bitcoin_data.hash256(bitcoin_data.tx_type.pack(tx))

    @classmethod
    def build_tx_plan(cls, desired_other_transaction_hashes_and_fees, known_txs, net):
        """Template-level selection plan for VERSION>=34 shares (address-independent).
        Cached by the work layer per bitcoind template so that many miner addresses
        don't repeat O(tx_count) work on every get_work()."""
        new_transaction_hashes = []
        new_transaction_size = 0
        all_transaction_real_size = 0
        new_transaction_weight = 0
        all_transaction_weight = 0
        all_transaction_stripped_size = 0
        other_transaction_hashes = []
        for tx_hash, fee in desired_other_transaction_hashes_and_fees:
            kt = known_txs[tx_hash]
            if isinstance(kt, dict) and 'data' in kt:
                this_real_size = len(kt['data'])//2
                w = kt.get('weight')
                if isinstance(w, int):
                    this_weight = w
                    this_stripped_size = max(0, (w - this_real_size)//3)
                    if this_stripped_size == 0 and this_real_size:
                        this_stripped_size = this_real_size
                else:
                    this_weight = this_real_size*4
                    this_stripped_size = this_real_size
            else:
                this_stripped_size = bitcoin_data.get_stripped_size(kt)
                this_real_size     = bitcoin_data.get_size(kt)
                this_weight        = this_real_size + 3*this_stripped_size
            if hasattr(net, 'BLOCK_MAX_SIZE') and all_transaction_stripped_size + this_stripped_size + 80 + cls.gentx_size + 500 > net.BLOCK_MAX_SIZE:
                break
            if all_transaction_weight + this_weight + 4*80 + cls.gentx_weight + 2000 > net.BLOCK_MAX_WEIGHT and not net.IMMUTABLE_BLOCKS:
                break
            new_transaction_size += this_real_size
            all_transaction_real_size += this_real_size
            new_transaction_weight += this_weight
            all_transaction_weight += this_weight
            all_transaction_stripped_size += this_stripped_size
            new_transaction_hashes.append(tx_hash)
            other_transaction_hashes.append(tx_hash)
        included = set(other_transaction_hashes)
        removed_has_none = False
        removed_fees_sum = 0
        definite_fees = 0
        for tx_hash, fee in desired_other_transaction_hashes_and_fees:
            if tx_hash in included:
                if fee is not None:
                    definite_fees += fee
            else:
                if fee is None:
                    removed_has_none = True
                else:
                    removed_fees_sum += fee
        segwit_data = None
        if is_segwit_activated(cls.VERSION, net):
            share_txs = [(known_txs[h],) + cls._get_txid_pair(known_txs[h]) + (h,) for h in other_transaction_hashes]
            segwit_data = dict(txid_merkle_link=bitcoin_data.calculate_merkle_link([None] + [tx[1] for tx in share_txs], 0), wtxid_merkle_root=bitcoin_data.merkle_hash([0] + [tx[2] for tx in share_txs]))
        return dict(other_transaction_hashes=other_transaction_hashes,
                    new_transaction_hashes=new_transaction_hashes,
                    transaction_hash_refs=[],
                    new_transaction_size=new_transaction_size,
                    new_transaction_weight=new_transaction_weight,
                    all_transaction_real_size=all_transaction_real_size,
                    all_transaction_weight=all_transaction_weight,
                    all_transaction_stripped_size=all_transaction_stripped_size,
                    removed_has_none=removed_has_none,
                    removed_fees_sum=removed_fees_sum,
                    definite_fees=definite_fees,
                    segwit_data=segwit_data)

    @classmethod
    def generate_transaction(cls, tracker, share_data, block_target, desired_timestamp, desired_target, ref_merkle_link, desired_other_transaction_hashes_and_fees, net, known_txs=None, last_txout_nonce=0, base_subsidy=None, segwit_data=None, tx_plan=None):
        t0 = time.time()
        share_data = dict(share_data)
        if not getattr(net.PARENT, 'ECASH_RULES', False):
            # V36 share version enables BIP350/P2TR payout addresses for BTC;
            # V35 nodes keep rejecting them until the voting switch completes.
            net.PARENT.ALLOW_TAPROOT_PAYOUTS = (cls.VERSION >= 36)
        previous_share = tracker.items[share_data['previous_share_hash']] if share_data['previous_share_hash'] is not None else None
        
        _tk = (id(tracker), share_data['previous_share_hash'], net.TARGET_LOOKBEHIND)
        _tv = _TARGET_CACHE.get(_tk)
        if _tv is None:
            height, last = tracker.get_height_and_last(share_data['previous_share_hash'])
            assert height >= net.REAL_CHAIN_LENGTH or last is None
            if height < net.TARGET_LOOKBEHIND:
                # Bootstrap hardening: on a young chain, follow the hardest
                # (lowest) target already present instead of MAX_TARGET.  A
                # joining node must not be able to mint shares far easier than
                # the established chain.  Genesis (no previous share) still
                # ramps up from MAX_TARGET as before.
                if previous_share is None:
                    pre_target3 = net.MAX_TARGET
                else:
                    hardest = previous_share.target
                    cur = previous_share
                    steps = 0
                    while cur.previous_hash is not None and steps < net.TARGET_LOOKBEHIND:
                        parent = tracker.items.get(cur.previous_hash)
                        if parent is None:
                            break
                        if parent.target < hardest:
                            hardest = parent.target
                        cur = parent
                        steps += 1
                    pre_target3 = math.clip(hardest, (net.MIN_TARGET, net.MAX_TARGET))
            else:
                attempts_per_second = get_pool_attempts_per_second(tracker, share_data['previous_share_hash'], net.TARGET_LOOKBEHIND, min_work=True, integer=True)
                pre_target = 2**256//(net.SHARE_PERIOD*attempts_per_second) - 1 if attempts_per_second else 2**256-1
                pre_target2 = math.clip(pre_target, (previous_share.max_target*9//10, previous_share.max_target*11//10))
                pre_target3 = math.clip(pre_target2, (net.MIN_TARGET, net.MAX_TARGET))
            max_bits = bitcoin_data.FloatingInteger.from_target_upper_bound(pre_target3)
            far_share_hash = None if last is None and height < 99 else tracker.get_nth_parent_hash(share_data['previous_share_hash'], 99)
            _tv = (height, last, pre_target3, max_bits, far_share_hash)
            if len(_TARGET_CACHE) > 16:
                _TARGET_CACHE.clear()
            _TARGET_CACHE[_tk] = _tv
        height, last, pre_target3, max_bits, far_share_hash = _tv
        _bits_target = math.clip(desired_target, (pre_target3//30, pre_target3))
        bits = max_bits if _bits_target == pre_target3 else bitcoin_data.FloatingInteger.from_target_upper_bound(_bits_target)
        
        new_transaction_hashes = []
        new_transaction_size = 0 # including witnesses
        all_transaction_real_size = 0 # including witnesses, for statistics
        new_transaction_weight = 0
        all_transaction_weight = 0
        all_transaction_stripped_size = 0
        transaction_hash_refs = []
        other_transaction_hashes = []
        t1 = time.time()
        tx_hash_to_this = {}
        if cls.VERSION < 34:
            past_shares = list(tracker.get_chain(share_data['previous_share_hash'], min(height, 100)))
            for i, share in enumerate(past_shares):
                for j, tx_hash in enumerate(share.new_transaction_hashes):
                    if tx_hash not in tx_hash_to_this:
                        tx_hash_to_this[tx_hash] = [1+i, j] # share_count, tx_count

        t2 = time.time()
        if tx_plan is not None:
            other_transaction_hashes = tx_plan['other_transaction_hashes']
            new_transaction_hashes = []
            transaction_hash_refs = []
            new_transaction_size = tx_plan['new_transaction_size']
            new_transaction_weight = tx_plan['new_transaction_weight']
            all_transaction_real_size = tx_plan['all_transaction_real_size']
            all_transaction_weight = tx_plan['all_transaction_weight']
            all_transaction_stripped_size = tx_plan['all_transaction_stripped_size']
            t3 = time.time()
        else:
            for tx_hash, fee in desired_other_transaction_hashes_and_fees:
                if known_txs is not None:
                    kt = known_txs[tx_hash]
                    if isinstance(kt, dict) and 'data' in kt:
                        this_real_size = len(kt['data'])//2
                        w = kt.get('weight')
                        if isinstance(w, int):
                            this_weight = w
                            this_stripped_size = max(0, (w - this_real_size)//3)
                            if this_stripped_size == 0 and this_real_size:
                                this_stripped_size = this_real_size
                        else:
                            this_weight = this_real_size*4
                            this_stripped_size = this_real_size
                    else:
                        this_stripped_size = bitcoin_data.get_stripped_size(kt)
                        this_real_size     = bitcoin_data.get_size(kt)
                        this_weight        = this_real_size + 3*this_stripped_size
                else: # we're just verifying someone else's share. We'll calculate sizes in should_punish_reason()
                    this_stripped_size = 0
                    this_real_size = 0
                    this_weight = 0

                if hasattr(net, 'BLOCK_MAX_SIZE') and all_transaction_stripped_size + this_stripped_size + 80 + cls.gentx_size + 500 > net.BLOCK_MAX_SIZE:
                    break
                if all_transaction_weight + this_weight + 4*80 + cls.gentx_weight + 2000 > net.BLOCK_MAX_WEIGHT and not net.IMMUTABLE_BLOCKS:
                    break

                if tx_hash in tx_hash_to_this:
                    this = tx_hash_to_this[tx_hash]
                    if known_txs is not None:
                        all_transaction_real_size += this_real_size
                        all_transaction_weight += this_weight
                        all_transaction_stripped_size += this_stripped_size
                else:
                    if known_txs is not None:
                        new_transaction_size += this_real_size
                        all_transaction_real_size += this_real_size
                        new_transaction_weight += this_weight
                        all_transaction_weight += this_weight
                        all_transaction_stripped_size += this_stripped_size
                    new_transaction_hashes.append(tx_hash)
                    this = [0, len(new_transaction_hashes)-1]
                transaction_hash_refs.extend(this)
                other_transaction_hashes.append(tx_hash)

            t3 = time.time()
            if transaction_hash_refs and max(transaction_hash_refs) < 2**16:
                transaction_hash_refs = array.array('H', transaction_hash_refs)
            elif transaction_hash_refs and max(transaction_hash_refs) < 2**32: # in case we see blocks with more than 65536 tx
                transaction_hash_refs = array.array('L', transaction_hash_refs)
        t4 = time.time()

        if all_transaction_real_size and p2pool.DEBUG:
            print("Generating a share with %i bytes, %i WU (new: %i B, %i WU) in %i tx (%i new), plus est gentx of %i bytes/%i WU" % (
                all_transaction_real_size,
                all_transaction_weight,
                new_transaction_size,
                new_transaction_weight,
                len(other_transaction_hashes),
                len(new_transaction_hashes),
                cls.gentx_size,
                cls.gentx_weight))
            print("Total block full size=%i B,  weight: %i WU" % (
                80+all_transaction_real_size+cls.gentx_size,
                3*80+all_transaction_weight+cls.gentx_weight))

        if tx_plan is not None:
            _removed_has_none = tx_plan['removed_has_none']
            _removed_fees_sum = tx_plan['removed_fees_sum']
            _definite_fees = tx_plan['definite_fees']
        else:
            included_transactions = set(other_transaction_hashes)
            removed_fees = [fee for tx_hash, fee in desired_other_transaction_hashes_and_fees if tx_hash not in included_transactions]
            _removed_has_none = None in removed_fees
            _removed_fees_sum = sum(fee for fee in removed_fees if fee is not None)
            _definite_fees = sum(0 if fee is None else fee for tx_hash, fee in desired_other_transaction_hashes_and_fees if tx_hash in included_transactions)
        if not _removed_has_none:
            share_data = dict(share_data, subsidy=share_data['subsidy'] - _removed_fees_sum)
        else:
            assert base_subsidy is not None
            share_data = dict(share_data, subsidy=base_subsidy + _definite_fees)
        
        reserved_outputs = share_data.get('reserved_outputs', [])
        if cls.VERSION >= 36 and getattr(net.PARENT, 'ECASH_RULES', False):
            # eCash v36: exactly miner fund + staking reward, values derived from
            # the final share subsidy (after any tx-plan fee adjustment).
            parent = net.PARENT
            mf = [o for o in reserved_outputs if o['script'] in parent.MINER_FUND_SCRIPTS]
            stk = [o for o in reserved_outputs if o['script'] not in parent.MINER_FUND_SCRIPTS]
            if len(reserved_outputs) != 2 or len(mf) != 1 or len(stk) != 1:
                raise ValueError('invalid reserved outputs for eCash')
            subsidy_now = share_data['subsidy']
            reserved_outputs = [
                dict(value=parent.MINER_FUND_RATIO * subsidy_now // 100, script=mf[0]['script']),
                dict(value=parent.STAKING_REWARD_RATIO * subsidy_now // 100, script=stk[0]['script']),
            ]
            share_data['reserved_outputs'] = reserved_outputs
        if len(reserved_outputs) > 4 or sum(o['value'] for o in reserved_outputs) > share_data['subsidy']:
            raise ValueError('invalid reserved outputs')
        # Legacy network-specific mandatory outputs (not part of the share wire
        # format): BTX masternode/superblock payments from share_data (already
        # part of the v35 schema) and AVN's 5% founder fee reconstructed from
        # the total share subsidy.
        extra_outputs = []
        parent = net.PARENT
        if getattr(parent, 'PAYMENTS_IN_SHARE_DATA', False):
            payments = share_data.get('packed_payments') or []
            for obj in payments:
                if not obj:
                    continue
                payee = obj.get('payee')
                if isinstance(payee, bytes):
                    payee = payee.decode('ascii')
                amount = int(obj.get('amount') or 0)
                if payee and amount > 0:
                    extra_outputs.append(dict(value=amount,
                        script=bitcoin_data.address_to_script2(payee, parent)))
        founder_pct = getattr(parent, 'FOUNDER_PERCENT', 0)
        if founder_pct:
            founder_amount = share_data['subsidy'] * founder_pct // 100
            extra_outputs.append(dict(value=founder_amount,
                script=bitcoin_data.address_to_script2(parent.FOUNDER_ADDRESS, parent)))
        if len(reserved_outputs) + len(extra_outputs) > 8 or sum(o['value'] for o in reserved_outputs) + sum(o['value'] for o in extra_outputs) > share_data['subsidy']:
            raise ValueError('invalid network outputs')
        payout_subsidy = share_data['subsidy'] - sum(o['value'] for o in reserved_outputs) - sum(o['value'] for o in extra_outputs)

        _cwkey = (id(tracker), share_data['previous_share_hash'], block_target, min(height, net.REAL_CHAIN_LENGTH))
        _cwv = _CUMWEIGHTS_CACHE.get(_cwkey)
        if _cwv is None:
            weights, total_weight, donation_weight = tracker.get_cumulative_weights(previous_share.share_data['previous_share_hash'] if previous_share is not None else None,
                max(0, min(height, net.REAL_CHAIN_LENGTH) - 1),
                65535*net.SPREAD*bitcoin_data.target_to_average_attempts(block_target),
            )
            assert total_weight == sum(weights.values()) + donation_weight, (total_weight, sum(weights.values()) + donation_weight)
            _cwv = (weights, total_weight, donation_weight)
            if len(_CUMWEIGHTS_CACHE) > 8:
                _CUMWEIGHTS_CACHE.clear()
            _CUMWEIGHTS_CACHE[_cwkey] = _cwv
        weights, total_weight, donation_weight = _cwv
        
        amounts = dict((script, payout_subsidy*(199*weight)//(200*total_weight)) for script, weight in weights.items()) # 99.5% goes according to weights prior to this share
        if 'address' not in share_data:
            this_address = bitcoin_data.pubkey_hash_to_address(
                    share_data['pubkey_hash'], net.PARENT.ADDRESS_VERSION,
                    -1, net.PARENT)
        else:
            this_address = share_data['address']
        _dk = id(net)
        donation_address = _DONATION_ADDR_CACHE.get(_dk)
        if donation_address is None:
            donation_address = donation_script_to_address(net)
            _DONATION_ADDR_CACHE[_dk] = donation_address
        # 0.5% goes to block finder
        amounts[this_address] = amounts.get(this_address, 0) \
                                + payout_subsidy//200
        # all that's left over is the donation weight and some extra
        # satoshis due to rounding
        amounts[donation_address] = amounts.get(donation_address, 0) \
                                    + payout_subsidy \
                                    - sum(amounts.values())
        if cls.VERSION < 34 and 'pubkey_hash' not in share_data:
            share_data['pubkey_hash'], _, _ = bitcoin_data.address_to_pubkey_hash(
                    this_address, net.PARENT)
            del(share_data['address'])
        
        if sum(amounts.values()) != payout_subsidy or any(x < 0 for x in amounts.values()):
            raise ValueError()

        # block length limit, unlikely to ever be hit
        dests = sorted(iter(amounts.keys()), key=lambda address: (
            address == donation_address, amounts[address], address))[-4000:]
        if len(dests) >= 200:
            print("found %i payment dests. Antminer S9s may crash when this is close to 226." % len(dests))

        segwit_activated = is_segwit_activated(cls.VERSION, net)
        if segwit_data is None and known_txs is None:
            segwit_activated = False
        if not(segwit_activated or known_txs is None) and any(bitcoin_data.is_segwit_tx(known_txs[h]) for h in other_transaction_hashes):
            raise ValueError('segwit transaction included before activation')
        if segwit_activated and known_txs is not None:
            if tx_plan is not None and tx_plan.get('segwit_data') is not None:
                segwit_data = tx_plan['segwit_data']
            else:
                _ck = tuple(other_transaction_hashes)
                _scache = getattr(cls, '_segwit_cache', None)
                if _scache is None:
                    _scache = {}
                    cls._segwit_cache = _scache
                segwit_data = _scache.get(_ck)
                if segwit_data is None:
                    share_txs = [(known_txs[h],) + cls._get_txid_pair(known_txs[h]) + (h,) for h in other_transaction_hashes]
                    segwit_data = dict(txid_merkle_link=bitcoin_data.calculate_merkle_link([None] + [tx[1] for tx in share_txs], 0), wtxid_merkle_root=bitcoin_data.merkle_hash([0] + [tx[2] for tx in share_txs]))
                    if len(_scache) > 4:
                        _scache.clear()
                    _scache[_ck] = segwit_data
        if segwit_activated and segwit_data is not None:
            witness_reserved_value_str = b'[P2Pool]'*4
            witness_reserved_value = pack.IntType(256).unpack(witness_reserved_value_str)
            witness_commitment_hash = bitcoin_data.get_witness_commitment_hash(segwit_data['wtxid_merkle_root'], witness_reserved_value)

        share_info = dict(
            share_data=share_data,
            far_share_hash=far_share_hash,
            max_bits=max_bits,
            bits=bits,

            timestamp=(math.clip(desired_timestamp, (
                        (previous_share.timestamp + net.SHARE_PERIOD) - (net.SHARE_PERIOD - 1), # = previous_share.timestamp + 1
                        (previous_share.timestamp + net.SHARE_PERIOD) + (net.SHARE_PERIOD - 1),)) if previous_share is not None else desired_timestamp
                      ) if cls.VERSION < 32 else
                      max(desired_timestamp, (previous_share.timestamp + 1)) if previous_share is not None else desired_timestamp,
            absheight=((previous_share.absheight if previous_share is not None else 0) + 1) % 2**32,
            abswork=((previous_share.abswork if previous_share is not None else 0) + bitcoin_data.target_to_average_attempts(bits.target)) % 2**128,
        )
        if cls.VERSION < 34:
            share_info['new_transaction_hashes'] = new_transaction_hashes
            share_info['transaction_hash_refs'] = transaction_hash_refs

        if previous_share != None and desired_timestamp > previous_share.timestamp + 180:
            print("Warning: Previous share's timestamp is %i seconds old." % int(desired_timestamp - previous_share.timestamp))
            print("Make sure your system clock is accurate, and ensure that you're connected to decent peers.")
            print("If your clock is more than 300 seconds behind, it can result in orphaned shares.")
            print("(It's also possible that this share is just taking a long time to mine.)")
        if previous_share != None and previous_share.timestamp > int(time.time()) + 3:
            print("WARNING! Previous share's timestamp is %i seconds in the future. This is not normal." % \
                   int(previous_share.timestamp - (int(time.time()))))
            print("Make sure your system clock is accurate. Errors beyond 300 sec result in orphaned shares.")

        if segwit_activated:
            share_info['segwit_data'] = segwit_data
        
        payouts = []
        for addr in dests:
            _val = amounts[addr]
            if not _val or addr == donation_address:
                continue
            _ak = (id(net.PARENT), addr)
            _scr = _ADDR2SCRIPT_CACHE.get(_ak)
            if _scr is None:
                _scr = bitcoin_data.address_to_script2(addr, net.PARENT)
                if len(_ADDR2SCRIPT_CACHE) > 20000:
                    _ADDR2SCRIPT_CACHE.clear()
                _ADDR2SCRIPT_CACHE[_ak] = _scr
            payouts.append(dict(value=_val, script=_scr))
        payouts.append({'script': get_donation_script(net), 'value': amounts[donation_address]})

        gentx = dict(
            version=1,
            tx_ins=[dict(
                previous_output=None,
                sequence=None,
                script=share_data['coinbase'],
            )],
            tx_outs=([dict(value=0, script=b'\x6a\x24\xaa\x21\xa9\xed' \
                                           + pack.IntType(256).pack(
                                                witness_commitment_hash))]
                                           if segwit_activated else []) \
                    + [dict(value=o['value'], script=o['script']) for o in reserved_outputs] \
                    + extra_outputs \
                    + payouts \
                    + [dict(value=0, script=b'\x6a\x28' + cls.get_ref_hash(
                        net, share_info, ref_merkle_link) \
                                + pack.IntType(64).pack(last_txout_nonce))],
            lock_time=0,
        )
        if segwit_activated:
            gentx['marker'] = 0
            gentx['flag'] = 1
            gentx['witness'] = [[witness_reserved_value_str]]
        
        def get_share(header, last_txout_nonce=last_txout_nonce):
            min_header = dict(header); del min_header['merkle_root']
            share = cls(net, None, dict(
                min_header=min_header,
                share_info=share_info,
                ref_merkle_link=dict(branch=[], index=0),
                last_txout_nonce=last_txout_nonce,
                hash_link=prefix_to_hash_link(bitcoin_data.tx_id_type.pack(gentx)[:-32-8-4], cls.get_gentx_before_refhash(net)),
                merkle_link=bitcoin_data.calculate_merkle_link([None] + other_transaction_hashes, 0),
            ))
            assert share.header == header # checks merkle_root
            return share
        t5 = time.time()
        if p2pool.BENCH: print("%8.3f ms for data.py:generate_transaction(). Parts: %8.3f %8.3f %8.3f %8.3f %8.3f " % (
            (t5-t0)*1000.,
            (t1-t0)*1000.,
            (t2-t1)*1000.,
            (t3-t2)*1000.,
            (t4-t3)*1000.,
            (t5-t4)*1000.))
        return share_info, gentx, other_transaction_hashes, get_share
    
    @classmethod
    def get_ref_hash(cls, net, share_info, ref_merkle_link):
        return pack.IntType(256).pack(bitcoin_data.check_merkle_link(bitcoin_data.hash256(cls.get_dynamic_types(net)['ref_type'].pack(dict(
            identifier=net.IDENTIFIER,
            share_info=share_info,
        ))), ref_merkle_link))
    
    __slots__ = 'net peer_addr contents min_header share_info hash_link merkle_link hash share_data max_target target timestamp previous_hash new_script desired_version gentx_hash header pow_hash header_hash new_transaction_hashes time_seen absheight abswork'.split(' ')
    
    def __init__(self, net, peer_addr, contents):
        dynamic_types = self.get_dynamic_types(net)
        self.share_info_type = dynamic_types['share_info_type']
        self.share_type = dynamic_types['share_type']
        self.ref_type = dynamic_types['ref_type']

        self.net = net
        self.peer_addr = peer_addr
        self.contents = contents
        
        self.min_header = contents['min_header']
        self.share_info = contents['share_info']
        self.hash_link = contents['hash_link']
        self.merkle_link = contents['merkle_link']
        self.naughty = 0

        # save some memory if we can
        if self.VERSION < 34:
            txrefs = self.share_info['transaction_hash_refs']
            if txrefs and max(txrefs) < 2**16:
                self.share_info['transaction_hash_refs'] = array.array('H', txrefs)
            elif txrefs and max(txrefs) < 2**32: # in case we see blocks with more than 65536 tx in the future
                self.share_info['transaction_hash_refs'] = array.array('L', txrefs)
        
        segwit_activated = is_segwit_activated(self.VERSION, net)
        
        if not (2 <= len(self.share_info['share_data']['coinbase']) <= 100):
            raise ValueError('''bad coinbase size! %i bytes''' % (len(self.share_info['share_data']['coinbase']),))
        
        assert not self.hash_link['extra_data'], repr(self.hash_link['extra_data'])
        
        self.share_data = self.share_info['share_data']
        if isinstance(self.share_data.get('address'), bytes):
            self.share_data['address'] = self.share_data['address'].decode('ascii')
        self.max_target = self.share_info['max_bits'].target
        self.target = self.share_info['bits'].target
        self.timestamp = self.share_info['timestamp']
        self.previous_hash = self.share_data['previous_share_hash']
        if self.VERSION >= 34:
            self.new_script = bitcoin_data.address_to_script2(
                    self.share_data['address'], net.PARENT)
            self.address = self.share_data['address']
        else:
            self.new_script = bitcoin_data.pubkey_hash_to_script2(
                    self.share_data['pubkey_hash'],
                    net.PARENT.ADDRESS_VERSION, -1, net.PARENT)
            self.address = bitcoin_data.pubkey_hash_to_address(
                    self.share_data['pubkey_hash'],
                    net.PARENT.ADDRESS_VERSION, -1, net.PARENT)
        self.desired_version = self.share_data['desired_version']
        self.absheight = self.share_info['absheight']
        self.abswork = self.share_info['abswork']
        if net.NAME == 'bitcoin' and self.absheight > 3927800 and self.desired_version == 16:
            raise ValueError("This is not a hardfork-supporting share!")
        
        if self.VERSION < 34:
            n = set()
            for share_count, tx_count in self.iter_transaction_hash_refs():
                assert share_count < 110
                if share_count == 0:
                    n.add(tx_count)
            assert n == set(range(len(self.share_info['new_transaction_hashes'])))
        
        self.gentx_hash = check_hash_link(
            self.hash_link,
            self.get_ref_hash(net, self.share_info, contents['ref_merkle_link']) + pack.IntType(64).pack(self.contents['last_txout_nonce']) + pack.IntType(32).pack(0),
            self.get_gentx_before_refhash(net),
        )
        merkle_root = bitcoin_data.check_merkle_link(self.gentx_hash, self.share_info['segwit_data']['txid_merkle_link'] if segwit_activated else self.merkle_link)
        self.header = dict(self.min_header, merkle_root=merkle_root)
        self.pow_hash = net.PARENT.POW_FUNC(bitcoin_data.block_header_type.pack(self.header))
        self.hash = self.header_hash = getattr(net.PARENT, 'BLOCKHASH_FUNC', bitcoin_data.hash256)(bitcoin_data.block_header_type.pack(self.header))
        
        if self.target > net.MAX_TARGET:
            from p2pool import p2p
            raise p2p.PeerMisbehavingError('share target invalid')

        # Critical share-chain check missing from classic p2pool: a share may
        # not claim a target easier than its own max_bits target.  Without
        # this, malformed shares pass load_share() and pollute the raw
        # tracker before full check() rejects them.
        if self.target > self.max_target:
            from p2pool import p2p
            raise p2p.PeerMisbehavingError(
                'share target %064x exceeds max_target %064x' % (self.target, self.max_target))
        
        if self.pow_hash > self.target:
            from p2pool import p2p
            raise p2p.PeerMisbehavingError('share PoW invalid')
        
        if self.VERSION < 34:
            self.new_transaction_hashes = self.share_info['new_transaction_hashes']
        
        # XXX eww
        self.time_seen = time.time()
    
    def __repr__(self):
        return 'Share' + repr((self.net, self.peer_addr, self.contents))
    
    def as_share(self):
        return dict(type=self.VERSION, contents=self.share_type.pack(self.contents))
    
    def iter_transaction_hash_refs(self):
        try:
            return list(zip(self.share_info['transaction_hash_refs'][::2], self.share_info['transaction_hash_refs'][1::2]))
        except AttributeError:
            return list(zip())
        except KeyError:
            return list(zip())

    def check(self, tracker, known_txs=None, block_abs_height_func=None, feecache=None):
        from p2pool import p2p
        if self.timestamp > int(time.time()) + 600:
            raise ValueError("Share timestamp is %i seconds in the future! Check your system clock." % \
                self.timestamp - int(time.time()))
        counts = None
        if self.share_data['previous_share_hash'] is not None and block_abs_height_func is not None:
            previous_share = tracker.items[self.share_data['previous_share_hash']]
            if tracker.get_height(self.share_data['previous_share_hash']) >= self.net.CHAIN_LENGTH:
                counts = get_desired_version_counts(tracker, tracker.get_nth_parent_hash(previous_share.hash, self.net.CHAIN_LENGTH*9//10), self.net.CHAIN_LENGTH//10)
                if type(self) is type(previous_share):
                    pass
                elif type(self) is type(previous_share).SUCCESSOR:
                    # switch only valid if 60% of hashes in [self.net.CHAIN_LENGTH*9//10, self.net.CHAIN_LENGTH] for new version
                    if counts.get(self.VERSION, 0) < sum(counts.values())*60//100:
                        raise p2p.PeerMisbehavingError('switch without enough hash power upgraded')
                else:
                    raise p2p.PeerMisbehavingError('''%s can't follow %s''' % (type(self).__name__, type(previous_share).__name__))
            elif type(self) is type(previous_share).SUCCESSOR:
                raise p2p.PeerMisbehavingError('switch without enough history')
        
        other_tx_hashes = []
        if known_txs is not None and not isinstance(known_txs, dict):
            print("Performing maybe-unnecessary packing and hashing")
            known_txs = dict((bitcoin_data.hash256(bitcoin_data.tx_type.pack(tx)), tx) for tx in known_txs)
        
        share_info, gentx, other_tx_hashes2, get_share = self.generate_transaction(tracker, self.share_info['share_data'], self.header['bits'].target, self.share_info['timestamp'], self.share_info['bits'].target, self.contents['ref_merkle_link'], [(h, None) for h in other_tx_hashes], self.net,
            known_txs=None, last_txout_nonce=self.contents['last_txout_nonce'], segwit_data=self.share_info.get('segwit_data', None))

        if self.VERSION >= 36 and getattr(self.net.PARENT, 'ECASH_RULES', False):
            self.check_ecash_outputs()
        if self.share_data['previous_share_hash'] and tracker.items[self.share_data['previous_share_hash']].naughty:
            print("naughty ancestor found %i generations ago" % tracker.items[self.share_data['previous_share_hash']].naughty)
            # I am not easily angered ...
            print("I will not fail to punish children and grandchildren to the third and fourth generation for the sins of their parents.")
            self.naughty = 1 + tracker.items[self.share_data['previous_share_hash']].naughty
            if self.naughty > 6:
                self.naughty = 0

        assert other_tx_hashes2 == other_tx_hashes
        if share_info != self.share_info:
            raise ValueError('share_info invalid')
        if bitcoin_data.get_txid(gentx) != self.gentx_hash:
            print(bitcoin_data.get_txid(gentx), self.gentx_hash)
            print(gentx)
            raise ValueError('''gentx doesn't match hash_link''')
        if self.VERSION < 34:
            if bitcoin_data.calculate_merkle_link([None] + other_tx_hashes, 0) != self.merkle_link: # the other hash commitments are checked in the share_info assertion
                raise ValueError('merkle_link and other_tx_hashes do not match')
        
        update_min_protocol_version(counts, self)

        self.gentx_size = len(bitcoin_data.tx_id_type.pack(gentx))
        self.gentx_weight = len(bitcoin_data.tx_type.pack(gentx)) + 3*self.gentx_size

        type(self).gentx_size   = self.gentx_size # saving this share's gentx size as a class variable is an ugly hack, and you're welcome to hate me for doing it. But it works.
        type(self).gentx_weight = self.gentx_weight

        _diff = self.net.PARENT.DUMB_SCRYPT_DIFF*float(
                bitcoin_data.target_to_difficulty(self.target))
        if not self.naughty:
            print(("Received good share: diff=%.2e hash=%064x miner=%s" %
                    (_diff, self.hash, self.address)))
        else:
            print(("Received naughty=%i share: diff=%.2e hash=%064x miner=%s" %
                    (self.naughty, _diff, self.hash, self.address)))
        return gentx # only used by as_block
    
    def get_other_tx_hashes(self, tracker):
        parents_needed = max(share_count for share_count, tx_count in self.iter_transaction_hash_refs()) if self.share_info.get('transaction_hash_refs', None) else 0
        parents = tracker.get_height(self.hash) - 1
        if parents < parents_needed:
            return None
        last_shares = list(tracker.get_chain(self.hash, parents_needed + 1))
        ret = []
        for share_count, tx_count in self.iter_transaction_hash_refs():
            try:
                ret.append(last_shares[share_count]
                              .share_info['new_transaction_hashes'][tx_count])
            except AttributeError:
                continue
        return ret
    
    def _get_other_txs(self, tracker, known_txs):
        other_tx_hashes = self.get_other_tx_hashes(tracker)
        if other_tx_hashes is None:
            return None # not all parents present
        
        if not all(tx_hash in known_txs for tx_hash in other_tx_hashes):
            return None # not all txs present
        
        return [known_txs[tx_hash] for tx_hash in other_tx_hashes]
    
    def should_punish_reason(self, previous_block, bits, tracker, known_txs):
        if self.pow_hash <= self.header['bits'].target:
            return -1, 'block solution'
        if self.naughty == 1:
            return self.naughty, 'naughty share (excessive block reward or otherwise would make an invalid block)'
        if self.naughty:
            return self.naughty, 'descendent of naughty share                                                    '
        if self.VERSION < 34:
            other_txs = self._get_other_txs(tracker, known_txs)
        else:
            other_txs = None
        if other_txs is None:
            pass
        else:
            if not hasattr(self, 'all_txs_weight'):
                _tw = 0
                _tsz = 0
                for tx in other_txs:
                    if isinstance(tx, dict) and 'data' in tx:
                        rs = len(tx['data'])//2
                        w = tx.get('weight')
                        if isinstance(w, int):
                            _tw += w
                            _tsz += max(0, (w - rs)//3)
                        else:
                            _tw += rs*4
                            _tsz += rs
                    else:
                        sz = bitcoin_data.get_size(tx)
                        ssz = bitcoin_data.get_stripped_size(tx)
                        _tw += sz + 3*ssz
                        _tsz += ssz
                self.all_txs_weight = _tw
                self.all_txs_stripped_size = _tsz
            if self.all_txs_weight + 4*80 + self.gentx_weight > tracker.net.BLOCK_MAX_WEIGHT:
                return True, 'txs over block weight limit'
            if hasattr(tracker.net, 'BLOCK_MAX_SIZE') and self.all_txs_stripped_size + 80 + self.gentx_size + 500 > tracker.net.BLOCK_MAX_SIZE:
                return True, 'txs over block size limit'
        
        return False, None
    
    def as_block(self, tracker, known_txs):
        other_txs = self._get_other_txs(tracker, known_txs)
        if other_txs is None:
            return None # not all txs present
        return dict(header=self.header, txs=[self.check(tracker, other_txs)] + other_txs)

class Share(BaseShare):
    VERSION=35
    VOTING_VERSION = 35
    SUCCESSOR = None
    MINIMUM_PROTOCOL_VERSION = 3500


class Share34(Share):
    """Legacy v34 share (DigiByte skein pool old py2 sharechain)."""
    VERSION = 34
    VOTING_VERSION = 34
    SUCCESSOR = None
    MINIMUM_PROTOCOL_VERSION = 3301


class V36Share(Share):
    """Version 36 successor for BTC/BCH: same share wire fields as V35 here,
    but enables taproot/bech32m payout addresses and p2pool's normal version
    voting/switchover mechanism (Share.SUCCESSOR = V36Share)."""
    VERSION = 36
    VOTING_VERSION = 36
    SUCCESSOR = None
    MINIMUM_PROTOCOL_VERSION = 3503


Share.SUCCESSOR = V36Share


class ECashShare(BaseShare):
    VERSION = 36
    VOTING_VERSION = 36
    SUCCESSOR = None
    MINIMUM_PROTOCOL_VERSION = 3600

    def check_ecash_outputs(self):
        parent = self.net.PARENT
        subsidy = self.share_data['subsidy']
        outputs = self.share_data['reserved_outputs']
        # Only two reserved outputs are allowed: exactly one miner fund output and
        # exactly one staking reward output, each paying the exact protocol ratio.
        # This prevents an extra attacker output from diverting the PPLNS share.
        if len(outputs) != 2:
            raise ValueError('share must have exactly 2 reserved outputs')
        mf = [o for o in outputs if o['script'] in parent.MINER_FUND_SCRIPTS]
        stk = [o for o in outputs if o['script'] not in parent.MINER_FUND_SCRIPTS]
        if len(mf) != 1 or len(stk) != 1:
            raise ValueError('invalid eCash reserved outputs (need one miner fund and one staking output)')
        if mf[0]['value'] != parent.MINER_FUND_RATIO * subsidy // 100:
            raise ValueError('share does not pay the exact eCash miner fund')
        if stk[0]['value'] != parent.STAKING_REWARD_RATIO * subsidy // 100:
            raise ValueError('share does not pay the exact eCash staking reward')
        # The staking reward winner comes from each node's avalanche view, so we can only
        # judge shares built on the block our node is working on, and only punish, not reject.
        from p2pool.bitcoin import helper as bitcoin_helper
        winners = bitcoin_helper.staking_winners.get(self.header['previous_block'])
        if winners and stk[0]['script'] not in winners:
            print('Share %064x does not pay an eCash staking reward winner known to our node. Naughty.' % (self.hash,))
            self.naughty = 1


share_versions = {s.VERSION:s for s in [ECashShare, Share, Share34]}

class WeightsSkipList(forest.TrackerSkipList):
    # share_count, weights, total_weight
    
    def get_delta(self, element):
        from p2pool.bitcoin import data as bitcoin_data
        share = self.tracker.items[element]
        att = bitcoin_data.target_to_average_attempts(share.target)
        return (1, {share.address: att*(65535-share.share_data['donation'])},
                att*65535, att*share.share_data['donation'])
    
    def combine_deltas(self, xxx_todo_changeme, xxx_todo_changeme1):
        (share_count1, weights1, total_weight1, total_donation_weight1) = xxx_todo_changeme
        (share_count2, weights2, total_weight2, total_donation_weight2) = xxx_todo_changeme1
        return share_count1 + share_count2, math.add_dicts(weights1, weights2), total_weight1 + total_weight2, total_donation_weight1 + total_donation_weight2
    
    def initial_solution(self, start, xxx_todo_changeme2):
        (max_shares, desired_weight) = xxx_todo_changeme2
        assert desired_weight % 65535 == 0, divmod(desired_weight, 65535)
        return 0, None, 0, 0
    
    def apply_delta(self, xxx_todo_changeme3, xxx_todo_changeme4, xxx_todo_changeme5):
        (share_count1, weights_list, total_weight1, total_donation_weight1) = xxx_todo_changeme3
        (share_count2, weights2, total_weight2, total_donation_weight2) = xxx_todo_changeme4
        (max_shares, desired_weight) = xxx_todo_changeme5
        if total_weight1 + total_weight2 > desired_weight and share_count2 == 1:
            assert (desired_weight - total_weight1) % 65535 == 0
            script, = iter(weights2.keys())
            new_weights = {script: (desired_weight - total_weight1)//65535*weights2[script]//(total_weight2//65535)}
            return share_count1 + share_count2, (weights_list, new_weights), desired_weight, total_donation_weight1 + (desired_weight - total_weight1)//65535*total_donation_weight2//(total_weight2//65535)
        return share_count1 + share_count2, (weights_list, weights2), total_weight1 + total_weight2, total_donation_weight1 + total_donation_weight2
    
    def judge(self, xxx_todo_changeme6, xxx_todo_changeme7):
        (share_count, weights_list, total_weight, total_donation_weight) = xxx_todo_changeme6
        (max_shares, desired_weight) = xxx_todo_changeme7
        if share_count > max_shares or total_weight > desired_weight:
            return 1
        elif share_count == max_shares or total_weight == desired_weight:
            return 0
        else:
            return -1
    
    def finalize(self, xxx_todo_changeme8, xxx_todo_changeme9):
        (share_count, weights_list, total_weight, total_donation_weight) = xxx_todo_changeme8
        (max_shares, desired_weight) = xxx_todo_changeme9
        assert share_count <= max_shares and total_weight <= desired_weight
        assert share_count == max_shares or total_weight == desired_weight
        return math.add_dicts(*math.flatten_linked_list(weights_list)), total_weight, total_donation_weight

class OkayTracker(forest.Tracker):
    def __init__(self, net):
        forest.Tracker.__init__(self, delta_type=forest.get_attributedelta_type(dict(forest.AttributeDelta.attrs,
            work=lambda share: bitcoin_data.target_to_average_attempts(share.target),
            min_work=lambda share: bitcoin_data.target_to_average_attempts(share.max_target),
        )))
        self.net = net
        self.verified = forest.SubsetTracker(delta_type=forest.get_attributedelta_type(dict(forest.AttributeDelta.attrs,
            work=lambda share: bitcoin_data.target_to_average_attempts(share.target),
        )), subset_of=self)
        self.get_cumulative_weights = WeightsSkipList(self)

    def attempt_verify(self, share, block_abs_height_func, known_txs, feecache=None):
        if share.hash in self.verified.items:
            return True
        height, last = self.get_height_and_last(share.hash)
        if height < self.net.CHAIN_LENGTH + 1 and last is not None:
            raise AssertionError()
        try:
            share.gentx = share.check(self, known_txs, block_abs_height_func=block_abs_height_func, feecache=feecache)
        except:
            log.err(None, 'Share check failed: %064x -> %064x' % (share.hash, share.previous_hash if share.previous_hash is not None else 0))
            return False
        else:
            self.verified.add(share)
            return True
    
    def think(self, block_rel_height_func, block_abs_height_func, previous_block, bits, known_txs, feecache=None):
        desired = set()
        bad_peer_addresses = set()
        
        # O(len(self.heads))
        #   make 'unverified heads' set?
        # for each overall head, attempt verification
        # if it fails, attempt on parent, and repeat
        # if no successful verification because of lack of parents, request parent
        bads = []
        for head in set(self.heads) - set(self.verified.heads):
            head_height, last = self.get_height_and_last(head)
            
            for share in self.get_chain(head, head_height if last is None else min(5, max(0, head_height - self.net.CHAIN_LENGTH))):
                if self.attempt_verify(share, block_abs_height_func, known_txs, feecache):
                    break
                bads.append(share.hash)
            else:
                if last is not None:
                    desired.add((
                        self.items[random.choice(list(self.reverse[last]))].peer_addr,
                        last,
                        max(x.timestamp for x in self.get_chain(head, min(head_height, 5))),
                        min(x.target for x in self.get_chain(head, min(head_height, 5))),
                    ))
        for bad in bads:
            assert bad not in self.verified.items
            #assert bad in self.heads
            bad_share = self.items[bad]
            if bad_share.peer_addr is not None:
                bad_peer_addresses.add(bad_share.peer_addr)
            if p2pool.DEBUG:
                print("BAD", bad)
            try:
                self.remove(bad)
            except NotImplementedError:
                pass
        
        # try to get at least CHAIN_LENGTH height for each verified head, requesting parents if needed
        for head in list(self.verified.heads):
            head_height, last_hash = self.verified.get_height_and_last(head)
            last_height, last_last_hash = self.get_height_and_last(last_hash)
            # XXX review boundary conditions
            want = max(self.net.CHAIN_LENGTH - head_height, 0)
            can = max(last_height - 1 - self.net.CHAIN_LENGTH, 0) if last_last_hash is not None else last_height
            get = min(want, can)
            #print 'Z', head_height, last_hash is None, last_height, last_last_hash is None, want, can, get
            for share in self.get_chain(last_hash, get):
                if not self.attempt_verify(share, block_abs_height_func, known_txs, feecache):
                    break
            if head_height < self.net.CHAIN_LENGTH and last_last_hash is not None:
                desired.add((
                    self.items[random.choice(list(self.verified.reverse[last_hash]))].peer_addr,
                    last_last_hash,
                    max(x.timestamp for x in self.get_chain(head, min(head_height, 5))),
                    min(x.target for x in self.get_chain(head, min(head_height, 5))),
                ))
        
        # decide best tree
        decorated_tails = sorted((self.score(max(self.verified.tails[tail_hash], key=self.verified.get_work), block_rel_height_func), tail_hash) for tail_hash in self.verified.tails)
        if p2pool.DEBUG:
            print(len(decorated_tails), 'tails:')
            for score, tail_hash in decorated_tails:
                print(format_hash(tail_hash), score)
        best_tail_score, best_tail = decorated_tails[-1] if decorated_tails else (None, None)
        
        # decide best verified head
        decorated_heads = sorted(((
            self.verified.get_work(self.verified.get_nth_parent_hash(h, min(5, self.verified.get_height(h)))) -
            min(self.items[h].should_punish_reason(previous_block, bits, self, known_txs)[0], 1) * bitcoin_data.target_to_average_attempts(self.items[h].target),
            #self.items[h].peer_addr is None,
            -self.items[h].should_punish_reason(previous_block, bits, self, known_txs)[0],
            #-self.items[h].should_punish_reason(previous_block, bits, self, known_txs)[0] * bitcoin_data.target_to_average_attempts(self.items[h].target),
            -self.items[h].time_seen,
        ), h) for h in self.verified.tails.get(best_tail, []))
        traditional_sort = sorted(((
            self.verified.get_work(self.verified.get_nth_parent_hash(h, min(5, self.verified.get_height(h)))),
            #self.items[h].peer_addr is None,
            -self.items[h].time_seen, # assume they can't tell we should punish this share and will be sorting based on time
            -self.items[h].should_punish_reason(previous_block, bits, self, known_txs)[0],
        ), h) for h in self.verified.tails.get(best_tail, []))
        punish_aggressively = traditional_sort[-1][0][2] if traditional_sort else False

        if p2pool.DEBUG:
            print(len(decorated_heads), 'heads. Top 10:')
            for score, head_hash in decorated_heads[-10:]:
                print('   ', format_hash(head_hash), format_hash(self.items[head_hash].previous_hash), score)
            print("Traditional sort:")
            for score, head_hash in traditional_sort[-10:]:
                print('   ', format_hash(head_hash), format_hash(self.items[head_hash].previous_hash), score)
        best_head_score, best = decorated_heads[-1] if decorated_heads else (None, None)

        punish = 0
        if best is not None:
            best_share = self.items[best]
            punish, punish_reason = best_share.should_punish_reason(previous_block, bits, self, known_txs)
            while punish > 0:
                print('Punishing share for %r! Jumping from %s to %s!' % (punish_reason, format_hash(best), format_hash(best_share.previous_hash)))
                best = best_share.previous_hash
                best_share = self.items[best]
                punish, punish_reason = best_share.should_punish_reason(previous_block, bits, self, known_txs)
                if not punish:
                    def best_descendent(hsh, limit=20):
                        child_hashes = self.reverse.get(hsh, set())
                        best_kids = sorted((best_descendent(child, limit-1) for child in child_hashes if not self.items[child].naughty))
                        if not best_kids or limit<0: # in case the only children are naughty
                            return 0, hsh
                        return (best_kids[-1][0]+1, best_kids[-1][1])
                    try:
                        gens, hsh = best_descendent(best)
                        if p2pool.DEBUG: print("best_descendent went %i generations for share %s from %s" % (gens, format_hash(hsh), format_hash(best)))
                        best = hsh
                        best_share = self.items[best]
                    except:
                        traceback.print_exc()
            
            timestamp_cutoff = min(int(time.time()), best_share.timestamp) - 3600
            target_cutoff = int(2**256//(self.net.SHARE_PERIOD*best_tail_score[1] + 1) * 2 + .5) if best_tail_score[1] is not None else 2**256-1

            # Hard fork logic:
            # If our best share is v34 or higher, we will correctly zero-pad output scripts
            # Otherwise, we preserve a bug in order to avoid a chainsplit
            self.net.PARENT.padding_bugfix = (best_share.VERSION >= 35)

        else:
            timestamp_cutoff = int(time.time()) - 24*60*60
            target_cutoff = 2**256-1
        
        if p2pool.DEBUG:
            print('Desire %i shares. Cutoff: %s old diff>%.2f' % (len(desired), math.format_dt(time.time() - timestamp_cutoff), bitcoin_data.target_to_difficulty(target_cutoff)))
            for peer_addr, hash, ts, targ in desired:
                print('   ', None if peer_addr is None else '%s:%i' % peer_addr, format_hash(hash), math.format_dt(time.time() - ts), bitcoin_data.target_to_difficulty(targ), ts >= timestamp_cutoff, targ <= target_cutoff)
        
        return best, [(peer_addr, hash) for peer_addr, hash, ts, targ in desired if ts >= timestamp_cutoff], decorated_heads, bad_peer_addresses, punish_aggressively
    
    def score(self, share_hash, block_rel_height_func):
        # returns approximate lower bound on chain's hashrate in the last self.net.CHAIN_LENGTH*15//16*self.net.SHARE_PERIOD time
        
        head_height = self.verified.get_height(share_hash)
        if head_height < self.net.CHAIN_LENGTH:
            return head_height, None
        
        end_point = self.verified.get_nth_parent_hash(share_hash, self.net.CHAIN_LENGTH*15//16)
        
        block_height = max(block_rel_height_func(share.header['previous_block']) for share in
            self.verified.get_chain(end_point, self.net.CHAIN_LENGTH//16))
        
        return self.net.CHAIN_LENGTH, self.verified.get_delta(share_hash, end_point).work/((0 - block_height + 1)*self.net.PARENT.BLOCK_PERIOD)

def update_min_protocol_version(counts, share):
    minpver = getattr(share.net, 'MINIMUM_PROTOCOL_VERSION', 1400)
    newminpver = share.MINIMUM_PROTOCOL_VERSION
    if (counts is not None) and (minpver < newminpver):
            if counts.get(share.VERSION, 0) >= sum(counts.values())*95//100:
                share.net.MINIMUM_PROTOCOL_VERSION = newminpver # Reject peers running obsolete nodes
                print('Setting MINIMUM_PROTOCOL_VERSION = %d' % (newminpver))

def get_pool_attempts_per_second(tracker, previous_share_hash, dist, min_work=False, integer=False):
    assert dist >= 2
    near = tracker.items[previous_share_hash]
    far = tracker.items[tracker.get_nth_parent_hash(previous_share_hash, dist - 1)]
    attempts = tracker.get_delta(near.hash, far.hash).work if not min_work else tracker.get_delta(near.hash, far.hash).min_work
    time = near.timestamp - far.timestamp
    if time <= 0:
        time = 1
    if integer:
        return attempts//time
    return attempts/time

def get_average_stale_prop(tracker, share_hash, lookbehind):
    stales = sum(1 for share in tracker.get_chain(share_hash, lookbehind) if share.share_data['stale_info'] is not None)
    return stales/(lookbehind + stales)

def get_stale_counts(tracker, share_hash, lookbehind, rates=False):
    res = {}
    for share in tracker.get_chain(share_hash, lookbehind - 1):
        res['good'] = res.get('good', 0) + bitcoin_data.target_to_average_attempts(share.target)
        s = share.share_data['stale_info']
        if s is not None:
            res[s] = res.get(s, 0) + bitcoin_data.target_to_average_attempts(share.target)
    if rates:
        dt = tracker.items[share_hash].timestamp - tracker.items[tracker.get_nth_parent_hash(share_hash, lookbehind - 1)].timestamp
        res = dict((k, v/dt) for k, v in res.items())
    return res

def get_user_stale_props(tracker, share_hash, lookbehind, net):
    res = {}
    for share in tracker.get_chain(share_hash, lookbehind - 1):
        if share.VERSION < 34:
            stale, total = res.get(share.share_data['pubkey_hash'], (0, 0))
            key = bitcoin_data.pubkey_hash_to_address(
                    share.share_data['pubkey_hash'], net.ADDRESS_VERSION, -1,
                    net)
        else:
            key = share.share_data.get('address')
            if key is None:
                key = getattr(share, 'address', None)
            stale, total = res.get(key, (0, 0))
        total += 1
        if share.share_data['stale_info'] is not None:
            stale += 1
            total += 1
        res[key] = stale, total
    return dict((pubkey_hash, stale/total) for pubkey_hash, (stale, total) in res.items())

def get_expected_payouts(tracker, best_share_hash, block_target, subsidy, net):
    if getattr(net, 'LTC_V36_MERGED', False) and best_share_hash is not None:
        from p2pool import ltc_merged
        chain_len = min(tracker.get_height(best_share_hash), net.REAL_CHAIN_LENGTH)
        weights, total_weight, donation_weight = ltc_merged.get_v36_decayed_weights(
            tracker, best_share_hash, chain_len)
        amounts = {}
        if total_weight:
            for script_, w in weights.items():
                amt = subsidy * w // total_weight
                if amt > 0:
                    amounts[script_] = amt
            total_donation = max(0, subsidy - sum(amounts.values()))
            if total_donation < 1 and subsidy > 0 and amounts:
                largest = max(amounts.keys(), key=lambda k: (amounts[k], k))
                if amounts[largest] > 0:
                    amounts[largest] -= 1
                    if amounts[largest] == 0:
                        del amounts[largest]
                    total_donation = max(0, subsidy - sum(amounts.values()))
            amounts[ltc_merged.COMBINED_DONATION_SCRIPT] = amounts.get(
                ltc_merged.COMBINED_DONATION_SCRIPT, 0) + total_donation
        elif subsidy > 0:
            amounts[ltc_merged.COMBINED_DONATION_SCRIPT] = subsidy
        donation_total = amounts.pop(ltc_merged.COMBINED_DONATION_SCRIPT, 0)
        if ltc_merged.DONATION_SCRIPT in amounts:
            donation_total += amounts.pop(ltc_merged.DONATION_SCRIPT, 0)
        res = {}
        for script_, amt in amounts.items():
            if amt <= 0:
                continue
            try:
                addr = bitcoin_data.script2_to_address(
                    script_, net.PARENT.ADDRESS_VERSION, -1, net.PARENT)
            except Exception:
                addr = binascii.hexlify(script_).decode('ascii')
            res[addr] = res.get(addr, 0) + amt
        if donation_total or not res:
            don_addr = bitcoin_data.script2_to_address(
                ltc_merged.COMBINED_DONATION_SCRIPT,
                net.PARENT.ADDRESS_P2SH_VERSION, -1, net.PARENT)
            res[don_addr] = res.get(don_addr, 0) + donation_total
        return res
    weights, total_weight, donation_weight = tracker.get_cumulative_weights(best_share_hash, min(tracker.get_height(best_share_hash), net.REAL_CHAIN_LENGTH), 65535*net.SPREAD*bitcoin_data.target_to_average_attempts(block_target))
    res = dict((script, subsidy*weight//total_weight) for script, weight in weights.items())
    donation_addr = donation_script_to_address(net)
    res[donation_addr] = res.get(donation_addr, 0) + subsidy - sum(res.values())
    return res

def get_desired_version_counts(tracker, best_share_hash, dist):
    res = {}
    for share in tracker.get_chain(best_share_hash, dist):
        res[share.desired_version] = res.get(share.desired_version, 0) + bitcoin_data.target_to_average_attempts(share.target)
    return res

def get_warnings(tracker, best_share, net, bitcoind_getinfo, bitcoind_work_value):
    res = []
    
    desired_version_counts = get_desired_version_counts(tracker, best_share,
        min(net.CHAIN_LENGTH, 60*60//net.SHARE_PERIOD, tracker.get_height(best_share)))
    majority_desired_version = max(desired_version_counts, key=lambda k: desired_version_counts[k])
    if majority_desired_version not in share_versions and desired_version_counts[majority_desired_version] > sum(desired_version_counts.values())/2:
        res.append('A MAJORITY OF SHARES CONTAIN A VOTE FOR AN UNSUPPORTED SHARE IMPLEMENTATION! (v%i with %i%% support)\n'
            'An upgrade is likely necessary. Check https://github.com/jtoomim/p2pool/tree/1mb_segwit or https://forum.bitcoin.com/pools/p2pool-decentralized-dos-resistant-trustless-censorship-resistant-pool-t69932-99999.html for more information.' % (
                majority_desired_version, 100*desired_version_counts[majority_desired_version]/sum(desired_version_counts.values())))
    
    warnings = bitcoind_getinfo.get('warnings')
    if isinstance(warnings, (list, tuple)):
        warnings = '; '.join(str(x) for x in warnings if x)
    if warnings and 'This is a pre-release test build' not in warnings:
        res.append('(from bitcoind) %s' % (warnings,))
    
    version_warning = getattr(net, 'VERSION_WARNING', lambda v: None)(bitcoind_getinfo['version'])
    if version_warning is not None:
        res.append(version_warning)
    
    if time.time() > bitcoind_work_value['last_update'] + 60:
        res.append('''LOST CONTACT WITH BITCOIND for %s! Check that it isn't frozen or dead!''' % (math.format_dt(time.time() - bitcoind_work_value['last_update']),))
    
    return res

def format_hash(x):
    if x is None:
        return 'xxxxxxxx'
    return '%08x' % (x % 2**32)

class ShareStore(object):
    def __init__(self, prefix, net, share_cb, verified_hash_cb):
        self.dirname = os.path.dirname(os.path.abspath(prefix))
        self.filename = os.path.basename(os.path.abspath(prefix))
        self.net = net

        start = time.time()
        
        known = {}
        filenames, next = self.get_filenames_and_next()
        for filename in filenames:
            share_hashes, verified_hashes = known.setdefault(filename, (set(), set()))
            with open(filename, 'rb') as f:
                for line in f:
                    try:
                        if isinstance(line, bytes):
                            line = line.decode('ascii', 'replace')
                        type_id_str, data_hex = line.strip().split(' ')
                        type_id = int(type_id_str)
                        if type_id == 0:
                            pass
                        elif type_id == 1:
                            pass
                        elif type_id == 2:
                            verified_hash = int(data_hex, 16)
                            verified_hash_cb(verified_hash)
                            verified_hashes.add(verified_hash)
                        elif type_id == 5:
                            raw_share = share_type.unpack(bytes.fromhex(data_hex))
                            if raw_share['type'] < Share.VERSION:
                                if not (getattr(self.net, 'LEGACY_SHARE_V34', False) and raw_share['type'] == 34):
                                    continue
                            share = load_share(raw_share, self.net, None)
                            share_cb(share)
                            share_hashes.add(share.hash)
                        else:
                            raise NotImplementedError("share type %i" % (type_id,))
                    except Exception:
                        log.err(None, "HARMLESS error while reading saved shares, continuing where left off:")
        
        self.known = known # filename -> (set of share hashes, set of verified hashes)
        self.known_desired = dict((k, (set(a), set(b))) for k, (a, b) in known.items())

        print("Share loading took %.3f seconds" % (time.time() - start))
    
    def _add_line(self, line):
        filenames, next = self.get_filenames_and_next()
        if filenames and os.path.getsize(filenames[-1]) < 10e6:
            filename = filenames[-1]
        else:
            filename = next
        
        with open(filename, 'ab') as f:
            f.write(line.encode('utf-8') + b'\n')
        
        return filename
    
    def add_share(self, share):
        for filename, (share_hashes, verified_hashes) in self.known.items():
            if share.hash in share_hashes:
                break
        else:
            filename = self._add_line("%i %s" % (5, binascii.hexlify(share_type.pack(share.as_share())).decode()))
            share_hashes, verified_hashes = self.known.setdefault(filename, (set(), set()))
            share_hashes.add(share.hash)
        share_hashes, verified_hashes = self.known_desired.setdefault(filename, (set(), set()))
        share_hashes.add(share.hash)
    
    def add_verified_hash(self, share_hash):
        for filename, (share_hashes, verified_hashes) in self.known.items():
            if share_hash in verified_hashes:
                break
        else:
            filename = self._add_line("%i %x" % (2, share_hash))
            share_hashes, verified_hashes = self.known.setdefault(filename, (set(), set()))
            verified_hashes.add(share_hash)
        share_hashes, verified_hashes = self.known_desired.setdefault(filename, (set(), set()))
        verified_hashes.add(share_hash)
    
    def get_filenames_and_next(self):
        suffixes = sorted(int(x[len(self.filename):]) for x in os.listdir(self.dirname) if x.startswith(self.filename) and x[len(self.filename):].isdigit())
        return [os.path.join(self.dirname, self.filename + str(suffix)) for suffix in suffixes], os.path.join(self.dirname, self.filename + (str(suffixes[-1] + 1) if suffixes else str(0)))
    
    def forget_share(self, share_hash):
        for filename, (share_hashes, verified_hashes) in self.known_desired.items():
            if share_hash in share_hashes:
                share_hashes.remove(share_hash)
        self.check_remove()
    
    def forget_verified_share(self, share_hash):
        for filename, (share_hashes, verified_hashes) in self.known_desired.items():
            if share_hash in verified_hashes:
                verified_hashes.remove(share_hash)
        self.check_remove()
    
    def check_remove(self):
        to_remove = set()
        for filename, (share_hashes, verified_hashes) in self.known_desired.items():
            #print filename, len(share_hashes) + len(verified_hashes)
            if not share_hashes and not verified_hashes:
                to_remove.add(filename)
        for filename in to_remove:
            self.known.pop(filename)
            self.known_desired.pop(filename)
            os.remove(filename)
            print("REMOVED", filename)
