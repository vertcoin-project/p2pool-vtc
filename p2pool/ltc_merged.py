"""Litecoin + Dogecoin merged-mining V36/3601 shares, c2pool compatible.

Wire layout, V36 PPLNS (exponential decay), merged payout weights, canonical
merged (DOGE) coinbase and AuxPoW commitment rules follow c2pool v0.2.12.x
(share version 3601 flag day 2026-11-13 00:00:00 UTC).
"""
import time
import hashlib
import binascii

from p2pool import data as p2pool_data
from p2pool.bitcoin import data as bitcoin_data, script
from p2pool.util import pack, math

# ---------------------------------------------------------------------------
# constants
# ---------------------------------------------------------------------------

FLAG_DAY_TIME = 1794528000  # 2026-11-13 00:00:00 UTC
VERSION_V36 = 36
VERSION_V3601 = 3601
DOGE_CHAIN_ID = 98

DONATION_SCRIPT = p2pool_data.DONATION_SCRIPT
COMBINED_DONATION_SCRIPT = bytes.fromhex(
    'a9148c6272621d89e8fa526dd86acff60c7136be8e8587')
SINGLE_P2PKH_DONATION_SCRIPT = bytes.fromhex(
    '76a91420cb5c22b1e4d5947e5c112c7696b51ad9af3c6188ac')

GENTX_BEFORE_REFHASH = (
    pack.VarStrType().pack(COMBINED_DONATION_SCRIPT)
    + pack.IntType(64).pack(0)
    + pack.VarStrType().pack(
        b'\x6a\x28' + pack.IntType(256).pack(0) + pack.IntType(64).pack(0)
    )[:3]
)

DECAY_PRECISION = 40
DECAY_SCALE = 1 << DECAY_PRECISION
LN2_MICRO = 693147

PUBKEY_TYPE_P2PKH = 0
PUBKEY_TYPE_P2WPKH = 1
PUBKEY_TYPE_P2SH = 2

stale_info_map = dict(
    (k, {0: None, 253: 'orphan', 254: 'doa'}.get(k, 'unk%i' % (k,)))
    for k in range(256)
)

# ---------------------------------------------------------------------------
# wire types
# ---------------------------------------------------------------------------

small_block_header_type = p2pool_data.Share.small_block_header_type

merkle_link_small = pack.ComposedType([
    ('branch', pack.ListType(pack.IntType(256))),
    ('index', pack.IntType(0)),
])

segwit_data_type = pack.ComposedType([
    ('txid_merkle_link', merkle_link_small),
    ('wtxid_merkle_root', pack.IntType(256)),
])

merged_address_type = pack.ComposedType([
    ('chain_id', pack.IntType(32)),
    ('script', pack.VarStrType()),
])

merged_coinbase_type = pack.ComposedType([
    ('chain_id', pack.IntType(32)),
    ('coinbase_value', pack.VarIntType()),
    ('block_height', pack.VarIntType()),
    ('block_header', pack.FixedStrType(80)),
    ('coinbase_merkle_link', merkle_link_small),
    ('coinbase_script', pack.VarStrType()),
])

v36_hash_link_type = pack.ComposedType([
    ('state', pack.FixedStrType(32)),
    ('extra_data', pack.VarStrType()),
    ('length', pack.VarIntType()),
])


def _build_types():
    share_info_type = pack.ComposedType([
        ('share_data', pack.ComposedType([
            ('previous_share_hash', pack.PossiblyNoneType(0, pack.IntType(256))),
            ('coinbase', pack.VarStrType()),
            ('nonce', pack.IntType(32)),
            ('pubkey_hash', pack.IntType(160)),
            ('pubkey_type', pack.IntType(8)),
            ('subsidy', pack.VarIntType()),
            ('donation', pack.IntType(16)),
            ('stale_info', pack.EnumType(pack.IntType(8), stale_info_map)),
            ('desired_version', pack.VarIntType()),
        ])),
        ('segwit_data', segwit_data_type),
        ('merged_addresses', pack.ListType(merged_address_type)),
        ('far_share_hash', pack.PossiblyNoneType(0, pack.IntType(256))),
        ('max_bits', bitcoin_data.FloatingIntegerType()),
        ('bits', bitcoin_data.FloatingIntegerType()),
        ('timestamp', pack.IntType(32)),
        ('absheight', pack.IntType(32)),
        ('abswork', pack.VarIntType()),
        ('merged_coinbase_info', pack.ListType(merged_coinbase_type)),
        ('merged_payout_hash', pack.PossiblyNoneType(0, pack.IntType(256))),
    ])
    share_type = pack.ComposedType([
        ('min_header', small_block_header_type),
        ('share_info', share_info_type),
        ('ref_merkle_link', merkle_link_small),
        ('last_txout_nonce', pack.IntType(64)),
        ('hash_link', v36_hash_link_type),
        ('merkle_link', merkle_link_small),
        ('message_data', pack.VarStrType()),
    ])
    ref_type = pack.ComposedType([
        ('identifier', pack.FixedStrType(8)),
        ('share_info', share_info_type),
        ('message_data', pack.VarStrType()),
    ])
    return dict(share_info_type=share_info_type, share_type=share_type,
                ref_type=ref_type)


_TYPES = _build_types()


# ---------------------------------------------------------------------------
# address / script helpers
# ---------------------------------------------------------------------------

class DogeNet(object):
    NAME = 'dogecoin'
    SYMBOL = 'DOGE'
    ADDRESS_VERSION = 30
    ADDRESS_P2SH_VERSION = 22
    HUMAN_READABLE_PART = 'doge'
    PADDING_BUGFIX = True


DOGE_NET = DogeNet()


def pubkey_type_to_version_witver(pubkey_type, net):
    if pubkey_type == PUBKEY_TYPE_P2WPKH:
        return (-1, 0)
    if pubkey_type == PUBKEY_TYPE_P2SH:
        return (net.ADDRESS_P2SH_VERSION, -1)
    return (net.ADDRESS_VERSION, -1)


def get_pubkey_type(version, witver, net):
    if witver == 0:
        return PUBKEY_TYPE_P2WPKH
    if version == net.ADDRESS_P2SH_VERSION:
        return PUBKEY_TYPE_P2SH
    return PUBKEY_TYPE_P2PKH


def pubkey_hash_script(pubkey_hash, pubkey_type):
    h = pack.IntType(160).pack(pubkey_hash)
    if pubkey_type == PUBKEY_TYPE_P2WPKH:
        return b'\x00\x14' + h
    if pubkey_type == PUBKEY_TYPE_P2SH:
        return b'\xa9\x14' + h + b'\x87'
    if pubkey_type == PUBKEY_TYPE_P2PKH:
        return b'\x76\xa9\x14' + h + b'\x88\xac'
    raise ValueError('unsupported pubkey_type %r' % (pubkey_type,))


def normalize_script_for_merged(s):
    if len(s) == 25 and s[:3] == b'\x76\xa9\x14' and s[23:] == b'\x88\xac':
        return s
    if len(s) == 22 and s[:2] == b'\x00\x14':
        return b'\x76\xa9\x14' + s[2:] + b'\x88\xac'
    if len(s) == 23 and s[:2] == b'\xa9\x14' and s[22:] == b'\x87':
        return s
    return b''


def pubkey_hash_to_script2_net(pubkey_hash, version, witver, net):
    # net needs ADDRESS_VERSION / ADDRESS_P2SH_VERSION / HUMAN_READABLE_PART
    return bitcoin_data.pubkey_hash_to_script2(pubkey_hash, version, witver, net)


def doge_address_script(addr):
    """Return DOGE scriptPubKey for a DOGE mainnet address or None."""
    try:
        ph, ver, witver = bitcoin_data.address_to_pubkey_hash(addr, DOGE_NET)
        if witver != -1:
            return None
        return pubkey_hash_script(ph, PUBKEY_TYPE_P2SH if ver == DOGE_NET.ADDRESS_P2SH_VERSION else PUBKEY_TYPE_P2PKH)
    except Exception:
        return None


def pubkey_hash_to_doge_address(pubkey_hash, pubkey_type):
    ver, witver = pubkey_type_to_version_witver(pubkey_type, DOGE_NET)
    return bitcoin_data.pubkey_hash_to_address(pubkey_hash, ver, witver, DOGE_NET)


# ---------------------------------------------------------------------------
# hash link helpers
# ---------------------------------------------------------------------------

def prefix_to_hash_link(prefix, const_ending=b''):
    if not prefix.endswith(const_ending):
        raise ValueError('prefix_to_hash_link: prefix does not end with const_ending')
    x = p2pool_data.sha256.sha256(prefix)
    return dict(state=x.state,
                extra_data=x.buf[:max(0, len(x.buf) - len(const_ending))],
                length=x.length // 8)


def check_hash_link(hash_link, data, const_ending=b''):
    extra_length = hash_link['length'] % 64
    if len(hash_link['extra_data']) != max(0, extra_length - len(const_ending)):
        raise ValueError('check_hash_link: extra_data length mismatch')
    extra = (hash_link['extra_data'] + const_ending)[
        len(hash_link['extra_data']) + len(const_ending) - extra_length:]
    if len(extra) != extra_length:
        raise ValueError('check_hash_link: extra length mismatch')
    inner = p2pool_data.sha256.sha256(
        data, (hash_link['state'], extra, 8 * hash_link['length'])).digest()
    return pack.IntType(256).unpack(hashlib.sha256(inner).digest())


# ---------------------------------------------------------------------------
# V36 PPLNS and merged weights
# ---------------------------------------------------------------------------

_WEIGHTS_CACHE = {}
_MERGED_WEIGHTS_CACHE = {}
_MPH_CACHE = {}


def _cache_put(cache, key, value, limit=12):
    if len(cache) >= limit:
        cache.clear()
    cache[key] = value


def decay_per(chain_len):
    half_life = max(chain_len // 4, 1)
    return DECAY_SCALE - (DECAY_SCALE * LN2_MICRO) // (1000000 * half_life)


def get_v36_decayed_weights(tracker, prev_hash, chain_len):
    """Parent-chain V36 PPLNS: exponential decay, scriptPubKey keys."""
    if prev_hash is None or chain_len <= 0:
        return {}, 0, 0
    key = (id(tracker), prev_hash, chain_len)
    got = _WEIGHTS_CACHE.get(key)
    if got is not None:
        return got
    chain = list(tracker.get_chain(prev_hash, chain_len))
    dp = decay_per(chain_len)
    fp = DECAY_SCALE
    weights = {}
    total = 0
    donation_weight = 0
    for sh in chain:
        att = bitcoin_data.target_to_average_attempts(sh.target)
        dec = (att * fp) >> DECAY_PRECISION
        don = sh.share_data['donation']
        scr = sh.new_script
        weights[scr] = weights.get(scr, 0) + dec * (65535 - don)
        total += dec * 65535
        donation_weight += dec * don
        fp = (fp * dp) >> DECAY_PRECISION
    res = (weights, total, donation_weight)
    _cache_put(_WEIGHTS_CACHE, key, res)
    return res


def get_merged_payout_weights(tracker, best_hash, chain_id, chain_len=None):
    """Flat V36 merged weights, resolved to merged scripts.

    Returns dict(script_weights, total_weight, donation_weight, accepted_total)
    matching c2pool ShareTracker::get_merged_payout_weights.
    """
    if best_hash is None:
        return dict(script_weights={}, total_weight=0, donation_weight=0,
                    accepted_total=0)
    if chain_len is None:
        h = tracker.get_height(best_hash)
        chain_len = min(h, tracker.net.REAL_CHAIN_LENGTH)
    if chain_len <= 0:
        return dict(script_weights={}, total_weight=0, donation_weight=0,
                    accepted_total=0)
    key = (id(tracker), best_hash, chain_len, chain_id)
    got = _MERGED_WEIGHTS_CACHE.get(key)
    if got is not None:
        return got
    chain = list(tracker.get_chain(best_hash, chain_len))
    total = 0
    donation_weight = 0
    resolved = {}
    for sh in chain:
        if getattr(sh, 'desired_version', 36) < 36:
            continue
        att = bitcoin_data.target_to_average_attempts(sh.target)
        don = sh.share_data['donation']
        total += att * 65535
        donation_weight += att * don
        w = att * (65535 - don)
        script_ = None
        addrs = getattr(sh, 'merged_addresses', None) or []
        for ent in addrs:
            if int(ent.get('chain_id', -1)) == chain_id:
                script_ = ent.get('script')
                break
        if script_ is None:
            script_ = normalize_script_for_merged(sh.new_script)
        if not script_:
            continue
        resolved[script_] = resolved.get(script_, 0) + w
    accepted = sum(resolved.values())
    res = dict(script_weights=resolved, total_weight=total,
               donation_weight=donation_weight, accepted_total=accepted)
    _cache_put(_MERGED_WEIGHTS_CACHE, key, res)
    return res


def merged_payouts_from_weights(w, subsidy, donation_script):
    """c2pool ShareTracker::merged_payouts_from_weights."""
    total = w['total_weight']
    donation_weight = w['donation_weight']
    accepted = w['accepted_total']
    resolved = w['script_weights']
    result = {}
    if not total or not subsidy:
        return result
    donation_amount = subsidy * donation_weight // total if donation_weight else 0
    miners_reward = subsidy - donation_amount
    total_distributed = 0
    for script_, weight in resolved.items():
        amount = miners_reward * weight // accepted if accepted else 0
        if amount > 0:
            result[script_] = result.get(script_, 0) + amount
            total_distributed += amount
    remainder = miners_reward - total_distributed if total_distributed <= miners_reward else 0
    final_donation = donation_amount + remainder
    if final_donation < 1 and subsidy > 0 and result:
        largest = max(result.keys(), key=lambda k: (result[k], k))
        if result[largest] > 0:
            result[largest] -= 1
            final_donation += 1
        if result[largest] == 0:
            del result[largest]
    result[donation_script] = result.get(donation_script, 0) + final_donation
    return result


def canonical_merged_payees(result, donation_script, fold=()):
    """Exclude donation / folded scripts, return sorted payees + donation."""
    donation = 0
    payees = []
    for script_, amount in result.items():
        if script_ == donation_script or script_ in fold:
            donation += amount
        elif amount >= 1:
            payees.append((script_, amount))
    payees.sort(key=lambda x: x[0])
    return payees, donation


def merged_height_push(height):
    if 1 <= height <= 16:
        return bytes([0x50 + height])
    v = bytearray()
    h = height
    while h > 0:
        v.append(h & 0xff)
        h >>= 8
    if v and (v[-1] & 0x80):
        v.append(0)
    return bytes([len(v)]) + bytes(v)


def canonical_merged_script_sig(height):
    return merged_height_push(height) + b'/P2Pool v36/'


def build_canonical_merged_coinbase(w, coinbase_value, block_height,
                                   coinbase_script=None,
                                   donation_script=COMBINED_DONATION_SCRIPT,
                                   fold=()):
    res = merged_payouts_from_weights(w, coinbase_value, donation_script)
    payees, donation = canonical_merged_payees(res, donation_script, fold)
    sig = (coinbase_script if coinbase_script
           else canonical_merged_script_sig(block_height))
    return build_merged_coinbase_tx(sig, payees, donation, donation_script)


def build_merged_coinbase_tx(script_sig, payees, donation, donation_script):
    text = b'P2Pool merged mining'
    tx_outs = []
    for s, amt in payees:
        tx_outs.append(dict(value=amt, script=s))
    tx_outs.append(dict(value=0, script=b'\x6a' + bytes([len(text)]) + text))
    tx_outs.append(dict(value=donation, script=donation_script))
    tx = dict(
        version=1,
        tx_ins=[dict(previous_output=None, sequence=None, script=script_sig)],
        tx_outs=tx_outs,
        lock_time=0,
    )
    raw = bitcoin_data.tx_type.pack(tx)
    return tx, raw, bitcoin_data.hash256(raw)


def compute_merged_payout_hash(tracker, prev_hash, block_target=None):
    """c2pool ShareTracker::compute_merged_payout_hash."""
    if prev_hash is None or prev_hash not in tracker.items:
        return None
    height = tracker.get_height(prev_hash)
    if height == 0:
        return None
    chain_len = min(height, tracker.net.REAL_CHAIN_LENGTH)
    key = (id(tracker), prev_hash, chain_len)
    got = _MPH_CACHE.get(key)
    if got is not None:
        return got
    weights = {}
    total = 0
    donation_weight = 0
    for sh in tracker.get_chain(prev_hash, chain_len):
        if getattr(sh, 'desired_version', 36) < 36:
            continue
        att = bitcoin_data.target_to_average_attempts(sh.target)
        don = sh.share_data['donation']
        total += att * 65535
        donation_weight += att * don
        scr = sh.new_script
        weights[scr] = weights.get(scr, 0) + att * (65535 - don)
    if not weights or total == 0:
        res = None
    else:
        hex_weights = {}
        for s, w in weights.items():
            hx = binascii.hexlify(s).decode('ascii')
            hex_weights[hx] = hex_weights.get(hx, 0) + w
        payload = '|'.join('%s:%d' % (hx, hex_weights[hx])
                           for hx in sorted(hex_weights))
        payload += '|T:%d|D:%d' % (total, donation_weight)
        res = bitcoin_data.hash256(payload.encode('ascii'))
    _cache_put(_MPH_CACHE, key, res)
    return res


def build_merged_block_from_template(template, tracker, best_share_hash,
                                     chain_id=DOGE_CHAIN_ID):
    """Build one V36 merged Dogecoin child block from a Dogecoin GBT template."""
    if int(chain_id) != DOGE_CHAIN_ID:
        raise ValueError('only Dogecoin (chain id 98) merged blocks are supported')
    height = int(template['height'])
    coinbasevalue = int(template['coinbasevalue'])
    w = get_merged_payout_weights(tracker, best_share_hash, chain_id)
    coinbase_tx, coinbase_raw, coinbase_txid = build_canonical_merged_coinbase(
        w, coinbasevalue, height)
    tx_raws = []
    tx_hashes = []
    for txd in template.get('transactions', []) or []:
        raw = bytes.fromhex(txd['data']) if isinstance(txd, dict) and 'data' in txd else bytes(txd)
        tx_raws.append(raw)
        tx_hashes.append(bitcoin_data.hash256(raw))
    all_hashes = [coinbase_txid] + tx_hashes
    merkle_root = bitcoin_data.merkle_hash(all_hashes)
    coinbase_link = bitcoin_data.calculate_merkle_link(all_hashes, 0)
    version = ((int(template['version']) & 0xffff) | (int(chain_id) << 16) | 0x100)
    header = dict(
        version=version,
        previous_block=int(template['previousblockhash'], 16) if template.get('previousblockhash') else 0,
        merkle_root=merkle_root,
        timestamp=int(template['curtime']),
        bits=bitcoin_data.FloatingIntegerType().unpack(bytes.fromhex(template['bits'])[::-1]),
        nonce=0,
    )
    header_bytes = bitcoin_data.block_header_type.pack(header)
    block_hash = bitcoin_data.hash256(header_bytes)
    info = dict(
        chain_id=int(chain_id),
        coinbase_value=coinbasevalue,
        block_height=height,
        block_header=header_bytes,
        coinbase_merkle_link=coinbase_link,
        coinbase_script=coinbase_tx['tx_ins'][0]['script'],
    )
    tgt = template.get('auxpow', {}).get('target') or template.get('target')
    target = int(tgt, 16) if isinstance(tgt, str) else int(tgt)
    return dict(
        chain_id=int(chain_id),
        template=template,
        wallet_target=target,
        target=target,
        block_hash=block_hash,
        header=header,
        header_bytes=header_bytes,
        coinbase_tx=coinbase_tx,
        coinbase_raw=coinbase_raw,
        coinbase_txid=coinbase_txid,
        coinbase_merkle_link=coinbase_link,
        tx_raws=tx_raws,
        info=info,
    )


def build_aux_commitment(mme_entries):
    """Fill aux tree fields and return the 44-byte mm_data push payload."""
    if not mme_entries:
        return b''
    ids = [e['chain_id'] for e in mme_entries]
    size, slots = p2pool_aux_tree(ids)
    if size == 0 or size > 4096:
        raise ValueError('merged aux tree too large for chains %r' % (ids,))
    hashes = [0] * size
    for e in mme_entries:
        pos = slots[e['chain_id']]
        hashes[pos] = e['block_hash']
        e['aux_index'] = pos
        e['aux_hashes'] = hashes
    layer = list(hashes)
    while len(layer) > 1:
        layer = [bitcoin_data.hash256(
                    pack.IntType(256).pack(layer[k * 2]) +
                    pack.IntType(256).pack(layer[k * 2 + 1]))
                 for k in range(len(layer) // 2)]
    root = layer[0]
    for e in mme_entries:
        e['aux_merkle_link'] = bitcoin_data.calculate_merkle_link(
            hashes, e['aux_index'])
        e['aux_merkle_root'] = root
    return (b'\xfa\xbemm'
            + pack.IntType(256, 'big').pack(root)
            + pack.IntType(32).pack(size)
            + pack.IntType(32).pack(0))


# ---------------------------------------------------------------------------
# AuxPoW commitment / merged coinbase verification
# ---------------------------------------------------------------------------

def p2pool_aux_tree(ids):
    distinct = sorted(set(ids))
    for i in range(0, 31):
        size = 1 << i
        if size < len(distinct):
            continue
        slots = {}
        used = set()
        ok = True
        for cid in distinct:
            pos = (1103515245 * cid + 1103515245 * 12345 + 12345) % size
            if pos in used:
                ok = False
                break
            used.add(pos)
            slots[cid] = pos
        if ok:
            return size, slots
    return 0, {}


def check_merged_aux_commitment(carried, aux_root, aux_size):
    ids = []
    seen = set()
    for cid, header in carried:
        if cid in seen:
            return 'merged_coinbase_info lists chain %d twice' % cid
        seen.add(cid)
        ids.append(cid)
    if len(ids) <= 1 and aux_size == 1:
        return ''
    slots_size, slots = p2pool_aux_tree(ids)
    if slots_size == 0 or slots_size > 4096:
        return 'merged aux tree too large'
    if aux_size != slots_size:
        return 'merged aux tree size mismatch: expected %d got %d' % (slots_size, aux_size)
    layer = [0] * slots_size
    for cid, header in carried:
        if len(header) != 80:
            return 'merged block header too short'
        layer[slots[cid]] = bitcoin_data.hash256(header)
    while len(layer) > 1:
        layer = [bitcoin_data.hash256(
                    pack.IntType(256).pack(layer[k * 2]) +
                    pack.IntType(256).pack(layer[k * 2 + 1]))
                 for k in range(len(layer) // 2)]
    if layer[0] != aux_root:
        return 'merged aux root mismatch'
    return ''


def _merged_coinbase_problem(w, info):
    hdr = info['block_header']
    if len(hdr) < 80:
        return 'merged block header too short'
    header_root = pack.IntType(256).unpack(hdr[36:68])
    sig = info.get('coinbase_script') or canonical_merged_script_sig(info['block_height'])
    # c2pool accepts either the combined P2SH donation or the single P2PKH one
    for donation_script, fold in (
            (COMBINED_DONATION_SCRIPT, ()),
            (SINGLE_P2PKH_DONATION_SCRIPT, (COMBINED_DONATION_SCRIPT,))):
        tx, raw, txid = build_canonical_merged_coinbase(
            w, info['coinbase_value'], info['block_height'], sig,
            donation_script, fold)
        try:
            root = bitcoin_data.check_merkle_link(txid, info['coinbase_merkle_link'])
        except Exception as e:
            return 'merged coinbase merkle link: %s' % (e,)
        if root == header_root:
            return ''
    return ('merged coinbase for chain %d is not the PPLNS coinbase '
            '(header merkle root %064x)' % (info['chain_id'], header_root))


def _coinbase_may_hold_unmarked(sig):
    for p in range(0, min(20, max(0, len(sig) - 40)) + 1):
        n = (sig[p + 32] | (sig[p + 33] << 8) | (sig[p + 34] << 16)
             | (sig[p + 35] << 24))
        if n != 0 and (n & (n - 1)) == 0 and n <= (1 << 30):
            return True
    return False


def verify_merged_coinbase_commitment(share, tracker, net):
    info_list = share.share_info.get('merged_coinbase_info') or []
    coinbase = share.share_data['coinbase']
    marker = b'\xfa\xbe\x6d\x6d'

    if not info_list:
        if share.VERSION >= VERSION_V3601:
            if marker in coinbase:
                raise ValueError('coinbase commits to merged blocks but the share carries none')
            if _coinbase_may_hold_unmarked(coinbase):
                raise ValueError('coinbase has the shape of an unmarked merged commitment')
        return

    mm_pos = coinbase.find(marker)
    if mm_pos < 0:
        raise ValueError('merged_coinbase_info present but no mm_data marker in coinbase')
    mm = coinbase[mm_pos + 4:]
    if len(mm) < 40:
        raise ValueError('mm_data too short in coinbase')
    aux_root = pack.IntType(256, 'big').unpack(mm[:32])
    aux_size = pack.IntType(32).unpack(mm[32:36])

    if share.VERSION >= VERSION_V3601:
        why = check_merged_aux_commitment(
            [(i['chain_id'], i['block_header']) for i in info_list],
            aux_root, aux_size)
        if why:
            raise ValueError('merged aux commitment: ' + why)

    prev = share.share_data.get('previous_share_hash')
    if prev is None or prev not in tracker.items:
        return
    height = tracker.get_height(prev)
    if height < net.REAL_CHAIN_LENGTH:
        return

    for info in info_list:
        cid = info['chain_id']
        hdr = info['block_header']
        if len(hdr) < 80:
            raise ValueError('merged block header too short')
        block_hash = bitcoin_data.hash256(hdr)
        if aux_size == 1 and block_hash != aux_root:
            raise ValueError('merged block hash != aux_merkle_root for chain %d' % cid)
        hdr_chain = int.from_bytes(hdr[:4], 'little') >> 16
        if hdr_chain != cid:
            raise ValueError('merged block header chain id %d != %d' % (hdr_chain, cid))
        # Only Dogecoin merged coinbases are consensus-checked here; other
        # auxiliary chains are accepted on the aux tree commitment alone.
        if cid != DOGE_CHAIN_ID:
            continue
        w = get_merged_payout_weights(tracker, prev, cid)
        if not w['total_weight']:
            continue
        why = _merged_coinbase_problem(w, info)
        if why:
            raise ValueError(why)


# ---------------------------------------------------------------------------
# share class
# ---------------------------------------------------------------------------

class LtcMergedShareBase(object):
    VERSION = VERSION_V3601
    VOTING_VERSION = 36
    SUCCESSOR = None
    MINIMUM_PROTOCOL_VERSION = 3601

    small_block_header_type = small_block_header_type
    gentx_before_refhash = GENTX_BEFORE_REFHASH
    gentx_size = 50000
    gentx_weight = 200000

    @classmethod
    def get_dynamic_types(cls, net):
        return _TYPES

    @classmethod
    def get_gentx_before_refhash(cls, net):
        return GENTX_BEFORE_REFHASH

    @classmethod
    def get_ref_hash(cls, net, share_info, ref_merkle_link, message_data=None, **kwargs):
        if message_data is None:
            message_data = b''
        ref_dict = dict(identifier=net.IDENTIFIER, share_info=share_info,
                        message_data=message_data)
        packed = cls.get_dynamic_types(net)['ref_type'].pack(ref_dict)
        h = bitcoin_data.check_merkle_link(
            bitcoin_data.hash256(packed), ref_merkle_link)
        return pack.IntType(256).pack(h)

    @staticmethod
    def _get_txid_pair(tx):
        if isinstance(tx, dict) and 'data' in tx:
            return bitcoin_data.hex_to_hash(tx['txid']), bitcoin_data.hex_to_hash(tx['hash'])
        return bitcoin_data.get_txid(tx), bitcoin_data.hash256(bitcoin_data.tx_type.pack(tx))

    @classmethod
    def build_tx_plan(cls, desired_other_transaction_hashes_and_fees, known_txs, net):
        return p2pool_data.BaseShare.build_tx_plan.__func__(
            cls, desired_other_transaction_hashes_and_fees, known_txs, net)

    @classmethod
    def _normalize_merged_addresses(cls, merged_addresses):
        out = []
        for ent in merged_addresses or []:
            out.append(dict(chain_id=int(ent['chain_id']),
                            script=bytes(ent['script'])))
        return out

    @classmethod
    def _normalize_merged_coinbase_info(cls, info_list):
        out = []
        for ent in info_list or []:
            link = ent.get('coinbase_merkle_link') or {'branch': [], 'index': 0}
            hdr = ent.get('block_header', ent.get('block_header_bytes'))
            out.append(dict(
                chain_id=int(ent['chain_id']),
                coinbase_value=int(ent['coinbase_value']),
                block_height=int(ent['block_height']),
                block_header=bytes(hdr),
                coinbase_merkle_link=dict(
                    branch=[int(x) for x in (link.get('branch') or [])],
                    index=0),
                coinbase_script=bytes(ent.get('coinbase_script') or b''),
            ))
        return out

    @classmethod
    def generate_transaction(cls, tracker, share_data, block_target,
                             desired_timestamp, desired_target, ref_merkle_link,
                             desired_other_transaction_hashes_and_fees, net,
                             known_txs=None, last_txout_nonce=0,
                             base_subsidy=None, segwit_data=None, tx_plan=None,
                             merged_addresses=None, merged_coinbase_info=None,
                             message_data=None, v36_active=True, **kwargs):
        share_data = dict(share_data)
        prev_hash = share_data['previous_share_hash']
        previous_share = tracker.items.get(prev_hash) if prev_hash is not None else None
        height, last = tracker.get_height_and_last(prev_hash)

        if height < net.TARGET_LOOKBEHIND:
            pre_target3 = net.MAX_TARGET
        else:
            attempts_per_second = p2pool_data.get_pool_attempts_per_second(
                tracker, prev_hash, net.TARGET_LOOKBEHIND, min_work=True,
                integer=True)
            pre_target = (2**256 // (net.SHARE_PERIOD * attempts_per_second) - 1
                          if attempts_per_second else 2**256 - 1)
            clamp_ref = previous_share.max_target if previous_share is not None else net.MAX_TARGET
            if previous_share is not None:
                dt = max(0, desired_timestamp - previous_share.timestamp)
                threshold = net.SHARE_PERIOD * 20
                if dt > threshold:
                    half_life = net.SHARE_PERIOD * 10
                    excess = dt - threshold
                    halvings = excess // half_life
                    remainder = excess % half_life
                    eased = previous_share.max_target << int(halvings)
                    eased = (eased * (half_life + remainder)) // half_life
                    clamp_ref = min(eased, net.MAX_TARGET)
            pre_target2 = math.clip(pre_target, (clamp_ref * 9 // 10, clamp_ref * 11 // 10))
            pre_target3 = math.clip(pre_target2, (net.MIN_TARGET, net.MAX_TARGET))
        max_bits = bitcoin_data.FloatingInteger.from_target_upper_bound(pre_target3)
        bits = bitcoin_data.FloatingInteger.from_target_upper_bound(
            math.clip(desired_target, (pre_target3 // 30, pre_target3)))

        # transaction selection / subsidy
        if tx_plan is None:
            if desired_other_transaction_hashes_and_fees and known_txs is not None:
                tx_plan = cls.build_tx_plan(
                    desired_other_transaction_hashes_and_fees, known_txs, net)
            else:
                tx_plan = dict(other_transaction_hashes=[], new_transaction_hashes=[],
                               transaction_hash_refs=[], new_transaction_size=0,
                               new_transaction_weight=0,
                               all_transaction_real_size=0,
                               all_transaction_weight=0,
                               all_transaction_stripped_size=0,
                               removed_has_none=False, removed_fees_sum=0,
                               definite_fees=0, segwit_data=segwit_data)
        other_transaction_hashes = list(tx_plan['other_transaction_hashes'])
        if not tx_plan['removed_has_none']:
            subsidy = share_data['subsidy'] - tx_plan['removed_fees_sum']
        else:
            if base_subsidy is None:
                raise ValueError('base_subsidy is None')
            subsidy = base_subsidy + tx_plan['definite_fees']

        # pubkey hash/type
        if 'pubkey_hash' not in share_data or share_data.get('pubkey_hash') is None:
            addr = share_data.get('address')
            if isinstance(addr, bytes):
                addr = addr.decode('ascii')
            ph, ver, witver = bitcoin_data.address_to_pubkey_hash(addr, net.PARENT)
            share_data['pubkey_hash'] = ph
            share_data['pubkey_type'] = get_pubkey_type(ver, witver, net.PARENT)
        pubkey_hash = int(share_data['pubkey_hash'])
        pubkey_type = int(share_data.get('pubkey_type', 0) or 0)

        # segwit data
        if tx_plan.get('segwit_data') is not None:
            segwit_data = tx_plan['segwit_data']
        if segwit_data is None:
            # compute from tx set when known
            if known_txs is not None:
                share_txs = [(known_txs[h],) + cls._get_txid_pair(known_txs[h]) + (h,)
                             for h in other_transaction_hashes]
                segwit_data = dict(
                    txid_merkle_link=bitcoin_data.calculate_merkle_link(
                        [None] + [tx[1] for tx in share_txs], 0),
                    wtxid_merkle_root=bitcoin_data.merkle_hash(
                        [0] + [tx[2] for tx in share_txs]))
            else:
                segwit_data = dict(
                    txid_merkle_link=dict(branch=[], index=0),
                    wtxid_merkle_root=0)

        # V36 parent PPLNS
        if previous_share is not None:
            chain_len = min(tracker.get_height(prev_hash), net.REAL_CHAIN_LENGTH)
            weights, total_weight, donation_weight = get_v36_decayed_weights(
                tracker, prev_hash, chain_len)
        else:
            weights, total_weight, donation_weight = {}, 0, 0

        amounts = {}
        if total_weight:
            for scr, w in weights.items():
                amt = subsidy * w // total_weight
                if amt > 0:
                    amounts[scr] = amt
            total_donation = subsidy - sum(amounts.values())
            if total_donation < 0:
                total_donation = 0
            if total_donation < 1 and subsidy > 0 and amounts:
                largest = max(amounts.keys(), key=lambda k: (amounts[k], k))
                if amounts[largest] > 0:
                    amounts[largest] -= 1
                    if amounts[largest] == 0:
                        del amounts[largest]
                    total_donation = subsidy - sum(amounts.values())
            amounts[COMBINED_DONATION_SCRIPT] = amounts.get(
                COMBINED_DONATION_SCRIPT, 0) + total_donation
        else:
            if subsidy > 0:
                amounts[COMBINED_DONATION_SCRIPT] = subsidy

        # F11: exclude both donation scripts from per-miner dests (fold into donation)
        donation_total = amounts.pop(COMBINED_DONATION_SCRIPT, 0)
        if DONATION_SCRIPT in amounts:
            donation_total += amounts.pop(DONATION_SCRIPT, 0)
        dests = sorted(
            ((amt, scr) for scr, amt in amounts.items() if amt > 0),
            key=lambda x: (x[0], x[1]))[-4000:]
        payouts = [dict(value=amt, script=scr) for amt, scr in dests]
        payouts.append(dict(value=donation_total, script=COMBINED_DONATION_SCRIPT))

        timestamp = (max(desired_timestamp, previous_share.timestamp + 1)
                     if previous_share is not None else desired_timestamp)
        absheight = ((previous_share.absheight if previous_share is not None else 0) + 1) % 2**32
        abswork = ((previous_share.abswork if previous_share is not None else 0)
                   + bitcoin_data.target_to_average_attempts(bits.target)) % 2**64
        far_share_hash = None if (last is None and height < 99) else tracker.get_nth_parent_hash(prev_hash, 99)

        sd = dict(
            previous_share_hash=prev_hash,
            coinbase=share_data['coinbase'],
            nonce=int(share_data['nonce']),
            pubkey_hash=pubkey_hash,
            pubkey_type=pubkey_type,
            subsidy=int(subsidy),
            donation=int(share_data['donation']),
            stale_info=share_data['stale_info'],
            desired_version=int(share_data['desired_version']),
        )
        maddrs = cls._normalize_merged_addresses(merged_addresses)
        mcinfo = cls._normalize_merged_coinbase_info(merged_coinbase_info)
        mph = compute_merged_payout_hash(tracker, prev_hash, block_target)
        if not mph:
            mph = None
        share_info = dict(
            share_data=sd,
            segwit_data=dict(
                txid_merkle_link=dict(
                    branch=[int(x) for x in segwit_data['txid_merkle_link'].get('branch') or []],
                    index=0),
                wtxid_merkle_root=int(segwit_data['wtxid_merkle_root'])),
            merged_addresses=maddrs,
            far_share_hash=far_share_hash,
            max_bits=max_bits,
            bits=bits,
            timestamp=timestamp,
            absheight=absheight,
            abswork=abswork,
            merged_coinbase_info=mcinfo,
            merged_payout_hash=mph,
        )
        msg = message_data if message_data is not None else b''
        if isinstance(msg, str):
            msg = msg.encode('utf-8')
        ref_hash_bytes = cls.get_ref_hash(net, share_info, ref_merkle_link, message_data=msg)

        witness_reserved = b'[P2Pool]' * 4
        witness_commitment = bitcoin_data.get_witness_commitment_hash(
            segwit_data['wtxid_merkle_root'], pack.IntType(256).unpack(witness_reserved))
        tx_outs = [dict(value=0, script=b'\x6a\x24\xaa\x21\xa9\xed'
                        + pack.IntType(256).pack(witness_commitment))]
        tx_outs += payouts
        tx_outs.append(dict(value=0, script=b'\x6a\x28' + ref_hash_bytes
                            + pack.IntType(64).pack(last_txout_nonce)))
        gentx = dict(version=1,
                     tx_ins=[dict(previous_output=None, sequence=None,
                                  script=sd['coinbase'])],
                     tx_outs=tx_outs,
                     lock_time=0,
                     marker=0, flag=1, witness=[[witness_reserved]])
        stripped = bitcoin_data.tx_id_type.pack(gentx)
        prefix = stripped[:-32 - 8 - 4]
        hash_link = prefix_to_hash_link(prefix, GENTX_BEFORE_REFHASH)
        merkle_link = bitcoin_data.calculate_merkle_link(
            [None] + other_transaction_hashes, 0)

        def get_share(header, last_txout_nonce=last_txout_nonce):
            min_header = dict(header)
            min_header.pop('merkle_root', None)
            contents = dict(
                min_header=min_header,
                share_info=share_info,
                ref_merkle_link=dict(branch=[], index=0),
                last_txout_nonce=last_txout_nonce,
                hash_link=hash_link,
                merkle_link=merkle_link,
                message_data=msg,
            )
            share = cls(net, None, contents)
            if share.header != header:
                raise ValueError('share header does not match expected header')
            return share

        return share_info, gentx, other_transaction_hashes, get_share

    def __init__(self, net, peer_addr, contents):
        self.net = net
        self.peer_addr = peer_addr
        self.contents = contents
        self.share_info = contents['share_info']
        self.share_data = self.share_info['share_data']
        # normalize None sentinels / missing lists
        self.share_info['merged_addresses'] = self.share_info.get('merged_addresses') or []
        self.share_info['merged_coinbase_info'] = self.share_info.get('merged_coinbase_info') or []
        if self.share_data.get('address') is None:
            pass
        if isinstance(self.share_data.get('address'), bytes):
            self.share_data['address'] = self.share_data['address'].decode('ascii')
        self.merged_addresses = self.share_info['merged_addresses']
        self.merged_coinbase_info = self.share_info['merged_coinbase_info']
        self.merged_payout_hash = self.share_info.get('merged_payout_hash') or 0
        self._message_data = contents.get('message_data') or b''
        self.min_header = contents['min_header']
        self.hash_link = contents['hash_link']
        self.merkle_link = contents['merkle_link']

        if not (2 <= len(self.share_data['coinbase']) <= 100):
            raise ValueError('bad coinbase size! %i bytes' % len(self.share_data['coinbase']))
        if len(self.merkle_link.get('branch', [])) > 16:
            raise ValueError('merkle branch too long')
        if len((self.share_info.get('segwit_data') or {}).get('txid_merkle_link', {}).get('branch', [])) > 16:
            raise ValueError('segwit txid merkle branch too long')
        if len(self.contents.get('ref_merkle_link', {}).get('branch', [])) > 16:
            raise ValueError('ref merkle branch too long')
        if self.contents.get('ref_merkle_link', {}).get('branch'):
            pass
        if len(self._message_data) > 561:
            raise ValueError('message_data too long')
        if self.share_data['pubkey_type'] not in (0, 1, 2):
            raise ValueError('unsupported pubkey_type')

        ph = int(self.share_data['pubkey_hash'])
        pt = int(self.share_data['pubkey_type'])
        self.pubkey_hash = ph
        self.pubkey_type = pt
        self.new_script = pubkey_hash_script(ph, pt)
        _ver, _wv = pubkey_type_to_version_witver(pt, net.PARENT)
        try:
            self.address = bitcoin_data.pubkey_hash_to_address(ph, _ver, _wv, net.PARENT)
        except Exception:
            self.address = '%040x' % ph
        self.desired_version = int(self.share_data['desired_version'])
        self.absheight = int(self.share_info['absheight'])
        self.abswork = int(self.share_info['abswork'])
        self.max_target = self.share_info['max_bits'].target
        self.target = self.share_info['bits'].target
        self.timestamp = int(self.share_info['timestamp'])
        self.previous_hash = self.share_data['previous_share_hash']
        self.naughty = 0
        self.new_transaction_hashes = []

        self.share_info['segwit_data'] = self.share_info.get('segwit_data') or {
            'txid_merkle_link': dict(branch=[], index=0),
            'wtxid_merkle_root': 0}

        ref_bytes = self.get_ref_hash(net, self.share_info,
                                      contents['ref_merkle_link'],
                                      message_data=self._message_data)
        self.gentx_hash = check_hash_link(
            self.hash_link,
            ref_bytes + pack.IntType(64).pack(contents['last_txout_nonce'])
            + pack.IntType(32).pack(0),
            GENTX_BEFORE_REFHASH)
        merkle_root = bitcoin_data.check_merkle_link(
            self.gentx_hash,
            self.share_info['segwit_data']['txid_merkle_link'])
        self.header = dict(self.min_header, merkle_root=merkle_root)
        self.pow_hash = net.PARENT.POW_FUNC(bitcoin_data.block_header_type.pack(self.header))
        self.hash = self.header_hash = bitcoin_data.hash256(
            bitcoin_data.block_header_type.pack(self.header))

        if self.target > net.MAX_TARGET:
            raise ValueError('share target invalid')
        if self.target > self.max_target:
            raise ValueError('share target exceeds max_target')
        if self.pow_hash > self.target:
            raise ValueError('share PoW invalid')
        self.time_seen = time.time()

    def __repr__(self):
        return '%s(%r, %r, %r)' % (type(self).__name__, self.net,
                                   self.peer_addr, self.contents)

    def as_share(self):
        return dict(type=self.VERSION,
                    contents=self.get_dynamic_types(self.net)['share_type'].pack(self.contents))

    def iter_transaction_hash_refs(self):
        return []

    def get_other_tx_hashes(self, tracker):
        return []

    def _get_other_txs(self, tracker, known_txs):
        return []

    def as_block(self, tracker, known_txs):
        try:
            gentx = self.check(tracker)
        except Exception:
            return None
        return dict(header=self.header, txs=[gentx])

    def check(self, tracker, known_txs=None, block_abs_height_func=None, feecache=None):
        now = time.time()
        if self.timestamp > now + 600:
            raise ValueError('share timestamp is too far in the future')
        if self.VERSION >= VERSION_V3601:
            if self.timestamp < FLAG_DAY_TIME:
                raise ValueError('share version 3601 before flag day')
        else:
            if self.timestamp >= FLAG_DAY_TIME:
                raise ValueError('share version %d at or after 3601 flag day' %
                                 self.VERSION)

        prev = None
        if self.previous_hash is not None:
            prev = tracker.items.get(self.previous_hash)
            if prev is None:
                raise ValueError('previous share missing')
            if prev.VERSION >= VERSION_V3601 and self.VERSION < VERSION_V3601:
                raise ValueError('share version %d after a 3601 parent' % self.VERSION)

        prev_hash = self.share_data['previous_share_hash']
        share_info, gentx, other_tx_hashes, get_share = self.generate_transaction(
            tracker=tracker,
            share_data=dict(self.share_data),
            block_target=self.header['bits'].target,
            desired_timestamp=self.share_info['timestamp'],
            desired_target=self.share_info['bits'].target,
            ref_merkle_link=self.contents['ref_merkle_link'],
            desired_other_transaction_hashes_and_fees=[],
            net=self.net,
            known_txs=None,
            last_txout_nonce=self.contents['last_txout_nonce'],
            segwit_data=self.share_info['segwit_data'],
            merged_addresses=self.share_info.get('merged_addresses'),
            merged_coinbase_info=self.share_info.get('merged_coinbase_info'),
            message_data=self._message_data,
        )
        if share_info != self.share_info:
            raise ValueError('share_info invalid')
        txid = bitcoin_data.get_txid(gentx)
        if txid != self.gentx_hash:
            raise ValueError("gentx doesn't match hash_link")
        prefix = bitcoin_data.tx_id_type.pack(gentx)[:-32 - 8 - 4]
        if prefix_to_hash_link(prefix, GENTX_BEFORE_REFHASH) != self.hash_link:
            raise ValueError('v36 gentx prefix mismatch')

        expected_mph = compute_merged_payout_hash(tracker, prev_hash)
        if expected_mph:
            if not self.merged_payout_hash:
                raise ValueError('merged_payout_hash missing')
            if self.merged_payout_hash != expected_mph:
                raise ValueError('merged_payout_hash mismatch')

        verify_merged_coinbase_commitment(self, tracker, self.net)

        if self.share_data.get('previous_share_hash'):
            parent = tracker.items[self.share_data['previous_share_hash']]
            if parent.naughty:
                self.naughty = 1 + parent.naughty
                if self.naughty > 6:
                    self.naughty = 0

        self.gentx = gentx
        self.gentx_size = len(bitcoin_data.tx_id_type.pack(gentx))
        self.gentx_weight = len(bitcoin_data.tx_type.pack(gentx)) + 3 * self.gentx_size
        type(self).gentx_size = self.gentx_size
        type(self).gentx_weight = self.gentx_weight
        _diff = self.net.PARENT.DUMB_SCRYPT_DIFF * float(
            bitcoin_data.target_to_difficulty(self.target))
        print("Received good share: diff=%.2e hash=%064x miner=%s" % (
            _diff, self.hash, self.address))
        return gentx

    def should_punish_reason(self, previous_block, bits, tracker, known_txs):
        if self.pow_hash <= self.header['bits'].target:
            return -1, 'block solution'
        return False, None


class LtcMergedShare36(LtcMergedShareBase):
    VERSION = VERSION_V36
    MINIMUM_PROTOCOL_VERSION = 3600


class LtcMergedShare3601(LtcMergedShareBase):
    VERSION = VERSION_V3601
    MINIMUM_PROTOCOL_VERSION = 3601


def get_share_class(version):
    return {
        VERSION_V36: LtcMergedShare36,
        VERSION_V3601: LtcMergedShare3601,
    }.get(version)
