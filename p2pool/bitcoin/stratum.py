import os
import random
import socket
import sys
import time

from twisted.internet import protocol, reactor
from twisted.python import log

from p2pool.bitcoin import data as bitcoin_data, getwork
import binascii
from p2pool.util import expiring_dict, jsonrpc, pack


def clip(num, bot, top):
    return min(top, max(bot, num))


def _envfloat(name, default):
    try:
        return float(os.environ.get(name, default))
    except Exception:
        return default


def _envflag(name):
    return os.environ.get(name, '').strip().lower() in ('1', 'true', 'yes', 'on')


def _parse_sent_diff_mult_ua(envval):
    result = []
    for item in envval.split(','):
        item = item.strip()
        if not item:
            continue
        try:
            pattern, mult_str = item.rsplit(':', 1)
            result.append((pattern.strip().lower(), float(mult_str.strip())))
        except (ValueError, TypeError):
            print('STRATUM: ignoring malformed STRATUM_SENT_DIFF_MULT_UA entry: %r' % item)
    return result


# Upstream ac2b7d3: vardiff per-step clip. Default stays 2.0 (old behaviour);
# P2POOL_VARDIFF_CLIP=10 gives faster convergence on ASICs.
VARDIFF_CLIP = max(1.01, _envfloat('P2POOL_VARDIFF_CLIP', 2.0))

# ── Bitmain / strict-firmware compatibility toggles (all default to the
#    previous wire behaviour; read once at import; restart to change) ──────
# Initial pseudoshare difficulty overrides.  Values are in stratum difficulty
# units (same units sent in mining.set_difficulty).
FIXED_INITIAL_DIFF = _envfloat('STRATUM_FIXED_INITIAL_DIFF', 0.0)
MIN_INITIAL_DIFF   = _envfloat('STRATUM_MIN_INITIAL_DIFF', 0.0)
# AntPool-style idle downshift, only active together with FIXED_INITIAL_DIFF:
# if no submit has arrived within IDLE_DOWNSHIFT_SECONDS, divide the effective
# diff by IDLE_DOWNSHIFT_FACTOR (floor IDLE_DOWNSHIFT_FLOOR).  Default 0 = off.
IDLE_DOWNSHIFT_SECONDS = _envfloat('STRATUM_IDLE_DOWNSHIFT_SECONDS', 0.0)
IDLE_DOWNSHIFT_FACTOR  = max(1.001, _envfloat('STRATUM_IDLE_DOWNSHIFT_FACTOR', 4.0))
IDLE_DOWNSHIFT_FLOOR   = _envfloat('STRATUM_IDLE_DOWNSHIFT_FLOOR', 1024.0)
# Scale only the number sent in mining.set_difficulty (the pool's accepted
# target is unchanged).  Kept for fleets whose stock firmware has a different
# DIFF1 constant than p2pool; default 1.0 = no change.
SENT_DIFF_MULT = _envfloat('STRATUM_SENT_DIFF_MULT', 1.0)
SENT_DIFF_MULT_UA = _parse_sent_diff_mult_ua(
    os.environ.get('STRATUM_SENT_DIFF_MULT_UA', '').strip())
# Non-clean keepalive mining.notify.  0 = off.  Antminer D9 firmware drops a
# pool that sends no mining.notify for 60 s; S21+ stock is reported to time
# out around 300 s.  25-30 s is a safe fleet setting.
KEEPALIVE_NOTIFY_SEC = _envfloat('STRATUM_KEEPALIVE_NOTIFY_SEC', 0.0)
# BIP310/version-rolling interpretation of the 6th mining.submit parameter:
#   replace (default, BIP310 literal): (job & ~mask) | (bits & mask)
#   or      (ckpool, Bitmain-style "bits set by miner"): job | (bits & mask)
#   xor     (some ESP-Miner/bitaxe builds): job ^ (bits & mask)
VERSION_BITS_MODE = os.environ.get('STRATUM_VERSION_BITS_MODE', 'replace').strip().lower()
if VERSION_BITS_MODE not in ('replace', 'or', 'xor'):
    VERSION_BITS_MODE = 'replace'
DISABLE_ASICBOOST = _envflag('STRATUM_DISABLE_ASICBOOST')
RANDOM_JOBID = _envflag('STRATUM_RANDOM_JOBID')
try:
    POOL_VERSION_MASK = int(os.environ.get('STRATUM_VERSION_MASK', '1fffe000').strip(), 16) & 0xffffffff
except Exception:
    POOL_VERSION_MASK = 0x1fffe000


def _get_registry(wb):
    chain = []
    base = wb
    for _ in range(5):
        chain.append(base)
        reg = getattr(base, 'stratum_sessions', None)
        if reg is not None:
            return reg
        nxt = getattr(base, '_inner', None)
        if nxt is None:
            nxt = getattr(base, 'wb', None)
        if nxt is None or nxt is base:
            break
        base = nxt
    reg = {}
    chain[-1].stratum_sessions = reg
    return reg


class _ExtranonceService(object):
    # jsonrpc._handle() splits method names on '.', so
    # "mining.extranonce.subscribe" resolves as service 'mining' ->
    # service 'extranonce' -> method 'subscribe'.
    def __init__(self, parent):
        self._parent = parent

    def rpc_subscribe(self, *args):
        return self._parent.rpc_extranonce_subscribe(*args)


class StratumRPCMiningProvider(object):
    def __init__(self, wb, other, transport):
        self.pool_version_mask = POOL_VERSION_MASK
        self.svc_extranonce = _ExtranonceService(self)
        self.wb = wb
        self.other = other
        self.transport = transport
        self.miner_version = None
        self.username = None
        self.handler_map = expiring_dict.ExpiringDict(300)

        self.watch_id = self.wb.new_work_event.watch(self._send_work)
        self._retry_call = None

        # Handshake state: work is only emitted after both subscribe and
        # authorize.  This stops a new-share event in the milliseconds before
        # the handshake from pushing mining.notify to a strict firmware that
        # has not even sent mining.subscribe yet.
        self.subscribed = False
        self.authorized = False

        self.recent_shares = []
        self.target = None
        self.share_rate = wb.share_rate
        self.fixed_target = False
        self.desired_pseudoshare_target = None

        # Per-connection protocol state.
        self.negotiated_version_mask = None
        self._conn_sent_diff_mult = SENT_DIFF_MULT
        self._jobid_counter = 0
        self._last_notify_payload = None
        self._last_notify_jobid = None
        self.last_notify_time = None
        self._keepalive_call = None
        self._downshift_steps = 0
        self._downshift_call = None
        if KEEPALIVE_NOTIFY_SEC > 0:
            self._schedule_keepalive(KEEPALIVE_NOTIFY_SEC)

        # stratum session registry (feeds /stratum_stats, /connected_miners)
        self.session_id = id(self)
        try:
            self.ip = transport.getPeer().host if transport is not None else None
        except Exception:
            self.ip = None
        self.connected_at = time.time()
        self.submit_accepted = 0
        self.submit_rejected = 0
        self.last_share_time = None
        _get_registry(wb)[self.session_id] = dict(
            id=self.session_id, ip=self.ip, username=None, worker=None, address=None,
            connected_at=self.connected_at, difficulty=None, share_target=None,
            last_share_time=None, accepted=0, rejected=0, worker_names=set(),
        )

    def _reg_update(self, **kw):
        try:
            e = _get_registry(self.wb).get(self.session_id)
            if e is not None:
                e.update(kw)
        except Exception:
            pass

    # ── keepalive / downshift timers ───────────────────────────────────────
    def _schedule_keepalive(self, delay):
        if self._keepalive_call is not None and self._keepalive_call.active():
            return
        self._keepalive_call = reactor.callLater(delay, self._keepalive_tick)

    def _keepalive_tick(self):
        self._keepalive_call = None
        if KEEPALIVE_NOTIFY_SEC <= 0:
            return
        now = time.time()
        try:
            if (self.subscribed and self.authorized and self.last_notify_time is not None
                    and self._last_notify_payload is not None
                    and (now - self.last_notify_time) >= KEEPALIVE_NOTIFY_SEC):
                # Fresh work (new job_id + random coinbase nonce) instead of
                # replaying an identical notify.  Avalon cgminer 4.11.1
                # (A1346/A1366) re-mines the same header on an identical
                # repeat notify and re-submits the same shares ~25 s later,
                # which the pool rejects as duplicates (10-12% reject rate).
                self._send_work()
        except Exception:
            log.err(None, 'stratum keepalive:')
        if self._last_notify_payload is not None and self.last_notify_time is not None:
            remaining = KEEPALIVE_NOTIFY_SEC - (time.time() - self.last_notify_time)
            if remaining > 0:
                delay = max(1.0, min(KEEPALIVE_NOTIFY_SEC, remaining))
            else:
                delay = KEEPALIVE_NOTIFY_SEC
        else:
            delay = KEEPALIVE_NOTIFY_SEC
        self._schedule_keepalive(delay)

    def _schedule_downshift(self):
        if IDLE_DOWNSHIFT_SECONDS <= 0 or FIXED_INITIAL_DIFF <= 0:
            return
        if self._downshift_call is not None and self._downshift_call.active():
            return
        self._downshift_call = reactor.callLater(IDLE_DOWNSHIFT_SECONDS, self._downshift_diff)

    def _downshift_diff(self):
        self._downshift_call = None
        if (IDLE_DOWNSHIFT_SECONDS <= 0 or FIXED_INITIAL_DIFF <= 0
                or self.fixed_target or len(self.recent_shares) > 0):
            return
        next_diff = FIXED_INITIAL_DIFF / (IDLE_DOWNSHIFT_FACTOR ** (self._downshift_steps + 1))
        if next_diff < IDLE_DOWNSHIFT_FLOOR:
            return
        self._downshift_steps += 1
        try:
            self._send_work()
        except Exception:
            log.err(None, 'stratum downshift _send_work:')

    def _cancel_timers(self):
        if self._keepalive_call is not None and self._keepalive_call.active():
            try:
                self._keepalive_call.cancel()
            except Exception:
                pass
        self._keepalive_call = None
        if self._downshift_call is not None and self._downshift_call.active():
            try:
                self._downshift_call.cancel()
            except Exception:
                pass
        self._downshift_call = None

    # ── stratum methods (miner -> pool) ───────────────────────────────────
    def rpc_subscribe(self, miner_version=None, session_id=None, *args):
        self.miner_version = miner_version or ''
        self.subscribed = True
        if SENT_DIFF_MULT_UA:
            ua_lower = self.miner_version.lower()
            for pattern, mult in SENT_DIFF_MULT_UA:
                if pattern in ua_lower:
                    self._conn_sent_diff_mult = mult
                    break
        # One extranonce1 per TCP session.  Keep it stable on a duplicate
        # subscribe so jobs already issued on this connection remain valid.
        if not hasattr(self, 'xnonce1'):
            self.xnonce1 = "%x" % random.randrange(2**(8 * self.wb.COINBASE_XNONCE1_LENGTH))
            if len(self.xnonce1) < 2 * self.wb.COINBASE_XNONCE1_LENGTH:
                self.xnonce1 = ("0" * (2 * self.wb.COINBASE_XNONCE1_LENGTH - len(self.xnonce1))) + self.xnonce1
        # Standard (slush/NiceHash/ckpool/BIP-era) response: nested array of
        # (method, subscription-id) pairs.  cgminer's get_sessionid() and the
        # Bitmain S19/T17 parsers look up "mining.notify" by name, so order is
        # not significant, but the nested form is what strict firmware expects.
        result = [[
            ["mining.notify", self.xnonce1 + "1"],  # subscription details
            ["mining.set_difficulty", self.xnonce1 + "2"],
        ],
            self.xnonce1,  # extranonce1
            self.wb.COINBASE_NONCE_LENGTH - self.wb.COINBASE_XNONCE1_LENGTH,  # extranonce2_size
        ]
        if self.authorized:
            reactor.callLater(0, self._send_work)
        return result

    def rpc_authorize(self, username, password=None):
        if username is None:
            return False
        if not hasattr(self, 'authorized_user'):  # authorize can be called many times in one connection
            try:
                peer = self.transport.getPeer().host
            except Exception:
                peer = '?'
            print('\x1b[1;34;40m' + '>>>Authorize: %s from %s' % (username, peer) + '\x1b[0m')
            self.authorized_user = username
        self.username = str(username).strip()
        self.authorized = True

        try:
            self.user, self.address, self.desired_share_target, self.desired_pseudoshare_target = \
                self.wb.get_user_details(self.username, self.miner_version)
        except Exception:
            log.err(None, 'stratum authorize: get_user_details failed for %r' % (username,))
            self.authorized = False
            return False
        worker = ''
        u = self.username.split('+')[0].split('/')[0]
        if '_' in u:
            worker = u.split('_', 1)[1]
        elif '.' in u:
            worker = u.split('.', 1)[1]
        self._reg_update(username=self.username, address=self.address, worker=worker)
        if self.subscribed:
            reactor.callLater(0, self._send_work)
        return True

    def rpc_configure(self, extensions=None, extensionParameters=None):
        # BIP310 mining.configure.  extensions is a list of extension codes;
        # extensionParameters is a dict.  Both are optional in the wild.
        if not isinstance(extensions, (list, tuple)):
            extensions = []
        if not isinstance(extensionParameters, dict):
            extensionParameters = {}
        result = {}
        if 'version-rolling' in extensions:
            if DISABLE_ASICBOOST:
                result["version-rolling"] = False
            else:
                # version-rolling.mask is OPTIONAL in BIP310 (default ffffffff).
                miner_mask = extensionParameters.get('version-rolling.mask', 'ffffffff')
                try:
                    miner_mask_int = int(str(miner_mask).strip(), 16)
                except Exception:
                    log.err(None, 'stratum configure: malformed version-rolling.mask %r' % (miner_mask,))
                    miner_mask_int = 0xffffffff
                # BIP310: respond with intersection of miner and pool masks.
                self.negotiated_version_mask = self.pool_version_mask & miner_mask_int
                result["version-rolling"] = True
                result["version-rolling.mask"] = '{:08x}'.format(self.negotiated_version_mask)
                # Deliberately do NOT echo version-rolling.min-bit-count:
                # WhatsMiner M30S+ logs/treats it as an unexpected key
                # (stratum-mining/stratum#1173).
                # min-bit-count is optional/buggy on some miners (BIP310 says
                # required, Braiins OS / WhatsMiner omit it); we do not need it.
        # Every requested extension MUST get a return value per BIP310, but do
        # not add keys the miner did not request (WhatsMiner chokes on those).
        for ext in extensions:
            if isinstance(ext, str) and ext not in result:
                result[ext] = False
        return result

    def rpc_suggest_difficulty(self, suggested=None, *args):
        # mining.suggest_difficulty is a hint, not a command.  cgminer sends it
        # after authorize when configured; S19 stock can send it too.  Accept
        # and acknowledge so strict firmware does not see -32601.
        try:
            print('STRATUM: worker suggested difficulty %r (ignored; p2pool vardiff owns target)' % (suggested,))
        except Exception:
            pass
        return True

    def rpc_extranonce_subscribe(self, *args):
        # cgminer treats an unrecognized mining.extranonce.subscribe as a pool
        # failure and may mark the pool dead when extranonce-subscribe is
        # enabled in pool config (S9 util.c / S19).  We never change extranonce
        # mid-session, so acknowledging is sufficient.
        return True

    def rpc_multi_version(self, *args):
        # Bitmain legacy extension (mining.multi_version); S9 4.9.2 sends it
        # after authorize by default and ignores the reply.  Acknowledge.
        return True

    # ── work / notify ──────────────────────────────────────────────────────
    def _send_work(self):
        self._retry_call = None
        if not self.subscribed or not self.authorized or self.username is None:
            return
        try:
            x, got_response = self.wb.get_work(*self.wb.preprocess_request('' if self.username is None else self.username, '' if self.miner_version is None else self.miner_version))
        except Exception:
            # P1 (f47cad9): transient get_work errors keep the miner connection alive
            log.err(None, 'Error getting work for stratum miner (will retry in 5s):')
            if self._retry_call is None or not self._retry_call.active():
                self._retry_call = reactor.callLater(5, self._send_work)
            return
        if self.desired_pseudoshare_target:
            self.fixed_target = True
            self.target = self.desired_pseudoshare_target
            self.target = max(self.target, int(x['bits'].target))
        else:
            self.fixed_target = False
            self.target = x['share_target'] if self.target == None else max(x['min_share_target'], self.target)
        # Forced initial diff / floor / idle downshift (env-gated, default off).
        if FIXED_INITIAL_DIFF > 0 and not self.fixed_target and len(self.recent_shares) == 0:
            eff = FIXED_INITIAL_DIFF
            if IDLE_DOWNSHIFT_SECONDS > 0 and self._downshift_steps:
                eff = max(IDLE_DOWNSHIFT_FLOOR, eff / (IDLE_DOWNSHIFT_FACTOR ** self._downshift_steps))
            forced_target = bitcoin_data.difficulty_to_target(eff / self.wb.net.DUMB_SCRYPT_DIFF)
            self.target = max(x['min_share_target'], forced_target)
        elif MIN_INITIAL_DIFF > 0 and not self.fixed_target:
            floor_target = bitcoin_data.difficulty_to_target(MIN_INITIAL_DIFF / self.wb.net.DUMB_SCRYPT_DIFF)
            if self.target > floor_target:
                self.target = floor_target
            self.target = max(x['min_share_target'], self.target)

        if RANDOM_JOBID:
            jobid = str(random.randrange(2**32))
        else:
            # Per-session monotonic decimal counter (FR-1.15 field report #1:
            # lexicographically decreasing/random jobids can be treated as old
            # by strict dispatchers; decimal <=10 chars fits bounded parsers).
            self._jobid_counter = (self._jobid_counter + 1) % (2**32)
            if self._jobid_counter == 0:
                self._jobid_counter = 1
            jobid = str(self._jobid_counter)
        job_target = self.target
        difficulty = bitcoin_data.target_to_difficulty(job_target) * self.wb.net.DUMB_SCRYPT_DIFF
        sent_diff = difficulty * self._conn_sent_diff_mult
        # Whole-number difficulties are sent as JSON integers: some embedded
        # JSON parsers (jansson json_integer_value) return 0 for 65536.0.
        if abs(sent_diff - round(sent_diff)) < 1e-6:
            sent_diff = int(round(sent_diff))
        self._reg_update(difficulty=difficulty, share_target=job_target)
        self.other.svc_mining.rpc_set_difficulty(sent_diff).addErrback(lambda err: None)
        notify_params = (
            jobid,  # jobid
            binascii.hexlify(getwork._swap4(pack.IntType(256).pack(x['previous_block']))).decode(),  # prevhash
            binascii.hexlify(x['coinb1']).decode(),  # coinb1
            binascii.hexlify(x['coinb2']).decode(),  # coinb2
            [binascii.hexlify(pack.IntType(256).pack(s)).decode() for s in x['merkle_link']['branch']],  # merkle_branch
            binascii.hexlify(getwork._swap4(pack.IntType(32).pack(x['version']))).decode(),  # version
            binascii.hexlify(getwork._swap4(pack.IntType(32).pack(x['bits'].bits))).decode(),  # nbits
            binascii.hexlify(getwork._swap4(pack.IntType(32).pack(x['timestamp']))).decode(),  # ntime
            True,  # clean_jobs
        )
        self.other.svc_mining.rpc_notify(*notify_params).addErrback(lambda err: None)
        self._last_notify_payload = notify_params
        self._last_notify_jobid = jobid
        self.last_notify_time = time.time()
        # handler_map entry: (work, submit-callback, target that was actually sent with this job)
        self.handler_map[jobid] = x, got_response, job_target
        if (IDLE_DOWNSHIFT_SECONDS > 0 and FIXED_INITIAL_DIFF > 0
                and not self.fixed_target and len(self.recent_shares) == 0):
            self._schedule_downshift()

    def rpc_submit(self, worker_name, job_id, extranonce2, ntime, nonce, version_bits=None, *args):
        # First submit attempt stops idle downshift; vardiff takes over.
        if self._downshift_call is not None and self._downshift_call.active():
            try:
                self._downshift_call.cancel()
            except Exception:
                pass
            self._downshift_call = None
        # JSON/Stratum does not require 0-padding of hex numbers, and real
        # firmware is inconsistent (ckpool pads short / truncates long
        # extranonce2, nonce and ntime).  Normalise instead of asserting.
        try:
            worker_name = str(worker_name).strip()
            job_id = str(job_id)
            xnonce2_length = self.wb.COINBASE_NONCE_LENGTH - self.wb.COINBASE_XNONCE1_LENGTH
            en2_hexlen = 2 * xnonce2_length
            if extranonce2 is None or ntime is None or nonce is None:
                return False
            extranonce2 = str(extranonce2).strip()
            ntime = str(ntime).strip()
            nonce = str(nonce).strip()
            hexchars = '0123456789abcdefABCDEF'
            if len(extranonce2) < en2_hexlen:
                extranonce2 = extranonce2.zfill(en2_hexlen)
            elif len(extranonce2) > en2_hexlen:
                extranonce2 = extranonce2[:en2_hexlen]
            if len(ntime) != 8:
                return False
            if len(nonce) < 8:
                nonce = nonce.zfill(8)
            elif len(nonce) > 8:
                nonce = nonce[:8]
            if any(c not in hexchars for c in extranonce2 + ntime + nonce):
                return False
            version_bits = '' if version_bits is None else str(version_bits).strip()
            if version_bits:
                if len(version_bits) > 8 or any(c not in hexchars for c in version_bits):
                    return False
        except Exception:
            return False

        #asicboost: version_bits is the version mask that the miner used
        if job_id not in self.handler_map:
            print('''Couldn't link returned work's job id with its handler. This should only happen if this process was recently restarted!''', file=sys.stderr)
            self.submit_rejected += 1
            self._reg_update(rejected=self.submit_rejected)
            return False
        entry = self.handler_map[job_id]
        if len(entry) == 3:
            x, got_response, job_target = entry
        else:
            x, got_response = entry
            job_target = self.target
        try:
            coinb_nonce = bytes.fromhex(self.xnonce1) + bytes.fromhex(extranonce2)
        except Exception:
            return False
        if len(coinb_nonce) != self.wb.COINBASE_NONCE_LENGTH:
            return False
        new_packed_gentx = x['coinb1'] + coinb_nonce + x['coinb2']

        try:
            _ntime_int = int(ntime, 16)
        except Exception:
            return False
        _mt = x.get('mintime')
        _ct = x.get('curtime', x.get('timestamp'))
        if _mt is not None and _ntime_int < int(_mt):
            print('Worker %s submitted ntime %d older than mintime %d' % (worker_name, _ntime_int, int(_mt)), file=sys.stderr)
            self.submit_rejected += 1
            self._reg_update(rejected=self.submit_rejected)
            return False
        if _ct is not None and _ntime_int > int(_ct) + 7200:
            print('Worker %s submitted ntime %d too far in future (curtime %d)' % (worker_name, _ntime_int, int(_ct)), file=sys.stderr)
            self.submit_rejected += 1
            self._reg_update(rejected=self.submit_rejected)
            return False
        job_version = x['version']
        nversion = job_version
        mask = self.negotiated_version_mask
        if mask is None:
            mask = self.pool_version_mask
        #check if miner changed bits that they were not supposed to change
        if version_bits:
            try:
                vb = int(version_bits, 16) & 0xffffffff
            except Exception:
                return False
            if ((~mask) & vb) != 0:
                print('Worker %s submitted invalid version mask %s (mask %08x)' % (worker_name, version_bits, mask), file=sys.stderr)
                self.submit_rejected += 1
                self._reg_update(rejected=self.submit_rejected)
                return False
            if VERSION_BITS_MODE == 'or':
                nversion = (job_version | (vb & mask)) & 0xffffffff
            elif VERSION_BITS_MODE == 'xor':
                nversion = (job_version ^ (vb & mask)) & 0xffffffff
            elif vb == 0:
                # Bitmain/bitaxe send all-zero version_bits when nothing was
                # rolled; do not clear job bits that happen to be inside mask.
                nversion = job_version
            else:
                nversion = ((job_version & ~mask) | (vb & mask)) & 0xffffffff

        try:
            header = dict(
                version=nversion,
                previous_block=x['previous_block'],
                merkle_root=bitcoin_data.check_merkle_link(bitcoin_data.hash256(new_packed_gentx), x['merkle_link']), # new_packed_gentx has witness data stripped
                timestamp=pack.IntType(32).unpack(getwork._swap4(bytes.fromhex(ntime))),
                bits=x['bits'],
                nonce=pack.IntType(32).unpack(getwork._swap4(bytes.fromhex(nonce))),
            )
        except Exception:
            log.err(None, 'stratum submit: malformed share header')
            self.submit_rejected += 1
            self._reg_update(rejected=self.submit_rejected)
            return False
        # P1 (16a7941): validate against the target that was sent with THIS job, not the current one
        try:
            result = got_response(header, worker_name, coinb_nonce, job_target)
        except Exception:
            log.err(None, 'stratum submit: got_response failed')
            self.submit_rejected += 1
            self._reg_update(rejected=self.submit_rejected)
            return False
        if isinstance(result, tuple):
            on_time, accepted = result[0], result[1]
        else:
            on_time, accepted = bool(result), bool(result)

        now = time.time()
        if accepted:
            self.submit_accepted += 1
            self.last_share_time = now
            self._reg_update(accepted=self.submit_accepted, last_share_time=now,
                             difficulty=bitcoin_data.target_to_difficulty(job_target)*self.wb.net.DUMB_SCRYPT_DIFF)
        else:
            self.submit_rejected += 1
            self._reg_update(rejected=self.submit_rejected)

        # adjust difficulty on this stratum to target ~10sec/pseudoshare
        # P1 (3fcd2b5): only accepted (on-time) shares count towards vardiff
        if not self.fixed_target and accepted:
            self.recent_shares.append(now)
            if len(self.recent_shares) > 12 or (now - self.recent_shares[0]) > 10*len(self.recent_shares)*self.share_rate:
                old_time = self.recent_shares[0]
                del self.recent_shares[0]
                olddiff = bitcoin_data.target_to_difficulty(self.target)
                self.target = int(self.target * clip((now - old_time)/(len(self.recent_shares)*self.share_rate), 1.0/VARDIFF_CLIP, VARDIFF_CLIP) + 0.5)
                newtarget = clip(self.target, self.wb.net.SANE_TARGET_RANGE[0], self.wb.net.SANE_TARGET_RANGE[1])
                if newtarget != self.target:
                    print("Clipping target from %064x to %064x" % (self.target, newtarget))
                    self.target = newtarget
                self.target = max(x['min_share_target'], self.target)
                self.recent_shares = [time.time()]
                self._send_work()

        return accepted

    def close(self):
        self._cancel_timers()
        if self._retry_call is not None and self._retry_call.active():
            try:
                self._retry_call.cancel()
            except Exception:
                pass
        try:
            self.wb.new_work_event.unwatch(self.watch_id)
        except Exception:
            pass
        try:
            _get_registry(self.wb).pop(self.session_id, None)
        except Exception:
            pass

class StratumProtocol(jsonrpc.LineBasedPeer):
    def connectionMade(self):
        # P1 (2a76ed6): low-latency + dead-peer detection on miner sockets
        try:
            sock = self.transport.getHandle()
            if sock is not None:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                for name, val in (('TCP_KEEPIDLE', 60), ('TCP_KEEPINTVL', 15), ('TCP_KEEPCNT', 4)):
                    opt = getattr(socket, name, None)
                    if opt is not None:
                        sock.setsockopt(socket.IPPROTO_TCP, opt, val)
                # Linux: abort connections whose sent data stays unacknowledged
                # (dead NAT path) instead of waiting ~15 min for retransmits.
                tmo = getattr(socket, 'TCP_USER_TIMEOUT', None)
                if tmo is not None:
                    try:
                        sock.setsockopt(socket.IPPROTO_TCP, tmo, 120 * 1000)
                    except Exception:
                        pass
        except Exception:
            log.err(None, 'stratumsocket options:')
        self.svc_mining = StratumRPCMiningProvider(self.factory.wb, self.other, self.transport)

    def connectionLost(self, reason):
        self.svc_mining.close()

class StratumServerFactory(protocol.ServerFactory):
    protocol = StratumProtocol

    def __init__(self, wb):
        self.wb = wb
