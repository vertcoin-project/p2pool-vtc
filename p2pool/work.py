
from collections import deque

import os
import base64
import random
import re
import sys
import time

from twisted.internet import defer, reactor
from twisted.python import log

import p2pool.bitcoin.getwork as bitcoin_getwork, p2pool.bitcoin.data as bitcoin_data
from p2pool.bitcoin import helper, script, worker_interface
from p2pool.util import forest, jsonrpc, variable, deferral, math, pack
import binascii
import p2pool, p2pool.data as p2pool_data

print_throttle = 0.0
_WORK_STATS = bool(os.environ.get('P2POOL_WORK_STATS'))
_WS = {'d': [], 't': []}


def pseudoshare_target_for_rate(hash_rate):
    """Node-wide pseudoshare target: 1 response/second.

    jtoomim be975b4 reverted the 10/s experiment (*0.1) because it caused
    intermittent hashrate loss on the BCH pool.  Keep this in one place so the
    regression is testable.
    """
    return bitcoin_data.average_attempts_to_target(hash_rate * 1)

class WorkerBridge(worker_interface.WorkerBridge):
    COINBASE_XNONCE1_LENGTH = 1
    COINBASE_NONCE_LENGTH = 8
    
    def __init__(self, node, my_address, donation_percentage, merged_urls,
                 worker_fee, args, pubkeys, bitcoind, share_rate):
        worker_interface.WorkerBridge.__init__(self)
        self.recent_shares_ts_work = []
        
        self.node = node

        self.bitcoind = bitcoind
        self.pubkeys = pubkeys
        self.args = args
        self.address = my_address

        self.donation_percentage = args.donation_percentage
        self.worker_fee = args.worker_fee
        
        self.net = self.node.net.PARENT
        self.running = True
        self.pseudoshare_received = variable.Event()
        self.share_received = variable.Event()
        self.local_rate_monitor = math.RateMonitor(10*60)
        self.local_addr_rate_monitor = math.RateMonitor(10*60)
        
        self.removed_unstales_var = variable.Variable((0, 0, 0))
        self.removed_doa_unstales_var = variable.Variable(0)
        
        self.last_work_shares = variable.Variable( {} )
        self.my_share_hashes = set()
        self.my_doa_share_hashes = set()

        self.address_throttle = 0
        self.share_rate = share_rate
        self._merged_by_user = {}
        self._ltc_merged_block_cache = {}
        self.recent_merged_blocks = []
        
        self.tracker_view = forest.TrackerView(self.node.tracker, forest.get_attributedelta_type(dict(forest.AttributeDelta.attrs,
            my_count=lambda share: 1 if share.hash in self.my_share_hashes else 0,
            my_doa_count=lambda share: 1 if share.hash in self.my_doa_share_hashes else 0,
            my_orphan_announce_count=lambda share: 1 if share.hash in self.my_share_hashes and share.share_data['stale_info'] == 'orphan' else 0,
            my_dead_announce_count=lambda share: 1 if share.hash in self.my_share_hashes and share.share_data['stale_info'] == 'doa' else 0,
        )))
        
        @self.node.tracker.verified.removed.watch
        def _(share):
            if share.hash in self.my_share_hashes and self.node.tracker.is_child_of(share.hash, self.node.best_share_var.value):
                assert share.share_data['stale_info'] in [None, 'orphan', 'doa'] # we made these shares in this instance
                self.removed_unstales_var.set((
                    self.removed_unstales_var.value[0] + 1,
                    self.removed_unstales_var.value[1] + (1 if share.share_data['stale_info'] == 'orphan' else 0),
                    self.removed_unstales_var.value[2] + (1 if share.share_data['stale_info'] == 'doa' else 0),
                ))
            if share.hash in self.my_doa_share_hashes and self.node.tracker.is_child_of(share.hash, self.node.best_share_var.value):
                self.removed_doa_unstales_var.set(self.removed_doa_unstales_var.value + 1)
        
        # MERGED WORK
        
        self.merged_work = variable.Variable({})
        if getattr(self.node.net, 'LTC_V36_MERGED', False):
            self._start_ltc_merged_work(merged_urls)
        else:
            @defer.inlineCallbacks
            def set_merged_work(merged_url, merged_userpass):
                _auth = 'Basic ' + base64.b64encode(merged_userpass.encode('utf-8') if isinstance(merged_userpass, str) else merged_userpass).decode('ascii')
                merged_proxy = jsonrpc.HTTPProxy(merged_url, dict(Authorization=_auth))
                while self.running:
                    auxblock = yield deferral.retry('Error while calling merged getauxblock on %s:' % (merged_url,), 30)(merged_proxy.rpc_getauxblock)()
                    target = auxblock['target'] if 'target' in auxblock else auxblock['_target']
                    self.merged_work.set(math.merge_dicts(self.merged_work.value, {auxblock['chainid']: dict(
                        hash=int(auxblock['hash'], 16),
                        target='p2pool' if target == 'p2pool' else pack.IntType(256).unpack(bytes.fromhex(target)),
                        merged_proxy=merged_proxy,
                    )}))
                    yield deferral.sleep(1)
            for merged_url, merged_userpass in merged_urls:
                set_merged_work(merged_url, merged_userpass)
        
        @self.merged_work.changed.watch
        def _(new_merged_work):
            print('Got new merged mining work!')
        
        # COMBINE WORK
        
        self.current_work = variable.Variable(None)
        def compute_work():
            t = self.node.bitcoind_work.value
            bb = self.node.best_block_header.value
            if bb is not None and not getattr(self.node.net.PARENT, 'ECASH_RULES', False) and bb['previous_block'] == t['previous_block'] and self.node.net.PARENT.POW_FUNC(bitcoin_data.block_header_type.pack(bb)) <= t['bits'].target:
                _bh = getattr(self.node.net.PARENT, 'BLOCKHASH_FUNC', bitcoin_data.hash256)
                print('Skipping from block %x to block %x!' % (bb['previous_block'],
                    _bh(bitcoin_data.block_header_type.pack(bb))))
                t = dict(
                    version=bb['version'],
                    previous_block=_bh(bitcoin_data.block_header_type.pack(bb)),
                    bits=bb['bits'], # not always true
                    coinbaseflags=b'',
                    height=t['height'] + 1,
                    time=max(int(time.time() + 0.5), bb['timestamp'] + 1),
                    transactions=[],
                    transaction_hashes=[],
                    transaction_fees=[],
                    merkle_link=bitcoin_data.calculate_merkle_link([None], 0),
                    subsidy=self.node.net.PARENT.SUBSIDY_FUNC(self.node.bitcoind_work.value['height']),
                    last_update=self.node.bitcoind_work.value['last_update'],
                )
            
            self.current_work.set(t)
        self.node.bitcoind_work.changed.watch(lambda _: compute_work())
        self.node.best_block_header.changed.watch(lambda _: compute_work())
        compute_work()
        
        self.new_work_event = variable.Event()
        self._ltc_work_epoch = 0

        @self.current_work.transitioned.watch
        def _(before, after):
            # trigger LP if version/previous_block/bits changed or transactions changed from nothing
            if any(before[x] != after[x] for x in ['version', 'previous_block', 'bits']) or (not before['transactions'] and after['transactions']):
                if getattr(self.node.net, 'LTC_V36_MERGED', False):
                    self._ltc_work_epoch += 1
                self.new_work_event.happened()
        self.merged_work.changed.watch(lambda _: self.new_work_event.happened())
        def _best_share_changed(_):
            if getattr(self.node.net, 'LTC_V36_MERGED', False):
                self._ltc_work_epoch += 1
            self.new_work_event.happened()
        self.node.best_share_var.changed.watch(_best_share_changed)
    
    def stop(self):
        self.running = False

    def _get_merged_cache_extra(self, user):
        if getattr(self.node.net, 'LTC_V36_MERGED', False):
            return tuple(sorted(
                (int(a['chain_id']), bytes(a['script']))
                for a in self._merged_by_user.get(user, [])))
        return None

    def _start_ltc_merged_work(self, merged_urls):
        entries = []
        for merged_url, merged_userpass in merged_urls:
            entries.append(dict(url=merged_url, userpass=merged_userpass,
                                label='Dogecoin', target='DOGE'))
        if not entries:
            return

        @defer.inlineCallbacks
        def poll(ent):
            url = ent['url']
            userpass = ent['userpass']
            _auth = 'Basic ' + base64.b64encode(
                userpass.encode('utf-8') if isinstance(userpass, str) else userpass).decode('ascii')
            proxy = jsonrpc.HTTPProxy(url, dict(Authorization=_auth), timeout=30)
            while self.running:
                try:
                    template = yield deferral.retry(
                        'Error while calling merged getblocktemplate on %s:' % (url,), 30
                    )(proxy.rpc_getblocktemplate)({"capabilities": ["auxpow"]})
                    if not (isinstance(template, dict) and 'auxpow' in template):
                        raise ValueError('no auxpow marker in getblocktemplate from %s' % (url,))
                    chainid = int(template['auxpow']['chainid'])
                    tgt = template['auxpow'].get('target') or template.get('target')
                    target = int(tgt, 16) if isinstance(tgt, str) else int(tgt)
                    if target <= 0:
                        raise ValueError('bad merged target %r' % (tgt,))
                    prev = template.get('previousblockhash') or ''
                    entry = dict(
                        template=template,
                        previousblockhash=prev,
                        target=target,
                        merged_proxy=proxy,
                        chainid=chainid,
                        merged_net_name=ent.get('label') or ('Dogecoin' if chainid == 98 else 'merged_%d' % chainid),
                        merged_net_symbol=ent.get('target') or ent.get('label') or ('DOGE' if chainid == 98 else 'AUX'),
                        multiaddress=True,
                        last_update=time.time(),
                    )
                    cur = self.merged_work.value.get(chainid)
                    if cur is None or cur.get('previousblockhash') != prev:
                        d = dict(self.merged_work.value)
                        d[chainid] = entry
                        self.merged_work.set(d)
                        print('[MERGED] New merged work chainid=%d %s height=%s prev=%s target=%064x' % (
                            chainid, entry['merged_net_symbol'], template.get('height'),
                            prev[:16], target))
                    else:
                        cur.update(entry)
                    yield deferral.sleep(1)
                except Exception as e:
                    if self.running:
                        log.err(e, 'LTC merged work poll failed for %s' % (url,))
                    yield deferral.sleep(2)
        for ent in entries:
            poll(ent)

    def _build_ltc_merged_entries(self, best_share_hash):
        if best_share_hash is None:
            return []
        from p2pool import ltc_merged
        out = []
        cache = self._ltc_merged_block_cache
        for chainid, aux in sorted(self.merged_work.value.items()):
            template = aux.get('template')
            if not template:
                continue
            txs = template.get('transactions') or []
            first_data = ''
            if txs and isinstance(txs[0], dict) and 'data' in txs[0]:
                first_data = txs[0]['data'][:64]
            key = (best_share_hash, chainid, aux.get('previousblockhash'),
                   template.get('curtime'), template.get('height'),
                   template.get('coinbasevalue'), len(txs), first_data)
            cached = cache.get(key)
            if cached is None:
                block = ltc_merged.build_merged_block_from_template(
                    template, self.node.tracker, best_share_hash,
                    chain_id=chainid)
                cached = dict(block)
                if len(cache) > 16:
                    cache.clear()
                cache[key] = cached
            block = dict(cached)
            block['aux_work'] = aux
            out.append(block)
        return out

    def _submit_ltc_merged_blocks(self, entries, new_gentx, header, header_hash,
                                  merkle_link, pow_hash, user):
        for entry in entries:
            try:
                if pow_hash > entry['target']:
                    continue
                aux_work = entry.get('aux_work') or {}
                proxy = aux_work.get('merged_proxy')
                if proxy is None:
                    continue
                auxpow = dict(
                    merkle_tx=dict(tx=new_gentx, block_hash=header_hash,
                                   merkle_link=merkle_link),
                    merkle_link=entry['aux_merkle_link'],
                    parent_block_header=header,
                )
                auxpow_packed = bitcoin_data.aux_pow_type.pack(auxpow)
                txs = [entry['coinbase_raw']] + list(entry['tx_raws'])
                complete = (entry['header_bytes'] + auxpow_packed
                            + pack.VarIntType().pack(len(txs))
                            + b''.join(txs))
                block_hex = binascii.hexlify(complete).decode()
                chainname = aux_work.get('merged_net_name') or (
                    'Dogecoin' if entry['chain_id'] == 98 else 'merged_%d' % entry['chain_id'])
                sym = aux_work.get('merged_net_symbol') or (
                    'DOGE' if entry['chain_id'] == 98 else 'AUX')
                info = entry['info']
                height = info['block_height']
                block_hash = entry['block_hash']
                print('Submitting %s (%s) merged block height=%d hash=%064x (pow <= %064x)' % (
                    chainname, sym, height, block_hash, entry['target']))
                df = deferral.retry('Error submitting merged block: (will retry)', 10, 10)(
                    proxy.rpc_submitblock)(block_hex)

                def on_ok(result, chainname=chainname, sym=sym, height=height,
                          block_hash=block_hash, user=user, size=len(complete),
                          ntx=len(txs), entry=entry, aux_work=aux_work):
                    if result is None or result is True or result in (
                            'duplicate', 'duplicate-invalid', 'inconclusive'):
                        print('### MERGED BLOCK FOUND! %s (%s) height=%d hash=%064x miner=%s txs=%d size=%d ###' % (
                            chainname, sym, height, block_hash, user, ntx, size))
                        rec = dict(ts=time.time(), hash='%064x' % block_hash,
                                   pow_hash='%064x' % pow_hash, target='%064x' % entry['target'],
                                   network=chainname, symbol=sym, miner=user,
                                   chainid=entry['chain_id'], height=height,
                                   coinbasevalue=entry['info']['coinbase_value'],
                                   txs=ntx, size=size, verified=None)
                        self.recent_merged_blocks.append(rec)
                        if len(self.recent_merged_blocks) > 100:
                            self.recent_merged_blocks = self.recent_merged_blocks[-100:]
                        p = aux_work.get('merged_proxy')
                        if p is not None:
                            def verify(rec=rec, p=p, bh=block_hash):
                                try:
                                    vdf = p.rpc_getblock('%064x' % bh)
                                    @vdf.addCallback
                                    def _(block_info, rec=rec):
                                        rec['verified'] = True
                                    @vdf.addErrback
                                    def _(err, rec=rec):
                                        rec['verified'] = False
                                        print('Merged block not in chain yet: %064x' % bh,
                                              file=sys.stderr)
                                except Exception:
                                    pass
                            reactor.callLater(5.0, verify)
                    else:
                        print('Merged block rejected by %s: %r' % (chainname, result),
                              file=sys.stderr)

                def on_err(err, chainname=chainname):
                    log.err(err, 'Error submitting %s merged block:' % chainname)
                df.addCallback(on_ok)
                df.addErrback(on_err)
            except Exception:
                log.err(None, 'Error while processing merged mining PoW:')
    
    def get_stale_counts(self):
        '''Returns (orphans, doas), total, (orphans_recorded_in_chain, doas_recorded_in_chain)'''
        my_shares = len(self.my_share_hashes)
        my_doa_shares = len(self.my_doa_share_hashes)
        delta = self.tracker_view.get_delta_to_last(self.node.best_share_var.value)
        my_shares_in_chain = delta.my_count + self.removed_unstales_var.value[0]
        my_doa_shares_in_chain = delta.my_doa_count + self.removed_doa_unstales_var.value
        orphans_recorded_in_chain = delta.my_orphan_announce_count + self.removed_unstales_var.value[1]
        doas_recorded_in_chain = delta.my_dead_announce_count + self.removed_unstales_var.value[2]
        
        my_shares_not_in_chain = my_shares - my_shares_in_chain
        my_doa_shares_not_in_chain = my_doa_shares - my_doa_shares_in_chain
        
        return (my_shares_not_in_chain - my_doa_shares_not_in_chain, my_doa_shares_not_in_chain), my_shares, (orphans_recorded_in_chain, doas_recorded_in_chain)
    
    @defer.inlineCallbacks
    def freshen_addresses(self, c):
        self.cur_address_throttle = time.time()
        if self.cur_address_throttle - self.address_throttle < 30:
            return
        self.address_throttle=time.time()
        print("ATTEMPTING TO FRESHEN ADDRESS.")
        self.address = yield deferral.retry('Error getting a dynamic address from bitcoind:', 5)(lambda: self.bitcoind.rpc_getnewaddress('p2pool'))()
        self.pubkeys.popleft()
        self.pubkeys.addkey({'address': self.address})
        print(" Updated payout pool:")
        for i in range(len(self.pubkeys.keys)):
            print(('    ...payout %d: %s(%f)' %
                    (i, self.address, self.pubkeys.keyweights[i])))
        self.pubkeys.updatestamp(c)
        print(" Next address rotation in : %fs" % (time.time()-c+self.args.timeaddresses))
 
    def get_user_details(self, username, miner_version=None):
        contents = re.split('([+/])', username)
        assert len(contents) % 2 == 1
        
        user, contents2 = contents[0], contents[1:]
        worker = ''
        merged_addr = None
        if getattr(self.node.net, 'LTC_V36_MERGED', False) and any(sep in user for sep in ',|;'):
            sep = next(s for s in ',|;' if s in user)
            primary, rest = user.split(sep, 1)
            if '.' in rest:
                merged_addr, worker = rest.split('.', 1)
            elif '_' in rest:
                merged_addr, worker = rest.split('_', 1)
            else:
                merged_addr = rest
            user = primary
        elif '_' in user:
            worker = user.split('_')[1]
            user = user.split('_')[0]
        elif '.' in user:
            worker = user.split('.')[1]
            user = user.split('.')[0]

        desired_pseudoshare_target = None
        desired_share_target = None
        for symbol, parameter in zip(contents2[::2], contents2[1::2]):
            if symbol == '+':
                try:
                    desired_pseudoshare_target = bitcoin_data.difficulty_to_target(float(parameter))
                except:
                    if p2pool.DEBUG:
                        log.err()
            elif symbol == '/':
                try:
                    desired_share_target = bitcoin_data.difficulty_to_target(float(parameter))
                except:
                    if p2pool.DEBUG:
                        log.err()

        if self.args.address == 'dynamic':
            i = self.pubkeys.weighted()
            address = self.pubkeys.keys[i]['address']

            c = time.time()
            if (c - self.pubkeys.stamp) > self.args.timeaddresses:
                self.freshen_addresses(c)

        if random.uniform(0, 100) < self.worker_fee:
            address = self.address
        else:
            try:
                share_type = p2pool_data.get_next_share_type(self.node.tracker, self.node.best_share_var.value, self.node.net)
                if not getattr(self.node.net.PARENT, 'ECASH_RULES', False):
                    self.node.net.PARENT.ALLOW_TAPROOT_PAYOUTS = (share_type.VERSION >= 36)

                # Validate by building the payout script: this also catches
                # token-aware/special address types that pass address_to_pubkey_hash.
                ret = bitcoin_data.address_to_pubkey_hash(user, self.node.net.PARENT)
                bitcoin_data.address_to_script2(user, self.node.net.PARENT)
                if share_type.VERSION < 34 and ret[1] != self.node.net.PARENT.ADDRESS_VERSION:
                    print(("not supporting %s yet, share version needs to be 34, but is %s."
                            % (user, share_type.VERSION)))
                    raise ValueError
                address = user
            except Exception as e:
                if getattr(self.args, 'address', None) == 'dynamic':
                    pass
                else:
                    # Never silently redirect an invalid miner address (e.g. bc1p or
                    # unsupported P2SH32) to the pool's own payout address.
                    raise ValueError('invalid payout/miner address %r: %s' % (user, e))
        if worker:
            user = user + '.' + worker
        if getattr(self.node.net, 'LTC_V36_MERGED', False):
            from p2pool import ltc_merged
            maddrs = []
            if address == self.address:
                op_addr = getattr(self.args, 'merged_operator_address', None)
                if op_addr:
                    scr = ltc_merged.doge_address_script(op_addr)
                    if scr:
                        maddrs.append(dict(chain_id=98, script=scr))
                    else:
                        print('[MERGED] invalid --merged-operator-address %r; auto-converting operator key' % (op_addr,))
            elif merged_addr:
                scr = ltc_merged.doge_address_script(merged_addr)
                if scr:
                    maddrs.append(dict(chain_id=98, script=scr))
                else:
                    print('[MERGED] invalid DOGE payout address %r for %r; auto-converting parent key' % (
                        merged_addr, user))
            self._merged_by_user[user] = maddrs
        return (user, address, desired_share_target, desired_pseudoshare_target)
    
    def preprocess_request(self, user, miner_version=None):
        if (self.node.p2p_node is None or len(self.node.p2p_node.peers) == 0) and self.node.net.PERSIST:
            raise jsonrpc.Error_for_code(-12345)('p2pool is not connected to any peers')
        if time.time() > self.current_work.value['last_update'] + 60:
            raise jsonrpc.Error_for_code(-12345)('lost contact with bitcoind')
        return self.get_user_details(user, miner_version)
    
    def _estimate_local_hash_rate(self):
        if len(self.recent_shares_ts_work) == 50:
            hash_rate = sum(work for ts, work in self.recent_shares_ts_work[1:])//(self.recent_shares_ts_work[-1][0] - self.recent_shares_ts_work[0][0])
            if hash_rate > 0:
                return hash_rate
        return None
    
    def get_local_rates(self):
        miner_hash_rates = {}
        miner_dead_hash_rates = {}
        datums, dt = self.local_rate_monitor.get_datums_in_last()
        for datum in datums:
            miner_hash_rates[datum['user']] = miner_hash_rates.get(datum['user'], 0) + datum['work']/dt
            if datum['dead']:
                miner_dead_hash_rates[datum['user']] = miner_dead_hash_rates.get(datum['user'], 0) + datum['work']/dt
        return miner_hash_rates, miner_dead_hash_rates
    
    def get_local_addr_rates(self):
        _now = time.time()
        _rc = getattr(self, '_local_addr_rates_cache', None)
        if _rc is not None and _now - _rc[0] < 1.0:
            return _rc[1]
        addr_hash_rates = {}
        datums, dt = self.local_addr_rate_monitor.get_datums_in_last()
        for datum in datums:
            addr_hash_rates[datum['address']] = \
                    addr_hash_rates.get(datum['address'], 0) + datum['work']/dt
        self._local_addr_rates_cache = (_now, addr_hash_rates)
        return addr_hash_rates
 
    def get_work(self, user, address, desired_share_target,
                 desired_pseudoshare_target, worker_ip=None):
        global print_throttle
        t0 = time.time()
        if (self.node.p2p_node is None or len(self.node.p2p_node.peers) == 0) and self.node.net.PERSIST:
            raise jsonrpc.Error_for_code(-12345)('p2pool is not connected to any peers')
        if self.node.best_share_var.value is None and self.node.net.PERSIST:
            raise jsonrpc.Error_for_code(-12345)('p2pool is downloading shares')
        unknown_rules = set(r[1:] if r.startswith('!') else r for r in self.node.bitcoind_work.value['rules'] if r) - set(getattr(self.node.net, 'SOFTFORKS_REQUIRED', []))
        if unknown_rules:
            print("Unknown softforks found: ", unknown_rules)
            print("Required softforks: ", self.node.bitcoind_work.value['rules'], "\tKnown: ", getattr(self.node.net, 'SOFTFORKS_REQUIRED', []))
            raise jsonrpc.Error_for_code(-12345)('unknown rule activated')
        
        ltc_mm_entries = []
        merged_addresses = []
        if getattr(self.node.net, 'LTC_V36_MERGED', False):
            mm_data = b''
            mm_later = []
        elif self.merged_work.value:
            tree, size = bitcoin_data.make_auxpow_tree(self.merged_work.value)
            mm_hashes = [self.merged_work.value.get(tree.get(i), dict(hash=0))['hash'] for i in range(size)]
            mm_data = b'\xfa\xbemm' + bitcoin_data.aux_pow_coinbase_type.pack(dict(
                merkle_root=bitcoin_data.merkle_hash(mm_hashes),
                size=size,
                nonce=0,
            ))
            mm_later = [(aux_work, mm_hashes.index(aux_work['hash']), mm_hashes) for chain_id, aux_work in self.merged_work.value.items()]
        else:
            mm_data = b''
            mm_later = []
        
        _cw = self.current_work.value
        _tc = getattr(self, '_template_cache', None)
        if _tc is None or _tc['cw'] is not _cw:
            _tx_hashes = _cw['transaction_hashes']
            _tx_map = dict(list(zip(_tx_hashes, _cw['transactions'])))
            _pairs = list(zip(_tx_hashes, _cw['transaction_fees']))
            _tc = {'cw': _cw, 'tx_hashes': _tx_hashes, 'tx_map': _tx_map, 'pairs': _pairs,
                   'plan': None, 'plan_cls': None, 'other_transactions': None}
            self._template_cache = _tc
        tx_hashes = _tc['tx_hashes']
        tx_map = _tc['tx_map']
        tx_pairs = _tc['pairs']

        self.node.mining2_txs_var.set(tx_map) # let node.py know not to evict these transactions
        
        previous_share = self.node.tracker.items[self.node.best_share_var.value] if self.node.best_share_var.value is not None else None
        if previous_share is None:
            share_type = p2pool_data.get_genesis_share_type(self.node.net)
        else:
            previous_share_type = type(previous_share)
            
            if (not getattr(self.node.net, 'V36_ENABLED', True)
                    or previous_share_type.SUCCESSOR is None
                    or self.node.tracker.get_height(previous_share.hash) < self.node.net.CHAIN_LENGTH):
                share_type = previous_share_type
            else:
                successor_type = previous_share_type.SUCCESSOR
                
                counts = p2pool_data.get_desired_version_counts(self.node.tracker,
                    self.node.tracker.get_nth_parent_hash(previous_share.hash, self.node.net.CHAIN_LENGTH*9//10), self.node.net.CHAIN_LENGTH//10)
                upgraded = counts.get(successor_type.VERSION, 0)/sum(counts.values())
                if upgraded > .65:
                    print('Switchover imminent. Upgraded: %.3f%% Threshold: %.3f%%' % (upgraded*100, 95))
                # Share -> NewShare only valid if 95% of hashes in [net.CHAIN_LENGTH*9//10, net.CHAIN_LENGTH] for new version
                if counts.get(successor_type.VERSION, 0) > sum(counts.values())*95//100:
                    share_type = successor_type
                else:
                    share_type = previous_share_type

        local_addr_rates = self.get_local_addr_rates()
        
        if desired_share_target is None:
            desired_share_target = 2**256-1
            #local_hash_rate = self._estimate_local_hash_rate()
            local_hash_rate = local_addr_rates.get(address, 0)
            if local_hash_rate > 0.0:
                desired_share_target = min(desired_share_target,
                    bitcoin_data.average_attempts_to_target(local_hash_rate * self.node.net.SHARE_PERIOD / 0.0167)) # limit to 1.67% of pool shares by modulating share difficulty
            
            if self.node.punish:
                print("trying to punish a share by mining a low-diff share")
                desired_share_target = bitcoin_data.difficulty_to_target(1.)
            local_addr_rates = self.get_local_addr_rates()
            lookbehind = 3600//self.node.net.SHARE_PERIOD
            block_subsidy = self.node.bitcoind_work.value.get('payout_subsidy', self.node.bitcoind_work.value['subsidy'])
            if previous_share is not None and self.node.tracker.get_height(previous_share.hash) > lookbehind:
                expected_payout_per_block = local_addr_rates.get(address, 0)* self.node.net.PARENT.DUMB_SCRYPT_DIFF / p2pool_data.get_pool_attempts_per_second(self.node.tracker, self.node.best_share_var.value, lookbehind) \
                    * block_subsidy*(1-self.donation_percentage/100) # XXX doesn't use global stale rate to compute pool hash
                if expected_payout_per_block < self.node.net.PARENT.DUST_THRESHOLD:
                    desired_share_target = min(desired_share_target,
                        bitcoin_data.average_attempts_to_target((bitcoin_data.target_to_average_attempts(self.node.bitcoind_work.value['bits'].target)*self.node.net.SPREAD)*self.node.net.PARENT.DUST_THRESHOLD/block_subsidy)
                    )
        
        if getattr(self.node.net, 'LTC_V36_MERGED', False):
            from p2pool import ltc_merged
            merged_addresses = self._merged_by_user.get(user, [])
            if self.merged_work.value:
                try:
                    ltc_mm_entries = self._build_ltc_merged_entries(self.node.best_share_var.value)
                    mm_data = ltc_merged.build_aux_commitment(ltc_mm_entries)
                except Exception:
                    log.err(None, 'Error building LTC merged block:')
                    ltc_mm_entries = []
                    mm_data = b''

        _plan = None
        if share_type.VERSION >= 34:
            if _tc.get('plan_cls') is not share_type or _tc.get('plan') is None:
                _tc['plan'] = share_type.build_tx_plan(tx_pairs, tx_map, self.node.net)
                _tc['plan_cls'] = share_type
                _tc['other_transactions'] = None
            _plan = _tc['plan']
        if True:
            extra_share_data = {}
            if getattr(self.node.net.PARENT, 'PAYMENTS_IN_SHARE_DATA', False):
                extra_share_data['payment_amount'] = int(self.current_work.value.get('payment_amount', 0))
                extra_share_data['packed_payments'] = self.current_work.value.get('packed_payments') or []
            share_info, gentx, other_transaction_hashes, get_share = share_type.generate_transaction(
                tracker=self.node.tracker,
                share_data=dict(
                    previous_share_hash=self.node.best_share_var.value,
                    coinbase=(script.create_push_script([
                        self.current_work.value['height'],
                        ] + ([mm_data] if mm_data else []) + [
                    ]) + (self.args.coinbtext.encode('utf-8') if getattr(self.args, 'coinbtext', None) else b'/P2Pool/') + self.current_work.value['coinbaseflags'])[:100],
                    nonce=random.randrange(2**32),
                    address=address,
                    subsidy=self.current_work.value['subsidy'],
                    donation=math.perfect_round(65535*self.donation_percentage/100),
                    stale_info=(lambda st, total, st_rec:
                        'orphan' if st[0] > st_rec[0] else
                        'doa' if st[1] > st_rec[1] else
                        None
                    )(*self.get_stale_counts()),
                    desired_version=(
                        share_type.VOTING_VERSION if not getattr(self.node.net, 'V36_ENABLED', True)
                        else (share_type.SUCCESSOR if share_type.SUCCESSOR is not None else share_type).VOTING_VERSION),
                    **(dict(reserved_outputs=self.current_work.value['reserved_outputs']) if (share_type.VERSION >= 36 and 'reserved_outputs' in self.current_work.value) else {}),
                    **extra_share_data
                ),
                block_target=self.current_work.value['bits'].target,
                desired_timestamp=int(time.time() + 0.5),
                desired_target=desired_share_target,
                ref_merkle_link=dict(branch=[], index=0),
                desired_other_transaction_hashes_and_fees=tx_pairs,
                net=self.node.net,
                known_txs=tx_map,
                base_subsidy=self.node.net.PARENT.SUBSIDY_FUNC(self.current_work.value['height']),
                tx_plan=_plan,
                **({'merged_addresses': merged_addresses,
                    'merged_coinbase_info': [e['info'] for e in ltc_mm_entries],
                    'message_data': b''} if getattr(self.node.net, 'LTC_V36_MERGED', False) else {}),
            )
        
        packed_gentx = bitcoin_data.tx_id_type.pack(gentx) # stratum miners work with stripped transactions
        if _plan is not None:
            if _tc.get('other_transactions') is None:
                _tc['other_transactions'] = [tx_map[tx_hash] for tx_hash in other_transaction_hashes]
            other_transactions = _tc['other_transactions']
        else:
            other_transactions = [tx_map[tx_hash] for tx_hash in other_transaction_hashes]

        del tx_hashes
        if self.node.cur_share_ver >= 34:
            tx_map = {} # we can free up this memory now
        
        mm_later = [(dict(aux_work, target=aux_work['target'] if aux_work['target'] != 'p2pool' else share_info['bits'].target), index, hashes) for aux_work, index, hashes in mm_later]
        
        if desired_pseudoshare_target is None:
            target = 2**256-1
            local_hash_rate = self._estimate_local_hash_rate()
            if local_hash_rate is not None:
                target = min(target,
                    pseudoshare_target_for_rate(local_hash_rate)) # limit to 1 share response every second by modulating pseudoshare difficulty
            else:
                # If we don't yet have an estimated node hashrate, then we still need to not undershoot the difficulty.
                # Otherwise, we might get 1 PH/s of hashrate on difficulty settings appropriate for 1 GH/s.
                # 1/3000th the difficulty of a full share should be a reasonable upper bound. That way, if
                # one node has the whole p2pool hashrate, it will still only need to process one pseudoshare
                # every ~0.01 seconds.
                block_subsidy = self.node.bitcoind_work.value.get('payout_subsidy', self.node.bitcoind_work.value['subsidy'])
                target = min(target, 3000 * bitcoin_data.average_attempts_to_target((bitcoin_data.target_to_average_attempts(
                    self.node.bitcoind_work.value['bits'].target)*self.node.net.SPREAD)*self.node.net.PARENT.DUST_THRESHOLD/block_subsidy))
        else:
            target = desired_pseudoshare_target
        target = max(target, share_info['bits'].target)
        for aux_work, index, hashes in mm_later:
            target = max(target, aux_work['target'])
        for _e in ltc_mm_entries:
            target = max(target, _e['target'])
        target = math.clip(target, self.node.net.PARENT.SANE_TARGET_RANGE)
        
        getwork_time = time.time()
        lp_count = (self._ltc_work_epoch if getattr(self.node.net, 'LTC_V36_MERGED', False)
                    else self.new_work_event.times)
        if share_info.get('segwit_data', None) is None:
            _mk = tuple(other_transaction_hashes)
            _mc = getattr(self, '_merkle_cache', None)
            if _mc is None:
                _mc = {}
                self._merkle_cache = _mc
            merkle_link = _mc.get(_mk)
            if merkle_link is None:
                merkle_link = bitcoin_data.calculate_merkle_link([None] + other_transaction_hashes, 0)
                if len(_mc) > 4:
                    _mc.clear()
                _mc[_mk] = merkle_link
        else:
            merkle_link = share_info['segwit_data']['txid_merkle_link']
        del other_transaction_hashes

        if print_throttle == 0.0:
            print_throttle = time.time()
        else:
            current_time = time.time()
            if (current_time - print_throttle) > 5.0:
                print('New work! Share diff: %.02f Block value: %.2f %s (%i tx, %.0f kB)' % (
                    bitcoin_data.target_to_difficulty(share_info['bits'].target),
                    self.current_work.value['subsidy']/bitcoin_data.sats_per_coin(self.node.net), self.node.net.PARENT.SYMBOL,
                    len(self.current_work.value['transactions']),
                    sum((len(tx['data'])//2 if isinstance(tx, dict) and 'data' in tx else bitcoin_data.get_size(tx) for tx in self.current_work.value['transactions']))/1000.,
                ))
                print_throttle = time.time()

        #need this for stats
        self.last_work_shares.value[address] = share_info['bits']
        
        ba = dict(
            version=max(self.current_work.value['version'], getattr(self.node.net, 'MIN_BLOCK_VERSION', 0x20000000)),
            previous_block=self.current_work.value['previous_block'],
            merkle_link=merkle_link,
            coinb1=packed_gentx[:-self.COINBASE_NONCE_LENGTH-4],
            coinb2=packed_gentx[-4:],
            timestamp=self.current_work.value['time'],
            mintime=self.current_work.value.get('mintime'),
            curtime=self.current_work.value.get('curtime'),
            bits=self.current_work.value['bits'],
            min_share_target=share_info['bits'].target,
            share_target=target,
        )
        
        received_header_hashes = set()
        
        def got_response(header, username, coinbase_nonce, pseudoshare_target):
            t0 = time.time()
            assert len(coinbase_nonce) == self.COINBASE_NONCE_LENGTH
            new_packed_gentx = packed_gentx[:-self.COINBASE_NONCE_LENGTH-4] + coinbase_nonce + packed_gentx[-4:] if coinbase_nonce != '\0'*self.COINBASE_NONCE_LENGTH else packed_gentx
            new_gentx = bitcoin_data.tx_type.unpack(new_packed_gentx) if coinbase_nonce != '\0'*self.COINBASE_NONCE_LENGTH else gentx
            if bitcoin_data.is_segwit_tx(gentx): # reintroduce witness data to the gentx produced by stratum miners
                new_gentx['marker'] = 0
                new_gentx['flag'] = gentx['flag']
                new_gentx['witness'] = gentx['witness']
            new_hexed_gentx = binascii.hexlify(bitcoin_data.tx_type.pack(new_gentx)).decode()
            
            header_hash = getattr(self.node.net.PARENT, 'BLOCKHASH_FUNC', bitcoin_data.hash256)(bitcoin_data.block_header_type.pack(header))
            pow_hash = self.node.net.PARENT.POW_FUNC(bitcoin_data.block_header_type.pack(header))
            try:
                if pow_hash <= header['bits'].target or p2pool.DEBUG:
                    if pow_hash <= header['bits'].target:
                        print()
                        print('GOT BLOCK FROM MINER! Passing to bitcoind! %s%064x' % (self.node.net.PARENT.BLOCK_EXPLORER_URL_PREFIX, header_hash))
                        rtt_target = self.current_work.value.get('rtt_target')
                        if (rtt_target is not None and pow_hash > rtt_target and
                                self.current_work.value.get('previous_block') == header['previous_block']):
                            print('Warning: block misses the eCash real-time target from the last template (%064x > %064x).' % (pow_hash, rtt_target))
                            print('The RTT loosens over time, so the node may still accept it; otherwise it will be parked.')
                        print()
                    helper.submit_block(dict(header=header, txs=[new_hexed_gentx] + [tx["data"] if isinstance(tx, dict) and "data" in tx else binascii.hexlify(bitcoin_data.tx_type.pack(tx)).decode() for tx in other_transactions]), False, self.node)
            except:
                log.err(None, 'Error while processing potential block:')
            
            username, _, _, _ = self.get_user_details(username)
            assert header['previous_block'] == ba['previous_block']
            assert header['merkle_root'] == bitcoin_data.check_merkle_link(bitcoin_data.hash256(new_packed_gentx), merkle_link)
            assert header['bits'] == ba['bits']
            
            on_time = ((self._ltc_work_epoch == lp_count) if getattr(self.node.net, 'LTC_V36_MERGED', False)
                       else (self.new_work_event.times == lp_count))
            
            if getattr(self.node.net, 'LTC_V36_MERGED', False):
                self._submit_ltc_merged_blocks(ltc_mm_entries, new_gentx,
                                               header, header_hash, merkle_link,
                                               pow_hash, username)
            else:
                for aux_work, index, hashes in mm_later:
                    try:
                        if pow_hash <= aux_work['target'] or p2pool.DEBUG:
                            sub_meth = aux_work['merged_proxy'].rpc_getauxblock
                            df = deferral.retry('Error submitting merged block: (will retry)', 10, 10)(sub_meth)(
                                binascii.hexlify(pack.IntType(256, 'big').pack(aux_work['hash'])).decode(),
                                bitcoin_data.aux_pow_type.pack(dict(
                                    merkle_tx=dict(
                                        tx=new_gentx,
                                        block_hash=header_hash,
                                        merkle_link=merkle_link,
                                    ),
                                    merkle_link=bitcoin_data.calculate_merkle_link(hashes, index),
                                    parent_block_header=header,
                                )).hex(),
                            )
                            @df.addCallback
                            def _(result, aux_work=aux_work):
                                if result != (pow_hash <= aux_work['target']):
                                    print('Merged block submittal result: %s Expected: %s' % (result, pow_hash <= aux_work['target']), file=sys.stderr)
                                else:
                                    print('Merged block submittal result: %s' % (result,))
                            @df.addErrback
                            def _(err):
                                log.err(err, 'Error submitting merged block:')
                    except:
                        log.err(None, 'Error while processing merged mining POW:')
            
            if pow_hash <= share_info['bits'].target and header_hash not in received_header_hashes:
                last_txout_nonce = pack.IntType(8*self.COINBASE_NONCE_LENGTH).unpack(coinbase_nonce)
                share = get_share(header, last_txout_nonce)
                
                print('GOT SHARE! %s %s prev %s age %.2fs%s' % (
                    username,
                    p2pool_data.format_hash(share.hash),
                    p2pool_data.format_hash(share.previous_hash),
                    time.time() - getwork_time,
                    ' DEAD ON ARRIVAL' if not on_time else '',
                ))

                if self.node.cur_share_ver < 34:
                    # node.py will sometimes forget transactions if bitcoind's work has changed since this stratum
                    # job was assigned. Fortunately, the tx_map is still in in our scope from this job, so we can use that
                    # to refill it if needed.

                    known_txs = self.node.known_txs_var.value
                    missing = {hsh:val for (hsh, val) in tx_map.items() if not hsh in known_txs}
                    if missing:
                        print("Warning: %i transactions were erroneously evicted from known_txs_var. Refilling now." % len(missing))
                        self.node.known_txs_var.add(missing)

                self.my_share_hashes.add(share.hash)
                if not on_time:
                    self.my_doa_share_hashes.add(share.hash)
                
                sibling_count = len(self.node.tracker.reverse.get(share.previous_hash, set()))
                if on_time or sibling_count < 4:
                    self.node.tracker.add(share)
                else:
                    print("Already have %i DOA shares with this parent. Not adding more." % sibling_count)
                if on_time:
                    self.node.set_best_share()
                else:
                    print("Not considering work switching to DOA share")
                
                try:
                    if (pow_hash <= header['bits'].target or p2pool.DEBUG) and self.node.p2p_node is not None:
                        self.node.p2p_node.broadcast_share(share.hash)
                except:
                    log.err(None, 'Error forwarding block solution:')
                
                self.share_received.happened(bitcoin_data.target_to_average_attempts(share.target), not on_time, share.hash)

            accepted = False
            if pow_hash > pseudoshare_target:
                print('Worker %s submitted share with hash > target:' % (username,))
                print('    Hash:   %064x' % (pow_hash,))
                print('    Target: %064x' % (pseudoshare_target,))
            elif header_hash in received_header_hashes:
                print('Worker %s submitted share more than once!' % (username,), file=sys.stderr)
            else:
                accepted = True
                received_header_hashes.add(header_hash)
                
                self.pseudoshare_received.happened(bitcoin_data.target_to_average_attempts(pseudoshare_target), not on_time, username)
                self.recent_shares_ts_work.append((time.time(), bitcoin_data.target_to_average_attempts(pseudoshare_target)))
                while len(self.recent_shares_ts_work) > 50:
                    self.recent_shares_ts_work.pop(0)
                self.local_rate_monitor.add_datum(dict(work=bitcoin_data.target_to_average_attempts(pseudoshare_target), dead=not on_time, user=username, share_target=share_info['bits'].target))
                self.local_addr_rate_monitor.add_datum(dict(work=bitcoin_data.target_to_average_attempts(pseudoshare_target), address=address))
            t1 = time.time()
            if p2pool.BENCH and (t1-t0) > .01: print("%8.3f ms for work.py:got_response(%s)" % ((t1-t0)*1000., username))

            return accepted
        t1 = time.time()
        if p2pool.BENCH: print("%8.3f ms for work.py:get_work(%s, %s)" % ((t1-t0)*1000., user, address))
        if _WORK_STATS:
            _dt = time.time() - t0
            _WS['d'].append(_dt)
            _WS['t'].append(time.time())
            if len(_WS['d']) >= 100:
                _ds = sorted(_WS['d'])
                print('WORK_STATS n=100 avg=%.3fms p50=%.3fms p90=%.3fms max=%.3fms span=%.3fs' % (
                    sum(_ds)/len(_ds)*1000., _ds[50]*1000., _ds[90]*1000., _ds[-1]*1000., _WS['t'][-1]-_WS['t'][0]))
                _WS['d'].clear(); _WS['t'].clear()
        return ba, got_response
