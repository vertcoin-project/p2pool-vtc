
from collections import deque

import os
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

    Keep this in one place so the regression is testable.
    """
    return bitcoin_data.average_attempts_to_target(hash_rate * 1)

class WorkerBridge(worker_interface.WorkerBridge):
    COINBASE_XNONCE1_LENGTH = 1
    COINBASE_NONCE_LENGTH = 8
    
    def __init__(self, node, my_address, donation_percentage,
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
        
        # COMBINE WORK
        
        self.current_work = variable.Variable(None)
        def compute_work():
            t = self.node.bitcoind_work.value
            bb = self.node.best_block_header.value
            if bb is not None and bb['previous_block'] == t['previous_block'] and self.node.net.PARENT.POW_FUNC(bitcoin_data.block_header_type.pack(bb)) <= t['bits'].target:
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

        @self.current_work.transitioned.watch
        def _(before, after):
            # trigger LP if version/previous_block/bits changed or transactions changed from nothing
            if any(before[x] != after[x] for x in ['version', 'previous_block', 'bits']) or (not before['transactions'] and after['transactions']):
                self.new_work_event.happened()
        self.node.best_share_var.changed.watch(lambda _: self.new_work_event.happened())
    
    def stop(self):
        self.running = False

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
        if '_' in user:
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
                self.node.net.PARENT.ALLOW_TAPROOT_PAYOUTS = False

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
            share_type = type(previous_share)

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
                    desired_version=share_type.VOTING_VERSION,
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
        target = math.clip(target, self.node.net.PARENT.SANE_TARGET_RANGE)
        
        getwork_time = time.time()
        lp_count = self.new_work_event.times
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
        if len(self.last_work_shares.value) > 20000:
            self.last_work_shares.value.clear()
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
                        print()
                    helper.submit_block(dict(header=header, txs=[new_hexed_gentx] + [tx["data"] if isinstance(tx, dict) and "data" in tx else binascii.hexlify(bitcoin_data.tx_type.pack(tx)).decode() for tx in other_transactions]), False, self.node, block_height=self.current_work.value['height'])
            except:
                log.err(None, 'Error while processing potential block:')
            
            try:
                username, _, _, _ = self.get_user_details(username)
            except Exception:
                pass
            assert header['previous_block'] == ba['previous_block']
            assert header['merkle_root'] == bitcoin_data.check_merkle_link(bitcoin_data.hash256(new_packed_gentx), merkle_link)
            assert header['bits'] == ba['bits']
            
            on_time = (self.new_work_event.times == lp_count)
            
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
