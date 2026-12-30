

import errno
import json
import os
import sys
import time
import traceback

from twisted.internet import defer, reactor
from twisted.python import log
from twisted.web import resource, static

import p2pool
from p2pool.bitcoin import data as bitcoin_data
from . import data as p2pool_data, p2p
from . import web_ext
import binascii
from p2pool.util import deferral, deferred_resource, graph, math, memory, pack, variable

def _atomic_read(filename):
    try:
        with open(filename, 'rb') as f:
            return f.read()
    except IOError as e:
        if e.errno != errno.ENOENT:
            raise
    try:
        with open(filename + '.new', 'rb') as f:
            return f.read()
    except IOError as e:
        if e.errno != errno.ENOENT:
            raise
    return None

def _atomic_write(filename, data):
    if isinstance(data, str):
        data = data.encode('utf-8')
    with open(filename + '.new', 'wb') as f:
        f.write(data)
        f.flush()
        try:
            os.fsync(f.fileno())
        except:
            pass
    try:
        os.rename(filename + '.new', filename)
    except: # XXX windows can't overwrite
        os.remove(filename)
        os.rename(filename + '.new', filename)

def get_web_root(wb, datadir_path, bitcoind_getinfo_var, stop_event=variable.Event(), static_dir=None):
    node = wb.node
    start_time = time.time()
    
    web_root = resource.Resource()
    
    def get_users():
        height, last = node.tracker.get_height_and_last(node.best_share_var.value)
        weights, total_weight, donation_weight = node.tracker.get_cumulative_weights(node.best_share_var.value, min(height, 720), 65535*2**256)
        res = {}
        for addr in sorted(weights, key=lambda s: weights[s]):
            res[addr] = weights[addr]/total_weight
        return res
    
    def get_current_scaled_txouts(scale, trunc=0):
        txouts = node.get_current_txouts()
        total = sum(txouts.values())
        results = dict((addr, value*scale//total) for addr, value in txouts.items())
        if trunc > 0:
            total_random = 0
            random_set = set()
            for s in sorted(results, key=results.__getitem__):
                if results[s] >= trunc:
                    break
                total_random += results[s]
                random_set.add(s)
            if total_random:
                winner = math.weighted_choice((addr, results[script]) for addr in random_set)
                for addr in random_set:
                    del results[addr]
                results[winner] = total_random
        if sum(results.values()) < int(scale):
            results[math.weighted_choice(iter(results.items()))] += int(scale) - sum(results.values())
        return results
    
    def get_patron_sendmany(total=None, trunc='0.01'):
        if total is None:
            return 'need total argument. go to patron_sendmany/<TOTAL>'
        _sat = bitcoin_data.sats_per_coin(node.net)
        total = int(float(total)*_sat)
        trunc = int(float(trunc)*_sat)
        return json.dumps(dict(
            (bitcoin_data.script2_to_address(script, -1, -1, node.net.PARENT), value/_sat)
            for script, value in get_current_scaled_txouts(total, trunc).items()
            if bitcoin_data.script2_to_address(script, -1, -1, node.net.PARENT) is not None
        ))
    
    def get_low_height_global_stats():
        # c2pool/p2pool web-static fallback when sharechain height < 10:
        # still expose network info instead of JSON null
        _diff = None
        try:
            _diff = bitcoin_data.target_to_difficulty(wb.current_work.value['bits'].target)
        except Exception:
            pass
        _net_rate = (_diff * 2**32 // node.net.PARENT.BLOCK_PERIOD) if _diff is not None else None
        try:
            _net_height = node.bitcoind_work.value['height']
        except Exception:
            _net_height = None
        return dict(
            pool_nonstale_hash_rate=0.0,
            pool_hash_rate=0.0,
            pool_stale_prop=0.0,
            min_difficulty=0.0,
            network_block_difficulty=_diff,
            network_hashrate=_net_rate,
            network_height=_net_height,
        )

    def get_low_height_local_stats():
        # Sharechain height < 10: do not return None (dashboard reads local_stats.peers
        # and would show Peers 0 even when p2p peers exist). Return safe partial stats
        # including real p2p peers, connected miners and their local rates.
        try:
            miner_hash_rates, miner_dead_hash_rates = wb.get_local_rates()
        except Exception:
            miner_hash_rates, miner_dead_hash_rates = {}, {}
        miner_last_difficulties = {}
        try:
            for addr in wb.last_work_shares.value:
                miner_last_difficulties[addr] = bitcoin_data.target_to_difficulty(wb.last_work_shares.value[addr].target)
        except Exception:
            pass
        try:
            _sessions = getattr(wb, 'stratum_sessions', None) or {}
        except Exception:
            _sessions = {}
        try:
            _peers = getattr(getattr(node, 'p2p_node', None), 'peers', None) or {}
            _incoming = sum(1 for peer in _peers.values() if getattr(peer, 'incoming', False))
            _outgoing = sum(1 for peer in _peers.values() if not getattr(peer, 'incoming', False))
        except Exception:
            _incoming = _outgoing = 0
        try:
            _addr_rates = wb.get_local_addr_rates()
        except Exception:
            _addr_rates = {}
        try:
            (_orph, _doa), _shares, _ = wb.get_stale_counts()
        except Exception:
            _orph = _doa = _shares = 0
        try:
            _block_value = node.bitcoind_work.value['subsidy']/bitcoin_data.sats_per_coin(node.net)
            _donation = wb.donation_percentage/100.0
            _mine_net = _block_value*(1 - _donation)
            _attempts_block = bitcoin_data.target_to_average_attempts(node.bitcoind_work.value['bits'].target)
        except Exception:
            _block_value = _mine_net = 0.0
            _donation = 0.0
            _attempts_block = None
        try:
            _pplns_n = int(node.net.REAL_CHAIN_LENGTH)
            _pplns_sec = int(_pplns_n*node.net.SHARE_PERIOD)
        except Exception:
            _pplns_n = _pplns_sec = 0
        try:
            _proto = p2p.Protocol.VERSION
        except Exception:
            _proto = None
        return dict(
            my_hash_rates_in_last_hour=dict(note="DEPRECATED", nonstale=0.0, rewarded=0.0, actual=0.0),
            my_share_counts_in_last_hour=dict(shares=0, unstale_shares=0, stale_shares=0, orphan_stale_shares=0, doa_stale_shares=0),
            my_stale_proportions_in_last_hour=dict(stale=None, orphan_stale=None, dead_stale=None),
            miner_hash_rates=miner_hash_rates,
            miner_dead_hash_rates=miner_dead_hash_rates,
            miner_last_difficulties=miner_last_difficulties,
            efficiency_if_miner_perfect=None,
            efficiency=None,
            peers=dict(incoming=_incoming, outgoing=_outgoing),
            shares=dict(total=_shares, orphan=_orph, dead=_doa),
            uptime=time.time() - start_time,
            attempts_to_share=None,
            attempts_to_block=_attempts_block,
            block_value=_block_value,
            donation_proportion=_donation,
            author_fee_percent=wb.donation_percentage if hasattr(wb, 'donation_percentage') else 0,
            block_value_miner_gross=_block_value,
            block_value_miner_net=_mine_net,
            block_value_miner=_mine_net,
            block_value_fee=0.0,
            block_value_superblock=0.0,
            block_value_payments=[],
            block_value_burn=0.0,
            node_role='miner',
            node_role_basis='stratum_listener',
            notices=[],
            workers_silent=[],
            workers_payout_warnings=[],
            pplns_window=dict(share_count=_pplns_n, seconds=_pplns_sec),
            stratum_sessions=len(_sessions),
            node_shares=0,
            node_fee_merged=0.0,
            node_fee_ltc=0.0,
            node_fee_doge=0.0,
            node_fee_merged_symbol=None,
            attempts_to_merged_block=None,
            worker_count=len(miner_hash_rates),
            unique_miner_count=len(_addr_rates),
            connected_miners=len(_sessions),
            version=p2pool.__version__,
            protocol_version=_proto,
            fee=getattr(wb, 'worker_fee', None),
        )

    def get_global_stats():
        # averaged over last hour
        if node.best_share_var.value is None or node.tracker.get_height(node.best_share_var.value) < 10:
            return get_low_height_global_stats()
        lookbehind = min(node.tracker.get_height(node.best_share_var.value), 10800//node.net.SHARE_PERIOD)
        
        nonstale_hash_rate = p2pool_data.get_pool_attempts_per_second(node.tracker, node.best_share_var.value, lookbehind)
        stale_prop = p2pool_data.get_average_stale_prop(node.tracker, node.best_share_var.value, lookbehind)
        diff = bitcoin_data.target_to_difficulty(wb.current_work.value['bits'].target)

        return dict(
            pool_nonstale_hash_rate=nonstale_hash_rate,
            pool_hash_rate=nonstale_hash_rate/(1 - stale_prop),
            pool_stale_prop=stale_prop,
            min_difficulty=bitcoin_data.target_to_difficulty(node.tracker.items[node.best_share_var.value].max_target),
            network_block_difficulty=diff,
            network_hashrate=(diff * 2**32 // node.net.PARENT.BLOCK_PERIOD),
            network_height=node.bitcoind_work.value['height'],
        )
    
    def get_local_stats():
        if node.best_share_var.value is None or node.tracker.get_height(node.best_share_var.value) < 10:
            return get_low_height_local_stats()
        lookbehind = min(node.tracker.get_height(node.best_share_var.value), 10800//node.net.SHARE_PERIOD)
        
        global_stale_prop = p2pool_data.get_average_stale_prop(node.tracker, node.best_share_var.value, lookbehind)
        
        my_unstale_count = sum(1 for share in node.tracker.get_chain(node.best_share_var.value, lookbehind) if share.hash in wb.my_share_hashes)
        my_orphan_count = sum(1 for share in node.tracker.get_chain(node.best_share_var.value, lookbehind) if share.hash in wb.my_share_hashes and share.share_data['stale_info'] == 'orphan')
        my_doa_count = sum(1 for share in node.tracker.get_chain(node.best_share_var.value, lookbehind) if share.hash in wb.my_share_hashes and share.share_data['stale_info'] == 'doa')
        my_share_count = my_unstale_count + my_orphan_count + my_doa_count
        my_stale_count = my_orphan_count + my_doa_count
        
        my_stale_prop = my_stale_count/my_share_count if my_share_count != 0 else None
        
        my_work = sum(bitcoin_data.target_to_average_attempts(share.target)
            for share in node.tracker.get_chain(node.best_share_var.value, lookbehind - 1)
            if share.hash in wb.my_share_hashes)
        actual_time = (node.tracker.items[node.best_share_var.value].timestamp -
            node.tracker.items[node.tracker.get_nth_parent_hash(node.best_share_var.value, lookbehind - 1)].timestamp)
        share_att_s = my_work / actual_time
        
        miner_hash_rates, miner_dead_hash_rates = wb.get_local_rates()
        (stale_orphan_shares, stale_doa_shares), shares, _ = wb.get_stale_counts()

        miner_last_difficulties = {}
        for addr in wb.last_work_shares.value:
            miner_last_difficulties[addr] = bitcoin_data.target_to_difficulty(wb.last_work_shares.value[addr].target)
        
        # c2pool web-static compatibility fields
        _sessions = getattr(wb, 'stratum_sessions', None) or {}
        _att_merged = None
        _merged = getattr(wb, 'merged_work', None)
        if _merged is not None:
            try:
                _tg = [v['target'] for v in _merged.value.values() if isinstance(v.get('target'), int)]
                if _tg:
                    _att_merged = bitcoin_data.target_to_average_attempts(min(_tg))
            except Exception:
                pass
        try:
            _addr_rates = wb.get_local_addr_rates()
        except Exception:
            _addr_rates = {}
        _block_value = node.bitcoind_work.value['subsidy']/bitcoin_data.sats_per_coin(node.net)
        _mine_net = _block_value*(1 - wb.donation_percentage/100.0)
        
        return dict(
            my_hash_rates_in_last_hour=dict(
                note="DEPRECATED",
                nonstale=share_att_s,
                rewarded=share_att_s/(1 - global_stale_prop),
                actual=share_att_s/(1 - my_stale_prop) if my_stale_prop is not None else 0, # 0 because we don't have any shares anyway
            ),
            my_share_counts_in_last_hour=dict(
                shares=my_share_count,
                unstale_shares=my_unstale_count,
                stale_shares=my_stale_count,
                orphan_stale_shares=my_orphan_count,
                doa_stale_shares=my_doa_count,
            ),
            my_stale_proportions_in_last_hour=dict(
                stale=my_stale_prop,
                orphan_stale=my_orphan_count/my_share_count if my_share_count != 0 else None,
                dead_stale=my_doa_count/my_share_count if my_share_count != 0 else None,
            ),
            miner_hash_rates=miner_hash_rates,
            miner_dead_hash_rates=miner_dead_hash_rates,
            miner_last_difficulties=miner_last_difficulties,
            efficiency_if_miner_perfect=(1 - stale_orphan_shares/shares)/(1 - global_stale_prop) if shares else None, # ignores dead shares because those are miner's fault and indicated by pseudoshare rejection
            efficiency=(1 - (stale_orphan_shares+stale_doa_shares)/shares)/(1 - global_stale_prop) if shares else None,
            peers=dict(
                incoming=sum(1 for peer in node.p2p_node.peers.values() if peer.incoming),
                outgoing=sum(1 for peer in node.p2p_node.peers.values() if not peer.incoming),
            ),
            shares=dict(
                total=shares,
                orphan=stale_orphan_shares,
                dead=stale_doa_shares,
            ),
            uptime=time.time() - start_time,
            attempts_to_share=bitcoin_data.target_to_average_attempts(node.tracker.items[node.best_share_var.value].max_target),
            attempts_to_block=bitcoin_data.target_to_average_attempts(node.bitcoind_work.value['bits'].target),
            block_value=node.bitcoind_work.value['subsidy']/bitcoin_data.sats_per_coin(node.net),
            donation_proportion=wb.donation_percentage/100,
            author_fee_percent=wb.donation_percentage,
            block_value_miner_gross=_block_value,
            block_value_miner_net=_mine_net,
            block_value_miner=_mine_net,
            block_value_fee=0.0,
            block_value_superblock=0.0,
            block_value_payments=[],
            block_value_burn=0.0,
            node_role='miner',
            node_role_basis='stratum_listener',
            notices=[],
            workers_silent=[],
            workers_payout_warnings=[],
            pplns_window=dict(share_count=int(node.net.REAL_CHAIN_LENGTH), seconds=int(node.net.REAL_CHAIN_LENGTH*node.net.SHARE_PERIOD)),
            stratum_sessions=len(_sessions),
            node_shares=my_share_count,
            node_fee_merged=0.0,
            node_fee_ltc=0.0,
            node_fee_doge=0.0,
            node_fee_merged_symbol=None,
            attempts_to_merged_block=_att_merged,
            worker_count=len(miner_hash_rates),
            unique_miner_count=len(_addr_rates),
            connected_miners=len(_sessions),
            version=p2pool.__version__,
            protocol_version=p2p.Protocol.VERSION,
            fee=wb.worker_fee,
        )
    
    class WebInterface(deferred_resource.DeferredResource):
        def __init__(self, func, mime_type='application/json', args=()):
            deferred_resource.DeferredResource.__init__(self)
            self.func, self.mime_type, self.args = func, mime_type, args
        
        def getChild(self, child, request):
            if isinstance(child, bytes):
                child = child.decode('utf-8', 'replace')
            return WebInterface(self.func, self.mime_type, self.args + (child,))
        
        @defer.inlineCallbacks
        def render_GET(self, request):
            request.setHeader(b'Content-Type', self.mime_type.encode())
            request.setHeader(b'Access-Control-Allow-Origin', b'*')
            res = yield self.func(*self.args)
            if self.mime_type == 'application/json':
                res = json.dumps(res)
            if isinstance(res, str):
                res = res.encode('utf-8')
            defer.returnValue(res)
    
    def decent_height():
        return min(node.tracker.get_height(node.best_share_var.value), 720)
    web_root.putChild(b'rate', WebInterface(lambda: p2pool_data.get_pool_attempts_per_second(node.tracker, node.best_share_var.value, decent_height())/(1-p2pool_data.get_average_stale_prop(node.tracker, node.best_share_var.value, decent_height()))))
    web_root.putChild(b'difficulty', WebInterface(lambda: bitcoin_data.target_to_difficulty(node.tracker.items[node.best_share_var.value].max_target)))
    web_root.putChild(b'users', WebInterface(get_users))
    web_root.putChild(b'user_stales', WebInterface(lambda:
        p2pool_data.get_user_stale_props(node.tracker, node.best_share_var.value,
            node.tracker.get_height(node.best_share_var.value), node.net.PARENT)))
    web_root.putChild(b'fee', WebInterface(lambda: wb.worker_fee))
    web_root.putChild(b'current_payouts', WebInterface(lambda: dict(
        (address, value/bitcoin_data.sats_per_coin(node.net)) for address, value
            in node.get_current_txouts().items())))
    web_root.putChild(b'patron_sendmany', WebInterface(get_patron_sendmany, 'text/plain'))
    web_root.putChild(b'global_stats', WebInterface(get_global_stats))
    web_root.putChild(b'local_stats', WebInterface(get_local_stats))
    web_root.putChild(b'peer_addresses', WebInterface(lambda: ' '.join('%s%s' % (peer.transport.getPeer().host, ':'+str(peer.transport.getPeer().port) if peer.transport.getPeer().port != node.net.P2P_PORT else '') for peer in node.p2p_node.peers.values())))
    web_root.putChild(b'peer_txpool_sizes', WebInterface(lambda: dict(('%s:%i' % (peer.transport.getPeer().host, peer.transport.getPeer().port), peer.remembered_txs_size) for peer in node.p2p_node.peers.values())))
    @defer.inlineCallbacks
    def get_pings():
        res = {}
        for peer in list(node.p2p_node.peers.values()):
            vals = []
            for i in range(3):
                v = yield peer.do_ping().addCallback(lambda x: x/0.001).addErrback(lambda fail: None)
                vals.append(v)
            vals = [v for v in vals if v is not None]
            res['%s:%i' % (peer.transport.getPeer().host, peer.transport.getPeer().port)] = (min(vals) if vals else None)
        defer.returnValue(res)
    web_root.putChild(b'pings', WebInterface(get_pings))
    web_root.putChild(b'peer_versions', WebInterface(lambda: dict(('%s:%i' % peer.addr, peer.other_sub_version) for peer in node.p2p_node.peers.values())))
    web_root.putChild(b'payout_addr', WebInterface(lambda: wb.address))
    web_root.putChild(b'payout_addrs', WebInterface(
        lambda: list(add['address'] for add in wb.pubkeys.keys)))
    web_root.putChild(b'recent_blocks', WebInterface(lambda: [dict(
        ts=s.timestamp,
        hash='%064x' % s.header_hash,
        number=p2pool_data.parse_bip0034(s.share_data['coinbase'])[0],
        share='%064x' % s.hash,
        miner=getattr(s, 'address', '') or '',
    ) for s in node.tracker.get_chain(node.best_share_var.value, min(node.tracker.get_height(node.best_share_var.value), node.net.CHAIN_LENGTH)) if s.pow_hash <= s.header['bits'].target]))
    web_root.putChild(b'uptime', WebInterface(lambda: time.time() - start_time))
    web_root.putChild(b'stale_rates', WebInterface(lambda: p2pool_data.get_stale_counts(node.tracker, node.best_share_var.value, decent_height(), rates=True)))
    
    new_root = resource.Resource()
    web_root.putChild(b'web', new_root)
    
    stat_log = []
    if os.path.exists(os.path.join(datadir_path, 'stats')):
        try:
            with open(os.path.join(datadir_path, 'stats'), 'rb') as f:
                stat_log = json.loads(f.read())
        except:
            log.err(None, 'Error loading stats:')
    def update_stat_log():
        while stat_log and stat_log[0]['time'] < time.time() - 24*60*60:
            stat_log.pop(0)
        
        lookbehind = 10800//node.net.SHARE_PERIOD
        if node.tracker.get_height(node.best_share_var.value) < lookbehind:
            return None
        
        global_stale_prop = p2pool_data.get_average_stale_prop(node.tracker, node.best_share_var.value, lookbehind)
        (stale_orphan_shares, stale_doa_shares), shares, _ = wb.get_stale_counts()
        miner_hash_rates, miner_dead_hash_rates = wb.get_local_rates()
        
        my_current_payout=0.0
        for add in wb.pubkeys.keys:
            my_current_payout += node.get_current_txouts().get(
                    add['address'], 0)/bitcoin_data.sats_per_coin(node.net)
        stat_log.append(dict(
            time=time.time(),
            pool_hash_rate=p2pool_data.get_pool_attempts_per_second(node.tracker, node.best_share_var.value, lookbehind)/(1-global_stale_prop),
            pool_stale_prop=global_stale_prop,
            local_hash_rates=miner_hash_rates,
            local_dead_hash_rates=miner_dead_hash_rates,
            shares=shares,
            stale_shares=stale_orphan_shares + stale_doa_shares,
            stale_shares_breakdown=dict(orphan=stale_orphan_shares, doa=stale_doa_shares),
            current_payout=my_current_payout,
            peers=dict(
                incoming=sum(1 for peer in node.p2p_node.peers.values() if peer.incoming),
                outgoing=sum(1 for peer in node.p2p_node.peers.values() if not peer.incoming),
            ),
            attempts_to_share=bitcoin_data.target_to_average_attempts(node.tracker.items[node.best_share_var.value].max_target),
            attempts_to_block=bitcoin_data.target_to_average_attempts(node.bitcoind_work.value['bits'].target),
            block_value=node.bitcoind_work.value['subsidy']/bitcoin_data.sats_per_coin(node.net),
        ))
        
        with open(os.path.join(datadir_path, 'stats'), 'wb') as f:
            f.write(json.dumps(stat_log).encode('utf-8'))
    x = deferral.RobustLoopingCall(update_stat_log)
    x.start(5*60)
    stop_event.watch(x.stop)
    new_root.putChild(b'log', WebInterface(lambda: stat_log))
    
    def get_share(share_hash_str):
        if int(share_hash_str, 16) not in node.tracker.items:
            return None
        share = node.tracker.items[int(share_hash_str, 16)]
        
        return dict(
            parent='%064x' % share.previous_hash if share.previous_hash else "None",
            far_parent='%064x' % share.share_info['far_share_hash'] if share.share_info['far_share_hash'] else "None",
            children=['%064x' % x for x in sorted(node.tracker.reverse.get(share.hash, set()), key=lambda sh: -len(node.tracker.reverse.get(sh, set())))], # sorted from most children to least children
            type_name=type(share).__name__,
            local=dict(
                verified=share.hash in node.tracker.verified.items,
                time_first_seen=start_time if share.time_seen == 0 else share.time_seen,
                peer_first_received_from=share.peer_addr,
            ),
            share_data=dict(
                timestamp=share.timestamp,
                target=share.target,
                max_target=share.max_target,
                payout_address=share.address if share.address else
                                bitcoin_data.script2_to_address(
                                    share.new_script,
                                    node.net.PARENT.ADDRESS_VERSION,
                                    node.net.PARENT),
                donation=share.share_data['donation']/65535,
                stale_info=share.share_data['stale_info'],
                nonce=share.share_data['nonce'],
                desired_version=share.share_data['desired_version'],
                absheight=share.absheight,
                abswork=share.abswork,
            ),
            block=dict(
                hash='%064x' % share.header_hash,
                header=dict(
                    version=share.header['version'],
                    previous_block='%064x' % share.header['previous_block'],
                    merkle_root='%064x' % share.header['merkle_root'],
                    timestamp=share.header['timestamp'],
                    target=share.header['bits'].target,
                    nonce=share.header['nonce'],
                ),
                gentx=dict(
                    hash='%064x' % share.gentx_hash,
                    raw=binascii.hexlify(bitcoin_data.tx_id_type.pack(share.gentx)).decode() if hasattr(share, 'gentx') else "unknown",
                    coinbase=binascii.hexlify(share.share_data['coinbase'].ljust(2, b'\x00')).decode(),
                    value=share.share_data['subsidy']/bitcoin_data.sats_per_coin(node.net),
                    last_txout_nonce='%016x' % share.contents['last_txout_nonce'],
                ),
                other_transaction_hashes=['%064x' % x for x in share.get_other_tx_hashes(node.tracker)],
            ),
        )

    def get_share_address(share_hash_str):
        if int(share_hash_str, 16) not in node.tracker.items:
            return None
        share = node.tracker.items[int(share_hash_str, 16)]
        try:
            return share.address
        except AttributeError:
            return bitcoin_data.script2_to_address(share.new_script,
                                                   node.net.ADDRESS_VERSION, -1,
                                                   node.net.PARENT)

    new_root.putChild(b'payout_address', WebInterface(lambda share_hash_str: get_share_address(share_hash_str)))
    new_root.putChild(b'share', WebInterface(lambda share_hash_str: get_share(share_hash_str)))
    new_root.putChild(b'heads', WebInterface(lambda: ['%064x' % x for x in node.tracker.heads]))
    new_root.putChild(b'verified_heads', WebInterface(lambda: ['%064x' % x for x in node.tracker.verified.heads]))
    new_root.putChild(b'tails', WebInterface(lambda: ['%064x' % x for t in node.tracker.tails for x in node.tracker.reverse.get(t, set())]))
    new_root.putChild(b'verified_tails', WebInterface(lambda: ['%064x' % x for t in node.tracker.verified.tails for x in node.tracker.verified.reverse.get(t, set())]))
    new_root.putChild(b'best_share_hash', WebInterface(lambda: '%064x' % node.best_share_var.value if node.best_share_var.value is not None else '0'*64))
    new_root.putChild(b'my_share_hashes', WebInterface(lambda: ['%064x' % my_share_hash for my_share_hash in wb.my_share_hashes]))
    new_root.putChild(b'my_share_hashes50', WebInterface(lambda: ['%064x' % my_share_hash for my_share_hash in list(wb.my_share_hashes)[:50]]))
    def get_share_data(share_hash_str):
        if int(share_hash_str, 16) not in node.tracker.items:
            return ''
        share = node.tracker.items[int(share_hash_str, 16)]
        return p2pool_data.share_type.pack(share.as_share())
    new_root.putChild(b'share_data', WebInterface(lambda share_hash_str: get_share_data(share_hash_str), 'application/octet-stream'))
    new_root.putChild(b'currency_info', WebInterface(lambda: dict(
        symbol=node.net.PARENT.SYMBOL,
        block_explorer_url_prefix=node.net.PARENT.BLOCK_EXPLORER_URL_PREFIX,
        address_explorer_url_prefix=node.net.PARENT.ADDRESS_EXPLORER_URL_PREFIX,
        tx_explorer_url_prefix=node.net.PARENT.TX_EXPLORER_URL_PREFIX,
    )))
    new_root.putChild(b'version', WebInterface(lambda: p2pool.__version__))
    
    hd_path = os.path.join(datadir_path, 'graph_db')
    hd_data = _atomic_read(hd_path)
    hd_obj = {}
    if hd_data is not None:
        try:
            hd_obj = json.loads(hd_data)
        except Exception:
            log.err(None, 'Error reading graph database:')
    dataview_descriptions = {
        'last_hour': graph.DataViewDescription(150, 60*60),
        'last_day': graph.DataViewDescription(300, 60*60*24),
        'last_week': graph.DataViewDescription(300, 60*60*24*7),
        'last_month': graph.DataViewDescription(300, 60*60*24*30),
        'last_year': graph.DataViewDescription(300, 60*60*24*365.25),
    }
    hd = graph.HistoryDatabase.from_obj({
        'local_hash_rate': graph.DataStreamDescription(dataview_descriptions, is_gauge=False),
        'local_dead_hash_rate': graph.DataStreamDescription(dataview_descriptions, is_gauge=False),
        'local_share_hash_rates': graph.DataStreamDescription(dataview_descriptions, is_gauge=False,
            multivalues=True, multivalue_undefined_means_0=True,
            default_func=graph.make_multivalue_migrator(dict(good='local_share_hash_rate', dead='local_dead_share_hash_rate', orphan='local_orphan_share_hash_rate'),
                post_func=lambda bins: [dict((k, (v[0] - (sum(bin.get(rem_k, (0, 0))[0] for rem_k in ['dead', 'orphan']) if k == 'good' else 0), v[1])) for k, v in bin.items()) for bin in bins])),
        'pool_rates': graph.DataStreamDescription(dataview_descriptions, multivalues=True,
            multivalue_undefined_means_0=True),
        'current_payout': graph.DataStreamDescription(dataview_descriptions),
        'current_payouts': graph.DataStreamDescription(dataview_descriptions, multivalues=True),
        'peers': graph.DataStreamDescription(dataview_descriptions, multivalues=True, default_func=graph.make_multivalue_migrator(dict(incoming='incoming_peers', outgoing='outgoing_peers'))),
        'miner_hash_rates': graph.DataStreamDescription(dataview_descriptions, is_gauge=False, multivalues=True, multivalues_keep=10000),
        'miner_dead_hash_rates': graph.DataStreamDescription(dataview_descriptions, is_gauge=False, multivalues=True, multivalues_keep=10000),
        'desired_version_rates': graph.DataStreamDescription(dataview_descriptions, multivalues=True,
            multivalue_undefined_means_0=True),
        'traffic_rate': graph.DataStreamDescription(dataview_descriptions, is_gauge=False, multivalues=True),
        'getwork_latency': graph.DataStreamDescription(dataview_descriptions),
        'memory_usage': graph.DataStreamDescription(dataview_descriptions),
        'worker_count': graph.DataStreamDescription(dataview_descriptions),
        'unique_miner_count': graph.DataStreamDescription(dataview_descriptions),
        'network_difficulty': graph.DataStreamDescription(dataview_descriptions),
        'connected_miners': graph.DataStreamDescription(dataview_descriptions),
        'merged_current_payouts': graph.DataStreamDescription(dataview_descriptions, multivalues=True),
    }, hd_obj)
    x = deferral.RobustLoopingCall(lambda: _atomic_write(hd_path, json.dumps(hd.to_obj())))
    x.start(100)
    stop_event.watch(x.stop)
    @wb.pseudoshare_received.watch
    def _(work, dead, user):
        t = time.time()
        hd.datastreams['local_hash_rate'].add_datum(t, work)
        if dead:
            hd.datastreams['local_dead_hash_rate'].add_datum(t, work)
        if user is not None:
            hd.datastreams['miner_hash_rates'].add_datum(t, {user: work})
            if dead:
                hd.datastreams['miner_dead_hash_rates'].add_datum(t, {user: work})
    @wb.share_received.watch
    def _(work, dead, share_hash):
        t = time.time()
        if not dead:
            hd.datastreams['local_share_hash_rates'].add_datum(t, dict(good=work))
        else:
            hd.datastreams['local_share_hash_rates'].add_datum(t, dict(dead=work))
        def later():
            res = node.tracker.is_child_of(share_hash, node.best_share_var.value)
            if res is None: res = False # share isn't connected to sharechain? assume orphaned
            if res and dead: # share was DOA, but is now in sharechain
                # move from dead to good
                hd.datastreams['local_share_hash_rates'].add_datum(t, dict(dead=-work, good=work))
            elif not res and not dead: # share wasn't DOA, and isn't in sharechain
                # move from good to orphan
                hd.datastreams['local_share_hash_rates'].add_datum(t, dict(good=-work, orphan=work))
        reactor.callLater(200, later)
    @node.p2p_node.traffic_happened.watch
    def _(name, bytes):
        hd.datastreams['traffic_rate'].add_datum(time.time(), {name: bytes})
    def add_point():
        if node.best_share_var.value is None or node.tracker.get_height(node.best_share_var.value) < 10:
            return None
        lookbehind = min(node.net.CHAIN_LENGTH, 60*60//node.net.SHARE_PERIOD, node.tracker.get_height(node.best_share_var.value))
        t = time.time()
        
        pool_rates = p2pool_data.get_stale_counts(node.tracker, node.best_share_var.value, lookbehind, rates=True)
        pool_total = sum(pool_rates.values())
        hd.datastreams['pool_rates'].add_datum(t, pool_rates)
        
        current_txouts = node.get_current_txouts()
        my_current_payouts = 0.0
        for add in wb.pubkeys.keys:
            my_current_payouts += current_txouts.get(
                    add['address'], 0) / bitcoin_data.sats_per_coin(node.net)
        hd.datastreams['current_payout'].add_datum(t, my_current_payouts)
        miner_hash_rates, miner_dead_hash_rates = wb.get_local_rates()
        current_txouts_by_address = current_txouts
        hd.datastreams['current_payouts'].add_datum(t, dict((user, current_txouts_by_address[user]/bitcoin_data.sats_per_coin(node.net)) for user in miner_hash_rates if user in current_txouts_by_address))
        
        hd.datastreams['peers'].add_datum(t, dict(
            incoming=sum(1 for peer in node.p2p_node.peers.values() if peer.incoming),
            outgoing=sum(1 for peer in node.p2p_node.peers.values() if not peer.incoming),
        ))
        try:
            hd.datastreams['worker_count'].add_datum(t, len(miner_hash_rates))
            hd.datastreams['unique_miner_count'].add_datum(t, len(wb.get_local_addr_rates()))
            hd.datastreams['connected_miners'].add_datum(t, len(getattr(wb, 'stratum_sessions', None) or {}))
            hd.datastreams['network_difficulty'].add_datum(t, bitcoin_data.target_to_difficulty(node.bitcoind_work.value['bits'].target))
            hd.datastreams['merged_current_payouts'].add_datum(t, {})
        except Exception:
            if p2pool.DEBUG:
                traceback.print_exc()
        
        vs = p2pool_data.get_desired_version_counts(node.tracker, node.best_share_var.value, lookbehind)
        vs_total = sum(vs.values())
        hd.datastreams['desired_version_rates'].add_datum(t, dict((str(k), v/vs_total*pool_total) for k, v in vs.items()))
        try:
            hd.datastreams['memory_usage'].add_datum(t, memory.resident())
        except:
            if p2pool.DEBUG:
                traceback.print_exc()
    x = deferral.RobustLoopingCall(add_point)
    x.start(5)
    stop_event.watch(x.stop)
    @node.bitcoind_work.changed.watch
    def _(new_work):
        hd.datastreams['getwork_latency'].add_datum(time.time(), new_work['latency'])
    def get_graph_data(source, view):
        ds = hd.datastreams.get(source)
        if ds is None:
            return []
        dv = ds.dataviews.get(view)
        if dv is None:
            return []
        return dv.get_data(time.time())
    new_root.putChild(b'graph_data', WebInterface(get_graph_data))

    web_ext.install(web_root, new_root, node, wb, start_time, node.get_current_txouts, get_local_stats, get_global_stats, datadir_path)
    
    if static_dir is None:
        static_dir = os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), 'web-static')
    web_root.putChild(b'static', static.File(static_dir.encode() if isinstance(static_dir, str) else static_dir))
    
    return web_root
