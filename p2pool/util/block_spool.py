import json
import os
import sys
import tempfile
import time

from twisted.internet import defer

from p2pool.util import deferral


def _safe(s):
    return ''.join(c if c.isalnum() or c in '-_.' else '_' for c in str(s))


def pending_dir(net_name=None):
    d = os.environ.get('P2POOL_PENDING_BLOCK_DIR')
    if not d:
        d = os.path.join(os.path.expanduser('~'), 'p2pool-pending-blocks')
    if net_name:
        d = os.path.join(d, _safe(net_name))
    try:
        os.makedirs(d, exist_ok=True)
        return d
    except Exception:
        name = _safe(net_name) if net_name else 'default'
        uid = getattr(os, 'getuid', lambda: 'user')()
        d = os.path.join(tempfile.gettempdir(), 'p2pool-pending-blocks-%s' % uid, name)
        os.makedirs(d, exist_ok=True)
        return d


def save_pending(net_name, kind, key, payload):
    try:
        path = os.path.join(pending_dir(net_name), '%s-%s.json' % (_safe(kind), _safe(key)))
        tmp = '%s.tmp.%d' % (path, os.getpid())
        obj = {'created': time.time(), 'network': net_name, 'kind': kind,
               'key': str(key), 'payload': payload}
        with open(tmp, 'w') as f:
            json.dump(obj, f, sort_keys=True)
        try:
            os.chmod(tmp, 0o600)
        except Exception:
            pass
        os.replace(tmp, path)
        return path
    except Exception as e:
        print('Warning: cannot save pending block spool: %s' % e, file=sys.stderr)
        return None


def list_pending(net_name, kind=None):
    result = []
    try:
        names = os.listdir(pending_dir(net_name))
    except Exception:
        return result
    for name in sorted(names):
        if not name.endswith('.json') or '.tmp.' in name:
            continue
        path = os.path.join(pending_dir(net_name), name)
        try:
            with open(path) as f:
                obj = json.load(f)
        except Exception as e:
            print('Warning: ignoring unreadable pending block %s: %s' % (path, e), file=sys.stderr)
            continue
        if kind is not None and obj.get('kind') != kind:
            continue
        obj['path'] = path
        result.append(obj)
    return result


def clear_pending(path):
    if not path:
        return
    try:
        os.unlink(path)
    except OSError:
        pass


_ACCEPTED_RESULTS = ('duplicate', 'duplicate-inconclusive', 'inconclusive')


def is_accepted_result(result):
    if result is None or result is True:
        return True
    return str(result).strip().lower() in _ACCEPTED_RESULTS


@defer.inlineCallbacks
def _header_exists(rpc_getblockheader, header_hash):
    if not header_hash or rpc_getblockheader is None:
        defer.returnValue(False)
    try:
        yield rpc_getblockheader(header_hash)
        defer.returnValue(True)
    except Exception:
        defer.returnValue(False)


@defer.inlineCallbacks
def _block_count(rpc_getblockcount):
    if rpc_getblockcount is None:
        defer.returnValue(None)
    try:
        result = yield rpc_getblockcount()
        defer.returnValue(int(result) if result is not None else None)
    except Exception:
        defer.returnValue(None)


@defer.inlineCallbacks
def classify_submit_result(result, rpc_getblockheader=None, rpc_getblockcount=None,
                           prev_hash=None, block_height=None, label='block'):
    """Return 'accepted', 'retry' or 'terminal' for a submitblock result."""
    if is_accepted_result(result):
        defer.returnValue('accepted')
    text = str(result).strip().lower() if result is not None else ''
    prev_missing = ('prev-blk-not-found' in text or 'bad-prevblk' in text)
    if not prev_missing:
        defer.returnValue('terminal')
    prev_known = yield _header_exists(rpc_getblockheader, prev_hash)
    if 'bad-prevblk' in text and prev_known:
        print('%s: bad-prevblk with previous block present: permanent rejection' % (label,),
              file=sys.stderr)
        defer.returnValue('terminal')
    count = yield _block_count(rpc_getblockcount)
    if (block_height is not None and count is not None and
            count >= int(block_height) and not prev_known):
        print('%s: local tip %d reached block height %d and previous block %s is unknown; chain moved on' %
              (label, count, int(block_height), prev_hash), file=sys.stderr)
        defer.returnValue('terminal')
    print('%s: node does not know previous block %s yet; will retry' %
          (label, prev_hash), file=sys.stderr)
    defer.returnValue('retry')


@defer.inlineCallbacks
def submit_until_done(submit_once, label, delay=10, rpc_getblockheader=None,
                      rpc_getblockcount=None, prev_hash=None, block_height=None):
    """Run an RPC block submit; retry connection/prev-block errors forever.

    Accepted results are returned to the caller; permanent/stale results stop
    the loop and are returned without deleting the spool file.
    """
    attempt = 0
    while True:
        attempt += 1
        try:
            result = yield submit_once()
        except Exception as e:
            print('%s (attempt %d, will retry in %ss): %s' %
                  (label, attempt, delay, e), file=sys.stderr)
            yield deferral.sleep(delay)
            continue
        status = yield classify_submit_result(
            result, rpc_getblockheader=rpc_getblockheader,
            rpc_getblockcount=rpc_getblockcount, prev_hash=prev_hash,
            block_height=block_height, label=label)
        if status == 'accepted':
            defer.returnValue(result)
        if status == 'retry':
            yield deferral.sleep(delay)
            continue
        defer.returnValue(result)


@defer.inlineCallbacks
def retry_rpc_forever(func, args, label, key, delay=10, net_name=None,
                      block_height=None, prev_hash=None,
                      rpc_getblockheader=None, rpc_getblockcount=None,
                      existing_path=None):
    """Retry an RPC block submission forever, spooling its arguments to disk."""
    args = list(args)
    if existing_path is None:
        path = save_pending(net_name, 'rpc', key,
                            {'args': args, 'height': block_height,
                             'prev_hash': prev_hash})
    else:
        path = existing_path

    def submit_once():
        return func(*args)

    result = yield submit_until_done(
        submit_once, label, delay=delay,
        rpc_getblockheader=rpc_getblockheader,
        rpc_getblockcount=rpc_getblockcount,
        prev_hash=prev_hash, block_height=block_height)
    if is_accepted_result(result):
        clear_pending(path)
    defer.returnValue(result)
