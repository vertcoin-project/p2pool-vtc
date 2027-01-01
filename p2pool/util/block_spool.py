import json
import os
import sys
import tempfile
import time

from twisted.internet import defer

from p2pool.util import deferral


def pending_dir():
    d = os.environ.get('P2POOL_PENDING_BLOCK_DIR')
    if not d:
        d = os.path.join(os.path.expanduser('~'), 'p2pool-pending-blocks')
    try:
        os.makedirs(d, exist_ok=True)
        return d
    except Exception:
        uid = getattr(os, 'getuid', lambda: 'user')()
        d = os.path.join(tempfile.gettempdir(), 'p2pool-pending-blocks-%s' % uid)
        os.makedirs(d, exist_ok=True)
        return d


def _safe(s):
    return ''.join(c if c.isalnum() or c in '-_.' else '_' for c in str(s))


def save_pending(kind, key, payload):
    try:
        path = os.path.join(pending_dir(), '%s-%s.json' % (_safe(kind), _safe(key)))
        tmp = '%s.tmp.%d' % (path, os.getpid())
        obj = {'created': time.time(), 'kind': kind, 'key': str(key), 'payload': payload}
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


def clear_pending(path):
    if not path:
        return
    try:
        os.unlink(path)
    except OSError:
        pass


@defer.inlineCallbacks
def retry_rpc_forever(func, args, label, key, delay=10):
    """Retry an RPC block submission forever, spooling its arguments to disk."""
    args = list(args)
    path = save_pending('rpc', key, {'args': args})
    attempt = 0
    while True:
        attempt += 1
        try:
            result = yield func(*args)
        except Exception as e:
            print('%s (attempt %d, will retry in %ss): %s' % (label, attempt, delay, e),
                  file=sys.stderr)
            yield deferral.sleep(delay)
            continue
        clear_pending(path)
        defer.returnValue(result)
