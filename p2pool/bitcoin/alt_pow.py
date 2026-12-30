"""Traditional altcoin PoW hashes for the legacy py2 pools (ctypes C libs)."""
import ctypes
import os
import threading

from p2pool.util import pack

_DIR = os.path.join(os.path.dirname(__file__), 'algo_hashes')
_libs = {}
_verthash_lock = threading.Lock()
_verthash_data = None
_verthash_hash = None


def _lib(name, symbol, argtypes):
    lib = _libs.get(name)
    if lib is None:
        lib = ctypes.CDLL(os.path.join(_DIR, 'lib%s.so' % name))
        fn = getattr(lib, symbol)
        fn.argtypes = argtypes
        fn.restype = None
        _libs[name] = fn
    return _libs[name]


def _unpack(out):
    return pack.IntType(256).unpack(out.raw)


def _hash32(header, name, symbol):
    header = bytes(header)
    if len(header) != 80:
        raise ValueError('%s: block header must be 80 bytes, got %d' % (name, len(header)))
    fn = _lib(name, symbol, [ctypes.c_char_p, ctypes.c_void_p])
    out = ctypes.create_string_buffer(32)
    fn(header, out)
    return _unpack(out)


def hash_scrypt(header):
    return _hash32(header, 'scrypt', 'scrypt_1024_1_1_256')


def hash_megabtx(header):
    return _hash32(header, 'megabtx', 'megabtx_hash')


def hash_x16rt(header):
    return _hash32(header, 'x16rt', 'x16rt_hash')


def hash_argon2d(header):
    return _hash32(header, 'argon2d', 'argon2d_hash')


def hash_minotaurx(header):
    return _hash32(header, 'minotaurx', 'minotaurx_hash')


def hash_allium(header):
    return _hash32(header, 'allium', 'allium_hash')


def verthash_data_from_file(path='~/.vertcoin/verthash.dat',
                            expected_sha256='a55531e843cd56b010114aaf6325b0d529ecf88f8ad47639b6ededafd721aa48'):
    """Load (once) the 1.28 GiB Verthash lookup table into a C buffer; verify consensus hash.

    Passing giant Python bytes as ctypes c_char_p copies the buffer on PyPy and
    can take tens of seconds per block hash; keep the table in a ctypes buffer
    and pass a raw c_void_p pointer instead.
    """
    global _verthash_data, _verthash_hash
    path = os.path.expanduser(os.environ.get('VERTHASH_DAT') or path)
    if _verthash_hash is None or _verthash_data is None:
        import hashlib
        with _verthash_lock:
            if _verthash_data is None:
                size = os.path.getsize(path)
                buf = ctypes.create_string_buffer(size)
                mv = memoryview(buf).cast('B')
                h = hashlib.sha256()
                with open(path, 'rb') as f:
                    pos = 0
                    while pos < size:
                        chunk = f.read(4 * 1024 * 1024)
                        if not chunk:
                            break
                        mv[pos:pos + len(chunk)] = chunk
                        h.update(chunk)
                        pos += len(chunk)
                digest = h.hexdigest()
                if expected_sha256 and digest != expected_sha256:
                    raise ValueError('verthash.dat sha256 mismatch: %s' % digest)
                _verthash_data = (buf, size)
            if _verthash_hash is None:
                _verthash_hash = _lib(
                    'verthash', 'verthash_hash',
                    [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p,
                     ctypes.c_size_t, ctypes.c_void_p])
    return _verthash_data


def hash_verthash(header, datfile=None):
    global _verthash_hash
    hdr = bytes(header)
    if len(hdr) != 80:
        raise ValueError('verthash: block header must be 80 bytes, got %d' % len(hdr))
    if datfile is None:
        data, size = verthash_data_from_file()
    else:
        data, size = datfile
        if _verthash_hash is None:
            with _verthash_lock:
                if _verthash_hash is None:
                    _verthash_hash = _lib(
                        'verthash', 'verthash_hash',
                        [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p,
                         ctypes.c_size_t, ctypes.c_void_p])
    fn = _verthash_hash
    out = ctypes.create_string_buffer(32)
    ptr = ctypes.cast(data, ctypes.c_void_p) if not isinstance(data, ctypes.c_void_p) else data
    fn(ptr, size, hdr, len(hdr), out)
    return _unpack(out)
