"""Verthash PoW (Vertcoin) via bundled libverthash.so.

Loads the 1.28 GiB verthash.dat lookup table once into a C buffer, verifies
its consensus SHA-256, and passes a raw pointer to libverthash.so.  This
avoids copying the table through Python/PyPy bytes on every block hash.
"""
import ctypes
import hashlib
import os
import threading

from p2pool.util import pack

_LIB_PATH = os.path.join(os.path.dirname(__file__), 'libverthash.so')
_verthash_lock = threading.Lock()
_verthash_data = None
_verthash_hash = None
VERTHASH_SHA256 = 'a55531e843cd56b010114aaf6325b0d529ecf88f8ad47639b6ededafd721aa48'


def _load_lib():
    global _verthash_hash
    if _verthash_hash is None:
        lib = ctypes.CDLL(_LIB_PATH)
        fn = lib.verthash_hash
        fn.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p,
                       ctypes.c_size_t, ctypes.c_void_p]
        fn.restype = None
        _verthash_hash = fn
    return _verthash_hash


def verthash_data_from_file(path='~/.vertcoin/verthash.dat', expected_sha256=VERTHASH_SHA256):
    global _verthash_data
    path = os.path.expanduser(os.environ.get('VERTHASH_DAT') or path)
    if _verthash_data is None:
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
    return _verthash_data


def hash_verthash(header):
    hdr = bytes(header)
    if len(hdr) != 80:
        raise ValueError('verthash: block header must be 80 bytes, got %d' % len(hdr))
    data, size = verthash_data_from_file()
    fn = _load_lib()
    out = ctypes.create_string_buffer(32)
    ptr = ctypes.cast(data, ctypes.c_void_p) if not isinstance(data, ctypes.c_void_p) else data
    fn(ptr, size, hdr, len(hdr), out)
    return pack.IntType(256).unpack(out.raw)
