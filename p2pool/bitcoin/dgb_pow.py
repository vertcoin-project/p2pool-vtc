"""DigiByte multi-algorithm PoW hashes (ctypes wrappers around C libs)."""
import ctypes
import os
import struct

from p2pool.util import pack

_DIR = os.path.join(os.path.dirname(__file__), 'dgb_hashes')
_libs = {}

def _lib(name):
    lib = _libs.get(name)
    if lib is None:
        lib = ctypes.CDLL(os.path.join(_DIR, 'libdgb_%s.so' % name))
        if name == 'scrypt':
            lib.dgb_scrypt.argtypes = [ctypes.c_char_p, ctypes.c_void_p]
            lib.dgb_scrypt.restype = None
        elif name == 'skein':
            lib.dgb_skein.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p]
            lib.dgb_skein.restype = None
        elif name == 'qubit':
            lib.dgb_qubit.argtypes = [ctypes.c_char_p, ctypes.c_void_p]
            lib.dgb_qubit.restype = None
        elif name == 'odo':
            lib.dgb_odocrypt.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_uint32]
            lib.dgb_odocrypt.restype = None
        _libs[name] = lib
    return lib

def _unpack(out):
    return pack.IntType(256).unpack(out.raw)

def _h80(header, name):
    header = bytes(header)
    if len(header) != 80:
        raise ValueError('%s: block header must be 80 bytes, got %d' % (name, len(header)))
    return header


def hash_scrypt(header):
    hdr = _h80(header, 'dgb_scrypt')
    out = ctypes.create_string_buffer(32)
    _lib('scrypt').dgb_scrypt(hdr, out)
    return _unpack(out)

def hash_skein(header):
    out = ctypes.create_string_buffer(32)
    _lib('skein').dgb_skein(bytes(header), len(header), out)
    return _unpack(out)

def hash_qubit(header):
    hdr = _h80(header, 'dgb_qubit')
    out = ctypes.create_string_buffer(32)
    _lib('qubit').dgb_qubit(hdr, out)
    return _unpack(out)


def hash_odocrypt(header, epoch_len=864000):
    # DigiByte consensus: OdoKey = nTime - nTime % nOdoShapechangeInterval
    hdr = _h80(header, 'odocrypt')
    ntime = struct.unpack('<I', hdr[68:72])[0]
    key = ntime - ntime % epoch_len
    out = ctypes.create_string_buffer(32)
    _lib('odo').dgb_odocrypt(hdr, out, key)
    return _unpack(out)
