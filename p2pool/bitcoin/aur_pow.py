"""Auroracoin multi-algorithm PoW hashes (5 algorithms)."""
import ctypes
import os

from p2pool.bitcoin import data as bitcoin_data
from p2pool.bitcoin import dgb_pow
from p2pool.util import pack

_DIR = os.path.join(os.path.dirname(__file__), 'aur_hashes')
_lib = None


def hash_sha256d(header):
    return bitcoin_data.hash256(bytes(header))


def hash_scrypt(header):
    return dgb_pow.hash_scrypt(bytes(header))


def hash_skein(header):
    return dgb_pow.hash_skein(bytes(header))


def hash_qubit(header):
    return dgb_pow.hash_qubit(bytes(header))


def hash_groestl(header):
    global _lib
    hdr = bytes(header)
    if len(hdr) != 80:
        raise ValueError('aur_groestl: block header must be 80 bytes, got %d' % len(hdr))
    if _lib is None:
        _lib = ctypes.CDLL(os.path.join(_DIR, 'libaur_groestl.so'))
        _lib.aur_groestl.argtypes = [ctypes.c_char_p, ctypes.c_void_p]
        _lib.aur_groestl.restype = None
    out = ctypes.create_string_buffer(32)
    _lib.aur_groestl(hdr, out)
    return pack.IntType(256).unpack(out.raw)
