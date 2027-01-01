"""ctypes wrapper for libp2pool_fast.so (C helpers: sha256d, merkle, tx parsing)."""
import ctypes
import os

_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'libp2pool_fast.so')
lib = ctypes.CDLL(_PATH)
lib.fc_sha256d.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
lib.fc_sha256d.restype = None
lib.fc_merkle_root.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
lib.fc_merkle_root.restype = ctypes.c_int
lib.fc_merkle_branch.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_size_t, ctypes.c_char_p]
lib.fc_merkle_branch.restype = ctypes.c_int
lib.fc_parse_tx.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_char_p,
                            ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32)]
lib.fc_parse_tx.restype = ctypes.c_int

available = True


def sha256d(data):
    out = ctypes.create_string_buffer(32)
    lib.fc_sha256d(data, len(data), out)
    return out.raw


def merkle_root(hashes):
    n = len(hashes)
    if n == 0:
        return 0
    if n == 1:
        return hashes[0]
    buf = b''.join((0 if h is None else int(h)).to_bytes(32, 'little') for h in hashes)
    out = ctypes.create_string_buffer(32)
    if lib.fc_merkle_root(buf, n, out) != 0:
        raise ValueError('fc_merkle_root failed')
    return int.from_bytes(out.raw, 'little')


def merkle_branch(hashes, index):
    n = len(hashes)
    buf = b''.join((0 if h is None else int(h)).to_bytes(32, 'little') for h in hashes)
    out = ctypes.create_string_buffer(max(1, n) * 32 + 32)
    depth = lib.fc_merkle_branch(buf, n, index, out)
    if depth < 0:
        raise ValueError('fc_merkle_branch failed')
    raw = out.raw
    return [int.from_bytes(raw[i*32:(i+1)*32], 'little') for i in range(depth)]


def parse_tx(raw):
    """raw: bytes of serialized transaction. Returns (txid_int, wtxid_int, size, stripped_size)."""
    txid = ctypes.create_string_buffer(32)
    wtxid = ctypes.create_string_buffer(32)
    size = ctypes.c_uint32()
    stripped = ctypes.c_uint32()
    rc = lib.fc_parse_tx(raw, len(raw), txid, wtxid, ctypes.byref(size), ctypes.byref(stripped))
    if rc != 0:
        raise ValueError('malformed tx')
    return (int.from_bytes(txid.raw, 'little'), int.from_bytes(wtxid.raw, 'little'),
            int(size.value), int(stripped.value))
