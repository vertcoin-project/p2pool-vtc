/* Native helpers for p2pool: sha256d, merkle root/branch, segwit tx parsing.
 * Built as shared library; loaded from PyPy/CPython via ctypes (p2pool/util/fastcrypto.py).
 */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/sha.h>

static void dsha_pair(const uint8_t *a, const uint8_t *b, uint8_t out[32]) {
    SHA256_CTX c;
    unsigned char t[32];
    SHA256_Init(&c);
    SHA256_Update(&c, a, 32);
    SHA256_Update(&c, b, 32);
    SHA256_Final(t, &c);
    SHA256_Init(&c);
    SHA256_Update(&c, t, 32);
    SHA256_Final(out, &c);
}

void fc_sha256d(const uint8_t *in, size_t len, uint8_t out[32]) {
    SHA256_CTX c;
    unsigned char t[32];
    SHA256_Init(&c);
    SHA256_Update(&c, in, len);
    SHA256_Final(t, &c);
    SHA256_Init(&c);
    SHA256_Update(&c, t, 32);
    SHA256_Final(out, &c);
}

/* Bitcoin/p2pool merkle root: pair adjacent, duplicate last when odd. */
int fc_merkle_root(const uint8_t *hashes, size_t n, uint8_t out[32]) {
    if (n == 0) {
        memset(out, 0, 32);
        return 0;
    }
    if (n == 1) {
        memcpy(out, hashes, 32);
        return 0;
    }
    uint8_t *cur = (uint8_t *)malloc(n * 32);
    if (!cur) return -1;
    memcpy(cur, hashes, n * 32);
    size_t m = n;
    while (m > 1) {
        size_t nm = (m + 1) / 2;
        for (size_t i = 0; i < nm; i++) {
            size_t li = 2 * i;
            size_t ri = (2 * i + 1 < m) ? (2 * i + 1) : (2 * i);
            dsha_pair(cur + li * 32, cur + ri * 32, cur + i * 32);
        }
        m = nm;
    }
    memcpy(out, cur, 32);
    free(cur);
    return 0;
}

/* Merkle branch for element at index; writes depth*32 bytes into out; returns depth. */
int fc_merkle_branch(const uint8_t *hashes, size_t n, size_t index, uint8_t *out) {
    if (n == 0 || index >= n) return -1;
    uint8_t *cur = (uint8_t *)malloc(n * 32);
    if (!cur) return -1;
    memcpy(cur, hashes, n * 32);
    size_t m = n;
    size_t idx = index;
    int depth = 0;
    while (m > 1) {
        size_t sib;
        if ((idx & 1) == 0) {
            sib = (idx + 1 < m) ? idx + 1 : idx;
        } else {
            sib = idx - 1;
        }
        memcpy(out + (size_t)depth * 32, cur + sib * 32, 32);
        depth++;
        size_t nm = (m + 1) / 2;
        for (size_t i = 0; i < nm; i++) {
            size_t li = 2 * i;
            size_t ri = (2 * i + 1 < m) ? (2 * i + 1) : (2 * i);
            dsha_pair(cur + li * 32, cur + ri * 32, cur + i * 32);
        }
        m = nm;
        idx >>= 1;
    }
    free(cur);
    return depth;
}

static int read_varint(const uint8_t *p, size_t len, size_t *pos, uint64_t *out) {
    if (*pos >= len) return -1;
    uint8_t b = p[*pos];
    (*pos)++;
    if (b < 0xfd) { *out = b; return 0; }
    if (b == 0xfd) {
        if (*pos + 2 > len) return -1;
        *out = (uint64_t)p[*pos] | ((uint64_t)p[*pos+1] << 8);
        *pos += 2; return 0;
    }
    if (b == 0xfe) {
        if (*pos + 4 > len) return -1;
        *out = (uint64_t)p[*pos] | ((uint64_t)p[*pos+1] << 8) | ((uint64_t)p[*pos+2] << 16) | ((uint64_t)p[*pos+3] << 24);
        *pos += 4; return 0;
    }
    if (*pos + 8 > len) return -1;
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= ((uint64_t)p[*pos+i]) << (8*i);
    *pos += 8; *out = v; return 0;
}

/* Parse one serialized tx. Returns 0 on success, -1 on malformed. */
int fc_parse_tx(const uint8_t *raw, size_t len,
                uint8_t txid[32], uint8_t wtxid[32],
                uint32_t *out_size, uint32_t *out_stripped) {
    if (len < 10) return -1;
    size_t pos = 4;
    int segwit = 0;
    if (raw[pos] == 0x00) {
        if (pos + 1 >= len) return -1;
        if (raw[pos+1] == 0x00) return -1;
        segwit = 1;
        pos += 2;
    }
    size_t vin_start = pos;
    uint64_t nin = 0;
    if (read_varint(raw, len, &pos, &nin)) return -1;
    if (nin == 0 || nin > 10000000) return -1;
    for (uint64_t i = 0; i < nin; i++) {
        if (pos + 36 > len) return -1;
        pos += 36;
        uint64_t sl = 0;
        if (read_varint(raw, len, &pos, &sl)) return -1;
        if (sl > len || pos + sl + 4 > len) return -1;
        pos += (size_t)sl + 4;
    }
    uint64_t nout = 0;
    if (read_varint(raw, len, &pos, &nout)) return -1;
    if (nout > 10000000) return -1;
    for (uint64_t i = 0; i < nout; i++) {
        if (pos + 8 > len) return -1;
        pos += 8;
        uint64_t sl = 0;
        if (read_varint(raw, len, &pos, &sl)) return -1;
        if (sl > len || pos + sl > len) return -1;
        pos += (size_t)sl;
    }
    size_t after_outputs = pos;
    size_t witness_len = 0;
    if (segwit) {
        size_t wstart = pos;
        for (uint64_t i = 0; i < nin; i++) {
            uint64_t nit = 0;
            if (read_varint(raw, len, &pos, &nit)) return -1;
            for (uint64_t j = 0; j < nit; j++) {
                uint64_t il = 0;
                if (read_varint(raw, len, &pos, &il)) return -1;
                if (il > len || pos + il > len) return -1;
                pos += (size_t)il;
            }
        }
        witness_len = pos - wstart;
    }
    if (pos + 4 != len) return -1;
    size_t lock_pos = pos;
    *out_size = (uint32_t)len;
    *out_stripped = (uint32_t)(len - (segwit ? (2 + witness_len) : 0));
    /* wtxid = sha256d(full tx) */
    {
        SHA256_CTX c; unsigned char t[32];
        SHA256_Init(&c); SHA256_Update(&c, raw, len); SHA256_Final(t, &c);
        SHA256_Init(&c); SHA256_Update(&c, t, 32); SHA256_Final(wtxid, &c);
    }
    if (segwit) {
        SHA256_CTX c; unsigned char t[32];
        SHA256_Init(&c);
        SHA256_Update(&c, raw, 4);
        SHA256_Update(&c, raw + vin_start, after_outputs - vin_start);
        SHA256_Update(&c, raw + lock_pos, 4);
        SHA256_Final(t, &c);
        SHA256_Init(&c); SHA256_Update(&c, t, 32); SHA256_Final(txid, &c);
    } else {
        memcpy(txid, wtxid, 32);
    }
    return 0;
}
