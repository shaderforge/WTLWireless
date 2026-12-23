// <wtl> project: wtlwireless | file: src/core/MtkCrypto.c | author: watchthelight </wtl>
// SPDX-License-Identifier: BSD-3-Clause-Clear
// See MtkCrypto.h. Adapted from itl_wpa.cpp of itlmt7925 (github.com/thanhnndev/ga403wm-hackintosh, commit 8f0ff67),
// Copyright (c) 2026 thanhnndev and contributors, The Clear BSD License (full notice in MtkCrypto.h).
// Checked by tests/mtk_crypto_test.c against FIPS 180 (SHA-1), RFC 2202 (HMAC-SHA1), RFC 6070 (PBKDF2),
// IEEE 802.11-2020 Annex J (PSK and PRF vectors), FIPS 197 (AES-128) and RFC 3394 (key wrap).

#include "MtkCrypto.h"
#include <string.h>

// ---------------------------------------------------------------- SHA-1 (FIPS 180-4)

static inline uint32_t rol32(uint32_t v, int s) { return (v << s) | (v >> (32 - s)); }

static void sha1_block(uint32_t h[5], const uint8_t *p) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++)
        w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
    for (int i = 16; i < 80; i++) w[i] = rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20)      { f = (b & c) | (~b & d);          k = 0x5a827999; }
        else if (i < 40) { f = b ^ c ^ d;                   k = 0x6ed9eba1; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }
        else             { f = b ^ c ^ d;                   k = 0xca62c1d6; }
        uint32_t t = rol32(a, 5) + f + e + k + w[i];
        e = d; d = c; c = rol32(b, 30); b = a; a = t;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
    mtk_zero(w, sizeof(w));
}

void mtk_sha1_init(mtk_sha1_ctx *c) {
    c->h[0] = 0x67452301; c->h[1] = 0xefcdab89; c->h[2] = 0x98badcfe; c->h[3] = 0x10325476; c->h[4] = 0xc3d2e1f0;
    c->len = 0;
    c->n = 0;
}

void mtk_sha1_update(mtk_sha1_ctx *c, const void *d, size_t n) {
    const uint8_t *p = (const uint8_t *)d;
    c->len += n;
    while (n) {
        size_t k = 64 - c->n;
        if (k > n) k = n;
        memcpy(c->buf + c->n, p, k);
        c->n += (uint32_t)k;
        p += k;
        n -= k;
        if (c->n == 64) { sha1_block(c->h, c->buf); c->n = 0; }
    }
}

void mtk_sha1_final(mtk_sha1_ctx *c, uint8_t out[20]) {
    uint64_t bits = c->len * 8;
    uint8_t pad = 0x80, lb[8];
    mtk_sha1_update(c, &pad, 1);
    pad = 0;
    while (c->n != 56) mtk_sha1_update(c, &pad, 1);
    for (int i = 0; i < 8; i++) lb[i] = (uint8_t)(bits >> (56 - 8 * i));
    mtk_sha1_update(c, lb, 8);
    for (int i = 0; i < 5; i++) {
        out[4 * i] = (uint8_t)(c->h[i] >> 24);
        out[4 * i + 1] = (uint8_t)(c->h[i] >> 16);
        out[4 * i + 2] = (uint8_t)(c->h[i] >> 8);
        out[4 * i + 3] = (uint8_t)c->h[i];
    }
    mtk_zero(c, sizeof(*c));
}

void mtk_sha1(const void *d, size_t n, uint8_t out[20]) {
    mtk_sha1_ctx c;
    mtk_sha1_init(&c);
    mtk_sha1_update(&c, d, n);
    mtk_sha1_final(&c, out);
}

// ---------------------------------------------------------------- HMAC, PBKDF2, PRF

void mtk_hmac_sha1(const uint8_t *key, size_t klen, const uint8_t *d1, size_t n1, const uint8_t *d2, size_t n2,
                   uint8_t out[20]) {
    uint8_t k[64], pad[64], inner[20];
    mtk_sha1_ctx c;
    memset(k, 0, sizeof(k));
    if (klen > 64) mtk_sha1(key, klen, k);
    else if (klen) memcpy(k, key, klen);
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;
    mtk_sha1_init(&c);
    mtk_sha1_update(&c, pad, 64);
    if (n1) mtk_sha1_update(&c, d1, n1);
    if (n2) mtk_sha1_update(&c, d2, n2);
    mtk_sha1_final(&c, inner);
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5c;
    mtk_sha1_init(&c);
    mtk_sha1_update(&c, pad, 64);
    mtk_sha1_update(&c, inner, 20);
    mtk_sha1_final(&c, out);
    mtk_zero(k, sizeof(k));
    mtk_zero(pad, sizeof(pad));
    mtk_zero(inner, sizeof(inner));
}

void mtk_pbkdf2_sha1(const uint8_t *pass, size_t plen, const uint8_t *salt, size_t slen, uint32_t iter, uint8_t *out,
                     size_t olen) {
    for (uint32_t blk = 1; olen; blk++) {
        uint8_t ctr[4] = {(uint8_t)(blk >> 24), (uint8_t)(blk >> 16), (uint8_t)(blk >> 8), (uint8_t)blk};
        uint8_t u[20], t[20];
        mtk_hmac_sha1(pass, plen, salt, slen, ctr, 4, u);
        memcpy(t, u, 20);
        for (uint32_t i = 1; i < iter; i++) {
            mtk_hmac_sha1(pass, plen, u, 20, NULL, 0, u);
            for (int j = 0; j < 20; j++) t[j] ^= u[j];
        }
        size_t k = olen < 20 ? olen : 20;
        memcpy(out, t, k);
        out += k;
        olen -= k;
        mtk_zero(u, sizeof(u));
        mtk_zero(t, sizeof(t));
    }
}

int mtk_prf_sha1(const uint8_t *key, size_t klen, const char *label, const uint8_t *data, size_t dlen, uint8_t *out,
                 size_t olen) {
    uint8_t buf[160];
    size_t ll = strlen(label);
    if (ll + 1 + dlen + 1 > sizeof(buf)) return -1;
    memcpy(buf, label, ll);
    buf[ll] = 0;
    memcpy(buf + ll + 1, data, dlen);
    size_t m = ll + 1 + dlen;
    for (uint8_t i = 0; olen; i++) {
        uint8_t h[20];
        buf[m] = i;
        mtk_hmac_sha1(key, klen, buf, m + 1, NULL, 0, h);
        size_t k = olen < 20 ? olen : 20;
        memcpy(out, h, k);
        out += k;
        olen -= k;
        mtk_zero(h, sizeof(h));
    }
    mtk_zero(buf, sizeof(buf));
    return 0;
}

// ---------------------------------------------------------------- AES-128 (FIPS 197)
// R1 N5: the S-boxes are constant tables (FIPS 197 Figure 7 / 14), so there is no lazy initialisation and no race on
// it. They were generated once from the definition (multiplicative inverse in GF(2^8) + affine map) by the code this
// replaced; the AES / CMAC / key wrap vectors in tests/ check them. Table lookups indexed by key-dependent bytes are a
// cache-timing channel in principle (local attacker); a bit-sliced AES is left for later (sprint/track-M7-SAE-hardening.md).

static const uint8_t g_sbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
};

static const uint8_t g_isbox[256] = {
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
};

static inline uint8_t xt(uint8_t x) { return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1b : 0)); }
static uint8_t gmul(uint8_t a, uint8_t b) {
    uint8_t r = 0;
    while (b) {
        if (b & 1) r ^= a;
        a = xt(a);
        b >>= 1;
    }
    return r;
}

void mtk_aes128_setkey(mtk_aes128 *k, const uint8_t key[16]) {
    memcpy(k->rk, key, 16);
    uint8_t rcon = 1;
    for (int i = 16; i < 176; i += 4) {
        uint8_t t[4];
        memcpy(t, k->rk + i - 4, 4);
        if (i % 16 == 0) {
            uint8_t a = t[0];
            t[0] = (uint8_t)(g_sbox[t[1]] ^ rcon);
            t[1] = g_sbox[t[2]];
            t[2] = g_sbox[t[3]];
            t[3] = g_sbox[a];
            rcon = xt(rcon);
        }
        for (int j = 0; j < 4; j++) k->rk[i + j] = (uint8_t)(k->rk[i - 16 + j] ^ t[j]);
    }
}

// state s[c * 4 + row], column major as in FIPS 197
void mtk_aes128_encrypt(const mtk_aes128 *k, const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16], t[16];
    for (int i = 0; i < 16; i++) s[i] = in[i] ^ k->rk[i];
    for (int r = 1; r <= 10; r++) {
        for (int c = 0; c < 4; c++)                         // SubBytes + ShiftRows (row r moves left by r)
            for (int row = 0; row < 4; row++) t[c * 4 + row] = g_sbox[s[((c + row) & 3) * 4 + row]];
        if (r < 10) {                                       // MixColumns
            for (int c = 0; c < 4; c++) {
                uint8_t a0 = t[c * 4], a1 = t[c * 4 + 1], a2 = t[c * 4 + 2], a3 = t[c * 4 + 3];
                s[c * 4]     = (uint8_t)(xt(a0) ^ (xt(a1) ^ a1) ^ a2 ^ a3);
                s[c * 4 + 1] = (uint8_t)(a0 ^ xt(a1) ^ (xt(a2) ^ a2) ^ a3);
                s[c * 4 + 2] = (uint8_t)(a0 ^ a1 ^ xt(a2) ^ (xt(a3) ^ a3));
                s[c * 4 + 3] = (uint8_t)((xt(a0) ^ a0) ^ a1 ^ a2 ^ xt(a3));
            }
        } else {
            memcpy(s, t, 16);
        }
        for (int i = 0; i < 16; i++) s[i] ^= k->rk[r * 16 + i];
    }
    memcpy(out, s, 16);
    mtk_zero(s, sizeof(s));
    mtk_zero(t, sizeof(t));
}

void mtk_aes128_decrypt(const mtk_aes128 *k, const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16], t[16];
    for (int i = 0; i < 16; i++) s[i] = in[i] ^ k->rk[160 + i];
    for (int r = 9; r >= 0; r--) {
        for (int c = 0; c < 4; c++)                         // inverse ShiftRows
            for (int row = 0; row < 4; row++) t[((c + row) & 3) * 4 + row] = s[c * 4 + row];
        for (int i = 0; i < 16; i++) s[i] = g_isbox[t[i]] ^ k->rk[r * 16 + i];   // inverse SubBytes, AddRoundKey
        if (r) {                                            // inverse MixColumns
            for (int c = 0; c < 4; c++) {
                uint8_t a0 = s[c * 4], a1 = s[c * 4 + 1], a2 = s[c * 4 + 2], a3 = s[c * 4 + 3];
                s[c * 4]     = (uint8_t)(gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9));
                s[c * 4 + 1] = (uint8_t)(gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13));
                s[c * 4 + 2] = (uint8_t)(gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11));
                s[c * 4 + 3] = (uint8_t)(gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14));
            }
        }
    }
    memcpy(out, s, 16);
    mtk_zero(s, sizeof(s));
    mtk_zero(t, sizeof(t));
}

// ---------------------------------------------------------------- RFC 3394 key wrap

int mtk_aes128_wrap(const uint8_t kek[16], const uint8_t *in, size_t inlen, uint8_t *out) {
    if (inlen < 16 || inlen % 8 || inlen > 8 * 64) return -1;
    size_t n = inlen / 8;
    mtk_aes128 k;
    uint8_t a[8], b[16];
    mtk_aes128_setkey(&k, kek);
    memset(a, 0xa6, 8);
    memmove(out + 8, in, inlen);
    for (int j = 0; j <= 5; j++) {
        for (size_t i = 1; i <= n; i++) {
            memcpy(b, a, 8);
            memcpy(b + 8, out + 8 * i, 8);
            mtk_aes128_encrypt(&k, b, b);
            uint32_t t = (uint32_t)(n * (size_t)j + i);
            memcpy(a, b, 8);
            a[7] ^= (uint8_t)t; a[6] ^= (uint8_t)(t >> 8); a[5] ^= (uint8_t)(t >> 16); a[4] ^= (uint8_t)(t >> 24);
            memcpy(out + 8 * i, b + 8, 8);
        }
    }
    memcpy(out, a, 8);
    mtk_zero(&k, sizeof(k));
    mtk_zero(b, sizeof(b));
    return 0;
}

int mtk_aes128_unwrap(const uint8_t kek[16], const uint8_t *in, size_t inlen, uint8_t *out) {
    if (inlen < 24 || inlen % 8 || inlen > 8 + 8 * 64) return -1;
    size_t n = inlen / 8 - 1;
    mtk_aes128 k;
    uint8_t a[8], b[16];
    mtk_aes128_setkey(&k, kek);
    memcpy(a, in, 8);
    memmove(out, in + 8, 8 * n);
    for (int j = 5; j >= 0; j--) {
        for (size_t i = n; i >= 1; i--) {
            uint32_t t = (uint32_t)(n * (size_t)j + i);
            memcpy(b, a, 8);
            b[7] ^= (uint8_t)t; b[6] ^= (uint8_t)(t >> 8); b[5] ^= (uint8_t)(t >> 16); b[4] ^= (uint8_t)(t >> 24);
            memcpy(b + 8, out + 8 * (i - 1), 8);
            mtk_aes128_decrypt(&k, b, b);
            memcpy(a, b, 8);
            memcpy(out + 8 * (i - 1), b + 8, 8);
        }
    }
    mtk_zero(&k, sizeof(k));
    mtk_zero(b, sizeof(b));
    uint8_t d = 0;
    for (int i = 0; i < 8; i++) d |= (uint8_t)(a[i] ^ 0xa6);
    if (d) {
        mtk_zero(out, 8 * n);
        return -2;
    }
    return 0;
}

// ---------------------------------------------------------------- helpers

int mtk_ct_equal(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0;
}

void mtk_zero(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

void mtk_wpa_pmk(const uint8_t *pass, size_t plen, const uint8_t *ssid, size_t ssidlen, uint8_t pmk[32]) {
    mtk_pbkdf2_sha1(pass, plen, ssid, ssidlen, 4096, pmk, 32);
}

void mtk_wpa_ptk(const uint8_t pmk[32], const uint8_t aa[6], const uint8_t spa[6], const uint8_t anonce[32],
                 const uint8_t snonce[32], uint8_t ptk[48]) {
    uint8_t d[76];
    const uint8_t *lo = memcmp(aa, spa, 6) < 0 ? aa : spa, *hi = lo == aa ? spa : aa;
    memcpy(d, lo, 6);
    memcpy(d + 6, hi, 6);
    const uint8_t *nlo = memcmp(anonce, snonce, 32) < 0 ? anonce : snonce, *nhi = nlo == anonce ? snonce : anonce;
    memcpy(d + 12, nlo, 32);
    memcpy(d + 44, nhi, 32);
    mtk_prf_sha1(pmk, 32, "Pairwise key expansion", d, sizeof(d), ptk, 48);
    mtk_zero(d, sizeof(d));
}

void mtk_eapol_mic(const uint8_t kck[16], const uint8_t *frame, size_t len, size_t mic_off, uint8_t mic[16]) {
    static const uint8_t zero[16] = {0};
    uint8_t h[20];
    mtk_sha1_ctx c;
    // HMAC over frame[0..mic_off) || 16 zero bytes || frame[mic_off+16..len), without copying the frame
    uint8_t k[64], pad[64], inner[20];
    memset(k, 0, sizeof(k));
    memcpy(k, kck, 16);
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;
    mtk_sha1_init(&c);
    mtk_sha1_update(&c, pad, 64);
    mtk_sha1_update(&c, frame, mic_off);
    mtk_sha1_update(&c, zero, 16);
    if (len > mic_off + 16) mtk_sha1_update(&c, frame + mic_off + 16, len - mic_off - 16);
    mtk_sha1_final(&c, inner);
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5c;
    mtk_sha1_init(&c);
    mtk_sha1_update(&c, pad, 64);
    mtk_sha1_update(&c, inner, 20);
    mtk_sha1_final(&c, h);
    memcpy(mic, h, 16);
    mtk_zero(k, sizeof(k));
    mtk_zero(pad, sizeof(pad));
    mtk_zero(h, sizeof(h));
    mtk_zero(inner, sizeof(inner));
}
