// <wtl> project: wtlwireless | file: src/core/MtkCrypto256.c | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// See MtkCrypto256.h.

#include "MtkCrypto256.h"
#include "MtkCrypto.h"

#include <string.h>

// ---------------------------------------------------------------- SHA-256 (FIPS 180-4)

static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(mtk_sha256_ctx *c, const uint8_t *p) {
    uint32_t w[64], a, b, d, e, f, g, h, cc, t1, t2;
    for (int i = 0; i < 16; i++)
        w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3]; e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
    for (int i = 0; i < 64; i++) {
        t1 = h + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
        t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & cc) ^ (b & cc));
        h = g; g = f; f = e; e = d + t1; d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d; c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
    mtk_zero(w, sizeof(w));
}

void mtk_sha256_init(mtk_sha256_ctx *c) {
    static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    memcpy(c->h, iv, sizeof(iv));
    c->len = 0;
    c->n = 0;
}

void mtk_sha256_update(mtk_sha256_ctx *c, const void *d, size_t n) {
    const uint8_t *p = (const uint8_t *)d;
    c->len += n;
    while (n) {
        size_t k = 64 - c->n;
        if (k > n) k = n;
        memcpy(c->buf + c->n, p, k);
        c->n += (uint32_t)k;
        p += k;
        n -= k;
        if (c->n == 64) { sha256_block(c, c->buf); c->n = 0; }
    }
}

void mtk_sha256_final(mtk_sha256_ctx *c, uint8_t out[32]) {
    uint64_t bits = c->len * 8;
    uint8_t pad = 0x80, z = 0, l[8];
    mtk_sha256_update(c, &pad, 1);
    while (c->n != 56) mtk_sha256_update(c, &z, 1);
    for (int i = 0; i < 8; i++) l[i] = (uint8_t)(bits >> (56 - 8 * i));
    mtk_sha256_update(c, l, 8);
    for (int i = 0; i < 8; i++) {
        out[4 * i] = (uint8_t)(c->h[i] >> 24); out[4 * i + 1] = (uint8_t)(c->h[i] >> 16);
        out[4 * i + 2] = (uint8_t)(c->h[i] >> 8); out[4 * i + 3] = (uint8_t)c->h[i];
    }
    mtk_zero(c, sizeof(*c));
}

void mtk_sha256(const void *d, size_t n, uint8_t out[32]) {
    mtk_sha256_ctx c;
    mtk_sha256_init(&c);
    mtk_sha256_update(&c, d, n);
    mtk_sha256_final(&c, out);
}

// ---------------------------------------------------------------- HMAC, HKDF, 802.11 KDF

void mtk_hmac_sha256_v(const uint8_t *key, size_t klen, size_t n, const uint8_t *const *addr, const size_t *len,
                       uint8_t out[32]) {
    uint8_t k[64], pad[64], ih[32];
    mtk_sha256_ctx c;
    memset(k, 0, sizeof(k));
    if (klen > 64) mtk_sha256(key, klen, k);
    else if (klen) memcpy(k, key, klen);
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;
    mtk_sha256_init(&c);
    mtk_sha256_update(&c, pad, 64);
    for (size_t i = 0; i < n; i++) if (len[i]) mtk_sha256_update(&c, addr[i], len[i]);
    mtk_sha256_final(&c, ih);
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5c;
    mtk_sha256_init(&c);
    mtk_sha256_update(&c, pad, 64);
    mtk_sha256_update(&c, ih, 32);
    mtk_sha256_final(&c, out);
    mtk_zero(k, sizeof(k));
    mtk_zero(pad, sizeof(pad));
    mtk_zero(ih, sizeof(ih));
}

void mtk_hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *d, size_t dlen, uint8_t out[32]) {
    mtk_hmac_sha256_v(key, klen, 1, &d, &dlen, out);
}

void mtk_hkdf_extract(const uint8_t *salt, size_t slen, size_t n, const uint8_t *const *addr, const size_t *len,
                      uint8_t prk[32]) {
    static const uint8_t zero[32] = {0};
    if (!salt || !slen) { salt = zero; slen = 32; }        // RFC 5869: HashLen zeros
    mtk_hmac_sha256_v(salt, slen, n, addr, len, prk);
}

int mtk_hkdf_expand(const uint8_t prk[32], const uint8_t *info, size_t ilen, uint8_t *out, size_t olen) {
    uint8_t t[32], ctr = 0;
    size_t tlen = 0, done = 0;
    if (olen > 255 * 32) return -1;
    while (done < olen) {
        const uint8_t *a[3];
        size_t l[3];
        ctr++;
        a[0] = t; l[0] = tlen;
        a[1] = info; l[1] = ilen;
        a[2] = &ctr; l[2] = 1;
        mtk_hmac_sha256_v(prk, 32, 3, a, l, t);
        tlen = 32;
        size_t k = olen - done < 32 ? olen - done : 32;
        memcpy(out + done, t, k);
        done += k;
    }
    mtk_zero(t, sizeof(t));
    return 0;
}

int mtk_kdf_sha256(const uint8_t *key, size_t klen, const char *label, const uint8_t *ctx, size_t clen, uint8_t *out,
                   size_t bits) {
    if ((bits & 7) || bits > 65535) return -1;
    size_t olen = bits / 8, done = 0, labellen = strlen(label);
    uint8_t lenle[2] = {(uint8_t)bits, (uint8_t)(bits >> 8)}, h[32];
    for (uint16_t i = 1; done < olen; i++) {
        uint8_t ile[2] = {(uint8_t)i, (uint8_t)(i >> 8)};
        const uint8_t *a[4] = {ile, (const uint8_t *)label, ctx, lenle};
        size_t l[4] = {2, labellen, clen, 2};
        mtk_hmac_sha256_v(key, klen, 4, a, l, h);
        size_t k = olen - done < 32 ? olen - done : 32;
        memcpy(out + done, h, k);
        done += k;
    }
    mtk_zero(h, sizeof(h));
    return 0;
}

// ---------------------------------------------------------------- AES-CMAC (RFC 4493)

static void dbl(uint8_t b[16]) {
    uint8_t carry = b[0] >> 7;
    for (int i = 0; i < 15; i++) b[i] = (uint8_t)(b[i] << 1 | b[i + 1] >> 7);
    b[15] = (uint8_t)(b[15] << 1) ^ (uint8_t)(0x87 & (0 - carry));
}

// CMAC over the concatenation of n parts, read byte by byte so no part has to be copied
static void cmac_v(const uint8_t key[16], size_t n, const uint8_t *const *addr, const size_t *len, uint8_t mac[16]) {
    mtk_aes128 k;
    uint8_t l[16] = {0}, x[16] = {0}, blk[16];
    size_t total = 0, part = 0, inpart = 0;
    for (size_t i = 0; i < n; i++) total += len[i];
    mtk_aes128_setkey(&k, key);
    mtk_aes128_encrypt(&k, l, l);
    dbl(l);                                         // K1
    size_t nblk = total ? (total + 15) / 16 : 1, off = 0;
    for (size_t b = 0; b < nblk; b++) {
        size_t take = total - off < 16 ? total - off : 16;
        for (size_t i = 0; i < take; i++) {
            while (inpart >= len[part]) { part++; inpart = 0; }
            blk[i] = addr[part][inpart++];
        }
        off += take;
        if (b == nblk - 1) {
            if (take == 16) {
                for (int i = 0; i < 16; i++) blk[i] ^= l[i];
            } else {
                blk[take] = 0x80;
                for (size_t i = take + 1; i < 16; i++) blk[i] = 0;
                dbl(l);                             // K2
                for (int i = 0; i < 16; i++) blk[i] ^= l[i];
            }
        }
        for (int i = 0; i < 16; i++) x[i] ^= blk[i];
        mtk_aes128_encrypt(&k, x, x);
    }
    memcpy(mac, x, 16);
    mtk_zero(&k, sizeof(k));
    mtk_zero(l, sizeof(l));
    mtk_zero(x, sizeof(x));
    mtk_zero(blk, sizeof(blk));
}

void mtk_aes_cmac(const uint8_t key[16], const uint8_t *d1, size_t n1, const uint8_t *d2, size_t n2, uint8_t mac[16]) {
    const uint8_t *a[2] = {d1, d2};
    size_t l[2] = {n1, n2};
    cmac_v(key, 2, a, l, mac);
}

// ---------------------------------------------------------------- 4-way handshake pieces for AKM 6 / 8

void mtk_wpa_ptk_sha256(const uint8_t pmk[32], const uint8_t aa[6], const uint8_t spa[6], const uint8_t anonce[32],
                        const uint8_t snonce[32], uint8_t ptk[48]) {
    uint8_t d[76];
    int a_lo = memcmp(aa, spa, 6) < 0, n_lo = memcmp(anonce, snonce, 32) < 0;
    memcpy(d, a_lo ? aa : spa, 6);
    memcpy(d + 6, a_lo ? spa : aa, 6);
    memcpy(d + 12, n_lo ? anonce : snonce, 32);
    memcpy(d + 44, n_lo ? snonce : anonce, 32);
    mtk_kdf_sha256(pmk, 32, "Pairwise key expansion", d, sizeof(d), ptk, 384);
}

void mtk_eapol_mic_cmac(const uint8_t kck[16], const uint8_t *frame, size_t len, size_t mic_off, uint8_t mic[16]) {
    static const uint8_t zero[16] = {0};
    if (mic_off + 16 > len) { memset(mic, 0, 16); return; }
    const uint8_t *a[3] = {frame, zero, frame + mic_off + 16};
    size_t l[3] = {mic_off, 16, len - mic_off - 16};
    cmac_v(kck, 3, a, l, mic);
}

// ---------------------------------------------------------------- BIP-CMAC-128

static void bip_mic(const uint8_t igtk[16], const uint8_t *frame, size_t len, uint8_t mic[8]) {
    // frame has its MME last; that MME's MIC field (the last 8 bytes) is taken as zero
    static const uint8_t zero[8] = {0};
    uint8_t aad[20], full[16];
    aad[0] = frame[0];
    aad[1] = frame[1] & (uint8_t)~0x38;                 // Retry, PwrMgt, MoreData
    memcpy(aad + 2, frame + 4, 18);                     // A1, A2, A3
    const uint8_t *a[3] = {aad, frame + 24, zero};
    size_t l[3] = {sizeof(aad), len - 24 - 8, 8};
    cmac_v(igtk, 3, a, l, full);
    memcpy(mic, full, 8);
    mtk_zero(full, sizeof(full));
}

int mtk_bip_verify(const uint8_t igtk[16], const uint8_t *frame, size_t len, uint16_t *keyid, uint64_t *ipn) {
    if (len < 24 + MTK_MME_LEN) return -1;
    const uint8_t *m = frame + len - MTK_MME_LEN;
    if (m[0] != 76 || m[1] != 16) return -1;
    if (keyid) *keyid = (uint16_t)(m[2] | m[3] << 8);
    if (ipn) {
        uint64_t v = 0;
        for (int i = 5; i >= 0; i--) v = v << 8 | m[4 + i];
        *ipn = v;
    }
    uint8_t mic[8];
    bip_mic(igtk, frame, len, mic);
    int ok = mtk_ct_equal(mic, m + 10, 8);
    mtk_zero(mic, sizeof(mic));
    return ok;
}

size_t mtk_bip_protect(const uint8_t igtk[16], uint16_t keyid, uint64_t ipn, uint8_t *frame, size_t len) {
    if (len < 24) return 0;                             // R1 N6: no management header, nothing to protect
    uint8_t *m = frame + len;
    m[0] = 76; m[1] = 16;
    m[2] = (uint8_t)keyid; m[3] = (uint8_t)(keyid >> 8);
    for (int i = 0; i < 6; i++) m[4 + i] = (uint8_t)(ipn >> (8 * i));
    memset(m + 10, 0, 8);
    len += MTK_MME_LEN;
    bip_mic(igtk, frame, len, m + 10);
    return len;
}
