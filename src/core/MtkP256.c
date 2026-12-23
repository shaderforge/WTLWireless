// <wtl> project: wtlwireless | file: src/core/MtkP256.c | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// See MtkP256.h.

#include "MtkP256.h"
#include "MtkWipe.h"
#include <string.h>

// p = 2^256 - 2^224 + 2^192 + 2^96 - 1, n = the group order; R = 2^256
static const uint32_t P[8] = {0xffffffff, 0xffffffff, 0xffffffff, 0x00000000, 0x00000000, 0x00000000, 0x00000001, 0xffffffff};
static const uint32_t N[8] = {0xfc632551, 0xf3b9cac2, 0xa7179e84, 0xbce6faad, 0xffffffff, 0xffffffff, 0x00000000, 0xffffffff};
static const uint32_t R2P[8] = {0x00000003, 0x00000000, 0xffffffff, 0xfffffffb, 0xfffffffe, 0xffffffff, 0xfffffffd, 0x00000004};
static const uint32_t PINV = 0x00000001;                   // -p^-1 mod 2^32
// curve b and the generator, canonical big-endian (SEC 2, 2.4.2)
static const uint8_t B_BYTES[32] = {
    0x5a, 0xc6, 0x35, 0xd8, 0xaa, 0x3a, 0x93, 0xe7, 0xb3, 0xeb, 0xbd, 0x55, 0x76, 0x98, 0x86, 0xbc,
    0x65, 0x1d, 0x06, 0xb0, 0xcc, 0x53, 0xb0, 0xf6, 0x3b, 0xce, 0x3c, 0x3e, 0x27, 0xd2, 0x60, 0x4b};
static const uint8_t GX_BYTES[32] = {
    0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
    0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96};
static const uint8_t GY_BYTES[32] = {
    0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
    0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5};
// public exponents, big-endian: p - 2, (p + 1) / 4, (p - 1) / 2
static const uint8_t E_INV[32] = {
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfd};
static const uint8_t E_SQRT[32] = {
    0x3f, 0xff, 0xff, 0xff, 0xc0, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
static const uint8_t E_LEG[32] = {
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

// ---------------------------------------------------------------- multi-limb helpers (constant time)

// r = a - b, returns the borrow (0 / 1)
static uint32_t sub8(uint32_t r[8], const uint32_t a[8], const uint32_t b[8]) {
    uint64_t br = 0;
    for (int i = 0; i < 8; i++) {
        uint64_t d = (uint64_t)a[i] - b[i] - br;
        r[i] = (uint32_t)d;
        br = (d >> 32) & 1;
    }
    return (uint32_t)br;
}

// r = a + b, returns the carry
static uint32_t add8(uint32_t r[8], const uint32_t a[8], const uint32_t b[8]) {
    uint64_t c = 0;
    for (int i = 0; i < 8; i++) {
        c += (uint64_t)a[i] + b[i];
        r[i] = (uint32_t)c;
        c >>= 32;
    }
    return (uint32_t)c;
}

// r = c ? a : r  (c is 0 or 1)
static void cmov8(uint32_t r[8], const uint32_t a[8], uint32_t c) {
    uint32_t m = 0 - c;
    for (int i = 0; i < 8; i++) r[i] = (r[i] & ~m) | (a[i] & m);
}

static void cswap8(uint32_t a[8], uint32_t b[8], uint32_t c) {
    uint32_t m = 0 - c;
    for (int i = 0; i < 8; i++) {
        uint32_t t = (a[i] ^ b[i]) & m;
        a[i] ^= t;
        b[i] ^= t;
    }
}

static uint32_t is_zero8(const uint32_t a[8]) {
    uint32_t x = 0;
    for (int i = 0; i < 8; i++) x |= a[i];
    return (uint32_t)(((uint64_t)x - 1) >> 63);
}

static void from_be(uint32_t r[8], const uint8_t b[32]) {
    for (int i = 0; i < 8; i++)
        r[i] = (uint32_t)b[31 - 4 * i] | (uint32_t)b[30 - 4 * i] << 8 | (uint32_t)b[29 - 4 * i] << 16 |
               (uint32_t)b[28 - 4 * i] << 24;
}

static void to_be(uint8_t b[32], const uint32_t a[8]) {
    for (int i = 0; i < 8; i++) {
        b[31 - 4 * i] = (uint8_t)a[i];
        b[30 - 4 * i] = (uint8_t)(a[i] >> 8);
        b[29 - 4 * i] = (uint8_t)(a[i] >> 16);
        b[28 - 4 * i] = (uint8_t)(a[i] >> 24);
    }
}

// r = a mod m for a < 2m (one conditional subtraction)
static void reduce_once(uint32_t r[8], const uint32_t a[8], uint32_t carry, const uint32_t m[8]) {
    uint32_t t[8];
    uint32_t br = sub8(t, a, m);
    // a + carry*2^256 >= m  <=>  carry or no borrow
    uint32_t use = carry | (br ^ 1);
    memcpy(r, a, sizeof(t));
    cmov8(r, t, use & 1);
}

// Montgomery product a * b * 2^-256 mod m for a < 2^256, b < m (CIOS); result < m
static void mont_mul(uint32_t r[8], const uint32_t a[8], const uint32_t b[8], const uint32_t m[8], uint32_t minv) {
    uint32_t t[10] = {0};
    for (int i = 0; i < 8; i++) {
        uint64_t c = 0, s;
        for (int j = 0; j < 8; j++) {
            s = (uint64_t)t[j] + (uint64_t)a[j] * b[i] + c;
            t[j] = (uint32_t)s;
            c = s >> 32;
        }
        s = (uint64_t)t[8] + c;
        t[8] = (uint32_t)s;
        t[9] = (uint32_t)(s >> 32);
        uint32_t q = t[0] * minv;
        s = (uint64_t)t[0] + (uint64_t)q * m[0];
        c = s >> 32;
        for (int j = 1; j < 8; j++) {
            s = (uint64_t)t[j] + (uint64_t)q * m[j] + c;
            t[j - 1] = (uint32_t)s;
            c = s >> 32;
        }
        s = (uint64_t)t[8] + c;
        t[7] = (uint32_t)s;
        t[8] = t[9] + (uint32_t)(s >> 32);
    }
    reduce_once(r, t, t[8], m);
    mtk_wipe32(t, sizeof(t));                                // R1 M3: products of secret operands
}

// ---------------------------------------------------------------- field

static const mtk_fe *fe_one(void) {
    static const mtk_fe one = {{0x00000001, 0x00000000, 0x00000000, 0xffffffff, 0xffffffff, 0xffffffff, 0xfffffffe,
                                0x00000000}};      // R mod p
    return &one;
}

static void fe_to_mont(mtk_fe *r, const uint32_t a[8]) { mont_mul(r->v, a, R2P, P, PINV); }

static void fe_from_mont(uint32_t r[8], const mtk_fe *a) {
    static const uint32_t one[8] = {1, 0, 0, 0, 0, 0, 0, 0};
    mont_mul(r, a->v, one, P, PINV);
}

void mtk_fe_from_bytes_raw(mtk_fe *r, const uint8_t b[32]) {
    uint32_t a[8];
    from_be(a, b);
    reduce_once(a, a, 0, P);
    fe_to_mont(r, a);
}

int mtk_fe_from_bytes(mtk_fe *r, const uint8_t b[32]) {
    uint32_t a[8], t[8];
    from_be(a, b);
    if (!sub8(t, a, P)) return -1;                 // a >= p (public input: branching is fine)
    fe_to_mont(r, a);
    return 0;
}

uint32_t mtk_fe_from_bytes_ct(mtk_fe *r, const uint8_t b[32]) {
    uint32_t a[8], t[8];
    from_be(a, b);
    uint32_t lt = sub8(t, a, P);                    // borrow <=> a < p
    reduce_once(a, a, 0, P);
    fe_to_mont(r, a);
    return lt;
}

void mtk_fe_to_bytes(uint8_t b[32], const mtk_fe *a) {
    uint32_t t[8];
    fe_from_mont(t, a);
    to_be(b, t);
    mtk_wipe32(t, sizeof(t));
}

void mtk_fe_reduce48(mtk_fe *r, const uint8_t b[48]) {
    uint8_t hb[32] = {0};
    uint32_t hi[8], lo[8], his[8], s[8];
    memcpy(hb + 16, b, 16);
    from_be(hi, hb);
    from_be(lo, b + 16);
    mont_mul(his, hi, R2P, P, PINV);               // hi * 2^256 mod p (normal domain)
    reduce_once(lo, lo, 0, P);
    uint32_t c = add8(s, his, lo);
    reduce_once(s, s, c, P);
    fe_to_mont(r, s);
    mtk_wipe(hb, sizeof(hb));                                // R1 M3: password-derived (H2E u1 / u2)
    mtk_wipe32(hi, sizeof(hi));
    mtk_wipe32(lo, sizeof(lo));
    mtk_wipe32(his, sizeof(his));
    mtk_wipe32(s, sizeof(s));
}

void mtk_fe_add(mtk_fe *r, const mtk_fe *a, const mtk_fe *b) {
    uint32_t s[8];
    uint32_t c = add8(s, a->v, b->v);
    reduce_once(r->v, s, c, P);
}

void mtk_fe_sub(mtk_fe *r, const mtk_fe *a, const mtk_fe *b) {
    uint32_t d[8], t[8];
    uint32_t br = sub8(d, a->v, b->v);
    add8(t, d, P);
    cmov8(d, t, br);
    memcpy(r->v, d, sizeof(d));
    mtk_wipe32(d, sizeof(d));
    mtk_wipe32(t, sizeof(t));
}

void mtk_fe_mul(mtk_fe *r, const mtk_fe *a, const mtk_fe *b) { mont_mul(r->v, a->v, b->v, P, PINV); }

void mtk_fe_neg(mtk_fe *r, const mtk_fe *a) {
    mtk_fe z;
    memset(&z, 0, sizeof(z));
    mtk_fe_sub(r, &z, a);
}

// a^e for a public big-endian exponent (left to right)
static void fe_pow(mtk_fe *r, const mtk_fe *a, const uint8_t e[32]) {
    mtk_fe acc = *fe_one(), base = *a;
    for (int i = 0; i < 256; i++) {
        mtk_fe_mul(&acc, &acc, &acc);
        if ((e[i >> 3] >> (7 - (i & 7))) & 1) mtk_fe_mul(&acc, &acc, &base);
    }
    *r = acc;
    mtk_wipe32(&acc, sizeof(acc));                           // R1 M3
    mtk_wipe32(&base, sizeof(base));
}

void mtk_fe_inv(mtk_fe *r, const mtk_fe *a) { fe_pow(r, a, E_INV); }

int mtk_fe_sqrt(mtk_fe *r, const mtk_fe *a) {
    mtk_fe s, c;
    fe_pow(&s, a, E_SQRT);
    mtk_fe_mul(&c, &s, &s);
    *r = s;
    int ok = (int)mtk_fe_equal(&c, a);
    mtk_wipe32(&s, sizeof(s));
    mtk_wipe32(&c, sizeof(c));
    return ok;
}

uint32_t mtk_fe_is_zero(const mtk_fe *a) { return is_zero8(a->v); }

uint32_t mtk_fe_equal(const mtk_fe *a, const mtk_fe *b) {
    uint32_t x = 0;
    for (int i = 0; i < 8; i++) x |= a->v[i] ^ b->v[i];
    return (uint32_t)(((uint64_t)x - 1) >> 63);
}

uint32_t mtk_fe_is_square(const mtk_fe *a) {
    mtk_fe l;
    fe_pow(&l, a, E_LEG);                           // 1, 0 or -1
    return mtk_fe_equal(&l, fe_one()) | mtk_fe_is_zero(a);
}

uint32_t mtk_fe_is_odd(const mtk_fe *a) {
    uint32_t t[8];
    fe_from_mont(t, a);
    uint32_t odd = t[0] & 1;
    mtk_wipe32(t, sizeof(t));
    return odd;
}

void mtk_fe_cmov(mtk_fe *r, const mtk_fe *a, uint32_t c) { cmov8(r->v, a->v, c); }

static void fe_b(mtk_fe *r) {
    uint32_t a[8];
    from_be(a, B_BYTES);
    fe_to_mont(r, a);
}

void mtk_fe_rhs(mtk_fe *r, const mtk_fe *x) {
    mtk_fe t, x3, b;
    mtk_fe_mul(&t, x, x);
    mtk_fe_mul(&x3, &t, x);                         // x^3
    mtk_fe_add(&t, x, x);
    mtk_fe_add(&t, &t, x);                          // 3x
    mtk_fe_sub(&x3, &x3, &t);
    fe_b(&b);
    mtk_fe_add(r, &x3, &b);
}

// ---------------------------------------------------------------- scalars

int mtk_sc_from_bytes(mtk_sc *r, const uint8_t b[32]) {
    uint32_t t[8];
    from_be(r->v, b);
    return sub8(t, r->v, N) ? 0 : -1;
}

void mtk_sc_to_bytes(uint8_t b[32], const mtk_sc *a) { to_be(b, a->v); }

void mtk_sc_add(mtk_sc *r, const mtk_sc *a, const mtk_sc *b) {
    uint32_t s[8];
    uint32_t c = add8(s, a->v, b->v);
    reduce_once(r->v, s, c, N);
}

uint32_t mtk_sc_is_zero(const mtk_sc *a) { return is_zero8(a->v); }

uint32_t mtk_sc_gt1(const mtk_sc *a) {
    static const uint32_t two[8] = {2, 0, 0, 0, 0, 0, 0, 0};
    uint32_t t[8];
    return sub8(t, a->v, two) ^ 1;                  // a >= 2
}

void mtk_sc_mod_nm1_plus1(mtk_sc *r, const uint8_t h[32]) {
    static const uint32_t one[8] = {1, 0, 0, 0, 0, 0, 0, 0};
    uint32_t nm1[8], a[8];
    sub8(nm1, N, one);
    from_be(a, h);
    reduce_once(a, a, 0, nm1);                      // h < 2^256 < 2(n-1)
    add8(r->v, a, one);
}

// ---------------------------------------------------------------- points

void mtk_pt_set_inf(mtk_pt *r) {
    memset(r, 0, sizeof(*r));
    r->y = *fe_one();
}

void mtk_pt_from_affine(mtk_pt *r, const mtk_fe *x, const mtk_fe *y) {
    r->x = *x;
    r->y = *y;
    r->z = *fe_one();
}

void mtk_pt_generator(mtk_pt *r) {
    uint32_t a[8];
    from_be(a, GX_BYTES);
    fe_to_mont(&r->x, a);
    from_be(a, GY_BYTES);
    fe_to_mont(&r->y, a);
    r->z = *fe_one();
}

int mtk_pt_from_bytes(mtk_pt *r, const uint8_t xy[64]) {
    mtk_fe x, y, l, rr;
    if (mtk_fe_from_bytes(&x, xy) || mtk_fe_from_bytes(&y, xy + 32)) return -1;
    mtk_fe_mul(&l, &y, &y);
    mtk_fe_rhs(&rr, &x);
    if (!mtk_fe_equal(&l, &rr)) return -1;
    mtk_pt_from_affine(r, &x, &y);
    return 0;
}

int mtk_pt_to_affine(mtk_fe *x, mtk_fe *y, const mtk_pt *a) {
    mtk_fe zi;
    if (mtk_fe_is_zero(&a->z)) return -1;
    mtk_fe_inv(&zi, &a->z);
    mtk_fe_mul(x, &a->x, &zi);
    mtk_fe_mul(y, &a->y, &zi);
    mtk_wipe32(&zi, sizeof(zi));
    return 0;
}

int mtk_pt_to_bytes(uint8_t xy[64], const mtk_pt *a) {
    mtk_fe x, y;
    if (mtk_pt_to_affine(&x, &y, a)) return -1;
    mtk_fe_to_bytes(xy, &x);
    mtk_fe_to_bytes(xy + 32, &y);
    mtk_wipe32(&x, sizeof(x));                               // x(K) is the SAE keyseed input
    mtk_wipe32(&y, sizeof(y));
    return 0;
}

uint32_t mtk_pt_is_inf(const mtk_pt *a) { return mtk_fe_is_zero(&a->z); }

uint32_t mtk_pt_equal(const mtk_pt *a, const mtk_pt *b) {
    // X1 Z2 == X2 Z1 and Y1 Z2 == Y2 Z1, or both at infinity
    mtk_fe l, r;
    uint32_t ex, ey, ia = mtk_pt_is_inf(a), ib = mtk_pt_is_inf(b);
    mtk_fe_mul(&l, &a->x, &b->z);
    mtk_fe_mul(&r, &b->x, &a->z);
    ex = mtk_fe_equal(&l, &r);
    mtk_fe_mul(&l, &a->y, &b->z);
    mtk_fe_mul(&r, &b->y, &a->z);
    ey = mtk_fe_equal(&l, &r);
    return (ia & ib) | ((ia ^ 1) & (ib ^ 1) & ex & ey);
}

void mtk_pt_neg(mtk_pt *r, const mtk_pt *a) {
    r->x = a->x;
    mtk_fe_neg(&r->y, &a->y);
    r->z = a->z;
}

// Renes-Costello-Batina 2016, algorithm 4 (complete addition, a = -3), projective coordinates
void mtk_pt_add(mtk_pt *r, const mtk_pt *p, const mtk_pt *q) {
    mtk_fe t0, t1, t2, t3, t4, X3, Y3, Z3, b;
    const mtk_fe *X1 = &p->x, *Y1 = &p->y, *Z1 = &p->z, *X2 = &q->x, *Y2 = &q->y, *Z2 = &q->z;
    fe_b(&b);
    mtk_fe_mul(&t0, X1, X2);     // 1
    mtk_fe_mul(&t1, Y1, Y2);     // 2
    mtk_fe_mul(&t2, Z1, Z2);     // 3
    mtk_fe_add(&t3, X1, Y1);     // 4
    mtk_fe_add(&t4, X2, Y2);     // 5
    mtk_fe_mul(&t3, &t3, &t4);   // 6
    mtk_fe_add(&t4, &t0, &t1);   // 7
    mtk_fe_sub(&t3, &t3, &t4);   // 8
    mtk_fe_add(&t4, Y1, Z1);     // 9
    mtk_fe_add(&X3, Y2, Z2);     // 10
    mtk_fe_mul(&t4, &t4, &X3);   // 11
    mtk_fe_add(&X3, &t1, &t2);   // 12
    mtk_fe_sub(&t4, &t4, &X3);   // 13
    mtk_fe_add(&X3, X1, Z1);     // 14
    mtk_fe_add(&Y3, X2, Z2);     // 15
    mtk_fe_mul(&X3, &X3, &Y3);   // 16
    mtk_fe_add(&Y3, &t0, &t2);   // 17
    mtk_fe_sub(&Y3, &X3, &Y3);   // 18
    mtk_fe_mul(&Z3, &b, &t2);    // 19
    mtk_fe_sub(&X3, &Y3, &Z3);   // 20
    mtk_fe_add(&Z3, &X3, &X3);   // 21
    mtk_fe_add(&X3, &X3, &Z3);   // 22
    mtk_fe_sub(&Z3, &t1, &X3);   // 23
    mtk_fe_add(&X3, &t1, &X3);   // 24
    mtk_fe_mul(&Y3, &b, &Y3);    // 25
    mtk_fe_add(&t1, &t2, &t2);   // 26
    mtk_fe_add(&t2, &t1, &t2);   // 27
    mtk_fe_sub(&Y3, &Y3, &t2);   // 28
    mtk_fe_sub(&Y3, &Y3, &t0);   // 29
    mtk_fe_add(&t1, &Y3, &Y3);   // 30
    mtk_fe_add(&Y3, &t1, &Y3);   // 31
    mtk_fe_add(&t1, &t0, &t0);   // 32
    mtk_fe_add(&t0, &t1, &t0);   // 33
    mtk_fe_sub(&t0, &t0, &t2);   // 34
    mtk_fe_mul(&t1, &t4, &Y3);   // 35
    mtk_fe_mul(&t2, &t0, &Y3);   // 36
    mtk_fe_mul(&Y3, &X3, &Z3);   // 37
    mtk_fe_add(&Y3, &Y3, &t2);   // 38
    mtk_fe_mul(&X3, &X3, &t3);   // 39
    mtk_fe_sub(&X3, &X3, &t1);   // 40
    mtk_fe_mul(&Z3, &t4, &Z3);   // 41
    mtk_fe_mul(&t1, &t3, &t0);   // 42
    mtk_fe_add(&Z3, &Z3, &t1);   // 43
    r->x = X3;
    r->y = Y3;
    r->z = Z3;
    mtk_wipe32(&t0, sizeof(t0));                             // R1 M3: intermediate points of secret multiples
    mtk_wipe32(&t1, sizeof(t1));
    mtk_wipe32(&t2, sizeof(t2));
    mtk_wipe32(&t3, sizeof(t3));
    mtk_wipe32(&t4, sizeof(t4));
    mtk_wipe32(&X3, sizeof(X3));
    mtk_wipe32(&Y3, sizeof(Y3));
    mtk_wipe32(&Z3, sizeof(Z3));
}

static void pt_cswap(mtk_pt *a, mtk_pt *b, uint32_t c) {
    cswap8(a->x.v, b->x.v, c);
    cswap8(a->y.v, b->y.v, c);
    cswap8(a->z.v, b->z.v, c);
}

void mtk_pt_mul(mtk_pt *r, const mtk_sc *k, const mtk_pt *a) {
    mtk_pt r0, r1;
    uint32_t prev = 0;
    mtk_pt_set_inf(&r0);
    r1 = *a;
    for (int i = 255; i >= 0; i--) {
        uint32_t bit = (k->v[i >> 5] >> (i & 31)) & 1;
        pt_cswap(&r0, &r1, bit ^ prev);
        prev = bit;
        mtk_pt_add(&r1, &r0, &r1);
        mtk_pt_add(&r0, &r0, &r0);
    }
    pt_cswap(&r0, &r1, prev);
    *r = r0;
    mtk_wipe32(&r0, sizeof(r0));                             // R1 M3: memset of a dying local is a dead store
    mtk_wipe32(&r1, sizeof(r1));
    prev = 0;
}

// ---------------------------------------------------------------- RFC 9380 simplified SWU, P-256

void mtk_p256_sswu(mtk_pt *r, const mtk_fe *u) {
    mtk_fe z, a, b, one, tv1, t, x1, x2, gx1, gx2, x, y, y2, ny;
    uint32_t ten[8] = {10, 0, 0, 0, 0, 0, 0, 0}, three[8] = {3, 0, 0, 0, 0, 0, 0, 0};
    one = *fe_one();
    fe_to_mont(&t, ten);
    mtk_fe_neg(&z, &t);                             // Z = -10
    fe_to_mont(&t, three);
    mtk_fe_neg(&a, &t);                             // A = -3
    fe_b(&b);
    // tv1 = inv0(Z^2 u^4 + Z u^2)
    mtk_fe u2, zu2;
    mtk_fe_mul(&u2, u, u);
    mtk_fe_mul(&zu2, &z, &u2);                      // Z u^2
    mtk_fe_mul(&t, &zu2, &zu2);                     // Z^2 u^4
    mtk_fe_add(&t, &t, &zu2);
    mtk_fe_inv(&tv1, &t);                           // inv0: 0 stays 0
    uint32_t e1 = mtk_fe_is_zero(&tv1);
    // x1 = (-B / A) (1 + tv1); x1 = B / (Z A) when tv1 == 0
    mtk_fe nba, ia;
    mtk_fe_inv(&ia, &a);
    mtk_fe_mul(&nba, &b, &ia);
    mtk_fe_neg(&nba, &nba);
    mtk_fe_add(&t, &one, &tv1);
    mtk_fe_mul(&x1, &nba, &t);
    mtk_fe za, iza, alt;
    mtk_fe_mul(&za, &z, &a);
    mtk_fe_inv(&iza, &za);
    mtk_fe_mul(&alt, &b, &iza);
    mtk_fe_cmov(&x1, &alt, e1);
    mtk_fe_rhs(&gx1, &x1);                          // x1^3 + A x1 + B
    mtk_fe_mul(&x2, &zu2, &x1);                     // Z u^2 x1
    mtk_fe_rhs(&gx2, &x2);
    uint32_t e2 = mtk_fe_is_square(&gx1);
    x = x2;
    y2 = gx2;
    mtk_fe_cmov(&x, &x1, e2);
    mtk_fe_cmov(&y2, &gx1, e2);
    mtk_fe_sqrt(&y, &y2);
    uint32_t e3 = mtk_fe_is_odd(u) ^ mtk_fe_is_odd(&y);  // signs differ -> negate
    mtk_fe_neg(&ny, &y);
    mtk_fe_cmov(&y, &ny, e3);
    mtk_pt_from_affine(r, &x, &y);
    // R1 M3: everything here depends on u, i.e. on the password (H2E)
    mtk_fe *w[] = {&tv1, &t, &x1, &x2, &gx1, &gx2, &x, &y, &y2, &ny, &u2, &zu2, &alt};
    for (size_t i = 0; i < sizeof(w) / sizeof(w[0]); i++) mtk_wipe32(w[i], sizeof(mtk_fe));
}
