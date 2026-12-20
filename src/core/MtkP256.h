// <wtl> project: wtlwireless | file: src/core/MtkP256.h | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// M7 O5.2c: NIST P-256 (secp256r1, IEEE 802.11 group 19) for SAE, written for this project from the curve
// definition (SEC 2 / FIPS 186-4), RFC 9380 (simplified SWU map) and the complete addition formulas of Renes,
// Costello and Batina ("Complete addition formulas for prime order elliptic curves", 2016, algorithm 4, a = -3).
// No code taken from elsewhere.
//
// Constant time where secrets are involved: field and scalar arithmetic are Montgomery multiplications over eight
// 32-bit limbs with no data-dependent branches or table lookups; point multiplication is a Montgomery ladder with
// conditional swaps over the complete formulas (no special cases for doubling or the point at infinity); the
// hunting-and-pecking loop in MtkSae.c always runs all its rounds. Exponentiations (inverse, square root, Legendre
// symbol) branch only on the public exponent. Not hardened against fault attacks or power analysis.
//
// This is small, readable code for a Wi-Fi handshake that runs a few times per connection, not a general purpose
// library. The kernel has corecrypto (ccec), but macOS does not export it to third-party kexts (see
// sprint/track-M7-SAE.md); this file is the fallback the plan allows.

#ifndef MTK_P256_H
#define MTK_P256_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct { uint32_t v[8]; } mtk_fe;                 // field element mod p, Montgomery form, little-endian limbs
typedef struct { mtk_fe x, y, z; } mtk_pt;                // projective point (X:Y:Z), infinity has Z = 0
typedef struct { uint32_t v[8]; } mtk_sc;                 // integer < n (not Montgomery), little-endian limbs

// --- field
void mtk_fe_from_bytes_raw(mtk_fe *r, const uint8_t b[32]); // any 256-bit value, reduced mod p, to Montgomery
int mtk_fe_from_bytes(mtk_fe *r, const uint8_t b[32]);      // -1 when the value is >= p
// constant-time form for secret input: always fills r (reduced mod p), returns 1 when the value was < p
uint32_t mtk_fe_from_bytes_ct(mtk_fe *r, const uint8_t b[32]);
void mtk_fe_to_bytes(uint8_t b[32], const mtk_fe *a);       // canonical big-endian
void mtk_fe_reduce48(mtk_fe *r, const uint8_t b[48]);       // a 384-bit big-endian value mod p (H2E pwd-value)
void mtk_fe_add(mtk_fe *r, const mtk_fe *a, const mtk_fe *b);
void mtk_fe_sub(mtk_fe *r, const mtk_fe *a, const mtk_fe *b);
void mtk_fe_mul(mtk_fe *r, const mtk_fe *a, const mtk_fe *b);
void mtk_fe_neg(mtk_fe *r, const mtk_fe *a);
void mtk_fe_inv(mtk_fe *r, const mtk_fe *a);               // a^(p-2); 0 for 0
int mtk_fe_sqrt(mtk_fe *r, const mtk_fe *a);               // a^((p+1)/4); returns 1 when r^2 == a
uint32_t mtk_fe_is_zero(const mtk_fe *a);                  // 1 / 0, constant time
uint32_t mtk_fe_equal(const mtk_fe *a, const mtk_fe *b);   // 1 / 0, constant time
uint32_t mtk_fe_is_square(const mtk_fe *a);                // 1 when a is 0 or a quadratic residue
uint32_t mtk_fe_is_odd(const mtk_fe *a);                   // parity of the canonical value
void mtk_fe_cmov(mtk_fe *r, const mtk_fe *a, uint32_t c);  // r = a when c == 1
void mtk_fe_rhs(mtk_fe *r, const mtk_fe *x);               // x^3 - 3x + b

// --- scalars (mod n)
int mtk_sc_from_bytes(mtk_sc *r, const uint8_t b[32]);     // -1 when the value is >= n
void mtk_sc_to_bytes(uint8_t b[32], const mtk_sc *a);
void mtk_sc_add(mtk_sc *r, const mtk_sc *a, const mtk_sc *b); // mod n
uint32_t mtk_sc_is_zero(const mtk_sc *a);
uint32_t mtk_sc_gt1(const mtk_sc *a);                      // 1 when 1 < a (a < n given)
// val = H mod (n - 1) + 1 for a 256-bit H (SAE PWE from PT)
void mtk_sc_mod_nm1_plus1(mtk_sc *r, const uint8_t h[32]);

// --- points
void mtk_pt_set_inf(mtk_pt *r);
void mtk_pt_generator(mtk_pt *r);
// affine from bytes x || y; -1 when a coordinate is >= p or the point is not on the curve
int mtk_pt_from_bytes(mtk_pt *r, const uint8_t xy[64]);
// to affine x || y; -1 for the point at infinity
int mtk_pt_to_bytes(uint8_t xy[64], const mtk_pt *a);
int mtk_pt_to_affine(mtk_fe *x, mtk_fe *y, const mtk_pt *a); // -1 for infinity
void mtk_pt_from_affine(mtk_pt *r, const mtk_fe *x, const mtk_fe *y);
void mtk_pt_add(mtk_pt *r, const mtk_pt *a, const mtk_pt *b); // complete: any inputs, r may alias
void mtk_pt_neg(mtk_pt *r, const mtk_pt *a);
void mtk_pt_mul(mtk_pt *r, const mtk_sc *k, const mtk_pt *a); // constant-time ladder, r may alias a
uint32_t mtk_pt_is_inf(const mtk_pt *a);
uint32_t mtk_pt_equal(const mtk_pt *a, const mtk_pt *b);    // projective comparison, constant time

// RFC 9380 6.6.2 simplified SWU for P-256 (Z = -10), with the sign of y following u (sgn0). u is a field element.
void mtk_p256_sswu(mtk_pt *r, const mtk_fe *u);

#ifdef __cplusplus
}
#endif

#endif
