// <wtl> project: wtlwireless | file: src/core/MtkCrypto256.h | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// M7 O5.2c: the SHA-256 side of WPA3 with no OS dependencies: SHA-256 (FIPS 180-4), HMAC-SHA256 (RFC 2104),
// HKDF (RFC 5869), the IEEE 802.11 KDF (802.11-2020 12.7.1.6.2), AES-128-CMAC (RFC 4493) and BIP-CMAC-128
// (802.11-2020 12.5.4). Written from the specifications for this project; no code taken from elsewhere.
// Plain C, built in the kext (build.sh, kernel flags) and in the host test (tests/run.sh).
//
// Secrets that pass through here (PMK, KCK, keyseed, password) are wiped from the stack by the callers'
// mtk_zero; the functions here wipe their own intermediate state.

#ifndef MTK_CRYPTO256_H
#define MTK_CRYPTO256_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct { uint32_t h[8]; uint64_t len; uint8_t buf[64]; uint32_t n; } mtk_sha256_ctx;
void mtk_sha256_init(mtk_sha256_ctx *c);
void mtk_sha256_update(mtk_sha256_ctx *c, const void *d, size_t n);
void mtk_sha256_final(mtk_sha256_ctx *c, uint8_t out[32]);
void mtk_sha256(const void *d, size_t n, uint8_t out[32]);

// HMAC-SHA256 over the concatenation of n parts (addr[i], len[i]); parts may be empty
void mtk_hmac_sha256_v(const uint8_t *key, size_t klen, size_t n, const uint8_t *const *addr, const size_t *len,
                       uint8_t out[32]);
void mtk_hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *d, size_t dlen, uint8_t out[32]);

// RFC 5869 with SHA-256. Extract: prk = HMAC(salt, ikm parts). Expand: info, olen <= 255*32. Returns 0 / -1.
void mtk_hkdf_extract(const uint8_t *salt, size_t slen, size_t n, const uint8_t *const *addr, const size_t *len,
                      uint8_t prk[32]);
int mtk_hkdf_expand(const uint8_t prk[32], const uint8_t *info, size_t ilen, uint8_t *out, size_t olen);

// IEEE 802.11-2020 12.7.1.6.2 KDF-SHA-256-Length(K, label, context): concatenated
// HMAC-SHA256(K, i (LE16) || label || context || Length (LE16)), i from 1; Length in bits, here a multiple of 8.
// Returns 0, or -1 when bits is not a multiple of 8 or exceeds 65535.
int mtk_kdf_sha256(const uint8_t *key, size_t klen, const char *label, const uint8_t *ctx, size_t clen, uint8_t *out,
                   size_t bits);

// RFC 4493 AES-CMAC with a 128-bit key over d1 || d2
void mtk_aes_cmac(const uint8_t key[16], const uint8_t *d1, size_t n1, const uint8_t *d2, size_t n2, uint8_t mac[16]);

// IEEE 802.11-2020 12.7.1.3 PTK for AKMs 6 (PSK-SHA256) and 8 (SAE): KDF-SHA-256-384(PMK, "Pairwise key expansion",
// min(AA,SPA) || max(AA,SPA) || min(ANonce,SNonce) || max(...)): KCK = ptk[0..15], KEK = ptk[16..31], TK = ptk[32..47]
void mtk_wpa_ptk_sha256(const uint8_t pmk[32], const uint8_t aa[6], const uint8_t spa[6], const uint8_t anonce[32],
                        const uint8_t snonce[32], uint8_t ptk[48]);
// EAPOL-Key MIC for key descriptor version 3 and for AKM 8 (version 0): AES-128-CMAC(KCK, frame, MIC field zero)
void mtk_eapol_mic_cmac(const uint8_t kck[16], const uint8_t *frame, size_t len, size_t mic_off, uint8_t mic[16]);

// BIP-CMAC-128 (802.11-2020 12.5.4). A group addressed robust management frame ends with the Management MIC
// element (76, 16: KeyID LE16, IPN LE48, MIC 8). The MIC is the first 8 bytes of
// AES-CMAC(IGTK, AAD || body with the MIC field zero), AAD = FC with Retry / PwrMgt / MoreData cleared || A1 || A2 || A3.
#define MTK_MME_LEN 18
// frame = the whole MMPDU (24-byte header, body, MME last). Fills keyid and ipn (48 bit) from the MME.
// Returns 1 when the MIC verifies, 0 when not, -1 when the frame has no MME at its end.
int mtk_bip_verify(const uint8_t igtk[16], const uint8_t *frame, size_t len, uint16_t *keyid, uint64_t *ipn);
// Appends an MME with keyid / ipn and the MIC to frame (len bytes, room for MTK_MME_LEN more). Returns the new length.
size_t mtk_bip_protect(const uint8_t igtk[16], uint16_t keyid, uint64_t ipn, uint8_t *frame, size_t len);

#ifdef __cplusplus
}
#endif

#endif
