// <wtl> project: wtlwireless | file: src/core/MtkSae.h | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// M7 O5.2c: SAE (Simultaneous Authentication of Equals, the WPA3-Personal authentication, IEEE 802.11-2020 12.4)
// for a non-AP STA, group 19 (P-256) only, with no OS dependencies. Written for this project from the standard;
// hostap's src/common/sae.c (BSD licence) was read as a reference for the frame layout (where the anti-clogging
// token goes with and without H2E, the Rejected Groups salt) and its unit test vectors are used in
// tests/mtk_sae_test.c. No hostap code was copied.
//
//   PWE: hunting and pecking (12.4.4.2.2, 40 rounds, always all of them, constant time) or hash-to-element
//        (12.4.4.2.3: PT = SSWU(u1) + SSWU(u2) from HKDF of SSID and password, PWE = val * PT).
//   Commit: scalar = (rand + mask) mod r, element = -(mask * PWE). Status 0 (H&P) or 126 (SAE_HASH_TO_ELEMENT).
//   Anti-clogging: status 76 answers carry a token; the next commit repeats it (H&P: right after the group,
//        H2E: in an Anti-Clogging Token Container element at the end).
//   Keys: K = rand * (peer-scalar * PWE + PEER-ELEMENT), keyseed = HMAC(salt, x(K)), KCK || PMK =
//        KDF-512(keyseed, "SAE KCK and PMK", (scalar + peer-scalar) mod r), PMKID = the first 16 bytes of that sum.
//   Confirm: HMAC-SHA256(KCK, send-confirm || scalar || element || peer-scalar || peer-element).
//
// Secrets (password, PWE, rand, KCK, PMK) live only in struct mtk_sae and are wiped by mtk_sae_clear. Nothing here
// logs; callers must not log or publish anything of this struct except state, counters and status codes.

#ifndef MTK_SAE_H
#define MTK_SAE_H

#include <stdint.h>
#include <stddef.h>
#include "MtkP256.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MTK_SAE_GROUP          19
#define MTK_SAE_AUTH_ALG       3
#define MTK_SAE_HNP_ROUNDS     40
#define MTK_SAE_MAX_TOKEN      256
#define MTK_SAE_MAX_PWID       64
// R1 N6: the token goes either after the group (H&P) or into a container element (H2E, 3 bytes more), never both
#define MTK_SAE_COMMIT_MAX     (2 + 32 + 64 + 3 + MTK_SAE_MAX_PWID + 3 + MTK_SAE_MAX_TOKEN)
#define MTK_SAE_CONFIRM_LEN    34
#define MTK_SAE_MAX_TOKEN_RX   3        // R1 H5: anti-clogging rounds we follow, then status 76 is ignored (the join times out)
#define MTK_SAE_SYNC_MAX       5        // R1 H5: dot11RSNASAESync, confirms resent for retransmitted peer commits

// 802.11 status codes SAE uses
#define MTK_ST_SUCCESS                 0
#define MTK_ST_UNSPECIFIED             1
#define MTK_ST_ANTI_CLOGGING_REQUIRED  76
#define MTK_ST_UNSUPPORTED_GROUP       77
#define MTK_ST_UNKNOWN_PASSWORD_ID     123
#define MTK_ST_SAE_HASH_TO_ELEMENT     126
#define MTK_ST_SAE_PK                  127

enum mtk_sae_state { MTK_SAE_NOTHING = 0, MTK_SAE_COMMITTED, MTK_SAE_CONFIRMED, MTK_SAE_ACCEPTED, MTK_SAE_FAILED };

// Results of mtk_sae_rx_commit / mtk_sae_rx_confirm
enum {
    MTK_SAE_RX_SEND_CONFIRM = 1,    // a valid peer commit: keys derived, send our confirm next
    MTK_SAE_RX_RESEND_COMMIT = 2,   // anti-clogging token received: send the commit again (it now carries the token)
    MTK_SAE_RX_ACCEPTED = 3,        // the peer's confirm verified: PMK and PMKID are ready
    MTK_SAE_RX_IGNORE = 0,          // drop silently (reflection, duplicate, wrong state, anything unauthenticated that is
                                    // malformed or does not verify: R1 H4, 802.11-2020 12.4.8.6.4 / 12.4.8.6.5)
    MTK_SAE_RX_FAIL = -1,           // the peer refused us explicitly (a commit with a rejecting status while COMMITTED):
                                    // give up on this AP (last_status says why). A wrong password ends in the caller's
                                    // timeout instead: its confirm does not verify and is ignored.
};

struct mtk_sae_params {
    const uint8_t *own, *peer;              // MAC addresses (6 bytes each)
    const uint8_t *ssid; size_t ssid_len;   // H2E only
    const uint8_t *password; size_t password_len;
    const uint8_t *pwid; size_t pwid_len;   // password identifier, optional
    int h2e;                                // 1: hash-to-element (status 126), 0: hunting and pecking
    void (*random)(void *ctx, uint8_t *buf, size_t n);
    void *random_ctx;
};

struct mtk_sae {
    int state;
    int h2e;
    int have_peer_commit;
    uint8_t own[6], peer[6];
    mtk_pt pwe;
    mtk_sc rand, own_scalar, peer_scalar;
    uint8_t own_scalar_b[32], own_elem_b[64], peer_scalar_b[32], peer_elem_b[64];
    uint8_t kck[32], pmk[32], pmkid[16];
    uint8_t token[MTK_SAE_MAX_TOKEN];
    size_t token_len;
    uint8_t pwid[MTK_SAE_MAX_PWID];
    size_t pwid_len;
    uint8_t rejected[32];                   // the peer's Rejected Groups (H2E salt), as received
    size_t rejected_len;
    uint16_t send_confirm, peer_send_confirm;
    uint32_t commits_sent, confirms_sent, tokens, ignored;
    uint32_t sync;                          // confirms resent for retransmitted peer commits (R1 H5)
    uint32_t bad_commits, bad_confirms;     // ignored because malformed / not verifying (R1 H4), part of ignored
    uint16_t last_status;                   // status of the last frame that failed the exchange
    void (*random)(void *ctx, uint8_t *buf, size_t n);
    void *random_ctx;
};

// --- building blocks (exposed for the test vectors)
// Hunting and pecking: 0, or -1 when no PWE was found in 40 rounds (practically never)
int mtk_sae_pwe_hnp(mtk_pt *pwe, const uint8_t a[6], const uint8_t b[6], const uint8_t *pw, size_t pwlen,
                    const uint8_t *pwid, size_t idlen);
// Hash-to-element: the password element PT of an SSID / password (/ identifier); cacheable per network
void mtk_sae_pt(mtk_pt *pt, const uint8_t *ssid, size_t ssid_len, const uint8_t *pw, size_t pwlen, const uint8_t *pwid,
                size_t idlen);
// PWE = (HMAC(0^32, max(a,b) || min(a,b)) mod (r - 1) + 1) * PT
void mtk_sae_pwe_from_pt(mtk_pt *pwe, const mtk_pt *pt, const uint8_t a[6], const uint8_t b[6]);

// --- the exchange
// Derives the PWE and the commit values. 0, or -1 (bad parameters, no PWE).
int mtk_sae_init(struct mtk_sae *s, const struct mtk_sae_params *p);
// Commit values from given rand / mask (test vectors) instead of random ones. 0, or -1 when the scalar is <= 1.
int mtk_sae_set_commit(struct mtk_sae *s, const uint8_t rand[32], const uint8_t mask[32]);
// The status code our commit frames carry (0 or 126)
uint16_t mtk_sae_commit_status(const struct mtk_sae *s);
// The SAE part of the Authentication frame body after algorithm / sequence / status: returns its length, 0 if cap
// is too small. Moves NOTHING -> COMMITTED.
size_t mtk_sae_write_commit(struct mtk_sae *s, uint8_t *out, size_t cap);
// A received commit (sequence 1): status and the body after the 6-byte algorithm / sequence / status header
int mtk_sae_rx_commit(struct mtk_sae *s, uint16_t status, const uint8_t *body, size_t len);
// send-confirm || confirm (34 bytes). Moves COMMITTED -> CONFIRMED.
size_t mtk_sae_write_confirm(struct mtk_sae *s, uint8_t *out, size_t cap);
// A received confirm (sequence 2)
int mtk_sae_rx_confirm(struct mtk_sae *s, uint16_t status, const uint8_t *body, size_t len);
// Forget everything (wipes secrets)
void mtk_sae_clear(struct mtk_sae *s);

// Authentication frame header for SAE: algorithm 3, sequence, status (6 bytes, little endian)
void mtk_sae_auth_hdr(uint8_t out[6], uint16_t seq, uint16_t status);

#ifdef __cplusplus
}
#endif

#endif
