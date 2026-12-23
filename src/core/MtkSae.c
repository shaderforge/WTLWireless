// <wtl> project: wtlwireless | file: src/core/MtkSae.c | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// See MtkSae.h.

#include "MtkSae.h"
#include "MtkCrypto.h"
#include "MtkCrypto256.h"
#include <string.h>

static const uint8_t PRIME_BE[32] = {
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

#define EID_EXT              255
#define EXT_PASSWORD_ID      33
#define EXT_REJECTED_GROUPS  92
#define EXT_TOKEN_CONTAINER  93

// max(a, b) || min(a, b)
static void addr_pair(uint8_t out[12], const uint8_t a[6], const uint8_t b[6]) {
    int a_hi = memcmp(a, b, 6) > 0;
    memcpy(out, a_hi ? a : b, 6);
    memcpy(out + 6, a_hi ? b : a, 6);
}

// ---------------------------------------------------------------- PWE

int mtk_sae_pwe_hnp(mtk_pt *pwe, const uint8_t a[6], const uint8_t b[6], const uint8_t *pw, size_t pwlen,
                    const uint8_t *pwid, size_t idlen) {
    uint8_t addrs[12], seed[32], val[32];
    mtk_fe x, xf, rhs, y, ny;
    uint32_t found = 0, lsb = 0;
    memset(&xf, 0, sizeof(xf));
    addr_pair(addrs, a, b);
    // 40 rounds always, whatever was found (constant time). R1 N6: none of them hit (2^-40 per password and address
    // pair, and then always for that pair) -> go on until one does, as 802.11-2020 12.4.4.2.2 allows.
    for (uint32_t c = 1; c <= 255 && (c <= MTK_SAE_HNP_ROUNDS || !found); c++) {
        uint8_t counter = (uint8_t)c;
        const uint8_t *p[3] = {pw, pwid, &counter};
        size_t l[3] = {pwlen, pwid ? idlen : 0, 1};
        mtk_hmac_sha256_v(addrs, 12, 3, p, l, seed);              // pwd-seed = H(max || min, base || counter)
        mtk_kdf_sha256(seed, 32, "SAE Hunting and Pecking", PRIME_BE, 32, val, 256);
        uint32_t lt = mtk_fe_from_bytes_ct(&x, val);
        mtk_fe_rhs(&rhs, &x);
        uint32_t qr = mtk_fe_is_square(&rhs) & (mtk_fe_is_zero(&rhs) ^ 1);
        uint32_t take = lt & qr & (found ^ 1);
        mtk_fe_cmov(&xf, &x, take);
        lsb = (lsb & ~(0 - take)) | ((seed[31] & 1) & (0 - take));
        found |= take;
    }
    int rc = -1;
    if (found) {                                                  // after all rounds: no secret-dependent timing
        mtk_fe_rhs(&rhs, &xf);
        mtk_fe_sqrt(&y, &rhs);
        mtk_fe_neg(&ny, &y);
        mtk_fe_cmov(&y, &ny, mtk_fe_is_odd(&y) ^ lsb);            // y with the parity of LSB(pwd-seed)
        mtk_pt_from_affine(pwe, &xf, &y);
        rc = 0;
    }
    mtk_zero(seed, sizeof(seed));
    mtk_zero(val, sizeof(val));
    mtk_zero(&x, sizeof(x));
    mtk_zero(&xf, sizeof(xf));
    mtk_zero(&y, sizeof(y));
    mtk_zero(&ny, sizeof(ny));
    mtk_zero(&rhs, sizeof(rhs));
    return rc;
}

void mtk_sae_pt(mtk_pt *pt, const uint8_t *ssid, size_t ssid_len, const uint8_t *pw, size_t pwlen, const uint8_t *pwid,
                size_t idlen) {
    uint8_t seed[32], v[48];
    mtk_fe u;
    mtk_pt p1, p2;
    const uint8_t *a[2] = {pw, pwid};
    size_t l[2] = {pwlen, pwid ? idlen : 0};
    mtk_hkdf_extract(ssid, ssid_len, 2, a, l, seed);              // pwd-seed = HKDF-Extract(ssid, password [|| id])
    static const char l1[] = "SAE Hash to Element u1 P1", l2[] = "SAE Hash to Element u2 P2";
    mtk_hkdf_expand(seed, (const uint8_t *)l1, sizeof(l1) - 1, v, sizeof(v));   // len = 32 + 16
    mtk_fe_reduce48(&u, v);
    mtk_p256_sswu(&p1, &u);
    mtk_hkdf_expand(seed, (const uint8_t *)l2, sizeof(l2) - 1, v, sizeof(v));
    mtk_fe_reduce48(&u, v);
    mtk_p256_sswu(&p2, &u);
    mtk_pt_add(pt, &p1, &p2);
    mtk_zero(seed, sizeof(seed));
    mtk_zero(v, sizeof(v));
    mtk_zero(&u, sizeof(u));
    mtk_zero(&p1, sizeof(p1));
    mtk_zero(&p2, sizeof(p2));
}

void mtk_sae_pwe_from_pt(mtk_pt *pwe, const mtk_pt *pt, const uint8_t a[6], const uint8_t b[6]) {
    static const uint8_t zero[32] = {0};
    uint8_t addrs[12], h[32];
    mtk_sc val;
    addr_pair(addrs, a, b);
    mtk_hmac_sha256(zero, 32, addrs, 12, h);
    mtk_sc_mod_nm1_plus1(&val, h);
    mtk_pt_mul(pwe, &val, pt);
    mtk_zero(&val, sizeof(val));
    mtk_zero(h, sizeof(h));
}

// ---------------------------------------------------------------- commit values

static int commit_from(struct mtk_sae *s, const mtk_sc *rand, const mtk_sc *mask) {
    mtk_pt e;
    mtk_sc sc;
    int rc = -1;
    mtk_sc_add(&sc, rand, mask);
    if (!mtk_sc_gt1(&sc)) goto out;                               // scalar 0 or 1: pick new values
    mtk_pt_mul(&e, mask, &s->pwe);
    mtk_pt_neg(&e, &e);
    if (mtk_pt_to_bytes(s->own_elem_b, &e)) goto out;
    s->rand = *rand;
    s->own_scalar = sc;
    mtk_sc_to_bytes(s->own_scalar_b, &sc);
    rc = 0;
out:                                                              // R1 M3: every way out wipes
    mtk_zero(&e, sizeof(e));
    mtk_zero(&sc, sizeof(sc));
    return rc;
}

int mtk_sae_set_commit(struct mtk_sae *s, const uint8_t rand[32], const uint8_t mask[32]) {
    mtk_sc r, m;
    int rc = -1;
    if (!mtk_sc_from_bytes(&r, rand) && !mtk_sc_from_bytes(&m, mask) && mtk_sc_gt1(&r) && mtk_sc_gt1(&m))
        rc = commit_from(s, &r, &m);
    mtk_zero(&r, sizeof(r));
    mtk_zero(&m, sizeof(m));
    return rc;
}

// a uniform scalar in [2, r): rejection sampling
static int random_scalar(struct mtk_sae *s, mtk_sc *out) {
    uint8_t b[32];
    for (int tries = 0; tries < 64; tries++) {
        s->random(s->random_ctx, b, 32);
        if (!mtk_sc_from_bytes(out, b) && mtk_sc_gt1(out)) { mtk_zero(b, sizeof(b)); return 0; }
    }
    mtk_zero(b, sizeof(b));
    return -1;
}

static int new_commit(struct mtk_sae *s) {
    mtk_sc r, m;
    int rc = -1;
    for (int tries = 0; tries < 8 && rc; tries++) {
        if (random_scalar(s, &r) || random_scalar(s, &m)) break;
        rc = commit_from(s, &r, &m);
    }
    mtk_zero(&r, sizeof(r));
    mtk_zero(&m, sizeof(m));
    return rc;
}

int mtk_sae_init(struct mtk_sae *s, const struct mtk_sae_params *p) {
    memset(s, 0, sizeof(*s));
    if (!p->own || !p->peer || !p->password || !p->password_len || p->pwid_len > MTK_SAE_MAX_PWID) return -1;
    if (p->h2e && (!p->ssid || !p->ssid_len || p->ssid_len > 32)) return -1;
    memcpy(s->own, p->own, 6);
    memcpy(s->peer, p->peer, 6);
    s->h2e = p->h2e ? 1 : 0;
    s->random = p->random;
    s->random_ctx = p->random_ctx;
    if (p->pwid && p->pwid_len) { memcpy(s->pwid, p->pwid, p->pwid_len); s->pwid_len = p->pwid_len; }
    if (s->h2e) {
        mtk_pt pt;
        mtk_sae_pt(&pt, p->ssid, p->ssid_len, p->password, p->password_len, s->pwid_len ? s->pwid : NULL, s->pwid_len);
        mtk_sae_pwe_from_pt(&s->pwe, &pt, s->own, s->peer);
        mtk_zero(&pt, sizeof(pt));
    } else if (mtk_sae_pwe_hnp(&s->pwe, s->own, s->peer, p->password, p->password_len, s->pwid_len ? s->pwid : NULL,
                               s->pwid_len)) {
        mtk_sae_clear(s);
        return -1;
    }
    if (s->random && new_commit(s)) { mtk_sae_clear(s); return -1; }
    s->state = MTK_SAE_NOTHING;
    return 0;
}

uint16_t mtk_sae_commit_status(const struct mtk_sae *s) {
    return s->h2e ? MTK_ST_SAE_HASH_TO_ELEMENT : MTK_ST_SUCCESS;
}

void mtk_sae_auth_hdr(uint8_t out[6], uint16_t seq, uint16_t status) {
    out[0] = MTK_SAE_AUTH_ALG; out[1] = 0;
    out[2] = (uint8_t)seq; out[3] = (uint8_t)(seq >> 8);
    out[4] = (uint8_t)status; out[5] = (uint8_t)(status >> 8);
}

size_t mtk_sae_write_commit(struct mtk_sae *s, uint8_t *out, size_t cap) {
    size_t need = 2 + 32 + 64 + (s->pwid_len ? 3 + s->pwid_len : 0) + (s->token_len ? (s->h2e ? 3 : 0) + s->token_len : 0);
    if (cap < need || s->state == MTK_SAE_FAILED) return 0;
    uint8_t *p = out;
    *p++ = MTK_SAE_GROUP; *p++ = 0;
    if (!s->h2e && s->token_len) { memcpy(p, s->token, s->token_len); p += s->token_len; }
    memcpy(p, s->own_scalar_b, 32); p += 32;
    memcpy(p, s->own_elem_b, 64); p += 64;
    if (s->pwid_len) {
        *p++ = EID_EXT; *p++ = (uint8_t)(1 + s->pwid_len); *p++ = EXT_PASSWORD_ID;
        memcpy(p, s->pwid, s->pwid_len); p += s->pwid_len;
    }
    if (s->h2e && s->token_len) {
        *p++ = EID_EXT; *p++ = (uint8_t)(1 + s->token_len); *p++ = EXT_TOKEN_CONTAINER;
        memcpy(p, s->token, s->token_len); p += s->token_len;
    }
    if (s->state == MTK_SAE_NOTHING) s->state = MTK_SAE_COMMITTED;
    s->commits_sent++;
    return (size_t)(p - out);
}

static int fail(struct mtk_sae *s, uint16_t status) {
    s->last_status = status;
    s->state = MTK_SAE_FAILED;
    return MTK_SAE_RX_FAIL;
}

// elements after the scalar and element: Password Identifier, Rejected Groups, Token Container (H2E).
// R1 M2: every element is walked (others, e.g. vendor elements, are skipped rather than ending the walk, so a Rejected
// Groups element behind them still sets the H2E salt), a Password Identifier we use must be there and match, Rejected
// Groups must be whole group numbers (at least one). A truncated last element ends the walk without an error: the RX
// length of the auth frame may carry trailing bytes (not checked on the hardware), and nothing after the element is
// trusted anyway (the salt and the identifier go into the keys, a wrong one only means no agreement).
static int parse_trailer(struct mtk_sae *s, const uint8_t *p, const uint8_t *end) {
    int saw_pwid = 0, saw_rej = 0;
    s->rejected_len = 0;
    while (end - p >= 2 && end - p - 2 >= p[1]) {
        if (p[0] == EID_EXT && p[1] >= 1) {
            uint8_t ext = p[2], l = (uint8_t)(p[1] - 1);
            const uint8_t *d = p + 3;
            if (ext == EXT_PASSWORD_ID) {
                if (saw_pwid || l != s->pwid_len || (l && memcmp(d, s->pwid, l))) return -1;
                saw_pwid = 1;
            } else if (ext == EXT_REJECTED_GROUPS && s->h2e) {
                if (saw_rej || l < 2 || (l & 1) || l > sizeof(s->rejected)) return -1;   // 802.11-2020 9.4.2.244
                for (uint8_t i = 0; i < l; i += 2)
                    if ((d[i] | d[i + 1] << 8) == MTK_SAE_GROUP) return -1;   // the peer must not reject the group in use
                memcpy(s->rejected, d, l);
                s->rejected_len = l;
                saw_rej = 1;
            }
        }
        p += 2 + p[1];
    }
    if (s->pwid_len && !saw_pwid) return -1;                     // we named an identifier, the peer did not
    return 0;
}

static int derive_keys(struct mtk_sae *s) {
    mtk_pt t, k;
    uint8_t kb[64], keyseed[32], ctx[32], keys[64];
    static const uint8_t zero[32] = {0};
    mtk_sc sum;
    int rc = -1;
    mtk_pt_from_bytes(&t, s->peer_elem_b);                        // validated by the caller
    mtk_pt_mul(&k, &s->peer_scalar, &s->pwe);
    mtk_pt_add(&k, &k, &t);
    mtk_pt_mul(&k, &s->rand, &k);
    if (mtk_pt_to_bytes(kb, &k)) goto out;                        // K at infinity: reject
    {
        const uint8_t *a[1] = {kb};
        size_t l[1] = {32};
        if (s->h2e && s->rejected_len) mtk_hkdf_extract(s->rejected, s->rejected_len, 1, a, l, keyseed);
        else mtk_hkdf_extract(zero, 32, 1, a, l, keyseed);
    }
    mtk_sc_add(&sum, &s->own_scalar, &s->peer_scalar);
    mtk_sc_to_bytes(ctx, &sum);
    mtk_kdf_sha256(keyseed, 32, "SAE KCK and PMK", ctx, 32, keys, 512);
    memcpy(s->kck, keys, 32);
    memcpy(s->pmk, keys + 32, 32);
    memcpy(s->pmkid, ctx, 16);
    rc = 0;
out:
    mtk_zero(&t, sizeof(t));
    mtk_zero(&k, sizeof(k));
    mtk_zero(kb, sizeof(kb));
    mtk_zero(keyseed, sizeof(keyseed));
    mtk_zero(keys, sizeof(keys));
    return rc;
}

// R1 H4: a commit we cannot use is dropped, never fatal: the frames are unauthenticated, one forged frame must not end
// an exchange the real AP is still running (802.11-2020 12.4.8.6.4: invalid commits are discarded silently).
static int bad_commit(struct mtk_sae *s) {
    s->bad_commits++;
    s->ignored++;
    return MTK_SAE_RX_IGNORE;
}

int mtk_sae_rx_commit(struct mtk_sae *s, uint16_t status, const uint8_t *body, size_t len) {
    const uint8_t *p = body, *end = body + len;
    if (s->state == MTK_SAE_FAILED || s->state == MTK_SAE_ACCEPTED) { s->ignored++; return MTK_SAE_RX_IGNORE; }
    if (status == MTK_ST_ANTI_CLOGGING_REQUIRED) {
        // group || token (H&P) or group || Anti-Clogging Token Container element (H2E). R1 H5: at most
        // MTK_SAE_MAX_TOKEN_RX rounds; more is an AP (or somebody) keeping us busy, the caller's deadline ends it.
        if (s->state != MTK_SAE_COMMITTED || len < 2 || (p[0] | p[1] << 8) != MTK_SAE_GROUP ||
            s->tokens >= MTK_SAE_MAX_TOKEN_RX) { s->ignored++; return MTK_SAE_RX_IGNORE; }
        p += 2;
        const uint8_t *tok = p;
        size_t tlen = (size_t)(end - p);
        if (s->h2e) {
            if (tlen < 3 || p[0] != EID_EXT || p[2] != EXT_TOKEN_CONTAINER || p[1] < 1 || (size_t)p[1] + 2 > tlen) {
                s->ignored++;
                return MTK_SAE_RX_IGNORE;
            }
            tok = p + 3;
            tlen = (size_t)p[1] - 1;
        }
        if (tlen == 0 || tlen > MTK_SAE_MAX_TOKEN) { s->ignored++; return MTK_SAE_RX_IGNORE; }
        memcpy(s->token, tok, tlen);
        s->token_len = tlen;
        s->tokens++;
        return MTK_SAE_RX_RESEND_COMMIT;
    }
    if (status != mtk_sae_commit_status(s)) {
        // While COMMITTED, an explicit rejection (77 unsupported group, 123 unknown identifier, 1, ...) ends the exchange.
        // The other PWE method (0 vs 126: an H2E -> H&P downgrade, or the reverse) is never accepted, but it is ignored like
        // any other unauthenticated frame we cannot use (R1 H4). Once CONFIRMED, nothing but the peer's own commit counts.
        if (s->state != MTK_SAE_COMMITTED || status == MTK_ST_SUCCESS || status == MTK_ST_SAE_HASH_TO_ELEMENT)
            return bad_commit(s);
        return fail(s, status);
    }
    if (s->state != MTK_SAE_COMMITTED && s->state != MTK_SAE_CONFIRMED) { s->ignored++; return MTK_SAE_RX_IGNORE; }
    if (len < 2 + 32 + 64) return bad_commit(s);
    if ((p[0] | p[1] << 8) != MTK_SAE_GROUP) return bad_commit(s);
    p += 2;
    // H&P: an AP that wants a token never puts one in its own commit; anything between group and scalar is not
    // expected from an AP, so the scalar follows the group directly.
    mtk_sc ps;
    mtk_pt pe;
    if (mtk_sc_from_bytes(&ps, p) || !mtk_sc_gt1(&ps)) return bad_commit(s);
    if (mtk_pt_from_bytes(&pe, p + 32)) return bad_commit(s);
    // reflection: our own scalar and element sent back
    if (!memcmp(p, s->own_scalar_b, 32) && !memcmp(p + 32, s->own_elem_b, 64)) { s->ignored++; return MTK_SAE_RX_IGNORE; }
    if (s->state == MTK_SAE_CONFIRMED) {
        // a retransmitted peer commit: identical ones only get our confirm again, at most dot11RSNASAESync times (R1 H5)
        if (!memcmp(p, s->peer_scalar_b, 32) && !memcmp(p + 32, s->peer_elem_b, 64) && s->sync < MTK_SAE_SYNC_MAX) {
            s->sync++;
            return MTK_SAE_RX_SEND_CONFIRM;
        }
        s->ignored++;
        return MTK_SAE_RX_IGNORE;
    }
    if (parse_trailer(s, p + 96, end)) return bad_commit(s);
    s->peer_scalar = ps;
    memcpy(s->peer_scalar_b, p, 32);
    memcpy(s->peer_elem_b, p + 32, 64);
    if (derive_keys(s)) {                                         // K at infinity: not a usable commit, forget it
        mtk_zero(&s->peer_scalar, sizeof(s->peer_scalar));
        mtk_zero(s->peer_scalar_b, sizeof(s->peer_scalar_b));
        mtk_zero(s->peer_elem_b, sizeof(s->peer_elem_b));
        return bad_commit(s);
    }
    s->have_peer_commit = 1;
    return MTK_SAE_RX_SEND_CONFIRM;
}

static void confirm_mac(const struct mtk_sae *s, uint16_t sc, int own_first, uint8_t out[32]) {
    uint8_t scb[2] = {(uint8_t)sc, (uint8_t)(sc >> 8)};
    const uint8_t *a[5] = {scb, own_first ? s->own_scalar_b : s->peer_scalar_b, own_first ? s->own_elem_b : s->peer_elem_b,
                           own_first ? s->peer_scalar_b : s->own_scalar_b, own_first ? s->peer_elem_b : s->own_elem_b};
    size_t l[5] = {2, 32, 64, 32, 64};
    mtk_hmac_sha256_v(s->kck, 32, 5, a, l, out);
}

size_t mtk_sae_write_confirm(struct mtk_sae *s, uint8_t *out, size_t cap) {
    if (!s->have_peer_commit || cap < MTK_SAE_CONFIRM_LEN ||
        (s->state != MTK_SAE_COMMITTED && s->state != MTK_SAE_CONFIRMED && s->state != MTK_SAE_ACCEPTED))
        return 0;
    if (s->state == MTK_SAE_ACCEPTED) s->send_confirm = 0xffff;   // 802.11-2020 12.4.8.6.6 (R1 N1)
    else if (s->send_confirm < 0xffff) s->send_confirm++;
    out[0] = (uint8_t)s->send_confirm;
    out[1] = (uint8_t)(s->send_confirm >> 8);
    confirm_mac(s, s->send_confirm, 1, out + 2);
    if (s->state == MTK_SAE_COMMITTED) s->state = MTK_SAE_CONFIRMED;
    s->confirms_sent++;
    return MTK_SAE_CONFIRM_LEN;
}

int mtk_sae_rx_confirm(struct mtk_sae *s, uint16_t status, const uint8_t *body, size_t len) {
    uint8_t want[32];
    if (s->state != MTK_SAE_CONFIRMED) { s->ignored++; return MTK_SAE_RX_IGNORE; }
    // R1 H4 (802.11-2020 12.4.8.6.5): a confirm with a non-zero status, too short or with a verifier that does not check
    // out is discarded silently, so the AP's real confirm can still be taken. A wrong password ends in the caller's
    // retransmission limit / deadline (MTK_JOIN_WRONG_KEY) instead of here.
    if (status != MTK_ST_SUCCESS || len < MTK_SAE_CONFIRM_LEN) { s->bad_confirms++; s->ignored++; return MTK_SAE_RX_IGNORE; }
    uint16_t sc = (uint16_t)(body[0] | body[1] << 8);
    confirm_mac(s, sc, 0, want);
    int ok = mtk_ct_equal(want, body + 2, 32);
    mtk_zero(want, sizeof(want));
    if (!ok) { s->bad_confirms++; s->ignored++; return MTK_SAE_RX_IGNORE; }
    s->peer_send_confirm = sc;
    s->state = MTK_SAE_ACCEPTED;
    // the PMK stays; everything that could recompute it goes
    mtk_zero(&s->rand, sizeof(s->rand));
    mtk_zero(&s->pwe, sizeof(s->pwe));
    return MTK_SAE_RX_ACCEPTED;
}

void mtk_sae_clear(struct mtk_sae *s) { mtk_zero(s, sizeof(*s)); }
