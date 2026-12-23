// <wtl> project: wtlwireless | file: tests/mtk_wpa3pol_test.c | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// WPA3-SAE / PMF policy tests: BSS / key decisions of a join (K1), sender of management frames (K2), replay
// counter for protected management frames (M1), RX descriptor sanity (M4), transition disable (H6).
// src/core/MtkWpa3Pol.h, header only.
#include <stdio.h>
#include <string.h>
#include "../src/core/MtkWpa3Pol.h"
#include "../src/core/MtkWipe.h"

static int checks, fails;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c); } } while (0)

// what an AP offers, as MtkBss carries it
struct bss { uint8_t sec, akm, pairwise, group, gmgmt, flags; uint32_t akm_types; };
static const struct bss PSK_ONLY = {MTK_SEC_RSN, MTK_AKM_PSK, MTK_CIPHER_CCMP, 4, 0, 0, 1u << 2};
static const struct bss TRANSITION = {MTK_SEC_RSN, MTK_AKM_PSK | MTK_AKM_SAE, MTK_CIPHER_CCMP, 4, 6, MTK_BSS_MFPC,
                                      (1u << 2) | (1u << 8)};
static const struct bss SAE_ONLY = {MTK_SEC_RSN, MTK_AKM_SAE, MTK_CIPHER_CCMP, 4, 0, MTK_BSS_MFPC | MTK_BSS_MFPR, 1u << 8};
static const struct bss OPEN = {MTK_SEC_OPEN, 0, 0, 0, 0, 0, 0};

static int sae_ok(const struct bss *b) { return mtk_bss_sae_ok(b->sec, b->akm_types, b->pairwise, b->group, b->gmgmt, b->flags); }
static int psk_ok(const struct bss *b) { return mtk_bss_psk_ok(b->sec, b->akm, b->pairwise, b->group, b->flags); }
static int cls(const struct bss *b, int want_sae, int no_psk, int has_pmk) {
    return mtk_cm_class(sae_ok(b), psk_ok(b), want_sae, no_psk, has_pmk);
}

// The c2c90de logic of bssJoinable(b, true, true): SAE or (falls through) the PSK test. Kept here to show the hole.
static int old_sae_joinable(const struct bss *b) { return sae_ok(b) || psk_ok(b); }

static void test_k1(void) {
    // predicates
    CHECK(sae_ok(&TRANSITION) && sae_ok(&SAE_ONLY) && !sae_ok(&PSK_ONLY) && !sae_ok(&OPEN));
    CHECK(psk_ok(&TRANSITION) && psk_ok(&PSK_ONLY) && !psk_ok(&SAE_ONLY) && !psk_ok(&OPEN));   // SAE_ONLY: no PSK AKM, MFPR
    {
        struct bss b = TRANSITION;
        b.flags = 0;                                     // SAE without PMF capability: not WPA3
        CHECK(!sae_ok(&b));
        b = TRANSITION;
        b.akm_types = (1u << 2) | (1u << 9);             // FT-SAE only
        CHECK(!sae_ok(&b));
        b = TRANSITION;
        b.gmgmt = 0xff;                                  // group management cipher with a foreign OUI (N3)
        CHECK(!sae_ok(&b));
        b.gmgmt = 0;                                     // absent: the default BIP-CMAC-128
        CHECK(sae_ok(&b));
        b = TRANSITION;
        b.group = 2;                                     // TKIP group: no SAE (WPA3 needs CCMP), PSK still fine
        CHECK(!sae_ok(&b) && psk_ok(&b));
        b = PSK_ONLY;
        b.flags = MTK_BSS_MFPR;                          // PMF required: PSK-SHA256 world, not ours
        CHECK(!psk_ok(&b));
    }

    // the K1 hole: a PSK-only (rogue) BSS of a WPA3-only network looked "SAE joinable"
    CHECK(old_sae_joinable(&PSK_ONLY) == 1);
    CHECK(cls(&PSK_ONLY, 1, 1, 0) == MTK_CM_NO);         // WPA3 only (transition disable), no PMK: never
    CHECK(cls(&PSK_ONLY, 1, 1, 1) == MTK_CM_NO);         // even if a PMK were around
    CHECK(cls(&TRANSITION, 1, 1, 0) == MTK_CM_SAE);
    CHECK(cls(&SAE_ONLY, 1, 1, 0) == MTK_CM_SAE);
    CHECK(cls(&OPEN, 1, 1, 0) == MTK_CM_NO);
    CHECK(cls(&OPEN, 1, 0, 1) == MTK_CM_NO);             // an SAE request never takes an open BSS
    // transition mode: SAE first, PSK-only with the PBKDF2 PMK of the same password as the fallback
    CHECK(cls(&TRANSITION, 1, 0, 1) == MTK_CM_SAE);
    CHECK(cls(&PSK_ONLY, 1, 0, 1) == MTK_CM_PSK);
    CHECK(MTK_CM_SAE > MTK_CM_PSK);                      // cmPick ranks the class before the signal
    CHECK(cls(&PSK_ONLY, 1, 0, 0) == MTK_CM_NO);         // no PMK: no PSK
    // a plain WPA2 request (mtksae=0 or a PMK from the front end): PSK only, SAE never
    CHECK(cls(&TRANSITION, 0, 0, 1) == MTK_CM_PSK);
    CHECK(cls(&SAE_ONLY, 0, 0, 1) == MTK_CM_NO);
    CHECK(cls(&PSK_ONLY, 0, 0, 0) == MTK_CM_NO);

    // the invariant in joinStart (after wpa3Choose) and before secStart
    CHECK(mtk_join_keys_ok(0, 2, 0, 0, 0) == 1);         // open target (fallback): no key involved
    CHECK(mtk_join_keys_ok(1, 2, 0, 0, 1) == 1);         // WPA2-PSK with a PMK
    CHECK(mtk_join_keys_ok(1, 2, 0, 0, 0) == 0);         // RSN without a PMK: would run the 4-way on zeros
    CHECK(mtk_join_keys_ok(1, 2, 1, 1, 0) == 0);         // the K1 downgrade: WPA3 only, PSK chosen, zero PMK
    CHECK(mtk_join_keys_ok(1, 2, 1, 1, 1) == 0);         // WPA3 only never PSK, PMK or not
    CHECK(mtk_join_keys_ok(1, 2, 1, 0, 1) == 1);         // transition mode PSK fallback
    CHECK(mtk_join_keys_ok(1, 8, 1, 1, 0) == 1);         // SAE
    CHECK(mtk_join_keys_ok(1, 8, 0, 0, 1) == 0);         // SAE without an SAE request (cannot happen, refused anyway)
    CHECK(mtk_join_keys_ok(1, 6, 1, 0, 1) == 0);         // an AKM we do not run
}

static const uint8_t BSSID[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};   // locally administered, made up
static const uint8_t ME[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
static const uint8_t EVIL[6] = {0x02, 0x66, 0x66, 0x66, 0x66, 0x66};

static void hdr(uint8_t f[26], uint8_t fc0, const uint8_t *a1, const uint8_t *a2, const uint8_t *a3) {
    memset(f, 0, 26);
    f[0] = fc0;
    memcpy(f + 4, a1, 6);
    memcpy(f + 10, a2, 6);
    memcpy(f + 16, a3, 6);
    f[24] = 7;                                           // reason 7 (deauth) / category 7 (action)
}

// What rxFrame + pmfRxMgmt do with an unprotected deauthentication to us after K2 (1 = the link would be torn down).
// pmf: tgtMfp && ptkInstalled. Mirrors MtkWpa3.cpp / MtkNet.cpp: under PMF a spoof is dropped, an unprotected unicast deauth
// from the AP is dropped too (SA Query instead); without PMF only a deauth from the AP itself counts.
static int deauth_tears_down(const uint8_t *f, size_t flen, int pmf) {
    int src = mtk_mgmt_src(f, flen, BSSID);
    if (pmf) {
        if (src == MTK_MGMT_SPOOF) return 0;
        if (src == MTK_MGMT_FROM_AP) return 0;           // unprotected: pmfUnprotDrop, maybe an SA Query
    }
    return !memcmp(f + 4, ME, 6) && src == MTK_MGMT_FROM_AP && flen >= 26;
}

// c2c90de: pmfRxMgmt returned "normal path" for A2 != BSSID, and the normal path checked A1 and A3 only
static int old_deauth_tears_down(const uint8_t *f, size_t flen, int pmf) {
    int both = !memcmp(f + 16, BSSID, 6) && !memcmp(f + 10, BSSID, 6);
    if (pmf && both) return 0;
    return !memcmp(f + 4, ME, 6) && !memcmp(f + 16, BSSID, 6) && flen >= 26;
}

static void test_k2(void) {
    uint8_t f[26];
    hdr(f, 0xc0, ME, BSSID, BSSID);
    CHECK(mtk_mgmt_src(f, 26, BSSID) == MTK_MGMT_FROM_AP);
    CHECK(mtk_mgmt_src(f, 23, BSSID) == MTK_MGMT_OTHER);  // too short for a header
    CHECK(mtk_mgmt_src(NULL, 26, BSSID) == MTK_MGMT_OTHER);
    CHECK(deauth_tears_down(f, 26, 0) == 1);             // WPA2: a deauth from the AP ends the link as before
    CHECK(deauth_tears_down(f, 26, 1) == 0);             // PMF: unprotected, SA Query decides
    hdr(f, 0xc0, ME, EVIL, BSSID);                       // the K2 frame: A1 = us, A3 = BSSID, A2 made up
    CHECK(mtk_mgmt_src(f, 26, BSSID) == MTK_MGMT_SPOOF);
    CHECK(old_deauth_tears_down(f, 26, 1) == 1);         // the hole
    CHECK(deauth_tears_down(f, 26, 1) == 0);
    CHECK(deauth_tears_down(f, 26, 0) == 0);             // not from the AP: ignored on WPA2 too
    hdr(f, 0xa0, ME, EVIL, BSSID);                       // disassociation, same
    CHECK(old_deauth_tears_down(f, 26, 1) == 1 && deauth_tears_down(f, 26, 1) == 0);
    hdr(f, 0xd0, ME, EVIL, BSSID);                       // DELBA / ADDBA (category 3) with a made-up A2
    f[24] = 3;
    CHECK(mtk_mgmt_src(f, 26, BSSID) == MTK_MGMT_SPOOF);
    hdr(f, 0xc0, ME, BSSID, EVIL);                       // another BSS: none of our business
    CHECK(mtk_mgmt_src(f, 26, BSSID) == MTK_MGMT_OTHER);
    hdr(f, 0xc0, ME, EVIL, EVIL);
    CHECK(mtk_mgmt_src(f, 26, BSSID) == MTK_MGMT_OTHER && deauth_tears_down(f, 26, 0) == 0);
}

static void test_h6(void) {
    CHECK(mtk_td_disables_psk(0x01, 1, 1) == 1);
    CHECK(mtk_td_disables_psk(0x03, 1, 1) == 1);         // other bits (SAE-PK, WPA3-Enterprise, OWE) beside it
    CHECK(mtk_td_disables_psk(0x02, 1, 1) == 0);         // SAE-PK only: nothing for the PSK fallback
    CHECK(mtk_td_disables_psk(0x01, 0, 1) == 0);         // mtksae=0: PSK is our only way in, keep it
    CHECK(mtk_td_disables_psk(0x01, 1, 0) == 0);         // a PMK request (no SAE password): not ours to change
    CHECK(mtk_td_disables_psk(0x00, 1, 1) == 0);
    // after it: the join decisions of a WPA3-only request
    CHECK(mtk_join_keys_ok(1, 2, 1, 1, 0) == 0 && mtk_cm_class(0, 1, 1, 1, 0) == MTK_CM_NO);
}

static void test_m1(void) {
    uint64_t last = 0;                                   // reset at PTK install
    CHECK(mtk_mgmt_pn_accept(&last, 1) == 1 && last == 1);
    CHECK(mtk_mgmt_pn_accept(&last, 1) == 0 && last == 1);   // the same DELBA again: replay
    CHECK(mtk_mgmt_pn_accept(&last, 7) == 1 && last == 7);   // gaps are fine (data frames use the PNs between)
    CHECK(mtk_mgmt_pn_accept(&last, 5) == 0 && last == 7);   // an older recorded SA Query request
    CHECK(mtk_mgmt_pn_accept(&last, 0) == 0);
    last = 0xfffffffffffeull;                            // 48-bit PN near its end
    CHECK(mtk_mgmt_pn_accept(&last, 0xffffffffffffull) == 1 && mtk_mgmt_pn_accept(&last, 0xffffffffffffull) == 0);
    last = 0;                                            // rekey: new PTK, counter from 0
    CHECK(mtk_mgmt_pn_accept(&last, 1) == 1);
}

static void test_m4(void) {
    CHECK(mtk_rxd_sane(1, 0, 0, 0) == 1);
    CHECK(mtk_rxd_sane(0, 0, 0, 0) == 0);                // not the last DMA section: part of a frame
    CHECK(mtk_rxd_sane(1, 0, 1u << 24, 0) == 0);         // MAX_LEN_ERROR
    CHECK(mtk_rxd_sane(1, 0, 1u << 23, 0) == 0);         // AMSDU_ERR
    CHECK(mtk_rxd_sane(1, 0, 0, 1u << 24) == 0);         // FCS_ERR
    CHECK(mtk_rxd_sane(1, 1u << 25, 0, 0) == 0);         // ICV error
    CHECK(mtk_rxd_sane(1, 1u << 16, 1u << 7, 0) == 1);   // other bits (group 1 present, HDR_TRANS) do not matter here
}

// R1 M3: the wipe helpers clear exactly what they are given
static void test_m3(void) {
    uint8_t b[67];
    uint32_t w[9];
    memset(b, 0xa5, sizeof(b));
    mtk_wipe(b + 1, 65);
    int ok = b[0] == 0xa5 && b[66] == 0xa5;
    for (int i = 1; i < 66; i++) ok &= b[i] == 0;
    CHECK(ok);
    for (int i = 0; i < 9; i++) w[i] = 0xdeadbeef;
    mtk_wipe32(w, 8 * sizeof(uint32_t));
    ok = w[8] == 0xdeadbeef;
    for (int i = 0; i < 8; i++) ok &= w[i] == 0;
    CHECK(ok);
    mtk_wipe(b, 0);                                      // nothing to do
    CHECK(b[0] == 0xa5);
}

static void test_n6_saq(void) {
    struct mtk_saq_ids ids;
    mtk_saq_ids_reset(&ids);
    const uint8_t a[2] = {1, 2}, b[2] = {3, 4}, c[2] = {5, 6};
    CHECK(!mtk_saq_ids_match(&ids, a));
    mtk_saq_ids_add(&ids, a);
    mtk_saq_ids_add(&ids, b);                            // the retry carries a new id
    CHECK(mtk_saq_ids_match(&ids, a) && mtk_saq_ids_match(&ids, b) && !mtk_saq_ids_match(&ids, c));   // late answer to the first
    for (int i = 0; i < MTK_SAQ_IDS; i++) { uint8_t x[2] = {(uint8_t)(0x10 + i), 0}; mtk_saq_ids_add(&ids, x); }
    CHECK(!mtk_saq_ids_match(&ids, a) && ids.n == MTK_SAQ_IDS);   // ring: the oldest fall out
    mtk_saq_ids_reset(&ids);
    CHECK(!mtk_saq_ids_match(&ids, b));

    struct mtk_saq_replies q;
    memset(&q, 0, sizeof(q));
    uint8_t out[2];
    CHECK(mtk_saq_reply_push(&q, a) && mtk_saq_reply_push(&q, b));   // two requests within one tick: both answered
    CHECK(mtk_saq_reply_pop(&q, out) && out[0] == 1 && out[1] == 2);
    CHECK(mtk_saq_reply_pop(&q, out) && out[0] == 3 && out[1] == 4);
    CHECK(!mtk_saq_reply_pop(&q, out));
    int pushed = 0;
    for (int i = 0; i < 10; i++) pushed += mtk_saq_reply_push(&q, c);
    CHECK(pushed == MTK_SAQ_REPLIES - 1);                // bounded
}

static void test_comeback_and_ie_fit(void) {
    // PMF Association Comeback Time (EID 56, len 5, type 3)
    static const uint8_t ies[] = { 1, 2, 0x82, 0x84, 56, 5, 3, 0xe8, 0x03, 0x00, 0x00 };
    static const uint8_t other_ti[] = { 56, 5, 2, 0x10, 0x00, 0x00, 0x00 };
    uint32_t tu = 0;
    CHECK(mtk_comeback_tu(ies, sizeof(ies), &tu) == 1 && tu == 1000);
    CHECK(mtk_comeback_tu(other_ti, sizeof(other_ti), &tu) == 0);
    CHECK(mtk_comeback_tu(NULL, 0, &tu) == 0);

    // mtk_ie_fit: keep RSNXE (244) past byte 512 by dropping non-WPA/WMM vendor elements first
    uint8_t big[620], out[512];
    uint32_t o = 0;
    big[o++] = 0; big[o++] = 4; memcpy(big + o, "test", 4); o += 4;
    for (int i = 0; i < 4; i++) {                        // 4 * 142 = 568 bytes of non-WPA/WMM vendor IEs
        big[o++] = 0xdd; big[o++] = 140;
        memset(big + o, 0x42, 140);
        o += 140;
    }
    big[o++] = 244; big[o++] = 1; big[o++] = 0x20;       // RSNXE (H2E bit) past byte 512
    uint32_t n = mtk_ie_fit(big, o, out, sizeof(out));
    CHECK(n == 6 + 3 && out[6] == 244 && out[7] == 1 && out[8] == 0x20);
}

int main(void) {
    test_k1();
    test_k2();
    test_h6();
    test_m1();
    test_m4();
    test_m3();
    test_n6_saq();
    test_comeback_and_ie_fit();
    printf("mtk_wpa3pol_test: %d checks, %d failed\n", checks, fails);
    return fails ? 1 : 0;
}
