// <wtl> project: wtlwireless | file: src/core/MtkBaPmf.h | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// M7 PMF performance: block ack under management frame protection (host tested, tests/mtk_bapmf_test.c).
// Written from IEEE Std 802.11-2020 12.6.19 / Table 9-51 (robust action categories: every category except Public 4, HT 7,
// Unprotected WNM 11, Self-protected 15, Unprotected DMG 20, VHT 21, Unprotected S1G 22, Vendor-specific 127; the same list
// as Linux _ieee80211_is_robust_mgmt_frame). Block Ack (3) is robust: with MFP negotiated, ADDBA request / response and
// DELBA must be sent CCMP protected under the pairwise key, an AP drops unprotected ones (hostapd: "Dropped unprotected Robust
// Action frame from an MFP STA"). mt7925 (Linux mt76, ISC) does this in hardware: mac80211 hands the robust action frame with
// the pairwise key, mt7925_mac_write_txwi sets TXD3 PROTECT_FRAME, no IV / MMIE generation flag for CCMP (mt7925_set_link_key).
// Repeated ADDBA request with the dialog token of the session already set up: the AP did not receive our response, answer
// again without tearing the reorder state down (mac80211 ___ieee80211_start_rx_ba_session "updated AddBA Req").
#ifndef MTK_BA_PMF_H
#define MTK_BA_PMF_H
#include <stdint.h>
#include <stddef.h>
#ifndef KERNEL
#include <stdio.h>      // the kext gets snprintf from libkern
#endif

// 1 when an action frame of this category is a robust management frame (802.11-2020 Table 9-51)
static inline int mtk_action_robust(uint8_t cat) {
    switch (cat) {
    case 4: case 7: case 11: case 15: case 20: case 21: case 22: case 127: return 0;
    default: return 1;
    }
}

// Does an action frame we send go out CCMP protected? MFP negotiated with the AP, the pairwise key in the card, a robust
// category, and the switch (boot-arg mtkbaprot, default on) not off.
static inline int mtk_action_tx_protect(int mfp, int ptk, int on, uint8_t cat) {
    return mfp && ptk && on && mtk_action_robust(cat);
}

enum { MTK_ADDBA_NEW = 0, MTK_ADDBA_REPEAT = 1 };
// An ADDBA request from the AP for a TID: a repeat of the session already running (same dialog token) or a new one
static inline int mtk_addba_rx_kind(int active, uint8_t lastDialog, uint8_t dialog) {
    return active && lastDialog == dialog ? MTK_ADDBA_REPEAT : MTK_ADDBA_NEW;
}

// Counters behind property MtkW9BaPmf (no addresses)
struct mtk_ba_stats {
    uint32_t req_rx[8], req_new[8];            // ADDBA requests from the AP per TID, of those new sessions
    uint32_t req_rx_prot, req_repeat;          // requests that came protected, repeats of a running session
    uint32_t resp_tx, resp_tx_prot, resp_tx_fail, decl_tx;   // our ADDBA responses (decl = declined)
    uint32_t req_tx, req_tx_prot, req_tx_fail; // our ADDBA requests (TX BA, TID 0)
    uint32_t resp_rx, resp_rx_prot, resp_rx_ok, resp_rx_refused, resp_rx_stale;   // the AP's responses to them
    uint32_t delba_rx, delba_rx_prot;          // DELBA from the AP
};

static inline void mtk_ba_stats_note_tx(uint32_t *n, uint32_t *prot, uint32_t *fail, int protect, int ok) {
    (*n)++;
    if (protect) (*prot)++;
    if (!ok) (*fail)++;
}

// "pmf 1 prot on; rx req 3 (prot 3) new 2 repeat 1 resp 3 (prot 3 fail 0) decl 0 tids 0:2/1 6:1/1; tx req 1 (prot 1 fail 0)
//  resp 1 (prot 1) ok 1 refused 0 stale 0; delba rx 0 (prot 0)". Returns snprintf's value of the last part.
static inline int mtk_ba_stats_fmt(char *s, size_t n, const struct mtk_ba_stats *b, int mfp, int on) {
    if (!s || !n) return 0;
    char tids[200];                            // 8 x " t:4294967295/4294967295" fits
    size_t o = 0;
    uint32_t total = 0;
    tids[0] = 0;
    for (int t = 0; t < 8; t++) {
        total += b->req_rx[t];
        if (!b->req_rx[t] || o >= sizeof(tids)) continue;
        int k = snprintf(tids + o, sizeof(tids) - o, " %d:%u/%u", t, b->req_rx[t], b->req_new[t]);
        if (k < 0) break;
        o += (size_t)k;
    }
    return snprintf(s, n, "pmf %d prot %s; rx req %u (prot %u) repeat %u resp %u (prot %u fail %u) decl %u tids%s; "
                    "tx req %u (prot %u fail %u) resp %u (prot %u) ok %u refused %u stale %u; delba rx %u (prot %u)",
                    mfp, on ? "on" : "off", total, b->req_rx_prot, b->req_repeat, b->resp_tx, b->resp_tx_prot, b->resp_tx_fail, b->decl_tx,
                    o ? tids : " -", b->req_tx, b->req_tx_prot, b->req_tx_fail, b->resp_rx, b->resp_rx_prot, b->resp_rx_ok,
                    b->resp_rx_refused, b->resp_rx_stale, b->delba_rx, b->delba_rx_prot);
}

// M7 PMF part C: the TX status sample of unicast data. A sampled frame carries TXD3 BA_DISABLE (with TX status, as at the end of
// mt7925_mac_write_txwi) and so leaves the A-MPDU; the driver samples every 64th frame (mt76 asks about every 250 ms per
// station). Boot-arg mtktxsamp: the interval in frames, rounded down to a power of two in 16..4096; 0 = only while no TX block
// ack session runs (txBaRequest takes the starting sequence number from the last TX status, so that one is kept).
static inline uint32_t mtk_txs_mask(uint32_t arg) {
    if (!arg) return 0;
    if (arg < 16) arg = 16;
    if (arg > 4096) arg = 4096;
    uint32_t p = 1;
    while (p * 2 <= arg) p *= 2;
    return p - 1;
}

// seq = the per-frame counter after the increment; mask 0 = the "0" setting above (63 while no session, none with one)
static inline int mtk_txs_sample(uint32_t seq, uint32_t mask, int baUp) {
    if (!mask) return !baUp && (seq & 63) == 0;
    return (seq & mask) == 0;
}

#endif
