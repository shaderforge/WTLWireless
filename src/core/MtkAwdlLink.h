// <wtl> project: wtlwireless | file: src/core/MtkAwdlLink.h | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// Shared between the core (MtkNet.cpp) and the AWDL engine / native part, header-only and freestanding C so
// tests/mtk_awdl_test.c checks it on the host:
//   * channel keys (review H7): an AWDL / STA channel as one uint16_t, number in the low byte, MTK_AWDL_CH_6G for
//     6 GHz. 2.4 GHz (1-14) and 5 GHz (32-177) numbers do not overlap; 6 GHz numbers (1-233) overlap both, so a
//     comparison by number alone took 6 GHz 149 for 5 GHz 149.
//   * the AWDL TX circuit breaker (review K4): a sliding window over lost AWDL TX tokens with exponential backoff.

#ifndef MTK_AWDL_LINK_H
#define MTK_AWDL_LINK_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// ---- channel keys ---------------------------------------------------------------------------------------------
#define MTK_AWDL_CH_6G      0x0100u
#define MTK_AWDL_BAND_2G    0u          // same values as MtkCoreApi.h MTK_CHAN_2G / 5G / 6G
#define MTK_AWDL_BAND_5G    1u
#define MTK_AWDL_BAND_6G    2u

static inline uint8_t mtk_awdl_ch_num(uint16_t key) { return (uint8_t)(key & 0xffu); }

static inline uint8_t mtk_awdl_ch_band(uint16_t key) {
    if (key & MTK_AWDL_CH_6G) return MTK_AWDL_BAND_6G;
    return (key & 0xffu) <= 14u ? MTK_AWDL_BAND_2G : MTK_AWDL_BAND_5G;
}

static inline uint16_t mtk_awdl_ch_key(uint8_t band, uint8_t ch) {
    if (ch == 0u) return 0u;
    return (uint16_t)(ch | (band == MTK_AWDL_BAND_6G ? MTK_AWDL_CH_6G : 0u));
}

// Same channel: same band and same number. 0 (no channel) never matches.
static inline int mtk_awdl_ch_same(uint16_t a, uint16_t b) {
    if ((a & 0xffu) == 0u || (b & 0xffu) == 0u) return 0;
    return mtk_awdl_ch_band(a) == mtk_awdl_ch_band(b) && (a & 0xffu) == (b & 0xffu);
}

// Global operating class (IEEE 802.11 Annex E-4) to band; 0xff unknown.
static inline uint8_t mtk_awdl_opclass_band(uint8_t oc) {
    if (oc >= 81u && oc <= 84u) return MTK_AWDL_BAND_2G;
    if (oc >= 115u && oc <= 130u) return MTK_AWDL_BAND_5G;
    if (oc >= 131u && oc <= 137u) return MTK_AWDL_BAND_6G;
    return 0xffu;
}

// apple80211 channel flags: 0x08 2.4 GHz, 0x10 5 GHz, 0x2000 6 GHz (the band bits 0x2018 sanityCheckAWStart compares)
#define MTK_A80211_CF_2G    0x0008u
#define MTK_A80211_CF_5G    0x0010u
#define MTK_A80211_CF_6G    0x2000u

static inline uint16_t mtk_awdl_ch_from_a80211(uint32_t ch, uint32_t flags) {
    if (ch == 0u || ch > 0xffu) return 0u;
    return (uint16_t)(ch | ((flags & MTK_A80211_CF_6G) ? MTK_AWDL_CH_6G : 0u));
}

static inline uint32_t mtk_awdl_ch_a80211_band(uint16_t key) {
    switch (mtk_awdl_ch_band(key)) {
    case MTK_AWDL_BAND_6G: return MTK_A80211_CF_6G;
    case MTK_AWDL_BAND_5G: return MTK_A80211_CF_5G;
    default:               return MTK_A80211_CF_2G;
    }
}

// ---- K2 stage 1: may AWDL use the radio? ---------------------------------------------------------------------
// join_state: the core's (0 idle, 1-4 joining, 5 associated). nosta: MTK_AWDL_FIX_NOSTA. Returns 0 or the refusal
// in awdl_tx_raw terms: -3 no association (and not idle with nosta: a join owns the radio), -4 scan, -5 join ROC held.
// Without nosta the order and codes are the old ones (association first).
static inline int mtk_awdl_link_gate(uint8_t join_state, int nosta, int scan_running, int roc_held) {
    if (!(join_state == 5u || (nosta && join_state == 0u))) return -3;
    if (scan_running) return -4;
    if (roc_held) return -5;
    return 0;
}

// The AWDL slot is the station's channel ("home", HOMECH) only while associated.
static inline int mtk_awdl_is_home(uint8_t join_state, uint16_t awdl_key, uint16_t sta_key) {
    return join_state == 5u && mtk_awdl_ch_same(awdl_key, sta_key);
}

// TX coupling to the ROC grant (c82da13): a frame goes to the ring only on the home channel or inside a granted
// ROC; otherwise it waits in the pending queue, which the tick flushes after UNI_EVENT_ROC grant.
#define MTK_AWDL_TXG_SEND   0
#define MTK_AWDL_TXG_QUEUE  1
static inline int mtk_awdl_tx_gate(int on_home, int roc_active, int roc_granted) {
    return (on_home || (roc_active && roc_granted)) ? MTK_AWDL_TXG_SEND : MTK_AWDL_TXG_QUEUE;
}

// ---- K3: how old is a received frame? ------------------------------------------------------------------------
// rx_ts: RXD group 2 DW0 (LPON TSF low 32 bits at reception, hypothesis checked on the card), tsf_now: TSF read when
// the frame is handed over. Both are 1 us. Plausible ages are 0 .. max_us; else MTK_AWDL_AGE_NONE (fall back to
// the host time of the hand-over).
#define MTK_AWDL_AGE_NONE   0xffffffffu
static inline uint32_t mtk_awdl_rx_age(uint32_t tsf_now, uint32_t rx_ts, uint32_t max_us) {
    uint32_t d = tsf_now - rx_ts;     // mod 2^32: the TSF low word wraps every ~71 min
    return d <= max_us ? d : MTK_AWDL_AGE_NONE;
}

// K3 fallback that does not trust a TSF read. Slot 4 (2026-12-05) gave LPON TSF read - RXD G2 DW0 between -67 s and
// -113 s, growing: the timestamp runs ahead of the value read, so the read is not the counter the RXD is stamped
// with (or it is a stale latch). Calibrate the RXD clock against the host clock instead (all mod 2^32, both 1 us):
//   off = host32 - ts of the least-delayed frame so far (running minimum),
//   age = (host32 - ts) - off = how much longer this frame took to reach us than the fastest one.
// The minimum delay itself (tens of us, the same for every frame) stays in the host time, as before K3.
// off may creep up by drift_ppm of the host time since the last sample (+1 us), a lower value snaps it down. A
// sample more than max_us away from off counts as a jump; after MTK_AWDL_RXCAL_JUMPS jumps in a row the calibration
// starts again from that sample (TSF reset, firmware restart, long silence). Ages are given only once the
// calibration has lasted MTK_AWDL_RXCAL_SETTLE_US without a re-seed: a clock in other units than 1 us never settles.
#define MTK_AWDL_RXCAL_JUMPS     4u
#define MTK_AWDL_RXCAL_SETTLE_US 2000000u
struct mtk_awdl_rxcal {
    uint32_t off, off0;          // host32 - ts at the least delay; off at the seed
    uint32_t host0, last_host;   // host32 at the seed / at the last accepted sample
    uint32_t jump_run, jumps, seeds;
    uint8_t valid, settled;
};
static inline void mtk_awdl_rxcal_seed(struct mtk_awdl_rxcal *c, uint32_t d, uint32_t host) {
    c->off = c->off0 = d;
    c->host0 = c->last_host = host;
    c->jump_run = 0;
    c->valid = 1u;
    c->settled = 0;
    c->seeds++;
}
static inline uint32_t mtk_awdl_rxcal_age(struct mtk_awdl_rxcal *c, uint32_t ts, uint32_t host, uint32_t max_us,
                                          uint32_t drift_ppm) {
    uint32_t d = host - ts;
    if (!c->valid) { mtk_awdl_rxcal_seed(c, d, host); return MTK_AWDL_AGE_NONE; }
    int32_t delta = (int32_t)(d - c->off);
    if (delta > (int32_t)max_us || delta < -(int32_t)max_us) {
        c->jumps++;
        if (++c->jump_run >= MTK_AWDL_RXCAL_JUMPS) mtk_awdl_rxcal_seed(c, d, host);
        return MTK_AWDL_AGE_NONE;
    }
    uint32_t el = host - c->last_host;
    c->jump_run = 0;
    c->last_host = host;
    uint32_t age;
    if (delta <= 0) {
        c->off = d;
        age = 0;
    } else {
        uint32_t up = (uint32_t)(((uint64_t)el * drift_ppm) / 1000000u) + 1u;
        if (up > (uint32_t)delta) up = (uint32_t)delta;
        c->off += up;
        age = (uint32_t)delta - up;
    }
    uint32_t span = host - c->host0;
    if (!c->settled && span >= MTK_AWDL_RXCAL_SETTLE_US && span < 0x80000000u) c->settled = 1u;
    return c->settled ? age : MTK_AWDL_AGE_NONE;
}
// Rate of the RXD clock against the host clock since the seed, in ppm (diagnostic; latency jitter included).
static inline int32_t mtk_awdl_rxcal_ppm(const struct mtk_awdl_rxcal *c) {
    uint32_t span = c->last_host - c->host0;
    if (!c->valid || span == 0 || span >= 0x80000000u) return 0;
    return (int32_t)(-(int64_t)(int32_t)(c->off - c->off0) * 1000000 / (int64_t)span);
}

// ---- circuit breaker -----------------------------------------------------------------------------------------
// Trips when `thresh` AWDL TX tokens were lost within `win_ms`; then blocks for base_ms, doubling on every trip up
// to max_ms; after calm_ms without a trip (counted from the end of the last backoff) it starts at base_ms again.
// Times are the core's 1 ms ticks (uint32_t, wrapping); all comparisons are wrap-safe differences.
#define MTK_AWDL_BRK_RING   16u

struct mtk_awdl_breaker {
    uint32_t win_ms, thresh, base_ms, max_ms, calm_ms;
    uint32_t loss_at[MTK_AWDL_BRK_RING];
    uint32_t head, nloss;               // ring of the last loss ticks
    uint32_t until, backoff_ms, level;  // current / last backoff
    uint32_t trips, losses, blocked_calls;
    uint8_t active;
};

static inline void mtk_awdl_brk_init(struct mtk_awdl_breaker *b, uint32_t win_ms, uint32_t thresh, uint32_t base_ms,
                                     uint32_t max_ms, uint32_t calm_ms) {
    uint8_t *p = (uint8_t *)b;
    for (uint32_t i = 0; i < sizeof(*b); i++) p[i] = 0;
    b->win_ms = win_ms;
    b->thresh = thresh == 0u ? 1u : (thresh > MTK_AWDL_BRK_RING ? MTK_AWDL_BRK_RING : thresh);
    b->base_ms = base_ms ? base_ms : 1u;
    b->max_ms = max_ms < b->base_ms ? b->base_ms : max_ms;
    b->calm_ms = calm_ms;
}

// Backoff over? Also lets the level decay after a calm period.
static inline void mtk_awdl_brk_update(struct mtk_awdl_breaker *b, uint32_t now) {
    if (b->active && (int32_t)(now - b->until) >= 0) b->active = 0;
    if (!b->active && b->level && (int32_t)(now - b->until) >= (int32_t)b->calm_ms) b->level = 0;
}

static inline int mtk_awdl_brk_blocked(struct mtk_awdl_breaker *b, uint32_t now) {
    mtk_awdl_brk_update(b, now);
    if (b->active) b->blocked_calls++;
    return b->active;
}

// Open the breaker now (window full, or a hard failure such as a refused ROC). Returns the backoff in ms.
static inline uint32_t mtk_awdl_brk_trip(struct mtk_awdl_breaker *b, uint32_t now) {
    mtk_awdl_brk_update(b, now);
    uint32_t ms = b->base_ms;
    for (uint32_t i = 0; i < b->level && ms < b->max_ms; i++) ms *= 2u;
    if (ms > b->max_ms) ms = b->max_ms;
    if (ms < b->max_ms) b->level++;
    b->backoff_ms = ms;
    b->until = now + ms;
    b->active = 1;
    b->trips++;
    b->nloss = 0;
    return ms;
}

// n AWDL tokens lost at now. Returns the backoff in ms when this tripped the breaker, else 0. Losses noticed while
// the breaker is open belong to frames sent before it opened: counted, but they do not re-arm it.
static inline uint32_t mtk_awdl_brk_note_loss(struct mtk_awdl_breaker *b, uint32_t now, uint32_t n) {
    mtk_awdl_brk_update(b, now);
    uint32_t tripped = 0;
    for (uint32_t i = 0; i < n; i++) {
        b->losses++;
        if (b->active) continue;
        b->loss_at[b->head] = now;
        b->head = (b->head + 1u) % MTK_AWDL_BRK_RING;
        if (b->nloss < MTK_AWDL_BRK_RING) b->nloss++;
        if (b->nloss >= b->thresh) {
            uint32_t oldest = b->loss_at[(b->head + MTK_AWDL_BRK_RING - b->thresh) % MTK_AWDL_BRK_RING];
            if (now - oldest < b->win_ms) tripped = mtk_awdl_brk_trip(b, now);
        }
    }
    return tripped;
}

#define MTK_AWDL_SCAN_PEER_ACTIVE_MS  10000u    /* peer heard within last 10 s */
#define MTK_AWDL_SCAN_DEFER_PEER_MS   1800000u  /* 30 min while an AWDL peer is active */
#define MTK_AWDL_SCAN_DEFER_IDLE_MS   45000u    /* 45 s while AWDL is up and BSS cache is fresh (< 60 s) */

// Decide whether to answer a scan request from the BSS cache instead of starting a full-band HW scan.
// airportd splits background and 6 GHz follow-up scans into 15-20 sequential 3-channel subset requests;
// each full-band scan takes ~6-8.5 s and blocks AWDL TX/ROC. Deferring for 45 s after a completed scan
// lets subset bursts finish immediately from the fresh cache without starving AWDL discovery, while still
// allowing a 6 GHz scan if the previous scan did not include 6 GHz yet.
// idle_defer: the 45 s defer without a peer (cceef0a, mtkawdlfix 0x4000000 = FIXOFF_INFRA). Review M4: macOS keeps awdl0 up
// most of the time, so that deferred roaming / menu / location scans without any AirDrop peer; by default (idle_defer 0) a
// scan is deferred only while a peer was heard < 10 s ago, as before 8514389. A front-end scan cannot be told apart from an
// airportd background burst in the core (coreScan sets userScanPending for both), so it is not exempted.
static inline int mtk_awdl_defer_scan(int enabled, int awdl_up, int join_ok, int scan_ever_done,
                                      int need_6g_upgrade, uint32_t now, uint32_t scan_finished_at,
                                      uint32_t peer_rx_tick, int idle_defer) {
    if (!enabled || !awdl_up || !join_ok || !scan_ever_done || need_6g_upgrade) return 0;
    uint32_t scan_age = now - scan_finished_at;
    if (peer_rx_tick && (now - peer_rx_tick) < MTK_AWDL_SCAN_PEER_ACTIVE_MS)
        return scan_age < MTK_AWDL_SCAN_DEFER_PEER_MS;
    if (!idle_defer) return 0;
    return scan_age < MTK_AWDL_SCAN_DEFER_IDLE_MS;
}

// ---- AWDL recovery fixes (infra protection & ROC gating) -------------------------------------------------------------
// M4a: ROC length cap. 450 ms (3831fda) only while AWDL data flows (the peers' data schedule can hold one channel for
// several slots); otherwise the old 140 ms, so a discovery-only AWDL never keeps the station off its channel for ~470 ms.
#define MTK_AWDL_ROC_CAP_DATA_MS    450u
#define MTK_AWDL_ROC_CAP_IDLE_MS    230u    // covers 3-slot idle runs (e.g. 149 149 149 = 197 ms) + 20 ms pre-tune
#define MTK_AWDL_DATA_ACTIVE_US     2000000u    // AWDL data frame sent / queued / received within the last 2 s
static inline uint32_t mtk_awdl_roc_cap_ms(int infra_fix, int data_active) {
    return (!infra_fix || data_active) ? MTK_AWDL_ROC_CAP_DATA_MS : MTK_AWDL_ROC_CAP_IDLE_MS;
}

// M4c: hold station TX (txFrame -> MTK_TX_STALL) only while an AWDL ROC is granted, i.e. the radio really is off the
// station channel. Before the grant (14-18 ms, and during a pre-tune) the radio is still home. Old: any active ROC.
static inline int mtk_awdl_sta_tx_hold(int infra_fix, int roc_active, int roc_granted) {
    if (!roc_active) return 0;
    return infra_fix ? roc_granted != 0 : 1;
}

// M3: while the ROC is a pre-tune (requested before its slot starts) nothing is sent or queued for AWDL: a PSF / MIF of
// the ending slot A would leave on B after the grant (stale tx_counter, PSF off 6/149). awdl_tx_raw answers -6; data
// stays in the native txQ, the engine holds PSF / OOB until the TX window of their own slot.
static inline int mtk_awdl_pretune_tx_hold(int mgmt_fix, int roc_active, int roc_pretune) {
    return mgmt_fix && roc_active && roc_pretune;
}

// Minor 6: MCU_UNI_EVENT_ROC (0x27) with our token. Only TLV tag 0 (UNI_EVENT_ROC_GRANT) is a grant, and only the first
// one: a later event with the token (other tag, or a repeat) must not count again or move the deadline. Old: any.
#define MTK_AWDL_ROC_EV_GRANT       0u          // UNI_EVENT_ROC_GRANT (mt7925 mcu.h)
static inline int mtk_awdl_roc_ev_is_grant(int rocev_fix, uint16_t tag, int already_granted) {
    if (!rocev_fix) return 1;
    return tag == MTK_AWDL_ROC_EV_GRANT && !already_granted;
}

#ifdef __cplusplus
}
#endif

#endif
