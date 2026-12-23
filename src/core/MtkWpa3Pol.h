// <wtl> project: wtlwireless | file: src/core/MtkWpa3Pol.h | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// WPA3-SAE / PMF station policy hardening: the decisions the kext glue (MtkScan.cpp,
// MtkJoin.cpp, MtkNet.cpp, MtkWpa3.cpp) takes, as plain functions without OS calls so tests/mtk_wpa3pol_test.c covers them.
//
//   K1  which BSS a join may take with which key: SAE only on an SAE BSS, PSK only with a real PMK and never when the
//       network is WPA3-only (transition disable / MTK_SAE_F_NO_PSK); in transition mode SAE BSSs beat PSK-only ones.
//       mtk_join_keys_ok is the last check before a join touches the firmware: no PSK 4-way on a zero PMK, ever.
//   K2  management frames from "our AP": A3 == BSSID alone is not enough, A2 (the transmitter) must be the BSSID too.
//       A frame that names our BSSID in A3 but comes from another transmitter is a spoof and is dropped under PMF.
//   M1  replay check (CCMP PN) for individually addressed robust management frames, a counter of its own
//       (IEEE 802.11-2020 12.5.3.4.4: separate from the data replay counters).
//   M4  RX descriptor sanity for frames taken before rxFrame (the SAE authentication queue).
//   H6  transition disable (WFA WPA3 spec v3.0 3.3, KDE 50-6F-9A:0x20 in message 3): which bits we act on.
#ifndef MTK_WPA3_POL_H
#define MTK_WPA3_POL_H
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "MtkUserApi.h"         // MTK_SEC_* / MTK_AKM_* / MTK_CIPHER_* / MTK_BSS_*

#ifdef __cplusplus
extern "C" {
#endif

// ---- K1: what a BSS offers ----------------------------------------------------------------------------------------------

// WPA3-Personal we can do: RSN with AKM 00-0F-AC:8 (not FT-SAE / SAE-EXT-KEY alone), pairwise and group CCMP, group
// management cipher BIP-CMAC-128 or absent (the default), and PMF capable (SAE without PMF is not allowed, WPA3 spec 2.3).
// gmgmt 0xff (foreign OUI, see mtk_rsn_parse) is not BIP-CMAC-128.
static inline int mtk_bss_sae_ok(uint8_t sec, uint32_t akm_types, uint8_t pairwise, uint8_t group, uint8_t gmgmt,
                                 uint8_t flags) {
    if (sec != MTK_SEC_RSN || !(akm_types & (1u << 8))) return 0;
    if (!(pairwise & MTK_CIPHER_CCMP) || group != 4) return 0;
    if (gmgmt && gmgmt != 6) return 0;
    return (flags & MTK_BSS_MFPC) != 0;
}

// WPA2-PSK we can do: RSN with AKM PSK, pairwise CCMP, group CCMP or TKIP, PMF not required
static inline int mtk_bss_psk_ok(uint8_t sec, uint8_t akm, uint8_t pairwise, uint8_t group, uint8_t flags) {
    if (sec != MTK_SEC_RSN) return 0;
    if (!(akm & MTK_AKM_PSK) || !(pairwise & MTK_CIPHER_CCMP)) return 0;
    if (group != 4 && group != 2) return 0;
    return !(flags & MTK_BSS_MFPR);
}

// How cmPick may use a BSS of the wanted network
enum { MTK_CM_NO = 0, MTK_CM_PSK = 1, MTK_CM_SAE = 2 };
// sae_ok / psk_ok: the two predicates above (sae_ok already includes mtksae=1). want_sae: the request carried an SAE
// password; no_psk: WPA3 only; has_pmk: a real PMK is there (the user's, or PBKDF2 of the SAE password in transition mode).
// Never MTK_CM_PSK without a PMK, never with no_psk. A request without an SAE password never gets SAE.
static inline int mtk_cm_class(int sae_ok, int psk_ok, int want_sae, int no_psk, int has_pmk) {
    if (want_sae && sae_ok) return MTK_CM_SAE;
    if (want_sae && no_psk) return MTK_CM_NO;
    return (psk_ok && has_pmk) ? MTK_CM_PSK : MTK_CM_NO;
}

// The invariant joinStart checks after wpa3Choose: rsn = the target is RSN, akm = what wpa3Choose decided (2 or 8).
// An open target needs no key (cmPick / the open fallback decide whether that is wanted). AKM 8 only for an SAE request,
// anything else only with a PMK and never for a WPA3-only request. 1 = go ahead.
static inline int mtk_join_keys_ok(int rsn, uint8_t akm, int want_sae, int no_psk, int has_pmk) {
    if (!rsn) return 1;
    if (akm == 8) return want_sae != 0;
    if (akm != 2) return 0;
    return has_pmk && !(want_sae && no_psk);
}

// ---- K2: who sent a management frame --------------------------------------------------------------------------------------

enum { MTK_MGMT_OTHER = 0, MTK_MGMT_FROM_AP = 1, MTK_MGMT_SPOOF = 2 };
// f = the 802.11 header (at least 24 bytes, else OTHER). OTHER: not about our BSS (A3 differs). FROM_AP: A2 and A3 are
// the BSSID. SPOOF: A3 names our BSSID, A2 is somebody else (an AP never does that for its own BSS).
static inline int mtk_mgmt_src(const uint8_t *f, size_t flen, const uint8_t bssid[6]) {
    if (!f || flen < 24 || memcmp(f + 16, bssid, 6)) return MTK_MGMT_OTHER;
    return memcmp(f + 10, bssid, 6) ? MTK_MGMT_SPOOF : MTK_MGMT_FROM_AP;
}

// ---- M1: replay counter for protected unicast management frames -----------------------------------------------------------

// 1 = accept and advance *last; 0 = replay (PN not above the last accepted one)
static inline int mtk_mgmt_pn_accept(uint64_t *last, uint64_t pn) {
    if (pn <= *last) return 0;
    *last = pn;
    return 1;
}

// ---- M4: RX descriptor sanity (mt7925 RXD, the bits rxFrame checks) -------------------------------------------------------

// last_sec: DMA_CTL_LAST_SEC0 set (the whole frame in one buffer). 1 = usable.
static inline int mtk_rxd_sane(int last_sec, uint32_t rxd1, uint32_t rxd2, uint32_t rxd3) {
    if (!last_sec) return 0;
    if (rxd2 & ((1u << 23) | (1u << 24))) return 0;      // AMSDU_ERR, MAX_LEN_ERROR
    if (rxd3 & (1u << 24)) return 0;                     // FCS_ERR
    if (rxd1 & ((1u << 25) | (1u << 26))) return 0;      // ICV / MIC error
    return 1;
}

// ---- H6: transition disable ---------------------------------------------------------------------------------------------

#define MTK_TD_WPA3_PERSONAL 0x01                       // bit 0 of the Transition Disable bitmap: no more WPA2-PSK
// Do we act on the bitmap from a verified message 3? Only when we can do SAE (mtksae=1) and this join was an SAE request:
// with mtksae=0 honouring it would lock the user out of a network we can only reach with PSK.
static inline int mtk_td_disables_psk(uint8_t bits, int sae_arg, int want_sae) {
    return (bits & MTK_TD_WPA3_PERSONAL) && sae_arg && want_sae;
}

// ---- N6: SA Query transaction ids (802.11-2020 11.13) ---------------------------------------------------------------------

// Our probe: a fresh random id per request (first and each retry); an answer to any of them proves the AP still has us
#define MTK_SAQ_IDS 8
struct mtk_saq_ids { uint8_t id[MTK_SAQ_IDS][2]; uint8_t n, next; };
static inline void mtk_saq_ids_reset(struct mtk_saq_ids *s) { memset(s, 0, sizeof(*s)); }
static inline void mtk_saq_ids_add(struct mtk_saq_ids *s, const uint8_t id[2]) {
    s->id[s->next][0] = id[0];
    s->id[s->next][1] = id[1];
    s->next = (uint8_t)((s->next + 1) % MTK_SAQ_IDS);
    if (s->n < MTK_SAQ_IDS) s->n++;
}
static inline int mtk_saq_ids_match(const struct mtk_saq_ids *s, const uint8_t id[2]) {
    for (int i = 0; i < s->n; i++)
        if (s->id[i][0] == id[0] && s->id[i][1] == id[1]) return 1;
    return 0;
}

// The AP's requests waiting for our answer (the tick sends them): a small FIFO, so two requests in one tick both get one
#define MTK_SAQ_REPLIES 4
struct mtk_saq_replies { uint8_t id[MTK_SAQ_REPLIES][2]; uint8_t head, tail; };
static inline int mtk_saq_reply_push(struct mtk_saq_replies *q, const uint8_t id[2]) {
    uint8_t next = (uint8_t)((q->head + 1) % MTK_SAQ_REPLIES);
    if (next == q->tail) return 0;                       // full: this one goes unanswered (the AP retries)
    q->id[q->head][0] = id[0];
    q->id[q->head][1] = id[1];
    q->head = next;
    return 1;
}
static inline int mtk_saq_reply_pop(struct mtk_saq_replies *q, uint8_t id[2]) {
    if (q->tail == q->head) return 0;
    id[0] = q->id[q->tail][0];
    id[1] = q->id[q->tail][1];
    q->tail = (uint8_t)((q->tail + 1) % MTK_SAQ_REPLIES);
    return 1;
}

#ifdef __cplusplus
}
#endif
#endif
