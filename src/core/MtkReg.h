// <wtl> project: wtlwireless | file: src/core/MtkReg.h | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// M7 O1.2: the channel domain of a country and when a new country may reach the firmware. Pure C, no kernel headers:
// host-tested in tests/mtk_reg_test.c.
//
// Channels: wireless-regdb (MtkRegDb.h, generated) as Linux uses it, so the firmware gets what mt76 hands it from cfg80211
// in mt7925_mcu_set_channel_domain: the usable 20 MHz channels with NO_IR / RADAR (including channels such as 144 that
// span two touching rules). CH and the other ETSI countries keep 149-165 active when the firmware has a CLC table to
// carry the 25 mW SRD limit; chips without a CLC table (e.g. MT7927, has_clc == 0) keep 149-165 passive in non-FCC
// countries so flat 23 dBm is not probed on SRD channels. Two rules stay from the old table: 52-144 are always passive
// + radar (the firmware never probes on DFS channels), and a country regdb does not know ("00", "XZ", unknown) keeps the
// old table. Boot-arg mtkregdb=0 brings the old table back for every country.
//
// When: a country change reloads CLC, the channel domain and the SKU tables (domainStage, three MCU commands). That waits
// for a quiet moment as before (no join in flight, no scan) and supports optional AWDL deferral (awdl_up / defer_awdl,
// currently passed 0, 0 by the core until AWDL is wired in). A request that returns to the country in force while
// deferred is simply settled.
#ifndef MTK_REG_H
#define MTK_REG_H

#include <stdint.h>
#include <string.h>
#include "MtkRegDb.h"

#define MTK_REG_F_NO_IR (1u << 1)        // cfg80211 IEEE80211_CHAN_NO_IR
#define MTK_REG_F_RADAR (1u << 3)        // cfg80211 IEEE80211_CHAN_RADAR
#define MTK_REG_MAX_CH  38u              // 13 + 25

enum { MTK_REG_SRC_LEGACY = 0, MTK_REG_SRC_REGDB = 1 };

static inline int mtk_reg_is_dfs(uint8_t ch) { return ch >= 52 && ch <= 144; }

// The old rule set (before M7): US set everywhere, non-FCC countries add 12/13 passive and make 149-165 passive.
static inline int mtk_reg_fcc(const char cc[2]) {
    static const char fcc[][2] = { {'U','S'}, {'C','A'}, {'P','R'}, {'G','U'}, {'V','I'}, {'A','S'}, {'M','P'}, {'U','M'} };
    for (unsigned i = 0; i < sizeof(fcc) / sizeof(fcc[0]); i++)
        if (cc[0] == fcc[i][0] && cc[1] == fcc[i][1]) return 1;
    return 0;
}

// index into mtk_regdb_ccs, -1 if regdb does not know the country (binary search: the table is sorted)
static inline int mtk_reg_find(const char cc[2]) {
    int lo = 0, hi = (int)(sizeof(mtk_regdb_ccs) / sizeof(mtk_regdb_ccs[0])) - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        int d = memcmp(mtk_regdb_ccs[mid].cc, cc, 2);
        if (!d) return mid;
        if (d < 0) lo = mid + 1; else hi = mid - 1;
    }
    return -1;
}

// The channels of country cc: 2.4 GHz first (*n2 of them), flags per channel (MTK_REG_F_*) when flags is not NULL. ch and
// flags hold MTK_REG_MAX_CH entries. has_clc == 0 keeps 149-165 passive in non-FCC countries when the firmware has no CLC
// table to cap SRD transmit power. *src (optional) says which table was used. Returns the number of channels.
static inline uint32_t mtk_reg_channels(const char cc[2], int use_regdb, int has_clc, uint8_t *ch, uint32_t *flags, uint32_t *n2, int *src) {
    uint32_t n = 0;
    int idx = use_regdb ? mtk_reg_find(cc) : -1;
    if (idx >= 0) {
        const struct mtk_regdb_pat *p = &mtk_regdb_pats[mtk_regdb_ccs[idx].pat];
        int fcc = mtk_reg_fcc(cc);
        *n2 = 0;
        for (uint32_t i = 0; i < MTK_REGDB_NCH; i++) {
            if (!((p->allow >> i) & 1u)) continue;
            uint8_t c = mtk_regdb_ch[i];
            uint32_t f = 0;
            if ((p->noir >> i) & 1u) f |= MTK_REG_F_NO_IR;
            if (((p->radar >> i) & 1u) || mtk_reg_is_dfs(c)) f |= MTK_REG_F_NO_IR | MTK_REG_F_RADAR;
            if (!has_clc && !fcc && c >= 149) f |= MTK_REG_F_NO_IR;
            ch[n] = c;
            if (flags) flags[n] = f;
            n++;
            if (i < MTK_REGDB_N2G) *n2 = n;
        }
        if (src) *src = MTK_REG_SRC_REGDB;
        return n;
    }
    int fcc = mtk_reg_fcc(cc);
    for (uint8_t c = 1; c <= 11; c++, n++) { ch[n] = c; if (flags) flags[n] = 0; }
    if (!fcc)
        for (uint8_t c = 12; c <= 13; c++, n++) { ch[n] = c; if (flags) flags[n] = MTK_REG_F_NO_IR; }
    *n2 = n;
    for (uint32_t i = MTK_REGDB_N2G; i < MTK_REGDB_NCH; i++, n++) {
        uint8_t c = mtk_regdb_ch[i];
        ch[n] = c;
        if (flags) flags[n] = mtk_reg_is_dfs(c) ? MTK_REG_F_NO_IR | MTK_REG_F_RADAR : (!fcc && c >= 149) ? MTK_REG_F_NO_IR : 0;
    }
    if (src) *src = MTK_REG_SRC_LEGACY;
    return n;
}

// ---- when a new country is applied ----------------------------------------------------------------------------------
struct mtk_reg_cs {
    char cur[3], want[3];          // in force / asked for ("US" at start)
    uint8_t pending, deferring;
    uint32_t sets, applied, deferred, settled;   // deferred counts deferral episodes (AWDL up), settled = no-op endings
};

enum { MTK_REG_WAIT = 0, MTK_REG_APPLY = 1, MTK_REG_DEFER_AWDL = 2, MTK_REG_SETTLED = 3 };

static inline void mtk_reg_cs_init(struct mtk_reg_cs *s, const char cc[2]) {
    memset(s, 0, sizeof(*s));
    s->cur[0] = s->want[0] = cc[0];
    s->cur[1] = s->want[1] = cc[1];
}

// set_country: "XZ" and "00" mean the world rules ("00"), anything else must be two capitals. 0 accepted or unchanged,
// -1 invalid.
static inline int mtk_reg_cs_set(struct mtk_reg_cs *s, const char alpha2[2]) {
    char cc[2] = { alpha2[0], alpha2[1] };
    if ((cc[0] == 'X' && cc[1] == 'Z') || (cc[0] == '0' && cc[1] == '0')) { cc[0] = '0'; cc[1] = '0'; }
    else if (cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z') return -1;
    s->sets++;
    if (!memcmp(cc, s->want, 2)) return 0;
    s->want[0] = cc[0];
    s->want[1] = cc[1];
    s->pending = 1;
    return 0;
}

// The tick (every 100 ms while pending). busy = a join is in flight or a scan runs (the old waits); awdl_up = awdl0's data
// path is up; defer_awdl = the deferral is on. MTK_REG_APPLY means: cur is now want, run the domain reload.
static inline int mtk_reg_cs_service(struct mtk_reg_cs *s, int fw_dead, int busy, int awdl_up, int defer_awdl) {
    if (!s->pending || fw_dead || busy) return MTK_REG_WAIT;
    if (!memcmp(s->cur, s->want, 2)) {
        s->pending = 0;
        s->deferring = 0;
        s->settled++;
        return MTK_REG_SETTLED;
    }
    if (awdl_up && defer_awdl) {
        if (!s->deferring) { s->deferring = 1; s->deferred++; }
        return MTK_REG_DEFER_AWDL;
    }
    s->pending = 0;
    s->deferring = 0;
    s->cur[0] = s->want[0];
    s->cur[1] = s->want[1];
    s->applied++;
    return MTK_REG_APPLY;
}

#endif
