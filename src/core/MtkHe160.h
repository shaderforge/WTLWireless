// <wtl> project: wtlwireless | file: src/core/MtkHe160.h | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// M7 O5.2a: 160 MHz on 5 GHz (HE160, two streams), behind boot-arg mtk160 (default 0 = off: nothing here is reached and
// every frame, firmware message and report is what it was). Plain C, header only, host tested (tests/mtk_he160_test.c).
//
// Written from IEEE Std 802.11-2020 (9.4.2.158 VHT Operation: channel width 1 with CCFS1 = 160 MHz center when
// |CCFS1 - CCFS0| == 8, the deprecated width 2 with CCFS0 = 160 MHz center; 9.4.2.157 VHT Capabilities: Supported Channel
// Width Set B2-B3, Short GI for 160 MHz B6; 9.4.2.18 / 9.4.2.52 (Extended) Channel Switch Announcement) and 802.11ax-2021
// (9.4.2.249 HE Operation, VHT Operation Information present B14). The firmware side follows Linux mt76 as facts
// (mt7925/mcu.c bss_rlm_tlv CMD_CBW_160MHZ = 3, sta_vht_tlv, sta_state_v2_tlv vht_opmode = IEEE80211_STA_RX_BW_160;
// Copyright (C) MediaTek Inc., ISC); no code was taken from there.
//
// What is decided here:
//   * mtk_op_width5: the operating width of a 5 GHz BSS from HT / VHT / HE Operation, with the 80 and 160 MHz centers;
//     160 only in the blocks 36-64 (center 50) and 100-128 (center 114), with the primary inside the block;
//   * mtk_he160_decide: may this join offer 160 MHz (boot-arg, chip, HE pass, the AP's operation and HE capability, a
//     fallback block), with the reason when not;
//   * mtk_csa_find: a (extended) channel switch announcement in a beacon of the current AP;
//   * the fallback state (mtk_he160_fb): what blocks 160 MHz after a refusal, a firmware error, a channel switch or
//     early link losses, and for how long.
#ifndef MTK_HE160_H
#define MTK_HE160_H
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

enum { MTK_OPW_20 = 0, MTK_OPW_40 = 1, MTK_OPW_80 = 2, MTK_OPW_160 = 3 };   // = CMD_CBW_* and MTK_BW_*

// VHT Capabilities Information bits for 160 MHz (ours and the mask kept from the AP's in STA_REC_VHT)
#define MTK_VHT_CAP_WIDTH_160  0x00000004u      // Supported Channel Width Set = 1: 160 MHz (no 80+80)
#define MTK_VHT_CAP_WIDTH_MASK 0x0000000cu
#define MTK_VHT_CAP_SGI_160    0x00000040u

// A 160 MHz block of 5 GHz that the core joins: 36-64 (50) and 100-128 (114). 149-177 (163) is not taken: the 80 MHz
// center rule of the core puts every channel >= 149 at 155.
static inline int mtk_160_block_ok(uint8_t ch, uint8_t center) {
    if (center != 50 && center != 114) return 0;
    return ch >= center - 14 && ch <= center + 14 && ((ch - (center - 14)) % 4) == 0;
}

// The 80 MHz center the core uses for a 5 GHz primary (MtkJoin.cpp parseAp)
static inline uint8_t mtk_center80(uint8_t ch) {
    return ch >= 149 ? 155 : (uint8_t)(36 + ((ch - 36) / 16) * 16 + 6);
}

// Operating width of the BSS on primary ch from its elements; *c80 / *c160 the centers (0 when not that wide).
// VHT Operation first; without one, the VHT Operation Information of the HE Operation (B14). 80+80 counts as 80.
// R3 H5: with CCFS1 = 0 the 160 MHz center may be CCFS2 of the HT Operation (802.11-2020 9.4.2.56, HT Operation Information
// B13-B20) when the AP's VHT Capabilities say Extended NSS BW Support (B30-B31 != 0) - mac80211 ieee80211_chandef_vht_oper
// does the same for drivers with SUPPORTS_VHT_EXT_NSS_BW, which mt792x sets.
static inline uint8_t mtk_op_width5(const uint8_t *ie, uint32_t len, uint8_t ch, uint8_t *c80, uint8_t *c160) {
    int ht40 = 0, vhtW = -1, heW = -1;
    uint8_t f0 = 0, f1 = 0, h0 = 0, h1 = 0, ccfs2 = 0, extNss = 0;
    *c80 = *c160 = 0;
    for (const uint8_t *p = ie, *end = ie ? ie + len : ie; p && p + 2 <= end && p + 2 + p[1] <= end; p += 2 + p[1]) {
        const uint8_t *b = p + 2;
        if (p[0] == 61 && p[1] >= 2) {
            ht40 = (b[1] & 4) && ((b[1] & 3) == 1 || (b[1] & 3) == 3);
            if (p[1] >= 4) ccfs2 = (uint8_t)((b[2] >> 5) | ((b[3] & 0x1fu) << 3));
        } else if (p[0] == 191 && p[1] >= 4) {
            extNss = (uint8_t)(b[3] >> 6);
        } else if (p[0] == 192 && p[1] >= 3 && vhtW < 0) {
            vhtW = b[0]; f0 = b[1]; f1 = b[2];
        } else if (p[0] == 255 && p[1] >= 7 && b[0] == 36 && heW < 0) {
            uint32_t params = (uint32_t)b[1] | (uint32_t)b[2] << 8 | (uint32_t)b[3] << 16;
            if ((params & (1u << 14)) && p[1] >= 10) { heW = b[7]; h0 = b[8]; h1 = b[9]; }
        }
    }
    if (ch <= 14 || ch > 177) return ht40 && ch <= 14 ? MTK_OPW_40 : MTK_OPW_20;
    if (vhtW < 0 && heW >= 0) { vhtW = heW; f0 = h0; f1 = h1; }
    if (vhtW == 1 && !f1 && extNss) f1 = ccfs2;
    if (vhtW >= 1) {
        uint8_t ctr = 0;
        int d = (int)f1 - (int)f0;
        if (vhtW == 1 && f1 && (d == 8 || d == -8)) ctr = f1;
        else if (vhtW == 2 && f0) ctr = f0;                  // deprecated: CCFS0 is the 160 MHz center
        *c80 = mtk_center80(ch);
        if (ctr && mtk_160_block_ok(ch, ctr)) { *c160 = ctr; return MTK_OPW_160; }
        return MTK_OPW_80;
    }
    return ht40 ? MTK_OPW_40 : MTK_OPW_20;
}

// Why a join does (MTK_160_OK) or does not offer 160 MHz
enum {
    MTK_160_OK = 0,
    MTK_160_OFF,            // mtk160 is not 1
    MTK_160_NO_CHIP,        // the chip row says less than 160 MHz, or MtkMaxBw in Info.plist is below 80
    MTK_160_NO_HE,          // this pass is not HE (mtkhe off, HE blocked, VHT/HT retry, 2.4 GHz)
    MTK_160_AP_80,          // the AP operates below 160 MHz (or 80+80, or outside 36-64 / 100-128)
    MTK_160_AP_NO_CAP,      // the AP operates at 160 MHz but its HE PHY capabilities / 160 MHz RX map do not offer it
    MTK_160_AP_NO_VHT,      // no VHT Capabilities with a 160 MHz width set or Extended NSS BW from the AP
    MTK_160_BLOCKED,        // a fallback holds (mtk_he160_fb)
    MTK_160_REASONS
};

static inline const char *mtk_160_reason(int r) {
    static const char *n[MTK_160_REASONS] = {
        "160 MHz offered", "off (mtk160=0)", "chip / MtkMaxBw below 160 MHz", "not an HE join",
        "AP operates below 160 MHz", "AP lacks HE 160 MHz capability", "AP lacks VHT 160 MHz capability",
        "blocked after a fallback"};
    return r >= 0 && r < MTK_160_REASONS ? n[r] : "?";
}

// apVhtCap: the AP's VHT Capabilities Information (0 without the element); apHePhy0 / apRx160: its HE PHY byte 0 and RX 160 MHz
// map (MTK_HE_MAP_NONE / 0xffff when absent). The VHT side accepts the Supported Channel Width Set 1 or 2, or 0 with Extended NSS
// BW Support (B30-31) nonzero (an AP that does 160 MHz at reduced streams says it that way).
static inline int mtk_he160_decide(uint32_t arg, int chip160, int heJoin, uint8_t apOpW, uint32_t apVhtCap, uint8_t apHePhy0,
                                   uint16_t apRx160, int blocked) {
    if (arg != 1) return MTK_160_OFF;
    if (!chip160) return MTK_160_NO_CHIP;
    if (!heJoin) return MTK_160_NO_HE;
    if (apOpW != MTK_OPW_160) return MTK_160_AP_80;
    if (!(apHePhy0 & 0x08) || (apRx160 & 3) == 3) return MTK_160_AP_NO_CAP;
    if (!(apVhtCap & MTK_VHT_CAP_WIDTH_MASK) && !(apVhtCap >> 30)) return MTK_160_AP_NO_VHT;
    if (blocked) return MTK_160_BLOCKED;
    return MTK_160_OK;
}

// A Channel Switch Announcement (37: mode, new channel, count) or Extended CSA (60: mode, operating class, new channel,
// count) in a beacon's elements: 1 and *newCh / *count, else 0
static inline int mtk_csa_find(const uint8_t *ie, uint32_t len, uint8_t *newCh, uint8_t *count) {
    if (!ie) return 0;
    for (const uint8_t *p = ie, *end = ie + len; p + 2 <= end && p + 2 + p[1] <= end; p += 2 + p[1]) {
        if (p[0] == 37 && p[1] >= 3) { *newCh = p[3]; *count = p[4]; return 1; }
        if (p[0] == 60 && p[1] >= 4) { *newCh = p[4]; *count = p[5]; return 1; }
    }
    return 0;
}

// R3 H6 / ECSA: the band an Extended CSA operating class (802.11 Annex E, global classes) names: 0 unknown, 1 2.4 GHz,
// 2 5 GHz, 3 6 GHz. *bw gets the class width in MHz when known (0 else; 80+80 reports 160).
static inline int mtk_opclass_band(uint8_t oc, uint16_t *bw) {
    uint16_t w = 0;
    int band = 0;
    if (oc >= 81 && oc <= 84) { band = 1; w = oc == 84 ? 40 : 20; if (oc == 83) w = 40; }
    else if (oc >= 115 && oc <= 127) { band = 2; w = (oc == 115 || oc == 118 || oc == 121 || oc == 124 || oc == 125) ? 20 : 40; }
    else if (oc >= 128 && oc <= 130) { band = 2; w = oc == 128 ? 80 : 160; }
    else if (oc >= 131 && oc <= 137) { band = 3; static const uint16_t bws[] = {20, 40, 80, 160, 160, 0, 320}; w = bws[oc - 131]; }
    if (bw) *bw = w;
    return band;
}

// Like mtk_csa_find, plus the operating class of an Extended CSA (0 for a plain CSA, which stays in the band). 1 and the
// out values, else 0.
static inline int mtk_csa_find_ex(const uint8_t *ie, uint32_t len, uint8_t *newCh, uint8_t *count, uint8_t *opClass) {
    if (!ie) return 0;
    for (const uint8_t *p = ie, *end = ie + len; p + 2 <= end && p + 2 + p[1] <= end; p += 2 + p[1]) {
        if (p[0] == 37 && p[1] >= 3) { *newCh = p[3]; *count = p[4]; if (opClass) *opClass = 0; return 1; }
        if (p[0] == 60 && p[1] >= 4) { *newCh = p[4]; *count = p[5]; if (opClass) *opClass = p[3]; return 1; }
    }
    return 0;
}

// ---- fallback state ----------------------------------------------------------------------------------------------------
// Why 160 MHz is held off. A refusal by the AP holds it for that BSS only until the next driver start (the AP's answer
// will not change); a firmware error holds it for every BSS until the next start (the firmware does not take the records);
// a channel switch or two early losses of a 160 MHz link hold it for MTK_160_HOLD_MS (a DFS move, the radar may clear).
enum {
    MTK_160_FB_NONE = 0,
    MTK_160_FB_REFUSED,     // the AP refused the 160 MHz association request (or did not answer it)
    MTK_160_FB_MCU,         // the firmware refused the 160 MHz BSS_INFO / STA_REC
    MTK_160_FB_CSA,         // the AP announced a channel switch / its beacon left 160 MHz while we were on it
    MTK_160_FB_EARLY,       // two 160 MHz links in a row ended within MTK_160_EARLY_MS
    MTK_160_FB_REASONS
};
#define MTK_160_HOLD_MS  600000u    // 10 min
#define MTK_160_EARLY_MS 30000u     // a 160 MHz link lost within 30 s counts as an early loss

typedef struct {
    uint8_t why;                // MTK_160_FB_* of the hold in force (or the last one)
    uint8_t perm;               // held until the next start (MCU)
    uint8_t strikes;            // early losses in a row
    uint8_t refusedBssid[6];    // the AP that refused (REFUSED holds 160 MHz for it only)
    uint8_t refusedSet;
    uint32_t until;             // ms tick the timed hold ends (0 = no timed hold)
    uint32_t count[MTK_160_FB_REASONS];
} mtk_he160_fb;

static inline const char *mtk_160_fb_name(int w) {
    static const char *n[MTK_160_FB_REASONS] = {"none", "AP refused 160 MHz", "firmware refused 160 MHz records",
                                                "channel switch / width change", "early link losses at 160 MHz"};
    return w >= 0 && w < MTK_160_FB_REASONS ? n[w] : "?";
}

static inline int mtk_he160_bssid_eq(const uint8_t *a, const uint8_t *b) {
    for (int i = 0; i < 6; i++) if (a[i] != b[i]) return 0;
    return 1;
}

// Is 160 MHz held off for this BSS at time now (ms)?
static inline int mtk_he160_blocked(const mtk_he160_fb *f, const uint8_t bssid[6], uint32_t now) {
    if (f->perm) return 1;
    if (f->until && (int32_t)(now - f->until) < 0) return 1;
    if (f->refusedSet && mtk_he160_bssid_eq(f->refusedBssid, bssid)) return 1;
    return 0;
}

// Record a fallback. bssid is the AP's (REFUSED keeps it).
static inline void mtk_he160_fallback(mtk_he160_fb *f, int why, const uint8_t bssid[6], uint32_t now) {
    if (why <= MTK_160_FB_NONE || why >= MTK_160_FB_REASONS) return;
    f->why = (uint8_t)why;
    f->count[why]++;
    if (why == MTK_160_FB_MCU) f->perm = 1;
    else if (why == MTK_160_FB_REFUSED) {
        for (int i = 0; i < 6; i++) f->refusedBssid[i] = bssid[i];
        f->refusedSet = 1;
    } else {
        f->until = now + MTK_160_HOLD_MS;
        if (!f->until) f->until = 1;
    }
}

// A 160 MHz link ended (any reason except our own fallback) after upMs: two short ones in a row hold 160 MHz off.
// Returns 1 when that hold was just set.
static inline int mtk_he160_link_end(mtk_he160_fb *f, uint32_t upMs, const uint8_t bssid[6], uint32_t now) {
    if (upMs >= MTK_160_EARLY_MS) { f->strikes = 0; return 0; }
    if (++f->strikes < 2) return 0;
    f->strikes = 0;
    mtk_he160_fallback(f, MTK_160_FB_EARLY, bssid, now);
    return 1;
}

#ifdef __cplusplus
}
#endif

#endif
