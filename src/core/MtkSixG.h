// <wtl> project: wtlwireless | file: src/core/MtkSixG.h | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// M7 6G (O5.2b scan, O5.2d join): 6 GHz (Wi-Fi 6E) for the MT7925, behind boot-arg mtk6g (0 off = every frame and firmware
// message as before, 1 scan and show, 2 join allowed). Plain C, header only, no kernel calls: tests/mtk_sixg_test.c runs it.
//
// What is here, written from IEEE Std 802.11ax-2021 (9.4.2.249 HE Operation / 6 GHz Operation Information, 9.4.2.263 HE 6 GHz
// Band Capabilities, 26.17.2 6 GHz scanning / PSC), 802.11-2020 9.4.2.170 Reduced Neighbor Report, 9.4.2.241 RSNXE, and the
// firmware facts read from Linux mt76 (Copyright (C) MediaTek Inc., ISC; no code taken): mt7925_mcu_set_channel_domain
// (n_6ch after the 2.4 / 5 GHz channels), mt7925_mcu_hw_scan (band 3, 64 channels per request), mt7925_mac_fill_rx (RXD3
// CH_FREQ > 180 = 6 GHz, channel (v - 181) * 4 + 1), STA_REC_HE_6G (tag 0x17, {le16 capa, rsv[2]}), PHY_MODE_AX_6G
// (BSS_INFO basic phymode_ext bit 0), mt7925_init_he_caps (the 6 GHz band capabilities of the chip).
//   * the 6 GHz channels of a country (wireless-regdb, MtkRegDb.h: allow / NO-IR / DFS, EIRP, NO-OUTDOOR = LPI);
//   * what the firmware gets: regdb's flags, NO_IR also on the non-PSC channels (passive there, active probes on PSC only);
//   * which 6 GHz channels go into one scan request (<= 64 channels with 2.4 / 5 GHz; PSC first when they do not all fit);
//   * the band and primary channel of a received beacon (6 GHz has no DS Parameter Set and no HT Operation: the HE
//     Operation's 6 GHz Operation Information carries it), the AP's width and center, RNR entries pointing at 6 GHz APs;
//   * the join gate (mtk_six_join_check) with its reasons, and the hook struct the WPA3 code fills (mtk_six_sec);
//   * our HE 6 GHz Band Capabilities element and the STA_REC_HE_6G body.
#ifndef MTK_SIXG_H
#define MTK_SIXG_H
#include <stdint.h>
#include <string.h>
#include "MtkReg.h"

#ifdef __cplusplus
extern "C" {
#endif

// boot-arg mtk6g
enum { MTK_6G_OFF = 0, MTK_6G_SCAN = 1, MTK_6G_JOIN = 2 };
// boot-arg mtk6gopt (bits, default 0)
enum {
    MTK_6G_OPT_PROBE_IE   = 1u << 0,   // probe request elements for band 3 (UNI_SCAN_IE: rates, HE Cap, HE 6 GHz Band Cap)
    MTK_6G_OPT_RNR        = 1u << 1,   // RNR-guided scan: UNI_SCAN_BSSID per 6 GHz AP named in a 2.4 / 5 GHz beacon + RNR_SCAN
    MTK_6G_OPT_ACTIVE_ALL = 1u << 2,   // probe on every allowed 6 GHz channel, not only on PSC
    MTK_6G_OPT_PLATFORM   = 1u << 3,   // native: answer PLATFORM_CONFIG 0x216 with byte 0 = 1 (6 GHz platform)
    MTK_6G_OPT_EVERY_SCAN = 1u << 4,   // 6 GHz in every scan (default: front-end / user scans; with mtk6g=2 every scan)
    MTK_6G_OPT_NO160      = 1u << 6,   // M7 PMF: 6 GHz joins at 80 MHz at most (160 is otherwise taken where the AP runs it)
};

// M7 6G R3 (review R3-6g): boot-arg mtkr3, bits. Default 0 = the mt76-conform records of R3. Bits below 0x100 bring back
// one pre-R3 firmware record each (A/B tests, rollback without a kext change); 0x100 and up are opt-in alternatives.
enum {
    MTK_R3_OLD_RLM6G     = 1u << 0,    // K6: RLM on 6 GHz with ht_op_info / sco 0 (mt76: 4 / SCA-SCB as on 5 GHz)
    MTK_R3_OLD_BW160_6G  = 1u << 1,    // K2: 6 GHz at 160 MHz with HE_BASIC BW160 0xffff and HE_V2 BW160 0 (mt76: the maps)
    MTK_R3_OLD_SKU6G     = 1u << 2,    // K4: SKU band 3 for every odd channel 1-233 (117; mt76 chan_list_6ghz: 109)
    MTK_R3_OLD_AMPDU     = 1u << 3,    // M5: STA_REC_PHY ampdu = af | mm << 2 with the VHT exponent unmasked (mt76 FIELD_PREP)
    MTK_R3_OLD_HE6G_TLV  = 1u << 4,    // K3: 6 GHz STA_REC_VHT / STA_REC_HE_6G also when the AP sent no HE 6 GHz capabilities
    MTK_R3_NO_ASSOC_CAPS = 1u << 5,    // K3: 6 GHz STA records from the beacon only, not from the association response
    MTK_R3_OPMODE_NSS_M1 = 1u << 8,    // K1 opt-in: vht_opmode rx_nss as NSS - 1 (connac2 / mt7921; mt7925 sends NSS)
};

// STA_REC_STATE vht_opmode (mt7925_mcu_sta_state_v2_tlv): bandwidth | rx_nss << 4 (IEEE80211_OPMODE_NOTIF_RX_NSS_SHIFT).
// mt7925 puts link_sta->rx_nss there as is (1 = one stream, 2 = two); mt76_connac_mcu_sta_state (mt7921) puts rx_nss - 1.
static inline uint8_t mtk_vht_opmode(uint8_t bw, uint8_t nss, int nssMinus1) {
    if (nss < 1) nss = 1;
    return (uint8_t)((bw & 3u) | (uint8_t)((nssMinus1 ? nss - 1u : nss) << 4));
}

// STA_REC_PHY ampdu byte (mt7925_mcu_sta_phy_tlv): FIELD_PREP(IEEE80211_HT_AMPDU_PARM_FACTOR = 0x03, af) |
// FIELD_PREP(IEEE80211_HT_AMPDU_PARM_DENSITY = 0x1c, mm); max_ampdu_len keeps af whole (up to 7 from VHT / HE 6 GHz)
static inline uint8_t mtk_sta_phy_ampdu(uint8_t af, uint8_t mm) {
    return (uint8_t)((af & 3u) | ((mm & 7u) << 2));
}

// UNI_BSS_INFO_RLM sco (mt7925_mcu_bss_rlm_tlv, every band and width): control channel below the center SCA (1), above SCB
// (3), equal 0
static inline uint8_t mtk_rlm_sco(uint8_t ctl, uint8_t center) {
    return ctl < center ? 1 : ctl > center ? 3 : 0;
}

// The 6 GHz channels of the band-3 SKU table (mt7925_mcu_rate_txpower_band chan_list_6ghz): every odd number 1-233 except
// the 320 MHz centers 31, 63, ..., 191 and 223 / 231 (109 entries)
#define MTK_SIX_SKU_N 109u
static inline uint32_t mtk_six_sku_channels(uint8_t *out) {
    uint32_t n = 0;
    for (uint32_t c = 1; c <= 233; c += 2) {
        if (c == 223 || c == 231 || (c >= 31 && c <= 191 && (c - 31) % 32 == 0)) continue;
        out[n++] = (uint8_t)c;
    }
    return n;
}

// One UNI_SCAN_BSSID TLV (struct scan_bssid_tlv, 16 bytes): bssid, match_ch, match_ssid_ind, rcpi, match_short_ssid_ind.
// mt7925_mcu_hw_scan: the wildcard one (ff..ff, everything 0) normally; with SCAN_FUNC_RNR_SCAN one per co-located 6 GHz AP
// instead, its channel in match_ch and both SSID indices at MT7925_RNR_SCAN_MAX_BSSIDS (10 = match no SSID entry).
#define MTK_SCAN_RNR_MAX 10u
static inline uint32_t mtk_scan_bssid_tlv(uint8_t *w, const uint8_t *bssid, uint8_t matchCh) {
    memset(w, 0, 16);
    w[0] = 11; w[2] = 16;
    if (bssid) memcpy(w + 4, bssid, 6); else memset(w + 4, 0xff, 6);
    if (matchCh) { w[10] = matchCh; w[11] = MTK_SCAN_RNR_MAX; w[13] = MTK_SCAN_RNR_MAX; }
    return 16;
}

// ---- the element cache (512 bytes per BSS, MtkCoreApi.h MTK_BSS_IE_MAX: part of the core / native ABI) -----------------
// 6 GHz beacons often exceed 512 bytes (RNR, MBSSID, vendor elements), and HE Capabilities / Operation, HE 6 GHz Band
// Capabilities and RSNXE come late. Instead of cutting at 512, mtk_ie_fit drops whole elements of the least useful kinds
// until the rest fits, keeping the order: first vendor elements other than WPA / WMM (dd 00 50 f2 01/02), then Multiple BSSID
// (71), then RNR (201), then every element from the first one that no longer fits. RNR is read from the frame before it is
// cached (bssNoteFrame). Returns the bytes written (whole elements only; a malformed tail is dropped).
static inline int mtk_ie_drop_class(const uint8_t *e) {     // 0 keep, 1..3 drop order
    if (e[0] == 0xdd) {
        if (e[1] >= 4 && e[2] == 0x00 && e[3] == 0x50 && e[4] == 0xf2 && (e[5] == 1 || e[5] == 2)) return 0;
        return 1;
    }
    if (e[0] == 71) return 2;
    if (e[0] == 201) return 3;
    return 0;
}

static inline uint32_t mtk_ie_fit(const uint8_t *ie, uint32_t len, uint8_t *dst, uint32_t cap) {
    uint32_t whole = 0;                                     // bytes of the well-formed elements from the start
    while (whole + 2 <= len && whole + 2u + ie[whole + 1] <= len) whole += 2u + ie[whole + 1];
    if (whole <= cap) { memcpy(dst, ie, whole); return whole; }
    int dropUpTo = 0;
    uint32_t need = whole;
    for (int cls = 1; cls <= 3 && need > cap; cls++) {
        for (uint32_t o = 0; o < whole; o += 2u + ie[o + 1])
            if (mtk_ie_drop_class(ie + o) == cls) need -= 2u + ie[o + 1];
        dropUpTo = cls;
    }
    uint32_t n = 0;
    for (uint32_t o = 0; o < whole; o += 2u + ie[o + 1]) {
        int c = mtk_ie_drop_class(ie + o);
        if (c && c <= dropUpTo) continue;
        if (n + 2u + ie[o + 1] > cap) break;                // still too long: the elements from here on are left out
        memcpy(dst + n, ie + o, 2u + ie[o + 1]);
        n += 2u + ie[o + 1];
    }
    return n;
}

#define MTK_REG6_MAX_CH  MTK_REGDB6_NCH     // 59
#define MTK_SCAN_MAX_CH  64u                // UNI_SCAN_CHANNEL holds 64 channels
#define MTK_NIC_CAP_6G   0x18u              // MT_NIC_CAP_6G: data[0] != 0 = the chip has 6 GHz (has_6ghz)
#define MTK_STA_REC_HE_6G 0x17u             // STA_REC_HE_6G, 8 bytes
#define MTK_PHYMODE_EXT_AX_6G 0x01u         // UNI_BSS_INFO_BASIC phymode_ext (byte 30 of the TLV)
#define MTK_PHYMODE_6G   (0x01u | 0x10u | 0x20u | 0x80u)   // phymode for 6 GHz: A | AN | AC | AX_5G (mt76_connac_get_phy_mode)
#define MTK_FW_BAND_6G   3u                 // band byte of scan channels, RLM, ROC, SKU
enum { MTK_SIXB_2G = 0, MTK_SIXB_5G = 1, MTK_SIXB_6G = 2 };   // == MTK_CHAN_2G / 5G / 6G

// 6 GHz preferred scanning channels: 5, 21, ..., 229 (26.17.2.3.3; IO80211Family k6GHzPSC has the same 15)
static inline int mtk_six_is_psc(uint8_t ch) { return ch >= 5 && ch <= 229 && (ch - 5) % 16 == 0; }
static inline int mtk_six_valid_ch(uint8_t ch) { return ch >= 1 && ch <= 233 && (ch - 1) % 4 == 0; }

// ---- regulation --------------------------------------------------------------------------------------------------------

// The 6 GHz channels of country cc (ascending), flags MTK_REG_F_* per channel, the EIRP limit (dBm) and whether the band is
// indoor only (LPI). 0 channels when regdb is off (mtkregdb=0) or does not know the country: the old table has no 6 GHz,
// and without a rule nothing may be sent there. ch / flags hold MTK_REG6_MAX_CH entries; flags, dbm, lpi may be NULL.
static inline uint32_t mtk_reg6_channels(const char cc[2], int use_regdb, uint8_t *ch, uint32_t *flags, int8_t *dbm,
                                         uint8_t *lpi) {
    if (dbm) *dbm = 0;
    if (lpi) *lpi = 0;
    int idx = use_regdb ? mtk_reg_find(cc) : -1;
    if (idx < 0) return 0;
    const struct mtk_regdb6_pat *p = &mtk_regdb6_pats[mtk_regdb_pat6[idx]];
    uint32_t n = 0;
    for (uint32_t i = 0; i < MTK_REGDB6_NCH; i++) {
        if (!((p->allow >> i) & 1u)) continue;
        uint32_t f = 0;
        if ((p->noir >> i) & 1u) f |= MTK_REG_F_NO_IR;
        if ((p->radar >> i) & 1u) f |= MTK_REG_F_NO_IR | MTK_REG_F_RADAR;
        ch[n] = mtk_regdb6_ch[i];
        if (flags) flags[n] = f;
        n++;
    }
    if (n) {
        if (dbm) *dbm = p->dbm;
        if (lpi) *lpi = p->lpi;
    }
    return n;
}

// The flags the firmware's channel domain gets for a 6 GHz channel: regdb's, plus NO_IR on the non-PSC channels unless
// activeAll (mtk6gopt bit 2). The firmware probes only where a channel is not NO_IR, so this gives "active on PSC, passive
// elsewhere" (26.17.2.3.3) without a per-channel scan type in UNI_SCAN_CHANNEL.
static inline uint32_t mtk_six_fw_flags(uint8_t ch, uint32_t regFlags, int activeAll) {
    if (!activeAll && !mtk_six_is_psc(ch)) regFlags |= MTK_REG_F_NO_IR;
    return regFlags;
}

// Which 6 GHz channels go into a scan request that already holds n25 channels of 2.4 / 5 GHz: all when they fit into
// MTK_SCAN_MAX_CH, else the PSC ones first and then the others in order as long as there is room. out (ascending) holds
// n6 entries; returns how many were picked. *npsc (optional) = PSC channels among them.
static inline uint32_t mtk_six_scan_pick(uint32_t n25, const uint8_t *ch6, uint32_t n6, uint8_t *out, uint32_t *npsc) {
    uint32_t room = n25 >= MTK_SCAN_MAX_CH ? 0 : MTK_SCAN_MAX_CH - n25, k = 0, p = 0;
    uint8_t take[MTK_REG6_MAX_CH];
    memset(take, 0, sizeof(take));
    if (n6 > MTK_REG6_MAX_CH) n6 = MTK_REG6_MAX_CH;
    if (n6 <= room) {
        for (uint32_t i = 0; i < n6; i++) take[i] = 1;
    } else {
        for (uint32_t i = 0; i < n6 && k < room; i++) if (mtk_six_is_psc(ch6[i])) { take[i] = 1; k++; }
        for (uint32_t i = 0; i < n6 && k < room; i++) if (!take[i]) { take[i] = 1; k++; }
    }
    k = 0;
    for (uint32_t i = 0; i < n6; i++)
        if (take[i]) { out[k++] = ch6[i]; if (mtk_six_is_psc(ch6[i])) p++; }
    if (npsc) *npsc = p;
    return k;
}

// ---- received beacons --------------------------------------------------------------------------------------------------

// The 6 GHz Operation Information of an HE Operation element. b points at the extension id (36), len is the element length.
// out[0] primary, out[1] control (bits 0-1 width 0..3 = 20/40/80/160|80+80, bit 2 duplicate beacon, bits 3-5 regulatory
// info: 0 indoor AP = LPI, 1 standard power), out[2] CCFS0, out[3] CCFS1, out[4] minimum rate. 0 when absent.
static inline int mtk_he_op6g(const uint8_t *b, uint8_t len, uint8_t out[5]) {
    if (len < 7 || b[0] != 36) return 0;
    uint32_t params = (uint32_t)b[1] | (uint32_t)b[2] << 8 | (uint32_t)b[3] << 16;
    uint32_t o = 7;                                         // ext id, params(3), color(1), basic MCS(2)
    if (params & (1u << 14)) o += 3;                        // VHT Operation Information present
    if (params & (1u << 15)) o += 1;                        // Max Co-Hosted BSSID Indicator present
    if (!(params & (1u << 17)) || o + 5 > len) return 0;    // 6 GHz Operation Information present
    for (int i = 0; i < 5; i++) out[i] = b[o + (uint32_t)i];
    return 1;
}

// Find the 6 GHz Operation Information in the elements of a frame
static inline int mtk_six_find_op(const uint8_t *ie, uint32_t len, uint8_t op[5]) {
    for (const uint8_t *p = ie, *end = ie + len; p + 2 <= end && p + 2 + p[1] <= end; p += 2 + p[1])
        if (p[0] == 255 && p[1] >= 1 && p[2] == 36 && mtk_he_op6g(p + 2, p[1], op)) return 1;
    return 0;
}

// ---- R3 M2: the AP's 6 GHz power class and Transmit Power Envelope (802.11ax 9.4.2.160 / 11be) -----------------------
// Regulatory Info of the 6 GHz Operation Information (control bits 5:3): 0 indoor AP (LPI), 1 standard power (AFC), 2 very low
// power, 3 indoor enhanced, 4 indoor standard power. Diagnostics and a host-tested parser; the core does not cap its own
// transmit power with it (that needs a firmware command that has not been checked on hardware).
static inline const char *mtk_six_reg_name(uint8_t reg) {
    switch (reg) {
    case 0: return "LPI";
    case 1: return "SP";
    case 2: return "VLP";
    case 3: return "indoor-enhanced";
    case 4: return "indoor-SP";
    default: return "reserved";
    }
}

enum { MTK_TPE_LOCAL_EIRP = 0, MTK_TPE_LOCAL_PSD = 1, MTK_TPE_CLIENT_EIRP = 2, MTK_TPE_CLIENT_PSD = 3, MTK_TPE_MAX = 4 };

typedef struct {
    uint8_t have;              // 1 when this interpretation was in the frame
    uint8_t cat;               // category: 0 default, 1 subordinate
    uint8_t n;                 // values present: EIRP count + 1 (20, 40, 80, 160, 320), PSD 2^count (1..16)
    int8_t v[16];              // 0.5 dB units (EIRP dBm, PSD dBm/MHz); -128 for "no value"
} mtk_six_tpe;

// Elements 195 (Transmit Power Envelope): info byte = count (bits 2:0), interpretation (5:3), category (7:6). Fills t[0..3] by
// interpretation (the first of each kind wins); returns how many kinds were found. Bad counts and truncated elements are
// skipped.
static inline int mtk_six_tpe_find(const uint8_t *ie, uint32_t len, mtk_six_tpe t[MTK_TPE_MAX]) {
    int found = 0;
    for (int i = 0; i < MTK_TPE_MAX; i++) memset(&t[i], 0, sizeof(t[i]));
    for (const uint8_t *p = ie; p && p + 2 <= ie + len && p + 2 + p[1] <= ie + len; p += 2 + p[1]) {
        if (p[0] != 195 || p[1] < 2) continue;
        uint8_t info = p[2], cnt = info & 7, interp = (info >> 3) & 7, cat = info >> 6;
        if (interp >= MTK_TPE_MAX || t[interp].have) continue;
        uint32_t n = (interp & 1) ? (cnt <= 4 ? 1u << cnt : 0u) : (cnt <= 4 ? cnt + 1u : 0u);
        if (!n || p[1] < 1 + n) continue;
        t[interp].have = 1;
        t[interp].cat = cat;
        t[interp].n = (uint8_t)n;
        for (uint32_t k = 0; k < n; k++) t[interp].v[k] = (int8_t)p[3 + k];
        found++;
    }
    return found;
}

// The EIRP limit (0.5 dBm) the TPE sets for a channel width (MHz: 20..320); a shorter list applies its last value to the
// wider channels (mac80211 does the same). 127 (63.5 dBm) means no limit; returns 127 when there is no local EIRP element.
static inline int8_t mtk_six_tpe_eirp(const mtk_six_tpe t[MTK_TPE_MAX], uint16_t bw) {
    const mtk_six_tpe *e = &t[MTK_TPE_LOCAL_EIRP];
    if (!e->have || !e->n) return 127;
    uint32_t idx = bw >= 320 ? 4u : bw >= 160 ? 3u : bw >= 80 ? 2u : bw >= 40 ? 1u : 0u;
    if (idx >= e->n) idx = e->n - 1u;
    return e->v[idx];
}

// The more restrictive of the regulatory EIRP limit (dBm, whole dB) and the AP's TPE for this width, in whole dBm
static inline int mtk_six_eirp_limit_dbm(int regDbm, const mtk_six_tpe t[MTK_TPE_MAX], uint16_t bw) {
    int8_t e = mtk_six_tpe_eirp(t, bw);
    if (e == 127) return regDbm;
    int tpe = e >= 0 ? e / 2 : -((-e + 1) / 2);   // round toward the lower limit
    return tpe < regDbm ? tpe : regDbm;
}

// The RX channel byte (RXD3 bits 15:8): > 180 is a 6 GHz channel, (v - 181) * 4 + 1 (mt7925_mac_fill_rx); 0 when it is not
static inline uint8_t mtk_six_rx_ch(uint8_t v) {
    if (v <= 180) return 0;
    uint32_t c = ((uint32_t)v - 181u) * 4u + 1u;
    return c <= 233 ? (uint8_t)c : 0;
}

// Band and primary channel of a beacon / probe response. The elements decide: DS Parameter Set (3) or HT Operation (61)
// give 2.4 GHz (1-14) or 5 GHz; an HE Operation with 6 GHz Operation Information and neither of those gives 6 GHz and its
// primary. Without any of them the RX channel byte may say 6 GHz (a beacon whose HE Operation was cut by the 512-byte cache).
// Returns 1 and *band / *ch (MTK_SIXB_*), 0 when the channel stays unknown (the caller keeps what it had).
static inline int mtk_six_frame_band(const uint8_t *ie, uint32_t len, uint8_t rxChByte, uint8_t *band, uint8_t *ch) {
    uint8_t ds = 0, ht = 0, op[5];
    for (const uint8_t *p = ie, *end = ie + len; p + 2 <= end && p + 2 + p[1] <= end; p += 2 + p[1]) {
        if (p[0] == 3 && p[1] >= 1) ds = p[2];
        else if (p[0] == 61 && p[1] >= 1) ht = p[2];
    }
    uint8_t c = ds ? ds : ht;
    if (c) { *ch = c; *band = c <= 14 ? MTK_SIXB_2G : MTK_SIXB_5G; return 1; }
    if (mtk_six_find_op(ie, len, op) && mtk_six_valid_ch(op[0])) { *ch = op[0]; *band = MTK_SIXB_6G; return 1; }
    uint8_t r = mtk_six_rx_ch(rxChByte);
    if (r) { *ch = r; *band = MTK_SIXB_6G; return 1; }
    return 0;
}

// The 6 GHz block of width bw (0..3) that holds the primary: its center channel (6 GHz blocks are fixed, 802.11ax-2021 E.1:
// a w MHz block starts at 1 + k * (w / 5)). 0 for an invalid primary or a block past channel 233.
static inline uint8_t mtk_six_center(uint8_t prim, uint8_t bw) {
    if (!mtk_six_valid_ch(prim) || bw > 3) return 0;
    if (bw == 0) return prim;
    uint32_t w = 20u << bw, span = w / 5u;
    uint32_t c = ((uint32_t)(prim - 1) / span) * span + 1u + w / 10u - 2u;
    return c + w / 10u - 2u <= 233u ? (uint8_t)c : 0;
}

// The AP's 6 GHz operation: primary, width (0..3 = 20/40/80/160), center (of the 160 at 160), regulatory info (bits 3-5).
// Width 3: 160 when |CCFS1 - CCFS0| == 8 (center CCFS1, 802.11ax-2021 9.4.2.249); M7 PMF: also when CCFS1 is 0 and CCFS0 is
// the 160 MHz center of the primary's block (draft-era APs put the 160 center in CCFS0); else (80+80, malformed) 80 around
// CCFS0. 0 when the element has no 6 GHz Operation Information.
static inline int mtk_six_op(const uint8_t *ie, uint32_t len, uint8_t *prim, uint8_t *bw, uint8_t *center, uint8_t *reg) {
    uint8_t op[5];
    if (!mtk_six_find_op(ie, len, op) || !mtk_six_valid_ch(op[0])) return 0;
    uint8_t w = op[1] & 3, c = op[2];
    if (w == 3) {
        int d = (int)op[3] - (int)op[2];
        if (op[3] && (d == 8 || d == -8)) c = op[3];
        else if (!op[3] && op[2] && op[2] == mtk_six_center(op[0], 3)) c = op[2];
        else w = 2;
    }
    if (w == 0) c = op[0];
    *prim = op[0];
    *bw = w;
    *center = c;
    if (reg) *reg = (uint8_t)((op[1] >> 3) & 7);
    return 1;
}

// Narrow a 6 GHz width to maxBw (0..3) around the primary: the 20 MHz channels of a w MHz block span w / 5 channel numbers,
// block k starts at 1 + k * (w / 5) and its center is start + w / 10 - 2
static inline void mtk_six_narrow(uint8_t prim, uint8_t *bw, uint8_t *center, uint8_t maxBw) {
    while (*bw > maxBw) {
        (*bw)--;
        if (*bw == 0) { *center = prim; break; }
        uint32_t w = 20u << *bw, span = w / 5u;
        *center = (uint8_t)(((uint32_t)(prim - 1) / span) * span + 1u + w / 10u - 2u);
    }
}

// M7 PMF: the widest 6 GHz width (0..3) a join may use. chipMax = MtkChip maxBw (3 = 160 capable), plistMax = MtkMaxBw
// from Info.plist (0..2; 2 = "up to 80" is the default and, as on 5 GHz with mtk160, does not hold 160 back: only 0 / 1
// narrow), hold = 160 refused once (six160Hold), no160 = mtk6gopt MTK_6G_OPT_NO160. *why: MTK_SIXW_* for MtkHe160.
enum { MTK_SIXW_OK = 0, MTK_SIXW_CHIP, MTK_SIXW_HOLD, MTK_SIXW_OPT, MTK_SIXW_PLIST, MTK_SIXW_AP };
static inline uint8_t mtk_six_max_bw(uint8_t chipMax, uint8_t plistMax, int hold, int no160, int *why) {
    uint8_t m = 3;
    int r = MTK_SIXW_OK;
    if (chipMax < 3) { m = 2; r = MTK_SIXW_CHIP; }
    else if (no160) { m = 2; r = MTK_SIXW_OPT; }
    else if (hold) { m = 2; r = MTK_SIXW_HOLD; }
    if (plistMax < 2 && plistMax < m) { m = plistMax; r = MTK_SIXW_PLIST; }
    if (why) *why = r;
    return m;
}

static inline const char *mtk_six_w_name(int why) {
    switch (why) {
    case MTK_SIXW_OK: return "160 allowed";
    case MTK_SIXW_CHIP: return "chip max 80";
    case MTK_SIXW_HOLD: return "160 refused once, 80 until restart";
    case MTK_SIXW_OPT: return "mtk6gopt 0x40 (no 160)";
    case MTK_SIXW_PLIST: return "MtkMaxBw below 80";
    case MTK_SIXW_AP: return "AP HE capabilities without 160 MHz";
    default: return "?";
    }
}

// R3 K2: may a 6 GHz link use 160 MHz with this AP's HE capabilities? Channel Width Set B3 (160 MHz in the 5 / 6 GHz band,
// 802.11ax-2021 9.4.2.248.3, the same bit mt76 / mac80211 read as HE_PHY_CAP0_CHANNEL_WIDTH_SET_160MHZ_IN_5G) and a RX HE-MCS
// map for 160 MHz with at least one stream. heOk = the AP sent HE Capabilities.
static inline int mtk_six_ap_160(int heOk, uint8_t phy0, uint16_t rx160) {
    return heOk && (phy0 & 0x08u) && (rx160 & 3u) != 3u;
}

// Is the center consistent with the primary and width (the primary lies in the block)? 1 yes.
static inline int mtk_six_block_ok(uint8_t prim, uint8_t bw, uint8_t center) {
    if (!mtk_six_valid_ch(prim)) return 0;
    if (bw == 0) return center == prim;
    uint32_t w = 20u << bw, span = w / 5u;
    uint32_t want = ((uint32_t)(prim - 1) / span) * span + 1u + w / 10u - 2u;
    return center == want && want + w / 10u - 2u <= 233u;   // the top 20 MHz channel of the block exists
}

// ---- Reduced Neighbor Report (element 201): 6 GHz APs a 2.4 / 5 GHz AP announces --------------------------------------
struct mtk_rnr_ap {
    uint8_t bssid[6];
    uint8_t ch, opclass, has_bssid;
};

// Neighbor AP Information fields: TBTT Information Header (bits 0-1 field type, 4-7 count - 1, 8-15 info length), operating
// class, channel, then count TBTT Information fields of that length (offset 1 byte, then the BSSID when the length is >= 7).
// Only 6 GHz operating classes 131-137 are taken. Returns the number written (at most max).
static inline uint32_t mtk_rnr_6g(const uint8_t *ie, uint32_t len, struct mtk_rnr_ap *out, uint32_t max) {
    uint32_t n = 0;
    for (const uint8_t *e = ie, *end = ie + len; e + 2 <= end && e + 2 + e[1] <= end; e += 2 + e[1]) {
        if (e[0] != 201) continue;
        const uint8_t *p = e + 2, *pe = e + 2 + e[1];
        while (p + 4 <= pe) {
            uint16_t hdr = (uint16_t)(p[0] | p[1] << 8);
            uint32_t cnt = ((hdr >> 4) & 0xfu) + 1u, il = hdr >> 8;
            uint8_t oc = p[2], ch = p[3];
            p += 4;
            if ((hdr & 3) != 0 || il == 0 || p + cnt * il > pe) break;   // unknown field type or truncated: stop here
            for (uint32_t k = 0; k < cnt; k++, p += il) {
                if (oc < 131 || oc > 137 || !mtk_six_valid_ch(ch) || n >= max) continue;
                struct mtk_rnr_ap *a = &out[n++];
                memset(a, 0, sizeof(*a));
                a->ch = ch;
                a->opclass = oc;
                if (il >= 7) { memcpy(a->bssid, p + 1, 6); a->has_bssid = 1; }
            }
        }
    }
    return n;
}

// RSNXE (element 244): bit 5 of the first octet = SAE hash-to-element (802.11-2020 9.4.2.241)
static inline int mtk_rsnxe_h2e(const uint8_t *ie, uint32_t len) {
    for (const uint8_t *p = ie, *end = ie + len; p + 2 <= end && p + 2 + p[1] <= end; p += 2 + p[1])
        if (p[0] == 244 && p[1] >= 1) return (p[2] >> 5) & 1;
    return 0;
}

// ---- join gate ---------------------------------------------------------------------------------------------------------

// What the WPA3-SAE code offers a 6 GHz join. When SAE is disabled, the core's secSixCaps() fills zero and
// mtk6g=2 refuses with "needs SAE". The SAE track sets the members it implements (see track-M7-6G.md, integration).
struct mtk_six_sec {
    uint8_t sae;        // SAE authentication (algorithm 3) with AKM 8 in RSN and the 4-way handshake on its PMK
    uint8_t h2e;        // hash-to-element (status 126 commit, RSNXE bit 5 sent); mandatory on 6 GHz (26.17.2.4)
    uint8_t pmf;        // MFPC + MFPR in our RSN, IGTK from message 3 installed (BIP-CMAC-128), protected deauth handled
    uint8_t password;   // the join request carries the SAE password (not only a PSK-derived PMK)
};

enum {
    MTK_6GW_OK = 0,
    MTK_6GW_OFF,            // mtk6g=0
    MTK_6GW_SCAN_ONLY,      // mtk6g=1: shown, never joined
    MTK_6GW_NO_HW,          // the firmware says no 6 GHz (NIC capability) or the chip has none
    MTK_6GW_NO_DOMAIN,      // the channel is not allowed in the country
    MTK_6GW_NO_HE,          // 6 GHz is HE only: the firmware does not report HE
    MTK_6GW_NO_RSN,         // open / WPA2-only AP on 6 GHz (802.11ax 12.12.2: not allowed there)
    MTK_6GW_AP_NO_SAE,      // the AP does not offer AKM 8 (SAE) - OWE / 802.1X are not supported here
    MTK_6GW_AP_NO_MFP,      // the AP does not require PMF (MFPR), which 6 GHz needs
    MTK_6GW_NEEDS_SAE,      // SAE is not enabled
    MTK_6GW_NEEDS_H2E,      // SAE without hash-to-element
    MTK_6GW_NEEDS_PMF,      // no PMF / IGTK yet
    MTK_6GW_NO_PASSWORD,    // the request has no SAE password
    MTK_6GW_AP_NO_H2E,      // the AP's RSNXE lacks SAE hash-to-element (802.11ax: required on 6 GHz)
    MTK_6GW_AP_NO_HE,       // R3 K3: no usable HE Capabilities from the AP (absent, or no HE-MCS for <= 80 MHz)
    MTK_6GW_FW_REFUSED,     // R3 M3: the firmware refused the 6 GHz records twice in a row at <= 80 MHz (until restart)
    MTK_6GW_COUNT
};

static inline const char *mtk_six_why_name(int w) {
    static const char *n[MTK_6GW_COUNT] = {
        "ok", "off (mtk6g=0)", "scan only (mtk6g=1)", "no 6 GHz in the firmware", "channel not allowed in the country",
        "needs HE (firmware without HE)", "6 GHz AP without RSN", "AP offers no SAE (AKM 8)", "AP does not require PMF",
        "needs SAE", "needs SAE hash-to-element", "needs PMF (IGTK/BIP)", "needs the SAE password",
        "AP without SAE hash-to-element", "AP without usable HE capabilities",
        "firmware refused 6 GHz records (until restart)"};
    return w >= 0 && w < MTK_6GW_COUNT ? n[w] : "?";
}

// May the core join this 6 GHz BSS? mode = mtk6g, hw = the firmware has 6 GHz, inDomain = its channel is in the country's
// 6 GHz list, he = HE joins possible (chip + firmware), apRsn / apAkm (MTK_AKM_* bits) / apMfpr from its RSN element,
// apH2e = RSNXE H2E bit (logged; SAE-H2E is ours to require), sec = what the WPA3 code offers (NULL = nothing).
// MTK_AKM_SAE is the bit MtkSupp.c sets for AKM 8 / 9; 2 here keeps this header free of MtkUserApi.h.
#define MTK_SIX_AKM_SAE 2u
static inline int mtk_six_join_check(uint32_t mode, int hw, int inDomain, int he, int apRsn, uint8_t apAkm, int apMfpr,
                                     const struct mtk_six_sec *sec) {
    if (mode == MTK_6G_OFF) return MTK_6GW_OFF;
    if (mode < MTK_6G_JOIN) return MTK_6GW_SCAN_ONLY;
    if (!hw) return MTK_6GW_NO_HW;
    if (!inDomain) return MTK_6GW_NO_DOMAIN;
    if (!he) return MTK_6GW_NO_HE;
    if (!apRsn) return MTK_6GW_NO_RSN;
    if (!(apAkm & MTK_SIX_AKM_SAE)) return MTK_6GW_AP_NO_SAE;
    if (!apMfpr) return MTK_6GW_AP_NO_MFP;
    if (!sec || !sec->sae) return MTK_6GW_NEEDS_SAE;
    if (!sec->h2e) return MTK_6GW_NEEDS_H2E;
    if (!sec->pmf) return MTK_6GW_NEEDS_PMF;
    if (!sec->password) return MTK_6GW_NO_PASSWORD;
    return MTK_6GW_OK;
}

// ---- our elements / firmware TLVs --------------------------------------------------------------------------------------

// HE 6 GHz Band Capabilities Information (9.4.2.263): min MPDU start spacing bits 0-2, max A-MPDU length exponent 3-5, max
// MPDU length 6-7, SM power save 9-10, RX / TX antenna pattern consistency 12 / 13. Ours mirror our HT / VHT element:
// no density restriction, 1 MB A-MPDU (exponent 7), MPDU 3895 (0), SM PS disabled (3), both antenna patterns consistent
// (mt7925_init_he_caps sets the two, the density of its HT cap and 1 MB).
#define MTK_HE6G_CAPA_OWN ((uint16_t)((0u << 0) | (7u << 3) | (0u << 6) | (3u << 9) | (1u << 12) | (1u << 13)))
#define MTK_HE6G_IE_LEN 5u

static inline uint32_t mtk_he6g_cap_ie(uint8_t *p, uint16_t capa) {
    p[0] = 255; p[1] = 3; p[2] = 59;
    p[3] = (uint8_t)capa; p[4] = (uint8_t)(capa >> 8);
    return MTK_HE6G_IE_LEN;
}

// The AP's HE 6 GHz Band Capabilities, 0 when absent
static inline uint16_t mtk_he6g_parse(const uint8_t *ie, uint32_t len) {
    for (const uint8_t *p = ie, *end = ie + len; p + 2 <= end && p + 2 + p[1] <= end; p += 2 + p[1])
        if (p[0] == 255 && p[1] >= 3 && p[2] == 59) return (uint16_t)(p[3] | p[4] << 8);
    return 0;
}

// STA_REC_PHY ampdu byte from the AP's HE 6 GHz capabilities: factor (bits 0-1) | density << 2, and the max_ampdu_len byte
// (mt7925_mcu_sta_phy_tlv: af / mm from he_6ghz_capa when present)
static inline void mtk_he6g_ampdu(uint16_t capa, uint8_t *ampdu, uint8_t *maxLen) {
    uint8_t af = (uint8_t)((capa >> 3) & 7), mm = (uint8_t)(capa & 7);
    *ampdu = (uint8_t)((af & 3) | (mm << 2));
    *maxLen = af;
}

// Body of STA_REC_HE_6G (t points at the 8-byte TLV; tag and length are the caller's): the AP's capa as it sent it
static inline void mtk_he6g_fill_sta(uint8_t *t, uint16_t apCapa) {
    t[4] = (uint8_t)apCapa; t[5] = (uint8_t)(apCapa >> 8);
    t[6] = t[7] = 0;
}

// Probe request elements for band 3 (UNI_SCAN_IE, mtk6gopt bit 0): OFDM rates, HE Capabilities (caller), HE 6 GHz Band Cap
static inline uint32_t mtk_six_rates_ie(uint8_t *p) {
    static const uint8_t r[8] = {0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c};
    p[0] = 1; p[1] = 8;
    memcpy(p + 2, r, 8);
    return 10;
}

#ifdef __cplusplus
}
#endif

#endif
