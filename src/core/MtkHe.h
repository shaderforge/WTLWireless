// <wtl> project: wtlwireless | file: src/core/MtkHe.h | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// Z1b: 802.11ax (HE) for station joins, behind boot-arg mtkhe (default 0 = off, the join is byte for byte what it was).
// Plain C, header only, no kernel calls, so tests/mtk_he_test.c runs every byte this builds on the host.
//
// What is here, written from IEEE Std 802.11ax-2021 (9.4.2.248 HE Capabilities, 9.4.2.249 HE Operation, 27.5 rates):
//   * the AP's HE Capabilities (element 255, extension 35) and HE Operation (255 / 36), parsed from its beacon;
//   * our HE Capabilities element for the association request, deliberately small: no TWT, no UL MU-MIMO / OFDMA RA,
//     no beamformer or beamformee, no PPE thresholds (Nominal Packet Padding 16 us instead), HE-MCS 0-11 on two streams
//     up to 80 MHz, LDPC, RX STBC <= 80 MHz;
//   * the firmware TLVs the MT7925 needs for an HE link. Tag numbers and struct layouts are facts read from Linux mt76
//     (mt76_connac_mcu.h: UNI_BSS_INFO_BSS_COLOR = 4, UNI_BSS_INFO_HE_BASIC = 5, struct bss_info_uni_he,
//     struct bss_info_uni_bss_color, STA_REC_HE_V2 = 0x19, struct sta_rec_he_v2, PHY_MODE_AX_24G / _5G, PHY_TYPE_HE_INDEX;
//     mt7925/mcu.c mt7925_mcu_bss_he_tlv, mt7925_mcu_bss_color_tlv, mt7925_mcu_get_nic_capability; Copyright (C) MediaTek
//     Inc., ISC); no code was taken from there;
//   * HE data rates (MCS 0-11, 20/40/80/160 MHz) and the TX status decode for the HE PPDU types (connac2/3 TXS mode 8-11).
// M7 O5.2a (boot-arg mtk160, MtkHe160.h): 160 MHz on 5 GHz. The AP's <= 160 MHz HE-MCS maps, our element with the 160 MHz
// channel width bit and maps (28 bytes), and the BW160 maps in HE_BASIC / HE_V2 (mt7925_mcu_bss_he_tlv,
// mt7925_mcu_sta_he_tlv). Without w160 every byte is what Z1b sent.
#ifndef MTK_HE_H
#define MTK_HE_H
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    MTK_HE_EID = 255,                   // Element ID Extension
    MTK_HE_EXT_CAP = 35,                // HE Capabilities
    MTK_HE_EXT_OP = 36,                 // HE Operation
    MTK_HE_CAP_MIN = 1 + 6 + 11 + 4,    // ext id, MAC caps, PHY caps, the <= 80 MHz RX / TX HE-MCS maps
    MTK_HE_OP_MIN = 1 + 3 + 1 + 2,      // ext id, HE Operation Parameters, BSS Color Information, Basic HE-MCS And NSS Set
    MTK_HE_CAP_IE_LEN = 2 + MTK_HE_CAP_MIN,   // the element we send: 24 bytes
    MTK_HE_CAP_IE_LEN160 = MTK_HE_CAP_IE_LEN + 4,   // with the <= 160 MHz RX / TX maps (mtk160): 28 bytes
    MTK_HE_PHY0_160_5G = 0x08,          // PHY Capabilities B3: 160 MHz in the 5 GHz band
};

// boot-arg mtkhe: 0 off, 1 HE joins and the 11ax capability bit for macOS, 2 HE joins only (no capability bit: macOS keeps
// showing 11ac, and AWDL keeps announcing a non-HE peer, see docs in track-Z1b)
enum { MTK_HE_OFF = 0, MTK_HE_ON = 1, MTK_HE_INFRA_ONLY = 2 };

// firmware TLVs (mt76_connac_mcu.h)
enum {
    MTK_HE_BSS_TAG_COLOR = 4, MTK_HE_BSS_COLOR_LEN = 8,     // struct bss_info_uni_bss_color
    MTK_HE_BSS_TAG_BASIC = 5, MTK_HE_BSS_BASIC_LEN = 16,    // struct bss_info_uni_he
    MTK_HE_STA_TAG_V2 = 0x19, MTK_HE_STA_V2_LEN = 28,       // struct sta_rec_he_v2
    MTK_HE_PHYMODE_AX_24G = 0x40, MTK_HE_PHYMODE_AX_5G = 0x80,   // UNI_BSS_INFO_BASIC phymode
    MTK_HE_PHY_TYPE_BIT = 0x40,         // STA_REC_PHY phy_type: BIT(PHY_TYPE_HE_INDEX)
    MTK_HE_PKT_EXT_16US = 2,            // sta_rec_he_v2.pkt_ext: Nominal Packet Padding 16 us
    MTK_HE_PE_DURATION = 4,             // DEFAULT_HE_PE_DURATION
    MTK_HE_RTS_THRES = 1023,            // DEFAULT_HE_DURATION_RTS_THRES
    MTK_HE_NIC_CAP_PHY = 8,             // MT_NIC_CAP_PHY; its byte 11 is "he" (struct mt7925_mcu_phy_cap)
    MTK_HE_NIC_CAP_PHY_HE = 11,
};

#define MTK_HE_MAP_NONE 0xffffu         // HE-MCS map: no stream
#define MTK_HE_FW_UNKNOWN 0xff          // the firmware's PHY capability did not say

// What the AP's beacon says
typedef struct {
    uint8_t cap, op;                    // elements seen
    uint8_t mac[6], phy[11];            // HE MAC / PHY Capabilities Information
    uint16_t rx80, tx80;                // Supported HE-MCS And NSS Set, <= 80 MHz
    uint16_t rx160, tx160;              // the 160 MHz maps (present when phy[0] has B3), else MTK_HE_MAP_NONE
    uint32_t op_params;                 // HE Operation Parameters (24 bits)
    uint8_t color_info;                 // BSS Color Information: color 5:0, partial 6, disabled 7
    uint16_t basic_mcs;                 // Basic HE-MCS And NSS Set
} mtk_he_ap;

// What we offer
typedef struct {
    uint8_t band5;                      // 1 = 5 GHz, 0 = 2.4 GHz
    uint8_t wide;                       // 5 GHz: 40 and 80 MHz, 2.4 GHz: 40 MHz
    uint8_t nss;                        // 1 or 2
    uint8_t w160;                       // M7 O5.2a: also 160 MHz (5 GHz, wide); 0 = the Z1b element byte for byte
} mtk_he_own;

static inline uint16_t mtk_he_le16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static inline void mtk_he_put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }

// Walk the elements; a truncated element ends the walk (as parseAp does). Returns o->cap.
static inline int mtk_he_parse(const uint8_t *ie, uint32_t len, mtk_he_ap *o) {
    memset(o, 0, sizeof(*o));
    o->rx80 = o->tx80 = o->basic_mcs = MTK_HE_MAP_NONE;
    o->rx160 = o->tx160 = MTK_HE_MAP_NONE;
    if (!ie) return 0;
    for (const uint8_t *e = ie, *end = ie + len; e + 2 <= end && e + 2 + e[1] <= end; e += 2 + e[1]) {
        if (e[0] != MTK_HE_EID || e[1] < 1) continue;
        const uint8_t *b = e + 3;       // after the extension id
        if (e[2] == MTK_HE_EXT_CAP && e[1] >= MTK_HE_CAP_MIN && !o->cap) {
            o->cap = 1;
            memcpy(o->mac, b, 6);
            memcpy(o->phy, b + 6, 11);
            o->rx80 = mtk_he_le16(b + 17);
            o->tx80 = mtk_he_le16(b + 19);
            if ((o->phy[0] & MTK_HE_PHY0_160_5G) && e[1] >= MTK_HE_CAP_MIN + 4) {   // the 160 MHz maps follow
                o->rx160 = mtk_he_le16(b + 21);
                o->tx160 = mtk_he_le16(b + 23);
            }
        } else if (e[2] == MTK_HE_EXT_OP && e[1] >= MTK_HE_OP_MIN && !o->op) {
            o->op = 1;
            o->op_params = (uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16;
            o->color_info = b[3];
            o->basic_mcs = mtk_he_le16(b + 4);
        }
    }
    return o->cap;
}

// Our map: MCS 0-11 (value 2) on one or two streams, the rest not supported (3)
static inline uint16_t mtk_he_own_map(uint8_t nss) { return nss >= 2 ? 0xfffa : 0xfffe; }

// Per stream: 3 = none, else the smaller of the two (0 = MCS 0-7, 1 = 0-9, 2 = 0-11)
static inline uint16_t mtk_he_map_and(uint16_t a, uint16_t b) {
    uint16_t r = 0;
    for (int s = 0; s < 8; s++) {
        uint16_t x = (a >> (2 * s)) & 3, y = (b >> (2 * s)) & 3;
        r |= (uint16_t)((x == 3 || y == 3 ? 3 : (x < y ? x : y)) << (2 * s));
    }
    return r;
}

// Highest MCS of stream 1 in a map, 0xff when the map has no stream
static inline uint8_t mtk_he_max_mcs(uint16_t map) {
    static const uint8_t top[4] = {7, 9, 11, 0xff};
    return top[map & 3];
}

// Streams a map supports (leading streams that are not 3)
static inline uint8_t mtk_he_map_nss(uint16_t map) {
    uint8_t n = 0;
    while (n < 8 && ((map >> (2 * n)) & 3) != 3) n++;
    return n;
}

// The HE Capabilities element of the association request. Writes MTK_HE_CAP_IE_LEN bytes (MTK_HE_CAP_IE_LEN160 with w160 on
// 5 GHz), returns that.
static inline uint32_t mtk_he_cap_ie(uint8_t *p, const mtk_he_own *own) {
    const int w160 = own->w160 && own->band5 && own->wide;
    const uint32_t len = w160 ? MTK_HE_CAP_IE_LEN160 : MTK_HE_CAP_IE_LEN;
    memset(p, 0, len);
    p[0] = MTK_HE_EID;
    p[1] = (uint8_t)(len - 2);
    p[2] = MTK_HE_EXT_CAP;
    uint8_t *mac = p + 3, *phy = p + 9;
    (void)mac;                          // MAC caps all zero: no +HTC-HE, no TWT, no fragmentation, no BSR / OM / UL MU
    if (own->wide) phy[0] = own->band5 ? 0x04 : 0x02;   // Channel Width Set B2: 40/80 MHz in 5 GHz, B1: 40 MHz in 2.4 GHz
    phy[1] = 0x20;                      // LDPC Coding In Payload
    phy[2] = 0x08;                      // STBC Rx <= 80 MHz (no Tx STBC, no UL MU-MIMO)
    phy[9] = (uint8_t)(MTK_HE_PKT_EXT_16US << 6);   // Nominal Packet Padding 16 us (PPE Thresholds Present stays 0)
    uint16_t m = mtk_he_own_map(own->nss);
    mtk_he_put16(p + 20, m);            // Rx HE-MCS Map <= 80 MHz
    mtk_he_put16(p + 22, m);            // Tx HE-MCS Map <= 80 MHz
    if (w160) {
        phy[0] |= MTK_HE_PHY0_160_5G;   // B3: 160 MHz in 5 GHz (no 80+80, B4 stays 0)
        mtk_he_put16(p + 24, m);        // Rx HE-MCS Map 160 MHz: the same 2SS MCS 0-11 (mt7925_init_he_caps)
        mtk_he_put16(p + 26, m);        // Tx HE-MCS Map 160 MHz
    }
    return len;
}

// Body of UNI_BSS_INFO_HE_BASIC (t points at the TLV, tag and length are the caller's): TXOP duration RTS threshold and
// default PE duration from the AP's HE Operation (falling back to 1023 / 4 when absent or zero), plus our TX map per
// width; ownTx160 is MTK_HE_MAP_NONE unless the link is 160 MHz (mtk160).
static inline void mtk_he_fill_bss_basic(uint8_t *t, const mtk_he_ap *ap, uint16_t ownTx80, uint16_t ownTx160) {
    uint16_t rts = (ap && ap->op) ? (uint16_t)((ap->op_params >> 4) & 0x3ffu) : 0;
    uint8_t pe = (ap && ap->op) ? (uint8_t)(ap->op_params & 0x7u) : 0;
    mtk_he_put16(t + 4, rts ? rts : (uint16_t)MTK_HE_RTS_THRES);
    t[6] = pe ? pe : (uint8_t)MTK_HE_PE_DURATION;
    t[7] = 0;                           // su_disable
    mtk_he_put16(t + 8, ownTx80);       // max_nss_mcs[BW80]
    mtk_he_put16(t + 10, ownTx160);     // BW160: MTK_HE_MAP_NONE (not offered) below 160 MHz
    mtk_he_put16(t + 12, MTK_HE_MAP_NONE);   // BW8080: not offered
}

// Body of UNI_BSS_INFO_BSS_COLOR: the AP's colour, unless its HE Operation says it is disabled
static inline void mtk_he_fill_bss_color(uint8_t *t, const mtk_he_ap *ap) {
    uint8_t color = ap->op ? (uint8_t)(ap->color_info & 0x3f) : 0;
    t[4] = (ap->op && !(ap->color_info & 0x80) && color) ? 1 : 0;
    t[5] = color;
}

// Body of STA_REC_HE_V2 for the AP: its capabilities as it sent them, its RX map limited to what we transmit. w160: the link
// is 160 MHz, max_nss_mcs[BW160] = the AP's RX 160 map limited to ours (mt7925_mcu_sta_he_tlv for IEEE80211_STA_RX_BW_160)
static inline void mtk_he_fill_sta_v2(uint8_t *t, const mtk_he_ap *ap, uint16_t ownTx80, int w160) {
    memcpy(t + 4, ap->mac, 6);
    memcpy(t + 10, ap->phy, 11);
    t[21] = MTK_HE_PKT_EXT_16US;
    mtk_he_put16(t + 22, mtk_he_map_and(ap->rx80, ownTx80));   // max_nss_mcs[BW80]
    mtk_he_put16(t + 24, w160 ? mtk_he_map_and(ap->rx160, ownTx80) : 0);   // BW160: zero below 160 MHz (as Linux leaves it)
    mtk_he_put16(t + 26, 0);            // BW8080: never (no 80+80)
}

// Is an HE join allowed for this target? Every HE path of the core hangs off this (and off arg for the parse).
static inline int mtk_he_join_allowed(uint32_t arg, int chipHe, uint8_t fwHe, int blocked, uint8_t ch, int he24, int apHe,
                                      int htPass) {
    if (arg != MTK_HE_ON && arg != MTK_HE_INFRA_ONLY) return 0;
    if (!chipHe || fwHe == 0 || blocked || !apHe || !htPass) return 0;
    if (ch == 0 || (ch <= 14 && !he24)) return 0;
    return 1;
}

// May the front end announce 11ax to macOS (capability bit 143)? Decided once, at firmware load.
static inline int mtk_he_advertise(uint32_t arg, int chipHe, uint8_t fwHe) {
    return arg == MTK_HE_ON && chipHe && fwHe != 0;
}

// kbit/s; bw 0/1/2/3 = 20/40/80/160 MHz, gi 0/1/2 = 0.8/1.6/3.2 us (symbol 12.8 us + GI)
// HE SU data rates, one stream, 0.8 us GI, in 100 kbit/s (802.11ax-2021 27.5: 242 / 484 / 996 / 2x996-tone RU)
static inline uint32_t mtk_he_kbps(uint8_t mcs, uint8_t nss, uint8_t bw, uint8_t gi) {
    static const uint16_t mtk_he_rate20[12] = {86, 172, 258, 344, 516, 688, 774, 860, 1032, 1147, 1290, 1434};
    static const uint16_t mtk_he_rate40[12] = {172, 344, 516, 688, 1032, 1376, 1549, 1721, 2065, 2294, 2581, 2868};
    static const uint16_t mtk_he_rate80[12] = {360, 721, 1081, 1441, 2162, 2882, 3243, 3603, 4324, 4804, 5404, 6004};
    static const uint16_t mtk_he_rate160[12] = {721, 1441, 2162, 2882, 4324, 5765, 6485, 7206, 8647, 9608, 10809, 12010};
    if (mcs > 11) mcs = 11;
    const uint16_t *t = bw >= 3 ? mtk_he_rate160 : bw == 2 ? mtk_he_rate80 : bw == 1 ? mtk_he_rate40 : mtk_he_rate20;
    uint32_t r = (uint32_t)t[mcs] * 100u * (nss ? nss : 1);
    static const uint32_t sym[3] = {136, 144, 160};
    return gi <= 2 ? r * 136u / sym[gi] : r;
}

// TXS0 rate word (bits 13:0): mode 9:6 (8 HE SU, 9 HE EXT SU, 10 HE TB, 11 HE MU), STBC 13, NSS 12:10, MCS 5:0.
// 1 and *mcs / *nss when it is an HE rate, else 0.
static inline int mtk_he_txs_rate(uint32_t txs0, uint8_t *mcs, uint8_t *nss) {
    uint32_t r = txs0 & 0x3fff, mode = (r >> 6) & 0xf;
    if (mode < 8 || mode > 11) return 0;
    uint8_t n = (uint8_t)(((r >> 10) & 7) + 1);
    if ((r & (1u << 13)) && n > 1) n >>= 1;
    uint8_t m = (uint8_t)(r & 0xf);
    *mcs = m > 11 ? 11 : m;
    *nss = n;
    return 1;
}

#ifdef __cplusplus
}
#endif

#endif
