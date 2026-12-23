// <wtl> project: wtlwireless | file: src/native/MtkChanspec6g.h | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// M7-O5 prototype (not wired into the kext yet): the chanspec of a scanned BSS for all three bands and up to 160 MHz,
// as IO80211Family 25G332 decodes it (ChanSpecConvToApple80211Channel 0xffffff800219e0ee, IO80211_getBandForChanSpec
// 0xffffff800219e8e3): bits 0-7 center channel, 8-10 control sideband, 11-13 width (2 = 20, 3 = 40, 4 = 80, 5 = 160,
// 6 = 80+80), 14-15 band (0 = 2.4 GHz, 1 = 6 GHz, 3 = 5 GHz). The Family's flags for such a chanspec: 2.4 GHz 0x8,
// 5 GHz 0x10 (+0x100 for channels 52-144), 6 GHz 0x2000; 20 MHz 0x2, 40 MHz 0x4 (+0x200 sideband 0), 80 MHz 0x400,
// 160 / 80+80 0x800.
// Width sources (802.11-2020 / 802.11ax-2021): HT Operation (61) secondary offset, VHT Operation (192) width + CCFS0/1,
// HE Operation (255/36) with its 6 GHz Operation Information (control bits 0-1: 0 = 20, 1 = 40, 2 = 80, 3 = 160/80+80;
// CCFS0 = center of the primary 80 (or of the BSS below 160), CCFS1 = center of the 160 when |CCFS1 - CCFS0| == 8).
// A 6 GHz beacon carries neither DS Parameter Set nor HT/VHT Operation: the primary channel comes from the 6 GHz info.
#ifndef MTK_CHANSPEC6G_H
#define MTK_CHANSPEC6G_H
#include <stdint.h>

enum { MTK_CS6_BAND_2G = 0, MTK_CS6_BAND_6G = 1, MTK_CS6_BAND_5G = 3 };
#define MTK_CS6_BW(w) ((uint16_t)((w) << 11))          // 2 = 20, 3 = 40, 4 = 80, 5 = 160

// 6 GHz preferred scanning channels (IO80211Family k6GHzPSC 0xffffff80023af760: 5, 21, ..., 229)
static inline int mtkIs6gPsc(uint8_t ch) { return ch >= 5 && ch <= 229 && (ch - 5) % 16 == 0; }

// The 6 GHz Operation Information of an HE Operation element (body after the element id/length), 0 when absent.
// out[0] primary, out[1] control, out[2] CCFS0, out[3] CCFS1
static inline int mtkHeOp6g(const uint8_t *b, uint8_t len, uint8_t out[4]) {
    if (len < 7 || b[0] != 36) return 0;
    uint32_t params = (uint32_t)b[1] | (uint32_t)b[2] << 8 | (uint32_t)b[3] << 16;
    uint32_t o = 7;                                         // ext id, params(3), color(1), basic MCS(2)
    if (params & (1u << 14)) o += 3;                         // VHT Operation Information present
    if (params & (1u << 15)) o += 1;                         // Max Co-Hosted BSSID Indicator present
    if (!(params & (1u << 17)) || o + 5 > len) return 0;     // 6 GHz Operation Information present
    for (int i = 0; i < 4; i++) out[i] = b[o + (uint32_t)i];
    return 1;
}

// 20 MHz block start of a center channel cs of width w MHz, for the sideband: primary = center - w/10 + 2 + 4 * sb
static inline uint16_t mtkCs6(uint8_t band, uint8_t primary, uint8_t center, unsigned wMhz) {
    unsigned wcode = wMhz >= 160 ? 5 : wMhz >= 80 ? 4 : wMhz >= 40 ? 3 : 2;
    if (wcode == 2) return (uint16_t)(primary | MTK_CS6_BW(2) | (band << 14));
    int lo = (int)center - (int)(wMhz / 10) + 2;              // lowest primary of the block
    int sb = ((int)primary - lo) / 4;
    if (sb < 0 || sb >= (int)(wMhz / 20) || ((int)primary - lo) % 4) return (uint16_t)(primary | MTK_CS6_BW(2) | (band << 14));
    return (uint16_t)(center | (sb << 8) | MTK_CS6_BW(wcode) | (band << 14));
}

// band: MTK_CS6_BAND_*; ch: primary from DS/HT (2.4/5 GHz) or 0 (6 GHz, taken from the HE Operation); maxMhz caps the width.
static inline uint16_t mtkChanspecEx(uint8_t band, uint8_t ch, const uint8_t *ie, uint32_t len, unsigned maxMhz) {
    int ht40 = 0, above = 0, vhtW = -1, has6g = 0;
    uint8_t c0 = 0, c1 = 0, op6[4] = {0, 0, 0, 0};
    for (const uint8_t *p = ie, *end = ie + len; p + 2 <= end && p + 2 + p[1] <= end; p += 2 + p[1]) {
        if (p[0] == 61 && p[1] >= 2) {
            uint8_t op = p[3];
            if ((op & 4) && ((op & 3) == 1 || (op & 3) == 3)) { ht40 = 1; above = (op & 3) == 1; }
        } else if (p[0] == 192 && p[1] >= 3) {
            vhtW = p[2]; c0 = p[3]; c1 = p[4];
        } else if (p[0] == 255 && p[1] >= 1 && p[2] == 36) {
            has6g = mtkHeOp6g(p + 2, p[1], op6);
        }
    }
    if (band == MTK_CS6_BAND_6G) {
        if (!has6g) return ch ? (uint16_t)(ch | MTK_CS6_BW(2) | (MTK_CS6_BAND_6G << 14)) : 0;
        uint8_t prim = op6[0], ctl = op6[1] & 3, f0 = op6[2], f1 = op6[3];
        unsigned w = ctl == 0 ? 20 : ctl == 1 ? 40 : ctl == 2 ? 80 : 160;
        uint8_t center = f0;
        if (ctl == 3) {
            int d = (int)f1 - (int)f0;
            if (f1 && (d == 8 || d == -8)) center = f1;     // 160: CCFS1 is the 160 center
            else w = 80;                                    // 80+80 (or malformed): use the primary 80
        }
        while (w > maxMhz && w > 20) {                      // narrow to the block holding the primary
            w /= 2;
            center = (uint8_t)(((prim - 1) / (w / 5)) * (w / 5) + 1 + (w / 10) - 2);
        }
        return mtkCs6(MTK_CS6_BAND_6G, prim, center, w);
    }
    if (band == MTK_CS6_BAND_5G && vhtW >= 1 && maxMhz >= 80) {
        uint8_t center80 = c0;
        int d = (int)c1 - (int)c0;
        if (maxMhz >= 160 && ((vhtW == 1 && c1 && (d == 8 || d == -8)) || vhtW == 2)) {
            uint16_t cs = mtkCs6(MTK_CS6_BAND_5G, ch, vhtW == 2 ? c0 : c1, 160);
            if (((cs >> 11) & 7) == 5) return cs;
        }
        if (vhtW == 2) center80 = (uint8_t)(ch < c0 ? c0 - 8 : c0 + 8);   // deprecated width 2: c0 is the 160 center
        uint16_t cs = mtkCs6(MTK_CS6_BAND_5G, ch, center80, 80);
        if (((cs >> 11) & 7) == 4) return cs;
    }
    if (ht40 && maxMhz >= 40) {
        uint8_t center = above ? (uint8_t)(ch + 2) : (uint8_t)(ch - 2);
        uint16_t cs = mtkCs6(band, ch, center, 40);
        if (((cs >> 11) & 7) == 3) return cs;
    }
    return (uint16_t)(ch | MTK_CS6_BW(2) | (band << 14));
}

// apple80211_channel flags for a chanspec, the same way ChanSpecConvToApple80211Channel builds them
static inline uint32_t mtkAppleChanFlags(uint16_t cs) {
    uint32_t f;
    unsigned band = cs >> 14, w = (cs >> 11) & 7;
    if (cs <= 0x3fff) f = 0x8;
    else if (band == 1) f = 0x2000;
    else if (band == 3) {                                   // DFS 0x100 for primaries 52-144 (ChanSpecGetPrimaryChannel)
        static const unsigned wm[8] = {0, 0, 20, 40, 80, 160, 160, 0};
        unsigned prim = wm[w] > 20 ? (cs & 0xff) - wm[w] / 10 + 2 + 4 * ((cs >> 8) & 7) : (cs & 0xff);
        f = 0x10 | (prim >= 52 && prim <= 144 ? 0x100u : 0u);
    } else f = 0;
    if (w == 5 || w == 6) f |= 0x800;
    else if (w == 3) f |= ((cs & 0x700) == 0) ? 0x204 : 0x4;
    else if (w == 4) f |= 0x400;
    else f |= 0x2;
    return f;
}

// One entry of apple80211ChannelInfo (GET 0x1c1, 0xc86 bytes; WCLConfigManager::loadChannelInfo copies it to
// WCLDeviceConfiguration+4): +0 u16 chanspec, +2..5 per-channel bytes (Apple fills them from four firmware tables; zero),
// +6 u8 channel number, +7 u8 flags (bit 1 = radar/DFS: isDFSChannel; bit 0 = passive as AppleBCMWLANCore sets it).
// The header after 400 entries: +0xc80 u16 count, +0xc82 country (2 chars), +0xc84 u8, +0xc85 u8 "6E in this country"
// (WCLConfigManager::getCOUNTRY_BAND_SUPPORT answers 7 instead of 3 when set).
#define MTK_CHINFO_SIZE 0xc86u
#define MTK_CHINFO_MAX  400u
static inline void mtkChInfoPut(uint8_t *info, uint32_t i, uint16_t cs, uint8_t ch, uint8_t flags) {
    uint8_t *e = info + 8 * i;
    e[0] = (uint8_t)cs; e[1] = (uint8_t)(cs >> 8);
    e[2] = e[3] = e[4] = e[5] = 0;
    e[6] = ch; e[7] = flags;
}
#endif
