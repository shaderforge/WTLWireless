// <wtl> project: wtlwireless | file: tests/native/chanspec6g_test.c | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// M7-O5: mtkChanspecEx (6 GHz from the HE Operation 6 GHz info, 160 MHz on 5 and 6 GHz) against the decoder of
// IO80211Family 25G332: primary = center - width/10 + 2 + 4 * sideband, band = bits 14-15 (1 = 6 GHz, 3 = 5 GHz), flags
// as ChanSpecConvToApple80211Channel writes them.
#include "../../src/native/MtkChanspec6g.h"
#include <stdio.h>

static int fails;
static unsigned primary(uint16_t cs) {
    static const unsigned w[] = { 5, 10, 20, 40, 80, 160, 160, 0 };
    unsigned bw = (cs >> 11) & 7, c = cs & 0xff;
    if (w[bw] <= 20) return c;
    return c - w[bw] / 10 + 2 + 4 * ((cs >> 8) & 7);
}
static void check(const char *name, uint8_t band, uint8_t ch, const uint8_t *ie, uint32_t len, unsigned maxMhz,
                  unsigned bw, unsigned center, unsigned prim, uint32_t flags) {
    uint16_t cs = mtkChanspecEx(band, ch, ie, len, maxMhz);
    uint32_t f = mtkAppleChanFlags(cs);
    int ok = ((cs >> 11) & 7) == bw && (cs & 0xff) == center && primary(cs) == prim && (cs >> 14) == band && f == flags;
    printf("%s %-26s -> cs 0x%04x bw %u center %3u primary %3u flags 0x%04x\n", ok ? "ok  " : "FAIL", name, cs,
           (cs >> 11) & 7, cs & 0xff, primary(cs), f);
    if (!ok) fails++;
}

int main(void) {
    // HE Operation with 6 GHz Operation Information: params bit 17 set (byte 3 of the body = 0x02), color, MCS, then
    // primary, control, CCFS0, CCFS1, min rate
    const uint8_t he6_160[] = { 255, 12, 36, 0x00, 0x00, 0x02, 0x01, 0xfc, 0xff, 37, 3, 39, 47, 6 };   // 160 @ 47, prim 37
    const uint8_t he6_80[]  = { 255, 12, 36, 0x00, 0x00, 0x02, 0x01, 0xfc, 0xff, 5, 2, 7, 0, 6 };      // 80 @ 7, prim 5
    const uint8_t he6_20[]  = { 255, 12, 36, 0x00, 0x00, 0x02, 0x01, 0xfc, 0xff, 85, 0, 85, 0, 6 };
    const uint8_t he6_vht[] = { 255, 15, 36, 0x00, 0x40, 0x02, 0x01, 0xfc, 0xff, 1, 0, 0, 21, 3, 23, 15, 6 };  // VHT info first
    const uint8_t he6_8080[] = { 255, 12, 36, 0x00, 0x00, 0x02, 0x01, 0xfc, 0xff, 37, 3, 39, 103, 6 };  // 80+80: use 80
    const uint8_t heNo6[]   = { 255, 7, 36, 0x00, 0x00, 0x00, 0x01, 0xfc, 0xff };
    const uint8_t vht160[]  = { 61, 22, 0, 0x05, [24] = 192, 5, 1, 42, 50, 0, 0 };       // 160 @ 50 (new style)
    const uint8_t vht160o[] = { 61, 22, 0, 0x05, [24] = 192, 5, 2, 114, 0, 0, 0 };       // deprecated width 2, 160 @ 114
    const uint8_t vht80[]   = { 61, 22, 0, 0x05, [24] = 192, 5, 1, 42, 0, 0, 0 };
    const uint8_t ht40[]    = { 61, 22, 36, 0x05, [24] = 0 };

    check("6G 160 prim 37", 1, 0, he6_160, sizeof(he6_160), 160, 5, 47, 37, 0x2800);
    check("6G 160 capped to 80", 1, 0, he6_160, sizeof(he6_160), 80, 4, 39, 37, 0x2400);
    check("6G 160 capped to 20", 1, 0, he6_160, sizeof(he6_160), 20, 2, 37, 37, 0x2002);
    check("6G 80 prim 5 (PSC)", 1, 0, he6_80, sizeof(he6_80), 160, 4, 7, 5, 0x2400);
    check("6G 20 prim 85", 1, 0, he6_20, sizeof(he6_20), 160, 2, 85, 85, 0x2002);
    check("6G with VHT info", 1, 0, he6_vht, sizeof(he6_vht), 160, 5, 15, 21, 0x2800);
    check("6G 80+80 -> 80", 1, 0, he6_8080, sizeof(he6_8080), 160, 4, 39, 37, 0x2400);
    check("6G no 6G info, ch 33", 1, 33, heNo6, sizeof(heNo6), 160, 2, 33, 33, 0x2002);
    check("5G 160 @50 prim 36", 3, 36, vht160, sizeof(vht160), 160, 5, 50, 36, 0x0810);
    check("5G 160 @50 prim 56 (DFS)", 3, 56, vht160, sizeof(vht160), 160, 5, 50, 56, 0x0910);
    check("5G 160 capped to 80", 3, 40, vht160, sizeof(vht160), 80, 4, 42, 40, 0x0410);
    check("5G 160 old @114 prim 100", 3, 100, vht160o, sizeof(vht160o), 160, 5, 114, 100, 0x0910);
    check("5G 160 old capped prim 124", 3, 124, vht160o, sizeof(vht160o), 80, 4, 122, 124, 0x0510);
    check("5G 80 @42 prim 40", 3, 40, vht80, sizeof(vht80), 160, 4, 42, 40, 0x0410);
    check("5G HT40 above 36", 3, 36, ht40, sizeof(ht40), 160, 3, 38, 36, 0x0214);
    check("2G 20 ch 6", 0, 6, ht40, 0, 160, 2, 6, 6, 0x000a);
    int psc = 0;
    for (unsigned c = 1; c <= 233; c += 4) psc += mtkIs6gPsc((uint8_t)c);
    if (psc != 15 || !mtkIs6gPsc(5) || !mtkIs6gPsc(229) || mtkIs6gPsc(1)) { printf("FAIL psc %d\n", psc); fails++; }
    else printf("ok   PSC count %d (5..229 step 16; CH/EU U-NII-5: 5 21 37 53 69 85)\n", psc);
    uint8_t info[MTK_CHINFO_SIZE] = {0};
    mtkChInfoPut(info, 0, 0x5025, 37, 0);
    if (info[0] != 0x25 || info[1] != 0x50 || info[6] != 37) { printf("FAIL chinfo\n"); fails++; }
    // R3 M4: an invalid primary in the 6 GHz Operation Information falls back to the given channel at 20 MHz (no underflow)
    {
        uint8_t b0[] = {255, 12, 36, 0x00, 0x00, 0x02, 0x01, 0xfc, 0xff, 0, 1, 3, 0, 6};
        uint16_t cs = mtkChanspecEx(MTK_CS6_BAND_6G, 37, b0, sizeof(b0), 20);
        uint16_t cs0 = mtkChanspecEx(MTK_CS6_BAND_6G, 0, b0, sizeof(b0), 160);
        if (cs != (37 | MTK_CS6_BW(2) | (MTK_CS6_BAND_6G << 14)) || cs0 != 0) { printf("FAIL prim 0: %04x %04x\n", cs, cs0); fails++; }
        else printf("ok   primary 0 -> fallback %04x / %04x\n", cs, cs0);
        // the draft 160 form (CCFS0 = 160 center, CCFS1 0) as the core joins it: 160 around 47
        uint8_t b1[] = {255, 12, 36, 0x00, 0x00, 0x02, 0x01, 0xfc, 0xff, 37, 3, 47, 0, 6};
        cs = mtkChanspecEx(MTK_CS6_BAND_6G, 0, b1, sizeof(b1), 160);
        if (cs != (uint16_t)(47 | (1 << 8) | MTK_CS6_BW(5) | (MTK_CS6_BAND_6G << 14))) { printf("FAIL draft 160: %04x\n", cs); fails++; }
        else printf("ok   draft 160 form -> %04x\n", cs);
        // a CCFS0 off the primary's block: the block around the primary (80 @ 39 for primary 37)
        uint8_t b2[] = {255, 12, 36, 0x00, 0x00, 0x02, 0x01, 0xfc, 0xff, 37, 2, 55, 0, 6};
        cs = mtkChanspecEx(MTK_CS6_BAND_6G, 0, b2, sizeof(b2), 160);
        if (cs != (uint16_t)(39 | (1 << 8) | MTK_CS6_BW(4) | (MTK_CS6_BAND_6G << 14))) { printf("FAIL off block: %04x\n", cs); fails++; }
        else printf("ok   CCFS off the block -> %04x\n", cs);
    }
    printf("%s\n", fails ? "chanspec6g: FAILED" : "chanspec6g: all ok");
    return fails ? 1 : 0;
}
