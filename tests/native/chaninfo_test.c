// <wtl> project: wtlwireless | file: tests/native/chaninfo_test.c | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// M7 6G: MtkChanInfo.h. The 0x1c1 block (apple80211ChannelInfo, 0xc86 bytes) and SUPPORTED_CHANNELS for CH (2.4 + 5 + 6 GHz)
// and US (95 channels, beyond the old 64), byte for byte; 6 GHz chanspecs decode to flag 0x2000 the way the Family does.
#include "../../src/native/MtkChanInfo.h"
#include <stdio.h>

static int fails, checks;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c); } } while (0)

static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint16_t rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }

// the list the core hands out (coreChannels2): 2.4, 5, 6 GHz, passive / dfs from the domain
static uint32_t domain(const char *cc, int six, struct mtk_ci_chan *l) {
    uint8_t ch[64]; uint32_t fl[64], n2, n = mtk_reg_channels(cc, 1, ch, fl, &n2, NULL), k = 0;
    for (uint32_t i = 0; i < n; i++) {
        l[k].band = i < n2 ? MTK_SIXB_2G : MTK_SIXB_5G;
        l[k].chan = ch[i];
        l[k].passive = (fl[i] & MTK_REG_F_NO_IR) != 0;
        l[k].dfs = (fl[i] & MTK_REG_F_RADAR) != 0;
        k++;
    }
    if (six) {
        uint8_t c6[MTK_REG6_MAX_CH]; uint32_t f6[MTK_REG6_MAX_CH];
        uint32_t n6 = mtk_reg6_channels(cc, 1, c6, f6, NULL, NULL);
        for (uint32_t i = 0; i < n6; i++) {
            uint32_t f = mtk_six_fw_flags(c6[i], f6[i], 0);
            l[k].band = MTK_SIXB_6G;
            l[k].chan = c6[i];
            l[k].passive = (f & MTK_REG_F_NO_IR) != 0;
            l[k].dfs = (f & MTK_REG_F_RADAR) != 0;
            k++;
        }
    }
    return k;
}

int main(void) {
    static uint8_t info[MTK_CHINFO_SIZE], sup[MTK_SUPCH_BYTES(MTK_SUPCH_MAX)];
    struct mtk_ci_chan l[MTK_SUPCH_MAX];

    // CH with 6 GHz: 13 + 24 + 24 = 61 entries
    uint32_t n = domain("CH", 1, l);
    CHECK(n == 61);
    CHECK(mtkChInfoBuild(info, l, n, "CH", 1) == 61);
    CHECK(rd16(info + 0xc80) == 61 && info[0xc82] == 'C' && info[0xc83] == 'H' && info[0xc84] == 0 && info[0xc85] == 1);
    // entry 0: channel 1, 2.4 GHz 20 MHz chanspec 0x1001, active
    CHECK(rd16(info + 0) == 0x1001 && info[6] == 1 && info[7] == 0 && !info[2] && !info[3] && !info[4] && !info[5]);
    // 36: 0xd024 active; 52: passive + radar
    int i36 = -1, i52 = -1, i37 = -1, i33 = -1;
    for (uint32_t i = 0; i < n; i++) {
        uint16_t cs = rd16(info + 8 * i);
        if (cs == 0xd024) i36 = (int)i;
        if (cs == 0xd034) i52 = (int)i;
        if (cs == 0x5025) i37 = (int)i;
        if (cs == 0x5021) i33 = (int)i;
    }
    CHECK(i36 >= 0 && info[8 * i36 + 6] == 36 && info[8 * i36 + 7] == 0);
    CHECK(i52 >= 0 && info[8 * i52 + 6] == 52 && info[8 * i52 + 7] == 3);
    // 6 GHz 37 (PSC) active, 33 passive (PSC-only probing), both 0x5000 | ch: the Family's flag 0x2000
    CHECK(i37 >= 0 && info[8 * i37 + 6] == 37 && info[8 * i37 + 7] == 0 && (mtkAppleChanFlags(0x5025) & 0x2000));
    CHECK(i33 >= 0 && info[8 * i33 + 7] == 1);
    for (uint32_t i = n; i < MTK_CHINFO_MAX; i++) CHECK(rd16(info + 8 * i) == 0 && info[8 * i + 6] == 0);
    // without 6 GHz in the country: no 6 GHz entries, byte 0xc85 = 0
    n = domain("CH", 0, l);
    CHECK(mtkChInfoBuild(info, l, n, "CH", 0) == 37 && info[0xc85] == 0);
    // out-of-range numbers are skipped (the Family's walk would stop at them)
    struct mtk_ci_chan bad[3] = {{MTK_SIXB_2G, 15, 0, 0}, {MTK_SIXB_6G, 233, 0, 0}, {MTK_SIXB_6G, 0, 0, 0}};
    CHECK(mtkChInfoBuild(info, bad, 3, "US", 1) == 1 && rd16(info) == (0x5000 | 233));

    // SUPPORTED_CHANNELS: CH with 6 GHz
    n = domain("CH", 1, l);
    CHECK(mtkSupChannels(sup, l, n, 1) == 61 && rd32(sup) == 1 && rd32(sup + 4) == 61);
    CHECK(rd32(sup + 8) == 1 && rd32(sup + 12) == 1 && rd32(sup + 16) == (0x8 | 0x2 | 0x80));
    uint32_t k6 = 0, k6a = 0;
    for (uint32_t i = 0; i < 61; i++) {
        uint32_t f = rd32(sup + 8 + 12 * i + 8), c = rd32(sup + 8 + 12 * i + 4);
        if (f & 0x2000) {
            k6++;
            CHECK((f & ~0x80u) == (0x2000 | 0x2));
            if (f & 0x80) { k6a++; CHECK(mtk_six_is_psc((uint8_t)c)); }
        } else {
            CHECK(f & 0x80);                       // 2.4 / 5 GHz as before: 0x80 on every channel (DFS included)
        }
    }
    CHECK(k6 == 24 && k6a == 6);
    // without allow6 the 6 GHz entries are left out: exactly the old list
    CHECK(mtkSupChannels(sup, l, n, 0) == 37);
    // US: 11 + 25 + 59 = 95 entries, beyond the old 64 (the 25G332 buffer holds 400)
    n = domain("US", 1, l);
    CHECK(n == 95 && mtkSupChannels(sup, l, n, 1) == 95 && MTK_SUPCH_BYTES(95) <= 0x12d8);
    CHECK(rd32(sup + 8 + 12 * 94 + 4) == 233 && rd32(sup + 8 + 12 * 94 + 8) == (0x2000 | 0x2));   // NO-IR: no 0x80
    CHECK(mtkChInfoBuild(info, l, n, "US", 1) == 95 && info[0xc85] == 1);

    printf("chaninfo_test: %d checks, %d failed\n", checks, fails);
    return fails ? 1 : 0;
}
