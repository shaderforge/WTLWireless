// <wtl> project: wtlwireless | file: tests/mtk_he160_test.c | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// Host test for M7 O5.2a (160 MHz on 5 GHz, boot-arg mtk160): the operating width of a BSS from HT / VHT / HE Operation,
// the join decision and its reasons, CSA detection, the fallback holds, our HE element with 160 MHz byte for byte (and the
// Z1b element unchanged without it), the BW160 maps of HE_BASIC / HE_V2, HE160 / VHT160 rates, and that the AWDL home
// decision stays on the primary channel (not the 160 MHz center).
#include "../src/core/MtkHe.h"
#include "../src/core/MtkHe160.h"
#include "../src/core/MtkAwdlLink.h"
#include <stdio.h>
#include <stdlib.h>

static int checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); exit(1); } } while (0)

static uint8_t w5(const uint8_t *ie, uint32_t len, uint8_t ch, uint8_t *c80, uint8_t *c160) {
    return mtk_op_width5(ie, len, ch, c80, c160);
}

int main(void) {
    uint8_t c80, c160;
    // --- width from the Operation elements
    static const uint8_t vht160[]  = {61, 22, 36, 0x05, [24] = 192, 5, 1, 42, 50, 0, 0};      // new style: CCFS1 = 160 center
    static const uint8_t vht160o[] = {61, 22, 100, 0x05, [24] = 192, 5, 2, 114, 0, 0, 0};     // deprecated width 2
    static const uint8_t vht80[]   = {61, 22, 36, 0x05, [24] = 192, 5, 1, 42, 0, 0, 0};
    static const uint8_t vht8080[] = {61, 22, 36, 0x05, [24] = 192, 5, 1, 42, 106, 0, 0};     // 80+80: counts as 80
    static const uint8_t vht160b[] = {61, 22, 149, 0x05, [24] = 192, 5, 1, 155, 163, 0, 0};   // 149-177 block: not taken
    static const uint8_t ht40[]    = {61, 22, 36, 0x05, [24] = 0};
    static const uint8_t ht20[]    = {61, 22, 36, 0x00, [24] = 0};
    // HE Operation with VHT Operation Information (B14) and no VHT Operation element: width 1, CCFS0 106, CCFS1 114
    static const uint8_t he160[]   = {255, 10, 36, 0x00, 0x40, 0x00, 0x01, 0xfc, 0xff, 1, 106, 114};
    CHECK(w5(vht160, sizeof(vht160), 36, &c80, &c160) == MTK_OPW_160 && c160 == 50 && c80 == 42);
    CHECK(w5(vht160, sizeof(vht160), 64, &c80, &c160) == MTK_OPW_160 && c160 == 50 && c80 == 58);
    CHECK(w5(vht160, sizeof(vht160), 100, &c80, &c160) == MTK_OPW_80 && c160 == 0);    // primary outside the block
    CHECK(w5(vht160o, sizeof(vht160o), 100, &c80, &c160) == MTK_OPW_160 && c160 == 114 && c80 == 106);
    CHECK(w5(vht160o, sizeof(vht160o), 128, &c80, &c160) == MTK_OPW_160 && c160 == 114 && c80 == 122);
    CHECK(w5(vht80, sizeof(vht80), 36, &c80, &c160) == MTK_OPW_80 && c80 == 42 && c160 == 0);
    CHECK(w5(vht8080, sizeof(vht8080), 36, &c80, &c160) == MTK_OPW_80 && c160 == 0);
    CHECK(w5(vht160b, sizeof(vht160b), 149, &c80, &c160) == MTK_OPW_80 && c160 == 0);
    CHECK(w5(ht40, sizeof(ht40), 36, &c80, &c160) == MTK_OPW_40);
    CHECK(w5(ht20, sizeof(ht20), 36, &c80, &c160) == MTK_OPW_20);
    CHECK(w5(he160, sizeof(he160), 100, &c80, &c160) == MTK_OPW_160 && c160 == 114);
    CHECK(w5(he160, sizeof(he160), 6, &c80, &c160) == MTK_OPW_20);                  // 2.4 GHz never 160
    CHECK(w5(NULL, 0, 36, &c80, &c160) == MTK_OPW_20);
    uint8_t trunc[sizeof(vht160)];
    memcpy(trunc, vht160, sizeof(vht160));
    CHECK(w5(trunc, sizeof(vht160) - 2, 36, &c80, &c160) != MTK_OPW_160);           // truncated VHT Operation: no 160
    for (uint8_t ch = 36; ch <= 64; ch += 4) CHECK(mtk_160_block_ok(ch, 50) && mtk_center80(ch) == (ch <= 48 ? 42 : 58));
    for (uint8_t ch = 100; ch <= 128; ch += 4) CHECK(mtk_160_block_ok(ch, 114) && mtk_center80(ch) == (ch <= 112 ? 106 : 122));
    CHECK(!mtk_160_block_ok(38, 50) && !mtk_160_block_ok(68, 50) && !mtk_160_block_ok(149, 163) && !mtk_160_block_ok(36, 42));

    // --- decision
    const uint32_t vcap160 = 0x0f8b79b6 | MTK_VHT_CAP_WIDTH_160, vcap80 = 0x0f8b79b2 & ~MTK_VHT_CAP_WIDTH_MASK;
    CHECK(mtk_he160_decide(0, 1, 1, MTK_OPW_160, vcap160, 0x0c, 0xfffa, 0) == MTK_160_OFF);     // default: never
    CHECK(mtk_he160_decide(2, 1, 1, MTK_OPW_160, vcap160, 0x0c, 0xfffa, 0) == MTK_160_OFF);
    CHECK(mtk_he160_decide(1, 0, 1, MTK_OPW_160, vcap160, 0x0c, 0xfffa, 0) == MTK_160_NO_CHIP);
    CHECK(mtk_he160_decide(1, 1, 0, MTK_OPW_160, vcap160, 0x0c, 0xfffa, 0) == MTK_160_NO_HE);
    CHECK(mtk_he160_decide(1, 1, 1, MTK_OPW_80, vcap160, 0x0c, 0xfffa, 0) == MTK_160_AP_80);
    CHECK(mtk_he160_decide(1, 1, 1, MTK_OPW_160, vcap160, 0x04, 0xfffa, 0) == MTK_160_AP_NO_CAP);  // no PHY0 B3
    CHECK(mtk_he160_decide(1, 1, 1, MTK_OPW_160, vcap160, 0x0c, 0xffff, 0) == MTK_160_AP_NO_CAP);  // no RX 160 map
    CHECK(mtk_he160_decide(1, 1, 1, MTK_OPW_160, vcap80, 0x0c, 0xfffa, 0) == MTK_160_AP_NO_VHT);
    CHECK(mtk_he160_decide(1, 1, 1, MTK_OPW_160, vcap80 | (1u << 30), 0x0c, 0xfffa, 0) == MTK_160_OK);   // Ext NSS BW
    CHECK(mtk_he160_decide(1, 1, 1, MTK_OPW_160, vcap160, 0x0c, 0xfffa, 1) == MTK_160_BLOCKED);
    CHECK(mtk_he160_decide(1, 1, 1, MTK_OPW_160, vcap160, 0x0c, 0xfffa, 0) == MTK_160_OK);
    for (int r = 0; r < MTK_160_REASONS; r++) CHECK(mtk_160_reason(r)[0] != '?');

    // --- CSA
    uint8_t nc = 0, cnt = 0;
    static const uint8_t csa[]  = {0, 1, 'x', 37, 3, 1, 100, 5};
    static const uint8_t ecsa[] = {60, 4, 1, 128, 116, 3};
    static const uint8_t nocsa[] = {37, 2, 1, 100};                                  // too short
    CHECK(mtk_csa_find(csa, sizeof(csa), &nc, &cnt) && nc == 100 && cnt == 5);
    CHECK(mtk_csa_find(ecsa, sizeof(ecsa), &nc, &cnt) && nc == 116 && cnt == 3);
    CHECK(!mtk_csa_find(nocsa, sizeof(nocsa), &nc, &cnt) && !mtk_csa_find(vht160, sizeof(vht160), &nc, &cnt));
    CHECK(!mtk_csa_find(NULL, 0, &nc, &cnt));

    // --- ECSA operating class
    uint8_t oc = 99;
    CHECK(mtk_csa_find_ex(ecsa, sizeof(ecsa), &nc, &cnt, &oc) && nc == 116 && oc == 128);
    CHECK(mtk_csa_find_ex(csa, sizeof(csa), &nc, &cnt, &oc) && nc == 100 && oc == 0);
    CHECK(!mtk_csa_find_ex(nocsa, sizeof(nocsa), &nc, &cnt, &oc));
    uint16_t cw = 1;
    CHECK(mtk_opclass_band(81, &cw) == 1 && cw == 20 && mtk_opclass_band(84, &cw) == 1 && cw == 40);
    CHECK(mtk_opclass_band(115, &cw) == 2 && cw == 20 && mtk_opclass_band(128, &cw) == 2 && cw == 80 && mtk_opclass_band(129, &cw) == 2 && cw == 160);
    CHECK(mtk_opclass_band(131, &cw) == 3 && cw == 20 && mtk_opclass_band(134, &cw) == 3 && cw == 160 && mtk_opclass_band(137, &cw) == 3 && cw == 320);
    CHECK(mtk_opclass_band(0, &cw) == 0 && cw == 0 && mtk_opclass_band(138, NULL) == 0 && mtk_opclass_band(200, NULL) == 0);

    // --- fallback holds
    const uint8_t apA[6] = {2, 0, 0, 0, 0, 1}, apB[6] = {2, 0, 0, 0, 0, 2};
    mtk_he160_fb fb = {0};
    CHECK(!mtk_he160_blocked(&fb, apA, 1000));
    mtk_he160_fallback(&fb, MTK_160_FB_REFUSED, apA, 1000);                           // that AP only, until restart
    CHECK(mtk_he160_blocked(&fb, apA, 5000000) && !mtk_he160_blocked(&fb, apB, 1000));
    mtk_he160_fb fc = {0};
    mtk_he160_fallback(&fc, MTK_160_FB_CSA, apA, 0xfffff000u);                        // timed, across the tick wrap
    CHECK(mtk_he160_blocked(&fc, apB, 0xfffff000u + 1000) && mtk_he160_blocked(&fc, apB, 0xfffff000u + MTK_160_HOLD_MS - 1));
    CHECK(!mtk_he160_blocked(&fc, apB, 0xfffff000u + MTK_160_HOLD_MS + 1));
    mtk_he160_fb fm = {0};
    mtk_he160_fallback(&fm, MTK_160_FB_MCU, apA, 10);
    CHECK(fm.perm && mtk_he160_blocked(&fm, apB, 0xffffffffu) && fm.count[MTK_160_FB_MCU] == 1);
    mtk_he160_fallback(&fm, 0, apA, 10);
    mtk_he160_fallback(&fm, 99, apA, 10);
    CHECK(fm.why == MTK_160_FB_MCU);                                                   // invalid reasons ignored
    mtk_he160_fb fe = {0};
    CHECK(!mtk_he160_link_end(&fe, 5000, apA, 100) && fe.strikes == 1);
    CHECK(!mtk_he160_link_end(&fe, 600000, apA, 200) && fe.strikes == 0);            // a long link clears the strikes
    CHECK(!mtk_he160_link_end(&fe, 1000, apA, 300));
    CHECK(mtk_he160_link_end(&fe, 0, apA, 400) && fe.why == MTK_160_FB_EARLY && mtk_he160_blocked(&fe, apB, 500));
    CHECK(!mtk_he160_blocked(&fe, apB, 400 + MTK_160_HOLD_MS + 1));
    for (int r = 0; r < MTK_160_FB_REASONS; r++) CHECK(mtk_160_fb_name(r)[0] != '?');

    // --- our HE element: unchanged without w160, 28 bytes with it
    uint8_t ie[40], ie0[40];
    memset(ie, 0xee, sizeof(ie));
    memset(ie0, 0xee, sizeof(ie0));
    mtk_he_own z1b = {1, 1, 2, 0}, o160 = {1, 1, 2, 1}, o160n = {1, 0, 2, 1}, o160b = {0, 1, 2, 1};
    CHECK(mtk_he_cap_ie(ie0, &z1b) == MTK_HE_CAP_IE_LEN);
    static const uint8_t want5[24] = {255, 22, 35, 0, 0, 0, 0, 0, 0,
                                      0x04, 0x20, 0x08, 0, 0, 0, 0, 0, 0, 0x80, 0, 0xfa, 0xff, 0xfa, 0xff};
    CHECK(!memcmp(ie0, want5, 24) && ie0[24] == 0xee);
    CHECK(mtk_he_cap_ie(ie, &o160) == MTK_HE_CAP_IE_LEN160 && MTK_HE_CAP_IE_LEN160 == 28);
    static const uint8_t want160[28] = {255, 26, 35, 0, 0, 0, 0, 0, 0,
                                        0x0c, 0x20, 0x08, 0, 0, 0, 0, 0, 0, 0x80, 0,
                                        0xfa, 0xff, 0xfa, 0xff, 0xfa, 0xff, 0xfa, 0xff};
    CHECK(!memcmp(ie, want160, 28) && ie[28] == 0xee);
    CHECK(mtk_he_cap_ie(ie, &o160n) == MTK_HE_CAP_IE_LEN);                            // not wide: no 160
    CHECK(mtk_he_cap_ie(ie, &o160b) == MTK_HE_CAP_IE_LEN && ie[9] == 0x02);            // 2.4 GHz: no 160
    mtk_he_ap ap;
    CHECK(mtk_he_parse(want160, 28, &ap) == 1 && ap.rx160 == 0xfffa && ap.tx160 == 0xfffa && (ap.phy[0] & 0x08));
    CHECK(mtk_he_parse(want5, 24, &ap) == 1 && ap.rx160 == MTK_HE_MAP_NONE);
    static const uint8_t short160[24] = {255, 22, 35, 0, 0, 0, 0, 0, 0, 0x0c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfa, 0xff, 0xfa, 0xff};
    CHECK(mtk_he_parse(short160, 24, &ap) == 1 && ap.rx160 == MTK_HE_MAP_NONE);       // B3 set but maps missing
    // association frame still fits 320 bytes with the bigger element
    CHECK(24 + 4 + 34 + 10 + 6 + 22 + 28 + 14 + MTK_HE_CAP_IE_LEN160 + 9 <= 320);

    // --- TLV BW160 maps
    uint8_t t[64];
    memset(t, 0xcc, sizeof(t));
    mtk_he_fill_bss_basic(t, 0xfffa, 0xfffa);
    CHECK(mtk_he_le16(t + 8) == 0xfffa && mtk_he_le16(t + 10) == 0xfffa && mtk_he_le16(t + 12) == 0xffff);
    mtk_he_fill_bss_basic(t, 0xfffa, MTK_HE_MAP_NONE);
    CHECK(mtk_he_le16(t + 10) == 0xffff);
    mtk_he_parse(want160, 28, &ap);
    ap.rx160 = 0xfff6;                                                                   // AP: stream 1 0-11, stream 2 0-9
    memset(t, 0xcc, sizeof(t));
    mtk_he_fill_sta_v2(t, &ap, 0xfffa, 1);
    CHECK(mtk_he_le16(t + 22) == 0xfffa && mtk_he_le16(t + 24) == 0xfff6 && mtk_he_le16(t + 26) == 0 && t[28] == 0xcc);
    mtk_he_fill_sta_v2(t, &ap, 0xfffa, 0);
    CHECK(mtk_he_le16(t + 24) == 0);                                                     // not 160: as Z1b

    // --- rates
    CHECK(mtk_he_kbps(11, 2, 3, 0) == 2402000);                                          // HE160 2SS MCS 11: 2402 Mb/s
    CHECK(mtk_he_kbps(10, 2, 3, 0) == 2161800);
    CHECK(mtk_he_kbps(9, 2, 3, 0) == 1921600);
    CHECK(mtk_he_kbps(0, 1, 3, 0) == 72100);
    CHECK(mtk_he_kbps(11, 2, 2, 0) == 1200800);                                          // 80 MHz unchanged
    CHECK(mtk_he_kbps(11, 2, 7, 0) == 2402000);                                          // wider codes clamp to 160

    // --- AWDL: home is the primary channel, the 160 MHz center does not matter
    uint16_t sta = mtk_awdl_ch_key(MTK_AWDL_BAND_5G, 36);
    CHECK(mtk_awdl_is_home(5, mtk_awdl_ch_key(MTK_AWDL_BAND_5G, 36), sta));
    CHECK(!mtk_awdl_is_home(5, mtk_awdl_ch_key(MTK_AWDL_BAND_5G, 44), sta));              // inside the 160 block: still a ROC
    CHECK(!mtk_awdl_is_home(5, mtk_awdl_ch_key(MTK_AWDL_BAND_5G, 149), sta));
    CHECK(!mtk_awdl_is_home(5, mtk_awdl_ch_key(MTK_AWDL_BAND_5G, 50), sta));              // the center is no channel to stay on

    // R3 H5: 160 MHz signalled through HT Operation CCFS2 (VHT Operation width 1, CCFS1 0) with Extended NSS BW in VHT Capabilities
    {
        uint8_t ie[64], c80, c160;
        uint32_t n = 0;
        // HT Operation: primary 36, secondary above, operation mode word with CCFS2 50 at bits 5-12
        uint16_t om = (uint16_t)(50u << 5);
        ie[n++] = 61; ie[n++] = 22; ie[n] = 36; ie[n + 1] = 0x05; ie[n + 2] = (uint8_t)om; ie[n + 3] = (uint8_t)(om >> 8);
        memset(ie + n + 4, 0, 18); n += 22;
        uint32_t vc = n;
        ie[n++] = 191; ie[n++] = 12; memset(ie + n, 0, 12); ie[n + 3] = 0x40; n += 12;    // VHT Cap: Ext NSS BW 1, width set 0
        ie[n++] = 192; ie[n++] = 5; ie[n] = 1; ie[n + 1] = 42; ie[n + 2] = 0; ie[n + 3] = 0; ie[n + 4] = 0; n += 5;   // 80, CCFS1 0
        CHECK(mtk_op_width5(ie, n, 36, &c80, &c160) == MTK_OPW_160 && c160 == 50 && c80 == 42);
        ie[vc + 2 + 3] = 0;                                                               // no Ext NSS BW: CCFS2 not read
        CHECK(mtk_op_width5(ie, n, 36, &c80, &c160) == MTK_OPW_80 && c160 == 0);
        ie[vc + 2 + 3] = 0x40;
        om = (uint16_t)(58u << 5); ie[4] = (uint8_t)om; ie[5] = (uint8_t)(om >> 8);      // CCFS2 58: |58 - 42| != 8
        CHECK(mtk_op_width5(ie, n, 36, &c80, &c160) == MTK_OPW_80);
        ie[4] = ie[5] = 0;                                                                // CCFS2 0: 80
        CHECK(mtk_op_width5(ie, n, 36, &c80, &c160) == MTK_OPW_80);
        // a short HT Operation (2 bytes body) does not reach the operation mode
        uint8_t s2[] = {61, 2, 36, 0x05, 191, 12, 0, 0, 0, 0x40, 0, 0, 0, 0, 0, 0, 0, 0, 192, 5, 1, 42, 0, 0, 0};
        CHECK(mtk_op_width5(s2, sizeof(s2), 36, &c80, &c160) == MTK_OPW_80);
    }

    printf("mtk_he160_test: %d checks ok\n", checks);
    return 0;
}
