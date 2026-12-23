// <wtl> project: wtlwireless | file: tests/mtk_sixg_test.c | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// M7 6G: MtkSixG.h. Regulation CH / US / DE / JP for 6 GHz from wireless-regdb, the firmware flags (PSC active, rest
// passive), the scan channel pick under the 64-channel limit, band / channel of beacons (HE Operation 6 GHz info, DS, RXD
// hint), the AP's width / center and narrowing, RNR, RSNXE, the join gate and its "needs SAE" refusal, and our HE 6 GHz Band
// Capabilities element / STA_REC_HE_6G body byte for byte.
#include "../src/core/MtkSixG.h"
#include "../src/core/MtkHe.h"
#include <stdio.h>

static int fails, checks;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c); } } while (0)

static int find(const uint8_t *ch, uint32_t n, uint8_t c) {
    for (uint32_t i = 0; i < n; i++) if (ch[i] == c) return (int)i;
    return -1;
}

// an HE Operation element with 6 GHz Operation Information (no VHT info, no co-hosted indicator)
static uint32_t heop6(uint8_t *p, uint8_t prim, uint8_t ctl, uint8_t c0, uint8_t c1) {
    uint8_t b[] = {255, 12, 36, 0x00, 0x00, 0x02, 0x01, 0xfc, 0xff, prim, ctl, c0, c1, 6};
    memcpy(p, b, sizeof(b));
    return sizeof(b);
}

int main(void) {
    uint8_t ch[MTK_REG6_MAX_CH];
    uint32_t fl[MTK_REG6_MAX_CH];
    int8_t dbm;
    uint8_t lpi;

    // ---- regulation
    // CH: 5945-6425 MHz (BAKOM RIR1010 / EU 2021), 200 mW EIRP, NO-OUTDOOR -> channels 1-93 (24), active allowed, LPI
    uint32_t n = mtk_reg6_channels("CH", 1, ch, fl, &dbm, &lpi);
    CHECK(n == 24 && ch[0] == 1 && ch[23] == 93 && dbm == 23 && lpi == 1);
    for (uint32_t i = 0; i < n; i++) CHECK(fl[i] == 0);
    CHECK(find(ch, n, 97) < 0 && find(ch, n, 37) >= 0);
    // DE / LI / AT the same
    uint8_t c2[MTK_REG6_MAX_CH]; uint32_t f2[MTK_REG6_MAX_CH]; int8_t d2; uint8_t l2;
    uint32_t n2 = mtk_reg6_channels("DE", 1, c2, f2, &d2, &l2);
    CHECK(n2 == n && !memcmp(c2, ch, n) && d2 == 23 && l2 == 1);
    CHECK(mtk_reg6_channels("LI", 1, c2, f2, NULL, NULL) == 24 && mtk_reg6_channels("AT", 1, c2, NULL, NULL, NULL) == 24);
    // US: 5925-7125 MHz, client rules NO-IR (transmit only after hearing an AP), 12 dBm in regdb -> 1-233 (59), all NO-IR
    n = mtk_reg6_channels("US", 1, ch, fl, &dbm, &lpi);
    CHECK(n == 59 && ch[0] == 1 && ch[58] == 233 && dbm == 12 && lpi == 1);
    for (uint32_t i = 0; i < n; i++) CHECK(fl[i] == MTK_REG_F_NO_IR);
    // without regdb, or a country regdb does not know, or the world: no 6 GHz at all
    CHECK(mtk_reg6_channels("CH", 0, ch, fl, &dbm, &lpi) == 0 && dbm == 0 && lpi == 0);
    CHECK(mtk_reg6_channels("00", 1, ch, fl, NULL, NULL) == 0 && mtk_reg6_channels("QQ", 1, ch, NULL, NULL, NULL) == 0);
    // a country without a 6 GHz rule in regdb (CN)
    CHECK(mtk_reg_find("CN") >= 0 && mtk_reg6_channels("CN", 1, ch, fl, &dbm, NULL) == 0 && dbm == 0);
    // the 2.4 / 5 GHz table is untouched by the 6 GHz columns
    { uint8_t c[MTK_REG_MAX_CH]; uint32_t f[MTK_REG_MAX_CH], a, k = mtk_reg_channels("CH", 1, c, f, &a, NULL); CHECK(k == 37 && a == 13); }
    { uint8_t c[MTK_REG_MAX_CH]; uint32_t f[MTK_REG_MAX_CH], a, k = mtk_reg_channels("US", 1, c, f, &a, NULL); CHECK(k == 36 && a == 11); }
    // the generated table is consistent
    CHECK(sizeof(mtk_regdb_pat6) == sizeof(mtk_regdb_ccs) / sizeof(mtk_regdb_ccs[0]));
    for (unsigned i = 0; i < sizeof(mtk_regdb_pat6); i++) CHECK(mtk_regdb_pat6[i] < sizeof(mtk_regdb6_pats) / sizeof(mtk_regdb6_pats[0]));
    for (unsigned i = 0; i < MTK_REGDB6_NCH; i++) CHECK(mtk_six_valid_ch(mtk_regdb6_ch[i]));

    // ---- PSC and firmware flags
    static const uint8_t psc[15] = {5, 21, 37, 53, 69, 85, 101, 117, 133, 149, 165, 181, 197, 213, 229};
    int np = 0;
    for (int c = 0; c <= 255; c++) if (mtk_six_is_psc((uint8_t)c)) { CHECK(np < 15 && psc[np] == c); np++; }
    CHECK(np == 15);
    CHECK(mtk_six_fw_flags(37, 0, 0) == 0 && mtk_six_fw_flags(33, 0, 0) == MTK_REG_F_NO_IR && mtk_six_fw_flags(33, 0, 1) == 0);
    CHECK(mtk_six_fw_flags(37, MTK_REG_F_NO_IR, 0) == MTK_REG_F_NO_IR);              // US stays passive even on PSC
    CHECK(mtk_six_fw_flags(1, MTK_REG_F_NO_IR | MTK_REG_F_RADAR, 1) == (MTK_REG_F_NO_IR | MTK_REG_F_RADAR));

    // ---- scan pick: CH 13 + 24 + 24 = 61 fits; US 11 + 25 + 59 does not: 15 PSC + 13 others = 28 (64 total)
    uint8_t out[MTK_REG6_MAX_CH]; uint32_t npsc;
    n = mtk_reg6_channels("CH", 1, ch, NULL, NULL, NULL);
    CHECK(mtk_six_scan_pick(37, ch, n, out, &npsc) == 24 && npsc == 6 && !memcmp(out, ch, 24));
    n = mtk_reg6_channels("US", 1, ch, NULL, NULL, NULL);
    uint32_t k = mtk_six_scan_pick(36, ch, n, out, &npsc);
    CHECK(k == 28 && npsc == 15);
    for (int i = 0; i < 15; i++) CHECK(find(out, k, psc[i]) >= 0);
    for (uint32_t i = 1; i < k; i++) CHECK(out[i] > out[i - 1]);
    CHECK(mtk_six_scan_pick(64, ch, n, out, &npsc) == 0 && npsc == 0);
    CHECK(mtk_six_scan_pick(55, ch, n, out, &npsc) == 9 && npsc == 9);           // only part of the PSCs fit

    // ---- frame band / channel
    uint8_t ie[64], band, c;
    uint32_t l = heop6(ie, 37, 3, 39, 47);                                      // 160: primary 37, CCFS0 39 (80), CCFS1 47
    CHECK(mtk_six_frame_band(ie, l, 0, &band, &c) == 1 && band == MTK_SIXB_6G && c == 37);
    uint8_t ds[3] = {3, 1, 6};
    memcpy(ie + l, ds, 3);                                                      // a DS Parameter Set wins (2.4 GHz)
    CHECK(mtk_six_frame_band(ie, l + 3, 0, &band, &c) == 1 && band == MTK_SIXB_2G && c == 6);
    uint8_t ht[24] = {61, 22, 149};
    CHECK(mtk_six_frame_band(ht, 24, 0, &band, &c) == 1 && band == MTK_SIXB_5G && c == 149);
    uint8_t none[4] = {0, 2, 'a', 'b'};                                         // only an SSID
    CHECK(mtk_six_frame_band(none, 4, 0, &band, &c) == 0);
    CHECK(mtk_six_frame_band(none, 4, 181 + 9, &band, &c) == 1 && band == MTK_SIXB_6G && c == 37);   // RXD hint
    CHECK(mtk_six_frame_band(none, 4, 149, &band, &c) == 0);                    // a 5 GHz RX byte decides nothing alone
    CHECK(mtk_six_rx_ch(181) == 1 && mtk_six_rx_ch(239) == 233 && mtk_six_rx_ch(240) == 0 && mtk_six_rx_ch(180) == 0);
    // VHT info + co-hosted present before the 6 GHz info
    uint8_t ho[] = {255, 16, 36, 0x00, 0xc0, 0x02, 0x01, 0xfc, 0xff, 1, 42, 0, 5, 21, 1, 23, 31, 6};
    uint8_t op[5];
    CHECK(mtk_six_find_op(ho, sizeof(ho), op) == 1 && op[0] == 21 && op[1] == 1 && op[2] == 23 && op[3] == 31);
    ho[5] = 0x00;                                                               // bit 17 clear: no 6 GHz info
    CHECK(mtk_six_find_op(ho, sizeof(ho), op) == 0);
    uint8_t trunc[] = {255, 8, 36, 0x00, 0x00, 0x02, 0x01, 0xfc, 0xff, 37};
    CHECK(mtk_six_find_op(trunc, sizeof(trunc), op) == 0);

    // ---- AP width / center
    uint8_t prim, bw, ctr, reg;
    l = heop6(ie, 37, 3 | (0 << 3), 39, 47);
    CHECK(mtk_six_op(ie, l, &prim, &bw, &ctr, &reg) == 1 && prim == 37 && bw == 3 && ctr == 47 && reg == 0);
    CHECK(mtk_six_block_ok(prim, bw, ctr));
    l = heop6(ie, 37, 3 | (1 << 3), 39, 0);                                     // 160 without CCFS1: 80 around CCFS0
    CHECK(mtk_six_op(ie, l, &prim, &bw, &ctr, &reg) == 1 && bw == 2 && ctr == 39 && reg == 1);
    l = heop6(ie, 37, 2, 39, 0);
    CHECK(mtk_six_op(ie, l, &prim, &bw, &ctr, NULL) == 1 && bw == 2 && ctr == 39 && mtk_six_block_ok(37, 2, 39));
    // M7 PMF: CCFS1 below CCFS0 is 160 too; draft-era 160 with the 160 center in CCFS0 and CCFS1 0
    l = heop6(ie, 53, 3, 55, 47);
    CHECK(mtk_six_op(ie, l, &prim, &bw, &ctr, NULL) == 1 && prim == 53 && bw == 3 && ctr == 47 && mtk_six_block_ok(53, 3, 47));
    l = heop6(ie, 37, 3, 47, 0);
    CHECK(mtk_six_op(ie, l, &prim, &bw, &ctr, NULL) == 1 && bw == 3 && ctr == 47);
    l = heop6(ie, 37, 3, 79, 0);                                                // a CCFS0 of another block: 80, fixed below
    CHECK(mtk_six_op(ie, l, &prim, &bw, &ctr, NULL) == 1 && bw == 2 && ctr == 79 && !mtk_six_block_ok(37, 2, 79));
    CHECK(mtk_six_center(37, 2) == 39 && mtk_six_center(37, 3) == 47 && mtk_six_center(37, 1) == 35 && mtk_six_center(37, 0) == 37);
    CHECK(mtk_six_center(229, 1) == 227 && mtk_six_center(233, 1) == 0 && mtk_six_center(233, 0) == 233 && mtk_six_center(2, 2) == 0);
    CHECK(mtk_six_center(37, 4) == 0 && mtk_six_center(193, 3) == 207 && mtk_six_center(225, 3) == 0);
    for (uint8_t p = 1; p <= 221; p += 4) for (uint8_t w = 0; w <= 3; w++) {
        uint8_t c6 = mtk_six_center(p, w);
        if (c6) CHECK(mtk_six_block_ok(p, w, c6));
    }
    // M7 PMF: width cap. MtkMaxBw 2 (the default) no longer holds 6 GHz at 80
    int why = -1;
    CHECK(mtk_six_max_bw(3, 2, 0, 0, &why) == 3 && why == MTK_SIXW_OK);
    CHECK(mtk_six_max_bw(2, 2, 0, 0, &why) == 2 && why == MTK_SIXW_CHIP);
    CHECK(mtk_six_max_bw(3, 2, 1, 0, &why) == 2 && why == MTK_SIXW_HOLD);
    CHECK(mtk_six_max_bw(3, 2, 0, 1, &why) == 2 && why == MTK_SIXW_OPT);
    CHECK(mtk_six_max_bw(3, 1, 0, 0, &why) == 1 && why == MTK_SIXW_PLIST);
    CHECK(mtk_six_max_bw(3, 0, 1, 1, &why) == 0 && why == MTK_SIXW_PLIST);
    CHECK(mtk_six_max_bw(3, 2, 0, 0, NULL) == 3);
    for (int w = 0; w <= 4; w++) CHECK(mtk_six_w_name(w)[0] != '?');
    CHECK(MTK_6G_OPT_NO160 == 0x40);
    // the field case (ch 37, AP 160 @47): with the cap 160 stays, with a hold it narrows to 80 @39
    l = heop6(ie, 37, 3, 39, 47);
    CHECK(mtk_six_op(ie, l, &prim, &bw, &ctr, NULL) == 1);
    mtk_six_narrow(prim, &bw, &ctr, mtk_six_max_bw(3, 2, 0, 0, NULL)); CHECK(bw == 3 && ctr == 47);
    mtk_six_narrow(prim, &bw, &ctr, mtk_six_max_bw(3, 2, 1, 0, NULL)); CHECK(bw == 2 && ctr == 39);
    l = heop6(ie, 5, 0, 5, 0);
    CHECK(mtk_six_op(ie, l, &prim, &bw, &ctr, NULL) == 1 && bw == 0 && ctr == 5);
    l = heop6(ie, 2, 0, 2, 0);                                                  // channel 2 (5935 MHz) is not ours
    CHECK(mtk_six_op(ie, l, &prim, &bw, &ctr, NULL) == 0);
    // narrowing: 160 @47 primary 37 -> 80 @39 -> 40 @35 -> 20 @37
    prim = 37; bw = 3; ctr = 47;
    mtk_six_narrow(prim, &bw, &ctr, 2); CHECK(bw == 2 && ctr == 39 && mtk_six_block_ok(prim, bw, ctr));
    mtk_six_narrow(prim, &bw, &ctr, 1); CHECK(bw == 1 && ctr == 35 && mtk_six_block_ok(prim, bw, ctr));
    mtk_six_narrow(prim, &bw, &ctr, 0); CHECK(bw == 0 && ctr == 37);
    prim = 93; bw = 3; ctr = 79;
    CHECK(mtk_six_block_ok(93, 3, 79));
    mtk_six_narrow(prim, &bw, &ctr, 2); CHECK(bw == 2 && ctr == 87);
    CHECK(!mtk_six_block_ok(233, 2, 231) && mtk_six_block_ok(229, 1, 227) && !mtk_six_block_ok(233, 1, 235) && !mtk_six_block_ok(37, 3, 15));

    // ---- RNR: one 6 GHz neighbor (op class 131, ch 37, TBTT info length 13: offset, BSSID, short SSID, params, PSD), one
    // 5 GHz neighbor (op class 128) that is skipped, and a 6 GHz entry with length 5 (no BSSID)
    uint8_t rnr[] = {201, 4 + 13 + 4 + 13 + 4 + 5,
                     0x00, 13, 131, 37,  0xff, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0xaa, 0xbb, 0xcc, 0xdd, 0x40, 0x10,
                     0x00, 13, 128, 36,  0xff, 0x02, 0x11, 0x22, 0x33, 0x44, 0x66, 0xaa, 0xbb, 0xcc, 0xdd, 0x40, 0x10,
                     0x00, 5, 133, 53,   0xff, 1, 2, 3, 4};
    struct mtk_rnr_ap ap[4];
    n = mtk_rnr_6g(rnr, sizeof(rnr), ap, 4);
    CHECK(n == 2 && ap[0].ch == 37 && ap[0].opclass == 131 && ap[0].has_bssid && ap[0].bssid[5] == 0x55 && ap[0].bssid[0] == 0x02);
    CHECK(ap[1].ch == 53 && !ap[1].has_bssid);
    CHECK(mtk_rnr_6g(rnr, sizeof(rnr), ap, 1) == 1);
    rnr[1] = 10;                                                                // truncated: the walk stops, nothing read beyond
    CHECK(mtk_rnr_6g(rnr, 12, ap, 4) == 0);
    // RSNXE H2E
    uint8_t rx1[] = {244, 1, 0x20}, rx0[] = {244, 1, 0x00};
    CHECK(mtk_rsnxe_h2e(rx1, 3) == 1 && mtk_rsnxe_h2e(rx0, 3) == 0 && mtk_rsnxe_h2e(none, 4) == 0);

    // ---- join gate
    struct mtk_six_sec none_sec = {0, 0, 0, 0}, full = {1, 1, 1, 1}, noh2e = {1, 0, 1, 1}, nopmf = {1, 1, 0, 1}, nopw = {1, 1, 1, 0};
    CHECK(mtk_six_join_check(0, 1, 1, 1, 1, MTK_SIX_AKM_SAE, 1, &full) == MTK_6GW_OFF);
    CHECK(mtk_six_join_check(1, 1, 1, 1, 1, MTK_SIX_AKM_SAE, 1, &full) == MTK_6GW_SCAN_ONLY);
    CHECK(mtk_six_join_check(2, 0, 1, 1, 1, MTK_SIX_AKM_SAE, 1, &full) == MTK_6GW_NO_HW);
    CHECK(mtk_six_join_check(2, 1, 0, 1, 1, MTK_SIX_AKM_SAE, 1, &full) == MTK_6GW_NO_DOMAIN);
    CHECK(mtk_six_join_check(2, 1, 1, 0, 1, MTK_SIX_AKM_SAE, 1, &full) == MTK_6GW_NO_HE);
    CHECK(mtk_six_join_check(2, 1, 1, 1, 0, 0, 0, &full) == MTK_6GW_NO_RSN);
    CHECK(mtk_six_join_check(2, 1, 1, 1, 1, 1 /* PSK */, 1, &full) == MTK_6GW_AP_NO_SAE);
    CHECK(mtk_six_join_check(2, 1, 1, 1, 1, MTK_SIX_AKM_SAE, 0, &full) == MTK_6GW_AP_NO_MFP);
    // this branch: no SAE -> "needs SAE", also with no hook struct at all
    CHECK(mtk_six_join_check(2, 1, 1, 1, 1, MTK_SIX_AKM_SAE, 1, &none_sec) == MTK_6GW_NEEDS_SAE);
    CHECK(mtk_six_join_check(2, 1, 1, 1, 1, MTK_SIX_AKM_SAE | 1, 1, NULL) == MTK_6GW_NEEDS_SAE);
    CHECK(!strcmp(mtk_six_why_name(MTK_6GW_NEEDS_SAE), "needs SAE"));
    CHECK(!strcmp(mtk_six_why_name(MTK_6GW_AP_NO_H2E), "AP without SAE hash-to-element"));
    CHECK(MTK_6GW_FW_REFUSED + 1 == MTK_6GW_COUNT && !strcmp(mtk_six_why_name(MTK_6GW_AP_NO_HE), "AP without usable HE capabilities"));
    CHECK(mtk_six_join_check(2, 1, 1, 1, 1, MTK_SIX_AKM_SAE, 1, &noh2e) == MTK_6GW_NEEDS_H2E);
    CHECK(mtk_six_join_check(2, 1, 1, 1, 1, MTK_SIX_AKM_SAE, 1, &nopmf) == MTK_6GW_NEEDS_PMF);
    CHECK(mtk_six_join_check(2, 1, 1, 1, 1, MTK_SIX_AKM_SAE, 1, &nopw) == MTK_6GW_NO_PASSWORD);
    CHECK(mtk_six_join_check(2, 1, 1, 1, 1, MTK_SIX_AKM_SAE, 1, &full) == MTK_6GW_OK);
    for (int w = 0; w < MTK_6GW_COUNT; w++) CHECK(strcmp(mtk_six_why_name(w), "?") != 0);

    // ---- our elements
    uint8_t e[16];
    CHECK(mtk_he6g_cap_ie(e, MTK_HE6G_CAPA_OWN) == 5);
    CHECK(e[0] == 255 && e[1] == 3 && e[2] == 59 && e[3] == 0x38 && e[4] == 0x36);   // 7 << 3 = 0x38; 3 << 9 | 3 << 12 = 0x3600
    CHECK(mtk_he6g_parse(e, 5) == MTK_HE6G_CAPA_OWN && mtk_he6g_parse(none, 4) == 0);
    uint8_t ampdu, maxl;
    mtk_he6g_ampdu(0x003d, &ampdu, &maxl);                                      // density 5, exponent 7
    CHECK(ampdu == (3 | (5 << 2)) && maxl == 7);
    uint8_t t[8] = {0x17, 0, 8, 0, 9, 9, 9, 9};
    mtk_he6g_fill_sta(t, 0x363d);
    CHECK(t[4] == 0x3d && t[5] == 0x36 && t[6] == 0 && t[7] == 0 && t[0] == 0x17);
    CHECK(mtk_six_rates_ie(e) == 10 && e[0] == 1 && e[1] == 8 && e[2] == 0x8c && e[9] == 0x6c);
    // the HE element on 6 GHz is the 5 GHz one (B2 40/80, B3 160): 24 bytes, 28 with 160
    uint8_t he[32];
    mtk_he_own o6 = {1, 1, 2, 1};
    CHECK(mtk_he_cap_ie(he, &o6) == 28 && he[9] == (0x04 | 0x08));
    mtk_he_own o6n = {1, 1, 2, 0};
    CHECK(mtk_he_cap_ie(he, &o6n) == 24 && he[9] == 0x04);

    // ==== R3 (review R3-6g) ===============================================================================================
    // K1: vht_opmode = bw | rx_nss << 4 as mt7925_mcu_sta_state_v2_tlv (no - 1); the connac2 form only on request
    CHECK(mtk_vht_opmode(2, 2, 0) == 0x22 && mtk_vht_opmode(3, 2, 0) == 0x23 && mtk_vht_opmode(2, 1, 0) == 0x12);
    CHECK(mtk_vht_opmode(2, 2, 1) == 0x12 && mtk_vht_opmode(3, 1, 1) == 0x03 && mtk_vht_opmode(0, 0, 0) == 0x10);
    // M5: ampdu factor two bits (FIELD_PREP 0x03), density 0x1c; the VHT exponent 7 no longer lands in the density
    CHECK(mtk_sta_phy_ampdu(7, 0) == 0x03 && mtk_sta_phy_ampdu(3, 5) == (3 | 5 << 2) && mtk_sta_phy_ampdu(7, 6) == (3 | 6 << 2));
    CHECK((uint8_t)(7 | (0 << 2)) == 0x07);                                     // the old byte: density 1 (1/4 us) by accident
    // K6: sco as mt7925_mcu_bss_rlm_tlv: control < center SCA, > SCB, = none (5 GHz 160 @50: 40 -> SCA, 52 -> SCB as mt76)
    CHECK(mtk_rlm_sco(36, 42) == 1 && mtk_rlm_sco(48, 42) == 3 && mtk_rlm_sco(40, 50) == 1 && mtk_rlm_sco(52, 50) == 3);
    CHECK(mtk_rlm_sco(37, 47) == 1 && mtk_rlm_sco(53, 47) == 3 && mtk_rlm_sco(37, 37) == 0);   // 6 GHz the same
    // K4: band-3 SKU channels = mt76 chan_list_6ghz (109; no 31 63 95 127 159 191 223 231)
    {
        static const uint8_t mt76[] = {1, 3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 23, 25, 27, 29, 33, 35, 37, 39, 41, 43, 45, 47, 49,
            51, 53, 55, 57, 59, 61, 65, 67, 69, 71, 73, 75, 77, 79, 81, 83, 85, 87, 89, 91, 93, 97, 99, 101, 103, 105, 107, 109,
            111, 113, 115, 117, 119, 121, 123, 125, 129, 131, 133, 135, 137, 139, 141, 143, 145, 147, 149, 151, 153, 155, 157,
            161, 163, 165, 167, 169, 171, 173, 175, 177, 179, 181, 183, 185, 187, 189, 193, 195, 197, 199, 201, 203, 205, 207,
            209, 211, 213, 215, 217, 219, 221, 225, 227, 229, 233};
        uint8_t sku[117];
        CHECK(sizeof(mt76) == MTK_SIX_SKU_N && mtk_six_sku_channels(sku) == MTK_SIX_SKU_N && !memcmp(sku, mt76, sizeof(mt76)));
        for (unsigned i = 0; i < MTK_REGDB6_NCH; i++) CHECK(find(sku, MTK_SIX_SKU_N, mtk_regdb6_ch[i]) >= 0);   // every 20 MHz one
    }
    // K5: UNI_SCAN_BSSID (struct scan_bssid_tlv): wildcard, and the RNR form with match_ch / SSID indices 10
    {
        uint8_t w[16], bs[6] = {2, 0, 0, 0, 0, 1};
        CHECK(mtk_scan_bssid_tlv(w, NULL, 0) == 16 && w[0] == 11 && w[1] == 0 && w[2] == 16 && w[4] == 0xff && w[9] == 0xff);
        CHECK(w[10] == 0 && w[11] == 0 && w[13] == 0);
        mtk_scan_bssid_tlv(w, bs, 37);
        CHECK(!memcmp(w + 4, bs, 6) && w[10] == 37 && w[11] == 10 && w[12] == 0 && w[13] == 10 && w[14] == 0 && w[15] == 0);
    }
    // K2: 160 MHz on 6 GHz only with the AP's HE B3 and a RX 160 map; reason name
    CHECK(mtk_six_ap_160(1, 0x0c, 0xfffa) && !mtk_six_ap_160(1, 0x04, 0xfffa) && !mtk_six_ap_160(1, 0x0c, 0xffff));
    CHECK(!mtk_six_ap_160(0, 0x0c, 0xfffa) && !strcmp(mtk_six_w_name(MTK_SIXW_AP), "AP HE capabilities without 160 MHz"));
    // K3: mtk_ie_fit - fits: unchanged; too long: vendor (not WPA / WMM) out first, then MBSSID, RNR, then the tail
    {
        uint8_t f[900], d[512];
        uint32_t n = 0;
        f[n++] = 0; f[n++] = 4; memcpy(f + n, "abcd", 4); n += 4;                       // SSID
        f[n++] = 48; f[n++] = 20; memset(f + n, 1, 20); n += 20;                        // RSN
        f[n++] = 201; f[n++] = 200; memset(f + n, 2, 200); n += 200;                    // RNR
        f[n++] = 71; f[n++] = 100; memset(f + n, 3, 100); n += 100;                     // MBSSID
        f[n++] = 0xdd; f[n++] = 150; f[n] = 0x00; f[n + 1] = 0x10; f[n + 2] = 0x18; memset(f + n + 3, 4, 147); n += 150;   // vendor
        f[n++] = 0xdd; f[n++] = 24; f[n] = 0x00; f[n + 1] = 0x50; f[n + 2] = 0xf2; f[n + 3] = 2; memset(f + n + 4, 5, 20); n += 24;   // WMM
        uint32_t he = n;
        f[n++] = 255; f[n++] = 22; f[n] = 35; memset(f + n + 1, 6, 21); n += 22;        // HE Capabilities
        f[n++] = 255; f[n++] = 3; f[n] = 59; f[n + 1] = 0x3d; f[n + 2] = 0x36; n += 3;  // HE 6 GHz Band Capabilities
        f[n++] = 244; f[n++] = 1; f[n++] = 0x20;                                        // RSNXE H2E
        CHECK(n > 512);
        uint32_t k = mtk_ie_fit(f, n, d, 512);
        CHECK(k == n - 152 && k <= 512);                                                // only the vendor element went
        CHECK(mtk_he6g_parse(d, k) == 0x363d && mtk_rsnxe_h2e(d, k) == 1);
        CHECK(d[0] == 0 && d[6] == 48 && d[28] == 201);                                 // order kept
        uint8_t d2[300];
        k = mtk_ie_fit(f, n, d2, 300);                                                  // vendor and MBSSID out, RNR stays
        CHECK(k == n - 152 - 102 && d2[28] == 201 && mtk_he6g_parse(d2, k) == 0x363d && mtk_rsnxe_h2e(d2, k));
        k = mtk_ie_fit(f, n, d2, 200);                                                  // vendor, MBSSID, RNR out
        CHECK(k == n - 152 - 102 - 202 && mtk_he6g_parse(d2, k) == 0x363d && mtk_rsnxe_h2e(d2, k));
        CHECK(d2[28] == 0xdd && d2[29] == 24);                                          // WMM after RSN
        k = mtk_ie_fit(f, n, d2, 60);                                                   // SSID, RSN, WMM; HE Cap does not fit
        CHECK(k == 54 && d2[28] == 0xdd);
        CHECK(mtk_ie_fit(f, he, d, 512) == he);                                         // up to WMM: 510 bytes, unchanged
        k = mtk_ie_fit(f, 100, d, 512);                                                 // a truncated element is dropped
        CHECK(k == 28);
        uint8_t small[4] = {0, 2, 'x', 'y'};
        CHECK(mtk_ie_fit(small, 4, d, 512) == 4 && !memcmp(d, small, 4) && mtk_ie_fit(small, 3, d, 512) == 0);
    }

    // --- R3 M2: reg info names and the Transmit Power Envelope
    CHECK(!strcmp(mtk_six_reg_name(0), "LPI") && !strcmp(mtk_six_reg_name(1), "SP") && !strcmp(mtk_six_reg_name(2), "VLP"));
    CHECK(!strcmp(mtk_six_reg_name(4), "indoor-SP") && !strcmp(mtk_six_reg_name(7), "reserved"));
    {
        // local EIRP, count 3 (20/40/80/160 = 24/27/30/30 dBm in 0.5 dB), then a client PSD element with count 1 (2 values)
        static const uint8_t ie[] = {0, 0, 195, 5, 0x03, 48, 54, 60, 60,  195, 3, (3 << 3) | 1, 20, 22};
        mtk_six_tpe t[MTK_TPE_MAX];
        CHECK(mtk_six_tpe_find(ie, sizeof(ie), t) == 2);
        CHECK(t[MTK_TPE_LOCAL_EIRP].have && t[MTK_TPE_LOCAL_EIRP].n == 4 && t[MTK_TPE_LOCAL_EIRP].v[2] == 60);
        CHECK(t[MTK_TPE_CLIENT_PSD].have && t[MTK_TPE_CLIENT_PSD].n == 2 && t[MTK_TPE_CLIENT_PSD].v[1] == 22);
        CHECK(!t[MTK_TPE_LOCAL_PSD].have && !t[MTK_TPE_CLIENT_EIRP].have);
        CHECK(mtk_six_tpe_eirp(t, 20) == 48 && mtk_six_tpe_eirp(t, 40) == 54 && mtk_six_tpe_eirp(t, 80) == 60 && mtk_six_tpe_eirp(t, 160) == 60);
        CHECK(mtk_six_eirp_limit_dbm(30, t, 20) == 24 && mtk_six_eirp_limit_dbm(23, t, 20) == 23 && mtk_six_eirp_limit_dbm(36, t, 160) == 30);
        // one value only: applies to every width; no element: no limit
        static const uint8_t one[] = {195, 2, 0x00, 36};
        CHECK(mtk_six_tpe_find(one, sizeof(one), t) == 1 && mtk_six_tpe_eirp(t, 160) == 36);
        CHECK(mtk_six_tpe_find(NULL, 0, t) == 0 && mtk_six_tpe_eirp(t, 80) == 127 && mtk_six_eirp_limit_dbm(24, t, 80) == 24);
        // truncated (count says 4 values, element has 2), bad count 7, duplicate interpretation (first wins)
        static const uint8_t bad[] = {195, 3, 0x03, 10, 11,  195, 2, 0x07, 1,  195, 2, 0x00, 8,  195, 2, 0x00, 4};
        CHECK(mtk_six_tpe_find(bad, sizeof(bad), t) == 1 && t[MTK_TPE_LOCAL_EIRP].v[0] == 8);
    }

    printf("mtk_sixg_test: %d checks, %d failed\n", checks, fails);
    return fails ? 1 : 0;
}
