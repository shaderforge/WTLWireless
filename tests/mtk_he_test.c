// <wtl> project: wtlwireless | file: tests/mtk_he_test.c | author: watchthelight </wtl>
// Host test for the Z1b HE pieces (MtkHe.h): parsing the AP's HE Capabilities / Operation, the HE Capabilities element of
// the association request byte for byte, the firmware TLV bodies and their sizes, MCS maps, HE rates, the TX status decode,
// and the gates: with mtkhe absent (0) no HE join is ever allowed and 11ax is never announced, which is what keeps the core
// byte for byte at its old behaviour (every HE call site hangs off these gates).
#include "../src/core/MtkHe.h"
#include <stdio.h>
#include <stdlib.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); exit(1); } } while (0)

static int same(const uint8_t *a, const uint8_t *b, size_t n) { return !memcmp(a, b, n); }

int main(void) {
    // --- parse: an HE AP (ax, 80 MHz, 2SS MCS 0-11, BSS colour 0x2a) between ordinary elements
    static const uint8_t ies[] = {
        0, 4, 't', 'e', 's', 't',                               // SSID
        1, 2, 0x8c, 0x12,                                       // rates
        255, 3, 99, 1, 2,                                       // another extension element: skipped
        255, 26, 35,                                            // HE Capabilities (+ 4 bytes of 160 MHz maps)
            0x09, 0x00, 0x08, 0x12, 0x00, 0x10,                 //   MAC
            0x0c, 0x20, 0x0e, 0x80, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00,   //   PHY
            0xfa, 0xff, 0xfa, 0xff, 0xfe, 0xff, 0xfe, 0xff,     //   RX80 TX80 RX160 TX160
        255, 7, 36, 0xf4, 0x01, 0x00, 0x2a, 0xfc, 0xff,         // HE Operation: params 0x0001f4, colour 42, basic 0xfffc
        221, 3, 0x00, 0x50, 0xf2,
    };
    mtk_he_ap ap;
    CHECK(mtk_he_parse(ies, sizeof(ies), &ap) == 1);
    CHECK(ap.cap && ap.op);
    static const uint8_t mac[6] = {0x09, 0x00, 0x08, 0x12, 0x00, 0x10};
    static const uint8_t phy[11] = {0x0c, 0x20, 0x0e, 0x80, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00};
    CHECK(same(ap.mac, mac, 6) && same(ap.phy, phy, 11));
    CHECK(ap.rx80 == 0xfffa && ap.tx80 == 0xfffa);
    CHECK(ap.rx160 == 0xfffe && ap.tx160 == 0xfffe);           // PHY0 0x0c has B3: the 160 MHz maps are read
    CHECK(ap.op_params == 0x0001f4 && ap.color_info == 0x2a && ap.basic_mcs == 0xfffc);

    // a VHT-only AP, a truncated HE element, a too short one: no HE
    static const uint8_t vht[] = {191, 12, 0, 0, 0, 0, 0xfa, 0xff, 0, 0, 0xfa, 0xff, 0, 0};
    CHECK(mtk_he_parse(vht, sizeof(vht), &ap) == 0 && !ap.op && ap.rx80 == MTK_HE_MAP_NONE);
    uint8_t trunc[sizeof(ies)];
    memcpy(trunc, ies, sizeof(ies));
    CHECK(mtk_he_parse(trunc, 15 + 20, &ap) == 0);              // ends inside the HE element: the walk stops
    static const uint8_t shortCap[] = {255, 21, 35, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    CHECK(mtk_he_parse(shortCap, sizeof(shortCap), &ap) == 0);  // 21 < MTK_HE_CAP_MIN
    static const uint8_t emptyExt[] = {255, 0, 0, 0};
    CHECK(mtk_he_parse(emptyExt, sizeof(emptyExt), &ap) == 0);
    CHECK(mtk_he_parse(NULL, 0, &ap) == 0);
    static const uint8_t disabled[] = {255, 7, 36, 0, 0, 0, 0x80 | 5, 0xff, 0xff};
    CHECK(mtk_he_parse(disabled, sizeof(disabled), &ap) == 0 && ap.op && ap.color_info == 0x85);

    // --- our HE Capabilities element, byte for byte
    CHECK(MTK_HE_CAP_IE_LEN == 24 && MTK_HE_CAP_MIN == 22);
    uint8_t ie[32];
    memset(ie, 0xee, sizeof(ie));
    mtk_he_own own5 = {1, 1, 2, 0};
    CHECK(mtk_he_cap_ie(ie, &own5) == 24);
    static const uint8_t want5[24] = {255, 22, 35,  0, 0, 0, 0, 0, 0,
                                      0x04, 0x20, 0x08, 0, 0, 0, 0, 0, 0, 0x80, 0,  0xfa, 0xff, 0xfa, 0xff};
    CHECK(same(ie, want5, 24) && ie[24] == 0xee);              // nothing written past the element
    mtk_he_own own2 = {0, 1, 2, 0}, own20 = {1, 0, 1, 0};
    mtk_he_cap_ie(ie, &own2);
    CHECK(ie[9] == 0x02);                                       // 40 MHz in 2.4 GHz
    mtk_he_cap_ie(ie, &own20);
    CHECK(ie[9] == 0 && mtk_he_le16(ie + 20) == 0xfffe && mtk_he_le16(ie + 22) == 0xfffe);
    // conservative: no TWT / UL MU / beamformer / beamformee / PPE thresholds
    mtk_he_cap_ie(ie, &own5);
    for (int i = 3; i < 9; i++) CHECK(ie[i] == 0);             // MAC caps all zero (TWT requester bit 1 of byte 0 too)
    CHECK(!(ie[11] & 0xc0));                                    // PHY2 bits 6/7: full / partial BW UL MU-MIMO
    CHECK(!(ie[12] & 0x80) && !(ie[13] & 0x01));                // PHY3 SU beamformer, PHY4 SU beamformee
    CHECK(!(ie[15] & 0x80));                                    // PHY6 PPE Thresholds Present
    CHECK(((ie[18] >> 6) & 3) == MTK_HE_PKT_EXT_16US);          // PHY9 Nominal Packet Padding 16 us
    // round trip through the parser
    CHECK(mtk_he_parse(ie, 24, &ap) == 1 && ap.rx80 == 0xfffa && ap.phy[0] == 0x04 && ap.phy[9] == 0x80);

    // --- MCS maps
    CHECK(mtk_he_map_and(0xfffa, 0xfffa) == 0xfffa);
    CHECK(mtk_he_map_and(0xfff9, 0xfffa) == 0xfff9);            // AP 0-9 on stream 1, 0-11 on stream 2
    CHECK(mtk_he_map_and(0xfffe, 0xfffa) == 0xfffe);            // AP one stream
    CHECK(mtk_he_map_and(0xfff0, 0xfffa) == 0xfff0);            // AP 0-7
    CHECK(mtk_he_max_mcs(0xfffa) == 11 && mtk_he_max_mcs(0xfff5) == 9 && mtk_he_max_mcs(0xfff0) == 7);
    CHECK(mtk_he_max_mcs(0xffff) == 0xff);
    CHECK(mtk_he_map_nss(0xfffa) == 2 && mtk_he_map_nss(0xfffe) == 1 && mtk_he_map_nss(0xffff) == 0 && mtk_he_map_nss(0) == 8);
    CHECK(mtk_he_own_map(2) == 0xfffa && mtk_he_own_map(1) == 0xfffe);

    // --- firmware TLV bodies: sizes as mt76 (struct bss_info_uni_he 16, bss_info_uni_bss_color 8, sta_rec_he_v2 28)
    uint8_t t[64];
    memset(t, 0xcc, sizeof(t));
    mtk_he_fill_bss_basic(t, NULL, 0xfffa, MTK_HE_MAP_NONE);
    CHECK(mtk_he_le16(t + 4) == 1023 && t[6] == 4 && t[7] == 0);
    CHECK(mtk_he_le16(t + 8) == 0xfffa && mtk_he_le16(t + 10) == 0xffff && mtk_he_le16(t + 12) == 0xffff);
    CHECK(t[14] == 0xcc && t[16] == 0xcc);                      // rsv[2] untouched (the Msg buffer is zeroed), nothing past 16
    CHECK(MTK_HE_BSS_BASIC_LEN == 4 + 2 + 1 + 1 + 3 * 2 + 2);

    mtk_he_parse(ies, sizeof(ies), &ap);
    mtk_he_fill_bss_basic(t, &ap, 0xfffa, MTK_HE_MAP_NONE);
    CHECK(mtk_he_le16(t + 4) == 31 && t[6] == 4);               // op_params 0x0001f4 -> RTS thres 31, PE duration 4
    memset(t, 0xcc, sizeof(t));
    mtk_he_fill_bss_color(t, &ap);
    CHECK(t[4] == 1 && t[5] == 42 && t[6] == 0xcc && t[8] == 0xcc);
    CHECK(MTK_HE_BSS_COLOR_LEN == 4 + 1 + 1 + 2);
    mtk_he_ap dis;
    mtk_he_parse(disabled, sizeof(disabled), &dis);
    mtk_he_fill_bss_color(t, &dis);
    CHECK(t[4] == 0 && t[5] == 5);                              // colour disabled by the AP
    mtk_he_ap none;
    mtk_he_parse(vht, sizeof(vht), &none);
    mtk_he_fill_bss_color(t, &none);
    CHECK(t[4] == 0 && t[5] == 0);

    memset(t, 0xcc, sizeof(t));
    mtk_he_fill_sta_v2(t, &ap, 0xfffa, 0);
    CHECK(same(t + 4, mac, 6) && same(t + 10, phy, 11) && t[21] == 2);
    CHECK(mtk_he_le16(t + 22) == 0xfffa && mtk_he_le16(t + 24) == 0 && mtk_he_le16(t + 26) == 0 && t[28] == 0xcc);
    CHECK(MTK_HE_STA_V2_LEN == 4 + 6 + 11 + 1 + 3 * 2);
    mtk_he_ap ap1 = ap;
    ap1.rx80 = 0xfffe;
    mtk_he_fill_sta_v2(t, &ap1, 0xfffa, 0);
    CHECK(mtk_he_le16(t + 22) == 0xfffe);                       // limited to the AP's one stream
    CHECK(MTK_HE_STA_TAG_V2 == 0x19 && MTK_HE_BSS_TAG_BASIC == 5 && MTK_HE_BSS_TAG_COLOR == 4);

    // whole messages still fit the core's 512-byte Msg and the 320-byte association frame
    CHECK(4 + 32 + 8 + 16 + 8 + 20 + 20 + MTK_HE_BSS_BASIC_LEN + MTK_HE_BSS_COLOR_LEN + 16 <= 512);
    CHECK(8 + 20 + 12 + 8 + 16 + MTK_HE_STA_V2_LEN + 16 + 16 + 28 + 8 <= 512);
    // header, cap/listen, SSID 32, rates, ext rates, RSN (PSK, 20 + 2), HT, VHT, HE, WMM
    CHECK(24 + 4 + 34 + 10 + 6 + 22 + 28 + 14 + MTK_HE_CAP_IE_LEN + 9 <= 320);

    // --- rates (kbit/s)
    CHECK(mtk_he_kbps(0, 1, 0, 0) == 8600);
    CHECK(mtk_he_kbps(11, 2, 2, 0) == 1200800);                 // 80 MHz, 2SS, MCS 11, 0.8 us: 1201 Mb/s
    CHECK(mtk_he_kbps(11, 1, 2, 0) == 600400);
    CHECK(mtk_he_kbps(9, 2, 1, 0) == 458800);
    CHECK(mtk_he_kbps(11, 2, 2, 1) == 1200800u * 136 / 144);
    CHECK(mtk_he_kbps(11, 2, 2, 2) == 1200800u * 136 / 160);
    CHECK(mtk_he_kbps(15, 1, 2, 0) == 600400);                  // clamped to MCS 11
    CHECK(mtk_he_kbps(7, 0, 0, 0) == 86000);                    // nss 0 counts as 1

    // --- TX status: mode 9:6, STBC 13, NSS 12:10, MCS 5:0
    uint8_t m = 0, n = 0;
    CHECK(mtk_he_txs_rate((8u << 6) | (1u << 10) | 11, &m, &n) && m == 11 && n == 2);    // HE SU, 2SS, MCS 11
    CHECK(mtk_he_txs_rate((9u << 6) | 3, &m, &n) && m == 3 && n == 1);                   // HE EXT SU
    CHECK(mtk_he_txs_rate((11u << 6) | (1u << 13) | (1u << 10) | 5, &m, &n) && n == 1);  // STBC halves 2 -> 1
    CHECK(mtk_he_txs_rate((10u << 6) | 15, &m, &n) && m == 11);                          // invalid MCS clamped
    CHECK(!mtk_he_txs_rate((4u << 6) | 9, &m, &n));                                       // VHT: not HE
    CHECK(!mtk_he_txs_rate((12u << 6), &m, &n) && !mtk_he_txs_rate(0, &m, &n));
    CHECK(mtk_he_txs_rate(0xffff0000u | (8u << 6) | 2, &m, &n) && m == 2);               // bits above 13 ignored

    // --- gates. mtkhe=0 (and anything that is not 1 or 2): never, whatever the rest says
    static const uint8_t chans[3] = {0, 6, 36};
    static const uint8_t fws[3] = {0, 1, MTK_HE_FW_UNKNOWN};
    for (uint32_t arg = 0; arg < 8; arg++)
        for (int bits = 0; bits < 64; bits++)
            for (int ch = 0; ch < 3; ch++)
                for (int fw = 0; fw < 3; fw++) {
                    int ok = mtk_he_join_allowed(arg, bits & 1, fws[fw], (bits >> 1) & 1, chans[ch], (bits >> 2) & 1,
                                                 (bits >> 3) & 1, (bits >> 4) & 1);
                    if (arg != MTK_HE_ON && arg != MTK_HE_INFRA_ONLY) CHECK(!ok);
                    if (!mtk_he_advertise(arg, bits & 1, fws[fw])) continue;
                    CHECK(arg == MTK_HE_ON);
                }
    CHECK(mtk_he_join_allowed(1, 1, MTK_HE_FW_UNKNOWN, 0, 36, 0, 1, 1));
    CHECK(mtk_he_join_allowed(2, 1, 1, 0, 149, 0, 1, 1));
    CHECK(!mtk_he_join_allowed(1, 1, 1, 0, 6, 0, 1, 1));        // 2.4 GHz only with mtkhe24=1
    CHECK(mtk_he_join_allowed(1, 1, 1, 0, 6, 1, 1, 1));
    CHECK(!mtk_he_join_allowed(1, 1, 0, 0, 36, 0, 1, 1));       // firmware says no HE
    CHECK(!mtk_he_join_allowed(1, 0, 1, 0, 36, 0, 1, 1));       // not an MT7925 with HE
    CHECK(!mtk_he_join_allowed(1, 1, 1, 1, 36, 0, 1, 1));       // blocked after an MCU error
    CHECK(!mtk_he_join_allowed(1, 1, 1, 0, 36, 0, 0, 1));       // AP without HE
    CHECK(!mtk_he_join_allowed(1, 1, 1, 0, 36, 0, 1, 0));       // legacy pass (no HT): no HE
    CHECK(!mtk_he_advertise(0, 1, 1) && !mtk_he_advertise(2, 1, 1) && !mtk_he_advertise(3, 1, 1));
    CHECK(mtk_he_advertise(1, 1, 1) && mtk_he_advertise(1, 1, MTK_HE_FW_UNKNOWN));
    CHECK(!mtk_he_advertise(1, 0, 1) && !mtk_he_advertise(1, 1, 0));

    printf("mtk_he_test ok\n");
    return 0;
}
