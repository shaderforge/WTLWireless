// <wtl> project: wtlwireless | file: tests/native/reject_test.c | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// M7 O1.3: MtkRejectTop.h (counts, minute window, top-10 text, known refusals).
#include "../../src/native/MtkRejectTop.h"
#include "../../src/native/MtkBeaconInfo.h"
#include <stdio.h>
#include <string.h>

static int fails, checks;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c); } } while (0)

int main(void) {
    static struct mtk_rej_top t;
    char s[600];
    mtk_rej_init(&t);
    CHECK(mtk_rej_note(&t, 0x161, 1000) == 1);          // new id: publish
    CHECK(mtk_rej_note(&t, 0x161, 2000) == 1);          // count 2
    CHECK(mtk_rej_note(&t, 0x161, 3000) == 0);          // count 3
    CHECK(mtk_rej_note(&t, 0x161, 4000) == 1);          // count 4
    for (int i = 0; i < 5; i++) mtk_rej_note(&t, 0xff, 5000 + i);
    mtk_rej_note(&t, 0x15a, 6000);
    CHECK(t.total == 10 && t.unknown == 5);
    mtk_rej_format(&t, 7000, s, sizeof(s));
    printf("%s\n", s);
    CHECK(strstr(s, "1m - ;") != NULL);
    CHECK(strstr(s, "I:ff=5~ I:161=4 I:15a=1") != NULL); // sorted by count, known marked
    // minute window: first refusal at 1000, a refusal at 61000 closes minute 1 (10 in it, 5 unknown)
    CHECK(mtk_rej_note(&t, 0x161, 61000) == 1);
    CHECK(t.have_last && t.last_total == 10 && t.last_unknown == 5);
    CHECK(t.win_total == 1);
    // three quiet minutes, then one: the last full minute is 0
    mtk_rej_note(&t, 0x161, 61000 + 4 * 60000 + 5);
    CHECK(t.last_total == 0 && t.last_unknown == 0 && t.win_total == 1);
    mtk_rej_format(&t, 61000 + 4 * 60000 + 5, s, sizeof(s));
    printf("%s\n", s);
    CHECK(strstr(s, "1m 0 (unknown 0)") != NULL);
    CHECK(strstr(s, "over 5 min") != NULL);
    // overflow and the top-10 cut
    mtk_rej_init(&t);
    for (uint32_t id = 1; id <= MTK_REJ_SLOTS + 3; id++)
        for (uint32_t c = 0; c < id; c++) mtk_rej_note(&t, id, 100);
    CHECK(t.n == MTK_REJ_SLOTS && t.overflow == (MTK_REJ_SLOTS + 1) + (MTK_REJ_SLOTS + 2) + (MTK_REJ_SLOTS + 3));
    mtk_rej_format(&t, 200, s, sizeof(s));
    int ids = 0;
    for (const char *p = s; (p = strstr(p, " I:")) != NULL; p++) ids++;
    CHECK(ids == (int)MTK_REJ_SHOW);
    CHECK(strstr(s, "I:30=48 I:2f=47") != NULL);
    CHECK(strstr(s, "overflow") != NULL);
    // a short buffer stays terminated
    char small[16];
    size_t k = mtk_rej_format(&t, 200, small, sizeof(small));
    CHECK(k == sizeof(small) - 1 && small[k] == 0);
    // no addresses: the text is digits, hex ids, letters of the fixed words only
    CHECK(strchr(s, ':') != NULL && strstr(s, "::") == NULL);
    // BEACON_INFO: header, fixed fields, elements, the 0x25 minimum and the 0x800 cap
    static uint8_t blk[MTK_BEACON_INFO_SIZE + 16];
    const uint8_t ap[6] = { 2, 0, 0, 0, 0, 1 };
    const uint8_t ies[] = { 0, 3, 'a', 'b', 'c', 3, 1, 40 };
    memset(blk, 0xee, sizeof(blk));
    uint32_t fl = mtk_beacon_info_fill(blk, ap, 100, 0x1411, ies, sizeof(ies));
    CHECK(fl == 36 + sizeof(ies));
    CHECK(blk[0] == fl && blk[1] == 0 && blk[2] == 0 && blk[3] == 0);
    CHECK(blk[4] == 0x80 && blk[5] == 0);
    CHECK(blk[8] == 0xff && blk[13] == 0xff && !memcmp(blk + 14, ap, 6) && !memcmp(blk + 20, ap, 6));
    CHECK(blk[36] == 100 && blk[37] == 0 && blk[38] == 0x11 && blk[39] == 0x14);
    CHECK(!memcmp(blk + 40, ies, sizeof(ies)));
    CHECK(blk[0x804] == 0 && blk[MTK_BEACON_INFO_SIZE] == 0xee);       // nothing written past the block
    CHECK(mtk_beacon_info_fill(blk, ap, 100, 0, NULL, 0) == 0);          // no elements: 36 < 0x25
    static uint8_t big[2048];
    memset(big, 0xdd, sizeof(big));
    CHECK(mtk_beacon_info_fill(blk, ap, 100, 0, big, sizeof(big)) == MTK_BEACON_INFO_FRAME_MAX);
    CHECK(blk[4 + MTK_BEACON_INFO_FRAME_MAX - 1] == 0xdd && blk[4 + MTK_BEACON_INFO_FRAME_MAX] == 0);
    // NSS getters
    CHECK(mtk_nss_current(0) == 1 && mtk_nss_current(2) == 2);
    CHECK(mtk_nss_max_for_ap(2, 1, 1) == 1 && mtk_nss_max_for_ap(2, 1, 4) == 2 && mtk_nss_max_for_ap(2, 0, 1) == 2);
    CHECK(mtk_nss_max_for_ap(0, 0, 0) == 1);
    printf("reject_test: %d/%d ok\n", checks - fails, checks);
    return fails ? 1 : 0;
}
