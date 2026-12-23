// <wtl> project: wtlwireless | file: tests/mtk_reg_test.c | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// M7 O1.2: MtkReg.h. The US domain from regdb equals the old table; CH/ETSI keeps 149-165 active; the old table is still
// there (mtkregdb=0, unknown countries); a country change waits for join/scan, is deferred while awdl0 is up and applied
// once it is down (US -> CH -> US, changes during AWDL).
#include "../src/core/MtkReg.h"
#include <stdio.h>

static int fails, checks;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c); } } while (0)

static int find(const uint8_t *ch, uint32_t n, uint8_t c) {
    for (uint32_t i = 0; i < n; i++) if (ch[i] == c) return (int)i;
    return -1;
}

static int same_domain(const char *a, int ua, const char *b, int ub) {
    uint8_t c1[MTK_REG_MAX_CH], c2[MTK_REG_MAX_CH];
    uint32_t f1[MTK_REG_MAX_CH], f2[MTK_REG_MAX_CH], n2a, n2b;
    uint32_t na = mtk_reg_channels(a, ua, 1, c1, f1, &n2a, NULL), nb = mtk_reg_channels(b, ub, 1, c2, f2, &n2b, NULL);
    return na == nb && n2a == n2b && !memcmp(c1, c2, na) && !memcmp(f1, f2, na * sizeof(uint32_t));
}

int main(void) {
    uint8_t ch[MTK_REG_MAX_CH];
    uint32_t fl[MTK_REG_MAX_CH], n2, n;
    int src;

    // the table is sorted (binary search) and knows the countries we care about
    for (unsigned i = 1; i < sizeof(mtk_regdb_ccs) / sizeof(mtk_regdb_ccs[0]); i++)
        CHECK(memcmp(mtk_regdb_ccs[i - 1].cc, mtk_regdb_ccs[i].cc, 2) < 0);
    CHECK(mtk_reg_find("US") >= 0 && mtk_reg_find("CH") >= 0 && mtk_reg_find("DE") >= 0 && mtk_reg_find("JP") >= 0);
    CHECK(mtk_reg_find("00") < 0 && mtk_reg_find("XZ") < 0 && mtk_reg_find("QQ") < 0);

    // US from regdb == the old US table (no regression for the tested default)
    CHECK(same_domain("US", 1, "US", 0));
    n = mtk_reg_channels("US", 1, 1, ch, fl, &n2, &src);
    CHECK(src == MTK_REG_SRC_REGDB && n == 36 && n2 == 11);
    CHECK(fl[find(ch, n, 149)] == 0 && fl[find(ch, n, 165)] == 0 && fl[find(ch, n, 36)] == 0);
    CHECK(fl[find(ch, n, 52)] == (MTK_REG_F_NO_IR | MTK_REG_F_RADAR) && fl[find(ch, n, 144)] == (MTK_REG_F_NO_IR | MTK_REG_F_RADAR));

    // CH (ETSI): 149-165 active (SRD with CLC), 12/13 active, 144 usable (touching rules) as DFS passive + radar, 36-48 active
    n = mtk_reg_channels("CH", 1, 1, ch, fl, &n2, &src);
    CHECK(src == MTK_REG_SRC_REGDB && n2 == 13 && n == 38);
    for (uint8_t c = 149; c <= 165; c += 4) CHECK(find(ch, n, c) >= 0 && fl[find(ch, n, c)] == 0);
    CHECK(fl[find(ch, n, 12)] == 0 && fl[find(ch, n, 13)] == 0);
    CHECK(find(ch, n, 144) >= 0 && fl[find(ch, n, 144)] == (MTK_REG_F_NO_IR | MTK_REG_F_RADAR));
    CHECK(fl[find(ch, n, 6)] == 0 && fl[find(ch, n, 44)] == 0);           // the other AWDL channels
    for (uint8_t c = 52; c <= 144; c += 4) if (c != 68 && (c < 68 || c >= 100)) CHECK(fl[find(ch, n, c)] == (MTK_REG_F_NO_IR | MTK_REG_F_RADAR));
    CHECK(same_domain("CH", 1, "DE", 1) && same_domain("CH", 1, "LI", 1) && same_domain("CH", 1, "AT", 1));

    // no CLC table (e.g. MT7927): non-FCC keeps 149-165 passive so flat 23 dBm is not probed on SRD; FCC stays active
    n = mtk_reg_channels("DE", 1, 0, ch, fl, &n2, &src);
    CHECK(src == MTK_REG_SRC_REGDB && n == 38 && n2 == 13);
    for (uint8_t c = 149; c <= 165; c += 4) CHECK(find(ch, n, c) >= 0 && fl[find(ch, n, c)] == MTK_REG_F_NO_IR);
    CHECK(fl[find(ch, n, 36)] == 0 && fl[find(ch, n, 12)] == 0);
    n = mtk_reg_channels("US", 1, 0, ch, fl, &n2, &src);
    for (uint8_t c = 149; c <= 165; c += 4) CHECK(find(ch, n, c) >= 0 && fl[find(ch, n, c)] == 0);

    // the old table: CH passive on 149-165 and 12/13, 144 present (what Z1b3's counter-test needs with mtkregdb=0)
    n = mtk_reg_channels("CH", 0, 1, ch, fl, &n2, &src);
    CHECK(src == MTK_REG_SRC_LEGACY && n == 38 && n2 == 13);
    CHECK(fl[find(ch, n, 149)] == MTK_REG_F_NO_IR && fl[find(ch, n, 12)] == MTK_REG_F_NO_IR && find(ch, n, 144) >= 0);
    // unknown / world: the old table even with regdb on
    CHECK(same_domain("00", 1, "00", 0) && same_domain("QQ", 1, "CH", 0));

    // JP: 149-165 not usable (regdb), DFS stays passive; RU: 52-64 radar-free in regdb, still passive + radar here
    n = mtk_reg_channels("JP", 1, 1, ch, fl, &n2, &src);
    CHECK(find(ch, n, 149) < 0 && find(ch, n, 36) >= 0);
    n = mtk_reg_channels("RU", 1, 1, ch, fl, &n2, &src);
    CHECK(find(ch, n, 52) >= 0 && fl[find(ch, n, 52)] == (MTK_REG_F_NO_IR | MTK_REG_F_RADAR));
    // no country gets a channel outside the core's list, every DFS channel is passive + radar
    for (unsigned i = 0; i < sizeof(mtk_regdb_ccs) / sizeof(mtk_regdb_ccs[0]); i++) {
        n = mtk_reg_channels(mtk_regdb_ccs[i].cc, 1, 1, ch, fl, &n2, &src);
        int ok = n <= MTK_REG_MAX_CH && n2 <= 13;
        for (uint32_t k = 0; k < n; k++) {
            if (mtk_reg_is_dfs(ch[k]) && fl[k] != (MTK_REG_F_NO_IR | MTK_REG_F_RADAR)) ok = 0;
            if (k < n2 && ch[k] > 13) ok = 0;
            if (k >= n2 && ch[k] < 36) ok = 0;
        }
        if (!ok) printf("bad domain %c%c\n", mtk_regdb_ccs[i].cc[0], mtk_regdb_ccs[i].cc[1]);
        CHECK(ok);
    }

    // ---- when: US -> CH -> US, joins / scans, AWDL up and down ---------------------------------------------------
    struct mtk_reg_cs s;
    mtk_reg_cs_init(&s, "US");
    CHECK(mtk_reg_cs_service(&s, 0, 0, 0, 1) == MTK_REG_WAIT);            // nothing pending
    CHECK(mtk_reg_cs_set(&s, "c1") == -1 && !s.pending);                   // invalid
    CHECK(mtk_reg_cs_set(&s, "CH") == 0 && s.pending);
    CHECK(mtk_reg_cs_service(&s, 0, 1, 0, 1) == MTK_REG_WAIT);            // join / scan busy: wait as before
    CHECK(mtk_reg_cs_service(&s, 1, 0, 0, 1) == MTK_REG_WAIT);            // firmware dead
    CHECK(mtk_reg_cs_service(&s, 0, 0, 0, 1) == MTK_REG_APPLY && !memcmp(s.cur, "CH", 2) && s.applied == 1);
    CHECK(mtk_reg_cs_service(&s, 0, 0, 0, 1) == MTK_REG_WAIT);
    CHECK(mtk_reg_cs_set(&s, "US") == 0);
    CHECK(mtk_reg_cs_service(&s, 0, 0, 0, 1) == MTK_REG_APPLY && !memcmp(s.cur, "US", 2) && s.applied == 2);

    // change during AWDL: deferred (counted once), not dropped; applied when awdl0 goes down
    CHECK(mtk_reg_cs_set(&s, "CH") == 0);
    for (int t = 0; t < 50; t++) CHECK(mtk_reg_cs_service(&s, 0, 0, 1, 1) == MTK_REG_DEFER_AWDL);
    CHECK(s.deferred == 1 && s.pending && !memcmp(s.cur, "US", 2));
    CHECK(mtk_reg_cs_service(&s, 0, 1, 0, 1) == MTK_REG_WAIT);            // AWDL down but a scan runs
    CHECK(mtk_reg_cs_service(&s, 0, 0, 0, 1) == MTK_REG_APPLY && !memcmp(s.cur, "CH", 2) && s.applied == 3);

    // CH -> US -> CH while AWDL stays up: settles without a reload
    CHECK(mtk_reg_cs_set(&s, "US") == 0);
    CHECK(mtk_reg_cs_service(&s, 0, 0, 1, 1) == MTK_REG_DEFER_AWDL && s.deferred == 2);
    CHECK(mtk_reg_cs_set(&s, "CH") == 0 && s.pending);
    CHECK(mtk_reg_cs_service(&s, 0, 0, 1, 1) == MTK_REG_SETTLED && !s.pending && s.applied == 3 && s.settled == 1);
    CHECK(mtk_reg_cs_service(&s, 0, 0, 0, 1) == MTK_REG_WAIT);

    // US asked twice during AWDL, AWDL down: one reload
    CHECK(mtk_reg_cs_set(&s, "US") == 0 && mtk_reg_cs_set(&s, "US") == 0 && s.sets == 7);
    CHECK(mtk_reg_cs_service(&s, 0, 0, 1, 1) == MTK_REG_DEFER_AWDL);
    CHECK(mtk_reg_cs_service(&s, 0, 0, 0, 1) == MTK_REG_APPLY && !memcmp(s.cur, "US", 2) && s.applied == 4);

    // deferral off (mtkcountryawdl=0): applied under AWDL, as before M7
    CHECK(mtk_reg_cs_set(&s, "CH") == 0);
    CHECK(mtk_reg_cs_service(&s, 0, 0, 1, 0) == MTK_REG_APPLY && !memcmp(s.cur, "CH", 2));
    // XZ / 00 are the world rules
    CHECK(mtk_reg_cs_set(&s, "XZ") == 0 && !memcmp(s.want, "00", 2));
    CHECK(mtk_reg_cs_service(&s, 0, 0, 0, 1) == MTK_REG_APPLY && !memcmp(s.cur, "00", 2));

    printf("mtk_reg_test: %d/%d checks passed\n", checks - fails, checks);
    return fails ? 1 : 0;
}
