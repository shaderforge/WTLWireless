// <wtl> project: wtlwireless | file: tests/mtk_bapmf_test.c | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// M7 PMF: robust action categories, protection decision for block-ack frames, ADDBA repeat detection, MtkW9BaPmf text,
// TX status sample interval (src/core/MtkBaPmf.h, header only)
#include <stdio.h>
#include <string.h>
#include "../src/core/MtkBaPmf.h"

static int checks, fails;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c); } } while (0)

int main(void) {
    // ---- robust categories (802.11-2020 Table 9-51)
    CHECK(mtk_action_robust(3));             // block ack
    CHECK(mtk_action_robust(8));             // SA Query
    CHECK(mtk_action_robust(0) && mtk_action_robust(5) && mtk_action_robust(10) && mtk_action_robust(126));
    const uint8_t plain[] = {4, 7, 11, 15, 20, 21, 22, 127};
    for (unsigned i = 0; i < sizeof(plain); i++) CHECK(!mtk_action_robust(plain[i]));

    // ---- protect: MFP, PTK, switch, robust; the WPA2 path (mfp 0) never changes
    CHECK(mtk_action_tx_protect(1, 1, 1, 3) == 1);
    CHECK(mtk_action_tx_protect(0, 1, 1, 3) == 0);
    CHECK(mtk_action_tx_protect(1, 0, 1, 3) == 0);   // before the 4-way: no key in the card
    CHECK(mtk_action_tx_protect(1, 1, 0, 3) == 0);   // mtkbaprot=0
    CHECK(mtk_action_tx_protect(1, 1, 1, 4) == 0);   // public action stays plain
    CHECK(mtk_action_tx_protect(1, 1, 1, 127) == 0);

    // ---- ADDBA repeat
    CHECK(mtk_addba_rx_kind(1, 7, 7) == MTK_ADDBA_REPEAT);
    CHECK(mtk_addba_rx_kind(1, 7, 8) == MTK_ADDBA_NEW);
    CHECK(mtk_addba_rx_kind(0, 7, 7) == MTK_ADDBA_NEW);
    CHECK(mtk_addba_rx_kind(0, 0, 0) == MTK_ADDBA_NEW);  // after rxBaStop (token 0 reset, inactive)

    // ---- counters and text
    struct mtk_ba_stats b;
    memset(&b, 0, sizeof(b));
    char s[512];
    int k = mtk_ba_stats_fmt(s, sizeof(s), &b, 0, 1);
    CHECK(k > 0 && (size_t)k < sizeof(s));
    CHECK(!strcmp(s, "pmf 0 prot on; rx req 0 (prot 0) repeat 0 resp 0 (prot 0 fail 0) decl 0 tids -; tx req 0 (prot 0 fail 0) "
                     "resp 0 (prot 0) ok 0 refused 0 stale 0; delba rx 0 (prot 0)"));
    b.req_rx[0] = 3; b.req_new[0] = 1; b.req_rx[6] = 1; b.req_new[6] = 1; b.req_rx_prot = 4; b.req_repeat = 2;
    mtk_ba_stats_note_tx(&b.resp_tx, &b.resp_tx_prot, &b.resp_tx_fail, 1, 1);
    mtk_ba_stats_note_tx(&b.resp_tx, &b.resp_tx_prot, &b.resp_tx_fail, 1, 0);
    mtk_ba_stats_note_tx(&b.req_tx, &b.req_tx_prot, &b.req_tx_fail, 0, 1);
    CHECK(b.resp_tx == 2 && b.resp_tx_prot == 2 && b.resp_tx_fail == 1 && b.req_tx == 1 && b.req_tx_prot == 0 && b.req_tx_fail == 0);
    b.resp_rx = 1; b.resp_rx_prot = 1; b.resp_rx_ok = 1; b.delba_rx = 2; b.delba_rx_prot = 2;
    mtk_ba_stats_fmt(s, sizeof(s), &b, 1, 1);
    CHECK(!strcmp(s, "pmf 1 prot on; rx req 4 (prot 4) repeat 2 resp 2 (prot 2 fail 1) decl 0 tids 0:3/1 6:1/1; tx req 1 (prot 0 fail 0) "
                     "resp 1 (prot 1) ok 1 refused 0 stale 0; delba rx 2 (prot 2)"));
    // all eight TIDs with large values still fit and stay terminated in a small buffer
    for (int t = 0; t < 8; t++) { b.req_rx[t] = 4000000000u; b.req_new[t] = 4000000000u; }
    char small[40];
    mtk_ba_stats_fmt(small, sizeof(small), &b, 1, 0);
    CHECK(strlen(small) == sizeof(small) - 1 && !strncmp(small, "pmf 1 prot off; rx req ", 23));
    mtk_ba_stats_fmt(s, sizeof(s), &b, 1, 0);
    CHECK(strstr(s, " 7:4000000000/4000000000;") != NULL);

    // ---- TX status sample interval
    CHECK(mtk_txs_mask(64) == 63 && mtk_txs_mask(100) == 63 && mtk_txs_mask(1) == 15 && mtk_txs_mask(99999) == 4095);
    CHECK(mtk_txs_mask(0) == 0 && mtk_txs_mask(256) == 255);
    int n = 0;
    for (uint32_t q = 1; q <= 640; q++) n += mtk_txs_sample(q, 63, 1);
    CHECK(n == 10);                                    // default: every 64th, session or not (unchanged behaviour)
    n = 0;
    for (uint32_t q = 1; q <= 640; q++) n += mtk_txs_sample(q, 0, 0);
    CHECK(n == 10);                                    // 0: still sampled before the session (ADDBA SSN)
    n = 0;
    for (uint32_t q = 1; q <= 640; q++) n += mtk_txs_sample(q, 0, 1);
    CHECK(n == 0);                                     // 0: none while aggregating
    n = 0;
    for (uint32_t q = 1; q <= 4096; q++) n += mtk_txs_sample(q, 1023, 1);
    CHECK(n == 4);

    printf("mtk_bapmf_test: %d checks, %d failed\n", checks, fails);
    return fails ? 1 : 0;
}
