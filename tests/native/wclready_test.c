// <wtl> project: wtlwireless | file: tests/native/wclready_test.c | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// Host test for src/native/MtkWclReady.h (Z1b3): which pending 0x37 + 0x31 request goes out, waits or is dropped.
#include "../../src/native/MtkWclReady.h"
#include <stdio.h>

static int fails, checks;
static void check(int cond, const char *name) {
    checks++;
    printf("%s %s\n", cond ? "ok  " : "FAIL", name);
    if (!cond) fails++;
}

// A whole boot: start request, awdl0 up, a power-on while awdl0 is up, awdl0 down, another power-on.
static void sequence(uint8_t mode, uint32_t *posts_out, uint32_t *awdl_up_posts_out) {
    int pending = 1, awdl = 0;
    uint32_t posts = 0, awdl_posts = 0;
    // events: 0 poll, 1 awdl up, 2 power-on request, 3 awdl down
    static const int ev[] = { 0, 0, 1, 0, 2, 0, 0, 0, 3, 0, 2, 0, 1, 2, 0 };
    for (unsigned i = 0; i < sizeof(ev) / sizeof(ev[0]); i++) {
        if (ev[i] == 1) awdl = 1;
        else if (ev[i] == 3) awdl = 0;
        else if (ev[i] == 2) pending = mode != MTK_WCLR_MODE_OFF;
        int d = mtk_wclr_decide(mode, pending, posts, awdl);
        if (d == MTK_WCLR_POST) { posts++; if (awdl) awdl_posts++; pending = 0; }
        else if (d == MTK_WCLR_DROP) pending = 0;
    }
    *posts_out = posts;
    *awdl_up_posts_out = awdl_posts;
}

int main(void) {
    check(mtk_wclr_mode_from_arg(0) == MTK_WCLR_MODE_OFF, "arg 0 off");
    check(mtk_wclr_mode_from_arg(1) == MTK_WCLR_MODE_EVERY, "arg 1 every");
    check(mtk_wclr_mode_from_arg(2) == MTK_WCLR_MODE_GUARD, "arg 2 guard");
    check(mtk_wclr_mode_from_arg(3) == MTK_WCLR_MODE_ONCE, "arg 3 once");
    check(mtk_wclr_mode_from_arg(7) == MTK_WCLR_MODE_EVERY, "arg 7 every (old: any non-zero)");

    for (uint8_t m = 0; m <= 3; m++) check(mtk_wclr_decide(m, 0, 0, 0) == MTK_WCLR_WAIT, "nothing pending waits");
    check(mtk_wclr_decide(MTK_WCLR_MODE_EVERY, 1, 5, 1) == MTK_WCLR_POST, "every: posts again, awdl up or not");
    check(mtk_wclr_decide(MTK_WCLR_MODE_GUARD, 1, 0, 0) == MTK_WCLR_POST, "guard: first post with awdl0 down");
    check(mtk_wclr_decide(MTK_WCLR_MODE_GUARD, 1, 0, 1) == MTK_WCLR_DEFER, "guard: first post waits for awdl0 down");
    check(mtk_wclr_decide(MTK_WCLR_MODE_GUARD, 1, 1, 0) == MTK_WCLR_DROP, "guard: repeat dropped");
    check(mtk_wclr_decide(MTK_WCLR_MODE_ONCE, 1, 0, 1) == MTK_WCLR_POST, "once: first post even with awdl0 up");
    check(mtk_wclr_decide(MTK_WCLR_MODE_ONCE, 1, 1, 0) == MTK_WCLR_DROP, "once: repeat dropped");

    uint32_t p, a;
    sequence(MTK_WCLR_MODE_EVERY, &p, &a);
    check(p == 4 && a == 2, "boot sequence, every: 4 posts, 2 with awdl0 up (Run 1 behaviour)");
    sequence(MTK_WCLR_MODE_GUARD, &p, &a);
    check(p == 1 && a == 0, "boot sequence, guard: 1 post, none with awdl0 up");
    sequence(MTK_WCLR_MODE_ONCE, &p, &a);
    check(p == 1 && a == 0, "boot sequence, once: 1 post (before awdl0)");
    sequence(MTK_WCLR_MODE_OFF, &p, &a);
    check(p == 0, "boot sequence, off: none");

    check(mtk_wclr_decide_cc(1, 0, 0, 0) == MTK_WCLR_WAIT, "cc: nothing pending waits");
    check(mtk_wclr_decide_cc(0, 1, 0, 0) == MTK_WCLR_DROP, "cc: off (default) drops");
    check(mtk_wclr_decide_cc(1, 1, 0, 0) == MTK_WCLR_POST, "cc: country change posts with awdl0 down");
    check(mtk_wclr_decide_cc(1, 1, 0, 1) == MTK_WCLR_DEFER, "cc: waits while awdl0 is up");
    check(mtk_wclr_decide_cc(1, 1, MTK_WCLR_CC_MAX - 1, 0) == MTK_WCLR_POST, "cc: last allowed post");
    check(mtk_wclr_decide_cc(1, 1, MTK_WCLR_CC_MAX, 0) == MTK_WCLR_DROP, "cc: capped, a flapping country cannot loop the chain");

    printf("%d/%d checks passed\n", checks - fails, checks);
    return fails ? 1 : 0;
}
