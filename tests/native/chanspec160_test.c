// <wtl> project: wtlwireless | file: tests/native/chanspec160_test.c | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// M7 O5.2a: mtkChanspec160 (scan results / WCL_BSS_INFO with 160 MHz) against the IO80211Family 25G332 decoder: width code 5,
// primary = center - 14 + 4 * sideband, channel flags 0x800 (+0x100 for primaries 52-144). Without allow160 it must equal
// mtkChanspec for every input (the default reports what it did).
#include "../../src/native/MtkChanspec160.h"
#include <stdio.h>

static int fails, n;
static unsigned primary(uint16_t cs) {
    static const unsigned w[] = { 5, 10, 20, 40, 80, 160, 160, 0 };
    unsigned bw = (cs >> 11) & 7, c = cs & 0xff;
    if (w[bw] <= 20) return c;
    return c - w[bw] / 10 + 2 + 4 * ((cs >> 8) & 7);
}
static void check(const char *name, uint8_t ch, const uint8_t *ie, uint32_t len, int allow, unsigned bw, unsigned center,
                  uint32_t flags) {
    uint16_t cs = mtkChanspec160(ch, ie, len, allow);
    uint32_t f = mtkAppleChanFlags(cs);
    int ok = ((cs >> 11) & 7) == bw && (cs & 0xff) == center && primary(cs) == ch && f == flags &&
             (cs >> 14) == (ch > 14 ? 3u : 0u);
    n++;
    printf("%s %-24s ch %3u allow %d -> cs 0x%04x bw %u center %3u flags 0x%04x\n", ok ? "ok  " : "FAIL", name, ch, allow, cs,
           (cs >> 11) & 7, cs & 0xff, f);
    if (!ok) fails++;
}

int main(void) {
    const uint8_t vht160[]  = { 61, 22, 0, 0x05, [24] = 192, 5, 1, 42, 50, 0, 0 };
    const uint8_t vht160u[] = { 61, 22, 0, 0x05, [24] = 192, 5, 1, 122, 114, 0, 0 };
    const uint8_t vht160o[] = { 61, 22, 0, 0x05, [24] = 192, 5, 2, 114, 0, 0, 0 };
    const uint8_t vht80[]   = { 61, 22, 0, 0x05, [24] = 192, 5, 1, 42, 0, 0, 0 };
    const uint8_t ht40[]    = { 61, 22, 36, 0x05, [24] = 0 };
    check("160@50 prim 36", 36, vht160, sizeof(vht160), 1, 5, 50, 0x810);
    check("160@50 prim 48", 48, vht160, sizeof(vht160), 1, 5, 50, 0x810);
    check("160@50 prim 52 DFS", 52, vht160, sizeof(vht160), 1, 5, 50, 0x910);
    check("160@50 prim 64 DFS", 64, vht160, sizeof(vht160), 1, 5, 50, 0x910);
    check("160@114 prim 116", 116, vht160u, sizeof(vht160u), 1, 5, 114, 0x910);
    check("160@114 old style", 100, vht160o, sizeof(vht160o), 1, 5, 114, 0x910);
    check("160 not allowed", 36, vht160, sizeof(vht160), 0, 4, 42, 0x410);
    check("160 not allowed DFS", 52, vht160, sizeof(vht160), 0, 4, 58, 0x510);
    check("80 allowed", 36, vht80, sizeof(vht80), 1, 4, 42, 0x410);
    check("40 allowed", 36, ht40, sizeof(ht40), 1, 3, 38, 0x214);
    check("2.4 HT40 allowed", 6, ht40, sizeof(ht40), 1, 3, 8, 0x20c);
    // without allow160 exactly the old function, for all these inputs and every 5 GHz primary
    const uint8_t *ies[] = { vht160, vht160u, vht160o, vht80, ht40 };
    const uint32_t lens[] = { sizeof(vht160), sizeof(vht160u), sizeof(vht160o), sizeof(vht80), sizeof(ht40) };
    int same = 1;
    for (int i = 0; i < 5; i++)
        for (unsigned ch = 1; ch <= 177; ch++)
            if (mtkChanspec160((uint8_t)ch, ies[i], lens[i], 0) != mtkChanspec((uint8_t)ch, ies[i], lens[i])) same = 0;
    n++;
    printf("%s default equals mtkChanspec on all inputs\n", same ? "ok  " : "FAIL");
    if (!same) fails++;
    printf("chanspec160_test: %d/%d ok\n", n - fails, n);
    return fails ? 1 : 0;
}
