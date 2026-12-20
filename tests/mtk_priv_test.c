// <wtl> project: wtlwireless | file: tests/mtk_priv_test.c | author: watchthelight </wtl>
// Host test for the diagnostics privacy helpers (MtkPriv.h, M7 O8): MACs shortened to the last two bytes, SSIDs reduced to
// length and hash unless the debug switch (mtkdbgmac=1) asks for the full text. Uses made up values only.
#include "../src/core/MtkPriv.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); exit(1); } } while (0)

int main(void) {
    const uint8_t m[6] = {0x02, 0x11, 0x22, 0x33, 0xab, 0xcd};      // locally administered, not a real device
    CHECK(!strcmp(mtk_macs(m, 1).s, "02:11:22:33:ab:cd"));
    CHECK(!strcmp(mtk_macs(m, 0).s, "**:**:**:**:ab:cd"));
    // nothing of the OUI or the first peer bytes may survive in the short form
    struct mtk_macstr s0 = mtk_macs(m, 0);
    CHECK(!strstr(s0.s, "02") && !strstr(s0.s, "11") && !strstr(s0.s, "22") && !strstr(s0.s, "33"));
    CHECK(strlen(s0.s) == 17);
    CHECK(!strcmp(mtk_macs(NULL, 0).s, "-"));
    const uint8_t z[6] = {0};
    CHECK(!strcmp(mtk_macs(z, 0).s, "**:**:**:**:00:00"));
    const uint8_t ff[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    CHECK(!strcmp(mtk_macs(ff, 1).s, "ff:ff:ff:ff:ff:ff"));

    char o[34];
    const char *ssid = "ExampleNet";
    CHECK(!strcmp(mtk_priv_ssid(o, sizeof(o), ssid, 10, 1), "ExampleNet"));
    mtk_priv_ssid(o, sizeof(o), ssid, 10, 0);
    CHECK(o[0] == '[' && !strncmp(o + 1, "10:", 3) && o[8] == ']' && !o[9]);   // "[10:xxxx]"
    CHECK(!strstr(o, "Example"));
    char o2[34];
    mtk_priv_ssid(o2, sizeof(o2), "ExampleNet", 10, 0);
    CHECK(!strcmp(o, o2));                                                      // stable: the same network looks the same
    mtk_priv_ssid(o2, sizeof(o2), "ExampleNeu", 10, 0);
    CHECK(strcmp(o, o2));                                                       // a different name gives another hash
    mtk_priv_ssid(o, sizeof(o), "a;b/c\x01", 6, 1);
    CHECK(!strcmp(o, "a?b?c?"));                                                // list separators and control bytes
    mtk_priv_ssid(o, sizeof(o), "x", 1, 0);
    CHECK(o[0] == '[' && o[1] == '1' && o[2] == ':' && o[7] == ']');
    mtk_priv_ssid(o, sizeof(o), "", 0, 0);
    CHECK(!strncmp(o, "[0:", 3));
    char big[40];
    memset(big, 'A', sizeof(big));
    mtk_priv_ssid(o, sizeof(o), big, 200, 1);                                  // length is capped at 32
    CHECK(strlen(o) == 32);
    mtk_priv_ssid(o, sizeof(o), big, 200, 0);
    CHECK(!strncmp(o, "[32:", 4));
    char tiny[6];
    mtk_priv_ssid(tiny, sizeof(tiny), ssid, 10, 0);                            // small buffer: cut, always terminated
    CHECK(strlen(tiny) == 5);
    mtk_priv_ssid(tiny, sizeof(tiny), ssid, 10, 1);
    CHECK(!strcmp(tiny, "Examp"));
    mtk_priv_ssid(tiny, 0, ssid, 10, 1);                                       // no room: untouched
    printf("mtk_priv_test: ok\n");
    return 0;
}
