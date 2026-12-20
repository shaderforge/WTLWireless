// <wtl> project: wtlwireless | file: tools/mtktune/mtktune.c | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// Set the live data path limits (kMtkUcTune, admin): mtktune <ba|noba|stall> <value>   (0 = default)
// e.g. sudo mtktune ba 512  -> TX frames in flight while a block-ack session is up (default 128)
#include <IOKit/IOKitLib.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../src/core/MtkUserApi.h"

int main(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "usage: mtktune <ba|noba|stall> <value>\n"); return 2; }
    uint64_t key = !strcmp(argv[1], "ba") ? MTK_TUNE_TX_INFLIGHT_BA : !strcmp(argv[1], "noba") ? MTK_TUNE_TX_INFLIGHT :
                   !strcmp(argv[1], "stall") ? MTK_TUNE_STALL_SEC : 0;
    if (!key) { fprintf(stderr, "unknown key %s\n", argv[1]); return 2; }
    uint64_t in[2] = { key, strtoull(argv[2], NULL, 0) };
    io_service_t svc = IOServiceGetMatchingService(MACH_PORT_NULL, IOServiceMatching("WTLWireless"));
    if (!svc) { fprintf(stderr, "WTLWireless not found\n"); return 1; }
    io_connect_t c = 0;
    kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &c);
    IOObjectRelease(svc);
    if (kr) { fprintf(stderr, "IOServiceOpen: 0x%x\n", kr); return 1; }
    kr = IOConnectCallScalarMethod(c, kMtkUcTune, in, 2, NULL, NULL);
    IOServiceClose(c);
    if (kr) { fprintf(stderr, "tune: 0x%x%s\n", kr, kr == 0xe00002c1 ? " (needs sudo)" : ""); return 1; }
    printf("ok: %s = %llu\n", argv[1], (unsigned long long)in[1]);
    return 0;
}
