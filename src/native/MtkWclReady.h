// <wtl> project: wtlwireless | file: src/native/MtkWclReady.h | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// Z1b3: when a pending "driver available + interfaces reset complete" (events 0x37 + 0x31) goes out. Each post makes
// IO80211Family's WCL run its firmware-loaded chain (WCLSystemStateManager -> 0x1a0003 -> WCLConfigManager: country SET 0x33,
// card capabilities, 0x167, 0x1c1; WCLScanManager 0x1be; WCLNetManager 0x188; WCLRoamManager roam profile; WCLBGScanManager
// BG / offload scan; WCL11axManager). Pure C, no kernel headers: host-tested in tests/native/wclready_test.c.
#ifndef MTK_WCL_READY_H
#define MTK_WCL_READY_H

#include <stdint.h>

enum {
    MTK_WCLR_MODE_OFF   = 0,
    MTK_WCLR_MODE_EVERY = 1,   // every request: start + each power-on (Sequoia default, mtkwclready=1)
    MTK_WCLR_MODE_GUARD = 2,   // once per start, never while awdl0's data path is up (default with mtkhe=1, mtkwclready=2)
    MTK_WCLR_MODE_ONCE  = 3,   // once per start (mtkwclready=3)
};

enum { MTK_WCLR_WAIT = 0, MTK_WCLR_POST = 1, MTK_WCLR_DEFER = 2, MTK_WCLR_DROP = 3 };

// boot-arg value -> mode: 0 off, 2 / 3 as given, any other non-zero value the old behaviour
static inline uint8_t mtk_wclr_mode_from_arg(uint32_t v) {
    return v == 0 ? MTK_WCLR_MODE_OFF : (v == 2 || v == 3) ? (uint8_t)v : MTK_WCLR_MODE_EVERY;
}

// pending = a request is waiting; posts = 0x37 + 0x31 sent since start; awdl_up = awdl0's data path is enabled
static inline int mtk_wclr_decide(uint8_t mode, int pending, uint32_t posts, int awdl_up) {
    if (!pending) return MTK_WCLR_WAIT;
    if (mode == MTK_WCLR_MODE_OFF) return MTK_WCLR_DROP;
    if (mode == MTK_WCLR_MODE_EVERY) return MTK_WCLR_POST;
    if (posts) return MTK_WCLR_DROP;
    if (mode == MTK_WCLR_MODE_GUARD && awdl_up) return MTK_WCLR_DEFER;
    return MTK_WCLR_POST;
}

// R3 H2 part 2: a country change handed to the core re-runs WCL's firmware-loaded chain so WCL reloads its channel info
// (GET 0x1c1) for the new domain. Opt-in (mtkwclcc=1), outside the once-per-start modes. cc_pending = such a reload is
// waiting; posts = reloads posted since start (capped: a country that keeps changing must not loop the chain); awdl_up as above
enum { MTK_WCLR_CC_MAX = 4 };
static inline int mtk_wclr_decide_cc(int enabled, int cc_pending, uint32_t posts, int awdl_up) {
    if (!cc_pending) return MTK_WCLR_WAIT;
    if (!enabled || posts >= MTK_WCLR_CC_MAX) return MTK_WCLR_DROP;
    if (awdl_up) return MTK_WCLR_DEFER;       // Z1b3: a chain rerun while awdl0 is up cost the slot sync
    return MTK_WCLR_POST;
}

#endif
