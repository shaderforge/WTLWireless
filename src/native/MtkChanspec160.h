// <wtl> project: wtlwireless | file: src/native/MtkChanspec160.h | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// M7 O5.2a: the chanspec of a 5 GHz BSS with 160 MHz (Broadcom width code 5; the Family sets channel flag 0x800 for it,
// ChanSpecConvToApple80211Channel 25G332). Only with allow160 (the core joins at 160 MHz: mtk160=1, mtk_chip_info.max_bw 3,
// or the link is 160 MHz); otherwise exactly mtkChanspec (160 shown as 80), so the default reports what they did.
// The width rule is the core's (MtkHe160.h mtk_op_width5), so a scan result and the join agree.
#ifndef MTK_CHANSPEC160_H
#define MTK_CHANSPEC160_H
#include "MtkChanspec.h"
#include "MtkChanspec6g.h"
#include "../core/MtkHe160.h"

static inline uint16_t mtkChanspec160(uint8_t ch, const uint8_t *ie, uint32_t len, int allow160) {
    if (allow160 && ch > 14) {
        uint8_t c80 = 0, c160 = 0;
        if (mtk_op_width5(ie, len, ch, &c80, &c160) == MTK_OPW_160) {
            uint16_t cs = mtkCs6(MTK_CS6_BAND_5G, ch, c160, 160);
            if (((cs >> 11) & 7) == 5) return cs;
        }
    }
    return mtkChanspec(ch, ie, len);
}
#endif
