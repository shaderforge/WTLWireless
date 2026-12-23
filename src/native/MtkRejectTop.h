// <wtl> project: wtlwireless | file: src/native/MtkRejectTop.h | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// M7 O1.3: which requests the controller refuses (isCommandProhibited), how often, and how many per minute. Published as
// MtkNativeRejectTop: the ten most refused ids with their counts, a "~" after the ones refused on purpose (see
// mtk_rej_known), the last full minute and the average since the first refusal. Ids and counts only: no addresses, names
// or payload bytes. Pure C, no kernel headers: host-tested in tests/native/reject_test.c.
#ifndef MTK_REJECT_TOP_H
#define MTK_REJECT_TOP_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#ifdef KERNEL
#include <libkern/libkern.h>     // snprintf
#else
#include <stdio.h>
#endif

#define MTK_REJ_SLOTS 48u          // distinct ids kept; more are counted in overflow
#define MTK_REJ_SHOW 10u           // ids shown
#define MTK_REJ_WINDOW_MS 60000u

struct mtk_rej_entry {
    uint32_t id;
    uint32_t count;
};

struct mtk_rej_top {
    struct mtk_rej_entry e[MTK_REJ_SLOTS];
    uint32_t n, overflow;
    uint32_t total, unknown;               // since start; unknown = not refused on purpose
    uint64_t first_ms;                     // uptime of the first refusal
    uint64_t win_start_ms;
    uint32_t win_total, win_unknown;       // the running minute
    uint32_t last_total, last_unknown;     // the last full minute
    uint8_t have_last;
};

// Requests refused on purpose, with the reason in the M7 report (track-M7-O1.md):
//   0xff  BTCOEX_PROFILE get/set: Apple's handler reads/writes the BCM firmware's "btc_profile" iovar (versioned per-band
//         coexistence profiles). There is no such table in the MT7925 firmware interface; inventing one would tell
//         bluetoothd / WirelessCoexManager that a profile is in force when it is not.
//   0x167 HW_ADDR (Tahoe): WCL keeps the MAC it has; answering changes how WCL builds join requests (not tested).
//   0x1c1 WCL channel info (Tahoe): layout not read; WCL keeps its own list.
static inline int mtk_rej_known(uint32_t id) {
    return id == 0xffu || id == 0x167u || id == 0x1c1u;
}

static inline void mtk_rej_init(struct mtk_rej_top *t) { memset(t, 0, sizeof(*t)); }

// One refusal. Returns 1 when the published text should be refreshed: a new id, a count reaching a power of two, or a
// finished minute (cheap enough for every call: a linear search over at most MTK_REJ_SLOTS ids).
static inline int mtk_rej_note(struct mtk_rej_top *t, uint32_t id, uint64_t now_ms) {
    int publish = 0;
    int known = mtk_rej_known(id);
    if (!t->total) { t->first_ms = now_ms; t->win_start_ms = now_ms; }
    while (now_ms >= t->win_start_ms + MTK_REJ_WINDOW_MS) {        // close finished minutes (a quiet one counts 0)
        t->last_total = t->win_total;
        t->last_unknown = t->win_unknown;
        t->have_last = 1;
        t->win_total = t->win_unknown = 0;
        if (now_ms - t->win_start_ms >= 2u * MTK_REJ_WINDOW_MS) {    // more than one quiet minute: jump
            t->win_start_ms = now_ms - (now_ms - t->win_start_ms) % MTK_REJ_WINDOW_MS;
            t->last_total = t->last_unknown = 0;
        } else {
            t->win_start_ms += MTK_REJ_WINDOW_MS;
        }
        publish = 1;
    }
    t->total++;
    t->win_total++;
    if (!known) { t->unknown++; t->win_unknown++; }
    uint32_t i = 0;
    for (; i < t->n; i++)
        if (t->e[i].id == id) break;
    if (i == t->n) {
        if (t->n < MTK_REJ_SLOTS) {
            t->e[t->n].id = id;
            t->e[t->n].count = 1;
            t->n++;
            return 1;
        }
        t->overflow++;
        return publish;
    }
    uint32_t c = ++t->e[i].count;
    return publish || (c & (c - 1)) == 0;
}

// "1m 3 (unknown 0); avg 0.4/min over 12 min; total 290 unknown 1; I:161=286 I:ff=3~ ..." (I = isCommandProhibited)
static inline size_t mtk_rej_format(const struct mtk_rej_top *t, uint64_t now_ms, char *buf, size_t len) {
    if (!buf || !len) return 0;
    buf[0] = 0;
    size_t k = 0;
    uint64_t span = now_ms > t->first_ms ? now_ms - t->first_ms : 0;
    uint64_t mins10 = span / 6000u;                                  // tenths of a minute
    uint64_t avg10 = mins10 ? (uint64_t)t->unknown * 100u / mins10 : 0;   // tenths per minute
#define MTK_REJ_PUT(...) do { if (k < len) { int w_ = snprintf(buf + k, len - k, __VA_ARGS__); if (w_ > 0) k += (size_t)w_; } } while (0)
    if (t->have_last) MTK_REJ_PUT("1m %u (unknown %u); ", t->last_total, t->last_unknown);
    else MTK_REJ_PUT("1m - ; ");
    MTK_REJ_PUT("avg unknown %llu.%llu/min over %llu min; total %u unknown %u", (unsigned long long)(avg10 / 10u),
                (unsigned long long)(avg10 % 10u), (unsigned long long)(span / 60000u), t->total, t->unknown);
    uint8_t shown[MTK_REJ_SLOTS];
    memset(shown, 0, sizeof(shown));
    for (uint32_t s = 0; s < MTK_REJ_SHOW && s < t->n; s++) {
        uint32_t best = t->n;
        for (uint32_t i = 0; i < t->n; i++)
            if (!shown[i] && (best == t->n || t->e[i].count > t->e[best].count ||
                              (t->e[i].count == t->e[best].count && t->e[i].id < t->e[best].id)))
                best = i;
        shown[best] = 1;
        MTK_REJ_PUT("%s I:%x=%u%s", s ? "" : ";", t->e[best].id, t->e[best].count, mtk_rej_known(t->e[best].id) ? "~" : "");
    }
    if (t->overflow) MTK_REJ_PUT("; overflow %u", t->overflow);
#undef MTK_REJ_PUT
    if (k >= len) k = len - 1;
    return k;
}

#endif
