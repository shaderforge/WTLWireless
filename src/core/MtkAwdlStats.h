/* <wtl> project: wtlwireless | file: src/core/MtkAwdlStats.h | author: watchthelight </wtl>
 * SPDX-License-Identifier: ISC
 * M7 O2.1: AWDL sync quality as numbers that compare across runs. mtk_awdl_observe feeds it for every sync frame of the
 * followed master: whether the frame's slot matched our raster (in / out) and |prediction error| in us (raster jumps,
 * |err| > MTK_AWDL_SYNC_JUMP_US, are counted apart and kept out of the histogram, as MtkAwdlSyncErrUs does).
 *   - a histogram of |err| since awdl0 started: 64 buckets, exact below 8 us, then 4 per octave (<= 25 % wide) up to
 *     ~131 ms; p50 / p95 are bucket upper bounds (capped by the exact max);
 *   - per minute: in, out, hit rate, p50 / p95 / max of that minute, jumps; a ring of the last MTK_AWDL_MIN_RING minutes
 *     (empty minutes count: no sync from the master is a result too).
 * Hot path: one count leading zeros and three increments. Diagnostics only: nothing here changes the raster.
 * Pure C, host-tested in tests/mtk_awdl_test.c. */
#ifndef MTK_AWDL_STATS_H
#define MTK_AWDL_STATS_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#ifdef KERNEL
#include <libkern/libkern.h>     /* snprintf */
#else
#include <stdio.h>
#endif

#define MTK_AWDL_ERR_BUCKETS 64u
#define MTK_AWDL_MIN_RING 10u
#define MTK_AWDL_MIN_US 60000000ull

struct mtk_awdl_minute {
    uint32_t minute;                       /* minutes since the first sample, 0 = the first */
    uint32_t in, out, n, jumps;            /* n = error samples */
    uint32_t p50, p95, max;                /* us */
};

struct mtk_awdl_stats {
    uint32_t hist[MTK_AWDL_ERR_BUCKETS];   /* since start */
    uint32_t hist_n, hist_max, jumps;
    uint16_t cur_hist[MTK_AWDL_ERR_BUCKETS];   /* the running minute (saturates at 65535) */
    uint32_t cur_in, cur_out, cur_n, cur_jumps, cur_max, cur_minute;
    uint64_t cur_start_us;
    uint8_t started;
    struct mtk_awdl_minute ring[MTK_AWDL_MIN_RING];
    uint32_t ring_count;                   /* minutes closed; newest at (ring_count - 1) % MTK_AWDL_MIN_RING */
};

static inline uint32_t mtk_awdl_err_bucket(uint32_t v) {
    if (v < 8u) return v;
    uint32_t e = 31u - (uint32_t)__builtin_clz(v);           /* >= 3 */
    uint32_t idx = 8u + (e - 3u) * 4u + ((v >> (e - 2u)) & 3u);
    return idx < MTK_AWDL_ERR_BUCKETS ? idx : MTK_AWDL_ERR_BUCKETS - 1u;
}

/* largest value that lands in bucket idx (the last bucket is open: UINT32_MAX) */
static inline uint32_t mtk_awdl_bucket_upper(uint32_t idx) {
    if (idx < 8u) return idx;
    if (idx >= MTK_AWDL_ERR_BUCKETS - 1u) return UINT32_MAX;
    uint32_t e = (idx - 8u) / 4u + 3u, m = (idx - 8u) % 4u;
    return ((5u + m) << (e - 2u)) - 1u;
}

/* pct of n samples (1..100): the upper bound of the bucket holding that rank, capped by max */
static inline uint32_t mtk_awdl_hist_pct32(const uint32_t *h, uint32_t n, uint32_t max, uint32_t pct) {
    if (!n) return 0;
    uint64_t rank = ((uint64_t)n * pct + 99u) / 100u;       /* ceil */
    if (!rank) rank = 1;
    uint64_t acc = 0;
    for (uint32_t i = 0; i < MTK_AWDL_ERR_BUCKETS; i++) {
        acc += h[i];
        if (acc >= rank) { uint32_t u = mtk_awdl_bucket_upper(i); return u < max ? u : max; }
    }
    return max;
}

static inline uint32_t mtk_awdl_hist_pct16(const uint16_t *h, uint32_t max, uint32_t pct) {
    uint32_t w[MTK_AWDL_ERR_BUCKETS], n = 0;
    for (uint32_t i = 0; i < MTK_AWDL_ERR_BUCKETS; i++) { w[i] = h[i]; n += h[i]; }
    return mtk_awdl_hist_pct32(w, n, max, pct);
}

static inline void mtk_awdl_stats_close_minute(struct mtk_awdl_stats *s) {
    struct mtk_awdl_minute *m = &s->ring[s->ring_count % MTK_AWDL_MIN_RING];
    m->minute = s->cur_minute;
    m->in = s->cur_in; m->out = s->cur_out; m->n = s->cur_n; m->jumps = s->cur_jumps;
    m->p50 = mtk_awdl_hist_pct16(s->cur_hist, s->cur_max, 50u);
    m->p95 = mtk_awdl_hist_pct16(s->cur_hist, s->cur_max, 95u);
    m->max = s->cur_max;
    s->ring_count++;
    memset(s->cur_hist, 0, sizeof(s->cur_hist));
    s->cur_in = s->cur_out = s->cur_n = s->cur_jumps = s->cur_max = 0;
    s->cur_minute++;
    s->cur_start_us += MTK_AWDL_MIN_US;
}

/* Close every minute that ended before now_us. Called before each sample and from the 1 s publish. */
static inline void mtk_awdl_stats_roll(struct mtk_awdl_stats *s, uint64_t now_us) {
    if (!s->started) { s->started = 1u; s->cur_start_us = now_us; return; }
    if (now_us < s->cur_start_us) return;                      /* clock went back: keep the minute */
    uint64_t behind = (now_us - s->cur_start_us) / MTK_AWDL_MIN_US;
    if (behind > MTK_AWDL_MIN_RING + 1u) {                     /* a long gap: close this one, skip to the last ten */
        mtk_awdl_stats_close_minute(s);
        uint64_t skip = behind - 1u - MTK_AWDL_MIN_RING;
        s->cur_minute += (uint32_t)skip;
        s->cur_start_us += skip * MTK_AWDL_MIN_US;
    }
    while (now_us >= s->cur_start_us + MTK_AWDL_MIN_US) mtk_awdl_stats_close_minute(s);
}

static inline void mtk_awdl_stats_slot(struct mtk_awdl_stats *s, int in_slot, uint64_t now_us) {
    mtk_awdl_stats_roll(s, now_us);
    if (in_slot) s->cur_in++; else s->cur_out++;
}

static inline void mtk_awdl_stats_err(struct mtk_awdl_stats *s, uint32_t abs_err_us, uint64_t now_us) {
    mtk_awdl_stats_roll(s, now_us);
    uint32_t b = mtk_awdl_err_bucket(abs_err_us);
    s->hist[b]++;
    s->hist_n++;
    if (abs_err_us > s->hist_max) s->hist_max = abs_err_us;
    if (s->cur_hist[b] != 0xffffu) s->cur_hist[b]++;
    s->cur_n++;
    if (abs_err_us > s->cur_max) s->cur_max = abs_err_us;
}

static inline void mtk_awdl_stats_jump(struct mtk_awdl_stats *s, uint64_t now_us) {
    mtk_awdl_stats_roll(s, now_us);
    s->jumps++;
    s->cur_jumps++;
}

/* MtkAwdlSyncErrHist: "n 5321 p50 40 p95 210 max 900 us; jumps 0" (since awdl0 started) */
static inline size_t mtk_awdl_stats_fmt_hist(const struct mtk_awdl_stats *s, char *buf, size_t len) {
    if (!buf || !len) return 0;
    int w = snprintf(buf, len, "n %u p50 %u p95 %u max %u us; jumps %u", s->hist_n,
                     mtk_awdl_hist_pct32(s->hist, s->hist_n, s->hist_max, 50u),
                     mtk_awdl_hist_pct32(s->hist, s->hist_n, s->hist_max, 95u), s->hist_max, s->jumps);
    return w < 0 ? 0 : ((size_t)w < len ? (size_t)w : len - 1u);
}

/* MtkAwdlSlotMin, newest first: "cur 37s 12/1; m9 97.8% 523/12 p50 40 p95 210 max 900 j0; m8 -% 0/0 ..."
 * (m<N> = minute N since the first sample; hit % = in / (in + out), "-" without samples) */
static inline size_t mtk_awdl_stats_fmt_min(const struct mtk_awdl_stats *s, uint64_t now_us, char *buf, size_t len) {
    if (!buf || !len) return 0;
    size_t k = 0;
    buf[0] = 0;
#define MTK_AWDL_PUT(...) do { if (k < len) { int w_ = snprintf(buf + k, len - k, __VA_ARGS__); if (w_ > 0) k += (size_t)w_; } } while (0)
    uint64_t age = s->started && now_us >= s->cur_start_us ? (now_us - s->cur_start_us) / 1000000u : 0u;
    MTK_AWDL_PUT("cur %llus %u/%u", (unsigned long long)age, s->cur_in, s->cur_out);
    uint32_t shown = s->ring_count < MTK_AWDL_MIN_RING ? s->ring_count : MTK_AWDL_MIN_RING;
    for (uint32_t i = 0; i < shown; i++) {
        const struct mtk_awdl_minute *m = &s->ring[(s->ring_count - 1u - i) % MTK_AWDL_MIN_RING];
        uint32_t tot = m->in + m->out;
        if (tot) {
            uint32_t pm = (uint32_t)(((uint64_t)m->in * 1000u + tot / 2u) / tot);   /* per mille, rounded */
            MTK_AWDL_PUT("; m%u %u.%u%% %u/%u", m->minute, pm / 10u, pm % 10u, m->in, m->out);
        } else {
            MTK_AWDL_PUT("; m%u -%% 0/0", m->minute);
        }
        MTK_AWDL_PUT(" p50 %u p95 %u max %u j%u", m->p50, m->p95, m->max, m->jumps);
    }
#undef MTK_AWDL_PUT
    if (k >= len) k = len - 1u;
    return k;
}

#endif
