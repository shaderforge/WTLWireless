// <wtl> project: wtlwireless | file: tests/mtk_awdl_replay_test.c | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// Replay of a local AWDL monitor capture (radiotap pcap) through mtk_awdl_classify_rx / mtk_awdl_parse_af (review M5),
// and the numbers review M1 asks for: TU per AW from aw_seq_counter against the capture clock, AWs per slot (TLV 4
// step_count + 1), PSF spacing per sender, the sync parameters seen. Captures stay local (never in git): the paths come
// from $AWDL_PCAP (colon separated) or the defaults below; without any file the test prints "skip" and passes.
// Addresses are not printed (senders are numbered).
#include "../src/core/MtkAwdl.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails, checks;
static void check(int cond, const char *name) {
    checks++;
    printf("%s %s\n", cond ? "ok  " : "FAIL", name);
    if (!cond) fails++;
}

#define MAX_SRC 16
struct src {
    uint8_t mac[6];
    uint64_t last_psf_us, last_sync_us;
    uint16_t last_aw;
    int have_psf, have_sync;
};

struct stats {
    unsigned frames, actions, psf, mif, sync, seqs, data;
    unsigned step_hist[17];
    unsigned psf_gap_hist[8];     // TU: <50, <90, <100, <110, <120, <150, <300, more
    double tu_per_aw_sum;
    unsigned tu_per_aw_n;
    unsigned tu_per_aw_bad;
    struct src srcs[MAX_SRC];
    unsigned nsrc;
};

static struct src *src_of(struct stats *st, const uint8_t mac[6]) {
    for (unsigned i = 0; i < st->nsrc; i++)
        if (!memcmp(st->srcs[i].mac, mac, 6)) return &st->srcs[i];
    if (st->nsrc == MAX_SRC) return NULL;
    struct src *s = &st->srcs[st->nsrc++];
    memset(s, 0, sizeof(*s));
    memcpy(s->mac, mac, 6);
    return s;
}

static unsigned gap_bin(double tu) {
    static const double lim[] = { 50, 90, 100, 110, 120, 150, 300 };
    for (unsigned i = 0; i < 7; i++) if (tu < lim[i]) return i;
    return 7;
}

static int replay(const char *path, struct stats *st) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    uint8_t gh[24];
    if (fread(gh, 1, 24, f) != 24) { fclose(f); return -2; }
    uint32_t magic, linktype;
    memcpy(&magic, gh, 4);
    memcpy(&linktype, gh + 20, 4);
    if (magic != 0xa1b2c3d4u || linktype != 127u) { fclose(f); return -3; }   // little-endian pcap, radiotap
    static struct mtk_awdl eng;
    const uint8_t me[6] = { 0x02, 0, 0, 0, 0, 0 };
    mtk_awdl_init(&eng, me);
    static uint8_t pkt[65536];
    uint8_t rh[16];
    while (fread(rh, 1, 16, f) == 16) {
        uint32_t ts, tus, cl;
        memcpy(&ts, rh, 4);
        memcpy(&tus, rh + 4, 4);
        memcpy(&cl, rh + 8, 4);
        if (cl > sizeof(pkt) || fread(pkt, 1, cl, f) != cl) break;
        st->frames++;
        if (cl < 4) continue;
        uint16_t rtlen = (uint16_t)(pkt[2] | pkt[3] << 8);
        if (rtlen >= cl) continue;
        const uint8_t *fr = pkt + rtlen;
        size_t fl = cl - rtlen;
        uint64_t us = (uint64_t)ts * 1000000u + tus;
        struct mtk_awdl_rx rx;
        enum mtk_awdl_rx_kind k = mtk_awdl_classify_rx(&eng, fr, fl, &rx);
        if (k == MTK_AWDL_RX_DATA || k == MTK_AWDL_RX_AMSDU) { st->data++; continue; }
        if (k != MTK_AWDL_RX_ACTION) continue;
        st->actions++;
        struct mtk_awdl_af_info in;
        if (mtk_awdl_parse_af(rx.payload, rx.payload_len, &in) != 0) continue;
        struct src *s = src_of(st, rx.src_mac);
        if (in.subtype == MTK_AWDL_AF_SUBTYPE_PSF) {
            st->psf++;
            if (s && s->have_psf && us > s->last_psf_us) st->psf_gap_hist[gap_bin((double)(us - s->last_psf_us) / 1024.0)]++;
            if (s) { s->last_psf_us = us; s->have_psf = 1; }
        } else {
            st->mif++;
        }
        if (!in.has_sync) continue;
        st->sync++;
        if (in.has_seq) st->seqs++;
        st->step_hist[in.step_count < 16 ? in.step_count + 1 : 0]++;
        if (s && s->have_sync && us > s->last_sync_us) {
            uint16_t daw = (uint16_t)(in.aw_seq - s->last_aw);      // 16-bit counter, wraps
            double dt = (double)(us - s->last_sync_us) / 1024.0;
            if (daw >= 8 && daw < 2048) {                            // long enough for the AW quantisation to vanish
                double r = dt / daw;
                if (r > 8 && r < 32) { st->tu_per_aw_sum += r; st->tu_per_aw_n++; }
                else st->tu_per_aw_bad++;
            }
        }
        if (s) { s->last_sync_us = us; s->last_aw = in.aw_seq; s->have_sync = 1; }
    }
    fclose(f);
    return 0;
}

int main(void) {
    char list[4096];
    const char *env = getenv("AWDL_PCAP");
    const char *home = getenv("HOME");
    if (env && *env) snprintf(list, sizeof(list), "%s", env);
    else snprintf(list, sizeof(list), "%s/awdl-captures/R1-patched/R1-ch44.pcap:%s/awdl-captures/awdl-ch44.pcap:%s/awdl-ch44.pcap",
                  home ? home : ".", home ? home : ".", home ? home : ".");
    int any = 0;
    for (char *p = strtok(list, ":"); p; p = strtok(NULL, ":")) {
        static struct stats st;
        memset(&st, 0, sizeof(st));
        int rc = replay(p, &st);
        if (rc == -1) continue;
        any = 1;
        const char *base = strrchr(p, '/');
        base = base ? base + 1 : p;
        printf("replay %s: frames %u, AWDL action %u (PSF %u, MIF %u), with TLV 4 %u (sequence %u), data %u, senders %u\n",
               base, st.frames, st.actions, st.psf, st.mif, st.sync, st.seqs, st.data, st.nsrc);
        check(rc == 0, "replay: radiotap pcap readable");
        if (rc) continue;
        check(st.actions > 0, "replay: AWDL action frames classified");
        check(st.sync > 0, "replay: PSF/MIF with TLV 4 parsed");
        unsigned best = 0;
        for (unsigned i = 1; i < 17; i++) if (st.step_hist[i] > st.step_hist[best]) best = i;
        printf("replay %s: AWs per slot (step_count+1), most frequent %u (%u of %u)\n", base, best, st.step_hist[best], st.sync);
        check(best == MTK_AWDL_DEF_SLOT_AWS, "replay: 4 AWs per slot dominate (slot = 64 TU, engine default)");
        double tpa = st.tu_per_aw_n ? st.tu_per_aw_sum / st.tu_per_aw_n : 0;
        printf("replay %s: TU per AW %.2f from %u sender intervals (%u outliers)\n", base, tpa, st.tu_per_aw_n, st.tu_per_aw_bad);
        check(st.tu_per_aw_n == 0 || (tpa > 15.5 && tpa < 16.5), "replay: one AW = 16 TU (aw_seq vs capture clock)");
        printf("replay %s: PSF gaps per sender [TU] <50:%u <90:%u <100:%u <110:%u <120:%u <150:%u <300:%u more:%u\n", base,
               st.psf_gap_hist[0], st.psf_gap_hist[1], st.psf_gap_hist[2], st.psf_gap_hist[3], st.psf_gap_hist[4],
               st.psf_gap_hist[5], st.psf_gap_hist[6], st.psf_gap_hist[7]);
    }
    if (!any) {
        printf("skip mtk_awdl_replay_test: no capture (set AWDL_PCAP; captures stay local)\n");
        return 0;
    }
    printf("mtk_awdl_replay_test: %d checks, %d failures\n", checks, fails);
    return fails ? 1 : 0;
}
