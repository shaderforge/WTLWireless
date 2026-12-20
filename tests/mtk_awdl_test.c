// <wtl> project: wtlwireless | file: tests/mtk_awdl_test.c | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// Deterministic host tests for src/core/MtkAwdl.c (UBSan clean).
#include "../src/core/MtkAwdl.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "awdl_r1_vectors.h"

static int fails = 0, checks = 0;

static void check(int cond, const char *name) {
    checks++;
    if (cond) {
        printf("ok   %s\n", name);
    } else {
        printf("FAIL %s\n", name);
        fails++;
    }
}

static void test_action_framing_and_rx(void) {
    const uint8_t self_mac[6] = { 0x2c, 0x9c, 0x58, 0x98, 0x09, 0xef };
    const uint8_t peer_mac[6] = { 0x82, 0xdd, 0xfd, 0xc7, 0x90, 0x8c };
    const uint8_t bcast[6]    = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    const uint8_t psf_body[]  = { 0x7f, 0x00, 0x17, 0xf2, 0x08, 0x10, 0x00, 0x00, 0xaa, 0xbb };
    const uint8_t mif_body[]  = { 0x7f, 0x00, 0x17, 0xf2, 0x08, 0x10, 0x03, 0x00, 0xcc, 0xdd };

    struct mtk_awdl tx_dev, rx_dev;
    mtk_awdl_init(&tx_dev, peer_mac);
    mtk_awdl_init(&rx_dev, self_mac);

    uint8_t buf[256];
    int n = mtk_awdl_build_action_frame(&tx_dev, bcast, psf_body, sizeof(psf_body), buf, sizeof(buf));
    check(n == (int)(MTK_AWDL_HDR_LEN + sizeof(psf_body)), "action: PSF length");
    check(buf[0] == 0xd0 && buf[1] == 0x00, "action: FC is Mgmt Action 0x00d0");
    check(memcmp(buf + 16, mtk_awdl_default_bssid, 6) == 0, "action: Addr3 is 00:25:00:ff:94:73");

    /* Receiver classifies peer's PSF cleanly */
    struct mtk_awdl_rx rx;
    check(mtk_awdl_classify_rx(&rx_dev, buf, (size_t)n, &rx) == MTK_AWDL_RX_ACTION, "rx: peer PSF classified as ACTION");
    check(rx.af_subtype == MTK_AWDL_AF_SUBTYPE_PSF, "rx: PSF subtype 0x00");
    check(memcmp(rx.src_mac, peer_mac, 6) == 0, "rx: src_mac matches peer");
    check(rx.payload_len == sizeof(psf_body), "rx: payload_len preserved");

    /* Own echoed TX must be ignored */
    check(mtk_awdl_classify_rx(&tx_dev, buf, (size_t)n, &rx) == MTK_AWDL_RX_IGNORE, "rx: self echo ignored");

    /* Wrong BSSID rejected */
    buf[21] ^= 0x01;
    check(mtk_awdl_classify_rx(&rx_dev, buf, (size_t)n, &rx) == MTK_AWDL_RX_IGNORE, "rx: wrong BSSID ignored");
    buf[21] ^= 0x01;

    /* Wrong OUI rejected */
    buf[MTK_AWDL_HDR_LEN + 2] = 0x99;
    check(mtk_awdl_classify_rx(&rx_dev, buf, (size_t)n, &rx) == MTK_AWDL_RX_IGNORE, "rx: wrong OUI ignored");

    /* MIF unicast + seq wraparound */
    tx_dev.tx_seq = 0x0fffu;
    n = mtk_awdl_build_action_frame(&tx_dev, self_mac, mif_body, sizeof(mif_body), buf, sizeof(buf));
    check(n > 0 && tx_dev.tx_seq == 0u, "action: seq wraps 0x0fff -> 0");
    check(mtk_awdl_classify_rx(&rx_dev, buf, (size_t)n, &rx) == MTK_AWDL_RX_ACTION && rx.af_subtype == MTK_AWDL_AF_SUBTYPE_MIF && rx.seq_num == 0x0fffu,
          "rx: MIF subtype 0x03 and seq 0x0fff");

    /* Overflow & truncated guards */
    check(mtk_awdl_build_action_frame(&tx_dev, bcast, psf_body, sizeof(psf_body), buf, 16) == -1, "action: small buffer rejected");
    check(mtk_awdl_classify_rx(&rx_dev, buf, 10, &rx) == MTK_AWDL_RX_IGNORE, "rx: truncated frame ignored");
}

static void test_data_framing_and_rx(void) {
    const uint8_t self_mac[6] = { 0x2c, 0x9c, 0x58, 0x98, 0x09, 0xef };
    const uint8_t peer_mac[6] = { 0x82, 0xdd, 0xfd, 0xc7, 0x90, 0x8c };
    uint8_t snap_data[24];
    memcpy(snap_data, mtk_awdl_snap_hdr, 8);
    /* 8B AWDL data header + 8B mock IPv6 payload */
    snap_data[8] = 0x03; snap_data[9] = 0x04; snap_data[14] = 0x86; snap_data[15] = 0xdd;
    memset(snap_data + 16, 0x5a, 8);

    struct mtk_awdl tx_dev, rx_dev;
    mtk_awdl_init(&tx_dev, peer_mac);
    mtk_awdl_init(&rx_dev, self_mac);

    uint8_t buf[256];
    int n = mtk_awdl_build_data_frame(&tx_dev, self_mac, snap_data, sizeof(snap_data), 0, buf, sizeof(buf));
    check(n == (int)(MTK_AWDL_HDR_LEN + sizeof(snap_data)), "data: non-QoS length");

    struct mtk_awdl_rx rx;
    check(mtk_awdl_classify_rx(&rx_dev, buf, (size_t)n, &rx) == MTK_AWDL_RX_DATA, "rx: non-QoS AWDL data classified");
    check(rx.payload_len == sizeof(snap_data) && memcmp(rx.payload, snap_data, sizeof(snap_data)) == 0, "rx: non-QoS payload intact");

    /* QoS Data frame */
    n = mtk_awdl_build_data_frame(&tx_dev, self_mac, snap_data, sizeof(snap_data), 1, buf, sizeof(buf));
    check(n == (int)(MTK_AWDL_QOS_HDR_LEN + sizeof(snap_data)), "data: QoS length");
    check(mtk_awdl_classify_rx(&rx_dev, buf, (size_t)n, &rx) == MTK_AWDL_RX_DATA, "rx: QoS AWDL data classified");
    check(rx.payload_len == sizeof(snap_data), "rx: QoS payload intact");

    /* RFC 1042-wrapped AWDL Data frame (Broadcom TX when 802.3 length > 1500, e.g. 0x05ea) */
    uint8_t wrapped[8 + sizeof(snap_data)];
    static const uint8_t rfc_wrap[8] = { 0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x05, 0xea };
    memcpy(wrapped, rfc_wrap, 8);
    memcpy(wrapped + 8, snap_data, sizeof(snap_data));
    n = mtk_awdl_build_data_frame(&tx_dev, self_mac, wrapped, sizeof(wrapped), 1, buf, sizeof(buf));
    check(n == (int)(MTK_AWDL_QOS_HDR_LEN + sizeof(wrapped)), "data: RFC1042-wrapped QoS length");
    check(mtk_awdl_classify_rx(&rx_dev, buf, (size_t)n, &rx) == MTK_AWDL_RX_DATA, "rx: RFC1042-wrapped AWDL data classified");
    check(rx.payload_len == sizeof(wrapped) && memcmp(rx.payload + 8, mtk_awdl_snap_hdr, 8) == 0, "rx: RFC1042-wrapped inner AWDL SNAP intact");

    /* Non-AWDL SNAP rejected */
    buf[MTK_AWDL_QOS_HDR_LEN + 3] = 0x99;
    check(mtk_awdl_classify_rx(&rx_dev, buf, (size_t)n, &rx) == MTK_AWDL_RX_IGNORE, "rx: non-AWDL SNAP ignored");
}

static const uint16_t r1_seq[16] = { 44, 44, 149, 0, 0, 0, 0, 0, 6, 149, 44, 0, 0, 0, 0, 0 };

static void test_raster_and_scheduler(void) {
    const uint8_t self_mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x99 };
    const uint8_t peer_mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };
    const uint8_t psf[10]     = { 0x7f, 0x00, 0x17, 0xf2, 0x08, 0x10, 0x00, 0x00, 0x01, 0x02 };
    const uint64_t AW = MTK_AWDL_AW_US;

    struct mtk_awdl a;
    mtk_awdl_init(&a, self_mac);
    mtk_awdl_set_sync_params(&a, 1, 64, 16, 110);
    mtk_awdl_set_chan_seq(&a, r1_seq, 44, 6);
    check(mtk_awdl_set_psf_template(&a, psf, sizeof(psf)) == 0, "sched: PSF template installed");
    a.fix_mask |= MTK_AWDL_FIXOFF_MGMTHOLD;   /* event timing without the TX-window gate (M3: test_review_mgmt_hold) */

    struct mtk_awdl_raster r;
    mtk_awdl_raster_at(&a, 0u, &r);
    check(r.aw == 0u && r.slot == 0u && r.tx_counter_tu == 64u, "raster: t=0 is AW 0, slot 0, 64 TU left");
    mtk_awdl_raster_at(&a, 5u * AW + 1000u, &r);
    check(r.aw == 5u && r.slot == 1u && r.slot_end_us == 8u * AW, "raster: slot = 4 AWs (64 TU), not 1 AW");
    mtk_awdl_raster_at(&a, 64u * AW, &r);
    check(r.slot == 0u, "raster: 16 slots x 4 AWs wrap after 1024 TU");

    struct mtk_awdl_events ev;
    mtk_awdl_tick(&a, 0u, &ev);
    check((ev.mask & MTK_AWDL_EV_CHAN_SWITCH) && ev.target_channel == 44u, "sched: slot 0 switches to Ch 44");
    check((ev.mask & MTK_AWDL_EV_AW_START) != 0, "sched: slot 0 emits AW_START");
    check((ev.mask & MTK_AWDL_EV_TX_PSF) == 0, "sched: no PSF on Ch 44 (R1: MIF only there)");
    check(ev.run_end_us == 8u * AW, "sched: ROC run covers slots 0+1 on Ch 44 (128 TU)");
    check(ev.next_aw_us == AW, "sched: next timer target is the next AW boundary");

    mtk_awdl_tick(&a, AW + 10u, &ev);
    check((ev.mask & MTK_AWDL_EV_CHAN_SWITCH) == 0 && (ev.mask & MTK_AWDL_EV_AW_START), "sched: AW 1 stays on 44, new AW_START");

    mtk_awdl_tick(&a, 8u * AW, &ev);
    check((ev.mask & MTK_AWDL_EV_CHAN_SWITCH) && ev.target_channel == 149u, "sched: slot 2 switches to Ch 149");
    check((ev.mask & MTK_AWDL_EV_TX_PSF) != 0, "sched: first PSF on social Ch 149");
    check(ev.run_end_us == 12u * AW, "sched: ROC run on 149 ends with slot 2");

    mtk_awdl_tick(&a, 9u * AW, &ev);
    check((ev.mask & MTK_AWDL_EV_TX_PSF) == 0, "sched: no second PSF before 110 TU");

    mtk_awdl_tick(&a, 12u * AW, &ev);
    check((ev.mask & MTK_AWDL_EV_CHAN_SWITCH) && ev.target_channel == 0u && (ev.mask & MTK_AWDL_EV_AW_END),
          "sched: slot 3 returns home (0) with AW_END");
    check((ev.mask & MTK_AWDL_EV_AW_START) == 0, "sched: no AW_START on home slot");

    mtk_awdl_tick(&a, 32u * AW, &ev);
    check((ev.mask & MTK_AWDL_EV_CHAN_SWITCH) && ev.target_channel == 6u && (ev.mask & MTK_AWDL_EV_TX_PSF),
          "sched: slot 8 switches to Ch 6 and sends a PSF");
    mtk_awdl_tick(&a, 36u * AW, &ev);
    check(ev.target_channel == 149u && ev.run_end_us == 40u * AW, "sched: slot 9 Ch 149, run ends before slot 10 (Ch 44)");

    check(mtk_awdl_queue_oob(&a, 6u, peer_mac, psf, sizeof(psf)) == 0, "sched: OOB queued on Ch 6");
    mtk_awdl_tick(&a, 36u * AW + 100u, &ev);
    check((ev.mask & MTK_AWDL_EV_TX_OOB) && ev.oob_channel == 6u, "sched: EV_TX_OOB fired for Ch 6");

    mtk_awdl_sync_master_tsf(&a, 100000u, 150000u);
    check(mtk_awdl_effective_tsf(&a, 200000u) == 250000u, "tsf: positive master offset applied");
    mtk_awdl_sync_master_tsf(&a, 200000u, 180000u);
    check(mtk_awdl_effective_tsf(&a, 200000u) == 180000u, "tsf: negative master offset applied");
}

static void test_parse_r1_sample(void) {
    struct mtk_awdl_af_info in;
    check(mtk_awdl_parse_af(r1_psf_sample, sizeof(r1_psf_sample), &in) == 0, "parse: real iPhone PSF accepted");
    check(in.subtype == 0u && in.has_sync && in.has_election, "parse: PSF with TLV 4 and 5");
    check(in.tx_channel == 149u && in.master_channel == 149u, "parse: tx/master channel 149");
    check(in.tx_counter_tu == 26u && in.aw_seq == 19614u && in.step_count == 3u, "parse: tx_counter 26, aw_seq 19614, step 3");
    check(in.sync_master[5] == 1u && in.elect_master[5] == 1u, "parse: master is device 1");
    check(in.distance == 0u && in.master_metric == 537u && in.self_metric == 537u, "parse: election distance 0, metric 537");
    check(mtk_awdl_parse_af(r1_psf_sample, 15, &in) == -1, "parse: truncated header rejected");
}

static void dev_mac(uint8_t idx, uint8_t out[6]) {
    const uint8_t m[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x00 };
    memcpy(out, m, 6);
    out[5] = idx;
}

/* Replay every R1 PSF/MIF of both iPhones in time order. Before each frame the engine predicts the slot from its raster;
 * the frame's own aw_seq says which slot it really was sent in. */
static void test_r1_replay(struct mtk_awdl *a) {
    const uint8_t self_mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x99 };
    mtk_awdl_init(a, self_mac);
    mtk_awdl_set_sync_params(a, 1, 64, 16, 110);
    mtk_awdl_set_chan_seq(a, r1_seq, 44, 6);
    const uint64_t base = 10000000u;   /* keep local time positive */
    uint32_t n = (uint32_t)(sizeof(r1_vecs) / sizeof(r1_vecs[0]));
    uint32_t pred = 0, slot_ok = 0, n44 = 0, ok44 = 0, used = 0, errs = 0, err_small = 0, foreign_master = 0;
    for (uint32_t i = 0; i < n; i++) {
        const struct r1_vec *v = &r1_vecs[i];
        struct mtk_awdl_af_info in;
        memset(&in, 0, sizeof(in));
        uint8_t src[6];
        dev_mac(v->src, src);
        in.subtype = v->subtype; in.has_sync = 1; in.has_election = 1;
        in.tx_channel = v->tx_channel; in.master_channel = v->tx_channel;
        in.tx_counter_tu = v->tx_counter_tu; in.aw_seq = v->aw_seq; in.step_count = v->step_count;
        dev_mac(v->sync_master, in.sync_master);
        dev_mac(v->elect_master, in.elect_master);
        in.distance = v->distance; in.master_metric = v->master_metric;
        uint64_t t = base + v->t_us;
        if (a->sync_locked) {
            struct mtk_awdl_raster r;
            mtk_awdl_raster_at(a, t, &r);
            uint8_t real = (uint8_t)((v->aw_seq / (v->step_count + 1u)) % 16u);
            pred++;
            if (r.slot == real) slot_ok++;
            if (v->sniff_ch == 44u) { n44++; if (r1_seq[r.slot] == 44u) ok44++; }
        }
        if (mtk_awdl_observe(a, src, &in, t)) {
            used++;
            if (a->sync_updates > 1u) {
                errs++;
                int32_t e = a->last_sync_err_us;
                if (e < 0) e = -e;
                if (e <= 3000) err_small++;
            }
        }
        if (a->sync_locked && a->sync_master[5] != 1u) foreign_master++;
    }
    printf("     r1 replay: %u frames, used %u, slot predicted right %u/%u, ch44 frames in a 44 slot %u/%u, |err|<=3ms %u/%u\n",
           n, used, slot_ok, pred, ok44, n44, err_small, errs);
    check(n > 2000u, "r1: vectors present");
    check(foreign_master == 0u, "r1: always follows the elected master (device 1, metric 537), never device 2");
    check(slot_ok * 1000u >= pred * 985u, "r1: predicted slot matches the sender's slot in >= 98.5 % (measured 99.0)");
    check(n44 > 300u && ok44 * 100u >= n44 * 98u, "r1: frames heard on Ch 44 fall into our 44 slots in >= 98 % (measured 98.8)");
    check(err_small * 100u >= errs * 90u, "r1: slot-end prediction within 3 ms in >= 90 % (sniffer timestamps jitter)");
}

static void test_build_sync_tlvs(struct mtk_awdl *a) {
    uint64_t now = 10000000u + r1_vecs[sizeof(r1_vecs) / sizeof(r1_vecs[0]) - 1].t_us + 1000u;
    a->cur_channel = 149u;
    uint8_t body[16 + MTK_AWDL_SYNC_TLVS_LEN];
    memcpy(body, r1_psf_sample, 16);
    int n = mtk_awdl_build_sync_tlvs(a, now, body + 16, sizeof(body) - 16u);
    check(n == (int)MTK_AWDL_SYNC_TLVS_LEN, "tlv: 4 + 5 + 18 built (144 bytes)");
    check(mtk_awdl_tlvs_have_sync(body + 16, (size_t)n), "tlv: output starts with TLV 4");
    /* TLV 18 and the sequence inside TLV 4 must equal the iPhone's bytes for the same sequence */
    const uint8_t *s18 = r1_psf_sample + 16 + 76 + 24;
    check(memcmp(body + 16 + 76 + 24, s18, 44) == 0, "tlv: TLV 18 byte-identical to the iPhone's");
    check(memcmp(body + 16 + 3 + 33, r1_psf_sample + 16 + 3 + 33, 40) == 0, "tlv: TLV 4 channel sequence byte-identical");
    check(memcmp(body + 16 + 3 + 5, r1_psf_sample + 16 + 3 + 5, 16) == 0, "tlv: TLV 4 periods/flags/lengths as the iPhone's");
    struct mtk_awdl_af_info in;
    struct mtk_awdl_raster r;
    mtk_awdl_raster_at(a, now, &r);
    check(mtk_awdl_parse_af(body, 16u + (size_t)n, &in) == 0 && in.has_sync && in.has_election, "tlv: own frame parses");
    check(in.aw_seq == (uint16_t)r.aw && in.tx_counter_tu == r.tx_counter_tu && in.tx_channel == 149u,
          "tlv: aw_seq / tx_counter / channel are the live raster values");
    check(in.sync_master[5] == 1u && in.elect_master[5] == 1u && in.distance == 1u && in.master_metric == 537u,
          "tlv: advertises the followed master at distance 1");

    /* Family election from a template with TLV 6 + TLV 24 */
    uint8_t tmpl[3 + 2 + 3 + 40];
    memset(tmpl, 0, sizeof(tmpl));
    tmpl[0] = 6; tmpl[1] = 2;
    tmpl[5] = 24; tmpl[6] = 40;
    uint8_t *v = tmpl + 8;
    dev_mac(7, v); dev_mac(7, v + 6); v[16] = 2; v[20] = 0x19; v[21] = 0x02; v[24] = 0x0e; v[25] = 0x02;
    check(mtk_awdl_set_psf_template(a, tmpl, sizeof(tmpl)) == 0 && a->fam_valid && a->fam_master[5] == 7u &&
          a->fam_distance == 2u && a->fam_master_metric == 537u && a->fam_self_metric == 526u,
          "family: TLV 24 election read from the template");
    check(!mtk_awdl_tlvs_have_sync(tmpl, sizeof(tmpl)), "family: template without TLV 4 needs the prefix");
}

static void test_follow_master_seq(void) {
    const uint8_t self_mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x99 };
    struct mtk_awdl_af_info in;
    check(mtk_awdl_parse_af(r1_psf_sample, sizeof(r1_psf_sample), &in) == 0 && in.has_seq, "seq: R1 PSF carries a 16-slot sequence");
    {
        static const uint8_t tlv4[3 + 73] = { 4, 73, 0 };
        uint8_t b[16 + sizeof(tlv4)];
        memset(b, 0, sizeof(b)); b[0] = 0x7f; b[2] = 0x17; b[3] = 0xf2; b[4] = 0x08; b[6] = MTK_AWDL_AF_SUBTYPE_PSF;
        memcpy(b + 16, tlv4, sizeof(tlv4));
        uint8_t *v = b + 16 + 3;
        v[33] = 15; v[34] = 1; v[36] = 3;
        const uint8_t e[][2] = { {0x1e, 38}, {0x1d, 38}, {0x1d, 46}, {0x1d, 151}, {0x2b, 6}, {0x1e, 159}, {0, 0} };
        for (int i = 0; i < 7; i++) { v[39 + 2 * i] = e[i][0]; v[40 + 2 * i] = e[i][1]; }
        struct mtk_awdl_af_info x;
        check(mtk_awdl_parse_af(b, sizeof(b), &x) == 0 && x.has_seq && x.seq[0] == 40u && x.seq[1] == 36u && x.seq[2] == 44u &&
              x.seq[3] == 149u && x.seq[4] == 6u && x.seq[5] == 161u && x.seq[6] == 0u, "seq: legacy chanspec sideband (1e 26 = 40)");
    }
    check(in.seq[0] == 44u && in.seq[1] == 44u && in.seq[2] == 149u && in.seq[3] == 0u && in.seq[8] == 6u && in.seq[9] == 149u &&
          in.seq[10] == 44u && in.seq[15] == 0u, "seq: R1 idle sequence 44 44 149 - - - - - 6 149 44 - - - - -");

    static const uint16_t fam[MTK_AWDL_EAW_SLOTS] = { 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    struct mtk_awdl a;
    mtk_awdl_init(&a, self_mac);
    mtk_awdl_set_sync_params(&a, 1, 64, 16, 110);
    mtk_awdl_set_chan_seq(&a, fam, 44, 6);
    uint64_t t0 = 5000000u;
    check(mtk_awdl_slot_channel(&a, 2, t0) == 0u, "seq: unsynced -> the family's sequence");
    check(mtk_awdl_observe(&a, in.sync_master, &in, t0) == 1 && a.master_seq_valid, "seq: master's sequence stored");
    check(mtk_awdl_slot_channel(&a, 2, t0) == 149u && mtk_awdl_slot_channel(&a, 8, t0) == 6u, "seq: synced -> master's sequence");
    a.fix_mask &= ~MTK_AWDL_FIX_FOLLOWSEQ;
    check(mtk_awdl_slot_channel(&a, 2, t0) == 0u, "seq: FOLLOWSEQ off -> family's sequence");
    a.fix_mask |= MTK_AWDL_FIX_FOLLOWSEQ;
    check(mtk_awdl_slot_channel(&a, 2, t0 + MTK_AWDL_SYNC_TIMEOUT_US + 1u) == 0u, "seq: stale sync -> family's sequence");

    /* TX window: walk 2 s in 1 ms ticks, data only inside settled AWDL slots on the master's channel */
    struct mtk_awdl_events ev;
    uint32_t ok = 0, bad = 0, settle_viol = 0, why_bad = 0, why_n[5] = {0};
    uint64_t since = 0; uint16_t prev = 0xffffu;
    for (uint64_t t = t0; t < t0 + 1024000u; t += 1000u) {
        mtk_awdl_tick(&a, t, &ev);
        if (a.cur_channel != prev) { prev = a.cur_channel; since = t; }
        uint16_t w = mtk_awdl_tx_window(&a, t);
        uint8_t why = mtk_awdl_tx_block_reason(&a, t);
        if ((why == 0u) != (w != 0u) || why > 4u) why_bad++; else why_n[why]++;
        struct mtk_awdl_raster r;
        mtk_awdl_raster_at(&a, t, &r);
        if (w) {
            if (w == in.seq[r.slot]) ok++; else bad++;
            if (t < since + MTK_AWDL_ROC_SETTLE_US) settle_viol++;
        }
    }
    check(ok > 200u && bad == 0u && settle_viol == 0u, "txwin: only on the master's channel, after the ROC settle time");
    check(why_bad == 0u && why_n[1] > 0u && why_n[2] > 0u, "txwin: block reason matches the window (no channel, settling seen)");
    /* advertise what we follow */
    uint8_t tl[MTK_AWDL_SYNC_TLVS_LEN];
    check(mtk_awdl_build_sync_tlvs(&a, t0 + 1000u, tl, sizeof(tl)) == (int)MTK_AWDL_SYNC_TLVS_LEN, "seq: build TLVs");
    uint8_t body[16 + MTK_AWDL_SYNC_TLVS_LEN];
    memset(body, 0, 16); body[0] = 0x7f; body[1] = 0x00; body[2] = 0x17; body[3] = 0xf2; body[4] = 0x08; body[6] = MTK_AWDL_AF_SUBTYPE_PSF;
    memcpy(body + 16, tl, sizeof(tl));
    struct mtk_awdl_af_info me;
    check(mtk_awdl_parse_af(body, sizeof(body), &me) == 0 && me.has_seq && memcmp(me.seq, in.seq, sizeof(me.seq)) == 0,
          "seq: our TLV 4 advertises the master's sequence (round trip)");
}

static void test_fam_seq_index(void) {
    check(mtk_awdl_fam_seq_index(0, 16, 3) == 0, "famidx: aw 0 -> 0");
    check(mtk_awdl_fam_seq_index(7, 16, 3) == 1, "famidx: aw 7, 4 AWs/slot -> slot 1");
    check(mtk_awdl_fam_seq_index(64 + 9, 16, 3) == 2, "famidx: wraps after 64 AWs");
    check(mtk_awdl_fam_seq_index(5, 16, 0) == 5, "famidx: step 0 -> one AW per slot");
    check(mtk_awdl_fam_seq_index(31, 32, 0) == 15, "famidx: clamped to 15");
    check(mtk_awdl_fam_seq_index(9, 0, 3) == 0, "famidx: no sequence -> 0");
}

static void test_elect(void) {
    const uint8_t self_mac[6] = { 0x02, 0, 0, 0, 0, 0x10 }, phone[6] = { 0x02, 0, 0, 0, 0, 0x20 };
    struct mtk_awdl a;
    mtk_awdl_init(&a, self_mac);
    mtk_awdl_set_sync_params(&a, 1, 64, 16, 110);
    a.fam_valid = 1u; memcpy(a.fam_master, self_mac, 6); a.fam_self_metric = 513u; a.fam_master_metric = 513u;
    struct mtk_awdl_af_info in;
    memset(&in, 0, sizeof(in));
    in.has_sync = 1u; memcpy(in.sync_master, phone, 6); in.aw_seq = 100u; in.tx_counter_tu = 20u; in.step_count = 3u;
    in.has_election = 1u; memcpy(in.elect_master, phone, 6); in.master_metric = 65u; in.self_metric = 65u;
    check(mtk_awdl_observe(&a, phone, &in, 1000000u) == 0 && !a.sync_locked, "elect: family says we are master (513) -> do not follow 65");
    a.fix_mask &= ~MTK_AWDL_FIX_ELECT;
    check(mtk_awdl_observe(&a, phone, &in, 1000000u) == 1, "elect: switch off -> old behaviour follows");
    mtk_awdl_init(&a, self_mac);
    mtk_awdl_set_sync_params(&a, 1, 64, 16, 110);
    a.fam_valid = 1u; memcpy(a.fam_master, self_mac, 6); a.fam_self_metric = 513u;
    in.master_metric = 600u;
    check(mtk_awdl_observe(&a, phone, &in, 1000000u) == 1 && a.sync_locked, "elect: higher master metric takes over");
    a.fam_valid = 1u; memcpy(a.fam_master, phone, 6);
    in.master_metric = 65u;
    check(mtk_awdl_observe(&a, phone, &in, 1100000u) == 1, "elect: family names the phone master -> follow it");
}

static void test_amsdu_rx(void) {
    const uint8_t self_mac[6] = { 0x02, 0, 0, 0, 0, 0x01 }, peer[6] = { 0x02, 0, 0, 0, 0, 0x02 };
    struct mtk_awdl a;
    mtk_awdl_init(&a, self_mac);
    uint8_t f[256];
    memset(f, 0, sizeof(f));
    f[0] = 0x88; f[1] = 0x80;                    /* QoS data, order bit (+HTC) */
    memcpy(f + 4, self_mac, 6); memcpy(f + 10, peer, 6); memcpy(f + 16, a.bssid, 6);
    f[24] = 0x80;                                /* QoS control: A-MSDU present */
    size_t h = 26u + 4u, o = h;
    const uint8_t snap[16] = { 0xaa, 0xaa, 0x03, 0x00, 0x17, 0xf2, 0x08, 0x00, 0x03, 0x04, 0x01, 0x00, 0, 0, 0x86, 0xdd };
    /* subframe 1: 16 + 5 = 21 bytes MSDU -> padded to 4 */
    memcpy(f + o, self_mac, 6); memcpy(f + o + 6, peer, 6); f[o + 12] = 0; f[o + 13] = 21;
    memcpy(f + o + 14, snap, 16); memset(f + o + 30, 0x11, 5);
    o += 14u + 21u; o = (o - h + 3u) / 4u * 4u + h;
    memcpy(f + o, self_mac, 6); memcpy(f + o + 6, peer, 6); f[o + 12] = 0; f[o + 13] = 18;
    memcpy(f + o + 14, snap, 16); f[o + 30] = 0x22; f[o + 31] = 0x23;
    o += 14u + 18u;
    struct mtk_awdl_rx rx;
    check(mtk_awdl_classify_rx(&a, f, o, &rx) == MTK_AWDL_RX_AMSDU && rx.payload == f + h, "amsdu: classified, +HTC skipped");
    size_t off = 0, ml = 0; const uint8_t *da, *sa, *m; int n = 0, r;
    while ((r = mtk_awdl_amsdu_next(rx.payload, rx.payload_len, &off, &da, &sa, &m, &ml)) == 1) {
        n++;
        if (n == 1) check(ml == 21u && m[16] == 0x11 && memcmp(sa, peer, 6) == 0, "amsdu: subframe 1");
        if (n == 2) check(ml == 18u && m[16] == 0x22 && m[17] == 0x23, "amsdu: subframe 2 after 4-byte pad");
    }
    check(n == 2 && r == 0, "amsdu: two subframes, clean end");
    f[h + 13] = 200;                              /* length beyond the frame */
    off = 0;
    check(mtk_awdl_amsdu_next(f + h, o - h, &off, &da, &sa, &m, &ml) == -1, "amsdu: bad length -> -1");
    f[24] = 0x00; f[1] = 0x00;                    /* plain QoS data with SNAP right after 26 bytes */
    memcpy(f + 26, snap, 16);
    check(mtk_awdl_classify_rx(&a, f, 26u + 20u, &rx) == MTK_AWDL_RX_DATA, "amsdu: plain QoS data still DATA");
}

static void test_addba_decline(void) {
    const uint8_t own[6] = {0x02, 1, 2, 3, 4, 5}, peer[6] = {0xaa, 9, 8, 7, 6, 5}, bssid[6] = {0x00, 0x25, 0x00, 0xff, 0x94, 0x73};
    uint8_t req[33] = {0xd0, 0, 0, 0};
    memcpy(req + 4, own, 6); memcpy(req + 10, peer, 6); memcpy(req + 16, bssid, 6);
    req[24] = 3; req[25] = 0; req[26] = 0x07; req[27] = 0x03; req[28] = 0x10;   /* token 7, A-MSDU + immediate, TID 0, buf 64 */
    uint8_t out[33];
    check(mtk_awdl_addba_decline(req, sizeof(req), own, bssid, out) == 33u, "addba decline: built for a request to us");
    check(out[0] == 0xd0 && !memcmp(out + 4, peer, 6) && !memcmp(out + 10, own, 6) && !memcmp(out + 16, bssid, 6), "addba decline: A1 = requester, A2 = us, A3 = AWDL BSSID");
    check(out[24] == 3 && out[25] == 1 && out[26] == 7 && out[27] == 37 && out[28] == 0, "addba decline: category 3, response, same token, status 37");
    check(out[29] == 0x02 && out[30] == 0x10, "addba decline: params as asked, A-MSDU bit cleared");
    uint8_t bad[33]; memcpy(bad, req, 33);
    bad[25] = 1;   check(mtk_awdl_addba_decline(bad, 33, own, bssid, out) == 0u, "addba decline: an ADDBA response is not answered");
    memcpy(bad, req, 33); bad[4] ^= 1;  check(mtk_awdl_addba_decline(bad, 33, own, bssid, out) == 0u, "addba decline: not to our address");
    memcpy(bad, req, 33); bad[16] ^= 1; check(mtk_awdl_addba_decline(bad, 33, own, bssid, out) == 0u, "addba decline: not the AWDL BSSID");
    memcpy(bad, req, 33); bad[24] = 5;  check(mtk_awdl_addba_decline(bad, 33, own, bssid, out) == 0u, "addba decline: other action category");
    check(mtk_awdl_addba_decline(req, 20, own, bssid, out) == 0u, "addba decline: too short");
}

static void test_caps_tlvs(void) {
    /* template like the family's PSF: 6, 24, 12, 21 */
    const uint8_t t[] = { 6, 2, 0, 0xaa, 0xbb,  24, 1, 0, 0x01,  12, 2, 0, 0x11, 0x22,  21, 2, 0, 0x81, 0x01 };
    uint8_t o[128];
    int n = mtk_awdl_copy_with_caps(t, sizeof(t), o, sizeof(o));
    check(n == (int)(sizeof(t) + MTK_AWDL_CAPS_TLVS_LEN), "caps: grows by TLV 7 + 17");
    uint8_t order[8]; size_t k = 0, p = 0;
    while (n > 0 && p + 3u <= (size_t)n && k < 8u) { order[k++] = o[p]; p += 3u + (size_t)(o[p + 1] | (o[p + 2] << 8)); }
    check(k == 6u && order[0] == 6 && order[1] == 24 && order[2] == 12 && order[3] == 7 && order[4] == 17 && order[5] == 21 && p == (size_t)n,
          "caps: 7, 17 right after TLV 12, rest intact");
    check(o[p - 5] == 21 && memcmp(o + (size_t)n - 5u, t + sizeof(t) - 5u, 5) == 0, "caps: tail copied");
    int m = mtk_awdl_copy_with_caps(o, (size_t)n, o + 64, 64);
    check(m == -1 || m == n, "caps: second pass does not add twice");
    uint8_t o2[128];
    check(mtk_awdl_copy_with_caps(o, (size_t)n, o2, sizeof(o2)) == n, "caps: template with TLV 7 is copied as is");
    const uint8_t t2[] = { 6, 2, 0, 0xaa, 0xbb };
    check(mtk_awdl_copy_with_caps(t2, sizeof(t2), o2, sizeof(o2)) == (int)(sizeof(t2) + MTK_AWDL_CAPS_TLVS_LEN) && o2[5] == 7,
          "caps: no TLV 12 -> appended");
    check(mtk_awdl_copy_with_caps(t, sizeof(t), o2, sizeof(t)) == -1, "caps: too small -> -1");
    {   /* CAPS20: HT without 40 MHz / SGI40, no VHT */
        uint8_t n20[128];
        int k = mtk_awdl_copy_with_caps_ex(t2, sizeof(t2), n20, sizeof(n20), MTK_AWDL_FIX_CAPS20);
        check(k == (int)(sizeof(t2) + 12u) && n20[5] == 7 && n20[10] == 0x2d && n20[11] == 0x01, "caps20: HT 0x012d inserted, no VHT TLV");
        int has17 = 0;
        for (size_t q = 0; q + 3u <= (size_t)k;) { if (n20[q] == 17u) has17 = 1; q += 3u + ((size_t)n20[q + 1] | ((size_t)n20[q + 2] << 8)); }
        check(!has17, "caps20: no TLV 17");
        /* template that already has both TLVs: TLV 17 dropped, HT narrowed, rest identical in order */
        uint8_t full[128];
        int fl = mtk_awdl_copy_with_caps_ex(t2, sizeof(t2), full, sizeof(full), 0u);
        uint8_t nn[128];
        int kn = mtk_awdl_copy_with_caps_ex(full, (size_t)fl, nn, sizeof(nn), MTK_AWDL_FIX_CAPS20);
        check(kn == fl - 17 && nn[10] == 0x2d, "caps20: template with TLV 7 + 17 -> TLV 17 removed, HT narrowed");
        check(mtk_awdl_copy_with_caps_ex(t2, sizeof(t2), n20, sizeof(t2) + 11u, MTK_AWDL_FIX_CAPS20) == -1, "caps20: too small -> -1");
        /* CAPS20 also narrows TLV 4 (legacy) and TLV 18 (opclass 115 / 124 instead of 128) */
        struct mtk_awdl a20;
        const uint8_t mac20[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
        mtk_awdl_init(&a20, mac20);
        uint16_t seq20[MTK_AWDL_EAW_SLOTS] = { 44, 149, 6, 0, 0, 0, 0, 0, 44, 149, 6, 0, 0, 0, 0, 0 };
        mtk_awdl_set_chan_seq(&a20, seq20, 44, 6);
        uint8_t sbuf[MTK_AWDL_SYNC_TLVS_LEN];
        a20.fix_mask = MTK_AWDL_FIX_ALL;
        check(mtk_awdl_build_sync_tlvs(&a20, 0, sbuf, sizeof(sbuf)) == (int)MTK_AWDL_SYNC_TLVS_LEN, "sync_tlvs: default built");
        /* TLV 4 payload starts at +3, chan_legacy at +3+39=42; TLV 18 starts at 3+73+3+21=100, opclass at +3+6=109 */
        check(sbuf[42] == 0x1du && sbuf[43] == 46u && sbuf[109] == 44u && sbuf[110] == 128u && sbuf[111] == 149u && sbuf[112] == 128u,
              "sync_tlvs: default uses 40 MHz legacy + opclass 128");
        a20.fix_mask = MTK_AWDL_FIX_ALL | MTK_AWDL_FIX_CAPS20;
        check(mtk_awdl_build_sync_tlvs(&a20, 0, sbuf, sizeof(sbuf)) == (int)MTK_AWDL_SYNC_TLVS_LEN, "sync_tlvs: caps20 built");
        check(sbuf[42] == 0x1bu && sbuf[43] == 44u && sbuf[44] == 0x1bu && sbuf[45] == 149u &&
              sbuf[109] == 44u && sbuf[110] == 115u && sbuf[111] == 149u && sbuf[112] == 124u && sbuf[113] == 6u && sbuf[114] == 81u,
              "sync_tlvs: caps20 uses 20 MHz legacy (0x1b) + opclass 115/124");
    }
}

static void test_fix_switches(void) {
    const uint8_t self_mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x99 };
    const uint8_t psf[10]     = { 0x7f, 0x00, 0x17, 0xf2, 0x08, 0x10, 0x00, 0x00, 0x01, 0x02 };
    struct mtk_awdl a;
    mtk_awdl_init(&a, self_mac);
    check(a.fix_mask == MTK_AWDL_FIX_ALL, "fix: all switches on by default");
    mtk_awdl_set_sync_params(&a, 1, 64, 16, 110);
    mtk_awdl_set_chan_seq(&a, r1_seq, 44, 6);
    mtk_awdl_set_psf_template(&a, psf, sizeof(psf));
    struct mtk_awdl_af_info in;
    mtk_awdl_parse_af(r1_psf_sample, sizeof(r1_psf_sample), &in);
    a.fix_mask = MTK_AWDL_FIX_ALL & ~MTK_AWDL_FIX_SYNC;
    check(mtk_awdl_observe(&a, in.sync_master, &in, 1000000u) == 0 && !a.sync_locked, "fix: SYNC off ignores the master");
    a.fix_mask = (MTK_AWDL_FIX_ALL & ~MTK_AWDL_FIX_PSFSOCIAL) | MTK_AWDL_FIXOFF_MGMTHOLD;
    struct mtk_awdl_events ev;
    mtk_awdl_tick(&a, 0u, &ev);
    check(ev.target_channel == 44u && (ev.mask & MTK_AWDL_EV_TX_PSF), "fix: PSFSOCIAL off sends PSF on 44 too");
}

static void test_peer_cache(void) {
    const uint8_t self_mac[6] = { 0x2c, 0x9c, 0x58, 0x98, 0x09, 0xef };
    struct mtk_awdl a;
    mtk_awdl_init(&a, self_mac);

    uint8_t m[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x00 };
    for (uint32_t i = 0; i < MTK_AWDL_MAX_PEERS; i++) {
        m[5] = (uint8_t)(i + 1u);
        int idx = mtk_awdl_peer_add(&a, m, 1000u + i * 100u);
        if (idx != (int)i) { check(0, "peer: fill cache slots 0..15"); return; }
    }
    check(a.peer_count == MTK_AWDL_MAX_PEERS, "peer: cache full at 16 peers");

    /* 17th distinct peer rejected */
    m[5] = 0x99;
    check(mtk_awdl_peer_add(&a, m, 5000u) == -1, "peer: 17th peer rejected when full");

    /* Duplicate refresh keeps same slot */
    m[5] = 3;
    check(mtk_awdl_peer_add(&a, m, 9000u) == 2 && a.peer_count == MTK_AWDL_MAX_PEERS, "peer: duplicate refreshes slot 2");

    /* Key install & clear */
    uint8_t key[16];
    memset(key, 0xab, sizeof(key));
    check(mtk_awdl_peer_set_key(&a, m, key, 16) == 0 && a.peers[2].key_len == 16, "peer: AES-128 key installed");
    check(mtk_awdl_peer_set_key(&a, m, NULL, 0) == 0 && a.peers[2].key_len == 0, "peer: key cleared");

    /* Remove & expire */
    check(mtk_awdl_peer_remove(&a, m) == 0 && mtk_awdl_peer_find(&a, m) == -1 && a.peer_count == 15, "peer: remove frees slot");
    uint32_t exp = mtk_awdl_peer_expire(&a, 2000u, 500u); /* peers with last_seen <= 1500 expire: i=0,1,3,4,5 (5 peers, since i=2 was removed) */
    check(exp == 5u && a.peer_count == 10u, "peer: stale peer expiration");
}

/* Review M6: TSF offsets beyond INT64_MAX were cast implementation-defined; negative offsets clamp at 0 (review M5). */
static void test_tsf_offset_clamp(void) {
    static struct mtk_awdl a;
    const uint8_t me[6] = { 0x02, 0, 0, 0, 0, 1 };
    mtk_awdl_init(&a, me);
    mtk_awdl_sync_master_tsf(&a, 5000000u, 1000u);
    check(a.tsf_offset_us == -4999000, "tsf: negative offset");
    check(mtk_awdl_effective_tsf(&a, 100u) == 0u, "tsf: negative offset clamps at 0 for a small local TSF");
    check(mtk_awdl_effective_tsf(&a, 6000000u) == 1001000u, "tsf: negative offset applied");
    mtk_awdl_sync_master_tsf(&a, UINT64_MAX, 0u);
    check(a.tsf_offset_us == -INT64_MAX, "tsf: difference > INT64_MAX clamps (negative)");
    check(mtk_awdl_effective_tsf(&a, 10u) == 0u, "tsf: clamped negative offset -> 0");
    mtk_awdl_sync_master_tsf(&a, 0u, UINT64_MAX);
    check(a.tsf_offset_us == INT64_MAX, "tsf: difference > INT64_MAX clamps (positive)");
}

/* Review M5: the 16-bit aw_seq_counter wraps 65535 -> 0; with 4 AWs per slot (64 per sequence, 65536 % 64 == 0)
 * the raster must continue without a jump: same slot prediction, zero prediction error. */
static void test_aw_seq_wraparound(void) {
    static struct mtk_awdl a;
    const uint8_t me[6] = { 0x02, 0, 0, 0, 0, 1 };
    const uint8_t master[6] = { 0x02, 0, 0, 0, 0, 9 };
    mtk_awdl_init(&a, me);
    struct mtk_awdl_af_info in;
    memset(&in, 0, sizeof(in));
    in.has_sync = 1;
    in.step_count = 3;
    memcpy(in.sync_master, master, 6);
    uint64_t t0 = 10000000u;
    in.aw_seq = 65533;                          /* slot 16383 (= 15 mod 16), slot ends at AW 65536 */
    in.tx_counter_tu = 40;
    check(mtk_awdl_observe(&a, master, &in, t0) == 1, "wrap: lock before the wrap");
    uint64_t end1 = t0 + 40u * MTK_AWDL_TU_US;
    struct mtk_awdl_raster r;
    mtk_awdl_raster_at(&a, end1 - 1u, &r);
    check(r.slot == 15, "wrap: last slot before the wrap is 15");
    mtk_awdl_raster_at(&a, end1 + 1u, &r);
    check(r.slot == 0, "wrap: raster runs into slot 0");
    in.aw_seq = 0;                               /* wrapped counter, 10 TU into the next slot */
    in.tx_counter_tu = 54;
    check(mtk_awdl_observe(&a, master, &in, end1 + 10u * MTK_AWDL_TU_US) == 1, "wrap: frame after the wrap accepted");
    check(a.rx_in_slot == 1 && a.rx_out_slot == 0, "wrap: wrapped frame lands in the predicted slot");
    check(a.last_sync_err_us == 0, "wrap: no prediction error across the wrap");
    check(a.anchor_aw == 4u, "wrap: anchor follows the 16-bit counter");
    mtk_awdl_raster_at(&a, end1 + 64u * MTK_AWDL_TU_US + 1u, &r);
    check(r.slot == 1 && r.aw == 4u, "wrap: next slot is 1");
}

/* Z1b3: Run 1 of Z1b2 (mtkhe=1 mtkwclready=1): MtkAwdlSyncErrUs 1068 -> 16289903 -> 14117120, then frozen with RxInSlot.
 * A same-master frame whose AW counter jumped is counted as a sync jump (the raster re-anchors as before, the published
 * error keeps the last plausible value); frames that are not followed are counted by reason, which is what freezes RxInSlot. */
static void test_sync_jump_and_skip(void) {
    static struct mtk_awdl a;
    const uint8_t me[6] = { 0x02, 0, 0, 0, 0, 1 };
    const uint8_t phone[6] = { 0x02, 0, 0, 0, 0, 9 };
    mtk_awdl_init(&a, me);
    a.fix_mask |= MTK_AWDL_FIXOFF_GUARD2;   /* Z1b3 behaviour: a jump re-anchors at once (2-strike: test_review_jump_guard) */
    struct mtk_awdl_af_info in;
    memset(&in, 0, sizeof(in));
    in.has_sync = 1;
    in.step_count = 3;
    memcpy(in.sync_master, phone, 6);
    uint64_t t = 10000000u;
    in.aw_seq = 1000;
    in.tx_counter_tu = 40;
    check(mtk_awdl_observe(&a, phone, &in, t) == 1, "jump: lock on the phone");
    /* one sequence later (64 AWs), 1 ms late: plausible drift */
    in.aw_seq = 1064;
    check(mtk_awdl_observe(&a, phone, &in, t + 64u * MTK_AWDL_AW_US + 1000u) == 1, "jump: next sequence followed");
    check(a.last_sync_err_us == 1000 && a.sync_jumps == 0u, "jump: 1 ms drift is an error, not a jump");
    /* the phone's counter jumps by 994 AWs (16.3 s) at the same local time step */
    in.aw_seq = (uint16_t)(1128u + 994u);
    uint64_t tj = t + 128u * MTK_AWDL_AW_US + 1000u;
    check(mtk_awdl_observe(&a, phone, &in, tj) == 1, "jump: jumped frame still followed (re-anchor)");
    check(a.sync_jumps == 1u, "jump: counted once");
    check(a.last_jump_us < -16000000 && a.last_jump_us > -16400000, "jump: size kept (about -16.3 s)");
    check(a.last_jump_at_us == tj, "jump: time kept");
    check(a.last_sync_err_us == 1000, "jump: published error keeps the last plausible value");
    check(a.anchor_aw == 1128u + 994u - ((1128u + 994u) % 4u) + 4u, "jump: raster re-anchored on the new counter");
    in.aw_seq = (uint16_t)(1128u + 994u + 64u);
    check(mtk_awdl_observe(&a, phone, &in, tj + 64u * MTK_AWDL_AW_US) == 1, "jump: new raster followed");
    check(a.last_sync_err_us == 0 && a.sync_jumps == 1u, "jump: no error on the new raster");
    uint32_t in_slot = a.rx_in_slot;

    /* the phone now names us as its master (topMasterChanged to self): not followed, counted as "self" */
    memcpy(in.sync_master, me, 6);
    in.aw_seq = (uint16_t)(in.aw_seq + 64u);
    check(mtk_awdl_observe(&a, phone, &in, tj + 128u * MTK_AWDL_AW_US) == 0, "skip: frame naming us as master not followed");
    check(a.follow_skip[MTK_AWDL_SKIP_SELF] == 1u && a.last_skip == MTK_AWDL_SKIP_SELF, "skip: counted as self");
    check(a.rx_in_slot == in_slot, "skip: RxInSlot does not move (the Run 1 freeze)");

    /* the family elects us (TLV 24 master = self, metric 520), the phone advertises 65: not followed, "electself" */
    memcpy(in.sync_master, phone, 6);
    memcpy(in.elect_master, phone, 6);
    in.has_election = 1;
    in.master_metric = 65;
    a.fam_valid = 1;
    memcpy(a.fam_master, me, 6);
    a.fam_self_metric = 520;
    check(mtk_awdl_observe(&a, phone, &in, tj + 192u * MTK_AWDL_AW_US) == 0, "skip: elected self, weaker phone not followed");
    check(a.follow_skip[MTK_AWDL_SKIP_ELECT_SELF] == 1u && a.last_skip == MTK_AWDL_SKIP_ELECT_SELF, "skip: counted as electself");
    /* the family follows somebody else */
    const uint8_t other[6] = { 0x02, 0, 0, 0, 0, 7 };
    memcpy(a.fam_master, other, 6);
    check(mtk_awdl_observe(&a, phone, &in, tj + 256u * MTK_AWDL_AW_US) == 0, "skip: family follows another master");
    check(a.follow_skip[MTK_AWDL_SKIP_FAM_OTHER] == 1u, "skip: counted as famother");
    check(a.rx_in_slot == in_slot, "skip: RxInSlot still frozen");
}

/* Review M1/M5: TLV 4 channel sequence (count-1 at +33, encoding +34, duplicate +35, step +36, fill +37, entries +39). */
static size_t tlv4_frame(uint8_t *b, uint8_t count_m1, uint8_t enc, uint8_t step, uint16_t vl) {
    memset(b, 0, 16 + 3 + 200);
    const uint8_t hdr[8] = { 0x7f, 0x00, 0x17, 0xf2, 0x08, 0x10, 0x00, 0x00 };
    memcpy(b, hdr, 8);
    uint8_t *t = b + 16;
    t[0] = 4;
    t[1] = (uint8_t)vl; t[2] = (uint8_t)(vl >> 8);
    uint8_t *v = t + 3;
    v[0] = 44; v[1] = 20; v[3] = 149;
    v[21] = 0x02; v[26] = 9;
    v[29] = 0x34; v[30] = 0x12;
    v[33] = count_m1; v[34] = enc; v[35] = 0; v[36] = step;
    for (unsigned i = 0; i < 16u && 39u + 2u * i + 1u < vl; i++) {
        /* encoding 1: flags + legacy channel; encoding 3: channel + operating class */
        if (enc == 1) { v[39 + 2 * i] = 0x10; v[40 + 2 * i] = (i < 8u) ? 44 : 149; }
        else { v[39 + 2 * i] = (i < 8u) ? 6 : 44; v[40 + 2 * i] = 0x51; }
    }
    return 16u + 3u + vl;
}

static void test_tlv4_chan_seq(void) {
    uint8_t b[16 + 3 + 200];
    struct mtk_awdl_af_info in;
    size_t n = tlv4_frame(b, 15, 1, 3, 71);
    check(mtk_awdl_parse_af(b, n, &in) == 0 && in.has_sync && in.aw_seq == 0x1234 && in.tx_counter_tu == 20,
          "chanseq: TLV 4 fields");
    check(in.has_seq && in.seq[0] == 44 && in.seq[15] == 149 && in.step_count == 3, "chanseq: encoding 1 (legacy), 16 entries, step 3");
    n = tlv4_frame(b, 15, 3, 1, 71);
    check(mtk_awdl_parse_af(b, n, &in) == 0 && in.has_seq && in.seq[0] == 6 && in.seq[8] == 44 && in.step_count == 1,
          "chanseq: encoding 3 (opclass), step 1");
    n = tlv4_frame(b, 15, 2, 3, 71);
    check(mtk_awdl_parse_af(b, n, &in) == 0 && in.has_sync && !in.has_seq, "chanseq: encoding 2 not taken as a sequence");
    n = tlv4_frame(b, 31, 1, 3, 71 + 32);
    check(mtk_awdl_parse_af(b, n, &in) == 0 && in.has_sync && !in.has_seq, "chanseq: 32 entries (> 16) not taken, no overread");
    n = tlv4_frame(b, 15, 1, 3, 60);
    check(mtk_awdl_parse_af(b, n, &in) == 0 && in.has_sync && !in.has_seq, "chanseq: truncated sequence not taken");
    n = tlv4_frame(b, 15, 1, 3, 36);
    check(mtk_awdl_parse_af(b, n, &in) == 0 && in.has_sync && in.step_count == MTK_AWDL_DEF_SLOT_AWS - 1u, "chanseq: no step byte -> default 4 AWs/slot");
    n = tlv4_frame(b, 15, 1, 3, 71);
    check(mtk_awdl_parse_af(b, n - 1, &in) == 0 && !in.has_sync, "chanseq: TLV longer than the frame ignored");
}

/* Review H7: channel keys keep the band; 6 GHz 149 is not 5 GHz 149. */
static void test_chan_keys(void) {
    check(mtk_awdl_ch_band(6) == MTK_AWDL_BAND_2G && mtk_awdl_ch_band(149) == MTK_AWDL_BAND_5G &&
          mtk_awdl_ch_band(149 | MTK_AWDL_CH_6G) == MTK_AWDL_BAND_6G, "band: from the key");
    check(mtk_awdl_ch_same(149, 149) && !mtk_awdl_ch_same(149, 149 | MTK_AWDL_CH_6G), "band: 6 GHz 149 != 5 GHz 149");
    check(!mtk_awdl_ch_same(0, 0) && !mtk_awdl_ch_same(MTK_AWDL_CH_6G, MTK_AWDL_CH_6G), "band: no channel never matches");
    check(mtk_awdl_ch_same(mtk_awdl_ch_key(MTK_AWDL_BAND_6G, 37), 37 | MTK_AWDL_CH_6G) &&
          !mtk_awdl_ch_same(mtk_awdl_ch_key(MTK_AWDL_BAND_6G, 1), 1), "band: 6 GHz 1 != 2.4 GHz 1");
    check(mtk_awdl_ch_key(MTK_AWDL_BAND_5G, 0) == 0, "band: channel 0 stays 0");
    check(mtk_awdl_opclass_band(81) == MTK_AWDL_BAND_2G && mtk_awdl_opclass_band(128) == MTK_AWDL_BAND_5G &&
          mtk_awdl_opclass_band(131) == MTK_AWDL_BAND_6G && mtk_awdl_opclass_band(137) == MTK_AWDL_BAND_6G &&
          mtk_awdl_opclass_band(0) == 0xffu, "band: operating classes");
    check(mtk_awdl_ch_from_a80211(149, 0x2002) == (149 | MTK_AWDL_CH_6G) && mtk_awdl_ch_from_a80211(149, 0x12) == 149 &&
          mtk_awdl_ch_from_a80211(300, 0x10) == 0, "band: apple80211 flags");
    check(mtk_awdl_ch_a80211_band(149 | MTK_AWDL_CH_6G) == 0x2000u && mtk_awdl_ch_a80211_band(44) == 0x10u &&
          mtk_awdl_ch_a80211_band(6) == 0x08u, "band: apple80211 band bits");
}

/* H7: a TLV 4 sequence in encoding 3 with 6 GHz operating classes; kept with MTK_AWDL_FIX_BAND, numbers only without. */
static void test_chan_seq_6g(void) {
    uint8_t b[16 + 3 + 200];
    size_t n = tlv4_frame(b, 15, 3, 3, 71);
    uint8_t *v = b + 19;
    for (unsigned i = 0; i < 16u; i++) { v[39 + 2 * i] = 149; v[40 + 2 * i] = (i < 8u) ? 131 : 126; }
    struct mtk_awdl_af_info in;
    check(mtk_awdl_parse_af(b, n, &in) == 0 && in.has_seq && in.seq[0] == (149 | MTK_AWDL_CH_6G) && in.seq[8] == 149,
          "6g: encoding 3 keeps the 6 GHz band");
    const uint8_t me[6] = { 0x02, 0, 0, 0, 0, 1 };
    const uint8_t master[6] = { 0x02, 0, 0, 0, 0, 9 };
    static struct mtk_awdl a;
    uint64_t t0 = 50000000u;
    for (int band = 1; band >= 0; band--) {
        mtk_awdl_init(&a, me);
        if (!band) a.fix_mask &= ~MTK_AWDL_FIX_BAND;
        in.aw_seq = 0;                           /* slot 0 */
        in.tx_counter_tu = 4;
        mtk_awdl_observe(&a, master, &in, t0);
        uint16_t c0 = mtk_awdl_slot_channel(&a, 0, t0 + 1000u), c8 = mtk_awdl_slot_channel(&a, 8, t0 + 1000u);
        if (band) check(c0 == (149 | MTK_AWDL_CH_6G) && c8 == 149, "6g: followed sequence keeps the band (FIX_BAND)");
        else check(c0 == 149 && c8 == 149, "6g: without FIX_BAND numbers only (old behaviour)");
    }
}

/* Review K4: breaker = sliding window over lost AWDL tokens, exponential backoff, decay after a calm period. */
static void test_breaker(void) {
    struct mtk_awdl_breaker b;
    mtk_awdl_brk_init(&b, 5000u, 4u, 2000u, 64000u, 60000u);
    uint32_t t = 0xfffff000u;                       /* near the 32-bit tick wrap */
    check(mtk_awdl_brk_note_loss(&b, t, 1) == 0 && mtk_awdl_brk_note_loss(&b, t + 1000u, 2) == 0, "brk: 3 losses stay closed");
    check(!mtk_awdl_brk_blocked(&b, t + 1500u), "brk: not blocked below the threshold");
    check(mtk_awdl_brk_note_loss(&b, t + 6000u, 1) == 0, "brk: 4th loss outside the 5 s window does not trip");
    check(mtk_awdl_brk_note_loss(&b, t + 6500u, 1) == 0 && mtk_awdl_brk_note_loss(&b, t + 7000u, 1) == 0,
          "brk: window slides (losses at 1.0/6.0/6.5/7.0 s)");
    check(mtk_awdl_brk_note_loss(&b, t + 7200u, 1) == 2000u && b.trips == 1u, "brk: 4 in 5 s trip, 2 s backoff (across the wrap)");
    check(mtk_awdl_brk_blocked(&b, t + 9100u), "brk: blocked during the backoff");
    check(mtk_awdl_brk_note_loss(&b, t + 9150u, 8) == 0 && b.trips == 1u, "brk: losses during the backoff do not re-arm");
    check(!mtk_awdl_brk_blocked(&b, t + 9200u), "brk: closed after the backoff (no latch)");
    uint32_t now = t + 9300u, ms = 0;
    for (int i = 0; i < 4; i++) ms = mtk_awdl_brk_note_loss(&b, now + (uint32_t)i, 1);
    check(ms == 4000u, "brk: second trip doubles (4 s)");
    now += 4100u;
    check(mtk_awdl_brk_trip(&b, now) == 8000u, "brk: hard trip (ROC refused) doubles again (8 s)");
    for (int k = 0; k < 8; k++) { now += b.backoff_ms + 10u; ms = mtk_awdl_brk_trip(&b, now); }
    check(ms == 64000u && b.backoff_ms == 64000u, "brk: capped at 64 s");
    now += 64000u + 60000u;
    check(!mtk_awdl_brk_blocked(&b, now) && b.level == 0u, "brk: 60 s calm after the backoff resets the level");
    check(mtk_awdl_brk_trip(&b, now) == 2000u, "brk: next trip starts at 2 s again");
    struct mtk_awdl_breaker c;
    mtk_awdl_brk_init(&c, 5000u, 99u, 0u, 0u, 0u);
    check(c.thresh == MTK_AWDL_BRK_RING && c.base_ms == 1u && c.max_ms == 1u, "brk: parameters clamped");
}

/* K2 stage 1: AWDL on the radio without an association, never during a join; the old order/codes without the bit. */
static void test_link_gate(void) {
    check(mtk_awdl_link_gate(5, 0, 0, 0) == 0 && mtk_awdl_link_gate(0, 0, 0, 0) == -3, "k2: old: only associated");
    check(mtk_awdl_link_gate(0, 0, 1, 1) == -3, "k2: old: association checked first");
    check(mtk_awdl_link_gate(0, 1, 0, 0) == 0, "k2: nosta: idle station is enough");
    for (uint8_t js = 1; js <= 4; js++) check(mtk_awdl_link_gate(js, 1, 0, 0) == -3, "k2: nosta: a running join owns the radio");
    check(mtk_awdl_link_gate(0, 1, 1, 0) == -4 && mtk_awdl_link_gate(5, 1, 0, 1) == -5, "k2: scan / join ROC still refuse");
    check(mtk_awdl_is_home(5, 44, 44) && !mtk_awdl_is_home(0, 44, 44), "k2: home channel only while associated");
    check(!mtk_awdl_is_home(5, 149 | MTK_AWDL_CH_6G, 149), "k2: home needs the band (H7)");
}

/* TX coupled to the ROC grant (c82da13): ring only at home or in a granted ROC, else the pending queue. */
static void test_tx_grant_gate(void) {
    check(mtk_awdl_tx_gate(1, 0, 0) == MTK_AWDL_TXG_SEND, "grant: home sends without ROC");
    check(mtk_awdl_tx_gate(0, 1, 1) == MTK_AWDL_TXG_SEND, "grant: granted ROC sends");
    check(mtk_awdl_tx_gate(0, 1, 0) == MTK_AWDL_TXG_QUEUE, "grant: ROC requested, not granted -> queue");
    check(mtk_awdl_tx_gate(0, 0, 1) == MTK_AWDL_TXG_QUEUE, "grant: stale grant without ROC -> queue");
    check(mtk_awdl_tx_gate(0, 0, 0) == MTK_AWDL_TXG_QUEUE, "grant: idle -> queue");
}

/* K3: hardware RX age (TSF low word wraps), master clock offset from phy_tx_time (32-bit wrap), effective TSF. */
static void test_hw_tsf(void) {
    check(mtk_awdl_rx_age(5000u, 3000u, 100000u) == 2000u, "k3: age = tsf now - rx timestamp");
    check(mtk_awdl_rx_age(100u, 0xffffff00u, 100000u) == 356u, "k3: age across the 32-bit TSF wrap");
    check(mtk_awdl_rx_age(3000u, 5000u, 100000u) == MTK_AWDL_AGE_NONE, "k3: timestamp after now -> unknown");
    check(mtk_awdl_rx_age(300000u, 100u, 100000u) == MTK_AWDL_AGE_NONE, "k3: older than 100 ms -> unknown");
    static struct mtk_awdl a;
    const uint8_t me[6] = { 0x02, 0, 0, 0, 0, 1 };
    mtk_awdl_init(&a, me);
    uint64_t rx = 7000000000ull;                       /* local us, > 2^32 */
    uint32_t mclk = 0xfffff000u;                       /* master clock just before its wrap */
    mtk_awdl_sync_master_tsf32(&a, mclk, rx);
    check(a.tsf32_valid && a.tsf_offset_us >= 0 && a.tsf_offset_us < (int64_t)0x100000000ll, "k3: offset kept in [0, 2^32)");
    check((uint32_t)mtk_awdl_effective_tsf(&a, rx) == mclk, "k3: effective TSF low word = master clock at rx");
    check((uint32_t)mtk_awdl_effective_tsf(&a, rx + 0x2000u) == 0x1000u, "k3: master clock wraps with ours");
    mtk_awdl_sync_master_tsf32(&a, 0x00000064u, rx + 0x1000u + 0x64u + 7u);   /* after the wrap, 7 us later than predicted */
    check(a.tsf32_jitter_us == -7 && a.tsf32_updates == 2u, "k3: jitter across the master's wrap");
    check(mtk_awdl_effective_tsf(&a, 10u) >= 10u, "k3: no clamp to 0 for a small local time");
    uint8_t b[16 + 3 + 200];
    size_t n = tlv4_frame(b, 15, 1, 3, 71);
    b[8] = 0x78; b[9] = 0x56; b[10] = 0x34; b[11] = 0x12; b[12] = 0x01; b[15] = 0x80;
    struct mtk_awdl_af_info in;
    check(mtk_awdl_parse_af(b, n, &in) == 0 && in.phy_tx_time == 0x12345678u && in.target_tx_time == 0x80000001u,
          "k3: phy/target tx time from the fixed header");
}

/* K3 fix (Track G): RXD clock calibrated against the host clock (running minimum of host - ts, drift creep). */
static void test_rx_cal(void) {
    static const uint32_t lat[8] = { 60, 2500, 80, 900, 55, 15000, 70, 400 };   /* hand-over delays, min 55 */
    struct mtk_awdl_rxcal c;
    memset(&c, 0, sizeof(c));
    /* RXD clock: unrelated base, ahead of the host by ~67 s (like Slot 4), wraps during the run; +30 ppm drift */
    uint64_t host = 0xffd00000ull;              /* host32 wraps after ~3 s */
    const uint64_t tsBase = 0x7ff00000ull;
    int early_none = 1, ok = 1, n_ok = 0;
    uint32_t worst = 0;
    for (int i = 0; i < 400; i++) {             /* 400 frames, 10 ms apart = 4 s */
        uint64_t air = host + (uint64_t)i * 10000u;
        uint32_t ts = (uint32_t)(tsBase + air + air / 33333u + 67000000u);    /* +30 ppm, +67 s */
        uint32_t l = lat[i & 7];
        uint32_t age = mtk_awdl_rxcal_age(&c, ts, (uint32_t)(air + l), 100000u, 200u);
        if ((uint64_t)i * 10000u < MTK_AWDL_RXCAL_SETTLE_US) { if (age != MTK_AWDL_AGE_NONE) early_none = 0; continue; }
        if (age == MTK_AWDL_AGE_NONE) { ok = 0; continue; }
        n_ok++;
        uint32_t want = l - 55u, err = age > want ? age - want : want - age;
        if (err > worst) worst = err;
    }
    check(early_none, "k3cal: no age before the calibration settled");
    check(ok && n_ok > 150, "k3cal: ages once settled, across the host and RXD 32-bit wrap");
    check(worst <= 60u, "k3cal: age = delay beyond the fastest hand-over (+-60 us incl. 30 ppm drift)");
    check(c.seeds == 1u && c.jumps == 0u, "k3cal: one seed, no jumps");
    int32_t ppm = mtk_awdl_rxcal_ppm(&c);
    check(ppm > -100 && ppm < 100, "k3cal: rate near 0 ppm for a 1 us clock");

    /* a clock in ns (not us) never settles: every sample jumps, re-seeds */
    struct mtk_awdl_rxcal n;
    memset(&n, 0, sizeof(n));
    int any = 0;
    for (int i = 0; i < 400; i++) {
        uint64_t air = 5000000ull + (uint64_t)i * 10000u;
        if (mtk_awdl_rxcal_age(&n, (uint32_t)(air * 1000u), (uint32_t)(air + 60u), 100000u, 200u) != MTK_AWDL_AGE_NONE) any = 1;
    }
    check(!any && n.seeds > 10u, "k3cal: a ns clock never gives an age");

    /* one wild sample (wrong word) is dropped, the calibration stays */
    struct mtk_awdl_rxcal j;
    memset(&j, 0, sizeof(j));
    uint32_t a = 0;
    for (int i = 0; i < 300; i++) {
        uint32_t h = 1000u + (uint32_t)i * 10000u;
        uint32_t ts = (i == 250) ? 0x12345678u : h - 100u + 0x40000000u;
        a = mtk_awdl_rxcal_age(&j, ts, h, 100000u, 200u);
        if (i == 250) check(a == MTK_AWDL_AGE_NONE && j.jumps == 1u && j.seeds == 1u, "k3cal: single jump dropped");
    }
    check(a == 0u && j.settled, "k3cal: still calibrated after a single jump");
    /* the clock is reset (firmware restart): 4 jumps in a row re-seed, ages resume after settling */
    uint32_t h = 4000000u;
    for (int i = 0; i < 4; i++) a = mtk_awdl_rxcal_age(&j, 777u + (uint32_t)i * 10000u, h + (uint32_t)i * 10000u, 100000u, 200u);
    check(j.seeds == 2u && !j.settled && a == MTK_AWDL_AGE_NONE, "k3cal: clock reset -> re-seed");
}


/* M7 O2.1: MtkAwdlStats.h (buckets, percentiles, minute ring, text) and its feed from mtk_awdl_observe */
static void test_stats(void) {
    int ok = 1;
    for (uint32_t v = 0; v < 200000u; v += (v < 4096u ? 1u : 97u)) {
        uint32_t b = mtk_awdl_err_bucket(v);
        if (b >= MTK_AWDL_ERR_BUCKETS || v > mtk_awdl_bucket_upper(b) || (b && v <= mtk_awdl_bucket_upper(b - 1u))) { ok = 0; break; }
        if (b < MTK_AWDL_ERR_BUCKETS - 1u && b >= 8u && mtk_awdl_bucket_upper(b) - v > v / 4u + 1u) { ok = 0; break; }
    }
    check(ok, "stats: buckets ordered, contiguous, <= 25 % wide");
    check(mtk_awdl_err_bucket(7) == 7u && mtk_awdl_err_bucket(8) == 8u && mtk_awdl_bucket_upper(8) == 9u, "stats: exact below 8 us");
    check(mtk_awdl_err_bucket(UINT32_MAX) == MTK_AWDL_ERR_BUCKETS - 1u, "stats: huge values in the last bucket");

    static struct mtk_awdl_stats s;
    memset(&s, 0, sizeof(s));
    uint64_t t0 = 5000000u;
    /* minute 0: 90 hits, 10 misses, errors 1..100 us; one jump */
    for (uint32_t i = 0; i < 100u; i++) {
        mtk_awdl_stats_slot(&s, i < 90u, t0 + i * 100000u);
        mtk_awdl_stats_err(&s, i + 1u, t0 + i * 100000u);
    }
    mtk_awdl_stats_jump(&s, t0 + 20000000u);
    check(s.hist_n == 100u && s.hist_max == 100u && s.jumps == 1u && s.ring_count == 0u, "stats: minute 0 running");
    uint32_t p50 = mtk_awdl_hist_pct32(s.hist, s.hist_n, s.hist_max, 50u), p95 = mtk_awdl_hist_pct32(s.hist, s.hist_n, s.hist_max, 95u);
    check(p50 >= 50u && p50 <= 63u && p95 >= 95u && p95 <= 100u, "stats: p50 / p95 within one bucket");
    /* minute 1: 3 hits, error 4000 us; minute 2 empty; minute 3 rolls them */
    mtk_awdl_stats_slot(&s, 1, t0 + MTK_AWDL_MIN_US + 1u);
    check(s.ring_count == 1u && s.ring[0].in == 90u && s.ring[0].out == 10u && s.ring[0].jumps == 1u && s.ring[0].max == 100u,
          "stats: minute 0 closed with its counts");
    mtk_awdl_stats_slot(&s, 1, t0 + MTK_AWDL_MIN_US + 2u);
    mtk_awdl_stats_slot(&s, 1, t0 + MTK_AWDL_MIN_US + 3u);
    mtk_awdl_stats_err(&s, 4000u, t0 + MTK_AWDL_MIN_US + 3u);
    mtk_awdl_stats_roll(&s, t0 + 3u * MTK_AWDL_MIN_US + 5u);
    check(s.ring_count == 3u && s.ring[1].in == 3u && s.ring[1].p95 == 4000u && s.ring[2].in == 0u && s.ring[2].minute == 2u,
          "stats: minute 1 and the empty minute 2 closed");
    char buf[640];
    mtk_awdl_stats_fmt_min(&s, t0 + 3u * MTK_AWDL_MIN_US + 7000000u, buf, sizeof(buf));
    printf("     %s\n", buf);
    check(strstr(buf, "cur 7s 0/0; m2 -% 0/0") == buf && strstr(buf, "m1 100.0% 3/0") && strstr(buf, "m0 90.0% 90/10") &&
          strstr(buf, "j1"), "stats: per-minute text newest first");
    mtk_awdl_stats_fmt_hist(&s, buf, sizeof(buf));
    printf("     %s\n", buf);
    check(strstr(buf, "n 101 ") == buf && strstr(buf, "max 4000 us; jumps 1"), "stats: histogram text");
    /* a gap of an hour: only the last ten minutes stay, minute numbers keep counting */
    mtk_awdl_stats_slot(&s, 0, t0 + 63u * MTK_AWDL_MIN_US + 1u);
    uint32_t newest = s.ring[(s.ring_count - 1u) % MTK_AWDL_MIN_RING].minute;
    check(newest == 62u && s.cur_minute == 63u && s.cur_out == 1u, "stats: long gap skips ahead");
    mtk_awdl_stats_fmt_min(&s, t0 + 63u * MTK_AWDL_MIN_US + 2u, buf, sizeof(buf));
    int entries = 0;
    for (const char *p = buf; (p = strstr(p, "; m")) != NULL; p++) entries++;
    check(entries == (int)MTK_AWDL_MIN_RING, "stats: ring shows ten minutes");
    char small[24];
    size_t k = mtk_awdl_stats_fmt_min(&s, t0, small, sizeof(small));
    check(k == sizeof(small) - 1u && small[k] == 0, "stats: short buffer stays terminated");
    /* the feed from observe: same master only; a raster jump is not an error sample */
    static struct mtk_awdl a;
    const uint8_t me[6] = { 0x02, 0, 0, 0, 0, 1 };
    const uint8_t phone[6] = { 0x02, 0, 0, 0, 0, 9 };
    mtk_awdl_init(&a, me);
    struct mtk_awdl_af_info in;
    memset(&in, 0, sizeof(in));
    in.has_sync = 1;
    in.step_count = 3;
    memcpy(in.sync_master, phone, 6);
    uint64_t t = 10000000u;
    in.aw_seq = 1000;
    in.tx_counter_tu = 40;
    mtk_awdl_observe(&a, phone, &in, t);                                   /* lock: no sample */
    check(!a.stats.started, "stats: lock frame is no sample");
    in.aw_seq = 1064;
    mtk_awdl_observe(&a, phone, &in, t + 64u * MTK_AWDL_AW_US + 1000u);
    in.aw_seq = (uint16_t)(1128u + 994u);
    mtk_awdl_observe(&a, phone, &in, t + 128u * MTK_AWDL_AW_US + 1000u);
    check(a.stats.hist_n == 1u && a.stats.hist_max == 1000u && a.stats.jumps == 1u && a.stats.cur_in + a.stats.cur_out == 2u,
          "stats: observe feeds one error, one jump, two slot checks");
}

static void test_scan_defer(void) {
    /* disabled, awdl down, not joined, or no initial scan yet: never defer */
    check(mtk_awdl_defer_scan(0, 1, 1, 1, 0, 1000, 900, 950, 1) == 0, "defer: disabled");
    check(mtk_awdl_defer_scan(1, 0, 1, 1, 0, 1000, 900, 950, 1) == 0, "defer: awdl down");
    check(mtk_awdl_defer_scan(1, 1, 0, 1, 0, 1000, 900, 950, 1) == 0, "defer: not joined");
    check(mtk_awdl_defer_scan(1, 1, 1, 0, 0, 1000, 900, 950, 1) == 0, "defer: no scan yet");
    /* 6 GHz upgrade requested when previous scan lacked 6 GHz: allow scan */
    check(mtk_awdl_defer_scan(1, 1, 1, 1, 1, 1000, 900, 950, 1) == 0, "defer: need 6g upgrade");
    /* active AWDL peer (< 10 s): defer for 30 min */
    check(mtk_awdl_defer_scan(1, 1, 1, 1, 0, 1000000, 100000, 995000, 1) == 1, "defer: peer active < 30m");
    check(mtk_awdl_defer_scan(1, 1, 1, 1, 0, 2000000, 100000, 1995000, 1) == 0, "defer: peer active >= 30m");
    /* idle AWDL (no peer or stale > 10 s): defer subset burst for 45 s while cache is fresh */
    check(mtk_awdl_defer_scan(1, 1, 1, 1, 0, 10000, 9998, 0, 1) == 1, "defer: idle burst 2 ms after scan");
    check(mtk_awdl_defer_scan(1, 1, 1, 1, 0, 54997, 9998, 0, 1) == 1, "defer: idle < 45 s");
    check(mtk_awdl_defer_scan(1, 1, 1, 1, 0, 54998, 9998, 0, 1) == 0, "defer: idle >= 45 s allows refresh");
    check(mtk_awdl_defer_scan(1, 1, 1, 1, 0, 100000, 80000, 50000, 1) == 1, "defer: stale peer, fresh cache < 45 s");
    check(mtk_awdl_defer_scan(1, 1, 1, 1, 0, 130000, 80000, 50000, 1) == 0, "defer: stale peer, cache >= 45 s");
    /* review M4b (default, idle_defer 0): awdl0 up alone defers nothing; a peer heard < 10 s ago defers as before */
    check(mtk_awdl_defer_scan(1, 1, 1, 1, 0, 10000, 9998, 0, 0) == 0, "defer M4b: awdl up, no peer: scan runs");
    check(mtk_awdl_defer_scan(1, 1, 1, 1, 0, 100000, 80000, 50000, 0) == 0, "defer M4b: stale peer: scan runs");
    check(mtk_awdl_defer_scan(1, 1, 1, 1, 0, 1000000, 100000, 995000, 0) == 1, "defer M4b: peer active < 30m still defers");
    check(mtk_awdl_defer_scan(1, 1, 1, 1, 1, 1000000, 100000, 995000, 0) == 0, "defer M4b: 6 GHz upgrade still scans");
}

static void test_sync_outlier_guard(void) {
    struct mtk_awdl a;
    uint8_t self[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
    uint8_t mst[6]  = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee };
    mtk_awdl_init(&a, self);
    struct mtk_awdl_af_info in;
    memset(&in, 0, sizeof(in));
    in.subtype = MTK_AWDL_AF_SUBTYPE_PSF;
    in.has_sync = 1u;
    in.tx_channel = 149u;
    in.master_channel = 149u;
    in.step_count = 3u;
    memcpy(in.sync_master, mst, 6);

    in.aw_seq = 0u;
    in.tx_counter_tu = 64u;
    check(mtk_awdl_observe(&a, mst, &in, 1000000ull) == 1, "outlier: initial lock");
    check(a.anchor_us == 1065536ull && a.anchor_aw == 4u, "outlier: initial anchor");

    /* Single +24 ms MIF outlier: must NOT shift anchor_us */
    in.subtype = MTK_AWDL_AF_SUBTYPE_MIF;
    in.aw_seq = 4u;
    in.tx_counter_tu = 64u;
    check(mtk_awdl_observe(&a, mst, &in, 1065536ull + 24000ull) == 1, "outlier: 24ms accepted as sync");
    check(a.anchor_us == 1065536ull && a.anchor_aw == 4u, "outlier: single 24ms does not yank anchor");
    check(a.sync_outliers == 1u && a.last_outlier_sub == MTK_AWDL_AF_SUBTYPE_MIF && a.last_outlier_us == 24000, "outlier: counter + diag");

    /* Next frame back on normal raster (+1 ms): clears pending, updates anchor */
    in.subtype = MTK_AWDL_AF_SUBTYPE_PSF;
    in.aw_seq = 8u;
    in.tx_counter_tu = 64u;
    check(mtk_awdl_observe(&a, mst, &in, 1065536ull + 65536ull + 1000ull) == 1, "outlier: normal frame");
    check(a.anchor_us == 1065536ull + 2u * 65536ull + 1000ull && a.pending_anchor_valid == 0u, "outlier: normal re-anchors");

    /* Two consecutive +20 ms shifted frames: 1st holds, 2nd confirms genuine shift */
    uint64_t base = a.anchor_us;
    in.aw_seq = 12u;
    in.tx_counter_tu = 64u;
    check(mtk_awdl_observe(&a, mst, &in, base + 20000ull) == 1, "outlier: 1st shift");
    check(a.anchor_us == base && a.sync_outliers == 2u, "outlier: 1st shift held");
    in.aw_seq = 16u;
    in.tx_counter_tu = 64u;
    check(mtk_awdl_observe(&a, mst, &in, base + 65536ull + 20500ull) == 1, "outlier: 2nd confirming shift");
    check(a.anchor_us == base + 2u * 65536ull + 20500ull && a.pending_anchor_valid == 0u, "outlier: 2nd shift confirmed");
}

static void test_roc_pretune(void) {
    struct mtk_awdl a;
    uint8_t self[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
    mtk_awdl_init(&a, self);
    uint16_t seq[16] = { 44, 44, 149, 0, 0, 0, 0, 0, 6, 149, 44, 0, 0, 0, 0, 0 };
    mtk_awdl_set_chan_seq(&a, seq, 6, 149);
    mtk_awdl_set_sync_params(&a, 1u, 64u, 16u, 110u);

    struct mtk_awdl_events ev;
    uint64_t slot_us = 4ull * MTK_AWDL_AW_US; /* 65536 us */
    mtk_awdl_tick(&a, 8ull * slot_us - 24000ull, &ev);
    check(ev.target_channel == 0u && ev.pretune_channel == 0u, "pretune: >20ms before idle->ch is 0");
    mtk_awdl_tick(&a, 8ull * slot_us - 15000ull, &ev);
    check(ev.pretune_channel == 6u && ev.pretune_end_us == 9ull * slot_us, "pretune: 15ms before idle->6 pre-tunes Ch 6");
    mtk_awdl_tick(&a, 16ull * slot_us - 14000ull, &ev);
    check(ev.pretune_channel == 44u && ev.pretune_end_us == 18ull * slot_us, "pretune: 14ms before 0+1 run covers 2 slots");
    mtk_awdl_tick(&a, 8ull * slot_us + 1000ull, &ev);
    mtk_awdl_tick(&a, 9ull * slot_us - 9000ull, &ev);
    check(ev.target_channel == 6u && ev.pretune_channel == 0u && mtk_awdl_tx_window(&a, 9ull * slot_us - 9000ull) == 6u,
          "pretune: 9ms before 6->149 TX still open, no pretune");
    mtk_awdl_tick(&a, 9ull * slot_us - 7500ull, &ev);
    check(ev.pretune_channel == 0u && mtk_awdl_tx_window(&a, 9ull * slot_us - 7500ull) == 0u,
          "pretune: 7.5ms before 6->149 TX closed before pretune (6 ms lead + 1 ms slack)");
    mtk_awdl_tick(&a, 9ull * slot_us - 5000ull, &ev);
    check(ev.target_channel == 6u && ev.pretune_channel == 149u && mtk_awdl_tx_window(&a, 9ull * slot_us - 5000ull) == 0u,
          "pretune: 5ms before 6->149 pre-tunes Ch 149 with TX closed");
    mtk_awdl_tick(&a, 1ull * slot_us - 5000ull, &ev);
    check(ev.target_channel == 44u && ev.pretune_channel == 0u, "pretune: same channel next slot -> 0");
}

/* ---- AWDL recovery fix tests -------------------------------------------------------------------------------------- */
static void review_engine(struct mtk_awdl *a, const uint16_t seq[16]) {
    static const uint8_t self[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
    static const uint8_t psf[10] = { 0x7f, 0x00, 0x17, 0xf2, 0x08, 0x10, 0x00, 0x00, 0x01, 0x02 };
    mtk_awdl_init(a, self);
    mtk_awdl_set_chan_seq(a, seq, 6, 149);
    mtk_awdl_set_sync_params(a, 1u, 64u, 16u, 110u);
    mtk_awdl_set_psf_template(a, psf, sizeof(psf));
}

/* M1: the AWTIMER tick sees the last AW at +0.2 ms and then every 4 ms (16.18 / 12.18 / ... ms before the slot end). The
 * engine names the due time (slot end - lead) so the caller wakes then; a wake up to 1 ms early still fires. */
static void test_review_pretune_phase(void) {
    static const uint16_t seq[16] = { 44, 44, 149, 0, 0, 0, 0, 0, 6, 149, 44, 0, 0, 0, 0, 0 };
    const uint64_t S = 4ull * MTK_AWDL_AW_US;
    struct mtk_awdl a;
    struct mtk_awdl_events ev;
    review_engine(&a, seq);
    mtk_awdl_tick(&a, 8ull * S - 24568ull, &ev);   /* >21 ms before idle->6 */
    check(ev.pretune_channel == 0u && ev.pretune_at_us == 8ull * S - MTK_AWDL_ROC_LEAD_IDLE_US,
          "M1: 24.6 ms before idle->6: no pre-tune yet, due time = slot end - 20 ms");
    mtk_awdl_tick(&a, ev.pretune_at_us - 300ull, &ev);   /* the timer wakes 0.3 ms early */
    check(ev.pretune_channel == 6u && ev.pretune_at_us == 0u, "M1: wake 0.3 ms before the due time pre-tunes Ch 6 (slack)");
    review_engine(&a, seq);
    mtk_awdl_tick(&a, 8ull * S - 16184ull, &ev);   /* AW start + 0.2 ms of the last AW: within the 1 ms slack */
    check(ev.pretune_channel == 6u, "M1: the 16.18 ms AW tick fires the idle pre-tune (before: 12.2 ms)");
    mtk_awdl_tick(&a, 8ull * S + 200ull, &ev);
    mtk_awdl_tick(&a, 9ull * S - 8180ull, &ev);
    check(ev.target_channel == 6u && ev.pretune_channel == 0u && ev.pretune_at_us == 9ull * S - MTK_AWDL_ROC_LEAD_SWITCH_US,
          "M1: 8.18 ms before 6->149: due time = slot end - 6 ms");
    mtk_awdl_tick(&a, 9ull * S - MTK_AWDL_ROC_LEAD_SWITCH_US, &ev);
    check(ev.pretune_channel == 149u, "M1: wake at the due time pre-tunes Ch 149 (6 ms lead, not 4.2)");
    mtk_awdl_tick(&a, 10ull * S - 20000ull, &ev);
    check(ev.target_channel == 149u && ev.pretune_at_us == 10ull * S - MTK_AWDL_ROC_LEAD_SWITCH_US, "M1: 149->44 due time");
    mtk_awdl_tick(&a, 1ull * S - 20000ull, &ev);
    check(ev.target_channel == 44u && ev.pretune_at_us == 0u, "M1: same channel next slot: no due time");

    /* FIXOFF_PRETIME: no due time, no slack (cceef0a: the 12.2 ms tick fires it) */
    review_engine(&a, seq);
    a.fix_mask |= MTK_AWDL_FIXOFF_PRETIME;
    mtk_awdl_tick(&a, 8ull * S - 20180ull, &ev);
    check(ev.pretune_channel == 0u && ev.pretune_at_us == 0u, "M1 off: no due time");
    mtk_awdl_tick(&a, 8ull * S - 20300ull, &ev);
    check(ev.pretune_channel == 0u, "M1 off: 0.3 ms before the lead does not fire");
    mtk_awdl_tick(&a, 8ull * S - 12180ull, &ev);
    check(ev.pretune_channel == 6u, "M1 off: the 12.18 ms tick fires it");
}

/* M2: settle 2 ms instead of 18 ms only when the pre-tune ROC was granted by the first tick of the slot */
static void test_review_fast_settle(void) {
    static const uint16_t seq[16] = { 44, 44, 149, 0, 0, 0, 0, 0, 6, 149, 44, 0, 0, 0, 0, 0 };
    const uint64_t S = 4ull * MTK_AWDL_AW_US;
    struct mtk_awdl a;
    struct mtk_awdl_events ev;
    review_engine(&a, seq);
    uint64_t t0 = 8ull * S + 200ull;
    mtk_awdl_tick(&a, t0, &ev);
    check((ev.mask & MTK_AWDL_EV_CHAN_SWITCH) && ev.target_channel == 6u, "M2: slot 8 on Ch 6");
    check(mtk_awdl_tx_window(&a, t0 + 3000u) == 0u && mtk_awdl_tx_block_reason(&a, t0 + 3000u) == 2u, "M2: no grant: settling at 3 ms");
    mtk_awdl_roc_ready(&a, 149u, t0);
    check(a.settle_us == MTK_AWDL_ROC_SETTLE_US, "M2: grant of another channel ignored");
    mtk_awdl_roc_ready(&a, 6u, t0 + 19000u);
    check(a.settle_us == MTK_AWDL_ROC_SETTLE_US, "M2: grant after 18 ms settle is ignored");
    mtk_awdl_roc_ready(&a, 6u, t0);
    check(a.settle_us == MTK_AWDL_ROC_SETTLE_FAST_US && a.fast_settles == 1u, "M2: pre-tune granted by slot start");
    mtk_awdl_roc_ready(&a, 6u, t0 + 1000u);
    check(a.fast_settles == 1u, "M2: duplicate roc_ready in same slot does not double-count");
    check(mtk_awdl_tx_window(&a, t0 + 1900u) == 0u, "M2: still settling at 1.9 ms");
    check(mtk_awdl_tx_window(&a, t0 + 2100u) == 6u, "M2: TX window open at 2.1 ms");
    mtk_awdl_tick(&a, 9ull * S + 200ull, &ev);
    check(a.settle_us == MTK_AWDL_ROC_SETTLE_US && mtk_awdl_tx_window(&a, 9ull * S + 3000u) == 0u, "M2: next switch: 18 ms again");
    mtk_awdl_roc_ready(&a, 149u, 9ull * S + 200ull + 8000u);
    check(a.settle_us == 8000u && a.fast_settles == 2u && mtk_awdl_tx_window(&a, 9ull * S + 200ull + 8000u) == 149u,
          "M2: mid-settle grant at 8 ms opens TX immediately");
    review_engine(&a, seq);
    a.fix_mask |= MTK_AWDL_FIXOFF_FASTSETTLE;
    mtk_awdl_tick(&a, t0, &ev);
    mtk_awdl_roc_ready(&a, 6u, t0);
    check(mtk_awdl_tx_window(&a, t0 + 2100u) == 0u && a.fast_settles == 0u, "M2 off: 18 ms settle stays");
}

/* M3: PSF / OOB only inside the open TX window of their own slot, never in the switch guard (pre-tune) */
static void test_review_mgmt_hold(void) {
    static const uint16_t seq[16] = { 44, 44, 149, 0, 0, 0, 0, 0, 6, 149, 44, 0, 0, 0, 0, 0 };
    static const uint8_t peer[6] = { 0x02, 0, 0, 0, 0, 7 };
    static const uint8_t body[4] = { 0x7f, 0x00, 0x17, 0xf2 };
    const uint64_t S = 4ull * MTK_AWDL_AW_US;
    struct mtk_awdl a;
    struct mtk_awdl_events ev;
    review_engine(&a, seq);
    check((a.fix_mask & MTK_AWDL_FIX_SLOTTX) != 0, "M3: SLOTTX on by default");
    mtk_awdl_tick(&a, 8ull * S + 200ull, &ev);
    check((ev.mask & MTK_AWDL_EV_TX_PSF) == 0 && a.psf_held == 1u, "M3: PSF due at slot start waits for the settle");
    mtk_awdl_tick(&a, 8ull * S + 18300ull, &ev);
    check((ev.mask & MTK_AWDL_EV_TX_PSF) != 0, "M3: PSF in the open window of Ch 6");
    a.last_psf_us = 0u;   /* due again */
    mtk_awdl_tick(&a, 9ull * S - 7000ull, &ev);
    check((ev.mask & MTK_AWDL_EV_TX_PSF) == 0 && ev.pretune_channel == 149u, "M3: no PSF of slot 8 while 149 is pre-tuned");
    check(mtk_awdl_queue_oob(&a, 6u, peer, body, sizeof(body)) == 0, "M3: OOB queued");
    mtk_awdl_tick(&a, 9ull * S - 6500ull, &ev);
    check((ev.mask & MTK_AWDL_EV_TX_OOB) == 0 && a.oob.pending && a.oob_held == 1u, "M3: OOB waits in the switch guard");
    mtk_awdl_tick(&a, 9ull * S + 200ull, &ev);
    check((ev.mask & (MTK_AWDL_EV_TX_OOB | MTK_AWDL_EV_TX_PSF)) == 0, "M3: nothing while 149 settles");
    mtk_awdl_roc_ready(&a, 149u, 9ull * S + 200ull);
    mtk_awdl_tick(&a, 9ull * S + 4200ull, &ev);
    check((ev.mask & MTK_AWDL_EV_TX_OOB) && (ev.mask & MTK_AWDL_EV_TX_PSF) && !a.oob.pending,
          "M3: OOB + PSF in the open window of 149 (granted pre-tune: 2 ms settle)");
    /* OOB without a window for > 500 ms is dropped */
    static const uint16_t idle[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0 };
    review_engine(&a, idle);
    mtk_awdl_queue_oob(&a, 6u, peer, body, sizeof(body));
    mtk_awdl_tick(&a, 10ull * S, &ev);
    mtk_awdl_tick(&a, 10ull * S + 400000ull, &ev);
    check(a.oob.pending && a.oob_expired == 0u, "M3: OOB held 400 ms");
    mtk_awdl_tick(&a, 10ull * S + 600000ull, &ev);
    check(!a.oob.pending && a.oob_expired == 1u && (ev.mask & MTK_AWDL_EV_TX_OOB) == 0, "M3: OOB dropped after 500 ms");
    /* FIXOFF_MGMTHOLD: PSF at the switch, as in cceef0a */
    review_engine(&a, seq);
    a.fix_mask |= MTK_AWDL_FIXOFF_MGMTHOLD;
    mtk_awdl_tick(&a, 8ull * S + 200ull, &ev);
    check((ev.mask & MTK_AWDL_EV_TX_PSF) != 0, "M3 off: PSF at slot start");
}

/* minor 8: no pre-tune and no 8 ms switch guard before a slot on the station's channel (the core stays home there) */
static void test_review_home_guard(void) {
    static const uint16_t seq[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 6, 44, 0, 0, 0, 0, 0, 0 };
    const uint64_t S = 4ull * MTK_AWDL_AW_US;
    struct mtk_awdl a;
    struct mtk_awdl_events ev;
    review_engine(&a, seq);
    mtk_awdl_tick(&a, 8ull * S + 200ull, &ev);
    mtk_awdl_tick(&a, 9ull * S - 7000ull, &ev);
    check(ev.pretune_channel == 44u && mtk_awdl_tx_window(&a, 9ull * S - 7000ull) == 0u, "minor 8: 6->44 off home: guard + pre-tune");
    review_engine(&a, seq);
    a.home_ch = 44u;
    mtk_awdl_tick(&a, 8ull * S + 200ull, &ev);
    mtk_awdl_tick(&a, 9ull * S - 10000ull, &ev);
    check(ev.pretune_at_us == 0u, "minor 8: no pre-tune due time before a home slot");
    mtk_awdl_tick(&a, 9ull * S - 7000ull, &ev);
    check(ev.pretune_channel == 0u && mtk_awdl_tx_window(&a, 9ull * S - 7000ull) == 6u, "minor 8: 6->home 44: TX open at -7 ms");
    check(mtk_awdl_tx_window(&a, 9ull * S - 5000ull) == 0u, "minor 8: 6 ms end guard still applies");
    a.home_ch = (uint16_t)(44u | MTK_AWDL_CH_6G);
    check(mtk_awdl_tx_window(&a, 9ull * S - 7000ull) == 0u, "minor 8: 6 GHz 44 is not 5 GHz 44");
    review_engine(&a, seq);
    a.fix_mask |= MTK_AWDL_FIXOFF_GUARD2;
    a.home_ch = 44u;
    mtk_awdl_tick(&a, 8ull * S + 200ull, &ev);
    mtk_awdl_tick(&a, 9ull * S - 7000ull, &ev);
    check(ev.pretune_channel == 44u && mtk_awdl_tx_window(&a, 9ull * S - 7000ull) == 0u, "minor 8 off: guard + pre-tune as before");
}

/* minor 9: a raster jump (> 65 ms) needs a confirming second frame, as an 8-65 ms outlier does; slot_aws is held with it */
static void test_review_jump_guard(void) {
    static struct mtk_awdl a;
    const uint8_t me[6] = { 0x02, 0, 0, 0, 0, 1 };
    const uint8_t phone[6] = { 0x02, 0, 0, 0, 0, 9 };
    mtk_awdl_init(&a, me);
    struct mtk_awdl_af_info in;
    memset(&in, 0, sizeof(in));
    in.has_sync = 1;
    in.step_count = 3;
    memcpy(in.sync_master, phone, 6);
    uint64_t t = 10000000u;
    in.aw_seq = 1000;
    in.tx_counter_tu = 40;
    mtk_awdl_observe(&a, phone, &in, t);
    in.aw_seq = 1064;
    mtk_awdl_observe(&a, phone, &in, t + 64u * MTK_AWDL_AW_US + 1000u);
    uint32_t aw0 = a.anchor_aw;
    uint64_t us0 = a.anchor_us;
    /* a single frame with a jumped counter (and another step count) */
    in.aw_seq = (uint16_t)(1128u + 994u);
    in.step_count = 7;
    uint64_t tj = t + 128u * MTK_AWDL_AW_US + 1000u;
    check(mtk_awdl_observe(&a, phone, &in, tj) == 1, "minor 9: jumped frame accepted as sync");
    check(a.sync_jumps == 1u && a.anchor_aw == aw0 && a.anchor_us == us0 && a.pending_anchor_valid, "minor 9: jump counted, raster held");
    check(a.slot_aws == 4u, "minor 9: held frame does not change slot_aws");
    /* the next frame is back on the old raster: the jump was a bad frame */
    in.step_count = 3;
    in.aw_seq = 1192;
    check(mtk_awdl_observe(&a, phone, &in, t + 192u * MTK_AWDL_AW_US + 1000u) == 1 && !a.pending_anchor_valid && a.anchor_aw == 1196u,
          "minor 9: old raster continues, pending dropped");
    /* a real jump: two frames on the new counter */
    in.aw_seq = (uint16_t)(1256u + 994u);
    uint64_t tk = t + 256u * MTK_AWDL_AW_US + 1000u;
    mtk_awdl_observe(&a, phone, &in, tk);
    check(a.sync_jumps == 2u && a.anchor_aw == 1196u, "minor 9: 1st frame of the real jump held");
    in.aw_seq = (uint16_t)(1256u + 994u + 64u);
    mtk_awdl_observe(&a, phone, &in, tk + 64u * MTK_AWDL_AW_US);
    check(a.sync_jumps == 2u && !a.pending_anchor_valid && a.anchor_aw == (uint32_t)(1256u + 994u + 64u) - ((1256u + 994u + 64u) % 4u) + 4u,
          "minor 9: 2nd frame confirms, re-anchored on the new counter, jump counted once");
}

/* M3 / M4 / minor 6: the core's decisions as pure functions (MtkAwdlLink.h) */
static void test_review_link_helpers(void) {
    check(mtk_awdl_roc_cap_ms(1, 1) == 450u && mtk_awdl_roc_cap_ms(1, 0) == 230u, "M4a: 450 ms with data, 230 ms idle (3 slots)");
    check(mtk_awdl_roc_cap_ms(0, 0) == 450u, "M4a off: 450 ms always");
    check(mtk_awdl_sta_tx_hold(1, 1, 1) == 1 && mtk_awdl_sta_tx_hold(1, 1, 0) == 0 && mtk_awdl_sta_tx_hold(1, 0, 0) == 0,
          "M4c: station waits only for a granted ROC");
    check(mtk_awdl_sta_tx_hold(0, 1, 0) == 1, "M4c off: any active ROC holds the station");
    check(mtk_awdl_pretune_tx_hold(1, 1, 1) == 1 && mtk_awdl_pretune_tx_hold(1, 1, 0) == 0 && mtk_awdl_pretune_tx_hold(1, 0, 1) == 0,
          "M3: AWDL TX refused only during an active pre-tune ROC");
    check(mtk_awdl_pretune_tx_hold(0, 1, 1) == 0, "M3 off: pre-tune ROC queues as before");
    check(mtk_awdl_roc_ev_is_grant(1, 0, 0) == 1, "minor 6: tag 0 = grant");
    check(mtk_awdl_roc_ev_is_grant(1, 1, 0) == 0 && mtk_awdl_roc_ev_is_grant(1, 4, 0) == 0, "minor 6: other tag is no grant");
    check(mtk_awdl_roc_ev_is_grant(1, 0, 1) == 0, "minor 6: repeated grant does not count again");
    check(mtk_awdl_roc_ev_is_grant(0, 1, 1) == 1, "minor 6 off: any event with the token");
    check((MTK_AWDL_FIXOFF_ALL & (MTK_AWDL_FIX_ALL | MTK_AWDL_FIX_SLOT4 | MTK_AWDL_FIX_NOSTA | MTK_AWDL_FIX_HWTSF |
          MTK_AWDL_FIX_CAPS20 | MTK_AWDL_FIX_ADDBADECL | MTK_AWDL_FIX_PEERWCID | MTK_AWDL_ROC_PRETUNE_FLAG |
          MTK_AWDL_ROC_QUERY_FLAG)) == 0u && (MTK_AWDL_FIX_KNOWN & MTK_AWDL_FIXOFF_ALL) == MTK_AWDL_FIXOFF_ALL,
          "switches: FIXOFF bits are free, known, and not in any mask used today");
}

int main(void) {
    test_action_framing_and_rx();
    test_data_framing_and_rx();
    test_raster_and_scheduler();
    test_parse_r1_sample();
    {
        static struct mtk_awdl r1;
        test_r1_replay(&r1);
        test_build_sync_tlvs(&r1);
        /* M7 O2.1: the R1 replay as the new properties would show it (raster unchanged: the replay checks above) */
        uint32_t in = r1.stats.cur_in, out = r1.stats.cur_out;
        for (uint32_t i = 0; i < r1.stats.ring_count && i < MTK_AWDL_MIN_RING; i++) { in += r1.stats.ring[i].in; out += r1.stats.ring[i].out; }
        char hb[640];
        mtk_awdl_stats_fmt_hist(&r1.stats, hb, sizeof(hb));
        printf("     R1 SyncErrHist: %s\n", hb);
        check(r1.stats.ring_count > MTK_AWDL_MIN_RING || (in == r1.rx_in_slot && out == r1.rx_out_slot), "stats: R1 slot checks add up");
    }
    test_follow_master_seq();
    test_fam_seq_index();
    test_elect();
    test_amsdu_rx();
    test_caps_tlvs();
    test_addba_decline();
    test_fix_switches();
    test_peer_cache();
    test_tsf_offset_clamp();
    test_aw_seq_wraparound();
    test_sync_jump_and_skip();
    test_tlv4_chan_seq();
    test_chan_keys();
    test_chan_seq_6g();
    test_breaker();
    test_link_gate();
    test_scan_defer();
    test_tx_grant_gate();
    test_hw_tsf();
    test_rx_cal();
    test_stats();
    test_sync_outlier_guard();
    test_roc_pretune();
    test_review_pretune_phase();
    test_review_fast_settle();
    test_review_mgmt_hold();
    test_review_home_guard();
    test_review_jump_guard();
    test_review_link_helpers();
    printf("mtk_awdl_test: %d checks, %d failures\n", checks, fails);
    return fails ? 1 : 0;
}
