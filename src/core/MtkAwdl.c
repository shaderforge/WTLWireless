// <wtl> project: wtlwireless | file: src/core/MtkAwdl.c | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// Freestanding C11 implementation of the driver-side AWDL framing, TSF/AW-slot scheduler, and FW peer cache.
#include "MtkAwdl.h"
#include <string.h>

const uint8_t mtk_awdl_default_bssid[6] = { 0x00, 0x25, 0x00, 0xff, 0x94, 0x73 };
const uint8_t mtk_awdl_apple_oui[3]     = { 0x00, 0x17, 0xf2 };
const uint8_t mtk_awdl_snap_hdr[8]      = { 0xaa, 0xaa, 0x03, 0x00, 0x17, 0xf2, 0x08, 0x00 };

static inline void wr16le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static inline uint16_t rd16le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline int mac_eq(const uint8_t a[6], const uint8_t b[6]) {
    return memcmp(a, b, 6) == 0;
}

static inline int mac_is_zero(const uint8_t m[6]) {
    return (m[0] | m[1] | m[2] | m[3] | m[4] | m[5]) == 0;
}

// ---- Lifecycle & configuration -----------------------------------------------------------------------------------------

void mtk_awdl_init(struct mtk_awdl *a, const uint8_t self_mac[6]) {
    if (!a) return;
    memset(a, 0, sizeof(*a));
    if (self_mac) memcpy(a->self_mac, self_mac, 6);
    memcpy(a->bssid, mtk_awdl_default_bssid, 6);
    a->aw_period_tu    = 64u;
    a->aw_len_tu       = MTK_AWDL_AW_TU;
    a->psf_interval_tu = 110u;
    a->master_channel  = 44u;
    a->slot_aws        = MTK_AWDL_DEF_SLOT_AWS;
    a->fix_mask        = MTK_AWDL_FIX_ALL;
}

static inline uint32_t rd32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void wr32le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

/* Walk raw TLVs (type u8, length u16 LE). Returns the value of the first TLV of type t, or NULL. */
static const uint8_t *tlv_find(const uint8_t *p, size_t len, uint8_t t, uint16_t *vlen) {
    size_t o = 0;
    while (o + 3u <= len) {
        uint16_t l = rd16le(p + o + 1);
        if (o + 3u + l > len) return NULL;
        if (p[o] == t) { if (vlen) *vlen = l; return p + o + 3; }
        o += 3u + l;
    }
    return NULL;
}

/* The family hands over its own election state in TLV 24 (election v2) of the sync frame template.
 * Layout measured on iPhones (R1): +0 master[6], +6 master[6], +12 u32, +16 u32 distance, +20 u32 master metric,
 * +24 u32 self metric. */
static void parse_family_election(struct mtk_awdl *a, const uint8_t *body, size_t len) {
    const uint8_t *tlvs = body;
    size_t tl = len;
    if (len >= 16u && body[0] == 0x7fu && body[4] == 0x08u) { tlvs = body + 16; tl = len - 16u; }
    uint16_t vl = 0;
    const uint8_t *v = tlv_find(tlvs, tl, MTK_AWDL_TLV_ELECTION_V2, &vl);
    if (!v || vl < 28u) { a->fam_valid = 0; return; }
    memcpy(a->fam_master, v, 6);
    a->fam_distance      = rd32le(v + 16);
    a->fam_master_metric = rd32le(v + 20);
    a->fam_self_metric   = rd32le(v + 24);
    a->fam_valid = 1u;
}

void mtk_awdl_set_mac(struct mtk_awdl *a, const uint8_t self_mac[6]) {
    if (!a || !self_mac) return;
    memcpy(a->self_mac, self_mac, 6);
}

void mtk_awdl_set_bssid(struct mtk_awdl *a, const uint8_t bssid[6]) {
    if (!a || !bssid || mac_is_zero(bssid)) return;
    memcpy(a->bssid, bssid, 6);
}

void mtk_awdl_set_sync_params(struct mtk_awdl *a, uint8_t enabled, uint16_t aw_period_tu,
                              uint16_t aw_len_tu, uint16_t psf_interval_tu) {
    if (!a) return;
    a->sync_enabled = enabled ? 1u : 0u;
    if (aw_period_tu >= MTK_AWDL_AW_TU) a->aw_period_tu = aw_period_tu;
    if (aw_len_tu > 0u && aw_len_tu <= a->aw_period_tu) a->aw_len_tu = aw_len_tu;
    if (psf_interval_tu > 0u) a->psf_interval_tu = psf_interval_tu;
}

void mtk_awdl_set_chan_seq(struct mtk_awdl *a, const uint16_t slots[MTK_AWDL_EAW_SLOTS],
                           uint16_t master_ch, uint16_t secondary_ch) {
    if (!a || !slots) return;
    memcpy(a->chan_seq, slots, sizeof(a->chan_seq));
    a->master_channel    = master_ch;
    a->secondary_channel = secondary_ch;
}

int mtk_awdl_set_psf_template(struct mtk_awdl *a, const uint8_t *body, size_t len) {
    if (!a) return -1;
    if (!body || len == 0) {
        a->psf_len = 0;
        return 0;
    }
    if (len > MTK_AWDL_MAX_TEMPLATE) return -1;
    memcpy(a->psf_template, body, len);
    a->psf_len = (uint16_t)len;
    parse_family_election(a, body, len);
    return 0;
}

int mtk_awdl_queue_oob(struct mtk_awdl *a, uint16_t channel, const uint8_t dst_mac[6],
                       const uint8_t *body, size_t len) {
    if (!a || !dst_mac || !body || len == 0 || len > MTK_AWDL_MAX_TEMPLATE || channel == 0) return -1;
    a->oob.pending     = 1u;
    a->oob.channel     = channel;
    memcpy(a->oob.dst_mac, dst_mac, 6);
    memcpy(a->oob.payload, body, len);
    a->oob.payload_len = (uint16_t)len;
    a->oob_since_us    = 0u;              /* a new request waits afresh for its TX window (M3) */
    return 0;
}

// ---- 802.11 Framing & RX demux (T4.1) ----------------------------------------------------------------------------------

int mtk_awdl_build_action_frame(struct mtk_awdl *a, const uint8_t dst_mac[6],
                                const uint8_t *action_body, size_t body_len,
                                uint8_t *out, size_t out_cap) {
    if (!a || !dst_mac || !action_body || !out || body_len == 0) return -1;
    if (body_len > MTK_AWDL_MAX_FRAME - MTK_AWDL_HDR_LEN) return -1;
    size_t total = MTK_AWDL_HDR_LEN + body_len;
    if (total > out_cap) return -1;

    uint16_t seq = a->tx_seq & 0x0fffu;
    a->tx_seq = (uint16_t)((seq + 1u) & 0x0fffu);

    wr16le(out + 0, 0x00d0u);           /* Type 0 (Mgmt), Subtype 13 (Action) */
    wr16le(out + 2, 0x0000u);           /* Duration */
    memcpy(out + 4,  dst_mac, 6);       /* Addr1: DA */
    memcpy(out + 10, a->self_mac, 6);   /* Addr2: SA */
    memcpy(out + 16, a->bssid, 6);      /* Addr3: AWDL BSSID (00:25:00:ff:94:73) */
    wr16le(out + 22, (uint16_t)(seq << 4));
    memcpy(out + MTK_AWDL_HDR_LEN, action_body, body_len);
    return (int)total;
}

int mtk_awdl_build_data_frame(struct mtk_awdl *a, const uint8_t dst_mac[6],
                              const uint8_t *snap_payload, size_t payload_len,
                              uint8_t qos, uint8_t *out, size_t out_cap) {
    if (!a || !dst_mac || !snap_payload || !out || payload_len < MTK_AWDL_SNAP_LEN) return -1;
    size_t hdr_len = qos ? MTK_AWDL_QOS_HDR_LEN : MTK_AWDL_HDR_LEN;
    if (payload_len > MTK_AWDL_MAX_FRAME - hdr_len) return -1;
    size_t total = hdr_len + payload_len;
    if (total > out_cap) return -1;

    uint16_t seq = a->tx_seq & 0x0fffu;
    a->tx_seq = (uint16_t)((seq + 1u) & 0x0fffu);

    /* Type 2 (Data), Subtype 0 (Data) or 8 (QoS Data), ToDS=0, FromDS=0 */
    wr16le(out + 0, qos ? 0x0088u : 0x0008u);
    wr16le(out + 2, 0x0000u);
    memcpy(out + 4,  dst_mac, 6);
    memcpy(out + 10, a->self_mac, 6);
    memcpy(out + 16, a->bssid, 6);
    wr16le(out + 22, (uint16_t)(seq << 4));
    if (qos) wr16le(out + 24, 0x0000u);
    memcpy(out + hdr_len, snap_payload, payload_len);
    return (int)total;
}

enum mtk_awdl_rx_kind mtk_awdl_classify_rx(const struct mtk_awdl *a,
                                           const uint8_t *frame, size_t len,
                                           struct mtk_awdl_rx *out) {
    if (out) memset(out, 0, sizeof(*out));
    if (!a || !frame || len < MTK_AWDL_HDR_LEN) return MTK_AWDL_RX_IGNORE;

    const uint8_t *addr1 = frame + 4;
    const uint8_t *addr2 = frame + 10;
    const uint8_t *addr3 = frame + 16;

    /* Must match fixed AWDL BSSID and must not be our own echoed TX */
    if (!mac_eq(addr3, a->bssid)) return MTK_AWDL_RX_IGNORE;
    if (mac_eq(addr2, a->self_mac)) return MTK_AWDL_RX_IGNORE;

    uint16_t fc      = rd16le(frame);
    uint8_t  ftype   = (uint8_t)((fc >> 2) & 0x03u);
    uint8_t  subtype = (uint8_t)((fc >> 4) & 0x0fu);
    uint16_t seq_num = (uint16_t)(rd16le(frame + 22) >> 4);

    if (ftype == 0u && subtype == 13u) {
        /* Vendor-specific Action frame: [0]=0x7f, [1..3]=00:17:f2, [4]=0x08 (AWDL), [5]=version, [6]=subtype */
        size_t body_len = len - MTK_AWDL_HDR_LEN;
        const uint8_t *body = frame + MTK_AWDL_HDR_LEN;
        if (body_len < 7u) return MTK_AWDL_RX_IGNORE;
        if (body[0] != 0x7fu || memcmp(body + 1, mtk_awdl_apple_oui, 3) != 0 || body[4] != 0x08u)
            return MTK_AWDL_RX_IGNORE;
        if (out) {
            out->kind        = MTK_AWDL_RX_ACTION;
            memcpy(out->dst_mac, addr1, 6);
            memcpy(out->src_mac, addr2, 6);
            out->af_subtype  = body[6];
            out->seq_num     = seq_num;
            out->payload     = body;
            out->payload_len = body_len;
        }
        return MTK_AWDL_RX_ACTION;
    }

    if (ftype == 2u && (subtype == 0u || subtype == 8u)) {
        size_t hdr_len = (subtype == 8u) ? MTK_AWDL_QOS_HDR_LEN : MTK_AWDL_HDR_LEN;
        if (subtype == 8u && (fc & 0x8000u)) hdr_len += 4u;      /* +HTC (order bit) */
        if (subtype == 8u && len >= MTK_AWDL_QOS_HDR_LEN && (frame[24] & 0x80u)) {   /* QoS control: A-MSDU present */
            if (len < hdr_len + 14u) return MTK_AWDL_RX_IGNORE;
            if (out) {
                out->kind        = MTK_AWDL_RX_AMSDU;
                memcpy(out->dst_mac, addr1, 6);
                memcpy(out->src_mac, addr2, 6);
                out->seq_num     = seq_num;
                out->payload     = frame + hdr_len;
                out->payload_len = len - hdr_len;
            }
            return MTK_AWDL_RX_AMSDU;
        }
        if (len < hdr_len + MTK_AWDL_SNAP_LEN) return MTK_AWDL_RX_IGNORE;
        const uint8_t *payload = frame + hdr_len;
        static const uint8_t rfc1042_snap[6] = { 0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00 };
        if (memcmp(payload, mtk_awdl_snap_hdr, MTK_AWDL_SNAP_LEN) != 0 &&
            memcmp(payload, rfc1042_snap, 6u) != 0)
            return MTK_AWDL_RX_IGNORE;
        if (out) {
            out->kind        = MTK_AWDL_RX_DATA;
            memcpy(out->dst_mac, addr1, 6);
            memcpy(out->src_mac, addr2, 6);
            out->seq_num     = seq_num;
            out->payload     = payload;
            out->payload_len = len - hdr_len;
        }
        return MTK_AWDL_RX_DATA;
    }

    return MTK_AWDL_RX_IGNORE;
}

// ---- TSF tracking & AW-slot scheduler (T4.2) ---------------------------------------------------------------------------

void mtk_awdl_sync_master_tsf(struct mtk_awdl *a, uint64_t local_rx_tsf_us, uint64_t master_tx_tsf_us) {
    if (!a) return;
    /* Signed difference without UB on unsigned wrap; differences beyond INT64_MAX are clamped (review M6: the cast
     * of such a difference to int64_t was implementation-defined and could flip the sign) */
    if (master_tx_tsf_us >= local_rx_tsf_us) {
        uint64_t d = master_tx_tsf_us - local_rx_tsf_us;
        a->tsf_offset_us = d > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)d;
    } else {
        uint64_t d = local_rx_tsf_us - master_tx_tsf_us;
        a->tsf_offset_us = d > (uint64_t)INT64_MAX ? -INT64_MAX : -(int64_t)d;
    }
}

void mtk_awdl_sync_master_tsf32(struct mtk_awdl *a, uint32_t master_tx32, uint64_t local_rx_us) {
    if (!a) return;
    uint32_t off = master_tx32 - (uint32_t)local_rx_us;     /* mod 2^32 */
    a->tsf32_jitter_us = a->tsf32_valid ? (int32_t)(off - a->tsf32_offset) : 0;
    a->tsf32_offset = off;
    a->tsf32_valid = 1u;
    a->tsf32_updates++;
    a->tsf_offset_us = (int64_t)off;
}

uint64_t mtk_awdl_effective_tsf(const struct mtk_awdl *a, uint64_t local_tsf_us) {
    if (!a) return local_tsf_us;
    if (a->tsf_offset_us >= 0) return local_tsf_us + (uint64_t)a->tsf_offset_us;
    uint64_t neg = (uint64_t)(-a->tsf_offset_us);
    return (local_tsf_us >= neg) ? (local_tsf_us - neg) : 0u;
}

// ---- AW raster (slot = (aw / slot_aws) mod 16, measured in docs/awdl-reference.md) --------------------------------------

static inline uint32_t slot_aws_of(const struct mtk_awdl *a) {
    return (a->slot_aws >= 1u && a->slot_aws <= 16u) ? a->slot_aws : MTK_AWDL_DEF_SLOT_AWS;
}

void mtk_awdl_raster_at(const struct mtk_awdl *a, uint64_t now_us, struct mtk_awdl_raster *r) {
    if (!a || !r) return;
    uint32_t aw;
    uint64_t start;
    if (now_us >= a->anchor_us) {
        uint64_t k = (now_us - a->anchor_us) / MTK_AWDL_AW_US;
        aw = a->anchor_aw + (uint32_t)k;
        start = a->anchor_us + k * MTK_AWDL_AW_US;
    } else {
        uint64_t k = (a->anchor_us - now_us + MTK_AWDL_AW_US - 1u) / MTK_AWDL_AW_US;
        aw = a->anchor_aw - (uint32_t)k;
        start = a->anchor_us - k * MTK_AWDL_AW_US;
    }
    uint32_t sa = slot_aws_of(a);
    r->aw = aw;
    r->aw_start_us = start;
    r->slot = (uint8_t)((aw / sa) % MTK_AWDL_EAW_SLOTS);
    r->slot_end_us = start + (uint64_t)(sa - (aw % sa)) * MTK_AWDL_AW_US;
    r->tx_counter_tu = (uint16_t)((r->slot_end_us - now_us) / MTK_AWDL_TU_US);
}

static inline int sync_fresh(const struct mtk_awdl *a, uint64_t now_us) {
    return a->sync_locked && now_us >= a->last_sync_us && (now_us - a->last_sync_us) < MTK_AWDL_SYNC_TIMEOUT_US;
}

const uint8_t *mtk_awdl_cur_master(const struct mtk_awdl *a, uint64_t now_us) {
    if (!a) return NULL;
    return sync_fresh(a, now_us) ? a->sync_master : a->self_mac;
}

/* Legacy encoding = high byte of a Broadcom legacy chanspec: band 0x10 5 GHz / 0x20 2.4 GHz, bandwidth 0x0c 40 MHz /
 * 0x08 20 MHz, control sideband 0x01 lower / 0x02 upper / 0x03 none; the number is the centre for 40 MHz.
 * R1: 44 = 1d 2e (40 MHz lower, centre 46), 149 = 1d 97, 6 = 2b 06. T2 2026-12-04: the iPhone's STA channel 40 = 1e 26. */
static uint16_t chan_from_legacy(uint8_t flags, uint8_t c) {
    if (c == 0u) return 0u;
    if ((flags & 0x0cu) == 0x0cu) {
        if ((flags & 0x03u) == 0x01u) return (uint16_t)(c - 2u);
        if ((flags & 0x03u) == 0x02u) return (uint16_t)(c + 2u);
    }
    return c;
}

int mtk_awdl_parse_af(const uint8_t *body, size_t len, struct mtk_awdl_af_info *out) {
    if (!body || !out || len < 16u) return -1;
    memset(out, 0, sizeof(*out));
    if (body[0] != 0x7fu || memcmp(body + 1, mtk_awdl_apple_oui, 3) != 0 || body[4] != 0x08u) return -1;
    out->subtype = body[6];
    out->phy_tx_time = rd32le(body + 8);
    out->target_tx_time = rd32le(body + 12);
    if (out->subtype != MTK_AWDL_AF_SUBTYPE_PSF && out->subtype != MTK_AWDL_AF_SUBTYPE_MIF) return -1;
    const uint8_t *tlvs = body + 16;
    size_t tl = len - 16u;
    uint16_t vl = 0;
    const uint8_t *v = tlv_find(tlvs, tl, MTK_AWDL_TLV_SYNC, &vl);
    if (v && vl >= 31u) {
        out->has_sync       = 1u;
        out->tx_channel     = v[0];
        out->tx_counter_tu  = rd16le(v + 1);
        out->master_channel = v[3];
        memcpy(out->sync_master, v + 21, 6);
        out->aw_seq         = rd16le(v + 29);
        out->step_count     = (vl >= 37u) ? v[36] : (uint8_t)(MTK_AWDL_DEF_SLOT_AWS - 1u);
        if (vl >= 39u + 32u && v[33] == 15u && (v[34] == 1u || v[34] == 3u)) {
            out->has_seq = 1u;
            for (uint32_t i = 0; i < 16u; i++) {
                const uint8_t *e = v + 39 + 2u * i;
                if (v[34] == 1u) out->seq[i] = chan_from_legacy(e[0], e[1]);
                else out->seq[i] = mtk_awdl_ch_key(mtk_awdl_opclass_band(e[1]), e[0]);   /* 6 GHz keeps its band */
            }
        }
    }
    v = tlv_find(tlvs, tl, MTK_AWDL_TLV_ELECTION, &vl);
    if (v && vl >= 19u) {
        out->has_election  = 1u;
        out->distance      = v[3];
        memcpy(out->elect_master, v + 5, 6);
        out->master_metric = rd32le(v + 11);
        out->self_metric   = rd32le(v + 15);
    }
    return 0;
}

/* Choose whom to follow. The family's election (TLV 24 of its template) wins when it names a remote master;
 * otherwise the highest advertised master metric, ties by the larger address, with a 2 s timeout. */
static int want_follow(const struct mtk_awdl *a, const struct mtk_awdl_af_info *in, uint64_t rx_us, uint8_t *why) {
    const uint8_t *cand = in->sync_master;
    if (mac_is_zero(cand) || mac_eq(cand, a->self_mac)) { *why = MTK_AWDL_SKIP_SELF; return 0; }
    if (a->fam_valid && !mac_is_zero(a->fam_master) && !mac_eq(a->fam_master, a->self_mac)) {
        *why = MTK_AWDL_SKIP_FAM_OTHER;
        return mac_eq(cand, a->fam_master);
    }
    /* The family's own election (TLV 24, which goes out in every frame) says we are master, e.g. a Mac at 513
     * against an iPhone at 65: then we are, and only a tree with a higher master metric takes over. Following the
     * iPhone anyway made TLV 5 (master = iPhone) contradict TLV 24 (master = us); the iPhone flipped between both
     * (iPhone log 11:26:55 / 11:26:58) and the rasters drifted apart. */
    if ((a->fix_mask & MTK_AWDL_FIX_ELECT) && a->fam_valid && mac_eq(a->fam_master, a->self_mac)) {
        uint32_t cm = (in->has_election && mac_eq(in->elect_master, cand)) ? in->master_metric : 0u;
        if (cm < a->fam_self_metric || (cm == a->fam_self_metric && memcmp(cand, a->self_mac, 6) <= 0)) {
            *why = MTK_AWDL_SKIP_ELECT_SELF;
            return 0;
        }
    }
    *why = MTK_AWDL_SKIP_WEAKER;
    if (!sync_fresh(a, rx_us)) return 1;
    if (mac_eq(cand, a->sync_master)) return 1;
    uint32_t m = (in->has_election && mac_eq(in->elect_master, cand)) ? in->master_metric : 0u;
    if (m > a->sync_master_metric) return 1;
    return m == a->sync_master_metric && memcmp(cand, a->sync_master, 6) > 0;
}

static int skip(struct mtk_awdl *a, uint8_t why) {
    a->follow_skip[why % 5u]++;
    a->last_skip = why;
    return 0;
}

int mtk_awdl_observe(struct mtk_awdl *a, const uint8_t src_mac[6], const struct mtk_awdl_af_info *in, uint64_t rx_us) {
    if (!a || !in || !in->has_sync || !(a->fix_mask & MTK_AWDL_FIX_SYNC)) return 0;
    if (src_mac && mac_eq(src_mac, a->self_mac)) return 0;
    uint8_t why = MTK_AWDL_SKIP_WEAKER;
    if (!want_follow(a, in, rx_us, &why)) return skip(a, why);

    uint32_t sa = (uint32_t)in->step_count + 1u;
    if (sa < 1u || sa > 16u) sa = MTK_AWDL_DEF_SLOT_AWS;
    uint64_t slot_end = rx_us + (uint64_t)in->tx_counter_tu * MTK_AWDL_TU_US;
    uint32_t next_aw = ((uint32_t)in->aw_seq / sa + 1u) * sa;

    int same = a->sync_locked && mac_eq(a->sync_master, in->sync_master);
    if (same) {
        /* Before moving the raster: does the slot the frame names (its aw_seq) match the slot we predicted? */
        struct mtk_awdl_raster r;
        mtk_awdl_raster_at(a, rx_us, &r);
        uint8_t their = (uint8_t)(((uint32_t)in->aw_seq / sa) % MTK_AWDL_EAW_SLOTS);
        if (r.slot == their) a->rx_in_slot++; else a->rx_out_slot++;
        mtk_awdl_stats_slot(&a->stats, r.slot == their, rx_us);
    }
    int from_master = src_mac && mac_eq(src_mac, in->sync_master);
    if ((a->fix_mask & MTK_AWDL_FIX_RELAYHOLD) && same && !from_master && a->last_master_rx_us && rx_us >= a->last_master_rx_us &&
        rx_us - a->last_master_rx_us < MTK_AWDL_MASTER_HOLD_US) return skip(a, MTK_AWDL_SKIP_RELAY);
    if (from_master) a->last_master_rx_us = rx_us;
    int hold_anchor = 0;
    /* minor 9: a raster jump (> 65 ms) needs the same 2-strike confirmation as an 8-65 ms outlier; before, one bad frame
     * moved the raster at once while a smaller error was held. The jump is counted at the first strike only. */
    int guard2 = !(a->fix_mask & MTK_AWDL_FIXOFF_GUARD2);
    if (same) {
        /* Prediction error for the observed slot end, in the 16-bit AW domain of the air counter */
        int32_t daw = (int32_t)(int16_t)(uint16_t)(next_aw - a->anchor_aw);
        int64_t predicted = (int64_t)a->anchor_us + (int64_t)daw * (int64_t)MTK_AWDL_AW_US;
        int64_t err = (int64_t)slot_end - predicted;
        if (err > INT32_MAX) err = INT32_MAX;
        if (err < INT32_MIN) err = INT32_MIN;
        int jump = err > (int64_t)MTK_AWDL_SYNC_JUMP_US || err < -(int64_t)MTK_AWDL_SYNC_JUMP_US;
        int jconfirmed = 0;
        if (guard2 && jump && a->pending_anchor_valid) {
            int32_t pdaw = (int32_t)(int16_t)(uint16_t)(next_aw - a->pending_anchor_aw);
            int64_t ppred = (int64_t)a->pending_anchor_us + (int64_t)pdaw * (int64_t)MTK_AWDL_AW_US;
            int64_t perr = (int64_t)slot_end - ppred;
            jconfirmed = perr >= -(int64_t)MTK_AWDL_SYNC_CONFIRM_US && perr <= (int64_t)MTK_AWDL_SYNC_CONFIRM_US;
        }
        if (jump && guard2 && jconfirmed) {
            a->pending_anchor_valid = 0u;      /* second frame on the new raster: re-anchor below (jump counted already) */
        } else if (jump && guard2) {
            a->sync_jumps++;                   /* first strike: counted, raster held until a second frame confirms it */
            a->last_jump_us = (int32_t)err;
            a->last_jump_at_us = rx_us;
            mtk_awdl_stats_jump(&a->stats, rx_us);
            a->pending_anchor_valid = 1u;
            a->pending_anchor_us = slot_end;
            a->pending_anchor_aw = next_aw;
            hold_anchor = 1;
        } else if (jump) {
            a->sync_jumps++;                   /* Z1b3: new raster of the same master; re-anchored below as before */
            a->last_jump_us = (int32_t)err;
            a->last_jump_at_us = rx_us;
            a->pending_anchor_valid = 0u;
            mtk_awdl_stats_jump(&a->stats, rx_us);
        } else {
            uint64_t aerr = (uint64_t)(err < 0 ? -err : err);
            a->last_sync_err_us = (int32_t)err;
            mtk_awdl_stats_err(&a->stats, (uint32_t)aerr, rx_us);
            if (aerr > (uint64_t)MTK_AWDL_SYNC_OUTLIER_US) {
                int confirmed = 0;
                if (a->pending_anchor_valid) {
                    int32_t pdaw = (int32_t)(int16_t)(uint16_t)(next_aw - a->pending_anchor_aw);
                    int64_t ppred = (int64_t)a->pending_anchor_us + (int64_t)pdaw * (int64_t)MTK_AWDL_AW_US;
                    int64_t perr = (int64_t)slot_end - ppred;
                    if (perr >= -(int64_t)MTK_AWDL_SYNC_CONFIRM_US && perr <= (int64_t)MTK_AWDL_SYNC_CONFIRM_US)
                        confirmed = 1;
                }
                if (confirmed) {
                    a->pending_anchor_valid = 0u;
                } else {
                    a->sync_outliers++;
                    a->last_outlier_us = (int32_t)err;
                    a->last_outlier_sub = in->subtype;
                    a->pending_anchor_valid = 1u;
                    a->pending_anchor_us = slot_end;
                    a->pending_anchor_aw = next_aw;
                    hold_anchor = 1;
                }
            } else {
                a->pending_anchor_valid = 0u;
            }
        }
    } else {
        a->last_sync_err_us = 0;
        a->pending_anchor_valid = 0u;
    }

    if (!same || !mac_eq(a->sync_master, in->sync_master)) a->master_seq_valid = 0u;
    memcpy(a->sync_master, in->sync_master, 6);
    if (in->has_seq && (from_master || !a->master_seq_valid)) {
        memcpy(a->master_seq, in->seq, sizeof(a->master_seq));
        if (!(a->fix_mask & MTK_AWDL_FIX_BAND))   /* old behaviour: number only, 6 GHz 149 taken as 5 GHz 149 */
            for (uint32_t i = 0; i < MTK_AWDL_EAW_SLOTS; i++) a->master_seq[i] &= 0xffu;
        a->master_seq_valid = 1u;
    }
    if (in->has_election && mac_eq(in->elect_master, in->sync_master)) {
        a->sync_master_metric   = in->master_metric;
        a->sync_master_distance = in->distance;
    }
    if (!hold_anchor || !guard2) a->slot_aws = (uint8_t)sa;   /* minor 9: a held frame does not change the slot length */
    if (!hold_anchor) {
        a->anchor_us    = slot_end;
        a->anchor_aw    = next_aw;
    }
    a->last_sync_us = rx_us;
    a->sync_locked  = 1u;
    a->sync_updates++;
    return 1;
}

uint32_t mtk_awdl_fam_seq_index(uint32_t aw, uint8_t count, uint8_t step) {
    if (!count) return 0u;
    uint32_t per = (uint32_t)step + 1u;
    uint32_t idx = (aw % ((uint32_t)count * per)) / per;
    return idx > 15u ? 15u : idx;
}

uint16_t mtk_awdl_slot_channel(const struct mtk_awdl *a, uint8_t slot, uint64_t now_us) {
    if (!a) return 0u;
    slot %= MTK_AWDL_EAW_SLOTS;
    if ((a->fix_mask & MTK_AWDL_FIX_FOLLOWSEQ) && a->master_seq_valid && sync_fresh(a, now_us)) return a->master_seq[slot];
    return a->chan_seq[slot];
}

/* M2: settle of the current channel, 18 ms unless mtk_awdl_roc_ready found the pre-tune ROC granted at slot start */
static inline uint64_t settle_of(const struct mtk_awdl *a) {
    return a->settle_us ? (uint64_t)a->settle_us : (uint64_t)MTK_AWDL_ROC_SETTLE_US;
}

/* minor 8: ch is the station's channel (no ROC, no pre-tune there; the core stays home) */
static inline int is_home(const struct mtk_awdl *a, uint16_t ch) {
    return !(a->fix_mask & MTK_AWDL_FIXOFF_GUARD2) && a->home_ch != 0u && mtk_awdl_ch_same(ch, a->home_ch);
}

void mtk_awdl_roc_ready(struct mtk_awdl *a, uint16_t ch, uint64_t now_us) {
    if (!a || (a->fix_mask & MTK_AWDL_FIXOFF_FASTSETTLE) || !a->tick_primed || ch == 0u || ch != a->cur_channel) return;
    if (a->settle_us < MTK_AWDL_ROC_SETTLE_US) return;   /* already shortened for this slot */
    if (now_us < a->chan_since_us) return;
    uint64_t elapsed = now_us - a->chan_since_us;
    if (elapsed >= MTK_AWDL_ROC_SETTLE_US) return;
    a->settle_us = (elapsed <= MTK_AWDL_ROC_SETTLE_FAST_US) ? MTK_AWDL_ROC_SETTLE_FAST_US : (uint32_t)elapsed;
    a->fast_settles++;
}

uint8_t mtk_awdl_tx_block_reason(const struct mtk_awdl *a, uint64_t now_us) {
    if (!a || !a->sync_enabled || a->cur_channel == 0u || !a->tick_primed) return 1u;
    if (now_us < a->chan_since_us + settle_of(a)) return 2u;
    struct mtk_awdl_raster r;
    mtk_awdl_raster_at(a, now_us, &r);
    if (mtk_awdl_slot_channel(a, r.slot, now_us) != a->cur_channel) return 3u;
    return mtk_awdl_tx_window(a, now_us) ? 0u : 4u;
}

uint16_t mtk_awdl_tx_window(const struct mtk_awdl *a, uint64_t now_us) {
    if (!a || !a->sync_enabled || a->cur_channel == 0u || !a->tick_primed) return 0u;
    if (now_us < a->chan_since_us + settle_of(a)) return 0u;
    struct mtk_awdl_raster r;
    mtk_awdl_raster_at(a, now_us, &r);
    if (mtk_awdl_slot_channel(a, r.slot, now_us) != a->cur_channel) return 0u;
    uint64_t end = r.slot_end_us;
    uint32_t sa = slot_aws_of(a);
    uint16_t after_ch = 0u;
    for (uint32_t i = 1; i < MTK_AWDL_EAW_SLOTS; i++) {
        uint16_t ch = mtk_awdl_slot_channel(a, (uint8_t)(r.slot + i), now_us);
        if (ch != a->cur_channel) { after_ch = ch; break; }
        end += (uint64_t)sa * MTK_AWDL_AW_US;
    }
    uint64_t guard = MTK_AWDL_TX_END_GUARD_US;
    /* minor 8: no pre-tune before a home slot (the core stays home), so no 8 ms switch guard there either */
    if (after_ch != 0u && (a->fix_mask & MTK_AWDL_FIX_ROCRUN) && !is_home(a, after_ch)) {
        uint64_t sw_guard = (uint64_t)MTK_AWDL_ROC_LEAD_SWITCH_US + 2000u;
        if (sw_guard > guard) guard = sw_guard;
    }
    return (end > now_us + guard) ? a->cur_channel : 0u;
}

static inline int social_channel(uint16_t ch) {
    /* PSF were seen only on 6 and 149 (R1: 840 / 645 PSF, 0 on 44); 44 carries MIF only. */
    return ch == 6u || ch == 149u;
}

void mtk_awdl_tick(struct mtk_awdl *a, uint64_t local_tsf_us, struct mtk_awdl_events *ev) {
    if (!ev) return;
    memset(ev, 0, sizeof(*ev));
    if (!a || !a->sync_enabled) return;

    struct mtk_awdl_raster r;
    mtk_awdl_raster_at(a, local_tsf_us, &r);
    uint8_t  slot    = r.slot;
    uint16_t want_ch = mtk_awdl_slot_channel(a, slot, local_tsf_us);
    uint32_t sa      = slot_aws_of(a);

    ev->slot_index     = slot;
    ev->aw_seq         = (uint16_t)r.aw;
    ev->target_channel = want_ch;
    ev->tx_counter_tu  = r.tx_counter_tu;
    ev->next_aw_us     = r.aw_start_us + MTK_AWDL_AW_US;
    ev->run_end_us     = r.slot_end_us;
    for (uint32_t i = 1; i < MTK_AWDL_EAW_SLOTS; i++) {
        if (mtk_awdl_slot_channel(a, (uint8_t)(slot + i), local_tsf_us) != want_ch) break;
        ev->run_end_us += (uint64_t)sa * MTK_AWDL_AW_US;
    }

    if (!a->tick_primed || want_ch != a->cur_channel) {
        if (a->tick_primed && a->cur_channel != 0u && want_ch == 0u) ev->mask |= MTK_AWDL_EV_AW_END;
        a->cur_channel = want_ch;
        a->chan_since_us = local_tsf_us;
        a->settle_us = MTK_AWDL_ROC_SETTLE_US;
        ev->mask |= MTK_AWDL_EV_CHAN_SWITCH;
    }
    if (want_ch != 0u && (!a->tick_primed || r.aw != a->last_aw)) ev->mask |= MTK_AWDL_EV_AW_START;
    a->tick_primed = 1u;
    a->last_aw     = r.aw;
    a->last_slot   = slot;
    a->in_aw       = want_ch != 0u;

    /* M3: with SLOTTX, PSF and OOB MIF go out only inside the open TX window of the current slot (settled, master here,
     * not in the end / switch guard). Before, a PSF due in the last ms of slot A went into the core's pending queue while
     * the pre-tune ROC for B was ungranted and left 10-14 ms later on B with a stale tx_counter / aw_seq. A held PSF stays
     * due (last_psf_us unchanged) and goes at the next tick with an open window; it is stamped when it is built. */
    int mgmt_hold = (a->fix_mask & MTK_AWDL_FIX_SLOTTX) && !(a->fix_mask & MTK_AWDL_FIXOFF_MGMTHOLD);
    int win_open = !mgmt_hold || mtk_awdl_tx_window(a, local_tsf_us) != 0u;
    int psf_ok = (a->fix_mask & MTK_AWDL_FIX_PSFSOCIAL) ? social_channel(want_ch) : (want_ch != 0u);
    if (psf_ok && a->psf_len > 0u) {
        uint64_t iv = (uint64_t)a->psf_interval_tu * MTK_AWDL_TU_US;
        if (a->last_psf_us == 0u || local_tsf_us < a->last_psf_us || (local_tsf_us - a->last_psf_us) >= iv) {
            if (win_open) {
                a->last_psf_us = local_tsf_us ? local_tsf_us : 1u;
                ev->mask |= MTK_AWDL_EV_TX_PSF;
            } else {
                a->psf_held++;
            }
        }
    }

    /* Pre-tune the next slot channel before its boundary so the 14-16 ms MT7925 ROC grant
     * completes right as the slot begins (prevents iPhone t=0..15 ms txNoAck on Slot 0 / Slot 9). */
    /* M1: the tick runs at AW start + 0.2 ms and then every 4 ms, so in the last AW it sees 16.2 / 12.2 / 8.2 / 4.2 ms
     * before the slot end: the idle pre-tune came 12.2 ms early instead of 16, the switch pre-tune 4.2 instead of 6.
     * pretune_at_us tells the caller when to wake; a wake up to MTK_AWDL_PRETUNE_SLACK_US early still fires. */
    if ((a->fix_mask & MTK_AWDL_FIX_ROCRUN) && r.slot_end_us > local_tsf_us) {
        uint8_t next_slot = (uint8_t)((slot + 1u) % MTK_AWDL_EAW_SLOTS);
        uint16_t next_ch = mtk_awdl_slot_channel(a, next_slot, r.slot_end_us);
        uint64_t rem = r.slot_end_us - local_tsf_us;
        uint64_t lead = (want_ch == 0u) ? (uint64_t)MTK_AWDL_ROC_LEAD_IDLE_US : (uint64_t)MTK_AWDL_ROC_LEAD_SWITCH_US;
        int pretime = !(a->fix_mask & MTK_AWDL_FIXOFF_PRETIME);
        uint64_t slack = pretime ? (uint64_t)MTK_AWDL_PRETUNE_SLACK_US : 0u;
        int want_pretune = next_ch != 0u && next_ch != want_ch && !is_home(a, next_ch);
        if (want_pretune && rem > lead + slack && pretime) ev->pretune_at_us = r.slot_end_us - lead;
        if (want_pretune && rem <= lead + slack) {
            ev->pretune_channel = next_ch;
            ev->pretune_end_us = r.slot_end_us + (uint64_t)sa * MTK_AWDL_AW_US;
            for (uint32_t i = 2; i < MTK_AWDL_EAW_SLOTS; i++) {
                if (mtk_awdl_slot_channel(a, (uint8_t)(slot + i), r.slot_end_us) != next_ch) break;
                ev->pretune_end_us += (uint64_t)sa * MTK_AWDL_AW_US;
            }
        }
    }

    if (a->oob.pending) {
        if (win_open) {
            a->oob.pending  = 0u;
            a->oob_since_us = 0u;
            ev->oob_channel = a->oob.channel;
            ev->mask |= MTK_AWDL_EV_TX_OOB;
        } else if (a->oob_since_us == 0u) {
            a->oob_since_us = local_tsf_us ? local_tsf_us : 1u;   /* M3: wait for the TX window, stamped when built */
            a->oob_held++;
        } else if (local_tsf_us >= a->oob_since_us && local_tsf_us - a->oob_since_us > MTK_AWDL_OOB_HOLD_US) {
            a->oob.pending  = 0u;                                  /* no window for 500 ms: drop it */
            a->oob_since_us = 0u;
            a->oob_expired++;
        }
    }
}

// ---- TLV 4 / 5 / 18 (what Apple's firmware prepends to the family's PSF/MIF template) ---------------------------------
// Byte layouts copied from iPhone frames in capture R1 (docs/awdl-reference.md). The family's template starts with TLV 6;
// on air an iPhone frame carries 4, 5, 18, 6, 24, ... so these three come first.

/* Channel in the legacy encoding (encoding 1, flags + number) used inside TLV 4, as iPhones send it. */
static void chan_legacy(uint16_t ch, int narrow, uint8_t out[2]) {
    if (ch == 0u)       { out[0] = 0x00u; out[1] = 0x00u; return; }
    if (ch & MTK_AWDL_CH_6G) { out[0] = 0x00u; out[1] = 0x00u; return; }  /* the legacy encoding has no 6 GHz */
    if (ch <= 14u)      { out[0] = 0x2bu; out[1] = (uint8_t)ch; return; }   /* seen for 6: 2b 06 */
    if (narrow)         { out[0] = 0x1bu; out[1] = (uint8_t)ch; return; }   /* 5 GHz 20 MHz when CAPS20 is active */
    /* 5 GHz as a 40 MHz pair (36/40, 44/48, ..., 149/153, 157/161): lower 0x1d centre+2, upper 0x1e centre-2 */
    uint16_t base = ch >= 149u ? 149u : 36u;
    int lower = ch >= base && (((ch - base) / 4u) % 2u) == 0u;
    out[0] = lower ? 0x1du : 0x1eu;
    out[1] = (uint8_t)(lower ? ch + 2u : ch - 2u);
}

/* Channel in encoding 3 (number + operating class) used by TLV 18. */
static void chan_opclass(uint16_t ch, int narrow, uint8_t out[2]) {
    if (ch == 0u)       { out[0] = 0x00u; out[1] = 0x00u; }
    else if (ch & MTK_AWDL_CH_6G) { out[0] = (uint8_t)ch; out[1] = 131u; }   /* 6 GHz, 20 MHz */
    else if (ch <= 14u) { out[0] = (uint8_t)ch; out[1] = 81u; }  /* seen: 06 51 */
    else if (narrow)    { out[0] = (uint8_t)ch; out[1] = ch >= 149u ? 124u : (ch >= 100u ? 121u : (ch >= 52u ? 118u : 115u)); }
    else                { out[0] = (uint8_t)ch; out[1] = 128u; } /* seen: 2c 80, 95 80 */
}

int mtk_awdl_tlvs_have_sync(const uint8_t *tlvs, size_t len) {
    return tlvs && len >= 3u && tlvs[0] == MTK_AWDL_TLV_SYNC;
}

int mtk_awdl_amsdu_next(const uint8_t *p, size_t len, size_t *off, const uint8_t **da, const uint8_t **sa,
                        const uint8_t **msdu, size_t *msdu_len) {
    if (!p || !off) return -1;
    size_t o = *off;
    if (o > 0u) o = (o + 3u) & ~(size_t)3u;            /* subframes after the first start 4-aligned */
    if (o >= len) return 0;
    if (o + 14u > len) return -1;
    size_t l = ((size_t)p[o + 12] << 8) | p[o + 13];
    if (o + 14u + l > len) return -1;
    if (da) *da = p + o;
    if (sa) *sa = p + o + 6u;
    if (msdu) *msdu = p + o + 14u;
    if (msdu_len) *msdu_len = l;
    *off = o + 14u + l;
    return 1;
}

size_t mtk_awdl_addba_decline(const uint8_t *req, size_t len, const uint8_t own[6], const uint8_t bssid[6], uint8_t out[33]) {
    if (!req || !own || !bssid || !out || len < 24u + 9u) return 0u;
    if (req[0] != 0xd0u) return 0u;                                  /* management, action */
    if (memcmp(req + 4, own, 6) != 0 || (req[10] & 1u)) return 0u;  /* A1 = us, A2 a single station */
    if (memcmp(req + 16, bssid, 6) != 0) return 0u;                  /* AWDL BSSID */
    if (req[24] != 3u || req[25] != 0u) return 0u;                   /* BA category, ADDBA request */
    memset(out, 0, MTK_AWDL_ADDBA_DECLINE_LEN);
    out[0] = 0xd0u;
    memcpy(out + 4, req + 10, 6);                                    /* A1 = requester */
    memcpy(out + 10, own, 6);                                        /* A2 = us */
    memcpy(out + 16, bssid, 6);
    out[24] = 3u; out[25] = 1u;                                      /* BA category, ADDBA response */
    out[26] = req[26];                                               /* dialog token */
    out[27] = 37u; out[28] = 0u;                                     /* status: request declined */
    out[29] = (uint8_t)(req[27] & ~0x01u); out[30] = req[28];        /* BA parameters as asked, A-MSDU bit cleared */
    return MTK_AWDL_ADDBA_DECLINE_LEN;
}

int mtk_awdl_copy_with_caps(const uint8_t *tlvs, size_t len, uint8_t *out, size_t cap) {
    return mtk_awdl_copy_with_caps_ex(tlvs, len, out, cap, 0u);
}

int mtk_awdl_copy_with_caps_ex(const uint8_t *tlvs, size_t len, uint8_t *out, size_t cap, uint32_t fix) {
    /* Values as sent by iPhones/Macs in R1: HT 2 SS MCS 0-15, VHT element (0xbf) 2 SS MCS 0-9, 80 MHz */
    static const uint8_t caps[MTK_AWDL_CAPS_TLVS_LEN] = {
        7u, 9u, 0u, 0x00, 0x00, 0x6f, 0x01, 0x1f, 0xff, 0xff, 0x00, 0x00,
        17u, 14u, 0u, 0xbf, 0x0c, 0x32, 0x00, 0x80, 0x03, 0xfa, 0xff, 0x00, 0x00, 0xfa, 0xff, 0x00, 0x00 };
    const int narrow = (fix & MTK_AWDL_FIX_CAPS20) != 0;
    if (!out || (len && !tlvs)) return -1;
    size_t at = len, o = 0;
    int have7 = 0;
    while (o + 3u <= len) {
        size_t l = (size_t)tlvs[o + 1] | ((size_t)tlvs[o + 2] << 8);
        if (o + 3u + l > len) break;                    /* malformed tail: insert before it */
        if (tlvs[o] == 7u || tlvs[o] == 17u) have7 = 1;
        if (tlvs[o] == 12u && at == len) at = o + 3u + l;
        o += 3u + l;
    }
    if (at == len && o < len) at = o;
    if (have7) {
        if (len > cap) return -1;
        if (!narrow) {
            memcpy(out, tlvs, len);
            return (int)len;
        }
        /* 20 MHz only: copy the template, clear 40 MHz (bit 1) and SGI40 (bit 6) in the HT capability (payload bytes 2-3 of the 9-byte
         * TLV 7), and leave TLV 17 out */
        size_t w = 0;
        o = 0;
        while (o + 3u <= len) {
            size_t l = (size_t)tlvs[o + 1] | ((size_t)tlvs[o + 2] << 8);
            if (o + 3u + l > len) break;
            if (tlvs[o] != 17u) {
                memcpy(out + w, tlvs + o, 3u + l);
                if (tlvs[o] == 7u && l >= 4u) out[w + 3u + 2u] = (uint8_t)(out[w + 3u + 2u] & ~0x42u);
                w += 3u + l;
            }
            o += 3u + l;
        }
        if (o < len) { memcpy(out + w, tlvs + o, len - o); w += len - o; }     /* malformed tail as it was */
        return (int)w;
    }
    size_t insLen = narrow ? 12u : MTK_AWDL_CAPS_TLVS_LEN;                      /* HT only, or HT + VHT */
    if (len + insLen > cap) return -1;
    memcpy(out, tlvs, at);
    memcpy(out + at, caps, insLen);
    if (narrow) out[at + 3u + 2u] = (uint8_t)(out[at + 3u + 2u] & ~0x42u);
    memcpy(out + at + insLen, tlvs + at, len - at);
    return (int)(len + insLen);
}

int mtk_awdl_build_sync_tlvs(const struct mtk_awdl *a, uint64_t now_us, uint8_t *out, size_t cap) {
    if (!a || !out || cap < MTK_AWDL_SYNC_TLVS_LEN) return -1;
    struct mtk_awdl_raster r;
    mtk_awdl_raster_at(a, now_us, &r);
    uint32_t sa = slot_aws_of(a);
    uint8_t ch = (uint8_t)(a->cur_channel ? a->cur_channel : mtk_awdl_slot_channel(a, r.slot, now_us));
    int fresh = sync_fresh(a, now_us);
    const uint8_t *master = fresh ? a->sync_master : a->self_mac;
    memset(out, 0, MTK_AWDL_SYNC_TLVS_LEN);
    uint8_t *p = out;

    /* TLV 4 sync parameters, 73 bytes */
    p[0] = MTK_AWDL_TLV_SYNC; wr16le(p + 1, 73u);
    uint8_t *v = p + 3;
    v[0] = ch;
    wr16le(v + 1, r.tx_counter_tu);
    v[3] = ch;                                   /* master channel: iPhones send their current channel */
    v[4] = 0u;                                   /* guard time */
    wr16le(v + 5, MTK_AWDL_AW_TU);               /* AW period 16 TU */
    wr16le(v + 7, a->psf_interval_tu);           /* action frame period 110 TU */
    wr16le(v + 9, 0x1800u);                      /* AWDL flags as seen (INFER: meaning unknown) */
    wr16le(v + 11, 16u);                         /* AW extension length */
    wr16le(v + 13, 16u);                         /* AW common length */
    wr16le(v + 15, 0u);                          /* remaining AW length */
    v[17] = 3u; v[18] = 3u; v[19] = 3u; v[20] = 3u; /* min ext, max ext multicast/unicast/AF */
    memcpy(v + 21, master, 6);
    v[27] = 4u;                                  /* presence mode */
    v[28] = 0u;
    wr16le(v + 29, (uint16_t)r.aw);              /* aw_seq_counter */
    wr16le(v + 31, 0u);                          /* AP beacon alignment */
    v[33] = (uint8_t)(MTK_AWDL_EAW_SLOTS - 1u);  /* channel count - 1 */
    v[34] = 1u;                                  /* encoding 1 (legacy) */
    v[35] = 0u;                                  /* duplicate */
    v[36] = (uint8_t)(sa - 1u);                  /* step count */
    v[37] = 0xffu; v[38] = 0xffu;                /* fill channel */
    const int narrow = (a->fix_mask & MTK_AWDL_FIX_CAPS20) != 0;
    for (uint32_t i = 0; i < MTK_AWDL_EAW_SLOTS; i++) chan_legacy(mtk_awdl_slot_channel(a, (uint8_t)i, now_us), narrow, v + 39 + 2u * i);
    p += 3u + 73u;

    /* TLV 5 election parameters, 21 bytes */
    p[0] = MTK_AWDL_TLV_ELECTION; wr16le(p + 1, 21u);
    v = p + 3;
    uint32_t self_metric = a->fam_valid ? a->fam_self_metric : 60u; /* INFER: 60 without a family value */
    v[3] = fresh ? (uint8_t)(a->sync_master_distance + 1u) : 0u;
    memcpy(v + 5, master, 6);
    wr32le(v + 11, fresh ? a->sync_master_metric : self_metric);
    wr32le(v + 15, self_metric);
    p += 3u + 21u;

    /* TLV 18 channel sequence, 41 bytes: encoding 3 (channel + operating class) */
    p[0] = MTK_AWDL_TLV_CHANSEQ; wr16le(p + 1, 41u);
    v = p + 3;
    v[0] = (uint8_t)(MTK_AWDL_EAW_SLOTS - 1u);
    v[1] = 3u;
    v[2] = 0u;
    v[3] = (uint8_t)(sa - 1u);
    v[4] = 0xffu; v[5] = 0xffu;
    for (uint32_t i = 0; i < MTK_AWDL_EAW_SLOTS; i++) chan_opclass(mtk_awdl_slot_channel(a, (uint8_t)i, now_us), narrow, v + 6 + 2u * i);
    p += 3u + 41u;

    return (int)(p - out);
}

// ---- FW peer cache (T4.3) ----------------------------------------------------------------------------------------------

int mtk_awdl_peer_find(const struct mtk_awdl *a, const uint8_t mac[6]) {
    if (!a || !mac || mac_is_zero(mac)) return -1;
    for (uint32_t i = 0; i < MTK_AWDL_MAX_PEERS; i++) {
        if (a->peers[i].used && mac_eq(a->peers[i].mac, mac)) return (int)i;
    }
    return -1;
}

int mtk_awdl_peer_add(struct mtk_awdl *a, const uint8_t mac[6], uint64_t now_us) {
    if (!a || !mac || mac_is_zero(mac)) return -1;
    int idx = mtk_awdl_peer_find(a, mac);
    if (idx >= 0) {
        a->peers[idx].last_seen_us = now_us;
        return idx;
    }
    for (uint32_t i = 0; i < MTK_AWDL_MAX_PEERS; i++) {
        if (!a->peers[i].used) {
            memset(&a->peers[i], 0, sizeof(a->peers[i]));
            a->peers[i].used         = 1u;
            memcpy(a->peers[i].mac, mac, 6);
            a->peers[i].last_seen_us = now_us;
            a->peer_count++;
            return (int)i;
        }
    }
    return -1;
}

int mtk_awdl_peer_remove(struct mtk_awdl *a, const uint8_t mac[6]) {
    int idx = mtk_awdl_peer_find(a, mac);
    if (idx < 0) return -1;
    memset(&a->peers[idx], 0, sizeof(a->peers[idx]));
    if (a->peer_count > 0u) a->peer_count--;
    return 0;
}

int mtk_awdl_peer_set_key(struct mtk_awdl *a, const uint8_t mac[6], const uint8_t *key, uint8_t key_len) {
    if (!a || !mac) return -1;
    if (key_len > 16u || (key_len > 0u && !key)) return -1;
    int idx = mtk_awdl_peer_find(a, mac);
    if (idx < 0) return -1;
    memset(a->peers[idx].key, 0, sizeof(a->peers[idx].key));
    if (key_len > 0u) memcpy(a->peers[idx].key, key, key_len);
    a->peers[idx].key_len = key_len;
    return 0;
}

uint32_t mtk_awdl_peer_expire(struct mtk_awdl *a, uint64_t now_us, uint64_t timeout_us) {
    if (!a || timeout_us == 0u) return 0u;
    uint32_t expired = 0u;
    for (uint32_t i = 0; i < MTK_AWDL_MAX_PEERS; i++) {
        if (!a->peers[i].used) continue;
        if (now_us >= a->peers[i].last_seen_us && (now_us - a->peers[i].last_seen_us) >= timeout_us) {
            memset(&a->peers[i], 0, sizeof(a->peers[i]));
            if (a->peer_count > 0u) a->peer_count--;
            expired++;
        }
    }
    return expired;
}
