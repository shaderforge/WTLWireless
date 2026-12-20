// <wtl> project: wtlwireless | file: src/core/MtkAwdl.h | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// Driver-side AWDL engine (M4): 802.11 MAC/BSSID framing & RX demux, TSF/16-TU availability-window scheduler,
// 16-slot channel sequence, and FW peer cache table. Plain freestanding C11 with no kernel dependencies so
// tests/mtk_awdl_test.c exercises it deterministically on the host under UBSan.
//
// Architectural boundary (verified against macOS Tahoe 25G332/25G342 IO80211Family):
//   - Apple's IO80211AWDLPeerManager handles peer discovery, master election, sync-tree decisions, TLV parsing/
//     serialization, channel-sequence policy, and Apple LLC/SNAP + 8B AWDL data header encap/decap.
//   - This module handles everything below IO80211AWDLProtocol: 802.11 MAC headers with fixed AWDL BSSID
//     00:25:00:ff:94:73, PSF/OOB action-frame wrapping, RX classification, TSF/AW-slot timing, and FW peer slots.

#ifndef MTK_AWDL_H
#define MTK_AWDL_H

#include <stddef.h>
#include <stdint.h>
#include "MtkAwdlLink.h"
#include "MtkAwdlStats.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MTK_AWDL_TU_US              1024u
#define MTK_AWDL_AW_TU              16u
#define MTK_AWDL_EAW_SLOTS          16u
#define MTK_AWDL_MAX_PEERS          16u
#define MTK_AWDL_MAX_TEMPLATE       1536u
#define MTK_AWDL_MAX_FRAME          2048u

#define MTK_AWDL_HDR_LEN            24u
#define MTK_AWDL_QOS_HDR_LEN        26u
#define MTK_AWDL_SNAP_LEN           8u

#define MTK_AWDL_AF_SUBTYPE_PSF     0x00u
#define MTK_AWDL_AF_SUBTYPE_MIF     0x03u

/* AW raster as measured on two iPhones (docs/awdl-reference.md, capture R1 2026-12-03):
 * one availability window (AW) = 16 TU, one channel-sequence slot = (step_count + 1) AWs = 4 AWs = 64 TU,
 * 16 slots per sequence. TLV 4 carries aw_seq_counter (AW number) and tx_counter (TU left in the current slot). */
#define MTK_AWDL_AW_US              (MTK_AWDL_AW_TU * MTK_AWDL_TU_US)
#define MTK_AWDL_DEF_SLOT_AWS       4u
#define MTK_AWDL_SYNC_TIMEOUT_US    2000000u
/* Frames relayed by other followers sit ~3 ms off the master's raster (R1); use them only when the master is silent. */
#define MTK_AWDL_MASTER_HOLD_US     300000u
/* Z1b3: a prediction error above this is not drift (Slot 4c: 0-3.8 ms) but a new raster of the same master: its AW counter
 * jumped (Run 1 of Z1b2: 16.3 s / 14.1 s). Counted as a sync jump; MtkAwdlSyncErrUs keeps the last plausible error. */
#define MTK_AWDL_SYNC_JUMP_US       (4u * MTK_AWDL_AW_US)
#define MTK_AWDL_SYNC_OUTLIER_US    8000u   /* single-frame |err| > 8 ms needs a confirming frame before shifting anchor */
#define MTK_AWDL_SYNC_CONFIRM_US    4000u   /* two consecutive outliers within 4 ms confirm a genuine raster shift */

/* Test switches (boot-arg mtkawdlfix=<mask>, default all on). Each bit turns one R1-derived fix on, so a test boot
 * can switch single fixes off to see their effect (docs/AWDL-TESTS.md). */
#define MTK_AWDL_FIX_SYNC           0x01u   /* follow the master's AW raster from TLV 4 (off: free-running own raster) */
#define MTK_AWDL_FIX_RELAYHOLD      0x02u   /* prefer the master's own frames over relayed ones */
#define MTK_AWDL_FIX_PSFSOCIAL      0x04u   /* PSF only on 6/149 (off: on every AWDL channel) */
#define MTK_AWDL_FIX_PREFIX         0x08u   /* firmware TLVs: prepend 4/5/18, add 7/17 after 12 (native) */
#define MTK_AWDL_FIX_ROCRUN         0x10u   /* ROC for the whole slot run, switch channel by abort (native + core) */
#define MTK_AWDL_FIX_AWTIMER        0x20u   /* timer on the next AW boundary (off: 10 ms grid) (native) */
#define MTK_AWDL_FIX_AWMSG          0x40u   /* AW-start message with raster aw_seq + master (off: own counter) (native) */
#define MTK_AWDL_FIX_FOLLOWSEQ      0x80u   /* while synced: be (and advertise being) where the master's TLV 4 sequence is */
#define MTK_AWDL_FIX_SLOTTX         0x100u  /* data + family MIF only inside a settled AWDL slot, no own ROC (native) */
#define MTK_AWDL_FIX_HOMECH         0x200u  /* slot on the STA channel: stay home, send AWDL there (core; no ROC) */
#define MTK_AWDL_FIX_SCANDEFER      0x400u  /* AWDL peer heard < 10 s ago: answer scans from the cache, real scan at most every 30 min
                                             * (core; without FIXOFF_INFRA only with a peer, see mtk_awdl_defer_scan) */
#define MTK_AWDL_FIX_OWNMAC         0x800u  /* awdl0 address as 2nd own MAC (DEV_INFO omac 1): the chip ACKs unicast (core) */
#define MTK_AWDL_FIX_ELECT          0x1000u /* family elected us (TLV 24 master = self): follow only a higher master metric */
#define MTK_AWDL_FIX_AWLAYOUT       0x2000u /* AW-start event in the family's layout: +0 AwNumber, +8 master, +0x0e top master,
                                               * +0x14 FW start time (BE), +0x1c/+0x20 channel/flags of the programmed slot (native) */
#define MTK_AWDL_FIX_CACHE          0x4000u /* peer cache like a firmware: data to/from an uncached peer -> cachePeer();
                                               * PEER_CACHE_CONTROL answered with event 0x33 (op 1 add / 3 delete) (native) */
#define MTK_AWDL_FIX_RFCR           0x8000u /* RX filter: RFCR read before every enable, disable restores exactly the drop bits that
                                               * were set and nothing else, re-apply on join complete (core; review H6) */
#define MTK_AWDL_FIX_BAND           0x10000u /* channels compared as (band, number): 6 GHz entries (TLV 4 encoding 3 opclass 131-137,
                                               * family flag 0x2000) keep MTK_AWDL_CH_6G; core: home/ROC match needs the band too,
                                               * no ROC to 6 GHz (review H7) */
#define MTK_AWDL_FIX_BREAKER        0x20000u /* AWDL TX breaker: only lost AWDL tokens count, >= 4 in 5 s opens it for 2 s, doubling per
                                               * trip up to 64 s, reset after 60 s calm; trips in ioreg + IOLog (core; review K4).
                                               * Off: the old 4-in-5-s window over all lost tokens with a fixed 10 s backoff */
#define MTK_AWDL_FIX_ALL            0x3ffffu
/* Not card-tested yet, so not in FIX_ALL (default off); the slot-4 card test sets MTK_AWDL_FIX_SLOT4. */
#define MTK_AWDL_FIX_NOSTA          0x40000u /* K2 stage 1: AWDL RX/TX/ROC without a STA association; the core keeps a station
                                               * BSS 0 base (WTBL rates + BSS_INFO disconnected) for BMC_WCID (core) */
#define MTK_AWDL_FIX_HWTSF          0x80000u /* K3: RX time corrected by the hardware (RXD group 2 timestamp vs LPON TSF read);
                                               * master clock offset from the PSF/MIF phy_tx_time (core + native) */
#define MTK_AWDL_FIX_CAPS20         0x100000u /* advertise 20 MHz only: HT cap without 40 MHz / SGI40, no VHT TLV 17 (the radio listens on 20 MHz
                                               * during a slot ROC; a peer that is told HT40 / VHT80 sends data the chip cannot decode) */
#define MTK_AWDL_FIX_ADDBADECL      0x200000u /* answer a peer's ADDBA request on AWDL with a decline (status 37): the chip has no BA session
                                               * for an AWDL peer, the iPhone keeps asking and (suspected) holds its data back */
#define MTK_AWDL_FIX_PEERWCID       0x400000u /* use a real STA_REC peer WCID (AWDL_WCID=2) for AWDL unicast data instead of BMC_WCID (19)
                                               * so the chip waits for 802.11 ACKs, performs HW retries, and reports real TX status */
/* AWDL recovery fixes (pre-tune phase, fast settle, ROC cap, infra protection). Unlike the
 * bits above these are OPT-OUT: a set bit switches the fix OFF and restores the behaviour of cceef0a. So the fixes are on with
 * no boot-arg and with every mask in use today (0x3ffff, 0x7fff, 0xfffff ...), and one bit turns one fix off for an A/B boot. */
#define MTK_AWDL_FIXOFF_PRETIME     0x800000u  /* M1: no extra timer wake at slot end - lead, no 1 ms pre-tune slack (native + engine) */
#define MTK_AWDL_FIXOFF_FASTSETTLE  0x1000000u /* M2: settle always 18 ms, even when the pre-tune ROC was granted by slot start */
#define MTK_AWDL_FIXOFF_MGMTHOLD    0x2000000u /* M3: PSF/OOB also outside the TX window, mgmt queued during a pre-tune ROC (core +
                                                * engine + native) */
#define MTK_AWDL_FIXOFF_INFRA       0x4000000u /* M4: ROC cap 450 ms always, scan defer whenever awdl0 is up, STA TX held during
                                                * any AWDL ROC (also ungranted / pre-tune) (core + native) */
#define MTK_AWDL_FIXOFF_ROCEV       0x8000000u /* minor 5/6: no UNI_ROC_ABORT after an acquire timeout, every ROC event with our
                                                * token counts as grant (any TLV tag, also a second one) (core) */
#define MTK_AWDL_FIXOFF_GUARD2      0x10000000u /* minor 8/9: 8 ms switch guard also before home slots, pre-tune events for the
                                                 * home channel, raster jumps > 65 ms re-anchor at once, slot_aws of held frames */
#define MTK_AWDL_FIXOFF_ALL         0x1f800000u
#define MTK_AWDL_FIX_KNOWN          (MTK_AWDL_FIX_ALL | MTK_AWDL_FIX_NOSTA | MTK_AWDL_FIX_HWTSF | MTK_AWDL_FIX_CAPS20 | MTK_AWDL_FIX_ADDBADECL | \
                                     MTK_AWDL_FIX_PEERWCID | MTK_AWDL_FIXOFF_ALL)
#define MTK_AWDL_FIX_SLOT4          0xfffffu   /* boot-arg of the slot-4 card test */
#define MTK_AWDL_ROC_SETTLE_US      18000u  /* measured ROC grant latency 14-18 ms (2026-12-09) */
#define MTK_AWDL_TX_END_GUARD_US    6000u   /* close TX window 6 ms before run end (covers SyncErr p95 ~5.1 ms) */
#define MTK_AWDL_ROC_LEAD_IDLE_US   20000u  /* pre-tune ROC 20 ms before idle->AWDL slot so 16-19 ms grant lands before t=0 */
#define MTK_AWDL_ROC_LEAD_SWITCH_US 6000u   /* pre-tune ROC 6 ms before chA->chB switch (TX closes at -8 ms) */
#define MTK_AWDL_ROC_PRETUNE_FLAG   0x80000000u /* bit 31 of opAwdlRoc duration_ms: skip home-channel pre-tune */
#define MTK_AWDL_ROC_QUERY_FLAG     0x40000000u /* bit 30 of opAwdlRoc duration_ms: no request, returns 1 when a ROC on channel
                                                 * is active and granted, else 0 (M2) */
#define MTK_AWDL_ROC_SETTLE_FAST_US 2000u   /* M2: settle when the pre-tune ROC for this channel was granted by slot start */
#define MTK_AWDL_PRETUNE_SLACK_US   1000u   /* M1: a pre-tune due within 1 ms fires now (timer wake jitter) */
#define MTK_AWDL_OOB_HOLD_US        500000u /* M3: an OOB MIF waits at most 500 ms for an open TX window, then it is dropped */

/* Z1b3: why mtk_awdl_observe did not follow a sync frame (follow_skip[] index) */
#define MTK_AWDL_SKIP_SELF          0u   /* names us (or nobody) as sync master: we are the master of this tree */
#define MTK_AWDL_SKIP_FAM_OTHER     1u   /* the family follows another master (TLV 24) */
#define MTK_AWDL_SKIP_ELECT_SELF    2u   /* the family elected us (TLV 24) and the frame's master metric is not higher */
#define MTK_AWDL_SKIP_WEAKER        3u   /* a fresh master with a higher metric (or address) is followed already */
#define MTK_AWDL_SKIP_RELAY         4u   /* relayed frame while the master itself was heard < MTK_AWDL_MASTER_HOLD_US ago */

#define MTK_AWDL_TLV_SYNC           4u
#define MTK_AWDL_TLV_ELECTION       5u
#define MTK_AWDL_TLV_CHANSEQ        18u
#define MTK_AWDL_TLV_ELECTION_V2    24u
#define MTK_AWDL_SYNC_TLVS_LEN      (3u + 73u + 3u + 21u + 3u + 41u)

/* Fields of a received PSF/MIF that the scheduler needs (TLV 4 sync parameters, TLV 5 election). */
struct mtk_awdl_af_info {
    uint8_t subtype;
    uint8_t has_sync;
    uint8_t has_election;
    uint8_t tx_channel;
    uint8_t master_channel;
    uint8_t step_count;       /* from the channel sequence embedded in TLV 4 (slot = step_count + 1 AWs) */
    uint16_t tx_counter_tu;   /* TU left in the sender's current slot */
    uint16_t aw_seq;          /* AW number in the master's raster */
    uint8_t sync_master[6];   /* TLV 4 master address */
    uint8_t distance;         /* TLV 5 distance to master */
    uint8_t elect_master[6];  /* TLV 5 master address */
    uint32_t master_metric;
    uint32_t self_metric;
    uint8_t has_seq;          /* TLV 4 carried a 16-entry channel sequence (encoding 1 or 3) */
    uint16_t seq[16];         /* sender's channel per slot, primary 20 MHz channel, 0 = not available;
                               * channel key (MtkAwdlLink.h): | MTK_AWDL_CH_6G for a 6 GHz operating class */
    uint32_t phy_tx_time;     /* fixed AWDL header +8: sender's clock (us, low 32 bits) when the frame went to the PHY */
    uint32_t target_tx_time;  /* fixed AWDL header +12: when the sender meant to send it */
};

/* Position in the AW raster at a given local time. */
struct mtk_awdl_raster {
    uint32_t aw;              /* AW number (low 16 bits = aw_seq_counter on air) */
    uint8_t slot;             /* channel-sequence slot 0..15 */
    uint64_t aw_start_us;
    uint64_t slot_end_us;
    uint16_t tx_counter_tu;   /* TU left in the current slot */
};

/* Fixed AWDL BSSID (00:25:00:ff:94:73) and Apple OUI (00:17:f2) */
extern const uint8_t mtk_awdl_default_bssid[6];
extern const uint8_t mtk_awdl_apple_oui[3];
extern const uint8_t mtk_awdl_snap_hdr[8];

enum mtk_awdl_rx_kind {
    MTK_AWDL_RX_IGNORE = 0,
    MTK_AWDL_RX_ACTION = 1,   /* 802.11 Vendor Action 0x7f + 00:17:f2 + 0x08 -> actionFrameInput */
    MTK_AWDL_RX_DATA   = 2,   /* 802.11 Data/QoS-Data + Apple AWDL SNAP -> formatInputPacket */
    MTK_AWDL_RX_AMSDU  = 3,   /* QoS-Data with the A-MSDU bit: payload = subframes, walk with mtk_awdl_amsdu_next */
};

struct mtk_awdl_rx {
    enum mtk_awdl_rx_kind kind;
    uint8_t src_mac[6];
    uint8_t dst_mac[6];
    uint8_t af_subtype;       /* MTK_AWDL_AF_SUBTYPE_PSF / MIF (valid when kind == RX_ACTION) */
    uint16_t seq_num;
    const uint8_t *payload;   /* Action body (starting at 0x7f) or LLC/SNAP+AWDL data payload */
    size_t payload_len;
};

/* Event bitmask emitted by mtk_awdl_tick() */
enum {
    MTK_AWDL_EV_NONE        = 0,
    MTK_AWDL_EV_CHAN_SWITCH = 1u << 0,
    MTK_AWDL_EV_AW_START    = 1u << 1,
    MTK_AWDL_EV_AW_END      = 1u << 2,
    MTK_AWDL_EV_TX_PSF      = 1u << 3,
    MTK_AWDL_EV_TX_OOB      = 1u << 4,
};

struct mtk_awdl_events {
    uint32_t mask;
    uint16_t target_channel;  /* 0 = return to STA home channel, >0 = AWDL channel (e.g. 6, 44, 149) */
    uint8_t slot_index;       /* 0..15 within EAW */
    uint16_t aw_seq;
    uint16_t oob_channel;     /* valid when EV_TX_OOB is set */
    uint16_t tx_counter_tu;   /* TU left in the current slot */
    uint64_t next_aw_us;      /* local time of the next AW boundary (timer target) */
    uint64_t run_end_us;      /* end of the run of consecutive slots on target_channel (ROC dwell end) */
    uint16_t pretune_channel; /* upcoming slot channel to pre-tune early so ROC grant lands at slot start (0 = none) */
    uint64_t pretune_end_us;  /* end of the consecutive slots on pretune_channel */
    uint64_t pretune_at_us;   /* M1: local time the next pre-tune is due (slot end - lead), 0 = none or due now; the caller
                               * wakes its timer then (the 4 ms tick alone fired it up to 4 ms late) */
};

struct mtk_awdl_peer {
    uint8_t used;
    uint8_t mac[6];
    uint8_t key_len;          /* 0 = none, 16 = AES-128 CCMP/GCM */
    uint8_t key[16];
    uint64_t last_seen_us;
};

struct mtk_awdl_oob_req {
    uint8_t pending;
    uint16_t channel;
    uint8_t dst_mac[6];
    uint16_t payload_len;
    uint8_t payload[MTK_AWDL_MAX_TEMPLATE];
};

struct mtk_awdl {
    uint8_t self_mac[6];
    uint8_t bssid[6];
    uint16_t tx_seq;

    /* Sync & schedule state */
    uint8_t sync_enabled;
    uint16_t aw_period_tu;    /* default 64 TU (4 slots) */
    uint16_t aw_len_tu;       /* default 16 TU (1 slot) */
    uint16_t psf_interval_tu; /* default 110 TU */
    uint16_t master_channel;
    uint16_t secondary_channel;
    uint16_t chan_seq[MTK_AWDL_EAW_SLOTS]; /* 0 = STA home, >0 = AWDL channel */

    int64_t tsf_offset_us;    /* effective_tsf = local_tsf + tsf_offset_us */
    uint8_t tick_primed;
    uint8_t last_slot;
    uint8_t in_aw;
    uint16_t cur_channel;
    uint64_t last_psf_us;
    uint32_t last_aw;

    /* AW raster: AW number anchor_aw starts at local time anchor_us. Unsynced: anchor 0/0 = own raster. */
    uint32_t fix_mask;        /* MTK_AWDL_FIX_* */
    uint8_t slot_aws;         /* AWs per slot (step_count + 1), default 4 */
    uint8_t sync_locked;      /* following a remote master */
    uint8_t sync_master[6];
    uint32_t sync_master_metric;
    uint8_t sync_master_distance;
    uint64_t anchor_us;
    uint32_t anchor_aw;
    uint64_t last_sync_us;
    uint64_t last_master_rx_us;
    uint32_t sync_updates;
    int32_t last_sync_err_us;
    uint32_t rx_in_slot, rx_out_slot;   /* received sync frames whose own slot (aw_seq) matched / missed our raster */
    /* Z1b3: raster jumps of the followed master (|error| > MTK_AWDL_SYNC_JUMP_US), the last one, and why sync frames were not
     * followed (mtk_awdl_observe: MTK_AWDL_SKIP_*). Diagnostics only: the raster moves exactly as before. */
    uint32_t sync_jumps;
    int32_t last_jump_us;
    uint64_t last_jump_at_us;
    uint32_t sync_outliers;             /* single-frame |err| > MTK_AWDL_SYNC_OUTLIER_US rejected from yanking anchor */
    int32_t last_outlier_us;
    uint8_t last_outlier_sub;
    uint8_t pending_anchor_valid;
    uint64_t pending_anchor_us;
    uint32_t pending_anchor_aw;
    uint32_t follow_skip[5];
    uint8_t last_skip;
    struct mtk_awdl_stats stats;       /* M7 O2.1: |err| histogram and per-minute slot hits (MtkAwdlStats.h) */
    uint16_t master_seq[MTK_AWDL_EAW_SLOTS]; /* the followed master's sequence (TLV 4) */
    uint8_t master_seq_valid;
    uint64_t chan_since_us;   /* when cur_channel last changed (tick) */
    uint32_t settle_us;       /* M2: settle of the current channel (0 = MTK_AWDL_ROC_SETTLE_US); mtk_awdl_roc_ready shortens it */
    uint16_t home_ch;         /* minor 8: STA channel key (0 = unknown), set by the caller; no pre-tune / switch guard before it */
    uint64_t oob_since_us;    /* M3: when the pending OOB request first waited for a TX window */
    uint32_t psf_held, oob_held, oob_expired, fast_settles;   /* M3 / M2 diagnostics */

    /* Election as the family states it in the template's TLV 24 (election v2) */
    uint8_t fam_valid;
    uint8_t fam_master[6];
    uint32_t fam_distance, fam_master_metric, fam_self_metric;

    /* K3: master clock (low 32 bits of its phy_tx_time) relative to our local clock; tsf_offset_us follows it */
    uint8_t tsf32_valid;
    uint32_t tsf32_offset;    /* master_clock32 = local_us + tsf32_offset (mod 2^32) */
    int32_t tsf32_jitter_us;  /* change of the offset at the last update */
    uint32_t tsf32_updates;

    /* Periodic PSF template (setAWDL_SYNC_FRAME_TEMPLATE 0x97) */
    uint16_t psf_len;
    uint8_t psf_template[MTK_AWDL_MAX_TEMPLATE];

    /* Single pending OOB action request (setAWDL_OOB_REQUEST 0x95) */
    struct mtk_awdl_oob_req oob;

    /* FW peer cache (getPEER_CACHE_MAXIMUM_SIZE 0x82 / setPEER_CACHE_CONTROL 0x8f) */
    struct mtk_awdl_peer peers[MTK_AWDL_MAX_PEERS];
    uint32_t peer_count;
};

/* ---- Lifecycle & configuration ---- */
void mtk_awdl_init(struct mtk_awdl *a, const uint8_t self_mac[6]);
void mtk_awdl_set_mac(struct mtk_awdl *a, const uint8_t self_mac[6]);
void mtk_awdl_set_bssid(struct mtk_awdl *a, const uint8_t bssid[6]);
void mtk_awdl_set_sync_params(struct mtk_awdl *a, uint8_t enabled, uint16_t aw_period_tu,
                              uint16_t aw_len_tu, uint16_t psf_interval_tu);
void mtk_awdl_set_chan_seq(struct mtk_awdl *a, const uint16_t slots[MTK_AWDL_EAW_SLOTS],
                           uint16_t master_ch, uint16_t secondary_ch);
int  mtk_awdl_set_psf_template(struct mtk_awdl *a, const uint8_t *body, size_t len);
int  mtk_awdl_queue_oob(struct mtk_awdl *a, uint16_t channel, const uint8_t dst_mac[6],
                        const uint8_t *body, size_t len);

/* ---- 802.11 Framing & RX demux (T4.1) ---- */
/* Returns total 802.11 frame length (>0) or -1 on invalid/overflow arguments. */
int mtk_awdl_build_action_frame(struct mtk_awdl *a, const uint8_t dst_mac[6],
                                const uint8_t *action_body, size_t body_len,
                                uint8_t *out, size_t out_cap);
int mtk_awdl_build_data_frame(struct mtk_awdl *a, const uint8_t dst_mac[6],
                              const uint8_t *snap_payload, size_t payload_len,
                              uint8_t qos, uint8_t *out, size_t out_cap);
enum mtk_awdl_rx_kind mtk_awdl_classify_rx(const struct mtk_awdl *a,
                                           const uint8_t *frame, size_t len,
                                           struct mtk_awdl_rx *out);

/* ---- TSF tracking & AW-slot scheduler (T4.2) ---- */
void mtk_awdl_sync_master_tsf(struct mtk_awdl *a, uint64_t local_rx_tsf_us, uint64_t master_tx_tsf_us);
uint64_t mtk_awdl_effective_tsf(const struct mtk_awdl *a, uint64_t local_tsf_us);
/* K3: offset to the master's 32-bit clock from one of its frames (phy_tx_time) received at local_rx_us. The offset is
 * kept in [0, 2^32) so effective_tsf never clamps; only its low 32 bits are meaningful (the AW-start message). */
void mtk_awdl_sync_master_tsf32(struct mtk_awdl *a, uint32_t master_tx32, uint64_t local_rx_us);
void mtk_awdl_tick(struct mtk_awdl *a, uint64_t local_tsf_us, struct mtk_awdl_events *ev);

/* ---- AW raster sync to the master (replaces TSF-modulo phase, see docs/awdl-reference.md) ---- */
/* Parse a received AWDL action body (starting at 0x7f). Returns 0 when it is a PSF/MIF, -1 otherwise. */
int  mtk_awdl_parse_af(const uint8_t *body, size_t len, struct mtk_awdl_af_info *out);
/* Channel we are on (and advertise) in slot: the master's sequence while synced and FOLLOWSEQ, else the family's. */
/* Index into the family's programmed channel sequence for an AW number, as the family computes it
 * (IO80211AWDLPeerManager::reportDataPathEvents, 25G332): (aw % (count * (step+1))) / (step+1), at most 15. */
uint32_t mtk_awdl_fam_seq_index(uint32_t aw, uint8_t count, uint8_t step);

uint16_t mtk_awdl_slot_channel(const struct mtk_awdl *a, uint8_t slot, uint64_t now_us);
/* Channel usable for data/MIF right now: inside a slot on an AWDL channel, ROC settled, >= 2 ms before the run ends; else 0. */
uint16_t mtk_awdl_tx_window(const struct mtk_awdl *a, uint64_t now_us);
/* Why the TX window is closed: 0 open, 1 no sync/no channel, 2 settling after a switch, 3 master elsewhere, 4 run ends < 2 ms */
uint8_t mtk_awdl_tx_block_reason(const struct mtk_awdl *a, uint64_t now_us);
/* M2: the ROC for ch was found granted at the first tick of its slot (pre-tune worked): settle MTK_AWDL_ROC_SETTLE_FAST_US
 * instead of MTK_AWDL_ROC_SETTLE_US. Ignored unless ch is the current channel and now_us is within 1 ms of the switch. */
void mtk_awdl_roc_ready(struct mtk_awdl *a, uint16_t ch, uint64_t now_us);
/* Feed a parsed PSF/MIF received at local time rx_us. Returns 1 when it moved the raster, 0 when ignored. */
int  mtk_awdl_observe(struct mtk_awdl *a, const uint8_t src_mac[6], const struct mtk_awdl_af_info *in, uint64_t rx_us);
void mtk_awdl_raster_at(const struct mtk_awdl *a, uint64_t now_us, struct mtk_awdl_raster *r);
/* Master we advertise: the followed master, or ourselves. */
const uint8_t *mtk_awdl_cur_master(const struct mtk_awdl *a, uint64_t now_us);
/* TLV 4 + 5 + 18 as an Apple firmware puts them in front of the family's template. Returns length or -1. */
int  mtk_awdl_build_sync_tlvs(const struct mtk_awdl *a, uint64_t now_us, uint8_t *out, size_t cap);
/* Copy the family's TLV template and add TLV 7 (HT caps) + 17 (VHT caps) right after TLV 12, as Apple's firmware
 * does (R1: ... 24, 12, 7, 17, 16, 21 ...). iOS caches a peer for unicast only with them ("have HTorVHT:0" ->
 * "Ignoring cache request", iPhone log 2026-12-04). Template that already has TLV 7: plain copy. Returns length or -1. */
#define MTK_AWDL_CAPS_TLVS_LEN      (3u + 9u + 3u + 14u)
int  mtk_awdl_copy_with_caps(const uint8_t *tlvs, size_t len, uint8_t *out, size_t cap);
/* fix = fix_mask; with MTK_AWDL_FIX_CAPS20 the HT capability loses 40 MHz / SGI40 (also in a template that carries TLV 7) and the
 * VHT TLV 17 is left out (or removed from the template) */
/* ADDBA request (management action, category 3, action 0, unicast to us) -> the 33-byte ADDBA response that declines it
 * (status 37 "request declined"): header with A1 = requester, A2 = our address (the request's A1), A3 = the AWDL BSSID.
 * Returns 33, or 0 when req is not an ADDBA request for us (too short, wrong type, not unicast to own[6]). */
#define MTK_AWDL_ADDBA_DECLINE_LEN 33u
size_t mtk_awdl_addba_decline(const uint8_t *req, size_t len, const uint8_t own[6], const uint8_t bssid[6], uint8_t out[33]);
int  mtk_awdl_copy_with_caps_ex(const uint8_t *tlvs, size_t len, uint8_t *out, size_t cap, uint32_t fix);
/* A-MSDU subframes (DA 6, SA 6, length 2 big-endian, MSDU, pad to 4 except after the last). *off starts at 0.
 * Returns 1 with the next subframe, 0 at the end, -1 if malformed. Since TLV 7/17 iOS bundles bursts (the ASK with
 * preview) into A-MSDUs; dropping them blackholed everything above ~1 KB (iPhone: "PMTU blackhole", 11:18). */
int  mtk_awdl_amsdu_next(const uint8_t *p, size_t len, size_t *off, const uint8_t **da, const uint8_t **sa,
                         const uint8_t **msdu, size_t *msdu_len);
/* 1 when a raw TLV template already starts with TLV 4. */
int  mtk_awdl_tlvs_have_sync(const uint8_t *tlvs, size_t len);

/* ---- FW peer cache (T4.3) ---- */
int  mtk_awdl_peer_add(struct mtk_awdl *a, const uint8_t mac[6], uint64_t now_us);
int  mtk_awdl_peer_remove(struct mtk_awdl *a, const uint8_t mac[6]);
int  mtk_awdl_peer_find(const struct mtk_awdl *a, const uint8_t mac[6]);
int  mtk_awdl_peer_set_key(struct mtk_awdl *a, const uint8_t mac[6], const uint8_t *key, uint8_t key_len);
uint32_t mtk_awdl_peer_expire(struct mtk_awdl *a, uint64_t now_us, uint64_t timeout_us);

#ifdef __cplusplus
}
#endif

#endif /* MTK_AWDL_H */
