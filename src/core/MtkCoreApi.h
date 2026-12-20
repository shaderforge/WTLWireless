// <wtl> project: wtlwireless | file: src/core/MtkCoreApi.h | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// The C interface between the WTLWireless core (IOService on the MT7925 PCI device) and a front end
// (WTLWirelessEth here; later WTLWirelessNative, a separate kext). Plain C on purpose: a front end in another
// kext gets this table through callPlatformFunction and needs no C++ library link to WTLWireless.
//
//   const struct mtk_core_ops *ops; void *core;
//   core_provider->callPlatformFunction(MTK_CORE_OPS_V1, false, &ops, &core, NULL, NULL);
//   then check ops->version == MTK_CORE_API_V1 and ops->size >= the size you were built with.
// Version 2 (0.9.0, W1) is a superset: MTK_CORE_OPS_V2 returns a struct mtk_core_ops_v2 whose first member is
// the v1 table (with version 2 in it), plus scan / results / join / disconnect / status, and accepts
// struct mtk_fe_callbacks_v2 (v1 callbacks + scan_done + join_result). A v1 front end (WTLWirelessEth) keeps
// asking for MTK_CORE_OPS_V1 and gets exactly the v1 table it was built for.
//
// Threading (W0): the core runs one IOWorkLoop (its getWorkLoop()). The 1 ms tick, RX, block ack and
// rejoin all run on it, so every callback below is called with that work loop's gate held. A front end
// must make its own TX and enable/disable paths run on the same gate (WTLWirelessEth returns the core's
// loop from getWorkLoop(), so IOGatedOutputQueue and the IONetworkController command gate share it).
// Callbacks must not sleep and must not call back into tx or set_enabled.

#ifndef MTK_CORE_API_H
#define MTK_CORE_API_H

#include <stdint.h>
#include <sys/kernel_types.h>   // mbuf_t
#include "MtkUserApi.h"          // mtk_scan_result, mtk_join_params, mtk_status

#ifdef __cplusplus
extern "C" {
#endif

#define MTK_CORE_OPS_V1      "mtk-core-ops-v1"
#define MTK_CORE_OPS_V2      "mtk-core-ops-v2"
#define MTK_CORE_API_V1      1
#define MTK_CORE_API_V2      2
#define MTK_CORE_API_VERSION MTK_CORE_API_V1   // what a v1 front end (WTLWirelessEth) is built against

// tx results: on OK and DROPPED the caller frees the mbuf; on STALL it keeps it and retries after tx_space
enum { MTK_TX_OK = 0, MTK_TX_DROPPED = 1, MTK_TX_STALL = 2 };

// What the front end gives the core (copied by set_callbacks). All called on the core work loop gate.
struct mtk_fe_callbacks {
    uint32_t version;                                   // MTK_CORE_API_V1, or V2 for mtk_fe_callbacks_v2
    uint32_t size;                                      // sizeof the struct passed
    void *ctx;                                          // passed back as the first argument
    mbuf_t (*rx_alloc)(void *ctx, uint32_t len);        // a packet of len bytes for one received Ethernet frame
    void (*rx)(void *ctx, mbuf_t m);                    // one Ethernet frame (DA, SA, type, payload); front end owns m
    void (*rx_flush)(void *ctx);                        // end of an RX batch (once per tick at most)
    void (*link)(void *ctx, int up, uint64_t speed);    // reported link changed (associated and enabled)
    void (*tx_space)(void *ctx);                        // a stalled tx can be retried
};

// A snapshot of the association (racy unless read on the gate)
struct mtk_link_info {
    uint32_t up;                // associated
    uint32_t enabled;           // front end enabled (set_enabled)
    uint8_t bssid[6];
    uint8_t channel;            // primary channel
    uint8_t bw;                 // 0 = 20, 1 = 40, 2 = 80, 3 = 160 MHz (160 only with boot-arg mtk160=1)
    uint8_t center;             // center channel
    uint8_t nss;                // spatial streams in use
    uint8_t ht, vht;            // HT / VHT association
    uint16_t aid;
    char ssid[33];
    uint64_t speed;             // what the core reports to the front end, bits/s
};

// What the core offers. `core` is the opaque handle returned next to the table.
struct mtk_core_ops {
    uint32_t version;           // MTK_CORE_API_V1 (from MTK_CORE_OPS_V1) or V2 (first member of mtk_core_ops_v2)
    uint32_t size;              // sizeof(struct mtk_core_ops) or sizeof(struct mtk_core_ops_v2)
    // Register (cb != NULL) or remove (cb == NULL) the front end; takes the gate itself, so call it from a
    // thread that does not hold it (start / stop). Returns 0, or -1 when another front end is registered
    // or the versions do not match.
    int (*set_callbacks)(void *core, const struct mtk_fe_callbacks *cb);
    // One Ethernet frame (14-byte header + payload, up to 1514 bytes). Gate held. Returns MTK_TX_*.
    int (*tx)(void *core, mbuf_t m);
    // The front end's interface was enabled / disabled (frames reach it and the link is reported only when
    // enabled). Gate held.
    void (*set_enabled)(void *core, int enabled);
    // The station MAC from NIC capability (fixed after bring-up, any thread). 0 on success.
    int (*get_mac)(void *core, uint8_t mac[6]);
    // Fill *out (any thread, racy off the gate). 0 on success.
    int (*get_link_info)(void *core, struct mtk_link_info *out);
};

// v2 callbacks (W1). Gate held, must not sleep; they may not call scan / join / disconnect back.
struct mtk_fe_callbacks_v2 {
    struct mtk_fe_callbacks v1;                         // v1.version = MTK_CORE_API_V2, v1.size = sizeof(this)
    void (*scan_done)(void *ctx, int status, uint32_t count);           // status 0, or -1 (timed out)
    void (*join_result)(void *ctx, int result, const uint8_t bssid[6]); // MTK_JOIN_* (OK = port open)
};

// v2 table. All of the new calls run with the core work loop gate held (a front end on the shared loop is
// already there; others use runAction). Return 0 on success, -1 bad argument, -2 busy / not ready.
// M7 O5.2c (boot-arg mtksae=1): ops v2 join with p.key_type == MTK_KEY_SAE passes this struct (p first). The core joins an
// AP that offers SAE (AKM 00-0F-AC:8) with SAE and management frame protection, and, unless MTK_SAE_F_NO_PSK, falls back
// to WPA2-PSK on a BSS that offers only PSK (the PMK is derived from the password). p.pmk is ignored. The core keeps a
// copy of the password while the network is wanted and wipes it on disconnect; the caller should wipe its struct.
enum { MTK_SAE_F_NO_PSK = 1 };              // transition disable / WPA3-only: never PSK
struct mtk_join_sae {
    struct mtk_join_params p;
    uint8_t pw_len;                         // 1..64
    uint8_t flags;                          // MTK_SAE_F_*
    uint8_t _pad[2];
    uint8_t pw[64];
};

struct mtk_core_ops_v2 {
    struct mtk_core_ops v1;
    // start a scan of every channel in the domain (results go to the BSS cache, scan_done when finished)
    int (*scan)(void *core);
    // copy up to max cache entries, best first; *count = how many were written
    int (*get_scan_results)(void *core, struct mtk_scan_result *out, uint32_t max, uint32_t *count);
    // join a network: open (MTK_KEY_NONE) or WPA2-PSK with a PMK. Replaces any current association and
    // stays the wanted network (rejoined after a loss) until disconnect. Result through join_result / status.
    int (*join)(void *core, const struct mtk_join_params *p);
    // leave the network and forget the wanted one; the open-network auto-join stays off until the next join
    int (*disconnect)(void *core);
    int (*get_status)(void *core, struct mtk_status *out);
};

// ---- version 3 (0.10.0): what the native IO80211 front end (WTLWirelessNative.kext) needs beyond v2 ----------------------
// MTK_CORE_OPS_V3 returns a struct mtk_core_ops_v3 whose first member is the v2 table (version 3 in it) and accepts
// struct mtk_fe_callbacks_v2 with version MTK_CORE_API_V3 (same callbacks: RX stays mbuf based because the block-ack
// reorder buffer holds mbufs). v1 and v2 front ends are unaffected.
#define MTK_CORE_OPS_V3      "mtk-core-ops-v3"
#define MTK_CORE_API_V3      3
// A front end that could not start (the native kext declined its probe) tells the core so the Ethernet front end starts
// at once instead of after the fallback timer: callPlatformFunction(MTK_CORE_FE_DECLINED, false, (void *)reason, ...).
#define MTK_CORE_FE_DECLINED "mtk-core-fe-declined"
// 0.11.1: a front end that passed its probe claims the core at once: callPlatformFunction(MTK_CORE_FE_CLAIM, false, ...).
// The core then waits up to 90 s instead of 15 s before it starts the Ethernet front end, because the native interface
// start can sit in Apple's IO80211SkywalkInterface start for 0 to 26 s on 25G241 (measured 2026-10-18), and a front end
// that comes in after the fallback is refused for the whole boot. A claimed front end that gives up must still send
// MTK_CORE_FE_DECLINED, so the fallback does not wait out the window. An older core ignores the claim.
#define MTK_CORE_FE_CLAIM    "mtk-core-fe-claim"

// MTK_FE_ETHERNET / MTK_FE_NATIVE are in MtkUserApi.h (mtk_status.front_end reports the same value).
// set_mode flags: MTK_FE_KEEP_AUTOOPEN keeps the allow-listed open-network fallback while the native front end has no
// join path of its own (stage B/C boots); without it the native front end drives every join and the user client's join /
// disconnect answer busy.
enum { MTK_FE_KEEP_AUTOOPEN = 1 };
#define MTK_BSS_IE_MAX 512

// One cached BSS with everything the native scan-result event needs (fixed-size, copied out under the gate)
struct mtk_bss_info {
    uint8_t bssid[6];
    uint8_t channel;
    int8_t rssi;              // dBm, -127 unknown
    uint8_t ssid_len;
    uint8_t ssid[32];
    uint8_t security, akm, pairwise, group, flags;   // as mtk_scan_result
    uint8_t probe_resp;       // 1 = the last frame heard was a probe response, 0 = a beacon
    uint8_t band;             // M7 6G: MTK_CHAN_2G / 5G / 6G (was padding: valid from a v8 core only, else derive from channel)
    uint16_t capability;      // capability information field
    uint16_t beacon_interval; // TUs
    uint16_t ie_len;
    uint32_t age_ms;
    uint8_t ie[MTK_BSS_IE_MAX];
};

struct mtk_core_ops_v3 {
    struct mtk_core_ops_v2 v2;
    // which front end owns the data path and the joins; MTK_FE_* and MTK_FE_KEEP_AUTOOPEN. Gate held. 0 on success.
    int (*set_mode)(void *core, uint32_t mode, uint32_t flags);
    // the cached BSS at index (0 = best), with its IEs; -1 past the end. Gate held.
    int (*get_bss)(void *core, uint32_t index, struct mtk_bss_info *out);
    // the primary 20 MHz channels of the regulatory domain the core scans and joins. Any thread. *count written.
    int (*get_channels)(void *core, uint8_t *list, uint32_t max, uint32_t *count);
    // one Ethernet frame as bytes (14-byte header + payload, 60..1514); same results as tx. Gate held.
    int (*tx_bytes)(void *core, const uint8_t *frame, uint32_t len);
};

// ---- version 4 (0.11.0): the station address can change after bring-up ----------------------------------------------
// MTK_CORE_OPS_V4 returns a struct mtk_core_ops_v4 whose first member is the v3 table (version 4 in it) and accepts
// struct mtk_fe_callbacks_v2 with version MTK_CORE_API_V4 (same callbacks). macOS gives a Wi-Fi interface a private
// address per network through the native front end (IO80211MacAddressAgent, slot 470 on 25G241), and the firmware
// accepts unicast only for the own-MAC it was given in DEV_INFO: without this the station associates and DHCP never
// sees a reply (I-058).
#define MTK_CORE_OPS_V4      "mtk-core-ops-v4"
#define MTK_CORE_API_V4      4

struct mtk_core_ops_v4 {
    struct mtk_core_ops_v3 v3;
    // Change the station address: an association ends first (link callback as usual; the manager rejoins the wanted
    // network with the new address), then the firmware station interface is removed and added again with it. Gate
    // held, synchronous (milliseconds; 3 s on a firmware timeout). 0 on success or when unchanged, -1 bad argument
    // (multicast or all-zero), -2 the firmware refused it: the old address stays.
    int (*set_mac)(void *core, const uint8_t mac[6]);
};

// ---- version 5 (0.12.1): link rate details and the country code ----------------------------------------------------
// MTK_CORE_OPS_V5 returns a struct mtk_core_ops_v5 whose first member is the v4 table (version 5 in it). Callbacks are
// unchanged (a front end keeps registering with MTK_CORE_API_V4).
#define MTK_CORE_OPS_V5      "mtk-core-ops-v5"
#define MTK_CORE_API_V5      5

enum { MTK_PHY_LEGACY = 0, MTK_PHY_HT = 1, MTK_PHY_VHT = 2, MTK_PHY_HE = 3 };

// The rate of the last data frame the firmware reported sending to the AP (TX status), or the negotiated maximum
// before the first report
struct mtk_rate_info {
    uint32_t size;              // sizeof(struct mtk_rate_info) the caller was built with; the core fills no more
    uint8_t phy;                // MTK_PHY_*
    uint8_t mcs;                // per-stream MCS (HT 0-7, VHT 0-9, HE 0-11); 0 for legacy
    uint8_t nss;                // spatial streams
    uint8_t short_gi;           // 1 = 400 ns guard interval
    uint16_t bw_mhz;            // 20 / 40 / 80 / 160 (160 only with mtk160=1)
    uint16_t from_txs;          // 1 = from a TX status record, 0 = the negotiated maximum
    uint32_t tx_kbps;           // the rate above in kbit/s
    uint32_t max_kbps;          // the best rate the association allows
    uint8_t max_mcs;            // highest per-stream MCS both sides support
    uint8_t ap_short_gi;        // the AP accepts a 400 ns guard interval at the association width
    uint8_t he_active;          // Z1b: the association is HE (mtkhe); were padding before, so an older core leaves 0
    uint8_t he_gi;              // Z1b: HE guard interval 0 = 0.8, 1 = 1.6, 2 = 3.2 us (the TX status has none: 0)
};

struct mtk_core_ops_v5 {
    struct mtk_core_ops_v4 v4;
    // Fill *out up to out->size bytes. Any thread, racy off the gate like get_link_info. 0 on success, -2 not associated.
    int (*get_rate_info)(void *core, struct mtk_rate_info *out);
    // The country macOS wants (ISO 3166 alpha2, upper case, or "00"/"XZ" for the world rules). It is applied when no
    // join is in flight and no scan runs, and (M7) not while the AWDL RX callback is registered (deferred until it is
    // removed): the firmware's CLC power table for that country and its channel domain from wireless-regdb (MtkReg.h;
    // DFS channels always passive, unknown countries the old US-derived table). Gate held. 0 queued or unchanged.
    int (*set_country)(void *core, const char alpha2[2]);
};

// ---- version 6 (0.13.0): chip facts and channels with a band ---------------------------------------------------------
// MTK_CORE_OPS_V6 returns a struct mtk_core_ops_v6 whose first member is the v5 table (version 6 in it). Callbacks are
// unchanged. A front end built for one chip reads here what it used to assume (name, streams, bands, width).
#define MTK_CORE_OPS_V6      "mtk-core-ops-v6"
#define MTK_CORE_API_V6      6

enum { MTK_CHAN_2G = 0, MTK_CHAN_5G = 1, MTK_CHAN_6G = 2 };            // mtk_chan.band
enum { MTK_CHAN_F_PASSIVE = 1u << 0, MTK_CHAN_F_DFS = 1u << 1 };       // mtk_chan.flags
enum { MTK_BW_20 = 0, MTK_BW_40 = 1, MTK_BW_80 = 2, MTK_BW_160 = 3 };  // mtk_chan.bw, mtk_chip_info widths
enum { MTK_CAP_2G = 1u << 0, MTK_CAP_5G = 1u << 1, MTK_CAP_6G = 1u << 2 };   // mtk_chip_info band bits

// One channel. The number alone stops being enough with 6 GHz, where channels 1 to 233 exist again.
struct mtk_chan {
    uint8_t band;               // MTK_CHAN_*
    uint8_t bw;                 // MTK_BW_*
    uint16_t chan;              // primary 20 MHz channel
    uint16_t center;            // centre channel of the width (the primary at 20 MHz)
    uint16_t flags;             // MTK_CHAN_F_*
};

// The chip, and what this driver version does with it. hw_* is the silicon; the plain fields are what a front end
// may advertise today (6 GHz needs WPA3-SAE, joins are capped at 80 MHz, EHT is not negotiated yet). he is 1 only with
// boot-arg mtkhe=1 on an MT7925 whose firmware reports HE (Z1b): the front end may then announce 11ax.
struct mtk_chip_info {
    uint32_t size;              // sizeof(struct mtk_chip_info) the caller was built with; the core fills no more
    uint16_t chip_id;           // 0x7925
    uint16_t pci_device;
    char name[16];              // "MT7925"
    char fw_version[32];        // the RAM firmware's build string
    uint8_t hw_bands, hw_nss, hw_max_bw, hw_he, hw_eht;
    uint8_t bands, nss, max_bw, he, eht;
    uint8_t _pad[2];
};

struct mtk_core_ops_v6 {
    struct mtk_core_ops_v5 v5;
    // Fill *out up to out->size bytes. Any thread: constant after start. 0 on success.
    int (*get_chip_info)(void *core, struct mtk_chip_info *out);
    // get_channels with band and flags: the primary channels of the country, bw 20 and center = chan in every entry.
    // Any thread. *count written.
    int (*get_channels2)(void *core, struct mtk_chan *list, uint32_t max, uint32_t *count);
    // The channel of the association (get_link_info's channel, bw and center, with the band). Racy off the gate like
    // get_link_info. 0 on success, -2 not associated.
    int (*get_link_chan)(void *core, struct mtk_chan *out);
    // Scan results keep get_bss. From v8 on mtk_bss_info.band says the band (6 GHz channel numbers repeat 2.4 / 5 GHz ones);
    // get_channels2 lists the 6 GHz channels after 2.4 / 5 GHz when mtk6g >= 1 (a caller with max <= 64 still gets
    // 2.4 / 5 GHz complete first).
};

// ---- version 7 (AWDL Phase 2): raw 802.11 AWDL RX/TX, BSSID RFCR filter clear, and rate-limited ROC ----------------
#define MTK_CORE_OPS_V7      "mtk-core-ops-v7"
#define MTK_CORE_API_V7      7

typedef void (*mtk_awdl_rx_cb)(void *ctx, const uint8_t *frame, uint32_t len, int8_t rssi);

struct mtk_core_ops_v7 {
    struct mtk_core_ops_v6 v6;
    // Register (cb != NULL) or remove (cb == NULL) raw 802.11 AWDL RX callback for frames with Addr3 == bssid.
    // Called under core gate; must not sleep. 0 on success.
    int (*awdl_set_rx_cb)(void *core, mtk_awdl_rx_cb cb, void *ctx, const uint8_t bssid[6]);
    // Enable (1) or restore (0) MT7925 RFCR filter to accept AWDL BSSID frames: clears MT_WF_RFCR_DROP_A3_MAC, A3_BSSID,
    // A2_BSSID, OTHER_BEACON, OTHER_BSS, OTHER_UC (0x00060f00); restore sets back those of them that were set before.
    // Gate held. 0 on success.
    int (*awdl_set_rxfilter)(void *core, int enable);
    // Request off-channel ROC dwell on channel (1..165) for duration_ms (0 = abort). Rate-limited; refuses while
    // scan/join is active. Gate held. 0 on success, -2 busy.
    int (*awdl_roc)(void *core, uint16_t channel, uint32_t duration_ms);
    // Transmit a raw 802.11 AWDL frame (subtype 13 for Action, 0/8 for Data). Gate held. 0 on success; <0 refused:
    // -1 bad frame/fw dead, -2 TX off, -3 not associated, -4 scan, -5 ROC held, -6 pending queue full, -7 backoff, -8 ring full.
    int (*awdl_tx_raw)(void *core, const uint8_t *frame, uint32_t len, uint8_t subtype);
    // Make the firmware treat mac as a second own address (DEV_INFO, omac_idx 1) so the MAC ACKs unicast to awdl0;
    // NULL removes it. Without it iOS sees txNoAck for every frame to us (iPhone log 2026-12-04 10:41). Gate held.
    int (*awdl_set_own_mac)(void *core, const uint8_t mac[6]);
    // K3 (sprint B3): only valid inside the awdl rx callback: how many us ago the hardware received the frame being
    // delivered (RXD group 2 timestamp vs LPON TSF), 0xffffffff unknown. Must not sleep.
    uint32_t (*awdl_rx_age)(void *core);
    // K3: the station's LPON TSF (us). Gate held. 0 on success.
    int (*awdl_get_tsf)(void *core, uint64_t *tsf);
};

// ---- version 8 (M7 6G): 6 GHz state for the front end ----------------------------------------------------------------
// MTK_CORE_OPS_V8 returns a struct mtk_core_ops_v8 whose first member is the v7 table (version 8 in it). Callbacks unchanged.
// With a v8 core mtk_bss_info.band is valid and get_link_chan reports MTK_CHAN_6G for a 6 GHz association.
#define MTK_CORE_OPS_V8      "mtk-core-ops-v8"
#define MTK_CORE_API_V8      8

struct mtk_sixg_info {
    uint32_t size;              // sizeof the caller was built with; the core fills no more
    uint8_t mode;               // boot-arg mtk6g: 0 off, 1 scan and show, 2 join allowed
    uint8_t hw;                 // the firmware reports 6 GHz (MT_NIC_CAP_6G): 1 yes, 0 no, 0xff not reported
    uint8_t allowed;            // the country in force allows 6 GHz and the core lists its channels (0x1c1 byte 0xc85)
    uint8_t n_ch, n_psc;        // 6 GHz channels in the channel domain, PSC among them
    uint8_t lpi;                // indoor only (wireless-regdb NO-OUTDOOR)
    int8_t max_dbm;             // EIRP limit of the country's 6 GHz rule
    uint8_t join_ok;            // a 6 GHz join would be tried now (mode 2, hardware, and the WPA3 hooks of mtk_six_sec)
    uint32_t opt;               // boot-arg mtk6gopt (MtkSixG.h MTK_6G_OPT_*)
    char country[4];
    char why[48];               // why a 6 GHz join is refused ("needs SAE" ...), "ok" when it is not
};

struct mtk_core_ops_v8 {
    struct mtk_core_ops_v7 v7;
    // Fill *out up to out->size bytes. Any thread (racy, as get_link_info). 0 on success.
    int (*get_sixg)(void *core, struct mtk_sixg_info *out);
};

#ifdef __cplusplus
}
#endif

#endif
