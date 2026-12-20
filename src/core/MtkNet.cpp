// <wtl> project: wtlwireless | file: src/core/MtkNet.cpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// W6: data path over the BSS joined in W5 (the Ethernet front end itself is WTLWirelessEth.cpp from 0.8.0).
// TX: Ethernet -> 802.11 data (ToDS, non-QoS, LLC/SNAP) on TX ring 0 in CT mode; TXD per
//   mt7925_mac_write_txwi / _80211 and hw txp per mt76_connac_write_hw_txp. The token is the slot
//   index, released by the firmware's TXRX_NOTIFY (mt7925_mac_tx_free).
// RX: RXD groups and header pad per mt7925_mac_fill_rx, then 802.11 (FromDS) -> Ethernet. RX header
//   translation stays off (STA_REC_HDR_TRANS dis_rx_hdr_tran), but a translated frame is accepted too.
// All of the above from Linux mt76 v6.18 (Copyright (C) 2023 MediaTek Inc., ISC).
// A 1 ms work-loop timer polls both RX rings, runs the scan / join / security machines, sends a null-data
// keepalive when idle. Counters are published as MtkW6* properties once a second.
// 0.5.1: at most TX_INFLIGHT_MAX data frames wait in the firmware and the output queue holds 64, so
// a full upload no longer builds a second of queue (measured: 1215 ms loaded latency at 9.6 Mb/s).
// 0.6.0 (W8): QoS data and firmware rate control after an HT/VHT association; ADDBA requests are declined
// (status 37), so there is no aggregation yet and no RX reordering is needed.
// 0.6.1: every 64th unicast data frame asks for a TX status record (rate, power, tries, ACK errors);
// TX-free headers add attempt counts. Published as MtkW9* to find why upload stays near 9 Mb/s.
// 0.8.0 (W0): the IONetworkController half moved to WTLWirelessEth. This file keeps the 802.11 side and serves
// the ops table (MtkCoreApi.h): txEthernet is the old outputPacket body, received frames go to the
// front end's rx / rx_flush, link changes to its link callback, a cleared TX stall to tx_space. All of
// them run on the core work loop gate (tick, or the front end's gated output queue / command gate).
// 0.9.0 (W1/W2): the RX path only classifies, queues and delivers (a deauth sets deauthPending, EAPOL goes to
// the supplicant queue, block-ack actions to baQueue); it never issues a firmware command. Data is gated by the
// port: nothing but EAPOL passes before the keys are installed on a WPA2 network. Protected frames must have been
// decrypted by the hardware with the expected cipher (RXD2 SEC_MODE), plaintext data on a WPA2 association is
// dropped. TX sets FC Protected and TXD3 PROTECT_FRAME once the PTK is installed; the firmware adds the CCMP
// header and PN. The ops table v2 adds scan / results / join / disconnect / status for a native front end.

#include "WTLWireless.hpp"
#include "MtkCrypto.h"
#include <kern/clock.h>
#include <pexpert/pexpert.h>

namespace {
constexpr uint16_t AP_WCID = 1, AWDL_WCID = 2, BMC_WCID = 19;   // same as MtkJoin.cpp; AWDL_WCID for unicast peer STA_REC
constexpr uint8_t LMAC_AC_BE = 1;
constexpr uint8_t RATE_IDX_OFDM6 = 18, RATE_IDX_OFDM12 = 20, RATE_IDX_OFDM24 = 22;
constexpr uint32_t DMA_CTL_LAST_SEC0 = 1u << 30;
constexpr uint32_t TICK_US = 1000;
constexpr uint32_t TX_LOST_TICKS = 500;
constexpr uint64_t LINK_SPEED = 54000000ULL;    // what en1 reports while associated (0.5.0 on)
constexpr uint32_t REJOIN_DELAY_TICKS = 500;

inline uint32_t le32(const uint8_t *p) { return (uint32_t)p[3] << 24 | (uint32_t)p[2] << 16 | (uint32_t)p[1] << 8 | p[0]; }
inline uint16_t le16(const uint8_t *p) { return (uint16_t)(p[1] << 8 | p[0]); }
inline void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
inline void put32(uint8_t *p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i)); }

const uint8_t kSnap[6] = {0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00};
const uint8_t kBridgeTunnel[6] = {0xaa, 0xaa, 0x03, 0x00, 0x00, 0xf8};
} // namespace

// ---------------------------------------------------------------- TX ring 0

// The head slot can be filled when the device has fetched every descriptor but one, fewer than
// TX_INFLIGHT_MAX frames wait for a TX-free, and the firmware has released the slot's token
// (or TX_LOST_TICKS passed without a release). force (management frames) skips the in-flight cap.
bool WTLWireless::txSlotReady(bool force) {
    uint16_t next = (uint16_t)((txData.head + 1) % txData.n);
    if (next == (rawRead(txData.regs + 12) & 0xffff)) { txRingFull++; return false; }
    if (!force && txInFlight >= txInflightMax) { txCapped++; return false; }
    uint16_t s = txData.head;
    if (txBusy[s]) {
        if (!force && ticks - txBusyAt[s] < TX_LOST_TICKS) return false;
        txRelease(s);
        txLost(s);
    }
    return true;
}

void WTLWireless::txRelease(uint16_t slot) {
    if (!txBusy[slot]) return;
    txBusy[slot] = false;
    if (txInFlight) txInFlight--;
}

// Tokens the firmware never released (lost TX-free) stop counting as in flight
void WTLWireless::txSweep() {
    for (uint16_t i = 0; i < txData.n; i++)
        if (txBusy[i] && ticks - txBusyAt[i] >= TX_LOST_TICKS) {
            txRelease(i);
            txLost(i);
        }
}

// A token the firmware never released. AWDL ones (txAwdl) feed the AWDL breaker (mtkawdlfix 0x20000).
void WTLWireless::txLost(uint16_t slot) {
    txLostFree++;
    if (!txAwdl[slot]) return;
    txAwdl[slot] = false;
    awdlTxLost++;
    if (awdlTxLost == 1 || (awdlTxLost & 15) == 0) setNum("MtkAwdlTxLost", awdlTxLost);
    if (!(awdlFixMask & MTK_AWDL_FIX_BREAKER)) return;
    awdlBrkOpen();                                                 // init + let a finished backoff close
    uint32_t ms = mtk_awdl_brk_note_loss(&awdlBrk, ticks, 1);
    if (ms) awdlBrkReport("AWDL TX tokens lost", ms);
}

bool WTLWireless::awdlBrkOpen() {
    if (!awdlBrkReady) {
        // >= 4 lost AWDL tokens within 5 s; backoff 2, 4, 8 .. 64 s; back to 2 s after 60 s without a trip
        mtk_awdl_brk_init(&awdlBrk, 5000u, 4u, 2000u, 64000u, 60000u);
        awdlBrkReady = true;
    }
    return mtk_awdl_brk_blocked(&awdlBrk, ticks) != 0;
}

// Report a trip upwards: ioreg (MtkAwdlBreaker*, read by awdl-step.sh / the card test) and the kernel log. The native
// part sees the refusals as awdl_tx_raw -7 / awdl_roc -2 in its per-rc counters. reportDataPathEvents is not used: its
// event layout for this family build is not verified (review K4 point 4 stays open).
void WTLWireless::awdlBrkReport(const char *why, uint32_t ms) {
    char b[112];
    snprintf(b, sizeof(b), "%s: backoff %u ms (trip %u, %u AWDL tokens lost)", why, ms, awdlBrk.trips, awdlBrk.losses);
    setProperty("MtkAwdlBreaker", b);
    setNum("MtkAwdlBreakerTrips", awdlBrk.trips);
    setNum("MtkAwdlBreakerBackoffMs", ms);
    IOLog("WTLWireless: AWDL breaker open, %s\n", b);
}

// TXD + hw txp for the frame already at slot + 128, then kick ring 0
// rate 0 = no FIXED_RATE (firmware rate control from STA_REC_RA); protect = TXD3 PROTECT_FRAME (hardware CCMP
// with the installed key, the frame carries FC Protected)
void WTLWireless::txQueue(uint32_t flen, uint8_t qIdx, uint8_t ftype, uint8_t stype, uint8_t rate, bool mcast, bool status,
                      uint32_t hdrLen, uint8_t tid, bool protect, uint16_t wcid) {
    if (wcid == 0xffff) wcid = AP_WCID;
    uint16_t slot = txData.head;
    uint8_t *w = txData.bufs.va + slot * txData.bufSize;
    uint32_t pa = txData.bufs.iova + slot * txData.bufSize;
    bzero(w, 128);
    put32(w + 0, (flen + 32) | (0u << 23) | ((uint32_t)qIdx << 25));            // TX_BYTES, PKT_FMT CT, Q_IDX
    put32(w + 4, (uint32_t)wcid | (2u << 14) | ((hdrLen / 2) << 16) | ((uint32_t)(tid & 0xf) << 21) |
                 (rate ? 1u << 31 : 0));                                       // WLAN_IDX, HDR 802.11, HDR_INFO, TID, FIXED_RATE
    put32(w + 8, ((uint32_t)ftype << 4) | stype);                                 // FRAME_TYPE, SUB_TYPE
    // BA_DISABLE with TX status or a fixed rate, as at the end of mt7925_mac_write_txwi; PROTECT_FRAME with a key
    put32(w + 12, (15u << 11) | (mcast ? 1u << 4 : 0) | ((status || rate) ? 1u << 28 : 0) | (protect ? 1u << 1 : 0));
    put32(w + 20, status ? (3 | (1u << 10)) : 0);                                 // PID, TX_STATUS_HOST
    put32(w + 24, (1u << 2) | (1u << 4) | (1u << 3) | ((uint32_t)rate << 16));    // DAS, MSDU_CNT 1, DIS_MAT, TX_RATE
    put16(w + 32, (uint16_t)(slot | 0x8000));                                     // txp.msdu_id[0] = token | VALID
    put32(w + 40, pa + 128);                                                      // txp.ptr[0].buf0
    put16(w + 44, (uint16_t)(flen | 0x8000));                                     // len0 | LAST
    txData.bufs.toDevice();
    volatile uint32_t *d = desc(txData, slot);
    d[0] = pa;
    d[2] = 0;
    d[3] = 0;
    d[1] = (64u << 16) | DMA_CTL_LAST_SEC0;                                       // SD_LEN0 = TXD + txp
    txBusy[slot] = true;
    txBusyAt[slot] = ticks;
    txAwdl[slot] = txTagAwdl;
    txTagAwdl = false;
    txInFlight++;
    txQueued++;
    if (txInFlight > txInFlightPeak) txInFlightPeak = txInFlight;
    txData.head = (uint16_t)((slot + 1) % txData.n);
    rawWrite(txData.regs + 8, txData.head);
    lastTxTick = ticks;
}

// Management frame (auth / assoc / deauth / block ack) at 6 Mb/s with TX status, waits until the device fetched it
bool WTLWireless::txMgmt(const uint8_t *frame, uint32_t len, uint8_t subtype, uint8_t qIdx, uint8_t tid) {
    if (len > 1900 || len < 24) return false;
    if (!txSlotReady(true)) return false;                              // ring full: do not overwrite the head slot
    memcpy(txData.bufs.va + txData.head * txData.bufSize + 128, frame, len);
    txQueue(len, qIdx, 0, subtype, RATE_IDX_OFDM6, false, true, 24, tid);
    for (int t = 0; t < 2000; t++) {
        if ((rawRead(txData.regs + 12) & 0xffff) == txData.head) return true;
        IODelay(100);
    }
    return false;
}

// M7 O5.2c: a robust management frame (deauthentication, SA Query) under the pairwise key: FC Protected and TXD3
// PROTECT_FRAME, the hardware adds the CCMP header and MIC as for EAPOL after the PTK (txEapol)
// M7 PMF: qIdx / tid as txMgmt (block ack requests go on AC_BE with TXD TID MT_TX_ADDBA)
bool WTLWireless::txMgmtProt(uint8_t *frame, uint32_t len, uint8_t subtype, uint8_t qIdx, uint8_t tid) {
    if (len > 1900 || len < 24) return false;
    if (!txSlotReady(true)) return false;
    frame[1] |= 0x40;
    memcpy(txData.bufs.va + txData.head * txData.bufSize + 128, frame, len);
    txQueue(len, qIdx, 0, subtype, RATE_IDX_OFDM6, false, true, 24, tid, true);
    for (int t = 0; t < 2000; t++) {
        if ((rawRead(txData.regs + 12) & 0xffff) == txData.head) return true;
        IODelay(100);
    }
    return false;
}

// mt7925_mac_tx_free: release the tokens (slot indexes) listed in a TXRX_NOTIFY packet
void WTLWireless::txFree(const uint8_t *p, uint32_t len) {
    txFreeEvents++;
    if (len < 8 || ((le32(p + 4) >> 16) & 0xf) < 4) { txFreeBadVer++; return; }
    uint32_t total = (le32(p) >> 16) & 0x3ff, count = 0;
    for (uint32_t o = 8; o + 4 <= len && count < total; o += 4) {
        uint32_t info = le32(p + o);
        if (info & (1u << 31)) continue;                          // new WLAN_ID pair
        if (info & (1u << 30)) {                                  // header: tx count / status
            if ((info >> 28) & 3) { txFailed++; tfStatErr++; }
            tfHeaders++;
            tfAttempts += (info >> 24) & 0xf;
            continue;
        }
        for (int i = 0; i < 2; i++) {
            uint32_t id = (info >> (15 * i)) & 0x7fff;
            if (id == 0x7fff) continue;
            count++;
            if (id < txData.n && txBusy[id]) {
                txRelease((uint16_t)id);
                txFreed++;
            }
        }
    }
}

// ---------------------------------------------------------------- RX

// A received frame from the association on: data to the stack once the port is open, EAPOL to the supplicant
// queue, beacons to the BSS cache, block-ack actions to baQueue, a deauth / disassoc from the AP flags the link
// lost. Nothing in here issues a firmware command or changes join / security state.
void WTLWireless::rxFrame(const uint8_t *p, uint32_t len) {
    if (!(rxCtrl & DMA_CTL_LAST_SEC0)) { rxPartial++; return; }
    if (len < 32) { rxBad++; rxBadWhy[0]++; return; }
    uint32_t rxd0 = le32(p), rxd1 = le32(p + 4), rxd2 = le32(p + 8), rxd3 = le32(p + 12);
    uint32_t total = rxd0 & 0xffff;
    if (total && total < len) len = total;
    if (rxd2 & (1u << 23)) { rxBad++; rxBadWhy[1]++; return; }        // AMSDU_ERR
    if (rxd2 & (1u << 24)) { rxBad++; rxBadWhy[2]++; return; }        // MAX_LEN_ERROR
    if (rxd3 & (1u << 24)) {
        rxBad++; rxBadWhy[3]++;
        if (awdlRocActive || awdlOnHome) {
            uint16_t ch = awdlRocActive ? awdlRocCh : tgtChKey();
            uint16_t cn = ch & 0xffu;
            if (cn >= 1 && cn <= 14 && !(ch & MTK_AWDL_CH_6G)) awdlFcs2g++; else awdlFcs5g++;
            if (total >= 300u) {
                awdlFcsBig++;
                awdlFcsLastCh = ch;
                awdlFcsLastLen = total;
                awdlFcsLastRxd[0] = rxd0; awdlFcsLastRxd[1] = rxd1;
                awdlFcsLastRxd[2] = rxd2; awdlFcsLastRxd[3] = rxd3;
                awdlFcsLastPrxv[0] = 0; awdlFcsLastPrxv[1] = 0;
                if (rxd1 & (1u << 18)) {
                    uint32_t g3 = 32u + ((rxd1 & (1u << 19)) ? 16u : 0u) + ((rxd1 & (1u << 16)) ? 16u : 0u) + ((rxd1 & (1u << 17)) ? 16u : 0u);
                    if (g3 + 12u <= len) {
                        awdlFcsLastPrxv[0] = le32(p + g3);
                        awdlFcsLastPrxv[1] = le32(p + g3 + 8u);
                    }
                }
            }
        }
        return;
    }        // FCS_ERR
    if (rxd1 & ((1u << 25) | (1u << 26))) { rxIcvErr++; return; }     // ICV / CCMP MIC / TKIP MIC error
    uint32_t secMode = (rxd2 >> 16) & 0x1f;                           // RXD2 SEC_MODE: 0 none, 2 TKIP, 4 CCMP
    bool decrypted = secMode != 0 && !(rxd1 & ((1u << 23) | (1u << 24)));   // and no CM / CLM error
    bool hasPn = false;
    uint64_t pn = 0;
    if (rxd1 & (1u << 16)) {                                          // group 1: the PN, little-endian in bytes 0..5
        uint32_t g1 = 32 + ((rxd1 & (1u << 19)) ? 16 : 0);            // after group 4 when present
        if (g1 + 16 <= len) {
            for (int i = 5; i >= 0; i--) pn = pn << 8 | p[g1 + i];
            hasPn = true;
        }
    }
    uint32_t off = rxFrameOffset(rxd1, rxd2);
    if (off + 14 > len) { rxBad++; rxBadWhy[4]++; return; }
    const uint8_t *f = p + off;
    uint32_t flen = len - off;

    if (rxd2 & (1u << 7)) {                                           // HDR_TRANS: the firmware made it 802.3
        if (rxd2 & (1u << 25)) { rxBad++; rxBadWhy[5]++; return; }
        rxTrans++;
        rxTranslated(p, len, f, flen, rxd1, secMode, decrypted, hasPn, pn);
        return;
    }

    uint16_t fc = le16(f);
    uint8_t type = (fc >> 2) & 3, sub = (fc >> 4) & 0xf;
    if (flen < 24) { rxBad++; rxBadWhy[6]++; return; }
    // AWDL Phase 2: intercept raw 802.11 Action (0xd0) and Data frames matching the fixed AWDL BSSID
    if (type == 0 && sub == 13) {
        awdlRxActionAny++;
        if (awdlRxActionAny < 16 || (awdlRxActionAny & 15) == 0) setNum("MtkAwdlRxActionAny", awdlRxActionAny);
        if (flen >= 31 && f[24] != 3) {
            char act[96];
            snprintf(act, sizeof(act), "bssid=%s body=%02x %02x %02x %02x %02x %02x %02x len=%u",
                     macStr(f + 16).s,
                     f[24], f[25], f[26], f[27], f[28], f[29], f[30], flen);
            setProperty("MtkAwdlLastAct", act);
        }
    }
    if (awdlRxCb && (type == 0 || type == 2) && memcmp(f + 16, awdlBssid, 6) == 0) {
        awdlRxFrames++;
        if (type == 2) {
            awdlRxData++;
            awdlRxSz[flen < 300 ? 0 : flen < 1000 ? 1 : 2]++;           // peer data by size: do large frames arrive at all?
            if (f[1] & 0x08) awdlRxRetry++;                              // retry bit
        } else {
            awdlRxMgmt++;
            if (sub == 13 && flen > 24 && f[24] == 3) awdlRxBaAct++;     // block-ack category action (ADDBA/DELBA)
            if ((awdlFixMask & MTK_AWDL_FIX_ADDBADECL) && awdlOwnMacOn) {
                uint8_t resp[33];
                if (mtk_awdl_addba_decline(f, flen, awdlOwnMac, awdlBssid, resp)) {
                    uint8_t nx = (uint8_t)((awdlBaDeclHead + 1u) & 3u);
                    if (nx != awdlBaDeclTail) { memcpy(awdlBaDeclQ[awdlBaDeclHead], resp, sizeof(resp)); awdlBaDeclHead = nx; }
                    else awdlBaDeclDrop++;
                }
            }
        }
        awdlPeerRxTick = ticks ? ticks : 1u;                         // a peer is around (our own frames never come back)
        if (awdlRxFrames < 16 || (awdlRxFrames & 63) == 0) {
            int8_t rs = rxRssi(p, len, rxd1);
            char rb[48];
            snprintf(rb, sizeof(rb), "%d dBm rcpi %08x", (int)rs, lastRcpiWord);
            setProperty("MtkAwdlRxRssi", rb);
        }
        if (awdlRxFrames < 16 || (awdlRxFrames & 15) == 0) setNum("MtkAwdlRxFrames", awdlRxFrames);
        // K3 (mtkawdlfix 0x80000): how long ago the hardware received it; read by the callback via awdl_rx_age
        awdlRxAge = (type == 0 && (awdlFixMask & MTK_AWDL_FIX_HWTSF)) ? awdlRxAgeOf(p, len, rxd1) : MTK_AWDL_AGE_NONE;
        awdlRxCb(awdlRxCtx, f, flen, rxRssi(p, len, rxd1));
        awdlRxAge = MTK_AWDL_AGE_NONE;
        return;
    }
    if (type == 1) {                                                  // control: BlockAckReq from the AP
        if (sub == 8 && !memcmp(f + 4, mac, 6) && !memcmp(f + 10, tgtBssid, 6)) rxBar(f, flen);
        else if (rxDropOn) mtk_rxdrop_note(&rxDrop, MTK_RXDROP_CTRL_OTHER, f, flen);
        return;
    }
    if (type == 0) {
        if ((sub == 8 || sub == 5) && flen >= 36 && !(f[10] & 1) && !memcmp(f + 10, f + 16, 6)) {
            // beacons keep the cache fresh while associated; R3 H3: with the RXD3 channel hint as in mtkParseFrame
            bssNoteFrame(f, flen, rxRssi(p, len, rxd1), sixArg ? p[13] : 0);
            return;
        }
        // M7 O5.2c: with PMF in force, robust management frames are checked first (BIP, protection, SA Query)
        if (tgtMfp && ptkInstalled && pmfRxMgmt(f, flen, decrypted, secMode, hasPn, pn)) return;
        bool mgmtUsed = false;                                        // for the phase 0 drop counter only
        bool fromAp = mtk_mgmt_src(f, flen, tgtBssid) == MTK_MGMT_FROM_AP;   // R1 K2: A2 and A3 are the BSSID
        if (sub == 13 && flen >= 28 && f[24] == 3 && !memcmp(f + 4, mac, 6) && fromAp) {
            baQueue(f, flen);                                         // action: block ack (ADDBA / DELBA), handled in tick
            mgmtUsed = true;
        }
        if ((sub == 12 || sub == 10) && !memcmp(f + 4, mac, 6) && fromAp && flen >= 26) {
            mgmtUsed = true;
            lastDeauth = (uint32_t)sub << 16 | le16(f + 24);         // subtype << 16 | reason
            deauths++;
            deauthPendingReason = le16(f + 24);
            linkLost();                                               // flags it; the tick tears the link down
        }
        if (!mgmtUsed && rxDropOn) mtk_rxdrop_note(&rxDrop, MTK_RXDROP_MGMT_UNUSED, f, flen);
        return;
    }
    if (type != 2 || (f[1] & 3) != 2 || memcmp(f + 10, tgtBssid, 6) != 0) {   // data, FromDS, from our AP
        if (rxDropOn) mtk_rxdrop_note(&rxDrop, MTK_RXDROP_DATA_OTHER_BSS, f, flen);
        return;
    }
    if (sub & 4) {                                                    // null / no payload
        if (rxDropOn) mtk_rxdrop_note(&rxDrop, MTK_RXDROP_DATA_NOPAYLOAD, f, flen);
        return;
    }
    if (!(f[4] & 1) && memcmp(f + 4, mac, 6)) {                       // unicast to another station
        if (rxDropOn) mtk_rxdrop_note(&rxDrop, MTK_RXDROP_DATA_UNICAST_OTHER, f, flen);
        return;
    }
    bool protFrame = (f[1] & 0x40) != 0;
    uint32_t h = 24;
    if (sub & 8) {
        h += 2;                                                       // QoS control
        if (f[24] & 0x80) { rxAmsdu++; return; }                      // A-MSDU (not advertised beyond 3839, dropped)
        if (f[1] & 0x80) h += 4;                                      // HT control (Order)
    }
    if (flen < h + 8) { rxBad++; rxBadWhy[7]++; return; }
    const uint8_t *l = f + h;
    if (memcmp(l, kSnap, 6) && memcmp(l, kBridgeTunnel, 6)) { rxNonSnap++; return; }
    bool eapol = l[6] == 0x88 && l[7] == 0x8e;
    bool group = (f[4] & 1) != 0;
    int pnSlot = -1;
    if (protFrame) {
        // decrypted by the hardware (CCMP header and MIC already stripped); the cipher must be the expected one
        uint32_t want = (group && tgtGroup == 2) ? 2u : 4u;
        if (!decrypted || secMode != want) { rxCipherMismatch++; return; }
        if (secMode == 4) {
            if (hasPn) pnSlot = (group ? 8 : 0) + ((sub & 8) ? (f[24] & 0x7) : 0);   // replay counter: key, TID
            else rxNoPn++;                                            // no group 1: the PN is not reported
        }
    } else if (tgtRsn && !eapol) {
        rxUnprotDrop++;                                               // plaintext data on a protected association
        return;
    }
    if (eapol) {
        if (!group && !memcmp(f + 10, tgtBssid, 6)) {
            rxEapol++;
            secQueueEapol(l + 8, flen - h - 8);
        }
        return;                                                       // never to the front end
    }
    if (!portOpen) { rxPortDrop++; return; }
    if (!memcmp(f + 16, mac, 6)) { rxOwn++; return; }                 // our broadcast, relayed back by the AP
    int tid = -1;
    uint16_t seq = 0;
    if ((sub & 8) && !group && ((f[24] >> 5) & 3) != 1) {             // unicast QoS data, not no-ack
        tid = f[24] & 0xf;
        seq = le16(f + 22) >> 4;
        if (tid >= 8 || !rxTid[tid].active) tid = -1;
    }
    deliver(f + 4, f + 16, l + 6, flen - h - 6, tid, seq, pnSlot, pn);
}

// Refuse a block-ack agreement (ADDBA response, status 37 = request declined): no A-MPDU until the
// driver does RX reordering
void WTLWireless::addbaDecline(const uint8_t *f, uint32_t flen) {
    uint8_t r[24 + 9] = {};
    r[0] = 0xd0;                                // action
    memcpy(r + 4, tgtBssid, 6);
    memcpy(r + 10, mac, 6);
    memcpy(r + 16, tgtBssid, 6);
    r[24] = 3;                                  // category block ack
    r[25] = 1;                                  // ADDBA response
    r[26] = f[26];                              // dialog token
    put16(r + 27, 37);                          // status: request declined
    r[29] = f[27];                              // BA parameter set as requested
    r[30] = f[28];
    put16(r + 31, 0);                           // timeout
    baTx(r, sizeof(r), 0x10, 0, &baSt.decl_tx, &baSt.resp_tx_prot, &baSt.resp_tx_fail);   // M7 PMF: protected under PMF
    addbaDeclined++;
}

// PKT_TYPE_TXS (mt7925_queue_rx_skb, mt7925_mac_add_txs_skb): records of 8 dwords from dword 2.
// TXS0 rate (mode 9:6, nss 13:10, mcs 5:0), BW 31:29, ACK errors 18:16; TXS1 power 7:0; TXS2 WCID 27:16;
// TXS5 (format 0) tx count 29:25
void WTLWireless::txStatus(const uint8_t *p, uint32_t len) {
    for (uint32_t o = 8; o + 32 <= len; o += 32) {
        uint32_t w[8];
        for (int i = 0; i < 8; i++) w[i] = le32(p + o + 4 * i);
        if (((w[0] >> 23) & 3) > 1) { txsFmtSkip++; continue; }   // TXS_FORMAT
        uint16_t twcid = (uint16_t)((w[2] >> 16) & 0xfff);
        if (twcid != AP_WCID && twcid != BMC_WCID && twcid != AWDL_WCID) {
            txsOtherWcid++;                                       // item 2: a status for a WCID we do not account
            txsOtherLast = twcid;
            if (w[0] & (7u << 16)) txsOtherErr++;                 // 7.12. hardware: AWDL unicast TXS came back with WCID 0
            txsOtherTries += (w[5] >> 25) & 0x1f;
            txsOtherRate = w[0] & 0x3fff;                         // last rate field (mode 9:6, nss 13:10, mcs 5:0)
        }
        if (twcid == BMC_WCID || twcid == AWDL_WCID) {            // AWDL unicast data (requested in opAwdlTxRaw)
            txsBmcSeen++;
            if (w[0] & (7u << 16)) awdlTxsErr++; else awdlTxsOk++;
            awdlTxsCnt += (w[5] >> 25) & 0x1f;
            if (((awdlTxsOk + awdlTxsErr) & 7) == 1) {
                char b[80];
                snprintf(b, sizeof(b), "req %u ok %u err %u tries %u", awdlTxsReq, awdlTxsOk, awdlTxsErr, awdlTxsCnt);
                setProperty("MtkAwdlTxAck", b);
            }
            continue;
        }
        if (twcid != AP_WCID) continue;
        txsRecords++;
        memcpy(txsLast, w, sizeof(txsLast));
        uint32_t rate = w[0] & 0x3fff;
        txsMode[(rate >> 6) & 0xf]++;
        txsMcs[rate & 0xf]++;
        txsNss[((rate >> 10) & 0xf) & 3]++;
        txsBw[((w[0] >> 29) & 7) & 3]++;
        if (w[0] & (7u << 16)) txsAckErr++;
        txsPwrSum += (int8_t)(w[1] & 0xff);
        {
            uint32_t tr = (w[5] >> 25) & 0x1f;                     // 0 = not reported, counts as one
            txsTries[tr <= 1 ? 0 : tr == 2 ? 1 : tr == 3 ? 2 : tr < 8 ? 3 : 4]++;
        }
        txsCountSum += (w[5] >> 25) & 0x1f;
        txsDelaySum += w[2] & 0xffff;                              // TXS2 TX_DELAY
        uint32_t seq = w[1] >> 20;                                 // TXS1 SEQNO: does the hardware number frames?
        if (txsRecords > 1) txsSeqSpan = (seq - txsLastSeq) & 0xfff;
        txsLastSeq = seq;
    }
}

// A frame the firmware translated to 802.3. Some APs get this whatever STA_REC_HDR_TRANS says (I-142: every data
// frame of one range extender). On a WPA2 link only what the hardware decrypted with the expected cipher is taken,
// as mt7925_mac_fill_rx does. TID and sequence number come from RXD group 4. The subframes of one A-MSDU share a
// sequence number and a PN, so they pass reorder and the replay check as one unit (mt76_rx_release_burst).
void WTLWireless::rxTranslated(const uint8_t *p, uint32_t len, const uint8_t *f, uint32_t flen, uint32_t rxd1,
                               uint32_t secMode, bool decrypted, bool hasPn, uint64_t pn) {
    bool group = (f[0] & 1) != 0, g4 = (rxd1 & (1u << 19)) && len >= 48;
    uint32_t fmt = le32(p + 16) & 3;                                  // RXD4 payload format: 0 MSDU, 3 first, 2 middle, 1 last
    rxTransLast = secMode | (decrypted ? 0x100u : 0) | (fmt << 12) | (g4 ? 0x10000u : 0) | ((rxd1 & 0xfff) << 20);
    if (!portOpen) { rxTransDrop++; return; }
    if (tgtRsn) {
        uint32_t want = (group && tgtGroup == 2) ? 2u : 4u;
        if (!decrypted || secMode != want) { rxTransUndec++; rxTransDrop++; return; }
    }
    if (f[12] == 0x88 && f[13] == 0x8e) {                             // EAPOL: a rekey, encrypted; never to the front end
        if (tgtRsn && !group && !memcmp(f + 6, tgtBssid, 6)) { rxEapol++; secQueueEapol(f + 14, flen - 14); }
        else rxTransDrop++;
        return;
    }
    if (fmt == 3 && !memcmp(f, kSnap, 6)) { rxTransDrop++; return; }  // forged A-MSDU: an LLC header as destination
    if (!memcmp(f + 6, mac, 6)) { rxOwn++; return; }                  // our broadcast, relayed back by the AP
    int tid = -1, pnSlot = -1;
    uint32_t pnTid = 0;
    uint16_t seq = 0;
    if (g4) {                                                         // frame control, sequence control, QoS control
        uint32_t v0 = le32(p + 32), v2 = le32(p + 40);
        seq = (uint16_t)((v2 & 0xffff) >> 4);
        if ((v0 & 0x8c) == 0x88) {                                    // QoS data
            uint32_t qos = v2 >> 16;
            pnTid = qos & 0x7;
            if (!group && ((qos >> 5) & 3) != 1) {                    // unicast, not no-ack
                tid = qos & 0xf;
                if (tid >= 8 || !rxTid[tid].active) tid = -1;
            }
        }
    } else {
        rxTransNoG4++;
    }
    if (tgtRsn && secMode == 4) {
        if (hasPn && (group || g4)) pnSlot = (group ? 8 : 0) + (int)pnTid;
        else rxNoPn++;                                                // no PN, or a unicast frame with no TID to file it under
    }
    mbuf_t m = rxMbuf(f, f + 6, f + 12, flen - 12);
    if (!m) return;
    rxTransOk++;
    if (fmt) rxTransAmsdu++;
    bool cont = g4 && fmt && fmt != 3 && amsduHead && amsduSeq == seq && amsduTid == tid;
    if (!cont) amsduRelease();                                        // an open burst ends where another frame begins
    if (!fmt || !g4) {
        if (fmt && fmt != 3) pnSlot = -1;                             // the first subframe's PN, and no sequence number to group by
        if (tid >= 0) rxBaReorder((uint8_t)tid, seq, m, pnSlot, pn);
        else inputChecked(m, pnSlot, pn);
        return;
    }
    if (cont) {
        mbuf_setnextpkt(amsduTail, m);
        amsduTail = m;
        if (++amsduCount >= 64) fmt = 1;                              // no A-MSDU is longer; do not let a chain grow
    } else {
        amsduCount = 1;
        amsduHead = amsduTail = m;
        amsduTid = tid;
        amsduSeq = seq;
        amsduPnSlot = pnSlot;
        amsduPn = pn;
        amsduAt = ticks;
    }
    if (fmt == 1) amsduRelease();
}

void WTLWireless::amsduRelease() {
    mbuf_t m = amsduHead;
    if (!m) return;
    amsduHead = amsduTail = nullptr;
    if (amsduTid >= 0 && rxTid[amsduTid].active) rxBaReorder((uint8_t)amsduTid, amsduSeq, m, amsduPnSlot, amsduPn);
    else inputChecked(m, amsduPnSlot, amsduPn);
}

// m may be several packets linked by nextpkt (an A-MSDU burst)
void WTLWireless::freePkts(mbuf_t m) {
    while (m) {
        mbuf_t next = mbuf_nextpkt(m);
        mbuf_setnextpkt(m, nullptr);
        mbuf_freem(m);
        m = next;
    }
}

mbuf_t WTLWireless::rxMbuf(const uint8_t *da, const uint8_t *sa, const uint8_t *typeAndPayload, uint32_t n) {
    if (!fe.rx || !ifEnabled || n < 2 || n > 1502) { rxDropped++; return nullptr; }
    mbuf_t m = fe.rx_alloc(fe.ctx, 12 + n);
    if (!m) { rxDropped++; return nullptr; }
    uint8_t eh[12];
    memcpy(eh, da, 6);
    memcpy(eh + 6, sa, 6);
    if (mbuf_copyback(m, 0, 12, eh, MBUF_DONTWAIT) || mbuf_copyback(m, 12, n, typeAndPayload, MBUF_DONTWAIT)) {
        mbuf_freem(m);
        rxDropped++;
        return nullptr;
    }
    return m;
}

// Hand one Ethernet frame (DA, SA, ethertype + payload) to the network stack; the PN and its replay-counter
// slot travel with the frame through the block-ack reorder buffer and are checked when it is delivered in order
void WTLWireless::deliver(const uint8_t *da, const uint8_t *sa, const uint8_t *typeAndPayload, uint32_t n, int tid,
                      uint16_t seq, int pnSlot, uint64_t pn) {
    mbuf_t m = rxMbuf(da, sa, typeAndPayload, n);
    if (!m) return;
    if (tid >= 0) rxBaReorder((uint8_t)tid, seq, m, pnSlot, pn);
    else inputChecked(m, pnSlot, pn);
}

void WTLWireless::inputChecked(mbuf_t m, int pnSlot, uint64_t pn) {
    if (!pnAccept(pnSlot, pn)) { freePkts(m); return; }
    inputQueue(m);
}

void WTLWireless::inputQueue(mbuf_t m) {
    while (m) {
        mbuf_t next = mbuf_nextpkt(m);
        mbuf_setnextpkt(m, nullptr);
        if (fe.rx) {
            fe.rx(fe.ctx, m);
            rxQueued = true;
            rxPackets++;
        } else {
            mbuf_freem(m);
        }
        m = next;
    }
}

// ---------------------------------------------------------------- link

// From the RX path: the AP deauthenticated or disassociated us. Only a flag; the tick does the teardown and the
// manager rejoins (a firmware command from here would re-dispatch the ring slot being read).
void WTLWireless::linkLost() {
    if (!linkUp && joinState < 3) return;
    deauthPending = true;
}

void WTLWireless::reportLink() {
    if (!fe.link) return;
    bool up = linkUp && portOpen && ifEnabled;
    if (up == linkReported) return;
    linkReported = up;
    fe.link(fe.ctx, up, up ? LINK_SPEED : 0);
}

void WTLWireless::keepalive(bool status) {
    if (!txSlotReady(false)) return;
    uint8_t *f = txData.bufs.va + txData.head * txData.bufSize + 128;
    bzero(f, 24);
    f[0] = 0x48;                                // null data
    f[1] = 0x01;                                // ToDS
    memcpy(f + 4, tgtBssid, 6);
    memcpy(f + 10, mac, 6);
    memcpy(f + 16, tgtBssid, 6);
    txQueue(24, LMAC_AC_BE, 2, 4, RATE_IDX_OFDM12, false, status);
    keepalives++;
}

// Link supervisor (I-096), once a second: MtkSuper.c decides from the counters, this does what it says
void WTLWireless::stallService() {
    if (!super.stall_ms || ticks % 1000) return;
    mtk_super_in in = {};
    in.now_ms = ticks;
    in.link = linkUp && portOpen;
    in.fw_dead = fwDead;
    in.rx_frames = rxFrames;
    in.tx_queued = txQueued;
    in.tx_freed = txFreed;
    in.txs_records = txsRecords;
    in.txs_ack_err = txsAckErr;
    switch (mtk_super_step(&super, &in)) {
    case MTK_SUPER_PROBE:
        keepalive(true);
        break;
    case MTK_SUPER_REJOIN:
        // the AP stopped acknowledging us without a deauth: the same path as a deauth, the manager rejoins
        step("stall: the AP no longer acknowledges frames, rejoining");
        deauthPendingReason = 0;
        deauthPending = true;
        break;
    case MTK_SUPER_RELOAD:
        reload(fwDead ? "firmware unresponsive" : stallFreezeRx ? "test (frozen rx)" : "tx tokens or tx status stopped");
        break;
    default:
        break;
    }
    if (super.probes || super.reloads || super.capped) {
        char s[160];
        snprintf(s, sizeof(s), "probes %u idle-ok %u rejoins %u reloads %u failed %u capped %u last-reload-ms %u", super.probes,
                 super.idle_ok, super.rejoins, super.reloads, stallReloadFails, super.capped, stallLastReloadMs);
        setProperty("MtkStall", s);
    }
}

// Chip reset, firmware reload and rejoin without detaching anything: the front end and its interface stay, the link
// goes down and the connection manager rejoins the wanted network (native: macOS sees a link loss and its join result).
// Runs on the gate from the tick; blocks it for the firmware download (about a second).
int WTLWireless::reload(const char *why) {
    uint64_t t0, t1;
    clock_get_uptime(&t0);
    char pm[200];
    snprintf(pm, sizeof(pm), "%s | tx cpu %u dma %u | rx cpu %u dma %u | mcu rx cpu %u dma %u | seq %u | pci cmd %04x | irq %08x",
             why, rawRead(txData.regs + 8), rawRead(txData.regs + 12), rawRead(rxData.regs + 8), rawRead(rxData.regs + 12),
             rawRead(rxMcu.regs + 8), rawRead(rxMcu.regs + 12), mcuSeq & 0xf, pci->configRead16(kIOPCIConfigCommand),
             irqStatusOr);
    setProperty("MtkStallPostMortem", pm);
    IOLog("WTLWireless: reload: %s\n", pm);
    fwDead = true;                              // the teardown below must not wait 3 s per firmware command
    bool scanWasRunning = scanRunning;
    joinTeardown(0);
    scanRunning = false;
    if (scanWasRunning && feScanDone && fe.ctx) feScanDone(fe.ctx, -1, 0);
    for (uint16_t i = 0; i < txData.n; i++) txBusy[i] = false;
    txInFlight = 0;
    stallFreezeRx = false;
    fwOwn();
    int rc = drvOwn() > 0 ? hwStart() : -4;
    if (rc && rc != -3 && pciFlr()) {
        fwOwn();
        if (drvOwn() > 0) rc = hwStart();
    }
    if (rc) {
        stallReloadFails++;
        step("stall: reload failed, the firmware stays stopped");
        return rc;
    }
    fwDead = false;
    uniCmdTimeouts = 0;
    if (hwInit(true)) {
        stallReloadFails++;
        return -8;
    }
    scanWanted = true;
    cmKick = true;
    rejoinPending = true;
    lastResult = MTK_JOIN_AP_LEFT;
    cmFails = 0;
    rejoinAt = ticks + REJOIN_DELAY_TICKS;
    clock_get_uptime(&t1);
    uint64_t ns;
    absolutetime_to_nanoseconds(t1 - t0, &ns);
    stallLastReloadMs = (uint32_t)(ns / 1000000);
    step("stall: chip reset and firmware reloaded, rejoining");
    return 0;
}

void WTLWireless::timerFired(OSObject *owner, IOTimerEventSource *) {
    WTLWireless *self = OSDynamicCast(WTLWireless, owner);
    if (self) self->tick();
}

void WTLWireless::tick() {
    timer->setTimeoutUS(TICK_US);               // first, so nothing below can stop the clock
    ticks++;
    pollRx();
    uint32_t len = 0;
    const uint8_t *p;
    for (int guard = 0; guard < 64 && (p = rxPoll(rxMcu, &len)); guard++) {
        dispatchRx(p, len);
        rxRelease(rxMcu);
    }
    if (rxQueued && fe.rx_flush) {
        fe.rx_flush(fe.ctx);
        rxQueued = false;
    }
    while (awdlBaDeclTail != awdlBaDeclHead) {                  // ADDBA declines (mtkawdlfix 0x200000), sent like any AWDL frame
        int rc = opAwdlTxRaw(this, awdlBaDeclQ[awdlBaDeclTail], 33, 13);
        awdlBaDeclTail = (uint8_t)((awdlBaDeclTail + 1u) & 3u);
        if (rc == 0) awdlBaDeclSent++; else awdlBaDeclFail++;
        if (awdlBaDeclSent + awdlBaDeclFail <= 4 || ((awdlBaDeclSent + awdlBaDeclFail) & 15) == 0) {
            char b[80];
            snprintf(b, sizeof(b), "sent %u failed %u dropped %u last rc %d", awdlBaDeclSent, awdlBaDeclFail, awdlBaDeclDrop, rc);
            setProperty("MtkAwdlBaDecl", b);
        }
    }
    if (awdlRocActive && awdlRocGranted && awdlPendQ && awdlPendHead != awdlPendTail &&
        (awdlFixMask & MTK_AWDL_FIX_BREAKER) && awdlBrkOpen()) {
        // breaker open: the frames queued for this slot are not sent
        awdlPendBrkDrop += (awdlPendHead + AWDL_PEND_Q - awdlPendTail) % AWDL_PEND_Q;
        awdlPendTail = awdlPendHead;
    }
    // M3: a granted pre-tune ROC is already on the next slot's channel; what waits in awdlPendQ goes when that slot begins
    bool pretuneHold = mtk_awdl_pretune_tx_hold(!(awdlFixMask & MTK_AWDL_FIXOFF_MGMTHOLD), awdlRocActive, awdlRocPretune) != 0;
    if (awdlRocActive && awdlRocGranted && awdlPendQ && !pretuneHold) {
        for (int g = 0; g < 8 && awdlPendHead != awdlPendTail; g++) {
            if (!txSlotReady(false)) break;
            AwdlPendFrame &pf = awdlPendQ[awdlPendTail];
            bool mcast = (pf.bytes[4] & 1) != 0;
            uint8_t ftype = (pf.bytes[0] >> 2) & 0x3;
            memcpy(txData.bufs.va + txData.head * txData.bufSize + 128, pf.bytes, pf.len);
            bool st = !mcast && ftype == 2;
            uint16_t wcid = BMC_WCID;
            if (st && (awdlFixMask & MTK_AWDL_FIX_PEERWCID) && awdlEnsurePeerWcid(pf.bytes + 4)) wcid = AWDL_WCID;
            // Keep small discovery/mDNS/handshake frames (< 400 B) on robust 6 Mb/s; use FW HT rate control for bulk data
            uint8_t rate = (wcid == AWDL_WCID && awdlRateCtrl && pf.len >= 400u) ? 0 : RATE_IDX_OFDM6;
            if (st) awdlTxsReq++;
            txTagAwdl = true;
            txQueue(pf.len, 0x10, ftype, pf.sub, rate, mcast, st, 24, 0, false, wcid);
            awdlPendTail = (awdlPendTail + 1u) % AWDL_PEND_Q;
            awdlTxFrames++;
            if (awdlTxFrames < 16 || (awdlTxFrames & 15) == 0) setNum("MtkAwdlTxFrames", awdlTxFrames);
        }
    }
    if (awdlRocActive && (int32_t)(ticks - awdlRocDeadline) >= 0) awdlRocAbort();
    if (txStalled && !awdlStaTxHeld() && txSlotReady(false)) {
        txStalled = false;
        if (fe.tx_space) fe.tx_space(fe.ctx);
    }
    if (deauthPending) {
        deauthPending = false;
        uint8_t prev = joinState;
        uint32_t m2 = supp.m2;                  // before the teardown clears the supplicant
        bool wasUp = prev == 5;
        bool shortLink = wasUp && ticks - linkUpAt < 10000;
        he160LinkEnded();                       // O5.2a: only on a 160 MHz link (two early losses hold 160 MHz off)
        joinTeardown(0);
        if (!wasUp) {
            // thrown out during the join: a deauth after our message 2 is the wrong-passphrase signature
            joinFailures++;
            cmResult(prev == 4 && m2 ? MTK_JOIN_WRONG_KEY : MTK_JOIN_AP_LEFT);
        } else if (shortLink) {
            joinFailures++;                     // connected, then thrown out within 10 s: back off like a failure
            cmResult(MTK_JOIN_AP_LEFT);
        } else {
            lastResult = MTK_JOIN_AP_LEFT;      // a long link ended: rejoin soon, no backoff
            cmFails = 0;
            rejoinAt = ticks + REJOIN_DELAY_TICKS;
        }
        rejoinPending = true;
        cmKick = true;
        char s[96];
        snprintf(s, sizeof(s), "W6 link lost (deauth / disassoc reason %u in state %u), result %u", deauthPendingReason, prev,
                 lastResult);
        step(s);
    }
    if (he160BcnEvent) he160Service();
    pmfService();
    secService();
    joinService();
    scanService();
    cmService();
    frontEndService();
    stallService();
    if (linkUp && portOpen && ticks - lastTxTick > 10000) keepalive();
    if (ticks % 100 == 0) txSweep();
    baService();
    if (ticks % 10 == 0) rxBaTimeouts();
    if (amsduHead && ticks - amsduAt >= 10) amsduRelease();           // the last subframe never came
    if (ticks % 1000 == 0) bssAge();
    if (regCs.pending && ticks % 100 == 0) countryService();
    txInflightMax = txBaState == 2 ? txCapBa : txCapNoBa;
    if (linkUp && portOpen && htActive && txBaOn && txPackets > 200 && (txBaState == 0 || (txBaState == 1 && txBaRequests < 4)) &&
        (int32_t)(ticks - txBaNextTick) >= 0)
        txBaRequest();
    if (!w6Pass && ifEnabled && rxPackets && txPackets) {
        w6Pass = true;
        step("W6 pass: en1 passing traffic");
    }
    if (ticks % 1000 == 0) {
        // O4: one tick is 1 ms (publishW6 runs every 1000), so the difference is packets per second
        uint32_t dtx = txPackets - ppsPrevTx, drx = rxPackets - ppsPrevRx;
        ppsPrevTx = txPackets;
        ppsPrevRx = rxPackets;
        if (dtx > ppsPeakTx) ppsPeakTx = dtx;
        if (drx > ppsPeakRx) ppsPeakRx = drx;
        publishW6();
    }
}

// M7 O5.2a: our AP announced a channel switch, or its beacon left 160 MHz / our center while we were on it. The firmware
// records describe the old channel and width, so instead of following (and hanging there): leave, hold 160 MHz off for a
// while when the link was 160 MHz, and let the manager (or macOS) rejoin, after a scan, wherever the AP went.
void WTLWireless::he160Service() {
    uint8_t ev = he160BcnEvent;
    he160BcnEvent = 0;
    if (!ev || joinState != 5) return;
    char d[64];
    if (ev == 1) {
        he160CsaSeen++;
        snprintf(d, sizeof(d), "CSA to ch %u in %u beacons", he160CsaCh, he160CsaCount);
    } else {
        snprintf(d, sizeof(d), "beacon now ch %u width code %u", he160CsaCh, he160CsaCount);
    }
    bool was160 = he160Active;
    if (was160) he160Fallback(MTK_160_FB_CSA, d);
    else {
        char s[96];
        snprintf(s, sizeof(s), "channel switch on an 80 MHz link (%s), rejoining", d);
        step(s);
        he160Publish(s);
    }
    // the cache entry follows the AP, so the rejoin goes there. R3 H6: on 6 GHz only to a 6 GHz channel number (an ECSA to
    // another band is left to the scan)
    bool six = tgtSix();
    // ECSA: a channel number alone is ambiguous across bands (5 is a 2.4 GHz and a 6 GHz channel). When the operating class
    // names another band than the link is in, the cache entry stays and the scan finds the AP.
    int csaBand = ev == 1 && he160CsaClass ? mtk_opclass_band(he160CsaClass, nullptr) : 0;
    bool otherBand = csaBand && csaBand != (six ? 3 : (tgtCh > 14 ? 2 : 1));
    if (otherBand) {
        char s[96];
        snprintf(s, sizeof(s), "ECSA operating class %u names another band, rejoin by scan", he160CsaClass);
        step(s);
    }
    if (ev == 1 && he160CsaCh && !otherBand && (!six || mtk_six_valid_ch(he160CsaCh)))
        for (int i = 0; i < nBss; i++)
            if (!memcmp(bss[i].bssid, tgtBssid, 6)) { bss[i].ch = he160CsaCh; break; }
    // R3 H6: the AP is still on the old channel for count beacons; rejoining before it moved finds the old beacon (with the
    // CSA in it) and leaves again. Wait out the count (beacon interval from the cache, at most 3 s) before the rejoin.
    uint32_t wait = REJOIN_DELAY_TICKS;
    if (ev == 1 && he160CsaCount > 1) {
        uint32_t ms = (uint32_t)he160CsaCount * (tgtBcnInt ? tgtBcnInt : 100u) * 1024u / 1000u;
        if (ms > 3000) ms = 3000;
        if (ms + 200 > wait) wait = ms + 200;
    }
    joinTeardown(3);                            // reason 3: leaving
    lastResult = MTK_JOIN_AP_LEFT;
    cmFails = 0;
    rejoinAt = ticks + wait;
    rejoinPending = true;
    scanWanted = true;
    cmKick = true;
}

void WTLWireless::publishW6() {
    setNum("MtkW6Ticks", ticks);
    setNum("MtkW6TxPackets", txPackets);
    setNum("MtkW6TxStall", txStall);
    setNum("MtkW6TxDrop", txDrop);
    setNum("MtkW6TxRingFull", txRingFull);
    setNum("MtkW6TxFreeEvents", txFreeEvents);
    setNum("MtkW6TxFreed", txFreed);
    setNum("MtkW6TxFreeBadVer", txFreeBadVer);
    setNum("MtkW6TxLostFree", txLostFree);
    if (awdlBrkReady) {
        setNum("MtkAwdlTxLost", awdlTxLost);
        setNum("MtkAwdlBreakerOpen", awdlBrk.active);
        setNum("MtkAwdlBreakerBlocked", awdlBrk.blocked_calls);
        setNum("MtkAwdlBreakerPendDrop", awdlPendBrkDrop);
    }
    setNum("MtkW6TxFailed", txFailed);
    setNum("MtkW6TxCapped", txCapped);
    if (awdlTxsReq || txsBmcSeen || txsOtherWcid || txsFmtSkip) {          // item 2: always, not only after the first BMC record
        char a[200];
        snprintf(a, sizeof(a), "req %u bmc-seen %u ok %u err %u tries %u; other-wcid %u (last %u, ackerr %u tries %u rate %x) fmt-skip %u",
                 awdlTxsReq, txsBmcSeen, awdlTxsOk, awdlTxsErr, awdlTxsCnt, txsOtherWcid, txsOtherLast, txsOtherErr, txsOtherTries,
                 txsOtherRate, txsFmtSkip);
        setProperty("MtkAwdlTxStat", a);
    }
    if (awdlPendQ) {
        setNum("MtkAwdlPendPeak", awdlPendPeak);
        if (awdlPendAbortDrop) setNum("MtkAwdlPendAbortDrop", awdlPendAbortDrop);
    }
    if (awdlPeerWcidAdds || awdlPeerWcidFails) {
        char pw[96];
        snprintf(pw, sizeof(pw), "up %u wcid %u adds %u fails %u last_rc %d",
                 awdlPeerWcidUp ? 1u : 0u, (unsigned)AWDL_WCID, awdlPeerWcidAdds, awdlPeerWcidFails, (int)awdlPeerWcidLastRc);
        setProperty("MtkAwdlPeerWcid", pw);
    }
    setNum("MtkW6TxPpsPeak", ppsPeakTx);
    setNum("MtkW6RxPpsPeak", ppsPeakRx);
    setNum("MtkW8AddbaDeclined", addbaDeclined);
    setNum("MtkW8RxAmsdu", rxAmsdu);
    if (txsRecords) {
        char t[224];
        snprintf(t, sizeof(t), "n %u ackerr %u avg_tries x10 %u avg_pwr x10 %d mode %u/%u/%u/%u/%u nss %u/%u mcs0-9 %u/%u/%u/%u/%u/%u/%u/%u/%u/%u bw %u/%u/%u/%u",
                 txsRecords, txsAckErr, txsCountSum * 10 / txsRecords, (int)(txsPwrSum * 10 / (int32_t)txsRecords),
                 txsMode[0], txsMode[1], txsMode[2], txsMode[4], txsMode[8], txsNss[0], txsNss[1],
                 txsMcs[0], txsMcs[1], txsMcs[2], txsMcs[3], txsMcs[4], txsMcs[5], txsMcs[6], txsMcs[7], txsMcs[8], txsMcs[9],
                 txsBw[0], txsBw[1], txsBw[2], txsBw[3]);
        setProperty("MtkW9Txs", t);
        snprintf(t, sizeof(t), "%08x %08x %08x %08x %08x %08x %08x %08x", txsLast[0], txsLast[1], txsLast[2], txsLast[3],
                 txsLast[4], txsLast[5], txsLast[6], txsLast[7]);
        setProperty("MtkW9TxsLast", t);
        if (heArg) {
            snprintf(t, sizeof(t), "he su %u ext %u tb %u mu %u, vht %u ht %u legacy %u, mcs10 %u mcs11 %u", txsMode[8], txsMode[9],
                     txsMode[10], txsMode[11], txsMode[4], txsMode[2] + txsMode[3], txsMode[0] + txsMode[1], txsMcs[10], txsMcs[11]);
            setProperty("MtkHeTxRateMode", t);
        }
        snprintf(t, sizeof(t), "tries 1/2/3/4-7/8+ %u/%u/%u/%u/%u", txsTries[0], txsTries[1], txsTries[2], txsTries[3], txsTries[4]);
        setProperty("MtkW9TxsTries", t);
        setNum("MtkW9TxsAvgDelay", txsDelaySum / txsRecords);
        setNum("MtkW9TxsSeqSpan", txsSeqSpan);
    }
    setNum("MtkW9TxFreeHeaders", tfHeaders);
    setNum("MtkW9TxFreeAttempts", tfAttempts);
    setNum("MtkW9TxFreeStatErr", tfStatErr);
    char b[200];
    snprintf(b, sizeof(b), "rx sessions %u buffered %u dup %u timeout %u bar %u delba %u | tx state %u req %u status %u win %u ssn %u | rc %d",
             baRxSessions, baBuffered, baDup, baTimeoutRelease, barRx, delbaRx, txBaState, txBaRequests, baTxStatus, txBaWin,
             txBaSsn, (int)baLastRc);
    setProperty("MtkW9Ba", b);
    baPublish();
    setNum("MtkW6TxInFlightPeak", txInFlightPeak);
    setNum("MtkW6RxPackets", rxPackets);
    setNum("MtkW6RxBad", rxBad);
    {
        char b[220];
        snprintf(b, sizeof(b), "short %u amsdu-err %u maxlen %u fcs %u off %u trans-err %u hdr<24 %u body<8 %u; awdl rx mgmt %u data %u "
                 "(<300 B %u, <1000 B %u, >=1000 B %u, retry %u) ba-action %u",
                 rxBadWhy[0], rxBadWhy[1], rxBadWhy[2], rxBadWhy[3], rxBadWhy[4], rxBadWhy[5], rxBadWhy[6], rxBadWhy[7], awdlRxMgmt, awdlRxData,
                 awdlRxSz[0], awdlRxSz[1], awdlRxSz[2], awdlRxRetry, awdlRxBaAct);
        setProperty("MtkW6RxBadWhy", b);
    }
    if (awdlRocEvShort || awdlRocEvInact || awdlRocEvTokMis || awdlRocEvOtherTag || awdlRocEvDup) {
        char rb[176];
        snprintf(rb, sizeof(rb), "short %u inact %u tokmis %u; last tok %u want %u tag %u st %u; othertag %u (last %u) dup %u",
                 awdlRocEvShort, awdlRocEvInact, awdlRocEvTokMis,
                 (unsigned)awdlRocEvLastTok, (unsigned)awdlRocEvWantTok,
                 (unsigned)awdlRocEvLastTag, (unsigned)awdlRocEvLastSt,
                 awdlRocEvOtherTag, (unsigned)awdlRocEvOtherTagLast, awdlRocEvDup);
        setProperty("MtkAwdlRocEvDiag", rb);
    }
    if (awdlPretuneTxHeld) setNum("MtkAwdlPretuneTxHeld", awdlPretuneTxHeld);
    if (awdlFcs2g || awdlFcs5g) {
        char fb[180];
        snprintf(fb, sizeof(fb), "2g %u 5g %u big %u; last ch %u len %u prxv %08x/%08x rxd123 %08x/%08x/%08x",
                 awdlFcs2g, awdlFcs5g, awdlFcsBig, (unsigned)(awdlFcsLastCh & 0xffu), awdlFcsLastLen,
                 awdlFcsLastPrxv[0], awdlFcsLastPrxv[1], awdlFcsLastRxd[1], awdlFcsLastRxd[2], awdlFcsLastRxd[3]);
        setProperty("MtkAwdlFcsDiag", fb);
    }
    setNum("MtkW6RxPartial", rxPartial);
    setNum("MtkW6RxTrans", rxTrans);
    char ti[96];
    snprintf(ti, sizeof(ti), "ok %u undecrypted %u amsdu %u nogroup4 %u last %08x", rxTransOk, rxTransUndec, rxTransAmsdu,
             rxTransNoG4, rxTransLast);
    setProperty("MtkW6RxTransInfo", ti);
    setNum("MtkW6RxNonSnap", rxNonSnap);
    setNum("MtkW6RxOwn", rxOwn);
    setNum("MtkW6RxDropped", rxDropped);
    setNum("MtkW6RxFrames", rxFrames);
    if (rxDropOn) {                       // AWDL phase 0: drops by reason, and the first bytes of the newest few (newest = 0)
        setNum("MtkW6RxDropCtrlOther", rxDrop.count[MTK_RXDROP_CTRL_OTHER]);
        setNum("MtkW6RxDropMgmtUnused", rxDrop.count[MTK_RXDROP_MGMT_UNUSED]);
        setNum("MtkW6RxDropDataOtherBss", rxDrop.count[MTK_RXDROP_DATA_OTHER_BSS]);
        setNum("MtkW6RxDropDataNoPayload", rxDrop.count[MTK_RXDROP_DATA_NOPAYLOAD]);
        setNum("MtkW6RxDropDataUnicastOther", rxDrop.count[MTK_RXDROP_DATA_UNICAST_OTHER]);
        for (uint32_t i = 0; i < MTK_RXDROP_RING; i++) {
            char key[24], val[2 + 2 * MTK_RXDROP_BYTES + 8];
            snprintf(key, sizeof(key), "MtkW6RxDropRing%u", i);
            if (mtk_rxdrop_format(&rxDrop, i, val, sizeof(val))) setProperty(key, val);
        }
    }
    setNum("MtkW6Deauths", deauths);
    setNum("MtkW6LastDeauth", lastDeauth);
    setNum("MtkW6Rejoins", rejoins);
    setNum("MtkW6Keepalives", keepalives);
    setNum("MtkW6Link", (linkUp ? 1 : 0) | (ifEnabled ? 2 : 0) | (linkReported ? 4 : 0) | (portOpen ? 8 : 0));
    char s[200];
    size_t k = 0;
    s[0] = 0;
    for (int t = 0; t < 32 && k + 12 < sizeof(s); t++)
        if (rxTypes[t]) k += snprintf(s + k, sizeof(s) - k, "%s%d:%u", k ? " " : "", t, rxTypes[t]);
    setProperty("MtkW6RxTypes", s[0] ? s : "none");
    k = 0;
    s[0] = 0;
    for (int e = 0; e < 256 && k + 12 < sizeof(s); e++)
        if (evCount[e]) k += snprintf(s + k, sizeof(s) - k, "%s%02x:%u", k ? " " : "", e, evCount[e]);
    setProperty("MtkW6EventIds", s[0] ? s : "none");
    // 0.9.0 machines
    snprintf(s, sizeof(s), "scans %u fails %u bss %d running %u wanted %u userpending %u", scans, scanFails, nBss, scanRunning,
             scanWanted, userScanPending);
    setProperty("MtkW1Scan", s);
    snprintf(s, sizeof(s), "state %u joins %u fails %u last %u rejoins %u authtx %u assoctx %u tries %u", joinState, joins,
             joinFailures, lastResult, rejoins, authTx, assocTx, joinTries);
    setProperty("MtkW1Join", s);
    snprintf(s, sizeof(s), "m1 %u m2 %u m3 %u m4 %u g1 %u g2 %u badmic %u replays %u reinst %u pnreplay %u nopn %u icv %u mismatch %u unprot %u portdrop %u trans %u eapol rx %u tx %u qdrop %u installs %u/%u",
             supp.m1, supp.m2, supp.m3, supp.m4, supp.g1, supp.g2, supp.bad_mic, supp.replays, supp.reinstall_skipped, rxPnReplays, rxNoPn,
             rxIcvErr, rxCipherMismatch, rxUnprotDrop, rxPortDrop, rxTransDrop, rxEapol, txEapolCount, eapolQDropped, secInstalls,
             secInstallFails);
    setProperty("MtkW2Sec", s);
    snprintf(s, sizeof(s), "want %u pmk %u autoopen %u (%u ssids) fails %u runs %u switch %u disc %u rejoinpend %u", wantActive, wantHasPmk,
             autoOpen, nAutoOpenSsids, cmFails, cmRuns, switchPending, disconnectPending, rejoinPending);
    setProperty("MtkCm", s);
    snprintf(s, sizeof(s), "indispatch %u timeouts %u fails %u dead %u, status seen %u odd %u refused %u (last cid 0x%02x status 0x%x)",
             uniCmdInDispatch, uniCmdTimeouts, uniCmdFails, fwDead, uniCmdStatusSeen, uniCmdStatusOdd, uniCmdRefused, uniCmdRefusedCid,
             uniCmdRefusedStatus);
    setProperty("MtkW2Cmd", s);
}

// Called at the end of start() once the hardware is ready: the Ethernet front end (medium, interface, link
// down), then the timer, armed whatever the front end did, so the machines and the user client always run
int WTLWireless::netStage() {
    IOWorkLoop *wl = getWorkLoop();
    if (!wl) { step("W6 fail: no work loop"); return -1; }
    timer = IOTimerEventSource::timerEventSource(this, &WTLWireless::timerFired);
    if (!timer || wl->addEventSource(timer) != kIOReturnSuccess) { step("W6 fail: timer"); return -2; }

    if (feNativeWanted) {
        // 0.10.0: WTLWirelessNative matches us (registerService ran in start) and registers through the ops table; the Ethernet
        // front end only starts if it declines (MTK_CORE_FE_DECLINED) or has not registered within the fallback time
        feWantedAt = ticks;
        feFallbackCall = thread_call_allocate(&WTLWireless::feFallbackThread, this);
        setProperty("MtkFrontEndWanted", "native");
        timer->setTimeoutUS(TICK_US);
        step("W6 waiting for the native front end (WTLWirelessNative)");
        return 0;
    }
    int fr = startFrontEnd();
    setNum("MtkW0FrontEnd", (uint32_t)fr);
    timer->setTimeoutUS(TICK_US);
    if (fr) { step("W6 fail: Ethernet front end (WTLWirelessEth) did not start; machines running without it"); return -4; }
    step("W6 interface attached (link down until a network is joined)");
    return 0;
}

constexpr uint32_t FE_FALLBACK_TICKS = 15000;   // 15 s at the 1 ms tick: nothing has claimed the core
constexpr uint32_t FE_CLAIM_TICKS = 90000;      // 90 s once WTLWirelessNative claimed it (its interface start took up to 26 s)

// Tick: while the native front end is wanted and nothing has registered, start the Ethernet one after a decline or
// FE_FALLBACK_TICKS. The start itself runs on its own thread (IONetworkController::start and the interface attach belong
// off the gate, as in the normal path), never from the tick.
void WTLWireless::frontEndService() {
    if (!feNativeWanted || feFallbackDone || fe.rx || !feFallbackCall) return;
    if (!feDeclined && ticks - feWantedAt < (feClaimed ? FE_CLAIM_TICKS : FE_FALLBACK_TICKS)) return;
    feFallbackDone = true;
    setProperty("MtkFrontEndFallback", feDeclined ? "native front end declined, Ethernet front end started"
                                       : feClaimed ? "native front end claimed the core but did not register in 90 s, Ethernet front end started"
                                                   : "native front end did not register in time, Ethernet front end started");
    thread_call_enter(feFallbackCall);
}

void WTLWireless::feFallbackThread(void *owner, void *) {
    WTLWireless *self = static_cast<WTLWireless *>(owner);
    int fr = self->startFrontEnd();
    self->setNum("MtkW0FrontEnd", (uint32_t)fr);
    self->step(fr ? "W6 fail: Ethernet front end (WTLWirelessEth) did not start after the native fallback"
                  : "W6 interface attached by the fallback (link down until a network is joined)");
}

// The front end is a child in the service plane, found by class name so the core needs no WTLWirelessEth header.
// A front end that fails start() stays attached and referenced: IONetworkController::start may already have
// put its command gate on our work loop, so it is never freed while the core runs.
int WTLWireless::startFrontEnd() {
    OSObject *o = OSMetaClass::allocClassWithName("WTLWirelessEth");
    IOService *s = OSDynamicCast(IOService, o);
    if (!s) { OSSafeReleaseNULL(o); return -1; }
    if (!s->init() || !s->attach(this)) { s->release(); return -2; }
    frontEnd = s;
    return s->start(this) ? 0 : -3;
}

// ---------------------------------------------------------------- ops table (MtkCoreApi.h)

IOWorkLoop *WTLWireless::getWorkLoop() const {
    return workLoop;
}

const mtk_core_ops WTLWireless::kOps = {
    MTK_CORE_API_V1, sizeof(mtk_core_ops), &WTLWireless::opSetCallbacks, &WTLWireless::opTx, &WTLWireless::opSetEnabled,
    &WTLWireless::opGetMac, &WTLWireless::opGetLinkInfo,
};

const mtk_core_ops_v2 WTLWireless::kOpsV2 = {
    {MTK_CORE_API_V2, sizeof(mtk_core_ops_v2), &WTLWireless::opSetCallbacks, &WTLWireless::opTx, &WTLWireless::opSetEnabled,
     &WTLWireless::opGetMac, &WTLWireless::opGetLinkInfo},
    &WTLWireless::opScan, &WTLWireless::opResults, &WTLWireless::opJoin, &WTLWireless::opDisconnect, &WTLWireless::opStatus,
};

const mtk_core_ops_v3 WTLWireless::kOpsV3 = {
    {{MTK_CORE_API_V3, sizeof(mtk_core_ops_v3), &WTLWireless::opSetCallbacks, &WTLWireless::opTx, &WTLWireless::opSetEnabled,
      &WTLWireless::opGetMac, &WTLWireless::opGetLinkInfo},
     &WTLWireless::opScan, &WTLWireless::opResults, &WTLWireless::opJoin, &WTLWireless::opDisconnect, &WTLWireless::opStatus},
    &WTLWireless::opSetMode, &WTLWireless::opGetBss, &WTLWireless::opGetChannels, &WTLWireless::opTxBytes,
};

const mtk_core_ops_v4 WTLWireless::kOpsV4 = {
    {{{MTK_CORE_API_V4, sizeof(mtk_core_ops_v4), &WTLWireless::opSetCallbacks, &WTLWireless::opTx, &WTLWireless::opSetEnabled,
       &WTLWireless::opGetMac, &WTLWireless::opGetLinkInfo},
      &WTLWireless::opScan, &WTLWireless::opResults, &WTLWireless::opJoin, &WTLWireless::opDisconnect, &WTLWireless::opStatus},
     &WTLWireless::opSetMode, &WTLWireless::opGetBss, &WTLWireless::opGetChannels, &WTLWireless::opTxBytes},
    &WTLWireless::opSetMac,
};

const mtk_core_ops_v5 WTLWireless::kOpsV5 = {
    {{{{MTK_CORE_API_V5, sizeof(mtk_core_ops_v5), &WTLWireless::opSetCallbacks, &WTLWireless::opTx, &WTLWireless::opSetEnabled,
        &WTLWireless::opGetMac, &WTLWireless::opGetLinkInfo},
       &WTLWireless::opScan, &WTLWireless::opResults, &WTLWireless::opJoin, &WTLWireless::opDisconnect, &WTLWireless::opStatus},
      &WTLWireless::opSetMode, &WTLWireless::opGetBss, &WTLWireless::opGetChannels, &WTLWireless::opTxBytes},
     &WTLWireless::opSetMac},
    &WTLWireless::opGetRateInfo, &WTLWireless::opSetCountry,
};

const mtk_core_ops_v6 WTLWireless::kOpsV6 = {
    {{{{{MTK_CORE_API_V6, sizeof(mtk_core_ops_v6), &WTLWireless::opSetCallbacks, &WTLWireless::opTx, &WTLWireless::opSetEnabled,
         &WTLWireless::opGetMac, &WTLWireless::opGetLinkInfo},
        &WTLWireless::opScan, &WTLWireless::opResults, &WTLWireless::opJoin, &WTLWireless::opDisconnect, &WTLWireless::opStatus},
       &WTLWireless::opSetMode, &WTLWireless::opGetBss, &WTLWireless::opGetChannels, &WTLWireless::opTxBytes},
      &WTLWireless::opSetMac},
     &WTLWireless::opGetRateInfo, &WTLWireless::opSetCountry},
    &WTLWireless::opGetChipInfo, &WTLWireless::opGetChannels2, &WTLWireless::opGetLinkChan,
};

const mtk_core_ops_v7 WTLWireless::kOpsV7 = {
    {{{{{{MTK_CORE_API_V7, sizeof(mtk_core_ops_v7), &WTLWireless::opSetCallbacks, &WTLWireless::opTx, &WTLWireless::opSetEnabled,
          &WTLWireless::opGetMac, &WTLWireless::opGetLinkInfo},
         &WTLWireless::opScan, &WTLWireless::opResults, &WTLWireless::opJoin, &WTLWireless::opDisconnect, &WTLWireless::opStatus},
        &WTLWireless::opSetMode, &WTLWireless::opGetBss, &WTLWireless::opGetChannels, &WTLWireless::opTxBytes},
       &WTLWireless::opSetMac},
      &WTLWireless::opGetRateInfo, &WTLWireless::opSetCountry},
     &WTLWireless::opGetChipInfo, &WTLWireless::opGetChannels2, &WTLWireless::opGetLinkChan},
    &WTLWireless::opAwdlSetRxCb, &WTLWireless::opAwdlSetRxFilter, &WTLWireless::opAwdlRoc, &WTLWireless::opAwdlTxRaw,
    &WTLWireless::opAwdlSetOwnMac, &WTLWireless::opAwdlRxAge, &WTLWireless::opAwdlGetTsf,
};

// M7 6G: v7 + get_sixg; mtk_bss_info.band and get_link_chan's MTK_CHAN_6G are valid from here on
const mtk_core_ops_v8 WTLWireless::kOpsV8 = {
    {{{{{{{MTK_CORE_API_V8, sizeof(mtk_core_ops_v8), &WTLWireless::opSetCallbacks, &WTLWireless::opTx, &WTLWireless::opSetEnabled,
           &WTLWireless::opGetMac, &WTLWireless::opGetLinkInfo},
          &WTLWireless::opScan, &WTLWireless::opResults, &WTLWireless::opJoin, &WTLWireless::opDisconnect, &WTLWireless::opStatus},
         &WTLWireless::opSetMode, &WTLWireless::opGetBss, &WTLWireless::opGetChannels, &WTLWireless::opTxBytes},
        &WTLWireless::opSetMac},
       &WTLWireless::opGetRateInfo, &WTLWireless::opSetCountry},
      &WTLWireless::opGetChipInfo, &WTLWireless::opGetChannels2, &WTLWireless::opGetLinkChan},
     &WTLWireless::opAwdlSetRxCb, &WTLWireless::opAwdlSetRxFilter, &WTLWireless::opAwdlRoc, &WTLWireless::opAwdlTxRaw,
     &WTLWireless::opAwdlSetOwnMac, &WTLWireless::opAwdlRxAge, &WTLWireless::opAwdlGetTsf},
    &WTLWireless::opGetSixg,
};

// Second own address for awdl0 (mt76_connac_mcu_uni_add_dev for another vif: omac_idx 1). Only DEV_INFO: the MAC
// then answers unicast to it with an ACK; frames still reach us through the AWDL BSSID path.
int WTLWireless::awdlDevInfo(bool enable) {
    uint8_t dev[16] = {};
    dev[0] = 1;                 // omac_idx (station = 0)
    dev[1] = bandIdx();
    put16(dev + 4, 0);          // DEV_INFO_ACTIVE
    put16(dev + 6, 12);
    dev[8] = enable ? 1 : 0;
    dev[9] = 0;
    memcpy(dev + 10, awdlOwnMac, 6);
    return uniCmd(0x01 /* UNI_DEV_INFO_UPDATE */, dev, sizeof(dev), false, nullptr, 0, nullptr);
}

int WTLWireless::opAwdlSetOwnMac(void *core, const uint8_t mac[6]) {
    WTLWireless *d = (WTLWireless *)core;
    if (!d) return -1;
    if (d->fwDead) return -2;
    uint32_t fix = d->awdlFixMask;
    if (!d->awdlBootArgsRead) PE_parse_boot_argn("mtkawdlfix", &fix, sizeof(fix));   // bound before the first TX/ROC
    if (!(fix & 0x800u)) mac = nullptr;
    int rc = 0;
    if (d->awdlOwnMacOn && (!mac || memcmp(mac, d->awdlOwnMac, 6) != 0)) {
        rc = d->awdlDevInfo(false);
        d->awdlOwnMacOn = false;
    }
    if (mac && !d->awdlOwnMacOn) {
        memcpy(d->awdlOwnMac, mac, 6);
        rc = d->awdlDevInfo(true);
        d->awdlOwnMacOn = rc == 0;
    }
    d->setNum("MtkAwdlOwnMac", d->awdlOwnMacOn ? 1u : 0u);
    d->setNum("MtkAwdlOwnMacRc", (uint32_t)rc);
    return rc;
}

int WTLWireless::opAwdlSetRxCb(void *core, mtk_awdl_rx_cb cb, void *ctx, const uint8_t bssid[6]) {
    WTLWireless *d = (WTLWireless *)core;
    if (!d) return -1;
    d->awdlRxCb = cb;
    d->awdlRxCtx = cb ? ctx : nullptr;
    if (bssid) memcpy(d->awdlBssid, bssid, 6);
    if (cb) {
        if (!d->awdlPendQ) {
            d->awdlPendQ = (AwdlPendFrame *)IOMalloc(sizeof(AwdlPendFrame) * AWDL_PEND_Q);
            d->awdlPendHead = d->awdlPendTail = 0;
        }
    } else {
        if (d->awdlRocActive) d->awdlRocAbort();
        d->awdlResetPeerWcid();
        d->awdlPendHead = d->awdlPendTail = 0;
        if (d->awdlPendQ) {
            IOFree(d->awdlPendQ, sizeof(AwdlPendFrame) * AWDL_PEND_Q);
            d->awdlPendQ = nullptr;
        }
    }
    return 0;
}

// Mirrors mt7925-monitor-fix.patch (M2): clear MT_WF_RFCR_DROP_A3_MAC | A3_BSSID | A2_BSSID | OTHER_BEACON |
// OTHER_BSS | OTHER_UC (bits 8-11, 17, 18 = 0x00060f00) via UNI_BAND_CONFIG (0x08), tag 0x0c (SET_MAC80211_RX_FILTER),
// mode 1 = bitmap update, bit_op BIT(1) = MT7925_FIF_BIT_CLR (mt7925_mcu_set_rxfilter). The bitmap is in RFCR bit
// positions (mt7925_mcu_set_beacon_filter uses it with MT_WF_RFCR_DROP_OTHER_BEACON).
namespace {
constexpr uint32_t kRfcrBand0 = 0x820e5000u;                // MT_WF_RFCR(0)
constexpr uint32_t kAwdlDropMask = (1u << 8) | (1u << 9) | (1u << 10) | (1u << 11) | (1u << 17) | (1u << 18);
// The station's filter flags since W4 (MtkScan.cpp hwInit, Linux configure_filter): FILTER_ENABLE | FILTER_OTHER_BSS.
// The AWDL enable sends the same; the restore sends it again, so FIF_OTHER_BSS is back at the station baseline.
constexpr uint32_t kStaRxFif = (1u << 31) | (1u << 6);

void rxFilterReq(uint8_t (&flt)[72], uint8_t mode, uint32_t fif, uint32_t bitmap, uint8_t bitOp) {
    bzero(flt, sizeof(flt));
    flt[4] = 0x0c; flt[5] = 0x00;              // UNI_BAND_CONFIG_SET_MAC80211_RX_FILTER
    flt[6] = 68;   flt[7] = 0x00;
    flt[8] = mode;                              // 0 = take fif, 1 = bitmap update
    memcpy(flt + 12, &fif, 4);
    memcpy(flt + 16, &bitmap, 4);
    flt[20] = bitOp;                            // BIT(0) = MT7925_FIF_BIT_SET, BIT(1) = MT7925_FIF_BIT_CLR
}
} // namespace

void WTLWireless::awdlReadBootArgs() {
    if (awdlBootArgsRead) return;
    awdlBootArgsRead = true;
    uint32_t v = 1;
    if (PE_parse_boot_argn("mtkawdlroc", &v, sizeof(v))) awdlRocAllowed = (v != 0);
    v = 1;
    if (PE_parse_boot_argn("mtkawdltx", &v, sizeof(v))) awdlTxAllowed = (v != 0);
    v = 1;
    if (PE_parse_boot_argn("mtkawdlsniff", &v, sizeof(v))) awdlSniffAllowed = (v != 0);
    v = MTK_AWDL_FIX_ALL;
    if (PE_parse_boot_argn("mtkawdlfix", &v, sizeof(v))) awdlFixMask = v;
    setNum("MtkAwdlFix", awdlFixMask);
    v = 0;
    if (PE_parse_boot_argn("mtkawdlrocst", &v, sizeof(v))) awdlRocStatusCheck = v != 0;   // item 1, default off
    v = 20;
    if (PE_parse_boot_argn("mtkawdlbw", &v, sizeof(v)) && (v == 20 || v == 80)) awdlRocBw = v;
    if (awdlRocBw != 20) setNum("MtkAwdlRocBw", awdlRocBw);
    v = 0;
    if (PE_parse_boot_argn("mtkawdlrate", &v, sizeof(v))) awdlRateCtrl = (v != 0);
    if (awdlRateCtrl) setNum("MtkAwdlRateCtrl", 1);
    v = 0;
    if (PE_parse_boot_argn("mtkawdlk3src", &v, sizeof(v)) && v <= 2) awdlK3Src = v;   // K3 age source (Track G)
    if (awdlFixMask & MTK_AWDL_FIX_HWTSF) setNum("MtkAwdlK3Src", awdlK3Src);
}

// Clear the AWDL drop bits (mode 0 baseline first, then the bitmap clear). reapply: after a join, bssInfo/hwPrep may
// have set drop bits again; the RFCR saved at the enable stays the one to restore.
int WTLWireless::awdlRxFilterApply(bool reapply) {
    uint8_t flt[72];
    rxFilterReq(flt, 0, kStaRxFif, 0, 0);
    int rc = uniCmd(0x08, flt, sizeof(flt), false, nullptr, 0, nullptr);
    if (rc != 0) return rc;
    rxFilterReq(flt, 1, 0, kAwdlDropMask, 1u << 1);
    rc = uniCmd(0x08, flt, sizeof(flt), false, nullptr, 0, nullptr);
    uint32_t now = rr(kRfcrBand0);
    setNum("MtkAwdlRfcr", now);
    if (reapply) {
        awdlRfcrReapplies++;
        setNum("MtkAwdlRfcrReapplies", awdlRfcrReapplies);
    }
    return rc;
}

int WTLWireless::opAwdlSetRxFilter(void *core, int enable) {
    WTLWireless *d = (WTLWireless *)core;
    if (!d || d->fwDead) return -2;
    d->awdlReadBootArgs();
    if (!(d->awdlFixMask & MTK_AWDL_FIX_RFCR)) {
        // ---- previous behaviour (mtkawdlfix without 0x8000) ----
        uint8_t flt[72];
        if (enable) {
            if (!d->awdlRfcrSaved) {
                d->awdlSavedRfcr = d->rr(kRfcrBand0);
                d->awdlRfcrSaved = true;
            }
            rxFilterReq(flt, 0, kStaRxFif, 0, 0);
            int rc = d->uniCmd(0x08, flt, sizeof(flt), false, nullptr, 0, nullptr);
            if (rc != 0) return rc;
            rxFilterReq(flt, 1, 0, kAwdlDropMask, 1u << 1);
            return d->uniCmd(0x08, flt, sizeof(flt), false, nullptr, 0, nullptr);
        }
        uint32_t restore = d->awdlRfcrSaved ? (d->awdlSavedRfcr & kAwdlDropMask) : kAwdlDropMask;
        if (restore) {
            rxFilterReq(flt, 1, 0, restore, 1u << 0);
            return d->uniCmd(0x08, flt, sizeof(flt), false, nullptr, 0, nullptr);
        }
        return 0;
    }
    if (enable) {
        // Read the station's RFCR before the first change since the last disable, so the restore puts back the drop
        // bits of the current station state (not of an older enable)
        if (!d->awdlRxFilterOn) {
            d->awdlSavedRfcr = d->rr(kRfcrBand0);
            d->awdlRfcrSaved = true;
            d->setNum("MtkAwdlRfcrSaved", d->awdlSavedRfcr);
        }
        int rc = d->awdlRxFilterApply(false);
        if (rc == 0) {
            d->awdlRxFilterOn = true;
            d->awdlFilterJoinGen = d->joins;
        }
        return rc;
    }
    // Disable: station baseline flags, then set exactly the drop bits that were set before the enable. Bits that were
    // clear stay clear; without a saved RFCR (disable without enable) nothing is touched.
    d->awdlRxFilterOn = false;
    if (!d->awdlRfcrSaved) return 0;
    d->awdlRfcrSaved = false;
    uint8_t flt[72];
    rxFilterReq(flt, 0, kStaRxFif, 0, 0);
    int rc = d->uniCmd(0x08, flt, sizeof(flt), false, nullptr, 0, nullptr);
    uint32_t restore = d->awdlSavedRfcr & kAwdlDropMask;
    if (rc == 0 && restore) {
        rxFilterReq(flt, 1, 0, restore, 1u << 0);
        rc = d->uniCmd(0x08, flt, sizeof(flt), false, nullptr, 0, nullptr);
    }
    uint32_t now = d->rr(kRfcrBand0);
    d->setNum("MtkAwdlRfcr", now);
    // 0 = the drop bits are back as saved; else the bits that differ (the firmware may have changed others meanwhile)
    d->setNum("MtkAwdlRfcrRestoreDiff", (now ^ d->awdlSavedRfcr) & kAwdlDropMask);
    d->setNum("MtkAwdlRfcrRestoreRc", (uint64_t)(uint32_t)rc);
    return rc;
}

// joinUp: a (re)join ran bssInfo/hwPrep, which can set RFCR drop bits again; put the AWDL filter back right away,
// independent of ROC (mtkawdlroc=0 never reached the re-apply in opAwdlRoc)
void WTLWireless::awdlRxFilterOnJoin() {
    if (!awdlRxFilterOn || fwDead || !(awdlFixMask & MTK_AWDL_FIX_RFCR)) return;
    awdlFilterJoinGen = joins;
    awdlRxFilterApply(true);
}

// K2 stage 1: AWDL without an association still sends through BSS 0 / BMC_WCID with the fixed-rate table. Before the
// first join these do not exist; build the state a joinTeardown leaves behind: rate table + WTBL admission (hwPrep)
// and BSS_INFO with conn_state disconnected (bssInfo(false)). A later joinStart sends both again for the AP.
// LPON TSF of band 0 / HW BSSID 0 (the station): TCR SW_MODE = read latches the counter into UTTR0/1
// (MT_LPON_TCR(0, 0) 0x820eb0a8). Where UTTR sits depends on the MAC generation: mt792x_regs.h (connac2, mt7921) has
// 0x080/0x084, the connac3 MACs (mt7996/regs.h, mt7915 regs for mt7916) have 0x360/0x364. The mt7925 is connac3 (RXD
// group bits 16..20) and the 0x080 pair read 0 on every frame in Slot 4b (2026-12-05), so 0x360 is read first and 0x080
// only when that is 0. 1 us per count.
uint64_t WTLWireless::lponTsf() {
    rmw(0x820eb0a8u, 0x3u, 0x3u);
    uint32_t lo = rr(0x820eb360u), hi = rr(0x820eb364u);
    lponSrc = 3;
    if (!lo && !hi) {
        lo = rr(0x820eb080u);
        hi = rr(0x820eb084u);
        lponSrc = (lo || hi) ? 1 : 0;
    }
    return (uint64_t)hi << 32 | lo;
}

// Age of the frame in this RX buffer. RXD group 2 DW0 is the RX timestamp (mt7925/mac.c mt7925_mac_fill_rx: after the
// 8-DW base, group 4 and group 1 (4 DW each); status->timestamp with RX_FLAG_MACTIME_START, 1 us). Two ways to age it:
//  - LPON: the band 0 / HW BSSID 0 TSF read now minus the timestamp. Slot 4 (2026-12-05, no STA) showed this gives
//    -67 s .. -113 s: the read is not the counter the RXD is stamped with (or a stale latch), see MtkAwdlLponOddRate.
//  - calibrated (Track G): the timestamp against the host clock, mtk_awdl_rxcal (MtkAwdlLink.h): wrap-safe, no
//    assumption which TSF stamps the RXD, only that it counts 1 us.
// mtkawdlk3src: 0 auto (LPON when plausible, else calibrated), 1 LPON only (the a91a4f7 behaviour), 2 calibrated only.
uint32_t WTLWireless::awdlRxAgeOf(const uint8_t *p, uint32_t len, uint32_t rxd1) {
    if (!(rxd1 & (1u << 17))) {
        awdlRxNoG2++;
        if (awdlRxNoG2 == 1 || (awdlRxNoG2 & 255) == 0) setNum("MtkAwdlRxAgeNoGroup2", awdlRxNoG2);
        return MTK_AWDL_AGE_NONE;
    }
    uint32_t g2 = 32u + ((rxd1 & (1u << 19)) ? 16u : 0u) + ((rxd1 & (1u << 16)) ? 16u : 0u);
    if (g2 + 4u > len) return MTK_AWDL_AGE_NONE;
    awdlRxG2++;
    uint32_t ts = le32(p + g2);
    uint32_t band = (rxd1 >> 27) & 3u;                                // MT_RXD1_NORMAL_BAND_IDX (connac3)
    uint64_t upAbs = 0, ns = 0;
    clock_get_uptime(&upAbs);
    absolutetime_to_nanoseconds(upAbs, &ns);
    uint32_t host = (uint32_t)(ns / 1000u);
    // LPON only for band 0: the band 1 block (0x820fb000) may be powered down on this single-band setup
    uint32_t now = 0, lAge = MTK_AWDL_AGE_NONE;
    if (band == 0) {
        now = (uint32_t)lponTsf();
        lAge = mtk_awdl_rx_age(now, ts, 100000u);                     // > 100 ms or negative: not a reception time
        awdlLponLastD = (int32_t)(now - ts);
        // does the value read advance with the host clock? (a stale latch would not)
        if (awdlLponPrevValid) {
            uint32_t dh = host - awdlLponPrevHost, dl = now - awdlLponPrev;
            if (dh >= 1000u && dh < 0x40000000u && (dl < dh / 2u || dl > dh * 2u)) {
                awdlLponOddRate++;
                if (awdlLponOddRate == 1 || (awdlLponOddRate & 63) == 0) setNum("MtkAwdlLponOddRate", awdlLponOddRate);
            }
        }
        awdlLponPrev = now;
        awdlLponPrevHost = host;
        awdlLponPrevValid = true;
    } else {
        awdlRxBandNot0++;
        if (awdlRxBandNot0 == 1 || (awdlRxBandNot0 & 63) == 0) setNum("MtkAwdlRxBandNot0", awdlRxBandNot0);
    }
    uint32_t cAge = mtk_awdl_rxcal_age(&awdlRxCal, ts, host, 100000u, 200u);

    if (lAge == MTK_AWDL_AGE_NONE) {
        awdlRxAgeBad++;
        if (awdlRxAgeBad == 1 || (awdlRxAgeBad & 63) == 0) {
            setNum("MtkAwdlRxAgeBad", awdlRxAgeBad);
            setNum("MtkAwdlRxAgeBadRaw", now - ts);                   // 32-bit: ioreg shows it sign-extended
        }
    } else {
        awdlRxAgeOk++;
        if (lAge > awdlRxAgeMax) awdlRxAgeMax = lAge;
        if (awdlRxAgeOk < 16 || (awdlRxAgeOk & 63) == 0) {
            setNum("MtkAwdlRxAgeOk", awdlRxAgeOk);
            setNum("MtkAwdlRxAgeLastUs", lAge);
            setNum("MtkAwdlRxAgeMaxUs", awdlRxAgeMax);
        }
    }
    uint32_t age = MTK_AWDL_AGE_NONE;
    char src = '-';
    if (awdlK3Src != 2 && lAge != MTK_AWDL_AGE_NONE) { age = lAge; src = 'L'; }
    else if (awdlK3Src != 1 && cAge != MTK_AWDL_AGE_NONE) {
        age = cAge;
        src = 'C';
        awdlRxAgeCal++;
        if (cAge > awdlRxAgeCalMax) awdlRxAgeCalMax = cAge;
        if (awdlRxAgeCal < 16 || (awdlRxAgeCal & 63) == 0) {
            setNum("MtkAwdlRxAgeCal", awdlRxAgeCal);
            setNum("MtkAwdlRxAgeCalLastUs", cAge);
            setNum("MtkAwdlRxAgeCalMaxUs", awdlRxAgeCalMax);
        }
    }
    // raw values for the card test: signed differences as text (ioreg shows 32-bit numbers sign-extended to 64)
    if (awdlRxG2 <= 4 || (awdlRxG2 & 31) == 0) {
        uint32_t w1 = g2 + 8u <= len ? le32(p + g2 + 4u) : 0, w2 = g2 + 12u <= len ? le32(p + g2 + 8u) : 0,
                 w3 = g2 + 16u <= len ? le32(p + g2 + 12u) : 0;
        // which UTTR pair carried the value (3 = 0x360, 1 = 0x080, 0 = both 0), plus the other pair and the free-run
        // counter FRCR (connac3 0x37c) as raw words, so one card run shows which register follows the RXD clock
        uint32_t u80 = 0, u360 = 0, frcr = 0;
        if (band == 0) { u360 = rr(0x820eb360u); u80 = rr(0x820eb080u); frcr = rr(0x820eb37cu); }
        char d[256];
        snprintf(d, sizeof(d), "n=%u band=%u ts=%08x g2w123=%08x/%08x/%08x lpon=%08x(%u) u360=%08x u80=%08x frcr=%08x "
                 "host=%08x lpon-ts=%d cal=%s age=%u src=%c seeds=%u jumps=%u ppm=%d odd=%u",
                 awdlRxG2, band, ts, w1, w2, w3, now, (unsigned)lponSrc, u360, u80, frcr, host, (int)awdlLponLastD,
                 awdlRxCal.settled ? "settled" : "learning", age == MTK_AWDL_AGE_NONE ? 0u : age, src,
                 awdlRxCal.seeds, awdlRxCal.jumps, (int)mtk_awdl_rxcal_ppm(&awdlRxCal), awdlLponOddRate);
        setProperty("MtkAwdlRxK3Diag", d);
        setNum("MtkAwdlRxCalSeeds", awdlRxCal.seeds);
        setNum("MtkAwdlRxCalJumps", awdlRxCal.jumps);
    }
    return age;
}

uint32_t WTLWireless::opAwdlRxAge(void *core) {
    WTLWireless *d = (WTLWireless *)core;
    return d ? d->awdlRxAge : MTK_AWDL_AGE_NONE;
}

int WTLWireless::opAwdlGetTsf(void *core, uint64_t *tsf) {
    WTLWireless *d = (WTLWireless *)core;
    if (!d || !tsf || d->fwDead) return -2;
    *tsf = d->lponTsf();
    return 0;
}

bool WTLWireless::awdlBaseEnsure() {
    if (awdlBaseUp) return true;
    if (fwDead || joinState != 0) return false;
    hwPrep();
    int rc = bssInfo(false);
    awdlBaseUp = rc == 0;
    awdlBaseBuilds++;
    setNum("MtkAwdlBaseRc", (uint64_t)(uint32_t)rc);
    setNum("MtkAwdlBaseBuilds", awdlBaseBuilds);
    return awdlBaseUp;
}

void WTLWireless::awdlSetSniffer(bool enable) {
    if (!awdlSniffAllowed || fwDead || enable == awdlSniffOn) return;
    // MCU_UNI_CMD_SNIFFER (0x24), tag 0 = UNI_SNIFFER_ENABLE, len 8 (mt7925_mcu_set_sniffer)
    uint8_t req[4 + 8] = {};
    req[4] = 0; req[5] = 0;                     // UNI_SNIFFER_ENABLE (0)
    req[6] = 8; req[7] = 0;                     // len = 8
    req[8] = enable ? 1 : 0;
    int rc = uniCmd(0x24, req, sizeof(req), false, nullptr, 0, nullptr);
    if (!awdlSniffLogged) {
        awdlSniffLogged = true;
        setNum("MtkAwdlSniffRc", (uint64_t)(uint32_t)rc);
    }
    if (rc == 0) awdlSniffOn = enable;
}

void WTLWireless::awdlResetPeerWcid() {
    if (!awdlPeerWcidUp) return;
    awdlPeerWcidUp = false;
    if (fwDead) return;
    uint8_t msg[8 + 20] = {};
    msg[0] = 0;                                 // BSS_IDX 0
    msg[1] = AWDL_WCID & 0xff;
    msg[4] = 1;                                 // is_tlv_append
    msg[6] = AWDL_WCID >> 8;
    uint8_t *b = msg + 8;
    put16(b + 0, 0);                            // STA_REC_BASIC
    put16(b + 2, 20);
    put32(b + 4, 0x10002);                      // CONNECTION_INFRA_AP
    b[8] = 0;                                   // CONN_STATE_DISCONNECT
    b[9] = 0;                                   // non-QoS
    memcpy(b + 12, awdlPeerWcidMac, 6);
    put16(b + 18, 1);                           // EXTRA_INFO_VER
    uniCmd(0x03 /* UNI_STA_REC_UPDATE */, msg, sizeof(msg), false, nullptr, 0, nullptr);
}

bool WTLWireless::awdlEnsurePeerWcid(const uint8_t peerMac[6]) {
    if (fwDead || !peerMac || (peerMac[0] & 1)) return false;
    if (awdlPeerWcidUp && memcmp(awdlPeerWcidMac, peerMac, 6) == 0) return true;
    constexpr uint32_t WTBL_UPDATE = 0x820d4380u;
    if (!awdlPeerWcidUp) {
        rmw(WTBL_UPDATE, 0xfff | (1u << 14), AWDL_WCID | (1u << 14));
        pollMsec(WTBL_UPDATE, 1u << 31, 0, 50, 1);
    }
    uint8_t msg[8 + 20 + 12 + 8 + 16 + 16 + 8] = {};
    uint32_t n = 8;
    msg[0] = 0;                                 // BSS_IDX 0
    msg[1] = AWDL_WCID & 0xff;
    msg[4] = 1;                                 // is_tlv_append
    msg[6] = AWDL_WCID >> 8;
    auto addTlv = [&](uint16_t tag, uint16_t len) -> uint8_t * {
        uint8_t *t = msg + n;
        put16(t, tag);
        put16(t + 2, len);
        n += len;
        put16(msg + 2, (uint16_t)(le16(msg + 2) + 1));
        return t;
    };
    uint8_t *b = addTlv(0, 20);                 // STA_REC_BASIC
    put32(b + 4, 0x10002);                      // CONNECTION_INFRA_AP
    b[8] = 2;                                   // CONN_STATE_PORT_SECURE
    b[9] = 0;                                   // non-QoS (opAwdlTxRaw sends subtype 0)
    put16(b + 10, AWDL_WCID);                   // aid
    memcpy(b + 12, peerMac, 6);
    put16(b + 18, awdlPeerWcidUp ? 1 : 3);      // EXTRA_INFO_VER | NEW
    uint8_t *p = addTlv(0x15, 12);              // STA_REC_PHY
    put16(p + 4, 0x0015);                       // basic OFDM 6/12/24
    p[6] = awdlRateCtrl ? (uint8_t)((1u << 3) | (1u << 4)) : (uint8_t)(1u << 3);   // OFDM (+ HT when mtkawdlrate=1)
    if (awdlRateCtrl) {
        uint8_t *ht = addTlv(9, 8);             // STA_REC_HT: 20 MHz, LDPC, SGI20, RX STBC 1SS (matches CAPS20 0x012d)
        put16(ht + 4, 0x012du);
    }
    uint8_t *ra = addTlv(1, 16);                // STA_REC_RA
    put16(ra + 4, (uint16_t)(0xffu << 6));      // RA_LEGACY_OFDM
    if (awdlRateCtrl) { ra[6] = 0xff; ra[7] = 0xff; }   // HT MCS 0-15 (2SS, 20 MHz)
    uint8_t *st = addTlv(7, 16);                // STA_REC_STATE (v2)
    st[4] = 2;                                  // STA_STATE_ASSOC
    uint8_t *h = addTlv(0x2b, 8);               // STA_REC_HDR_TRANS: keep raw 802.11 RX (no 802.3 translation)
    h[6] = 1;                                   // dis_rx_hdr_tran = 1
    int rc = uniCmd(0x03 /* UNI_STA_REC_UPDATE */, msg, n, false, nullptr, 0, nullptr);
    awdlPeerWcidLastRc = rc;
    if (rc == 0) {
        memcpy(awdlPeerWcidMac, peerMac, 6);
        awdlPeerWcidUp = true;
        awdlPeerWcidAdds++;
    } else {
        awdlPeerWcidFails++;
    }
    return rc == 0;
}

void WTLWireless::awdlRocAbort() {
    if (!awdlRocActive) return;
    awdlRocActive = false;
    awdlRocGranted = false;
    awdlRocPretune = false;
    awdlRocCh = 0;
    if (awdlPendQ && awdlPendHead != awdlPendTail) {
        awdlPendAbortDrop += (awdlPendHead + AWDL_PEND_Q - awdlPendTail) % AWDL_PEND_Q;
        awdlPendTail = awdlPendHead;            // never leak frames from an aborted channel into the next ROC
    }
    if (fwDead) { awdlSniffOn = false; return; }
    awdlSetSniffer(false);
    uint8_t req[4 + 12] = {};
    uint8_t *t = req + 4;
    t[0] = 1; t[1] = 0;                         // UNI_ROC_ABORT
    t[2] = 12; t[3] = 0;
    t[4] = 0;                                   // BSS_IDX 0
    t[5] = awdlRocTok;
    t[6] = 0xff;                                // dbdcband auto
    uniCmd(0x27, req, sizeof(req), false, nullptr, 0, nullptr);
    awdlRocAborts++;
    if (awdlRocAborts == 1 || (awdlRocAborts & 15) == 0) setNum("MtkAwdlRocAborts", awdlRocAborts);
}

int WTLWireless::opAwdlRoc(void *core, uint16_t channel, uint32_t duration_ms) {
    WTLWireless *d = (WTLWireless *)core;
    if (!d || d->fwDead) return -2;
    bool pretune = (duration_ms & MTK_AWDL_ROC_PRETUNE_FLAG) != 0;
    if (duration_ms & MTK_AWDL_ROC_QUERY_FLAG)   // M2: no request, only "is the ROC on channel granted?" (1 yes, 0 no)
        return (d->awdlRocActive && d->awdlRocGranted && d->awdlRocCh == channel) ? 1 : 0;
    // M3: the slot of the pre-tuned channel has begun (the scheduler asks for it without the flag): frames may go now.
    // Cleared before any gate below, so a refused request (scan, breaker) cannot leave the hold on.
    if (!pretune && d->awdlRocActive && channel == d->awdlRocCh) d->awdlRocPretune = false;
    duration_ms &= ~MTK_AWDL_ROC_PRETUNE_FLAG;
    d->awdlReadBootArgs();
    if (!d->awdlRocAllowed) return 0;
    // Only allow off-channel ROC once STA BSS 0 is associated (joinState == 5) and no scan/join-ROC is running
    // K2 stage 1 (mtkawdlfix 0x40000): also while the station is idle (no AP), on the BSS 0 base; never during a join
    bool nosta = (d->awdlFixMask & MTK_AWDL_FIX_NOSTA) != 0;
    if (mtk_awdl_link_gate(d->joinState, nosta, d->scanRunning, d->rocHeld) != 0) return -2;
    if (d->joinState != 5 && !d->awdlBaseEnsure()) return -2;
    // H7 (mtkawdlfix 0x10000): "on the STA channel" means same band and number; channel is a key (MtkAwdlLink.h), the
    // station's band is tgtBand (M7 6G: a 6 GHz station on 149 is not home for AWDL's 5 GHz 149). Old: the number alone.
    bool bandCmp = (d->awdlFixMask & MTK_AWDL_FIX_BAND) != 0;
    bool home = bandCmp ? mtk_awdl_ch_same(channel, d->tgtChKey()) : channel == d->tgtCh;
    home = home && d->joinState == 5;                                // no station channel without an association
    if (bandCmp && (channel & MTK_AWDL_CH_6G) && duration_ms != 0 && !home) {
        // No 6 GHz ROC for AWDL: never send the radio to the 5 GHz channel of the same number (a 6 GHz station's own
        // channel is home and needs no ROC). A refused pre-tune must not end the running slot's ROC early (M1).
        if (pretune && !(d->awdlFixMask & MTK_AWDL_FIXOFF_PRETIME)) return -2;
        if (d->awdlRocActive) d->awdlRocAbort();
        d->awdlOnHome = false;
        d->awdlRoc6gRefused++;
        if (d->awdlRoc6gRefused == 1 || (d->awdlRoc6gRefused & 63) == 0) d->setNum("MtkAwdlRoc6gRefused", d->awdlRoc6gRefused);
        return -2;
    }
    // returning to HOME is instant (<2 ms); never abort an active ROC early. rc 1 (not 0): the front end does not count
    // a skipped home pre-tune as a pre-tune (review minor 10)
    if (pretune && home) return 1;
    if (duration_ms == 0 || channel == 0 || home) {
        if (d->awdlRocActive) d->awdlRocAbort();
        // HOMECH (0x200): an AWDL slot on our STA channel (the iPhone lists its own STA channel too): stay, send AWDL here.
        // Frames queued for an off-channel slot are stale by now and must not go out here.
        d->awdlOnHome = channel != 0 && duration_ms != 0 && home && (d->awdlFixMask & 0x200u);
        if (d->awdlOnHome) d->awdlPendTail = d->awdlPendHead;
        return 0;
    }
    d->awdlOnHome = false;
    // Back-to-back slots on different channels (R1 sequence: slot 9 = 149, slot 10 = 44): end the running ROC and
    // take the next one instead of refusing it.
    bool rocRun = (d->awdlFixMask & 0x10u) != 0;   // MTK_AWDL_FIX_ROCRUN
    if (d->awdlRocActive) {
        if (channel == d->awdlRocCh) return 0;
        if (!rocRun) return -2;                       // old behaviour: refuse while another ROC runs
        d->awdlRocAbort();
        d->awdlRocSwitches++;
    }
    bool brk = (d->awdlFixMask & MTK_AWDL_FIX_BREAKER) != 0;
    if (brk) {
        if (d->awdlBrkOpen()) return -2;                           // K4 breaker open (lost AWDL tokens)
    } else {
    // Old (mtkawdlfix without 0x20000): sliding window over all lost tokens with a fixed 10 s backoff
    if (d->awdlRocBackoffUntil && (int32_t)(d->ticks - d->awdlRocBackoffUntil) < 0) return -2;
    if (!d->awdlRocWinTick || (d->ticks - d->awdlRocWinTick) >= 5000u) {
        d->awdlRocWinTick = d->ticks;
        d->awdlRocWinBase = d->txLostFree;
    } else if (d->txLostFree - d->awdlRocWinBase >= 4u) {
        d->awdlRocBackoffUntil = d->ticks + 10000u;
        d->awdlRocWinTick = 0;
        d->setNum("MtkAwdlRocCount", d->awdlRocCount);
        return -2;
    }
    }
    // Re-apply AWDL RX filter after every join so bssInfo/hwPrep cannot leave MT_WF_RFCR dropping AWDL BSSID frames
    // (with mtkawdlfix 0x8000 this happens in joinUp already; here only as the old fallback)
    if (d->awdlFilterJoinGen != d->joins && !(d->awdlFixMask & MTK_AWDL_FIX_RFCR)) {
        d->awdlFilterJoinGen = d->joins;
        opAwdlSetRxFilter(d, 1);
        d->setNum("MtkAwdlRfcr", d->rr(kRfcrBand0));
    }
    // One ROC per run of AWDL slots (64 TU each, the scheduler asks for the run length). The sequence keeps 10 of 16
    // slots home (R1), which bounds the STA airtime cost; the circuit breaker above still guards TX loss.
    if (!rocRun && d->awdlLastRocTick && (d->ticks - d->awdlLastRocTick) < 64u) return -2;   // old 64 ms spacing
    d->awdlLastRocTick = d->ticks;
    if (duration_ms > (rocRun ? 450u : 48u)) duration_ms = rocRun ? 450u : 48u;
    uint8_t req[4 + 24] = {};
    uint8_t *t = req + 4;
    d->rocGrant = false;
    d->rocStatus = 0xff;
    uint8_t tok = ++d->awdlRocSeq; if (tok == 0) tok = ++d->awdlRocSeq;
    uint8_t chNum = mtk_awdl_ch_num(channel);
    uint8_t band = mtk_awdl_ch_band(channel) == MTK_AWDL_BAND_5G ? 2 : 1;   // 2 = 5GHz, 1 = 2.4GHz (6 GHz refused above)
    uint8_t center = chNum, bw = 0, sco = 0;
    if (band == 2 && d->awdlRocBw == 80) {
        uint8_t c80 = 0;
        if (chNum >= 36 && chNum <= 48) c80 = 42;
        else if (chNum >= 52 && chNum <= 64) c80 = 58;
        else if (chNum >= 100 && chNum <= 112) c80 = 106;
        else if (chNum >= 116 && chNum <= 128) c80 = 122;
        else if (chNum >= 132 && chNum <= 144) c80 = 138;
        else if (chNum >= 149 && chNum <= 161) c80 = 155;
        if (c80) {
            center = c80;
            bw = 2;                             // CMD_CBW_80MHZ
            sco = chNum < c80 ? 1 : 3;          // SCA / SCB
        }
    }
    t[0] = 0; t[1] = 0;                         // UNI_ROC_ACQUIRE
    t[2] = 24; t[3] = 0;
    t[4] = 0;                                   // BSS_IDX 0
    t[5] = tok;
    t[6] = chNum;                               // control_channel
    t[7] = sco;                                 // sco
    t[8] = band;                                // band
    t[9] = bw;                                  // bw (0=20MHz, 2=80MHz)
    t[10] = center;                             // center_chan
    t[11] = 0;                                  // center_chan2
    t[12] = bw;                                 // bw_from_ap
    t[13] = center;                             // center_chan_from_ap
    t[14] = 0;                                  // center_chan2_from_ap
    t[15] = 1;                                  // MT7925_ROC_REQ_ROC (1, NOT 2 = MT7925_ROC_REQ_SUB_LINK!)
    memcpy(t + 16, &duration_ms, 4);
    t[20] = 0xff;
    // Arm awdlRocActive/awdlRocTok BEFORE uniCmd(0x27): on back-to-back channel switches, MT7925
    // often delivers MCU_UNI_EVENT_ROC (0x27) inside uniCmd() before the 0x01 command ACK arrives.
    // Setting these after uniCmd() silently dropped ~50% of all ROC grants (1,477 events vs 768 grants).
    d->awdlRocTok = tok;
    d->awdlRocCh = channel;
    d->awdlRocDurMs = duration_ms;
    d->awdlRocGranted = false;
    d->awdlRocDeadline = d->ticks + 100u;
    d->awdlRocReqTick = d->ticks;
    d->awdlRocActive = true;
    d->awdlRocPretune = pretune;
    int rc = d->uniCmd(0x27, req, sizeof(req), false, nullptr, 0, nullptr);
    if (rc != 0) {
        // Minor 5: after a timeout (-12) the firmware may have taken the ROC and holds it until UNI_ROC_ABORT; send that
        // abort with our token (awdlRocAbort, which also clears the state). -11/-13/-14: the command never reached the
        // firmware (or it is dead), nothing to abort. FIXOFF_ROCEV: only clear the state, as before.
        if (rc == -12 && !d->fwDead && !(d->awdlFixMask & MTK_AWDL_FIXOFF_ROCEV)) {
            d->awdlRocAbort();
            d->awdlRocAcqAborts++;
            d->setNum("MtkAwdlRocAcqAborts", d->awdlRocAcqAborts);
        }
        d->awdlRocActive = false;
        d->awdlRocGranted = false;
        d->awdlRocPretune = false;
        d->awdlRocCh = 0;
        if (brk) {
            d->awdlBrkOpen();
            char why[40];
            snprintf(why, sizeof(why), "ROC acquire rc %d", rc);
            d->awdlBrkReport(why, mtk_awdl_brk_trip(&d->awdlBrk, d->ticks));
        } else {
            d->awdlRocBackoffUntil = d->ticks + 10000u;
        }
        d->setNum("MtkAwdlRocLastRc", (uint64_t)(uint32_t)rc);
        return rc;
    }
    d->awdlSetSniffer(true);
    d->awdlRocCount++;
    if (d->awdlRocCount == 1 || (d->awdlRocCount & 15) == 0) d->setNum("MtkAwdlRocCount", d->awdlRocCount);
    return 0;
}

int WTLWireless::opAwdlTxRaw(void *core, const uint8_t *frame, uint32_t len, uint8_t subtype) {
    WTLWireless *d = (WTLWireless *)core;
    if (!d || !frame || len < 24 || len > 1900 || d->fwDead) return -1;
    d->awdlReadBootArgs();
    if (!d->awdlTxAllowed) return -2;                              // rc: -2 TX off (mtkawdltx=0)
    // BMC_WCID (19) and WTBL fixed-rate table (RATE_IDX_OFDM6) are only valid after BSS 0 is associated (hwPrep + bssInfo)
    // -3 STA not associated (K2 stage 1, mtkawdlfix 0x40000: idle is enough, a join is not), -4 scan, -5 join ROC held
    int gate = mtk_awdl_link_gate(d->joinState, (d->awdlFixMask & MTK_AWDL_FIX_NOSTA) != 0, d->scanRunning, d->rocHeld);
    if (gate != 0) return gate;
    if (d->joinState != 5 && !d->awdlBaseEnsure()) return -3;
    bool brk = (d->awdlFixMask & MTK_AWDL_FIX_BREAKER) != 0;
    if (brk && d->awdlBrkOpen()) return -7;                        // -7 K4 breaker open: neither queued nor sent
    // M3: nothing goes out or into awdlPendQ while the ROC is a pre-tune for the next slot (granted or not): it would leave on
    // the next slot's channel. -6 keeps data in the native txQ; the engine holds PSF / OOB until their own TX window.
    if (mtk_awdl_pretune_tx_hold(!(d->awdlFixMask & MTK_AWDL_FIXOFF_MGMTHOLD), d->awdlRocActive, d->awdlRocPretune)) {
        d->awdlPretuneTxHeld++;
        if (d->awdlPretuneTxHeld == 1 || (d->awdlPretuneTxHeld & 63) == 0) d->setNum("MtkAwdlPretuneTxHeld", d->awdlPretuneTxHeld);
        return -6;
    }
    if (mtk_awdl_tx_gate(d->awdlOnHome, d->awdlRocActive, d->awdlRocGranted) == MTK_AWDL_TXG_QUEUE) {
        // Never swallow AWDL data frames (QUIC ACKs/data, ftype==2) into awdlPendQ while ROC is ungranted:
        // on 6 GHz back-to-back switches the grant may not arrive before awdlRocAbort() wipes awdlPendQ.
        // Returning -6 keeps them safely in WTLWirelessNativeAwdl::txQ (1.5 s TTL) until a slot IS granted.
        if (((frame[0] >> 2) & 0x3) == 2u) return -6;
        // Queue AWDL management frames (PSF/MIF) until we are on-channel (UNI_EVENT_ROC_GRANT)
        if (!d->awdlPendQ) return -6;                              // -6 pending queue missing / full
        uint32_t next = (d->awdlPendHead + 1u) % AWDL_PEND_Q;
        if (next == d->awdlPendTail) return -6;
        AwdlPendFrame &pf = d->awdlPendQ[d->awdlPendHead];
        memcpy(pf.bytes, frame, len);
        pf.len = len;
        pf.sub = subtype;
        d->awdlPendHead = next;
        uint32_t depth = (d->awdlPendHead + AWDL_PEND_Q - d->awdlPendTail) % AWDL_PEND_Q;
        if (depth > d->awdlPendPeak) d->awdlPendPeak = depth;
        return 0;
    }
    // Old (mtkawdlfix without 0x20000): sliding window over all lost tokens with a fixed 10 s backoff
    if (!brk) {
    if (d->awdlTxBackoffUntil && (int32_t)(d->ticks - d->awdlTxBackoffUntil) < 0) return -7;   // -7 circuit-breaker backoff
    if (!d->awdlTxWinTick || (d->ticks - d->awdlTxWinTick) >= 5000u) {
        d->awdlTxWinTick = d->ticks;
        d->awdlTxWinBase = d->txLostFree;
    } else if (d->txLostFree - d->awdlTxWinBase >= 4u) {
        d->awdlTxBackoffUntil = d->ticks + 10000u;
        d->awdlTxWinTick = 0;
        d->setNum("MtkAwdlTxFrames", d->awdlTxFrames);
        return -7;
    }
    }
    if (!d->txSlotReady(false)) return -8;                         // -8 TX ring full
    // Use BMC_WCID with mcast=true, status=false for broadcast/AWDL frames so AP_WCID TX stats are never polluted
    bool mcast = (frame[4] & 1) != 0;
    uint8_t ftype = (frame[0] >> 2) & 0x3;
    memcpy(d->txData.bufs.va + d->txData.head * d->txData.bufSize + 128, frame, len);
    bool st = !mcast && ftype == 2;                                // TX status for AWDL unicast data: was it ACKed?
    uint16_t wcid = BMC_WCID;
    if (st && (d->awdlFixMask & MTK_AWDL_FIX_PEERWCID) && d->awdlEnsurePeerWcid(frame + 4)) wcid = AWDL_WCID;
    uint8_t rate = (wcid == AWDL_WCID && d->awdlRateCtrl && len >= 400u) ? 0 : RATE_IDX_OFDM6;
    if (st) d->awdlTxsReq++;
    d->txTagAwdl = true;
    d->txQueue(len, 0x10, ftype, subtype, rate, mcast, st, 24, 0, false, wcid);
    d->awdlTxFrames++;
    if (d->awdlTxFrames < 16 || (d->awdlTxFrames & 15) == 0) d->setNum("MtkAwdlTxFrames", d->awdlTxFrames);
    return 0;
}

IOReturn WTLWireless::callPlatformFunction(const OSSymbol *functionName, bool waitForFunction, void *param1, void *param2,
                                       void *param3, void *param4) {
    if (functionName && functionName->isEqualTo(MTK_CORE_OPS_V8)) {
        if (!param1 || !param2) return kIOReturnBadArgument;
        *(const mtk_core_ops_v8 **)param1 = &kOpsV8;
        *(void **)param2 = this;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_OPS_V7)) {
        if (!param1 || !param2) return kIOReturnBadArgument;
        *(const mtk_core_ops_v7 **)param1 = &kOpsV7;
        *(void **)param2 = this;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_OPS_V6)) {
        if (!param1 || !param2) return kIOReturnBadArgument;
        *(const mtk_core_ops_v6 **)param1 = &kOpsV6;
        *(void **)param2 = this;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_OPS_V1)) {
        if (!param1 || !param2) return kIOReturnBadArgument;
        *(const mtk_core_ops **)param1 = &kOps;
        *(void **)param2 = this;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_OPS_V2)) {
        if (!param1 || !param2) return kIOReturnBadArgument;
        *(const mtk_core_ops_v2 **)param1 = &kOpsV2;
        *(void **)param2 = this;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_OPS_V3)) {
        if (!param1 || !param2) return kIOReturnBadArgument;
        *(const mtk_core_ops_v3 **)param1 = &kOpsV3;
        *(void **)param2 = this;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_OPS_V4)) {
        if (!param1 || !param2) return kIOReturnBadArgument;
        *(const mtk_core_ops_v4 **)param1 = &kOpsV4;
        *(void **)param2 = this;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_OPS_V5)) {
        if (!param1 || !param2) return kIOReturnBadArgument;
        *(const mtk_core_ops_v5 **)param1 = &kOpsV5;
        *(void **)param2 = this;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_FE_DECLINED)) {
        feDeclined = true;                      // the tick's frontEndService starts the Ethernet front end
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_FE_CLAIM)) {
        // usually before netStage: WTLWirelessNative probes as soon as start() publishes the core
        feClaimed = true;
        if (feFallbackCall) setNum("MtkFrontEndClaimMs", ticks - feWantedAt);
        else setProperty("MtkFrontEndClaimMs", "before the wait began");
        return kIOReturnSuccess;
    }
    return IOService::callPlatformFunction(functionName, waitForFunction, param1, param2, param3, param4);
}

// Register or remove the front end under the gate, so a running tick never sees half a table. A v1 table
// (WTLWirelessEth) or a v2 table (scan_done / join_result added) is accepted.
int WTLWireless::opSetCallbacks(void *core, const mtk_fe_callbacks *cb) {
    WTLWireless *self = static_cast<WTLWireless *>(core);
    if (cb) {
        bool v1 = cb->version == MTK_CORE_API_V1 && cb->size >= sizeof(mtk_fe_callbacks);
        bool v2 = (cb->version == MTK_CORE_API_V2 || cb->version == MTK_CORE_API_V3 || cb->version == MTK_CORE_API_V4) &&
                  cb->size >= sizeof(mtk_fe_callbacks_v2);
        if ((!v1 && !v2) || !cb->rx_alloc || !cb->rx || !cb->rx_flush || !cb->link || !cb->tx_space) return -1;
    }
    if (!self->workLoop) return -1;
    return self->workLoop->runAction(&WTLWireless::gatedSetCallbacks, self, (void *)cb) == kIOReturnSuccess ? 0 : -1;
}

IOReturn WTLWireless::gatedSetCallbacks(OSObject *owner, void *arg, void *, void *, void *) {
    WTLWireless *self = static_cast<WTLWireless *>(owner);
    const mtk_fe_callbacks *cb = static_cast<const mtk_fe_callbacks *>(arg);
    if (cb) {
        if (self->fe.rx) return kIOReturnBusy;  // one front end at a time
        memcpy(&self->fe, cb, sizeof(self->fe));
        // how long the native front end took from the wait start: the margin the fallback window has to cover
        if (self->feNativeWanted && self->feFallbackCall && cb->version >= MTK_CORE_API_V3)
            self->setNum("MtkFrontEndBoundMs", self->ticks - self->feWantedAt);
        if (cb->version >= MTK_CORE_API_V2) {
            const mtk_fe_callbacks_v2 *v2 = reinterpret_cast<const mtk_fe_callbacks_v2 *>(cb);
            self->feScanDone = v2->scan_done;
            self->feJoinResult = v2->join_result;
        } else {
            self->feScanDone = nullptr;
            self->feJoinResult = nullptr;
        }
        return kIOReturnSuccess;
    }
    bzero(&self->fe, sizeof(self->fe));
    self->feScanDone = nullptr;
    self->feJoinResult = nullptr;
    self->feMode = MTK_FE_ETHERNET;             // a front end that leaves hands the joins back to the manager
    self->feModeFlags = 0;
    self->ifEnabled = false;
    self->linkReported = false;
    self->rxQueued = false;
    return kIOReturnSuccess;
}

int WTLWireless::opTx(void *core, mbuf_t m) {
    return static_cast<WTLWireless *>(core)->txEthernet(m);
}

// v3 (gate held by the caller)
int WTLWireless::opSetMode(void *core, uint32_t mode, uint32_t flags) {
    WTLWireless *self = static_cast<WTLWireless *>(core);
    if (mode != MTK_FE_ETHERNET && mode != MTK_FE_NATIVE) return -1;
    self->feMode = mode;
    self->feModeFlags = flags;
    if (mode == MTK_FE_NATIVE && !(flags & MTK_FE_KEEP_AUTOOPEN)) self->autoOpen = false;   // macOS drives the joins
    else if (!self->wantActive) self->autoOpen = self->autoAllowed();
    self->setProperty("MtkFrontEndActive", mode == MTK_FE_NATIVE ? (flags & MTK_FE_KEEP_AUTOOPEN ? "native (auto-open kept)" : "native")
                                                            : "ethernet");
    return 0;
}
int WTLWireless::opGetBss(void *core, uint32_t index, mtk_bss_info *out) { return static_cast<WTLWireless *>(core)->coreGetBss(index, out); }
int WTLWireless::opGetChannels(void *core, uint8_t *list, uint32_t max, uint32_t *count) {
    if (!list || !count) return -1;
    *count = static_cast<WTLWireless *>(core)->coreChannels(list, max);
    return 0;
}
int WTLWireless::opGetChannels2(void *core, mtk_chan *list, uint32_t max, uint32_t *count) {
    if (!list || !count) return -1;
    *count = static_cast<WTLWireless *>(core)->coreChannels2(list, max);
    return 0;
}

static_assert((int)MTK_CAP_2G == MTK_BAND_2G && (int)MTK_CAP_5G == MTK_BAND_5G && (int)MTK_CAP_6G == MTK_BAND_6G, "band bits");

// What the chip can do (its MtkChip row) next to what this driver does with it today
int WTLWireless::opGetChipInfo(void *core, mtk_chip_info *out) {
    WTLWireless *self = static_cast<WTLWireless *>(core);
    if (!out || out->size < 8 || !self->chip) return -1;
    const MtkChip *c = self->chip;
    mtk_chip_info r;
    bzero(&r, sizeof(r));
    r.chip_id = c->id;
    r.pci_device = self->pciDevice;
    strlcpy(r.name, c->name, sizeof(r.name));
    strlcpy(r.fw_version, self->fwVersion, sizeof(r.fw_version));
    r.hw_bands = c->bands;
    r.hw_nss = c->nss;
    r.hw_max_bw = c->maxBw;
    r.hw_he = c->he;
    r.hw_eht = c->eht;
    r.bands = c->bands & (MTK_CAP_2G | MTK_CAP_5G);                   // 6 GHz needs SAE
    if (self->sixHw()) r.bands |= MTK_CAP_6G;                           // M7 6G: mtk6g >= 1 (scan / show; joins per MtkSixG)
    r.nss = c->nss < 2 ? c->nss : 2;                                  // the rate tables stop at two streams
    r.max_bw = c->maxBw < MTK_BW_80 ? c->maxBw : (uint8_t)MTK_BW_80;  // joinChannel uses 160 as 80
    // M7 O5.2a: with mtk160=1 (and HE joins) the core joins at 160 MHz where the AP offers it: the front end reports 160 MHz
    // scan results then. Without the boot-arg 80, as before.
    if (self->he160Arg && self->heArg && c->maxBw >= MTK_BW_160 && self->maxBw >= MTK_BW_80) r.max_bw = MTK_BW_160;
    // Z1b: 11ax may be announced (capability bit 143) only with mtkhe=1 on an MT7925 whose firmware reports HE. macOS reads the
    // capabilities once per firmware load, so this is decided here, not per join; a join that falls back to VHT shows in
    // MtkHeJoinFallback / MtkHeMcuErr.
    r.he = (uint8_t)mtk_he_advertise(self->heArg, c->id == 0x7925 && c->he, self->fwHe);
    uint32_t n = out->size < sizeof(r) ? out->size : (uint32_t)sizeof(r);
    r.size = n;
    memcpy(out, &r, n);
    return 0;
}

int WTLWireless::opGetLinkChan(void *core, mtk_chan *out) {
    WTLWireless *self = static_cast<WTLWireless *>(core);
    if (!out) return -1;
    bzero(out, sizeof(*out));
    if (!self->linkUp) return -2;
    out->band = self->tgtSix() ? MTK_CHAN_6G : self->tgtCh > 14 ? MTK_CHAN_5G : MTK_CHAN_2G;   // M7 6G
    out->bw = self->htActive ? self->chBw : 0;
    out->chan = self->tgtCh;
    out->center = out->bw ? self->chCenter : self->tgtCh;
    if (out->band == MTK_CHAN_5G && self->tgtCh >= 52 && self->tgtCh <= 144) out->flags = MTK_CHAN_F_DFS;
    return 0;
}

int WTLWireless::opTxBytes(void *core, const uint8_t *frame, uint32_t len) {
    return static_cast<WTLWireless *>(core)->txEthernetBytes(frame, len);
}

// v4 (gate held by the caller): the station address the front end was given (macOS's private address per network)
int WTLWireless::opSetMac(void *core, const uint8_t m[6]) { return static_cast<WTLWireless *>(core)->coreSetMac(m); }
int WTLWireless::coreSetMac(const uint8_t m[6]) {
    if (!m || (m[0] & 1) || !(m[0] | m[1] | m[2] | m[3] | m[4] | m[5])) return -1;
    if (!memcmp(mac, m, 6)) return 0;
    if (joinState) joinTeardown(3);                 // reason 3, leaving; the manager rejoins the wanted network with the new address
    uint8_t old[6];
    memcpy(old, mac, 6);
    devInfo(false);
    memcpy(mac, m, 6);
    int rc = devInfo(true);
    if (rc) {
        memcpy(mac, old, 6);
        devInfo(true);
        setNum("MtkMacChangeRefused", (uint32_t)rc);
        return -2;
    }
    setProperty("MtkMacAddr", macStr(mac).s);
    setNum("MtkMacChanges", ++macChanges);
    cmKick = true;
    return 0;
}

void WTLWireless::opSetEnabled(void *core, int enabled) {
    WTLWireless *self = static_cast<WTLWireless *>(core);
    self->ifEnabled = enabled != 0;
    self->reportLink();
}

// 802.11 data rates in 100 kbit/s for one stream, 800 ns guard interval: HT/VHT MCS 0-9 at 20, 40, 80 MHz
static const uint16_t kRate20[10] = { 65, 130, 195, 260, 390, 520, 585, 650, 780, 867 };
static const uint16_t kRate40[10] = { 135, 270, 405, 540, 810, 1080, 1215, 1350, 1620, 1800 };
static const uint16_t kRate80[10] = { 293, 585, 878, 1170, 1755, 2340, 2633, 2925, 3510, 3900 };
static const uint16_t kRate160[10] = { 585, 1170, 1755, 2340, 3510, 4680, 5265, 5850, 7020, 7800 };   // O5.2a
// legacy rates in 100 kbit/s by hardware rate code: CCK 0-3 (4-7 short preamble), OFDM codes 8-15 (mt76 mt76_rates)
static const uint16_t kCck[4] = { 10, 20, 55, 110 };
static const uint16_t kOfdm[8] = { 480, 240, 120, 60, 540, 360, 180, 90 };

static uint32_t phyKbps(uint8_t mcs, uint8_t nss, uint8_t bw, bool sgi) {
    if (mcs > 9) mcs = 9;
    uint32_t r = (bw >= 3 ? kRate160 : bw == 2 ? kRate80 : bw == 1 ? kRate40 : kRate20)[mcs] * 100u * (nss ? nss : 1);
    return sgi ? r * 10 / 9 : r;
}

// Rate of the last TX status (TXS0 rate: mode 9:6, nss 13:10, index 5:0; BW 31:29), else the negotiated maximum
void WTLWireless::rateInfo(mtk_rate_info *out) const {
    uint8_t bw = htActive ? chBw : 0;
    const uint8_t txBwMax = bw >= 3 ? 3 : 2;      // O5.2a: the TX status BW field reaches 3 (160 MHz) only on a 160 MHz link
    bool sgi = htActive && !sixActive && (bw == 3 ? (apVhtCap & 0x40) : bw == 2 ? (apVhtCap & 0x20) : bw == 1 ? (apHtCap & 0x40) : (apHtCap & 0x20));
    uint8_t maxMcs = 0;
    uint16_t heMap = heActive ? mtk_he_map_and(apHeInfo.rx80, mtk_he_own_map(2)) : MTK_HE_MAP_NONE;
    if (heActive && mtk_he_max_mcs(heMap) != 0xff) {
        maxMcs = mtk_he_max_mcs(heMap);           // Z1b: the AP's HE RX map against ours (0-7, 0-9 or 0-11)
    } else if (vhtActive) {
        uint8_t m = apVhtRx & 3;                  // the AP's 1-stream RX map: 0 = MCS 0-7, 1 = 0-8, 2 = 0-9
        maxMcs = m == 2 ? 9 : m == 1 ? 8 : 7;
        if (bw == 0 && maxMcs == 9) maxMcs = 8;   // VHT20 MCS 9 is not valid for one or two streams
    } else if (htActive) {
        maxMcs = 7;
    }
    uint8_t nss = htActive ? apNss : 1;
    out->ap_short_gi = sgi;
    out->max_mcs = maxMcs;
    out->max_kbps = htActive ? phyKbps(maxMcs, nss, bw, sgi) : 54000;
    uint32_t r = txsLast[0] & 0x3fff, mode = (r >> 6) & 0xf, idx = r & 0x3f;
    if (heActive) {                               // Z1b: HE link; the GI is not in the TX status, report 0.8 us
        out->he_active = 1;
        out->he_gi = 0;
        out->max_kbps = mtk_he_kbps(maxMcs, nss, bw, 0);
        uint8_t hm = 0, hn = 0;
        if (txsRecords && mtk_he_txs_rate(txsLast[0], &hm, &hn)) {
            uint8_t txBw = (uint8_t)((txsLast[0] >> 29) & 7);
            if (txBw > txBwMax) txBw = txBwMax;
            out->from_txs = 1;
            out->phy = MTK_PHY_HE;
            out->mcs = hm;
            out->nss = hn > 2 ? 2 : hn;
            out->bw_mhz = (uint16_t)(20u << txBw);
            out->short_gi = 0;
            out->tx_kbps = mtk_he_kbps(hm, out->nss, txBw, 0);
            return;
        }
        if (!(txsRecords && mode <= 4)) {         // no TX status yet: the negotiated HE maximum
            out->from_txs = 0;
            out->phy = MTK_PHY_HE;
            out->mcs = maxMcs;
            out->nss = nss;
            out->bw_mhz = (uint16_t)(20u << bw);
            out->short_gi = 0;
            out->tx_kbps = out->max_kbps;
            return;
        }                                         // a legacy / HT / VHT frame on the HE link: the paths below
    }
    if (txsRecords && mode <= 4) {
        uint8_t txBw = (uint8_t)((txsLast[0] >> 29) & 7);
        if (txBw > txBwMax) txBw = txBwMax;
        out->from_txs = 1;
        out->bw_mhz = (uint16_t)(20u << txBw);
        out->short_gi = mode >= 2 && sgi;         // TXS carries no GI; the firmware uses short GI when both allow it
        if (mode <= 1) {
            out->phy = MTK_PHY_LEGACY;
            out->nss = 1;
            out->mcs = 0;
            out->tx_kbps = (mode == 0 ? kCck[idx & 3] : kOfdm[idx & 7]) * 100u;
            out->short_gi = 0;
            return;
        }
        if (mode == 4) {
            out->phy = MTK_PHY_VHT;
            out->mcs = (uint8_t)(idx & 0xf);
            out->nss = (uint8_t)(((r >> 10) & 0xf) + 1);
        } else {                                  // HT / HT greenfield: the index carries the stream count
            out->phy = MTK_PHY_HT;
            out->mcs = (uint8_t)(idx & 7);
            out->nss = (uint8_t)(idx / 8 + 1);
        }
        if (out->nss > 2) out->nss = 2;
        out->tx_kbps = phyKbps(out->mcs, out->nss, txBw, out->short_gi);
        return;
    }
    out->from_txs = 0;
    out->phy = vhtActive ? MTK_PHY_VHT : htActive ? MTK_PHY_HT : MTK_PHY_LEGACY;
    out->mcs = maxMcs;
    out->nss = nss;
    out->bw_mhz = (uint16_t)(20u << bw);
    out->short_gi = sgi;
    out->tx_kbps = out->max_kbps;
}

int WTLWireless::opGetRateInfo(void *core, mtk_rate_info *out) {
    WTLWireless *self = static_cast<WTLWireless *>(core);
    if (!out || out->size < 8) return -1;
    mtk_rate_info r;
    bzero(&r, sizeof(r));
    if (!self->linkUp) return -2;
    self->rateInfo(&r);
    uint32_t n = out->size < sizeof(r) ? out->size : (uint32_t)sizeof(r);
    r.size = n;
    memcpy(out, &r, n);
    return 0;
}

int WTLWireless::opSetCountry(void *core, const char alpha2[2]) {
    WTLWireless *self = static_cast<WTLWireless *>(core);
    if (!alpha2) return -1;
    int rc = mtk_reg_cs_set(&self->regCs, alpha2);   // M7 O1.2: XZ / 00 = world rules; queued, applied by countryService
    self->countryDiag();
    return rc;
}

// A new country goes to the firmware between scans and outside a join (domainStage sends three commands) and, since M7,
// not while awdl0's data path is up (the native AWDL front end has its RX callback registered): deferred until it is down.
void WTLWireless::countryService() {
    bool busy = (joinState && !(linkUp && portOpen)) || (scanStartedAt && !scanDone);
    bool awdlUp = awdlRxCb != nullptr;
    uint32_t deferredBefore = regCs.deferred;
    int d = mtk_reg_cs_service(&regCs, fwDead, busy, awdlUp, countryAwdlDefer);
    if (d == MTK_REG_WAIT) return;
    if (d == MTK_REG_DEFER_AWDL) {
        if (regCs.deferred != deferredBefore) {
            char t[64];
            snprintf(t, sizeof(t), "country %c%c deferred while AWDL is up", regCs.want[0], regCs.want[1]);
            step(t);
            countryDiag();
        }
        return;
    }
    if (d == MTK_REG_APPLY) {
        memcpy(country, regCs.cur, 2);
        country[2] = 0;
        int rc = domainStage();
        char t[64];
        snprintf(t, sizeof(t), "country %s applied (rc %d%s)", country, rc, awdlUp ? ", AWDL up" : "");
        step(t);
    }
    countryDiag();
}

// MtkCountryDiag: want / in force, the table, sets, reloads, AWDL deferrals (episodes), settled (asked back while waiting)
void WTLWireless::countryDiag() {
    char t[160];
    snprintf(t, sizeof(t), "want %c%c%s; cur %c%c (%s); sets %u applied %u deferred %u settled %u; awdl-defer %s",
             regCs.want[0], regCs.want[1], regCs.pending ? (regCs.deferring ? " (deferred: AWDL up)" : " (pending)") : "",
             regCs.cur[0], regCs.cur[1], regDb && mtk_reg_find(regCs.cur) >= 0 ? "regdb" : "legacy",
             regCs.sets, regCs.applied, regCs.deferred, regCs.settled, countryAwdlDefer ? "on" : "off");
    setProperty("MtkCountryDiag", t);
}

int WTLWireless::opGetMac(void *core, uint8_t out[6]) {
    memcpy(out, static_cast<WTLWireless *>(core)->mac, 6);
    return 0;
}

int WTLWireless::opGetLinkInfo(void *core, mtk_link_info *out) {
    WTLWireless *self = static_cast<WTLWireless *>(core);
    bzero(out, sizeof(*out));
    out->up = self->linkUp;
    out->enabled = self->ifEnabled;
    memcpy(out->bssid, self->tgtBssid, 6);
    out->channel = self->tgtCh;
    out->bw = self->htActive ? self->chBw : 0;
    out->center = out->bw ? self->chCenter : self->tgtCh;
    out->nss = self->htActive ? self->apNss : 1;
    out->ht = self->htActive;
    out->vht = self->vhtActive;
    out->aid = self->aid;
    strlcpy(out->ssid, self->tgtSsid, sizeof(out->ssid));
    out->speed = self->linkUp && self->portOpen && self->ifEnabled ? LINK_SPEED : 0;
    return 0;
}

// v2 (gate held by the caller: a front end on the shared work loop, or runAction)
int WTLWireless::opScan(void *core) { return static_cast<WTLWireless *>(core)->coreScan(); }
int WTLWireless::opResults(void *core, mtk_scan_result *out, uint32_t max, uint32_t *count) {
    if (!out || !count) return -1;
    *count = static_cast<WTLWireless *>(core)->coreResults(out, max);
    return 0;
}
int WTLWireless::opJoin(void *core, const mtk_join_params *p) { return static_cast<WTLWireless *>(core)->coreJoin(p, true); }
int WTLWireless::opDisconnect(void *core) { return static_cast<WTLWireless *>(core)->coreDisconnect(); }
int WTLWireless::opStatus(void *core, mtk_status *out) {
    if (!out) return -1;
    static_cast<WTLWireless *>(core)->coreStatus(out);
    return 0;
}

// Ethernet -> 802.11 data: ToDS, A1 BSSID, A2 us, A3 DA, LLC/SNAP + ethertype, then the payload.
// The 0.7.0 outputPacket; the front end frees m unless the result is MTK_TX_STALL. Nothing leaves before the
// port is open; once the PTK is installed every frame goes out protected (hardware CCMP).
int WTLWireless::txEthernet(mbuf_t m) {
    uint32_t len = (uint32_t)mbuf_pkthdr_len(m);
    if (len < 14 || len > 1514) { txDrop++; return MTK_TX_DROPPED; }
    uint8_t eh[14];
    mbuf_copydata(m, 0, 14, eh);
    return txFrame(eh, len, m, nullptr);
}

// 0.10.0: the same frame as bytes (the native front end hands the Skywalk packet's buffer straight in)
int WTLWireless::txEthernetBytes(const uint8_t *frame, uint32_t len) {
    if (!frame || len < 14 || len > 1514) { txDrop++; return MTK_TX_DROPPED; }
    return txFrame(frame, len, nullptr, frame);
}

// eh = the 14-byte Ethernet header; the payload comes from the mbuf (m) or follows the header in bytes
int WTLWireless::txFrame(const uint8_t *eh, uint32_t len, mbuf_t m, const uint8_t *bytes) {
    if (!linkUp || !portOpen) {
        if (linkUp && !portOpen) txPortDrop++;
        txDrop++;
        return MTK_TX_DROPPED;
    }
    if (awdlStaTxHeld() || !txSlotReady(false)) {      // M4c: only a granted AWDL ROC holds the station (FIXOFF_INFRA: any)
        txStall++;
        txStalled = true;
        return MTK_TX_STALL;
    }
    uint8_t *f = txData.bufs.va + txData.head * txData.bufSize + 128;
    bool qos = htActive;                        // WMM was negotiated with the HT association
    bool protect = ptkInstalled;
    uint32_t h = qos ? 26 : 24;
    f[0] = qos ? 0x88 : 0x08;                   // QoS data / data
    f[1] = (uint8_t)(0x01 | (protect ? 0x40 : 0));   // ToDS, Protected once the keys are in the card
    f[2] = f[3] = 0;
    memcpy(f + 4, tgtBssid, 6);
    memcpy(f + 10, mac, 6);
    memcpy(f + 16, eh, 6);
    f[22] = f[23] = 0;
    if (qos) f[24] = f[25] = 0;                 // QoS control: TID 0, normal ack
    memcpy(f + h, kSnap, 6);
    f[h + 6] = eh[12];
    f[h + 7] = eh[13];
    if (m) mbuf_copydata(m, 14, len - 14, f + h + 8);
    else memcpy(f + h + 8, bytes + 14, len - 14);
    bool mc = eh[0] & 1;
    uint8_t rate = mc ? RATE_IDX_OFDM12 : (dataRate ? dataRate : htActive ? 0 : RATE_IDX_OFDM24);
    bool sample = !mc && mtk_txs_sample(++txsSampleSeq, txsSampleMask, txBaState == 2);   // M7 PMF C: mtktxsamp
    // TXD3 BCM stays clear: addr1 is the AP (mt7925_mac_write_txwi derives it from addr1), only the rate follows the DA
    txQueue(h + 8 + len - 14, LMAC_AC_BE, 2, qos ? 8 : 0, rate, false, sample, h, 0, protect);
    txPackets++;
    return MTK_TX_OK;
}
