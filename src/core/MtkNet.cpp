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

namespace {
constexpr uint16_t AP_WCID = 1;                  // same as MtkJoin.cpp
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
        txLostFree++;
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
            txLostFree++;
        }
}

// TXD + hw txp for the frame already at slot + 128, then kick ring 0
// rate 0 = no FIXED_RATE (firmware rate control from STA_REC_RA); protect = TXD3 PROTECT_FRAME (hardware CCMP
// with the installed key, the frame carries FC Protected)
void WTLWireless::txQueue(uint32_t flen, uint8_t qIdx, uint8_t ftype, uint8_t stype, uint8_t rate, bool mcast, bool status,
                      uint32_t hdrLen, uint8_t tid, bool protect) {
    uint16_t slot = txData.head;
    uint8_t *w = txData.bufs.va + slot * txData.bufSize;
    uint32_t pa = txData.bufs.iova + slot * txData.bufSize;
    bzero(w, 128);
    put32(w + 0, (flen + 32) | (0u << 23) | ((uint32_t)qIdx << 25));            // TX_BYTES, PKT_FMT CT, Q_IDX
    put32(w + 4, AP_WCID | (2u << 14) | ((hdrLen / 2) << 16) | ((uint32_t)(tid & 0xf) << 21) |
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
    if (len < 32) { rxBad++; return; }
    uint32_t rxd0 = le32(p), rxd1 = le32(p + 4), rxd2 = le32(p + 8), rxd3 = le32(p + 12);
    uint32_t total = rxd0 & 0xffff;
    if (total && total < len) len = total;
    if (rxd2 & ((1u << 23) | (1u << 24))) { rxBad++; return; }        // AMSDU_ERR, MAX_LEN_ERROR
    if (rxd3 & (1u << 24)) { rxBad++; return; }                       // FCS_ERR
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
    if (off + 14 > len) { rxBad++; return; }
    const uint8_t *f = p + off;
    uint32_t flen = len - off;

    if (rxd2 & (1u << 7)) {                                           // HDR_TRANS: the firmware made it 802.3
        if (rxd2 & (1u << 25)) { rxBad++; return; }
        rxTrans++;
        rxTranslated(p, len, f, flen, rxd1, secMode, decrypted, hasPn, pn);
        return;
    }

    uint16_t fc = le16(f);
    uint8_t type = (fc >> 2) & 3, sub = (fc >> 4) & 0xf;
    if (flen < 24) { rxBad++; return; }
    if (type == 1) {                                                  // control: BlockAckReq from the AP
        if (sub == 8 && !memcmp(f + 4, mac, 6) && !memcmp(f + 10, tgtBssid, 6)) rxBar(f, flen);
        else if (rxDropOn) mtk_rxdrop_note(&rxDrop, MTK_RXDROP_CTRL_OTHER, f, flen);
        return;
    }
    if (type == 0) {
        if ((sub == 8 || sub == 5) && flen >= 36 && !(f[10] & 1) && !memcmp(f + 10, f + 16, 6)) {
            bssNoteFrame(f, flen, rxRssi(p, len, rxd1), sixArg ? p[13] : 0);
            return;
        }
        // M7 O5.2c: with PMF in force, robust management frames are checked first (BIP, protection, SA Query)
        if (tgtMfp && ptkInstalled && pmfRxMgmt(f, flen, decrypted, secMode, hasPn, pn)) return;
        bool mgmtUsed = false;                                        // for the phase 0 drop counter only
        if (sub == 13 && flen >= 28 && f[24] == 3 && !memcmp(f + 4, mac, 6) && !memcmp(f + 16, tgtBssid, 6)) {
            baQueue(f, flen);                                         // action: block ack (ADDBA / DELBA), handled in tick
            mgmtUsed = true;
        }
        if ((sub == 12 || sub == 10) && !memcmp(f + 4, mac, 6) && !memcmp(f + 16, tgtBssid, 6) && flen >= 26) {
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
    if (flen < h + 8) { rxBad++; return; }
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
        if (((w[0] >> 23) & 3) > 1) continue;                     // TXS_FORMAT
        if (((w[2] >> 16) & 0xfff) != AP_WCID) continue;
        txsRecords++;
        memcpy(txsLast, w, sizeof(txsLast));
        uint32_t rate = w[0] & 0x3fff;
        txsMode[(rate >> 6) & 0xf]++;
        txsMcs[rate & 0xf]++;
        txsNss[((rate >> 10) & 0xf) & 3]++;
        txsBw[((w[0] >> 29) & 7) & 3]++;
        if (w[0] & (7u << 16)) txsAckErr++;
        txsPwrSum += (int8_t)(w[1] & 0xff);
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
    if (txStalled && txSlotReady(false)) {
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
    pmfService();
    if (he160BcnEvent) he160Service();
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
    if (ticks % 1000 == 0) publishW6();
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
    if (ev == 1 && he160CsaCh)                  // the cache entry follows the AP, so the rejoin goes there
        for (int i = 0; i < nBss; i++)
            if (!memcmp(bss[i].bssid, tgtBssid, 6)) { bss[i].ch = he160CsaCh; break; }
    joinTeardown(3);                            // reason 3: leaving
    lastResult = MTK_JOIN_AP_LEFT;
    cmFails = 0;
    rejoinAt = ticks + REJOIN_DELAY_TICKS;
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
    setNum("MtkW6TxFailed", txFailed);
    setNum("MtkW6TxCapped", txCapped);
    setNum("MtkW8AddbaDeclined", addbaDeclined);
    setNum("MtkW8RxAmsdu", rxAmsdu);
    if (txsRecords) {
        char t[200];
        snprintf(t, sizeof(t), "n %u ackerr %u avg_tries x10 %u avg_pwr x10 %d mode %u/%u/%u/%u/%u nss %u/%u mcs0-9 %u/%u/%u/%u/%u/%u/%u/%u/%u/%u bw %u/%u/%u",
                 txsRecords, txsAckErr, txsCountSum * 10 / txsRecords, (int)(txsPwrSum * 10 / (int32_t)txsRecords),
                 txsMode[0], txsMode[1], txsMode[2], txsMode[4], txsMode[8], txsNss[0], txsNss[1],
                 txsMcs[0], txsMcs[1], txsMcs[2], txsMcs[3], txsMcs[4], txsMcs[5], txsMcs[6], txsMcs[7], txsMcs[8], txsMcs[9],
                 txsBw[0], txsBw[1], txsBw[2]);
        setProperty("MtkW9Txs", t);
        snprintf(t, sizeof(t), "%08x %08x %08x %08x %08x %08x %08x %08x", txsLast[0], txsLast[1], txsLast[2], txsLast[3],
                 txsLast[4], txsLast[5], txsLast[6], txsLast[7]);
        setProperty("MtkW9TxsLast", t);
        if (heArg) {
            snprintf(t, sizeof(t), "he su %u ext %u tb %u mu %u, vht %u ht %u legacy %u, mcs10 %u mcs11 %u", txsMode[8], txsMode[9],
                     txsMode[10], txsMode[11], txsMode[4], txsMode[2] + txsMode[3], txsMode[0] + txsMode[1], txsMcs[10], txsMcs[11]);
            setProperty("MtkHeTxRateMode", t);
        }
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

// v7 = v6 + get_sixg; mtk_bss_info.band and get_link_chan's MTK_CHAN_6G are valid from here on
const mtk_core_ops_v7 WTLWireless::kOpsV7 = {
    {{{{{{MTK_CORE_API_V7, sizeof(mtk_core_ops_v7), &WTLWireless::opSetCallbacks, &WTLWireless::opTx, &WTLWireless::opSetEnabled,
          &WTLWireless::opGetMac, &WTLWireless::opGetLinkInfo},
         &WTLWireless::opScan, &WTLWireless::opResults, &WTLWireless::opJoin, &WTLWireless::opDisconnect, &WTLWireless::opStatus},
        &WTLWireless::opSetMode, &WTLWireless::opGetBss, &WTLWireless::opGetChannels, &WTLWireless::opTxBytes},
       &WTLWireless::opSetMac},
      &WTLWireless::opGetRateInfo, &WTLWireless::opSetCountry},
     &WTLWireless::opGetChipInfo, &WTLWireless::opGetChannels2, &WTLWireless::opGetLinkChan},
    &WTLWireless::opGetSixg,
};

IOReturn WTLWireless::callPlatformFunction(const OSSymbol *functionName, bool waitForFunction, void *param1, void *param2,
                                       void *param3, void *param4) {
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
    r.bands = c->bands & (MTK_CAP_2G | MTK_CAP_5G);
    if (self->sixHw()) r.bands |= MTK_CAP_6G;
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
    out->band = self->tgtSix() ? MTK_CHAN_6G : self->tgtCh > 14 ? MTK_CHAN_5G : MTK_CHAN_2G;         // no 6 GHz joins yet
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

void WTLWireless::countryDiag() {
    char t[96];
    snprintf(t, sizeof(t), "want %c%c cur %c%c (%s) sets %u applied %u deferred %u settled %u",
             regCs.want[0], regCs.want[1], regCs.cur[0], regCs.cur[1],
             regDb && mtk_reg_find(regCs.cur) >= 0 ? "regdb" : "legacy",
             regCs.sets, regCs.applied, regCs.deferred, regCs.settled);
    setProperty("MtkCountryDiag", t);
}

int WTLWireless::opSetCountry(void *core, const char alpha2[2]) {
    WTLWireless *self = static_cast<WTLWireless *>(core);
    int rc = mtk_reg_cs_set(&self->regCs, alpha2);
    if (rc < 0) return -1;
    self->countryDiag();
    return 0;
}

// A new country goes to the firmware between scans and outside a join (domainStage sends three commands)
void WTLWireless::countryService() {
    if (!regCs.pending || fwDead) return;
    bool busy = (joinState && !(linkUp && portOpen)) || (scanStartedAt && !scanDone);
    if (!mtk_reg_cs_service(&regCs, fwDead ? 1 : 0, busy ? 1 : 0, 0, 0)) {
        countryDiag();
        return;
    }
    country[0] = regCs.cur[0]; country[1] = regCs.cur[1]; country[2] = 0;
    int rc = domainStage();
    countryDiag();
    char t[64];
    snprintf(t, sizeof(t), "country %s applied (rc %d)", country, rc);
    step(t);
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
    if (!txSlotReady(false)) {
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
