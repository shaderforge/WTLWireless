// <wtl> project: wtlwireless | file: src/core/MtkWpa3.cpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// M7 O5.2c: WPA3-Personal for the station, behind boot-arg mtksae=1 (default off).
//
//   Join: wpa3Choose picks SAE (AKM 00-0F-AC:8) for a BSS that offers it with CCMP and PMF capable, else WPA2-PSK as
//         before. H2E (hash-to-element, status 126) when the AP's RSNX element has bit 5, which every 6 GHz AP must have.
//   Auth: the SAE commit / confirm exchange (MtkSae.c) runs over the normal authentication frames, as on Linux mt7925
//         (no SAE offload in the firmware): saeAuthStart, saeAuthService, retransmission with the join's timer, anti-
//         clogging tokens, status 126. The PMK it yields feeds the 4-way handshake with AKM 8 (MtkSupp.c).
//   PMF:  MFPC (and MFPR when the AP requires it) and BIP-CMAC-128 in our RSN element, the IGTK from message 3 to the
//         firmware the way Linux does it (staKeyBip) and to the software BIP check of broadcast deauthentication /
//         disassociation (pmfRxMgmt), SA Query answers, an SA Query probe after an unprotected deauthentication, a
//         protected deauthentication of our own (joinTeardown).
//
// Secrets (the password, SAE state, PMK, IGTK, GTK copy) stay in the WTLWireless members named in WTLWireless.hpp and are
// wiped on teardown and disconnect. Nothing here logs or publishes them; properties carry counters and status codes only.

#include "WTLWireless.hpp"
#include "MtkCrypto.h"
#include "MtkCrypto256.h"
#include <sys/random.h>

namespace {
constexpr uint32_t SAE_RETRANS_TICKS = 400;    // dot11RSNASAERetransPeriod is 40 TU; APs need longer for H&P on a slow CPU
constexpr int SAE_TRIES = 5;
constexpr uint32_t DMA_CTL_LAST_SEC0 = 1u << 30;   // as MtkNet.cpp: the whole frame is in this DMA buffer
constexpr uint32_t SAE_TOTAL_TICKS = 5000;     // R1 H5: the whole SAE exchange, however many tokens / retransmissions
constexpr uint32_t SAQ_RETRY_TICKS = 201, SAQ_TIMEOUT_TICKS = 1000;   // dot11AssociationSAQuery{Retry,Maximum}Timeout
inline uint16_t le16(const uint8_t *p) { return (uint16_t)(p[1] << 8 | p[0]); }
inline uint32_t le32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
} // namespace

// ---------------------------------------------------------------- what to join with

void WTLWireless::wpa3Choose() {
    tgtAkm = 2;
    tgtMfp = tgtMfpr = tgtH2e = false;
    tgtRsnxeLen = 0;
    for (const uint8_t *ie = tgtIe, *end = tgtIe + tgtIeLen; ie + 2 <= end && ie + 2 + ie[1] <= end; ie += 2 + ie[1])
        if (ie[0] == 244 && (size_t)ie[1] + 2 <= sizeof(tgtRsnxe)) { tgtRsnxeLen = (uint16_t)(ie[1] + 2); memcpy(tgtRsnxe, ie, tgtRsnxeLen); break; }
    if (!saeArg || !wantSae || !tgtRsn || !tgtRsnIeLen) return;
    mtk_rsn_info r;
    if (mtk_rsn_parse(tgtRsnIe, tgtRsnIeLen, &r)) return;
    if (!(r.akm_types & (1u << 8)) || !(r.pairwise & MTK_CIPHER_CCMP) || r.group != 4) return;
    if (r.gmgmt && r.gmgmt != 6) return;
    if (!(r.caps & MTK_RSN_CAP_MFPC)) return;
    tgtAkm = 8;
    tgtMfp = true;
    tgtMfpr = (r.caps & MTK_RSN_CAP_MFPR) != 0;
    tgtH2e = mtk_rsnxe_has_h2e(tgtRsnxe, tgtRsnxeLen) != 0;
}

// Our RSN element: PSK as before (22 bytes), or SAE with MFPC, MFPR as the AP has it, PMKID count 0 and BIP-CMAC-128
size_t WTLWireless::ownRsnIe(uint8_t *out) {
    if (tgtAkm != 8) return mtk_rsn_ie_psk(out, tgtGroup);
    return mtk_rsn_ie_build(out, tgtGroup, 8, (uint16_t)(MTK_RSN_CAP_MFPC | (tgtMfpr ? MTK_RSN_CAP_MFPR : 0)), nullptr);
}

// RSNX element with the H2E bit when this SAE join uses hash-to-element (802.11-2020 9.4.2.241), else nothing
size_t WTLWireless::ownRsnxe(uint8_t *out) {
    return (tgtRsn && tgtAkm == 8 && tgtH2e) ? mtk_rsnxe_build_h2e(out) : 0;
}

// ---------------------------------------------------------------- SAE authentication

void WTLWireless::saeKeepCounters() {
    saeIgnored += sae.ignored;
    saeBadCommits += sae.bad_commits;
    saeBadConfirms += sae.bad_confirms;
    saeSync += sae.sync;
    sae.ignored = sae.bad_commits = sae.bad_confirms = sae.sync = 0;
}

void WTLWireless::saeWipe() {
    saeKeepCounters();
    mtk_sae_clear(&sae);
    mtk_zero(saePmk, sizeof(saePmk));
    for (int i = 0; i < 4; i++) mtk_zero(saeQ[i].f, sizeof(saeQ[i].f));
    saeQHead = saeQTail = 0;
    saeConfirmSent = false;
}

// From the ROC grant: derive the PWE (H&P: 40 rounds, or H2E) and send the first commit
void WTLWireless::saeAuthStart() {
    mtk_sae_params sp;
    bzero(&sp, sizeof(sp));
    sp.own = mac;
    sp.peer = tgtBssid;
    sp.ssid = reinterpret_cast<const uint8_t *>(tgtSsid);
    sp.ssid_len = tgtSsidLen;
    sp.password = wantSaePw;
    sp.password_len = wantSaePwLen;
    sp.h2e = tgtH2e ? 1 : 0;
    sp.random = &WTLWireless::secRandom;
    sp.random_ctx = this;
    saeWipe();
    if (!wantSaePwLen || mtk_sae_init(&sae, &sp)) {
        saeFails++;
        wpa3Publish();
        joinFail(MTK_JOIN_SECURITY);
        return;
    }
    joinDeadline = ticks + SAE_TOTAL_TICKS;    // joinDeadline was the ROC's; state 2 on an SAE join uses it from here
    saeSend(false);
}

// Commit (sequence 1, status 0 or 126) or confirm (sequence 2); the answers come through noteMgmt -> saeNoteAuth
void WTLWireless::saeSend(bool confirm) {
    uint8_t f[30 + MTK_SAE_COMMIT_MAX];
    mgmtHeader(f, 0xb0);
    size_t n;
    if (confirm) {
        n = mtk_sae_write_confirm(&sae, f + 30, sizeof(f) - 30);
        mtk_sae_auth_hdr(f + 24, 2, MTK_ST_SUCCESS);
    } else {
        n = mtk_sae_write_commit(&sae, f + 30, sizeof(f) - 30);
        mtk_sae_auth_hdr(f + 24, 1, mtk_sae_commit_status(&sae));
    }
    mgmtLen = 0;
    wantFc = 0xb0;
    if (n && txMgmt(f, (uint32_t)(30 + n), 11)) {
        authTx++;
        if (confirm) saeConfirms++;
        else saeCommits++;
    }
    mtk_zero(f, sizeof(f));
    joinTries++;
    joinPhaseEnd = ticks + SAE_RETRANS_TICKS;
}

// RX path (noteMgmt, wantFc 0xb0 on an SAE join): an authentication frame from the AP to us, queued for the tick. The
// frame is located from the RX descriptor (byte count, header offset) so the SAE body length is exact.
void WTLWireless::saeNoteAuth(const uint8_t *p, uint32_t len) {
    if (len < 16) return;
    // R1 M4: this runs before rxFrame, so it needs rxFrame's descriptor checks itself: a frame split over DMA sections, a
    // length / FCS / ICV error never reaches the SAE machine
    if (!mtk_rxd_sane((rxCtrl & DMA_CTL_LAST_SEC0) != 0, le32(p + 4), le32(p + 8), le32(p + 12))) { saeRxBad++; return; }
    uint32_t total = le32(p) & 0xffff;
    if (total && total < len) len = total;
    uint32_t off = rxFrameOffset(le32(p + 4), le32(p + 8));
    if (off + 30 > len || p[off] != 0xb0) return;
    const uint8_t *f = p + off;
    // to us, from the AP (A2) of our BSS (A3, R1 M4)
    if (memcmp(f + 4, mac, 6) || mtk_mgmt_src(f, len - off, tgtBssid) != MTK_MGMT_FROM_AP) return;
    uint32_t n = len - off;
    if (n > sizeof(saeQ[0].f)) { saeQDropped++; return; }      // R1 M4: cut off, the trailer would be lost: drop, not truncate
    uint8_t next = (uint8_t)((saeQHead + 1) % 4);
    if (next == saeQTail) { saeQDropped++; return; }
    memcpy(saeQ[saeQHead].f, f, n);
    saeQ[saeQHead].len = (uint16_t)n;
    saeQHead = next;
}

// Join state 2 on an SAE join: feed queued frames to the SAE machine, retransmit on the timer
void WTLWireless::saeAuthService() {
    while (saeQTail != saeQHead) {
        AuthEvt &e = saeQ[saeQTail];
        saeQTail = (uint8_t)((saeQTail + 1) % 4);
        uint16_t alg = le16(e.f + 24), seq = le16(e.f + 26), st = le16(e.f + 28);
        setNum("MtkW5AuthResp", (uint32_t)alg << 16 | (uint32_t)seq << 8 | (st & 0xff));
        int r = MTK_SAE_RX_IGNORE;
        if (alg != MTK_SAE_AUTH_ALG) {
            // R1 H4: not SAE. Unauthenticated like everything here, so no reason to give up an exchange the AP may still
            // be running; an AP without SAE answers alg 3 / status 13 (a rejection below) or lets the deadline run out.
            saeAlgIgnored++;
        } else if (seq == 1) {
            r = mtk_sae_rx_commit(&sae, st, e.f + 30, e.len - 30u);
        } else if (seq == 2) {
            r = mtk_sae_rx_confirm(&sae, st, e.f + 30, e.len - 30u);
        }
        mtk_zero(e.f, e.len);
        if (r == MTK_SAE_RX_SEND_CONFIRM) {
            // R1 H5: a fresh retry budget only on COMMITTED -> CONFIRMED; a retransmitted AP commit gets our confirm again
            // (bounded by dot11RSNASAESync in MtkSae.c) but does not extend the exchange
            if (!saeConfirmSent) joinTries = 0;
            saeConfirmSent = true;
            saeSend(true);
        } else if (r == MTK_SAE_RX_RESEND_COMMIT) {
            saeTokens++;
            joinTries = 0;
            saeSend(false);
        } else if (r == MTK_SAE_RX_ACCEPTED) {
            memcpy(saePmk, sae.pmk, 32);
            saeKeepCounters();
            mtk_sae_clear(&sae);
            for (int i = 0; i < 4; i++) mtk_zero(saeQ[i].f, sizeof(saeQ[i].f));
            saeQHead = saeQTail = 0;
            saeOk++;
            wpa3Publish();
            wantFc = 0;
            joinState = 3;
            joinTries = 0;
            sendAssoc();
            return;
        } else if (r == MTK_SAE_RX_FAIL) {
            saeLastStatus = sae.last_status;
            saeFails++;
            wpa3Publish();
            joinFail(MTK_JOIN_AUTH_REJECT);     // the AP refused explicitly (77, 123, 1, ...)
            return;
        }
    }
    if ((int32_t)(ticks - joinDeadline) >= 0) {  // R1 H5: overall deadline, tokens and resent commits included
        saeFails++;
        saeDeadlineHits++;
        wpa3Publish();
        joinFail(saeConfirmSent ? MTK_JOIN_WRONG_KEY : MTK_JOIN_AUTH_TIMEOUT);
        return;
    }
    if ((int32_t)(ticks - joinPhaseEnd) >= 0) {
        if (joinTries < SAE_TRIES) {
            saeSend(saeConfirmSent);
        } else {
            saeFails++;
            wpa3Publish();
            // a confirm sent and never answered: most likely a wrong password (the AP drops a bad confirm silently)
            joinFail(saeConfirmSent ? MTK_JOIN_WRONG_KEY : MTK_JOIN_AUTH_TIMEOUT);
        }
    }
}

// ---------------------------------------------------------------- PMF: RX of management frames, SA Query

// From rxFrame, management frames of our AP while PMF is in force (keys installed). Returns true when the frame was
// handled or dropped here, false to let the normal path go on (a protected deauthentication to us, block ack actions).
// R1 M1: a protected unicast management frame the hardware decrypted must carry a PN above the last one accepted (its own
// counter, not the data TIDs'). Without a PN in the RX descriptor nothing can be checked (counted). false = replay, drop.
bool WTLWireless::pmfPnCheck(bool hasPn, uint64_t pn) {
    if (!pmfPnOn) return true;
    if (!hasPn) { pmfPnMissing++; return true; }
    if (!mtk_mgmt_pn_accept(&rxPnMgmt, pn)) { pmfPnReplay++; return false; }
    pmfPnOk++;
    return true;
}

bool WTLWireless::pmfRxMgmt(const uint8_t *f, uint32_t flen, bool decrypted, uint32_t secMode, bool hasPn, uint64_t pn) {
    if (flen < 24) return false;
    // R1 K2: A3 == BSSID with another transmitter in A2 is a spoof. It used to go back to the normal path, which only looked
    // at A1 / A3, so one unprotected deauth / DELBA with a made-up A2 bypassed PMF. Dropped here; the normal path checks A2 too.
    int src = mtk_mgmt_src(f, flen, tgtBssid);
    if (src == MTK_MGMT_OTHER) return false;
    if (src == MTK_MGMT_SPOOF) { pmfSpoofDrop++; return true; }
    uint8_t sub = (f[0] >> 4) & 0xf;
    bool prot = (f[1] & 0x40) != 0;
    bool hwOk = prot && decrypted && secMode == 4;
    if (sub == 12 || sub == 10) {                                   // deauthentication / disassociation
        if (f[4] & 1) {
            // group addressed: BIP (MME with the IGTK), IPN above the last one
            uint16_t kid = 0;
            uint64_t ipn = 0;
            int v = igtkSet ? mtk_bip_verify(igtk, f, flen, &kid, &ipn) : -1;
            if (v != 1 || kid != igtkId) { bipBad++; return true; }
            if (ipn <= igtkIpn) { bipReplay++; return true; }
            igtkIpn = ipn;
            bipOk++;
            if (flen < 26 + MTK_MME_LEN) return true;              // R1 N2: a reason code ahead of the MME, else no reason
            lastDeauth = (uint32_t)sub << 16 | le16(f + 24);
            deauths++;
            deauthPendingReason = le16(f + 24);
            linkLost();
            return true;
        }
        if (memcmp(f + 4, mac, 6)) return true;
        if (hwOk) return !pmfPnCheck(hasPn, pn);                    // a valid protected one: the usual teardown (not a replay)
        pmfUnprotDrop++;
        // unprotected: maybe spoofed. Reason 6 / 7 (class 2 / 3 frame from a non-associated station) means the AP may
        // have lost our association: ask it with an SA Query; no answer within a second ends the link (pmfService).
        if (!prot && flen >= 26 && (le16(f + 24) == 6 || le16(f + 24) == 7) && !saqActive) saqSendPending = true;
        return true;
    }
    if (sub == 13) {                                                // action
        if (memcmp(f + 4, mac, 6)) return false;
        if (!prot) {
            // robust categories we act on (block ack 3, SA Query 8) must come protected now
            if (flen >= 25 && (f[24] == 3 || f[24] == 8)) { pmfUnprotDrop++; return true; }
            return false;
        }
        if (!hwOk) { pmfUnprotDrop++; return true; }
        if (!pmfPnCheck(hasPn, pn)) return true;                    // R1 M1: replayed DELBA / ADDBA / SA Query
        if (flen >= 28 && f[24] == 8) {                             // SA Query (the hardware stripped CCMP header / MIC)
            saqRx++;
            if (f[25] == 0) {                                       // request: answer with the same transaction id
                if (!mtk_saq_reply_push(&saqReplyQ, f + 26)) saqReplyDropped++;
            } else if (f[25] == 1 && saqActive && mtk_saq_ids_match(&saqIds, f + 26)) {
                saqActive = false;                                  // the AP still knows us: the deauth was not its own
                step("PMF: SA Query answered, unprotected deauthentication ignored");
            }
            return true;
        }
        return false;
    }
    return false;
}

// Tick: SA Query answers and probes, published counters
void WTLWireless::pmfService() {
    if (!tgtMfp || !ptkInstalled || joinState != 5) {
        saqSendPending = saqActive = false;
        saqReplyQ = {};
        return;
    }
    uint8_t f[28], id[2];
    while (mtk_saq_reply_pop(&saqReplyQ, id)) {
        mgmtHeader(f, 0xd0);
        f[24] = 8; f[25] = 1; f[26] = id[0]; f[27] = id[1];
        if (txMgmtProt(f, 28, 13)) saqReplies++;
    }
    if (saqSendPending && !saqActive) {
        saqSendPending = false;
        saqActive = true;
        saqStartedAt = ticks;
        saqLastTx = ticks - SAQ_RETRY_TICKS;
        mtk_saq_ids_reset(&saqIds);
        saqProbes++;
    }
    if (saqActive) {
        if (ticks - saqStartedAt >= SAQ_TIMEOUT_TICKS) {
            saqActive = false;
            saqTimeouts++;
            step("PMF: no SA Query answer after an unprotected deauthentication, the link is gone");
            deauthPendingReason = 7;
            linkLost();
        } else if (ticks - saqLastTx >= SAQ_RETRY_TICKS) {
            saqLastTx = ticks;
            read_random(id, 2);                                     // R1 N6: a fresh transaction id per request
            mtk_saq_ids_add(&saqIds, id);
            mgmtHeader(f, 0xd0);
            f[24] = 8; f[25] = 0; f[26] = id[0]; f[27] = id[1];
            txMgmtProt(f, 28, 13);
        }
    }
}

void WTLWireless::wpa3Publish() {
    static const char *const m3x[5] = {"none", "match", "missing", "extra", "differs"};   // MTK_M3X_*
    char s[512];
    snprintf(s, sizeof(s), "%s; ok %u fail %u last status %u; commits %u confirms %u tokens %u qdrop %u; bip ok %u bad %u replay %u"
             "; saq rx %u replies %u (dropped %u) probes %u timeouts %u; unprot drop %u spoof drop %u; igtk fw %d; key refused %u"
             "; akm %u m3 rsnxe %s; sae ignored %u (bad commit %u confirm %u, alg %u) sync %u deadline %u rxbad %u; td seen %u applied %u%s; mgmt pn %s ok %u replay %u nopn %u",
             saeArg ? "on (mtksae=1)" : "off", saeOk, saeFails, saeLastStatus, saeCommits, saeConfirms, saeTokens, saeQDropped,
             bipOk, bipBad, bipReplay, saqRx, saqReplies, saqReplyDropped, saqProbes, saqTimeouts, pmfUnprotDrop, pmfSpoofDrop, igtkFwRc,
             joinKeyRefused, tgtAkm, m3x[supp.m3_rsnxe < 5 ? supp.m3_rsnxe : 0], saeIgnored + sae.ignored,
             saeBadCommits + sae.bad_commits, saeBadConfirms + sae.bad_confirms, saeAlgIgnored, saeSync + sae.sync, saeDeadlineHits, saeRxBad,
             tdSeen, tdApplied, wantSaeNoPsk ? " (wpa3 only)" : "", pmfPnOn ? "on" : "off", pmfPnOk, pmfPnReplay,
             pmfPnMissing);
    setProperty("MtkSae", s);
}
