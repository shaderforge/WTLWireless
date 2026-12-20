// <wtl> project: wtlwireless | file: src/core/MtkSec.cpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// W2: WPA2-PSK glue between the data path and the supplicant in MtkSupp.c.
// EAPOL frames from the AP are queued by rxFrame (MtkNet.cpp) and fed to mtk_supp_rx from the tick
// (secService). The supplicant's callbacks never poll the rings or issue firmware commands: txEapol only queues
// a frame, and the key callbacks only stash the keys. secInstallService then installs them from the tick in the
// order Linux mt7925 and itlmt7925 use: message 4 on air (its TX-free seen, 100 ms bound), BSS_INFO with the
// WPA2 security values (mt7925_mcu_bss_sec_tlv, what Linux sends at its first set_key), the pairwise key, the
// group key, then the port opens and en1 reports link up.

#include "WTLWireless.hpp"
#include "MtkCrypto.h"
#include <sys/random.h>

namespace {
constexpr uint8_t LMAC_AC_BE = 1;
constexpr uint8_t RATE_IDX_OFDM6 = 18;
constexpr uint8_t CIPHER_CCMP = 4;
constexpr uint32_t M4_FREE_WAIT_TICKS = 100;
const uint8_t kSnap[6] = {0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00};
} // namespace

void WTLWireless::secReset() {
    mtk_supp_clear(&supp);
    suppActive = false;
    ptkInstalled = false;
    pendingTkSet = pendingGtkSet = false;
    mtk_zero(pendingTk, sizeof(pendingTk));
    mtk_zero(pendingGtk, sizeof(pendingGtk));
    pendingGtkLen = pendingGtkId = 0;
    // M7 O5.2c: PMF keys and SA Query state
    igtkSet = pendingIgtkSet = curGtkSet = false;
    mtk_zero(igtk, sizeof(igtk));
    mtk_zero(pendingIgtk, sizeof(pendingIgtk));
    mtk_zero(curGtk, sizeof(curGtk));
    igtkIpn = pendingIgtkIpn = 0;
    saqActive = saqSendPending = false;
    saqReplyQ = {};
    mtk_saq_ids_reset(&saqIds);
    eapolSlot = -1;
    eapolQHead = eapolQTail = 0;
    mtk_zero(eapolQ, sizeof(eapolQ));           // R1 M3: queued EAPOL frames carry the wrapped GTK / IGTK
}

// R1 M3: every secret the core holds, for stop() and the shutdown / restart quiesce
void WTLWireless::wipeSecrets() {
    secReset();
    mtk_zero(wantPmk, sizeof(wantPmk));
    mtk_zero(wantSaePw, sizeof(wantSaePw));
    wantSaePwLen = 0;
    saeWipe();
    mtk_zero(autoNets, sizeof(autoNets));
}

// Associated to a WPA2-PSK network: arm the supplicant with the PMK, our RSN element (the one in the association
// request) and the AP's (its beacon's, for the message 3 check). The EAPOL queue is left alone: message 1 may
// already be waiting in it.
void WTLWireless::secStart() {
    mtk_supp_ops ops = {this, &WTLWireless::secSendEapol, &WTLWireless::secInstallPtk, &WTLWireless::secInstallGtk,
                        &WTLWireless::secRandom, &WTLWireless::secInstallIgtk};
    uint8_t own[96];
    size_t ownLen = ownRsnIe(own);              // the RSN element (and RSNX) of our association request, for message 2
    ownLen += ownRsnxe(own + ownLen);
    // M7 O5.2c: an SAE join takes the PMK the SAE exchange produced, AKM 8 (KDF-SHA256 PTK, AES-CMAC MIC) and PMF.
    // R1 H2: the beacon's RSNXE goes to the supplicant for PSK too (AKM 2 keeps descriptor version 2, no PMF); its message 3
    // check is lenient for PSK (mtk_supp_rsnxe_ok), so a transition AP that leaves the RSNXE out for PSK stations still works.
    mtk_supp_init(&supp, &ops, tgtAkm == 8 ? saePmk : wantPmk, tgtBssid, mac, own, ownLen, tgtRsnIe, tgtRsnIeLen);
    mtk_supp_set_akm(&supp, tgtAkm, tgtAkm == 8 && tgtMfp, tgtRsnxeLen ? tgtRsnxe : nullptr, tgtRsnxeLen);
    mtk_zero(own, sizeof(own));
    suppActive = true;
    ptkInstalled = false;
    portOpen = false;
    pendingTkSet = pendingGtkSet = false;
    eapolSlot = -1;
}

// From rxFrame: one EAPOL frame (version byte first) from the AP, protected or not
void WTLWireless::secQueueEapol(const uint8_t *p, uint32_t len) {
    if (len < 4 || len > MTK_EAPOL_MAX) { eapolQDropped++; return; }
    uint8_t next = (uint8_t)((eapolQHead + 1) % 4);
    if (next == eapolQTail) { eapolQDropped++; return; }
    EapolEvt &e = eapolQ[eapolQHead];
    e.len = (uint16_t)len;
    memcpy(e.f, p, len);
    eapolQHead = next;
}

// Tick: feed the supplicant, then install whatever keys it handed over
void WTLWireless::secService() {
    while (eapolQTail != eapolQHead) {
        if (!suppActive) {
            if (joinState == 3) break;          // message 1 ahead of the association response: keep it for secStart
            EapolEvt &d = eapolQ[eapolQTail];
            eapolQTail = (uint8_t)((eapolQTail + 1) % 4);
            mtk_zero(d.f, d.len);
            eapolQDropped++;
            continue;
        }
        EapolEvt &e = eapolQ[eapolQTail];
        eapolQTail = (uint8_t)((eapolQTail + 1) % 4);
        int r = mtk_supp_rx(&supp, e.f, e.len);
        mtk_zero(e.f, e.len);
        if (r == MTK_SUPP_OK_DONE) secTransitionDisable();          // R1 H6
        if (r == MTK_SUPP_OK_DONE || r == MTK_SUPP_ERR_IE) wpa3Publish();   // R1 H2: what message 3's RSNXE was
        if (r == MTK_SUPP_ERR_IE) {
            // the RSN element in message 3 is not the beacon's: a downgrade attempt or a misconfigured AP
            joinTeardown(17);                           // reason 17: information element differs
            lastResult = MTK_JOIN_RSN_MISMATCH;
            joinFailures++;
            cmResult(lastResult);
            step("W5 fail: RSN element in message 3 differs from the beacon");
            return;
        }
    }
    if (!suppActive) return;
    if (pendingTkSet || pendingGtkSet) {
        if (!secInstallService()) return;
    }
    if (pendingIgtkSet && !pendingTkSet && !pendingGtkSet) {        // M7 O5.2c: after the GTK it belongs to
        igtkSet = true;
        memcpy(igtk, pendingIgtk, 16);
        igtkId = pendingIgtkId;
        igtkIpn = pendingIgtkIpn;
        mtk_zero(pendingIgtk, sizeof(pendingIgtk));
        pendingIgtkSet = false;
        igtkFwRc = staKeyBip(true);         // best effort: broadcast deauth / disassoc are checked in software anyway
        setNum("MtkSaeIgtkFw", (uint32_t)igtkFwRc);
    }
    if (joinState == 4 && ptkInstalled && supp.state == MTK_SUPP_DONE && !pendingTkSet && !pendingGtkSet && !pendingIgtkSet) joinUp();
}

// Install the pending keys once the last EAPOL frame we sent (message 4, or a protected message 4 on a PTK
// rekey, or group message 2) has left the card, so the frame cannot go out under the new key. Returns false
// while still waiting or after a failure (joinFail was called).
bool WTLWireless::secInstallService() {
    if (eapolSlot >= 0) {
        if (txBusy[eapolSlot] && ticks - eapolSentAt < M4_FREE_WAIT_TICKS) return false;
        eapolSlot = -1;
    }
    if (pendingTkSet) {
        if (secCipher != CIPHER_CCMP) {
            secCipher = CIPHER_CCMP;
            int rb = bssInfo(true);
            setNum("MtkW2BssSec", (uint32_t)rb);
            if (rb) { secInstallFails++; joinFail(MTK_JOIN_KEY_INSTALL); return false; }
        }
        int rk = staKey(true, 0, pendingTk, 16, true);
        setNum("MtkW2PtkInstall", (uint32_t)rk);
        mtk_zero(pendingTk, sizeof(pendingTk));
        pendingTkSet = false;
        if (rk) { secInstallFails++; joinFail(MTK_JOIN_KEY_INSTALL); return false; }
        for (int i = 0; i < 8; i++) rxPn[i] = 0;                 // new pairwise key: replay counters restart
        rxPnMgmt = 0;                                             // R1 M1: and the one of protected management frames
        ptkInstalled = true;
        secInstalls++;
    }
    if (pendingGtkSet) {
        int rg = staKey(false, pendingGtkId, pendingGtk, pendingGtkLen, true);
        setNum("MtkW2GtkInstall", (uint32_t)rg);
        gtkId = pendingGtkId;
        curGtkSet = pendingGtkLen == 16;        // M7 O5.2c: the firmware takes the IGTK together with the CCMP GTK
        if (curGtkSet) memcpy(curGtk, pendingGtk, 16);
        mtk_zero(pendingGtk, sizeof(pendingGtk));
        pendingGtkSet = false;
        if (rg) { secInstallFails++; joinFail(MTK_JOIN_KEY_INSTALL); return false; }
        uint64_t rsc = 0;                                         // Key RSC: the group PN the AP has reached
        for (int i = 5; i >= 0; i--) rsc = rsc << 8 | pendingGtkRsc[i];
        for (int i = 8; i < 16; i++) rxPn[i] = rsc;
        secInstalls++;
        if (igtkSet && !pendingIgtkSet) igtkFwRc = staKeyBip(true);   // a group rekey without a new IGTK: renew the pair
    }
    return true;
}

// CCMP replay check at delivery (after the block-ack reorder), as mt76_check_ccmp_pn: a PN not above the last one
// accepted on that key and TID is a replay. slot -1 = not a protected CCMP frame, nothing to check.
bool WTLWireless::pnAccept(int slot, uint64_t pn) {
    if (slot < 0) return true;
    if (pn <= rxPn[slot]) { rxPnReplays++; return false; }
    rxPn[slot] = pn;
    return true;
}

// One EAPOL frame to the AP as 802.11 data (QoS TID 0 when WMM was negotiated): LLC/SNAP 0x888E, fixed OFDM 6 Mb/s
// (what mac80211's USE_MINRATE gives EAPOL), TX status on, block ack off. protect = the hardware encrypts it with
// the installed PTK (FC Protected and TXD3 PROTECT_FRAME). Never polls; remembers the slot so a key install can
// wait until the frame has left.
bool WTLWireless::txEapol(const uint8_t *eapol, uint32_t len, bool protect) {
    if (!linkUp || len + 34 > 1900) return false;
    if (!txSlotReady(true)) return false;
    uint8_t *f = txData.bufs.va + txData.head * txData.bufSize + 128;
    bool qos = htActive;
    uint32_t h = qos ? 26 : 24;
    f[0] = qos ? 0x88 : 0x08;                   // QoS data / data
    f[1] = (uint8_t)(0x01 | (protect ? 0x40 : 0));   // ToDS, Protected
    f[2] = f[3] = 0;
    memcpy(f + 4, tgtBssid, 6);
    memcpy(f + 10, mac, 6);
    memcpy(f + 16, tgtBssid, 6);
    f[22] = f[23] = 0;
    if (qos) f[24] = f[25] = 0;
    memcpy(f + h, kSnap, 6);
    f[h + 6] = 0x88;
    f[h + 7] = 0x8e;
    memcpy(f + h + 8, eapol, len);
    uint16_t slot = txData.head;
    txQueue(h + 8 + len, LMAC_AC_BE, 2, qos ? 8 : 0, RATE_IDX_OFDM6, false, true, h, 0, protect);
    txEapolCount++;
    eapolSlot = slot;
    eapolSentAt = ticks;
    return true;
}

// ---------------------------------------------------------------- supplicant callbacks (inside mtk_supp_rx)

int WTLWireless::secSendEapol(void *ctx, const uint8_t *f, size_t n, int protect) {
    return static_cast<WTLWireless *>(ctx)->txEapol(f, (uint32_t)n, protect != 0) ? 0 : -1;
}

int WTLWireless::secInstallPtk(void *ctx, const uint8_t tk[16]) {
    WTLWireless *self = static_cast<WTLWireless *>(ctx);
    memcpy(self->pendingTk, tk, 16);
    self->pendingTkSet = true;
    return 0;
}

int WTLWireless::secInstallGtk(void *ctx, int keyid, const uint8_t *gtk, size_t gtklen, const uint8_t rsc[8]) {
    WTLWireless *self = static_cast<WTLWireless *>(ctx);
    if (gtklen != 16 && gtklen != 32) return -1;
    memcpy(self->pendingGtk, gtk, gtklen);
    memcpy(self->pendingGtkRsc, rsc, 8);        // seeds the group replay counters at install time
    self->pendingGtkLen = (uint8_t)gtklen;
    self->pendingGtkId = (uint8_t)keyid;
    self->pendingGtkSet = true;
    return 0;
}

void WTLWireless::secRandom(void *, uint8_t *buf, size_t n) {
    read_random(buf, (u_int)n);
}

// M7 O5.2c: the IGTK from message 3 or a group message 1 (only when PMF was negotiated). Stashed like the GTK; the tick
// takes it over once the GTK is in (secService). The IPN is the replay floor for BIP.
int WTLWireless::secInstallIgtk(void *ctx, int keyid, const uint8_t key[16], const uint8_t ipn[6]) {
    WTLWireless *self = static_cast<WTLWireless *>(ctx);
    memcpy(self->pendingIgtk, key, 16);
    self->pendingIgtkId = (uint8_t)keyid;
    uint64_t v = 0;
    for (int i = 5; i >= 0; i--) v = v << 8 | ipn[i];
    self->pendingIgtkIpn = v;
    self->pendingIgtkSet = true;
    return 0;
}

// R1 H6: the AP said "transition disable" (WPA3-Personal bit) in a verified message 3. WCL never sees message 3 (the 4-way
// runs in the core), so the core keeps it: no PSK fallback and no PBKDF2 PMK for this request any more, and later SAE
// requests for the same SSID are WPA3-only too (coreJoin, until the driver restarts). Only with mtksae=1 on an SAE request:
// with mtksae=0 we could not reach the network any other way than PSK.
void WTLWireless::secTransitionDisable() {
    if (!supp.td_bits) return;
    tdSeen++;
    if (!mtk_td_disables_psk(supp.td_bits, saeArg, wantSae)) { wpa3Publish(); return; }
    if (!wantSaeNoPsk) tdApplied++;
    wantSaeNoPsk = true;
    wantHasPmk = false;
    mtk_zero(wantPmk, sizeof(wantPmk));
    memcpy(tdSsid, wantSsid, sizeof(tdSsid));
    tdSsidLen = wantSsidLen;
    step("W5 transition disable from the AP: WPA3-SAE only for this network");
}

bool WTLWireless::tdFor(const uint8_t *ssid, uint8_t len) const {
    return tdSsidLen && len == tdSsidLen && !memcmp(ssid, tdSsid, len);
}
