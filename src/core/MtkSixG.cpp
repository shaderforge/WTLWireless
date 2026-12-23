// <wtl> project: wtlwireless | file: src/core/MtkSixG.cpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// M7 6G: the core side of 6 GHz (Wi-Fi 6E), behind boot-arg mtk6g (0 = off: nothing here runs, every firmware message and
// frame is what it was). The decisions are in MtkSixG.h (host tested); here the state, the boot-args, the property MtkSixG,
// the 6 GHz part of the target parse and of the association request, and the hooks the WPA3 code fills.
//
//   mtk6g=1  scan and show: 6 GHz channels in the firmware's channel domain (non-PSC NO_IR: probes on PSC only), the 6 GHz
//            SKU table, 6 GHz channels in front-end / user scans, beacons with their 6 GHz band and channel. 6 GHz BSSs are
//            never joined (bssJoinable), a join request for one is refused ("scan only").
//   mtk6g=2  join allowed: mtk_six_join_check + sixJoinWhyFor decide per BSS. They need SAE with hash-to-element and PMF
//            (MtkWpa3.cpp, boot-arg mtksae=1) and an SAE join request (password); mtksae=0: "needs SAE".
//   mtk6gopt bits (MtkSixG.h MTK_6G_OPT_*): probe IEs for band 3, RNR-guided scan, active on every channel, PLATFORM_CONFIG
//            (native), 6 GHz in every scan, 0x20 = run even when the firmware does not report MT_NIC_CAP_6G, 0x40 = no 160 MHz.
#include "WTLWireless.hpp"
#include <pexpert/pexpert.h>

namespace {
inline void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
constexpr uint32_t MTK_6G_OPT_FORCE_HW = 1u << 5;
}

// From start(), next to mtkhe / mtk160
void WTLWireless::sixInit() {
    uint32_t a = 0;
    if (PE_parse_boot_argn("mtk6g", &a, sizeof(a)) && (a == MTK_6G_SCAN || a == MTK_6G_JOIN)) sixArg = a;
    if (!sixArg) return;
    uint32_t o = 0;
    if (PE_parse_boot_argn("mtk6gopt", &o, sizeof(o))) sixOpt = o & 0x7fu;
    sixPublish("on, firmware not up yet");
}

// The 6 GHz channels of the country in force (ascending) with the flags the firmware gets (regdb's, NO_IR off PSC). 0 when
// mtk6g=0, the firmware has no 6 GHz, or the country has no 6 GHz rule. ch / fwFlags hold MTK_REG6_MAX_CH entries.
bool WTLWireless::sixHw() const {
    return sixArg && chip && (chip->bands & MTK_BAND_6G) && fw6g != 0 && (fw6g != 0xff || (sixOpt & MTK_6G_OPT_FORCE_HW));
}

uint32_t WTLWireless::sixChannels(uint8_t *ch, uint32_t *fwFlags, int8_t *dbm, uint8_t *lpi) const {
    if (dbm) *dbm = 0;
    if (lpi) *lpi = 0;
    if (!sixHw()) return 0;
    uint32_t fl[MTK_REG6_MAX_CH];
    uint32_t n = mtk_reg6_channels(country, regDb, ch, fl, dbm, lpi);
    if (fwFlags)
        for (uint32_t i = 0; i < n; i++) fwFlags[i] = mtk_six_fw_flags(ch[i], fl[i], (sixOpt & MTK_6G_OPT_ACTIVE_ALL) != 0);
    return n;
}

bool WTLWireless::sixInDomain(uint8_t c) const {
    uint8_t ch[MTK_REG6_MAX_CH];
    uint32_t n = sixChannels(ch, nullptr);
    for (uint32_t i = 0; i < n; i++) if (ch[i] == c) return true;
    return false;
}

// MtkSixG: mode, firmware, the country's 6 GHz domain, scans, beacons, the join gate (no BSSIDs, no SSIDs)
void WTLWireless::sixPublish(const char *state) {
    if (!sixArg) return;
    uint8_t ch[MTK_REG6_MAX_CH];
    uint32_t fl[MTK_REG6_MAX_CH];
    int8_t dbm = 0;
    uint8_t lpi = 0;
    uint32_t n = sixChannels(ch, fl, &dbm, &lpi), psc = 0, act = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (mtk_six_is_psc(ch[i])) psc++;
        if (!(fl[i] & MTK_REG_F_NO_IR)) act++;
    }
    mtk_six_sec sec;
    secSixCaps(&sec, wantSae);
    char clc[24] = "-";
    if (sixClcSeen) snprintf(clc, sizeof(clc), "%02x%02x%02x%02x", sixClcRule[0], sixClcRule[1], sixClcRule[2], sixClcRule[3]);
    char s[512];
    snprintf(s, sizeof(s), "%s; mode %u (%s) opt %x; fw 6g %s; %c%c: %u ch (%u PSC, %u active) %d dBm%s; clc %s; "
             "scans %u (last %u ch, %u PSC); beacons %u (dropped %u, rx-hint %u odd %u); rnr %u; join %s (refused %u, joins %u ok %u, "
             "160 fallback %u, mcu %u%s, assoc caps %u); sec sae %u h2e %u pmf %u",
             state, sixArg, sixArg == MTK_6G_JOIN ? "join" : "scan", sixOpt,
             fw6g == 0xff ? "not reported" : fw6g ? "yes" : "no", country[0], country[1], n, psc, act, dbm, lpi ? " LPI" : "", clc,
             sixScans, sixScanN, sixScanPsc, sixBeacons, sixBeaconsDropped, sixRxHint, sixRxHintOdd, sixRnrSeen,
             mtk_six_why_name(sixLastWhy), sixRefused, sixJoins, sixJoinOk, sixFallback160, sixMcuErr, sixBlocked ? " held" : "",
             sixAssocCaps, sec.sae, sec.h2e, sec.pmf);
    setProperty("MtkSixG", s);
}

// Why the core would not join this 6 GHz BSS for a request with (saeRequest) or without an SAE password (MTK_6GW_OK = it
// would). On top of mtk_six_join_check: the AP's SAE suite as the WPA3 code joins it (AKM 8, CCMP, BIP-CMAC-128, MFPC:
// bssSaeOk) and its RSNXE with H2E, which 6 GHz requires (802.11ax 12.12.2, WPA3 spec 3.1: no hunting-and-pecking there).
int WTLWireless::sixJoinWhyFor(const MtkBss &b, bool saeRequest) const {
    mtk_six_sec sec;
    secSixCaps(&sec, saeRequest);
    bool hw = sixHw();
    bool he = chip && chip->he && fwHe != 0 && !heBlocked;
    int why = mtk_six_join_check(sixArg, hw, sixInDomain(b.ch), he, b.sec == MTK_SEC_RSN, b.akm, (b.flags & MTK_BSS_MFPR) != 0, &sec);
    if (why != MTK_6GW_OK) return why;
    if (sixBlocked) return MTK_6GW_FW_REFUSED;          // R3 M3
    mtk_he_ap he6;                                      // R3 K3: 6 GHz is HE only, the STA records need the AP's HE-MCS
    if (!mtk_he_parse(b.ie, b.ieLen, &he6) || he6.rx80 == MTK_HE_MAP_NONE) return MTK_6GW_AP_NO_HE;
    if (!bssSaeOk(b)) return MTK_6GW_AP_NO_SAE;
    if (!mtk_rsnxe_h2e(b.ie, b.ieLen)) return MTK_6GW_AP_NO_H2E;
    return MTK_6GW_OK;
}

// ---- hooks to the WPA3 code (MtkWpa3.cpp) ----------------------------------------------------------------------------
// secSixCaps: SAE (H&P + H2E, group 19) and PMF (IGTK, BIP-CMAC-128) are there with mtksae=1; the password is the one of the
// request (saeRequest) - WCL hands it only as an SAE join (0x1ba cipher 10). mtksae=0: all zero, "needs SAE" as before.
// secRsnIe / secRsnxe: the WPA3 code's own elements (wpa3Choose decided AKM 8, MFPC / MFPR, H2E for the target).
void WTLWireless::secSixCaps(mtk_six_sec *out, bool saeRequest) const {
    bzero(out, sizeof(*out));
    if (!saeArg) return;
    out->sae = 1;
    out->h2e = 1;
    out->pmf = 1;
    out->password = saeRequest ? 1 : 0;
}

uint32_t WTLWireless::secRsnIe(uint8_t *p) {
    return tgtRsn ? (uint32_t)ownRsnIe(p) : 0;
}

uint32_t WTLWireless::secRsnxe(uint8_t *p) {
    return (uint32_t)ownRsnxe(p);
}

// ---- the 6 GHz target (O5.2d) ------------------------------------------------------------------------------------------

// After parseAp's general part, for a 6 GHz target: HE always (6 GHz is HE only), no HT / VHT, the width from the HE Operation's
// 6 GHz Operation Information, up to 160 MHz unless the chip / Info.plist / a hold says less; the AP's HE 6 GHz capabilities.
void WTLWireless::sixParseAp() {
    apHt = apVht = false;
    apHe = mtk_he_parse(tgtIe, tgtIeLen, &apHeInfo) != 0;
    apHe6gCapa = mtk_he6g_parse(tgtIe, tgtIeLen);
    uint8_t prim = tgtCh, bw = 0, c = tgtCh, reg = 0;
    if (!mtk_six_op(tgtIe, tgtIeLen, &prim, &bw, &c, &reg) || prim != tgtCh) { prim = tgtCh; bw = 0; c = tgtCh; }
    uint8_t op[5] = {};
    if (!mtk_six_find_op(tgtIe, tgtIeLen, op)) bzero(op, sizeof(op));
    memcpy(apSixOp, op, 4);                             // raw primary / control / CCFS0 / CCFS1 for MtkHe160
    apSixBw = bw;
    apSixCenter = c;
    apSixReg = reg;
    mtk_six_tpe tpe[MTK_TPE_MAX];                       // R3 M2: diagnostics only
    mtk_six_tpe_find(tgtIe, tgtIeLen, tpe);
    {
        char s[160];
        int8_t e20 = mtk_six_tpe_eirp(tpe, 20), e160 = mtk_six_tpe_eirp(tpe, 160);
        snprintf(s, sizeof(s), "ap power %s; tpe local eirp %s 20 MHz %d.%d dBm, 160 MHz %d.%d; local psd %s; client eirp %s",
                 mtk_six_reg_name(reg), tpe[MTK_TPE_LOCAL_EIRP].have ? "yes" : "no", e20 / 2, (e20 & 1) ? 5 : 0, e160 / 2,
                 (e160 & 1) ? 5 : 0, tpe[MTK_TPE_LOCAL_PSD].have ? "yes" : "no", tpe[MTK_TPE_CLIENT_EIRP].have ? "yes" : "no");
        setProperty("MtkSixTpe", s);
    }
    // M7 PMF: MtkMaxBw (Info.plist 0..2, default 2) capped every 6 GHz join at 80 MHz; like the 5 GHz 160 path it now only
    // narrows below 80 (mtk_six_max_bw)
    uint8_t maxW = mtk_six_max_bw(chip ? chip->maxBw : 0, maxBw, six160Hold, (sixOpt & MTK_6G_OPT_NO160) != 0, &six160Why);
    // R3 K2: 160 only when the AP's HE capabilities offer it (Channel Width Set B3 and a RX 160 MHz HE-MCS map); else HE_V2
    // would carry no 160 MHz map for a 160 MHz RLM
    if (maxW >= MTK_BW_160 && bw == MTK_BW_160 && !mtk_six_ap_160(apHe, apHeInfo.phy[0], apHeInfo.rx160)) {
        maxW = MTK_BW_80;
        six160Why = MTK_SIXW_AP;
    }
    mtk_six_narrow(prim, &bw, &c, maxW);
    // a CCFS that does not fit the primary: 6 GHz blocks are fixed, so the block of that width around the primary is the AP's
    if (!mtk_six_block_ok(prim, bw, c)) c = mtk_six_center(prim, bw);
    if (!c || !mtk_six_block_ok(prim, bw, c)) { bw = 0; c = prim; }
    chBw = bw;
    chCenter = c;
    join6g160 = bw == MTK_BW_160;
    uint8_t nss = apHe ? mtk_he_map_nss(apHeInfo.rx80) : 1;
    if (join6g160 && apHe) {                            // R3 N2: at 160 MHz the 160 MHz map counts (2SS at 80, 1SS at 160)
        uint8_t n160 = mtk_he_map_nss(apHeInfo.rx160);
        if (n160 && n160 < nss) nss = n160;
    }
    apNss = nss >= 2 ? 2 : 1;
}

// R3 K3: the HE Capabilities and HE 6 GHz Band Capabilities of the association response (mac80211 takes the station's
// capabilities from there). Only an element that parses replaces the beacon's; a 160 MHz link keeps its width only when the
// response still offers 160 (else the records go out at 80 around the same primary, as after a refused 160).
void WTLWireless::sixAssocRespCaps(const uint8_t *ie, uint32_t len) {
    mtk_he_ap h;
    bool used = false;
    if (mtk_he_parse(ie, len, &h) && h.rx80 != MTK_HE_MAP_NONE) {
        apHeInfo.cap = h.cap;
        memcpy(apHeInfo.mac, h.mac, sizeof(apHeInfo.mac));
        memcpy(apHeInfo.phy, h.phy, sizeof(apHeInfo.phy));
        apHeInfo.rx80 = h.rx80; apHeInfo.tx80 = h.tx80;
        apHeInfo.rx160 = h.rx160; apHeInfo.tx160 = h.tx160;
        apHe = true;
        used = true;
    }
    uint16_t c = mtk_he6g_parse(ie, len);
    if (c) { apHe6gCapa = c; used = true; }
    if (used) sixAssocCaps++;
    if (chBw == MTK_BW_160 && !mtk_six_ap_160(apHe, apHeInfo.phy[0], apHeInfo.rx160)) {
        uint8_t bw = chBw, ctr = chCenter;
        mtk_six_narrow(tgtCh, &bw, &ctr, MTK_BW_80);
        chBw = bw;
        chCenter = ctr;
        six160Why = MTK_SIXW_AP;
    }
    uint8_t nss = mtk_he_map_nss(apHeInfo.rx80);
    if (chBw == MTK_BW_160) { uint8_t n160 = mtk_he_map_nss(apHeInfo.rx160); if (n160 && n160 < nss) nss = n160; }
    apNss = nss >= 2 ? 2 : 1;
}

// R3 K5: band-3 probe request elements (UNI_SCAN_IE, mtk6gopt 0x1), as mac80211's per-band part for 6 GHz: Supported Rates
// (OFDM), HE Capabilities (5/6 GHz widths, 160 unless the chip / mtk6gopt 0x40 say no), HE 6 GHz Band Capabilities. p has
// room for 64 bytes (scanStart's sc[]).
uint32_t WTLWireless::sixProbeIes(uint8_t *p) {
    uint8_t *s = p;
    p += mtk_six_rates_ie(p);
    bool w160 = chip && chip->maxBw >= MTK_BW_160 && !(sixOpt & MTK_6G_OPT_NO160);
    mtk_he_own own = { 1, (uint8_t)(maxBw >= 1), 2, (uint8_t)(w160 ? 1 : 0) };
    p += mtk_he_cap_ie(p, &own);
    p += mtk_he6g_cap_ie(p, MTK_HE6G_CAPA_OWN);
    return (uint32_t)(p - s);
}

// M7 PMF: MtkHe160 on 6 GHz (also without mtk160, which is the 5 GHz switch): the AP's operation as it says it (control,
// CCFS0 / CCFS1), what we join and why not 160. No BSSIDs / SSIDs.
void WTLWireless::six160Publish(const char *state) {
    char s[320];
    snprintf(s, sizeof(s), "6 GHz %s; ch %u AP ctl %02x ccfs0 %u ccfs1 %u -> AP %u MHz center %u; join %u MHz center %u (%s); "
             "160 offered %u ok %u fallback %u mcu %u; chip max_bw %u MtkMaxBw %u",
             state, tgtCh, apSixOp[1], apSixOp[2], apSixOp[3], 20u << apSixBw, apSixCenter, 20u << chBw, chCenter,
             mtk_six_w_name(six160Why), six160Offered, six160Ok, sixFallback160, sixMcuErr, chip ? chip->maxBw : 0, maxBw);
    setProperty("MtkHe160", s);
}

// The association request body for a 6 GHz target (802.11ax 26.17.2: no HT / VHT elements; HE Capabilities with the 5/6 GHz
// width bits, HE 6 GHz Band Capabilities). Capability: ESS | short slot (| privacy); the RSN / RSNXE from the security hooks.
uint8_t *WTLWireless::sixAssocIes(uint8_t *p) {
    put16(p, (uint16_t)(0x0401 | (tgtRsn ? 0x0010 : 0))); p += 2;
    put16(p, 10); p += 2;
    *p++ = 0; *p++ = tgtSsidLen; memcpy(p, tgtSsid, tgtSsidLen); p += tgtSsidLen;
    p += mtk_six_rates_ie(p);
    p += secRsnIe(p);
    p += secRsnxe(p);
    mtk_he_own own = { 1, (uint8_t)(maxBw >= 1), 2, (uint8_t)(join6g160 ? 1 : 0) };
    p += mtk_he_cap_ie(p, &own);
    p += mtk_he6g_cap_ie(p, MTK_HE6G_CAPA_OWN);
    static const uint8_t wmm[9] = {0xdd, 0x07, 0x00, 0x50, 0xf2, 0x02, 0x00, 0x01, 0x00};
    memcpy(p, wmm, 9);
    return p + 9;
}

// ---- ops v8 --------------------------------------------------------------------------------------------------------------
int WTLWireless::opGetSixg(void *core, mtk_sixg_info *out) {
    WTLWireless *self = static_cast<WTLWireless *>(core);
    if (!out || out->size < 8) return -1;
    mtk_sixg_info r;
    bzero(&r, sizeof(r));
    uint8_t ch[MTK_REG6_MAX_CH];
    uint32_t fl[MTK_REG6_MAX_CH];
    int8_t dbm = 0;
    uint8_t lpi = 0;
    uint32_t n = self->sixChannels(ch, fl, &dbm, &lpi);
    r.mode = (uint8_t)self->sixArg;
    r.hw = self->fw6g;
    r.allowed = n ? 1 : 0;
    r.n_ch = (uint8_t)n;
    for (uint32_t i = 0; i < n; i++) if (mtk_six_is_psc(ch[i])) r.n_psc++;
    r.lpi = lpi;
    r.max_dbm = dbm;
    r.opt = self->sixOpt;
    r.country[0] = self->country[0];
    r.country[1] = self->country[1];
    // the gate for a typical 6 GHz AP (RSN, SAE, MFPR) in this country: what a join would hit first
    MtkBss probe = {};
    probe.ch = n ? ch[0] : 0;
    probe.sec = MTK_SEC_RSN;
    probe.akm = MTK_AKM_SAE;
    probe.flags = MTK_BSS_MFPR | MTK_BSS_MFPC;
    probe.akmTypes = 1u << 8;
    probe.pairwise = MTK_CIPHER_CCMP;
    probe.group = 4;
    probe.gmgmt = 6;
    probe.ssidLen = 1;
    static const uint8_t rsnxe[3] = {244, 1, 0x20};
    memcpy(probe.ie, rsnxe, 3);
    probe.ieLen = 3;
    int why = self->sixJoinWhyFor(probe, true);   // the gate for an SAE request to a typical 6 GHz AP
    r.join_ok = why == MTK_6GW_OK;
    strlcpy(r.why, mtk_six_why_name(why), sizeof(r.why));
    uint32_t c = out->size < sizeof(r) ? out->size : (uint32_t)sizeof(r);
    r.size = c;
    memcpy(out, &r, c);
    return 0;
}
