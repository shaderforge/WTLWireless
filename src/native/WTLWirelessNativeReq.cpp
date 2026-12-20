// <wtl> project: wtlwireless | file: src/native/WTLWirelessNativeReq.cpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// Request handlers of the interface with layouts read from Apple's driver (apple80211_* payloads are the userland ioctl
// ABI of IOKit/80211/apple80211_ioctl.h; the offsets below were taken from AppleBCMWLANCore's handlers on 24H32 by
// ga403wm-hackintosh and re-checked in the 25G241 dump where the handler is dumped). Everything not implemented here is
// answered by the generated stubs at the end of this file (kIOReturnUnsupported, counted per slot).
#include "WTLWirelessNativeIf.hpp"
#include "WTLWirelessNative.hpp"
#include "MtkNativeTrace.hpp"
#include "MtkChanspec.h"
#include "MtkChanspec160.h"
#include "MtkChanInfo.h"
#include "MtkHe.h"
#include "MtkBeaconInfo.h"
#include "MtkWipe.h"
#include <IOKit/IOLib.h>
#include <pexpert/pexpert.h>
#include <string.h>

namespace {
template <typename T>
inline void store(void *d, size_t off, T v) { memcpy((uint8_t *)d + off, &v, sizeof(v)); }
template <typename T>
inline T load(const void *d, size_t off) { T v; memcpy(&v, (const uint8_t *)d + off, sizeof(v)); return v; }
// what Apple's getRSSI / getRATE return while not associated, and getCHANNEL while no current channel can be read
const IOReturn kNotAssociated = (IOReturn)0xe0822403;
const IOReturn kNoChannel = (IOReturn)0xe0822801;
// boot-arg mtknativelqmsnr=1 (default off): adds a fixed noise floor, an SNR and per-chain RSSI bytes to the 0x27 link quality
// snapshot. The offsets come from the AirportMtkWlan v2.1.1 release notes and are not verified by us. Read once, on first use.
const int32_t kLqmNoiseFloor = -95;                 // dBm, a fixed floor; the MT7925 noise is not read
inline bool lqmNoiseSnrEnabled() {
    static int state = -1;
    if (state < 0) {
        uint32_t on = 0;
        PE_parse_boot_argn("mtknativelqmsnr", &on, sizeof(on));
        state = on ? 1 : 0;
    }
    return state == 1;
}
// apple80211_channel flags: band 0x8 = 2.4 GHz, 0x10 = 5 GHz, 0x2000 = 6 GHz (ChanSpecConvToApple80211Channel, 25G332);
// 0x2 = 20 MHz; 0x80 = active scan allowed. 6 GHz only reaches here from a v8 core with mtk6g >= 1 (M7 6G).
inline uint32_t bandFlag(uint8_t band) {
    return band == MTK_CHAN_2G ? 0x8u : band == MTK_CHAN_5G ? 0x10u : band == MTK_CHAN_6G ? 0x2000u : 0u;
}
// the current channel as ChanSpecConvToApple80211Channel writes it (25G241): 0x4 40 MHz (+0x200 extension above),
// 0x400 80 MHz, 0x100 DFS (primary 52-144). M7 O5.2a: 0x800 160 MHz (25G332, width code 5), which the core reports only
// with mtk160=1 on a 160 MHz link.
inline uint32_t linkChannelFlags(const mtk_chan &c) {
    uint32_t f = bandFlag(c.band);
    if (c.flags & MTK_CHAN_F_DFS) f |= 0x100;
    if (c.bw >= MTK_BW_160) f |= 0x800;
    else if (c.bw == MTK_BW_80) f |= 0x400;
    else if (c.bw == MTK_BW_40) f |= 0x4u | (c.center > c.chan ? 0x200u : 0u);
    else f |= 0x2;
    return f;
}
// our RX VHT MCS map: MCS 0-9 on each of nss streams, none above (two streams: 0xfffa)
inline uint16_t vhtOurMap(uint8_t nss) {
    uint16_t m = 0xffff;
    for (uint8_t s = 0; s < nss && s < 8; s++) m = (uint16_t)((m & ~(3u << (2 * s))) | (2u << (2 * s)));
    return m;
}
} // namespace

// The channel of the association with its band: from a v6 core, else worked out from the number as before
bool WTLWirelessNativeIf::linkChan(mtk_chan *c) {
    bzero(c, sizeof(*c));
    if (!linkUp()) return false;
    if (ops6) return ops6->get_link_chan(core, c) == 0;
    mtk_link_info li;
    if (ops->v2.v1.get_link_info(core, &li) != 0 || !li.up) return false;
    c->band = li.channel > 14 ? MTK_CHAN_5G : MTK_CHAN_2G;
    c->bw = li.bw;
    c->chan = li.channel;
    c->center = li.center;
    if (li.channel >= 52 && li.channel <= 144) c->flags = MTK_CHAN_F_DFS;
    return true;
}

// the core's rate details (v5 core) while associated
bool WTLWirelessNativeIf::rateInfo(mtk_rate_info *r) {
    bzero(r, sizeof(*r));
    r->size = sizeof(*r);
    return ops5 && linkUp() && ops5->get_rate_info(core, r) == 0;
}

// apple80211_channel_data: u32 version, then apple80211_channel {u32 version, u32 channel, u32 flags} at +4
IOReturn WTLWirelessNativeIf::getCHANNEL(apple80211_channel_data *d) {
    nativeCall(ctl, 'S', MTK_SLOT(471, 467));
    if (!d) return kIOReturnBadArgument;
    mtk_chan c;
    if (!linkChan(&c) || !bandFlag(c.band)) return kNoChannel;
    store<uint32_t>(d, 0, 1);
    store<uint32_t>(d, 4, 1);
    store<uint32_t>(d, 8, c.chan);
    store<uint32_t>(d, 12, linkChannelFlags(c));
    return kIOReturnSuccess;
}

// [data+4] = stored power-save mode; never configured here, so 0
IOReturn WTLWirelessNativeIf::getPOWERSAVE(apple80211_powersave_data *d) {
    nativeCall(ctl, 'S', MTK_SLOT(472, 468));
    if (!d) return kIOReturnBadArgument;
    store<uint32_t>(d, 0, 1);
    store<uint32_t>(d, 4, 0);
    return kIOReturnSuccess;
}

// [data+8] = current rate in Mb/s; not associated -> not-associated error
IOReturn WTLWirelessNativeIf::getRATE(apple80211_rate_data *d) {
    nativeCall(ctl, 'S', MTK_SLOT(474, 470));
    if (!d) return kIOReturnBadArgument;
    mtk_link_info li;
    if (!linkUp() || ops->v2.v1.get_link_info(core, &li) != 0 || !li.up) return kNotAssociated;
    store<uint32_t>(d, 0, 1);
    store<uint32_t>(d, 4, 1);
    mtk_rate_info r;
    store<uint32_t>(d, 8, rateInfo(&r) ? r.tx_kbps / 1000 : (uint32_t)(li.speed / 1000000ull));
    return kIOReturnSuccess;
}

// AppleBCMWLANCore (25G241) reads the firmware's nrate: getGUARD_INTERVAL [+4] = ns (800 / 400) for HT/VHT; getMCS
// [+4] = the HT index (streams included) or the VHT MCS, nothing for legacy; getMCS_VHT for VHT only: [+4] MCS, [+8] NSS,
// [+0xc] width in MHz, [+0x10] guard interval in ns. All return success when associated.
IOReturn WTLWirelessNativeIf::getGUARD_INTERVAL(apple80211_guard_interval_data *d) {
    nativeCall(ctl, 'S', MTK_SLOT(478, 474));
    if (!d) return kIOReturnBadArgument;
    mtk_rate_info r;
    if (!rateInfo(&r)) return kNotAssociated;
    store<uint32_t>(d, 0, 1);
    if (r.phy == MTK_PHY_HE) store<uint32_t>(d, 4, 800u << (r.he_gi <= 2 ? r.he_gi : 0));   // HE: 800 / 1600 / 3200 ns
    else store<uint32_t>(d, 4, r.short_gi ? 400u : 800u);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeIf::getMCS(apple80211_mcs_data *d) {
    nativeCall(ctl, 'S', MTK_SLOT(479, 475));
    if (!d) return kIOReturnBadArgument;
    mtk_rate_info r;
    if (!rateInfo(&r)) return kNotAssociated;
    store<uint32_t>(d, 0, 1);
    if (r.phy == MTK_PHY_HT) store<uint32_t>(d, 4, (uint32_t)(r.mcs + 8 * (r.nss ? r.nss - 1 : 0)));
    else if (r.phy >= MTK_PHY_VHT) store<uint32_t>(d, 4, r.mcs);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeIf::getMCS_VHT(apple80211_mcs_vht_data *d) {
    nativeCall(ctl, 'S', MTK_SLOT(482, 478));
    if (!d) return kIOReturnBadArgument;
    mtk_rate_info r;
    if (!rateInfo(&r)) return kNotAssociated;
    store<uint32_t>(d, 0, 1);
    if (r.phy == MTK_PHY_VHT) {
        store<uint32_t>(d, 4, r.mcs);
        store<uint32_t>(d, 8, r.nss);
        store<uint32_t>(d, 0xc, r.bw_mhz);
        store<uint32_t>(d, 0x10, r.short_gi ? 400u : 800u);
    }
    return kIOReturnSuccess;
}

// M7 O1.3 (MtkBeaconInfo.h): GET NSS 0x161 follows every 0x27 link quality update (once a second while associated; it was
// the bulk of MtkNativeRejected), GET MAX_NSS_FOR_AP 0x103 and GET BEACON_INFO 0x15a come from userland every few seconds.
IOReturn WTLWirelessNativeIf::getNSS(apple80211_nss_data *d) {
    nativeCall(ctl, 'S', MTK_SLOT(510, 506));
    if (!d) return kIOReturnBadArgument;
    mtk_rate_info r;
    if (!rateInfo(&r)) return kNotAssociated;
    store<uint32_t>(d, 4, mtk_nss_current(r.nss));
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeIf::getMAX_NSS_FOR_AP(apple80211_btcoex_max_nss_for_ap_data *d) {
    nativeCall(ctl, 'S', MTK_SLOT(501, 497));
    if (!d) return kIOReturnBadArgument;
    mtk_link_info li;
    bool up = linkUp() && ops && ops->v2.v1.get_link_info(core, &li) == 0 && li.up;
    store<uint32_t>(d, 4, mtk_nss_max_for_ap(ctl->chip().nss, up, up ? li.nss : 0));
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeIf::getBEACON_INFO(apple80211_beacon_info_t *d) {
    nativeCall(ctl, 'S', MTK_SLOT(508, 504));
    if (!d) return kIOReturnBadArgument;
    uint8_t bssid[6];
    if (!linkUp() || !currentBss(bssid)) return kNotAssociated;
    uint32_t ieLen = curBss->ie_len > MTK_BSS_IE_MAX ? MTK_BSS_IE_MAX : curBss->ie_len;
    if (!mtk_beacon_info_fill((uint8_t *)d, curBss->bssid, curBss->beacon_interval, curBss->capability, curBss->ie, ieLen))
        return kIOReturnError;
    return kIOReturnSuccess;
}

// qword at +0 = 1 (version 1, mode word 0), then +4 |= APPLE80211_M_STA (1) when associated
IOReturn WTLWirelessNativeIf::getOP_MODE(apple80211_opmode_data *d) {
    nativeCall(ctl, 'S', MTK_SLOT(475, 471));
    if (!d) return kIOReturnBadArgument;
    store<uint32_t>(d, 0, 1);
    store<uint32_t>(d, 4, linkUp() ? 1u : 0u);
    return kIOReturnSuccess;
}

// associated -> 0x30 bytes at +4 cleared, [+0] = 1, number of chains at +4, per-chain RSSI (four dwords) at +0xc, their
// average at +0x1c; not associated -> not-associated error. The core reports one combined value: chain 0, one chain.
IOReturn WTLWirelessNativeIf::getRSSI(apple80211_rssi_data *d) {
    nativeCall(ctl, 'S', MTK_SLOT(476, 472));
    if (!d) return kIOReturnBadArgument;
    mtk_status st;
    if (!linkUp() || ops->v2.get_status(core, &st) != 0 || !st.link_up) return kNotAssociated;
    bzero((uint8_t *)d + 4, 0x30);
    store<uint32_t>(d, 0, 1);
    store<uint32_t>(d, 4, 1);
    store<int32_t>(d, 0xc, st.rssi);
    store<int32_t>(d, 0x1c, st.rssi);
    return kIOReturnSuccess;
}

// Apple forwards the notification to USB-related firmware iovars and returns 0 for chips without them; the MT7925 is on PCIe
IOReturn WTLWirelessNativeIf::setUSB_HOST_NOTIFICATION(apple80211_usb_host_notification_data *) {
    nativeCall(ctl, 'S', 0x16b);
    return kIOReturnSuccess;
}

// the qword at +0 is stored by Apple's core as feature bits that gate firmware setup; recorded, returns 0
IOReturn WTLWirelessNativeIf::setOS_FEATURE_FLAGS(apple80211_feature_flags *d) {
    nativeCall(ctl, 'S', 0x1d5);
    if (d) setProperty("MtkNativeOsFeatureFlags", load<uint64_t>(d, 0), 64);
    return kIOReturnSuccess;
}

// non-null argument -> 0, null -> kIOReturnError; nothing else is done
IOReturn WTLWirelessNativeIf::setINFRA_ENUMERATED(apple80211_infra_enumerated *d) {
    nativeCall(ctl, 'S', 0x200);
    return d ? kIOReturnSuccess : kIOReturnError;
}

// apple80211_sup_channel_data: u32 version (1), u32 count, then 12-byte apple80211_channel entries {version 1, channel, flags};
// the channels come from the core's regulatory domain (every entry is one the core scans and joins)
namespace {
// M7 6G: with allow6 (Tahoe, v8 core, mtk6g >= 1) the 6 GHz channels follow 2.4 / 5 GHz (MtkChanInfo.h: the 25G332 buffer
// holds 400 entries); without it the list is the old one byte for byte.
IOReturn fillChannels(const mtk_core_ops_v3 *ops, const mtk_core_ops_v6 *ops6, void *core, void *d, bool allow6) {
    if (!d) return kIOReturnBadArgument;
    mtk_chan list[MTK_SUPCH_MAX];
    uint32_t n = 0;
    if (ops6) {
        if (ops6->get_channels2(core, list, allow6 ? MTK_SUPCH_MAX : 64, &n) != 0) n = 0;
        if (n > MTK_SUPCH_MAX) n = MTK_SUPCH_MAX;
        if (allow6) {
            mtk_ci_chan cl[MTK_SUPCH_MAX];
            for (uint32_t i = 0; i < n; i++) {
                cl[i].band = list[i].band;
                cl[i].chan = (uint8_t)list[i].chan;
                cl[i].passive = (list[i].flags & MTK_CHAN_F_PASSIVE) != 0;
                cl[i].dfs = (list[i].flags & MTK_CHAN_F_DFS) != 0;
            }
            mtkSupChannels((uint8_t *)d, cl, n, 1);
            return kIOReturnSuccess;
        }
    } else {
        uint8_t old[64];
        if (ops->get_channels(core, old, sizeof(old), &n) != 0) n = 0;
        for (uint32_t i = 0; i < n; i++) {
            list[i].band = old[i] > 14 ? MTK_CHAN_5G : MTK_CHAN_2G;
            list[i].chan = old[i];
        }
    }
    uint32_t k = 0;
    for (uint32_t i = 0; i < n && i < 64; i++) {
        const uint32_t band = bandFlag(list[i].band);
        if (!band || list[i].band == MTK_CHAN_6G) continue;
        store<uint32_t>(d, 8 + 12 * k, 1);
        store<uint32_t>(d, 8 + 12 * k + 4, list[i].chan);
        store<uint32_t>(d, 8 + 12 * k + 8, band | 0x2u | 0x80u);
        k++;
    }
    store<uint32_t>(d, 0, 1);
    store<uint32_t>(d, 4, k);
    return kIOReturnSuccess;
}
} // namespace

IOReturn WTLWirelessNativeIf::getSUPPORTED_CHANNELS(apple80211_sup_channel_data *d) {
    nativeCall(ctl, 'S', MTK_SLOT(477, 473));
    return fillChannels(ops, ops6, core, d, sixChannelsShown());
}

IOReturn WTLWirelessNativeIf::getHW_SUPPORTED_CHANNELS(apple80211_sup_channel_data *d) {
    nativeCall(ctl, 'S', MTK_SLOT(496, 492));
    return fillChannels(ops, ops6, core, d, sixChannelsShown());
}

// Slot 470 on 25G241: setMacAddress(mloAddrArray&). The Family's IO80211MacAddressAgent builds the array on its stack
// (link i = the address with byte 5 + i; the first six bytes are the address, which is what laobamac's Tahoe front end
// reads too) and applies the address to the BSD interface only when this returns 0 (setLinkLayerAddress, message 0x3b,
// the IOMACAddress property). The core re-registers its firmware station interface with the address, synchronously on
// its gate, so the private address macOS picks per network is the one the hardware accepts unicast for (I-058: it
// associated and DHCP never saw a reply while this refused and the firmware kept the factory address).
// Sequoia (24H32): setMacAddress(ether_addr&), pure in IO80211SkywalkInterface (slot 417), the same contract with one address.
#if defined(MTK_ABI_SEQUOIA)
IOReturn WTLWirelessNativeIf::setMacAddress(ether_addr &addresses) {
#else
IOReturn WTLWirelessNativeIf::setMacAddress(mloAddrArray &addresses) {
#endif
    nativeCall(ctl, 'S', MTK_SLOT(470, 417));
    uint8_t m[6];
    memcpy(m, &addresses, 6);
    if ((m[0] & 1) || !(m[0] | m[1] | m[2] | m[3] | m[4] | m[5])) {
        nativeTrace(ctl, "if:setMacAddress %s refused (not unicast)", nativeMac(m).s);
        return kIOReturnBadArgument;
    }
    if (!ops4 || !ops4->set_mac || !coreLoop) return kIOReturnNotReady;
    int rc = -2;
    if (coreLoop->runAction(gatedSetMac, this, m, &rc) != kIOReturnSuccess) rc = -2;
    nativeTrace(ctl, "if:setMacAddress %s -> %d", nativeMac(m).s, rc);
    if (rc == 0) memcpy(curMac, m, 6);
    // WCLJoinManager issues 0x170 before every join and tolerates success and NotPermitted (an address not applied), nothing else
    return rc == 0 ? kIOReturnSuccess : rc == -1 ? kIOReturnBadArgument : kIOReturnNotPermitted;
}

IOReturn WTLWirelessNativeIf::gatedSetMac(OSObject *owner, void *mac, void *rc, void *, void *) {
    WTLWirelessNativeIf *self = OSDynamicCast(WTLWirelessNativeIf, owner);
    if (!self || !self->ops4 || !self->core) { *(int *)rc = -2; return kIOReturnSuccess; }
    *(int *)rc = self->ops4->set_mac(self->core, (const uint8_t *)mac);
    return kIOReturnSuccess;
}

// ---- M7 6G: channel info --------------------------------------------------------------------------------------------------
// 6 GHz channels / beacons go to the Family only on Tahoe, from a v8 core with mtk6g >= 1 and a 6 GHz firmware.
bool WTLWirelessNativeIf::sixChannelsShown() const {
#if defined(MTK_ABI_SEQUOIA)
    return false;
#else
    return ops8 && ctl && ctl->sixLevel() >= 1;
#endif
}

#if !defined(MTK_ABI_SEQUOIA)
// GET 0x1c1 WCL_CHANNELS_INFO (slot 530, Tahoe): the country's channels as apple80211ChannelInfo (MtkChanInfo.h). The Family's
// WCLDeviceConfiguration::setValidChannelInfo builds its valid-channel set from it, and IO80211ScanCacheStore::validateAndAdd
// drops every 6 GHz beacon not in that set. Allowed by isCommandProhibited only with mtk6g >= 1 (before: stub, unsupported).
IOReturn WTLWirelessNativeIf::getWCL_CHANNELS_INFO(apple80211ChannelInfo *d) {
    nativeCall(ctl, 'S', 530);
    if (!d) return kIOReturnBadArgument;
    if (!ops6 || !ops8 || !core) return kIOReturnUnsupported;
    mtk_sixg_info si;
    const bool six = ctl->sixLevel(&si) >= 1;
    mtk_chan list[MTK_SUPCH_MAX];
    uint32_t n = 0;
    if (ops6->get_channels2(core, list, MTK_SUPCH_MAX, &n) != 0) n = 0;
    if (n > MTK_SUPCH_MAX) n = MTK_SUPCH_MAX;
    mtk_ci_chan cl[MTK_SUPCH_MAX];
    uint32_t k = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (list[i].band == MTK_CHAN_6G && !six) continue;
        cl[k].band = list[i].band;
        cl[k].chan = (uint8_t)list[i].chan;
        cl[k].passive = (list[i].flags & MTK_CHAN_F_PASSIVE) != 0;
        cl[k].dfs = (list[i].flags & MTK_CHAN_F_DFS) != 0;
        k++;
    }
    char cc[2] = {si.country[0] ? si.country[0] : 'U', si.country[1] ? si.country[1] : 'S'};
    uint32_t c = mtkChInfoBuild((uint8_t *)d, cl, k, cc, six && si.allowed);
    if (sixChInfoCalls++ < 4) nativeTrace(ctl, "wcl:channels info %u entries %c%c 6E=%u", c, cc[0], cc[1], six && si.allowed);
    return kIOReturnSuccess;
}
#endif

// ---- stage C: scan requests and scan-result events ---------------------------------------------------------------------------
//
// The Family is event driven: setWCL_SCAN_REQ returns at once and the results arrive as messages posted through
// IO80211Controller::postMessage. On 25G241 (WCLMngFrameRouter::scanResultEventHandler -> WCLScanCacheStore::updateOrAddBeacon
// -> IO80211BSSBeacon::setBeaconDataFromMsg): one 0xc9 event per BSS, message = header + information elements, the IEs at
// +0x44. Header: +0 u32 ie_len, +4 u16 channel spec (d11ac: bits 0-7 center channel, 8-10 control sideband, 0x1000/0x1800/0x2000 = 20/40/80 MHz, 0xc000 = 5 GHz; MtkChanspec.h), +6 ssid[32],
// +0x26 ssid_len, +0x27 channel, +0x29 bssid[6], +0x30 s32 rssi, +0x34 s32 noise, +0x38 u16 beacon interval, +0x3a u16
// capability, +0x3c u32 (new on 25G241, read only when flag bit 18 is set: left 0), +0x40 u32 flags (2 always, 0x80 from a
// beacon rather than a probe response, 0x4000 rssi valid). 24H32 had the flags at +0x3c and the IEs at +0x40 (itlmt7925Native).
// Then 0xed, scan done, a 4-byte status (0 = ok), which WCLScanManager::scanDoneEventHandler ends the request with.
namespace {
const uint32_t kEventScanResult = 0xc9, kEventScanDone = 0xed;
const uint32_t kBeaconHeader = mtkabi::kBeaconHeader;   // 0x44 on Tahoe, 0x40 on Sequoia (<= WTLWirelessNativeIf::kBeaconHeader)
// allow160 (M7 O5.2a): a 160 MHz BSS gets width code 5 (MtkChanspec160.h); false = the old chanspec (160 shown as 80)
// six (M7 6G): b.band is valid (v8 core) and says 6 GHz: chanspec band 1 from the HE Operation's 6 GHz info (MtkChanspec6g.h)
void buildBeacon(uint8_t *m, const mtk_bss_info &b, bool allow160, bool six = false) {
    const uint32_t ieLen = b.ie_len > MTK_BSS_IE_MAX ? MTK_BSS_IE_MAX : b.ie_len;
    const uint8_t ssidLen = b.ssid_len > 32 ? 32 : b.ssid_len;
    bzero(m, kBeaconHeader);
    store<uint32_t>(m, 0, ieLen);
    if (six) store<uint16_t>(m, 4, mtkChanspecEx(MTK_CS6_BAND_6G, b.channel, b.ie, ieLen, allow160 ? 160u : 80u));
    else store<uint16_t>(m, 4, mtkChanspec160(b.channel, b.ie, ieLen, allow160));
    memcpy(m + 6, b.ssid, ssidLen);
    m[0x26] = ssidLen;
    m[0x27] = b.channel;
    memcpy(m + 0x29, b.bssid, 6);
    store<int32_t>(m, 0x30, b.rssi);
    store<uint16_t>(m, 0x38, b.beacon_interval);
    store<uint16_t>(m, 0x3a, b.capability);
    store<uint32_t>(m, mtkabi::kBeaconFlags, 2u | (b.probe_resp ? 0u : 0x80u) | (b.rssi ? 0x4000u : 0u));
    memcpy(m + kBeaconHeader, b.ie, ieLen);
}
} // namespace

void WTLWirelessNativeIf::postEvent(uint32_t code, void *data, unsigned long length) {
    nativeCall(ctl, 'P', code);
    if (ctl) ctl->postMessage(this, code, data, length, true);
}

IOReturn WTLWirelessNativeIf::gatedScan(OSObject *owner, void *rc, void *, void *, void *) {
    WTLWirelessNativeIf *self = OSDynamicCast(WTLWirelessNativeIf, owner);
    *(int *)rc = (self && self->ops && self->core) ? self->ops->v2.scan(self->core) : -2;
    return kIOReturnSuccess;
}

// the cached BSS table, best first, copied under the core gate into bssSnap; *count = entries copied
IOReturn WTLWirelessNativeIf::gatedSnapBss(OSObject *owner, void *count, void *, void *, void *) {
    WTLWirelessNativeIf *self = OSDynamicCast(WTLWirelessNativeIf, owner);
    uint32_t n = 0;
    if (self && self->ops && self->core && self->bssSnap)
        while (n < kBssSnap && self->ops->get_bss(self->core, n, &self->bssSnap[n]) == 0) n++;
    *(uint32_t *)count = n;
    return kIOReturnSuccess;
}

// apple80211ScanRequest (the part AppleBCMWLANCore's handler reads, unchanged since 24H32): +0x1c u32 ssid_len, +0x20 ssid[32].
// The core scans every channel of its domain with a wildcard probe; a requested SSID only filters what is reported. A scan the
// core refuses (one already running, or the radio busy with a join) still answers from the cache.
IOReturn WTLWirelessNativeIf::setWCL_SCAN_REQ(apple80211ScanRequest *d) {
    nativeCall(ctl, 'S', MTK_SLOT(603, 594));
    if (!d) return kIOReturnBadArgument;
    if (!bound || !ops || !core || !coreLoop) return kIOReturnNotReady;
    uint32_t ssidLen = load<uint32_t>(d, 0x1c);
    if (ssidLen > 32) return kIOReturnBadArgument;
    int rc = -2;
    if (coreLoop->runAction(gatedScan, this, &rc) != kIOReturnSuccess) rc = -2;
    IOLockLock(lock);
    scanSsidLen = (uint8_t)ssidLen;
    memcpy(scanSsid, (const uint8_t *)d + 0x20, ssidLen);
    scanDone = false;
    scanActive = true;
    scanDeliverNow = rc != 0;           // not started: the cache is what there is, delivered on the next poll, never here
    scanPolls = 0;
    scansRequested++;
    IOLockUnlock(lock);
    if (scanTraced++ < 6) nativeTrace(ctl, "scan:request rc=%d ssidLen=%u", rc, ssidLen);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeIf::setWCL_SCAN_ABORT(void *) {
    nativeCall(ctl, 'S', MTK_SLOT(598, 589));
    IOLockLock(lock);
    bool was = scanActive;
    scanActive = false;
    scanDeliverNow = false;
    IOLockUnlock(lock);
    if (was) {
        uint32_t status = 0;
        postEvent(kEventScanDone, &status, sizeof(status));
    }
    return kIOReturnSuccess;
}

// every 10 ms on the work queue: a finished (or refused, or timed out) scan is delivered from here
void WTLWirelessNativeIf::serviceScan() {
    IOLockLock(lock);
    bool active = scanActive, deliver = false;
    if (active) {
        deliver = scanDeliverNow || scanDone || ++scanPolls >= kScanTimeoutPolls;
        if (deliver) { scanActive = false; scanDeliverNow = false; }
    }
    IOLockUnlock(lock);
    if (deliver) deliverScanResults();
}

void WTLWirelessNativeIf::deliverScanResults() {
    uint32_t n = 0, posted = 0;
    uint8_t wantLen;
    uint8_t want[32];
    IOLockLock(lock);
    wantLen = scanSsidLen;
    memcpy(want, scanSsid, sizeof(want));
    IOLockUnlock(lock);
    if (coreLoop && coreLoop->runAction(gatedSnapBss, this, &n) != kIOReturnSuccess) n = 0;
    const bool show6 = sixChannelsShown();
    uint32_t six6Posted = 0, six6Hidden = 0;
    for (uint32_t i = 0; i < n && beaconMsg; i++) {
        const mtk_bss_info &b = bssSnap[i];
        if (!b.channel || b.age_ms > 60000) continue;                                        // not heard in the last minute
        if (wantLen && (b.ssid_len != wantLen || memcmp(b.ssid, want, wantLen))) continue;
        const bool six = ops8 && b.band == MTK_CHAN_6G;
        if (six && !show6) { six6Hidden++; continue; }                                         // M7 6G: never on Sequoia / mtk6g=0
        if (six) six6Posted++;
        buildBeacon(beaconMsg, b, ctl->chip().max_bw >= MTK_BW_160, six);   // O5.2a: 160 MHz BSSs shown as such with mtk160=1
        postEvent(kEventScanResult, beaconMsg, kBeaconHeader + load<uint32_t>(beaconMsg, 0));
        posted++;
    }
    uint32_t status = 0;
    postEvent(kEventScanDone, &status, sizeof(status));
    scansDelivered++;
    scanResultsPosted += posted;
    char s[128];
    snprintf(s, sizeof(s), "requests %u delivered %u results %u (last %u of %u cached)", scansRequested, scansDelivered, scanResultsPosted, posted, n);
    if (show6 || six6Hidden) snprintf(s + strlen(s), sizeof(s) - strlen(s), ", 6 GHz %u (hidden %u)", six6Posted, six6Hidden);
    setProperty("MtkNativeScan", s);
    if (scanTraced++ < 12) nativeTrace(ctl, "scan:delivered %u of %u", posted, n);
}

// ---- stage D: the Family drives the association ------------------------------------------------------------------------------
//
// WCLJoinManager::handleJoinRequest (25G241, same shape as 24H32) first GETs 0x1ab WCL_LOW_LATENCY_INFO (4 bytes, nonzero aborts
// the join), then SETs 0x1ba WCL_ASSOCIATE with an apple80211AssocCandidates: +0x1c u32 ssid_len, +0x20 ssid[32], an
// apple80211_key at +0x40 (+0x44 u32 key_len, +0x48 u32 cipher, +0x50 key[64]; AppleBCMWLANJoinAdapter::performJoin hands
// [candidates + 0x40] to setKey when the cipher is 6..8), auth at +0x10/+0x14/+0x18 (AppleBCMWLANCore::setWCL_ASSOCIATE). The
// result goes back as events: 0xd8 link status first (WCLNetManager::linkStatusInd: 16 bytes, bssid, +6 u8 up, +8 u32 reason;
// only this takes NetManager out of LINK_DOWN), then 0x4e (8 bytes, u32 status), 0xd3 auth/assoc complete (0x1c bytes),
// 0xd4 first beacon (0x14 bytes) and 0xd5 connect complete (0xa4 bytes); WCLJoinManager checks exactly those sizes. The
// Family's link-up then GETs 0x1b1 WCL_BSS_INFO (the current BSS as a 0xc9-style beacon message), 0x1cc WCL_EXTENDED_BSS_INFO
// (0x214 bytes on 25G241), 0x1b2 WCL_TRAFFIC_COUNTERS, and SETs 0x1f6, 0x1bb, 0x1b5, 0x1c6 LINK_STATE_UPDATE, 0x1bc
// LINK_UP_DONE, 0x1be. A link loss is 0xd8 with +6 = 0 and reason 1; the Family answers with 0x1a9 WCL_LEAVE_NETWORK.
// Event layouts and the sequence follow ga403wm itlmt7925Native (BSD-3-Clause-Clear, Copyright (c) 2026 thanhnndev and
// contributors), re-checked against the 25G241 handlers.
namespace {
const uint32_t kEventAssoc = 0x4e, kEventJoin = 0xd3, kEventFirstBeacon = 0xd4, kEventConnect = 0xd5, kEventLinkStatus = 0xd8;
const uint32_t kEventBeaconCounter = 0xaf;   // WCLNetManager::updateBeaconCounter: u32 beacons since the last report at +0x54
// WCLNetManager::handleLqmUpdate (event 0x27, exactly 0x1dc bytes): the Family's assoc timer declares "missed beacons" when
// neither of two timestamps moved for 60 s. This message refreshes both: the beacon one when +0x1d8, +0x1d9 and +0x30 are
// nonzero and the u32 beacon count at +0x28 is nonzero; the traffic one when +0x1d8, +0x1d9 are nonzero and the u32 at
// +0x1c exceeds the one at +0x14 or the u32 at +0x24 is nonzero. +0 nonzero makes the s32 at +4 the RSSI; +0x54 nonzero
// skips a callback whose contract is not read. Everything else is left zero (optional sections, each with its own flag).
const uint32_t kEventLqmUpdate = 0x27, kLqmSize = 0x1dc;
}

IOReturn WTLWirelessNativeIf::gatedJoin(OSObject *owner, void *params, void *rc, void *, void *) {
    WTLWirelessNativeIf *self = OSDynamicCast(WTLWirelessNativeIf, owner);
    *(int *)rc = (self && self->ops && self->core) ? self->ops->v2.join(self->core, (const mtk_join_params *)params) : -2;
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeIf::gatedDisconnect(OSObject *owner, void *, void *, void *, void *) {
    WTLWirelessNativeIf *self = OSDynamicCast(WTLWirelessNativeIf, owner);
    if (self && self->ops && self->core) self->ops->v2.disconnect(self->core);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeIf::gatedStatus(OSObject *owner, void *, void *, void *, void *) {
    WTLWirelessNativeIf *self = OSDynamicCast(WTLWirelessNativeIf, owner);
    if (self && self->ops && self->core && self->statusBuf) self->ops->v2.get_status(self->core, self->statusBuf);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeIf::gatedFindBss(OSObject *owner, void *bssid, void *found, void *, void *) {
    WTLWirelessNativeIf *self = OSDynamicCast(WTLWirelessNativeIf, owner);
    *(bool *)found = false;
    if (!self || !self->ops || !self->core || !self->curBss) return kIOReturnSuccess;
    for (uint32_t n = 0; n < 128 && self->ops->get_bss(self->core, n, self->curBss) == 0; n++)
        if (!memcmp(self->curBss->bssid, bssid, 6)) { *(bool *)found = true; break; }
    return kIOReturnSuccess;
}

bool WTLWirelessNativeIf::currentBss(uint8_t bssid[6]) {
    if (!coreLoop || !statusBuf || !curBss) return false;
    if (coreLoop->runAction(gatedStatus, this) != kIOReturnSuccess) return false;
    if (statusBuf->state != MTK_ST_CONNECTED) return false;
    memcpy(bssid, statusBuf->bssid, 6);
    bool found = false;
    if (coreLoop->runAction(gatedFindBss, this, bssid, &found) != kIOReturnSuccess) return false;
    return found;
}

IOReturn WTLWirelessNativeIf::getWCL_LOW_LATENCY_INFO(apple80211_low_latency_info *d) {
    nativeCall(ctl, 'S', MTK_SLOT(525, 521));
    if (!d) return kIOReturnError;
    store<uint32_t>(d, 0, 0);                   // no low-latency session: the join may go ahead
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeIf::setWCL_ASSOCIATE(apple80211AssocCandidates *d) {
    nativeCall(ctl, 'S', MTK_SLOT(604, 595));
    if (!d) return kIOReturnBadArgument;
    if (!bound || !ops || !core || !coreLoop) return kIOReturnNotReady;
    const uint8_t *b = (const uint8_t *)d;
    uint32_t ssidLen = load<uint32_t>(b, 0x1c), keyLen = load<uint32_t>(b, 0x44), cipher = load<uint32_t>(b, 0x48);
    // R1 N6: the length of a password (cipher 10) is not traced, only that there is one
    if (assocTraced++ < 8) nativeTrace(ctl, "assoc:request ssidLen=%u cipher=%u keyLen=%u", ssidLen, cipher, cipher == 10 ? (keyLen ? 1u : 0u) : keyLen);
    if (ssidLen == 0 || ssidLen > 32) return kIOReturnBadArgument;
    // M7 O5.2c (mtksae=1): WPA3-Personal. 25G332 RE (sprint/track-M7-SAE.md): auth_upper at +0x14 (0x1000 WPA3_SAE,
    // 0x10000 AKM 24), the password in the key blob as cipher 10 (APPLE80211_CIPHER_PWD) with its length at +0x44 and the
    // bytes at +0x50, transition-disable bits at +0x1e8. The password is never traced; only lengths and the type.
    mtk_join_sae js;
    bzero(&js, sizeof(js));
    mtk_join_params &p = js.p;
    p.version = MTK_USER_API_VERSION;
    p.ssid_len = (uint8_t)ssidLen;
    memcpy(p.ssid, b + 0x20, ssidLen);
    uint32_t authUpper = load<uint32_t>(b, 0x14);
    if (keyLen == 0 && cipher != 10 && !(authUpper & 0x1000)) p.key_type = MTK_KEY_NONE;   // open network (R1 N6: not an SAE request without its password)
    else if (cipher >= 6 && cipher <= 9 && keyLen == 32) { p.key_type = MTK_KEY_PMK; memcpy(p.pmk, b + 0x50, 32); }
    else if (saeOn && cipher == 10 && keyLen >= 1 && keyLen <= 64 && (authUpper & 0x1000)) {
        p.key_type = MTK_KEY_SAE;
        js.pw_len = (uint8_t)keyLen;
        memcpy(js.pw, b + 0x50, keyLen);
        if (b[0x1e8]) js.flags |= MTK_SAE_F_NO_PSK;                               // transition disable: WPA3 only
        if (assocTraced < 8) nativeTrace(ctl, "assoc:sae upper=%#x td=%#x", authUpper, b[0x1e8]);
    }
    else {
        if (assocTraced < 8) nativeTrace(ctl, "assoc:unsupported upper=%#x cipher=%u", authUpper, cipher);
        return kIOReturnUnsupported;                                              // WEP, SAE without mtksae, enterprise
    }
    // The candidate list (WCLJoinRequest::fillAssocCandidatesList / addAssocCandidates on 25G241): u32 count at +0x214,
    // entries of 18 bytes from +0x21c, the BSSID first (N-146 traced the associated AP's address there),
    // then the channel and a u16. The Family picks the BSS; a join that ignores it lands on the core's own favourite and
    // the Family re-joins forever (N-145: it wanted channels 52, 11, 108 in turn while the core sat on 52).
    // Sequoia: the offsets are unverified there (the 24H32 reference let its core pick); mtknativecand=1 turns it on.
    uint32_t nCand = useCandidate ? load<uint32_t>(b, 0x214) : 0;
    if (nCand >= 1) {
        memcpy(p.bssid, b + 0x21c, 6);
        if ((p.bssid[0] & 1) || !(p.bssid[0] | p.bssid[1] | p.bssid[2] | p.bssid[3] | p.bssid[4] | p.bssid[5])) bzero(p.bssid, 6);
    }
    if (assocTraced < 8) {
        if (nativeDbgMac())
            nativeTrace(ctl, "assoc:candidates %u bssid %s rest %02x%02x%02x%02x%02x%02x %02x%02x%02x%02x%02x%02x",
                        nCand, nativeMac(p.bssid).s,
                        b[0x222], b[0x223], b[0x224], b[0x225], b[0x226], b[0x227], b[0x228], b[0x229], b[0x22a], b[0x22b], b[0x22c], b[0x22d]);
        else
            nativeTrace(ctl, "assoc:candidates %u bssid %s", nCand, nativeMac(p.bssid).s);   // the rest holds a second address (O8)
    }
    int rc = -2;
    if (coreLoop->runAction(gatedJoin, this, &p, &rc) != kIOReturnSuccess) rc = -2;   // &p == &js (first member)
    mtk_wipe(&js, sizeof(js));                  // R1 M3: password / PMK; a bzero of a dying local is a dead store at -O2
    if (rc == -3) {                             // M7 6G: a 6 GHz candidate the core may not join (MtkSixG has the reason)
        mtk_sixg_info si;
        ctl->sixLevel(&si);
        sixJoinRefused++;
        {
            if (nativeDbgMac()) nativeTrace(ctl, "assoc:6 GHz join refused (%s), cand %02x%02x %02x%02x", si.why, b[0x222], b[0x223], b[0x228], b[0x229]);
            else nativeTrace(ctl, "assoc:6 GHz join refused (%s)", si.why);
        }
        return kIOReturnUnsupported;
    }
    if (rc != 0) { nativeTrace(ctl, "assoc:core join=%d", rc); return rc == -1 ? kIOReturnBadArgument : kIOReturnNotReady; }
    IOLockLock(lock);
    wantSsidLen = (uint8_t)ssidLen;
    memcpy(wantSsid, b + 0x20, ssidLen);
    joinDone = false;
    joinActive = true;
    joinPolls = 0;
    joinsRequested++;
    IOLockUnlock(lock);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeIf::setWCL_LEAVE_NETWORK(apple80211_leave_network *) {
    nativeCall(ctl, 'S', MTK_SLOT(592, 583));
    IOLockLock(lock);
    joinActive = false;
    leaves++;
    IOLockUnlock(lock);
    if (coreLoop && bound) coreLoop->runAction(gatedDisconnect, this);
    if (miscTraced++ < 12) nativeTrace(ctl, "assoc:leave");
    return kIOReturnSuccess;
}

#if defined(MTK_ABI_SEQUOIA)
IOReturn WTLWirelessNativeIf::setWCL_JOIN_ABORT(void *) {
#else
IOReturn WTLWirelessNativeIf::setWCL_JOIN_ABORT(apple80211_wcl_abort_join *) {
#endif
    nativeCall(ctl, 'S', MTK_SLOT(601, 592));
    IOLockLock(lock);
    bool was = joinActive;
    joinActive = false;
    IOLockUnlock(lock);
    if (was && coreLoop && bound) coreLoop->runAction(gatedDisconnect, this);
    if (miscTraced++ < 12) nativeTrace(ctl, "assoc:abort (active=%u)", was);
    return kIOReturnSuccess;
}

// Z1b: SET WCL_ULOFDMA_STATE (0x1cd), from WCL11axManager::updateUlofdmaAction once 11ax is announced and the AP is HE. We
// advertise no UL OFDMA, so there is nothing to configure: accepted, counted, traced.
IOReturn WTLWirelessNativeIf::setWCL_ULOFDMA_STATE(apple80211_wcl_ulofdma_state *) {
    nativeCall(ctl, 'S', MTK_SLOT(611, 603));
    if (ulofdmaSets++ < 4) nativeTrace(ctl, "wcl:ulofdma state set (no-op) n=%u", ulofdmaSets);
    return kIOReturnSuccess;
}

// Link-path requests that configure features the core does not have: accepted and counted (a failure here makes
// WCLNetManager::setCurrentBSS abort the link-up and leave the network).
IOReturn WTLWirelessNativeIf::setWCL_LINK_UP_DONE(void *) { nativeCall(ctl, 'S', MTK_SLOT(606, 597)); if (miscTraced++ < 12) nativeTrace(ctl, "wcl:link up done"); return kIOReturnSuccess; }
IOReturn WTLWirelessNativeIf::setWCL_TRIGGER_CC(triggerCC *) { nativeCall(ctl, 'S', MTK_SLOT(602, 593)); return kIOReturnSuccess; }
IOReturn WTLWirelessNativeIf::setWCL_SET_SCAN_HOME_AWAY_TIME(scanHomeAndAwayTime *) { nativeCall(ctl, 'S', MTK_SLOT(607, 598)); return kIOReturnSuccess; }
IOReturn WTLWirelessNativeIf::setWCL_QOS_PARAMS(apple80211_wcl_qos_params *) { nativeCall(ctl, 'S', MTK_SLOT(605, 596)); return kIOReturnSuccess; }
IOReturn WTLWirelessNativeIf::setWCL_ARP_MODE(apple80211_wcl_arp_mode *) { nativeCall(ctl, 'S', MTK_SLOT(600, 591)); return kIOReturnSuccess; }
IOReturn WTLWirelessNativeIf::setWCL_SET_ROAM_LOCK(apple80211_set_roam_lock *) { nativeCall(ctl, 'S', MTK_SLOT(594, 585)); return kIOReturnSuccess; }
IOReturn WTLWirelessNativeIf::setWCL_WNM_OPS(apple80211_wcl_wnm_config_t *d) { nativeCall(ctl, 'S', MTK_SLOT(628, 620)); return d ? kIOReturnSuccess : kIOReturnError; }
IOReturn WTLWirelessNativeIf::setWCL_UPDATE_FAST_LANE(apple80211_fastlane *d) { nativeCall(ctl, 'S', MTK_SLOT(635, 627)); return d ? kIOReturnSuccess : kIOReturnBadArgument; }

// 0x1c6 apple80211_wcl_update_link_state: +0 bssid, +6 u8 up, +7/+8 flags, +0xc u32 down reason. Apple's driver drives its net
// adapter's link from it; ours follows the core's association, so it is recorded.
IOReturn WTLWirelessNativeIf::setWCL_LINK_STATE_UPDATE(apple80211_wcl_update_link_state *d) {
    nativeCall(ctl, 'S', MTK_SLOT(468, 600));
    if (!d) return kIOReturnBadArgument;
    const uint8_t *b = (const uint8_t *)d;
    if (linkStateTraced++ < 8) nativeTrace(ctl, "wcl:link state up=%u flags=%u/%u reason=%u radio=%u", b[6], b[7], b[8], load<uint32_t>(b, 0xc), linkUp());
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeIf::getWCL_TRAFFIC_COUNTERS(apple80211_wcl_traffic_counters *d) {
    nativeCall(ctl, 'S', MTK_SLOT(527, 523));
    if (!d) return kIOReturnError;
    bzero(d, 0x38);
    return kIOReturnSuccess;
}

// The current BSS as a beacon message (0x844 bytes at most: the 0x44 header and the IEs), 0xe00002bc while not associated.
IOReturn WTLWirelessNativeIf::getWCL_BSS_INFO(apple80211_beacon_msg *d) {
    nativeCall(ctl, 'S', MTK_SLOT(526, 522));
    if (!d) return kIOReturnBadArgument;
    uint8_t bssid[6];
    if (!currentBss(bssid) || !beaconMsg) return kIOReturnError;
    mtk_chan lc;
    const bool lk = linkChan(&lc);
    buildBeacon(beaconMsg, *curBss, lk && lc.bw >= MTK_BW_160,   // O5.2a: 160 only while the link is (fallback: 80)
                ops8 && curBss->band == MTK_CHAN_6G);             // M7 6G
    memcpy(d, beaconMsg, kBeaconHeader + load<uint32_t>(beaconMsg, 0));
    if (bssInfoTraced++ < 4) nativeTrace(ctl, "wcl:bss info answered ch=%u ssidLen=%u ie=%u", curBss->channel, curBss->ssid_len, curBss->ie_len);
    return kIOReturnSuccess;
}

// 0x1cc, 0x214 bytes on 25G241 (AppleBCMWLANNetAdapter::getExtendedBssInfo): +0 apple80211_rate_set_data (u32 version kept, u16
// count at +4, entries at +8 of 12 bytes: u32 version, u32 Mb/s, u32 basic; up to 15), +0xbc HT MCS set (u32 version, 10 bytes
// of RX MCS bitmask), +0xcc VHT map (u32 version, u16 map, 0xffff none), +0xd4 HE map (same), +0xdc apple_mlo_context (0x37
// bytes, zero without MLO), +0x113 the associated WPA/RSN element as is (0x101 bytes). 24H32 had the element at +0xdd.
namespace {
// VHT MCS maps, 2 bits per stream (0 = MCS 0-7, 1 = 0-8, 2 = 0-9, 3 = none): what both sides support
inline uint16_t vhtMapAnd(uint16_t a, uint16_t b) {
    uint16_t r = 0;
    for (int s = 0; s < 8; s++) {
        uint16_t x = (a >> (2 * s)) & 3, y = (b >> (2 * s)) & 3;
        r |= (uint16_t)((x == 3 || y == 3 ? 3 : (x < y ? x : y)) << (2 * s));
    }
    return r;
}
} // namespace

IOReturn WTLWirelessNativeIf::getWCL_EXTENDED_BSS_INFO(apple80211_extended_bss_info *d) {
    nativeCall(ctl, 'S', MTK_SLOT(533, 530));
    if (!d) return kIOReturnError;
    uint8_t *b = (uint8_t *)d;
    static const uint32_t verOff[4] = {0, 0xbc, 0xcc, 0xd4};
    uint32_t ver[4];
    for (int i = 0; i < 4; i++) ver[i] = load<uint32_t>(b, verOff[i]);
    bzero(b, mtkabi::kExtBssSize);              // 0x214 on Tahoe, 0x1e0 on Sequoia
    for (int i = 0; i < 4; i++) store<uint32_t>(b, verOff[i], ver[i]);
    store<uint16_t>(b, 0xcc + 4, 0xffff);
    store<uint16_t>(b, 0xd4 + 4, 0xffff);
    uint8_t bssid[6];
    uint32_t nrates = 0, rsnLen = 0;
    mtk_rate_info ri;
    const bool he = rateInfo(&ri) && ri.he_active;   // Z1b: the HE map only for an HE association
    if (currentBss(bssid)) {
        const uint8_t *ie = curBss->ie;
        const uint32_t n = curBss->ie_len < MTK_BSS_IE_MAX ? curBss->ie_len : MTK_BSS_IE_MAX;
        const uint8_t *wpa = nullptr;
        uint32_t wpaLen = 0;
        for (uint32_t p = 0; p + 2 <= n; p += 2 + ie[p + 1]) {
            const uint8_t id = ie[p], l = ie[p + 1];
            if (p + 2 + l > n) break;
            const uint8_t *v = ie + p + 2;
            if ((id == 1 || id == 50) && nrates < 15) {                              // Supported / Extended Supported Rates
                for (uint8_t k = 0; k < l && nrates < 15; k++, nrates++) {
                    store<uint32_t>(b, 8 + 12 * nrates + 4, (v[k] >> 1) & 0x3f);
                    store<uint32_t>(b, 8 + 12 * nrates + 8, (uint32_t)(v[k] >> 7));
                }
            } else if (id == 45 && l >= 13) {                                         // HT Capabilities: RX MCS set
                for (int k = 0; k < 10; k++) b[0xbc + 4 + k] = k < ctl->chip().nss ? v[3 + k] : 0;   // one byte per stream
            } else if (id == 191 && l >= 12 && curBss->channel > 14) {               // VHT Capabilities: RX MCS map
                store<uint16_t>(b, 0xcc + 4, vhtMapAnd(load<uint16_t>(v, 4), vhtOurMap(ctl->chip().nss)));
            } else if (he && id == MTK_HE_EID && l >= MTK_HE_CAP_MIN && v[0] == MTK_HE_EXT_CAP) {   // HE Capabilities: RX <= 80
                store<uint16_t>(b, 0xd4 + 4, mtk_he_map_and(mtk_he_le16(v + 18), mtk_he_own_map(ctl->chip().nss)));
            } else if (id == 0x30 && !rsnLen && l + 2u <= 0x101) {                   // RSN
                memcpy(b + mtkabi::kExtBssRsn, ie + p, l + 2u);
                rsnLen = l + 2u;
            } else if (id == 0xdd && !wpa && l >= 4 && v[0] == 0x00 && v[1] == 0x50 && v[2] == 0xf2 && v[3] == 0x01 && l + 2u <= 0x101) {
                wpa = ie + p;                                                        // WPA vendor element
                wpaLen = l + 2u;
            }
        }
        if (!rsnLen && wpa) { memcpy(b + mtkabi::kExtBssRsn, wpa, wpaLen); rsnLen = wpaLen; }
        store<uint16_t>(b, 4, (uint16_t)nrates);
    }
    if (extBssTraced++ < 4) nativeTrace(ctl, "wcl:extended bss info rates=%u rsn=%u", nrates, rsnLen);
    return kIOReturnSuccess;
}

void WTLWirelessNativeIf::postLinkStatus(const uint8_t bssid[6], bool up, uint32_t reason) {
    uint8_t p[0x10];
    bzero(p, sizeof(p));
    memcpy(p, bssid, 6);
    p[6] = up ? 1 : 0;
    if (!up) store<uint32_t>(p, 8, reason);
    postEvent(kEventLinkStatus, p, sizeof(p));
    if (linkStatusTraced++ < 8) nativeTrace(ctl, "wcl:link status posted up=%u reason=%u", up, reason);
}

// The sequence the Family's WCL layer expects after a join: 0xd8 up (only this leaves LINK_DOWN; its link-up asks 0x1b1 for the
// current BSS, which is what GET SSID / BSSID / CHANNEL then answer from), then the join manager's four events.
void WTLWirelessNativeIf::finishJoin(bool ok, const uint8_t bssid[6]) {
    if (ok) {
        IOLockLock(lock);
        memcpy(nmBssid, bssid, 6);
        nmLinkUp = true;
        nmEverJoined = true;
        linkDownPending = false;
        IOLockUnlock(lock);
        postLinkStatus(bssid, true, 0);
    }
    uint32_t assoc[2] = {ok ? 0u : 1u, 0};
    postEvent(kEventAssoc, assoc, sizeof(assoc));
    uint8_t join[0x1c];
    bzero(join, sizeof(join));
    store<uint16_t>(join, 0, ok ? 0 : 1);
    memcpy(join + 5, bssid, 6);
    store<uint32_t>(join, 0x14, assoc[0]);
    postEvent(kEventJoin, join, sizeof(join));
    if (ok) {
        uint8_t first[0x14];                    // u16 status, u16 ieee status, +4 bssid, +0xc u64 (left zero)
        bzero(first, sizeof(first));
        memcpy(first + 4, bssid, 6);
        postEvent(kEventFirstBeacon, first, sizeof(first));
        uint8_t done[0xa4];
        bzero(done, sizeof(done));
        memcpy(done + 4, bssid, 6);
        postEvent(kEventConnect, done, sizeof(done));
        joinsOk++;
    } else joinsFailed++;
    char s[112];
    snprintf(s, sizeof(s), "requests %u ok %u failed %u leaves %u linkdowns %u linkup %u beaconreports %u", joinsRequested, joinsOk, joinsFailed, leaves, linkDowns, nmLinkUp, beaconReports);
    setProperty("MtkNativeJoin", s);
    if (assocTraced++ < 16) nativeTrace(ctl, "assoc:result ok=%u", ok);
}

// The interface's link quality (ifnet LQM: -1 unknown, 20 minimally viable, 50 poor, 100 good). Without it
// State:/Network/Interface/<if>/LinkQuality stays unset and apsd treats the link as bad (isBadLQ), so push and with
// it iMessage, FaceTime and Handoff never connect over Wi-Fi.
void WTLWirelessNativeIf::reportLinkQuality(int32_t lq) {
    if (lq == lqReported) return;
    lqReported = lq;
    IOReturn r = setLQM((uint64_t)(int64_t)lq);
    if (miscTraced++ < 12) nativeTrace(ctl, "lqm:%d rc=0x%x", lq, r);
}

// Every 10 ms on the work queue. A link the core dropped is reported down; an outstanding join is watched through the core's
// join_result callback and its status (a join the core answered "already there" fires no callback); a link the core restored
// by itself (its manager rejoins the wanted network after a loss) is announced again with the full sequence.
void WTLWirelessNativeIf::serviceJoin() {
    if (!bound || !ops || !core) return;
    IOLockLock(lock);
    bool active = joinActive, down = false;
    uint8_t downBssid[6];
    if (linkDownPending) {
        linkDownPending = false;
        if (nmLinkUp) { nmLinkUp = false; down = true; memcpy(downBssid, nmBssid, 6); linkDowns++; }
    }
    IOLockUnlock(lock);
    if (down) { postLinkStatus(downBssid, false, 1); reportLinkQuality(-1); }
    if (!active) {
        if ((++reannouncePolls % 50) != 0) return;                                 // every 500 ms
        // The Family's net manager wants to hear that beacons keep arriving: WCLNetManager::updateBeaconCounter (event 0xaf,
        // u32 count at +0x54) sets a flag its missed-beacons check clears; without the event it raises the fault
        // "missed beacons timeout" about 60 s after every join and leaves the network (N-147). The core refreshes the BSS
        // cache entry on every beacon or probe response it hears, so the entry's age says whether the AP is still heard.
        IOLockLock(lock);
        bool up = nmLinkUp && radioUp;                                                 // the core still has the association
        uint8_t curBssid[6];
        memcpy(curBssid, nmBssid, 6);
        IOLockUnlock(lock);
        if (up && (reannouncePolls % 100) == 0 && coreLoop && curBss) {                // once a second
            // N-148: gating this on the cache entry's age starved on a channel the core only refreshes during scans (the
            // firmware keeps beacons of the associated AP to itself), and the Family raised BeaconLoss again. The core's
            // own link state is the truth here: it drops the link when the AP goes away, and that reaches the Family as 0xd8.
            bool found = false;
            if (coreLoop->runAction(gatedFindBss, this, curBssid, &found) != kIOReturnSuccess) found = false;
            uint8_t m[0x58];
            bzero(m, sizeof(m));
            uint32_t interval = (found && curBss->beacon_interval) ? curBss->beacon_interval : 100;
            uint32_t perSecond = (1000u * 1000u / 1024u) / interval + 1;               // beacons in the last second, at least 1
            store<uint32_t>(m, 0x54, perSecond);
            if (tahoeEvents) postEvent(kEventBeaconCounter, m, sizeof(m));
            if (lqmMsg && tahoeEvents) {
                bzero(lqmMsg, kLqmSize);
                lqmMsg[0] = 1;
                store<int32_t>(lqmMsg, 4, found ? curBss->rssi : -60);
                store<uint32_t>(lqmMsg, 0x14, lqmTick);                                // a counter that grows: +0x1c > +0x14
                store<uint32_t>(lqmMsg, 0x1c, lqmTick + 1);
                store<uint32_t>(lqmMsg, 0x24, rxDelivered ? rxDelivered : 1);           // frames received
                store<uint32_t>(lqmMsg, 0x28, perSecond);                               // beacons heard
                lqmMsg[0x30] = 1;
                lqmMsg[0x54] = 1;
                lqmMsg[0x1d8] = 1;
                lqmMsg[0x1d9] = 1;
                if (lqmNoiseSnrEnabled()) {
                    int32_t lqmRssi = found ? curBss->rssi : -60;
                    int32_t snr = lqmRssi - kLqmNoiseFloor;
                    int8_t chain = (int8_t)(lqmRssi < -128 ? -128 : lqmRssi > 127 ? 127 : lqmRssi);
                    lqmMsg[0x09] = (uint8_t)chain;                                    // chain 0 RSSI, s8 (offset per AirportMtkWlan v2.1.1 release notes, unverified)
                    lqmMsg[0x0a] = (uint8_t)chain;                                    // chain 1 RSSI, s8 (same source, unverified)
                    lqmMsg[0x0b] = 1;                                                 // SNR valid (same source, unverified)
                    store<int16_t>(lqmMsg, 0x0c, (int16_t)(snr < 0 ? 0 : snr > 100 ? 100 : snr));   // SNR dB, s16 (same source, unverified)
                    lqmMsg[0x0e] = 1;                                                 // noise valid (same source, unverified)
                    store<int16_t>(lqmMsg, 0x10, (int16_t)kLqmNoiseFloor);            // noise dBm, s16 (same source, unverified)
                }
                lqmTick++;
                postEvent(kEventLqmUpdate, lqmMsg, kLqmSize);
            }
            int32_t rssi = found ? curBss->rssi : -60;
            if (found && ctl)
                for (const uint8_t *e = curBss->ie, *end = curBss->ie + (curBss->ie_len > MTK_BSS_IE_MAX ? MTK_BSS_IE_MAX : curBss->ie_len);
                     e + 2 <= end && e + 2 + e[1] <= end; e += 2 + e[1])
                    if (e[0] == 7 && e[1] >= 3) { ctl->noteApCountry(e + 2); break; }   // Country element
            reportLinkQuality(rssi >= -75 ? 100 : rssi >= -85 ? 50 : 20);
            beaconReports++;
        }
        IOLockLock(lock);
        bool want = nmEverJoined && radioUp && !nmLinkUp && !linkDownPending;
        IOLockUnlock(lock);
        uint8_t bssid[6];
        if (want && currentBss(bssid)) {
            if (miscTraced++ < 12) nativeTrace(ctl, "wcl:link restored by core, announcing again ch=%u", curBss->channel);
            finishJoin(true, bssid);
        }
        return;
    }
    IOLockLock(lock);
    bool done = joinDone, timeout = ++joinPolls >= kJoinTimeoutPolls;
    int result = joinResult;
    uint8_t bssid[6];
    memcpy(bssid, joinBssid, 6);
    IOLockUnlock(lock);
    bool poll = (joinPolls % 10) == 0;                                             // the status every 100 ms
    bool up = false;
    if (poll && !done && coreLoop && statusBuf && coreLoop->runAction(gatedStatus, this) == kIOReturnSuccess)
        up = statusBuf->state == MTK_ST_CONNECTED && statusBuf->port_open && statusBuf->ssid_len == wantSsidLen &&
             !memcmp(statusBuf->ssid, wantSsid, wantSsidLen);
    if (up) memcpy(bssid, statusBuf->bssid, 6);
    if (done && result == MTK_JOIN_OK) up = true;
    bool failed = done && result != MTK_JOIN_OK;
    if (!up && !failed && !timeout) return;
    IOLockLock(lock);
    joinActive = false;
    joinDone = false;
    IOLockUnlock(lock);
    if (up) finishJoin(true, bssid);
    else {
        if (timeout && !failed && coreLoop) coreLoop->runAction(gatedDisconnect, this);
        nativeTrace(ctl, "assoc:failed result=%d timeout=%u", result, timeout);
        finishJoin(false, bssid);
    }
}

// 0x22d DBRG_ENTROPY (slot 662, new on 25G241): the Family hands the driver entropy for its random generator; ours has no DRBG,
// the bytes are accepted and dropped (a refusal is counted against the join path).
// What AppleBCMWLANCore posts once its firmware runs (24H32): 0x37 driver availability (0xf8 bytes, +0 = 3, +8 = 1 available,
// +0x10 = 0xe0821803 power on; WCLSystemStateManager::driverAvailableEventHandler -> SSM_EVENT_DRIVER_AVAILABLE, state
// CAN_SEND), then 0x31 interfaces reset complete (u32 1; resetInterfaceHandler -> SSM_EVENT_FW_LOADED -> the 0x1a0003
// "firmware loaded" notification). WCLConfigManager then loads the card capabilities, the hardware MAC (GET 0x167) and the
// channel info, and sets the country code it has.
// Z1b3: pollControl, data path up. Mode 1 posts every request. Mode 2 and 3 post once per start and drop later requests
// (each post reruns WCL's firmware-loaded chain: country SET 0x33, scan 0x1be, net 0x188, roam profile, BG / offload scan);
// mode 2 also keeps a request pending while awdl0's data path is up and posts it once awdl0 is down.
void WTLWirelessNativeIf::serviceWclReady() {
    int pending = __atomic_load_n(&wclReadyPending, __ATOMIC_ACQUIRE);
    bool awdlUp = pending && ctl && ctl->awdlDatapathUp();
    switch (mtk_wclr_decide(wclReadyEnabled ? wclReadyMode : MTK_WCLR_MODE_OFF, pending, wclReadyPosts, awdlUp)) {
    case MTK_WCLR_POST:
        if (!__atomic_exchange_n(&wclReadyPending, false, __ATOMIC_ACQ_REL)) return;
        wclReadyDeferring = false;
        postWclReady();
        return;
    case MTK_WCLR_DROP:
        __atomic_store_n(&wclReadyPending, false, __ATOMIC_RELEASE);
        wclReadyDropped++;
        wclReadyDeferring = false;
        if (ctl) ctl->wclReadyDiagPublish();
        if (miscTraced++ < 12) nativeTrace(ctl, "wcl:repeat driver available refused (mode %u, %u dropped)", wclReadyMode, wclReadyDropped);
        return;
    case MTK_WCLR_DEFER:
        if (wclReadyDeferring) return;
        wclReadyDeferring = true;
        wclReadyDeferred++;
        if (ctl) ctl->wclReadyDiagPublish();
        if (miscTraced++ < 12) nativeTrace(ctl, "wcl:driver available deferred, awdl0 is up");
        return;
    default:
        return;
    }
}

// R3 H2 part 2: see mtk_wclr_decide_cc. The post is the same 0x37 + 0x31 pair; WCL's chain then asks GET 0x1c1 again and
// sets the country it has (equal to the core's now, so it does not request another reload).
void WTLWirelessNativeIf::serviceWclCountry() {
    int pending = __atomic_load_n(&wclCcPending, __ATOMIC_ACQUIRE);
    bool awdlUp = pending && ctl && ctl->awdlDatapathUp();
    switch (mtk_wclr_decide_cc(wclCcEnabled, pending, wclCcPosts, awdlUp)) {
    case MTK_WCLR_POST:
        if (!__atomic_exchange_n(&wclCcPending, false, __ATOMIC_ACQ_REL)) return;
        wclCcDeferring = false;
        wclCcPosts++;
        postWclReady();
        if (ctl) ctl->wclReadyDiagPublish();
        return;
    case MTK_WCLR_DROP:
        __atomic_store_n(&wclCcPending, false, __ATOMIC_RELEASE);
        wclCcDropped++;
        wclCcDeferring = false;
        if (ctl) ctl->wclReadyDiagPublish();
        return;
    case MTK_WCLR_DEFER:
        if (!wclCcDeferring) {
            wclCcDeferring = true;
            if (miscTraced++ < 12) nativeTrace(ctl, "wcl:country reload deferred, awdl0 is up");
        }
        return;
    default:
        return;
    }
}

void WTLWirelessNativeIf::postWclReady() {   // serviceWclReady has already cleared wclReadyPending
    uint8_t avail[0xf8];
    bzero(avail, sizeof(avail));
    store<uint32_t>(avail, 0x00, 3);
    store<uint32_t>(avail, 0x08, 1);
    store<uint32_t>(avail, 0x10, 0xe0821803u);
    // Z1b3: counted (and the country hold started) before the events: WCL may run its firmware-loaded chain, SET 0x33
    // included, inside postEvent
    wclReadyPosts++;
    if (ctl && ctl->awdlDatapathUp()) wclReadyAwdlUpPosts++;
    if (ctl) ctl->noteWclReadyPosted();
    postEvent(0x37, avail, sizeof(avail));
    uint32_t complete = 1;
    postEvent(0x31, &complete, sizeof(complete));
    if (miscTraced++ < 12) nativeTrace(ctl, "wcl:driver available + interfaces ready posted (%u)", wclReadyPosts);
}

#if defined(MTK_ABI_SEQUOIA)
// 0x167 HW_ADDR (slot 507 on 24H32): u32 version 1, the factory address at +4 (AppleBCMWLANCore::getHW_ADDR). WCL keeps it as
// the address a join without a private address asks for.
IOReturn WTLWirelessNativeIf::getHW_ADDR(apple80211_hw_mac_address *d) {
    nativeCall(ctl, 'S', 507);
    if (!d || !ctl) return kIOReturnBadArgument;
    store<uint32_t>(d, 0, 1);
    memcpy((uint8_t *)d + 4, ctl->stationAddress(), 6);
    const uint8_t *m = ctl->stationAddress();
    if (miscTraced++ < 12) nativeTrace(ctl, "wcl:hw addr %s", nativeMac(m).s);
    return kIOReturnSuccess;
}
#endif

IOReturn WTLWirelessNativeIf::setDBRG_ENTROPY(apple80211_drbg_entropy *d) { nativeCall(ctl, 'S', MTK_SLOT(662, 654)); return d ? kIOReturnSuccess : kIOReturnBadArgument; }

IOReturn WTLWirelessNativeIf::setVIRTUAL_IF_CREATE(apple80211_virt_if_create_data *d) {
    nativeCall(ctl, 'S', MTK_SLOT(558, 558));
    if (!d || !ctl || !ctl->awdlEnabled()) return kIOReturnUnsupported;
    uint32_t role = 0;
    memcpy(&role, (const uint8_t *)d + 0x0c, sizeof(role));
    if (role == 6) return ctl->createAwdlInterface(d);
    return kIOReturnUnsupported;
}

// ---- everything else: generated stubs (unsupported, counted per slot) ---------------------------------------------------------
#define MTK_IFACE_DEFS
#include "iface_stubs.inc"
#undef MTK_IFACE_DEFS
