// <wtl> project: wtlwireless | file: src/native/WTLWirelessNative.cpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// See WTLWirelessNative.hpp. The start sequence, the CoreCapture option values and the request allow-list are adapted from
// ga403wm-hackintosh kexts/itlmt7925Native/itlmt7925_wifi.cpp (BSD-3-Clause-Clear, Copyright (c) 2026 thanhnndev and
// contributors); every offset was re-read in the 25G241 dump (the kcabi dump of 25G241) before use.
#include "WTLWirelessNative.hpp"
#ifndef MTK_BUILD_ID
#define MTK_BUILD_ID "unknown"
#endif
#define MTK_NATIVE_VERSION "0.15.5"   // also Info.plist (build.sh checks they match)
#include "WTLWirelessNativeIf.hpp"
#include "WTLWirelessNativeAwdl.hpp"
#include "MtkNativeAbi.hpp"
#include "MtkNativeTrace.hpp"
#include "MtkAbiCompat.h"
#include "MtkAwdlGuard.h"
#include <IOKit/IOLib.h>
#include <IOKit/network/IONetworkMedium.h>
#include <kern/clock.h>
#include <pexpert/pexpert.h>
#include <string.h>

#define super IO80211Controller
OSDefineMetaClassAndStructors(WTLWirelessNative, IO80211Controller)

extern "C" void mtkSymSendToBpfTapCtl(void) __asm__("__ZN23IO80211VirtualInterface12sendToBpfTapEP13IO80211BufferjPvm");

namespace {
const char kOwnerId[] = "org.watchthelight.WTLWireless.Native";
const int kProhibited = 0x3a;              // ENOTSUP, what Apple's driver answers for a refused request

template <typename T>
inline void put(uint8_t *block, size_t off, T v) { memcpy(block + off, &v, sizeof(v)); }
inline void rel(void *o) { if (o) ((OSObject *)o)->release(); }

// Requests the controller or the interface answer with a handler whose layout was read from Apple's driver. Everything else is
// refused with ENOTSUP, which userland treats as "not supported" and carries on (the reference's call recorder proved it).
bool commandAllowed(int cmd) {
    switch (cmd) {
    case 0x2b: case 0x2c:                                   // DRIVER_VERSION, HARDWARE_VERSION (updateStaticProperties)
    case 0x0c: case 0x13: case 0x33:                        // CARD_CAPABILITIES, POWER, COUNTRY_CODE
    case 0x04: case 0x05: case 0x08: case 0x0f: case 0x10:  // CHANNEL, POWERSAVE, (0x8), OP_MODE, RSSI
    case 0x16b: case 0x1d5: case 0x200:                     // USB_HOST_NOTIFICATION, OS_FEATURE_FLAGS, INFRA_ENUMERATED
    case 0x1b: case 0xfe:                                   // SUPPORTED_CHANNELS, HW_SUPPORTED_CHANNELS
    case 0x1b9: case 0x1b3:                                 // WCL_SCAN_REQ, WCL_SCAN_ABORT: the Family asks before calling slots 603/598 (N-139: refused 32 times)
    case 0x1ab: case 0x1ba: case 0x1b6: case 0x1a9: case 0x1b7:   // stage D: LOW_LATENCY_INFO, ASSOCIATE, JOIN_ABORT, LEAVE_NETWORK, TRIGGER_CC
    case 0x1b1: case 0x1cc: case 0x1b2: case 0x1bc: case 0x1c6:   // BSS_INFO, EXTENDED_BSS_INFO, TRAFFIC_COUNTERS, LINK_UP_DONE, LINK_STATE_UPDATE
    case 0x1be: case 0x1f6: case 0x1bb: case 0x1b5: case 0x1ac: case 0x1eb:   // accepted and recorded on the link path
    case 0x170: case 0x22d:                                 // SET_MAC_ADDRESS (the private address, asked before every join; N-141 died here), DBRG_ENTROPY
    case 0x37: case 0x39: case 0xc3:                        // GUARD_INTERVAL, MCS, MCS_VHT (native #1: what Wi-Fi details show)
        return true;
#if !defined(MTK_ABI_SEQUOIA)
    // M7 O1.3: NSS (after every 0x27 LQM update), MAX_NSS_FOR_AP, BEACON_INFO; layouts read on 25G332 (MtkBeaconInfo.h)
    case 0x161: case 0x103: case 0x15a:
        return true;
#endif
#if defined(MTK_ABI_SEQUOIA)
    // HW_ADDR: WCLConfigManager::loadHwMacAddr after the 0x31 event. The 0x37 above is the GUARD_INTERVAL ioctl, not the
    // 0x37 driver-available event that postWclReady posts (events and ioctls are separate number spaces).
    case 0x167:
        return true;
#endif
    default:
        return false;
    }
}

bool awdlCommandAllowed(int cmd) {
    switch (cmd) {
    case 0x5e: case 0x61:                                   // VIRTUAL_IF_CREATE, VIRTUAL_IF_PARENT
    case 0x01: case 0x09: case 0x9a: case 0xcf: case 0xd6: case 0x23a:   // SSID, BSSID, HT/CHANNELS_INFO/VHT/HE
    case 0x74: case 0x75: case 0x76: case 0x78: case 0x7a: case 0x7d: case 0x7e:
    case 0x81: case 0x82: case 0x84: case 0x86: case 0x87: case 0x88:
    case 0x8f: case 0x94: case 0x95: case 0x97: case 0x9b: case 0x9e:
    case 0xa2: case 0xa3: case 0xa4:
    case 0xcd: case 0xd0: case 0xd5: case 0xd9: case 0xdb: case 0xdc: case 0xdf:
    case 0xe1: case 0xe2: case 0xe5: case 0xf4: case 0xf7:
    case 0x106: case 0x107: case 0x125:
    case 0x152: case 0x155: case 0x156: case 0x157: case 0x158:
    case 0x185: case 0x19b: case 0x19f: case 0x1a0: case 0x1a1: case 0x1a2: case 0x1a3:
    case 0x1b0: case 0x1c2: case 0x1c3: case 0x1d2: case 0x1d3:
    case 0x1f7: case 0x22e: case 0x236: case 0x23f:
        return true;
    default:
        return false;
    }
}
} // namespace

// ---- probe: enabled and the ABI guard ----------------------------------------------------------------------------------

IOService *WTLWirelessNative::probe(IOService *provider, SInt32 *score) {
    if (!super::probe(provider, score)) return nullptr;
    uint32_t on = 1;
    OSBoolean *enabled = OSDynamicCast(OSBoolean, getProperty("MtkNativeEnabled"));
    if (enabled) on = enabled->isTrue();
    PE_parse_boot_argn("mtknative", &on, sizeof(on));
    const char *why = nullptr;
    char buf[200];
    if (!on) {
        why = "disabled (MtkNativeEnabled false or boot-arg mtknative=0)";
    } else {
        MtkNativeAbiResult r = mtkNativeAbiCheck(version, OSDynamicCast(OSDictionary, getProperty("MtkNativeAbi")), mtkNativeClassSize);
        if (!r.ok) {
            snprintf(buf, sizeof(buf), "ABI not verified: %s", r.why);
            why = buf;
        } else {
            provider->setProperty("MtkNativeAbiBuild", r.build);
        }
    }
    if (why) {
        IOLog("WTLWirelessNative: not starting, %s\n", why);
        provider->setProperty("MtkNativeDeclined", why);
        provider->callPlatformFunction(MTK_CORE_FE_DECLINED, false, (void *)why, nullptr, nullptr, nullptr);
        return nullptr;
    }
    // 0.4.10: claim the core now, before Apple's interface start can take longer than the core's 15 s fallback (N-161:
    // 17.2 s in IO80211SkywalkInterface start, the Ethernet front end won by 230 ms). Every give-up in start() declines.
    provider->callPlatformFunction(MTK_CORE_FE_CLAIM, false, nullptr, nullptr, nullptr, nullptr);
    return this;
}

// A claimed front end that gives up tells the core at once, so the Ethernet front end starts without waiting out the
// claim window. Safe to call more than once and after the fallback already ran.
void WTLWirelessNative::declineCore(IOService *provider, const char *why) {
    if (!provider) return;
    provider->setProperty("MtkNativeDeclined", why);
    provider->callPlatformFunction(MTK_CORE_FE_DECLINED, false, (void *)why, nullptr, nullptr, nullptr);
}

// ---- CoreCapture objects IO80211Controller::start needs -----------------------------------------------------------------

// CCPipeOptions / CCStreamOptions as Apple fills them for its control-path logger (IO80211Controller::setupControlPathLogging):
// pipe +0 type (0 = CCLogPipe), +0x10 size, +0x18 min log size to notify, +0x20 notify threshold, +0x24 file name, +0x124 log
// identifier, +0x224 file size, +0x228 number of files, +0x244 directory; stream +0 type (0 = CCLogStream), +8 / +0xc level
// (-1 = Apple's default), +0x58 name.
// CCPipe / CCStream objects are IOServices (single inheritance, IOService first), so the opaque pointer is the IOService.
static bool startCC(void *obj, IOService *owner) { return obj ? ((IOService *)obj)->start(owner) : false; }

void WTLWirelessNative::startCapturePipes(IOService *owner) {
    nativeTrace(this, "cc:log pipe start=%u", startCC(logPipe, owner));
    nativeTrace(this, "cc:fault pipe start=%u", startCC(dataPipe, owner));
    nativeTrace(this, "cc:fault stream start=%u", startCC(dataStream, owner));
}

bool WTLWirelessNative::makeLogger(IOService *owner) {
    uint8_t *po = (uint8_t *)IOMallocZero(kCCPipeOptionsSize);
    uint8_t *so = (uint8_t *)IOMallocZero(kCCStreamOptionsSize);
    bool ok = false;
    if (po && so) {
        put<uint32_t>(po, 0x000, 0);
        put<uint64_t>(po, 0x010, 0x10000);
        put<uint64_t>(po, 0x018, 0x6666);
        put<uint32_t>(po, 0x020, 0x3e8);
        strlcpy((char *)po + 0x024, "WTLWirelessNative", 0x100);
        strlcpy((char *)po + 0x124, "WTLWirelessNative", 0x100);
        put<uint32_t>(po, 0x224, 0x200000);
        put<uint32_t>(po, 0x228, 2);
        strlcpy((char *)po + 0x244, "WiFi", 0x100);
        put<uint32_t>(so, 0x000, 0);
        put<uint32_t>(so, 0x008, 0xffffffffu);
        put<uint32_t>(so, 0x00c, 0xffffffffu);
        strlcpy((char *)so + 0x058, "WTLWirelessNative", 0xf0);
        logPipe = CCPipe::withOwnerNameCapacity(owner, kOwnerId, "WTLWirelessNative", (const CCPipeOptions *)po);
        // CCLogStream::initWithPipeAndName casts the pipe to CCLogPipe without a null check: never pass a null pipe
        if (logPipe) logStream = CCStream::withPipeAndName(logPipe, "WTLWirelessNative", (const CCStreamOptions *)so);
        ok = logPipe && logStream;
    }
    if (po) IOFree(po, kCCPipeOptionsSize);
    if (so) IOFree(so, kCCStreamOptionsSize);
    return ok;
}

// Fault reporter: IO80211FaultReporter(CCFaultReporter(CCDataStream(CCDataPipe))), with the option values Apple's PCIe bus layer
// uses for its crash-tracer log: pipe type 1, +4 = 2 (log type), +8 = 6 (data type), +0x10 = 0x40 (size), +0x230 = the owner;
// stream type 1, +8 = -1 as a qword.
bool WTLWirelessNative::makeFaultReporter(IOService *owner) {
    uint8_t *po = (uint8_t *)IOMallocZero(kCCPipeOptionsSize);
    uint8_t *so = (uint8_t *)IOMallocZero(kCCStreamOptionsSize);
    bool ok = false;
    if (po && so && wq) {
        put<uint32_t>(po, 0x000, 1);
        put<uint32_t>(po, 0x004, 2);
        put<uint64_t>(po, 0x008, 6);
        put<uint64_t>(po, 0x010, 0x40);
        strlcpy((char *)po + 0x024, "WTLWirelessNativeFault", 0x100);
        strlcpy((char *)po + 0x124, "WTLWirelessNativeFault", 0x100);
        strlcpy((char *)po + 0x244, "WiFi", 0x100);
        put<uint64_t>(po, 0x230, (uint64_t)(uintptr_t)owner);
        put<uint32_t>(so, 0x000, 1);
        put<uint64_t>(so, 0x008, ~0ull);
        dataPipe = CCPipe::withOwnerNameCapacity(owner, kOwnerId, "WTLWirelessNativeFault", (const CCPipeOptions *)po);
        // The factories only alloc and init. CCDataPipe::start (an IOService start nobody else calls for a pipe that is not
        // matched by the catalogue) creates the pipe's notify timer; without it the first completed fault report panics in
        // CCDataPipe::enqueueBlob (N-143, null timer at pipe->priv+0x38). Start the pipe and the stream the way IOKit would.
        if (dataPipe) dataStream = CCStream::withPipeAndName(dataPipe, "WTLWirelessNativeFault", (const CCStreamOptions *)so);
        if (dataStream) ccFault = CCFaultReporter::withStreamWorkloop((CCDataStream *)dataStream, (IOWorkLoop *)wq);
        if (ccFault) fault = IO80211FaultReporter::allocWithParams(ccFault);
        ok = fault != nullptr;
    }
    if (po) IOFree(po, kCCPipeOptionsSize);
    if (so) IOFree(so, kCCStreamOptionsSize);
    return ok;
}

// ---- start / stop --------------------------------------------------------------------------------------------------------

namespace {
uint64_t uptimeMs() {
    uint64_t abs = 0, ns = 0;
    clock_get_uptime(&abs);
    absolutetime_to_nanoseconds(abs, &ns);
    return ns / 1000000ull;
}
} // namespace

// Z1b2: one line for the 11ax question. caps = GET CARD_CAPABILITIES answered (he = how many carried bit 143, times = uptime in ms
// (as the core's MtkHeFwReadMs); start = when this kext started, ra = caller's return address minus IO80211Family's
// sendToBpfTap); wclready = 0x37 + 0x31 posted
// (WCLConfigManager loads its copy of the capabilities only on that "firmware loaded" notification); phymode = GET 0x0e that
// reached the driver (WCL answers it itself, so normally 0).
void WTLWirelessNative::heDiagPublish() {
    if (!chipInfo.he) return;                       // only with 11ax announced (mtkhe=1): without it the registry stays as it was
    char s[200];
    snprintf(s, sizeof(s), "start %llu; caps n %u he %u first %llu last %llu ra %+lld; wclready n %u first %llu last %llu; phymode %u; bit143 %s",
             startMs, capsCalls, capsHe, capsFirstMs, capsLastMs, (long long)capsCaller, wclReadyPosts, wclReadyFirstMs, wclReadyLastMs,
             phyModeReq, chipInfo.he ? "announced" : "off");
    setProperty("MtkNativeHeDiag", s);
}

void WTLWirelessNative::noteWclReadyPosted() {
    uint64_t t = uptimeMs();                        // absolute uptime, as MtkHeFwReadMs
    if (!wclReadyPosts++) wclReadyFirstMs = t;
    wclReadyLastMs = t;
    if (wclCountryHold()) wclCountryHoldUntilMs = t + kWclCountryHoldMs;
    heDiagPublish();
    wclReadyDiagPublish();
}

// M7 O1.2: the hold is only the explicit boot-arg mtkwclcountry=0 now (the Z1b3 counter-test). By default WCL's SET goes to
// the core like any other: the core's domain for CH comes from wireless-regdb (149-165 stay active) and a reload waits
// while awdl0 is up instead of being dropped (MtkReg.h, MtkCountryDiag on the core).
bool WTLWirelessNative::wclCountryHold() const {
    return wclCountryArg == 0;
}

// Z1b3: sets = SET COUNTRY_CODE from macOS, held = not handed to the core (within the hold after 0x37 + 0x31), applied = handed
// to the core (its MtkCountry shows the result), last = uptime ms of the last SET, now = what getCOUNTRY_CODE reports.
void WTLWirelessNative::countryDiagPublish() {
    char s[128];
    snprintf(s, sizeof(s), "sets %u; held %u; applied %u; last %llu ms %c%c; hold %s",
             countrySets, countryHeld, countryApplied, countryLastMs, countryCode[0] ? countryCode[0] : '?',
             countryCode[1] ? countryCode[1] : '?', wclCountryHold() ? "on" : "off");
    setProperty("MtkNativeCountryDiag", s);
}

bool WTLWirelessNative::awdlDatapathUp() const {
    return awdlOn && awdl && awdl->datapathUp();
}

// Z1b3: one line per change. mode 0 off / 1 every request / 2 once, not while awdl0 is up / 3 once; req = power-on requests
// (setPOWER on; the start request is not counted), posts = 0x37 + 0x31 sent (awdlup = of those while awdl0's data path was up), deferred = requests that waited
// for awdl0 to go down, dropped = repeats refused by mode 2 / 3; first / last = uptime in ms of the posts.
void WTLWirelessNative::wclReadyDiagPublish() {
    if (!iface) return;
    uint32_t c[5];
    iface->wclReadyCounts(c);
    char s[224];
    uint32_t cc[3];
    iface->wclCcCounts(cc);
    snprintf(s, sizeof(s), "mode %u; req %u; posts %u (awdlup %u) first %llu last %llu; deferred %u; dropped %u; cc-reload req %u posts %u dropped %u",
             iface->wclReadyModeNow(), c[1], c[0], c[4], wclReadyFirstMs, wclReadyLastMs, c[2], c[3], cc[1], cc[0], cc[2]);
    setProperty("MtkNativeWclReadyDiag", s);
}

uint8_t WTLWirelessNative::sixLevel(mtk_sixg_info *info) const {
    mtk_sixg_info i;
    bzero(&i, sizeof(i));
    i.size = sizeof(i);
    if (!ops8 || !core || ops8->get_sixg(core, &i) != 0) i.mode = 0;
    if (info) *info = i;
    // the core lists 6 GHz (sixHw) only when the firmware reported it, or mtk6gopt 0x20 forces it
    return (i.mode && i.hw != 0 && (i.hw != 0xff || (i.opt & 0x20u))) ? i.mode : 0;
}

bool WTLWirelessNative::sixConfigured() const {
    mtk_sixg_info i;
    bzero(&i, sizeof(i));
    i.size = sizeof(i);
    return ops8 && core && ops8->get_sixg(core, &i) == 0 && i.mode >= 1;
}

bool WTLWirelessNative::start(IOService *provider) {
    startMs = uptimeMs();
    nativeCallInit();
    if (!rejLock) rejLock = IOLockAlloc();
    nativeTrace(this, "ctl:start");
    // v6 (0.13.0) adds chip facts and channels with a band, v5 (0.12.1) the rate details and the country code, v4 (0.11.0)
    // set_mac; a v3 core (0.10.0) still works. Boot-arg mtknativeops=N stops at version N, to test the fallbacks.
    uint32_t maxOps = 8;
    PE_parse_boot_argn("mtknativeops", &maxOps, sizeof(maxOps));
    // M7 6G: v8 = v7 + get_sixg (and mtk_bss_info.band valid)
    if (maxOps >= 8 && provider &&
        provider->callPlatformFunction(MTK_CORE_OPS_V8, false, (void *)&ops8, &core, nullptr, nullptr) == kIOReturnSuccess &&
        ops8 && core && ops8->v7.v6.v5.v4.v3.v2.v1.version == MTK_CORE_API_V8 &&
        ops8->v7.v6.v5.v4.v3.v2.v1.size >= sizeof(mtk_core_ops_v8) && ops8->get_sixg) {
        ops7 = &ops8->v7;
        ops6 = &ops7->v6;
        ops5 = &ops6->v5;
        ops4 = &ops5->v4;
        ops = &ops4->v3;
    } else {
        ops8 = nullptr;
        core = nullptr;
    }
    if (!ops && maxOps >= 7 && provider &&
        provider->callPlatformFunction(MTK_CORE_OPS_V7, false, (void *)&ops7, &core, nullptr, nullptr) == kIOReturnSuccess &&
        ops7 && core && ops7->v6.v5.v4.v3.v2.v1.version == MTK_CORE_API_V7 && ops7->v6.v5.v4.v3.v2.v1.size >= sizeof(mtk_core_ops_v7)) {
        ops6 = &ops7->v6;
        ops5 = &ops6->v5;
        ops4 = &ops5->v4;
        ops = &ops4->v3;
    } else if (!ops) {
        ops7 = nullptr;
        core = nullptr;
    }
    if (!ops && maxOps >= 6 && provider &&
        provider->callPlatformFunction(MTK_CORE_OPS_V6, false, (void *)&ops6, &core, nullptr, nullptr) == kIOReturnSuccess &&
        ops6 && core && ops6->v5.v4.v3.v2.v1.version == MTK_CORE_API_V6 && ops6->v5.v4.v3.v2.v1.size >= sizeof(mtk_core_ops_v6)) {
        ops5 = &ops6->v5;
        ops4 = &ops5->v4;
        ops = &ops4->v3;
    } else if (!ops) {
        ops6 = nullptr;
        core = nullptr;
    }
    if (!ops) {
        if (maxOps >= 5 && provider &&
            provider->callPlatformFunction(MTK_CORE_OPS_V5, false, (void *)&ops5, &core, nullptr, nullptr) == kIOReturnSuccess &&
            ops5 && core && ops5->v4.v3.v2.v1.version == MTK_CORE_API_V5 && ops5->v4.v3.v2.v1.size >= sizeof(mtk_core_ops_v5)) {
            ops4 = &ops5->v4;
            ops = &ops4->v3;
        } else {
            ops5 = nullptr;
            core = nullptr;
        }
    }
    if (!ops) {
        if (maxOps >= 4 && provider && provider->callPlatformFunction(MTK_CORE_OPS_V4, false, (void *)&ops4, &core, nullptr, nullptr) == kIOReturnSuccess &&
            ops4 && core && ops4->v3.v2.v1.version == MTK_CORE_API_V4 && ops4->v3.v2.v1.size >= sizeof(mtk_core_ops_v4)) {
            ops = &ops4->v3;
        } else {
            ops4 = nullptr;
            core = nullptr;
        }
    }
    if (!ops && (!provider || provider->callPlatformFunction(MTK_CORE_OPS_V3, false, (void *)&ops, &core, nullptr, nullptr) != kIOReturnSuccess ||
                 !ops || !core || ops->v2.v1.version != MTK_CORE_API_V3 || ops->v2.v1.size < sizeof(mtk_core_ops_v3))) {
        nativeTrace(this, "ctl:no core ops v3");
        declineCore(provider, "no core ops v3");
        return false;
    }
    const uint32_t opsVer = ops8 ? 8u : ops7 ? 7u : ops6 ? 6u : ops5 ? 5u : ops4 ? 4u : 3u;
    nativeTrace(this, "ctl:core ops v%u", opsVer);
    // what the chip is: from a v6 core, else what every older core drives (MT7925, two streams, 2.4 and 5 GHz, 80 MHz)
    bzero(&chipInfo, sizeof(chipInfo));
    chipInfo.size = sizeof(chipInfo);
    if (!ops6 || ops6->get_chip_info(core, &chipInfo) != 0 || !chipInfo.name[0] || !chipInfo.nss) {
        bzero(&chipInfo, sizeof(chipInfo));
        chipInfo.chip_id = 0x7925;
        strlcpy(chipInfo.name, "MT7925", sizeof(chipInfo.name));
        chipInfo.bands = MTK_CAP_2G | MTK_CAP_5G;
        chipInfo.nss = 2;
        chipInfo.max_bw = MTK_BW_80;
    }
    chipInfo.name[sizeof(chipInfo.name) - 1] = 0;
    {
        char s[96];
        snprintf(s, sizeof(s), "%s, bands %u, %u streams, width %u, core ops v%u", chipInfo.name, chipInfo.bands, chipInfo.nss,
                 chipInfo.max_bw, opsVer);
        setProperty("MtkNativeChip", s);
        if (chipInfo.he) setProperty("MtkNativeHeCap", true);   // Z1b: capability bit 143 (11ax) is announced
        setProperty("MtkNativeCoreOps", (uint64_t)opsVer, 32);
    }
    if (ops->v2.v1.get_mac(core, mac) != 0) {
        nativeTrace(this, "ctl:no station address");
        declineCore(provider, "no station address");
        return false;
    }
    provLoop = provider->getWorkLoop();
    if (provLoop) provLoop->retain();
    if (!createWorkQueue()) { nativeTrace(this, "ctl:no work queue"); declineCore(provider, "no work queue"); return false; }
    nativeTrace(this, "ctl:work queue ok");
    if (!makeLogger(provider)) { nativeTrace(this, "ctl:no logger"); declineCore(provider, "no logger"); return false; }
    nativeTrace(this, "ctl:logger ok");
    if (!makeFaultReporter(provider)) { nativeTrace(this, "ctl:no fault reporter"); declineCore(provider, "no fault reporter"); return false; }
    nativeTrace(this, "ctl:fault reporter ok; base start begin");
    if (!super::start(provider)) {
        nativeTrace(this, "ctl:IO80211Controller::start failed");
        declineCore(provider, "IO80211Controller::start failed");
        return false;
    }
    started = true;
    nativeTrace(this, "ctl:base start ok");
    // The inherited Skywalk media getter reads this dictionary; without it the BSD client's SIOCGIFXMEDIA fails with EIO.
    // Automatic Wi-Fi selection only; no link is claimed here.
    OSDictionary *media = OSDictionary::withCapacity(1);
    IONetworkMedium *automatic = IONetworkMedium::medium(kIOMediumIEEE80211Auto, 0);
    bool mediaOK = media && automatic && IONetworkMedium::addMedium(media, automatic) && publishMediumDictionary(media) &&
                   setSelectedMedium(automatic);
    rel(automatic);
    rel(media);
    nativeTrace(this, "ctl:media auto=%u", mediaOK);
    setProperty("MtkNativeVersion", MTK_NATIVE_VERSION);
    setProperty("MtkBuild", MTK_BUILD_ID);
    setProperty("MtkNativeAbiGeneration", MTK_ABI_GENERATION);
    registerService();
    OSBoolean *withIf = OSDynamicCast(OSBoolean, getProperty("MtkNativeInterface"));
    uint32_t wantIf = withIf && withIf->isTrue();
    PE_parse_boot_argn("mtknativeif", &wantIf, sizeof(wantIf));
    OSBoolean *withAwdl = OSDynamicCast(OSBoolean, getProperty("MtkNativeAwdl"));
    uint32_t wantAwdl = withAwdl && withAwdl->isTrue();
    PE_parse_boot_argn("mtknativeawdl", &wantAwdl, sizeof(wantAwdl));
    uint32_t wclCountry = 0;
    if (PE_parse_boot_argn("mtkwclcountry", &wclCountry, sizeof(wclCountry))) wclCountryArg = wclCountry != 0;   // Z1b3
#if !defined(MTK_ABI_SEQUOIA)
    uint32_t saeArg = 0;
    if (PE_parse_boot_argn("mtksae", &saeArg, sizeof(saeArg))) saeCaps = saeArg == 1;   // M7 O5.2c
#endif
    awdlOn = wantAwdl != 0;
    if (awdlOn) {
        char why[96];
        if (!awdlFamilyVerified(why, sizeof(why))) {
            awdlOn = false;
            IOLog("WTLWirelessNative: AWDL NOT activated: %s\n", why);
            nativeTrace(this, "ctl:AWDL NOT activated: %s", why);
            setProperty("MtkNativeAwdlDeclined", why);
        } else {
            nativeTrace(this, "ctl:AWDL IO80211Family %s", why);
            setProperty("MtkNativeAwdlFamily", why);
        }
    }
    setProperty("MtkNativeAwdlActive", awdlOn);
    if (!mediaOK || !wantIf) {
        nativeTrace(this, "ctl:controller only (%s)", mediaOK ? "no interface requested" : "no media dictionary");
        declineCore(provider, mediaOK ? "controller only, no interface requested" : "controller only, no media dictionary");
        return true;
    }
    // debug only: mtknativedelay=<ms> holds the interface start back, to prove the claim covers a slow Apple start
    uint32_t delayMs = 0;
    PE_parse_boot_argn("mtknativedelay", &delayMs, sizeof(delayMs));
    if (delayMs) {
        if (delayMs > 60000) delayMs = 60000;
        nativeTrace(this, "ctl:delay %u ms", delayMs);
        IOSleep(delayMs);
    }
    if (!makeInterface()) {
        nativeTrace(this, "ctl:interface failed, controller stays up");
        declineCore(provider, "interface start failed");
    }
    return true;
}

// Mirrors AppleBCMWLANCore::createSkywalkInterface: object -> attachInterface -> RegistrationInfo -> interface start (which
// registers pool and queues) -> detachInterface on failure. Role 1 is the primary station interface; the BSD unit is left to
// Apple's IOSkywalkLegacyEthernet shim (its probe refuses a provider that already carries IOInterfaceUnit).
bool WTLWirelessNative::makeInterface() {
    WTLWirelessNativeIf *ifc = WTLWirelessNativeIf::withController(this, 0, 1);
    nativeTrace(this, "mk:withController=%s", ifc ? "ok" : "null");
    if (!ifc) return false;
    bool att = attachInterface(ifc, this);
    nativeTrace(this, "mk:attachInterface=%d", att);
    if (!att) { ifc->release(); return false; }
    uint8_t block[0x130];
    bzero(block, sizeof(block));
    IOSkywalkEthernetInterface::RegistrationInfo *info = (IOSkywalkEthernetInterface::RegistrationInfo *)block;
    ifc->initRegistrationInfo(info, 1, 0x130);
    // What createSkywalkInterface writes after initRegistrationInfo (24H32 reading, RegistrationInfo unchanged on 25G241 per
    // the dump README): +0x14 = 2, MAC at +0x108, +0x24 = +0x28 = 0x80, +0xc = 3, +0x3c (u16) = 0x40 headroom, +0x10 = 1 for
    // role 1. No BSD prefix / unit for role 1 (+0x38 stays 0xFFFFFFFF from initRegistrationInfo).
    put<uint32_t>(block, 0x14, 2);
    memcpy(block + 0x108, mac, 6);
    put<uint32_t>(block, 0x24, 0x80);
    put<uint32_t>(block, 0x28, 0x80);
    put<uint32_t>(block, 0x0c, 3);
    put<uint16_t>(block, 0x3c, 0x40);
    put<uint32_t>(block, 0x10, 1);
    if (!ifc->startWithInfo(this, info)) {
        nativeTrace(this, "mk:startWithInfo failed");
        detachInterface(ifc, false);
        ifc->release();
        return false;
    }
    nativeTrace(this, "mk:startWithInfo ok");
    // Only now start the CoreCapture pipes and streams (N-143: a fault report completing on an unstarted data pipe panics in
    // CCDataPipe::enqueueBlob; N-144: starting them before the interface registered its callbacks took the native front end
    // past the core's 15 s fallback and the Ethernet front end won). The core has its callbacks at this point.
    startCapturePipes(getProvider());
    iface = ifc;
    // AppleBCMWLANCore::setupDriver clears the deferral on its interface (removeProperty IODeferBSDAttach + registerService),
    // which lets IOSkywalkNetworkBSDClient attach and name the BSD interface.
    IOReturn dr = ifc->deferBSDAttach(false);
    nativeTrace(this, "mk:deferBSDAttach(false)=%x", dr);
    return true;
}

// K5: the AWDL headers and every offset of the AWDL path were verified against one IO80211Family binary, not just a build
// label (25G332 and 25G342 share the xnu tag; sw_vers reads the OS cryptex). The Mach-O header of the loaded IO80211Family
// sits SendToBpfTapOffset bytes below sendToBpfTap (fileset KC: one contiguous __TEXT per kext); its LC_UUID must be one
// of MtkNativeAbi/AwdlIO80211. Anything else: AWDL stays off, Wi-Fi is not affected.
bool WTLWirelessNative::awdlFamilyVerified(char *why, size_t n) {
    OSDictionary *abi = OSDynamicCast(OSDictionary, getProperty("MtkNativeAbi"));
    OSArray *list = abi ? OSDynamicCast(OSArray, abi->getObject("AwdlIO80211")) : nullptr;
    if (!list || !list->getCount()) {
        snprintf(why, n, "no AwdlIO80211 allow-list in MtkNativeAbi");
        return false;
    }
    const uint8_t *fn = mtk_guard_follow((const uint8_t *)(uintptr_t)&mtkSymSendToBpfTapCtl);
    bool sawHeader = false;
    uint8_t got[16] = {};
    for (unsigned i = 0; i < list->getCount(); i++) {
        OSDictionary *e = OSDynamicCast(OSDictionary, list->getObject(i));
        OSString *u = e ? OSDynamicCast(OSString, e->getObject("UUID")) : nullptr;
        OSNumber *off = e ? OSDynamicCast(OSNumber, e->getObject("SendToBpfTapOffset")) : nullptr;
        uint8_t want[16];
        if (!u || !off || mtk_guard_parse_uuid(u->getCStringNoCopy(), want) != 0) continue;
        uint64_t o = off->unsigned64BitValue();
        if (!fn || o < 0x1000 || o > 0x1000000 || (uintptr_t)fn < o) continue;
        const uint8_t *hdr = fn - o;
        if (((uintptr_t)hdr & 0xfffu) != 0) continue;           // a kext's Mach-O header starts a page
        if (mtk_guard_macho_uuid(hdr, (size_t)o, got) != 0) continue;
        sawHeader = true;
        if (!memcmp(got, want, 16)) {
            snprintf(why, n, "UUID %s verified", u->getCStringNoCopy());
            return true;
        }
    }
    if (sawHeader)
        snprintf(why, n, "IO80211Family UUID %02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X not allow-listed",
                 got[0], got[1], got[2], got[3], got[4], got[5], got[6], got[7], got[8], got[9], got[10], got[11], got[12],
                 got[13], got[14], got[15]);
    else
        snprintf(why, n, "IO80211Family Mach-O header not found at any allow-listed offset");
    return false;
}

void WTLWirelessNative::dropAwdl() {
    if (!awdl) return;
    WTLWirelessNativeAwdl *a = awdl;
    awdl = nullptr;
    a->stop(this);
    a->detach(this);
    a->release();
}

void WTLWirelessNative::dropInterface() {
    if (!iface) return;
    WTLWirelessNativeIf *ifc = iface;
    iface = nullptr;
    detachInterface(ifc, false);
    ifc->release();
}

void WTLWirelessNative::stop(IOService *provider) {
    dropAwdl();
    dropInterface();
    super::stop(provider);
}

void WTLWirelessNative::free() {
    dropAwdl();
    dropInterface();
    rel(fault);       fault = nullptr;
    rel(ccFault);     ccFault = nullptr;
    rel(dataStream);  dataStream = nullptr;
    rel(dataPipe);    dataPipe = nullptr;
    rel(logStream);   logStream = nullptr;
    rel(logPipe);     logPipe = nullptr;
    rel(wq);          wq = nullptr;
    rel(ownLoop);     ownLoop = nullptr;
    rel(provLoop);    provLoop = nullptr;
    nativeCallFree();
    if (rejLock) { IOLockFree(rejLock); rejLock = nullptr; }
    super::free();
}

// ---- work queue and loops ------------------------------------------------------------------------------------------------

bool WTLWirelessNative::createWorkQueue() {
    if (!wq) wq = IO80211WorkQueue::workQueue();
    return wq != nullptr;
}

IO80211WorkQueue *WTLWirelessNative::getWorkQueue() const {
    return wq;
}

IOWorkLoop *WTLWirelessNative::getWorkLoop() const {
    // Return ownLoop (NOT wq, whose workThread is NULL and panics IONetworkController::start in ml_thread_policy;
    // and NOT provLoop/coreLoop, which puts IONetworkController::_cmdGate on coreLoop and causes an AB/BA deadlock
    // with wq when IO80211AWDLPeerManager::reportDataPathEvents holds _cmdGate and sleeps on wq while wq's
    // submitPackets waits on coreLoop). Once super::start returns (started == true), return wq.
    if (started && wq) return (IOWorkLoop *)wq;
    WTLWirelessNative *self = const_cast<WTLWirelessNative *>(this);
    if (!self->ownLoop) self->ownLoop = IOWorkLoop::workLoop();
    return self->ownLoop;
}

CCLogStream *WTLWirelessNative::getLogger() const {
    return (CCLogStream *)logStream;
}

IO80211FaultReporter *WTLWirelessNative::getFaultReporterFromDriver() {
    return fault;
}

IOReturn WTLWirelessNative::selectMedium(const IONetworkMedium *medium) {
    if (!medium || medium->getType() != kIOMediumIEEE80211Auto) return kIOReturnUnsupported;
    return setSelectedMedium(medium) ? kIOReturnSuccess : kIOReturnError;
}

IOReturn WTLWirelessNative::getHardwareAddress(IOEthernetAddress *address) {
    if (!address) return kIOReturnBadArgument;
    memcpy(address, mac, 6);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNative::newUserClient(task_t task, void *securityID, UInt32 type, OSDictionary *properties, IOUserClient **handler) {
    nativeCall(this, 'U', type);
    return super::newUserClient(task, securityID, type, properties, handler);
}

// ---- requests ------------------------------------------------------------------------------------------------------------

int WTLWirelessNative::isCommandProhibited(int cmd) {
    nativeCall(this, 'I', (uint32_t)cmd);
    if (commandAllowed(cmd) || (awdlOn && awdlCommandAllowed(cmd))) return 0;
    if (cmd == 0x1cd && chipInfo.he) return 0;              // Z1b: WCL_ULOFDMA_STATE, sent by WCL11axManager once 11ax is announced
#if !defined(MTK_ABI_SEQUOIA)
    if (cmd == 0x1c1 && sixLevel() >= 1) return 0;          // M7 6G: WCL_CHANNELS_INFO (WTLWirelessNativeReq.cpp)
#endif
    if (cmd == 0x0e) { phyModeReq++; heDiagPublish(); }      // Z1b2: PHY_MODE reaching the driver (refused as before)
    if ((++rejected & 63) == 1) setProperty("MtkNativeRejected", (uint64_t)rejected, 32);
    noteRejected(cmd);
    return kProhibited;
}

// M7 O1.3: ids and counts only (MtkRejectTop.h)
void WTLWirelessNative::noteRejected(int cmd) {
    if (!rejLock) return;
    char s[400];
    IOLockLock(rejLock);
    uint64_t now = uptimeMs();
    bool publish = mtk_rej_note(&rejTop, (uint32_t)cmd, now) != 0;
    if (publish) mtk_rej_format(&rejTop, now, s, sizeof(s));
    IOLockUnlock(rejLock);
    if (publish) setProperty("MtkNativeRejectTop", s);
}

IO80211SkywalkInterface *WTLWirelessNative::getPrimarySkywalkInterface() {
    return iface;
}

// Review H5: one creation path for awdl0. IO80211Controller::createVirtualInterface (25G332/25G342) builds only role 7
// (softAP) and returns null for everything else; say so explicitly for role 6, which only createAwdlInterface makes
// (started, stored in awdl, stopped by dropAwdl). Other roles keep the Family's behaviour.
IO80211VirtualInterface *WTLWirelessNative::createVirtualInterface(ether_addr *addr, uint32_t role) {
    if (role == WTLWirelessNativeAwdl::kRole) {
        nativeTrace(this, "ctl:createVirtualInterface role 6 refused (awdl0 comes from VIRTUAL_IF_CREATE)");
        return nullptr;
    }
    return super::createVirtualInterface(addr, role);
}

// Mirrors AppleBCMWLANCore::createProxInterface (25G342): alloc + IO80211VirtualInterface::init(role=6, "awdl") +
// attach + RegistrationInfo (+0x30="awdl", +0x38=0, +0x3c=0x40, +0x40=4, +0x108=mac) + startWithInfo -> copy BSD name
// into data+0x10 (16 bytes).
IOReturn WTLWirelessNative::createAwdlInterface(apple80211_virt_if_create_data *data) {
    if (!awdlOn || !data) return kIOReturnUnsupported;
    uint8_t *raw = (uint8_t *)data;
    if (awdl) {
        bzero(raw + 0x10, 16);
        strlcpy((char *)(raw + 0x10), awdl->bsdName(), 16);
        return kIOReturnSuccess;
    }
    uint8_t m[6];
    memcpy(m, raw + 4, 6);
    if (!(m[0] | m[1] | m[2] | m[3] | m[4] | m[5])) {
        memcpy(m, mac, 6);
        m[0] |= 0x02;
        m[5] ^= 0x01;
    }
    WTLWirelessNativeAwdl *a = WTLWirelessNativeAwdl::withController(this, m);
    nativeTrace(this, "awdl:withController=%s", a ? "ok" : "null");
    if (!a) return kIOReturnNoMemory;

    uint8_t block[0x130];
    bzero(block, sizeof(block));
    IOSkywalkEthernetInterface::RegistrationInfo *info = (IOSkywalkEthernetInterface::RegistrationInfo *)block;
    a->initRegistrationInfo(info, 1, 0x130);
    put<uint32_t>(block, 0x0c, 3);
    put<uint32_t>(block, 0x14, 2);
    put<uint32_t>(block, 0x24, 0x80);
    put<uint32_t>(block, 0x28, 0x80);
    const char *prefix = "awdl";
    put<const char *>(block, 0x30, prefix);
    put<uint32_t>(block, 0x38, 0);
    put<uint16_t>(block, 0x3c, 0x40);
    put<uint32_t>(block, 0x40, 4);
    memcpy(block + 0x108, m, 6);

    if (!a->startWithInfo(this, info)) {
        nativeTrace(this, "awdl:startWithInfo failed");
        a->detach(this);
        a->release();
        return kIOReturnError;
    }
    awdl = a;
    bzero(raw + 0x10, 16);
    strlcpy((char *)(raw + 0x10), a->bsdName(), 16);
    nativeTrace(this, "awdl:created %s", (const char *)(raw + 0x10));
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNative::handleCardSpecific(IO80211SkywalkInterface *, unsigned long cmd, void *, bool set) {
    nativeCall(this, 'H', (uint32_t)cmd | (set ? 0x80000000u : 0));
    return kIOReturnUnsupported;
}

// apple80211_version_data (apple80211_ioctl.h, userland ABI): u32 version, u16 string_len, char string[256]
namespace {
IOReturn fillVersion(apple80211_version_data *data, const char *text) {
    if (!data) return kIOReturnBadArgument;
    uint8_t *d = (uint8_t *)data;
    size_t n = strlen(text);
    if (n > 255) n = 255;
    put<uint32_t>(d, 0, 1);
    put<uint16_t>(d, 4, (uint16_t)n);
    memcpy(d + 6, text, n);
    d[6 + n] = 0;
    return kIOReturnSuccess;
}
} // namespace

IOReturn WTLWirelessNative::getDRIVER_VERSION(IO80211SkywalkInterface *, apple80211_version_data *d) {
    nativeCall(this, 'C', 0x2b);
    return fillVersion(d, "WTLWirelessNative " MTK_NATIVE_VERSION);
}

IOReturn WTLWirelessNative::getHARDWARE_VERSION(IO80211SkywalkInterface *, apple80211_version_data *d) {
    nativeCall(this, 'C', 0x2c);
    char s[32];
    snprintf(s, sizeof(s), "MediaTek %s", chipInfo.name);
    return fillVersion(d, s);
}

// apple80211_capability_data: u32 version at +0, then a capability bit array. Only what Apple's own handler stores without
// consulting chip state is reported (AppleBCMWLANCore::getCARD_CAPABILITIES, re-read in the 25G241 dump: the constant stores
// and the two unconditional ORs; the bits it sets when BCM firmware feature flags are absent are set too, since there is no
// BCM feature table here). Every bit Apple derives from firmware, chip revision or radio state stays clear.
IOReturn WTLWirelessNative::getCARD_CAPABILITIES(IO80211SkywalkInterface *, apple80211_capability_data *data) {
    nativeCall(this, 'C', 0x0c);
    if (!data) return kIOReturnBadArgument;
    uint8_t *d = (uint8_t *)data;
    bzero(d, 0x18);
    put<uint32_t>(d, 0x00, 1);
    d[0x04] = 0x6f;
    d[0x05] = 0xe6;
    d[0x06] = 0x61 | 0x10 | 0x02;
    d[0x07] = 0x04 | ((chipInfo.bands & MTK_CAP_5G) ? 0x20 : 0);   // bit 29 (0xb37 & 0x20): 5 GHz dual-band (AWDL Ch 44)
    d[0x09] = 0x40 | 0x01;
    d[0x0a] = 0x04;
    d[0x0c] = 0x01;
    d[0x0d] = 0x02;
    // Z1b: bit 143 = 11ax (byte 0x15 bit 7; AppleBCMWLANCore sets it for firmware feature 11ax). WCL reads the capabilities once
    // per firmware load, so the core decides at start (mtk_chip_info.he: mtkhe=1, MT7925, firmware reports HE). Only this bit of
    // byte 0x15: not 140 (EHT), 139 (MLO) or 137. It also makes the Family mark awdl0 as HE capable in its data-path TLV.
    if (chipInfo.he) d[0x15] |= 0x80;
#if !defined(MTK_ABI_SEQUOIA)
    // M7 6G: bit 94 (byte 0x0f bit 6) = 6 GHz (AppleBCMWLANCore sets it for a 6E-capable firmware; WCL then asks 0x1c1 and
    // keeps 6 GHz beacons). Only with mtk6g >= 1 and a firmware that reports 6 GHz. Bit 95 (6 GHz standard power) never.
    if (sixLevel() >= 1) d[0x0f] |= 0x40;
#endif
    // M7 O5.2c (mtksae=1): the bits AppleBCMWLANCore::getCARD_CAPABILITIES (25G332) sets for BCM firmware features 0x26
    // (checkForPMFSupport): byte 0x0a bit 4 = bit 52; 0x41 (checkForWPA3SAESupport): byte 0x0d bit 3 = bit 75; 0x64
    // (isSaeH2eEnabled): byte 0x10 bit 3 = bit 99. Without them WCL never offers an SAE join (cipher 10) to the driver.
    if (saeCaps) {
        d[0x0a] |= 0x10;
        d[0x0d] |= 0x08;
        d[0x10] |= 0x08;
    }
    {                                                       // Z1b2 diagnostics
        uint64_t t = uptimeMs();                        // absolute uptime, as MtkHeFwReadMs
        if (!capsCalls++) capsFirstMs = t;
        capsLastMs = t;
        if (d[0x15] & 0x80) capsHe++;
        const uint8_t *ref = mtk_guard_follow((const uint8_t *)(uintptr_t)&mtkSymSendToBpfTapCtl);
        capsCaller = (int64_t)((intptr_t)__builtin_return_address(0) - (intptr_t)ref);
        heDiagPublish();
    }
    if (awdlOn) {
        d[0x08] |= 0x01;   // capabilities[4] bit 0 = bit 32 ("AWDL")
        d[0x0b] |= 0x02;   // capabilities[7] bit 1 = bit 57 ("supportsDualBand")
    }
    if (!capsTraced) {
        capsTraced = true;
        nativeTrace(this, "ioctl:CARD_CAPABILITIES answered");
    }
    return kIOReturnSuccess;
}

// apple80211_power_data: [+4] = 1, [+8] = the power state; the state is what userland last set (the radio is the core's)
IOReturn WTLWirelessNative::getPOWER(IO80211SkywalkInterface *, apple80211_power_data *data) {
    nativeCall(this, 'C', 0x13);
    if (!data) return kIOReturnBadArgument;
    uint8_t *d = (uint8_t *)data;
    put<uint32_t>(d, 0x04, 1);
    put<uint32_t>(d, 0x08, powerState);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNative::setPOWER(IO80211SkywalkInterface *, apple80211_power_data *data) {
    nativeCall(this, 'C', 0x80000013);
    if (!data) return kIOReturnBadArgument;
    uint32_t want;
    memcpy(&want, (const uint8_t *)data + 8, sizeof(want));
    if (want != powerState) {
        if (want && !powerState && iface) iface->requestWclReady();   // as AppleBCMWLANCore::powerOn: WCL reloads its config
        powerState = want;
        nativeTrace(this, "ioctl:setPOWER=%u (recorded only)", want);
    }
    return kIOReturnSuccess;
}

// apple80211_country_code_data: three bytes at +4
IOReturn WTLWirelessNative::getCOUNTRY_CODE(IO80211SkywalkInterface *, apple80211_country_code_data *data) {
    nativeCall(this, 'C', 0x33);
    if (!data) return kIOReturnBadArgument;
    const uint8_t *cc = (!countryFromOs && apCountry[0]) ? apCountry : countryCode;
    memcpy((uint8_t *)data + 4, cc, sizeof(countryCode));
    return kIOReturnSuccess;
}

// the associated AP's Country element; report-only, the core's regulatory domain does not change
void WTLWirelessNative::noteApCountry(const uint8_t cc[2]) {
    if (cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' || !memcmp(apCountry, cc, 2)) return;
    apCountry[0] = cc[0];
    apCountry[1] = cc[1];
    apCountry[2] = 0;
    nativeTrace(this, "country:AP says %c%c", cc[0], cc[1]);
}

IOReturn WTLWirelessNative::setCOUNTRY_CODE(IO80211SkywalkInterface *, apple80211_country_code_data *data) {
    nativeCall(this, 'C', 0x80000033);
    if (!data) return kIOReturnBadArgument;
    const uint8_t *d = (const uint8_t *)data + 4;
    countryFromOs = !(d[0] == 'X' && d[1] == 'Z');
    uint64_t now = uptimeMs();
    countrySets++;
    countryLastMs = now;
    if (memcmp(countryCode, d, sizeof(countryCode)) != 0) {
        memcpy(countryCode, d, sizeof(countryCode));
        int rc = -2;
        if (now < wclCountryHoldUntilMs) {
            countryHeld++;                         // Z1b3: from WCL's firmware-loaded chain; the core keeps its domain
            rc = -3;
        } else {
            countryApplied++;
            if (ops5 && core && provLoop)
                provLoop->runAction(&WTLWirelessNative::gatedSetCountry, this, &rc, nullptr, nullptr, nullptr);
            if (rc == 0 && iface && sixConfigured()) iface->requestWclCountryReload();   // R3 H2 part 2 (mtkwclcc=1)
        }
        nativeTrace(this, "ioctl:setCOUNTRY_CODE %c%c (core %d)", countryCode[0] ? countryCode[0] : '?',
                    countryCode[1] ? countryCode[1] : '?', rc);
    }
    countryDiagPublish();
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNative::gatedSetCountry(OSObject *owner, void *rc, void *, void *, void *) {
    WTLWirelessNative *self = OSDynamicCast(WTLWirelessNative, owner);
    if (!self || !self->ops5 || !self->core) { *(int *)rc = -2; return kIOReturnSuccess; }
    *(int *)rc = self->ops5->set_country(self->core, (const char *)self->countryCode);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNative::setGET_DEBUG_INFO(IO80211SkywalkInterface *, apple80211_debug_command *) {
    nativeCall(this, 'C', 0x80000f00);
    return kIOReturnUnsupported;
}
