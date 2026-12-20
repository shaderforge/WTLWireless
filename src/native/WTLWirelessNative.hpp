// <wtl> project: wtlwireless | file: src/native/WTLWirelessNative.hpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// WTLWirelessNative: the IO80211Controller subclass that makes macOS treat the MT7925 (driven by the WTLWireless core) as Wi-Fi:
// System Settings pane, menu bar, scan and join from the UI. It matches the core (IOProviderClass WTLWireless) in its own
// category and engages only when the ABI guard (MtkNativeAbi.hpp) accepts the running build. Headers under abi/<build>/
// are generated from that build's kernel collection (tools/kcabi/genhdr.py).
//
// The design follows the native front end of ga403wm-hackintosh (kexts/itlmt7925Native, BSD-3-Clause-Clear, Copyright (c)
// 2026 thanhnndev and contributors), which carried traffic on Sequoia 24H32; its two hard-won rules are kept:
//   * getWorkQueue() must return an IO80211WorkQueue before IO80211Controller::start runs (the base never calls
//     createWorkQueue), and getLogger() / getFaultReporterFromDriver() must return real CoreCapture objects (a null one
//     panics in start);
//   * getWorkLoop() answers a dedicated ownLoop (not wq, whose NULL thread panics IONetworkController::start in
//     ml_thread_policy, and not provLoop/coreLoop, which would put _cmdGate on coreLoop and AB/BA-deadlock with wq
//     under AWDL) until the base start has returned, and the work queue afterwards (the Family's Glue checks that
//     the BSD client's gate sits on that queue).
#pragma once
#include "IO80211Controller.h"
#include "IO80211WorkQueue.h"
#include "corecapture_min.h"
#include "MtkCoreApi.h"
#include "MtkRejectTop.h"
#include <IOKit/IOLocks.h>
#include <IOKit/IOTimerEventSource.h>

class WTLWirelessNativeIf;
class WTLWirelessNativeAwdl;
struct apple80211_virt_if_create_data;

class WTLWirelessNative : public IO80211Controller {
    OSDeclareDefaultStructors(WTLWirelessNative)

public:
    IOService *probe(IOService *provider, SInt32 *score) override;
    bool start(IOService *provider) override;
    void declineCore(IOService *provider, const char *why);   // MTK_CORE_FE_DECLINED after a claim (0.4.10)
    void stop(IOService *provider) override;
    void free() override;
    IOReturn selectMedium(const IONetworkMedium *medium) override;
    IOReturn getHardwareAddress(IOEthernetAddress *address) override;
    IOWorkLoop *getWorkLoop() const override;
    IOReturn newUserClient(task_t task, void *securityID, UInt32 type, OSDictionary *properties, IOUserClient **handler) override;
    using IO80211Controller::newUserClient;

    // IO80211Controller virtuals a subclass must provide (pure in abi/<build>/IO80211Controller.h)
    bool createWorkQueue() override;
    IO80211WorkQueue *getWorkQueue() const override;
    CCLogStream *getLogger() const override;
    IO80211FaultReporter *getFaultReporterFromDriver() override;
    int isCommandProhibited(int cmd) override;
    IOReturn handleCardSpecific(IO80211SkywalkInterface *i, unsigned long cmd, void *data, bool set) override;
    IOReturn getDRIVER_VERSION(IO80211SkywalkInterface *i, apple80211_version_data *d) override;
    IOReturn getHARDWARE_VERSION(IO80211SkywalkInterface *i, apple80211_version_data *d) override;
    IOReturn getCARD_CAPABILITIES(IO80211SkywalkInterface *i, apple80211_capability_data *d) override;
    IOReturn getPOWER(IO80211SkywalkInterface *i, apple80211_power_data *d) override;
    IOReturn setPOWER(IO80211SkywalkInterface *i, apple80211_power_data *d) override;
    IOReturn getCOUNTRY_CODE(IO80211SkywalkInterface *i, apple80211_country_code_data *d) override;
    IOReturn setCOUNTRY_CODE(IO80211SkywalkInterface *i, apple80211_country_code_data *d) override;
    void noteApCountry(const uint8_t cc[2]);
    IOReturn setGET_DEBUG_INFO(IO80211SkywalkInterface *i, apple80211_debug_command *d) override;
    IO80211SkywalkInterface *getPrimarySkywalkInterface() override;
    IO80211VirtualInterface *createVirtualInterface(ether_addr *addr, uint32_t role) override;
    IOReturn createAwdlInterface(apple80211_virt_if_create_data *data);
    bool awdlFamilyVerified(char *why, size_t n);
    bool awdlEnabled() const { return awdlOn; }

    // for the interface
    const mtk_core_ops_v3 *coreOps() const { return ops; }
    const mtk_core_ops_v4 *coreOps4() const { return ops4; }   // null on a v3 core (0.10.0): no set_mac
    const mtk_core_ops_v5 *coreOps5() const { return ops5; }   // null before core 0.12.1: no rate details, no country
    const mtk_core_ops_v6 *coreOps6() const { return ops6; }   // null before core 0.13.0: no chip info, no channel bands
    const mtk_core_ops_v7 *coreOps7() const { return ops7; }   // null before AWDL Phase 2 core: no raw AWDL RX/TX/ROC
    const mtk_core_ops_v8 *coreOps8() const { return ops8; }   // null before M7 6G: no band in scan results, no 6 GHz
    // M7 6G: the core's 6 GHz mode now (0 off / no 6 GHz hardware or firmware, 1 scan and show, 2 join allowed); *info when given
    uint8_t sixLevel(mtk_sixg_info *info = nullptr) const;
    bool sixConfigured() const;                  // R3 H2: mtk6g >= 1 in the core, whether or not the firmware reported 6 GHz yet
    const mtk_chip_info &chip() const { return chipInfo; }     // from the core, or the MT7925 values an older core implies
    void *coreHandle() const { return core; }
    IOWorkLoop *coreLoop() const { return provLoop; }
    const uint8_t *stationAddress() const { return mac; }
    void noteWclReadyPosted();                 // Z1b2: the interface posted 0x37 + 0x31 (WCL "firmware loaded")
    bool awdlDatapathUp() const;               // Z1b3: awdl0 exists and its data path is enabled
    void wclReadyDiagPublish();                // Z1b3: MtkNativeWclReadyDiag (mode, requests, posts, deferred, dropped)

private:
    static IOReturn gatedSetCountry(OSObject *owner, void *rc, void *, void *, void *);
    bool makeLogger(IOService *owner);
    bool makeFaultReporter(IOService *owner);
    void startCapturePipes(IOService *owner);   // after the interface bound the core: CCDataPipe::start creates the notify timer
    bool makeInterface();
    void dropInterface();
    void dropAwdl();

    const mtk_core_ops_v3 *ops = nullptr;
    const mtk_core_ops_v4 *ops4 = nullptr;
    const mtk_core_ops_v5 *ops5 = nullptr;
    const mtk_core_ops_v6 *ops6 = nullptr;
    const mtk_core_ops_v7 *ops7 = nullptr;
    const mtk_core_ops_v8 *ops8 = nullptr;
    mtk_chip_info chipInfo = {};
    void *core = nullptr;
    IOWorkLoop *provLoop = nullptr;         // the core's work loop (retained)
    IOWorkLoop *ownLoop = nullptr;          // fallback when the provider has none
    IO80211WorkQueue *wq = nullptr;
    bool started = false;                   // IO80211Controller::start returned: getWorkLoop() answers wq from here on
    CCPipe *logPipe = nullptr;
    CCStream *logStream = nullptr;          // a CCLogStream (options type 0)
    CCPipe *dataPipe = nullptr;
    CCStream *dataStream = nullptr;         // a CCDataStream (options type 1)
    CCFaultReporter *ccFault = nullptr;
    IO80211FaultReporter *fault = nullptr;
    WTLWirelessNativeIf *iface = nullptr;
    WTLWirelessNativeAwdl *awdl = nullptr;
    bool awdlOn = false;
    bool saeCaps = false;                      // M7 O5.2c: mtksae=1 (Tahoe): announce PMF, WPA3-SAE and SAE H2E
    uint8_t mac[6] = {};
    uint32_t powerState = 0;                // what userland last set (apple80211_power_data +8)
    uint8_t countryCode[3] = {'X', 'Z', 0}; // Apple's "unknown country" code until the core's domain is published
    bool countryFromOs = false;             // macOS set countryCode; it wins over the AP's Country element
    uint8_t apCountry[3] = {0, 0, 0};       // Country element of the associated AP (802.11d), reported until macOS sets one
    uint32_t rejected = 0;
    // M7 O1.3: MtkNativeRejectTop (MtkRejectTop.h): the most refused ids, per minute; rejLock because isCommandProhibited is
    // reached from the user client, the WCL and the AWDL routes
    struct mtk_rej_top rejTop = {};
    IOLock *rejLock = nullptr;
    void noteRejected(int cmd);
    bool capsTraced = false;
    // Z1b2 diagnostics (MtkNativeHeDiag): who asks for the card capabilities, when, and what bit 143 said
    uint32_t capsCalls = 0, capsHe = 0, phyModeReq = 0, wclReadyPosts = 0;
    uint64_t startMs = 0, capsFirstMs = 0, capsLastMs = 0, wclReadyFirstMs = 0, wclReadyLastMs = 0;
    int64_t capsCaller = 0;                    // return address of the last caller, relative to IO80211's sendToBpfTap
    void heDiagPublish();
    // Z1b3: WCLConfigManager's firmware-loaded step sets the country it knows (SET 0x33, e.g. CH from the AP). The core starts
    // at US; a non-FCC country makes 149-165 passive (NO_IR) in the firmware domain and reloads CLC + SKU, and 149 is the
    // AWDL social / master channel here. Without 0x37 + 0x31 (Run 2, baseline) Tahoe never sends that SET. A SET within
    // kWclCountryHoldMs of a post is recorded (getCOUNTRY_CODE reports it) but not handed to the core when the hold is on:
    // boot-arg mtkwclcountry=0 hold / 1 apply. M7 O1.2: default apply in every mode; the core keeps 149-165 active for CH
    // (wireless-regdb) and defers the reload while awdl0 is up (MtkReg.h).
    static const uint32_t kWclCountryHoldMs = 10000;
    int32_t wclCountryArg = -1;                // -1 = no boot-arg
    uint64_t wclCountryHoldUntilMs = 0;
    uint32_t countrySets = 0, countryHeld = 0, countryApplied = 0;
    uint64_t countryLastMs = 0;
    bool wclCountryHold() const;
    void countryDiagPublish();
};
