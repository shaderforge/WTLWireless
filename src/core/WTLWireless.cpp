// <wtl> project: wtlwireless | file: src/core/WTLWireless.cpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC AND BSD-3-Clause-Clear
// W1 bring-up, following mt7925_pci_probe() in Linux mt76 v6.18 (mt7925/pci.c) and the
// ownership handshakes in mt792x_core.c (Copyright (C) 2023 MediaTek Inc., ISC; MT7927: master 79eb6679ef6a, Clear BSD):
//   memory + bus master on, BAR0 mapped, fw_own then drv_own, read chip ID and revision.
// Then W2/W3 (MtkFw.cpp): WFSYS reset, WFDMA rings, MSI, patch + RAM firmware download.
// 0.8.0 (W0): the core is a plain IOService with its own work loop; the Ethernet front end (WTLWirelessEth)
// is created as a child in netStage() and shares that work loop.
// 0.9.0 (W1): no hard-coded SSID. After the firmware runs, hwInit() readies the station and netStage() starts
// the front end (link down) and the tick; the connection manager scans and joins from there. MtkAutoOpenSsids
// (Info.plist) lists the open networks it may join on its own; everything else comes through the user client.

#include "WTLWireless.hpp"
#include "MtkCrypto.h"
#include <pexpert/pexpert.h>
#include <IOKit/IOMessage.h>

OSDefineMetaClassAndStructors(WTLWireless, IOService)

namespace {
// mt792x_regs.h / mt7925/regs.h
constexpr uint32_t MT_CONN_ON_LPCTL         = 0x7c060010;
constexpr uint32_t PCIE_LPCR_HOST_SET_OWN   = 1u << 0;
constexpr uint32_t PCIE_LPCR_HOST_CLR_OWN   = 1u << 1;
constexpr uint32_t PCIE_LPCR_HOST_OWN_SYNC  = 1u << 2;
constexpr uint32_t MT_CONN_ON_MISC          = 0x7c0600f0;
constexpr uint32_t MT_HW_CHIPID             = 0x70010200;
constexpr uint32_t MT_HW_REV                = 0x70010204;
constexpr int      MT792x_DRV_OWN_RETRY_COUNT = 10;
} // namespace

void WTLWireless::step(const char *state) {
    setProperty("MtkState", state);
    IOLog("WTLWireless: %s\n", state);
}

void WTLWireless::setNum(const char *key, uint64_t val, unsigned bits) {
    setProperty(key, val, bits);
}

// mt792xe_mcu_fw_pmctrl: hand the chip to the firmware (SET_OWN, wait for OWN_SYNC = 1)
int WTLWireless::fwOwn() {
    for (int i = 0; i < MT792x_DRV_OWN_RETRY_COUNT; i++) {
        wr(MT_CONN_ON_LPCTL, PCIE_LPCR_HOST_SET_OWN);
        if (pollMsec(MT_CONN_ON_LPCTL, PCIE_LPCR_HOST_OWN_SYNC, PCIE_LPCR_HOST_OWN_SYNC, 50, 1))
            return i + 1;
    }
    return -1;
}

// __mt792xe_mcu_drv_pmctrl: take the chip back for the driver (CLR_OWN, wait for OWN_SYNC = 0)
int WTLWireless::drvOwn() {
    for (int i = 0; i < MT792x_DRV_OWN_RETRY_COUNT; i++) {
        wr(MT_CONN_ON_LPCTL, PCIE_LPCR_HOST_CLR_OWN);
        if (pollMsec(MT_CONN_ON_LPCTL, PCIE_LPCR_HOST_OWN_SYNC, 0, 50, 1))
            return i + 1;
    }
    return -1;
}

// Which interrupt sources IOPCIFamily offers for the card (MSI is what W2 needs)
void WTLWireless::listInterrupts() {
    char buf[96];
    int len = 0;
    buf[0] = 0;
    for (int i = 0; i < 8; i++) {
        int type = 0;
        if (pci->getInterruptType(i, &type) != kIOReturnSuccess)
            break;
        len += snprintf(buf + len, sizeof(buf) - len, "%s%d:%s", i ? " " : "", i,
                        (type & kIOInterruptTypePCIMessaged) ? "msi" :
                        (type & kIOInterruptTypeLevel) ? "level" : "edge");
        if (len >= (int)sizeof(buf))
            break;
    }
    setProperty("MtkInterrupts", buf[0] ? buf : "none");
}

// The older kext set (MtkWlan.kext) drives the same card. Two drivers on one card is never right, so this one leaves.
static bool olderSetLoaded() {
    const OSSymbol *name = OSSymbol::withCString("MtkWlan");
    bool yes = name && OSMetaClass::getMetaClassWithName(name) != nullptr;
    if (name) name->release();
    return yes;
}

bool WTLWireless::start(IOService *provider) {
    if (olderSetLoaded()) {
        provider->setProperty("MtkConflict", "MtkWlan.kext is loaded too and keeps the card: take MtkWlan.kext and "
                                             "MtkWlanNative.kext out of the OpenCore config to use WTLWireless");
        IOLog("WTLWireless: MtkWlan.kext is loaded too, leaving the card to it (remove the old kexts from the config)\n");
        return false;
    }
    if (!IOService::start(provider))
        return false;
    // 0.7.0 got its work loop from IONetworkController::start (createWorkLoop); the core makes its own
    workLoop = IOWorkLoop::workLoop();
    if (!workLoop) {
        IOService::stop(provider);
        return false;
    }

    pci = OSDynamicCast(IOPCIDevice, provider);
    if (!pci) {
        step("W1 fail: provider is not a PCI device");
        return true; // stay attached so the state is visible
    }
    pci->retain();
    // IONetworkingFamily takes the interface's IOBuiltin from the controller's provider, which is now this
    // core and no longer the PCI device: carry the device's "built-in" over so en1 stays built-in
    if (OSObject *builtin = pci->getProperty("built-in")) setProperty("built-in", builtin);
    // open networks the connection manager may join by itself (SSID prefixes); none = never
    if (OSArray *list = OSDynamicCast(OSArray, getProperty("MtkAutoOpenSsids"))) {
        for (unsigned i = 0; i < list->getCount() && nAutoOpenSsids < 4; i++) {
            OSString *s = OSDynamicCast(OSString, list->getObject(i));
            if (!s || !s->getLength() || s->getLength() > 32) continue;
            strlcpy(autoOpenSsids[nAutoOpenSsids++], s->getCStringNoCopy(), 33);
        }
    }
    // MtkAutoNetworks: WPA2 networks for a machine without the native menu (installer, other macOS builds); each entry
    // {Ssid, Pmk} with the PMK as 64 hex digits (mtkwifi pmk prints one), never a passphrase
    if (OSArray *list = OSDynamicCast(OSArray, getProperty("MtkAutoNetworks"))) {
        for (unsigned i = 0; i < list->getCount() && nAutoNets < 4; i++) {
            OSDictionary *d = OSDynamicCast(OSDictionary, list->getObject(i));
            OSString *ssid = d ? OSDynamicCast(OSString, d->getObject("Ssid")) : nullptr;
            OSString *pmk = d ? OSDynamicCast(OSString, d->getObject("Pmk")) : nullptr;
            if (!ssid || !pmk || !ssid->getLength() || ssid->getLength() > 32) continue;
            AutoNet &n = autoNets[nAutoNets];
            if (mtk_hex_pmk(pmk->getCStringNoCopy(), n.pmk)) continue;
            n.ssidLen = (uint8_t)ssid->getLength();
            memcpy(n.ssid, ssid->getCStringNoCopy(), n.ssidLen);
            nAutoNets++;
        }
        removeProperty("MtkAutoNetworks");      // the keys do not stay readable in the registry
        setNum("MtkAutoNetworkCount", nAutoNets);
    }
    autoOpen = autoAllowed();
    // link supervisor (I-096): seconds of a dead link before it acts, 0 = off; boot-arg mtkstall= overrides
    uint32_t stallSec = 8;
    if (OSNumber *n = OSDynamicCast(OSNumber, getProperty("MtkStallSec"))) stallSec = n->unsigned32BitValue();
    PE_parse_boot_argn("mtkstall", &stallSec, sizeof(stallSec));
    // Test switch for the AWDL single-channel test without a station (slot 4, with mtkawdlfix 0x40000): the core never
    // joins (no auto join, opJoin refused) and defers scans while an AWDL peer is heard. Off by default.
    uint32_t staOff = 0;
    PE_parse_boot_argn("mtkawdlstaoff", &staOff, sizeof(staOff));
    awdlStaOff = staOff != 0;
    if (awdlStaOff) setNum("MtkAwdlStaOff", 1);
    if (stallSec > 600) stallSec = 600;
    mtk_super_init(&super, stallSec * 1000);
    setNum("MtkStallSec", stallSec);
    uint32_t rxDropArg = 0;                     // AWDL phase 0 instrumentation, off unless the boot-arg says 1
    PE_parse_boot_argn("mtkrxdrop", &rxDropArg, sizeof(rxDropArg));
    rxDropOn = rxDropArg == 1;
    // M7 O1.2 (MtkReg.h): channel domain from wireless-regdb (mtkregdb=0: the old table), country changes deferred while
    // awdl0 is up (mtkcountryawdl=0: applied at once, as before)
    mtk_reg_cs_init(&regCs, "US");
    uint32_t regArg = 1;
    if (PE_parse_boot_argn("mtkregdb", &regArg, sizeof(regArg))) regDb = regArg != 0;
    regArg = 1;
    if (PE_parse_boot_argn("mtkcountryawdl", &regArg, sizeof(regArg))) countryAwdlDefer = regArg != 0;
    countryDiag();
    // M7 O5.2c: WPA3-Personal (SAE) and PMF, off unless the boot-arg says 1 (MtkWpa3.cpp)
    uint32_t saeBootArg = 0;
    if (PE_parse_boot_argn("mtksae", &saeBootArg, sizeof(saeBootArg))) saeArg = saeBootArg == 1;
    wpa3Publish();
    // M7 O8: full MAC addresses and SSIDs in the registry only on request (MtkPriv.h); read before anything publishes one
    uint32_t dbgMacArg = 0;
    if (PE_parse_boot_argn("mtkdbgmac", &dbgMacArg, sizeof(dbgMacArg))) dbgMac = dbgMacArg == 1;
    // M7 PMF: block ack action frames protected while PMF is in force (MtkBa.cpp baTx); mtkbaprot=0 sends them unprotected as
    // before (A/B test only: an AP drops those, no block ack session under WPA3)
    uint32_t baProtArg = 1;
    if (PE_parse_boot_argn("mtkbaprot", &baProtArg, sizeof(baProtArg))) baProtOn = baProtArg != 0;
    // R1 M1: CCMP replay check of protected unicast management frames (own counter); mtkpmfpn=0 turns it off (A/B only)
    uint32_t pmfPnArg = 1;
    if (PE_parse_boot_argn("mtkpmfpn", &pmfPnArg, sizeof(pmfPnArg))) pmfPnOn = pmfPnArg != 0;
    // M7 PMF part C: TX status sample interval of unicast data (default every 64th frame, each one leaves the A-MPDU)
    uint32_t txsArg = 64;
    if (PE_parse_boot_argn("mtktxsamp", &txsArg, sizeof(txsArg))) txsSampleMask = mtk_txs_mask(txsArg);
    // Z1b: 802.11ax joins (MtkHe.h), off unless the boot-arg says 1 or 2; mtkhe24=1 adds 2.4 GHz
    uint32_t heBootArg = 0;
    if (PE_parse_boot_argn("mtkhe", &heBootArg, sizeof(heBootArg)) && (heBootArg == MTK_HE_ON || heBootArg == MTK_HE_INFRA_ONLY))
        heArg = heBootArg;
    uint32_t he24Arg = 0;
    if (heArg && PE_parse_boot_argn("mtkhe24", &he24Arg, sizeof(he24Arg))) he24 = he24Arg == 1;
    // M7 O5.2a: 160 MHz on 5 GHz for HE joins (MtkHe160.h), off unless the boot-arg says 1 (needs mtkhe=1 or 2 to matter)
    uint32_t a160 = 0;
    if (PE_parse_boot_argn("mtk160", &a160, sizeof(a160)) && a160 == 1) he160Arg = 1;
    sixInit();                                  // M7 6G: mtk6g / mtk6gopt (MtkSixG.cpp)
    // R3 (review R3-6g): mtkr3 bits bring back single pre-R3 firmware records / opt into alternatives (MtkSixG.h MTK_R3_*)
    uint32_t r3 = 0;
    if (PE_parse_boot_argn("mtkr3", &r3, sizeof(r3))) { r3Arg = r3 & 0x1ffu; setNum("MtkR3", r3Arg); }
    if (he160Arg) setProperty("MtkHe160", heArg ? "on (mtk160=1), no join yet" : "on (mtk160=1) but mtkhe is off: no HE, no 160 MHz");
    // 0.10.0: which front end owns the data path. MtkFrontEnd "native" waits for WTLWirelessNative.kext (falls back to the
    // Ethernet front end if it declines or stays away); boot-arg mtkfe=native|ethernet overrides the plist
    if (OSString *feStr = OSDynamicCast(OSString, getProperty("MtkFrontEnd"))) feNativeWanted = feStr->isEqualTo("native");
    char feArg[16] = {};
    if (PE_parse_boot_arg_str("mtkfe", feArg, sizeof(feArg))) feNativeWanted = !strcmp(feArg, "native");
    setProperty("MtkFrontEnd", feNativeWanted ? "native" : "ethernet");   // the request after the boot-arg (I-133)
    OSNumber *rate = OSDynamicCast(OSNumber, getProperty("MtkDataRate"));
    if (rate && rate->unsigned32BitValue() >= 18 && rate->unsigned32BitValue() <= 25) dataRate = (uint8_t)rate->unsigned8BitValue();
    OSBoolean *pwr = OSDynamicCast(OSBoolean, getProperty("MtkPower"));
    if (pwr) powerOn = pwr->isTrue();
    OSBoolean *rxba = OSDynamicCast(OSBoolean, getProperty("MtkRxBa"));
    if (rxba) rxBaOn = rxba->isTrue();
    OSBoolean *txba = OSDynamicCast(OSBoolean, getProperty("MtkTxBa"));
    if (txba) txBaOn = txba->isTrue();
    OSBoolean *ht = OSDynamicCast(OSBoolean, getProperty("MtkHt"));
    if (ht) htOn = ht->isTrue();
    OSNumber *mbw = OSDynamicCast(OSNumber, getProperty("MtkMaxBw"));
    if (mbw && mbw->unsigned32BitValue() <= 2) maxBw = (uint8_t)mbw->unsigned32BitValue();
    setProperty("MtkMilestone", "W1");

    uint16_t pciDev = pci->configRead16(kIOPCIConfigDeviceID);
    setNum("MtkPciDevice", pciDev, 16);
    pciDevice = pciDev;
    setNum("MtkPciSubsystem", pci->configRead16(kIOPCIConfigSubSystemID), 16);
    chip = mtkChipForPci(pciDev);
    if (!chip) {                                // matched by a personality we have no row for: touch nothing
        setProperty("MtkChipUnsupported", "no chip table row for this PCI device");
        step("W1 stop: unsupported card, report only");
        return true;
    }
    if (chip->optInArg) {                       // matched, but runs only when the boot-arg says 1: report only, no register access
        uint32_t on = 0;
        PE_parse_boot_argn(chip->optInArg, &on, sizeof(on));
        setProperty("MtkChipMatched", chip->name);
        if (on != 1) {
            char why[96];
            snprintf(why, sizeof(why), "%s is matched but untested here: boot-arg %s=1 runs it", chip->name, chip->optInArg);
            setProperty("MtkChipUnsupported", why);
            step("W1 stop: opt-in chip without its boot-arg, report only");
            chip = nullptr;
            return true;
        }
        setProperty("MtkChipOptIn", true);
    }
    if (chip->quirks & MTK_Q_ASPM_OFF) aspmOff();

    setNum("MtkPciCommandBefore", pci->configRead16(kIOPCIConfigCommand), 16);
    pci->setMemoryEnable(true);
    pci->setBusMasterEnable(true);
    setNum("MtkPciCommand", pci->configRead16(kIOPCIConfigCommand), 16);

    map = pci->mapDeviceMemoryWithRegister(kIOPCIConfigBaseAddress0);
    if (!map) {
        step("W1 fail: BAR0 map");
        return true;
    }
    mmio = (volatile uint8_t *)map->getVirtualAddress();
    mmioLen = (uint32_t)map->getLength();
    setNum("MtkBar0Phys", map->getPhysicalAddress(), 64);
    setNum("MtkBar0Size", mmioLen);
    step("W1 BAR0 mapped");

    listInterrupts();

    setNum("MtkLpctlBefore", rr(MT_CONN_ON_LPCTL));
    int fw = fwOwn();
    setNum("MtkFwOwnTries", (uint32_t)fw);
    int drv = drvOwn();
    setNum("MtkDrvOwnTries", (uint32_t)drv);
    if (drv < 0 && pciFlr()) {                  // I-081: a chip left wedged by a warm restart
        fw = fwOwn();
        drv = drvOwn();
        setNum("MtkDrvOwnTriesAfterFlr", (uint32_t)drv);
    }
    setNum("MtkLpctl", rr(MT_CONN_ON_LPCTL));
    if (drv < 0) {
        setNum("MtkBadAccess", badAccess);
        step(fw < 0 ? "W1 fail: fw_own and drv_own" : "W1 fail: drv_own");
        return true;
    }

    uint32_t chipId = rr(MT_HW_CHIPID);
    uint32_t hwRev = rr(MT_HW_REV);
    setNum("MtkChipId", chipId);
    setNum("MtkHwRev", hwRev);
    setNum("MtkAsicRevision", (chipId << 16) | (hwRev & 0xff)); // mdev->rev in mt7925_pci_probe
    setNum("MtkConnOnMisc", rr(MT_CONN_ON_MISC));
    if (!chip->cbtop) setNum("MtkWfsysSwRst", rr(chip->wfsysRst));
    setNum("MtkBadAccess", badAccess);

    // some MT7927 boards report another CHIPID word (mt7925_pci_probe forces the chip); only the known ones are taken
    uint16_t idLow = chipId & 0xffff;
    bool idOk = idLow == chip->id;
    for (uint8_t i = 0; !idOk && i < chip->nChipIdAlt; i++) idOk = idLow == chip->chipIdAlt[i];
    if (idOk && idLow != chip->id) {
        setNum("MtkChipIdRaw", chipId);
        setNum("MtkAsicRevision", (chip->id << 16) | (hwRev & 0xff));
    }
    if (!idOk) {
        setProperty("MtkChipUnsupported", "chip id does not match the PCI device");
        fwOwn();                                // leave it as found, report only
        step("W1 partial: drv_own ok, unexpected chip id");
        return true;
    }
    setProperty("MtkChipName", chip->name);
    setNum("MtkChipBands", chip->bands, 8);     // bit 0 2.4 GHz, bit 1 5 GHz, bit 2 6 GHz
    setNum("MtkChipNss", chip->nss, 8);
    setNum("MtkChipMaxBw", chip->maxBw, 8);
    char pass[48];
    chipConfirmed = true;
    snprintf(pass, sizeof(pass), "W1 pass: drv_own ok, chip %x", chip->id);
    step(pass);

    mapper = IOMapper::copyMapperForDevice(pci);
    setProperty("MtkMapper", mapper ? "device mapper" : "none (physical addresses)");
    // join the power plane before bring-up, so restart and power-off reach systemWillShutdown even when the firmware
    // download failed (I-081)
    static IOPMPowerState powerStates[2] = {
        {kIOPMPowerStateVersion1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
        {kIOPMPowerStateVersion1, kIOPMPowerOn, kIOPMPowerOn, kIOPMPowerOn, 0, 0, 0, 0, 0, 0, 0, 0},
    };
    PMinit();
    provider->joinPMtree(this);
    pmJoined = registerPowerDriver(this, powerStates, 2) == kIOReturnSuccess;
    setProperty("MtkPmJoined", pmJoined);
    bringUp();
    setNum("MtkBadAccess", badAccess);
    registerService();
    return true;
}

// Sleep is off on this machine; system sleep and wake only need an acknowledgement
IOReturn WTLWireless::setPowerState(unsigned long state, IOService *device) {
    return kIOPMAckImplied;
}

// On the gate, so no tick or front-end call touches the chip while it is being reset
void WTLWireless::systemWillShutdown(IOOptionBits specifier) {
    if (specifier == kIOMessageSystemWillPowerOff || specifier == kIOMessageSystemWillRestart) {
        const char *why = specifier == kIOMessageSystemWillRestart ? "restart" : "power off";
        if (workLoop)
            workLoop->runAction([](OSObject *o, void *w, void *, void *, void *) -> IOReturn {
                static_cast<WTLWireless *>(o)->quiesce((const char *)w);
                return kIOReturnSuccess;
            }, this, (void *)why);
        else
            quiesce(why);
    }
    IOService::systemWillShutdown(specifier);
}

void WTLWireless::stop(IOService *provider) {
    if (pmJoined) {
        PMstop();
        pmJoined = false;
    }
    if (timer) {
        timer->cancelTimeout();
        if (workLoop) workLoop->removeEventSource(timer);
        OSSafeReleaseNULL(timer);
    }
    wipeSecrets();
    // the front end (child) is stopped before its provider; its stop already removed the callbacks
    if (irqIndex >= 0) {
        pci->disableInterrupt(irqIndex);
        pci->unregisterInterrupt(irqIndex);
        irqIndex = -1;
    }
    if (mmio && chipConfirmed)
        rawWrite(0xd4208, rawRead(0xd4208) & ~0x5u); // WFDMA0 GLO_CFG: stop TX/RX DMA before freeing rings
    for (uint8_t t = 0; t < 8; t++) rxBaStop(t);
    freePkts(amsduHead);
    amsduHead = amsduTail = nullptr;
    ringFree(txData); ringFree(txMcu); ringFree(txFwdl); ringFree(rxMcu); ringFree(rxData); ringFree(rxWa);
    OSSafeReleaseNULL(mapper);
    OSSafeReleaseNULL(map);
    mmio = nullptr;
    OSSafeReleaseNULL(pci);
    IOService::stop(provider);
}

void WTLWireless::free() {
    if (feFallbackCall) {
        thread_call_cancel(feFallbackCall);
        thread_call_free(feFallbackCall);
        feFallbackCall = nullptr;
    }
    OSSafeReleaseNULL(frontEnd);
    OSSafeReleaseNULL(workLoop);
    IOService::free();
}
