// <wtl> project: wtlwireless | file: src/core/WTLWireless.hpp | author: watchthelight </wtl>
// WTLWireless: macOS driver for the MediaTek MT7925 Wi-Fi 7 PCIe card (14C3:7925) in the Legion 5 15IAX10.
// W1: PCI attach, BAR0 map, ownership handshake, chip ID. W2: WFDMA rings + MSI. W3: firmware download.
// W4: NIC capability (MAC), station interface, US channel domain, firmware scan.
// W5: open-system auth + association.
// W6: Ethernet front-end (en1): 802.11 data TX/RX, TX-free tokens, keepalive, rejoin (MtkNet.cpp).
// W8: HT/VHT association (WMM, HT/VHT caps, 20/40/80 MHz), firmware rate control.
// W9: block ack both ways: RX reorder (mt76 agg-rx.c port), TX ADDBA + firmware A-MPDU (MtkBa.cpp).
// 0.8.0 (W0): WTLWireless is now the core (IOService on the PCI device). The Ethernet front end is the child
// WTLWirelessEth (WTLWirelessEth.cpp), which reaches the core only through the C ops table in MtkCoreApi.h.
// 0.9.0 (W1/W2): scan and join are state machines driven from the tick, with a BSS cache (MtkScan.cpp,
// MtkJoin.cpp); a connection manager picks the network (the one asked for through the ops table v2 or the
// IOUserClient WTLWirelessUserClient, else an allow-listed open one). WPA2-PSK (CCMP) runs in the core: MtkSupp.c (4-way
// and group handshake), MtkCrypto.c, and MtkSec.cpp (EAPOL in and out, key install from the tick, port control).
// Recovery keeps only 128 KB of kernel log, so every step publishes its result as a registry
// property (Mtk*), which recon.sh / wifi.sh capture with ioreg.

#ifndef MTKWLAN_HPP
#define MTKWLAN_HPP

#include <IOKit/IOService.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/IOTimerEventSource.h>
#include <kern/thread_call.h>
#include <sys/kpi_mbuf.h>
#include <IOKit/IOLib.h>
#include <IOKit/pci/IOPCIDevice.h>
#include <libkern/OSByteOrder.h>
#include "MtkPriv.h"
#include "MtkDma.hpp"
#include "MtkChip.h"
#include "MtkRxDrop.h"
#include "MtkCoreApi.h"
#include "MtkSupp.h"
#include "MtkSae.h"
#include "MtkSuper.h"
#include "MtkAwdl.h"
#include "MtkHe.h"
#include "MtkHe160.h"
#include "MtkReg.h"
#include "MtkSixG.h"
#include "MtkBaPmf.h"
#include "MtkWpa3Pol.h"

// One WFDMA ring (mt76_queue): descriptors plus one fixed buffer per slot
struct MtkRing {
    MtkDmaMem desc, bufs;
    uint32_t regs = 0;      // BAR offset of {desc_base, ring_size, cpu_idx, dma_idx}
    uint32_t bufSize = 0;
    uint16_t n = 0, head = 0, tail = 0;
    bool rx = false;
};

// One RX block-ack session (mt76_rx_tid): reorder buffer of Ethernet frames indexed by sequence number
constexpr uint16_t MTK_BA_WIN = 64;
struct MtkRxTid {
    bool active, started;
    uint16_t head, size, nframes;
    mbuf_t buf[MTK_BA_WIN];
    uint32_t at[MTK_BA_WIN];
    uint16_t seq[MTK_BA_WIN];
    uint64_t pn[MTK_BA_WIN];                   // CCMP PN of the buffered frame, checked when it leaves the buffer
    int8_t pnSlot[MTK_BA_WIN];                 // replay counter it belongs to, -1 = none
};

// One BSS from beacons / probe responses (W1 cache)
// Bigger than MTK_SCAN_MAX: one scan in a dense area hears more than 48 BSSs (thanhnndev/ga403wm-hackintosh 4257353)
#define MTK_BSS_CACHE 128

struct MtkBss {
    uint8_t bssid[6];
    char ssid[33];
    uint8_t ssidLen, ch;
    int8_t rssi;                               // dBm from the P-RXV RCPI, -127 unknown
    uint8_t sec, akm, pairwise, group, flags;  // MtkUserApi.h MTK_SEC_* / MTK_AKM_* / MTK_CIPHER_* / MTK_BSS_*
    uint8_t probe;                             // the last frame heard was a probe response (else a beacon)
    uint8_t band;                              // M7 6G: MTK_SIXB_* (== MTK_CHAN_*); 6 GHz only with mtk6g >= 1
    uint16_t cap, bcnInt, rsnCaps;
    uint32_t akmTypes;                         // M7 O5.2c: bit n = AKM 00-0F-AC:n (RSN)
    uint8_t gmgmt;                             // group management cipher (6 = BIP-CMAC-128), 0 = not given
    uint8_t rsnx;                              // first octet of the RSNX element (bit 5 SAE H2E), 0 = none
    uint32_t lastSeen;                         // ticks
    uint32_t seenGen;                          // bssGen of the scan that last heard it
    uint16_t seen, ieLen;
    uint8_t ie[512];                           // information elements after the fixed fields (same cap as tgtIe)
};

class WTLWireless : public IOService {
    OSDeclareDefaultStructors(WTLWireless)

public:
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    void free() override;
    // I-081: restart and power-off quiesce the chip so the next OS (or Recovery) finds it clean
    IOReturn setPowerState(unsigned long state, IOService *device) override;
    void systemWillShutdown(IOOptionBits specifier) override;

    // The core's work loop: the tick, RX and every front-end callback run on its gate
    IOWorkLoop *getWorkLoop() const override;
    // MTK_CORE_OPS_V1 hands out the ops table (MtkCoreApi.h); everything else goes to IOService
    using IOService::callPlatformFunction;
    IOReturn callPlatformFunction(const OSSymbol *functionName, bool waitForFunction, void *param1, void *param2,
                                  void *param3, void *param4) override;

    // MtkRegs.cpp: BAR0 access with the mt7925 bus address remapping (port of mt7925/pci.c)
    uint32_t rr(uint32_t reg);
    void wr(uint32_t reg, uint32_t val);
    uint32_t rmw(uint32_t reg, uint32_t mask, uint32_t val);
    bool pollMsec(uint32_t reg, uint32_t mask, uint32_t val, int timeoutMs, int tickMs);

private:
    uint32_t rawRead(uint32_t off);
    void rawWrite(uint32_t off, uint32_t val);
    uint32_t rawRmw(uint32_t off, uint32_t mask, uint32_t val);
    uint32_t regAddr(uint32_t addr);
    uint32_t mapL1(uint32_t addr);
    uint32_t mapL2(uint32_t addr);
    void remapRestore();

    int fwOwn();
    int drvOwn();

    // MtkFw.cpp: W2/W3
    int bringUp();
    int hwStart();
    bool pciFlr();
    bool wfsysReset();
    void aspmOff();
    void quiesce(const char *why);
    int reload(const char *why);
    int ringAlloc(MtkRing &r, bool rx, uint16_t idx, uint16_t n, uint32_t bufSize);
    void ringReset(MtkRing &r);
    void ringFree(MtkRing &r) { r.desc.free(); r.bufs.free(); }
    volatile uint32_t *desc(MtkRing &r, uint16_t i) { return (volatile uint32_t *)(r.desc.va + i * 16); }
    void rxArm(MtkRing &r);
    int txSend(MtkRing &r, const void *data, uint32_t len);
    const uint8_t *rxPoll(MtkRing &r, uint32_t *len);
    void rxRelease(MtkRing &r);
    void setupInterrupt();
    static void interruptHandler(OSObject *owner, void *ref, IOService *nub, int source);
    uint8_t nextSeq();
    int mcuCmd(uint8_t cid, const void *payload, uint32_t plen);
    int mcuWait(uint8_t cid, uint8_t seq);
    int sendScatter(const uint8_t *data, uint32_t len);
    int initDownload(uint32_t addr, uint32_t len, uint32_t mode);
    int patchSem(bool get);
    int loadPatch();
    int loadRam();

    // MtkScan.cpp: W4, and the W1 scan machine + BSS cache
    int uniCmd(uint8_t cid, const void *payload, uint32_t plen, bool query, uint8_t *ev, uint32_t evMax, uint32_t *evLen);
    void pollRx();
    void mtkParseFrame(const uint8_t *p, uint32_t len);
    int hwInit(bool keepMac = false);
    int devInfo(bool enable);
    uint8_t bandIdx() const { return (chip->quirks & MTK_Q_BAND_IDX) ? devBand : 0xff; }
    int scanStart();
    void scanService();
    void bssAge();
    void bssNote(const uint8_t *frame, uint32_t len, const char *ssid, uint8_t ssidLen, uint8_t ch, int8_t rssi, uint8_t band = 0);
    void bssNoteFrame(const uint8_t *f, uint32_t flen, int8_t rssi, uint8_t rxCh = 0);
    static void bssParseSec(MtkBss &b);
    static int8_t rxRssi(const uint8_t *p, uint32_t len, uint32_t rxd1);
    static uint32_t rxFrameOffset(uint32_t rxd1, uint32_t rxd2);
    int bssScore(const MtkBss &b) const;
    bool bssJoinable(const MtkBss &b, bool withKey, bool sae = false) const;
    bool bssSaeOk(const MtkBss &b) const;
    void publishScan();
    void noteEvent(const uint8_t *p, uint32_t len);
    void macInitBand(int band);
    void dispatchRx(const uint8_t *p, uint32_t len);

    // MtkJoin.cpp: W5, and the W1 join machine + connection manager
    void noteMgmt(const uint8_t *p, uint32_t len);
    bool txMgmt(const uint8_t *frame, uint32_t len, uint8_t subtype, uint8_t qIdx = 0x10, uint8_t tid = 0);
    void parseAp();
    int bssInfo(bool enable);
    int edca();
    int staRec(uint8_t state, bool newly, uint16_t aid);
    int staBa(uint8_t tid, uint16_t ssn, uint16_t win, bool tx, bool enable);
    int staKey(bool pairwise, uint8_t keyId, const uint8_t *key, uint8_t keyLen, bool add);
    int staRemove();
    void mgmtHeader(uint8_t *f, uint8_t fc0);
    void sendAuth();
    void sendAssoc();
    bool joinStart(int bssIdx);
    void joinService();
    void joinFail(uint32_t result);
    void joinUp();
    void joinTeardown(uint16_t deauthReason);
    void cmService();
    int cmPick();
    int cmPickOpen();
    int cmPickSaved(int *net);
    void cmResult(uint32_t result);
    int coreScan();
    int coreJoin(const mtk_join_params *p, bool fromFrontEnd = false);
    int coreDisconnect();
    int coreSetMac(const uint8_t m[6]);
    void coreStatus(mtk_status *out);
    uint32_t coreResults(mtk_scan_result *out, uint32_t max);
    // MtkSec.cpp: W2 WPA2-PSK glue
    void secReset();
    void secStart();
    void secQueueEapol(const uint8_t *p, uint32_t len);
    void secService();
    bool txEapol(const uint8_t *frame, uint32_t len, bool protect);
    bool secInstallService();
    bool pnAccept(int slot, uint64_t pn);
    static int secSendEapol(void *ctx, const uint8_t *f, size_t n, int protect);
    static int secInstallPtk(void *ctx, const uint8_t tk[16]);
    static int secInstallGtk(void *ctx, int keyid, const uint8_t *gtk, size_t gtklen, const uint8_t rsc[8]);
    static void secRandom(void *ctx, uint8_t *buf, size_t n);
    static int secInstallIgtk(void *ctx, int keyid, const uint8_t igtk[16], const uint8_t ipn[6]);
    // MtkWpa3.cpp: M7 O5.2c WPA3-Personal (SAE, AKM 8) and PMF (IGTK / BIP, SA Query), boot-arg mtksae=1
    void wpa3Choose();
    void saeKeepCounters();
    void secTransitionDisable();
    void wipeSecrets();
    bool tdFor(const uint8_t *ssid, uint8_t len) const;
    size_t ownRsnIe(uint8_t *out);
    size_t ownRsnxe(uint8_t *out);
    void saeAuthStart();
    void saeSend(bool confirm);
    void saeAuthService();
    void saeNoteAuth(const uint8_t *f, uint32_t n);
    void saeWipe();
    bool txMgmtProt(uint8_t *frame, uint32_t len, uint8_t subtype, uint8_t qIdx = 0x10, uint8_t tid = 0);
    bool pmfRxMgmt(const uint8_t *f, uint32_t flen, bool decrypted, uint32_t secMode, bool hasPn, uint64_t pn);
    bool pmfPnCheck(bool hasPn, uint64_t pn);
    void pmfService();
    int staKeyBip(bool add);
    void wpa3Publish();

    // MtkPower.cpp: CLC + per-rate TX power limits
    int readEeprom(uint32_t offset, uint8_t *val);
    int clcStage();
    int ratePowerBand(uint8_t fwBand, int8_t halfDbm);
    int powerStage(bool afterDomain);
    int domainStage();
    uint32_t domainChannels(uint8_t *ch, uint32_t *flags, uint32_t *n2);
    uint32_t coreChannels2(mtk_chan *list, uint32_t max);
    char country[3] = "US";                    // the country in force (regCs.cur); 0.12.1: set_country, applied by the tick
    // M7 O1.2 (MtkReg.h): regDb = channel domain from wireless-regdb (boot-arg mtkregdb=0: the old table); a new country
    // waits for join / scan as before and, while awdl0's data path is up, is deferred until it is down (mtkcountryawdl=0:
    // applied under AWDL as before M7)
    struct mtk_reg_cs regCs = {};
    bool regDb = true, countryAwdlDefer = true;
    void countryService();
    void countryDiag();
    int roc(bool acquire);
    void hwPrep();
    uint8_t *assocIes(uint8_t *p, bool ht, bool he = false, bool w160 = false);
    bool heJoinAllowed() const;
    void heModePublish();
    bool heAfterRecords(int bssRc, uint32_t bssSt, int staRc, uint32_t staSt);
    // M7 O5.2a (MtkHe160.h, boot-arg mtk160): 160 MHz on 5 GHz
    void he160Decide();
    void he160Publish(const char *state);
    void he160Fallback(int why, const char *detail);
    void he160Service();
    void he160NoteBeacon(const MtkBss &b);
    void he160LinkEnded();
    // M7 6G (MtkSixG.h, MtkSixG.cpp; boot-args mtk6g / mtk6gopt): 6 GHz scan (1) and join (2)
    uint32_t sixArg = MTK_6G_OFF, sixOpt = 0;
    uint8_t fw6g = 0xff;                       // MT_NIC_CAP_6G data[0] from the firmware, 0xff not reported
    bool sixHw() const;                        // mtk6g >= 1 and the chip / firmware have 6 GHz
    uint32_t sixChannels(uint8_t *ch, uint32_t *fwFlags, int8_t *dbm = nullptr, uint8_t *lpi = nullptr) const;
    bool sixInDomain(uint8_t ch) const;
    void sixInit();
    void sixPublish(const char *state);
    int sixJoinWhy(const MtkBss &b) const { return sixJoinWhyFor(b, wantSae); }
    int sixJoinWhyFor(const MtkBss &b, bool saeRequest) const;   // saeRequest: the join request carries an SAE password
    // hooks to the WPA3 code (MtkWpa3.cpp, mtksae=1): what it can do, our RSNE / RSNXE (MtkSixG.cpp)
    void secSixCaps(mtk_six_sec *out, bool saeRequest) const;
    uint32_t secRsnIe(uint8_t *p);
    uint32_t secRsnxe(uint8_t *p);
    bool sixScanNow = false;                   // the scan being started carries 6 GHz channels
    bool sixScanWanted = false;                // the next scan should (a front-end / user scan, or mtk6g=2)
    uint8_t sixScanN = 0, sixScanPsc = 0;      // 6 GHz channels / PSC in the last scan request
    uint32_t sixScans = 0, sixBeacons = 0, sixBeaconsDropped = 0, sixRxHint = 0, sixRxHintOdd = 0, sixRefused = 0;
    uint32_t sixJoins = 0, sixJoinOk = 0, sixFallback160 = 0, sixMcuErr = 0;
    int sixLastWhy = MTK_6GW_OFF;
    struct mtk_rnr_ap sixRnr[10] = {};
    uint8_t sixRnrN = 0;
    uint32_t sixRnrSeen = 0;
    uint8_t sixClcRule[4] = {};               // bytes 4..7 of the matched CLC rule (diagnostics: its 6 GHz flag is not read yet)
    bool sixClcSeen = false;
    // the association on 6 GHz (O5.2d)
    uint8_t tgtBand = MTK_SIXB_2G;             // band of the join target
    bool sixActive = false;                    // the association is on 6 GHz (HE only, no HT / VHT elements)
    uint16_t apHe6gCapa = 0;                   // the AP's HE 6 GHz Band Capabilities
    uint8_t apSixBw = 0, apSixCenter = 0, apSixReg = 0;   // its operation (MtkSixG.h mtk_six_op)
    uint8_t apSixOp[4] = {};                   // M7 PMF: its 6 GHz Operation Information as sent (primary, control, CCFS0, CCFS1)
    int six160Why = 0;                         // M7 PMF: MTK_SIXW_* of the last 6 GHz target parse
    uint32_t six160Offered = 0, six160Ok = 0;  // M7 PMF: 6 GHz association requests with 160 MHz, links up at 160
    bool six160Hold = false;                   // 160 MHz on 6 GHz refused once (assoc or MCU): 80 until restart
    bool join6g160 = false;                    // this 6 GHz association request offers 160 MHz
    // R3 (review R3-6g): mtkr3 bits (MtkSixG.h MTK_R3_*), the MCU-error hold at <= 80 MHz (M3), helpers
    uint32_t r3Arg = 0;
    uint8_t sixMcuStrikes = 0;                 // 6 GHz joins in a row whose records the firmware refused at <= 80 MHz
    bool sixBlocked = false;                   // two of them: no 6 GHz joins until restart (sixJoinWhyFor)
    uint32_t sixAssocCaps = 0;                 // associations whose response gave the HE / HE 6 GHz capabilities used
    // a 160 MHz link (5 GHz: he160Active sets chBw 3; 6 GHz: sixParseAp); mtkr3 0x2 = the pre-R3 6 GHz maps
    bool link160() const { return heActive && chBw == MTK_BW_160 && !(tgtSix() && (r3Arg & MTK_R3_OLD_BW160_6G)); }
    uint32_t sixProbeIes(uint8_t *p);          // band-3 probe request elements (UNI_SCAN_IE, mtk6gopt 0x1)
    void sixAssocRespCaps(const uint8_t *ie, uint32_t len);
    bool tgtSix() const { return tgtBand == MTK_SIXB_6G; }
    bool tgtOfdm() const { return tgtBand != MTK_SIXB_2G; }   // 5 or 6 GHz: no CCK, OFDM basic rates
    void sixParseAp();
    void six160Publish(const char *state);
    uint8_t *sixAssocIes(uint8_t *p);

public:
    // the user client (MtkUserClient.cpp) runs these on the gate through runAction
    static IOReturn gatedUserCall(OSObject *owner, void *selector, void *in, void *out, void *outSize);
    bool userClientAllowed() const { return workLoop != nullptr && timer != nullptr; }
private:

    // MtkNet.cpp: W6 data path and the front-end side of the ops table
    static const mtk_core_ops kOps;
    static const mtk_core_ops_v2 kOpsV2;
    static const mtk_core_ops_v3 kOpsV3;
    static const mtk_core_ops_v4 kOpsV4;
    static const mtk_core_ops_v5 kOpsV5;
    static const mtk_core_ops_v6 kOpsV6;
    static const mtk_core_ops_v7 kOpsV7;
    static const mtk_core_ops_v8 kOpsV8;
    static int opGetSixg(void *core, mtk_sixg_info *out);
    static int opAwdlSetRxCb(void *core, mtk_awdl_rx_cb cb, void *ctx, const uint8_t bssid[6]);
    static int opAwdlSetRxFilter(void *core, int enable);
    static int opAwdlRoc(void *core, uint16_t channel, uint32_t duration_ms);
    static int opAwdlTxRaw(void *core, const uint8_t *frame, uint32_t len, uint8_t subtype);
    static int opAwdlSetOwnMac(void *core, const uint8_t mac[6]);
    int awdlDevInfo(bool enable);
    uint8_t awdlOwnMac[6] = {};
    bool awdlOwnMacOn = false;
    void awdlRocAbort();
    void awdlSetSniffer(bool enable);
    mtk_awdl_rx_cb awdlRxCb = nullptr;
    void *awdlRxCtx = nullptr;
    uint8_t awdlBssid[6] = { 0x00, 0x25, 0x00, 0xff, 0x94, 0x73 };
    uint32_t awdlRxFrames = 0, awdlRxActionAny = 0, awdlTxFrames = 0, awdlLastRocTick = 0;
    uint32_t awdlTxWinTick = 0, awdlTxWinBase = 0, awdlTxBackoffUntil = 0;
    uint32_t awdlRocCount = 0, awdlRocWinTick = 0, awdlRocWinBase = 0, awdlRocBackoffUntil = 0;
    uint32_t awdlRocDeadline = 0, awdlRocDurMs = 0, awdlRocAborts = 0, awdlFilterJoinGen = 0, awdlSavedRfcr = 0;
    // M7 AWDL diagnostics (items 1 + 2): ROC grant status (0 = granted, as the join path assumes), refused grants, queue depth,
    // and what the TX status path sees for AWDL unicast data (any WCID, format skips)
    bool awdlRocStatusCheck = false;               // boot-arg mtkawdlrocst=1: a grant with status != 0 is not a grant
    bool awdlRateCtrl = false;                     // boot-arg mtkawdlrate=1: HT20 2SS + FW rate control on AWDL_WCID (instead of 6 Mb/s)
    uint32_t awdlRocBw = 20;                       // boot-arg mtkawdlbw=80: request 80 MHz ROC on 5 GHz AWDL channels (default 20)
    uint32_t awdlRocRefused = 0, awdlRocStatusLast = 0, awdlPendPeak = 0, awdlPendSentStale = 0, awdlPendAbortDrop = 0;
    // AWDL unicast peer WCID (mtkawdlfix 0x400000): real STA_REC on AWDL_WCID (2) for 802.11 ACK / HW retry / TXS
    bool awdlEnsurePeerWcid(const uint8_t peerMac[6]);
    void awdlResetPeerWcid();
    uint8_t awdlPeerWcidMac[6] = {};
    bool awdlPeerWcidUp = false;
    uint32_t awdlPeerWcidAdds = 0, awdlPeerWcidFails = 0;
    int32_t awdlPeerWcidLastRc = 0;
    // ADDBA declines for AWDL peers (mtkawdlfix 0x200000): requests queued by the RX path, answered from the tick
    uint8_t awdlBaDeclQ[4][33] = {};
    uint8_t awdlBaDeclHead = 0, awdlBaDeclTail = 0;
    uint32_t awdlBaDeclSent = 0, awdlBaDeclFail = 0, awdlBaDeclDrop = 0;
    uint32_t rxBadWhy[8] = {}, awdlRxData = 0, awdlRxMgmt = 0, awdlRxSz[3] = {}, awdlRxRetry = 0, awdlRxBaAct = 0;
    uint32_t awdlFcs2g = 0, awdlFcs5g = 0, awdlFcsBig = 0, awdlFcsLastLen = 0, awdlFcsLastRxd[4] = {}, awdlFcsLastPrxv[2] = {}; uint16_t awdlFcsLastCh = 0;   // item 3: why RX frames are dropped as bad; AWDL frames by type
    uint32_t txsOtherWcid = 0, txsOtherLast = 0, txsFmtSkip = 0, txsBmcSeen = 0, txsOtherErr = 0, txsOtherTries = 0, txsOtherRate = 0;
    uint32_t awdlRocReqTick = 0, awdlRocGrants = 0, awdlRocSwitches = 0, awdlFixMask = MTK_AWDL_FIX_ALL;   // mtkawdlfix; grant latency = grant tick - request tick (1 ms ticks)
    bool awdlOnHome = false;          // AWDL slot on the STA channel (HOMECH): AWDL frames go out without a ROC
    uint16_t awdlRocCh = 0;
    uint8_t awdlRocTok = 0, awdlRocSeq = 0;
    uint32_t awdlRocEvShort = 0, awdlRocEvInact = 0, awdlRocEvTokMis = 0;
    uint8_t awdlRocEvLastTok = 0, awdlRocEvWantTok = 0, awdlRocEvLastTag = 0, awdlRocEvLastSt = 0;
    // Review fixes 2026-12-09 (mtkawdlfix FIXOFF_* bits, MtkAwdl.h): the active ROC is a pre-tune whose slot has not begun
    // (M3), frames refused during it, ROC events with another TLV tag / a repeated grant (minor 6), aborts sent after an
    // acquire timeout (minor 5)
    bool awdlRocPretune = false;
    uint32_t awdlPretuneTxHeld = 0, awdlRocEvOtherTag = 0, awdlRocEvDup = 0, awdlRocAcqAborts = 0;
    uint16_t awdlRocEvOtherTagLast = 0;
    // M4c: station TX waits only while the AWDL ROC is granted (radio off channel); FIXOFF_INFRA: while any ROC is active
    bool awdlStaTxHeld() const {
        return mtk_awdl_sta_tx_hold(!(awdlFixMask & MTK_AWDL_FIXOFF_INFRA), awdlRocActive, awdlRocGranted) != 0;
    }
    static const uint32_t AWDL_PEND_Q = 16;
    struct AwdlPendFrame { uint32_t len; uint8_t sub; uint8_t bytes[1900]; };
    AwdlPendFrame *awdlPendQ = nullptr;
    uint32_t awdlPendHead = 0, awdlPendTail = 0;
    bool awdlBootArgsRead = false, awdlRocAllowed = true, awdlTxAllowed = true, awdlSniffAllowed = true;
    bool awdlRocActive = false, awdlRocGranted = false, awdlRfcrSaved = false, awdlSniffOn = false, awdlSniffLogged = false;
    bool awdlRxFilterOn = false;      // awdl_set_rxfilter(1) is in force (until awdl_set_rxfilter(0))
    uint32_t awdlRfcrReapplies = 0, awdlRoc6gRefused = 0;
    // K4: lost TX tokens of AWDL frames (tagged per ring slot) feed the breaker; STA losses do not
    bool txAwdl[1024] = {};                    // slot holds an AWDL frame (same size as txBusy)
    bool txTagAwdl = false;                    // the next txQueue is an AWDL frame
    bool awdlBrkReady = false;
    uint32_t awdlTxLost = 0, awdlPendBrkDrop = 0;
    mtk_awdl_breaker awdlBrk = {};
    void txLost(uint16_t slot);
    bool awdlBrkOpen();
    void awdlBrkReport(const char *why, uint32_t ms);
    bool awdlBaseUp = false;                   // K2 stage 1: BSS 0 base for AWDL without an association
    bool awdlStaOff = false;                   // boot-arg mtkawdlstaoff=1 (test): never join
    uint32_t awdlStaOffRefused = 0;
    uint32_t awdlBaseBuilds = 0;
    bool awdlBaseEnsure();
    // K3: hardware RX age of the AWDL frame being handed to awdlRxCb (MTK_AWDL_AGE_NONE outside / unknown)
    uint32_t awdlRxAge = 0xffffffffu, awdlRxNoG2 = 0, awdlRxAgeBad = 0, awdlRxAgeOk = 0, awdlRxAgeMax = 0;
    // K3 fix (Track G): RXD clock calibrated against the host clock (MtkAwdlLink.h mtk_awdl_rxcal), source choice
    // (boot-arg mtkawdlk3src: 0 auto = LPON if plausible else calibrated, 1 LPON only, 2 calibrated only), diagnostics
    struct mtk_awdl_rxcal awdlRxCal = {};
    uint32_t awdlK3Src = 0, awdlRxG2 = 0, awdlRxAgeCal = 0, awdlRxAgeCalMax = 0, awdlRxBandNot0 = 0;
    uint32_t awdlLponPrev = 0, awdlLponPrevHost = 0, awdlLponOddRate = 0;
    int32_t awdlLponLastD = 0;
    bool awdlLponPrevValid = false;
    uint64_t lponTsf();
    uint8_t lponSrc = 0;   // UTTR pair of the last lponTsf: 3 = 0x360 (connac3), 1 = 0x080 (connac2), 0 = both read 0
    uint32_t awdlRxAgeOf(const uint8_t *p, uint32_t len, uint32_t rxd1);
    static uint32_t opAwdlRxAge(void *core);
    static int opAwdlGetTsf(void *core, uint64_t *tsf);
    // The station channel as a channel key (MtkAwdlLink.h). M7 6G: the band of the target, so a 6 GHz station on channel
    // 149 is never "home" for AWDL's 5 GHz channel 149.
    uint16_t tgtChKey() const {
        return mtk_awdl_ch_key(tgtBand == MTK_SIXB_6G ? MTK_AWDL_BAND_6G : tgtCh > 14 ? MTK_AWDL_BAND_5G : MTK_AWDL_BAND_2G, tgtCh);
    }
    void awdlReadBootArgs();
    int awdlRxFilterApply(bool reapply);
    void awdlRxFilterOnJoin();
    static int opGetChipInfo(void *core, mtk_chip_info *out);
    static int opGetChannels2(void *core, mtk_chan *list, uint32_t max, uint32_t *count);
    static int opGetLinkChan(void *core, mtk_chan *out);
    char fwVersion[32] = {};
    uint16_t pciDevice = 0;
    static int opSetMac(void *core, const uint8_t mac[6]);
    static int opGetRateInfo(void *core, mtk_rate_info *out);
    static int opSetCountry(void *core, const char alpha2[2]);
    void rateInfo(mtk_rate_info *out) const;
    static int opSetMode(void *core, uint32_t mode, uint32_t flags);
    static int opGetBss(void *core, uint32_t index, mtk_bss_info *out);
    static int opGetChannels(void *core, uint8_t *list, uint32_t max, uint32_t *count);
    static int opTxBytes(void *core, const uint8_t *frame, uint32_t len);
    int coreGetBss(uint32_t index, mtk_bss_info *out);
    uint32_t coreChannels(uint8_t *list, uint32_t max);
    int txFrame(const uint8_t *eh, uint32_t len, mbuf_t m, const uint8_t *bytes);
    int txEthernetBytes(const uint8_t *frame, uint32_t len);
    void frontEndService();
    static void feFallbackThread(void *owner, void *);
    static int opScan(void *core);
    static int opResults(void *core, mtk_scan_result *out, uint32_t max, uint32_t *count);
    static int opJoin(void *core, const mtk_join_params *p);
    static int opDisconnect(void *core);
    static int opStatus(void *core, mtk_status *out);
    static int opSetCallbacks(void *core, const mtk_fe_callbacks *cb);
    static IOReturn gatedSetCallbacks(OSObject *owner, void *cb, void *, void *, void *);
    static int opTx(void *core, mbuf_t m);
    static void opSetEnabled(void *core, int enabled);
    static int opGetMac(void *core, uint8_t mac[6]);
    static int opGetLinkInfo(void *core, mtk_link_info *out);
    int txEthernet(mbuf_t m);
    int startFrontEnd();
    bool txSlotReady(bool force);
    void txRelease(uint16_t slot);
    void txSweep();
    void txQueue(uint32_t flen, uint8_t qIdx, uint8_t ftype, uint8_t stype, uint8_t rate, bool mcast, bool status,
                 uint32_t hdrLen = 24, uint8_t tid = 0, bool protect = false, uint16_t wcid = 0xffff);
    void addbaDecline(const uint8_t *f, uint32_t flen);
    void txStatus(const uint8_t *p, uint32_t len);
    void txFree(const uint8_t *p, uint32_t len);
    void rxFrame(const uint8_t *p, uint32_t len);
    void deliver(const uint8_t *da, const uint8_t *sa, const uint8_t *typeAndPayload, uint32_t n, int tid = -1,
                 uint16_t seq = 0, int pnSlot = -1, uint64_t pn = 0);
    mbuf_t rxMbuf(const uint8_t *da, const uint8_t *sa, const uint8_t *typeAndPayload, uint32_t n);
    void rxTranslated(const uint8_t *p, uint32_t len, const uint8_t *f, uint32_t flen, uint32_t rxd1, uint32_t secMode,
                      bool decrypted, bool hasPn, uint64_t pn);
    void amsduRelease();
    void freePkts(mbuf_t m);
    void inputQueue(mbuf_t m);
    void inputChecked(mbuf_t m, int pnSlot, uint64_t pn);
    // MtkBa.cpp: W9
    void baActionHeader(uint8_t *r, uint8_t action);
    void baAction(const uint8_t *f, uint32_t flen);
    void baQueue(const uint8_t *f, uint32_t flen);
    void baService();
    void txBaRequest();
    bool baTx(uint8_t *r, uint32_t len, uint8_t qIdx, uint8_t tid, uint32_t *n, uint32_t *prot, uint32_t *fail);
    void baPublish();
    void rxBaStart(uint8_t tid, uint16_t ssn, uint16_t size);
    void rxBaStop(uint8_t tid);
    void rxBaReleaseSlot(MtkRxTid &t, int idx);
    void rxBaReleaseFrames(MtkRxTid &t, uint16_t head);
    void rxBaReleaseHead(MtkRxTid &t);
    void rxBaReorder(uint8_t tid, uint16_t seqno, mbuf_t m, int pnSlot, uint64_t pn);
    void rxBaTimeouts();
    void rxBar(const uint8_t *f, uint32_t flen);
    void linkLost();
    void reportLink();
    void keepalive(bool status = false);
    void stallService();
    static void timerFired(OSObject *owner, IOTimerEventSource *sender);
    void tick();
    void publishW6();
    int netStage();
    void listInterrupts();
    void step(const char *state);
    void setNum(const char *key, uint64_t val, unsigned bits = 32);

    IOPCIDevice *pci = nullptr;
    IOMemoryMap *map = nullptr;
    volatile uint8_t *mmio = nullptr;
    uint32_t mmioLen = 0;
    bool chipConfirmed = false;         // CHIPID matched the row: only then do quiesce and stop write to the chip
    const MtkChip *chip = nullptr;      // set from the PCI device ID before the first register access
    uint32_t backupL1 = 0, backupL2 = 0;
    uint32_t badAccess = 0;

    IOMapper *mapper = nullptr;
    MtkRing txData, txMcu, txFwdl, rxMcu, rxData;
    MtkRing rxWa;                       // extra RX ring of some chips (MT7927 ring 7), drained in pollRx
    int irqIndex = -1;
    volatile uint32_t irqCount = 0, irqLastStatus = 0;
    uint32_t rxEvents = 0, rxUnmatched = 0, fwBytes = 0;
    uint8_t mcuSeq = 0;

    uint8_t mac[6] = {};
    uint32_t macChanges = 0;                   // station address changes applied through set_mac (MtkMacChanges)
    bool scanDone = false;
    uint32_t rxFrames = 0, rxBeacons = 0, rxOther = 0;

    // W1 scan machine and BSS cache
    MtkBss bss[MTK_BSS_CACHE];
    int nBss = 0;
    uint32_t bssGen = 0;                       // bumped per scan, see MtkBss::seenGen
    bool scanRunning = false, scanWanted = false, scanEverDone = false, lastScanHad6g = false;
    uint32_t scanStartedAt = 0, scanDoneAt = 0, scanFinishedAt = 0, scans = 0, scanFails = 0;
    // mtkawdlfix 0x400: a scan takes ~6 s and blocks every AWDL TX (awdl_tx_raw -4); while an AWDL peer is heard,
    // answer scan requests from the BSS cache instead (T2 2026-12-04: 245 refused AWDL frames, mDNS answers expired)
    uint32_t awdlPeerRxTick = 0, scansDeferred = 0;
    static uint32_t lastRcpiWord;   // P-RXV word 3 of the last frame rxRssi saw (RCPI per chain), for the AWDL RX trace
    bool awdlDefersScan() const;
    uint8_t scanSeq = 0;
    uint8_t devBand = 0;                       // MTK_Q_BAND_IDX chips: band_idx of the DEV_INFO record (0 2.4 GHz, 1 5 and 6 GHz)
    bool userScanPending = false;              // a userspace scan: the auto-open fallback waits for its outcome
    uint32_t userScanDoneAt = 0, firstScanDoneAt = 0;
    // firmware command health: uniCmd never runs inside the RX path, and a dead firmware stops the machines
    bool inDispatch = false, fwDead = false;
    uint32_t uniCmdInDispatch = 0, uniCmdTimeouts = 0, uniCmdFails = 0;
    // firmware status of DEV_INFO, BSS_INFO and STA_REC answers: counted and published, the result is not acted on yet
    uint32_t uniCmdStatusSeen = 0, uniCmdStatusOdd = 0, uniCmdRefused = 0, uniCmdRefusedStatus = 0;
    uint32_t uniCmdLastStatus = 0;             // Z1b: firmware status of the last matched BSS_INFO / STA_REC / DEV_INFO answer
    uint32_t bssLastStatus = 0;                // Z1b: uniCmdLastStatus of the last bssInfo (edca runs after it)
    uint8_t uniCmdRefusedCid = 0;
    volatile uint32_t irqStatusOr = 0;
    uint32_t evCount[256] = {};
    uint32_t evShort = 0, evDumps = 0;

    // W5 target BSS and join state (copied from the BSS cache by joinStart)
    char tgtSsid[33] = {};
    uint8_t tgtSsidLen = 0;
    bool tgtFound = false;
    uint8_t tgtBssid[6] = {}, tgtCh = 0;
    bool tgtRsn = false;                       // WPA2-PSK target (else open)
    uint8_t tgtGroup = 4;                      // its group cipher suite type
    uint8_t tgtRsnIe[258];                     // its RSN element (beacon), for the message 3 check
    uint16_t tgtRsnIeLen = 0;
    int8_t tgtRssi = -127;
    uint16_t tgtBcnInt = 0, tgtCap = 0;
    uint8_t tgtIe[512];
    uint32_t tgtIeLen = 0;
    uint8_t apSupp = 0, apBasic = 0;
    uint8_t wantFc = 0;
    uint8_t mgmt[512];
    uint32_t mgmtLen = 0;
    volatile bool rocGrant = false;
    uint8_t rocStatus = 0xff, rocTok = 0;
    bool linkUp = false;                       // associated (802.11)
    bool portOpen = false;                     // data allowed: open network, or WPA2 keys installed
    bool joinedOnce = false;
    uint16_t aid = 0;

    // W1 join machine: 0 idle, 1 ROC, 2 auth, 3 assoc, 4 4-way handshake, 5 up
    uint8_t joinState = 0;
    uint8_t joinTries = 0;
    bool joinHtPass = false, rocHeld = false;
    uint32_t joinDeadline = 0, joinPhaseEnd = 0;
    uint32_t joins = 0, joinFailures = 0, lastResult = MTK_JOIN_OK, authTx = 0, assocTx = 0;
    // connection manager: the wanted network (ops v2 / user client) or an allow-listed open one
    bool wantActive = false, wantHasPmk = false, autoOpen = false;
    uint8_t wantSsid[32] = {}, wantSsidLen = 0, wantBssid[6] = {}, wantPmk[32] = {};
    char autoOpenSsids[4][33] = {};            // MtkAutoOpenSsids: exact SSIDs the fallback may join
    uint8_t nAutoOpenSsids = 0;
    struct AutoNet { uint8_t ssid[32]; uint8_t ssidLen; uint8_t pmk[32]; };
    AutoNet autoNets[4] = {};                  // MtkAutoNetworks: WPA2 networks the fallback may join, PMK only
    uint8_t nAutoNets = 0;
    bool autoAllowed() const { return nAutoOpenSsids + nAutoNets > 0; }
    uint32_t cmNextAt = 0, cmFails = 0, cmLastScanAt = 0, wantMissingSince = 0, cmRuns = 0, cmLastPickAt = 0, linkUpAt = 0;
    uint8_t cmLastBssid[6] = {};
    bool cmKick = false, switchPending = false, disconnectPending = false, rejoinPending = false;
    bool onFallback = false;                   // the current join is the open fallback, not the wanted network
    // the RX path only flags a deauth / disassoc; the tick tears the link down
    bool deauthPending = false;
    uint16_t deauthPendingReason = 0;
    // v2 front-end callbacks (the v1 table lives in fe)
    void (*feScanDone)(void *ctx, int status, uint32_t count) = nullptr;
    void (*feJoinResult)(void *ctx, int result, const uint8_t bssid[6]) = nullptr;

    // M7 O5.2c WPA3-Personal / PMF (MtkWpa3.cpp). Secrets: wantSaePw, sae, saePmk, igtk, curGtk; none is logged or published
    bool saeArg = false;                       // boot-arg mtksae=1
    bool wantSae = false, wantSaeNoPsk = false;
    uint8_t wantSaePw[64] = {}, wantSaePwLen = 0;
    uint8_t tgtAkm = 2;                        // AKM suite type of this join: 2 PSK, 8 SAE
    bool tgtMfp = false, tgtMfpr = false, tgtH2e = false;
    uint8_t tgtRsnxe[258] = {};                // the AP's RSNX element (beacon), any length (R1 H2), for the message 3 check
    uint16_t tgtRsnxeLen = 0;
    mtk_sae sae = {};
    uint8_t saePmk[32] = {};
    bool saeConfirmSent = false;
    struct AuthEvt { uint16_t len; uint8_t f[512]; };
    AuthEvt saeQ[4];
    uint8_t saeQHead = 0, saeQTail = 0;
    uint32_t saeCommits = 0, saeConfirms = 0, saeOk = 0, saeFails = 0, saeTokens = 0, saeQDropped = 0, saeLastStatus = 0;
    uint32_t pmfSpoofDrop = 0;                 // R1 K2: management frames with our BSSID in A3 from another transmitter
    uint32_t saeIgnored = 0, saeBadCommits = 0, saeBadConfirms = 0, saeAlgIgnored = 0, saeSync = 0, saeDeadlineHits = 0, saeRxBad = 0;   // R1 H4/H5/M4
    uint8_t tdSsid[32] = {}, tdSsidLen = 0;   // R1 H6: the network whose AP sent transition disable (WPA3 only from then on)
    uint32_t tdSeen = 0, tdApplied = 0;
    // R1 M1: replay counter of protected individually addressed management frames (802.11-2020 12.5.3.4.4), reset with the PTK
    uint64_t rxPnMgmt = 0;
    bool pmfPnOn = true;                       // boot-arg mtkpmfpn=0: no check (A/B only)
    uint32_t pmfPnOk = 0, pmfPnReplay = 0, pmfPnMissing = 0;
    uint32_t saqReplyDropped = 0;
    uint32_t joinKeyRefused = 0;               // R1 K1: joins stopped by mtk_join_keys_ok (would have been PSK without a PMK)
    // PMF: the IGTK (software BIP check of broadcast deauth / disassoc, and the firmware copy as Linux mt7925 does it)
    bool igtkSet = false, pendingIgtkSet = false;
    uint8_t igtk[16] = {}, igtkId = 0, pendingIgtk[16] = {}, pendingIgtkId = 0, curGtk[16] = {};
    bool curGtkSet = false;
    uint64_t igtkIpn = 0, pendingIgtkIpn = 0;
    int igtkFwRc = 0;
    // SA Query (802.11-2020 11.13): answer the AP's requests; probe the AP after an unprotected deauth / disassoc
    bool saqActive = false, saqSendPending = false;
    mtk_saq_replies saqReplyQ = {};            // R1 N6: the AP's requests to answer (FIFO, was one slot)
    mtk_saq_ids saqIds = {};                   // R1 N6: ids of our requests, a fresh one per retry
    uint32_t saqStartedAt = 0, saqLastTx = 0;
    uint32_t saqRx = 0, saqReplies = 0, saqProbes = 0, saqTimeouts = 0, pmfUnprotDrop = 0, bipOk = 0, bipBad = 0,
             bipReplay = 0;

    // W2 WPA2-PSK
    mtk_supp supp = {};
    bool suppActive = false, ptkInstalled = false;
    uint8_t secCipher = 0;                     // BSS_INFO_SEC cipher: 0 open, 4 CCMP
    uint8_t gtkId = 0;
    // keys the supplicant handed over; installed from the tick once the last EAPOL frame has left (secInstallService)
    bool pendingTkSet = false, pendingGtkSet = false;
    uint8_t pendingTk[16] = {}, pendingGtk[32] = {}, pendingGtkLen = 0, pendingGtkId = 0, pendingGtkRsc[8] = {};
    int32_t eapolSlot = -1;                    // TX slot of the last EAPOL frame we sent, -1 = freed
    uint32_t eapolSentAt = 0, secInstalls = 0, secInstallFails = 0;
    // CCMP replay counters (mt76_check_ccmp_pn): 0-7 pairwise by TID, 8-15 group by TID; reset on key install
    uint64_t rxPn[16] = {};
    uint32_t rxPnReplays = 0;
    uint32_t rxNoPn = 0, rxIcvErr = 0, rxCipherMismatch = 0, rxUnprotDrop = 0, rxTransDrop = 0, rxPortDrop = 0,
             rxEapol = 0, txEapolCount = 0, txPortDrop = 0, eapolQDropped = 0;
    struct EapolEvt { uint16_t len; uint8_t f[MTK_EAPOL_MAX]; };
    EapolEvt eapolQ[4];
    uint8_t eapolQHead = 0, eapolQTail = 0;

    // W6 data path; the network interface belongs to the front end (fe, set through the ops table)
    IOWorkLoop *workLoop = nullptr;
    IOTimerEventSource *timer = nullptr;
    bool pmJoined = false, quiesced = false;   // power plane membership (systemWillShutdown), quiesce done once
    // attach recovery and the link supervisor (MtkSuper.c)
    uint32_t attachRecover = 0, attachFlr = 0, flrUnsupported = 0;
    mtk_super super = {};
    uint32_t stallReloadFails = 0, stallLastReloadMs = 0;
    bool stallFreezeRx = false;                // debug (kMtkUcStallTest): ignore the Rx ring so the supervisor trips
    IOService *frontEnd = nullptr;             // WTLWirelessEth child, created by startFrontEnd()
    mtk_fe_callbacks fe = {};                  // all null while no front end is registered
    // 0.10.0: front-end selection (MtkFrontEnd / boot-arg mtkfe). With "native" the core publishes itself and waits for
    // WTLWirelessNative to register; if it declines or stays away, the Ethernet front end starts (frontEndService)
    bool feNativeWanted = false, feDeclined = false, feFallbackDone = false, feClaimed = false;   // feClaimed: MTK_CORE_FE_CLAIM seen
    uint32_t feWantedAt = 0, feMode = MTK_FE_ETHERNET, feModeFlags = 0;
    thread_call_t feFallbackCall = nullptr;
    bool ifEnabled = false, linkReported = false, rxQueued = false, txStalled = false;
    uint8_t dataRate = 0;                      // MtkDataRate: 0 = firmware rate control (HT/VHT), 18-25 = fixed legacy rate
    uint32_t rxCtrl = 0;                       // DMA ctrl word of the last rxPoll
    uint32_t ticks = 0, lastTxTick = 0, rejoinAt = 0;
    bool txBusy[1024] = {};                    // 0.11.2: Tx data ring 1024 (was 256)
    uint32_t txBusyAt[1024] = {};
    uint32_t txPackets = 0, txStall = 0, txDrop = 0, txRingFull = 0, txFreeEvents = 0, txFreed = 0,
             txFreeBadVer = 0, txLostFree = 0, txFailed = 0;
    uint32_t rxPackets = 0, rxBad = 0, rxPartial = 0, rxTrans = 0, rxNonSnap = 0, rxProtected = 0,
             rxOwn = 0, rxDropped = 0;
    // translated (802.3) frames: subframes of one A-MSDU wait here, linked by nextpkt, until the last one
    mbuf_t amsduHead = nullptr, amsduTail = nullptr;
    int amsduTid = -1, amsduPnSlot = -1;
    uint16_t amsduSeq = 0;
    uint64_t amsduPn = 0;
    uint32_t amsduAt = 0, amsduCount = 0;
    uint32_t rxTransOk = 0, rxTransUndec = 0, rxTransAmsdu = 0, rxTransNoG4 = 0, rxTransLast = 0;
    uint32_t deauths = 0, lastDeauth = 0, rejoins = 0, keepalives = 0;
    uint32_t rxTypes[32] = {};
    bool rxDropOn = false;                     // boot-arg mtkrxdrop=1: count and sample the frames rxFrame drops (AWDL phase 0)
    mtk_rxdrop rxDrop = {};
    uint32_t txInFlight = 0, txInFlightPeak = 0, txCapped = 0, txQueued = 0;
    bool w6Pass = false;

    // W8 HT/VHT: the AP's capabilities from its beacon, and what the association settled on
    bool htOn = true;                          // MtkHt in Info.plist
    uint8_t maxBw = 2;                         // MtkMaxBw: 0 = 20, 1 = 40, 2 = 80 MHz
    bool apHt = false, apVht = false, htActive = false, vhtActive = false;
    uint16_t apHtCap = 0;
    uint8_t apAmpdu = 0, apRxMcs[10] = {}, apHtOp = 0;
    uint32_t apVhtCap = 0;
    uint16_t apVhtRx = 0xffff, apVhtTx = 0xffff;
    uint8_t chBw = 0, chCenter = 0, apNss = 1;  // bw: 0 = 20, 1 = 40, 2 = 80 MHz (CMD_CBW_*)
    // Z1b HE (MtkHe.h), all behind boot-arg mtkhe (0 = off: none of this is touched and the join is what it was)
    uint32_t heArg = MTK_HE_OFF;               // mtkhe: 0 off, 1 HE + 11ax capability bit, 2 HE joins only
    bool he24 = false;                         // mtkhe24=1: HE on 2.4 GHz too (5 GHz only by default)
    uint8_t fwHe = MTK_HE_FW_UNKNOWN;          // MT_NIC_CAP_PHY byte 11 from the firmware, 0xff not reported
    uint8_t fwPhyCap[13] = {}, fwPhyCapLen = 0;
    bool heBlocked = false;                    // the firmware refused an HE record: no HE joins until the next start
    bool apHe = false, heActive = false, joinHePass = false;
    mtk_he_ap apHeInfo = {};
    // M7 O5.2a 160 MHz (MtkHe160.h), all behind boot-arg mtk160 (0 = off: none of this is reached)
    uint32_t he160Arg = 0;                     // mtk160: 1 = offer 160 MHz to an HE AP that operates at 160 MHz
    uint8_t ap160W = 0, ap160C80 = 0, ap160C160 = 0;   // the target's operating width (MTK_OPW_*) and centers
    int he160Why = MTK_160_OFF;                // mtk_he160_decide for the target
    bool join160Pass = false, he160Active = false;
    uint32_t he160UpAt = 0;                    // ticks of joinUp of the 160 MHz link
    volatile uint8_t he160BcnEvent = 0;        // set on the RX path: 1 CSA, 2 the beacon left 160 MHz / changed primary
    uint8_t he160CsaCh = 0, he160CsaCount = 0, he160CsaClass = 0;   // class: the ECSA operating class (0 = plain CSA)
    mtk_he160_fb he160Fb = {};
    uint32_t he160Joins = 0, he160JoinOk = 0, he160AssocFallback = 0, he160CsaSeen = 0;
    uint32_t heJoinOk = 0, heJoinFallback = 0, heMcuErr = 0, heMcuLast = 0;
    uint32_t addbaDeclined = 0, rxAmsdu = 0;

    // 0.6.1 TX diagnostics: sampled TX status (rate, power, tries) and TX-free attempt counts
    uint32_t txsRecords = 0, txsAckErr = 0, txsCountSum = 0, txsSampleSeq = 0;
    uint32_t txsSampleMask = 63;               // M7 PMF part C: boot-arg mtktxsamp (MtkBaPmf.h mtk_txs_mask)
    uint32_t awdlTxsOk = 0, awdlTxsErr = 0, awdlTxsCnt = 0, awdlTxsReq = 0;
    uint32_t txsMode[16] = {}, txsMcs[16] = {}, txsNss[4] = {}, txsBw[4] = {};
    int32_t txsPwrSum = 0;
    uint32_t txsLast[8] = {};
    uint32_t tfHeaders = 0, tfAttempts = 0, tfStatErr = 0;
    // O4 diagnostics: TX tries per sampled frame (1 / 2 / 3 / 4-7 / 8+), and the busiest second of TX / RX packets
    uint32_t txsTries[5] = {};
    uint32_t ppsPrevTx = 0, ppsPrevRx = 0, ppsPeakTx = 0, ppsPeakRx = 0;

    // W9 block ack
    bool rxBaOn = true, txBaOn = true;         // MtkRxBa / MtkTxBa in Info.plist
    bool powerOn = true;                       // MtkPower in Info.plist
    int clcResult = 0;
    MtkRxTid rxTid[8] = {};
    uint8_t txBaState = 0;                     // 0 none, 1 requested, 2 operational, 3 refused
    uint8_t txBaDialog = 0;
    uint16_t txBaSsn = 0, txBaWin = 0;
    uint32_t txBaNextTick = 0, txBaRequests = 0, baTxStatus = 0xffff, baLastRc = 0;
    uint32_t baRxSessions = 0, baTxSessions = 0, baDup = 0, baBuffered = 0, baTimeoutRelease = 0;
    uint32_t barRx = 0, delbaRx = 0;
    // M7 PMF: block ack action frames go out CCMP protected while PMF is in force (boot-arg mtkbaprot=0: as before)
    bool dbgMac = false;                       // M7 O8: boot-arg mtkdbgmac=1, full MAC addresses / SSIDs in properties (MtkPriv.h)
    mtk_macstr macStr(const uint8_t *m) const { return mtk_macs(m, dbgMac ? 1 : 0); }
    bool baProtOn = true;
    uint8_t rxBaDialog[8] = {};                // dialog token of the running RX session per TID (repeat detection)
    mtk_ba_stats baSt = {};                    // MtkW9BaPmf
    // block-ack action frames wait here for tick(): firmware commands never run inside the RX path
    struct BaEvt { uint8_t f[40]; uint32_t len; };
    BaEvt baQ[8];
    uint8_t baQHead = 0, baQTail = 0;
    uint32_t baQDropped = 0;
    uint32_t txInflightMax = 32;               // txCapNoBa, or txCapBa while a TX block-ack session is up
    uint32_t txCapBa = 128, txCapNoBa = 32;    // 0.11.3: settable live (kMtkUcTune); 0.11.2's 512 / 64 was slower
    uint32_t txsDelaySum = 0, txsLastSeq = 0, txsSeqSpan = 0;
};

#endif
