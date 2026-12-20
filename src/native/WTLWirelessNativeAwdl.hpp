// <wtl> project: wtlwireless | file: src/native/WTLWirelessNativeAwdl.hpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// WTLWirelessNativeAwdl: the awdl0 interface (Skywalk role 6, "AirLink"), a subclass of the Family's IO80211AWDLProtocol
// (IO80211VirtualInterface plus 63 pure get/set handlers for the AWDL ioctls). Phase 1 of the AWDL bring-up: the interface
// exists, registers its pool and queues and gets a BSD name ("awdl0"), but carries no radio traffic: every submitted packet
// is completed and dropped, every AWDL request is answered "unsupported" (awdl_stubs.inc). IO80211AWDLPeerManager inside the
// Family (created by IO80211VirtualInterface::start for role 6) owns peers, election and the action-frame TLVs; what remains
// for the driver is kept in abi/25G342/IO80211AWDLProtocol.h.
//
// Created from the controller only when the awdl option is on (MtkNativeAwdl property or boot-arg mtknativeawdl=1) and
// wifip2pd asks for it (APPLE80211_IOC_VIRTUAL_IF_CREATE, role 6). Off by default: one change per reboot.
//
// Shape taken from WTLWirelessNativeIf (pool + queues + registration) and Apple's AppleBCMWLANProximityInterface::start
// (kcabi dump of 25G342); the slot numbers of the headers are in abi/<build>/IO80211AWDLProtocol.h.
#pragma once
#include "IO80211AWDLProtocol.h"
#include "IO80211WorkQueue.h"
#include "MtkAbiCompat.h"
#include "MtkAwdl.h"
#include "MtkCoreApi.h"
#include "skywalk_min.h"
#include <IOKit/IOLocks.h>
#include <IOKit/IOTimerEventSource.h>

class WTLWirelessNative;
class IO80211BufferPool;

class WTLWirelessNativeAwdl : public IO80211AWDLProtocol {
    OSDeclareDefaultStructors(WTLWirelessNativeAwdl)

public:
    static const uint32_t kNumTx = 4;        // the Family's interface accessors address four Tx submission queues (ACs 0..3)
    static const uint32_t kRole = 6;         // IO80211VirtualInterfaceRole "AirLink"

    // alloc, IO80211VirtualInterface::init(controller, address, role, "awdl"), attach(controller). Not started yet.
    static WTLWirelessNativeAwdl *withController(WTLWirelessNative *controller, const uint8_t mac[6]);
    // IO80211VirtualInterface::start (creates the AWDL peer manager), pool + queues, registerEthernetInterface
    bool startWithInfo(WTLWirelessNative *controller, IOSkywalkEthernetInterface::RegistrationInfo *info);
    // the name the BSD layer gave the interface ("awdl0"), empty before registration
    const char *bsdName();

    void free() override;
    void stop(IOService *provider) override;
    bool willTerminate(IOService *provider, IOOptionBits options) override;
    void setInterfaceEnable(bool on) override;
    IOReturn enable(uint32_t options) override;
    IOReturn disable(uint32_t options) override;
    const char *getBSDNamePrefix() override;
    uint32_t getBSDUnitNumber() override;
    uint32_t getHardwareAssists() override;

    // accessors the Family calls on its interface (IO80211SkywalkInterface slots 419..439)
    CCLogStream *getLogger() const override;
    IO80211Controller *getController() override;
    uint32_t getTxQueueDepth() override;
    uint32_t getRxQueueCapacity() override;
    IOSkywalkPacketQueue *getMultiCastQueue() override;
    uint16_t getTxHeadroom() override;
    IOSkywalkRxCompletionQueue *getRxCompQueue() override;
    IOSkywalkTxCompletionQueue *getTxCompQueue() override;
    IOSkywalkTxSubmissionQueue *getTxSubQueue(apple80211_wme_ac ac) override;
    IOSkywalkPacketBufferPool *getTxPacketPool() override;
    IOSkywalkPacketBufferPool *getRxPacketPool() override;
    IOReturn enableDatapath() override;
    IOReturn disableDatapath() override;
    uint8_t getNumTxQueues() override;

    // Tx submission dequeue (work queue): phase 1 drops everything and completes it on the next tick
    uint32_t submitPackets(IOSkywalkPacket *const *packets, uint32_t count);
    static void tick(OSObject *owner, IOTimerEventSource *);
    bool datapathUp() const { return __atomic_load_n(&dpEnabled, __ATOMIC_RELAXED); }   // Z1b3: wclReady mode 2 waits while true

#define MTK_AWDL_DECLS
#include "awdl_stubs.inc"
#undef MTK_AWDL_DECLS

private:
    struct AwdlRxFrame { uint64_t rxUs; uint32_t len; int8_t rssi; uint8_t bytes[1536]; };
    struct AwdlDataFrame { uint32_t len; uint8_t bytes[1600]; };
    struct AwdlScratch {
        AwdlRxFrame rxAf;
        AwdlDataFrame rxData;
        uint8_t snapBuf[16 + 1500];
        uint8_t txBuf[MTK_AWDL_HDR_LEN + 16 + 1500];
        uint8_t bodyBuf[16 + MTK_AWDL_SYNC_TLVS_LEN + MTK_AWDL_MAX_TEMPLATE];
        uint8_t afBuf[MTK_AWDL_HDR_LEN + 16 + MTK_AWDL_SYNC_TLVS_LEN + MTK_AWDL_MAX_TEMPLATE];
        uint8_t autoMifBuf[MTK_AWDL_MAX_TEMPLATE];
    };
    // Panic 2026-12-04 09:02 (restart with AWDL up): the tick kept handing received AFs to IO80211AWDLPeerManager while
    // IO80211 tore the interface down -> sendToBpfTap -> IOSkywalkPacket::getDataVirtualAddress on a NULL buffer.
    // A priority power-off/restart notification stops the tick and the radio before the power-tree shutdown.
    IONotifier *pmNotifier = nullptr;
    volatile bool shuttingDown = false;
    static IOReturn pmHandler(void *target, void *refCon, UInt32 type, IOService *provider, void *arg, vm_size_t size);
    void dropRxRings();
    // MtkAwdlGuard.h: AF hand-off guard (boot-arg mtkawdlguard, default 1)
    bool guardOn = true, guardVerified = false, guardTraced = false;
    const void *monAcquireFn = nullptr;   // IOSkywalkPacket::acquireWithPacketHandle once fingerprinted (packet class check)
    volatile bool stopping = false;   // stop()/willTerminate: no tick, no hand-off
    bool ifDisabledSeen = false;      // setInterfaceEnable(false) since the last enable
    void stopTick();
    uint32_t rxAfGuardDrop = 0;
    void verifyGuard();
    bool afHandOffSafe(IO80211PeerManager *pm);
    // Track G panic fix (MtkAwdlGuard.h): the BPF monitor packet gets a buffer before IO80211 can copy an AF into it.
    // boot-arg mtkawdlmonprep: 0 old behaviour, 1 prepare (default, guard verified only), 2 drop the AF instead
    uint32_t monPrepMode = 1;
    bool bpfLockVerified = false;
    uint32_t monPrepared = 0, monPrepFail = 0, rxAfNoBufDrop = 0, rxAfBadOuiDrop = 0, rxAfTooBigDrop = 0;
    uint32_t bpfProbeLeft = 0, bpfProbeSent = 0, bpfProbeSkipped = 0;   // boot-arg mtkawdlbpfprobe=N (test only)
    uint64_t bpfProbeLastUs = 0;
    bool monitorEnsureReady(uint32_t len);
    void bpfProbe(IO80211PeerManager *pm, IO80211BufferPool *mpool);
    struct AwdlTxQ { uint64_t us; uint32_t len; uint8_t bytes[MTK_AWDL_HDR_LEN + 16 + 1500]; };
    static const uint32_t kAwdlTxQ = 32;
    static const uint64_t kAwdlTxQMaxAgeUs = 1500000;
    AwdlTxQ *txQ = nullptr;
    uint32_t txQHead = 0, txQTail = 0;
    uint32_t txDataQueued = 0, txDataExpired = 0, txDataQFull = 0, txAutoMifSkipped = 0;
    uint32_t txExpireWhy[5] = {}, txWaitWhy[5] = {};
    uint32_t txRawFail[9] = {};
    uint32_t rxAmsdu = 0, rxAmsduSub = 0, rxAmsduBad = 0, rxDataBad = 0, rxDataRingFull = 0;
    uint32_t rxDataIgn = 0, rxDataAllocFail = 0, rxDataEnqFail = 0, rxDataMaxLen = 0;
    uint32_t rxDataIgnLastLen = 0, rxDataIgnLastB0 = 0, rxDataIgnLastB1 = 0;
    uint16_t rxDataIgnLastFc = 0;
    uint8_t rxDataIgnLastWhy = 0;
    uint32_t rxRfc1042 = 0, rxRfcLastLen = 0, rxRfcLastP8 = 0, rxRfcLastP12 = 0;
    uint16_t rxRfcLastEt = 0, rxRfcLastDst = 0, rxRfcLastSrc = 0;
    void pushRxData(const uint8_t dst[6], const uint8_t src[6], const uint8_t *msdu, size_t len);   // awdl_tx_raw refusals by -rc (MtkCoreApi.h), all frame kinds   // mtk_awdl_tx_block_reason at expiry / per tick with data waiting
    bool sendDataNow(const uint8_t *frame, uint32_t len);
    void flushTxQ(uint64_t nowUs);
    struct AwdlTxArg { const uint8_t *frame; uint32_t len; uint8_t subtype; uint16_t channel; uint32_t rocMs; int rc; };
    static const uint32_t kAwdlRxRing = 32;
    static const uint32_t kAwdlDataRing = 128;   // A-MSDU bursts

    bool createPoolAndQueues();
    void destroyPoolAndQueues();
    void completeTx();
    void drainRxAf();
    void drainRxData();
    void serviceAwdlSched();
    void serviceAwdlCache();
    void noteCacheWant(const uint8_t mac[6]);
    void queueCacheInd(const uint8_t mac[6], uint8_t op);
    void bindAwdlRadio(bool on);
    static void cbAwdlRx(void *ctx, const uint8_t *frame, uint32_t len, int8_t rssi);
    static IOReturn gatedBindRadio(OSObject *owner, void *on, void *, void *, void *);
    static IOReturn gatedTxRaw(OSObject *owner, void *arg, void *, void *, void *);
    static IOReturn gatedRoc(OSObject *owner, void *arg, void *, void *, void *);

    WTLWirelessNative *ctl = nullptr;            // not retained: the controller owns the interface's lifetime
    const mtk_core_ops_v7 *ops7 = nullptr;
    void *core = nullptr;
    IOWorkLoop *coreLoop = nullptr;
    IOLock *rxLock = nullptr;
    AwdlRxFrame *rxRing = nullptr;
    AwdlDataFrame *rxDataRing = nullptr;
    AwdlScratch *scratch = nullptr;
    uint32_t rxHead = 0, rxTail = 0;
    uint32_t rxDataHead = 0, rxDataTail = 0;
    bool radioBound = false;
    uint32_t rxAfCount = 0, rxAfDelivered = 0, rxAfDropped = 0, rxDataCount = 0, rxDataDelivered = 0, rxIgnCount = 0;
    uint32_t txPsfCount = 0, txOobCount = 0, txAutoMifCount = 0, txDataSent = 0, rocCount = 0;
    uint32_t pretuneCount = 0;
    uint16_t lastPretuneCh = 0;
    // Review fixes 2026-12-09 (mtkawdlfix FIXOFF_*, MtkAwdl.h): timer wake for the pre-tune (M1, one-shot), granted-by-slot-start
    // checks (M2), ROC cap by data activity (M4a), skipped home pre-tunes (minor 10)
    uint64_t pretuneAtUs = 0;
    uint32_t pretuneWakes = 0, pretuneHomeSkips = 0, pretuneFails = 0, fastSettleChecks = 0;
    uint64_t lastDataUs = 0;
    uint32_t lastDataSig = 0, rocCapIdle = 0;
    bool firstRxAfTraced = false, firstTxPsfTraced = false, firstTxOobTraced = false, firstRxDataTraced = false, firstTxDataTraced = false;
    uint16_t autoMifLen = 0, autoMifCh = 0;
    uint8_t autoMifDst[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    uint64_t lastAutoMifUs = 0;
    uint64_t lastAw0MsgUs = 0;
    uint64_t nextAwUs = 0;          // next AW boundary from the raster (timer target)
    uint64_t lastStatsUs = 0;
    uint32_t rxSyncUsed = 0, rxNoSync = 0;
    uint32_t rxAgeUsed = 0, rxAgeNone = 0, rxAgeLast = 0, tsf32Fed = 0;   // K3 (mtkawdlfix 0x80000)
    void publishAwdlStats(uint64_t nowUs);
    uint32_t autoMifSetCount = 0;
    bool chanSeqTraced = false;
    uint16_t dataSeqNum = 0;
    IOWorkLoop *queued = nullptr;                // the work queue the event sources were added to (retained)
    IOSkywalkPacketBufferPool *pool = nullptr;
    IOSkywalkTxSubmissionQueue *txSub[kNumTx] = {};
    IOSkywalkTxCompletionQueue *txComp = nullptr;
    IOSkywalkRxCompletionQueue *rxComp = nullptr;
    IOSkywalkRxSubmissionQueue *rxSub = nullptr; // created, not registered (as the infrastructure interface)
    IOTimerEventSource *dpTimer = nullptr;
    IOSkywalkPacket *pendingTx[256] = {};
    uint32_t pendingCount = 0;
    uint16_t headroom = 0;
    bool dpEnabled = false;
    uint32_t txDropped = 0, txCompleted = 0;
    uint8_t curMac[6] = {};
    char nameBuf[16] = {};
    struct mtk_awdl engine = {};
    uint32_t presenceMode = 0;
    uint32_t syncState = 0;
    uint32_t electionId = 0;
    uint32_t electionMetric = 60;
    uint8_t chanSeqBlob[396] = {};
    uint32_t chanSeqBlobLen = 0;
    uint8_t electionParamsBlob[0x24] = {};
    uint32_t afTxMode = 0;
    uint16_t awSeqNum = 0;
    uint32_t lastAwIdx = 0;
    uint32_t awStartPosted = 0;
    static const uint32_t kCacheInd = 8;
    struct { uint8_t mac[6]; uint8_t op; } cacheInd[kCacheInd] = {};
    uint32_t cacheIndHead = 0, cacheIndTail = 0;
    uint8_t cacheWantMac[6] = {};
    bool cacheWant = false;
    uint64_t cacheReqUs = 0;
    uint32_t cacheReqs = 0, cacheReqFail = 0, cacheIndPosted = 0, lastCacheOp = 0;
};
