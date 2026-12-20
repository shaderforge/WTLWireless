// <wtl> project: wtlwireless | file: src/native/WTLWirelessNativeAwdl.cpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// Phase 1 awdl0 virtual interface (no radio traffic yet): subclasses IO80211AWDLProtocol so the Family instantiates
// IO80211AWDLPeerManager, registers Skywalk queues + BSD interface "awdl0", completes/drops Tx packets cleanly, and
// traces every AWDL ioctl via nativeCall('A', slot).
#include "WTLWirelessNativeAwdl.hpp"
#include "WTLWirelessNative.hpp"
#include "MtkNativeTrace.hpp"
#include "MtkAwdlGuard.h"
#include <IOKit/IOLib.h>
#include <kern/clock.h>
#include <pexpert/pexpert.h>
#include <IOKit/IOMessage.h>
#include <IOKit/pwr_mgt/RootDomain.h>
#include <net/ethernet.h>
#include <string.h>

// Exported IO80211Family symbols verified against 25G332/25G342 BootKernelExtensions.kc
class IO80211BufferPool;
class IO80211Buffer;

extern "C" {
    IO80211PeerManager *io80211IfGetPeerManager(IO80211SkywalkInterface *vif)
        __asm__("__ZN23IO80211SkywalkInterface14getPeerManagerEv");
    IO80211BufferPool *io80211VifGetMgmtPool(IO80211VirtualInterface *vif)
        __asm__("__ZN23IO80211VirtualInterface16getMgmtFramePoolEv");
    IOReturn io80211VifBpfTapInput(IO80211VirtualInterface *vif, IO80211Buffer *buf, uint32_t dir, void *meta, unsigned long metaLen)
        __asm__("__ZN23IO80211VirtualInterface11bpfTapInputEP13IO80211BufferjPvm");
    bool io80211VifCachePeer(IO80211VirtualInterface *vif, struct ether_addr *ea, uint32_t *cached)
        __asm__("__ZN23IO80211VirtualInterface9cachePeerEP10ether_addrPj");
    IOReturn io80211AwdlActionFrameInput(IO80211PeerManager *pm, IO80211Buffer *buf, uint32_t flags, void *meta, unsigned long metaLen)
        __asm__("__ZN22IO80211AWDLPeerManager16actionFrameInputEP13IO80211BufferjPvm");
    // code only read (fingerprints of the offsets MtkAwdlGuard.h relies on), never called through these names
    void mtkSymGetDataVA(void) __asm__("__ZNK15IOSkywalkPacket21getDataVirtualAddressEv");
    void mtkSymSendToBpfTap(void) __asm__("__ZN23IO80211VirtualInterface12sendToBpfTapEP13IO80211BufferjPvm");
    void mtkSymPmInit(void) __asm__("__ZN18IO80211PeerManager17initWithInterfaceEP23IO80211VirtualInterfaceP23IO80211SkywalkInterface");
    void mtkSymGetPm(void) __asm__("__ZN23IO80211SkywalkInterface14getPeerManagerEv");
    void mtkSymPktAcquire(void) __asm__("__ZN15IOSkywalkPacket23acquireWithPacketHandleEyj");
    void mtkSymPktNBufs(void) __asm__("__ZNK15IOSkywalkPacket20getPacketBufferCountEv");
}

namespace {
// Verified vtable offsets on 25G332/25G342 (must dispatch virtually: getMgmtFramePool() returns
// IO80211MallocBufferPool -> IO80211MallocBuffer, which overrides writeBytes/setLength/getCapacity/returnBuffer).
inline IO80211Buffer *poolGetBuffer(IO80211BufferPool *p) {
    using Fn = IO80211Buffer *(*)(IO80211BufferPool *);
    return (*(Fn *)(*(uintptr_t *)p + 0x118))(p);
}
inline void bufReturnBuffer(IO80211Buffer *b) {
    using Fn = void (*)(IO80211Buffer *);
    (*(Fn *)(*(uintptr_t *)b + 0x118))(b);
}
inline void bufSetLength(IO80211Buffer *b, unsigned long len) {
    using Fn = void (*)(IO80211Buffer *, unsigned long);
    (*(Fn *)(*(uintptr_t *)b + 0x138))(b, len);
}
inline unsigned long bufCapacity(IO80211Buffer *b) {
    using Fn = unsigned long (*)(IO80211Buffer *);
    return (*(Fn *)(*(uintptr_t *)b + 0x140))(b);
}
inline bool bufWriteBytes(IO80211Buffer *b, unsigned long off, const void *src, unsigned long len) {
    using Fn = bool (*)(IO80211Buffer *, unsigned long, const void *, unsigned long);
    return (*(Fn *)(*(uintptr_t *)b + 0x178))(b, off, src, len);
}
} // namespace

#define super IO80211AWDLProtocol
OSDefineMetaClassAndStructors(WTLWirelessNativeAwdl, IO80211AWDLProtocol)

namespace {
const uint32_t kTxCapacity = 0x100;
const uint32_t kRxCapacity = 0x100;
const uint32_t kPoolPackets = 0x400;
const uint32_t kPoolBufferSize = 0x800;
const uint32_t kTickMs = 4;

uint32_t awdlTxSubmissionAction(OSObject *owner, IOSkywalkTxSubmissionQueue *, IOSkywalkPacket *const *packets, uint32_t count, void *) {
    return ((WTLWirelessNativeAwdl *)owner)->submitPackets(packets, count);
}
uint32_t awdlRxSubmissionAction(OSObject *, IOSkywalkRxSubmissionQueue *, IOSkywalkPacket *const *, uint32_t, void *) { return 0; }
uint32_t awdlTxCompletionAction(OSObject *, IOSkywalkTxCompletionQueue *, IOSkywalkPacket **, uint32_t, void *) { return 0; }
uint32_t awdlRxCompletionAction(OSObject *, IOSkywalkRxCompletionQueue *, IOSkywalkPacket **, uint32_t, void *) { return 0; }

// Review H2: the AWDL requests with an embedded payload pointer (SYNC_FRAME_TEMPLATE 0x97, OOB_REQUEST 0x95,
// OOB_AUTO_REQUEST 0xe1) have no entry in IO80211's external set table (gSetHandlerTable, 25G332/25G342); only
// IO80211AWDLPeerManager sends them through apple80211RouteInternal, with kernel memory. 0x97 stays in
// awdlCommandAllowed because the internal route asks isCommandProhibited too. A pointer below the kernel map is refused.
inline bool kernelPtr(const void *p) { return (uintptr_t)p >= 0xffffff8000000000ull; }

template <typename T>
inline T &field(IOSkywalkEthernetInterface::RegistrationInfo *info, size_t off) { return *(T *)((uint8_t *)info + off); }
inline void rel(OSObject *o) { if (o) o->release(); }

// Build a complete 802.11 AWDL Action frame, prepending the 16-byte AWDL Action Header
// (7f 00 17 f2 08 10 <subtype> 00 <phy_tx_time> <target_tx_time>) whenever the template
// from IO80211AWDLPeerManager contains raw TLVs (e.g. starting with 0x18 Election Params).
int buildAwdlActionWithHdr(struct mtk_awdl *eng, const uint8_t dst[6], uint8_t subtype, uint64_t nowUs,
                           const uint8_t *payload, size_t payloadLen,
                           uint8_t *bodyBuf, size_t bodyCap, uint8_t *out, size_t outCap) {
    if (!eng || !dst || !payload || payloadLen == 0 || !bodyBuf || !out) return -1;
    uint32_t tsf32 = (uint32_t)mtk_awdl_effective_tsf(eng, nowUs);
    size_t bodyLen = 0;
    if (payloadLen >= 16u && payload[0] == 0x7fu && payload[1] == 0x00u && payload[2] == 0x17u &&
        payload[3] == 0xf2u && payload[4] == 0x08u) {
        if (payloadLen > bodyCap) return -1;
        int body = -1;
        if (eng->fix_mask & MTK_AWDL_FIX_PREFIX)
            body = mtk_awdl_copy_with_caps_ex(payload + 16, payloadLen - 16u, bodyBuf + 16, bodyCap - 16u, eng->fix_mask);
        if (body < 0) {
            memcpy(bodyBuf, payload, payloadLen);
            bodyLen = payloadLen;
        } else {
            memcpy(bodyBuf, payload, 16);
            bodyLen = 16u + (size_t)body;
        }
        memcpy(bodyBuf + 8, &tsf32, 4);
        memcpy(bodyBuf + 12, &tsf32, 4);
    } else {
        if (16u + payloadLen > bodyCap) return -1;
        bodyBuf[0] = 0x7fu;
        bodyBuf[1] = 0x00u; bodyBuf[2] = 0x17u; bodyBuf[3] = 0xf2u;
        bodyBuf[4] = 0x08u; // AWDL
        bodyBuf[5] = 0x10u; // v1.0
        bodyBuf[6] = subtype;
        bodyBuf[7] = 0x00u;
        memcpy(bodyBuf + 8, &tsf32, 4);
        memcpy(bodyBuf + 12, &tsf32, 4);
        size_t pre = 0;
        // The family's template starts with TLV 6; on air Apple frames carry TLV 4 (sync), 5 (election) and
        // 18 (channel sequence) first, which Apple's firmware adds (capture R1, docs/awdl-reference.md).
        if ((eng->fix_mask & MTK_AWDL_FIX_PREFIX) && !mtk_awdl_tlvs_have_sync(payload, payloadLen) &&
            16u + MTK_AWDL_SYNC_TLVS_LEN + payloadLen <= bodyCap) {
            int n = mtk_awdl_build_sync_tlvs(eng, nowUs, bodyBuf + 16, bodyCap - 16u);
            if (n > 0) pre = (size_t)n;
        }
        int body = -1;
        if (eng->fix_mask & MTK_AWDL_FIX_PREFIX)
            body = mtk_awdl_copy_with_caps_ex(payload, payloadLen, bodyBuf + 16 + pre, bodyCap - 16u - pre, eng->fix_mask);
        if (body < 0) {
            memcpy(bodyBuf + 16 + pre, payload, payloadLen);
            body = (int)payloadLen;
        }
        bodyLen = 16u + pre + (size_t)body;
    }
    return mtk_awdl_build_action_frame(eng, dst, bodyBuf, bodyLen, out, outCap);
}
} // namespace

// ---- creation and start --------------------------------------------------------------------------------------------------

WTLWirelessNativeAwdl *WTLWirelessNativeAwdl::withController(WTLWirelessNative *controller, const uint8_t mac[6]) {
    if (!controller || !mac) return nullptr;
    WTLWirelessNativeAwdl *a = OSTypeAlloc(WTLWirelessNativeAwdl);
    if (!a) return nullptr;
    ether_addr ea;
    memcpy(&ea, mac, 6);
    if (!a->IO80211VirtualInterface::init(controller, &ea, kRole, "awdl")) {
        a->release();
        return nullptr;
    }
    memcpy(a->curMac, mac, 6);
    mtk_awdl_init(&a->engine, mac);
    uint32_t fix = MTK_AWDL_FIX_ALL;
    PE_parse_boot_argn("mtkawdlfix", &fix, sizeof(fix));
    a->engine.fix_mask = fix & MTK_AWDL_FIX_KNOWN;   // 0x40000 / 0x80000 only when the boot-arg sets them
    static const uint16_t kDefSeq[MTK_AWDL_EAW_SLOTS] = { 44, 44, 44, 44, 0, 0, 0, 0, 44, 44, 44, 44, 0, 0, 0, 0 };
    mtk_awdl_set_chan_seq(&a->engine, kDefSeq, 44, 6);
    // Default 16-slot channel sequence blob (version=1, len=16 at +5, encoding=1 at +6, dup=0, fill=0xffff)
    a->chanSeqBlob[0] = 1;
    a->chanSeqBlob[5] = 16;
    a->chanSeqBlob[6] = 1;
    a->chanSeqBlob[8] = 0xff;
    a->chanSeqBlob[9] = 0xff;
    a->rxLock = IOLockAlloc();
    a->rxRing = (AwdlRxFrame *)IOMalloc(sizeof(AwdlRxFrame) * kAwdlRxRing);
    a->rxDataRing = (AwdlDataFrame *)IOMalloc(sizeof(AwdlDataFrame) * kAwdlDataRing);
    a->scratch = (AwdlScratch *)IOMalloc(sizeof(AwdlScratch));
    a->txQ = (AwdlTxQ *)IOMalloc(sizeof(AwdlTxQ) * kAwdlTxQ);
    if (!a->rxLock || !a->rxRing || !a->rxDataRing || !a->scratch || !a->txQ) {
        a->release();
        return nullptr;
    }
    a->ctl = controller;
    if (!a->attach(controller)) {
        a->release();
        return nullptr;
    }
    return a;
}

bool WTLWirelessNativeAwdl::createPoolAndQueues() {
    IOSkywalkPacketBufferPool::PoolOptions po;
    bzero(&po, sizeof(po));
    po.packets0 = po.packets1 = kPoolPackets;
    po.bufferSize = kPoolBufferSize;
    po.one = 1;
    po.flags = 1;
    pool = IOSkywalkPacketBufferPool::withName("WTLWirelessAwdlPool", this, 1, &po);
    nativeTrace(ctl, "awdl:pool=%s", pool ? "ok" : "null");
    if (!pool) return false;
    rxSub = IOSkywalkRxSubmissionQueue::withPool(pool, kRxCapacity, 0, 0, this, awdlRxSubmissionAction, this, 0);
    for (uint32_t i = 0; i < kNumTx; i++) {
        txSub[i] = IOSkywalkTxSubmissionQueue::withPool(pool, kTxCapacity, i, this, awdlTxSubmissionAction, this, 0);
        if (!txSub[i]) { nativeTrace(ctl, "awdl:txSub[%u]=null", i); return false; }
    }
    txComp = IOSkywalkTxCompletionQueue::withPool(pool, kTxCapacity, kNumTx, this, awdlTxCompletionAction, this, 0);
    rxComp = IOSkywalkRxCompletionQueue::withPool(pool, kRxCapacity, kNumTx + 1, this, awdlRxCompletionAction, this, 0);
    nativeTrace(ctl, "awdl:queues rxSub=%d txComp=%d rxComp=%d", rxSub != nullptr, txComp != nullptr, rxComp != nullptr);
    return rxSub && txComp && rxComp;
}

bool WTLWirelessNativeAwdl::startWithInfo(WTLWirelessNative *controller, IOSkywalkEthernetInterface::RegistrationInfo *info) {
    ctl = controller;
    ops7 = controller->coreOps7();
    core = controller->coreHandle();
    coreLoop = controller->coreLoop();
    if (coreLoop) coreLoop->retain();
    if (!info || field<uint32_t>(info, 0) != 1 || field<uint32_t>(info, 4) != 0x130) {
        nativeTrace(ctl, "awdl:bad RegistrationInfo");
        return false;
    }
    bool sup = super::start(controller);
    nativeTrace(ctl, "awdl:IO80211VirtualInterface::start=%d", sup);
    if (!sup) return false;

    IO80211WorkQueue *wq = getWorkQueue();
    nativeTrace(ctl, "awdl:getWorkQueue=%s", wq ? "ok" : "null");
    if (!wq) { super::stop(controller); return false; }

    if (!createPoolAndQueues()) { destroyPoolAndQueues(); super::stop(controller); return false; }

    IOSkywalkPacketQueue *queues[kNumTx + 2];
    uint32_t n = 0;
    for (uint32_t i = 0; i < kNumTx; i++) queues[n++] = txSub[i];
    queues[n++] = txComp;
    queues[n++] = rxComp;

    wq->retain();
    queued = wq;
    for (uint32_t i = 0; i < n; i++) {
        IOReturn r = wq->addEventSource(queues[i]);
        if (r != kIOReturnSuccess) {
            nativeTrace(ctl, "awdl:addEventSource[%u]=%x", i, r);
            destroyPoolAndQueues();
            super::stop(controller);
            return false;
        }
    }

    dpTimer = IOTimerEventSource::timerEventSource(this, tick);
    if (!dpTimer || queued->addEventSource(dpTimer) != kIOReturnSuccess) {
        nativeTrace(ctl, "awdl:timer setup failed");
        destroyPoolAndQueues();
        super::stop(controller);
        return false;
    }

    headroom = field<uint16_t>(info, 0x3c);
    field<uint32_t>(info, 0x48) -= headroom;
    field<uint32_t>(info, 0x4c) -= headroom;

    IOReturn rr = registerEthernetInterface(info, queues, n, pool, pool, 0);
    nativeTrace(ctl, "awdl:registerEthernetInterface=%x", rr);
    if (rr != kIOReturnSuccess) { destroyPoolAndQueues(); super::stop(controller); return false; }

    registerService(kIOServiceAsynchronous);
    setRunningState(false);

    const char *bn = getBSDName();
    if (bn && bn[0]) strlcpy(nameBuf, bn, sizeof(nameBuf));
    else strlcpy(nameBuf, "awdl0", sizeof(nameBuf));
    nativeTrace(ctl, "awdl:published as %s", nameBuf);

    if (!pmNotifier) pmNotifier = registerPrioritySleepWakeInterest(&WTLWirelessNativeAwdl::pmHandler, this, nullptr);
    verifyGuard();
    dpTimer->setTimeoutMS(kTickMs);
    return true;
}

// MtkAwdlGuard.h: compare the code that uses the offsets the guard reads; any mismatch leaves the guard unverified, and an
// unverified guard drops every received AF instead of handing it to IO80211 (no panic, no AWDL RX). mtkawdlguard=0: old path.
void WTLWirelessNativeAwdl::verifyGuard() {
    uint32_t g = 1;
    PE_parse_boot_argn("mtkawdlguard", &g, sizeof(g));
    guardOn = g != 0;
    const uint8_t *dva = mtk_guard_follow((const uint8_t *)(uintptr_t)&mtkSymGetDataVA);
    const uint8_t *bpf = mtk_guard_follow((const uint8_t *)(uintptr_t)&mtkSymSendToBpfTap);
    const uint8_t *pmi = mtk_guard_follow((const uint8_t *)(uintptr_t)&mtkSymPmInit);
    const uint8_t *gpm = mtk_guard_follow((const uint8_t *)(uintptr_t)&mtkSymGetPm);
    const uint8_t *acq = mtk_guard_follow((const uint8_t *)(uintptr_t)&mtkSymPktAcquire);
    const uint8_t *nbf = mtk_guard_follow((const uint8_t *)(uintptr_t)&mtkSymPktNBufs);
    const char *bad = nullptr;
    if (!dva || memcmp(dva, mtk_guard_fp_getdva, sizeof(mtk_guard_fp_getdva)) != 0) bad = "getDataVirtualAddress";
    else if (!bpf || mtk_guard_find(bpf, 0x80, mtk_guard_fp_bpftap, sizeof(mtk_guard_fp_bpftap)) < 0) bad = "sendToBpfTap";
    else if (!pmi || mtk_guard_find(pmi, 0x200, mtk_guard_fp_pminit, sizeof(mtk_guard_fp_pminit)) < 0) bad = "initWithInterface";
    else if (!gpm || memcmp(gpm, mtk_guard_fp_getpm, sizeof(mtk_guard_fp_getpm)) != 0) bad = "getPeerManager";
    else if (!acq || memcmp(acq, mtk_guard_fp_acquire, sizeof(mtk_guard_fp_acquire)) != 0) bad = "acquireWithPacketHandle";
    else if (!nbf || memcmp(nbf, mtk_guard_fp_nbufs, sizeof(mtk_guard_fp_nbufs)) != 0) bad = "getPacketBufferCount";
    guardVerified = bad == nullptr;
    monAcquireFn = guardVerified ? acq : nullptr;
    // Track G: the BPF lock (ivars+0x30) next to the monitor check; without it the monitor packet is not prepared (mode 1 then drops)
    long at = bpf ? mtk_guard_find(bpf, 0x80, mtk_guard_fp_bpftap, sizeof(mtk_guard_fp_bpftap)) : -1;
    bpfLockVerified = guardVerified && at >= 0 &&
                      mtk_guard_find(bpf + at, 0x40, mtk_guard_fp_bpflock, sizeof(mtk_guard_fp_bpflock)) >= 0;
    uint32_t mp = 1;
    if (PE_parse_boot_argn("mtkawdlmonprep", &mp, sizeof(mp)) && mp <= 2) monPrepMode = mp;
    uint32_t pr = 0;
    if (PE_parse_boot_argn("mtkawdlbpfprobe", &pr, sizeof(pr))) bpfProbeLeft = pr > 1000u ? 1000u : pr;
    setProperty("MtkAwdlMonPrepMode", (unsigned long long)monPrepMode, 32);
    if (guardVerified && !bpfLockVerified) setProperty("MtkAwdlGuardFpMiss", "sendToBpfTap lock");
    if (bad) setProperty("MtkAwdlGuardFpMiss", bad);   // which fingerprint failed (MtkAwdlGuardWhy then says "layout unverified")
    setProperty("MtkAwdlGuard", !guardOn ? "off" : (bad ? "unverified" : "verified"));
    if (!guardOn) nativeTrace(ctl, "awdl:guard off (mtkawdlguard=0)");
    else if (bad) nativeTrace(ctl, "awdl:guard UNVERIFIED (%s), received AFs are dropped", bad);
    else nativeTrace(ctl, "awdl:guard verified");
}

// Before each hand-off to IO80211: the peer manager is ours (its ivars+0x560 is the vif sendToBpfTap uses) and the BPF
// monitor packet is not disposed. An acquired packet without a buffer is the normal state (MtkAwdlGuard.h) and passes.
// false = drop the frame.
bool WTLWirelessNativeAwdl::afHandOffSafe(IO80211PeerManager *pm) {
    if (!guardOn) return true;
    const char *why = nullptr;
    if (!guardVerified) why = "layout unverified";
    else if (pm && !mtk_guard_pm_owns((const uint8_t *)pm, this)) why = "peer manager of another interface";
    else why = mtk_guard_block_reason(mtk_guard_monitor_state((const uint8_t *)this, monAcquireFn));
    if (!why) return true;
    rxAfGuardDrop++;
    if (!guardTraced) {
        guardTraced = true;
        nativeTrace(ctl, "awdl:guard %s -> AF hand-off stopped (pool refs %u)", why, pool ? (unsigned)pool->getRetainCount() : 0u);
        setProperty("MtkAwdlGuardWhy", why);
    }
    return false;
}

// Track G, Slot-4b panic 2026-12-05 14:55 (MtkAwdlGuard.h): IO80211 copies every AF it rejects (isValidAF) or drops into
// awdl0's BPF monitor packet (sendToBpfTap), and allocBpfResources never attaches that packet's buffer, so
// getDataVirtualAddress reads NULL+0x58. Attach it the way drainRxData prepares its RX packets: prepareWithQueue(NULL, 0, 0),
// under the interface's BPF lock and in the work-queue gate (as sendToBpfTap). len: the AF about to be handed over, which
// sendToBpfTap copies without a size check. false = this AF must not go to IO80211.
bool WTLWirelessNativeAwdl::monitorEnsureReady(uint32_t len) {
    if (!guardOn || !guardVerified || monPrepMode == 0) return true;   // old behaviour; an unverified guard drops in afHandOffSafe
    int st = mtk_guard_monitor_state((const uint8_t *)this, monAcquireFn);
    int act = mtk_guard_monprep_action(st, monPrepMode);
    if (act == MTK_MONPREP_PREPARE) {
        IOSkywalkPacket *mp = (IOSkywalkPacket *)mtk_guard_monitor_pkt((const uint8_t *)this);
        IOLock *lk = (IOLock *)mtk_guard_monitor_lock((const uint8_t *)this);
        IOReturn r = kIOReturnNotReady;
        if (mp && lk && bpfLockVerified) {
            IOLockLock(lk);
            if (mtk_guard_monitor_state((const uint8_t *)this, monAcquireFn) == MTK_MON_UNPREPARED) r = mp->prepareWithQueue(nullptr, 0, 0);
            IOLockUnlock(lk);
        }
        st = mtk_guard_monitor_state((const uint8_t *)this, monAcquireFn);
        if (r == kIOReturnSuccess && st == MTK_MON_READY) {
            if (monPrepared++ == 0)
                nativeTrace(ctl, "awdl:monitor packet prepared (buffers %u, size %u)", mp->getPacketBufferCount(), mp->getBufferSize());
        } else if (monPrepFail++ == 0) {
            nativeTrace(ctl, "awdl:monitor packet prepare FAILED (rc 0x%x, %s, lock %s) -> AFs are dropped", (unsigned)r,
                        mtk_guard_monitor_name(st), bpfLockVerified ? "ok" : "unverified");
        }
    }
    if (st == MTK_MON_UNPREPARED) {   // prepare failed or mode 2: no AF to IO80211 (len 0: only a check, nothing dropped)
        if (len) rxAfNoBufDrop++;
        return false;
    }
    if (st == MTK_MON_READY && len) {
        IOSkywalkPacket *mp = (IOSkywalkPacket *)mtk_guard_monitor_pkt((const uint8_t *)this);
        if (mp && len > mp->getBufferSize()) { rxAfTooBigDrop++; return false; }
    }
    return true;
}

// Test only (boot-arg mtkawdlbpfprobe=N): up to N times, one per second, hand IO80211 an AF with a wrong OUI. isValidAF
// rejects it and actionFrameInput sends it through sendToBpfTap: the path of the Slot-4b panic, on purpose and at once
// instead of after minutes. Sent only when the monitor packet is prepared (else counted as skipped), so the probe checks
// the fix and never runs into the NULL buffer itself.
void WTLWirelessNativeAwdl::bpfProbe(IO80211PeerManager *pm, IO80211BufferPool *mpool) {
    if (!bpfProbeLeft || !pm || !mpool) return;
    uint64_t upAbs = 0, ns = 0;
    clock_get_uptime(&upAbs);
    absolutetime_to_nanoseconds(upAbs, &ns);
    uint64_t nowUs = ns / 1000u;
    if (bpfProbeLastUs && nowUs - bpfProbeLastUs < 1000000u) return;
    bpfProbeLastUs = nowUs;
    static const uint8_t kBody[32] = { 0x7f, 0x00, 0x00, 0x00, 0x08, 0x10, 0x00 };   // vendor action, OUI 00:00:00
    if (!monitorEnsureReady(sizeof(kBody)) ||
        mtk_guard_monitor_state((const uint8_t *)this, monAcquireFn) != MTK_MON_READY || !afHandOffSafe(pm)) {
        bpfProbeSkipped++;
        return;
    }
    IO80211Buffer *buf = poolGetBuffer(mpool);
    if (!buf) { bpfProbeSkipped++; return; }
    if (sizeof(kBody) > bufCapacity(buf) || !bufWriteBytes(buf, 0, kBody, sizeof(kBody))) {
        bufReturnBuffer(buf);
        bpfProbeSkipped++;
        return;
    }
    bufSetLength(buf, sizeof(kBody));
    uint8_t meta[0x48];
    bzero(meta, sizeof(meta));
    uint32_t ch = 44u;
    memcpy(meta + 0x10, &ch, sizeof(ch));
    io80211AwdlActionFrameInput(pm, buf, 0x0c, meta, sizeof(meta));   // owns buf on every path
    bpfProbeLeft--;
    if (bpfProbeSent++ == 0) nativeTrace(ctl, "awdl:bpf probe sent (invalid AF -> sendToBpfTap), monitor %s",
                                         mtk_guard_monitor_name(mtk_guard_monitor_state((const uint8_t *)this, monAcquireFn)));
}

const char *WTLWirelessNativeAwdl::bsdName() {
    const char *bn = getBSDName();
    if (bn && bn[0]) return bn;
    return nameBuf[0] ? nameBuf : "awdl0";
}

IOReturn WTLWirelessNativeAwdl::pmHandler(void *target, void *, UInt32 type, IOService *, void *, vm_size_t) {
    WTLWirelessNativeAwdl *a = static_cast<WTLWirelessNativeAwdl *>(target);
    if (a && (type == kIOMessageSystemWillPowerOff || type == kIOMessageSystemWillRestart) && !a->shuttingDown) {
        a->shuttingDown = true;                 // tick() returns at once from now on and does not re-arm
        auto stopAll = [](OSObject *o, void *, void *, void *, void *) -> IOReturn {
            WTLWirelessNativeAwdl *me = static_cast<WTLWirelessNativeAwdl *>(o);
            if (me->dpTimer) me->dpTimer->cancelTimeout();
            me->dropRxRings();
            return kIOReturnSuccess;
        };
        if (a->queued) a->queued->runAction(stopAll, a);   // the tick's own work loop: never in the middle of a tick
        else stopAll(a, nullptr, nullptr, nullptr, nullptr);
        a->bindAwdlRadio(false);                // no more frames from the core
        a->dropRxRings();
        nativeTrace(a->ctl, "awdl:%s: tick stopped, radio unbound (pool refs %u)", type == kIOMessageSystemWillRestart ? "restart" : "power off",
                    a->pool ? (unsigned)a->pool->getRetainCount() : 0u);
    }
    return kIOReturnSuccess;
}

void WTLWirelessNativeAwdl::dropRxRings() {
    if (!rxLock) return;
    IOLockLock(rxLock);
    rxTail = rxHead;
    rxDataTail = rxDataHead;
    IOLockUnlock(rxLock);
}

void WTLWirelessNativeAwdl::destroyPoolAndQueues() {
    if (pmNotifier) { pmNotifier->remove(); pmNotifier = nullptr; }
    bindAwdlRadio(false);
    dpEnabled = false;
    if (dpTimer) {
        dpTimer->cancelTimeout();
        if (queued) queued->removeEventSource(dpTimer);
        dpTimer->release();
        dpTimer = nullptr;
    }
    while (pendingCount && txComp) {
        if (txComp->enqueuePackets(pendingTx, 1, 0) != kIOReturnSuccess) break;
        memmove(pendingTx, pendingTx + 1, (--pendingCount) * sizeof(pendingTx[0]));
    }
    IOSkywalkPacketQueue *all[kNumTx + 2];
    uint32_t n = 0;
    for (uint32_t i = 0; i < kNumTx; i++) { all[n++] = txSub[i]; txSub[i] = nullptr; }
    all[n++] = txComp;
    all[n++] = rxComp;
    txComp = nullptr;
    rxComp = nullptr;
    for (uint32_t i = 0; i < n; i++) {
        if (!all[i]) continue;
        all[i]->disable();
        if (queued) queued->removeEventSource(all[i]);
        all[i]->release();
    }
    rel(rxSub);    rxSub = nullptr;
    rel(queued);   queued = nullptr;
    rel(pool);     pool = nullptr;
    rel(coreLoop); coreLoop = nullptr;
}

void WTLWirelessNativeAwdl::stop(IOService *provider) {
    stopTick();
    destroyPoolAndQueues();
    super::stop(provider);
}

// No tick after this returns: the cancel runs on the tick's own work loop, so a tick in progress finishes first, and
// a timer that fires later sees stopping (stop() and destroyPoolAndQueues run on the provider's thread, not on that loop).
void WTLWirelessNativeAwdl::stopTick() {
    stopping = true;
    auto cancel = [](OSObject *o, void *, void *, void *, void *) -> IOReturn {
        WTLWirelessNativeAwdl *me = static_cast<WTLWirelessNativeAwdl *>(o);
        if (me->dpTimer) me->dpTimer->cancelTimeout();
        return kIOReturnSuccess;
    };
    if (queued) queued->runAction(cancel, this);
    else cancel(this, nullptr, nullptr, nullptr, nullptr);
}

bool WTLWirelessNativeAwdl::willTerminate(IOService *provider, IOOptionBits options) {
    nativeTrace(ctl, "awdl:willTerminate (pool refs %u)", pool ? (unsigned)pool->getRetainCount() : 0u);
    stopTick();
    dropRxRings();
    return super::willTerminate(provider, options);
}

// IO80211VirtualInterface::setInterfaceEnable(true) allocates the BPF monitor packet from our pool; the Skywalk BSD client
// disables the interface on power off (powerOffInterface -> adjustInterfaceEnable). Once disabled, no AF goes to IO80211
// until it is enabled again (guard on only; never blocks when the call does not come).
void WTLWirelessNativeAwdl::setInterfaceEnable(bool on) {
    if (!on) {
        ifDisabledSeen = true;
        dropRxRings();
        nativeTrace(ctl, "awdl:setInterfaceEnable(0) (pool refs %u, monitor packet %s)", pool ? (unsigned)pool->getRetainCount() : 0u,
                    guardVerified ? mtk_guard_monitor_name(mtk_guard_monitor_state((const uint8_t *)this, monAcquireFn)) : "unverified");
    }
    super::setInterfaceEnable(on);
    if (on) {
        ifDisabledSeen = false;
        if (dpEnabled && !shuttingDown && !stopping) monitorEnsureReady(0);   // allocBpfResources just made a new monitor packet
    }
}

void WTLWirelessNativeAwdl::free() {
    destroyPoolAndQueues();
    if (scratch) { IOFree(scratch, sizeof(AwdlScratch)); scratch = nullptr; }
    if (rxDataRing) { IOFree(rxDataRing, sizeof(AwdlDataFrame) * kAwdlDataRing); rxDataRing = nullptr; }
    if (txQ) { IOFree(txQ, sizeof(AwdlTxQ) * kAwdlTxQ); txQ = nullptr; }
    if (rxRing) { IOFree(rxRing, sizeof(AwdlRxFrame) * kAwdlRxRing); rxRing = nullptr; }
    if (rxLock) { IOLockFree(rxLock); rxLock = nullptr; }
    super::free();
}

// ---- accessors -----------------------------------------------------------------------------------------------------------

const char *WTLWirelessNativeAwdl::getBSDNamePrefix() { return "awdl"; }
uint32_t WTLWirelessNativeAwdl::getBSDUnitNumber() { return 0; }
uint32_t WTLWirelessNativeAwdl::getHardwareAssists() { return 0; }

CCLogStream *WTLWirelessNativeAwdl::getLogger() const { return ctl ? ctl->getLogger() : nullptr; }
IO80211Controller *WTLWirelessNativeAwdl::getController() { return ctl; }
uint32_t WTLWirelessNativeAwdl::getTxQueueDepth() { return kTxCapacity; }
uint32_t WTLWirelessNativeAwdl::getRxQueueCapacity() { return kRxCapacity; }
IOSkywalkPacketQueue *WTLWirelessNativeAwdl::getMultiCastQueue() { return nullptr; }
uint16_t WTLWirelessNativeAwdl::getTxHeadroom() { return headroom; }
IOSkywalkRxCompletionQueue *WTLWirelessNativeAwdl::getRxCompQueue() { return rxComp; }
IOSkywalkTxCompletionQueue *WTLWirelessNativeAwdl::getTxCompQueue() { return txComp; }
IOSkywalkTxSubmissionQueue *WTLWirelessNativeAwdl::getTxSubQueue(apple80211_wme_ac ac) { return (uint32_t)ac < kNumTx ? txSub[(uint32_t)ac] : nullptr; }
IOSkywalkPacketBufferPool *WTLWirelessNativeAwdl::getTxPacketPool() { return pool; }
IOSkywalkPacketBufferPool *WTLWirelessNativeAwdl::getRxPacketPool() { return pool; }
uint8_t WTLWirelessNativeAwdl::getNumTxQueues() { return kNumTx; }

// ---- enable / disable / phase 1 null data path ---------------------------------------------------------------------------

IOReturn WTLWirelessNativeAwdl::gatedBindRadio(OSObject *owner, void *on, void *, void *, void *) {
    WTLWirelessNativeAwdl *a = (WTLWirelessNativeAwdl *)owner;
    if (!a || !a->ops7 || !a->core) return kIOReturnNotReady;
    if (on) {
        a->ops7->awdl_set_rx_cb(a->core, cbAwdlRx, a, a->engine.bssid);
        int rc = a->ops7->awdl_set_rxfilter(a->core, 1);
        int om = a->ops7->awdl_set_own_mac(a->core, a->curMac);
        nativeTrace(a->ctl, "awdl:radio bound rxfilter=%d ownmac=%d", rc, om);
    } else {
        a->ops7->awdl_set_rx_cb(a->core, nullptr, nullptr, nullptr);
        a->ops7->awdl_set_rxfilter(a->core, 0);
        a->ops7->awdl_set_own_mac(a->core, nullptr);
        nativeTrace(a->ctl, "awdl:radio unbound (rxAf=%u rxData=%u)", a->rxAfCount, a->rxDataCount);
    }
    return kIOReturnSuccess;
}

void WTLWirelessNativeAwdl::bindAwdlRadio(bool on) {
    if (on == radioBound) return;
    if (!ops7 || !core || !coreLoop) return;
    radioBound = on;
    coreLoop->runAction(gatedBindRadio, this, on ? (void *)1 : nullptr);
}

void WTLWirelessNativeAwdl::cbAwdlRx(void *ctx, const uint8_t *frame, uint32_t len, int8_t rssi) {
    WTLWirelessNativeAwdl *a = (WTLWirelessNativeAwdl *)ctx;
    if (!a || !frame || len < MTK_AWDL_HDR_LEN) return;
    struct mtk_awdl_rx rx;
    enum mtk_awdl_rx_kind kind = mtk_awdl_classify_rx(&a->engine, frame, len, &rx);
    if (kind == MTK_AWDL_RX_ACTION) {
        a->rxAfCount++;
        if (a->rxLock && a->rxRing && len <= sizeof(AwdlRxFrame::bytes)) {
            uint64_t rxAbs = 0, rxNs = 0;
            clock_get_uptime(&rxAbs);
            absolutetime_to_nanoseconds(rxAbs, &rxNs);
            uint64_t rxUs = rxNs / 1000u;
            // K3: we run inside the core's RX dispatch; take off the time since the hardware received the frame
            if ((a->engine.fix_mask & MTK_AWDL_FIX_HWTSF) && a->ops7->awdl_rx_age) {
                uint32_t age = a->ops7->awdl_rx_age(a->core);
                if (age != MTK_AWDL_AGE_NONE && age < rxUs) { rxUs -= age; a->rxAgeUsed++; a->rxAgeLast = age; }
                else a->rxAgeNone++;
            }
            IOLockLock(a->rxLock);
            uint32_t next = (a->rxHead + 1u) % kAwdlRxRing;
            if (next != a->rxTail) {
                AwdlRxFrame &slot = a->rxRing[a->rxHead];
                slot.rxUs = rxUs;
                slot.len = len;
                slot.rssi = rssi;
                memcpy(slot.bytes, frame, len);
                a->rxHead = next;
            }
            IOLockUnlock(a->rxLock);
        }
        if (!a->firstRxAfTraced) {
            a->firstRxAfTraced = true;
            nativeTrace(a->ctl, "awdl:first RX AF sub=%u len=%u rssi=%d src=%s",
                        rx.af_subtype, (unsigned)rx.payload_len, (int)rssi,
                        nativeMac(rx.src_mac).s);
        }
    } else if (kind == MTK_AWDL_RX_DATA || kind == MTK_AWDL_RX_AMSDU) {
        a->rxDataCount++;
        if (kind == MTK_AWDL_RX_DATA) {
            a->pushRxData(rx.dst_mac, rx.src_mac, rx.payload, rx.payload_len);
        } else {
            a->rxAmsdu++;
            size_t off = 0, ml = 0;
            const uint8_t *da = nullptr, *sa = nullptr, *m = nullptr;
            int r;
            while ((r = mtk_awdl_amsdu_next(rx.payload, rx.payload_len, &off, &da, &sa, &m, &ml)) == 1) {
                a->rxAmsduSub++;
                a->pushRxData(da, sa, m, ml);
            }
            if (r < 0) a->rxAmsduBad++;
        }
        if (!a->firstRxDataTraced) {
            a->firstRxDataTraced = true;
            nativeTrace(a->ctl, "awdl:first RX DATA len=%u src=%s",
                        (unsigned)rx.payload_len,
                        nativeMac(rx.src_mac).s);
        }
    } else {
        a->rxIgnCount++;
        if (len >= 24 && (((frame[0] >> 2) & 3u) == 2u)) {
            a->rxDataIgn++;
            if (len >= 300u || a->rxDataIgnLastLen < 300u) {
                a->rxDataIgnLastFc = (uint16_t)(frame[0] | (frame[1] << 8));
                a->rxDataIgnLastLen = len;
                uint32_t o = ((frame[0] >> 4) & 0xfu) == 8u ? 26u : 24u;
                a->rxDataIgnLastB0 = (o + 4u <= len) ? ((uint32_t)frame[o] << 24 | (uint32_t)frame[o+1] << 16 | (uint32_t)frame[o+2] << 8 | frame[o+3]) : 0u;
                a->rxDataIgnLastB1 = (o + 8u <= len) ? ((uint32_t)frame[o+4] << 24 | (uint32_t)frame[o+5] << 16 | (uint32_t)frame[o+6] << 8 | frame[o+7]) : 0u;
                uint8_t why = 0;
                if (memcmp(frame + 16, a->engine.bssid, 6) != 0) why = 1;
                else if (memcmp(frame + 10, a->engine.self_mac, 6) == 0) why = 2;
                else if ((((frame[0] >> 4) & 0xfu) != 0u) && (((frame[0] >> 4) & 0xfu) != 8u)) why = 4;
                else why = 3;
                a->rxDataIgnLastWhy = why;
            }
        }
    }
}

// One MSDU = 8B AWDL SNAP + 8B AWDL data header (03 04 seq pad ethertype) + L3,
// optionally preceded by an 8B RFC 1042 SNAP wrapper (aa aa 03 00 00 00 <len_be16>) when
// an Apple Broadcom peer sends an 802.3 length > 1500 (e.g. 0x05e9=1513, 0x05ea=1514 for
// 1497-1498B IPv6 QUIC packets), OR a plain 8B RFC 1042 SNAP + L3 frame.
void WTLWirelessNativeAwdl::pushRxData(const uint8_t dst[6], const uint8_t src[6], const uint8_t *p, size_t plen) {
    if (!rxLock || !rxDataRing || !p || plen <= 8u) { rxDataBad++; return; }
    bool unwrappedRfc = false;
    if (plen > 24u && memcmp(p, "\xaa\xaa\x03\x00\x00\x00", 6) == 0 &&
        memcmp(p + 8, "\xaa\xaa\x03\x00\x17\xf2\x08\x00", 8) == 0 &&
        p[16] == 0x03u && p[17] == 0x04u) {
        p += 8u;
        plen -= 8u;
        rxRfc1042++;
        unwrappedRfc = true;
    }
    size_t hdrOff = 0;
    uint8_t et0 = 0, et1 = 0;
    if (plen > 16u && memcmp(p, "\xaa\xaa\x03\x00\x17\xf2\x08\x00", 8) == 0 && p[8] == 0x03u && p[9] == 0x04u) {
        hdrOff = 16u; et0 = p[14]; et1 = p[15];
        if (unwrappedRfc) {
            rxRfcLastLen = (uint32_t)plen;
            rxRfcLastEt = (uint16_t)((uint16_t)et0 << 8 | et1);
            rxRfcLastDst = (uint16_t)((uint16_t)dst[4] << 8 | dst[5]);
            rxRfcLastSrc = (uint16_t)((uint16_t)src[4] << 8 | src[5]);
            rxRfcLastP8 = (plen >= 20u) ? ((uint32_t)p[16] << 24 | (uint32_t)p[17] << 16 | (uint32_t)p[18] << 8 | p[19]) : 0u;
            rxRfcLastP12 = (plen >= 24u) ? ((uint32_t)p[20] << 24 | (uint32_t)p[21] << 16 | (uint32_t)p[22] << 8 | p[23]) : 0u;
        }
    } else if (memcmp(p, "\xaa\xaa\x03\x00\x00\x00", 6) == 0) {
        hdrOff = 8u; et0 = p[6]; et1 = p[7]; rxRfc1042++;
        if (plen >= 300u || rxRfcLastLen < 300u) {
            rxRfcLastLen = (uint32_t)plen;
            rxRfcLastEt = (uint16_t)((uint16_t)et0 << 8 | et1);
            rxRfcLastDst = (uint16_t)((uint16_t)dst[4] << 8 | dst[5]);
            rxRfcLastSrc = (uint16_t)((uint16_t)src[4] << 8 | src[5]);
            rxRfcLastP8 = (plen >= 12u) ? ((uint32_t)p[8] << 24 | (uint32_t)p[9] << 16 | (uint32_t)p[10] << 8 | p[11]) : 0u;
            rxRfcLastP12 = (plen >= 16u) ? ((uint32_t)p[12] << 24 | (uint32_t)p[13] << 16 | (uint32_t)p[14] << 8 | p[15]) : 0u;
        }
    } else {
        rxDataBad++; return;
    }
    if (plen - hdrOff > sizeof(AwdlDataFrame::bytes) - 14u) { rxDataBad++; return; }
    IOLockLock(rxLock);
    uint32_t next = (rxDataHead + 1u) % kAwdlDataRing;
    if (next != rxDataTail) {
        AwdlDataFrame &slot = rxDataRing[rxDataHead];
        uint32_t l3Len = (uint32_t)(plen - hdrOff);
        memcpy(slot.bytes + 0, dst, 6);
        memcpy(slot.bytes + 6, src, 6);
        slot.bytes[12] = et0;
        slot.bytes[13] = et1;
        memcpy(slot.bytes + 14, p + hdrOff, l3Len);
        slot.len = 14u + l3Len;
        rxDataHead = next;
    } else {
        rxDataRingFull++;
    }
    IOLockUnlock(rxLock);
}

IOReturn WTLWirelessNativeAwdl::gatedTxRaw(OSObject *owner, void *arg, void *, void *, void *) {
    WTLWirelessNativeAwdl *a = (WTLWirelessNativeAwdl *)owner;
    AwdlTxArg *tx = (AwdlTxArg *)arg;
    if (!a || !tx || !a->ops7 || !a->core) return kIOReturnNotReady;
    tx->rc = a->ops7->awdl_tx_raw(a->core, tx->frame, tx->len, tx->subtype);
    if (tx->rc < 0) a->txRawFail[(uint32_t)(-tx->rc) < 9u ? (uint32_t)(-tx->rc) : 0u]++;
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::gatedRoc(OSObject *owner, void *arg, void *, void *, void *) {
    WTLWirelessNativeAwdl *a = (WTLWirelessNativeAwdl *)owner;
    AwdlTxArg *tx = (AwdlTxArg *)arg;
    if (!a || !tx || !a->ops7 || !a->core) return kIOReturnNotReady;
    tx->rc = a->ops7->awdl_roc(a->core, tx->channel, tx->rocMs);
    return kIOReturnSuccess;
}

void WTLWirelessNativeAwdl::drainRxAf() {
    if (!rxLock || !rxRing || !scratch) return;
    if (!dpEnabled || shuttingDown || stopping || isInactive() || (guardOn && ifDisabledSeen)) {   // never into a disabled / dying interface
        dropRxRings();
        return;
    }
    IO80211BufferPool *mpool = io80211VifGetMgmtPool(this);
    if (!mpool) return;
    IO80211PeerManager *pm = io80211IfGetPeerManager(this);
    monitorEnsureReady(0);   // also covers IO80211's own sendToBpfTap callers (AF thread, log taps)
    bpfProbe(pm, mpool);
    for (uint32_t i = 0; i < 8; i++) {
        AwdlRxFrame &f = scratch->rxAf;
        IOLockLock(rxLock);
        bool ready = rxHead != rxTail;
        if (ready) f = rxRing[rxTail];
        IOLockUnlock(rxLock);
        if (!ready) break;
        if (f.len <= MTK_AWDL_HDR_LEN) {
            IOLockLock(rxLock);
            if (rxHead != rxTail) rxTail = (rxTail + 1u) % kAwdlRxRing;
            IOLockUnlock(rxLock);
            rxAfDropped++;
            continue;
        }
        if (!afHandOffSafe(pm)) { dropRxRings(); return; }
        uint32_t bodyLen = f.len - MTK_AWDL_HDR_LEN;
        const uint8_t *body = f.bytes + MTK_AWDL_HDR_LEN;
        // Track G: an AF IO80211 would reject goes through sendToBpfTap; one without a ready monitor packet would panic there
        bool badOui = guardOn && guardVerified && monPrepMode != 0 && !mtk_guard_af_apple_oui(body, bodyLen);
        if (badOui || !monitorEnsureReady(bodyLen)) {
            if (badOui) rxAfBadOuiDrop++;
            IOLockLock(rxLock);
            if (rxHead != rxTail) rxTail = (rxTail + 1u) % kAwdlRxRing;
            IOLockUnlock(rxLock);
            rxAfDropped++;
            continue;
        }
        IO80211Buffer *buf = poolGetBuffer(mpool);
        if (!buf) break;
        IOLockLock(rxLock);
        if (rxHead != rxTail) rxTail = (rxTail + 1u) % kAwdlRxRing;
        IOLockUnlock(rxLock);
        // Follow the master's AW raster: slot = aw_seq_counter / 4 mod 16, slot end = rx + tx_counter TU (TLV 4).
        // The sender's TSF has no fixed relation to the raster (docs/awdl-reference.md).
        {
            struct mtk_awdl_af_info info;
            if (f.rxUs != 0 && mtk_awdl_parse_af(body, bodyLen, &info) == 0 && info.has_sync) {
                if (mtk_awdl_observe(&engine, f.bytes + 10, &info, f.rxUs)) rxSyncUsed++;
                // K3: the master's own frames give its clock (phy_tx_time) against ours at reception
                if ((engine.fix_mask & MTK_AWDL_FIX_HWTSF) && engine.sync_locked &&
                    memcmp(f.bytes + 10, engine.sync_master, 6) == 0) {
                    mtk_awdl_sync_master_tsf32(&engine, info.phy_tx_time, f.rxUs);
                    tsf32Fed++;
                }
            } else {
                rxNoSync++;
            }
        }
        if (bodyLen > bufCapacity(buf) || !bufWriteBytes(buf, 0, body, bodyLen)) {
            bufReturnBuffer(buf);
            rxAfDropped++;
            continue;
        }
        bufSetLength(buf, bodyLen);
        // apple80211_act_frm_hdr (0x48 bytes, verified on 25G332/25G342):
        // +0x00 src_mac[6], +0x10 uint32_t channel, +0x2c int32_t rssi
        uint8_t meta[0x48];
        bzero(meta, sizeof(meta));
        memcpy(meta + 0x00, f.bytes + 10, 6);
        uint32_t ch = engine.cur_channel ? (uint32_t)mtk_awdl_ch_num(engine.cur_channel) :
                      (engine.master_channel ? (uint32_t)engine.master_channel : 44u);   // number only (channel key)
        memcpy(meta + 0x10, &ch, sizeof(ch));
        int32_t rssi32 = (int32_t)f.rssi;
        memcpy(meta + 0x2c, &rssi32, sizeof(rssi32));
        if (pm) io80211AwdlActionFrameInput(pm, buf, 0x0c, meta, sizeof(meta));
        else io80211VifBpfTapInput(this, buf, 0x0c, meta, sizeof(meta));
        if (rxAfDelivered == 0) {
            nativeTrace(ctl, "awdl:first AF->%s body=%u ch=%u rssi=%d", pm ? "pm" : "bpf", bodyLen, ch, rssi32);
        }
        rxAfDelivered++;
    }
}

void WTLWirelessNativeAwdl::drainRxData() {
    if (!rxLock || !rxDataRing || !scratch || !pool || !rxComp || !dpEnabled) return;
    for (uint32_t i = 0; i < 32; i++) {
        AwdlDataFrame &f = scratch->rxData;
        IOLockLock(rxLock);
        bool ready = rxDataHead != rxDataTail;
        if (ready) { f = rxDataRing[rxDataTail]; rxDataTail = (rxDataTail + 1u) % kAwdlDataRing; }
        IOLockUnlock(rxLock);
        if (!ready) break;
        if (f.len >= 12u) noteCacheWant(f.bytes + 6);
        IOSkywalkPacket *p = nullptr;
        IOReturn r = pool->allocatePacket(1, &p, 1);
        if (r == kIOReturnSuccess && p) {
            if (f.len > rxDataMaxLen) rxDataMaxLen = f.len;
            r = p->prepareWithQueue(nullptr, 0, 0);
            void *data = (r == kIOReturnSuccess && p->getPacketBufferCount() == 1) ? p->getDataVirtualAddress() : nullptr;
            if (r == kIOReturnSuccess && (!data || p->getBufferSize() < f.len)) r = kIOReturnNoSpace;
            if (r == kIOReturnSuccess) {
                memcpy(data, f.bytes, f.len);
                r = p->setDataOffsetAndLength(0, f.len);
            }
            if (r == kIOReturnSuccess) {
                IOSkywalkNetworkPacket *np = static_cast<IOSkywalkNetworkPacket *>(p);
                bool broadcast = true;
                for (uint32_t b = 0; b < 6; b++) if (f.bytes[b] != 0xff) broadcast = false;
                if (r == kIOReturnSuccess) r = np->setHeadroom(0);
                if (r == kIOReturnSuccess) r = np->setLinkHeaderLength(14);
                if (r == kIOReturnSuccess && broadcast) r = np->setIsLinkBroadcast(true);
                else if (r == kIOReturnSuccess && (f.bytes[0] & 1)) r = np->setIsLinkMulticast(true);
                if (r == kIOReturnSuccess) r = np->setRxChecksumInfo(0, 0);
            }
            if (r == kIOReturnSuccess) r = rxComp->enqueuePackets(&p, 1, 0);
            if (r != kIOReturnSuccess) { rxDataEnqFail++; pool->deallocatePacket(p); }
            else rxDataDelivered++;
        } else {
            rxDataAllocFail++;
        }
    }
}

// Peer cache, done the way the firmware/Family pair does it (IO80211Family 25G332):
// the Family caches a peer in IO80211VirtualInterface::findOrCreateFlowQueue when data goes to it, which our own
// Skywalk data path bypasses; so we call cachePeer() for an uncached unicast peer we exchange data with. cachePeer ->
// IO80211P2PDataPathManager::addPeerToFWCache -> setPEER_CACHE_CONTROL; the Family then waits (3 s) for the
// firmware's event 0x33 (apple80211_peer_cache_control: +4 op 1 = add indication, 3 = delete indication, +8 mac),
// handled in handleCacheControlMessages. Without it macOS kept "cached:0" and never left Low Power/Discovery for a
// Data schedule, so a large AirDrop ASK (12:08:45) never got through on 2 of 16 slots.
void WTLWirelessNativeAwdl::noteCacheWant(const uint8_t mac[6]) {
    if (!(engine.fix_mask & MTK_AWDL_FIX_CACHE) || !mac || (mac[0] & 1u)) return;
    if (mtk_awdl_peer_find(&engine, mac) >= 0) return;
    if (!rxLock) return;
    IOLockLock(rxLock);
    memcpy(cacheWantMac, mac, 6);
    cacheWant = true;
    IOLockUnlock(rxLock);
}

void WTLWirelessNativeAwdl::queueCacheInd(const uint8_t mac[6], uint8_t op) {
    if (!rxLock) return;
    IOLockLock(rxLock);
    uint32_t next = (cacheIndHead + 1u) % kCacheInd;
    if (next != cacheIndTail) {
        memcpy(cacheInd[cacheIndHead].mac, mac, 6);
        cacheInd[cacheIndHead].op = op;
        cacheIndHead = next;
    }
    IOLockUnlock(rxLock);
}

void WTLWirelessNativeAwdl::serviceAwdlCache() {
    if (!(engine.fix_mask & MTK_AWDL_FIX_CACHE) || !rxLock || !ctl) return;
    for (uint32_t i = 0; i < kCacheInd; i++) {
        uint8_t mac[6], op = 0;
        IOLockLock(rxLock);
        bool have = cacheIndHead != cacheIndTail;
        if (have) { memcpy(mac, cacheInd[cacheIndTail].mac, 6); op = cacheInd[cacheIndTail].op; cacheIndTail = (cacheIndTail + 1u) % kCacheInd; }
        IOLockUnlock(rxLock);
        if (!have) break;
        uint8_t ev[0x20];
        bzero(ev, sizeof(ev));
        uint32_t op32 = op;
        memcpy(ev + 0x04, &op32, 4);
        memcpy(ev + 0x08, mac, 6);
        ctl->postMessage(this, 0x33, ev, sizeof(ev), true);
        cacheIndPosted++;
    }
    if (!dpEnabled || !radioBound) return;
    uint8_t mac[6];
    IOLockLock(rxLock);
    bool want = cacheWant;
    if (want) memcpy(mac, cacheWantMac, 6);
    cacheWant = false;
    IOLockUnlock(rxLock);
    if (!want || mtk_awdl_peer_find(&engine, mac) >= 0) return;
    uint64_t nowAbs = 0, nowNs = 0;
    clock_get_uptime(&nowAbs);
    absolutetime_to_nanoseconds(nowAbs, &nowNs);
    uint64_t nowUs = nowNs / 1000u;
    if (cacheReqUs && nowUs >= cacheReqUs && nowUs - cacheReqUs < 1000000u) return;   // the Family debounces too
    cacheReqUs = nowUs;
    struct ether_addr ea;
    memcpy(&ea, mac, 6);
    uint32_t cached = 0;
    bool ok = io80211VifCachePeer(this, &ea, &cached);
    cacheReqs++;
    if (!ok) cacheReqFail++;
}

void WTLWirelessNativeAwdl::serviceAwdlSched() {
    if (!dpEnabled || !radioBound || !ops7 || !core || !coreLoop || !engine.sync_enabled) return;
    uint64_t nowAbs = 0, nowNs = 0;
    clock_get_uptime(&nowAbs);
    absolutetime_to_nanoseconds(nowAbs, &nowNs);
    struct mtk_awdl_events ev;
    mtk_awdl_tick(&engine, nowNs / 1000u, &ev);

    uint64_t nowUs = nowNs / 1000u;
    nextAwUs = ev.next_aw_us;
    // M1: wake for the pre-tune itself (one-shot, tick() consumes it); FIXOFF_PRETIME: only the AW / 4 ms grid as before
    pretuneAtUs = (!(engine.fix_mask & MTK_AWDL_FIXOFF_PRETIME) && (engine.fix_mask & MTK_AWDL_FIX_ROCRUN) &&
                   ev.pretune_at_us > nowUs) ? ev.pretune_at_us : 0;
    // M4a: AWDL data in either direction (sent, queued, received) within the last 2 s = data schedule, ROC cap 450 ms
    uint32_t dataSig = rxDataCount + txDataSent + txDataQueued;
    if (dataSig != lastDataSig || txQHead != txQTail) { lastDataSig = dataSig; lastDataUs = nowUs; }
    bool dataActive = lastDataUs && nowUs >= lastDataUs && nowUs - lastDataUs < MTK_AWDL_DATA_ACTIVE_US;
    uint32_t rocCap = mtk_awdl_roc_cap_ms(!(engine.fix_mask & MTK_AWDL_FIXOFF_INFRA), dataActive);
    if (nowUs - lastStatsUs >= 1000000u) publishAwdlStats(nowUs);
    bool awLayout = (engine.fix_mask & MTK_AWDL_FIX_AWLAYOUT) != 0;
    uint64_t sinceAw = (lastAw0MsgUs && nowUs >= lastAw0MsgUs) ? nowUs - lastAw0MsgUs : ~0ull;
    if ((ev.mask & MTK_AWDL_EV_AW_START) && sinceAw >= 240000u &&
        (ev.slot_index == 0 || (awLayout && sinceAw >= 500000u))) {
        lastAw0MsgUs = nowUs;
        // Verified in AppleBCMWLANProximityInterface::handleAvailabilityWindowStart (25G342):
        // postMessage(this, 0x29, aw, 0x24, true); +0x08=tsf32, +0x0c=aw_seq, +0x0e=master_mac[6], +0x18=apple80211_channel
        uint8_t aw[0x24];
        bzero(aw, sizeof(aw));
        uint32_t tsf32 = (uint32_t)mtk_awdl_effective_tsf(&engine, nowUs);
        bool awMsg = (engine.fix_mask & MTK_AWDL_FIX_AWMSG) != 0;
        uint16_t seq = awMsg ? ev.aw_seq : (uint16_t)(awSeqNum + 1u);
        awSeqNum = seq;
        uint32_t ch = ev.target_channel ? ev.target_channel : engine.master_channel;
        if (!ch) ch = 6;
        uint32_t chFlags = mtk_awdl_ch_a80211_band((uint16_t)ch) | 0x02u;   // 6/5/2.4 GHz + 20MHz (channel key, H7)
        ch = mtk_awdl_ch_num((uint16_t)ch);
        uint32_t ver = 1;
        if (awLayout) {
            // Family layout (IO80211AWDLPeerManager::monitorTimeline / reportDataPathEvents, 25G332):
            // +0x00 AwNumber (u32; low 16 printed), +0x08 master[6], +0x0e top master[6], +0x14 FW AW start time
            // (big endian), +0x18 u32, +0x1c channel, +0x20 channel flags. sanityCheckAWStart compares +0x1c and the
            // band bits (0x2018) of +0x20 with entry [(aw % (n*(step+1)))/(step+1)] of the sequence it programmed;
            // every mismatch counts up and monitorAWDLState then forces Low Power ("mismatch of channel sequence
            // with Firmware"), which kept the Mac on 2 of 16 slots and stalled the AirDrop upload.
            // So report exactly the programmed entry for this AW number.
            uint32_t awNum = (uint32_t)ev.aw_seq;
            const uint8_t *m = awMsg ? mtk_awdl_cur_master(&engine, nowUs) : curMac;
            uint8_t n = chanSeqBlob[5] > 32u ? 32u : chanSeqBlob[5];
            if (n > 0) {
                uint32_t idx = mtk_awdl_fam_seq_index(awNum, n, chanSeqBlob[7]);
                memcpy(&ch, chanSeqBlob + 0x0c + idx * 0x0c + 0x04, 4);
                memcpy(&chFlags, chanSeqBlob + 0x0c + idx * 0x0c + 0x08, 4);
                lastAwIdx = idx;
            }
            uint32_t tsfBe = OSSwapHostToBigInt32(tsf32);
            memcpy(aw + 0x00, &awNum, 4);
            memcpy(aw + 0x08, m, 6);
            memcpy(aw + 0x0e, m, 6);
            memcpy(aw + 0x14, &tsfBe, 4);
            memcpy(aw + 0x18, &ver, 4);
            memcpy(aw + 0x1c, &ch, 4);
            memcpy(aw + 0x20, &chFlags, 4);
            awStartPosted++;
        } else {
        memcpy(aw + 0x08, &tsf32, 4);
        memcpy(aw + 0x0c, &seq, 2);
        memcpy(aw + 0x0e, awMsg ? mtk_awdl_cur_master(&engine, nowUs) : curMac, 6);
        memcpy(aw + 0x18, &ver, 4);
        memcpy(aw + 0x1c, &ch, 4);
        memcpy(aw + 0x20, &chFlags, 4);
        }
        if (ctl) ctl->postMessage(this, 0x29, aw, sizeof(aw), true);
    }
    if ((ev.mask & MTK_AWDL_EV_CHAN_SWITCH) && ev.target_channel > 0) {
        uint16_t pretuned = lastPretuneCh;
        lastPretuneCh = 0;
        AwdlTxArg arg = {};
        arg.channel = ev.target_channel;
        // Stay for the whole run of slots on this channel (e.g. slots 0+1 on 44 = 128 TU), not a fixed 48 ms.
        uint64_t runUs = ev.run_end_us > nowUs ? ev.run_end_us - nowUs : 0;
        uint32_t ms = (uint32_t)((runUs + 999u) / 1000u);
        if (ms > rocCap) rocCapIdle++;
        arg.rocMs = ms < 8u ? 8u : (ms > rocCap ? rocCap : ms);
        if (!(engine.fix_mask & MTK_AWDL_FIX_ROCRUN)) arg.rocMs = 48;
        coreLoop->runAction(gatedRoc, this, &arg);
        if (arg.rc == 0) rocCount++;
        // M2: the pre-tune ROC for this channel already granted at the first tick of the slot -> short settle
        if (pretuned == ev.target_channel && (engine.fix_mask & MTK_AWDL_FIX_ROCRUN) &&
            !(engine.fix_mask & MTK_AWDL_FIXOFF_FASTSETTLE)) {
            AwdlTxArg q = {};
            q.channel = ev.target_channel;
            q.rocMs = MTK_AWDL_ROC_QUERY_FLAG;
            coreLoop->runAction(gatedRoc, this, &q);
            fastSettleChecks++;
            if (q.rc == 1) mtk_awdl_roc_ready(&engine, ev.target_channel, nowUs);
        }
    } else if (ev.target_channel > 0 && engine.settle_us >= MTK_AWDL_ROC_SETTLE_US &&
               nowUs >= engine.chan_since_us && nowUs - engine.chan_since_us < MTK_AWDL_ROC_SETTLE_US &&
               (engine.fix_mask & MTK_AWDL_FIX_ROCRUN) && !(engine.fix_mask & MTK_AWDL_FIXOFF_FASTSETTLE)) {
        // Grant-driven fast-settle: if the ROC grant arrived after t=0 (e.g. switch pre-tune or 1-2 ms late),
        // open the TX window as soon as the core confirms awdlRocGranted instead of waiting the full 18 ms.
        AwdlTxArg q = {};
        q.channel = ev.target_channel;
        q.rocMs = MTK_AWDL_ROC_QUERY_FLAG;
        coreLoop->runAction(gatedRoc, this, &q);
        if (q.rc == 1) mtk_awdl_roc_ready(&engine, ev.target_channel, nowUs);
    } else if ((ev.mask & MTK_AWDL_EV_CHAN_SWITCH) && ev.target_channel == 0 && (engine.fix_mask & MTK_AWDL_FIX_SLOTTX)) {
        lastPretuneCh = 0;
        AwdlTxArg arg = {};          // slot without AWDL: end the ROC (or the stay-home state) now, not at its deadline
        coreLoop->runAction(gatedRoc, this, &arg);
    }
    if (ev.pretune_channel > 0 && ev.pretune_channel != lastPretuneCh && (engine.fix_mask & MTK_AWDL_FIX_ROCRUN)) {
        AwdlTxArg arg = {};
        arg.channel = ev.pretune_channel;
        uint64_t runUs = ev.pretune_end_us > nowUs ? ev.pretune_end_us - nowUs : 0;
        uint32_t ms = (uint32_t)((runUs + 999u) / 1000u);
        arg.rocMs = (ms < 16u ? 16u : (ms > rocCap ? rocCap : ms)) | MTK_AWDL_ROC_PRETUNE_FLAG;
        coreLoop->runAction(gatedRoc, this, &arg);
        // minor 10: rc 0 = ROC requested (or already on it), 1 = home channel, skipped (not a pre-tune), < 0 refused:
        // not marked done, so the next tick in the lead window tries again
        if (arg.rc == 0) pretuneCount++;
        else if (arg.rc == 1) pretuneHomeSkips++;
        else pretuneFails++;
        if (arg.rc >= 0) lastPretuneCh = ev.pretune_channel;
    }
    if ((ev.mask & MTK_AWDL_EV_TX_PSF) && engine.psf_len > 0 && scratch) {
        static const uint8_t bcast[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
        int n = buildAwdlActionWithHdr(&engine, bcast, MTK_AWDL_AF_SUBTYPE_PSF, nowUs,
                                       engine.psf_template, engine.psf_len,
                                       scratch->bodyBuf, sizeof(scratch->bodyBuf),
                                       scratch->afBuf, sizeof(scratch->afBuf));
        if (n > 0) {
            AwdlTxArg arg = {};
            arg.frame = scratch->afBuf;
            arg.len = (uint32_t)n;
            arg.subtype = 13;
            coreLoop->runAction(gatedTxRaw, this, &arg);
            // M3: the core refused it (-6: pre-tune ROC / pending queue full): the PSF stays due for the next tick
            if (arg.rc == -6 && !(engine.fix_mask & MTK_AWDL_FIXOFF_MGMTHOLD)) engine.last_psf_us = 0;
            if (arg.rc == 0) {
                txPsfCount++;
                if (!firstTxPsfTraced) {
                    firstTxPsfTraced = true;
                    nativeTrace(ctl, "awdl:first TX PSF len=%d ch=%u b0=%02x", n, ev.target_channel, engine.psf_template[0]);
                }
            }
        }
    }
    if ((ev.mask & MTK_AWDL_EV_TX_OOB) && engine.oob.payload_len > 0 && scratch) {
        int n = buildAwdlActionWithHdr(&engine, engine.oob.dst_mac, MTK_AWDL_AF_SUBTYPE_MIF, nowUs,
                                       engine.oob.payload, engine.oob.payload_len,
                                       scratch->bodyBuf, sizeof(scratch->bodyBuf),
                                       scratch->afBuf, sizeof(scratch->afBuf));
        if (n > 0) {
            AwdlTxArg arg = {};
            arg.frame = scratch->afBuf;
            arg.len = (uint32_t)n;
            arg.subtype = 13;
            coreLoop->runAction(gatedTxRaw, this, &arg);
            if (arg.rc == 0) txOobCount++;
            // M3: refused with -6: keep the request pending (the engine drops it after MTK_AWDL_OOB_HOLD_US)
            if (arg.rc == -6 && !(engine.fix_mask & MTK_AWDL_FIXOFF_MGMTHOLD)) {
                engine.oob.pending = 1u;
                if (!engine.oob_since_us) engine.oob_since_us = nowUs ? nowUs : 1u;
            }
        }
    }
    bool slotTx = (engine.fix_mask & MTK_AWDL_FIX_SLOTTX) != 0;
    if (slotTx) flushTxQ(nowUs);
    if (autoMifLen > 0 && scratch && (lastAutoMifUs == 0 || (nowUs >= lastAutoMifUs && nowUs - lastAutoMifUs >= 100000u)) &&
        (!slotTx || mtk_awdl_tx_window(&engine, nowUs))) {
        lastAutoMifUs = nowUs;
        uint16_t ch = autoMifCh ? autoMifCh : (ev.target_channel ? ev.target_channel : (engine.master_channel ? engine.master_channel : 6u));
        if (!slotTx) {
            AwdlTxArg rarg = {};
            rarg.channel = ch;
            rarg.rocMs = 48;
            coreLoop->runAction(gatedRoc, this, &rarg);
        }
        int n = buildAwdlActionWithHdr(&engine, autoMifDst, MTK_AWDL_AF_SUBTYPE_MIF, nowUs,
                                       scratch->autoMifBuf, autoMifLen,
                                       scratch->bodyBuf, sizeof(scratch->bodyBuf),
                                       scratch->afBuf, sizeof(scratch->afBuf));
        if (n > 0) {
            AwdlTxArg arg = {};
            arg.frame = scratch->afBuf;
            arg.len = (uint32_t)n;
            arg.subtype = 13;
            coreLoop->runAction(gatedTxRaw, this, &arg);
            if (arg.rc == 0) txAutoMifCount++;
        }
    }
}

IOReturn WTLWirelessNativeAwdl::enableDatapath() {
    if (!dpTimer) return kIOReturnNotReady;
    if (dpEnabled) return kIOReturnSuccess;
    txComp->enable();
    rxComp->enable();
    for (uint32_t i = 0; i < kNumTx; i++) txSub[i]->enable();
    dpEnabled = true;
    setRunningState(true);
    setLinkState((IO80211LinkState)2, 0);   // kIO80211NetworkLinkUp = 2 (verified in IO80211VirtualInterface::setLinkState)
    bindAwdlRadio(true);
    dpTimer->setTimeoutMS(kTickMs);
    nativeTrace(ctl, "awdl:dp enabled (link up)");
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::disableDatapath() {
    if (!dpEnabled) return kIOReturnSuccess;
    bindAwdlRadio(false);
    setLinkState((IO80211LinkState)1, 0);   // kIO80211NetworkLinkDown = 1
    dpEnabled = false;
    dropRxRings();
    setRunningState(false);
    for (uint32_t i = 0; i < kNumTx; i++) if (txSub[i]) txSub[i]->disable();
    nativeTrace(ctl, "awdl:dp disabled");
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::enable(uint32_t options) {
    nativeCall(ctl, 'A', 1);
    IOReturn r = super::enable(options);
    if (r == kIOReturnSuccess) r = enableDatapath();
    nativeTrace(ctl, "awdl:enable opt=%x -> %x", options, r);
    return r;
}

IOReturn WTLWirelessNativeAwdl::disable(uint32_t options) {
    nativeCall(ctl, 'A', 0);
    disableDatapath();
    IOReturn r = super::disable(options);
    nativeTrace(ctl, "awdl:disable opt=%x -> %x", options, r);
    return r;
}

uint32_t WTLWirelessNativeAwdl::submitPackets(IOSkywalkPacket *const *packets, uint32_t count) {
    if (!dpEnabled || !packets) return 0;
    uint32_t n = 0;
    for (; n < count && pendingCount < 256; n++) {
        IOSkywalkPacket *p = packets[n];
        if (!p) break;
        bool sent = false;
        if (radioBound && ops7 && core && coreLoop && scratch && p->getPacketBufferCount() == 1) {
            uint32_t len = p->getDataLength(), size = p->getBufferSize();
            uint16_t offset = p->getDataOffset();
            const uint8_t *base = (const uint8_t *)p->getDataVirtualAddress();
            if (base && len >= 14 && len <= 1514 && offset <= size && len <= size - offset) {
                const uint8_t *eth = base + offset;
                uint32_t l3Len = len - 14u;
                noteCacheWant(eth);
                uint8_t *snapBuf = scratch->snapBuf;
                memcpy(snapBuf, mtk_awdl_snap_hdr, MTK_AWDL_SNAP_LEN);
                uint16_t dseq = ++dataSeqNum;
                snapBuf[8]  = 0x03; snapBuf[9]  = 0x04;         // AWDL data header magic
                snapBuf[10] = (uint8_t)(dseq & 0xffu);
                snapBuf[11] = (uint8_t)(dseq >> 8);
                snapBuf[12] = 0x00; snapBuf[13] = 0x00;         // pad
                snapBuf[14] = eth[12]; snapBuf[15] = eth[13];   // EtherType (e.g. 0x86dd IPv6)
                memcpy(snapBuf + 16, eth + 14, l3Len);
                int flen = mtk_awdl_build_data_frame(&engine, eth, snapBuf, 16u + l3Len, 0,
                                                     scratch->txBuf, sizeof(scratch->txBuf));
                if (flen > 0 && (engine.fix_mask & MTK_AWDL_FIX_SLOTTX) && txQ) {
                    // Send only inside a settled slot where the master is on our channel; otherwise hold it for the next one
                    uint64_t nAbs = 0, nNs = 0;
                    clock_get_uptime(&nAbs);
                    absolutetime_to_nanoseconds(nAbs, &nNs);
                    uint64_t nUs = nNs / 1000u;
                    flushTxQ(nUs);
                    if (txQHead == txQTail && mtk_awdl_tx_window(&engine, nUs)) {
                        sent = sendDataNow(scratch->txBuf, (uint32_t)flen);
                    }
                    if (!sent) {
                        uint32_t next = (txQHead + 1u) % kAwdlTxQ;
                        if (next != txQTail) {
                            txQ[txQHead].us = nUs;
                            txQ[txQHead].len = (uint32_t)flen;
                            memcpy(txQ[txQHead].bytes, scratch->txBuf, (uint32_t)flen);
                            txQHead = next;
                            txDataQueued++;
                            sent = true;   // owned by the queue now
                        } else {
                            txDataQFull++;
                        }
                    }
                } else if (flen > 0) {
                    uint16_t ch = engine.cur_channel ? engine.cur_channel :
                                  (engine.master_channel ? engine.master_channel : 6u);
                    AwdlTxArg rarg = {};
                    rarg.channel = ch;
                    rarg.rocMs = 48;
                    coreLoop->runAction(gatedRoc, this, &rarg);
                    AwdlTxArg arg = {};
                    arg.frame = scratch->txBuf;
                    arg.len = (uint32_t)flen;
                    arg.subtype = 0;
                    coreLoop->runAction(gatedTxRaw, this, &arg);
                    if (arg.rc == 0) {
                        sent = true;
                        txDataSent++;
                        if (!firstTxDataTraced) {
                            firstTxDataTraced = true;
                            nativeTrace(ctl, "awdl:first TX DATA len=%d etype=%02x%02x", flen, eth[12], eth[13]);
                        }
                    }
                }
            }
        }
        if (!sent) txDropped++;
        pendingTx[pendingCount++] = p;
    }
    return n;
}

bool WTLWirelessNativeAwdl::sendDataNow(const uint8_t *frame, uint32_t len) {
    if (!coreLoop) return false;
    AwdlTxArg arg = {};
    arg.frame = frame;
    arg.len = len;
    arg.subtype = 0;
    coreLoop->runAction(gatedTxRaw, this, &arg);
    if (arg.rc != 0) return false;
    txDataSent++;
    if (!firstTxDataTraced) {
        firstTxDataTraced = true;
        nativeTrace(ctl, "awdl:first TX DATA len=%u (slot ch %u)", len, (unsigned)engine.cur_channel);
    }
    return true;
}

// Queued data frames: drop what is older than kAwdlTxQMaxAgeUs, send the rest while the slot allows it.
void WTLWirelessNativeAwdl::flushTxQ(uint64_t nowUs) {
    if (!txQ) return;
    while (txQTail != txQHead && nowUs > txQ[txQTail].us + kAwdlTxQMaxAgeUs) {
        txQTail = (txQTail + 1u) % kAwdlTxQ;
        txDataExpired++;
        txExpireWhy[mtk_awdl_tx_block_reason(&engine, nowUs) % 5u]++;   // state at expiry: why the window was shut
    }
    while (txQTail != txQHead && mtk_awdl_tx_window(&engine, nowUs)) {
        if (!sendDataNow(txQ[txQTail].bytes, txQ[txQTail].len)) break;
        txQTail = (txQTail + 1u) % kAwdlTxQ;
    }
    if (txQTail != txQHead) txWaitWhy[mtk_awdl_tx_block_reason(&engine, nowUs) % 5u]++;
}

void WTLWirelessNativeAwdl::completeTx() {
    uint32_t done = 0;
    while (done < pendingCount && txComp) {
        if (txComp->enqueuePackets(&pendingTx[done], 1, 0) != kIOReturnSuccess) break;
        done++;
    }
    if (!done) return;
    pendingCount -= done;
    if (pendingCount) memmove(pendingTx, pendingTx + done, pendingCount * sizeof(pendingTx[0]));
    txCompleted += done;
}

void WTLWirelessNativeAwdl::tick(OSObject *owner, IOTimerEventSource *) {
    WTLWirelessNativeAwdl *a = (WTLWirelessNativeAwdl *)owner;
    if (!a || a->shuttingDown || a->stopping || a->isInactive()) return;
    a->completeTx();
    a->drainRxAf();
    a->drainRxData();
    a->serviceAwdlSched();
    a->serviceAwdlCache();
    if (!a->dpTimer) return;
    uint32_t waitUs = kTickMs * 1000u;
    uint64_t nowAbs = 0, nowNs = 0;
    clock_get_uptime(&nowAbs);
    absolutetime_to_nanoseconds(nowAbs, &nowNs);
    uint64_t nowUs = nowNs / 1000u;
    if ((a->engine.fix_mask & MTK_AWDL_FIX_AWTIMER) && a->engine.sync_enabled && a->nextAwUs) {
        uint64_t d = a->nextAwUs > nowUs ? a->nextAwUs - nowUs + 200u : 200u;   // just past the boundary
        if (d < waitUs) waitUs = (uint32_t)d;
    }
    if (a->pretuneAtUs && a->engine.sync_enabled) {
        // M1: wake at slot end - lead (one-shot: consumed here, set again by the next serviceAwdlSched). Already due
        // (a few us passed since the scheduler ran): 50 us. The engine fires a pre-tune up to 1 ms early.
        uint64_t d = a->pretuneAtUs > nowUs ? a->pretuneAtUs - nowUs : 50u;
        if (d < 50u) d = 50u;
        if (d < waitUs) { waitUs = (uint32_t)d; a->pretuneWakes++; }
        a->pretuneAtUs = 0;
    }
    a->dpTimer->setTimeoutUS(waitUs);
}

void WTLWirelessNativeAwdl::publishAwdlStats(uint64_t nowUs) {
    lastStatsUs = nowUs;
    const uint8_t *m = mtk_awdl_cur_master(&engine, nowUs);
    setProperty("MtkAwdlSyncMaster", (engine.sync_locked && m != engine.self_mac) ? nativeMac(m).s : "self");   // M7 O8: last 2 bytes
    setProperty("MtkAwdlSyncUpdates", (unsigned long long)engine.sync_updates, 32);
    setProperty("MtkAwdlSyncAgeMs", (unsigned long long)(engine.sync_locked && nowUs >= engine.last_sync_us ?
                                                          (nowUs - engine.last_sync_us) / 1000u : 0u), 32);
    int32_t e = engine.last_sync_err_us;
    setProperty("MtkAwdlSyncErrUs", (unsigned long long)(uint32_t)(e < 0 ? -e : e), 32);
    setProperty("MtkAwdlRxInSlot", (unsigned long long)engine.rx_in_slot, 32);
    setProperty("MtkAwdlRxOutOfSlot", (unsigned long long)engine.rx_out_slot, 32);
    // M7 O2.1: |sync error| percentiles since awdl0 started, slot hits / percentiles per minute (MtkAwdlStats.h)
    if (engine.stats.started) {
        mtk_awdl_stats_roll(&engine.stats, nowUs);
        char st[640];
        mtk_awdl_stats_fmt_hist(&engine.stats, st, sizeof(st));
        setProperty("MtkAwdlSyncErrHist", st);
        mtk_awdl_stats_fmt_min(&engine.stats, nowUs, st, sizeof(st));
        setProperty("MtkAwdlSlotMin", st);
    }
    // Z1b3: raster jumps of the followed master (kept out of MtkAwdlSyncErrUs) and why sync frames were not followed
    setProperty("MtkAwdlSyncJumps", (unsigned long long)engine.sync_jumps, 32);
    if (engine.sync_outliers) {
        char ob[80];
        snprintf(ob, sizeof(ob), "n %u last %+d us sub %u", engine.sync_outliers, (int)engine.last_outlier_us,
                 (unsigned)engine.last_outlier_sub);
        setProperty("MtkAwdlSyncOutliers", ob);
    }
    if (engine.sync_jumps) {
        int32_t j = engine.last_jump_us;
        char js[64];
        snprintf(js, sizeof(js), "%s%u us, %llu ms ago", j < 0 ? "-" : "+", (uint32_t)(j < 0 ? -(int64_t)j : j),
                 (unsigned long long)(nowUs >= engine.last_jump_at_us ? (nowUs - engine.last_jump_at_us) / 1000u : 0u));
        setProperty("MtkAwdlSyncJumpLast", js);
    }
    static const char *const kSkip[5] = { "self", "famother", "electself", "weaker", "relay" };
    char sk[128];
    snprintf(sk, sizeof(sk), "self %u famother %u electself %u weaker %u relay %u; last %s; fam %s",
             engine.follow_skip[0], engine.follow_skip[1], engine.follow_skip[2], engine.follow_skip[3], engine.follow_skip[4],
             kSkip[engine.last_skip % 5u], !engine.fam_valid ? "none" : !memcmp(engine.fam_master, engine.self_mac, 6) ? "self" : "remote");
    setProperty("MtkAwdlFollowSkip", sk);
    setProperty("MtkAwdlRxSyncUsed", (unsigned long long)rxSyncUsed, 32);
    if (engine.fix_mask & MTK_AWDL_FIX_HWTSF) {
        setProperty("MtkAwdlRxAgeUsed", (unsigned long long)rxAgeUsed, 32);
        setProperty("MtkAwdlRxAgeNone", (unsigned long long)rxAgeNone, 32);
        setProperty("MtkAwdlRxAgeLast", (unsigned long long)rxAgeLast, 32);
        setProperty("MtkAwdlTsf32Updates", (unsigned long long)engine.tsf32_updates, 32);
        int32_t j = engine.tsf32_jitter_us;
        setProperty("MtkAwdlTsf32JitterUs", (unsigned long long)(uint32_t)(j < 0 ? -j : j), 32);
    }
    setProperty("MtkAwdlRxAfDelivered", (unsigned long long)rxAfDelivered, 32);
    setProperty("MtkAwdlRxAfDropped", (unsigned long long)rxAfDropped, 32);
    setProperty("MtkAwdlRxAfGuardDrop", (unsigned long long)rxAfGuardDrop, 32);
    setProperty("MtkAwdlMonPrepared", (unsigned long long)monPrepared, 32);
    setProperty("MtkAwdlMonPrepFail", (unsigned long long)monPrepFail, 32);
    setProperty("MtkAwdlRxAfNoBufDrop", (unsigned long long)rxAfNoBufDrop, 32);
    setProperty("MtkAwdlRxAfBadOuiDrop", (unsigned long long)rxAfBadOuiDrop, 32);
    setProperty("MtkAwdlRxAfTooBigDrop", (unsigned long long)rxAfTooBigDrop, 32);
    if (bpfProbeSent || bpfProbeSkipped || bpfProbeLeft) {
        setProperty("MtkAwdlBpfProbeSent", (unsigned long long)bpfProbeSent, 32);
        setProperty("MtkAwdlBpfProbeSkipped", (unsigned long long)bpfProbeSkipped, 32);
    }
    setProperty("MtkAwdlPoolRefs", (unsigned long long)(pool ? (uint32_t)pool->getRetainCount() : 0u), 32);
    if (guardVerified) {   // offsets fingerprinted; without that the fields are not read at all
        int ms = mtk_guard_monitor_state((const uint8_t *)this, monAcquireFn);
        setProperty("MtkAwdlMonPkt", mtk_guard_monitor_name(ms));
        char diag[112];
        mtk_guard_monitor_diag((const uint8_t *)this, monAcquireFn, diag, sizeof(diag));
        setProperty("MtkAwdlMonDiag", diag);
    } else {
        setProperty("MtkAwdlMonPkt", "unverified");
    }
    setProperty("MtkAwdlTxPsf", (unsigned long long)txPsfCount, 32);
    setProperty("MtkAwdlRocRequests", (unsigned long long)rocCount, 32);
    if (pretuneCount) setProperty("MtkAwdlRocPretunes", (unsigned long long)pretuneCount, 32);
    // minor 8: the station's channel for the engine (no pre-tune / 8 ms switch guard before a home slot); racy like
    // get_link_info, refreshed once a second
    {
        mtk_chan lc;
        bzero(&lc, sizeof(lc));
        uint16_t home = 0;
        if (ops7 && ops7->v6.get_link_chan && core && ops7->v6.get_link_chan(core, &lc) == 0 && lc.chan > 0 && lc.chan <= 0xffu)
            home = mtk_awdl_ch_key(lc.band, (uint8_t)lc.chan);
        engine.home_ch = home;
    }
    {
        char rf[200];
        snprintf(rf, sizeof(rf), "wakes %u fast %u/%u homeskip %u fail %u psfheld %u oobheld %u oobexp %u capidle %u home %u",
                 pretuneWakes, engine.fast_settles, fastSettleChecks, pretuneHomeSkips, pretuneFails, engine.psf_held,
                 engine.oob_held, engine.oob_expired, rocCapIdle, (unsigned)(engine.home_ch & 0x1ffu));
        setProperty("MtkAwdlReviewFix", rf);
    }
    setProperty("MtkAwdlFamMaster", engine.fam_valid ? "valid" : "none");
    setProperty("MtkAwdlFix", (unsigned long long)engine.fix_mask, 32);
    setProperty("MtkAwdlTxData", (unsigned long long)txDataSent, 32);
    setProperty("MtkAwdlTxDataQueued", (unsigned long long)txDataQueued, 32);
    setProperty("MtkAwdlTxDataExpired", (unsigned long long)(txDataExpired + txDataQFull), 32);
    {
        char why[96];   // reasons 0 open / 1 no sync / 2 settling / 3 master elsewhere / 4 run ends
        snprintf(why, sizeof(why), "expired %u/%u/%u/%u/%u wait %u/%u/%u/%u/%u",
                 txExpireWhy[0], txExpireWhy[1], txExpireWhy[2], txExpireWhy[3], txExpireWhy[4],
                 txWaitWhy[0], txWaitWhy[1], txWaitWhy[2], txWaitWhy[3], txWaitWhy[4]);
        setProperty("MtkAwdlTxWhy", why);
        {
            char aws[64];
            snprintf(aws, sizeof(aws), "posted %u idx %u n %u step %u", (unsigned)awStartPosted, (unsigned)lastAwIdx,
                     (unsigned)chanSeqBlob[5], (unsigned)chanSeqBlob[7]);
            setProperty("MtkAwdlAwStart", aws);
            snprintf(aws, sizeof(aws), "req %u fail %u ind %u lastop %u peers %u", (unsigned)cacheReqs,
                     (unsigned)cacheReqFail, (unsigned)cacheIndPosted, (unsigned)lastCacheOp, (unsigned)engine.peer_count);
            setProperty("MtkAwdlCache", aws);
        }
        snprintf(why, sizeof(why), "off %u nojoin %u scan %u roc %u pendq %u backoff %u ring %u bad %u",
                 txRawFail[2], txRawFail[3], txRawFail[4], txRawFail[5], txRawFail[6], txRawFail[7], txRawFail[8],
                 txRawFail[1] + txRawFail[0]);
        setProperty("MtkAwdlTxFail", why);
        snprintf(why, sizeof(why), "amsdu %u sub %u bad %u | data bad %u ringfull %u",
                 rxAmsdu, rxAmsduSub, rxAmsduBad, rxDataBad, rxDataRingFull);
        setProperty("MtkAwdlRxAgg", why);
        char rxd[256];
        snprintf(rxd, sizeof(rxd), "cls %u deliv %u rfc %u (et %04x len %u dst %04x src %04x p8 %08x p12 %08x) ign %u (data %u why %u) alloc %u enq %u max %u",
                 rxDataCount, rxDataDelivered, rxRfc1042, (unsigned)rxRfcLastEt, rxRfcLastLen,
                 (unsigned)rxRfcLastDst, (unsigned)rxRfcLastSrc, rxRfcLastP8, rxRfcLastP12,
                 rxIgnCount, rxDataIgn, (unsigned)rxDataIgnLastWhy,
                 rxDataAllocFail, rxDataEnqFail, rxDataMaxLen);
        setProperty("MtkAwdlRxDiag", rxd);
    }
    setProperty("MtkAwdlTxAutoMif", (unsigned long long)txAutoMifCount, 32);
    char seq[16 * 4 + 32];
    int o = 0;
    for (uint32_t i = 0; i < MTK_AWDL_EAW_SLOTS && o < (int)sizeof(seq) - 5; i++)
        o += snprintf(seq + o, sizeof(seq) - (size_t)o, "%s%u", i ? " " : "", (unsigned)engine.chan_seq[i]);
    setProperty("MtkAwdlFamSeq", seq);
    o = 0;
    for (uint32_t i = 0; i < MTK_AWDL_EAW_SLOTS && o < (int)sizeof(seq) - 5; i++)
        o += snprintf(seq + o, sizeof(seq) - (size_t)o, "%s%u", i ? " " : "", (unsigned)engine.master_seq[i]);
    setProperty("MtkAwdlMasterSeq", engine.master_seq_valid ? seq : "none");
}

// ---- hand-implemented pure virtuals + generated AWDL ioctl stubs ---------------------------------------------------------

IOReturn WTLWirelessNativeAwdl::setMacAddress(ether_addr &addr) {
    nativeCall(ctl, 'A', 490);
    memcpy(curMac, &addr, 6);
    mtk_awdl_set_mac(&engine, curMac);
    if (radioBound && ops7 && core && coreLoop)
        coreLoop->runAction([](OSObject *o, void *, void *, void *, void *) -> IOReturn {
            WTLWirelessNativeAwdl *a = static_cast<WTLWirelessNativeAwdl *>(o);
            a->ops7->awdl_set_own_mac(a->core, a->curMac);
            return kIOReturnSuccess;
        }, this);
    nativeTrace(ctl, "awdl:setMacAddress %s",
                nativeMac(curMac).s);
    return kIOReturnSuccess;
}

// Verified offsets from AppleBCMWLANProximityInterface (25G342 disassembly)
namespace {
template <typename T> inline void putv(void *p, size_t off, T v) { memcpy((uint8_t *)p + off, &v, sizeof(v)); }
template <typename T> inline T getv(const void *p, size_t off) { T v; memcpy(&v, (const uint8_t *)p + off, sizeof(v)); return v; }
} // namespace

IOReturn WTLWirelessNativeAwdl::getSTATE(apple80211_state_data *d) {
    nativeCall(ctl, 'A', 510);
    if (!d) return kIOReturnBadArgument;
    putv<uint32_t>(d, 0x04, 4u);   // APPLE80211_S_RUN (matches AppleBCMWLANProximityInterface::getSTATE)
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::getCHANNEL(apple80211_channel_data *d) {
    nativeCall(ctl, 'A', 508);
    if (!d) return kIOReturnBadArgument;
    uint32_t ch = engine.master_channel ? engine.master_channel : 44u;
    putv<uint32_t>(d, 0x00, 1u);
    putv<uint32_t>(d, 0x04, 16u);
    putv<uint32_t>(d, 0x08, ch);
    putv<uint32_t>(d, 0x0c, ch <= 14u ? 0x0au : 0x12u);   // 20 MHz + 2.4GHz (0x08) or 5GHz (0x10)
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::getAWDL_SYNC_ENABLED(apple80211_awdl_sync_enabled *d) {
    nativeCall(ctl, 'A', 512);
    if (!d) return kIOReturnBadArgument;
    putv<uint32_t>(d, 0x08, engine.sync_enabled);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::setAWDL_SYNC_ENABLED(apple80211_awdl_sync_enabled *d) {
    nativeCall(ctl, 'A', 537);
    if (!d) return kIOReturnBadArgument;
    uint32_t en = getv<uint32_t>(d, 0x08);
    engine.sync_enabled = en ? 1u : 0u;
    nativeTrace(ctl, "awdl:sync_enabled=%u", engine.sync_enabled);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::getPEER_CACHE_MAXIMUM_SIZE(apple80211_peer_cache_maximum_size *d) {
    nativeCall(ctl, 'A', 517);
    if (!d) return kIOReturnBadArgument;
    putv<uint32_t>(d, 0x04, MTK_AWDL_MAX_PEERS);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::getAWDL_MASTER_CHANNEL(apple80211_awdl_master_channel *d) {
    nativeCall(ctl, 'A', 518);
    if (!d) return kIOReturnBadArgument;
    putv<uint32_t>(d, 0x04, engine.master_channel);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::setAWDL_MASTER_CHANNEL(apple80211_awdl_master_channel *d) {
    nativeCall(ctl, 'A', 543);
    if (!d) return kIOReturnBadArgument;
    engine.master_channel = (uint16_t)getv<uint32_t>(d, 0x04);
    nativeTrace(ctl, "awdl:master_ch=%u", engine.master_channel);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::getAWDL_SECONDARY_MASTER_CHANNEL(apple80211_awdl_secondary_master_channel *d) {
    nativeCall(ctl, 'A', 524);
    if (!d) return kIOReturnBadArgument;
    putv<uint32_t>(d, 0x04, engine.secondary_channel);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::setAWDL_SECONDARY_MASTER_CHANNEL(apple80211_awdl_secondary_master_channel *d) {
    nativeCall(ctl, 'A', 552);
    if (!d) return kIOReturnBadArgument;
    engine.secondary_channel = (uint16_t)getv<uint32_t>(d, 0x04);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::getAWDL_SYNC_STATE(apple80211_awdl_sync_state *d) {
    nativeCall(ctl, 'A', 519);
    if (!d) return kIOReturnBadArgument;
    putv<uint32_t>(d, 0x04, syncState);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::setAWDL_SYNC_STATE(apple80211_awdl_sync_state *d) {
    nativeCall(ctl, 'A', 544);
    if (!d) return kIOReturnBadArgument;
    syncState = getv<uint32_t>(d, 0x04);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::getAWDL_PRESENCE_MODE(apple80211_awdl_presence_mode *d) {
    nativeCall(ctl, 'A', 521);
    if (!d) return kIOReturnBadArgument;
    putv<uint32_t>(d, 0x04, presenceMode);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::setAWDL_PRESENCE_MODE(apple80211_awdl_presence_mode *d) {
    nativeCall(ctl, 'A', 546);
    if (!d) return kIOReturnBadArgument;
    presenceMode = getv<uint32_t>(d, 0x04);
    nativeTrace(ctl, "awdl:presence=%u", presenceMode);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::setAWDL_BSSID(apple80211_awdl_bssid *d) {
    nativeCall(ctl, 'A', 540);
    if (!d) return kIOReturnBadArgument;
    const uint8_t *b = (const uint8_t *)d + 4;
    mtk_awdl_set_bssid(&engine, b);
    nativeTrace(ctl, "awdl:bssid %s", nativeMac(b).s);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::setAWDL_SYNC_FRAME_TEMPLATE(apple80211_awdl_sync_frame_template *d) {
    nativeCall(ctl, 'A', 549);
    if (!d) return kIOReturnBadArgument;
    uint32_t len = getv<uint32_t>(d, 0x04);
    const uint8_t *ptr = getv<const uint8_t *>(d, 0x08);
    if (!ptr || !kernelPtr(ptr) || len == 0 || len > MTK_AWDL_MAX_TEMPLATE) return kIOReturnBadArgument;
    int rc = mtk_awdl_set_psf_template(&engine, ptr, len);
    if (rc == 0) {
        char tb[200];
        int w = snprintf(tb, sizeof(tb), "len=%u:", len);
        size_t o = 0;
        while (o + 3u <= len && w < (int)sizeof(tb) - 16) {
            uint16_t tl = (uint16_t)ptr[o + 1] | ((uint16_t)ptr[o + 2] << 8);
            if (o + 3u + tl > len) break;
            w += snprintf(tb + w, sizeof(tb) - (size_t)w, " %u:%u", (unsigned)ptr[o], (unsigned)tl);
            o += 3u + tl;
        }
        setProperty("MtkAwdlPsfTlvs", tb);
    }
    return rc == 0 ? kIOReturnSuccess : kIOReturnBadArgument;
}

IOReturn WTLWirelessNativeAwdl::getSSID(apple80211_ssid_data *d) {
    nativeCall(ctl, 'A', 507);
    if (!d) return kIOReturnBadArgument;
    bzero(d, 40);
    putv<uint32_t>(d, 0x00, 1u);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::getAWDL_ELECTION_ID(apple80211_awdl_election_id *d) {
    nativeCall(ctl, 'A', 514);
    if (!d) return kIOReturnBadArgument;
    putv<uint32_t>(d, 0x04, electionId);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::setAWDL_ELECTION_ID(apple80211_awdl_election_id *d) {
    nativeCall(ctl, 'A', 539);
    if (!d) return kIOReturnBadArgument;
    electionId = getv<uint32_t>(d, 0x04);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::getAWDL_ELECTION_METRIC(apple80211_awdl_election_metric *d) {
    nativeCall(ctl, 'A', 515);
    if (!d) return kIOReturnBadArgument;
    putv<uint32_t>(d, 0x04, electionMetric);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::setAWDL_ELECTION_METRIC(apple80211_awdl_election_metric *d) {
    nativeCall(ctl, 'A', 541);
    if (!d) return kIOReturnBadArgument;
    electionMetric = getv<uint32_t>(d, 0x04);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::getAWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE(apple80211_awdl_sync_channel_sequence *d) {
    nativeCall(ctl, 'A', 516);
    if (!d) return kIOReturnBadArgument;
    // Verified in AppleBCMWLANProximityInterface (25G342): header 0x0c (+0x05=length<=32), + up to 32*12B channels (396B total).
    memcpy(d, chanSeqBlob, sizeof(chanSeqBlob));
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::setAWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE(apple80211_awdl_sync_channel_sequence *d) {
    nativeCall(ctl, 'A', 542);
    if (!d) return kIOReturnBadArgument;
    memcpy(chanSeqBlob, d, sizeof(chanSeqBlob));
    uint8_t count = ((const uint8_t *)d)[0x05];
    if (count > 32u) count = 32u;
    chanSeqBlobLen = 0x0cu + (uint32_t)count * 0x0cu;
    if (chanSeqBlobLen > sizeof(chanSeqBlob)) chanSeqBlobLen = sizeof(chanSeqBlob);
    uint16_t seq[MTK_AWDL_EAW_SLOTS] = {};
    uint32_t slots = count < MTK_AWDL_EAW_SLOTS ? count : MTK_AWDL_EAW_SLOTS;
    for (uint32_t i = 0; i < slots; i++) {
        uint32_t ch = getv<uint32_t>(d, 0x0cu + i * 0x0cu + 0x04u);
        uint32_t fl = getv<uint32_t>(d, 0x0cu + i * 0x0cu + 0x08u);
        // H7: a 6 GHz entry (flag 0x2000) keeps its band, so it is neither "home" on 5 GHz nor a 5 GHz ROC
        seq[i] = (engine.fix_mask & MTK_AWDL_FIX_BAND) ? mtk_awdl_ch_from_a80211(ch, fl) : (uint16_t)(ch & 0xffffu);
    }
    if (slots > 0) mtk_awdl_set_chan_seq(&engine, seq, engine.master_channel, engine.secondary_channel);
    if (!chanSeqTraced) {
        chanSeqTraced = true;
        nativeTrace(ctl, "awdl:chanSeq n=%u [%u,%u,%u,%u]", (unsigned)count,
                    (unsigned)seq[0], (unsigned)seq[1], (unsigned)seq[2], (unsigned)seq[3]);
    }
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::getAWDL_ELECTION_PARAMS(apple80211_awdl_election_params *d) {
    nativeCall(ctl, 'A', 522);
    if (!d) return kIOReturnBadArgument;
    memcpy(d, electionParamsBlob, sizeof(electionParamsBlob));
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::setAWDL_ELECTION_PARAMS(apple80211_awdl_election_params *d) {
    nativeCall(ctl, 'A', 550);
    if (!d) return kIOReturnBadArgument;
    memcpy(electionParamsBlob, d, sizeof(electionParamsBlob));
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::getAWDL_AF_TX_MODE(apple80211_awdl_af_tx_mode *d) {
    nativeCall(ctl, 'A', 525);
    if (!d) return kIOReturnBadArgument;
    putv<uint32_t>(d, 0x00, 1);
    putv<uint32_t>(d, 0x04, afTxMode);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::setAWDL_AF_TX_MODE(apple80211_awdl_af_tx_mode *d) {
    nativeCall(ctl, 'A', 553);
    if (!d) return kIOReturnBadArgument;
    afTxMode = getv<uint32_t>(d, 0x04);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::setAWDL_PEER_TRAFFIC_REGISTRATION(apple80211_awdl_peer_traffic_registration *d) {
    nativeCall(ctl, 'A', 551);
    return d ? kIOReturnSuccess : kIOReturnBadArgument;
}

IOReturn WTLWirelessNativeAwdl::getAWDL_ELECTION_RSSI_THRESHOLDS(apple80211_awdl_election_rssi_thresholds *d) {
    nativeCall(ctl, 'A', 520);
    return d ? kIOReturnSuccess : kIOReturnBadArgument;
}

IOReturn WTLWirelessNativeAwdl::setAWDL_ELECTION_RSSI_THRESHOLDS(apple80211_awdl_election_rssi_thresholds *d) {
    nativeCall(ctl, 'A', 545);
    return d ? kIOReturnSuccess : kIOReturnBadArgument;
}

IOReturn WTLWirelessNativeAwdl::getAWDL_SYNC_PARAMS(apple80211_awdl_sync_params *d) {
    nativeCall(ctl, 'A', 511);
    if (!d) return kIOReturnBadArgument;
    putv<uint32_t>(d, 0x04, (uint32_t)engine.aw_period_tu);
    putv<uint32_t>(d, 0x08, (uint32_t)engine.aw_len_tu);
    putv<uint32_t>(d, 0x0c, (uint32_t)engine.psf_interval_tu);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::setAWDL_SYNC_PARAMS(apple80211_awdl_sync_params *d) {
    nativeCall(ctl, 'A', 536);
    if (!d) return kIOReturnBadArgument;
    uint32_t period = getv<uint32_t>(d, 0x04);
    uint32_t len = getv<uint32_t>(d, 0x08);
    uint32_t psf = getv<uint32_t>(d, 0x0c);
    mtk_awdl_set_sync_params(&engine, engine.sync_enabled,
                             (period >= 16u && period <= 512u) ? (uint16_t)period : engine.aw_period_tu,
                             (len >= 4u && len <= 128u) ? (uint16_t)len : engine.aw_len_tu,
                             (psf >= 16u && psf <= 512u) ? (uint16_t)psf : engine.psf_interval_tu);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::setPEER_CACHE_CONTROL(apple80211_peer_cache_control *d) {
    nativeCall(ctl, 'A', 547);
    if (!d) return kIOReturnBadArgument;
    uint32_t op = getv<uint32_t>(d, 0x04);
    const uint8_t *mac = (const uint8_t *)d + 0x08;
    uint64_t nowAbs = 0, nowNs = 0;
    clock_get_uptime(&nowAbs);
    absolutetime_to_nanoseconds(nowAbs, &nowNs);
    if (op == 2u) {
        mtk_awdl_peer_remove(&engine, mac);
    } else {
        mtk_awdl_peer_add(&engine, mac, nowNs / 1000u);
    }
    if (engine.fix_mask & MTK_AWDL_FIX_CACHE) queueCacheInd(mac, op == 2u ? 3u : 1u);   // posted from the tick
    lastCacheOp = op;
    nativeTrace(ctl, "awdl:peer_cache op=%u mac=%s n=%u",
                op, nativeMac(mac).s, engine.peer_count);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::setAWDL_OOB_REQUEST(apple80211_awdl_oob_request *d) {
    nativeCall(ctl, 'A', 548);
    if (!d) return kIOReturnBadArgument;
    // Verified apple80211_awdl_oob_request layout (AppleBCMWLANProximityInterface, 25G332/25G342):
    // +0x14 u16 channel, +0x16..+0x1b dst_mac[6], +0x28 u16 payload_len, +0x30 const uint8_t *payload_ptr
    uint16_t ch = getv<uint16_t>(d, 0x14);
    if (ch == 0 || ch > 177) ch = engine.cur_channel ? engine.cur_channel : (engine.master_channel ? engine.master_channel : 6u);
    uint8_t dst[6];
    memcpy(dst, (const uint8_t *)d + 0x16, 6);
    if ((dst[0] | dst[1] | dst[2] | dst[3] | dst[4] | dst[5]) == 0) memset(dst, 0xff, 6);
    uint16_t plen = getv<uint16_t>(d, 0x28);
    const uint8_t *pptr = getv<const uint8_t *>(d, 0x30);
    if (radioBound && ops7 && core && coreLoop && scratch) {
        AwdlTxArg rarg = {};
        rarg.channel = ch;
        rarg.rocMs = 48;
        coreLoop->runAction(gatedRoc, this, &rarg);
        if (pptr && kernelPtr(pptr) && plen > 0 && plen <= MTK_AWDL_MAX_TEMPLATE) {
            uint64_t nowAbs = 0, nowNs = 0;
            clock_get_uptime(&nowAbs);
            absolutetime_to_nanoseconds(nowAbs, &nowNs);
            int n = buildAwdlActionWithHdr(&engine, dst, MTK_AWDL_AF_SUBTYPE_MIF, nowNs / 1000u,
                                           pptr, plen,
                                           scratch->bodyBuf, sizeof(scratch->bodyBuf),
                                           scratch->afBuf, sizeof(scratch->afBuf));
            if (n > 0) {
                AwdlTxArg arg = {};
                arg.frame = scratch->afBuf;
                arg.len = (uint32_t)n;
                arg.subtype = 13;
                coreLoop->runAction(gatedTxRaw, this, &arg);
                if (arg.rc == 0) {
                    txOobCount++;
                    if (!firstTxOobTraced) {
                        firstTxOobTraced = true;
                        nativeTrace(ctl, "awdl:first TX OOB len=%d ch=%u b0=%02x dst=%s",
                                    n, (unsigned)ch, (unsigned)pptr[0],
                                    nativeMac(dst).s);
                    }
                }
            }
        }
    }
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::setAWDL_OOB_AUTO_REQUEST(apple80211_awdl_oob_request *d) {
    nativeCall(ctl, 'A', 557);
    if (!d) return kIOReturnBadArgument;
    uint16_t ch = getv<uint16_t>(d, 0x14);
    if (ch == 0 || ch > 177) ch = engine.master_channel ? engine.master_channel : 6u;
    uint8_t dst[6];
    memcpy(dst, (const uint8_t *)d + 0x16, 6);
    if ((dst[0] | dst[1] | dst[2] | dst[3] | dst[4] | dst[5]) == 0) memset(dst, 0xff, 6);
    uint16_t plen = getv<uint16_t>(d, 0x28);
    const uint8_t *pptr = getv<const uint8_t *>(d, 0x30);
    if (!pptr || plen == 0) {
        autoMifLen = 0;
        return kIOReturnSuccess;
    }
    if (plen > MTK_AWDL_MAX_TEMPLATE || !scratch || !kernelPtr(pptr)) return kIOReturnBadArgument;
    bool changed = (plen != autoMifLen || ch != autoMifCh);
    memcpy(scratch->autoMifBuf, pptr, plen);
    memcpy(autoMifDst, dst, 6);
    autoMifLen = plen;
    autoMifCh = ch;
    lastAutoMifUs = 0;
    if (changed || autoMifSetCount < 4) {
        autoMifSetCount++;
        nativeTrace(ctl, "awdl:autoMIF set len=%u ch=%u b0=%02x", (unsigned)plen, (unsigned)ch, (unsigned)pptr[0]);
    }
    if ((engine.fix_mask & MTK_AWDL_FIX_SLOTTX) && engine.sync_enabled) {
        txAutoMifSkipped++;   // sent by serviceAwdlSched inside the next slot
    } else if (radioBound && ops7 && core && coreLoop) {
        uint64_t nowAbs = 0, nowNs = 0;
        clock_get_uptime(&nowAbs);
        absolutetime_to_nanoseconds(nowAbs, &nowNs);
        AwdlTxArg rarg = {};
        rarg.channel = ch;
        rarg.rocMs = 48;
        coreLoop->runAction(gatedRoc, this, &rarg);
        int n = buildAwdlActionWithHdr(&engine, autoMifDst, MTK_AWDL_AF_SUBTYPE_MIF, nowNs / 1000u,
                                       scratch->autoMifBuf, autoMifLen,
                                       scratch->bodyBuf, sizeof(scratch->bodyBuf),
                                       scratch->afBuf, sizeof(scratch->afBuf));
        if (n > 0) {
            AwdlTxArg arg = {};
            arg.frame = scratch->afBuf;
            arg.len = (uint32_t)n;
            arg.subtype = 13;
            coreLoop->runAction(gatedTxRaw, this, &arg);
            if (arg.rc == 0) txAutoMifCount++;
        }
    }
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNativeAwdl::setPSF_DWELL(apple80211_awdl_psf_dwell_params *d) {
    nativeCall(ctl, 'A', 567);
    return d ? kIOReturnSuccess : kIOReturnBadArgument;
}

#define MTK_AWDL_DEFS
#include "awdl_stubs.inc"
#undef MTK_AWDL_DEFS
