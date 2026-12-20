// <wtl> project: wtlwireless | file: src/native/MtkAwdlGuard.h | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// Guard for the AWDL action-frame hand-off to IO80211 (shutdown panic 2026-12-04 09:02 and 16:39).
//
// What happens inside IO80211Family 1200.13.1 (UUID 4C2B4969-2B92-3646-9512-C1769BE0F9A4, identical in the 25G332 and the
// 25G342 kernel collection) and IOSkywalkFamily (A6EDB8DB-175B-3A49-8919-5769FCDB6BED), read from the local disassembly:
//   - IO80211AWDLPeerManager::actionFrameInput(buf, flags, meta, metaLen) owns buf on every path: it processes it and calls
//     buf->returnBuffer() (vtable 0x118), or queues it in its AF ring (async), or drops it with sendToBpfTap + returnBuffer.
//     metaLen >= 0x49 traps (ud2). IO80211VirtualInterface::bpfTapInput(buf, 0x0c, ...) forwards to the peer manager's
//     actionFrameInput (vtable 0x238) itself and owns buf the same way. The driver must never return buf after the call.
//   - Every path can reach IO80211VirtualInterface::sendToBpfTap(vif = pm->ivars(+0x18)->+0x560, the awdl0 interface),
//     which copies the frame into the interface's BPF monitor packet: vif->ivars(+0x128)->+0x40, an IOSkywalkPacket that
//     IO80211VirtualInterface::setInterfaceEnable(true) allocated (allocBpfResources) from getTxPacketPool(), our own
//     WTLWirelessAwdlPool. Only IO80211VirtualInterface::stop frees it (freeBpfResources).
//   - allocBpfResources only calls pool->allocatePacket (acquireWithPacketHandle), setDataOffset(0) and setHeadroom(0); it never
//     prepares the packet. Buffers are attached to an IOSkywalkPacket only in prepareWithQueue, so the monitor packet of a
//     healthy interface has packet->buffers(+0x30)[0] == NULL and getPacketBufferCount (+0x64) == 0. That is the normal state
//     ("unprepared"), not a fault: the guard of 7e80b80 read it as "broken" and stopped every AF (Slot-2 test 2026-12-05).
//   - sendToBpfTap returns at once unless the caller holds the interface's work-queue gate (getWorkQueue()->inGate()); with
//     the gate it calls getDataVirtualAddress, which reads buffers[0]->segment (+0x58) without a check. actionFrameInput
//     calls sendToBpfTap (with the AF buffer) when actionFrameProcessInput returns true, and in async mode for an invalid
//     AF or a full AF ring. actionFrameProcessInput returns true for an AF that isValidAF rejects (metaLen < 0x48, empty
//     buffer, wrong OUI: "BAD OUI in AF") and when IO80211AWDLPeer::actionFrameReport asks for it; the call does not
//     depend on a BPF listener on awdl0 (sendToBpfTap checks only the gate and _monitorPacket != NULL). Our tick runs in
//     that gate, so such an AF reads NULL+0x58: exactly the panics (shutdown 2026-12-04, Slot 4b 2026-12-05 14:55 after
//     ~6 min AWDL: CR2 0x58, RDI 0, tick -> drainRxAf -> actionFrameInput+0x2ea -> sendToBpfTap+0x9d ->
//     getDataVirtualAddress -> getMemorySegment). How often it happens depends on which frames arrive, not on the time.
//   - sendToBpfTap with a buffer: lock ivars+0x30, monitor->setDataLength(len) (only with exactly one buffer attached),
//     memcpy into monitor->getDataVirtualAddress() (no size check: len must fit the pool's buffer), tap, unlock.
//   - The fix (Track G): prepare the monitor packet ourselves, prepareWithQueue(NULL, 0, 0) as drainRxData does for its
//     RX packets. That attaches the packet's own buflet (nbufs 1, flag bit 1); IOSkywalkPacketBufferPool::deallocatePacket
//     (freeBpfResources) completes a prepared packet before disposePacket, so the free path stays as Apple's. Done under
//     the interface's BPF lock (ivars+0x30, fingerprinted) and in the work-queue gate, the same as sendToBpfTap.
//   - IOSkywalkPacketBufferPool::disposeAllPackets calls disposePacket on each acquired packet: kern_packet handle (+0x28)
//     and flags (+0x58, bit 0 = acquired) become 0. Only that state ("disposed") and missing ivars / buffer array stop the
//     hand-off; an acquired packet without a buffer passes.
// The guard checks that state before each hand-off. The offsets are not trusted blindly: the code bytes that use them are
// compared at start (fingerprints below); without a match the guard drops every frame ("unverified"). At run time the
// packet's vtable slot for acquireWithPacketHandle must be the fingerprinted function, otherwise the packet is of another
// class and its state is reported as "foreign" (not blocked: the fields are unknown, a wrong guess must not kill AWDL RX).
//
// Pure C, header only, no kernel calls: tests/native/awdl_guard_test.c runs it against fake objects.
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define MTK_GUARD_VIF_IVARS        0x128u   // IO80211VirtualInterface: ivars pointer (first member after IO80211SkywalkInterface, 296 bytes)
#define MTK_GUARD_IVARS_LOCK       0x30u    // ivars: IOLock around the monitor packet (sendToBpfTap, freeBpfResources)
#define MTK_GUARD_IVARS_MONPKT     0x40u    // ivars: _monitorPacket (IOSkywalkPacket *), checked by sendToBpfTap
#define MTK_GUARD_PKT_BUFFERS      0x30u    // IOSkywalkPacket: buffer array; [0] is the IOSkywalkPacketBuffer
#define MTK_GUARD_PKT_HANDLE       0x28u    // IOSkywalkPacket: kern_packet handle (acquireWithPacketHandle sets, disposePacket clears)
#define MTK_GUARD_PKT_FLAGS        0x58u    // IOSkywalkPacket: uint16 flags, bit 0 acquired, bit 1 prepared
#define MTK_GUARD_PKT_NBUFS        0x64u    // IOSkywalkPacket: uint32 attached buffers (prepareWithQueue sets it)
#define MTK_GUARD_PKT_VT_ACQUIRE   0x1d8u   // IOSkywalkPacket vtable: acquireWithPacketHandle(unsigned long long, unsigned int)
#define MTK_GUARD_PM_IVARS         0x18u    // IO80211PeerManager: ivars pointer
#define MTK_GUARD_PMIVARS_VIF      0x560u   // peer manager ivars: the virtual interface it was created for

// IOSkywalkPacket::getDataVirtualAddress: push rbp; mov rbp,rsp; push r14; push rbx; mov rax,[rdi+0x30]; mov rbx,[rax]
static const uint8_t mtk_guard_fp_getdva[] = { 0x55, 0x48, 0x89, 0xe5, 0x41, 0x56, 0x53, 0x48, 0x8b, 0x47, 0x30, 0x48, 0x8b, 0x18 };
// IO80211VirtualInterface::sendToBpfTap: mov rax,[r14+0x128]; cmp qword [rax+0x40],0
static const uint8_t mtk_guard_fp_bpftap[] = { 0x49, 0x8b, 0x86, 0x28, 0x01, 0x00, 0x00, 0x48, 0x83, 0x78, 0x40, 0x00 };
// sendToBpfTap right after that check: je <log>; mov rdi,[rax+0x30]; call (lck_mtx_lock of the BPF lock)
static const uint8_t mtk_guard_fp_bpflock[] = { 0x48, 0x8b, 0x78, 0x30, 0xe8 };
// IO80211PeerManager::initWithInterface: mov [rax+0x560],r12 (rax = this->ivars, r12 = the virtual interface)
static const uint8_t mtk_guard_fp_pminit[] = { 0x4c, 0x89, 0xa0, 0x60, 0x05, 0x00, 0x00 };
// IO80211SkywalkInterface::getPeerManager: return this->ivars(+0x120)->+0x28 (the pointer createPeerManager stored)
static const uint8_t mtk_guard_fp_getpm[] = { 0x55, 0x48, 0x89, 0xe5, 0x48, 0x8b, 0x87, 0x20, 0x01, 0x00, 0x00, 0x48, 0x8b, 0x40, 0x28, 0x5d, 0xc3 };

// IOSkywalkPacket::acquireWithPacketHandle: mov [rdi+0x5c],edx; mov [rdi+0x28],rsi; mov word [rdi+0x58],1
static const uint8_t mtk_guard_fp_acquire[] = { 0x55, 0x48, 0x89, 0xe5, 0x89, 0x57, 0x5c, 0x48, 0x89, 0x77, 0x28,
                                                0x66, 0xc7, 0x47, 0x58, 0x01, 0x00, 0x5d, 0xc3 };
// IOSkywalkPacket::getPacketBufferCount: mov eax,[rdi+0x64]
static const uint8_t mtk_guard_fp_nbufs[] = { 0x55, 0x48, 0x89, 0xe5, 0x8b, 0x47, 0x64, 0x5d, 0xc3 };

// A kext's call target may be a jump stub: follow at most two "jmp rel32" / "jmp [rip+rel32]".
static inline const uint8_t *mtk_guard_follow(const uint8_t *p) {
    for (int i = 0; i < 2 && p; i++) {
        if (p[0] == 0xe9) {
            int32_t r;
            memcpy(&r, p + 1, 4);
            p = p + 5 + r;
        } else if (p[0] == 0xff && p[1] == 0x25) {
            int32_t r;
            memcpy(&r, p + 2, 4);
            const uint8_t *slot = p + 6 + r;
            memcpy(&p, slot, sizeof(p));
        } else {
            break;
        }
    }
    return p;
}

// offset of needle in hay[0..n), or -1
static inline long mtk_guard_find(const uint8_t *hay, size_t n, const uint8_t *needle, size_t m) {
    if (!hay || !needle || !m || m > n) return -1;
    for (size_t i = 0; i + m <= n; i++)
        if (hay[i] == needle[0] && !memcmp(hay + i, needle, m)) return (long)i;
    return -1;
}

// LC_UUID of a 64-bit Mach-O image at hdr, with avail readable bytes. 0 = found.
static inline int mtk_guard_macho_uuid(const uint8_t *hdr, size_t avail, uint8_t uuid[16]) {
    if (!hdr || !uuid || avail < 32) return -1;
    uint32_t magic, ncmds, sizeofcmds;
    memcpy(&magic, hdr, 4);
    memcpy(&ncmds, hdr + 16, 4);
    memcpy(&sizeofcmds, hdr + 20, 4);
    if (magic != 0xfeedfacfu || ncmds == 0 || ncmds > 512 || sizeofcmds > avail - 32) return -2;
    size_t off = 32, end = 32 + (size_t)sizeofcmds;
    for (uint32_t i = 0; i < ncmds && off + 8 <= end; i++) {
        uint32_t cmd, cmdsize;
        memcpy(&cmd, hdr + off, 4);
        memcpy(&cmdsize, hdr + off + 4, 4);
        if (cmdsize < 8 || off + cmdsize > end) return -3;
        if (cmd == 0x1bu) {   // LC_UUID
            if (cmdsize < 24) return -3;
            memcpy(uuid, hdr + off + 8, 16);
            return 0;
        }
        off += cmdsize;
    }
    return -4;
}

// "4C2B4969-2B92-3646-9512-C1769BE0F9A4" -> 16 bytes. 0 = ok.
static inline int mtk_guard_parse_uuid(const char *s, uint8_t out[16]) {
    if (!s || !out) return -1;
    int n = 0, hi = -1;
    for (; *s && n < 16; s++) {
        int v;
        if (*s == '-') continue;
        if (*s >= '0' && *s <= '9') v = *s - '0';
        else if (*s >= 'a' && *s <= 'f') v = *s - 'a' + 10;
        else if (*s >= 'A' && *s <= 'F') v = *s - 'A' + 10;
        else return -1;
        if (hi < 0) { hi = v; continue; }
        out[n++] = (uint8_t)(hi << 4 | v);
        hi = -1;
    }
    return (n == 16 && hi < 0 && !*s) ? 0 : -1;
}

// 1 = the peer manager belongs to vif (the interface sendToBpfTap will use), 0 = not / unknown
static inline int mtk_guard_pm_owns(const uint8_t *pm, const void *vif) {
    if (!pm || !vif) return 0;
    const uint8_t *ivars;
    memcpy(&ivars, pm + MTK_GUARD_PM_IVARS, sizeof(ivars));
    if (!ivars) return 0;
    const void *owner;
    memcpy(&owner, ivars + MTK_GUARD_PMIVARS_VIF, sizeof(owner));
    return owner == vif;
}

// BPF monitor packet of an IO80211VirtualInterface (vif = the interface sendToBpfTap gets: pm->ivars(+0x18)->+0x560)
enum {
    MTK_MON_NO_VIF      = -4,   // blocks: no interface
    MTK_MON_NO_IVARS    = -3,   // blocks: vif->ivars NULL, sendToBpfTap would read NULL+0x40
    MTK_MON_NO_BUFARRAY = -2,   // blocks: packet without buffer array (initWithPool always allocates one)
    MTK_MON_DISPOSED    = -1,   // blocks: no buffer and no longer acquired, the pool disposed the packet
    MTK_MON_NONE        = 0,    // no packet: sendToBpfTap only logs
    MTK_MON_READY       = 1,    // packet with a buffer attached
    MTK_MON_UNPREPARED  = 2,    // acquired, no buffer attached: the normal state after allocBpfResources
    MTK_MON_FOREIGN     = 3,    // packet of another class (vtable slot differs): fields unknown, not blocked
};

// acquire_fn: the fingerprinted IOSkywalkPacket::acquireWithPacketHandle (NULL = skip the class check, host tests only)
static inline int mtk_guard_monitor_state(const uint8_t *vif, const void *acquire_fn) {
    if (!vif) return MTK_MON_NO_VIF;
    const uint8_t *ivars, *pkt;
    memcpy(&ivars, vif + MTK_GUARD_VIF_IVARS, sizeof(ivars));
    if (!ivars) return MTK_MON_NO_IVARS;
    memcpy(&pkt, ivars + MTK_GUARD_IVARS_MONPKT, sizeof(pkt));
    if (!pkt) return MTK_MON_NONE;
    if (acquire_fn) {
        const uint8_t *vt;
        const void *slot;
        memcpy(&vt, pkt, sizeof(vt));
        if (!vt) return MTK_MON_FOREIGN;
        memcpy(&slot, vt + MTK_GUARD_PKT_VT_ACQUIRE, sizeof(slot));
        if (slot != acquire_fn) return MTK_MON_FOREIGN;
    }
    const uint8_t *bufs, *buf0;
    memcpy(&bufs, pkt + MTK_GUARD_PKT_BUFFERS, sizeof(bufs));
    if (!bufs) return MTK_MON_NO_BUFARRAY;
    memcpy(&buf0, bufs, sizeof(buf0));
    if (buf0) return MTK_MON_READY;
    uint16_t flags;
    const void *handle;
    memcpy(&flags, pkt + MTK_GUARD_PKT_FLAGS, sizeof(flags));
    memcpy(&handle, pkt + MTK_GUARD_PKT_HANDLE, sizeof(handle));
    return ((flags & 1u) && handle) ? MTK_MON_UNPREPARED : MTK_MON_DISPOSED;
}

static inline const char *mtk_guard_monitor_name(int state) {
    switch (state) {
    case MTK_MON_NO_VIF:      return "no-vif";
    case MTK_MON_NO_IVARS:    return "no-ivars";
    case MTK_MON_NO_BUFARRAY: return "no-bufarray";
    case MTK_MON_DISPOSED:    return "disposed";
    case MTK_MON_NONE:        return "none";
    case MTK_MON_READY:       return "ok";
    case MTK_MON_UNPREPARED:  return "unprepared";
    case MTK_MON_FOREIGN:     return "foreign";
    default:                  return "?";
    }
}

// Why the hand-off must stop, NULL = go ahead. Every block carries its own reason.
static inline const char *mtk_guard_block_reason(int state) {
    switch (state) {
    case MTK_MON_NO_VIF:      return "BPF monitor: no interface";
    case MTK_MON_NO_IVARS:    return "BPF monitor: interface without ivars";
    case MTK_MON_NO_BUFARRAY: return "BPF monitor packet without buffer array";
    case MTK_MON_DISPOSED:    return "BPF monitor packet disposed by the pool";
    default:                  return NULL;
    }
}

static inline void mtk_guard_cat(char *out, size_t n, size_t *len, const char *s) {
    while (*s && *len + 1 < n) out[(*len)++] = *s++;
    out[*len] = 0;
}

// Diagnosis without addresses: "ivars=nonnull pkt=nonnull class=base bufs=nonnull buf0=null nbufs=0 acq=1 handle=nonnull".
// Reads the same fields as mtk_guard_monitor_state; stops at the first NULL pointer.
static inline void mtk_guard_monitor_diag(const uint8_t *vif, const void *acquire_fn, char *out, size_t n) {
    size_t len = 0;
    if (!out || !n) return;
    out[0] = 0;
    if (!vif) { mtk_guard_cat(out, n, &len, "vif=null"); return; }
    const uint8_t *ivars, *pkt, *bufs, *buf0, *vt = NULL;
    memcpy(&ivars, vif + MTK_GUARD_VIF_IVARS, sizeof(ivars));
    mtk_guard_cat(out, n, &len, ivars ? "ivars=nonnull" : "ivars=null");
    if (!ivars) return;
    memcpy(&pkt, ivars + MTK_GUARD_IVARS_MONPKT, sizeof(pkt));
    mtk_guard_cat(out, n, &len, pkt ? " pkt=nonnull" : " pkt=null");
    if (!pkt) return;
    if (acquire_fn) {
        const void *slot = NULL;
        memcpy(&vt, pkt, sizeof(vt));
        if (vt) memcpy(&slot, vt + MTK_GUARD_PKT_VT_ACQUIRE, sizeof(slot));
        mtk_guard_cat(out, n, &len, slot == acquire_fn ? " class=base" : " class=foreign");
        if (slot != acquire_fn) return;
    }
    memcpy(&bufs, pkt + MTK_GUARD_PKT_BUFFERS, sizeof(bufs));
    mtk_guard_cat(out, n, &len, bufs ? " bufs=nonnull" : " bufs=null");
    if (!bufs) return;
    memcpy(&buf0, bufs, sizeof(buf0));
    mtk_guard_cat(out, n, &len, buf0 ? " buf0=nonnull" : " buf0=null");
    uint32_t nb;
    uint16_t flags;
    const void *handle;
    memcpy(&nb, pkt + MTK_GUARD_PKT_NBUFS, sizeof(nb));
    memcpy(&flags, pkt + MTK_GUARD_PKT_FLAGS, sizeof(flags));
    memcpy(&handle, pkt + MTK_GUARD_PKT_HANDLE, sizeof(handle));
    mtk_guard_cat(out, n, &len, nb == 0 ? " nbufs=0" : (nb == 1 ? " nbufs=1" : " nbufs=many"));
    mtk_guard_cat(out, n, &len, (flags & 1u) ? " acq=1" : " acq=0");
    mtk_guard_cat(out, n, &len, (flags & 2u) ? " prep=1" : " prep=0");
    mtk_guard_cat(out, n, &len, handle ? " handle=nonnull" : " handle=null");
}

// The monitor packet and its lock (NULL when there are no ivars). Only after the fingerprints matched.
static inline uint8_t *mtk_guard_monitor_pkt(const uint8_t *vif) {
    if (!vif) return NULL;
    uint8_t *ivars, *pkt;
    memcpy(&ivars, vif + MTK_GUARD_VIF_IVARS, sizeof(ivars));
    if (!ivars) return NULL;
    memcpy(&pkt, ivars + MTK_GUARD_IVARS_MONPKT, sizeof(pkt));
    return pkt;
}
static inline void *mtk_guard_monitor_lock(const uint8_t *vif) {
    if (!vif) return NULL;
    uint8_t *ivars;
    void *lk;
    memcpy(&ivars, vif + MTK_GUARD_VIF_IVARS, sizeof(ivars));
    if (!ivars) return NULL;
    memcpy(&lk, ivars + MTK_GUARD_IVARS_LOCK, sizeof(lk));
    return lk;
}

// What to do with the monitor packet before an AF goes to IO80211 (Track G panic fix). mode = boot-arg mtkawdlmonprep:
// 0 old behaviour (pass), 1 prepare an unprepared packet (default), 2 never prepare, drop the AF instead.
enum { MTK_MONPREP_PASS = 0, MTK_MONPREP_PREPARE = 1, MTK_MONPREP_DROP = 2 };
static inline int mtk_guard_monprep_action(int state, unsigned mode) {
    if (state != MTK_MON_UNPREPARED || mode == 0) return MTK_MONPREP_PASS;   // ok / none / foreign / blocked elsewhere
    return mode == 2 ? MTK_MONPREP_DROP : MTK_MONPREP_PREPARE;
}

// IO80211AWDLPeerManager::isValidAF rejects an AF without the Apple OUI (category 0x7f, OUI 00:17:f2), and a rejected
// AF always goes through sendToBpfTap. Such frames carry nothing for the AWDL stack: drop them before the hand-off.
static inline int mtk_guard_af_apple_oui(const uint8_t *body, size_t len) {
    return body && len >= 4 && body[0] == 0x7fu && body[1] == 0x00u && body[2] == 0x17u && body[3] == 0xf2u;
}
