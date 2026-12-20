// <wtl> project: wtlwireless | file: tests/native/awdl_guard_test.c | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// Host test for src/native/MtkAwdlGuard.h: fake IO80211 / Skywalk objects with the verified offsets, Mach-O LC_UUID parsing,
// UUID strings, jump-stub following and the byte search the code fingerprints use.
#include "../../src/native/MtkAwdlGuard.h"
#include <stdio.h>

static int fails, checks;
static void check(int cond, const char *name) {
    checks++;
    printf("%s %s\n", cond ? "ok  " : "FAIL", name);
    if (!cond) fails++;
}

static void put_ptr(uint8_t *base, size_t off, const void *p) { memcpy(base + off, &p, sizeof(p)); }

static void test_monitor_state(void) {
    _Alignas(8) uint8_t vif[0x200] = { 0 }, ivars[0x80] = { 0 }, pkt[0x80] = { 0 }, bufs[16] = { 0 }, buffer[8] = { 0 };
    _Alignas(8) uint8_t vtable[0x200] = { 0 }, other_vt[0x200] = { 0 };
    const void *acquire = mtk_guard_fp_acquire;   // stands in for IOSkywalkPacket::acquireWithPacketHandle
    const void *other_acquire = mtk_guard_fp_nbufs;
    put_ptr(vtable, MTK_GUARD_PKT_VT_ACQUIRE, acquire);
    put_ptr(other_vt, MTK_GUARD_PKT_VT_ACQUIRE, other_acquire);
    char diag[112];

    check(mtk_guard_monitor_state(NULL, acquire) == MTK_MON_NO_VIF, "monitor: no interface");
    check(mtk_guard_monitor_state(vif, acquire) == MTK_MON_NO_IVARS, "monitor: no ivars");
    check(mtk_guard_block_reason(MTK_MON_NO_IVARS) != NULL, "ivars null: blocked with its own reason");
    mtk_guard_monitor_diag(vif, acquire, diag, sizeof(diag));
    check(!strcmp(diag, "ivars=null"), "diag: ivars=null");

    put_ptr(vif, MTK_GUARD_VIF_IVARS, ivars);
    check(mtk_guard_monitor_state(vif, acquire) == MTK_MON_NONE, "monitor: no packet (sendToBpfTap only logs)");
    check(mtk_guard_block_reason(MTK_MON_NONE) == NULL, "no packet: hand-off allowed");
    check(!strcmp(mtk_guard_monitor_name(MTK_MON_NONE), "none"), "name: none");

    // packet as allocBpfResources leaves it: acquired (handle, flag bit 0), buffer array, no buffer attached
    put_ptr(ivars, MTK_GUARD_IVARS_MONPKT, pkt);
    put_ptr(pkt, 0, vtable);
    put_ptr(pkt, MTK_GUARD_PKT_BUFFERS, bufs);
    put_ptr(pkt, MTK_GUARD_PKT_HANDLE, buffer);        // any non-NULL handle
    uint16_t fl = 1;
    memcpy(pkt + MTK_GUARD_PKT_FLAGS, &fl, sizeof(fl));
    check(mtk_guard_monitor_state(vif, acquire) == MTK_MON_UNPREPARED, "monitor: normal state after allocBpfResources");
    check(mtk_guard_block_reason(MTK_MON_UNPREPARED) == NULL, "normal state: hand-off allowed (Slot-2 false alarm)");
    check(!strcmp(mtk_guard_monitor_name(MTK_MON_UNPREPARED), "unprepared"), "name: unprepared");
    check(mtk_guard_monitor_state(vif, NULL) == MTK_MON_UNPREPARED, "monitor: class check skipped without acquire_fn");
    mtk_guard_monitor_diag(vif, acquire, diag, sizeof(diag));
    check(!strcmp(diag, "ivars=nonnull pkt=nonnull class=base bufs=nonnull buf0=null nbufs=0 acq=1 prep=0 handle=nonnull"),
          "diag: normal state, no addresses");

    // pool disposed the packet: disposePacket clears handle and flags
    put_ptr(pkt, MTK_GUARD_PKT_HANDLE, NULL);
    fl = 0;
    memcpy(pkt + MTK_GUARD_PKT_FLAGS, &fl, sizeof(fl));
    check(mtk_guard_monitor_state(vif, acquire) == MTK_MON_DISPOSED, "monitor: disposed by the pool (panic state)");
    check(mtk_guard_block_reason(MTK_MON_DISPOSED) != NULL, "disposed: blocked");
    mtk_guard_monitor_diag(vif, acquire, diag, sizeof(diag));
    check(strstr(diag, "acq=0") && strstr(diag, "handle=null"), "diag: disposed");
    fl = 1;                                            // flag still set, handle gone: disposed as well
    memcpy(pkt + MTK_GUARD_PKT_FLAGS, &fl, sizeof(fl));
    check(mtk_guard_monitor_state(vif, acquire) == MTK_MON_DISPOSED, "monitor: acquired flag without handle is disposed");

    put_ptr(pkt, MTK_GUARD_PKT_BUFFERS, NULL);
    check(mtk_guard_monitor_state(vif, acquire) == MTK_MON_NO_BUFARRAY, "monitor: packet without buffer array");
    check(mtk_guard_block_reason(MTK_MON_NO_BUFARRAY) != NULL, "no buffer array: blocked");
    put_ptr(pkt, MTK_GUARD_PKT_BUFFERS, bufs);

    put_ptr(bufs, 0, buffer);
    check(mtk_guard_monitor_state(vif, acquire) == MTK_MON_READY, "monitor: packet with buffer");
    check(mtk_guard_block_reason(MTK_MON_READY) == NULL, "buffer attached: hand-off allowed");
    check(!strcmp(mtk_guard_monitor_name(MTK_MON_READY), "ok"), "name: ok");

    // another packet class: fields unknown, reported, not blocked, not read
    put_ptr(pkt, 0, other_vt);
    put_ptr(bufs, 0, NULL);
    put_ptr(pkt, MTK_GUARD_PKT_BUFFERS, NULL);
    check(mtk_guard_monitor_state(vif, acquire) == MTK_MON_FOREIGN, "monitor: foreign packet class");
    check(mtk_guard_block_reason(MTK_MON_FOREIGN) == NULL, "foreign class: not blocked");
    mtk_guard_monitor_diag(vif, acquire, diag, sizeof(diag));
    check(!strcmp(diag, "ivars=nonnull pkt=nonnull class=foreign"), "diag: foreign class");
    put_ptr(pkt, 0, NULL);
    check(mtk_guard_monitor_state(vif, acquire) == MTK_MON_FOREIGN, "monitor: packet without vtable");

    for (int st = MTK_MON_NO_VIF; st <= MTK_MON_FOREIGN; st++)
        check(strcmp(mtk_guard_monitor_name(st), "?") != 0, "every state has a name");
    check(!strcmp(mtk_guard_monitor_name(99), "?"), "unknown state");

    char tiny[8];
    put_ptr(pkt, 0, vtable);
    put_ptr(pkt, MTK_GUARD_PKT_BUFFERS, bufs);
    mtk_guard_monitor_diag(vif, acquire, tiny, sizeof(tiny));
    check(strlen(tiny) == sizeof(tiny) - 1, "diag: truncated, terminated");
    mtk_guard_monitor_diag(NULL, acquire, diag, sizeof(diag));
    check(!strcmp(diag, "vif=null"), "diag: no interface");
}

static void test_fingerprints(void) {
    // the bytes of IOSkywalkPacket::acquireWithPacketHandle / getPacketBufferCount must carry the offsets the guard reads
    check(mtk_guard_find(mtk_guard_fp_acquire, sizeof(mtk_guard_fp_acquire), (const uint8_t[]){ 0x48, 0x89, 0x77, MTK_GUARD_PKT_HANDLE }, 4) >= 0,
          "fingerprint acquire: handle offset");
    check(mtk_guard_find(mtk_guard_fp_acquire, sizeof(mtk_guard_fp_acquire),
                         (const uint8_t[]){ 0x66, 0xc7, 0x47, MTK_GUARD_PKT_FLAGS, 0x01, 0x00 }, 6) >= 0,
          "fingerprint acquire: flags offset, bit 0 set");
    check(mtk_guard_find(mtk_guard_fp_nbufs, sizeof(mtk_guard_fp_nbufs), (const uint8_t[]){ 0x8b, 0x47, MTK_GUARD_PKT_NBUFS }, 3) >= 0,
          "fingerprint nbufs: count offset");
    check(mtk_guard_find(mtk_guard_fp_getdva, sizeof(mtk_guard_fp_getdva), (const uint8_t[]){ 0x48, 0x8b, 0x47, MTK_GUARD_PKT_BUFFERS }, 4) >= 0,
          "fingerprint getDataVirtualAddress: buffer array offset");
    check(mtk_guard_find(mtk_guard_fp_bpftap, sizeof(mtk_guard_fp_bpftap),
                         (const uint8_t[]){ 0x48, 0x83, 0x78, MTK_GUARD_IVARS_MONPKT, 0x00 }, 5) >= 0,
          "fingerprint sendToBpfTap: monitor packet offset");
}

static void test_pm_owns(void) {
    _Alignas(8) uint8_t pm[0x40] = { 0 }, ivars[0x600] = { 0 }, vif[8], other[8];
    check(!mtk_guard_pm_owns(NULL, vif), "pm_owns: no pm");
    check(!mtk_guard_pm_owns(pm, vif), "pm_owns: no ivars");
    put_ptr(pm, MTK_GUARD_PM_IVARS, ivars);
    put_ptr(ivars, MTK_GUARD_PMIVARS_VIF, other);
    check(!mtk_guard_pm_owns(pm, vif), "pm_owns: other interface");
    put_ptr(ivars, MTK_GUARD_PMIVARS_VIF, vif);
    check(mtk_guard_pm_owns(pm, vif), "pm_owns: own interface");
}

static void le32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }

static void test_macho_uuid(void) {
    uint8_t want[16], got[16];
    check(mtk_guard_parse_uuid("4C2B4969-2B92-3646-9512-C1769BE0F9A4", want) == 0 && want[0] == 0x4c && want[15] == 0xa4,
          "uuid string parses");
    check(mtk_guard_parse_uuid("4C2B4969-2B92-3646-9512-C1769BE0F9", got) != 0, "uuid string too short");
    check(mtk_guard_parse_uuid("4C2B4969-2B92-3646-9512-C1769BE0F9A4FF", got) != 0, "uuid string too long");
    check(mtk_guard_parse_uuid("4C2B4969-2B92-3646-9512-C1769BE0F9AX", got) != 0, "uuid string bad digit");

    _Alignas(8) uint8_t h[256] = { 0 };
    le32(h, 0xfeedfacfu);
    le32(h + 4, 0x01000007u);        // x86_64
    le32(h + 12, 0x0bu);             // MH_KEXT_BUNDLE
    le32(h + 16, 2);                 // ncmds
    le32(h + 20, 72 + 24);           // sizeofcmds
    le32(h + 32, 0x19u);             // LC_SEGMENT_64 (only skipped)
    le32(h + 36, 72);
    le32(h + 104, 0x1bu);            // LC_UUID
    le32(h + 108, 24);
    memcpy(h + 112, want, 16);
    check(mtk_guard_macho_uuid(h, sizeof(h), got) == 0 && !memcmp(got, want, 16), "LC_UUID found after a segment");
    check(mtk_guard_macho_uuid(h, 100, got) != 0, "load commands beyond the readable range refused");
    le32(h + 36, 4);
    check(mtk_guard_macho_uuid(h, sizeof(h), got) != 0, "cmdsize < 8 refused");
    le32(h + 36, 72);
    le32(h, 0xfeedfaceu);
    check(mtk_guard_macho_uuid(h, sizeof(h), got) != 0, "32-bit magic refused");
    le32(h, 0xfeedfacfu);
    le32(h + 104, 0x02u);            // no LC_UUID
    check(mtk_guard_macho_uuid(h, sizeof(h), got) != 0, "image without LC_UUID");
}

static void test_follow_and_find(void) {
    _Alignas(8) uint8_t code[64] = { 0 };
    const uint8_t *target = code + 40;
    code[0] = 0xe9;                                   // jmp rel32 -> code+40
    int32_t r = 40 - 5;
    memcpy(code + 1, &r, 4);
    check(mtk_guard_follow(code) == target, "follow jmp rel32");
    code[8] = 0xff; code[9] = 0x25;                   // jmp [rip+rel32], slot at code+24
    r = 24 - (8 + 6);
    memcpy(code + 10, &r, 4);
    memcpy(code + 24, &target, sizeof(target));
    check(mtk_guard_follow(code + 8) == target, "follow jmp [rip]");
    check(mtk_guard_follow(mtk_guard_fp_getpm) == mtk_guard_fp_getpm, "plain function stays");

    uint8_t hay[0x80] = { 0 };
    memcpy(hay + 0x52, mtk_guard_fp_bpftap, sizeof(mtk_guard_fp_bpftap));
    check(mtk_guard_find(hay, sizeof(hay), mtk_guard_fp_bpftap, sizeof(mtk_guard_fp_bpftap)) == 0x52, "find fingerprint");
    check(mtk_guard_find(hay, 0x5a, mtk_guard_fp_bpftap, sizeof(mtk_guard_fp_bpftap)) == -1, "fingerprint past the window");
    check(mtk_guard_find(hay, sizeof(hay), mtk_guard_fp_pminit, sizeof(mtk_guard_fp_pminit)) == -1, "absent fingerprint");
}

/* Track G panic fix: monitor-packet policy, lock / packet accessors, the Apple-OUI pre-filter, the BPF-lock fingerprint */
static void test_monprep(void) {
    check(mtk_guard_monprep_action(MTK_MON_UNPREPARED, 1) == MTK_MONPREP_PREPARE, "monprep: unprepared -> prepare (default)");
    check(mtk_guard_monprep_action(MTK_MON_UNPREPARED, 2) == MTK_MONPREP_DROP, "monprep: mode 2 -> drop the AF");
    check(mtk_guard_monprep_action(MTK_MON_UNPREPARED, 0) == MTK_MONPREP_PASS, "monprep: mode 0 -> old behaviour");
    check(mtk_guard_monprep_action(MTK_MON_READY, 1) == MTK_MONPREP_PASS && mtk_guard_monprep_action(MTK_MON_READY, 2) == MTK_MONPREP_PASS,
          "monprep: prepared packet passes");
    check(mtk_guard_monprep_action(MTK_MON_NONE, 1) == MTK_MONPREP_PASS, "monprep: no packet passes (sendToBpfTap only logs)");
    check(mtk_guard_monprep_action(MTK_MON_FOREIGN, 1) == MTK_MONPREP_PASS, "monprep: foreign class is never touched");

    _Alignas(8) uint8_t vif[0x200] = { 0 }, ivars[0x80] = { 0 }, pkt[0x80] = { 0 }, lk[8] = { 0 };
    check(mtk_guard_monitor_pkt(vif) == NULL && mtk_guard_monitor_lock(vif) == NULL && mtk_guard_monitor_pkt(NULL) == NULL,
          "monprep: no ivars -> no packet, no lock");
    put_ptr(vif, MTK_GUARD_VIF_IVARS, ivars);
    put_ptr(ivars, MTK_GUARD_IVARS_MONPKT, pkt);
    put_ptr(ivars, MTK_GUARD_IVARS_LOCK, lk);
    check(mtk_guard_monitor_pkt(vif) == pkt && mtk_guard_monitor_lock(vif) == lk, "monprep: packet ivars+0x40, lock ivars+0x30");

    const uint8_t psf[] = { 0x7f, 0x00, 0x17, 0xf2, 0x08, 0x10, 0x00 };
    const uint8_t bad[] = { 0x7f, 0x00, 0x00, 0x00, 0x08, 0x10, 0x00 };
    const uint8_t pub[] = { 0x04, 0x09, 0x50, 0x6f, 0x9a, 0x13 };
    check(mtk_guard_af_apple_oui(psf, sizeof(psf)), "oui: AWDL PSF passes");
    check(!mtk_guard_af_apple_oui(bad, sizeof(bad)), "oui: vendor action without Apple OUI -> drop (isValidAF would tap it)");
    check(!mtk_guard_af_apple_oui(pub, sizeof(pub)), "oui: public action -> drop");
    check(!mtk_guard_af_apple_oui(psf, 3) && !mtk_guard_af_apple_oui(NULL, 8), "oui: short / NULL -> drop");

    /* sendToBpfTap 25G342 around the monitor check: cmp [rax+0x40],0; je; mov rdi,[rax+0x30]; call */
    const uint8_t code[] = { 0x49, 0x8b, 0x86, 0x28, 0x01, 0x00, 0x00, 0x48, 0x83, 0x78, 0x40, 0x00, 0x0f, 0x84, 0x97, 0x00, 0x00, 0x00,
                             0x48, 0x8b, 0x78, 0x30, 0xe8, 0xe2, 0x68, 0x19, 0xfe };
    long a = mtk_guard_find(code, sizeof(code), mtk_guard_fp_bpftap, sizeof(mtk_guard_fp_bpftap));
    long b = mtk_guard_find(code, sizeof(code), mtk_guard_fp_bpflock, sizeof(mtk_guard_fp_bpflock));
    check(a == 0 && b == 18, "fingerprint: BPF lock load follows the monitor check");
    check(mtk_guard_fp_bpflock[3] == MTK_GUARD_IVARS_LOCK, "fingerprint: lock offset carried by the bytes");
}

int main(void) {
    test_monitor_state();
    test_fingerprints();
    test_pm_owns();
    test_macho_uuid();
    test_follow_and_find();
    test_monprep();
    printf("awdl_guard_test: %d/%d checks passed\n", checks - fails, checks);
    return fails ? 1 : 0;
}
