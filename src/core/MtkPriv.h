// <wtl> project: wtlwireless | file: src/core/MtkPriv.h | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// Privacy of the diagnostics (M7 O8). Registry properties (ioreg -l) and trace lines are readable by every local process and
// end up in sysdiagnose and pasted bug reports, so by default they carry no full MAC address and no SSID of a network or a
// peer: a MAC shows only its last two bytes ("**:**:**:**:ee:ff"), an SSID only its length and a 16 bit hash prefix
// ("[8:a1b2]", enough to tell two networks apart, not to read the name). The boot-arg mtkdbgmac=1 switches the full output
// back on for debugging. Counters, states and the fixed AWDL BSSID (a public constant) are not affected. Header only (host
// tested in tests/mtk_priv_test.c); the boot-arg is read by the callers (core: WTLWireless, native: MtkNativeTrace.cpp).
#ifndef MTK_PRIV_H
#define MTK_PRIV_H

#include <stddef.h>
#include <stdint.h>

struct mtk_macstr { char s[18]; };       // a temporary for a format argument: mtk_macs(m, full).s lives until the end of the call

static inline struct mtk_macstr mtk_macs(const uint8_t *m, int full) {
    static const char hex[] = "0123456789abcdef";
    struct mtk_macstr r;
    if (!m) { r.s[0] = '-'; r.s[1] = 0; return r; }
    for (int i = 0; i < 6; i++) {
        if (full || i >= 4) { r.s[3 * i] = hex[m[i] >> 4]; r.s[3 * i + 1] = hex[m[i] & 15]; }
        else { r.s[3 * i] = '*'; r.s[3 * i + 1] = '*'; }
        r.s[3 * i + 2] = i < 5 ? ':' : 0;
    }
    return r;
}

// 16 bit FNV-1a fold of an SSID (or any byte string)
static inline uint16_t mtk_priv_hash16(const uint8_t *p, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) { h ^= p[i]; h *= 16777619u; }
    return (uint16_t)((h >> 16) ^ h);
}

// SSID text for a property or a log line into out (cap >= 34 for the full form, >= 14 for the short one). full: the printable
// characters of the SSID, others and the list separators ';' '/' become '?'. Otherwise "[<len>:<hash>]". Returns out.
static inline char *mtk_priv_ssid(char *out, size_t cap, const char *ssid, uint8_t len, int full) {
    static const char hex[] = "0123456789abcdef";
    size_t k = 0;
    if (!cap) return out;
    if (len > 32) len = 32;
    if (full) {
        for (; k < len && k + 1 < cap; k++) {
            char c = ssid[k];
            out[k] = (c >= 0x20 && c <= 0x7e && c != ';' && c != '/') ? c : '?';
        }
    } else {
        uint16_t h = mtk_priv_hash16((const uint8_t *)ssid, len);
        char t[16];
        size_t n = 0;
        t[n++] = '[';
        if (len >= 10) t[n++] = (char)('0' + len / 10);
        t[n++] = (char)('0' + len % 10);
        t[n++] = ':';
        for (int s = 12; s >= 0; s -= 4) t[n++] = hex[(h >> s) & 15];
        t[n++] = ']';
        for (size_t i = 0; i < n && k + 1 < cap; i++) out[k++] = t[i];
    }
    out[k] = 0;
    return out;
}

#endif
