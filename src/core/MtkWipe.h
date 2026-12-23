// <wtl> project: wtlwireless | file: src/core/MtkWipe.h | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// R1 M3: wiping secrets so the compiler cannot drop it. A memset / bzero of a local right before it goes out of scope is a
// dead store and -O2 removes it; volatile stores are never removed, and the empty asm with a memory clobber keeps the
// compiler from assuming anything about the buffer afterwards. For the core, the native front end and the host tests
// (no OS calls). mtk_zero (MtkCrypto.c) does the same out of line.
#ifndef MTK_WIPE_H
#define MTK_WIPE_H
#include <stdint.h>
#include <stddef.h>

static inline void mtk_wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(p) : "memory");
#endif
}

// the same for 32-bit word arrays (field elements, points): a quarter of the stores
static inline void mtk_wipe32(void *p, size_t bytes) {
    volatile uint32_t *v = (volatile uint32_t *)p;
    for (size_t i = 0; i < bytes / 4; i++) v[i] = 0;
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(p) : "memory");
#endif
}

#endif
