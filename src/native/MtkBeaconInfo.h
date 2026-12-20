// <wtl> project: wtlwireless | file: src/native/MtkBeaconInfo.h | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// M7 O1.3: GET BEACON_INFO (0x15a) and the NSS getters, as pure functions (host-tested in tests/native/reject_test.c).
// apple80211_beacon_info_t (25G332 RE: IO80211's getBeaconInfo hands the driver a zeroed 0x808-byte block and copies it out;
// AppleBCMWLANCore::getBEACON_INFO 0xffffff8001666264 fills it from the firmware's "beacon_info" iovar): +0 u32 length of the
// frame, +4 the last beacon of the associated AP as an 802.11 management frame (frame control 0x80, at least 0x25 bytes,
// at most 0x800), +0x804 one byte from a BCM-side object (left 0 here). Our core keeps the beacon's fixed fields and
// elements, not the frame, so the frame is rebuilt: header (DA broadcast, SA = BSSID = the AP), timestamp 0, beacon
// interval, capability, the elements as heard.
#ifndef MTK_BEACON_INFO_H
#define MTK_BEACON_INFO_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define MTK_BEACON_INFO_SIZE 0x808u
#define MTK_BEACON_INFO_FRAME_MAX 0x800u
#define MTK_BEACON_INFO_MIN_FRAME 0x25u

// Writes the block (out must hold MTK_BEACON_INFO_SIZE bytes). Returns the frame length, 0 when there is nothing to report
// (no elements: AppleBCMWLANCore rejects a frame shorter than 0x25 bytes too).
static inline uint32_t mtk_beacon_info_fill(uint8_t *out, const uint8_t bssid[6], uint16_t beacon_interval, uint16_t capability,
                                            const uint8_t *ie, uint32_t ie_len) {
    memset(out, 0, MTK_BEACON_INFO_SIZE);
    if (!bssid || (!ie && ie_len)) return 0;
    if (ie_len > MTK_BEACON_INFO_FRAME_MAX - 36u) ie_len = MTK_BEACON_INFO_FRAME_MAX - 36u;
    uint32_t len = 36u + ie_len;
    if (len < MTK_BEACON_INFO_MIN_FRAME) return 0;
    uint8_t *f = out + 4;
    f[0] = 0x80;                                   // beacon
    memset(f + 4, 0xff, 6);                        // DA
    memcpy(f + 10, bssid, 6);                      // SA
    memcpy(f + 16, bssid, 6);                      // BSSID
    f[32] = (uint8_t)beacon_interval; f[33] = (uint8_t)(beacon_interval >> 8);
    f[34] = (uint8_t)capability;      f[35] = (uint8_t)(capability >> 8);
    if (ie_len) memcpy(f + 36, ie, ie_len);
    out[0] = (uint8_t)len; out[1] = (uint8_t)(len >> 8); out[2] = 0; out[3] = 0;
    return len;
}

// apple80211_nss_data / apple80211_btcoex_max_nss_for_ap_data: +4 u32. GET NSS (0x161): the streams of the current TX rate
// (AppleBCMWLANCore::getNSS: from nrate, legacy and HT rates by their index, 1 for legacy). GET MAX_NSS_FOR_AP (0x103):
// Apple's handler returns the firmware's BT-coex limit "btc_nss"; there is no BT-coex stream limit here, so the most the
// association allows (chip streams, capped by the AP's).
static inline uint32_t mtk_nss_current(uint8_t rate_nss) { return rate_nss ? rate_nss : 1u; }
static inline uint32_t mtk_nss_max_for_ap(uint8_t chip_nss, int associated, uint8_t ap_nss) {
    uint32_t n = chip_nss ? chip_nss : 1u;
    if (associated && ap_nss && ap_nss < n) n = ap_nss;
    return n;
}

#endif
