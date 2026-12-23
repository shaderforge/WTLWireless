// <wtl> project: wtlwireless | file: src/native/MtkChanInfo.h | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// M7 6G (O5.2b): the channel tables macOS gets from the native front end, from the core's channel list (mtk_chan, band and
// flags). Pure C, no kernel headers: tests/native/chaninfo_test.c builds every byte.
//
// GET 0x1c1 WCL_CHANNELS_INFO (apple80211ChannelInfo, 0xc86 bytes; layout read at AppleBCMWLANCore::getWCL_CHANNELS_INFO
// 0xffffff80016b5c24, 25G332): 400 entries of 8 bytes, then +0xc80 u16 count, +0xc82 country (2 chars), +0xc84 u8 (BCM: a
// regulatory revision byte, 0 here), +0xc85 u8 "6E allowed in the current country" (is6ESupportedInCurrentCountry).
// WCLDeviceConfiguration::setValidChannelInfo (0xffffff800227821c) turns the entries into its BandChannelSet: it runs each
// chanspec through ChanSpecConvToApple80211Channel and marks the channel number valid in the band of chanspec bits 14-15
// (2.4 GHz < 15, 5 GHz < 197, 6 GHz < 234; a number out of range ends the whole walk). IO80211ScanCacheStore::validateAndAdd
// drops every 6 GHz beacon whose channel is not marked there, which is why this table is needed for 6 GHz at all.
// Entries are the 20 MHz chanspecs (2.4: ch|0x1000, 5: ch|0xd000, 6: ch|0x5000 as WCLDeviceConfiguration::fill6gPscChanSpec
// builds them), flags bit 0 passive (NO_IR), bit 1 radar (isDFSChannel); the four per-channel bytes are 0.
//
// GET 0x1b / 0xfe SUPPORTED_CHANNELS / HW_SUPPORTED_CHANNELS (apple80211_sup_channel_data): u32 version, u32 count, 12-byte
// entries {u32 version 1, u32 channel, u32 flags}. On 25G332 the Family's buffer is 0x12d8 bytes (getSupportedChannels
// 0xffffff800232a0cc copies in / out at most 0x12d8; the ioctl checks the same length), room for 400 entries: 64 is not a
// limit there, so the 6 GHz channels are simply appended (US: 11 + 25 + 59 = 95).
// Flags: band 0x8 / 0x10 / 0x2000 (ChanSpecConvToApple80211Channel), 20 MHz 0x2, 0x80 active scan allowed. 2.4 / 5 GHz keep
// 0x80 on every channel as before (byte for byte); 6 GHz gets it only where the firmware probes (PSC, not NO_IR).
#ifndef MTK_CHAN_INFO_H
#define MTK_CHAN_INFO_H
#include <stdint.h>
#include <string.h>
#include "MtkChanspec6g.h"

#define MTK_SUPCH_MAX 128u          // what fillChannels asks the core for (2.4 + 5 + 6 GHz = at most 13 + 25 + 59)
#define MTK_SUPCH_BYTES(n) (8u + 12u * (n))

// one channel as the core lists it (the fields of mtk_chan this needs; band MTK_SIXB_*, passive / dfs from its flags)
struct mtk_ci_chan {
    uint8_t band, chan, passive, dfs;
};

static inline uint32_t mtkCiBandFlag(uint8_t band) {
    return band == MTK_SIXB_2G ? 0x8u : band == MTK_SIXB_5G ? 0x10u : band == MTK_SIXB_6G ? 0x2000u : 0u;
}

static inline uint16_t mtkCi20(uint8_t band, uint8_t ch) {
    if (band == MTK_SIXB_2G) return (uint16_t)(ch | 0x1000u);
    if (band == MTK_SIXB_5G) return (uint16_t)(ch | 0x1000u | 0xc000u);
    return (uint16_t)(ch | 0x1000u | 0x4000u);
}

// SUPPORTED_CHANNELS: writes version, count and the entries into d (MTK_SUPCH_BYTES(n) bytes at most). allow6 = 6 GHz entries
// may be listed (mtk6g >= 1); without it they are skipped as before. Returns the count.
static inline uint32_t mtkSupChannels(uint8_t *d, const struct mtk_ci_chan *list, uint32_t n, int allow6) {
    uint32_t k = 0;
    for (uint32_t i = 0; i < n && i < MTK_SUPCH_MAX; i++) {
        uint32_t band = mtkCiBandFlag(list[i].band);
        if (!band || (list[i].band == MTK_SIXB_6G && !allow6)) continue;
        uint32_t f = band | 0x2u;
        if (list[i].band != MTK_SIXB_6G || !list[i].passive) f |= 0x80u;
        uint32_t v1 = 1, ch = list[i].chan;
        memcpy(d + 8 + 12 * k, &v1, 4);
        memcpy(d + 8 + 12 * k + 4, &ch, 4);
        memcpy(d + 8 + 12 * k + 8, &f, 4);
        k++;
    }
    uint32_t v = 1;
    memcpy(d, &v, 4);
    memcpy(d + 4, &k, 4);
    return k;
}

// WCL_CHANNELS_INFO: the whole 0xc86-byte block. cc = the country the core's domain is for; sixE = 6 GHz is allowed there
// (the core lists 6 GHz channels for it). Channels out of the Family's ranges are skipped, so the walk never ends early.
// Returns the count.
static inline uint32_t mtkChInfoBuild(uint8_t *info, const struct mtk_ci_chan *list, uint32_t n, const char cc[2], int sixE) {
    memset(info, 0, MTK_CHINFO_SIZE);
    uint32_t k = 0;
    for (uint32_t i = 0; i < n && k < MTK_CHINFO_MAX; i++) {
        const struct mtk_ci_chan *c = &list[i];
        uint8_t lim = c->band == MTK_SIXB_2G ? 15 : c->band == MTK_SIXB_5G ? 197 : c->band == MTK_SIXB_6G ? 234 : 0;
        if (!c->chan || c->chan >= lim) continue;
        uint8_t fl = (uint8_t)((c->passive ? 1u : 0u) | (c->dfs ? 2u : 0u));
        mtkChInfoPut(info, k++, mtkCi20(c->band, c->chan), c->chan, fl);
    }
    info[0xc80] = (uint8_t)k;
    info[0xc81] = (uint8_t)(k >> 8);
    info[0xc82] = (uint8_t)cc[0];
    info[0xc83] = (uint8_t)cc[1];
    info[0xc84] = 0;
    info[0xc85] = sixE ? 1 : 0;
    return k;
}

#endif
