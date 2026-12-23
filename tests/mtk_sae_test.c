// <wtl> project: wtlwireless | file: tests/mtk_sae_test.c | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// M7 O5.2c host test of MtkCrypto256.c, MtkP256.c, MtkSae.c and the AKM 8 / PMF parts of MtkSupp.c, built with the
// host compiler (not the kext flags). Only published vectors and values made up here; no captures, no real
// passwords, no real MAC addresses or SSIDs.
//   SHA-256: FIPS 180-4 examples; HMAC-SHA256: RFC 4231; HKDF: RFC 5869 A.1; AES-CMAC: RFC 4493;
//   P-256: RFC 5903 8.1 (ECDH); simplified SWU: RFC 9380 J.1.1 (P256_XMD:SHA-256_SSWU_RO_, u -> Q0/Q1, P = Q0 + Q1);
//   SAE hunting-and-pecking and the commit / KCK / PMK / PMKID: IEEE 802.11-2020 Annex J.10 (as reproduced in
//   hostap's src/common/common_module_tests.c, BSD licence; only the vector bytes are used);
//   SAE hash-to-element PT -> PWE: the group 19 vector of the same file.
// Run with tests/run.sh.

#include "../src/core/MtkCrypto.h"
#include "../src/core/MtkCrypto256.h"
#include "../src/core/MtkP256.h"
#include "../src/core/MtkSae.h"
#include "../src/core/MtkSupp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures, checks;

static size_t unhex(const char *h, uint8_t *out, size_t max) {
    size_t n = 0;
    while (*h && n < max) {
        while (*h == ' ') h++;
        if (!*h) break;
        unsigned v;
        sscanf(h, "%2x", &v);
        out[n++] = (uint8_t)v;
        h += 2;
    }
    return n;
}

static void expect_hex(const char *name, const uint8_t *got, size_t n, const char *want) {
    uint8_t w[512];
    size_t wn = unhex(want, w, sizeof(w));
    checks++;
    if (wn != n || memcmp(got, w, n)) {
        failures++;
        printf("FAIL %s\n  got  ", name);
        for (size_t i = 0; i < n; i++) printf("%02x", got[i]);
        printf("\n  want %s\n", want);
    } else {
        printf("ok   %s\n", name);
    }
}

static void expect(const char *name, int cond) {
    checks++;
    if (!cond) failures++;
    printf("%s %s\n", cond ? "ok  " : "FAIL", name);
}

// ---------------------------------------------------------------- SHA-256 family, CMAC

static void test_sha256(void) {
    uint8_t h[64], k[131], d[200];
    mtk_sha256("abc", 3, h);
    expect_hex("SHA-256 'abc'", h, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    const char *m2 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    mtk_sha256(m2, strlen(m2), h);
    expect_hex("SHA-256 two-block", h, 32, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    mtk_sha256("", 0, h);
    expect_hex("SHA-256 empty", h, 32, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

    memset(k, 0x0b, 20);
    mtk_hmac_sha256(k, 20, (const uint8_t *)"Hi There", 8, h);
    expect_hex("HMAC-SHA256 RFC 4231 TC1", h, 32, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    const char *jefe = "what do ya want for nothing?";
    mtk_hmac_sha256((const uint8_t *)"Jefe", 4, (const uint8_t *)jefe, strlen(jefe), h);
    expect_hex("HMAC-SHA256 RFC 4231 TC2", h, 32, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    memset(k, 0xaa, 131);
    const char *big = "Test Using Larger Than Block-Size Key - Hash Key First";
    mtk_hmac_sha256(k, 131, (const uint8_t *)big, strlen(big), h);
    expect_hex("HMAC-SHA256 RFC 4231 TC6 (long key)", h, 32,
               "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    // the vector form must equal the one-part form
    {
        const uint8_t *a[3] = {(const uint8_t *)big, (const uint8_t *)big + 5, (const uint8_t *)big + 20};
        size_t l[3] = {5, 15, strlen(big) - 20};
        uint8_t h2[32];
        mtk_hmac_sha256_v(k, 131, 3, a, l, h2);
        expect("HMAC-SHA256 vector form == one part", !memcmp(h, h2, 32));
    }

    // RFC 5869 A.1
    uint8_t ikm[22], salt[13], info[10], prk[32], okm[42];
    memset(ikm, 0x0b, 22);
    for (int i = 0; i < 13; i++) salt[i] = (uint8_t)i;
    for (int i = 0; i < 10; i++) info[i] = (uint8_t)(0xf0 + i);
    {
        const uint8_t *a[1] = {ikm};
        size_t l[1] = {22};
        mtk_hkdf_extract(salt, 13, 1, a, l, prk);
    }
    expect_hex("HKDF-Extract RFC 5869 A.1", prk, 32, "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
    mtk_hkdf_expand(prk, info, 10, okm, 42);
    expect_hex("HKDF-Expand RFC 5869 A.1", okm, 42,
               "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");

    // 802.11 KDF: structure check against the definition, computed by hand with HMAC
    {
        uint8_t out[48], blk[32];
        mtk_kdf_sha256((const uint8_t *)"abc", 3, "KDF test", (const uint8_t *)"data", 4, out, 384);
        uint8_t in[2 + 8 + 4 + 2] = {1, 0, 'K', 'D', 'F', ' ', 't', 'e', 's', 't', 'd', 'a', 't', 'a', 0x80, 0x01};
        mtk_hmac_sha256((const uint8_t *)"abc", 3, in, sizeof(in), blk);
        int ok = !memcmp(out, blk, 32);
        in[0] = 2;
        mtk_hmac_sha256((const uint8_t *)"abc", 3, in, sizeof(in), blk);
        ok &= !memcmp(out + 32, blk, 16);
        expect("802.11 KDF-SHA256-384 = HMAC(i LE16 || label || context || 384 LE16) blocks", ok);
        expect("802.11 KDF rejects a bit length that is not whole bytes",
               mtk_kdf_sha256((const uint8_t *)"abc", 3, "x", NULL, 0, out, 100) == -1);
    }

    // RFC 4493
    uint8_t key[16], msg[64], mac[16];
    unhex("2b7e151628aed2a6abf7158809cf4f3c", key, 16);
    unhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52ef"
          "f69f2445df4f9b17ad2b417be66c3710", msg, 64);
    mtk_aes_cmac(key, NULL, 0, NULL, 0, mac);
    expect_hex("AES-CMAC RFC 4493 ex 1 (empty)", mac, 16, "bb1d6929e95937287fa37d129b756746");
    mtk_aes_cmac(key, msg, 16, NULL, 0, mac);
    expect_hex("AES-CMAC RFC 4493 ex 2 (16)", mac, 16, "070a16b46b4d4144f79bdd9dd04a287c");
    mtk_aes_cmac(key, msg, 40, NULL, 0, mac);
    expect_hex("AES-CMAC RFC 4493 ex 3 (40)", mac, 16, "dfa66747de9ae63030ca32611497c827");
    mtk_aes_cmac(key, msg, 64, NULL, 0, mac);
    expect_hex("AES-CMAC RFC 4493 ex 4 (64)", mac, 16, "51f0bebf7e3b9d92fc49741779363cfe");
    mtk_aes_cmac(key, msg, 23, msg + 23, 17, mac);
    expect_hex("AES-CMAC split input", mac, 16, "dfa66747de9ae63030ca32611497c827");
    (void)d;
}

// ---------------------------------------------------------------- P-256

static void pt_hex(const char *name, const mtk_pt *p, const char *x, const char *y) {
    uint8_t xy[64];
    char w[200];
    if (mtk_pt_to_bytes(xy, p)) { checks++; failures++; printf("FAIL %s (infinity)\n", name); return; }
    snprintf(w, sizeof(w), "%s%s", x, y);
    expect_hex(name, xy, 64, w);
}

static void test_p256(void) {
    uint8_t b[64];
    mtk_sc i, r;
    mtk_pt g, gi, gr, s, t;
    unhex("C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433", b, 32);
    mtk_sc_from_bytes(&i, b);
    unhex("C6EF9C5D78AE012A011164ACB397CE2088685D8F06BF9BE0B283AB46476BEE53", b, 32);
    mtk_sc_from_bytes(&r, b);
    mtk_pt_generator(&g);
    mtk_pt_mul(&gi, &i, &g);
    pt_hex("P-256 RFC 5903 g^i", &gi, "DAD0B65394221CF9B051E1FECA5787D098DFE637FC90B9EF945D0C3772581180",
           "5271A0461CDB8252D61F1C456FA3E59AB1F45B33ACCF5F58389E0577B8990BB3");
    mtk_pt_mul(&gr, &r, &g);
    pt_hex("P-256 RFC 5903 g^r", &gr, "D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63",
           "56FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB");
    mtk_pt_mul(&s, &i, &gr);
    pt_hex("P-256 RFC 5903 g^ir", &s, "D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE",
           "522BDE0AF0D8585B8DEF9C183B5AE38F50235206A8674ECB5D98EDB20EB153A2");
    mtk_pt_mul(&t, &r, &gi);
    expect("P-256 ECDH symmetric (r * g^i == i * g^r)", mtk_pt_equal(&s, &t));
    // edge cases of the complete formulas
    mtk_pt inf, neg;
    mtk_pt_set_inf(&inf);
    mtk_pt_add(&t, &gi, &inf);
    expect("P + O == P", mtk_pt_equal(&t, &gi));
    mtk_pt_neg(&neg, &gi);
    mtk_pt_add(&t, &gi, &neg);
    expect("P + (-P) == O", mtk_pt_is_inf(&t));
    mtk_pt_add(&t, &gi, &gi);
    mtk_sc two = {{2, 0, 0, 0, 0, 0, 0, 0}};
    mtk_pt_mul(&s, &two, &gi);
    expect("P + P == 2 * P", mtk_pt_equal(&t, &s));
    mtk_sc zero = {{0}};
    mtk_pt_mul(&t, &zero, &gi);
    expect("0 * P == O", mtk_pt_is_inf(&t));
    // n - 1 times G == -G
    unhex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550", b, 32);
    mtk_sc nm1;
    mtk_sc_from_bytes(&nm1, b);
    mtk_pt_mul(&t, &nm1, &g);
    mtk_pt_neg(&neg, &g);
    expect("(n-1) * G == -G", mtk_pt_equal(&t, &neg));
    // decoding
    mtk_pt_to_bytes(b, &gi);
    expect("point decode of g^i", mtk_pt_from_bytes(&t, b) == 0 && mtk_pt_equal(&t, &gi));
    b[63] ^= 1;
    expect("point decode rejects a point off the curve", mtk_pt_from_bytes(&t, b) == -1);
    memset(b, 0xff, 64);
    expect("point decode rejects x >= p", mtk_pt_from_bytes(&t, b) == -1);
    unhex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", b, 32);
    expect("scalar decode rejects n", mtk_sc_from_bytes(&i, b) == -1);
    // square roots
    mtk_fe x, y, l;
    mtk_pt_to_affine(&x, &y, &gi);
    mtk_fe_mul(&l, &y, &y);
    {
        mtk_fe ny;
        mtk_fe_neg(&ny, &y);
        int okr = mtk_fe_sqrt(&x, &l) == 1;
        expect("sqrt(y^2) is y or -y", okr && (mtk_fe_equal(&x, &y) || mtk_fe_equal(&x, &ny)));
    }

    // RFC 9380 J.1.1: map_to_curve(u0) = Q0, map_to_curve(u1) = Q1, Q0 + Q1 = P (cofactor 1)
    static const struct { const char *u0, *u1, *q0x, *q0y, *q1x, *q1y, *px, *py; } v[] = {
        {"ad5342c66a6dd0ff080df1da0ea1c04b96e0330dd89406465eeba11582515009",
         "8c0f1d43204bd6f6ea70ae8013070a1518b43873bcd850aafa0a9e220e2eea5a",
         "ab640a12220d3ff283510ff3f4b1953d09fad35795140b1c5d64f313967934d5",
         "dccb558863804a881d4fff3455716c836cef230e5209594ddd33d85c565b19b1",
         "51cce63c50d972a6e51c61334f0f4875c9ac1cd2d3238412f84e31da7d980ef5",
         "b45d1a36d00ad90e5ec7840a60a4de411917fbe7c82c3949a6e699e5a1b66aac",
         "2c15230b26dbc6fc9a37051158c95b79656e17a1a920b11394ca91c44247d3e4",
         "8a7a74985cc5c776cdfe4b1f19884970453912e9d31528c060be9ab5c43e8415"},
        {"afe47f2ea2b10465cc26ac403194dfb68b7f5ee865cda61e9f3e07a537220af1",
         "379a27833b0bfe6f7bdca08e1e83c760bf9a338ab335542704edcd69ce9e46e0",
         "5219ad0ddef3cc49b714145e91b2f7de6ce0a7a7dc7406c7726c7e373c58cb48",
         "7950144e52d30acbec7b624c203b1996c99617d0b61c2442354301b191d93ecf",
         "019b7cb4efcfeaf39f738fe638e31d375ad6837f58a852d032ff60c69ee3875f",
         "589a62d2b22357fed5449bc38065b760095ebe6aeac84b01156ee4252715446e",
         "0bb8b87485551aa43ed54f009230450b492fead5f1cc91658775dac4a3388a0f",
         "5c41b3d0731a27a7b14bc0bf0ccded2d8751f83493404c84a88e71ffd424212e"},
        {"0fad9d125a9477d55cf9357105b0eb3a5c4259809bf87180aa01d651f53d312c",
         "b68597377392cd3419d8fcc7d7660948c8403b19ea78bbca4b133c9d2196c0fb",
         "a17bdf2965eb88074bc01157e644ed409dac97cfcf0c61c998ed0fa45e79e4a2",
         "4f1bc80c70d411a3cc1d67aeae6e726f0f311639fee560c7f5a664554e3c9c2e",
         "7da48bb67225c1a17d452c983798113f47e438e4202219dd0715f8419b274d66",
         "b765696b2913e36db3016c47edb99e24b1da30e761a8a3215dc0ec4d8f96e6f9",
         "65038ac8f2b1def042a5df0b33b1f4eca6bff7cb0f9c6c1526811864e544ed80",
         "cad44d40a656e7aff4002a8de287abc8ae0482b5ae825822bb870d6df9b56ca3"},
    };
    for (size_t k = 0; k < sizeof(v) / sizeof(v[0]); k++) {
        mtk_fe u0, u1;
        mtk_pt q0, q1, p;
        char nm[64];
        unhex(v[k].u0, b, 32);
        mtk_fe_from_bytes(&u0, b);
        unhex(v[k].u1, b, 32);
        mtk_fe_from_bytes(&u1, b);
        mtk_p256_sswu(&q0, &u0);
        mtk_p256_sswu(&q1, &u1);
        snprintf(nm, sizeof(nm), "SSWU RFC 9380 J.1.1 #%zu Q0", k);
        pt_hex(nm, &q0, v[k].q0x, v[k].q0y);
        snprintf(nm, sizeof(nm), "SSWU RFC 9380 J.1.1 #%zu Q1", k);
        pt_hex(nm, &q1, v[k].q1x, v[k].q1y);
        mtk_pt_add(&p, &q0, &q1);
        snprintf(nm, sizeof(nm), "SSWU RFC 9380 J.1.1 #%zu P = Q0 + Q1", k);
        pt_hex(nm, &p, v[k].px, v[k].py);
    }
    // 48-byte reduction: p itself (zero-extended) reduces to 0, p + 5 to 5
    {
        uint8_t w[48] = {0}, o[32];
        mtk_fe f;
        unhex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", w + 16, 32);
        mtk_fe_reduce48(&f, w);
        expect("reduce48(p) == 0", mtk_fe_is_zero(&f));
        memset(w, 0, 16);
        w[15] = 1;                                   // 2^256 mod p = 2^224 - 2^192 - 2^96 + 1
        memset(w + 16, 0, 32);
        mtk_fe_reduce48(&f, w);
        mtk_fe_to_bytes(o, &f);
        expect_hex("reduce48(2^256) == 2^256 - p", o, 32,
                   "00000000fffffffeffffffffffffffffffffffff000000000000000000000001");
    }
}


// ---------------------------------------------------------------- SAE

// deterministic test randomness: SHA-256(seed byte || counter)
struct trng { uint8_t seed; uint32_t ctr; };
static void test_random(void *ctx, uint8_t *buf, size_t n) {
    struct trng *t = (struct trng *)ctx;
    while (n) {
        uint8_t in[5] = {t->seed, (uint8_t)t->ctr, (uint8_t)(t->ctr >> 8), (uint8_t)(t->ctr >> 16), 0x5a}, h[32];
        t->ctr++;
        mtk_sha256(in, sizeof(in), h);
        size_t k = n < 32 ? n : 32;
        memcpy(buf, h, k);
        buf += k;
        n -= k;
    }
}

static const uint8_t STA[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};   // locally administered, made up
static const uint8_t AP[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x02};

static int sae_new(struct mtk_sae *s, const uint8_t *own, const uint8_t *peer, const char *pw, const char *ssid, int h2e,
                   struct trng *r, const char *pwid) {
    struct mtk_sae_params p;
    memset(&p, 0, sizeof(p));
    p.own = own;
    p.peer = peer;
    p.ssid = (const uint8_t *)ssid;
    p.ssid_len = strlen(ssid);
    p.password = (const uint8_t *)pw;
    p.password_len = strlen(pw);
    p.pwid = (const uint8_t *)pwid;
    p.pwid_len = pwid ? strlen(pwid) : 0;
    p.h2e = h2e;
    p.random = test_random;
    p.random_ctx = r;
    return mtk_sae_init(s, &p);
}

// The AP side, built from the same engine. An AP finds a token in a H&P commit between the group and the scalar;
// this strips it before handing the commit to the engine (which, as a STA, never expects one).
static int ap_rx_commit(struct mtk_sae *ap, uint16_t status, const uint8_t *c, size_t len, size_t token_len) {
    uint8_t b[MTK_SAE_COMMIT_MAX];
    if (!ap->h2e && token_len) {
        memcpy(b, c, 2);
        memcpy(b + 2, c + 2 + token_len, len - 2 - token_len);
        return mtk_sae_rx_commit(ap, status, b, len - token_len);
    }
    return mtk_sae_rx_commit(ap, status, c, len);
}

// One full exchange; returns 1 when both sides accept and agree on PMK and PMKID
static int run_exchange(int h2e, const char *sta_pw, const char *ap_pw, int clog, int *sta_rc_out) {
    struct trng r1 = {1, 0}, r2 = {2, 0};
    struct mtk_sae sta, ap;
    uint8_t c1[MTK_SAE_COMMIT_MAX], c2[MTK_SAE_COMMIT_MAX], f1[MTK_SAE_CONFIRM_LEN], f2[MTK_SAE_CONFIRM_LEN];
    if (sae_new(&sta, STA, AP, sta_pw, "test-ssid", h2e, &r1, NULL) || sae_new(&ap, AP, STA, ap_pw, "test-ssid", h2e, &r2, NULL))
        return 0;
    size_t n1 = mtk_sae_write_commit(&sta, c1, sizeof(c1));
    if (clog) {
        // AP: "token required"
        uint8_t tok[40], ans[64];
        size_t an = 0;
        for (int i = 0; i < 40; i++) tok[i] = (uint8_t)(0xa0 + i);
        ans[an++] = 19; ans[an++] = 0;
        if (h2e) { ans[an++] = 255; ans[an++] = 41; ans[an++] = 93; }
        memcpy(ans + an, tok, 40);
        an += 40;
        if (mtk_sae_rx_commit(&sta, MTK_ST_ANTI_CLOGGING_REQUIRED, ans, an) != MTK_SAE_RX_RESEND_COMMIT) return 0;
        n1 = mtk_sae_write_commit(&sta, c1, sizeof(c1));
        // where the token went
        int placed = h2e ? (n1 == 98 + 43 && c1[98] == 255 && c1[99] == 41 && c1[100] == 93 && !memcmp(c1 + 101, tok, 40))
                         : (n1 == 98 + 40 && !memcmp(c1 + 2, tok, 40));
        if (!placed) { printf("     token placement wrong\n"); return 0; }
    }
    uint16_t st = mtk_sae_commit_status(&sta);
    size_t n2 = mtk_sae_write_commit(&ap, c2, sizeof(c2));
    if (ap_rx_commit(&ap, st, c1, n1, clog ? 40 : 0) != MTK_SAE_RX_SEND_CONFIRM) return 0;
    if (mtk_sae_rx_commit(&sta, mtk_sae_commit_status(&ap), c2, n2) != MTK_SAE_RX_SEND_CONFIRM) return 0;
    mtk_sae_write_confirm(&sta, f1, sizeof(f1));
    mtk_sae_write_confirm(&ap, f2, sizeof(f2));
    int a = mtk_sae_rx_confirm(&ap, 0, f1, sizeof(f1));
    int b = mtk_sae_rx_confirm(&sta, 0, f2, sizeof(f2));
    if (sta_rc_out) *sta_rc_out = b;
    int ok = a == MTK_SAE_RX_ACCEPTED && b == MTK_SAE_RX_ACCEPTED && !memcmp(sta.pmk, ap.pmk, 32) &&
             !memcmp(sta.pmkid, ap.pmkid, 16) && sta.state == MTK_SAE_ACCEPTED;
    mtk_sae_clear(&sta);
    mtk_sae_clear(&ap);
    return ok;
}

static void test_sae(void) {
    // IEEE 802.11-2020 J.10 (hunting and pecking), via hostap common_module_tests.c
    uint8_t a1[6], a2[6], rnd[32], mask[32], out[MTK_SAE_COMMIT_MAX];
    unhex("4d3f2fffe387", a1, 6);
    unhex("a5d8aa958e3c", a2, 6);
    unhex("992465fd3daa3c60aa6565b7f62a2a7f2e12dd12f198faf4fbed89d7ff1ace94", rnd, 32);
    unhex("9507a90f777a044d6a0830b91ea3d5dd70bece44e1acffb86983b5e1bf9fb322", mask, 32);
    struct mtk_sae s;
    struct mtk_sae_params p;
    memset(&p, 0, sizeof(p));
    p.own = a1;
    p.peer = a2;
    p.password = (const uint8_t *)"mekmitasdigoat";
    p.password_len = 14;
    expect("SAE J.10 init (H&P PWE found)", mtk_sae_init(&s, &p) == 0);
    expect("SAE J.10 commit values", mtk_sae_set_commit(&s, rnd, mask) == 0);
    size_t n = mtk_sae_write_commit(&s, out, sizeof(out));
    expect_hex("SAE J.10 local commit (group, scalar, element)", out, n,
               "13002e2c0f0db52440ad146d967114ce005ce1eab0aa2c2e5c2871b774f6c2575c65d5ad9e00829707aa36ba8b859738"
               "fc961d08243505f47c035376d7ac4bc8d7b95083bf43827d0fc31ed778dd3671fd21a46d1091d64b6f9a1e1272621325dbe1");
    uint8_t peer[98];
    unhex("1300591b96f3397fb945100848e7b550543b6720d88337ee93fc49fd6df7e08b5223e71b9bb048d3873f20556953a96c"
          "91536fd8ee6ca9b4a68a148b056a909be03e83ae208f60f8ef5537858074db0668703239986299 9b511e0a1552a5fea317c2",
          peer, sizeof(peer));
    expect("SAE J.10 peer commit accepted", mtk_sae_rx_commit(&s, 0, peer, sizeof(peer)) == MTK_SAE_RX_SEND_CONFIRM);
    expect_hex("SAE J.10 KCK", s.kck, 32, "1e733f6d9bd53256287304338831b09a39406d121017073a5c30db36f36cb81a");
    expect_hex("SAE J.10 PMK", s.pmk, 32, "4e4dfab1a2dd8ac1a91790f953faaa452ae5c6873ab75b63605ba663f8a7fe59");
    expect_hex("SAE J.10 PMKID", s.pmkid, 16, "8747a600eea3f9f22475df58ca1e5498");
    mtk_sae_clear(&s);

    // H2E: PT from SSID "byteme", password, identifier "psk4internet"; PWE for two addresses (hostap, group 19)
    {
        mtk_pt pt, pwe;
        uint8_t b1[6], b2[6], xy[64];
        unhex("00095b66ec1e", b1, 6);
        unhex("000b6bd90246", b2, 6);
        mtk_sae_pt(&pt, (const uint8_t *)"byteme", 6, (const uint8_t *)"mekmitasdigoat", 14,
                   (const uint8_t *)"psk4internet", 12);
        mtk_sae_pwe_from_pt(&pwe, &pt, b1, b2);
        mtk_pt_to_bytes(xy, &pwe);
        expect_hex("SAE H2E PT -> PWE (hostap group 19 vector)", xy, 64,
                   "c93049b9e64000f848201649e999f2b5c22dea69b5632c9df4d633b8aa1f6c1e"
                   "73634e94b53d82e7383a8d258199d9dc1a5ee8269d060382ccbf33e614ff59a0");
        mtk_sae_pwe_from_pt(&pwe, &pt, b2, b1);
        mtk_pt_to_bytes(xy + 0, &pwe);
        expect_hex("SAE H2E PWE independent of address order", xy, 32,
                   "c93049b9e64000f848201649e999f2b5c22dea69b5632c9df4d633b8aa1f6c1e");
    }
    // H&P symmetric in the addresses
    {
        mtk_pt x1, x2;
        mtk_sae_pwe_hnp(&x1, a1, a2, (const uint8_t *)"pw", 2, NULL, 0);
        mtk_sae_pwe_hnp(&x2, a2, a1, (const uint8_t *)"pw", 2, NULL, 0);
        expect("SAE H&P PWE independent of address order", mtk_pt_equal(&x1, &x2));
    }

    // R1 N6: commit buffer size (token after the group for H&P, in a container for H2E, never both) and BIP without a header
    expect("N6 MTK_SAE_COMMIT_MAX = 2 + 32 + 64 + 3 + 64 + 3 + 256", MTK_SAE_COMMIT_MAX == 424);
    {
        uint8_t k[16] = {0}, fr[64] = {0};
        expect("N6 BIP protect refuses a frame shorter than a header", mtk_bip_protect(k, 4, 1, fr, 10) == 0);
    }
    // full exchanges against a simulated AP
    expect("SAE exchange H&P", run_exchange(0, "correct horse", "correct horse", 0, NULL));
    expect("SAE exchange H2E", run_exchange(1, "correct horse", "correct horse", 0, NULL));
    expect("SAE exchange H&P with anti-clogging token", run_exchange(0, "correct horse", "correct horse", 1, NULL));
    expect("SAE exchange H2E with anti-clogging token (container)", run_exchange(1, "correct horse", "correct horse", 1, NULL));
    {
        int rc = 0;
        // R1 H4: a confirm that does not verify is dropped silently (the caller's deadline says "wrong key")
        expect("SAE wrong password: no agreement", !run_exchange(0, "correct horse", "wrong horse", 0, &rc));
        expect("SAE wrong password: STA ignores the confirm", rc == MTK_SAE_RX_IGNORE);
        expect("SAE H2E wrong password: no agreement", !run_exchange(1, "correct horse", "wrong horse", 0, &rc));
        expect("SAE H2E wrong password: STA ignores the confirm", rc == MTK_SAE_RX_IGNORE);
    }

    // error cases on a STA that has sent its commit
    struct trng r1 = {7, 0}, r2 = {8, 0};
    struct mtk_sae sta, ap;
    uint8_t c[MTK_SAE_COMMIT_MAX], apc[MTK_SAE_COMMIT_MAX], bad[MTK_SAE_COMMIT_MAX];
    size_t cn, apn;
#define FRESH(h2e)                                                                                    \
    do {                                                                                              \
        sae_new(&sta, STA, AP, "pw-for-tests", "test-ssid", h2e, &r1, NULL);                          \
        sae_new(&ap, AP, STA, "pw-for-tests", "test-ssid", h2e, &r2, NULL);                           \
        cn = mtk_sae_write_commit(&sta, c, sizeof(c));                                                \
        apn = mtk_sae_write_commit(&ap, apc, sizeof(apc));                                            \
    } while (0)
    FRESH(0);
    {
        uint8_t cf[MTK_SAE_CONFIRM_LEN];
        expect("SAE write_confirm refuses before peer commit arrives", mtk_sae_write_confirm(&sta, cf, sizeof(cf)) == 0);
    }
    expect("SAE status 77 (unsupported group) fails", mtk_sae_rx_commit(&sta, 77, apc, 2) == MTK_SAE_RX_FAIL &&
                                                         sta.last_status == 77 && sta.state == MTK_SAE_FAILED);
    FRESH(0);
    expect("SAE H&P STA does not take an H2E commit (126), ignored", mtk_sae_rx_commit(&sta, 126, apc, apn) == MTK_SAE_RX_IGNORE &&
                                                                          sta.state == MTK_SAE_COMMITTED);
    FRESH(1);
    expect("SAE H2E STA does not take an H&P commit (downgrade), ignored",
           mtk_sae_rx_commit(&sta, 0, apc, apn) == MTK_SAE_RX_IGNORE && sta.state == MTK_SAE_COMMITTED && sta.bad_commits == 1);
    {
        // the downgrade attempt did not cost the exchange: the AP's real H2E commit still goes through
        struct mtk_sae ap2;
        struct trng r3 = {8, 0};
        uint8_t c2[MTK_SAE_COMMIT_MAX];
        sae_new(&ap2, AP, STA, "pw-for-tests", "test-ssid", 1, &r3, NULL);
        size_t n2 = mtk_sae_write_commit(&ap2, c2, sizeof(c2));
        expect("SAE H2E: real commit after an ignored downgrade still accepted",
               mtk_sae_rx_commit(&sta, 126, c2, n2) == MTK_SAE_RX_SEND_CONFIRM);
        mtk_sae_clear(&ap2);
    }
    FRESH(1);
    expect("SAE H2E commit carries status 126", mtk_sae_commit_status(&sta) == 126);
    FRESH(0);
    expect("SAE reflected commit is ignored", mtk_sae_rx_commit(&sta, 0, c, cn) == MTK_SAE_RX_IGNORE &&
                                                  sta.state == MTK_SAE_COMMITTED);
    FRESH(0);
    memcpy(bad, apc, apn);
    bad[2 + 32 + 63] ^= 1;                           // element off the curve
    expect("SAE element off the curve ignored", mtk_sae_rx_commit(&sta, 0, bad, apn) == MTK_SAE_RX_IGNORE &&
                                                  sta.state == MTK_SAE_COMMITTED);
    expect("SAE after a forged commit the AP's real one is still taken (R1 H4)",
           mtk_sae_rx_commit(&sta, 0, apc, apn) == MTK_SAE_RX_SEND_CONFIRM);
    FRESH(0);
    memcpy(bad, apc, apn);
    memset(bad + 2, 0, 31);
    bad[33] = 1;                                     // scalar 1
    expect("SAE scalar 1 ignored", mtk_sae_rx_commit(&sta, 0, bad, apn) == MTK_SAE_RX_IGNORE);
    FRESH(0);
    memcpy(bad, apc, apn);
    memset(bad + 2, 0xff, 32);                       // scalar >= r
    expect("SAE scalar >= r ignored", mtk_sae_rx_commit(&sta, 0, bad, apn) == MTK_SAE_RX_IGNORE);
    FRESH(0);
    memcpy(bad, apc, apn);
    bad[0] = 20;
    expect("SAE commit for group 20 ignored", mtk_sae_rx_commit(&sta, 0, bad, apn) == MTK_SAE_RX_IGNORE &&
                                                  sta.state == MTK_SAE_COMMITTED);
    FRESH(0);
    expect("SAE truncated commit ignored", mtk_sae_rx_commit(&sta, 0, apc, apn - 1) == MTK_SAE_RX_IGNORE);
    expect("SAE status 1 while COMMITTED is a rejection", mtk_sae_rx_commit(&sta, 1, apc, 2) == MTK_SAE_RX_FAIL &&
                                                             sta.last_status == 1);
    FRESH(1);
    memcpy(bad, apc, apn);
    bad[apn] = 255; bad[apn + 1] = 3; bad[apn + 2] = 92; bad[apn + 3] = 19; bad[apn + 4] = 0;
    expect("SAE H2E Rejected Groups naming group 19 ignored", mtk_sae_rx_commit(&sta, 126, bad, apn + 5) == MTK_SAE_RX_IGNORE);
    FRESH(0);
    {
        uint8_t f[MTK_SAE_CONFIRM_LEN];
        expect("SAE confirm before any commit is ignored", mtk_sae_rx_confirm(&sta, 0, f, sizeof(f)) == MTK_SAE_RX_IGNORE);
        mtk_sae_rx_commit(&sta, 0, apc, apn);
        mtk_sae_write_confirm(&sta, f, sizeof(f));
        expect("SAE retransmitted peer commit gets the confirm again", mtk_sae_rx_commit(&sta, 0, apc, apn) == MTK_SAE_RX_SEND_CONFIRM);
        ap_rx_commit(&ap, 0, c, cn, 0);
        uint8_t g[MTK_SAE_CONFIRM_LEN];
        mtk_sae_write_confirm(&ap, g, sizeof(g));
        g[10] ^= 0x40;
        expect("SAE tampered confirm ignored", mtk_sae_rx_confirm(&sta, 0, g, sizeof(g)) == MTK_SAE_RX_IGNORE &&
                                                   sta.state == MTK_SAE_CONFIRMED && sta.bad_confirms == 1);
        expect("SAE confirm with status 1 ignored", mtk_sae_rx_confirm(&sta, 1, g, sizeof(g)) == MTK_SAE_RX_IGNORE);
        expect("SAE short confirm ignored", mtk_sae_rx_confirm(&sta, 0, g, 20) == MTK_SAE_RX_IGNORE);
        expect("SAE commit with status 77 once CONFIRMED ignored", mtk_sae_rx_commit(&sta, 77, apc, 2) == MTK_SAE_RX_IGNORE &&
                                                                       sta.state == MTK_SAE_CONFIRMED);
        expect("SAE send-confirm counts up", f[0] == 1 && sta.confirms_sent == 1);
        g[10] ^= 0x40;
        expect("SAE the AP's real confirm after a forged one: accepted (R1 H4)",
               mtk_sae_rx_confirm(&sta, 0, g, sizeof(g)) == MTK_SAE_RX_ACCEPTED);
        uint8_t h[MTK_SAE_CONFIRM_LEN];
        expect("SAE confirm written in ACCEPTED carries send-confirm 0xffff (R1 N1)",
               mtk_sae_write_confirm(&sta, h, sizeof(h)) == MTK_SAE_CONFIRM_LEN && h[0] == 0xff && h[1] == 0xff);
    }
    // R1 M2: the commit trailer
    FRESH(1);
    memcpy(bad, apc, apn);
    bad[apn] = 255; bad[apn + 1] = 1; bad[apn + 2] = 92;          // empty Rejected Groups
    expect("M2 empty Rejected Groups ignored", mtk_sae_rx_commit(&sta, 126, bad, apn + 3) == MTK_SAE_RX_IGNORE);
    {
        // a vendor element ahead of Rejected Groups naming group 19: the walk reaches it now (it stopped at the vendor element)
        size_t k = apn;
        memcpy(bad, apc, apn);
        bad[k++] = 221; bad[k++] = 4; bad[k++] = 0x00; bad[k++] = 0x11; bad[k++] = 0x22; bad[k++] = 0x33;
        bad[k++] = 255; bad[k++] = 3; bad[k++] = 92; bad[k++] = 19; bad[k++] = 0;
        expect("M2 Rejected Groups behind a vendor element still checked", mtk_sae_rx_commit(&sta, 126, bad, k) == MTK_SAE_RX_IGNORE);
        // and an acceptable one behind it becomes the salt: both sides must still agree, so build it on the AP too
        k = apn;
        bad[k++] = 221; bad[k++] = 4; bad[k++] = 0x00; bad[k++] = 0x11; bad[k++] = 0x22; bad[k++] = 0x33;
        bad[k++] = 255; bad[k++] = 3; bad[k++] = 92; bad[k++] = 20; bad[k++] = 0;
        expect("M2 Rejected Groups behind a vendor element taken as the salt",
               mtk_sae_rx_commit(&sta, 126, bad, k) == MTK_SAE_RX_SEND_CONFIRM && sta.rejected_len == 2 && sta.rejected[0] == 20);
    }
    FRESH(1);
    memcpy(bad, apc, apn);
    bad[apn] = 255; bad[apn + 1] = 9;                              // truncated last element: tolerated (RX length slack)
    expect("M2 truncated trailing element tolerated", mtk_sae_rx_commit(&sta, 126, bad, apn + 4) == MTK_SAE_RX_SEND_CONFIRM);
    {
        // we use a password identifier, the peer leaves it out
        struct mtk_sae x, y;
        struct trng q1 = {13, 0}, q2 = {14, 0};
        uint8_t yc[MTK_SAE_COMMIT_MAX];
        sae_new(&x, STA, AP, "pw-for-tests", "test-ssid", 1, &q1, "id-one");
        sae_new(&y, AP, STA, "pw-for-tests", "test-ssid", 1, &q2, NULL);
        uint8_t xc[MTK_SAE_COMMIT_MAX];
        mtk_sae_write_commit(&x, xc, sizeof(xc));
        size_t yn = mtk_sae_write_commit(&y, yc, sizeof(yc));
        expect("M2 missing Password Identifier ignored", mtk_sae_rx_commit(&x, 126, yc, yn) == MTK_SAE_RX_IGNORE &&
                                                           x.state == MTK_SAE_COMMITTED);
        mtk_sae_clear(&x);
        mtk_sae_clear(&y);
    }
    // R1 H5: anti-clogging rounds and resent confirms are bounded
    FRESH(0);
    {
        uint8_t ans[2 + 8] = {19, 0, 1, 2, 3, 4, 5, 6, 7, 8};
        int rounds = 0;
        for (int i = 0; i < 10; i++)
            if (mtk_sae_rx_commit(&sta, MTK_ST_ANTI_CLOGGING_REQUIRED, ans, sizeof(ans)) == MTK_SAE_RX_RESEND_COMMIT) rounds++;
        expect("SAE at most MTK_SAE_MAX_TOKEN_RX anti-clogging rounds", rounds == MTK_SAE_MAX_TOKEN_RX && sta.tokens == 3);
    }
    FRESH(0);
    {
        uint8_t f[MTK_SAE_CONFIRM_LEN];
        mtk_sae_rx_commit(&sta, 0, apc, apn);
        mtk_sae_write_confirm(&sta, f, sizeof(f));
        int again = 0;
        for (int i = 0; i < 20; i++)
            if (mtk_sae_rx_commit(&sta, 0, apc, apn) == MTK_SAE_RX_SEND_CONFIRM) again++;
        expect("SAE retransmitted peer commits answered at most dot11RSNASAESync times", again == MTK_SAE_SYNC_MAX &&
                                                                                         sta.sync == MTK_SAE_SYNC_MAX);
    }
    // password identifier: both sides must name the same one
    {
        struct mtk_sae x, y;
        struct trng q1 = {11, 0}, q2 = {12, 0};
        uint8_t xc[MTK_SAE_COMMIT_MAX], yc[MTK_SAE_COMMIT_MAX];
        sae_new(&x, STA, AP, "pw-for-tests", "test-ssid", 1, &q1, "id-one");
        sae_new(&y, AP, STA, "pw-for-tests", "test-ssid", 1, &q2, "id-two");
        mtk_sae_write_commit(&x, xc, sizeof(xc));
        size_t yn = mtk_sae_write_commit(&y, yc, sizeof(yc));
        expect("SAE commit carries the Password Identifier element", yc[98] == 255 && yc[100] == 33 && yn == 98 + 3 + 6);
        expect("SAE password identifier mismatch ignored", mtk_sae_rx_commit(&x, 126, yc, yn) == MTK_SAE_RX_IGNORE);
        mtk_sae_clear(&x);
        mtk_sae_clear(&y);
    }
    mtk_sae_clear(&sta);
    mtk_sae_clear(&ap);
    {
        struct mtk_sae z;
        memset(&z, 0x55, sizeof(z));
        mtk_sae_clear(&z);
        uint8_t zero[sizeof(z)];
        memset(zero, 0, sizeof(zero));
        expect("mtk_sae_clear wipes the whole state", !memcmp(&z, zero, sizeof(z)));
    }
}

// ---------------------------------------------------------------- 4-way handshake with AKM 8, PMF, BIP

static void hexout(const char *tag, const char *name, const uint8_t *p, size_t n) {
    printf("%s %s ", tag, name);
    for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
    printf("\n");
}

// "oracle-cmac name key msg mac": tests/run.sh recomputes the CMAC with openssl
static void cmac_oracle(const char *name, const uint8_t key[16], const uint8_t *msg, size_t n, const uint8_t *mac, size_t maclen) {
    printf("oracle-cmac %s ", name);
    for (int i = 0; i < 16; i++) printf("%02x", key[i]);
    printf(" ");
    for (size_t i = 0; i < n; i++) printf("%02x", msg[i]);
    printf(" ");
    for (size_t i = 0; i < maclen; i++) printf("%02x", mac[i]);
    printf("\n");
}

struct ssim {
    uint8_t last[MTK_EAPOL_MAX];
    size_t last_len;
    int sends, ptk_installs, gtk_installs, igtk_installs, igtk_id;
    uint8_t tk[16], gtk[32], igtk[16], ipn[6];
};
static int s_send(void *c, const uint8_t *f, size_t n, int protect) {
    struct ssim *s = c;
    (void)protect;
    memcpy(s->last, f, n);
    s->last_len = n;
    s->sends++;
    return 0;
}
static int s_ptk(void *c, const uint8_t tk[16]) { struct ssim *s = c; memcpy(s->tk, tk, 16); s->ptk_installs++; return 0; }
static int s_gtk(void *c, int id, const uint8_t *g, size_t gl, const uint8_t rsc[8]) {
    struct ssim *s = c;
    (void)id; (void)rsc;
    memcpy(s->gtk, g, gl);
    s->gtk_installs++;
    return 0;
}
static int s_igtk(void *c, int id, const uint8_t k[16], const uint8_t ipn[6]) {
    struct ssim *s = c;
    memcpy(s->igtk, k, 16);
    memcpy(s->ipn, ipn, 6);
    s->igtk_id = id;
    s->igtk_installs++;
    return 0;
}
static void s_rand(void *c, uint8_t *b, size_t n) { (void)c; for (size_t i = 0; i < n; i++) b[i] = (uint8_t)(0x31 * i + 7); }

// authenticator frame, descriptor version `ver` (0 for AKM 8), MIC by AES-CMAC
static size_t ap_frame0(uint8_t *f, uint16_t info, uint64_t replay, const uint8_t *anonce, const uint8_t *kd, size_t kdlen,
                        const uint8_t *kck, const uint8_t *kek) {
    memset(f, 0, MTK_EAPOL_HDR);
    f[0] = 2; f[1] = 3; f[4] = 2;
    f[5] = (uint8_t)(info >> 8); f[6] = (uint8_t)info;
    f[8] = 16;
    for (int i = 0; i < 8; i++) f[9 + i] = (uint8_t)(replay >> (56 - 8 * i));
    if (anonce) memcpy(f + 17, anonce, 32);
    size_t dl = 0;
    if (kd) {
        uint8_t pad[512];
        size_t pl = kdlen;
        memcpy(pad, kd, kdlen);
        if (pl % 8 || pl < 16) { pad[pl++] = 0xdd; while (pl % 8 || pl < 16) pad[pl++] = 0; }
        mtk_aes128_wrap(kek, pad, pl, f + MTK_EAPOL_HDR);
        dl = pl + 8;
    }
    f[97] = (uint8_t)(dl >> 8); f[98] = (uint8_t)dl;
    size_t n = MTK_EAPOL_HDR + dl;
    f[2] = (uint8_t)((n - 4) >> 8); f[3] = (uint8_t)(n - 4);
    if (kck) { uint8_t mic[16]; mtk_eapol_mic_cmac(kck, f, n, MTK_EAPOL_MIC, mic); memcpy(f + MTK_EAPOL_MIC, mic, 16); }
    return n;
}

static size_t kd_build(uint8_t *kd, const uint8_t *rsn, size_t rl, const uint8_t *rsnxe, size_t xl, const uint8_t gtk[16],
                       int igtk_id, const uint8_t *igtk) {
    size_t n = 0;
    memcpy(kd + n, rsn, rl); n += rl;
    if (rsnxe) { memcpy(kd + n, rsnxe, xl); n += xl; }
    kd[n++] = 0xdd; kd[n++] = 22; kd[n++] = 0; kd[n++] = 0x0f; kd[n++] = 0xac; kd[n++] = 1; kd[n++] = 1; kd[n++] = 0;
    memcpy(kd + n, gtk, 16); n += 16;
    if (igtk) {
        kd[n++] = 0xdd; kd[n++] = 28; kd[n++] = 0; kd[n++] = 0x0f; kd[n++] = 0xac; kd[n++] = 9;
        kd[n++] = (uint8_t)igtk_id; kd[n++] = 0;
        static const uint8_t ipn[6] = {0x10, 0x00, 0x00, 0x00, 0x00, 0x00};
        memcpy(kd + n, ipn, 6); n += 6;
        memcpy(kd + n, igtk, 16); n += 16;
    }
    return n;
}

// The same with descriptor version 2 (HMAC-SHA1 MIC), for the WPA2-PSK path
static size_t ap_frame2(uint8_t *f, uint16_t info, uint64_t replay, const uint8_t *anonce, const uint8_t *kd, size_t kdlen,
                        const uint8_t *kck, const uint8_t *kek) {
    size_t n = ap_frame0(f, info, replay, anonce, kd, kdlen, NULL, kek);
    if (kck) { uint8_t mic[16]; mtk_eapol_mic(kck, f, n, MTK_EAPOL_MIC, mic); memcpy(f + MTK_EAPOL_MIC, mic, 16); }
    return n;
}

// R1 H2: WPA2-PSK at a WPA2/WPA3 transition AP whose beacon has an RSNXE (H2E bit). The glue now hands that RSNXE to the
// supplicant for PSK too (mtksae=0 and 1 alike); message 3 without it (what real transition APs send a PSK station), with
// the same one, or with one the beacon lacked must all complete; only a different one is refused. One full 4-way per case.
static int psk_m3_case_kde(const uint8_t *beacon_x, size_t bxl, const uint8_t *m3_x, size_t m3xl, int *m3x_out,
                           const uint8_t *extra, size_t extra_len, int bad_mic, int *td_out);
static int psk_m3_case(const uint8_t *beacon_x, size_t bxl, const uint8_t *m3_x, size_t m3xl, int *m3x_out) {
    return psk_m3_case_kde(beacon_x, bxl, m3_x, m3xl, m3x_out, NULL, 0, 0, NULL);
}
static int psk_m3_case_kde(const uint8_t *beacon_x, size_t bxl, const uint8_t *m3_x, size_t m3xl, int *m3x_out,
                           const uint8_t *extra, size_t extra_len, int bad_mic, int *td_out) {
    static const uint8_t AA[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x1a}, SPA[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x1b};
    uint8_t own[32], ap_rsn[32], f[MTK_EAPOL_MAX], kd[256], pmk[32], anonce[32], snonce[32], ptk[64], gtk[16];
    size_t ol = mtk_rsn_ie_psk(own, 4);
    memcpy(ap_rsn, own, ol);
    for (int i = 0; i < 32; i++) { pmk[i] = (uint8_t)(0x11 + i); anonce[i] = (uint8_t)(0x77 + i); }
    for (int i = 0; i < 16; i++) gtk[i] = (uint8_t)(0x30 + i);
    struct ssim sim;
    struct mtk_supp s;
    struct mtk_supp_ops ops = {&sim, s_send, s_ptk, s_gtk, s_rand, s_igtk};
    memset(&sim, 0, sizeof(sim));
    mtk_supp_init(&s, &ops, pmk, AA, SPA, own, ol, ap_rsn, ol);
    if (mtk_supp_set_akm(&s, 2, 0, beacon_x, bxl) || s.kver != 2 || s.mfp) return -100;
    size_t n = ap_frame2(f, 0x008a, 1, anonce, NULL, 0, NULL, NULL);
    if (mtk_supp_rx(&s, f, n) != MTK_SUPP_OK_M2) return -101;
    memcpy(snonce, sim.last + 17, 32);
    mtk_wpa_ptk(pmk, AA, SPA, anonce, snonce, ptk);
    size_t kl = kd_build(kd, ap_rsn, ol, m3_x, m3xl, gtk, 4, NULL);
    if (extra) { memcpy(kd + kl, extra, extra_len); kl += extra_len; }
    n = ap_frame2(f, 0x13ca, 2, anonce, kd, kl, ptk, ptk + 16);
    if (bad_mic) f[MTK_EAPOL_MIC] ^= 1;
    int rc = mtk_supp_rx(&s, f, n);
    if (m3x_out) *m3x_out = s.m3_rsnxe;
    if (td_out) *td_out = s.td_bits;
    if (rc == MTK_SUPP_OK_DONE && (sim.ptk_installs != 1 || memcmp(sim.tk, ptk + 32, 16))) rc = -102;
    mtk_supp_clear(&s);
    return rc;
}

static void test_rsnxe_m3(void) {
    uint8_t h2e[3], other[4] = {244, 2, 0x20, 0x01}, big[18];
    size_t hl = mtk_rsnxe_build_h2e(h2e);
    big[0] = 244; big[1] = 16;                       // 18 bytes: did not fit the old 16-byte tgtRsnxe
    for (int i = 2; i < 18; i++) big[i] = (uint8_t)(i == 2 ? 0x20 : 0);
    int m3x = -1;
    expect("H2 PSK: beacon RSNXE, msg3 without it (transition AP to a PSK station) -> done",
           psk_m3_case(h2e, hl, NULL, 0, &m3x) == MTK_SUPP_OK_DONE && m3x == MTK_M3X_MISSING);
    expect("H2 PSK: beacon RSNXE, msg3 with the same -> done",
           psk_m3_case(h2e, hl, h2e, hl, &m3x) == MTK_SUPP_OK_DONE && m3x == MTK_M3X_MATCH);
    expect("H2 PSK: no beacon RSNXE (mtksae=0 path before R1), msg3 with one -> done (was MTK_SUPP_ERR_IE)",
           psk_m3_case(NULL, 0, h2e, hl, &m3x) == MTK_SUPP_OK_DONE && m3x == MTK_M3X_EXTRA);
    expect("H2 PSK: neither has one -> done", psk_m3_case(NULL, 0, NULL, 0, &m3x) == MTK_SUPP_OK_DONE && m3x == MTK_M3X_NONE);
    expect("H2 PSK: msg3 RSNXE differs from the beacon's -> refused",
           psk_m3_case(h2e, hl, other, sizeof(other), &m3x) == MTK_SUPP_ERR_IE && m3x == MTK_M3X_DIFFERS);
    expect("H2 PSK: 18-byte RSNXE in beacon and msg3 -> done", psk_m3_case(big, 18, big, 18, &m3x) == MTK_SUPP_OK_DONE);
    // R1 H6: the Transition Disable KDE (dd 05 50-6f-9a 20 <bitmap>) of a verified message 3
    {
        static const uint8_t td[7] = {0xdd, 5, 0x50, 0x6f, 0x9a, 0x20, 0x01};
        int tdv = -1;
        expect("H6 transition disable KDE read from message 3",
               psk_m3_case_kde(h2e, hl, NULL, 0, NULL, td, sizeof(td), 0, &tdv) == MTK_SUPP_OK_DONE && tdv == 1);
        expect("H6 no KDE, no bits", psk_m3_case_kde(h2e, hl, NULL, 0, NULL, NULL, 0, 0, &tdv) == MTK_SUPP_OK_DONE && tdv == 0);
        expect("H6 KDE in a message 3 whose MIC fails is not taken",
               psk_m3_case_kde(h2e, hl, NULL, 0, NULL, td, sizeof(td), 1, &tdv) == MTK_SUPP_ERR_MIC && tdv == 0);
        static const uint8_t short_td[6] = {0xdd, 4, 0x50, 0x6f, 0x9a, 0x20};
        expect("H6 a KDE without its bitmap is not taken",
               psk_m3_case_kde(h2e, hl, NULL, 0, NULL, short_td, sizeof(short_td), 0, &tdv) == MTK_SUPP_OK_DONE && tdv == 0);
    }
    // SAE stays strict (H2E downgrade protection)
    struct mtk_supp s;
    memset(&s, 0, sizeof(s));
    mtk_supp_set_akm(&s, 8, 1, h2e, hl);
    expect("H2 SAE: same RSNXE ok", mtk_supp_rsnxe_ok(&s, h2e, hl) == 1);
    expect("H2 SAE: missing RSNXE refused", mtk_supp_rsnxe_ok(&s, NULL, 0) == 0 && s.m3_rsnxe == MTK_M3X_MISSING);
    expect("H2 SAE: different RSNXE refused", mtk_supp_rsnxe_ok(&s, other, sizeof(other)) == 0);
    mtk_supp_set_akm(&s, 8, 1, NULL, 0);
    expect("H2 SAE: RSNXE in msg3 only refused", mtk_supp_rsnxe_ok(&s, h2e, hl) == 0 && s.m3_rsnxe == MTK_M3X_EXTRA);
    expect("H2 SAE: neither ok", mtk_supp_rsnxe_ok(&s, NULL, 0) == 1);
    mtk_supp_set_akm(&s, 8, 1, big, 18);
    expect("H2 SAE: 18-byte RSNXE kept whole and matched", s.ap_rsnxe_len == 18 && mtk_supp_rsnxe_ok(&s, big, 18) == 1);
    {
        uint8_t huge[257];
        huge[0] = 244; huge[1] = 255;
        memset(huge + 2, 0, 255);
        mtk_supp_set_akm(&s, 8, 1, huge, sizeof(huge));
        expect("H2: a 257-byte RSNXE fits ap_rsnxe", s.ap_rsnxe_len == 257);
    }
}

static void test_supp_sae(void) {
    static const uint8_t AA2[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x0a}, SPA2[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x0b};
    uint8_t own[64], ap_rsn[64], rsnxe[3], f[MTK_EAPOL_MAX], kd[256], pmk[32], anonce[32], snonce[32], ptk[48];
    uint8_t gtk[16], igtk[16], igtk2[16];
    size_t ol = mtk_rsn_ie_build(own, 4, 8, MTK_RSN_CAP_MFPC | MTK_RSN_CAP_MFPR, NULL);
    expect_hex("RSN element for SAE with MFPR (AKM 8, BIP-CMAC-128)", own, ol,
               "301a0100000fac040100000fac040100000fac08c0000000000fac06");
    {
        uint8_t pk[16], t[64];
        for (int i = 0; i < 16; i++) pk[i] = (uint8_t)i;
        size_t tl = mtk_rsn_ie_build(t, 4, 8, MTK_RSN_CAP_MFPC, pk);
        expect("RSN element with PMKID: 1 PMKID, then BIP", tl == 44 && t[1] == 42 && t[20] == 0x80 && t[22] == 1 &&
                                                            !memcmp(t + 24, pk, 16) && t[43] == 6);
        tl = mtk_rsn_ie_build(t, 4, 2, 0, NULL);
        uint8_t psk[22];
        mtk_rsn_ie_psk(psk, 4);
        expect("RSN element for PSK without MFP == mtk_rsn_ie_psk", tl == 22 && !memcmp(t, psk, 22));
    }
    struct mtk_rsn_info ri;
    expect("rsn parse of our SAE element: AKM 8, MFPR, group mgmt BIP",
           mtk_rsn_parse(own, ol, &ri) == 0 && ri.akm == MTK_AKM_SAE && (ri.akm_types & (1u << 8)) &&
               !(ri.akm_types & (1u << 9)) && ri.caps == 0xc0 && ri.gmgmt == 6);
    {
        static const uint8_t ftsae[] = {0x30, 0x14, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 9, 0xc0, 0};
        expect("rsn parse tells FT-SAE (9) from SAE (8)", mtk_rsn_parse(ftsae, sizeof(ftsae), &ri) == 0 &&
                                                            ri.akm == MTK_AKM_SAE && ri.akm_types == (1u << 9));
    }
    {
        // R1 N3: group management cipher with a vendor OUI is "unknown" (0xff), not "absent" (0 = default BIP-CMAC-128)
        static const uint8_t vend[] = {0x30, 0x1a, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 8,
                                       0x80, 0, 0, 0, 0x00, 0x11, 0x22, 6};
        expect("N3 rsn parse: group management cipher with a foreign OUI -> 0xff",
               mtk_rsn_parse(vend, sizeof(vend), &ri) == 0 && ri.gmgmt == 0xff);
        static const uint8_t nogm[] = {0x30, 0x14, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 8, 0x80, 0};
        expect("N3 rsn parse: no group management cipher -> 0", mtk_rsn_parse(nogm, sizeof(nogm), &ri) == 0 && ri.gmgmt == 0);
    }
    size_t xl = mtk_rsnxe_build_h2e(rsnxe);
    expect("RSNXE with H2E", xl == 3 && rsnxe[0] == 244 && mtk_rsnxe_has_h2e(rsnxe, xl));
    memcpy(own + ol, rsnxe, xl);                    // M2 key data: RSNE || RSNXE, as in the association request
    memcpy(ap_rsn, own, ol);                        // the AP advertises the same element
    size_t al = ol;
    for (int i = 0; i < 32; i++) { pmk[i] = (uint8_t)(0x60 + i); anonce[i] = (uint8_t)(0x90 + i); }
    for (int i = 0; i < 16; i++) { gtk[i] = (uint8_t)(0x20 + i); igtk[i] = (uint8_t)(0x40 + i); igtk2[i] = (uint8_t)(0x50 + i); }

    struct ssim sim;
    struct mtk_supp s;
    struct mtk_supp_ops ops = {&sim, s_send, s_ptk, s_gtk, s_rand, s_igtk};
    memset(&sim, 0, sizeof(sim));
    mtk_supp_init(&s, &ops, pmk, AA2, SPA2, own, ol + xl, ap_rsn, al);
    expect("set AKM 8 with PMF", mtk_supp_set_akm(&s, 8, 1, rsnxe, xl) == 0 && s.kver == 0);
    {
        struct mtk_supp c = s;
        expect("set AKM 24 refused (SAE-EXT-KEY not done)", mtk_supp_set_akm(&c, 24, 1, NULL, 0) == -1);
    }

    // a version 2 frame is wrong for AKM 8
    size_t n = ap_frame0(f, 0x008a, 1, anonce, NULL, 0, NULL, NULL);
    expect("AKM 8: descriptor version 2 frame rejected", mtk_supp_rx(&s, f, n) == MTK_SUPP_ERR_FORMAT);
    n = ap_frame0(f, 0x0088, 1, anonce, NULL, 0, NULL, NULL);
    expect("AKM 8 msg1 answered", mtk_supp_rx(&s, f, n) == MTK_SUPP_OK_M2);
    memcpy(snonce, sim.last + 17, 32);
    mtk_wpa_ptk_sha256(pmk, AA2, SPA2, anonce, snonce, ptk);
    {
        uint8_t mic[16], z[MTK_EAPOL_MAX];
        mtk_eapol_mic_cmac(ptk, sim.last, sim.last_len, MTK_EAPOL_MIC, mic);
        expect("AKM 8 msg2 MIC (AES-CMAC with KCK from KDF-SHA256) verifies", !memcmp(mic, sim.last + MTK_EAPOL_MIC, 16));
        memcpy(z, sim.last, sim.last_len);
        memset(z + MTK_EAPOL_MIC, 0, 16);
        cmac_oracle("eapol-msg2", ptk, z, sim.last_len, mic, 16);
    }
    expect("AKM 8 msg2 key info 0x0108 (version 0)", sim.last[5] == 0x01 && sim.last[6] == 0x08);
    expect("AKM 8 msg2 carries RSNE || RSNXE", sim.last[98] == ol + xl && !memcmp(sim.last + 99, own, ol + xl));
    hexout("oracle-check", "ptk256", ptk, 48);

    // message 3 without IGTK although PMF was negotiated
    size_t kl = kd_build(kd, ap_rsn, al, rsnxe, xl, gtk, 4, NULL);
    n = ap_frame0(f, 0x13c8, 2, anonce, kd, kl, ptk, ptk + 16);
    {
        struct mtk_supp c = s;
        expect("PMF: msg3 without IGTK KDE rejected", mtk_supp_rx(&c, f, n) == MTK_SUPP_ERR_KEYDATA && sim.ptk_installs == 0);
    }
    // message 3 without the RSNXE the beacon had (downgrade)
    kl = kd_build(kd, ap_rsn, al, NULL, 0, gtk, 4, igtk);
    n = ap_frame0(f, 0x13c8, 2, anonce, kd, kl, ptk, ptk + 16);
    {
        struct mtk_supp c = s;
        expect("msg3 without the beacon's RSNXE rejected", mtk_supp_rx(&c, f, n) == MTK_SUPP_ERR_IE);
    }
    // IGTK with a key id other than 4/5
    kl = kd_build(kd, ap_rsn, al, rsnxe, xl, gtk, 1, igtk);
    n = ap_frame0(f, 0x13c8, 2, anonce, kd, kl, ptk, ptk + 16);
    {
        struct mtk_supp c = s;
        expect("IGTK KDE with key id 1 rejected", mtk_supp_rx(&c, f, n) == MTK_SUPP_ERR_KEYDATA);
    }
    kl = kd_build(kd, ap_rsn, al, rsnxe, xl, gtk, 4, igtk);
    n = ap_frame0(f, 0x13c8, 2, anonce, kd, kl, ptk, ptk + 16);
    expect("AKM 8 msg3 accepted", mtk_supp_rx(&s, f, n) == MTK_SUPP_OK_DONE);
    expect("AKM 8 msg4 key info 0x0308", sim.last[5] == 0x03 && sim.last[6] == 0x08);
    expect("TK = PTK[32..47]", sim.ptk_installs == 1 && !memcmp(sim.tk, ptk + 32, 16));
    expect("IGTK installed: key id 4, IPN 16", sim.igtk_installs == 1 && sim.igtk_id == 4 && !memcmp(sim.igtk, igtk, 16) &&
                                                sim.ipn[0] == 0x10);
    // retransmitted message 3: no reinstallation of PTK, GTK or IGTK
    n = ap_frame0(f, 0x13c8, 3, anonce, kd, kl, ptk, ptk + 16);
    expect("retransmitted msg3: no reinstall", mtk_supp_rx(&s, f, n) == MTK_SUPP_OK_DONE && sim.ptk_installs == 1 &&
                                               sim.gtk_installs == 1 && sim.igtk_installs == 1);
    // group rekey with a new IGTK (key id 5)
    {
        uint8_t g[64];
        size_t gl = 0;
        g[gl++] = 0xdd; g[gl++] = 22; g[gl++] = 0; g[gl++] = 0x0f; g[gl++] = 0xac; g[gl++] = 1; g[gl++] = 2; g[gl++] = 0;
        for (int i = 0; i < 16; i++) g[gl++] = (uint8_t)(0x70 + i);
        g[gl++] = 0xdd; g[gl++] = 28; g[gl++] = 0; g[gl++] = 0x0f; g[gl++] = 0xac; g[gl++] = 9; g[gl++] = 5; g[gl++] = 0;
        for (int i = 0; i < 6; i++) g[gl++] = 0;
        memcpy(g + gl, igtk2, 16); gl += 16;
        n = ap_frame0(f, 0x1380, 4, NULL, g, gl, ptk, ptk + 16);
        expect("group rekey with IGTK id 5", mtk_supp_rx(&s, f, n) == MTK_SUPP_OK_GTK && sim.igtk_installs == 2 &&
                                                sim.igtk_id == 5 && !memcmp(sim.igtk, igtk2, 16));
        expect("group msg2 key info 0x0300", sim.last[5] == 0x03 && sim.last[6] == 0x00);
    }
    mtk_supp_clear(&s);

    // BIP-CMAC-128: a broadcast deauthentication protected with an MME
    {
        uint8_t fr[64], aad_body[64];
        size_t fl = 0;
        fr[fl++] = 0xc0; fr[fl++] = 0x08;                          // deauth, Retry set (masked out of the AAD)
        fr[fl++] = 0; fr[fl++] = 0;
        memset(fr + fl, 0xff, 6); fl += 6;                         // A1 broadcast
        memcpy(fr + fl, AA2, 6); fl += 6;
        memcpy(fr + fl, AA2, 6); fl += 6;
        fr[fl++] = 0x10; fr[fl++] = 0;                             // sequence control
        fr[fl++] = 7; fr[fl++] = 0;                                // reason 7
        size_t pl = mtk_bip_protect(igtk, 4, 0x2a, fr, fl);
        uint16_t kid = 0;
        uint64_t ipn = 0;
        expect("BIP: protect adds an 18-byte MME", pl == fl + 18 && fr[fl] == 76 && fr[fl + 1] == 16);
        expect("BIP: verify ok, key id 4, IPN 42", mtk_bip_verify(igtk, fr, pl, &kid, &ipn) == 1 && kid == 4 && ipn == 0x2a);
        // the oracle message: FC (masked) || A1 || A2 || A3 || body with MIC zero
        size_t m = 0;
        aad_body[m++] = 0xc0; aad_body[m++] = 0x00;
        memcpy(aad_body + m, fr + 4, 18); m += 18;
        memcpy(aad_body + m, fr + 24, pl - 24); m += pl - 24;
        memset(aad_body + m - 8, 0, 8);
        cmac_oracle("bip-deauth", igtk, aad_body, m, fr + pl - 8, 8);
        fr[1] &= (uint8_t)~0x08;
        expect("BIP: Retry bit is not covered", mtk_bip_verify(igtk, fr, pl, NULL, NULL) == 1);
        fr[24] ^= 1;
        expect("BIP: changed reason fails", mtk_bip_verify(igtk, fr, pl, NULL, NULL) == 0);
        fr[24] ^= 1;
        fr[11] ^= 1;
        expect("BIP: changed A2 fails", mtk_bip_verify(igtk, fr, pl, NULL, NULL) == 0);
        fr[11] ^= 1;
        expect("BIP: wrong key fails", mtk_bip_verify(igtk2, fr, pl, NULL, NULL) == 0);
        expect("BIP: frame without MME", mtk_bip_verify(igtk, fr, fl, NULL, NULL) == -1);
    }
}

int main(void) {
    test_sha256();
    test_p256();
    test_sae();
    test_supp_sae();
    test_rsnxe_m3();
    printf("%d of %d checks passed\n", checks - failures, checks);
    return failures ? 1 : 0;
}
