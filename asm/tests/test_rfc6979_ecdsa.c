/*
 * test_rfc6979_ecdsa.c -- Regression tests for v0.6.0 ECDSA RFC 6979 signing,
 * low-S normalization, self-verification, scalar validation, and msgsign.
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

extern int wallet_ecdsa_sign(uint64_t out_r[4], uint64_t out_s[4],
                             const unsigned char z_be[32],
                             const unsigned char priv_be[32]);
extern int ecdsa_verify(const uint64_t z[4], const uint64_t r[4], const uint64_t s[4],
                        const uint64_t Qx[4], const uint64_t Qy[4]);
extern void scalar_to_pubkey(unsigned char pub33[33], const unsigned char sk[32]);
extern int pubkey_parse(const unsigned char* pub, unsigned long len,
                        uint64_t Qx[4], uint64_t Qy[4]);
extern int msg_sign_core(const unsigned char priv_be[32], const char* message, char sig_b64[96]);
extern int msg_verify_core(const char* address, const char* message, const char* sig_b64);
extern void hash160(unsigned char out[20], const void* data, unsigned long len);
extern int wallet_script_to_address(char* out, long cap, const unsigned char* spk, long spklen);

static int g_pass = 0, g_fail = 0;
static void ck(const char* name, int ok) {
    if (ok) { g_pass++; printf("ok  : %s\n", name); }
    else    { g_fail++; printf("FAIL: %s\n", name); }
}

static const unsigned char SECP_N[32] = {
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFE,
    0xBA,0xAE,0xDC,0xE6,0xAF,0x48,0xA0,0x3B,0xBF,0xD2,0x5E,0x8C,0xD0,0x36,0x41,0x41
};
static const unsigned char SECP_HALF_N[32] = {
    0x7F,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0x5D,0x57,0x6E,0x73,0x57,0xA4,0x50,0x1D,0xDF,0xE9,0x2F,0x46,0x68,0x1B,0x20,0xA0
};

static void be32_to_limbs(uint64_t out[4], const unsigned char be[32]) {
    for (int i = 0; i < 4; i++) {
        uint64_t v = 0;
        for (int b = 0; b < 8; b++) v = (v << 8) | be[(3 - i) * 8 + b];
        out[i] = v;
    }
}

static void limbs_to_be32(unsigned char out[32], const uint64_t in[4]) {
    for (int i = 0; i < 4; i++) {
        uint64_t v = in[3 - i];
        for (int b = 7; b >= 0; b--) { out[i * 8 + b] = (unsigned char)(v & 0xFF); v >>= 8; }
    }
}

static void hex2bin(const char* h, unsigned char* out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned v = 0;
        sscanf(h + 2 * i, "%2x", &v);
        out[i] = (unsigned char)v;
    }
}

static int verify_sig_limbs(const unsigned char sk[32], const unsigned char mh[32],
                            const uint64_t r[4], const uint64_t s[4]) {
    unsigned char pub[33], sbe[32];
    uint64_t Qx[4], Qy[4], z[4];
    scalar_to_pubkey(pub, sk);
    if (!pubkey_parse(pub, 33, Qx, Qy)) return 0;
    be32_to_limbs(z, mh);
    limbs_to_be32(sbe, s);
    if (memcmp(sbe, SECP_HALF_N, 32) > 0) return 0; /* BIP62 low-S */
    return ecdsa_verify(z, r, s, Qx, Qy) == 1;
}

int main(void) {
    /* 1. Invalid private scalars must be rejected (never reduced mod n). */
    unsigned char h0[32];
    memset(h0, 0x42, 32);
    uint64_t r[4], s[4], r2[4], s2[4];

    unsigned char zero[32]; memset(zero, 0, 32);
    ck("k = 0 rejected", wallet_ecdsa_sign(r, s, h0, zero) == 0);
    ck("k = n rejected", wallet_ecdsa_sign(r, s, h0, SECP_N) == 0);

    unsigned char nplus1[32]; memcpy(nplus1, SECP_N, 32); nplus1[31] += 1;
    ck("k = n + 1 rejected", wallet_ecdsa_sign(r, s, h0, nplus1) == 0);

    unsigned char allff[32]; memset(allff, 0xFF, 32);
    ck("k = 0xFF..FF rejected", wallet_ecdsa_sign(r, s, h0, allff) == 0);

    /* 2. Boundary valid scalars k = 1 and k = n - 1 succeed, verify, and are low-S. */
    unsigned char k1[32]; memset(k1, 0, 32); k1[31] = 1;
    ck("k = 1 signs", wallet_ecdsa_sign(r, s, h0, k1) == 1);
    ck("k = 1 deterministic RFC 6979",
       wallet_ecdsa_sign(r2, s2, h0, k1) == 1 &&
       memcmp(r, r2, sizeof r) == 0 && memcmp(s, s2, sizeof s) == 0);
    ck("k = 1 low-S and verifies", verify_sig_limbs(k1, h0, r, s));

    unsigned char knm1[32]; memcpy(knm1, SECP_N, 32); knm1[31] -= 1;
    ck("k = n - 1 signs", wallet_ecdsa_sign(r, s, h0, knm1) == 1);
    ck("k = n - 1 low-S and verifies", verify_sig_limbs(knm1, h0, r, s));

    /* 3. Official RFC 6979 / secp256k1 KAT vector:
     * sk = 1, msg = sha256("sample") = af2bdbe1aa9b6ec1...
     * Verified against RFC 6979 HMAC-SHA256 DRBG reference:
     * r = 58db657bcd631038bea07b4941172f0167aca98f12b55e3176bd1c35435d6501. */
    {
        unsigned char kat_h[32], rbe[32], want_r[32];
        hex2bin("af2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf", kat_h, 32);
        hex2bin("58db657bcd631038bea07b4941172f0167aca98f12b55e3176bd1c35435d6501", want_r, 32);
        ck("RFC 6979 KAT signs", wallet_ecdsa_sign(r, s, kat_h, k1) == 1);
        limbs_to_be32(rbe, r);
        ck("RFC 6979 KAT exact r matches spec", memcmp(rbe, want_r, 32) == 0);
        ck("RFC 6979 KAT low-S and verifies", verify_sig_limbs(k1, kat_h, r, s));
    }

    /* 4. 32 diverse keys & messages: all deterministic, low-S, and verified. */
    {
        int all_ok = 1;
        for (int i = 0; i < 32; i++) {
            unsigned char sk[32], mh[32];
            for (int j = 0; j < 32; j++) {
                sk[j] = (unsigned char)((i * 37 + j * 13 + 7) & 0xFF);
                mh[j] = (unsigned char)((i * 53 + j * 29 + 11) & 0xFF);
            }
            sk[0] &= 0x7F;
            if (!wallet_ecdsa_sign(r, s, mh, sk) ||
                !wallet_ecdsa_sign(r2, s2, mh, sk) ||
                memcmp(r, r2, sizeof r) != 0 || memcmp(s, s2, sizeof s) != 0 ||
                !verify_sig_limbs(sk, mh, r, s)) {
                all_ok = 0; break;
            }
        }
        ck("32 diverse (sk, msg) pairs all deterministic, low-S, and verified", all_ok);
    }

    /* 5. msg_sign_core / msg_verify_core round-trip & invalid scalar rejection. */
    {
        char b64[96];
        ck("msg_sign_core rejects k = 0", msg_sign_core(zero, "hello", b64) != 0);
        ck("msg_sign_core rejects k = n", msg_sign_core(SECP_N, "hello", b64) != 0);
        ck("msg_sign_core succeeds for k = 1", msg_sign_core(k1, "custody-test", b64) == 0);
        unsigned char pub[33], h20[20], spk[25];
        scalar_to_pubkey(pub, k1);
        hash160(h20, pub, 33);
        spk[0]=0x76; spk[1]=0xa9; spk[2]=0x14; memcpy(spk+3, h20, 20); spk[23]=0x88; spk[24]=0xac;
        char addr[64]; addr[0] = 0;
        wallet_script_to_address(addr, sizeof addr, spk, 25);
        ck("msg_verify_core accepts valid signature",
           addr[0] && msg_verify_core(addr, "custody-test", b64) == 1);
        ck("msg_verify_core rejects altered message",
           addr[0] && msg_verify_core(addr, "custody-tesT", b64) == 0);
    }

    printf("\n%s (%d passed, %d failed)\n",
           g_fail ? "TESTS FAILED" : "ALL TESTS PASSED", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
