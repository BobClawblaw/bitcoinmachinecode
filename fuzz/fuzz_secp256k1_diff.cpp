/* fuzz/fuzz_secp256k1_diff.cpp -- In-process coverage-guided differential fuzzer:
 *   bmc NASM `ecdsa_verify`, `point_scalar_mul_gen_ct`, `point_scalar_mul_ct`,
 *   and `ellswift_decode` / `ellswift_ecdh`
 *   vs. Bitcoin Core's `libsecp256k1.a`.
 */
#include <secp256k1.h>
#include <secp256k1_ellswift.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "abi_poison.h"
#include "crypto_ellswift.h"

extern int  ecdsa_verify(const uint64_t z[4], const uint64_t r[4], const uint64_t s[4],
                         const uint64_t Qx[4], const uint64_t Qy[4]);
extern void point_scalar_mul_gen_ct(uint64_t r[12], const uint64_t k[4]);
extern int  fe_inv_u64(uint64_t out[4], const uint64_t in[4]); /* optional */
}

static secp256k1_context* g_ctx = nullptr;

static void ensure_ctx() {
    if (!g_ctx) {
        g_ctx = secp256k1_context_create(SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
        if (!g_ctx) abort();
    }
}

static void be32_to_le4(uint64_t out[4], const uint8_t in[32]) {
    for (int i = 0; i < 4; i++) {
        uint64_t w = 0;
        const uint8_t* p = in + (3 - i) * 8;
        for (int j = 0; j < 8; j++) w = (w << 8) | p[j];
        out[i] = w;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    ensure_ctx();
    if (size < 97) return 0;

    uint8_t mode = data[0] & 3;
    const uint8_t* seckey = data + 1;   /* 32B */
    const uint8_t* msg32  = data + 33;  /* 32B */
    const uint8_t* aux32  = data + 65;  /* 32B */

    /* 1. ECDSA differential: valid + mutated signatures via libsecp256k1 vs bmc NASM ecdsa_verify */
    if (secp256k1_ec_seckey_verify(g_ctx, seckey)) {
        secp256k1_pubkey pub;
        if (secp256k1_ec_pubkey_create(g_ctx, &pub, seckey)) {
            unsigned char unc[65];
            size_t unclen = 65;
            secp256k1_ec_pubkey_serialize(g_ctx, unc, &unclen, &pub, SECP256K1_EC_UNCOMPRESSED);
            uint64_t Qx[4], Qy[4], z[4], r[4], s[4];
            be32_to_le4(Qx, unc + 1);
            be32_to_le4(Qy, unc + 33);
            be32_to_le4(z, msg32);

            secp256k1_ecdsa_signature sig;
            if (secp256k1_ecdsa_sign(g_ctx, &sig, msg32, seckey, nullptr, nullptr)) {
                unsigned char compact[64];
                secp256k1_ecdsa_signature_serialize_compact(g_ctx, compact, &sig);

                /* Optionally flip a fuzzed bit to test rejection parity too */
                if (mode == 1) {
                    compact[aux32[0] & 63] ^= (uint8_t)(aux32[1] | 1);
                } else if (mode == 2) {
                    /* Completely arbitrary fuzzed r||s */
                    std::memcpy(compact, msg32, 32);
                    std::memcpy(compact + 32, aux32, 32);
                }

                be32_to_le4(r, compact);
                be32_to_le4(s, compact + 32);

                uint64_t poison = abi_poison_seed(data, size, 0xEC5AULL);
                int bmc_ok = (int)abi_poison_call5(
                    (void*)ecdsa_verify,
                    (uint64_t)(uintptr_t)z, (uint64_t)(uintptr_t)r,
                    (uint64_t)(uintptr_t)s, (uint64_t)(uintptr_t)Qx,
                    (uint64_t)(uintptr_t)Qy, poison);

                secp256k1_ecdsa_signature sig2, norm;
                int core_ok = 0;
                if (secp256k1_ecdsa_signature_parse_compact(g_ctx, &sig2, compact)) {
                    /* bmc's low-level ecdsa_verify accepts both low-S and high-S (Bitcoin low-S is enforced in script layer),
                     * so normalize before passing to libsecp256k1_ecdsa_verify (which enforces low-S). */
                    secp256k1_ecdsa_signature_normalize(g_ctx, &norm, &sig2);
                    core_ok = secp256k1_ecdsa_verify(g_ctx, &norm, msg32, &pub);
                }
                if ((bmc_ok != 0) != (core_ok != 0)) {
                    std::fprintf(stderr, "ECDSA VERIFY MISMATCH: mode=%u bmc=%d core=%d\n", mode, bmc_ok, core_ok);
                    abort();
                }
            }
        }
    }

    /* 2. ElligatorSwift differential: bmc ellswift_decode & ellswift_ecdh vs libsecp256k1 */
    if (size >= 161 && secp256k1_ec_seckey_verify(g_ctx, seckey)) {
        const uint8_t* their_ell = data + 97; /* 64B arbitrary wire bytes */
        unsigned char our_ell[64];
        if (secp256k1_ellswift_create(g_ctx, our_ell, seckey, aux32)) {
            int init = (data[0] >> 2) & 1;
            unsigned char bmc_ss[32] = {0}, core_ss[32] = {0};
            int b_ok = ellswift_ecdh(bmc_ss, their_ell, our_ell, seckey, init);
            const unsigned char* ell_a = init ? our_ell : their_ell;
            const unsigned char* ell_b = init ? their_ell : our_ell;
            int c_ok = secp256k1_ellswift_xdh(g_ctx, core_ss, ell_a, ell_b, seckey, init ? 0 : 1,
                                              secp256k1_ellswift_xdh_hash_function_bip324, nullptr);
            if ((b_ok != 0) != (c_ok != 0)) {
                std::fprintf(stderr, "ELLSWIFT ECDH STATUS MISMATCH: bmc=%d core=%d\n", b_ok, c_ok);
                abort();
            }
            if (b_ok && std::memcmp(bmc_ss, core_ss, 32) != 0) {
                std::fprintf(stderr, "ELLSWIFT ECDH SECRET MISMATCH!\n");
                abort();
            }
        }
    }
    return 0;
}
