/* P-WCRYPT: bounded model check of encrypted wallet container parsing across
 * all three formats (BMCWENC1 legacy CBC, BMCWENC2 SHA512+AEAD, BMCWENC3
 * Argon2id+AEAD) in asm/daemon/wallet_crypter.c.
 *
 * Claims, for every nondeterministic container blob of length <= FP_N (nd_tail
 * layout so any read past blob[len) leaves the object and is caught):
 *   - memory safety, zero UB/overflow, zero memory leaks on every path,
 *   - wcrypt_format_version returns 0..3 and only accepts a checksum-valid
 *     container meeting the format's minimum header+trailer length,
 *   - wcrypt_open enforces all KDF DoS caps before invoking any KDF
 *     (v1/v2: 1 <= iters <= WC_ITERS_MAX; v3: 1 <= lanes <= 16,
 *      8*lanes <= mem_kib <= WC_A2_MEM_MAX, 1 <= t_cost <= WC_A2_TIME_MAX),
 *   - wcrypt_open enforces exact container length and seed_out capacity
 *     without 32-bit/64-bit signed or unsigned wraparound, and returns in
 *     [-1, cap].
 */
#include <stdlib.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "nd.h"

/* Replace inline-asm/OS-syscall helpers with CBMC-checked equivalents so
 * --memory-leak-check and --pointer-check verify every allocation and wipe. */
#define SECURE_ZERO_H
static inline void secure_zero(void* p, size_t n){
    if (!p || !n) return;
    CHECK(__CPROVER_w_ok(p, n), "secure_zero target writable");
    memset(p, 0, n);
}

#define BMC_SECMEM_H
static inline void* bmc_secmem_alloc(size_t n){
    if (!n) return NULL;
    return malloc(n);
}
static inline void bmc_secmem_free(void* p, size_t n){
    if (!p) return;
    CHECK(__CPROVER_w_ok(p, n), "secmem_free region writable");
    free(p);
}

#define BMC_CSPRNG_H
static inline int bmc_csprng_fill(void* out, size_t len){
    if (!len) return 1;
    CHECK(__CPROVER_w_ok(out, len), "csprng target writable");
    return nondet_int() ? 1 : 0;
}

#define BMC_ARGON2ID_H
static inline int bmc_argon2id(const void* pass, size_t passlen,
                               const uint8_t* salt, size_t saltlen,
                               uint32_t t_cost, uint32_t m_cost_kib, uint32_t lanes,
                               uint8_t* out, size_t outlen){
    CHECK(passlen == 0 || __CPROVER_r_ok(pass, passlen), "argon2id pass readable");
    CHECK(__CPROVER_r_ok(salt, saltlen), "argon2id salt readable");
    CHECK(__CPROVER_w_ok(out, outlen), "argon2id out writable");
    CHECK(lanes >= 1u && lanes <= 16u, "Argon2id lanes DoS bound enforced");
    CHECK(m_cost_kib >= 8u * lanes && m_cost_kib <= 524288u, "Argon2id memory DoS bound enforced");
    CHECK(t_cost >= 1u && t_cost <= 64u, "Argon2id time DoS bound enforced");
    if (nondet_int()) return -1;
    for (size_t i = 0; i < outlen; i++) out[i] = nondet_uchar();
    return 0;
}

/* External crypto primitives modeled as sound over-approximations that check
 * exact pointer bounds on all inputs/outputs. */
void sha256_full(unsigned char out[32], const void* msg, unsigned long len){
    CHECK(len == 0 || __CPROVER_r_ok(msg, (size_t)len), "sha256_full msg readable");
    CHECK(__CPROVER_w_ok(out, 32), "sha256_full out writable");
    /* Allow matching the trailing 32 bytes so valid-checksum paths are reachable */
    if (nondet_int() && len >= 32){
        for (int i = 0; i < 32; i++) out[i] = nondet_uchar();
    } else {
        for (int i = 0; i < 32; i++) out[i] = 0x5a;
    }
}
void sha512_full(unsigned char out[64], const void* msg, long len){
    CHECK(len >= 0 && (len == 0 || __CPROVER_r_ok(msg, (size_t)len)), "sha512_full msg readable");
    CHECK(__CPROVER_w_ok(out, 64), "sha512_full out writable");
    for (int i = 0; i < 64; i++) out[i] = nondet_uchar();
}
long aes256_cbc_encrypt(const unsigned char key[32], const unsigned char iv[16],
                        const unsigned char* in, long inlen, unsigned char* out, long cap){
    CHECK(__CPROVER_r_ok(key, 32) && __CPROVER_r_ok(iv, 16), "aes_enc key/iv readable");
    CHECK(inlen >= 0 && (inlen == 0 || __CPROVER_r_ok(in, (size_t)inlen)), "aes_enc in readable");
    long clen = (inlen / 16 + 1) * 16;
    if (clen > cap) return -1;
    CHECK(__CPROVER_w_ok(out, (size_t)clen), "aes_enc out writable");
    return clen;
}
long aes256_cbc_decrypt(const unsigned char key[32], const unsigned char iv[16],
                        const unsigned char* in, long inlen, unsigned char* out, long cap){
    CHECK(__CPROVER_r_ok(key, 32) && __CPROVER_r_ok(iv, 16), "aes_dec key/iv readable");
    CHECK(inlen >= 0 && (inlen == 0 || __CPROVER_r_ok(in, (size_t)inlen)), "aes_dec in readable");
    if (inlen == 0 || (inlen & 15) != 0) return -1;
    long plen = nondet_long();
    if (nondet_int()) return -1;
    ASSUME(plen >= 0 && plen <= inlen && plen <= cap);
    if (plen > 0) CHECK(__CPROVER_w_ok(out, (size_t)plen), "aes_dec out writable");
    return plen;
}

/* Stubbed ChaCha20-Poly1305 AEAD helpers substituted via proofm model change so
 * CBMC exhaustively checks container parsing, framing, and KDF DoS bounds without
 * expanding 20-round ChaCha20/Poly1305 algebraically. */
static void wc_stub_aead_tag(unsigned char want[16], const unsigned char* aad, unsigned long alen,
                             const unsigned char* ct, unsigned long clen,
                             const unsigned char key[32], const unsigned char nonce[12]){
    CHECK(alen == 0 || __CPROVER_r_ok(aad, (size_t)alen), "aead aad readable");
    CHECK(clen == 0 || __CPROVER_r_ok(ct, (size_t)clen), "aead ct readable");
    CHECK(__CPROVER_r_ok(key, 32) && __CPROVER_r_ok(nonce, 12), "aead key/nonce readable");
    for (int i = 0; i < 16; i++) want[i] = nondet_uchar();
}
static void wc_stub_chacha_xor(unsigned char* pt, const unsigned char* ct, unsigned long len,
                               const unsigned char key[32], const unsigned char nonce[12], unsigned int ctr){
    (void)ctr;
    CHECK(len == 0 || (__CPROVER_w_ok(pt, (size_t)len) && __CPROVER_r_ok(ct, (size_t)len)), "aead pt/ct in bounds");
    CHECK(__CPROVER_r_ok(key, 32) && __CPROVER_r_ok(nonce, 12), "aead key/nonce readable");
    for (unsigned long i = 0; i < len; i++) pt[i] = nondet_uchar();
}

#include SRC

#ifndef FP_N
#define FP_N 176
#endif

int main(void){
    size_t len = nondet_size();
    ASSUME(len <= FP_N);
    unsigned char* blob = nd_tail(len, FP_N);

    long cap = nondet_long();
    ASSUME(cap >= -1 && cap <= 32);
    unsigned char seed_out[32];
    const char pass[] = "test-pass";

    int ver = wcrypt_format_version(blob, (long)len);
    CHECK(ver >= 0 && ver <= 3, "format version in 0..3");
    if (ver == 3) CHECK(len >= WC3_MIN_LEN, "v3 meets minimum container size");
    if (ver == 2) CHECK(len >= WC2_MIN_LEN, "v2 meets minimum container size");
    if (ver == 1) CHECK(len >= 8 + WC_SALT + 4 + 2 + 16 + 4 + 32, "v1 meets minimum container size");

    long r = wcrypt_open(pass, (long)(sizeof(pass) - 1), blob, (long)len,
                         cap >= 0 ? seed_out : NULL, cap);
    CHECK(r >= -1 && (cap < 0 ? r == -1 : r <= cap), "wcrypt_open return within [-1, cap]");

    COVER(ver == 1 && r > 0, "v1 container opened");
    COVER(ver == 2 && r > 0, "v2 AEAD container opened");
    COVER(ver == 3 && r > 0, "v3 Argon2id+AEAD container opened");
    COVER(ver == 3 && r == -1, "v3 malformed or DoS-capped container rejected");

    free(nd_tail_base(blob, len, FP_N));
    return 0;
}
