/* asm/tests/test_argon2id.c -- Verify RFC 9106 Argon2id test vector, bmc_secmem.h,
 * and BMCWENC3 (Argon2id + ChaCha20-Poly1305 AEAD) wallet vault (v0.5.0). */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "bmc_argon2id.h"
#include "bmc_secmem.h"

typedef unsigned char u8;
extern void sha256_full(u8 out[32], const void* msg, unsigned long len);
extern long wcrypt_seal(const char* pass, long passlen, const u8* seed, long seedlen, u8* out, long cap);
extern long wcrypt_seal_aead(const char* pass, long passlen, const u8* seed, long seedlen, u8* out, long cap);
extern long wcrypt_seal_argon2id_params(const char* pass, long passlen, const u8* seed, long seedlen,
                                        uint32_t mem_kib, uint32_t t_cost, uint32_t lanes,
                                        u8* out, long cap);
extern long wcrypt_seal_argon2id(const char* pass, long passlen, const u8* seed, long seedlen, u8* out, long cap);
extern long wcrypt_open(const char* pass, long passlen, const u8* blob, long len, u8* seed_out, long cap);
extern long wcrypt_rewrap_argon2id(const char* oldp, long oldlen, const char* newp, long newlen,
                                   const u8* blob, long len, u8* out, long cap);
extern int  wcrypt_format_version(const u8* blob, long len);

static int g_pass = 0, g_fail = 0;
static void ck(const char* name, int ok){
    if (ok){ g_pass++; printf("  PASS: %s\n", name); }
    else   { g_fail++; printf("  FAIL: %s\n", name); }
}

int main(void){
    printf("=== test_argon2id (RFC 9106 Appendix A.3 + BMCWENC3 + secmem) ===\n");

    /* 1. Official RFC 9106 Section 5.3 / Appendix A.3 Argon2id test vector:
     *    p=4, T=32, m=32 KiB, t=3, v=0x13, type=Argon2id(2)
     *    P=0x01*32, S=0x02*16, K=0x03*8, X=0x04*12
     *    Expected tag: 0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659 */
    u8 pwd[32], salt[16], sec[8], ad[12], tag[32];
    memset(pwd, 0x01, sizeof pwd);
    memset(salt, 0x02, sizeof salt);
    memset(sec, 0x03, sizeof sec);
    memset(ad, 0x04, sizeof ad);
    static const u8 want_rfc9106[32] = {
        0x0d,0x64,0x0d,0xf5,0x8d,0x78,0x76,0x6c,
        0x08,0xc0,0x37,0xa3,0x4a,0x8b,0x53,0xc9,
        0xd0,0x1e,0xf0,0x45,0x2d,0x75,0xb6,0x5e,
        0xb5,0x25,0x20,0xe9,0x6b,0x01,0xe6,0x59
    };
    int rc = bmc_argon2id_ex(pwd, sizeof pwd, salt, sizeof salt, sec, sizeof sec, ad, sizeof ad,
                             3, 32, 4, tag, sizeof tag);
    ck("RFC 9106 Appendix A.3 Argon2id vector matches BIT-FOR-BIT",
       rc == 0 && memcmp(tag, want_rfc9106, 32) == 0);

    /* 2. bmc_secmem_lock / bmc_secmem_unlock_zero */
    u8 secret_buf[64];
    memset(secret_buf, 0xA5, sizeof secret_buf);
    bmc_secmem_lock(secret_buf, sizeof secret_buf);
    bmc_secmem_unlock_zero(secret_buf, sizeof secret_buf);
    int all_zero = 1;
    for (size_t i = 0; i < sizeof secret_buf; i++) if (secret_buf[i] != 0) all_zero = 0;
    ck("bmc_secmem_lock + bmc_secmem_unlock_zero zeroes buffer cleanly", all_zero);

    /* 3. BMCWENC3 seal/open/tamper/upgrade */
    const char* seed = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    long slen = (long)strlen(seed);
    static u8 blob[4096], blob2[4096], tamper[4096], rec[4096];

    /* Fast params (1024 KiB, t=2, p=1) for unit test speed */
    long bl = wcrypt_seal_argon2id_params("correct horse battery staple", 28,
                                          (const u8*)seed, slen, 1024, 2, 1, blob, sizeof blob);
    ck("BMCWENC3 container created (version == 3)",
       bl > 0 && memcmp(blob, "BMCWENC3", 8) == 0 && wcrypt_format_version(blob, bl) == 3);
    long rl = wcrypt_open("correct horse battery staple", 28, blob, bl, rec, sizeof rec);
    ck("wcrypt_open decrypts BMCWENC3 bit-identically", rl == slen && memcmp(rec, seed, (size_t)slen) == 0);
    ck("wrong passphrase rejected on BMCWENC3",
       wcrypt_open("wrong passphrase", 16, blob, bl, rec, sizeof rec) == 0);

    /* 1-bit tamper in header params (AAD) and ciphertext with recomputed outer sha256 */
    const long offs[] = { 10, 24, 38, 52, 90, bl - 36 };
    int tamper_ok = 1;
    for (size_t i = 0; i < sizeof(offs)/sizeof(offs[0]); i++){
        memcpy(tamper, blob, (size_t)bl);
        tamper[offs[i]] ^= 0x01;
        sha256_full(tamper + bl - 32, tamper, (unsigned long)(bl - 32));
        if (wcrypt_open("correct horse battery staple", 28, tamper, bl, rec, sizeof rec) != 0) tamper_ok = 0;
    }
    ck("BMCWENC3 AEAD rejects all 1-bit header/ciphertext/tag tampers", tamper_ok);
    /* Out-of-bounds lanes header tamper rejected fail-closed with -1 */
    memcpy(tamper, blob, (size_t)bl);
    tamper[34] ^= 0x01;
    sha256_full(tamper + bl - 32, tamper, (unsigned long)(bl - 32));
    ck("BMCWENC3 rejects out-of-bounds KDF lanes with -1",
       wcrypt_open("correct horse battery staple", 28, tamper, bl, rec, sizeof rec) == -1);

    /* Full production 64 MiB Argon2id default + upgrade from BMCWENC2 -> BMCWENC3 */
    long v2l = wcrypt_seal_aead("old-v2-pass", 11, (const u8*)seed, slen, blob, sizeof blob);
    ck("legacy v2 created", v2l > 0 && wcrypt_format_version(blob, v2l) == 2);
    long v3l = wcrypt_rewrap_argon2id("old-v2-pass", 11, "new-v3-pass", 11, blob, v2l, blob2, sizeof blob2);
    ck("wcrypt_rewrap_argon2id upgrades v2 -> BMCWENC3 (64 MiB default)",
       v3l > 0 && wcrypt_format_version(blob2, v3l) == 3);
    rl = wcrypt_open("new-v3-pass", 11, blob2, v3l, rec, sizeof rec);
    ck("upgraded 64 MiB BMCWENC3 opens cleanly", rl == slen && memcmp(rec, seed, (size_t)slen) == 0);

    printf("test_argon2id: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
