/* asm/tests/test_wallet_aead.c -- Unit tests for BMCWENC2 (RFC 8439
 * ChaCha20-Poly1305 AEAD wallet encryption + BMCWENC1 upgrade path). */
#include <stdio.h>
#include <string.h>

typedef unsigned char u8;
extern void sha256_full(u8 out[32], const void* msg, unsigned long len);
extern long wcrypt_seal(const char* pass, long passlen, const u8* seed, long seedlen, u8* out, long cap);
extern long wcrypt_seal_aead(const char* pass, long passlen, const u8* seed, long seedlen, u8* out, long cap);
extern long wcrypt_open(const char* pass, long passlen, const u8* blob, long len, u8* seed_out, long cap);
extern long wcrypt_rewrap(const char* oldp, long oldlen, const char* newp, long newlen,
                          const u8* blob, long len, u8* out, long cap);
extern long wcrypt_rewrap_aead(const char* oldp, long oldlen, const char* newp, long newlen,
                               const u8* blob, long len, u8* out, long cap);
extern int  wcrypt_is_encrypted(const u8* blob, long len);
extern int  wcrypt_format_version(const u8* blob, long len);

static int checks, fails;
static void ck(const char* name, int ok){
    checks++;
    if (ok) printf("  ok  %s\n", name);
    else { printf("  FAIL %s\n", name); fails++; }
}

static void recompute_outer_sha(u8* blob, long len){
    sha256_full(blob + len - 32, blob, (unsigned long)(len - 32));
}

int main(void){
    printf("== test_wallet_aead (BMCWENC2 ChaCha20-Poly1305) ==\n");
    const char* seed = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    long slen = (long)strlen(seed);
    static u8 blob[4096], blob2[4096], tamper[4096], rec[4096];

    long bl = wcrypt_seal_aead("correct horse battery staple", 28, (const u8*)seed, slen, blob, sizeof blob);
    ck("wcrypt_seal_aead produces BMCWENC2 container", bl > 0 && memcmp(blob, "BMCWENC2", 8) == 0);
    ck("wcrypt_format_version == 2", wcrypt_format_version(blob, bl) == 2);
    ck("wcrypt_is_encrypted == 1", wcrypt_is_encrypted(blob, bl) == 1);

    long rl = wcrypt_open("correct horse battery staple", 28, blob, bl, rec, sizeof rec);
    ck("wcrypt_open decrypts BMCWENC2 bit-identically", rl == slen && memcmp(rec, seed, (size_t)slen) == 0);
    ck("wrong passphrase rejected with 0", wcrypt_open("wrong passphrase", 16, blob, bl, rec, sizeof rec) == 0);

    /* Tamper resistance EVEN IF attacker recomputes the outer SHA-256 checksum!
     * Poly1305 AEAD tags MUST catch every single-bit flip in AAD, nonces, ciphertexts, and tags. */
    const long offsets[] = {
        10,           /* inside salt (AAD) */
        30,           /* inside mk_nonce (AAD) */
        45,           /* inside wrapped_mk ciphertext */
        75,           /* inside mk_tag */
        92,           /* inside seed_nonce (AAD) */
        110,          /* inside seed_ct ciphertext */
        bl - 36       /* inside seed_tag */
    };
    for (unsigned i = 0; i < sizeof offsets / sizeof offsets[0]; i++){
        memcpy(tamper, blob, (size_t)bl);
        tamper[offsets[i]] ^= 0x01;
        recompute_outer_sha(tamper, bl);
        long r = wcrypt_open("correct horse battery staple", 28, tamper, bl, rec, sizeof rec);
        char lbl[96]; snprintf(lbl, sizeof lbl, "AEAD rejects 1-bit tamper at offset %ld (with valid outer sha256)", offsets[i]);
        ck(lbl, r == 0);
    }

    /* Rewrap v2 -> v2 */
    long b2 = wcrypt_rewrap("correct horse battery staple", 28, "new-secret-v2", 13, blob, bl, blob2, sizeof blob2);
    ck("wcrypt_rewrap on BMCWENC2 succeeds", b2 == bl && wcrypt_format_version(blob2, b2) == 2);
    ck("old passphrase fails after v2 rewrap", wcrypt_open("correct horse battery staple", 28, blob2, b2, rec, sizeof rec) == 0);
    rl = wcrypt_open("new-secret-v2", 13, blob2, b2, rec, sizeof rec);
    ck("new passphrase opens v2 rewrap", rl == slen && memcmp(rec, seed, (size_t)slen) == 0);

    /* Legacy BMCWENC1 -> automatic upgrade to BMCWENC2 via wcrypt_rewrap_aead */
    long v1len = wcrypt_seal("legacy-pass", 11, (const u8*)seed, slen, blob, sizeof blob);
    ck("legacy v1 container has version 1", v1len > 0 && wcrypt_format_version(blob, v1len) == 1);
    long uplen = wcrypt_rewrap_aead("legacy-pass", 11, "upgraded-pass", 13, blob, v1len, blob2, sizeof blob2);
    ck("wcrypt_rewrap_aead upgrades v1 -> BMCWENC2 (v2)", uplen > 0 && wcrypt_format_version(blob2, uplen) == 2);
    rl = wcrypt_open("upgraded-pass", 13, blob2, uplen, rec, sizeof rec);
    ck("upgraded v2 container opens cleanly", rl == slen && memcmp(rec, seed, (size_t)slen) == 0);

    printf("\n%s (%d checks, %d failures)\n", fails ? "TESTS FAILED" : "ALL TESTS PASSED", checks, fails);
    return fails ? 1 : 0;
}
