
/*
 * bitcoin_hmac_c.c -- portable HMAC-SHA512 for the macOS/AArch64 port.
 * Bit-exact with asm/bitcoin_hmac.asm (same HMAC construction over the
 * native sha512.o).  CRY-4: kpad/tmp are locals in this frame, no .bss.
 * WAL-3: kpad + key-block prefix of tmp zeroised before return.
 */
#include <stdint.h>
#include <string.h>

extern void sha512_full(unsigned char out[64], const void *msg, long len);

void hmac_sha512(unsigned char out[64],
                 const unsigned char *key, long keylen,
                 const unsigned char *msg, long msglen)
{
    unsigned char kpad[128];
    unsigned char tmp[1160];            /* same budget as the x86/arm64 asm */

    /* v0.8.0: reject negative/oversize msglen (> 1032) before writing tmp[1160] */
    if (msglen < 0 || msglen > 1032 || keylen < 0) {
        memset(out, 0, 64);
        return;
    }

    /* effective key: if keylen > 128, replace with SHA512(key) */
    if (keylen > 128) {
        sha512_full(tmp, key, keylen);
        key = tmp;
        keylen = 64;
    }

    /* K' = key right-padded to 128 */
    memset(kpad, 0, 128);
    if (keylen > 0) memcpy(kpad, key, (size_t)keylen);

    /* inner = SHA512((K'^ipad) || msg) -- digest straight to tmp[192] */
    for (int i = 0; i < 128; i++) tmp[i] = kpad[i] ^ 0x36;
    if (msglen > 0) memcpy(tmp + 128, msg, (size_t)msglen);
    sha512_full(tmp + 192, tmp, 128 + msglen);

    /* out = SHA512((K'^opad) || inner) */
    for (int i = 0; i < 128; i++) tmp[i] = kpad[i] ^ 0x5c;
    memcpy(tmp + 128, tmp + 192, 64);
    sha512_full(out, tmp, 192);

    /* WAL-3 / v0.8.0: volatile wipe of ALL of kpad (128B) and tmp (1160B) */
    volatile unsigned char *vk = kpad;
    for (size_t i = 0; i < sizeof kpad; i++) vk[i] = 0;
    volatile unsigned char *vt = tmp;
    for (size_t i = 0; i < sizeof tmp; i++) vt[i] = 0;
}
