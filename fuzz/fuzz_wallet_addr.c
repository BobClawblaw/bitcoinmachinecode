/* fuzz/fuzz_wallet_addr.c -- Adversarial fuzzer for wallet_validate_address
 * (asm/wallet_core.c + bech32/base58 assembly decoders) + CRIT-08 invariant check.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

extern int wallet_validate_address(const char* str, int* type_, unsigned char* version,
                                   unsigned char h160[20], unsigned char prog32[32]);

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    char buf[256];
    if (size >= sizeof(buf)) size = sizeof(buf) - 1;
    memcpy(buf, data, size);
    buf[size] = '\0';

    int t1 = -1, t2 = -1;
    unsigned char v1 = 0xaa, v2 = 0x55;
    unsigned char h1[20], h2[20];
    unsigned char p1[32], p2[32];
    memset(h1, 0xaa, sizeof(h1)); memset(h2, 0x55, sizeof(h2));
    memset(p1, 0xaa, sizeof(p1)); memset(p2, 0x55, sizeof(p2));

    int r1 = wallet_validate_address(buf, &t1, &v1, h1, p1);
    int r2 = wallet_validate_address(buf, &t2, &v2, h2, p2);

    /* Determinism + CRIT-08 invariant: if valid, outputs must not retain sentinel poison!
     * Enum in wallet_core.c: 1=P2PKH, 2=P2WPKH, 3=P2SH, 4=P2WSH, 5=P2TR, 6=UNKNOWN. */
    if (r1 != r2 || t1 != t2) abort();
    if (r1 == 1) {
        if (t1 == 1 || t1 == 3) {
            if (v1 != v2) abort();
        }
        if (t1 == 4 || t1 == 5) {
            if (memcmp(p1, p2, 32) != 0) abort();
        } else if (t1 == 1 || t1 == 2 || t1 == 3) {
            if (memcmp(h1, h2, 20) != 0) abort();
        }
    }
    return 0;
}
