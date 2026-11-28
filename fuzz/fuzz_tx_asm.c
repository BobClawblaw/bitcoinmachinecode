/* fuzz/fuzz_tx_asm.c -- Guard-paged adversarial fuzzer for assembly tx_parse & tx_txid.
 *
 * Tests raw x86-64 NASM (asm/bitcoin_tx.asm) and AArch64 (port/osx/bitcoin_tx.S)
 * with double-sided PROT_NONE guard pages on EVERY input (both upper and lower
 * boundary placements) plus a guard-paged scratch buffer for tx_txid.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include "guard_buf.h"

extern int tx_parse(unsigned long long info[8], const void* tx, unsigned long txlen);
extern int tx_txid(unsigned char out[32], const void* tx, unsigned long txlen,
                   unsigned char* buf, unsigned long buflen);

static guard_buf_t g_in;
static guard_buf_t g_scratch;
static int g_inited = 0;

static void ensure_init(void) {
    if (!g_inited) {
        if (guard_buf_init(&g_in, 256 * 1024) != 0 ||
            guard_buf_init(&g_scratch, 256 * 1024) != 0) {
            abort();
        }
        g_inited = 1;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    ensure_init();
    if (size > 128 * 1024) size = 128 * 1024;

    unsigned long long info_hi[8] = {0}, info_lo[8] = {0};
    unsigned char txid_hi[32] = {0}, txid_lo[32] = {0};

    /* 1. Flush against UPPER PROT_NONE page (catches 1-byte over-reads) */
    uint8_t* p_hi = guard_buf_place_hi(&g_in, data, size);
    int r_hi = tx_parse(info_hi, p_hi, (unsigned long)size);
    uint8_t* sc_hi = g_scratch.data + g_scratch.data_cap - (size ? size : 1);
    int t_hi = tx_txid(txid_hi, p_hi, (unsigned long)size, sc_hi, (unsigned long)(size ? size : 1));

    /* 2. Flush against LOWER PROT_NONE page (catches CompactSize negative wrap) */
    uint8_t* p_lo = guard_buf_place_lo(&g_in, data, size);
    int r_lo = tx_parse(info_lo, p_lo, (unsigned long)size);
    int t_lo = tx_txid(txid_lo, p_lo, (unsigned long)size, g_scratch.data, (unsigned long)(size ? size : 1));

    /* Determinism invariant: buffer address must never affect verdict or txid */
    if (r_hi != r_lo || t_hi != t_lo) abort();
    if (t_hi == 1 && memcmp(txid_hi, txid_lo, 32) != 0) abort();
    return 0;
}
