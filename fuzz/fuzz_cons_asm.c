/* fuzz/fuzz_cons_asm.c -- Guard-paged adversarial fuzzer for assembly cons_verify.
 *
 * Targets asm/bitcoin_cons.asm (x86-64) and port/osx/bitcoin_cons.S (ARM64)
 * with double-sided PROT_NONE guard pages on raw serialized block inputs.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include "guard_buf.h"

extern int cons_verify(const void* block, unsigned long len, void* txid_scratch, unsigned long cap);

static guard_buf_t g_blk;
static uint8_t g_txid_scratch[4096 * 32];
static int g_inited = 0;

static void ensure_init(void) {
    if (!g_inited) {
        if (guard_buf_init(&g_blk, 256 * 1024) != 0) abort();
        g_inited = 1;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    ensure_init();
    if (size > 128 * 1024) size = 128 * 1024;

    uint8_t* p_hi = guard_buf_place_hi(&g_blk, data, size);
    int r_hi = cons_verify(p_hi, (unsigned long)size, g_txid_scratch, 4096);

    uint8_t* p_lo = guard_buf_place_lo(&g_blk, data, size);
    int r_lo = cons_verify(p_lo, (unsigned long)size, g_txid_scratch, 4096);

    if (r_hi != r_lo) abort();
    return 0;
}
