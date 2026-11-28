/* fuzz/fuzz_tx_asm.c -- Guard-paged adversarial fuzzer for assembly tx_parse & tx_txid.
 *
 * Tests raw x86-64 NASM (asm/bitcoin_tx.asm) and AArch64 (port/osx/bitcoin_tx.S)
 * with double-sided PROT_NONE guard pages on EVERY input (both upper and lower
 * boundary placements) plus a guard-paged scratch buffer for tx_txid.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "guard_buf.h"
#include "abi_poison.h"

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

    uint64_t p1 = abi_poison_seed(data, size, 0x1001ULL);
    uint64_t p2 = abi_poison_seed(data, size, 0x2002ULL);

    /* 1. Flush against UPPER PROT_NONE page (catches 1-byte over-reads + ABI clobbers) */
    uint8_t* p_hi = guard_buf_place_hi(&g_in, data, size);
    int r_hi = (int)abi_poison_call3((void*)tx_parse, (uint64_t)(uintptr_t)info_hi,
                                     (uint64_t)(uintptr_t)p_hi, (uint64_t)size, p1);
    uint8_t* sc_hi = g_scratch.data + g_scratch.data_cap - (size ? size : 1);
    int t_hi = (int)abi_poison_call5((void*)tx_txid, (uint64_t)(uintptr_t)txid_hi,
                                     (uint64_t)(uintptr_t)p_hi, (uint64_t)size,
                                     (uint64_t)(uintptr_t)sc_hi, (uint64_t)(size ? size : 1), p2);

    /* 2. Flush against LOWER PROT_NONE page (catches CompactSize negative wrap + ABI clobbers) */
    uint8_t* p_lo = guard_buf_place_lo(&g_in, data, size);
    int r_lo = (int)abi_poison_call3((void*)tx_parse, (uint64_t)(uintptr_t)info_lo,
                                     (uint64_t)(uintptr_t)p_lo, (uint64_t)size, p1 ^ 0x55AAULL);
    int t_lo = (int)abi_poison_call5((void*)tx_txid, (uint64_t)(uintptr_t)txid_lo,
                                     (uint64_t)(uintptr_t)p_lo, (uint64_t)size,
                                     (uint64_t)(uintptr_t)g_scratch.data, (uint64_t)(size ? size : 1), p2 ^ 0xAA55ULL);

    /* Determinism invariant: buffer address must never affect verdict or txid */
    if (r_hi != r_lo || t_hi != t_lo) abort();
    if (t_hi == 1 && memcmp(txid_hi, txid_lo, 32) != 0) abort();
    return 0;
}
