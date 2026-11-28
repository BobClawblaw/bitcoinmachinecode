/* fuzz/fuzz_p2p_cmpct_asm.c -- Double PROT_NONE guard-paged + ABI-poisoned fuzzer
 * for untrusted internet P2P & BIP152 Compact Block assembly parsers:
 *   - p2p_headers_count (bitcoin_p2p.asm)
 *   - p2p_inv_count / p2p_inv_get (bitcoin_p2p.asm)
 *   - cmpctblock_shorttxids_count / cmpctblock_shorttxid (bitcoin_cmpct.asm)
 *   - block_txcount / block_tx_at (bitcoin_cmpct.asm)
 */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "guard_buf.h"
#include "abi_poison.h"

extern long p2p_headers_count(const void* pl, long plen);
extern long p2p_inv_count(const unsigned char* pl, long plen);
extern long p2p_inv_get(const unsigned char* pl, long i, unsigned int* out_type, unsigned char out_hash[32]);
extern long cmpctblock_shorttxids_count(const unsigned char* pl, long plen);
extern long cmpctblock_shorttxid(unsigned char out6[6], const unsigned char* pl, long i);
extern long block_txcount(const unsigned char* blk, long blen);
extern long block_tx_at(const unsigned char** out_p, unsigned long* out_len,
                        const unsigned char* blk, long blen, long idx);

static guard_buf_t g_in;
static int g_inited = 0;

static void ensure_init(void) {
    if (!g_inited) {
        if (guard_buf_init(&g_in, 256 * 1024) != 0) abort();
        g_inited = 1;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    ensure_init();
    if (size > 128 * 1024) size = 128 * 1024;

    uint64_t poison = abi_poison_seed(data, size, 0x9290ULL);
    uint8_t* p_hi = guard_buf_place_hi(&g_in, data, size);
    uint8_t* p_lo = guard_buf_place_lo(&g_in, data, size);

    /* 1. P2P headers count (hi vs lo determinism + ABI poison) */
    long h_hi = (long)abi_poison_call3((void*)p2p_headers_count, (uint64_t)(uintptr_t)p_hi, (uint64_t)size, 0, poison);
    long h_lo = (long)abi_poison_call3((void*)p2p_headers_count, (uint64_t)(uintptr_t)p_lo, (uint64_t)size, 0, poison ^ 1ULL);
    if (h_hi != h_lo) abort();

    /* 2. P2P inv count + bounded item extraction */
    long ic_hi = (long)abi_poison_call3((void*)p2p_inv_count, (uint64_t)(uintptr_t)p_hi, (uint64_t)size, 0, poison ^ 2ULL);
    long ic_lo = (long)abi_poison_call3((void*)p2p_inv_count, (uint64_t)(uintptr_t)p_lo, (uint64_t)size, 0, poison ^ 3ULL);
    if (ic_hi != ic_lo) abort();
    if (ic_hi > 0) {
        long lim = ic_hi < 16 ? ic_hi : 16;
        for (long i = 0; i < lim; i++) {
            unsigned int t1 = 0, t2 = 0;
            unsigned char hash1[32] = {0}, hash2[32] = {0};
            long r1 = (long)abi_poison_call4((void*)p2p_inv_get, (uint64_t)(uintptr_t)p_hi, (uint64_t)i,
                                             (uint64_t)(uintptr_t)&t1, (uint64_t)(uintptr_t)hash1, poison ^ (uint64_t)i);
            long r2 = (long)abi_poison_call4((void*)p2p_inv_get, (uint64_t)(uintptr_t)p_lo, (uint64_t)i,
                                             (uint64_t)(uintptr_t)&t2, (uint64_t)(uintptr_t)hash2, poison ^ (uint64_t)i ^ 7ULL);
            if (r1 != r2 || (r1 == 1 && (t1 != t2 || memcmp(hash1, hash2, 32) != 0))) abort();
        }
    }

    /* 3. BIP152 compact block shorttxids count + extraction */
    long sc_hi = (long)abi_poison_call3((void*)cmpctblock_shorttxids_count, (uint64_t)(uintptr_t)p_hi, (uint64_t)size, 0, poison ^ 4ULL);
    long sc_lo = (long)abi_poison_call3((void*)cmpctblock_shorttxids_count, (uint64_t)(uintptr_t)p_lo, (uint64_t)size, 0, poison ^ 5ULL);
    if (sc_hi != sc_lo) abort();
    if (sc_hi > 0) {
        long lim = sc_hi < 16 ? sc_hi : 16;
        for (long i = 0; i < lim; i++) {
            unsigned char s1[6] = {0}, s2[6] = {0};
            long r1 = (long)abi_poison_call3((void*)cmpctblock_shorttxid, (uint64_t)(uintptr_t)s1,
                                             (uint64_t)(uintptr_t)p_hi, (uint64_t)i, poison ^ (uint64_t)i);
            long r2 = (long)abi_poison_call3((void*)cmpctblock_shorttxid, (uint64_t)(uintptr_t)s2,
                                             (uint64_t)(uintptr_t)p_lo, (uint64_t)i, poison ^ (uint64_t)i ^ 9ULL);
            if (r1 != r2 || (r1 == 1 && memcmp(s1, s2, 6) != 0)) abort();
        }
    }

    /* 4. Block tx iteration */
    long tc_hi = (long)abi_poison_call3((void*)block_txcount, (uint64_t)(uintptr_t)p_hi, (uint64_t)size, 0, poison ^ 6ULL);
    long tc_lo = (long)abi_poison_call3((void*)block_txcount, (uint64_t)(uintptr_t)p_lo, (uint64_t)size, 0, poison ^ 7ULL);
    if (tc_hi != tc_lo) abort();
    if (tc_hi > 0) {
        long lim = tc_hi < 8 ? tc_hi : 8;
        for (long i = 0; i < lim; i++) {
            const unsigned char* tp = NULL;
            unsigned long tlen = 0;
            long ok = (long)abi_poison_call5((void*)block_tx_at, (uint64_t)(uintptr_t)&tp,
                                             (uint64_t)(uintptr_t)&tlen, (uint64_t)(uintptr_t)p_hi,
                                             (uint64_t)size, (uint64_t)i, poison ^ (uint64_t)i);
            if (ok == 1 && (tp < p_hi || tp + tlen > p_hi + size)) abort();
        }
    }
    return 0;
}
