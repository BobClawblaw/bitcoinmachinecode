/* fuzz/fuzz_tx_diff_core.cpp -- In-process coverage-guided differential fuzzer:
 *   bmc NASM `tx_parse` + `tx_txid` + `tx_wtxid` (double PROT_NONE + ABI poison)
 *   vs. Bitcoin Core v31.1 `CTransaction` deserializer (`TX_WITH_WITNESS`),
 *   `GetHash()`, and `GetWitnessHash()`.
 */
#include <primitives/transaction.h>
#include <streams.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <span>

extern "C" {
#include "guard_buf.h"
#include "abi_poison.h"

extern int  tx_parse(unsigned long long info[8], const void* tx, unsigned long txlen);
extern int  tx_txid(unsigned char out[32], const void* tx, unsigned long txlen,
                    unsigned char* buf, unsigned long buflen);
extern void tx_wtxid(unsigned char out[32], const unsigned char* tx, unsigned long txlen);
}

static guard_buf_t g_in;
static guard_buf_t g_scratch;
static bool g_inited = false;

static void ensure_init() {
    if (!g_inited) {
        if (guard_buf_init(&g_in, 256 * 1024) != 0 ||
            guard_buf_init(&g_scratch, 256 * 1024) != 0) abort();
        g_inited = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    ensure_init();
    if (size > 128 * 1024) size = 128 * 1024;

    unsigned long long info_hi[8] = {0}, info_lo[8] = {0};
    unsigned char bmc_txid[32] = {0}, bmc_txid_lo[32] = {0}, bmc_wtxid[32] = {0};
    uint64_t p1 = abi_poison_seed(data, size, 0x7101ULL);
    uint64_t p2 = abi_poison_seed(data, size, 0x7202ULL);

    uint8_t* p_hi = guard_buf_place_hi(&g_in, data, size);
    int bmc_ok = (int)abi_poison_call3((void*)tx_parse, (uint64_t)(uintptr_t)info_hi,
                                       (uint64_t)(uintptr_t)p_hi, (uint64_t)size, p1);
    uint8_t* p_lo = guard_buf_place_lo(&g_in, data, size);
    int bmc_lo = (int)abi_poison_call3((void*)tx_parse, (uint64_t)(uintptr_t)info_lo,
                                       (uint64_t)(uintptr_t)p_lo, (uint64_t)size, p1 ^ 0x5555ULL);
    if (bmc_ok != bmc_lo) abort();

    /* Core v31.1 exact full-buffer deserialization (TX_WITH_WITNESS) */
    bool core_ok = false;
    CMutableTransaction mtx;
    try {
        SpanReader sr{std::span<const unsigned char>(data, size)};
        UnserializeTransaction(mtx, sr, TX_WITH_WITNESS);
        /* Require exact consumption (no trailing garbage) & non-empty vin/vout
         * (Core allows empty vin/vout during raw unserialize; CheckTransaction rejects them) */
        if (sr.empty() && !mtx.vin.empty() && !mtx.vout.empty()) {
            core_ok = true;
        }
    } catch (...) {
        core_ok = false;
    }

    if (bmc_ok == 1 && core_ok) {
        size_t sc_len = size ? size : 1;
        uint8_t* sc_hi = g_scratch.data + g_scratch.data_cap - sc_len;
        int t_hi = (int)abi_poison_call5((void*)tx_txid, (uint64_t)(uintptr_t)bmc_txid,
                                         (uint64_t)(uintptr_t)p_hi, (uint64_t)size,
                                         (uint64_t)(uintptr_t)sc_hi, (uint64_t)sc_len, p2);
        int t_lo = (int)abi_poison_call5((void*)tx_txid, (uint64_t)(uintptr_t)bmc_txid_lo,
                                         (uint64_t)(uintptr_t)p_lo, (uint64_t)size,
                                         (uint64_t)(uintptr_t)g_scratch.data, (uint64_t)sc_len, p2 ^ 0xAAAAULL);
        if (t_hi != 1 || t_lo != 1 || std::memcmp(bmc_txid, bmc_txid_lo, 32) != 0) abort();

        CTransaction ctx(mtx);
        auto core_txid = ctx.GetHash();
        if (std::memcmp(bmc_txid, core_txid.data(), 32) != 0) {
            std::fprintf(stderr, "TXID MISMATCH (bmc vs Core v31.1), len=%zu\n", size);
            abort();
        }
        abi_poison_call3((void*)tx_wtxid, (uint64_t)(uintptr_t)bmc_wtxid,
                         (uint64_t)(uintptr_t)p_hi, (uint64_t)size, p2 ^ 0x1234ULL);
        auto core_wtxid = ctx.GetWitnessHash();
        if (std::memcmp(bmc_wtxid, core_wtxid.data(), 32) != 0) {
            std::fprintf(stderr, "WTXID MISMATCH (bmc vs Core v31.1), len=%zu\n", size);
            abort();
        }
    }
    return 0;
}
