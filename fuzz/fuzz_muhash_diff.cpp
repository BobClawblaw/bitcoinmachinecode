/* fuzz/fuzz_muhash_diff.cpp -- In-process coverage-guided differential fuzzer:
 *   bmc NASM `muhash_init` / `muhash_insert` / `muhash_combine` / `muhash_finalize`
 *   (with ABI poison trampoline + cross-checking ADX/IFMA vs generic paths)
 *   vs. Bitcoin Core v31.1 `MuHash3072`.
 */
#include <crypto/muhash.h>
#include <uint256.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <span>
#include <vector>

extern "C" {
#include "abi_poison.h"

/* bmc MuHash accumulator is a single 384-byte Num3072 (48 x u64) */
extern void muhash_init(void* acc);
extern void muhash_insert(void* acc, const void* data, unsigned long len);
extern void muhash_combine(void* acc, const void* other);
extern void muhash_finalize(unsigned char out[32], const void* acc);
extern void num3072_mul_force_path(int p);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) return 0;

    /* Parse up to 24 variable-length elements into two shards */
    std::vector<std::span<const unsigned char>> elems;
    size_t off = 1;
    while (off < size && elems.size() < 24) {
        size_t len = data[off++];
        if (len > 128) len = 128;
        if (off + len > size) len = size - off;
        elems.emplace_back(data + off, len);
        off += len;
    }

    alignas(64) unsigned char acc_a[512], acc_b[512], acc_gen[512];
    unsigned char bmc_hash[32] = {0}, bmc_hash_gen[32] = {0};
    uint64_t poison = abi_poison_seed(data, size, 0x3072ULL);

    /* 1. Fast path (CPU-detected ADX/IFMA) with split + muhash_combine */
    num3072_mul_force_path(0);
    abi_poison_call1((void*)muhash_init, (uint64_t)(uintptr_t)acc_a, poison);
    abi_poison_call1((void*)muhash_init, (uint64_t)(uintptr_t)acc_b, poison ^ 1ULL);

    MuHash3072 core_mh;
    size_t split = elems.size() / 2;
    for (size_t i = 0; i < elems.size(); i++) {
        void* dst = (i < split) ? (void*)acc_a : (void*)acc_b;
        abi_poison_call3((void*)muhash_insert, (uint64_t)(uintptr_t)dst,
                         (uint64_t)(uintptr_t)elems[i].data(), (uint64_t)elems[i].size(),
                         poison ^ (uint64_t)i);
        core_mh.Insert(elems[i]);
    }
    abi_poison_call3((void*)muhash_combine, (uint64_t)(uintptr_t)acc_a,
                     (uint64_t)(uintptr_t)acc_b, 0ULL, poison ^ 0x99ULL);
    abi_poison_call3((void*)muhash_finalize, (uint64_t)(uintptr_t)bmc_hash,
                     (uint64_t)(uintptr_t)acc_a, 0ULL, poison ^ 0xAAULL);

    uint256 core_out;
    core_mh.Finalize(core_out);

    if (std::memcmp(bmc_hash, core_out.data(), 32) != 0) {
        std::fprintf(stderr, "MUHASH3072 MISMATCH (bmc fast vs Core v31.1), n=%zu\n", elems.size());
        abort();
    }

    /* 2. Cross-check generic assembly path in reverse order (commutativity + path parity) */
    if ((data[0] & 3) == 0 && !elems.empty()) {
        num3072_mul_force_path(2);
        muhash_init(acc_gen);
        for (size_t i = elems.size(); i > 0; i--) {
            muhash_insert(acc_gen, elems[i - 1].data(), elems[i - 1].size());
        }
        muhash_finalize(bmc_hash_gen, acc_gen);
        num3072_mul_force_path(0);
        if (std::memcmp(bmc_hash_gen, core_out.data(), 32) != 0) {
            std::fprintf(stderr, "MUHASH3072 MISMATCH (generic reverse vs Core v31.1)\n");
            abort();
        }
    }
    return 0;
}
