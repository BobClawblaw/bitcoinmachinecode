/* fuzz/fuzz_blockfilter_diff.cpp -- In-process coverage-guided differential fuzzer:
 *   bmc BIP158 GCSFilter (`block_filter.c` `bf_build_hashed`)
 *   vs. Bitcoin Core v31.1 `GCSFilter` (P=19, M=784931).
 */
#include <blockfilter.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <string>
#include <vector>

extern const std::function<std::string(const char*)> G_TRANSLATION_FUN = nullptr;

extern "C" {
#include "block_filter.h"
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 16) return 0;

    uint64_t k0 = 0, k1 = 0;
    std::memcpy(&k0, data + 0, 8);
    std::memcpy(&k1, data + 8, 8);

    std::vector<bf_script> bmc_els;
    GCSFilter::ElementSet core_els;
    size_t off = 16;
    while (off < size && bmc_els.size() < 256) {
        size_t len = data[off++];
        if (len > 80) len = 80;
        if (off + len > size) len = size - off;
        if (len > 0) {
            bmc_els.push_back(bf_script{data + off, len});
            core_els.emplace(data + off, data + off + len);
        }
        off += len;
    }

    unsigned char bmc_out[65536];
    long blen = bf_build_hashed(k0, k1, bmc_els.data(), bmc_els.size(), bmc_out, sizeof(bmc_out));
    if (blen < 0) abort();

    GCSFilter::Params params(k0, k1, 19, 784931);
    GCSFilter core_f(params, core_els);
    const auto& cenc = core_f.GetEncoded();

    if ((size_t)blen != cenc.size() || (blen > 0 && std::memcmp(bmc_out, cenc.data(), (size_t)blen) != 0)) {
        std::fprintf(stderr, "BIP158 GCSFILTER MISMATCH: n=%zu bmc_len=%ld core_len=%zu\n",
                     bmc_els.size(), blen, cenc.size());
        abort();
    }
    return 0;
}
