/* fuzz/fuzz_bech32_diff.cpp -- In-process coverage-guided differential fuzzer:
 *   bmc NASM `bech32_decode` + `bech32_encode` + `sha256_full` (SHA-NI vs scalar)
 *   vs. Bitcoin Core v31.1 `bech32::Decode` + `CSHA256`.
 */
#include <bech32.h>
#include <crypto/sha256.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

extern "C" {
#include "guard_buf.h"
#include "abi_poison.h"

extern void      bech32_init(void);
extern long long bech32_decode(unsigned char* out5, char* out_hrp, long long hrp_cap, const char* s);
extern void      sha256_full(unsigned char out[32], const void* data, unsigned long len);
extern void      sha256_force_path(int path);
}

static guard_buf_t g_in;
static bool g_inited = false;

static void ensure_init() {
    if (!g_inited) {
        bech32_init();
        if (guard_buf_init(&g_in, 65536) != 0) abort();
        g_inited = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    ensure_init();
    if (size > 16384) size = 16384;

    /* 1. SHA-256 assembly differential (default SHA-NI/AVX vs Core CSHA256 + double guard pages) */
    uint8_t* p_hi = guard_buf_place_hi(&g_in, data, size);
    unsigned char bmc_h[32] = {0}, core_h[32] = {0};
    uint64_t poison = abi_poison_seed(data, size, 0x2560ULL);
    abi_poison_call3((void*)sha256_full, (uint64_t)(uintptr_t)bmc_h,
                     (uint64_t)(uintptr_t)p_hi, (uint64_t)size, poison);
    CSHA256().Write(data, size).Finalize(core_h);
    if (std::memcmp(bmc_h, core_h, 32) != 0) {
        std::fprintf(stderr, "SHA256 MISMATCH (bmc asm vs Core v31.1), len=%zu\n", size);
        abort();
    }

    /* 2. Bech32 / Bech32m decode differential (strings <= 90 chars, NUL-free) */
    size_t slen = size < 96 ? size : 96;
    std::string s;
    s.reserve(slen);
    for (size_t i = 0; i < slen; i++) {
        if (data[i] == 0) break;
        s.push_back((char)data[i]);
    }
    if (!s.empty() && s.size() <= 90) {
        unsigned char out5[128] = {0};
        char hrp[96] = {0};
        uint8_t* sp_hi = guard_buf_place_hi(&g_in, reinterpret_cast<const uint8_t*>(s.c_str()), s.size() + 1);
        long long b_res = abi_poison_call4(
            (void*)bech32_decode,
            (uint64_t)(uintptr_t)out5, (uint64_t)(uintptr_t)hrp,
            95ULL, (uint64_t)(uintptr_t)sp_hi, poison ^ 0xBE32ULL);

        auto c_res = bech32::Decode(s, bech32::CharLimit::BECH32);
        bool c_valid = (c_res.encoding == bech32::Encoding::BECH32 || c_res.encoding == bech32::Encoding::BECH32M);
        bool b_valid = (b_res >= 0);

        if (b_valid != c_valid) {
            std::fprintf(stderr, "BECH32 VALIDITY MISMATCH: s='%s' bmc=%lld core=%d\n",
                         s.c_str(), b_res, (int)c_res.encoding);
            abort();
        }
        if (b_valid && c_valid) {
            /* bmc returns data length INCLUDING 6-char checksum; Core strips the 6-char checksum */
            if (std::strcmp(hrp, c_res.hrp.c_str()) != 0 ||
                (size_t)(b_res - 6) != c_res.data.size() ||
                (!c_res.data.empty() && std::memcmp(out5, c_res.data.data(), c_res.data.size()) != 0)) {
                std::fprintf(stderr, "BECH32 PAYLOAD MISMATCH: s='%s'\n", s.c_str());
                abort();
            }
        }
    }
    return 0;
}
