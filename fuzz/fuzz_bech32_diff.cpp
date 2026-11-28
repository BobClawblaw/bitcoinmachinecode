/* fuzz/fuzz_bech32_diff.cpp -- In-process coverage-guided differential fuzzer:
 *   bmc NASM `bech32_decode` + `bech32_verify_checksum` + `bech32_encode` +
 *   `sha256_full` vs. Bitcoin Core v31.1 `bech32::Decode` + `bech32::Encode` + `CSHA256`.
 *
 * Also wraps NASM calls in `abi_poison_call*` + `guard_buf_place_hi` to catch
 * callee-saved register clobbers and off-by-one trailing buffer reads.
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
extern long long bech32_verify_checksum(const char* hrp, long long hrplen,
                                        const unsigned char* data5, long long datalen,
                                        long long spec);
extern long long bech32_encode(char* out, const char* hrp, long long hrplen,
                               const unsigned char* data5, long long datalen,
                               long long spec);
extern void      sha256_full(unsigned char out[32], const void* data, unsigned long len);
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

    /* 1. SHA-256 assembly differential (SHA-NI/AVX vs Core CSHA256 + guard pages) */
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

    /* 2. Bech32 / Bech32m decode + checksum + encode differential (<= 90 chars, NUL-free) */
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

        /* bmc's bech32_decode checks syntax/case/charset/HRP/length and returns data5
         * including the 6-char checksum; callers normalize HRP to lowercase and verify
         * the checksum with bech32_verify_checksum(spec=0 BECH32, spec=1 BECH32M). */
        int b_enc = 0; /* 0=INVALID, 1=BECH32, 2=BECH32M */
        if (b_res >= 6) {
            for (char* p = hrp; *p; p++) {
                if (*p >= 'A' && *p <= 'Z') *p = (char)(*p + 32);
            }
            long long hrplen = (long long)std::strlen(hrp);
            long long ok_32 = abi_poison_call5(
                (void*)bech32_verify_checksum,
                (uint64_t)(uintptr_t)hrp, (uint64_t)hrplen,
                (uint64_t)(uintptr_t)out5, (uint64_t)b_res, 0ULL,
                poison ^ 0xBE33ULL);
            long long ok_32m = abi_poison_call5(
                (void*)bech32_verify_checksum,
                (uint64_t)(uintptr_t)hrp, (uint64_t)hrplen,
                (uint64_t)(uintptr_t)out5, (uint64_t)b_res, 1ULL,
                poison ^ 0xBE34ULL);
            if (ok_32 == 1 && ok_32m == 1) {
                std::fprintf(stderr, "BECH32 IMPOSSIBLE: both spec 0 and spec 1 verified for '%s'\n", s.c_str());
                abort();
            }
            if (ok_32 == 1) b_enc = 1;
            else if (ok_32m == 1) b_enc = 2;
        }

        auto c_res = bech32::Decode(s, bech32::CharLimit::BECH32);
        int c_enc = 0;
        if (c_res.encoding == bech32::Encoding::BECH32) c_enc = 1;
        else if (c_res.encoding == bech32::Encoding::BECH32M) c_enc = 2;

        if (b_enc != c_enc) {
            std::fprintf(stderr, "BECH32 ENCODING MISMATCH: s='%s' bmc_enc=%d core_enc=%d (b_res=%lld)\n",
                         s.c_str(), b_enc, c_enc, b_res);
            abort();
        }
        if (b_enc != 0) {
            if (std::strcmp(hrp, c_res.hrp.c_str()) != 0 ||
                (size_t)(b_res - 6) != c_res.data.size() ||
                (!c_res.data.empty() && std::memcmp(out5, c_res.data.data(), c_res.data.size()) != 0)) {
                std::fprintf(stderr, "BECH32 PAYLOAD MISMATCH: s='%s'\n", s.c_str());
                abort();
            }
            /* Round-trip encode parity: bmc bech32_encode vs Core bech32::Encode */
            char reenc[128] = {0};
            long long hrplen = (long long)std::strlen(hrp);
            long long spec = (b_enc == 2) ? 1LL : 0LL;
            long long elen = bech32_encode(reenc, hrp, hrplen, out5, b_res - 6, spec);
            std::string core_reenc = bech32::Encode(c_res.encoding, c_res.hrp, c_res.data);
            if ((size_t)elen != core_reenc.size() || std::strcmp(reenc, core_reenc.c_str()) != 0) {
                std::fprintf(stderr, "BECH32 ENCODE MISMATCH: bmc='%s' core='%s'\n",
                             reenc, core_reenc.c_str());
                abort();
            }
        }
    }
    return 0;
}
