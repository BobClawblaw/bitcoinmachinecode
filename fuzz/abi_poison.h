/* fuzz/abi_poison.h -- Assembly ABI callee-saved register & flag poison trampoline.
 *
 * Wraps hand-authored x86-64 NASM and AArch64 assembly calls during fuzzing:
 * loads per-call 64-bit canary values into every callee-saved register (and
 * clears x86-64 DF / checks AArch64 d8..d15), invokes the assembly target, and
 * immediately traps (ud2 / brk) if ANY callee-saved register or flag was
 * silently clobbered.
 */
#ifndef BMC_FUZZ_ABI_POISON_H
#define BMC_FUZZ_ABI_POISON_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int64_t abi_poison_call1(void* fn, uint64_t a0, uint64_t poison);
int64_t abi_poison_call3(void* fn, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t poison);
int64_t abi_poison_call4(void* fn, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t poison);
int64_t abi_poison_call5(void* fn, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t poison);

/* Lightweight per-call mixing seed for distinct poisons on every fuzz input */
static inline uint64_t abi_poison_seed(const uint8_t* data, size_t size, uint64_t salt) {
    uint64_t h = 0x9e3779b97f4a7c15ULL ^ salt ^ ((uint64_t)size * 0xbf58476d1ce4e5b9ULL);
    if (size > 0) h ^= (uint64_t)data[0] << 8;
    if (size > 1) h ^= (uint64_t)data[size - 1] << 24;
    h ^= h >> 30;
    h *= 0xbf58476d1ce4e5b9ULL;
    h ^= h >> 27;
    return h | 1ULL;
}

#ifdef __cplusplus
}
#endif

#endif /* BMC_FUZZ_ABI_POISON_H */
