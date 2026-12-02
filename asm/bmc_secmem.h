/* asm/bmc_secmem.h -- Secret memory protection helpers (v0.5.0).
 *
 * Provides portable volatile zeroing plus OS page locking (mlock) and
 * core-dump exclusion (MADV_DONTDUMP on Linux) for master seeds, private keys,
 * KEKs, and MuSig2 nonces.
 */
#ifndef BMC_SECMEM_H
#define BMC_SECMEM_H

#include <stddef.h>
#include <stdint.h>
#ifndef BMC_WIN
#include <sys/mman.h>
#include <unistd.h>
#endif

static inline void bmc_secmem_zero(void* p, size_t n){
    if (!p || !n) return;
    volatile unsigned char* v = (volatile unsigned char*)p;
    while (n--) *v++ = 0;
}

static inline void bmc_secmem_lock(void* p, size_t n){
    if (!p || !n) return;
#ifndef BMC_WIN
    (void)mlock(p, n);
#ifdef MADV_DONTDUMP
    long ps = sysconf(_SC_PAGESIZE);
    if (ps > 0){
        uintptr_t addr = (uintptr_t)p;
        uintptr_t page = addr & ~((uintptr_t)ps - 1u);
        size_t span = (size_t)((addr + n - page + (uintptr_t)ps - 1u) & ~((uintptr_t)ps - 1u));
        (void)madvise((void*)page, span, MADV_DONTDUMP);
    }
#endif
#endif
}

static inline void bmc_secmem_unlock_zero(void* p, size_t n){
    if (!p || !n) return;
    bmc_secmem_zero(p, n);
#ifndef BMC_WIN
    (void)munlock(p, n);
#endif
}

#endif /* BMC_SECMEM_H */
