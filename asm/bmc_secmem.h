/* asm/bmc_secmem.h -- Secret memory protection helpers (v0.6.0).
 *
 * Provides:
 *   - bmc_secmem_zero(): volatile + compiler-barrier memory zeroing
 *   - bmc_secmem_alloc() / bmc_secmem_free(): dedicated page-aligned anonymous
 *     pages locked with mlock() + MADV_DONTDUMP (Linux/Windows winsys) or
 *     RLIMIT_CORE=0 (Darwin), avoiding cross-secret munlock() aliasing on
 *     shared stack/static pages.
 *   - bmc_secmem_lock() / bmc_secmem_unlock_zero(): in-place page-aligned
 *     locking; unlock_zero zeroes the region without unlocking shared pages
 *     that may still hold sibling secrets.
 */
#ifndef BMC_SECMEM_H
#define BMC_SECMEM_H

#include <stddef.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <unistd.h>

static inline void bmc_secmem_zero(void* p, size_t n){
    if (!p || !n) return;
    volatile unsigned char* v = (volatile unsigned char*)p;
    while (n--) *v++ = 0;
    __asm__ __volatile__("" : : "r"(p) : "memory");
}

static inline size_t bmc_secmem_pagesize(void){
    long ps = sysconf(_SC_PAGESIZE);
    return (ps > 0) ? (size_t)ps : 4096u;
}

static inline int bmc_secmem_lock(void* p, size_t n){
    if (!p || !n) return 0;
    size_t ps = bmc_secmem_pagesize();
    uintptr_t addr = (uintptr_t)p;
    uintptr_t page = addr & ~(uintptr_t)(ps - 1u);
    size_t span = (size_t)((addr + n - page + (uintptr_t)(ps - 1u)) & ~(uintptr_t)(ps - 1u));
    int ok = (mlock((void*)page, span) == 0);
#ifdef MADV_DONTDUMP
    (void)madvise((void*)page, span, MADV_DONTDUMP);
#else
    { struct rlimit rc = { 0, 0 }; (void)setrlimit(RLIMIT_CORE, &rc); }
#endif
    return ok;
}

/* Zeroes [p, p+n) without calling munlock() on arbitrary stack/static pages
 * where sibling secrets may still live (POSIX munlock does not refcount).
 * Dedicated secret buffers should use bmc_secmem_alloc / bmc_secmem_free. */
static inline void bmc_secmem_unlock_zero(void* p, size_t n){
    if (!p || !n) return;
    bmc_secmem_zero(p, n);
}

/* Allocate dedicated page-aligned, mlock'd, core-excluded secret memory.
 * Returns NULL on failure. Always free with bmc_secmem_free(p, n). */
static inline void* bmc_secmem_alloc(size_t n){
    if (n == 0) n = 1;
    size_t ps = bmc_secmem_pagesize();
    if (n > (size_t)-1 - ps) return NULL;
    size_t span = (n + ps - 1u) & ~(ps - 1u);
#ifndef MAP_ANONYMOUS
#define MAP_ANONYMOUS MAP_ANON
#endif
    void* p = mmap(NULL, span, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return NULL;
    (void)mlock(p, span);
#ifdef MADV_DONTDUMP
    (void)madvise(p, span, MADV_DONTDUMP);
#else
    { struct rlimit rc = { 0, 0 }; (void)setrlimit(RLIMIT_CORE, &rc); }
#endif
    return p;
}

static inline void bmc_secmem_free(void* p, size_t n){
    if (!p) return;
    if (n == 0) n = 1;
    size_t ps = bmc_secmem_pagesize();
    size_t span = (n + ps - 1u) & ~(ps - 1u);
    bmc_secmem_zero(p, span);
    (void)munlock(p, span);
    (void)munmap(p, span);
}

#endif /* BMC_SECMEM_H */
