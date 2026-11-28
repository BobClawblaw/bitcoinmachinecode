/* fuzz/guard_buf.h -- Double-sided PROT_NONE guard-page buffer for fuzzing assembly.
 *
 * Compiler sanitizers (ASan) cannot instrument hand-written x86-64 NASM or
 * AArch64 assembly. Placing every fuzzer input flush against BOTH an upper
 * PROT_NONE page (catches 1-byte over-reads) and a lower PROT_NONE page
 * (catches negative CompactSize pointer-wrap under-reads) turns any OOB access
 * inside assembly into an immediate, deterministic SIGSEGV.
 */
#ifndef BMC_FUZZ_GUARD_BUF_H
#define BMC_FUZZ_GUARD_BUF_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

typedef struct {
    uint8_t* base;       /* start of mmap region (lower guard page) */
    uint8_t* data;       /* start of RW data region */
    size_t   data_cap;   /* RW bytes (multiple of page_size) */
    size_t   total_size; /* lower guard + data_cap + upper guard */
    size_t   page_size;
} guard_buf_t;

static inline int guard_buf_init(guard_buf_t* gb, size_t min_cap) {
    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) ps = 4096;
    size_t page = (size_t)ps;
    size_t cap = ((min_cap + page - 1) / page) * page;
    if (cap == 0) cap = page;
    size_t total = cap + 2 * page;
    void* p = mmap(NULL, total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (p == MAP_FAILED) return -1;
    if (mprotect(p, page, PROT_NONE) != 0 ||
        mprotect((uint8_t*)p + page + cap, page, PROT_NONE) != 0) {
        munmap(p, total);
        return -1;
    }
    gb->base = (uint8_t*)p;
    gb->data = (uint8_t*)p + page;
    gb->data_cap = cap;
    gb->total_size = total;
    gb->page_size = page;
    return 0;
}

static inline void guard_buf_free(guard_buf_t* gb) {
    if (gb && gb->base) {
        munmap(gb->base, gb->total_size);
        memset(gb, 0, sizeof(*gb));
    }
}

/* Copy [src, src+len) flush against the UPPER PROT_NONE page. */
static inline uint8_t* guard_buf_place_hi(guard_buf_t* gb, const uint8_t* src, size_t len) {
    if (len > gb->data_cap) len = gb->data_cap;
    uint8_t* dst = gb->data + (gb->data_cap - len);
    if (len > 0) memcpy(dst, src, len);
    return dst;
}

/* Copy [src, src+len) flush against the LOWER PROT_NONE page. */
static inline uint8_t* guard_buf_place_lo(guard_buf_t* gb, const uint8_t* src, size_t len) {
    if (len > gb->data_cap) len = gb->data_cap;
    uint8_t* dst = gb->data;
    if (len > 0) memcpy(dst, src, len);
    return dst;
}

#endif /* BMC_FUZZ_GUARD_BUF_H */
