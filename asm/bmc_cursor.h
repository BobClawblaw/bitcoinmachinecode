/* asm/bmc_cursor.h -- Unified, overflow-free checked binary slice cursor.
 *
 * All bounds checks use subtraction against remaining length (`c->end - c->p`),
 * never pointer addition (`p + len > end`), eliminating C11 6.5.6p8 pointer-wrap
 * UB and uint64 wraparound bugs across P2P, block, transaction, PSBT, and
 * storage parsers.
 *
 * Header-only, zero external dependencies, CBMC/ASan/UBSan clean. */
#ifndef BMC_CURSOR_H
#define BMC_CURSOR_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef struct {
    const unsigned char* p;
    const unsigned char* end;
} bmc_cur_t;

static inline void bmc_cur_init(bmc_cur_t* c, const unsigned char* buf, size_t len){
    c->p = buf;
    c->end = buf ? buf + len : NULL;
}

static inline size_t bmc_cur_rem(const bmc_cur_t* c){
    return (c && c->p && c->end && c->p <= c->end) ? (size_t)(c->end - c->p) : 0;
}

static inline int bmc_cur_skip(bmc_cur_t* c, size_t n){
    if (n > bmc_cur_rem(c)) return 0;
    c->p += n;
    return 1;
}

static inline int bmc_cur_bytes(bmc_cur_t* c, size_t n, const unsigned char** out){
    if (n > bmc_cur_rem(c)) return 0;
    if (out) *out = c->p;
    c->p += n;
    return 1;
}

static inline int bmc_cur_copy(bmc_cur_t* c, void* dst, size_t n){
    if (n > bmc_cur_rem(c)) return 0;
    if (n && dst) memcpy(dst, c->p, n);
    c->p += n;
    return 1;
}

static inline int bmc_cur_u8(bmc_cur_t* c, uint8_t* out){
    if (bmc_cur_rem(c) < 1) return 0;
    *out = c->p[0];
    c->p += 1;
    return 1;
}

static inline int bmc_cur_u16le(bmc_cur_t* c, uint16_t* out){
    if (bmc_cur_rem(c) < 2) return 0;
    *out = (uint16_t)((uint16_t)c->p[0] | ((uint16_t)c->p[1] << 8));
    c->p += 2;
    return 1;
}

static inline int bmc_cur_u32le(bmc_cur_t* c, uint32_t* out){
    if (bmc_cur_rem(c) < 4) return 0;
    *out = (uint32_t)c->p[0] |
           ((uint32_t)c->p[1] << 8) |
           ((uint32_t)c->p[2] << 16) |
           ((uint32_t)c->p[3] << 24);
    c->p += 4;
    return 1;
}

static inline int bmc_cur_u64le(bmc_cur_t* c, uint64_t* out){
    if (bmc_cur_rem(c) < 8) return 0;
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= ((uint64_t)c->p[i]) << (8 * i);
    *out = v;
    c->p += 8;
    return 1;
}

/* Relaxed CompactSize reader (accepts non-canonical encodings, bounded by rem). */
static inline int bmc_cur_cs_relaxed(bmc_cur_t* c, uint64_t* out){
    uint8_t tag = 0;
    if (!bmc_cur_u8(c, &tag)) return 0;
    if (tag < 0xfd){ *out = tag; return 1; }
    if (tag == 0xfd){ uint16_t v = 0; if (!bmc_cur_u16le(c, &v)) return 0; *out = v; return 1; }
    if (tag == 0xfe){ uint32_t v = 0; if (!bmc_cur_u32le(c, &v)) return 0; *out = v; return 1; }
    return bmc_cur_u64le(c, out);
}

/* Canonical CompactSize reader matching Bitcoin Core ReadCompactSize():
 * rejects non-minimal encodings and values > max_val (pass 0x02000000ULL for Core MAX_SIZE). */
static inline int bmc_cur_cs_canon(bmc_cur_t* c, uint64_t max_val, uint64_t* out){
    uint8_t tag = 0;
    if (!bmc_cur_u8(c, &tag)) return 0;
    uint64_t v = 0;
    if (tag < 0xfd){
        v = tag;
    } else if (tag == 0xfd){
        uint16_t v16 = 0;
        if (!bmc_cur_u16le(c, &v16) || v16 < 0xfd) return 0;
        v = v16;
    } else if (tag == 0xfe){
        uint32_t v32 = 0;
        if (!bmc_cur_u32le(c, &v32) || v32 <= 0xffffu) return 0;
        v = v32;
    } else {
        if (!bmc_cur_u64le(c, &v) || v <= 0xffffffffULL) return 0;
    }
    if (max_val && v > max_val) return 0;
    *out = v;
    return 1;
}

#endif /* BMC_CURSOR_H */
