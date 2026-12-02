/* asm/bmc_argon2id.h -- Self-contained RFC 9106 Argon2id KDF (v0.5.0).
 *
 * Zero third-party dependencies. Implements BLAKE2b (RFC 7693) and Argon2id
 * (RFC 9106, version 0x13, type 2) for BMCWENC3 wallet key derivation.
 * Verified against RFC 9106 Section 5.3 / Appendix A.3 official test vector.
 */
#ifndef BMC_ARGON2ID_H
#define BMC_ARGON2ID_H

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "bmc_secmem.h"

/* ---- RFC 7693 BLAKE2b (outlen 1..64, unkeyed) ---------------------------- */
static inline uint64_t b2b_rotr64(uint64_t x, unsigned n){ return (x >> n) | (x << (64u - n)); }
static inline uint64_t b2b_load64(const uint8_t* p){
    return (uint64_t)p[0] | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) | ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}
static inline void b2b_store64(uint8_t* p, uint64_t v){
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}
static inline void b2b_store32(uint8_t* p, uint32_t v){
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

typedef struct {
    uint64_t h[8];
    uint64_t t[2];
    uint8_t  buf[128];
    size_t   buflen;
    size_t   outlen;
} b2b_ctx_t;

static const uint64_t B2B_IV[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
};

static const uint8_t B2B_SIGMA[12][16] = {
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15},
    {14,10, 4, 8, 9,15,13, 6, 1,12, 0, 2,11, 7, 5, 3},
    {11, 8,12, 0, 5, 2,15,13,10,14, 3, 6, 7, 1, 9, 4},
    { 7, 9, 3, 1,13,12,11,14, 2, 6, 5,10, 4, 0,15, 8},
    { 9, 0, 5, 7, 2, 4,10,15,14, 1,11,12, 6, 8, 3,13},
    { 2,12, 6,10, 0,11, 8, 3, 4,13, 7, 5,15,14, 1, 9},
    {12, 5, 1,15,14,13, 4,10, 0, 7, 6, 3, 9, 2, 8,11},
    {13,11, 7,14,12, 1, 3, 9, 5, 0,15, 4, 8, 6, 2,10},
    { 6,15,14, 9,11, 3, 0, 8,12, 2,13, 7, 1, 4,10, 5},
    {10, 2, 8, 4, 7, 6, 1, 5,15,11, 9,14, 3,12,13, 0},
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15},
    {14,10, 4, 8, 9,15,13, 6, 1,12, 0, 2,11, 7, 5, 3}
};

static inline void b2b_compress(b2b_ctx_t* c, const uint8_t block[128], int last){
    uint64_t v[16], m[16];
    for (int i = 0; i < 8; i++) v[i] = c->h[i];
    for (int i = 0; i < 8; i++) v[i + 8] = B2B_IV[i];
    v[12] ^= c->t[0];
    v[13] ^= c->t[1];
    if (last) v[14] = ~v[14];
    for (int i = 0; i < 16; i++) m[i] = b2b_load64(block + i * 8);

#define B2B_G(r,i,a,b,cc,d) do { \
    a = a + b + m[B2B_SIGMA[r][2*i+0]]; d = b2b_rotr64(d ^ a, 32); \
    cc = cc + d;                        b = b2b_rotr64(b ^ cc, 24); \
    a = a + b + m[B2B_SIGMA[r][2*i+1]]; d = b2b_rotr64(d ^ a, 16); \
    cc = cc + d;                        b = b2b_rotr64(b ^ cc, 63); \
} while (0)

    for (int r = 0; r < 12; r++){
        B2B_G(r, 0, v[0], v[4], v[ 8], v[12]);
        B2B_G(r, 1, v[1], v[5], v[ 9], v[13]);
        B2B_G(r, 2, v[2], v[6], v[10], v[14]);
        B2B_G(r, 3, v[3], v[7], v[11], v[15]);
        B2B_G(r, 4, v[0], v[5], v[10], v[15]);
        B2B_G(r, 5, v[1], v[6], v[11], v[12]);
        B2B_G(r, 6, v[2], v[7], v[ 8], v[13]);
        B2B_G(r, 7, v[3], v[4], v[ 9], v[14]);
    }
#undef B2B_G
    for (int i = 0; i < 8; i++) c->h[i] ^= v[i] ^ v[i + 8];
}

static inline void b2b_init(b2b_ctx_t* c, size_t outlen){
    memset(c, 0, sizeof *c);
    c->outlen = outlen;
    for (int i = 0; i < 8; i++) c->h[i] = B2B_IV[i];
    c->h[0] ^= 0x01010000ULL ^ (uint64_t)outlen;
}

static inline void b2b_update(b2b_ctx_t* c, const void* in, size_t len){
    const uint8_t* p = (const uint8_t*)in;
    while (len > 0){
        if (c->buflen == 128){
            c->t[0] += 128; if (c->t[0] < 128) c->t[1]++;
            b2b_compress(c, c->buf, 0);
            c->buflen = 0;
        }
        size_t take = 128 - c->buflen;
        if (take > len) take = len;
        memcpy(c->buf + c->buflen, p, take);
        c->buflen += take; p += take; len -= take;
    }
}

static inline void b2b_final(b2b_ctx_t* c, uint8_t* out){
    c->t[0] += c->buflen; if (c->t[0] < c->buflen) c->t[1]++;
    if (c->buflen < 128) memset(c->buf + c->buflen, 0, 128 - c->buflen);
    b2b_compress(c, c->buf, 1);
    uint8_t tmp[64];
    for (int i = 0; i < 8; i++) b2b_store64(tmp + i * 8, c->h[i]);
    memcpy(out, tmp, c->outlen);
    bmc_secmem_zero(tmp, sizeof tmp);
    bmc_secmem_zero(c, sizeof *c);
}

static inline void b2b_hash(uint8_t* out, size_t outlen, const void* in, size_t inlen){
    b2b_ctx_t c;
    b2b_init(&c, outlen);
    b2b_update(&c, in, inlen);
    b2b_final(&c, out);
}

/* Argon2 variable-length hash H'(in, outlen) */
static inline void a2_blake2b_long(uint8_t* out, size_t outlen, const uint8_t* in, size_t inlen){
    uint8_t le_len[4];
    b2b_store32(le_len, (uint32_t)outlen);
    if (outlen <= 64){
        b2b_ctx_t c;
        b2b_init(&c, outlen);
        b2b_update(&c, le_len, 4);
        b2b_update(&c, in, inlen);
        b2b_final(&c, out);
        return;
    }
    uint8_t v[64];
    b2b_ctx_t c;
    b2b_init(&c, 64);
    b2b_update(&c, le_len, 4);
    b2b_update(&c, in, inlen);
    b2b_final(&c, v);
    memcpy(out, v, 32);
    out += 32;
    size_t rem = outlen - 32;
    while (rem > 64){
        b2b_hash(v, 64, v, 64);
        memcpy(out, v, 32);
        out += 32;
        rem -= 32;
    }
    b2b_hash(out, rem, v, 64);
    bmc_secmem_zero(v, sizeof v);
}

/* ---- RFC 9106 Argon2id Core ---------------------------------------------- */
typedef struct { uint64_t v[128]; } a2_block_t;

static inline uint64_t a2_fblaMka(uint64_t x, uint64_t y){
    uint64_t m = 0xFFFFFFFFULL;
    return x + y + 2ULL * (x & m) * (y & m);
}

#define A2_GB(a,b,c,d) do { \
    a = a2_fblaMka(a, b); d = b2b_rotr64(d ^ a, 32); \
    c = a2_fblaMka(c, d); b = b2b_rotr64(b ^ c, 24); \
    a = a2_fblaMka(a, b); d = b2b_rotr64(d ^ a, 16); \
    c = a2_fblaMka(c, d); b = b2b_rotr64(b ^ c, 63); \
} while (0)

#define A2_PERM(v0,v1,v2,v3,v4,v5,v6,v7,v8,v9,v10,v11,v12,v13,v14,v15) do { \
    A2_GB(v0, v4, v8,  v12); A2_GB(v1, v5, v9,  v13); \
    A2_GB(v2, v6, v10, v14); A2_GB(v3, v7, v11, v15); \
    A2_GB(v0, v5, v10, v15); A2_GB(v1, v6, v11, v12); \
    A2_GB(v2, v7, v8,  v13); A2_GB(v3, v4, v9,  v14); \
} while (0)

static inline void a2_fill_block(const a2_block_t* prev, const a2_block_t* ref,
                                 a2_block_t* next, int with_xor){
    a2_block_t r, z;
    for (int i = 0; i < 128; i++) r.v[i] = ref->v[i] ^ prev->v[i];
    z = r;
    for (int i = 0; i < 8; i++){
        uint64_t* p = &z.v[16 * i];
        A2_PERM(p[0],p[1],p[2],p[3],p[4],p[5],p[6],p[7],
                p[8],p[9],p[10],p[11],p[12],p[13],p[14],p[15]);
    }
    for (int i = 0; i < 8; i++){
        int k = 2 * i;
        A2_PERM(z.v[k+0],  z.v[k+1],  z.v[k+16], z.v[k+17],
                z.v[k+32], z.v[k+33], z.v[k+48], z.v[k+49],
                z.v[k+64], z.v[k+65], z.v[k+80], z.v[k+81],
                z.v[k+96], z.v[k+97], z.v[k+112],z.v[k+113]);
    }
    if (with_xor){
        for (int i = 0; i < 128; i++) next->v[i] ^= z.v[i] ^ r.v[i];
    } else {
        for (int i = 0; i < 128; i++) next->v[i] = z.v[i] ^ r.v[i];
    }
}

static inline uint32_t a2_index_alpha(uint32_t pass, uint32_t slice, uint32_t idx,
                                      uint32_t seg_len, uint32_t lane_len,
                                      uint32_t pseudo_rand, int same_lane){
    uint32_t ref_area;
    if (pass == 0){
        if (slice == 0) ref_area = idx - 1u;
        else if (same_lane) ref_area = slice * seg_len + idx - 1u;
        else ref_area = slice * seg_len - (idx == 0 ? 1u : 0u);
    } else {
        if (same_lane) ref_area = lane_len - seg_len + idx - 1u;
        else ref_area = lane_len - seg_len - (idx == 0 ? 1u : 0u);
    }
    uint64_t rel = pseudo_rand;
    rel = (rel * rel) >> 32;
    rel = (uint64_t)ref_area - 1ULL - (((uint64_t)ref_area * rel) >> 32);
    uint32_t start = 0;
    if (pass != 0) start = (slice == 3u) ? 0u : (slice + 1u) * seg_len;
    return (uint32_t)(((uint64_t)start + rel) % (uint64_t)lane_len);
}

/* Compute Argon2id (RFC 9106, v=0x13, type=2).
 * Returns 0 on success, -1 on invalid params or OOM. */
static inline int bmc_argon2id_ex(const void* pwd, size_t pwdlen,
                                  const void* salt, size_t saltlen,
                                  const void* secret, size_t secretlen,
                                  const void* ad, size_t adlen,
                                  uint32_t t_cost, uint32_t m_cost_kib, uint32_t lanes,
                                  uint8_t* out, size_t outlen){
    if (!out || outlen < 4 || outlen > 1024) return -1;
    if (t_cost < 1 || lanes < 1 || lanes > 16 || m_cost_kib < 8u * lanes || m_cost_kib > 1048576u) return -1;

    uint32_t m_prime = (m_cost_kib / (4u * lanes)) * (4u * lanes);
    uint32_t lane_len = m_prime / lanes;
    uint32_t seg_len = lane_len / 4u;

    /* H0 = BLAKE2b-512(LE32(p) || LE32(T) || LE32(m) || LE32(t) || LE32(0x13) ||
     *                  LE32(type=2) || LE32(|P|) || P || LE32(|S|) || S ||
     *                  LE32(|K|) || K || LE32(|X|) || X) */
    uint8_t le[4], h0[64];
    b2b_ctx_t c;
    b2b_init(&c, 64);
    b2b_store32(le, lanes);           b2b_update(&c, le, 4);
    b2b_store32(le, (uint32_t)outlen);b2b_update(&c, le, 4);
    b2b_store32(le, m_cost_kib);      b2b_update(&c, le, 4);
    b2b_store32(le, t_cost);          b2b_update(&c, le, 4);
    b2b_store32(le, 0x13u);           b2b_update(&c, le, 4);
    b2b_store32(le, 2u);              b2b_update(&c, le, 4); /* Argon2id */
    b2b_store32(le, (uint32_t)pwdlen);b2b_update(&c, le, 4);
    if (pwdlen) b2b_update(&c, pwd, pwdlen);
    b2b_store32(le, (uint32_t)saltlen);b2b_update(&c, le, 4);
    if (saltlen) b2b_update(&c, salt, saltlen);
    b2b_store32(le, (uint32_t)secretlen);b2b_update(&c, le, 4);
    if (secretlen) b2b_update(&c, secret, secretlen);
    b2b_store32(le, (uint32_t)adlen); b2b_update(&c, le, 4);
    if (adlen) b2b_update(&c, ad, adlen);
    b2b_final(&c, h0);

    a2_block_t* mem = (a2_block_t*)calloc(m_prime, sizeof(a2_block_t));
    if (!mem){ bmc_secmem_zero(h0, sizeof h0); return -1; }

    /* Initial two blocks per lane */
    uint8_t seed_in[72];
    uint8_t raw_blk[1024];
    memcpy(seed_in, h0, 64);
    for (uint32_t l = 0; l < lanes; l++){
        b2b_store32(seed_in + 68, l);
        for (uint32_t j = 0; j < 2; j++){
            b2b_store32(seed_in + 64, j);
            a2_blake2b_long(raw_blk, 1024, seed_in, 72);
            a2_block_t* dst = &mem[l * lane_len + j];
            for (int w = 0; w < 128; w++) dst->v[w] = b2b_load64(raw_blk + w * 8);
        }
    }
    bmc_secmem_zero(h0, sizeof h0);
    bmc_secmem_zero(seed_in, sizeof seed_in);
    bmc_secmem_zero(raw_blk, sizeof raw_blk);

    a2_block_t zero_blk, in_blk, addr_blk, tmp_blk;
    memset(&zero_blk, 0, sizeof zero_blk);

    for (uint32_t pass = 0; pass < t_cost; pass++){
        for (uint32_t slice = 0; slice < 4u; slice++){
            int data_indep = (pass == 0 && slice < 2u);
            for (uint32_t lane = 0; lane < lanes; lane++){
                uint32_t start_idx = (pass == 0 && slice == 0) ? 2u : 0u;
                uint32_t addr_ctr = 0;
                if (data_indep){
                    memset(&in_blk, 0, sizeof in_blk);
                    in_blk.v[0] = pass;
                    in_blk.v[1] = lane;
                    in_blk.v[2] = slice;
                    in_blk.v[3] = m_prime;
                    in_blk.v[4] = t_cost;
                    in_blk.v[5] = 2u; /* Argon2id */
                }
                for (uint32_t i = start_idx; i < seg_len; i++){
                    uint32_t cur = slice * seg_len + i;
                    uint32_t prev = (cur == 0) ? (lane_len - 1u) : (cur - 1u);
                    uint64_t pr;
                    if (data_indep){
                        if ((i % 128u) == 0u || (i == start_idx && addr_ctr == 0)){
                            addr_ctr = (i / 128u) + 1u;
                            in_blk.v[6] = addr_ctr;
                            a2_fill_block(&zero_blk, &in_blk, &tmp_blk, 0);
                            a2_fill_block(&zero_blk, &tmp_blk, &addr_blk, 0);
                        }
                        pr = addr_blk.v[i % 128u];
                    } else {
                        pr = mem[lane * lane_len + prev].v[0];
                    }
                    uint32_t j1 = (uint32_t)(pr & 0xFFFFFFFFULL);
                    uint32_t j2 = (uint32_t)(pr >> 32);
                    uint32_t ref_lane = (pass == 0 && slice == 0) ? lane : (j2 % lanes);
                    uint32_t ref_idx = a2_index_alpha(pass, slice, i, seg_len, lane_len,
                                                      j1, ref_lane == lane);
                    a2_fill_block(&mem[lane * lane_len + prev],
                                  &mem[ref_lane * lane_len + ref_idx],
                                  &mem[lane * lane_len + cur],
                                  pass != 0);
                }
            }
        }
    }

    /* Final block = XOR of last block of each lane */
    a2_block_t fin = mem[lane_len - 1u];
    for (uint32_t l = 1; l < lanes; l++){
        const a2_block_t* lb = &mem[l * lane_len + (lane_len - 1u)];
        for (int w = 0; w < 128; w++) fin.v[w] ^= lb->v[w];
    }
    for (int w = 0; w < 128; w++) b2b_store64(raw_blk + w * 8, fin.v[w]);
    a2_blake2b_long(out, outlen, raw_blk, 1024);

    bmc_secmem_zero(raw_blk, sizeof raw_blk);
    bmc_secmem_zero(&fin, sizeof fin);
    bmc_secmem_zero(&addr_blk, sizeof addr_blk);
    bmc_secmem_zero(&tmp_blk, sizeof tmp_blk);
    bmc_secmem_zero(mem, (size_t)m_prime * sizeof(a2_block_t));
    free(mem);
    return 0;
}

static inline int bmc_argon2id(const void* pwd, size_t pwdlen,
                               const void* salt, size_t saltlen,
                               uint32_t t_cost, uint32_t m_cost_kib, uint32_t lanes,
                               uint8_t* out, size_t outlen){
    return bmc_argon2id_ex(pwd, pwdlen, salt, saltlen, NULL, 0, NULL, 0,
                           t_cost, m_cost_kib, lanes, out, outlen);
}

#endif /* BMC_ARGON2ID_H */
