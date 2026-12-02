/* daemon/undo_store.h -- the on-disk shape of undo data (2026-09-08): kept
 * for EVERY block, like Core's rev*.dat files, instead of one file per height
 * pruned behind a 200-block window.
 *
 * Why. The window made every "fee" and "prevout" answer, the address-index
 * backfill and any deeper reorg impossible past 200 blocks, and mempool.space
 * wants all of them for the whole chain. Core keeps undo for every block
 * unless the node prunes; so do we now.
 *
 * Layout (chain directory, next to blk*.dat):
 *   rev%05u.dat  append-only runs of records, one run per block, rotated at
 *                UNDO_REV_MAX bytes (the block store's own file size). A run
 *                is the block's records in spend order, each
 *                  txid[32] | index u32 | value u64 | height u32 |
 *                  is_coinbase u8 | slen u16 | script[slen]
 *                (the record undo_log.c always wrote), closed by an END
 *                marker: a header whose txid is all 0xFF, index 0xFFFFFFFF,
 *                is_coinbase 0xFF, slen 0, value = the block height.
 *   undo.idx     16 bytes per height at (h+1)*16: file u32 | off u64 | tag u32
 *                (tag UNDO_TAG = present; 0 = none). Slot 0 is the header:
 *                magic UNDO_MAGIC | current rev file u32.
 *
 * The semantics every consumer relied on with one-file-per-height survive:
 *  - "undo exists for h" is now an index entry; it appears with the FIRST
 *    record of the block (or with the END marker of a block that spent
 *    nothing), so a block whose spends were durable before its checkpoint
 *    still shows up above the applied height and boot recovery rolls it back;
 *  - a run without END is torn (the process died mid-block): the tolerant
 *    replay stops there, the strict one refuses, exactly as a short file did;
 *  - discard clears the entry; the bytes stay as unreachable orphans, so a
 *    block reconnected at the same height starts a fresh run and can never
 *    have a stale file prepended to it (the old O_APPEND hazard);
 *  - pruning follows the BLOCK STORE: rev files wholly below the store's
 *    prune height go, nothing else does.
 *
 * Header-only, static: undo_log.c (the writer and the reorg readers) and
 * rpc_chain.c (the RPC readers) each carry their own copy, and nothing new
 * has to be linked anywhere. Writer state lives only in undo_log.c. */
#ifndef UNDO_STORE_H
#define UNDO_STORE_H
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include "../bmc_fsync.h"
#include "../bmc_crc32c.h"
#include <errno.h>
#include <sys/stat.h>
#include <dirent.h>

#define UNDO_IDX_FILE   "undo.idx"
#define UNDO_REV_FMT    "rev%05u.dat"
#define UNDO_REV_MAX    (128u << 20)
#define UNDO_MAGIC      0x58444955u      /* 'UIDX' */
#define UNDO_TAG        0x4f444e55u      /* 'UNDO' (v1: fixed 51-byte hdr + raw script) */
#define UNDO_TAG_V2     0x32444e55u      /* 'UND2' (v2: compact varint + Core script compression) */
#define UNDO_TAG_V3     0x33444e55u      /* 'UND3' (v3: txid-free + CompressAmount + CompressScript) */
#define UNDO_REC_HDR    51
#define UNDO_REC_MAXSCRIPT 10000

typedef struct { unsigned file; unsigned long long off; int compact; } undo_slot_t;

/* Core compressor.cpp CompressAmount / DecompressAmount for UNDO_TAG_V3. */
static inline unsigned long long us_compress_amount(unsigned long long n){
    if (n == 0) return 0;
    int e = 0;
    while (((n % 10) == 0) && e < 9){ n /= 10; e++; }
    if (e < 9){
        int d = (int)(n % 10);
        n /= 10;
        return 1 + (n * 9 + (unsigned long long)(d - 1)) * 10 + (unsigned long long)e;
    }
    return 1 + (n - 1) * 10 + 9;
}
static inline unsigned long long us_decompress_amount(unsigned long long x){
    if (x == 0) return 0;
    x--;
    int e = (int)(x % 10);
    x /= 10;
    unsigned long long n = 0;
    if (e < 9){
        int d = (int)(x % 9) + 1;
        x /= 9;
        n = x * 10 + (unsigned long long)d;
    } else {
        n = x + 1;
    }
    while (e > 0){ n *= 10; e--; }
    return n;
}

static inline size_t us_put_uvarint(unsigned char* dst, unsigned long long v){
    size_t n = 0;
    while (v >= 0x80ULL){ dst[n++] = (unsigned char)((v & 0x7fULL) | 0x80ULL); v >>= 7; }
    dst[n++] = (unsigned char)v;
    return n;
}
static inline size_t us_get_uvarint(const unsigned char* p, size_t rem, unsigned long long* out){
    unsigned long long v = 0;
    for (size_t i = 0; i < 10; i++){
        if (i >= rem) return 0;
        unsigned char b = p[i];
        if (i == 9 && b > 1) return 0;
        v |= ((unsigned long long)(b & 0x7fu)) << (7 * i);
        if ((b & 0x80u) == 0){ *out = v; return i + 1; }
    }
    return 0;
}
/* Core-compatible script compression for compact v2 undo records. */
static inline size_t us_compress_script(const unsigned char* sc, unsigned short slen, unsigned char* out){
    if (slen == 25 && sc[0] == 0x76 && sc[1] == 0xa9 && sc[2] == 0x14 && sc[23] == 0x88 && sc[24] == 0xac){
        out[0] = 0x00; memcpy(out + 1, sc + 3, 20); return 21;
    }
    if (slen == 23 && sc[0] == 0xa9 && sc[1] == 0x14 && sc[22] == 0x87){
        out[0] = 0x01; memcpy(out + 1, sc + 2, 20); return 21;
    }
    if (slen == 22 && sc[0] == 0x00 && sc[1] == 0x14){
        out[0] = 0x02; memcpy(out + 1, sc + 2, 20); return 21;
    }
    if (slen == 34 && sc[0] == 0x00 && sc[1] == 0x20){
        out[0] = 0x03; memcpy(out + 1, sc + 2, 32); return 33;
    }
    if (slen == 34 && sc[0] == 0x51 && sc[1] == 0x20){
        out[0] = 0x04; memcpy(out + 1, sc + 2, 32); return 33;
    }
    out[0] = 0x05;
    size_t n = 1 + us_put_uvarint(out + 1, (unsigned long long)slen);
    if (slen) memcpy(out + n, sc, slen);
    return n + slen;
}
/* Returns bytes consumed from `p` (0 = need more bytes, (size_t)-1 = corrupt). */
static inline size_t us_decompress_script(const unsigned char* p, size_t rem,
                                          unsigned char* sc_out, unsigned short* slen_out){
    if (rem < 1) return 0;
    unsigned char t = p[0];
    if (t == 0x00){
        if (rem < 21) return 0;
        sc_out[0] = 0x76; sc_out[1] = 0xa9; sc_out[2] = 0x14;
        memcpy(sc_out + 3, p + 1, 20); sc_out[23] = 0x88; sc_out[24] = 0xac;
        *slen_out = 25; return 21;
    }
    if (t == 0x01){
        if (rem < 21) return 0;
        sc_out[0] = 0xa9; sc_out[1] = 0x14;
        memcpy(sc_out + 2, p + 1, 20); sc_out[22] = 0x87;
        *slen_out = 23; return 21;
    }
    if (t == 0x02){
        if (rem < 21) return 0;
        sc_out[0] = 0x00; sc_out[1] = 0x14;
        memcpy(sc_out + 2, p + 1, 20);
        *slen_out = 22; return 21;
    }
    if (t == 0x03 || t == 0x04){
        if (rem < 33) return 0;
        sc_out[0] = (t == 0x03) ? 0x00 : 0x51; sc_out[1] = 0x20;
        memcpy(sc_out + 2, p + 1, 32);
        *slen_out = 34; return 33;
    }
    if (t == 0x05){
        unsigned long long sl = 0;
        size_t c = us_get_uvarint(p + 1, rem - 1, &sl);
        if (!c) return 0;
        if (sl > UNDO_REC_MAXSCRIPT) return (size_t)-1;
        if (rem - 1 - c < (size_t)sl) return 0;
        if (sl) memcpy(sc_out, p + 1 + c, (size_t)sl);
        *slen_out = (unsigned short)sl;
        return 1 + c + (size_t)sl;
    }
    return (size_t)-1;
}

static inline int us_is_end(const unsigned char* hdr){
    unsigned idx; unsigned short slen; memcpy(&idx, hdr + 32, 4); memcpy(&slen, hdr + 49, 2);
    if (idx != 0xFFFFFFFFu || hdr[48] != 0xFF || slen != 0) return 0;
    for (int i = 0; i < 32; i++) if (hdr[i] != 0xFF) return 0;
    return 1;
}
static inline void us_make_end(unsigned char hdr[UNDO_REC_HDR], long height){
    memset(hdr, 0xFF, 32);
    unsigned idx = 0xFFFFFFFFu; unsigned long long v = (unsigned long long)height; unsigned uh = 0; unsigned short slen = 0;
    memcpy(hdr + 32, &idx, 4); memcpy(hdr + 36, &v, 8); memcpy(hdr + 44, &uh, 4); hdr[48] = 0xFF; memcpy(hdr + 49, &slen, 2);
}
static inline void us_rev_name(char out[32], unsigned file){ snprintf(out, 32, UNDO_REV_FMT, file); }

/* index slot for height h: 1 present, 0 absent, -1 read error */
static inline int us_slot_get(long h, undo_slot_t* out){
    if (h < 0) return 0;
    int fd = open(UNDO_IDX_FILE, O_RDONLY); if (fd < 0) return 0;
    unsigned char e[16]; ssize_t r = pread(fd, e, 16, (off_t)(h + 1) * 16); close(fd);
    if (r != 16) return r < 0 ? -1 : 0;
    unsigned tag; memcpy(&tag, e + 12, 4);
    if (tag != UNDO_TAG && tag != UNDO_TAG_V2 && tag != UNDO_TAG_V3) return 0;
    if (out){
        memcpy(&out->file, e, 4); memcpy(&out->off, e + 4, 8);
        out->compact = (tag == UNDO_TAG_V3) ? 2 : (tag == UNDO_TAG_V2 ? 1 : 0);
    }
    return 1;
}
static inline int us_exists(long h){ return us_slot_get(h, 0) == 1; }

/* Check whether index.dat has a stored block entry for height h (required for v3). */
static inline int us_has_block_at(long h){
    if (h < 0) return 0;
    int ifd = open("index.dat", O_RDONLY);
    if (ifd < 0) return 0;
    unsigned char rec[48];
    ssize_t r = pread(ifd, rec, 48, (off_t)h * 48);
    close(ifd);
    if (r != 48) return 0;
    unsigned dsz = 0;
    memcpy(&dsz, rec + 44, 4);
    return dsz >= 80 ? 1 : 0;
}

static inline size_t us_rd_cs(const unsigned char* p, size_t rem, unsigned long long* out){
    if (rem < 1) return 0;
    unsigned char t = p[0];
    if (t < 0xfd){ *out = t; return 1; }
    if (t == 0xfd){
        if (rem < 3) return 0;
        *out = (unsigned long long)p[1] | ((unsigned long long)p[2] << 8);
        return 3;
    }
    if (t == 0xfe){
        if (rem < 5) return 0;
        *out = (unsigned long long)p[1] | ((unsigned long long)p[2] << 8) |
               ((unsigned long long)p[3] << 16) | ((unsigned long long)p[4] << 24);
        return 5;
    }
    if (rem < 9) return 0;
    unsigned long long v = 0;
    for (int i = 0; i < 8; i++) v |= ((unsigned long long)p[1 + i]) << (8 * i);
    *out = v;
    return 9;
}

typedef struct { unsigned char txid[32]; unsigned vout; } us_outpt_t;

/* Extract all non-coinbase input outpoints of block h from index.dat + blk%05u.dat. */
static inline long us_extract_block_outpoints(long h, us_outpt_t** out_pts){
    *out_pts = 0;
    if (h < 0) return -1;
    int ifd = open("index.dat", O_RDONLY);
    if (ifd < 0) return -1;
    unsigned char rec[48];
    ssize_t ir = pread(ifd, rec, 48, (off_t)h * 48);
    close(ifd);
    if (ir != 48) return -1;
    unsigned file_no = 0, dsz = 0;
    unsigned long long data_pos = 0;
    memcpy(&file_no, rec + 32, 4);
    memcpy(&data_pos, rec + 36, 8);
    memcpy(&dsz, rec + 44, 4);
    if (dsz < 81 || dsz > (64u << 20)) return -1;

    char bname[32];
    snprintf(bname, sizeof bname, "blk%05u.dat", file_no);
    int bfd = open(bname, O_RDONLY);
    if (bfd < 0) return -1;
    unsigned char* blk = malloc(dsz);
    if (!blk){ close(bfd); return -1; }
    ssize_t br = pread(bfd, blk, dsz, (off_t)(data_pos + 8ULL));
    close(bfd);
    if (br != (ssize_t)dsz){ free(blk); return -1; }

    size_t pos = 80, rem = dsz - 80;
    unsigned long long ntx = 0;
    size_t c = us_rd_cs(blk + pos, rem, &ntx);
    if (!c || ntx == 0){ free(blk); return -1; }
    pos += c; rem -= c;

    size_t cap = 256, npts = 0;
    us_outpt_t* pts = malloc(cap * sizeof(us_outpt_t));
    if (!pts){ free(blk); return -1; }

    for (unsigned long long ti = 0; ti < ntx; ti++){
        if (rem < 6){ free(pts); free(blk); return -1; }
        pos += 4; rem -= 4; /* version */
        int segwit = 0;
        if (rem >= 2 && blk[pos] == 0x00 && blk[pos + 1] == 0x01){
            segwit = 1; pos += 2; rem -= 2;
        }
        unsigned long long nin = 0;
        c = us_rd_cs(blk + pos, rem, &nin);
        if (!c){ free(pts); free(blk); return -1; }
        pos += c; rem -= c;
        for (unsigned long long ii = 0; ii < nin; ii++){
            if (rem < 36){ free(pts); free(blk); return -1; }
            if (ti > 0){
                unsigned vout = 0;
                memcpy(&vout, blk + pos + 32, 4);
                /* Match utxo_live.c: skip synthetic all-zero coinbase outpoint if any */
                if (!(vout == 0xFFFFFFFFu && memcmp(blk + pos, "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 32) == 0)){
                    if (npts == cap){
                        cap *= 2;
                        us_outpt_t* np = realloc(pts, cap * sizeof(us_outpt_t));
                        if (!np){ free(pts); free(blk); return -1; }
                        pts = np;
                    }
                    memcpy(pts[npts].txid, blk + pos, 32);
                    pts[npts].vout = vout;
                    npts++;
                }
            }
            pos += 36; rem -= 36;
            unsigned long long sl = 0;
            c = us_rd_cs(blk + pos, rem, &sl);
            if (!c || rem - c < sl || rem - c - sl < 4){ free(pts); free(blk); return -1; }
            pos += c + (size_t)sl + 4; rem -= c + (size_t)sl + 4; /* scriptSig + sequence */
        }
        unsigned long long nout = 0;
        c = us_rd_cs(blk + pos, rem, &nout);
        if (!c){ free(pts); free(blk); return -1; }
        pos += c; rem -= c;
        for (unsigned long long oi = 0; oi < nout; oi++){
            if (rem < 8){ free(pts); free(blk); return -1; }
            pos += 8; rem -= 8; /* value */
            unsigned long long sl = 0;
            c = us_rd_cs(blk + pos, rem, &sl);
            if (!c || rem - c < sl){ free(pts); free(blk); return -1; }
            pos += c + (size_t)sl; rem -= c + (size_t)sl;
        }
        if (segwit){
            for (unsigned long long ii = 0; ii < nin; ii++){
                unsigned long long nit = 0;
                c = us_rd_cs(blk + pos, rem, &nit);
                if (!c){ free(pts); free(blk); return -1; }
                pos += c; rem -= c;
                for (unsigned long long wi = 0; wi < nit; wi++){
                    unsigned long long wl = 0;
                    c = us_rd_cs(blk + pos, rem, &wl);
                    if (!c || rem - c < wl){ free(pts); free(blk); return -1; }
                    pos += c + (size_t)wl; rem -= c + (size_t)wl;
                }
            }
        }
        if (rem < 4){ free(pts); free(blk); return -1; }
        pos += 4; rem -= 4; /* locktime */
    }
    free(blk);
    *out_pts = pts;
    return (long)npts;
}

/* Read block h's 32-byte hash from index.dat for undo block-hash binding.
 * Returns 1 if read, 0 if index.dat does not carry height h (fills zeros). */
static inline int us_block_hash_at(long h, unsigned char out32[32]){
    memset(out32, 0, 32);
    if (h < 0) return 0;
    int ifd = open("index.dat", O_RDONLY);
    if (ifd < 0) return 0;
    ssize_t r = pread(ifd, out32, 32, (off_t)h * 48);
    close(ifd);
    if (r != 32){ memset(out32, 0, 32); return 0; }
    return 1;
}

/* Fold height + 32-byte block hash into a v3 run's CRC32C to bind undo data
 * to its exact block and detect any 1-bit corruption in rev*.dat. */
static inline uint32_t us_v3_finalize_crc(uint32_t body_crc, long h, const unsigned char bhash32[32]){
    unsigned char tag[40];
    uint64_t hv = (uint64_t)h;
    memcpy(tag, &hv, 8);
    memcpy(tag + 8, bhash32, 32);
    return bmc_crc32c_update(body_crc, tag, sizeof tag);
}

/* Expand a txid-free compact v3 run buffer into standard 51-byte-header records. */
static inline long us_read_run_v3(long h, int fd, unsigned long long pos, unsigned char** out, int* torn){
    us_outpt_t* pts = 0;
    long npts = us_extract_block_outpoints(h, &pts);
    if (npts < 0){ close(fd); return -1; }
    unsigned char bhash32[32];
    (void)us_block_hash_at(h, bhash32);

    size_t rcap = 1u << 18, rlen = 0;
    unsigned char* raw = malloc(rcap);
    if (!raw){ free(pts); close(fd); return -1; }
    size_t ocap = 1u << 18, olen = 0;
    unsigned char* exp = malloc(ocap);
    if (!exp){ free(pts); free(raw); close(fd); return -1; }
    unsigned char sctmp[UNDO_REC_MAXSCRIPT];
    size_t off = 0;
    long idx_pt = 0;
    for (;;){
        int found = 0, bad = 0;
        for (;;){
            if (rlen - off < 1) break;
            unsigned char rtag = raw[off];
            if (rtag == 0x00){
                unsigned long long eh = 0;
                size_t c = us_get_uvarint(raw + off + 1, rlen - off - 1, &eh);
                if (!c) break;
                if (eh != (unsigned long long)h || idx_pt != npts){ bad = 1; break; }
                found = 1;
                break;
            }
            if (rtag == 0x02){
                unsigned long long eh = 0;
                size_t c = us_get_uvarint(raw + off + 1, rlen - off - 1, &eh);
                if (!c) break;
                if (rlen - off - 1 - c < 4) break;
                uint32_t want_crc = 0;
                memcpy(&want_crc, raw + off + 1 + c, 4);
                uint32_t body_crc = bmc_crc32c(raw, off);
                uint32_t got_crc = us_v3_finalize_crc(body_crc, h, bhash32);
                if (eh != (unsigned long long)h || idx_pt != npts || got_crc != want_crc){
                    bad = 1;
                    break;
                }
                found = 1;
                break;
            }
            if (rtag != 0x01){ bad = 1; break; }
            if (idx_pt >= npts){ bad = 1; break; }
            size_t p = off + 1;
            unsigned long long cval = 0, hcb = 0;
            size_t c1 = us_get_uvarint(raw + p, rlen - p, &cval); if (!c1) break; p += c1;
            size_t c2 = us_get_uvarint(raw + p, rlen - p, &hcb);  if (!c2) break; p += c2;
            unsigned short slen = 0;
            size_t cs = us_decompress_script(raw + p, rlen - p, sctmp, &slen);
            if (cs == 0) break;
            if (cs == (size_t)-1){ bad = 1; break; }
            p += cs;
            size_t need = olen + (size_t)UNDO_REC_HDR + slen;
            if (need > ocap){
                while (need > ocap) ocap *= 2;
                unsigned char* nb = realloc(exp, ocap);
                if (!nb){ free(pts); free(raw); free(exp); close(fd); return -1; }
                exp = nb;
            }
            unsigned char* d = exp + olen;
            unsigned long long val = us_decompress_amount(cval);
            unsigned idx32 = pts[idx_pt].vout;
            unsigned uh32 = (unsigned)(hcb >> 1);
            unsigned char cb = (unsigned char)(hcb & 1u);
            memcpy(d, pts[idx_pt].txid, 32);
            memcpy(d + 32, &idx32, 4);
            memcpy(d + 36, &val, 8);
            memcpy(d + 44, &uh32, 4);
            d[48] = cb;
            memcpy(d + 49, &slen, 2);
            if (slen) memcpy(d + 51, sctmp, slen);
            olen += (size_t)UNDO_REC_HDR + slen;
            idx_pt++;
            off = p;
        }
        if (found){ free(pts); free(raw); close(fd); *out = exp; return (long)olen; }
        if (bad){ free(pts); free(raw); close(fd); if (torn) *torn = 1; *out = exp; return (long)olen; }
        if (rlen == rcap){
            rcap *= 2;
            unsigned char* nb = realloc(raw, rcap);
            if (!nb){ free(pts); free(raw); free(exp); close(fd); return -1; }
            raw = nb;
        }
        ssize_t r = pread(fd, raw + rlen, rcap - rlen, (off_t)pos);
        if (r < 0){ free(pts); free(raw); free(exp); close(fd); return -1; }
        if (r == 0){
            if (rlen - off > 0 && torn) *torn = 1;
            free(pts); free(raw); close(fd); *out = exp; return (long)olen;
        }
        rlen += (size_t)r; pos += (unsigned long long)r;
    }
}

/* Expand a compact v2 run buffer into standard 51-byte-header records. */
static inline long us_read_run_v2(int fd, unsigned long long pos, unsigned char** out, int* torn){
    size_t rcap = 1u << 18, rlen = 0;
    unsigned char* raw = malloc(rcap);
    if (!raw){ close(fd); return -1; }
    size_t ocap = 1u << 18, olen = 0;
    unsigned char* exp = malloc(ocap);
    if (!exp){ free(raw); close(fd); return -1; }
    unsigned char sctmp[UNDO_REC_MAXSCRIPT];
    size_t off = 0;
    for (;;){
        int found = 0, bad = 0;
        for (;;){
            if (rlen - off < 1) break;
            unsigned char rtag = raw[off];
            if (rtag == 0x00){
                unsigned long long eh = 0;
                size_t c = us_get_uvarint(raw + off + 1, rlen - off - 1, &eh);
                if (!c) break;
                found = 1;
                break;
            }
            if (rtag != 0x01){ bad = 1; break; }
            size_t p = off + 1;
            if (rlen - p < 32) break;
            const unsigned char* txid = raw + p; p += 32;
            unsigned long long idx = 0, val = 0, hcb = 0;
            size_t c1 = us_get_uvarint(raw + p, rlen - p, &idx); if (!c1) break; p += c1;
            size_t c2 = us_get_uvarint(raw + p, rlen - p, &val); if (!c2) break; p += c2;
            size_t c3 = us_get_uvarint(raw + p, rlen - p, &hcb); if (!c3) break; p += c3;
            unsigned short slen = 0;
            size_t cs = us_decompress_script(raw + p, rlen - p, sctmp, &slen);
            if (cs == 0) break;
            if (cs == (size_t)-1){ bad = 1; break; }
            p += cs;
            size_t need = olen + (size_t)UNDO_REC_HDR + slen;
            if (need > ocap){
                while (need > ocap) ocap *= 2;
                unsigned char* nb = realloc(exp, ocap);
                if (!nb){ free(raw); free(exp); close(fd); return -1; }
                exp = nb;
            }
            unsigned char* d = exp + olen;
            unsigned idx32 = (unsigned)idx;
            unsigned uh32 = (unsigned)(hcb >> 1);
            unsigned char cb = (unsigned char)(hcb & 1u);
            memcpy(d, txid, 32);
            memcpy(d + 32, &idx32, 4);
            memcpy(d + 36, &val, 8);
            memcpy(d + 44, &uh32, 4);
            d[48] = cb;
            memcpy(d + 49, &slen, 2);
            if (slen) memcpy(d + 51, sctmp, slen);
            olen += (size_t)UNDO_REC_HDR + slen;
            off = p;
        }
        if (found){ free(raw); close(fd); *out = exp; return (long)olen; }
        if (bad){ free(raw); close(fd); if (torn) *torn = 1; *out = exp; return (long)olen; }
        if (rlen == rcap){
            rcap *= 2;
            unsigned char* nb = realloc(raw, rcap);
            if (!nb){ free(raw); free(exp); close(fd); return -1; }
            raw = nb;
        }
        ssize_t r = pread(fd, raw + rlen, rcap - rlen, (off_t)pos);
        if (r < 0){ free(raw); free(exp); close(fd); return -1; }
        if (r == 0){
            if (rlen - off > 0 && torn) *torn = 1;
            free(raw); close(fd); *out = exp; return (long)olen;
        }
        rlen += (size_t)r; pos += (unsigned long long)r;
    }
}

/* Read block h's run into a malloc'd buffer: the records WITHOUT the END
 * marker. Returns the byte length of the whole records. A run that has no
 * END yet (open: being written, or the writer died) is served as far as its
 * last whole record; *torn is set only when a PARTIAL record or garbage was
 * found (the old file's "short tail"). -1: no entry, or unreadable. */
static inline long us_read_run(long h, unsigned char** out, int* torn){
    if (torn) *torn = 0;
    *out = 0;
    undo_slot_t s; if (us_slot_get(h, &s) != 1) return -1;
    char name[32]; us_rev_name(name, s.file);
    int fd = open(name, O_RDONLY); if (fd < 0) return -1;
    if (s.compact == 2) return us_read_run_v3(h, fd, s.off, out, torn);
    if (s.compact == 1) return us_read_run_v2(fd, s.off, out, torn);
    size_t cap = 1u << 20, len = 0; unsigned char* buf = malloc(cap); if (!buf){ close(fd); return -1; }
    unsigned long long pos = s.off;
    for (;;){
        size_t off = 0; int found = 0, bad = 0, more = 0;
        for (;;){
            if (len - off < UNDO_REC_HDR){ more = 1; break; }
            if (us_is_end(buf + off)){ found = 1; break; }
            unsigned short slen; memcpy(&slen, buf + off + 49, 2);
            if (slen > UNDO_REC_MAXSCRIPT){ bad = 1; break; }
            if (len - off < (size_t)UNDO_REC_HDR + slen){ more = 1; break; }
            off += (size_t)UNDO_REC_HDR + slen;
        }
        if (found){ close(fd); *out = buf; return (long)off; }
        if (bad){ close(fd); if (torn) *torn = 1; *out = buf; return (long)off; }   /* garbage: malformed */
        (void)more;
        if (len == cap){ cap *= 2; unsigned char* nb = realloc(buf, cap); if (!nb){ free(buf); close(fd); return -1; } buf = nb; }
        ssize_t r = pread(fd, buf + len, cap - len, (off_t)pos);
        if (r < 0){ free(buf); close(fd); return -1; }
        if (r == 0){
            /* EOF before END: an OPEN run (the block is being applied, or the
             * process died mid-block). Whole records are served as they are,
             * exactly as the old per-height file read to its end; a partial
             * record at the end is what "torn" means. */
            if (len - off > 0 && torn) *torn = 1;
            close(fd); *out = buf; return (long)off;
        }
        len += (size_t)r; pos += (unsigned long long)r;
    }
}

/* ---- writer side (undo_log.c only) --------------------------------------- */
static inline int us_idx_open_rw(void){
    int fd = open(UNDO_IDX_FILE, O_RDWR | O_CREAT, 0644); if (fd < 0) return -1;
    unsigned char hd[16]; ssize_t r = pread(fd, hd, 16, 0);
    if (r != 16){ memset(hd, 0, 16); unsigned m = UNDO_MAGIC; memcpy(hd, &m, 4); if (pwrite(fd, hd, 16, 0) != 16){ close(fd); return -1; } }
    return fd;
}
static inline unsigned us_cur_file(int ifd){ unsigned char hd[16]; if (pread(ifd, hd, 16, 0) != 16) return 0; unsigned f; memcpy(&f, hd + 4, 4); return f; }
static inline int us_set_cur_file(int ifd, unsigned f){ return pwrite(ifd, &f, 4, 4) == 4 ? 0 : -1; }
static inline int us_slot_put_tag(int ifd, long h, unsigned file, unsigned long long off, unsigned tag){
    unsigned char e[16]; memcpy(e, &file, 4); memcpy(e + 4, &off, 8); memcpy(e + 12, &tag, 4);
    return pwrite(ifd, e, 16, (off_t)(h + 1) * 16) == 16 ? 0 : -1;
}
static inline int us_slot_put(int ifd, long h, unsigned file, unsigned long long off){
    return us_slot_put_tag(ifd, h, file, off, UNDO_TAG);
}
static inline int us_slot_clear(long h){
    int ifd = open(UNDO_IDX_FILE, O_RDWR); if (ifd < 0) return 0;
    unsigned char e[16]; int had = (pread(ifd, e, 16, (off_t)(h + 1) * 16) == 16); unsigned tag = 0; if (had) memcpy(&tag, e + 12, 4);
    int r = 0;
    if (tag == UNDO_TAG || tag == UNDO_TAG_V2 || tag == UNDO_TAG_V3){
        memset(e, 0, 16);
        if (pwrite(ifd, e, 16, (off_t)(h + 1) * 16) == 16 && bmc_fsync_durable(ifd) == 0) r = 1;
        else r = -1;
    }
    close(ifd); return r;
}
/* Append a whole run for height h (records as given, then END) as a new run
 * at the end of the current rev file. For tests and the legacy migration;
 * the live writer in undo_log.c appends record by record. */
static inline int us_append_run(long h, const unsigned char* recs, size_t len, int with_end){
    int ifd = us_idx_open_rw(); if (ifd < 0) return -1;
    unsigned file = us_cur_file(ifd); char name[32]; us_rev_name(name, file);
    struct stat sb; unsigned long long off = (stat(name, &sb) == 0) ? (unsigned long long)sb.st_size : 0;
    if (off >= UNDO_REV_MAX){ file++; if (us_set_cur_file(ifd, file) != 0){ close(ifd); return -1; } us_rev_name(name, file); off = 0; }
    if (us_slot_put(ifd, h, file, off) != 0){ close(ifd); return -1; }
    close(ifd);
    int fd = open(name, O_WRONLY | O_CREAT | O_APPEND, 0644); if (fd < 0) return -1;
    if (len && write(fd, recs, len) != (ssize_t)len){ close(fd); return -1; }
    if (with_end){ unsigned char e[UNDO_REC_HDR]; us_make_end(e, h); if (write(fd, e, UNDO_REC_HDR) != UNDO_REC_HDR){ close(fd); return -1; } }
    close(fd); return 0;
}
/* The block store pruned below `keep_from`: every height below loses its
 * index entry, and rev files that hold ONLY such heights are deleted (whole
 * files, like Core's rev*.dat with their blk*.dat). Returns files removed. */
static inline long us_prune_below(long keep_from){
    int ifd = open(UNDO_IDX_FILE, O_RDWR); if (ifd < 0) return 0;
    struct stat sb; if (fstat(ifd, &sb) != 0){ close(ifd); return 0; }
    long nslots = (long)(sb.st_size / 16) - 1; if (nslots < 0) nslots = 0;
    unsigned cur = us_cur_file(ifd);
    /* first file that still holds a kept height = min file over h >= keep_from */
    unsigned min_keep_file = cur;
    for (long h = keep_from; h < nslots; h++){
        unsigned char e[16]; if (pread(ifd, e, 16, (off_t)(h + 1) * 16) != 16) break;
        unsigned tag, f; memcpy(&tag, e + 12, 4); memcpy(&f, e, 4);
        if (tag == UNDO_TAG || tag == UNDO_TAG_V2 || tag == UNDO_TAG_V3){ if (f < min_keep_file) min_keep_file = f; break; }   /* runs are appended in height order */
    }
    long removed = 0;
    for (unsigned f = 0; f < min_keep_file; f++){ char name[32]; us_rev_name(name, f); if (unlink(name) == 0) removed++; }
    unsigned char zero[16]; memset(zero, 0, 16);
    for (long h = 0; h < keep_from && h < nslots; h++){
        unsigned char e[16]; if (pread(ifd, e, 16, (off_t)(h + 1) * 16) != 16) break;
        unsigned tag, f; memcpy(&tag, e + 12, 4); memcpy(&f, e, 4);
        /* every pruned height loses its entry (Core marks the block as having no
         * undo); the bytes linger only while a higher height shares the file */
        (void)f;
        if (tag == UNDO_TAG || tag == UNDO_TAG_V2 || tag == UNDO_TAG_V3){ if (pwrite(ifd, zero, 16, (off_t)(h + 1) * 16) != 16) break; }
    }
    close(ifd);
    return removed;
}
/* wipe everything (the UTXO rebuild regenerates it): returns files removed */
static inline long us_wipe(void){
    long n = 0; if (unlink(UNDO_IDX_FILE) == 0) n++;
    DIR* d = opendir("."); if (!d) return n; struct dirent* e;
    while ((e = readdir(d))){ if (strncmp(e->d_name, "rev", 3) == 0 && strstr(e->d_name, ".dat") && unlink(e->d_name) == 0) n++; }
    closedir(d); return n;
}
#endif
