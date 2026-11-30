/* asm/daemon/snapshot_load.h -- Core-compatible H2TXOUT (assumeutxo) snapshot
 * reader & verifier (exact inverse of asm/utxo_snapshot.c).
 *
 * Parses and validates Core v2 UTXO snapshot files:
 *   header: "utxo\xff" (5B) | u16 version(2) | u32 network_magic |
 *           base_blockhash (32B, wire) | u64 coins_count
 *   body:   sequence of (txid[32] | cs(n_coins) | per-coin { cs(vout),
 *           VARINT((height<<1)|cb), VARINT(CompressAmount(val)), CScript })
 *
 * Header-only, overflow-free streaming I/O, zero extra link dependencies. */
#ifndef BMC_SNAPSHOT_LOAD_H
#define BMC_SNAPSHOT_LOAD_H

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint16_t version;
    uint32_t net_magic;
    unsigned char base_hash[32];    /* wire order */
    uint64_t declared_coins;
    uint64_t parsed_coins;
    uint64_t total_amount_sat;
    uint64_t total_txids;
    char     err[256];
} sl_result_t;

static inline int sl_read_exact(FILE* f, unsigned char* dst, size_t n){
    return n == 0 || fread(dst, 1, n, f) == n;
}

static inline int sl_read_cs(FILE* f, uint64_t* out){
    unsigned char tag = 0;
    if (!sl_read_exact(f, &tag, 1)) return 0;
    if (tag < 0xfd){ *out = tag; return 1; }
    if (tag == 0xfd){
        unsigned char b[2]; if (!sl_read_exact(f, b, 2)) return 0;
        uint64_t v = (uint64_t)b[0] | ((uint64_t)b[1] << 8);
        if (v < 0xfd) return 0;
        *out = v; return 1;
    }
    if (tag == 0xfe){
        unsigned char b[4]; if (!sl_read_exact(f, b, 4)) return 0;
        uint64_t v = (uint64_t)b[0] | ((uint64_t)b[1] << 8) | ((uint64_t)b[2] << 16) | ((uint64_t)b[3] << 24);
        if (v <= 0xffffULL) return 0;
        *out = v; return 1;
    }
    unsigned char b[8]; if (!sl_read_exact(f, b, 8)) return 0;
    uint64_t v = 0; for (int i = 0; i < 8; i++) v |= ((uint64_t)b[i]) << (8 * i);
    if (v <= 0xffffffffULL) return 0;
    *out = v; return 1;
}

/* Core serialize.h ReadVarInt (inverse of us_varint in utxo_snapshot.c). */
static inline int sl_read_varint(FILE* f, uint64_t* out){
    uint64_t n = 0;
    for (int i = 0; i < 10; i++){
        unsigned char ch = 0;
        if (!sl_read_exact(f, &ch, 1)) return 0;
        if (n > (UINT64_MAX >> 7)) return 0;
        n = (n << 7) | (uint64_t)(ch & 0x7fu);
        if (ch & 0x80u){
            if (n == UINT64_MAX) return 0;
            n++;
        } else {
            *out = n;
            return 1;
        }
    }
    return 0;
}

/* Core compressor.cpp DecompressAmount (exact inverse of usnap_compress_amount). */
static inline uint64_t sl_decompress_amount(uint64_t x){
    if (x == 0) return 0;
    x--;
    int e = (int)(x % 10);
    x /= 10;
    uint64_t n = 0;
    if (e < 9){
        int d = (int)(x % 9) + 1;
        x /= 9;
        n = x * 10 + (uint64_t)d;
    } else {
        n = x + 1;
    }
    while (e > 0){ n *= 10; e--; }
    return n;
}

/* Stream and validate a Core H2TXOUT v2 snapshot file.
 * If expected_magic != 0, rejects snapshots built for another network.
 * Returns 1 on valid snapshot, 0 on error (reason in out->err). */
static inline int sl_verify_snapshot(const char* path, uint32_t expected_magic, sl_result_t* out){
    memset(out, 0, sizeof *out);
    if (!path || !path[0]){ snprintf(out->err, sizeof out->err, "empty snapshot path"); return 0; }
    FILE* f = fopen(path, "rb");
    if (!f){ snprintf(out->err, sizeof out->err, "cannot open snapshot file"); return 0; }

    unsigned char hdr[5 + 2 + 4 + 32 + 8];
    if (!sl_read_exact(f, hdr, sizeof hdr)){
        snprintf(out->err, sizeof out->err, "truncated snapshot header");
        fclose(f); return 0;
    }
    if (memcmp(hdr, "utxo\xff", 5) != 0){
        snprintf(out->err, sizeof out->err, "invalid snapshot magic (expected utxo\\xff)");
        fclose(f); return 0;
    }
    out->version = (uint16_t)((uint16_t)hdr[5] | ((uint16_t)hdr[6] << 8));
    if (out->version != 2){
        snprintf(out->err, sizeof out->err, "unsupported snapshot version %u (expected 2)", (unsigned)out->version);
        fclose(f); return 0;
    }
    out->net_magic = (uint32_t)hdr[7] | ((uint32_t)hdr[8] << 8) | ((uint32_t)hdr[9] << 16) | ((uint32_t)hdr[10] << 24);
    if (expected_magic && out->net_magic != expected_magic){
        snprintf(out->err, sizeof out->err, "network magic mismatch: file=0x%08x expected=0x%08x",
                 out->net_magic, expected_magic);
        fclose(f); return 0;
    }
    memcpy(out->base_hash, hdr + 11, 32);
    uint64_t declared = 0;
    for (int i = 0; i < 8; i++) declared |= ((uint64_t)hdr[43 + i]) << (8 * i);
    out->declared_coins = declared;

    unsigned char skipbuf[10000];
    while (out->parsed_coins < declared){
        unsigned char txid[32];
        if (!sl_read_exact(f, txid, 32)){
            snprintf(out->err, sizeof out->err, "unexpected EOF reading txid at coin %llu/%llu",
                     (unsigned long long)out->parsed_coins, (unsigned long long)declared);
            fclose(f); return 0;
        }
        uint64_t ncoins = 0;
        if (!sl_read_cs(f, &ncoins) || ncoins == 0 || ncoins > declared - out->parsed_coins){
            snprintf(out->err, sizeof out->err, "invalid per-tx coin count %llu", (unsigned long long)ncoins);
            fclose(f); return 0;
        }
        out->total_txids++;
        for (uint64_t c = 0; c < ncoins; c++){
            uint64_t vout = 0, code = 0, camt = 0, nsize = 0;
            if (!sl_read_cs(f, &vout) || !sl_read_varint(f, &code) ||
                !sl_read_varint(f, &camt) || !sl_read_varint(f, &nsize)){
                snprintf(out->err, sizeof out->err, "truncated coin record at coin %llu",
                         (unsigned long long)out->parsed_coins);
                fclose(f); return 0;
            }
            uint64_t amt = sl_decompress_amount(camt);
            if (amt > 2100000000000000ULL || out->total_amount_sat > 2100000000000000ULL - amt){
                snprintf(out->err, sizeof out->err, "coin amount out of MAX_MONEY range");
                fclose(f); return 0;
            }
            out->total_amount_sat += amt;

            size_t script_bytes = 0;
            if (nsize == 0 || nsize == 1) script_bytes = 20;
            else if (nsize >= 2 && nsize <= 5) script_bytes = 32;
            else {
                uint64_t rawlen = nsize - 6;
                if (rawlen > sizeof skipbuf){
                    snprintf(out->err, sizeof out->err, "scriptPubKey length %llu exceeds 10000", (unsigned long long)rawlen);
                    fclose(f); return 0;
                }
                script_bytes = (size_t)rawlen;
            }
            if (!sl_read_exact(f, skipbuf, script_bytes)){
                snprintf(out->err, sizeof out->err, "truncated scriptPubKey at coin %llu",
                         (unsigned long long)out->parsed_coins);
                fclose(f); return 0;
            }
            out->parsed_coins++;
        }
    }

    int extra = fgetc(f);
    fclose(f);
    if (extra != EOF){
        snprintf(out->err, sizeof out->err, "trailing garbage after declared %llu coins", (unsigned long long)declared);
        return 0;
    }
    return 1;
}

#endif /* BMC_SNAPSHOT_LOAD_H */
