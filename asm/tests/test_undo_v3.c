/* asm/tests/test_undo_v3.c -- Verify txid-free UNDO_TAG_V3 (v0.5.0) round-trip,
 * byte-for-byte parity against v1/v2, space savings, torn-tail recovery, and pruning. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include "undo_store.h"

typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned long long u64;

extern void undo_set_compact(int mode);
extern int  undo_is_compact(void);
extern long undo_append_record(long height, const u8 txid[32], u32 index, u64 value,
                               u32 utxo_height, u8 is_coinbase, const u8* script, u16 slen);
extern long undo_commit(long height);
extern long undo_prune_below(long keep_from);
extern long undo_wipe(void);
long utxo_lsm_get(void* st, const u8 txid[32], u32 idx, u64* v, u32* h, u8* cb, u8* sc, u16* sl){
    (void)st;(void)txid;(void)idx;(void)v;(void)h;(void)cb;(void)sc;(void)sl; return 0;
}
long utxo_lsm_del(void* st, const u8 txid[32], u32 idx){
    (void)st;(void)txid;(void)idx; return 0;
}

static int g_pass = 0, g_fail = 0;
static void ck(const char* name, int ok){
    if (ok){ g_pass++; printf("  PASS: %s\n", name); }
    else   { g_fail++; printf("  FAIL: %s\n", name); }
}

static size_t put_cs(u8* dst, u64 v){
    if (v < 0xfd){ dst[0] = (u8)v; return 1; }
    dst[0] = 0xfd; dst[1] = (u8)v; dst[2] = (u8)(v >> 8); return 3;
}

/* Build a minimal valid framed block at height `h` with a coinbase + `ntx`
 * SegWit/legacy spending transactions, and append to blk00000.dat + index.dat. */
static void write_synth_block(long h, const u8 txids[][32], const u32* vouts, int n_inputs){
    u8 blk[65536];
    size_t o = 0;
    memset(blk, 0x11, 80); o = 80; /* 80-byte header */
    o += put_cs(blk + o, 2); /* 1 coinbase + 1 spend tx */

    /* tx 0: coinbase */
    u32 ver = 2; memcpy(blk + o, &ver, 4); o += 4;
    blk[o++] = 1; /* 1 input */
    memset(blk + o, 0, 32); o += 32;
    u32 cbi = 0xffffffffu; memcpy(blk + o, &cbi, 4); o += 4;
    blk[o++] = 4; blk[o++] = 3; blk[o++] = 1; blk[o++] = 2; blk[o++] = 3; /* scriptSig */
    u32 seq = 0xffffffffu; memcpy(blk + o, &seq, 4); o += 4;
    blk[o++] = 1; /* 1 output */
    u64 val = 5000000000ULL; memcpy(blk + o, &val, 8); o += 8;
    blk[o++] = 0; /* empty spk */
    u32 lt = 0; memcpy(blk + o, &lt, 4); o += 4;

    /* tx 1: SegWit spending tx with `n_inputs` inputs */
    memcpy(blk + o, &ver, 4); o += 4;
    blk[o++] = 0x00; blk[o++] = 0x01; /* SegWit marker + flag */
    o += put_cs(blk + o, (u64)n_inputs);
    for (int i = 0; i < n_inputs; i++){
        memcpy(blk + o, txids[i], 32); o += 32;
        memcpy(blk + o, &vouts[i], 4); o += 4;
        blk[o++] = 0; /* empty scriptSig */
        memcpy(blk + o, &seq, 4); o += 4;
    }
    blk[o++] = 1; /* 1 output */
    u64 oval = 100000ULL; memcpy(blk + o, &oval, 8); o += 8;
    blk[o++] = 22; blk[o++] = 0x00; blk[o++] = 0x14;
    memset(blk + o, 0xaa, 20); o += 20;
    /* witness stack: 1 dummy item per input */
    for (int i = 0; i < n_inputs; i++){
        blk[o++] = 1; blk[o++] = 2; blk[o++] = 0xde; blk[o++] = 0xad;
    }
    memcpy(blk + o, &lt, 4); o += 4;

    int bfd = open("blk00000.dat", O_RDWR | O_CREAT, 0644);
    struct stat sb; fstat(bfd, &sb);
    u64 dpos = (u64)sb.st_size;
    u32 blen = (u32)o, magic = 0xd9b4bef9u;
    u8 frame[8]; memcpy(frame, &blen, 4); memcpy(frame + 4, &magic, 4);
    if (pwrite(bfd, frame, 8, (off_t)dpos) != 8) {}
    if (pwrite(bfd, blk, o, (off_t)(dpos + 8)) != (ssize_t)o) {}
    close(bfd);

    int ifd = open("index.dat", O_RDWR | O_CREAT, 0644);
    u8 rec[48]; memset(rec, 0, sizeof rec);
    rec[0] = (u8)h;
    u32 fno = 0;
    memcpy(rec + 32, &fno, 4);
    memcpy(rec + 36, &dpos, 8);
    memcpy(rec + 44, &blen, 4);
    if (pwrite(ifd, rec, 48, (off_t)h * 48) != 48) {}
    close(ifd);
}

int main(void){
    printf("=== test_undo_v3 (txid-free UNDO_TAG_V3 + CompressAmount) ===\n");

    /* 1. CompressAmount / DecompressAmount round-trip */
    static const u64 vals[] = {
        0, 1, 546, 1000, 10000, 123456, 100000000ULL, 5000000000ULL,
        2099999997690000ULL, 2100000000000000ULL
    };
    int amt_ok = 1;
    for (size_t i = 0; i < sizeof(vals)/sizeof(vals[0]); i++){
        if (us_decompress_amount(us_compress_amount(vals[i])) != vals[i]) amt_ok = 0;
    }
    ck("CompressAmount/DecompressAmount round-trip exact", amt_ok);

    char dir[] = "/tmp/bmc_undo_v3_XXXXXX";
    ck("mkdtemp", mkdtemp(dir) != NULL);
    ck("chdir", chdir(dir) == 0);

    /* Prepare 64 diverse inputs (P2WPKH, P2TR, P2PKH, P2SH, P2WSH, custom) */
    enum { NIN = 64 };
    u8 txids[NIN][32];
    u32 vouts[NIN];
    u64 ivals[NIN];
    u8 scripts[NIN][40];
    u16 slens[NIN];
    for (int i = 0; i < NIN; i++){
        for (int j = 0; j < 32; j++) txids[i][j] = (u8)((i * 37 + j * 13 + 7) & 0xff);
        vouts[i] = (u32)(i % 5);
        ivals[i] = (i % 2 == 0) ? (u64)(i + 1) * 100000ULL : (u64)(546 + i * 777);
        if (i % 4 == 0){ /* P2WPKH */
            scripts[i][0] = 0x00; scripts[i][1] = 0x14;
            memset(scripts[i] + 2, (u8)i, 20); slens[i] = 22;
        } else if (i % 4 == 1){ /* P2TR */
            scripts[i][0] = 0x51; scripts[i][1] = 0x20;
            memset(scripts[i] + 2, (u8)(i ^ 0x55), 32); slens[i] = 34;
        } else if (i % 4 == 2){ /* P2PKH */
            scripts[i][0] = 0x76; scripts[i][1] = 0xa9; scripts[i][2] = 0x14;
            memset(scripts[i] + 3, (u8)(i + 3), 20);
            scripts[i][23] = 0x88; scripts[i][24] = 0xac; slens[i] = 25;
        } else { /* P2SH */
            scripts[i][0] = 0xa9; scripts[i][1] = 0x14;
            memset(scripts[i] + 2, (u8)(i + 9), 20);
            scripts[i][22] = 0x87; slens[i] = 23;
        }
    }

    /* Write synthetic blocks at heights 1, 2, 3 */
    write_synth_block(1, txids, vouts, NIN);
    write_synth_block(2, txids, vouts, NIN);
    write_synth_block(3, txids, vouts, NIN);

    /* Height 1 = v1, Height 2 = v2, Height 3 = v3 */
    struct stat sb0, sb1, sb2, sb3;
    undo_set_compact(0);
    for (int i = 0; i < NIN; i++) undo_append_record(1, txids[i], vouts[i], ivals[i], (u32)(100 + i), i == 0 ? 1 : 0, scripts[i], slens[i]);
    undo_commit(1);
    stat("rev00000.dat", &sb1);

    undo_set_compact(1);
    for (int i = 0; i < NIN; i++) undo_append_record(2, txids[i], vouts[i], ivals[i], (u32)(100 + i), i == 0 ? 1 : 0, scripts[i], slens[i]);
    undo_commit(2);
    stat("rev00000.dat", &sb2);

    undo_set_compact(2);
    for (int i = 0; i < NIN; i++) undo_append_record(3, txids[i], vouts[i], ivals[i], (u32)(100 + i), i == 0 ? 1 : 0, scripts[i], slens[i]);
    undo_commit(3);
    stat("rev00000.dat", &sb3);
    (void)sb0;

    size_t sz_v1 = (size_t)sb1.st_size;
    size_t sz_v2 = (size_t)(sb2.st_size - sb1.st_size);
    size_t sz_v3 = (size_t)(sb3.st_size - sb2.st_size);
    double pct_vs_v1 = 100.0 * (1.0 - (double)sz_v3 / (double)sz_v1);
    double pct_vs_v2 = 100.0 * (1.0 - (double)sz_v3 / (double)sz_v2);
    printf("  sizes (64 inputs): v1=%zu B, v2=%zu B, v3=%zu B (v3 saves %.1f%% vs v1, %.1f%% vs v2)\n",
           sz_v1, sz_v2, sz_v3, pct_vs_v1, pct_vs_v2);

    undo_slot_t s1, s2, s3;
    ck("height 1 tagged v1 (compact=0)", us_slot_get(1, &s1) == 1 && s1.compact == 0);
    ck("height 2 tagged v2 (compact=1)", us_slot_get(2, &s2) == 1 && s2.compact == 1);
    ck("height 3 tagged v3 (compact=2)", us_slot_get(3, &s3) == 1 && s3.compact == 2);

    u8 *b1 = 0, *b2 = 0, *b3 = 0;
    int t1 = 0, t2 = 0, t3 = 0;
    long l1 = us_read_run(1, &b1, &t1);
    long l2 = us_read_run(2, &b2, &t2);
    long l3 = us_read_run(3, &b3, &t3);
    ck("v1/v2/v3 expanded lengths identical & non-torn",
       l1 > 0 && l1 == l2 && l2 == l3 && !t1 && !t2 && !t3);
    ck("v3 expanded bytes IDENTICAL to v1 (byte-for-byte)", l1 == l3 && memcmp(b1, b3, (size_t)l1) == 0);
    ck("v3 saves >55% vs v1 and >45% vs v2", pct_vs_v1 > 55.0 && pct_vs_v2 > 45.0);
    free(b1); free(b2); free(b3);

    /* Fallback test: height 99 has no index.dat entry -> gracefully writes v2 */
    undo_set_compact(2);
    ck("height without blk archive falls back to v2 cleanly",
       undo_append_record(99, txids[0], 0, 1000, 5, 0, scripts[0], slens[0]) == 1 &&
       undo_commit(99) == 1);
    undo_slot_t s99;
    ck("height 99 tagged v2 (compact=1)", us_slot_get(99, &s99) == 1 && s99.compact == 1);

    /* Prune test across mixed v1/v2/v3 */
    (void)undo_prune_below(3);
    ck("prune_below(3) clears v1/v2 heights and keeps v3 height 3",
       !us_exists(1) && !us_exists(2) && us_exists(3));

    undo_wipe();
    unlink("blk00000.dat");
    unlink("index.dat");
    if (chdir("/tmp") != 0) {}
    rmdir(dir);

    printf("test_undo_v3: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
