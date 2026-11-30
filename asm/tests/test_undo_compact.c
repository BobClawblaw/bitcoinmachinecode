/* asm/tests/test_undo_compact.c -- Verify compact v2 undo format (UNDO_TAG_V2,
 * Core-compatible CompressScript + LEB128 varints) round-trips bit-identically
 * through undo_load(), coexists with v1 runs, and saves disk bytes. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned long long u64;

#define UNDO_MAX_SCRIPT 10000
typedef struct {
    u8  txid[32];
    u32 index;
    u64 value;
    u32 height;
    u8  is_coinbase;
    u16 slen;
    u8  script[UNDO_MAX_SCRIPT];
} undo_rec_t;

extern void undo_set_compact(int on);
extern int  undo_is_compact(void);
extern long undo_append_record(long height, const u8 txid[32], u32 index, u64 value,
                               u32 utxo_height, u8 is_coinbase, const u8* script, u16 slen);
extern long undo_commit(long height);
extern long undo_load(long height, undo_rec_t* out, long max_recs);
extern int  undo_exists(long height);
long utxo_lsm_get(void* st, const u8 txid[32], u32 idx, u64* v, u32* h, u8* cb, u8* sc, u16* sl){
    (void)st;(void)txid;(void)idx;(void)v;(void)h;(void)cb;(void)sc;(void)sl; return 0;
}
long utxo_lsm_del(void* st, const u8 txid[32], u32 idx){ (void)st;(void)txid;(void)idx; return 0; }

static int checks, fails;
static void ck(const char* name, int ok){
    checks++;
    if (ok) printf("  ok  %s\n", name);
    else { printf("  FAIL %s\n", name); fails++; }
}

int main(void){
    printf("== test_undo_compact ==\n");
    char dir[] = "/tmp/bmc_undo_compact_XXXXXX";
    if (!mkdtemp(dir)){ printf("FAIL mkdtemp\n"); return 1; }
    if (chdir(dir) != 0){ printf("FAIL chdir\n"); return 1; }

    /* Prepare all 6 script classes: P2PKH, P2SH, P2WPKH, P2WSH, P2TR, raw */
    u8 p2pkh[25]  = {0x76,0xa9,0x14}; for(int i=0;i<20;i++) p2pkh[3+i]=(u8)(0x10+i); p2pkh[23]=0x88; p2pkh[24]=0xac;
    u8 p2sh[23]   = {0xa9,0x14};      for(int i=0;i<20;i++) p2sh[2+i]=(u8)(0x30+i);  p2sh[22]=0x87;
    u8 p2wpkh[22] = {0x00,0x14};      for(int i=0;i<20;i++) p2wpkh[2+i]=(u8)(0x50+i);
    u8 p2wsh[34]  = {0x00,0x20};      for(int i=0;i<32;i++) p2wsh[2+i]=(u8)(0x70+i);
    u8 p2tr[34]   = {0x51,0x20};      for(int i=0;i<32;i++) p2tr[2+i]=(u8)(0x90+i);
    u8 rawsc[7]   = {0x6a,0x05,'h','e','l','l','o'};

    const u8* scs[6] = { p2pkh, p2sh, p2wpkh, p2wsh, p2tr, rawsc };
    u16 slens[6] = { 25, 23, 22, 34, 34, 7 };
    u8 txid[32];

    /* Write block 100 in legacy v1 format */
    undo_set_compact(0);
    for (int i = 0; i < 6; i++){
        memset(txid, (u8)(0xa0 + i), 32);
        ck("v1 append", undo_append_record(100, txid, (u32)i, 100000ULL * (u64)(i + 1), 50 + (u32)i, (u8)(i == 0), scs[i], slens[i]) == 1);
    }
    ck("v1 commit", undo_commit(100) == 1);
    struct stat sb1; stat("rev00000.dat", &sb1);
    long sz_v1 = (long)sb1.st_size;

    /* Write block 101 in compact v2 format */
    undo_set_compact(1);
    ck("undo_is_compact == 1", undo_is_compact() == 1);
    for (int i = 0; i < 6; i++){
        memset(txid, (u8)(0xa0 + i), 32);
        ck("v2 append", undo_append_record(101, txid, (u32)i, 100000ULL * (u64)(i + 1), 50 + (u32)i, (u8)(i == 0), scs[i], slens[i]) == 1);
    }
    ck("v2 commit", undo_commit(101) == 1);
    struct stat sb2; stat("rev00000.dat", &sb2);
    long sz_v2 = (long)sb2.st_size - sz_v1;
    printf("  info: 6-record block size v1=%ld B vs v2=%ld B (saved %.1f%%)\n",
           sz_v1, sz_v2, 100.0 * (double)(sz_v1 - sz_v2) / (double)sz_v1);
    ck("v2 strictly smaller than v1", sz_v2 > 0 && sz_v2 < sz_v1);

    /* Load both blocks via undo_load() and verify bit-for-bit equality */
    static undo_rec_t r1[8], r2[8];
    long n1 = undo_load(100, r1, 8);
    long n2 = undo_load(101, r2, 8);
    ck("v1 loaded 6 records", n1 == 6);
    ck("v2 loaded 6 records", n2 == 6);
    int all_eq = (n1 == 6 && n2 == 6);
    for (int i = 0; i < 6 && all_eq; i++){
        if (memcmp(r1[i].txid, r2[i].txid, 32) != 0 ||
            r1[i].index != r2[i].index ||
            r1[i].value != r2[i].value ||
            r1[i].height != r2[i].height ||
            r1[i].is_coinbase != r2[i].is_coinbase ||
            r1[i].slen != r2[i].slen ||
            memcmp(r1[i].script, r2[i].script, r1[i].slen) != 0)
            all_eq = 0;
    }
    ck("v2 round-trips bit-identically to v1 across all 6 script types", all_eq);
    ck("undo_exists(101) == 1", undo_exists(101) == 1);

    /* Cleanup */
    unlink("undo.idx"); unlink("rev00000.dat");
    if (chdir("/tmp") != 0) {}
    rmdir(dir);
    printf("\n%s (%d checks, %d failures)\n", fails ? "TESTS FAILED" : "ALL TESTS PASSED", checks, fails);
    return fails ? 1 : 0;
}
