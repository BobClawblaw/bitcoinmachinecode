/* asm/tests/test_v070_storage_durability.c -- v0.7.0 storage durability & checksums:
 *  1. Castagnoli CRC32C known RFC 3720 test vector ("123456789" -> 0xe3069283).
 *  2. Undo log v3 compact format per-block CRC32C + block-hash binding:
 *     - Valid write/commit/replay succeeds.
 *     - 1-bit flip in rev00000.dat payload is detected and rejected (-1).
 *  3. LSM manifest "CRC3" trailer verification:
 *     - Published manifest passes lsm_manifest_verify_file().
 *     - 1-byte corruption fails lsm_manifest_verify_file() (-1).
 *  4. LSM run "CRC4" trailer seal + verification:
 *     - Sealed synthetic run passes lsm_run_verify_crc32c().
 *     - 1-byte corruption in header or payload fails lsm_run_verify_crc32c() (-1). */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include "bmc_crc32c.h"
#include "daemon/lsm_manifest.h"
#include "daemon/undo_store.h"

typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned long long u64;

extern void undo_set_compact(int mode);
extern long undo_append_record(long height, const u8 txid[32], u32 index, u64 value,
                               u32 utxo_height, u8 is_coinbase, const u8* script, u16 slen);
extern long undo_commit(long height);
typedef int (*undo_replay_cb)(void* ctx, const u8* txid, u32 index, u64 value,
                              u32 height, u8 coinbase, const u8* script, u16 slen);
extern long undo_replay(long height, undo_replay_cb cb, void* ctx);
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

static int count_cb(void* ctx, const u8* txid, u32 idx, u64 val,
                    u32 h, u8 cb, const u8* sc, u16 sl){
    (void)txid; (void)idx; (void)val; (void)h; (void)cb; (void)sc; (void)sl;
    (*(int*)ctx)++;
    return 1;
}

/* Write a minimal valid blk00000.dat + index.dat for height 1 with 1 spend tx */
static void write_min_block_for_v3(const u8 txid[32], u32 vout){
    u8 blk[512];
    size_t o = 0;
    memset(blk, 0x22, 80); o = 80;
    blk[o++] = 2; /* 2 txs */
    /* coinbase */
    u32 ver = 2; memcpy(blk + o, &ver, 4); o += 4;
    blk[o++] = 1; memset(blk + o, 0, 32); o += 32;
    u32 cbi = 0xffffffffu; memcpy(blk + o, &cbi, 4); o += 4;
    blk[o++] = 2; blk[o++] = 0x01; blk[o++] = 0x01;
    u32 seq = 0xffffffffu; memcpy(blk + o, &seq, 4); o += 4;
    blk[o++] = 1; u64 val = 5000000000ULL; memcpy(blk + o, &val, 8); o += 8;
    blk[o++] = 0; u32 lt = 0; memcpy(blk + o, &lt, 4); o += 4;
    /* spend tx */
    memcpy(blk + o, &ver, 4); o += 4;
    blk[o++] = 1; memcpy(blk + o, txid, 32); o += 32;
    memcpy(blk + o, &vout, 4); o += 4;
    blk[o++] = 0; memcpy(blk + o, &seq, 4); o += 4;
    blk[o++] = 1; u64 oval = 10000ULL; memcpy(blk + o, &oval, 8); o += 8;
    blk[o++] = 22; blk[o++] = 0x00; blk[o++] = 0x14; memset(blk + o, 0xbb, 20); o += 20;
    memcpy(blk + o, &lt, 4); o += 4;

    int bfd = open("blk00000.dat", O_CREAT | O_RDWR | O_TRUNC, 0644);
    u32 blen = (u32)o, magic = 0xd9b4bef9u;
    u8 frame[8];
    memcpy(frame, &blen, 4);
    memcpy(frame + 4, &magic, 4);
    (void)!write(bfd, frame, 8);
    (void)!write(bfd, blk, o);
    close(bfd);

    /* index.dat: 48-byte slot per height: [hash:32][fno:4][dpos:8][blen:4] */
    int ifd = open("index.dat", O_CREAT | O_RDWR | O_TRUNC, 0644);
    u8 slots[96]; memset(slots, 0, sizeof slots);
    memset(slots + 48, 0x5a, 32);
    u32 fno = 0; u64 dpos = 0;
    memcpy(slots + 48 + 32, &fno, 4);
    memcpy(slots + 48 + 36, &dpos, 8);
    memcpy(slots + 48 + 44, &blen, 4);
    (void)!write(ifd, slots, sizeof slots);
    close(ifd);
}

int main(void){
    printf("=== test_v070_storage_durability ===\n");

    /* 1. CRC32C RFC 3720 check vector */
    {
        uint32_t c = bmc_crc32c((const uint8_t*)"123456789", 9);
        ck("bmc_crc32c('123456789') == 0xe3069283", c == 0xe3069283U);
        uint32_t inc = bmc_crc32c_update(
            bmc_crc32c_update(0u, (const uint8_t*)"1234", 4),
            (const uint8_t*)"56789", 5);
        ck("bmc_crc32c incremental streaming matches single-shot", inc == 0xe3069283U);
    }

    char orig_cwd[1024];
    if (!getcwd(orig_cwd, sizeof orig_cwd)) return 2;
    char tmpdir[] = "/tmp/bmc_v070_sto_XXXXXX";
    char* td = mkdtemp(tmpdir);
    ck("created temp datadir", td != NULL);
    if (!td) return 1;
    if (chdir(td) != 0) return 2;

    /* 2. Undo v3 CRC32C + block-hash corruption detection */
    {
        u8 txid[32]; memset(txid, 0x77, 32);
        u8 spk[22] = { 0x00, 0x14 }; memset(spk + 2, 0x33, 20);
        write_min_block_for_v3(txid, 0);
        undo_set_compact(2);
        long r1 = undo_append_record(1, txid, 0, 50000ULL, 100, 0, spk, 22);
        long r2 = undo_commit(1);
        int cnt = 0;
        long r3 = undo_replay(1, count_cb, &cnt);
        ck("undo v3 append + commit + replay succeeds (1 record)", r1 > 0 && r2 > 0 && r3 == 1 && cnt == 1);

        /* Flip 1 bit in rev00000.dat payload (middle of compact v3 record) */
        int rfd = open("rev00000.dat", O_RDWR);
        ck("opened rev00000.dat for corruption injection", rfd >= 0);
        if (rfd >= 0){
            struct stat rsb;
            off_t flip_off = (fstat(rfd, &rsb) == 0 && rsb.st_size > 8) ? (rsb.st_size / 2) : 4;
            u8 b = 0;
            if (pread(rfd, &b, 1, flip_off) == 1){
                b ^= 0x01;
                (void)!pwrite(rfd, &b, 1, flip_off);
            }
            close(rfd);
        }
        cnt = 0;
        long r_bad = undo_replay(1, count_cb, &cnt);
        ck("undo v3 detects 1-bit flip in rev00000.dat and returns -1", r_bad == -1);
        (void)undo_wipe();
    }

    /* 3. LSM manifest "CRC3" trailer verification */
    {
        struct lsm_state lst;
        memset(&lst, 0, sizeof lst);
        u8 mbuf[64]; memset(mbuf, 0, sizeof mbuf);
        u64 gen = 1, rno = 1;
        memcpy(mbuf + 0, &gen, 8);
        memcpy(mbuf + 8, &rno, 8);
        lst.manifest_buf = mbuf;
        lst.manifest_n = 1;
        lst.total_live = 42;

        int pr = lsm_manifest_publish(&lst, 42);
        ck("lsm_manifest_publish writes durable manifest with CRC3 trailer", pr == 0);
        ck("lsm_manifest_verify_file passes on intact manifest",
           lsm_manifest_verify_file(LSM_MANIFEST_FILE) == 0);

        /* Corrupt 1 byte inside the manifest entry */
        int mfd = open(LSM_MANIFEST_FILE, O_RDWR);
        if (mfd >= 0){
            u8 b = 0;
            if (pread(mfd, &b, 1, 22) == 1){
                b ^= 0x80;
                (void)!pwrite(mfd, &b, 1, 22);
            }
            close(mfd);
        }
        ck("lsm_manifest_verify_file detects 1-byte corruption (-1)",
           lsm_manifest_verify_file(LSM_MANIFEST_FILE) == -1);
    }

    /* 4. LSM run "CRC4" trailer seal + corruption detection */
    {
        /* Minimal valid URU3 header (44 bytes) + 16-byte body + 44-byte sparse entry */
        u8 run[44 + 16 + 44];
        memset(run, 0, sizeof run);
        u32 rmagic = 0x33555255u; /* "URU3" */
        u64 bloom_bits = 0, sparse_off = 44 + 16, sparse_n = 1;
        memcpy(run + 0,  &rmagic, 4);
        memcpy(run + 20, &bloom_bits, 8);
        memcpy(run + 28, &sparse_off, 8);
        memcpy(run + 36, &sparse_n, 8);
        memset(run + 44, 0xab, 16);
        memset(run + 60, 0xcd, 44);

        int fd = open("utxo_run_000001.dat", O_CREAT | O_RDWR | O_TRUNC, 0644);
        (void)!write(fd, run, sizeof run);
        close(fd);

        ck("lsm_run_seal_crc32c appends CRC4 trailer", lsm_run_seal_crc32c(1) == 0);
        ck("lsm_run_verify_crc32c passes on intact sealed run",
           lsm_run_verify_crc32c("utxo_run_000001.dat") == 0);

        /* Corrupt 1 byte in the run body (offset 50) */
        fd = open("utxo_run_000001.dat", O_RDWR);
        if (fd >= 0){
            u8 b = 0;
            if (pread(fd, &b, 1, 50) == 1){
                b ^= 0x04;
                (void)!pwrite(fd, &b, 1, 50);
            }
            close(fd);
        }
        ck("lsm_run_verify_crc32c detects 1-byte body corruption (-1)",
           lsm_run_verify_crc32c("utxo_run_000001.dat") == -1);
    }

    unlink("blk00000.dat");
    unlink("index.dat");
    unlink("rev00000.dat");
    unlink("undo.idx");
    unlink(LSM_MANIFEST_FILE);
    unlink("utxo_run_000001.dat");
    (void)!chdir(orig_cwd);
    (void)rmdir(td);

    printf("test_v070_storage_durability: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
