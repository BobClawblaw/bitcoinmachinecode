/* test_lsm_mm_budget.c -- tests v0.3.0 LSM mmap PSS budget (bmc.lsmmaxmapmb /
 * madvise MADV_DONTNEED) and pread-mode per-thread 256x4KiB block cache hits
 * in asm/utxo_lsm_mm.c. */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

extern void lsm_mm_set_enabled(int on);
extern void lsm_mm_set_reads(int pread_mode);
extern int  lsm_mm_reads_pread(void);
extern unsigned long long lsm_mm_pread_count(void);
extern unsigned long long lsm_mm_pread_cache_hits(void);
extern void lsm_mm_set_max_mapped_mb(unsigned long mb);
extern unsigned long lsm_mm_max_mapped_mb(void);
extern unsigned long long lsm_mm_advise_drops(void);
extern void lsm_mm_invalidate_all(void);
extern long lsm_run_lookup_mm(void *lst, uint64_t run_no, uint64_t gen,
                              const uint8_t *txid, uint32_t index,
                              uint64_t *out_value, uint64_t *out_height,
                              uint64_t *out_is_coinbase,
                              const uint8_t **out_script, uint32_t *out_slen);

static int g_pass = 0, g_fail = 0;
#define CK(msg, cond) do { if (cond){ g_pass++; } else { g_fail++; fprintf(stderr, "FAIL: %s\n", msg); } } while (0)

static void wr32(uint8_t* p, uint32_t v){
    p[0]=(uint8_t)v; p[1]=(uint8_t)(v>>8); p[2]=(uint8_t)(v>>16); p[3]=(uint8_t)(v>>24);
}
static void wr64(uint8_t* p, uint64_t v){
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8*i));
}

static int write_uru3_run(const char* name, uint64_t gen, int n_recs, size_t pad_bytes){
    FILE* f = fopen(name, "wb");
    if (!f) return 0;
    /* Header: 44 bytes (magic "URU3", gen, nrec, bloom_bits=0, sparse_off, sparse_n=0) */
    uint8_t hdr[44]; memset(hdr, 0, sizeof hdr);
    wr32(hdr + 0, 0x33555255u);    /* "URU3" */
    wr64(hdr + 4, gen);
    wr64(hdr + 12, (uint64_t)n_recs);
    wr64(hdr + 20, 0);             /* bloom_bits = 0 */
    size_t rec_bytes = (size_t)n_recs * (37 + 15 + 22);
    wr64(hdr + 28, pad_bytes ? 0 : (44 + rec_bytes)); /* sparse_off = 0 when padded so rec_end == file len */
    wr64(hdr + 36, 0);             /* sparse_n = 0 */
    fwrite(hdr, 1, 44, f);

    for (int i = 0; i < n_recs; i++){
        uint8_t rec[37 + 15 + 22];
        memset(rec, 0, sizeof rec);
        rec[0] = (uint8_t)(i >> 8);
        rec[1] = (uint8_t)(i & 0xff);
        wr32(rec + 32, (uint32_t)i);
        rec[36] = 1; /* PUSH */
        wr64(rec + 37, 100000ULL + (uint64_t)i);
        rec[37 + 8] = 22; rec[37 + 9] = 0;
        wr32(rec + 37 + 10, 800000u + (uint32_t)i);
        rec[37 + 14] = (i == 0) ? 1 : 0;
        rec[37 + 15 + 0] = 0x00; rec[37 + 15 + 1] = 0x14;
        for (int b = 0; b < 20; b++) rec[37 + 15 + 2 + b] = (uint8_t)(i + b);
        fwrite(rec, 1, sizeof rec, f);
    }
    if (pad_bytes > 0){
        uint8_t z[4096]; memset(z, 0, sizeof z);
        size_t left = pad_bytes;
        while (left > 0){
            size_t chunk = left > sizeof z ? sizeof z : left;
            fwrite(z, 1, chunk, f);
            left -= chunk;
        }
    }
    fclose(f);
    return 1;
}

int main(void){
    char dir[128];
    snprintf(dir, sizeof dir, "/tmp/test_lsm_budget_%d", (int)getpid());
    mkdir(dir, 0700);
    if (chdir(dir) != 0) return 1;

    /* Run 1: 32 records (~2.4 KiB) for pread block-cache hit testing */
    CK("write run 1", write_uru3_run("utxo_run_000001.dat", 10, 32, 0));
    /* Run 2 & 3: 1.5 MiB each so max_mapped_mb=1 triggers MADV_DONTNEED */
    CK("write run 2 (1.5 MiB)", write_uru3_run("utxo_run_000002.dat", 20, 8, 1572864));
    CK("write run 3 (1.5 MiB)", write_uru3_run("utxo_run_000003.dat", 30, 8, 1572864));

    lsm_mm_set_enabled(1);
    lsm_mm_set_reads(1);
    CK("pread mode enabled", lsm_mm_reads_pread() == 1);

    uint8_t txid[32]; memset(txid, 0, 32);
    txid[0] = 0; txid[1] = 5;
    uint64_t val = 0, ht = 0, cb = 0;
    const uint8_t* spk = NULL; uint32_t slen = 0;

    unsigned long long hits0 = lsm_mm_pread_cache_hits();
    long r1 = lsm_run_lookup_mm(NULL, 1, 10, txid, 5, &val, &ht, &cb, &spk, &slen);
    CK("first pread lookup found", r1 == 1 && val == 100005ULL && ht == 800005ULL && slen == 22);

    unsigned long long preads_after_1 = lsm_mm_pread_count();
    /* Second lookup of same/nearby key should hit the 4 KiB block cache! */
    long r2 = lsm_run_lookup_mm(NULL, 1, 10, txid, 5, &val, &ht, &cb, &spk, &slen);
    CK("second pread lookup found", r2 == 1 && val == 100005ULL);
    CK("pread block cache recorded hits", lsm_mm_pread_cache_hits() > hits0);
    CK("second lookup issued zero extra pread syscalls", lsm_mm_pread_count() == preads_after_1);

    /* Now test mmap mode with 1 MiB budget across runs 2 and 3 (3 MiB total) */
    lsm_mm_set_reads(0);
    lsm_mm_set_max_mapped_mb(1);
    CK("max_mapped_mb getter == 1", lsm_mm_max_mapped_mb() == 1);
    unsigned long long drops0 = lsm_mm_advise_drops();

    txid[0] = 0; txid[1] = 2;
    long r3 = lsm_run_lookup_mm(NULL, 2, 20, txid, 2, &val, &ht, &cb, &spk, &slen);
    CK("run 2 mmap lookup found", r3 == 1 && val == 100002ULL);
    long r4 = lsm_run_lookup_mm(NULL, 3, 30, txid, 2, &val, &ht, &cb, &spk, &slen);
    CK("run 3 mmap lookup found", r4 == 1 && val == 100002ULL);
    CK("madvise(MADV_DONTNEED) fired under 1 MiB budget", lsm_mm_advise_drops() > drops0);
    { extern unsigned long lsm_mm_default_max_mapped_mb(void);
      unsigned long def_mb = lsm_mm_default_max_mapped_mb();
      CK("auto-tuned default max_mapped_mb in [2048, 16384]", def_mb >= 2048UL && def_mb <= 16384UL); }

    /* Cleanup */
    lsm_mm_invalidate_all();
    unlink("utxo_run_000001.dat");
    unlink("utxo_run_000002.dat");
    unlink("utxo_run_000003.dat");
    if (chdir("/tmp") != 0) {}
    rmdir(dir);

    printf("test_lsm_mm_budget: %d passed, %d failed (pcache_hits=%llu, advise_drops=%llu)\n",
           g_pass, g_fail, lsm_mm_pread_cache_hits(), lsm_mm_advise_drops());
    return g_fail ? 1 : 0;
}
