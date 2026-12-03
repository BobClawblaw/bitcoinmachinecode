/*
 * utxo_lsm_mm.c -- mmap-cached fast path for the UTXO LSM's on-disk run
 * lookup (PERF_SCOPE.md 4.1).
 *
 * WHY THIS EXISTS
 * ---------------
 * bitcoin_utxo_lsm.asm's mac_run_lookup, for EVERY key lookup and for EVERY
 * run in the manifest, used to:
 *     open(run file) -> read 44-byte header
 *                    -> read the ENTIRE bloom filter into TLS scratch
 *                    -> test exactly 3 bits of it
 *                    -> (maybe) lseek/read binary-search the sparse index
 *                    -> (maybe) lseek/read-scan records
 *                    -> close()
 * The bloom read is up to BLOOM_MAX_BYTES (4 MiB) copied out of the page
 * cache to answer 3 bit tests. A live profile of the full-chain replay put
 * the kernel file-read path at ~31% of ALL cycles, with _copy_to_iter alone
 * at 24% -- that copy.
 *
 * This file replaces that with a per-thread cache of read-only mmaps: a run
 * is opened and mapped once, then every later lookup against it is pure
 * memory access -- no syscall, no copy. Records and sparse entries are read
 * straight from the mapping too, so the whole lookup becomes syscall-free
 * after the first touch of a run.
 *
 * RELATIONSHIP TO THE ASM
 * -----------------------
 * The asm path is NOT deleted. mac_run_lookup calls lsm_run_lookup_mm first;
 * on LSM_MM_FALLBACK (-2) it runs its original code unchanged. Anything this
 * file cannot handle safely -- open/mmap failure, a truncated or malformed
 * file, an offset that would read out of bounds -- returns LSM_MM_FALLBACK
 * rather than guessing, and the audited asm answers instead. That keeps the
 * proven implementation as the correctness anchor (same stance the repo
 * takes for SHA-NI and CUDA: new tier, old path always reachable).
 *
 * THREAD SAFETY
 * -------------
 * utxo_lsm_get runs concurrently on the block-verification worker pool
 * (daemon/tx_verify.c's txvb_verify_all), which is why the asm's own bloom
 * staging buffer is __thread. The cache here is __thread for the same
 * reason: no locks, no shared mutable state, no races by construction. The
 * cost is one mapping per (thread, run) instead of one per run -- cheap,
 * because MAP_SHARED PROT_READ pages ARE the page cache: mapping the same
 * file from 16 threads maps the same physical pages, adding page-table
 * entries but no page-cache copies.
 *
 * STALENESS / run_no REUSE -- the correctness hazard
 * --------------------------------------------------
 * utxo_lsm_compact unlinks the run files it merged. A mapping outlives the
 * unlink (the inode is pinned while mapped), so the danger is not a crash
 * but a STALE ANSWER: serving a lookup from a run that is no longer in the
 * manifest, or worse from a file whose run_no has been handed to a new run.
 *
 * next_run_no (lst+144) is monotonic within a process, and utxo_lsm_reload
 * recomputes it as 1 + max(run_no) over the manifest -- so a live run_no is
 * never reassigned while it is live. That alone is nearly enough, but
 * "nearly" is not a standard this code should be held to, and a reload can
 * in principle move next_run_no. So every cache entry is tagged with the
 * run's GENERATION, and the caller passes the gen from the manifest entry it
 * is iterating. A hit requires BOTH run_no and gen to match; any mismatch
 * unmaps and re-opens. gen is assigned fresh from next_gen on every flush
 * and every compaction, so a reused run_no necessarily carries a different
 * gen and can never be served from the stale mapping. The mapped header's
 * own gen field is checked against the expected gen as well, so even a file
 * swapped underneath us is caught.
 *
 * BOUNDED FOOTPRINT
 * -----------------
 * [bmc_osx 2026-09-24: now fully associative with LRU eviction -- see
 * slot_get; the direct-mapped premise below did not hold at 24 runs.]
 * Direct-mapped cache, LSM_MM_SLOTS (64) entries per thread, indexed by
 * run_no % 64; a colliding slot is unmapped and replaced. 64 comfortably
 * exceeds UTXO_LIVE_COMPACT_THRESHOLD (12, the steady-state run count) while
 * staying well under UTXO_LIVE_MANIFEST_CAP (256). Direct-mapped rather than
 * LRU on purpose: no bookkeeping, no ordering bugs, and with <= 12 live runs
 * collisions are essentially absent.
 *
 * Virtual-address cost is bounded by 64 mappings/thread; RESIDENT cost is
 * ~zero beyond page tables, since the pages are shared page-cache pages that
 * were being read anyway.
 */

#define _GNU_SOURCE
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <pthread.h>
#include "bmc_crc32c.h"
#ifdef __APPLE__
#include <sys/sysctl.h>
#endif

typedef uint8_t  u8;
typedef uint32_t u32;
typedef uint64_t u64;

/* Return codes -- must match what mac_run_lookup's caller expects.
 *   1 found / 0 absent-in-this-run / 2 tombstone-hit / -1 error
 *  -2 = fall back to the asm path (not an error, just "not handled here"). */
#define LSM_MM_FOUND     1
#define LSM_MM_ABSENT    0
#define LSM_MM_TOMB      2
#define LSM_MM_ERR      (-1)
#define LSM_MM_FALLBACK (-2)

#define MAGIC_RUN   0x4E555255u   /* "URUN" */
#define MAGIC_RUN2  0x32555255u   /* "URU2" */
#define MAGIC_RUN3  0x33555255u   /* "URU3" */
#define MAGIC_RUN_CRC4 0x43524334u /* "CRC4" 12-byte integrity trailer */

#define SPARSE_ENT_SIZE  44
#define KEY_SIZE         36
#define SCRIPT_MAX_BYTES 65536

#define LSM_MM_SLOTS 512

typedef struct {
    int   valid;
    u64   run_no;
    u64   gen;
    int   fd;
    const u8 *base;
    size_t len;
    /* parsed header */
    u64   nrec, bloom_bytes, bits_mask, header_size, sparse_off, sparse_n, rec_v2;
    u64   records_start;
    u64   last_use;      /* this thread's lookup tick at the last hit: LRU eviction */
} lsm_run_t;

/* Cache epoch. utxo_lsm_init / utxo_lsm_reload bump this with release semantics;
 * every thread reads with acquire semantics (required on ARM64 weakly-ordered
 * memory) and drops its whole cache on change. */
static unsigned long g_epoch = 1;
static __thread unsigned long t_epoch;

static __thread lsm_run_t *g_cache = NULL;
static __thread int        t_cache_high = 0;
static __thread u64        g_tick;
static __thread u8         g_script[SCRIPT_MAX_BYTES];

/* RECORDS BY pread (2026-10-11, the memory row of the release report)
 * ------------------------------------------------------------------
 * A mapped page that a lookup touches is counted in the process's PSS for
 * as long as it stays resident, and the random lookups of a sync touch
 * every records page of every run: run 46's worker held ~49 GB of run
 * files mapped and counted the minute before a full compaction (56.3 GB
 * PSS against Core's 34.3; Core reads its chainstate through LevelDB's
 * pread and its page cache is outside its PSS). With bmc.lsmreads=pread
 * the header, the Bloom filter and the sparse index are still read from
 * the mapping (a few MB per run, touched on every lookup anyway) and the
 * RECORDS are read with pread() into a per-thread window: one syscall per
 * run a lookup reaches, no page-table entry for the records, so the run
 * files leave the PSS and stay what they are on Core's side -- page cache.
 * The mapping is also marked MADV_RANDOM so a Bloom or sparse touch does
 * not fault neighbouring records pages in around it.
 *
 * The window: the sparse index samples every 64th record, so a scan from
 * the sampled position covers at most 64 records; LSM_WIN_FIRST bytes are
 * read first and the window is re-read at the current position, larger,
 * whenever a record (or its script, up to SCRIPT_MAX_BYTES) runs past its
 * end. rec_at() is the one accessor; in mmap mode it is the mapping. */
#define LSM_WIN_FIRST  4096
#define LSM_WIN_BYTES  (LSM_WIN_FIRST + 37 + 15 + SCRIPT_MAX_BYTES)
static __thread u8   g_win[LSM_WIN_BYTES];
static __thread u64  g_win_pos, g_win_len;      /* file offset and length of what g_win holds */
static __thread int  g_win_fd = -1;             /* the fd it was read from (a slot's) */
static int g_reads_cfg = -1;                    /* lsm_mm_set_reads: -1 unset (env), 0 mmap, 1 pread */
static __thread int g_reads_env = -1;
static __thread u64 g_stat_pread;
static __thread u64 g_stat_pcache_hit;
static unsigned long g_max_mapped_mb = 0;   /* 0 = unlimited (legacy); >0 = MADV_DONTNEED cold records */
static __thread u64 g_stat_advise_drop;

/* v0.3.0: Per-thread 256-entry 4 KiB direct/LRU block cache for pread mode
 * (1 MiB per thread). Serves repeated/nearby UTXO lookups in pread mode from
 * L2/L3 RAM without kernel syscalls while keeping process PSS tiny. */
#define LSM_PCACHE_SLOTS 256
#define LSM_PCACHE_PAGE  4096u
typedef struct {
    int  valid;
    u64  run_no;
    u64  gen;
    u64  page_off;
    u32  page_len;
    u8   data[LSM_PCACHE_PAGE];
} lsm_pcache_ent_t;
static __thread lsm_pcache_ent_t *g_pcache = NULL;
static __thread unsigned long     t_pcache_epoch;
static pthread_key_t              g_pcache_key;

static void pcache_clear(void){
    if (!g_pcache) return;
    for (int i = 0; i < LSM_PCACHE_SLOTS; i++) g_pcache[i].valid = 0;
}

static int reads_pread(void){
    int cfg = __atomic_load_n(&g_reads_cfg, __ATOMIC_ACQUIRE);
    if (cfg >= 0) return cfg;
    if (g_reads_env < 0){ const char *e = getenv("BMC_LSM_READS"); g_reads_env = (e && !strcmp(e, "pread")) ? 1 : 0; }
    return g_reads_env;
}
/* Process-wide switch (the daemon: bmc.lsmreads; tests). Takes effect on
 * the next lookup of every thread; the mapping cache is unchanged either
 * way (both modes map the file; pread mode only reads the records elsewhere). */
void lsm_mm_set_reads(int pread_mode){ __atomic_store_n(&g_reads_cfg, pread_mode ? 1 : 0, __ATOMIC_RELEASE); }
int  lsm_mm_reads_pread(void){ return reads_pread(); }
unsigned long long lsm_mm_pread_count(void){ return g_stat_pread; }
unsigned long long lsm_mm_pread_cache_hits(void){ return g_stat_pcache_hit; }
void lsm_mm_set_max_mapped_mb(unsigned long mb){ __atomic_store_n(&g_max_mapped_mb, mb, __ATOMIC_RELEASE); }
unsigned long lsm_mm_max_mapped_mb(void){ return __atomic_load_n(&g_max_mapped_mb, __ATOMIC_ACQUIRE); }
unsigned long long lsm_mm_advise_drops(void){ return g_stat_advise_drop; }

/* Auto-tuned soft PSS cap (v0.5.0): 25% of host physical RAM, clamped to
 * [2048, 16384] MiB so IBD stays fast while preventing 50+ GB unbounded PSS. */
unsigned long lsm_mm_default_max_mapped_mb(void){
    unsigned long long bytes = 0;
#ifdef __APPLE__
    size_t sz = sizeof bytes;
    if (sysctlbyname("hw.memsize", &bytes, &sz, NULL, 0) != 0) bytes = 0;
#elif defined(_SC_PHYS_PAGES) && defined(_SC_PAGESIZE)
    long pages = sysconf(_SC_PHYS_PAGES);
    long psize = sysconf(_SC_PAGESIZE);
    if (pages > 0 && psize > 0) bytes = (unsigned long long)pages * (unsigned long long)psize;
#endif
    if (bytes == 0) return 8192UL;
    unsigned long mb = (unsigned long)(bytes / (4ULL * 1024ULL * 1024ULL));
    if (mb < 2048UL) mb = 2048UL;
    if (mb > 16384UL) mb = 16384UL;
    return mb;
}

static void slot_release(lsm_run_t *s);

/* Opt-out, for differential testing: BMC_LSM_MMAP=0 forces the asm path. */
static __thread int g_enabled = -1;
static int mm_enabled(void){
    if (g_enabled < 0) {
        const char *e = getenv("BMC_LSM_MMAP");
        g_enabled = (e && e[0] == '0') ? 0 : 1;
    }
    return g_enabled;
}

/* Runtime toggle so a single process can diff the fast path against the asm
 * path (tests/test_lsm_mmap_diff.c). Disabling also drops the cache, so a
 * later re-enable cannot serve anything mapped under different state. */
void lsm_mm_set_enabled(int on){
    if (!on && g_cache){
        for (int i = 0; i < t_cache_high; i++)
            if (g_cache[i].valid) slot_release(&g_cache[i]);
        t_cache_high = 0;
    }
    g_enabled = on ? 1 : 0;
}

/* Telemetry for the benchmark (per-thread; summed by the bench harness). */
static __thread u64 g_stat_map, g_stat_hit, g_stat_fallback;
void lsm_mm_stats(u64 *maps, u64 *hits, u64 *fallbacks){
    if (maps)      *maps      = g_stat_map;
    if (hits)      *hits      = g_stat_hit;
    if (fallbacks) *fallbacks = g_stat_fallback;
}
void lsm_mm_stats_reset(void){ g_stat_map = g_stat_hit = g_stat_fallback = 0; }

/* Called from utxo_lsm_init / utxo_lsm_reload (bitcoin_utxo_lsm.asm). */
void lsm_mm_invalidate_all(void){ (void)__atomic_add_fetch(&g_epoch, 1UL, __ATOMIC_RELEASE); }

static void slot_release(lsm_run_t *s){
    if (s->base) { munmap((void*)s->base, s->len); s->base = NULL; }
    if (s->fd >= 0) { close(s->fd); s->fd = -1; }
    s->valid = 0;
}

/* MED-11: release per-thread cached run mmaps and FDs when a worker thread
 * exits so short-lived threads never leak descriptors/mmaps. Heap-allocated
 * per thread so static TLS stays compact (critical on macOS pthreads). */
static pthread_key_t  g_mm_key;
static pthread_once_t g_mm_key_once = PTHREAD_ONCE_INIT;
static void mm_thread_dtor(void *p){
    lsm_run_t *cache = (lsm_run_t*)p;
    if (!cache) return;
    for (int i = 0; i < LSM_MM_SLOTS; i++)
        if (cache[i].valid) slot_release(&cache[i]);
    free(cache);
}
static void mm_key_init(void){
    (void)pthread_key_create(&g_mm_key, mm_thread_dtor);
    (void)pthread_key_create(&g_pcache_key, free);
}
static lsm_run_t *cache_get(void){
    if (!g_cache){
        g_cache = calloc(LSM_MM_SLOTS, sizeof *g_cache);
        if (g_cache){
            for (int i = 0; i < LSM_MM_SLOTS; i++) g_cache[i].fd = -1;
            pthread_once(&g_mm_key_once, mm_key_init);
            (void)pthread_setspecific(g_mm_key, g_cache);
        }
    }
    return g_cache;
}
static lsm_pcache_ent_t *pcache_get(void){
    if (!g_pcache){
        g_pcache = calloc(LSM_PCACHE_SLOTS, sizeof *g_pcache);
        if (g_pcache){
            pthread_once(&g_mm_key_once, mm_key_init);
            (void)pthread_setspecific(g_pcache_key, g_pcache);
        }
    }
    return g_pcache;
}
static size_t mm_page_size(void){
    long p = sysconf(_SC_PAGESIZE);
    return (p > 0 && (p & (p - 1)) == 0) ? (size_t)p : 4096u;
}

static u32 rd32(const u8 *p){ u32 v; memcpy(&v, p, 4); return v; }
static u64 rd64(const u8 *p){ u64 v; memcpy(&v, p, 8); return v; }

/* Parse the run header out of the mapping. Mirrors mac_read_run_header
 * (bitcoin_utxo_lsm.asm:545) field for field, including the three magics and
 * the bloom_bits -> {bits_mask, bloom_bytes} derivation. Returns 0 ok. */
static int parse_header(lsm_run_t *s){
    if (s->len < 4) return -1;
    u32 magic = rd32(s->base);
    u64 need_body;
    if (magic == MAGIC_RUN)                                 { s->header_size = 28; need_body = 24; s->rec_v2 = 0; }
    else if (magic == MAGIC_RUN2 || magic == MAGIC_RUN3)    { s->header_size = 44; need_body = 40;
                                                              s->rec_v2 = (magic == MAGIC_RUN3) ? 1 : 0; }
    else return -1;
    if (s->len < 4 + need_body) return -1;

    const u8 *b = s->base + 4;
    s->gen         = rd64(b + 0);
    s->nrec        = rd64(b + 8);
    u64 bloom_bits = rd64(b + 16);
    s->bits_mask   = bloom_bits - 1;      /* same as the asm: dec then shr 3 */
    s->bloom_bytes = bloom_bits >> 3;
    if (s->header_size == 44) {
        s->sparse_off = rd64(b + 24);
        s->sparse_n   = rd64(b + 32);
    } else {
        s->sparse_off = 0;
        s->sparse_n   = 0;
    }
    s->records_start = s->header_size + s->bloom_bytes;

    /* Bounds: every region we will touch must lie inside the mapping.
     * A malformed/truncated run falls back rather than reading OOB. */
    if (s->records_start > s->len) return -1;
    /* ST2-8 (audit 2026-10-23): sparse_off is also the END of the records
     * (lsm_run_lookup_mm's rec_end), so it is checked whatever sparse_n says.
     * The flush and the compaction write it even with no samples (it is then
     * the file length); 0 means "no trailer" (URUN, rec_end = len). Unchecked
     * with sparse_n == 0, a sparse_off past the file let the scan run off the
     * mapping (SIGBUS) and one inside the header ended it before it began. */
    if (s->sparse_off && (s->sparse_off < s->records_start || s->sparse_off > s->len)) return -1;
    u64 end = s->sparse_off ? s->sparse_off : (u64)s->len;
    if (s->sparse_n) {
        u64 sp_bytes;
        if (__builtin_mul_overflow(s->sparse_n, (u64)SPARSE_ENT_SIZE, &sp_bytes)) return -1;
        if (__builtin_add_overflow(sp_bytes, s->sparse_off, &end)) return -1;
        if (end > s->len) return -1;
    }
    /* Verify CRC4 integrity trailer when present (header + sparse always; full
     * file for runs <= 64 MiB so large runs avoid RSS page-fault storms).
     * Return -2 on CRC mismatch so lookup fails closed (LSM_MM_ERR) instead of
     * falling back to unchecked asm. */
    if (s->sparse_off && s->len == end + 12 && rd32(s->base + end) == MAGIC_RUN_CRC4){
        u32 want_hs = rd32(s->base + end + 4);
        u32 want_full = rd32(s->base + end + 8);
        u32 got_hs = bmc_crc32c(s->base, (size_t)s->header_size);
        if (s->sparse_n)
            got_hs = bmc_crc32c_update(got_hs, s->base + s->sparse_off, (size_t)(s->sparse_n * SPARSE_ENT_SIZE));
        if (got_hs != want_hs) return -2;
        if (end <= (64ULL << 20)){
            u32 got_full = bmc_crc32c(s->base, (size_t)end);
            if (got_full != want_full) return -2;
        }
    }
    return 0;
}

/* Acquire a mapping for (run_no, gen), reusing the cache when possible. */
static __thread int g_mm_last_corrupt = 0;
static lsm_run_t *slot_get(u64 run_no, u64 gen){
    g_mm_last_corrupt = 0;
    lsm_run_t *cache = cache_get();
    if (!cache) return NULL;
    unsigned long ep = __atomic_load_n(&g_epoch, __ATOMIC_ACQUIRE);
    if (t_epoch != ep) {                      /* new LSM instance -- drop all */
        for (int i = 0; i < t_cache_high; i++)
            if (cache[i].valid) slot_release(&cache[i]);
        t_cache_high = 0;
        t_epoch = ep;
    }
    g_tick++;
    lsm_run_t *s = NULL, *free_slot = NULL, *lru = NULL;
    int free_idx = -1;
    for (int i = 0; i < t_cache_high; i++) {
        lsm_run_t *c = &cache[i];
        if (!c->valid) { if (!free_slot) { free_slot = c; free_idx = i; } continue; }
        if (c->run_no == run_no) {
            if (c->gen == gen) { c->last_use = g_tick; g_stat_hit++; return c; }
            slot_release(c);                  /* stale gen: this run_no was reused */
            if (!free_slot) { free_slot = c; free_idx = i; }
            continue;
        }
        if (!lru || c->last_use < lru->last_use) lru = c;
    }
    if (free_slot) {
        s = free_slot;
    } else if (t_cache_high < LSM_MM_SLOTS) {
        free_idx = t_cache_high;
        s = &cache[t_cache_high];
    } else {
        s = lru;
    }
    if (s->valid) slot_release(s);           /* all slots live: evict LRU */

    memset(s, 0, sizeof *s);
    s->fd = -1;

    char path[32];
    snprintf(path, sizeof path, "utxo_run_%06u.dat", (unsigned)run_no);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;

    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0) { close(fd); return NULL; }

    void *m = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED) { close(fd); return NULL; }

    int pr = reads_pread();
    /* In mmap mode we do not need to keep the file descriptor open after
     * mmap() succeeds (POSIX keeps the mapping pinned). Closing fd immediately
     * avoids EMFILE under macOS default 256-fd limits with many worker threads. */
    if (!pr) {
        close(fd);
        fd = -1;
    }

    s->fd   = fd;
    s->base = (const u8*)m;
    s->len  = (size_t)st.st_size;
    /* pread mode: the records are never read through this mapping, and a
     * Bloom or sparse touch must not fault the records around it in */
    if (pr) (void)madvise(m, (size_t)st.st_size, MADV_RANDOM);

    int ph = parse_header(s);
    if (ph != 0) {
        if (ph == -2) g_mm_last_corrupt = 1;
        slot_release(s);
        return NULL;
    }

    /* The file's own generation must be the one the manifest promised.
     * Guards against a run_no whose file was replaced underneath us. */
    if (s->gen != gen) { slot_release(s); return NULL; }

    s->run_no   = run_no;
    s->valid    = 1;
    s->last_use = g_tick;
    if (free_idx >= t_cache_high) t_cache_high = free_idx + 1;
    g_stat_map++;

    /* v0.3.0: Bounded mmap PSS budget. If total mapped bytes across cached
     * runs exceed g_max_mapped_mb, advise the kernel to release cold record
     * pages (keeping header, Bloom filter, and sparse index resident). */
    unsigned long max_mb = __atomic_load_n(&g_max_mapped_mb, __ATOMIC_ACQUIRE);
    if (max_mb > 0 && !pr){
        u64 total_bytes = 0;
        for (int i = 0; i < t_cache_high; i++)
            if (cache[i].valid) total_bytes += (u64)cache[i].len;
        u64 cap_bytes = (u64)max_mb << 20;
        if (total_bytes > cap_bytes){
            size_t ps = mm_page_size();
            lsm_run_t *cold = NULL;
            u64 cold_a = 0, cold_b = 0;
            for (int i = 0; i < t_cache_high; i++){
                lsm_run_t *c = &cache[i];
                if (!c->valid || c == s || !c->base) continue;
                u64 rec_end = c->sparse_off ? c->sparse_off : (u64)c->len;
                if (rec_end <= c->records_start) continue;
                u64 a = (c->records_start + ps - 1) & ~((u64)ps - 1);
                u64 b = rec_end & ~((u64)ps - 1);
                if (b <= a) continue;
                if (!cold || c->last_use < cold->last_use){
                    cold = c; cold_a = a; cold_b = b;
                }
            }
            if (cold){
                (void)madvise((void*)(cold->base + cold_a), (size_t)(cold_b - cold_a), MADV_DONTNEED);
                g_stat_advise_drop++;
            }
        }
    }
    return s;
}

/* FNV-1a-style, byte-for-byte identical to mac_bloom_h
 * (bitcoin_utxo_lsm.asm:658): h = seed; for each of 36 key bytes,
 * h ^= byte; h *= 16777619, all in 32-bit wraparound. */
static u32 bloom_h(const u8 *key, u32 seed){
    u32 h = seed;
    for (int i = 0; i < KEY_SIZE; i++) { h ^= key[i]; h *= 16777619u; }
    return h;
}

static int bloom_bit(const u8 *bloom, u32 bits_mask, u32 h){
    u32 bit = h & bits_mask;
    return (bloom[bit >> 3] >> (bit & 7)) & 1;
}

/* 2026-10-09: the three hashes of the key a get() is walking the runs with.
 * Every run uses the same three seeds and only its mask differs, so one
 * get() needs them once -- not once per run (3 x 36-byte FNV, ~50 ns, times
 * 26 runs in run 45's mid-chain). utxo_lsm_get asks each run in turn with
 * the same key; per thread, as the mapping cache is. */
static __thread u8  t_hkey[KEY_SIZE];
static __thread u32 t_h[3];
static __thread int t_hset;
static const u32 *key_hashes(const u8 *key){
    if (!t_hset || memcmp(key, t_hkey, KEY_SIZE) != 0) {
        memcpy(t_hkey, key, KEY_SIZE);
        t_h[0] = bloom_h(key, 0x811c9dc5u);
        t_h[1] = bloom_h(key, 0xa1b2c3d4u);
        t_h[2] = bloom_h(key, 0x5bd1e995u);
        t_hset = 1;
    }
    return t_h;
}

/* mac_cmp_key semantics: the 36-byte key compared big-endian-wise, which is
 * exactly unsigned bytewise order. Returns <0, 0, >0. */
static int cmp_key(const u8 *a, const u8 *b){ return memcmp(a, b, KEY_SIZE); }

/*
 * lsm_run_lookup_mm -- the fast path.
 *
 * Signature deliberately mirrors mac_run_lookup's, with `gen` added so the
 * cache can be validated (see the staleness note at the top).
 */
/* The records accessor: bytes [pos, pos+need) of the run, need <= the window.
 * mmap mode: the mapping (the caller has bounded pos+need by rec_end).
 * pread mode: inside the current window, or the window is re-read at pos --
 * LSM_WIN_FIRST bytes, or `need` when a record runs past that, never past
 * rec_end. NULL = the read came up short (a truncated run): fall back. */
static const u8 *rec_at(lsm_run_t *s, u64 pos, u64 need, u64 rec_end, int pr){
    if (!pr) return s->base + pos;
    if (s->fd < 0){
        /* Slot was originally mapped in mmap mode and runtime switched to pread:
         * lazily reopen the run file and verify its header/size matches. */
        char path[32];
        snprintf(path, sizeof path, "utxo_run_%06u.dat", (unsigned)s->run_no);
        int fd = open(path, O_RDONLY);
        if (fd < 0) return NULL;
        struct stat st;
        u8 hdr[12];
        if (fstat(fd, &st) != 0 || (size_t)st.st_size != s->len ||
            pread(fd, hdr, sizeof hdr, 0) != (ssize_t)sizeof hdr ||
            rd64(hdr + 4) != s->gen){
            close(fd);
            return NULL;
        }
        s->fd = fd;
    }
    unsigned long ep = __atomic_load_n(&g_epoch, __ATOMIC_ACQUIRE);
    if (t_pcache_epoch != ep){ pcache_clear(); t_pcache_epoch = ep; }
    /* Fast path: single-page hit in per-thread 1 MiB 4 KiB block cache */
    u64 pg = pos & ~((u64)LSM_PCACHE_PAGE - 1);
    u64 off_in_pg = pos - pg;
    if (off_in_pg + need <= LSM_PCACHE_PAGE){
        lsm_pcache_ent_t *pc = pcache_get();
        if (pc){
            unsigned slot = (unsigned)((s->run_no * 2654435761ULL ^ (pg >> 12)) & (LSM_PCACHE_SLOTS - 1));
            lsm_pcache_ent_t *e = &pc[slot];
            if (e->valid && e->run_no == s->run_no && e->gen == s->gen &&
                e->page_off == pg && off_in_pg + need <= e->page_len){
                g_stat_pcache_hit++;
                return e->data + off_in_pg;
            }
            u64 want_pg = LSM_PCACHE_PAGE;
            if (pg + want_pg > rec_end) want_pg = rec_end - pg;
            if (want_pg >= off_in_pg + need){
                ssize_t got = pread(s->fd, e->data, (size_t)want_pg, (off_t)pg);
                g_stat_pread++;
                if (got >= (ssize_t)(off_in_pg + need)){
                    e->valid = 1; e->run_no = s->run_no; e->gen = s->gen;
                    e->page_off = pg; e->page_len = (u32)got;
                    return e->data + off_in_pg;
                }
                e->valid = 0;
            }
        }
    }
    if (g_win_fd == s->fd && g_win_len && pos >= g_win_pos && pos + need <= g_win_pos + g_win_len)
        return g_win + (pos - g_win_pos);
    u64 want = need > LSM_WIN_FIRST ? need : LSM_WIN_FIRST;
    if (want > LSM_WIN_BYTES) return NULL;
    if (pos + want > rec_end) want = rec_end - pos;
    if (want < need) return NULL;
    ssize_t got = pread(s->fd, g_win, (size_t)want, (off_t)pos);
    g_stat_pread++;
    if (got < 0 || (u64)got < need) { g_win_len = 0; return NULL; }
    g_win_fd = s->fd; g_win_pos = pos; g_win_len = (u64)got;
    return g_win;
}

static long lookup_body(u64 run_no, u64 gen, const u8 *txid, u32 index,
                        u64 *out_value, u64 *out_height, u64 *out_is_coinbase,
                        const u8 **out_script, u32 *out_slen);
long lsm_run_lookup_mm(void *lst, u64 run_no, u64 gen,
                       const u8 *txid, u32 index,
                       u64 *out_value, u64 *out_height, u64 *out_is_coinbase,
                       const u8 **out_script, u32 *out_slen)
{
    (void)lst;
    if (!mm_enabled()) { g_stat_fallback++; return LSM_MM_FALLBACK; }
    long r = lookup_body(run_no, gen, txid, index, out_value, out_height, out_is_coinbase, out_script, out_slen);
    if (r == LSM_MM_FALLBACK) g_stat_fallback++;   /* every hand-off to the asm is counted (2026-10-11; the scan's were not) */
    return r;
}
static long lookup_body(u64 run_no, u64 gen, const u8 *txid, u32 index,
                        u64 *out_value, u64 *out_height, u64 *out_is_coinbase,
                        const u8 **out_script, u32 *out_slen)
{
    lsm_run_t *s = slot_get(run_no, gen);
    if (!s) return g_mm_last_corrupt ? LSM_MM_ERR : LSM_MM_FALLBACK;

    u8 key[KEY_SIZE];
    memcpy(key, txid, 32);
    memcpy(key + 32, &index, 4);

    /* ---- bloom: 3 seeds, all must hit ---- */
    const u8 *bloom = s->base + s->header_size;
    if (s->bloom_bytes) {
        const u32 *h = key_hashes(key);
        if (!bloom_bit(bloom, (u32)s->bits_mask, h[0])) return LSM_MM_ABSENT;
        if (!bloom_bit(bloom, (u32)s->bits_mask, h[1])) return LSM_MM_ABSENT;
        if (!bloom_bit(bloom, (u32)s->bits_mask, h[2])) return LSM_MM_ABSENT;
    }

    /* ---- sparse index: largest sampled key <= target ---- */
    u64 pos = s->records_start;
    if (s->sparse_n) {
        u64 lo = 0, hi = s->sparse_n - 1;
        while (lo <= hi) {
            u64 mid = lo + (hi - lo) / 2;
            const u8 *e = s->base + s->sparse_off + mid * SPARSE_ENT_SIZE;
            int c = cmp_key(e, key);
            if (c > 0) { if (mid == 0) break; hi = mid - 1; }
            else       { pos = rd64(e + KEY_SIZE); lo = mid + 1; }
        }
        if (pos > s->len) return LSM_MM_FALLBACK;   /* corrupt sparse offset */
    }

    /* ---- linear scan forward from `pos` (records are sorted) ----
     *
     * UTX-9 (audit 2026-09-03): the bound was s->len, the whole MAPPING, not
     * the records region. For a target greater than every key in the run --
     * reached whenever the bloom passes, and a saturated 4 MiB filter (the
     * cap until 2026-10-09's RUN_BLOOM_MAX_BYTES) on a 30M-record bulk run
     * passes almost always -- the scan ran off the end of
     * the records and into the SPARSE-INDEX TRAILER, parsing 44-byte index
     * entries as records and skipping by whatever their bytes happened to say
     * `slen` was. It stayed inside the mapping, so nothing was ever read out
     * of bounds; the cost was wasted I/O and a false hit needing a 36-byte
     * match at a garbage-aligned position. But "in bounds by luck of the
     * layout" is not an invariant worth keeping.
     *
     * The records end where the sparse index begins; a run written without a
     * sparse index has no trailer, so the mapping end is correct there. */
    const u64 rec_end = s->sparse_off ? s->sparse_off : s->len;
    const int pr = reads_pread();
    if (pr) g_win_len = 0;                     /* a fresh window per lookup */
    for (;;) {
        if (pos + 37 > rec_end) return LSM_MM_ABSENT;
        const u8 *rec = rec_at(s, pos, 37, rec_end, pr);
        if (!rec) return LSM_MM_FALLBACK;
        int c    = cmp_key(rec, key);
        u8  kind = rec[36];

        if (c == 0) {
            if (kind == 2) return LSM_MM_TOMB;
            /* PUSH: value(8) slen(2) [height(4) is_coinbase(1) if rec_v2] */
            u64 vp = pos + 37;
            u64 vlen = s->rec_v2 ? 15 : 10;
            if (vp + vlen > rec_end) return LSM_MM_FALLBACK;   /* UTX-9 */
            const u8 *v = rec_at(s, vp, vlen, rec_end, pr);
            if (!v) return LSM_MM_FALLBACK;
            u32 slen = (u32)(v[8] | (v[9] << 8));
            if (slen > SCRIPT_MAX_BYTES) return LSM_MM_FALLBACK;
            if (vp + vlen + slen > rec_end) return LSM_MM_FALLBACK;   /* UTX-9 */
            /* the script too: a window re-read may move v */
            v = rec_at(s, vp, vlen + slen, rec_end, pr);
            if (!v) return LSM_MM_FALLBACK;

            *out_value = rd64(v);
            if (s->rec_v2) {
                *out_height      = (u64)rd32(v + 10);
                *out_is_coinbase = (u64)v[14];
            } else {
                *out_height = 0;
                *out_is_coinbase = 0;
            }
            if (slen) memcpy(g_script, v + vlen, slen);
            *out_script = g_script;
            *out_slen   = slen;
            return LSM_MM_FOUND;
        }
        if (c > 0) return LSM_MM_ABSENT;   /* sorted: we are past it */

        /* advance past this record */
        if (kind != 1) { pos += 37; continue; }      /* tombstone: header only */
        u64 vp = pos + 37;
        u64 vlen = s->rec_v2 ? 15 : 10;
        if (vp + vlen > rec_end) return LSM_MM_ABSENT;   /* UTX-9 */
        const u8 *v = rec_at(s, vp, vlen, rec_end, pr);
        if (!v) return LSM_MM_FALLBACK;
        u32 slen = (u32)(v[8] | (v[9] << 8));
        pos = vp + vlen + slen;
    }
}
