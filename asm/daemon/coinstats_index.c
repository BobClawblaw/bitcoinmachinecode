/* daemon/coinstats_index.c -- the incrementally-maintained coinstats index.
 *
 * WHY: `gettxoutsetinfo` was a full O(set) walk (~6 minutes with MuHash)
 * that additionally demanded a quiesced datadir -- correct, and proven
 * byte-identical to Core at the parity capstone, but unusable as a routine
 * instrument. Core's coinstatsindex folds each connected block's coin
 * events into a running MuHash and running totals; this module does the
 * same, riding the live apply path's own coin events. The result: the RPC
 * answers instantly at any time, and the node carries a CONTINUOUS
 * cryptographic parity instrument -- our running muhash can be compared to
 * the oracle's `gettxoutsetinfo muhash <height>` at any shared height.
 *
 * TWO ACCUMULATORS, ONE ELEMENT SERIALIZER. bitcoin_muhash.asm is insert-
 * only by design (the snapshot walk never removes; no inverse machinery).
 * Removal here is Core's own trick from the other direction: keep a second
 * accumulator for removed elements and divide AT FINALIZE TIME --
 * digest = H(num * den^-1), with the inverse computed by Fermat
 * (den^(p-2), square-and-multiply over num3072_mul, ~4600 modmuls, tens of
 * milliseconds, paid only per RPC call / parity check, never per block).
 *
 * Both sides are utxo_stats_t objects fed through the PROVEN
 * utxo_stats_add (Core's exact compressed-coin serialization -- the
 * capstone's byte-identical muhash went through that code), so this module
 * never re-serializes a coin: inserts fold into the num side's stats,
 * removals into the den side's, and the reported txouts/amount/bogosize
 * are simply num.counters - den.counters.
 *
 * EVENT DISCIPLINE (why re-applied blocks cannot double-count): events fire
 * only on REAL state transitions -- a put that returns "duplicate" or a del
 * of an absent key fires nothing, which is exactly how a crash-resumed
 * block re-applies. The remaining torn window (state advanced in memory,
 * crash before the per-block persist) is detected at boot: a stored height
 * that does not match the applied height INVALIDATES the index, and it
 * re-seeds from a full walk. Persistence rides the same per-block
 * durability point as utxo_applied_height.dat (csi_commit is called from
 * persist_applied_height), tmp+fsync+rename like everything else here.
 *
 * REORGS stay incremental: the rewind path restores spent coins with full
 * fields (insert events) and deletes created coins get-first (remove
 * events), so a disconnect is just more events. The one path that
 * invalidates outright is the pre-BIP34 duplicate-coinbase overwrite --
 * unreachable at live heights, and a full replay re-seeds anyway.
 *
 * FILE (coinstats.dat): "BMCCSI1\0" | i64 height | u8 blockhash[32]
 *   | num utxo_stats_t counters (txouts,amount,bogosize: 3x u64)
 *   | den counters (3x u64) | num acc[384] | den acc[384] | sha256 of all
 *   the above. A bad checksum or magic reads as ABSENT (re-seed), never as
 *   a partially-trusted state.
 */
#include <stdio.h>
#include <time.h>
#include "log_ts.h"
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <signal.h>
#include <errno.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <sys/file.h>
#include <sys/resource.h>
#include "../rpc_node.h"   /* node_status_t: the shared fold ring (csi_ring) */
#include "../bmc_fsync.h"

typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long long u64;

extern void muhash_init(void* acc);
extern void muhash_finalize(unsigned char out[32], const void* acc);
extern void num3072_mul(void* a, const void* b);
extern void num3072_set_one(void* a);
extern void utxo_stats_init(void* st, unsigned long want_muhash, unsigned long excl_genesis);
extern void utxo_stats_add(void* st, const u8 key36[36], unsigned long value,
                           unsigned long code, const u8* script, unsigned long slen);
extern void sha256_full(unsigned char out[32], const void* data, unsigned long len);


/* ---- the fold worker (2026-09-06, UTXO_INLINE_BUILD_PERF_SCOPE.md lever 2)
 *
 * Steady state folded every coin event on the CONNECT THREAD: ~10k
 * elements x 1.66 us = ~17 ms per heavy block. Now the connect thread pushes
 * a compact record (outpoint, value, height|coinbase, script) onto the
 * MAP_SHARED sequenced ring in the status block (rpc_node.h csi_ring, a
 * sibling of ann_ring) and a FORKED fold worker drains it into the
 * accumulators -- which the worker alone owns from the fork on. The
 * per-block commit marker goes through the same ring, so the worker writes
 * coinstats.dat for height h only after folding everything pushed before
 * that marker, and then publishes h as the watermark (csi_folded_height)
 * the parent's gettxoutsetinfo gates on. MuHash is commutative, so the
 * order of records within a block is irrelevant; reorg removals (the undo
 * observer) push to the same ring in the same sequence and cancel exactly.
 *
 * ROLES BY PROCESS:
 *   connect process  g_ring_on=1: observers push; g_csi is STALE after the
 *                    fork (csi_read_live is for in-process/test use only);
 *   fold worker      g_in_worker=1: folds, persists, publishes the watermark;
 *   serve parent     g_st set pre-fork, no worker: csi_rpc_run reads the
 *                    file, gated on the watermark.
 * No status block (tests, tools) or no worker: everything stays inline,
 * exactly as before -- the negative control in test_coinstats_fold_ring.
 *
 * A LOST RECORD IS A WRONG DIGEST (unlike ann_ring's missed announcement),
 * so the producer waits for room up to a bound before it laps the worker,
 * and a lap the worker detects invalidates the index outright (counted in
 * csi_lapped; re-seeded at the next boot). */
#define CSI_K_ADD     1u
#define CSI_K_REMOVE  2u
#define CSI_K_CONT    3u   /* continuation of the previous record's script */
#define CSI_K_COMMIT  4u   /* body: i64 height */
#define CSI_K_INVAL   5u   /* body: reason (NUL-terminated) */
#define CSI_K_STOP    6u
#define CSI_K_ROW     7u   /* body: i64 height -- close the block's accounting and write its row (2026-09-08) */
#define CSI_SCRIPT_MAX 10000   /* MAX_SCRIPT_SIZE: anything longer never enters the set */

static node_status_t* g_st;              /* the pre-fork MAP_SHARED status block; NULL = inline */
static pid_t g_worker_pid;               /* connect process: the fold worker; 0 = none */
static int   g_ring_on;                  /* connect process: observers push instead of folding */
static int   g_in_worker;                /* this process IS the fold worker */
static long  g_push_wait_ms = 60000;     /* backpressure bound before the producer overruns */
static long  g_rpc_wait_ms  = 2000;      /* how long the RPC waits for the watermark */
static u64   g_push_overruns;

void csi_set_status(void* st){ g_st = (node_status_t*)st; }
int  csi_worker_pid(void){ return (int)g_worker_pid; }
int  csi_ring_on(void){ return g_ring_on; }
void csi_test_set_push_wait_ms(long ms){ g_push_wait_ms = ms; }
void csi_test_set_rpc_wait_ms(long ms){ g_rpc_wait_ms = ms; }
void csi_test_ring_pause(int on){ if (g_st) g_st->csi_pause = on; }
u64  csi_test_push_overruns(void){ return g_push_overruns; }

static void sleep_us(long us){ struct timespec ts; ts.tv_sec = us / 1000000; ts.tv_nsec = (us % 1000000) * 1000; nanosleep(&ts, 0); }
static long long mono_ms(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000; }

/* The worker is a fork of a process with threads (tx_verify's pool, the
 * mempool reload thread): stdio's lock may be held at fork time, so the
 * worker never touches stdio -- one vsnprintf + write(2) per line. */
static void csi_logf(const char* fmt, ...) __attribute__((format(printf, 1, 2)));
static void csi_logf(const char* fmt, ...){
    va_list ap; va_start(ap, fmt);
    if (!g_in_worker){ log_vfprintf_at(NULL, 0, stderr, fmt, ap); va_end(ap); return; }
    char buf[1024]; int n = vsnprintf(buf, sizeof buf, fmt, ap); va_end(ap);
    if (n < 0) return;
    if (n > (int)sizeof buf) n = (int)sizeof buf;
    (void)!write(2, buf, (size_t)n);
}

/* utxo_stats_t layout (bitcoin_utxo_stats.asm): counters at 0/8/16, the
 * 384-byte accumulator at offset 96, struct comfortably inside 512 bytes.
 * Mirrored by offset exactly as every other cross-language struct here. */
#define ST_SIZE     512
#define ST_TXOUTS   0
#define ST_AMOUNT   8
#define ST_BOGO     16
#define ST_ACC      96

typedef struct {
    u8   num[ST_SIZE] __attribute__((aligned(16)));
    u8   den[ST_SIZE] __attribute__((aligned(16)));
    long height;              /* state corresponds to the set AT this height */
    u8   blockhash[32];
    int  valid;
} csi_t;

static csi_t g_csi;

/* ---- per-height rows (coinstats_hist.dat; daemon/coinstats_hist_fmt.h) ----- */
#include "coinstats_hist_fmt.h"
static u64 st_get(const u8* st, int off);
static void num3072_inv(u8 out[384], const u8 in[384]);
static struct { u64 prevout_spent, coinbase, new_ex_cb, unsp_scripts, unsp_genesis, unsp_bip30, subsidy_sum; u32 gen; } g_acct;
static int  g_hist_baseline = 0;        /* the next persist writes a baseline row (a seed, or the first run) */
static long g_halving = 210000; static int g_mainnet = 1;
void csi_set_chain(long halving_interval, int mainnet){ if (halving_interval > 0) g_halving = halving_interval; g_mainnet = mainnet; }
static u64 subsidy_at(long h){ long k = h / g_halving; return k >= 64 ? 0 : (5000000000ULL >> k); }
u64 csi_subsidy_at(long h){ return subsidy_at(h); }
static int script_unspendable(const u8* s, unsigned long n){ return (n > 0 && s[0] == 0x6a) || n > 10000; }
static int bip30_height(long h){ return csh_bip30_unspendable(h, g_mainnet); }   /* the originals, 91,722 and 91,812 (Core's rule; coinstats_hist_fmt.h) */
int csi_bip30_unspendable(long h){ return bip30_height(h); }
/* one coin event, on whichever side folds it (inline or the worker) */
static void acct_event(int add, u64 value, u64 code, const u8* script, unsigned long slen){
    long h = (long)(code >> 1); int coinbase = (int)(code & 1);
    if (!add){ g_acct.prevout_spent += value; return; }
    if (script_unspendable(script, slen)){ g_acct.unsp_scripts += value; return; }
    if (coinbase){ if (!bip30_height(h)) g_acct.coinbase += value; }   /* a BIP30 duplicate's outputs are the subsidy, counted as bip30 at commit */
    else g_acct.new_ex_cb += value;
}
static int g_hist_fd = -1;
static int hist_open(void){
    if (g_hist_fd >= 0) return 1;
    g_hist_fd = open(CSH_FILE, O_RDWR | O_CREAT, 0644); if (g_hist_fd < 0) return 0;
    csh_header_t hd; memset(&hd, 0, sizeof hd);
    if (pread(g_hist_fd, &hd, sizeof hd, 0) != (ssize_t)sizeof hd || hd.magic != CSH_MAGIC || hd.rec != CSH_REC){
        memset(&hd, 0, sizeof hd); hd.magic = CSH_MAGIC; hd.version = 1; hd.rec = CSH_REC; hd.gen = 0; hd.first_height = -1; hd.last_height = -1;
        if (pwrite(g_hist_fd, &hd, sizeof hd, 0) != (ssize_t)sizeof hd) return 0;
    }
    return 1;
}
static int row_ok(long h, const csh_row_t* row){
    if (row->tag != CSH_ROW_TAG || row->height != h) return 0;
    u8 want[32]; sha256_full(want, row, sizeof *row - 32);
    return memcmp(want, row->sum, 32) == 0;
}
static int tail_read_row(long h, csh_row_t* row){
    if (h < 0 || !hist_open()) return 0;
    if (pread(g_hist_fd, row, sizeof *row, CSH_HDR + (off_t)h * CSH_REC) != (ssize_t)sizeof *row) return 0;
    return row_ok(h, row);
}
/* ---- the base (coinstats_hist_base.dat, the builder's rows 0..to_height) ----
 * Opened lazily in whichever process reads (the RPC parent, the fold worker);
 * usable only when its header says complete. Every row is checked as it is
 * read, so a torn row is "no record", never a wrong answer. The full check
 * (every row, the header's hash, the seam with the tail) is csi_hist_check
 * below; a base that fails it is QUARANTINED by rename, so every process sees
 * it gone and the repair rebuilds it. */
static int g_base_fd = -1; static csh_base_header_t g_base_hd;
static void base_close(void);
static int base_open(void){
    if (g_base_fd >= 0){
        /* the builder and the quarantine replace the file by rename: a cached
         * descriptor would keep answering from the old inode */
        struct stat a, b;
        if (fstat(g_base_fd, &a) == 0 && stat(CSH_BASE_FILE, &b) == 0 && a.st_ino == b.st_ino && a.st_dev == b.st_dev) return 1;
        base_close();
    }
    int fd = open(CSH_BASE_FILE, O_RDONLY); if (fd < 0) return 0;
    csh_base_header_t hd;
    if (pread(fd, &hd, sizeof hd, 0) != (ssize_t)sizeof hd || hd.magic != CSH_BASE_MAGIC || hd.rec != CSH_REC || !hd.complete || hd.to_height < 0 || hd.n_rows != hd.to_height + 1){ close(fd); return 0; }
    g_base_fd = fd; g_base_hd = hd; return 1;
}
static void base_close(void){ if (g_base_fd >= 0) close(g_base_fd); g_base_fd = -1; }
static int base_read_row(long h, csh_row_t* row){
    if (h < 0 || !base_open() || h > g_base_hd.to_height) return 0;
    if (pread(g_base_fd, row, sizeof *row, CSH_HDR + (off_t)h * CSH_REC) != (ssize_t)sizeof *row) return 0;
    return row_ok(h, row);
}
long csi_hist_base_to(void){ return base_open() ? (long)g_base_hd.to_height : -1; }
/* the row for h: the base for every height it covers (an independent, whole
 * computation from the archive), the tail above it */
static int hist_read_row(long h, csh_row_t* row){
    if (base_open() && h <= g_base_hd.to_height) return base_read_row(h, row);
    return tail_read_row(h, row);
}
static void hist_write_row(long h){
    if (!hist_open()) return;
    csh_row_t row; memset(&row, 0, sizeof row);
    row.tag = CSH_ROW_TAG; row.gen = g_acct.gen; row.height = h;
    row.txouts = st_get(g_csi.num, ST_TXOUTS) - st_get(g_csi.den, ST_TXOUTS);
    row.amount = st_get(g_csi.num, ST_AMOUNT) - st_get(g_csi.den, ST_AMOUNT);
    row.bogo   = st_get(g_csi.num, ST_BOGO)   - st_get(g_csi.den, ST_BOGO);
    row.prevout_spent = g_acct.prevout_spent; row.coinbase = g_acct.coinbase; row.new_ex_cb = g_acct.new_ex_cb;
    row.unsp_scripts = g_acct.unsp_scripts; row.unsp_genesis = g_acct.unsp_genesis; row.unsp_bip30 = g_acct.unsp_bip30; row.subsidy_sum = g_acct.subsidy_sum;
    memcpy(row.num_acc, g_csi.num + ST_ACC, CSH_ACC); memcpy(row.den_acc, g_csi.den + ST_ACC, CSH_ACC);
    sha256_full(row.sum, &row, sizeof row - 32);
    if (pwrite(g_hist_fd, &row, sizeof row, CSH_HDR + (off_t)h * CSH_REC) != (ssize_t)sizeof row) return;
    csh_header_t hd; if (pread(g_hist_fd, &hd, sizeof hd, 0) != (ssize_t)sizeof hd) return;
    if (hd.first_height < 0 || (g_hist_baseline && h < hd.first_height)) hd.first_height = h;   /* the history build may already cover lower heights */
    hd.last_height = h; hd.gen = g_acct.gen;
    if (pwrite(g_hist_fd, &hd, sizeof hd, 0) != (ssize_t)sizeof hd) return;
}
/* the per-block close: the subsidy, genesis/BIP30, then the row. Called once
 * per committed height by csi_persist, in the process that folds. */
static void csi_hist_commit(long h){
    if (g_hist_baseline){ memset(&g_acct, 0, sizeof g_acct); csh_header_t hd; if (hist_open() && pread(g_hist_fd, &hd, sizeof hd, 0) == (ssize_t)sizeof hd) g_acct.gen = hd.gen + 1; else g_acct.gen = 1;
        hist_write_row(h); g_hist_baseline = 0; return; }
    u64 sub = subsidy_at(h); g_acct.subsidy_sum += sub;
    if (h == 0) g_acct.unsp_genesis += sub;
    if (bip30_height(h)) g_acct.unsp_bip30 += sub;
    hist_write_row(h);
}
/* adopt: the persisted state at h continues its generation when row h exists */
static void csi_hist_adopt(long h){
    csh_row_t row;
    if (hist_read_row(h, &row)){
        g_acct.prevout_spent = row.prevout_spent; g_acct.coinbase = row.coinbase; g_acct.new_ex_cb = row.new_ex_cb;
        g_acct.unsp_scripts = row.unsp_scripts; g_acct.unsp_genesis = row.unsp_genesis; g_acct.unsp_bip30 = row.unsp_bip30; g_acct.subsidy_sum = row.subsidy_sum; g_acct.gen = row.gen;
        return;
    }
    g_hist_baseline = 1;   /* no row for the adopted height (first run with rows): the next commit is a baseline */
}
void csi_hist_mark_baseline(void){ g_hist_baseline = 1; }
static long tail_first(void){ csh_header_t hd; if (!hist_open() || pread(g_hist_fd, &hd, sizeof hd, 0) != (ssize_t)sizeof hd) return -1; return (long)hd.first_height; }
static long tail_last(void){ csh_header_t hd; if (!hist_open() || pread(g_hist_fd, &hd, sizeof hd, 0) != (ssize_t)sizeof hd) return -1; return (long)hd.last_height; }
long csi_hist_first(void){ if (base_open()) return 0; return tail_first(); }
long csi_hist_last(void){ long l = tail_last(), b = csi_hist_base_to(); return l > b ? l : b; }
/* the RPC's read: 1 = ok; 0 = no row at h; -1 = a baseline row (no predecessor in its generation) */
int csi_hist_query(long h, int want_digest, csi_hist_out_t* o){
    csh_row_t cur, prev; memset(o, 0, sizeof *o);
    if (!hist_read_row(h, &cur)) return 0;
    o->height = h; o->gen = cur.gen; o->txouts = cur.txouts; o->amount = cur.amount; o->bogo = cur.bogo; o->subsidy = subsidy_at(h);
    if (want_digest){
        static u8 inv[384] __attribute__((aligned(16))); static u8 tmp[384] __attribute__((aligned(16)));
        num3072_inv(inv, cur.den_acc); memcpy(tmp, cur.num_acc, 384); num3072_mul(tmp, inv); muhash_finalize(o->digest, tmp); o->digest_valid = 1;
    }
    if (h == 0){ o->d_genesis = o->subsidy; o->d_unclaimed = 0; return 1; }
    /* the predecessor from the same file as cur: a tail row above the base
     * pairs with the tail's own previous row (same generation), never with the
     * base's copy of that height (generation 0), so the one height right above
     * the base keeps its block_info (2026-09-08) */
    int from_base = base_open() && h <= g_base_hd.to_height;
    int have_prev = from_base ? base_read_row(h - 1, &prev) : (tail_read_row(h - 1, &prev) || base_read_row(h - 1, &prev));
    if (!have_prev || prev.gen != cur.gen) return -1;
    o->d_prevout = cur.prevout_spent - prev.prevout_spent; o->d_coinbase = cur.coinbase - prev.coinbase; o->d_new_ex_cb = cur.new_ex_cb - prev.new_ex_cb;
    o->d_scripts = cur.unsp_scripts - prev.unsp_scripts; o->d_genesis = cur.unsp_genesis - prev.unsp_genesis; o->d_bip30 = cur.unsp_bip30 - prev.unsp_bip30;
    o->d_unclaimed = o->subsidy + o->d_prevout - o->d_new_ex_cb - o->d_coinbase - o->d_genesis - o->d_bip30 - o->d_scripts;
    return 1;
}
/* ---- the history's health (2026-09-08) ---------------------------------------
 * "Broken" is one of: no base; a base whose header is not complete or whose
 * rows do not hash to the header's sum; a base that disagrees with the live
 * tail where both have a row (the seam: the set's counters and the MuHash
 * digest at the tail's first height, two independent computations). A base
 * that fails is renamed to <name>.broken-<epoch> so every process sees it
 * absent, and the repair below rebuilds it from the archive. */
static char g_hist_why[200];
static int  g_hist_state;        /* 0 unchecked, 1 ok, -1 absent, -2 broken (last check in THIS process) */
const char* csi_hist_why(void){ return g_hist_why; }
int csi_hist_state(void){ return g_hist_state; }
static void row_digest(const csh_row_t* r, u8 out[32]){
    static u8 inv[384] __attribute__((aligned(16))); static u8 tmp[384] __attribute__((aligned(16)));
    num3072_inv(inv, r->den_acc); memcpy(tmp, r->num_acc, 384); num3072_mul(tmp, inv); muhash_finalize(out, tmp);
}
int csi_hist_check(int full, char* why, unsigned long why_cap){
    char buf[200]; buf[0] = 0;
    base_close();
    int r = 1;
    if (!base_open()){
        struct stat st;
        if (stat(CSH_BASE_FILE, &st) != 0){ snprintf(buf, sizeof buf, "no history base (%s absent)", CSH_BASE_FILE); r = -1; }
        else { snprintf(buf, sizeof buf, "history base header rejected (magic/complete/rows)"); r = 0; }
    }
    if (r == 1 && full){
        long n = (long)g_base_hd.n_rows; u8* sums = malloc((size_t)n * 32); csh_row_t row;
        if (!sums){ snprintf(buf, sizeof buf, "check: out of memory"); r = 0; }
        else {
            for (long h = 0; h < n; h++){
                if (pread(g_base_fd, &row, sizeof row, CSH_HDR + (off_t)h * CSH_REC) != (ssize_t)sizeof row || !row_ok(h, &row)){
                    snprintf(buf, sizeof buf, "history base row %ld is torn or missing (of %ld)", h, n); r = 0; break; }
                memcpy(sums + (size_t)h * 32, row.sum, 32);
            }
            if (r == 1){ u8 want[32]; sha256_full(want, sums, n * 32);
                if (memcmp(want, g_base_hd.sum, 32)){ snprintf(buf, sizeof buf, "history base rows do not hash to the header's sum"); r = 0; } }
            free(sums);
        }
    }
    if (r == 1){
        /* the seam: the tail's first row, when the base covers it */
        long tf = tail_first();
        if (tf >= 0 && tf <= g_base_hd.to_height){
            csh_row_t a, b;
            if (base_read_row(tf, &a) && tail_read_row(tf, &b)){
                u8 da[32], db[32]; row_digest(&a, da); row_digest(&b, db);
                if (a.txouts != b.txouts || a.amount != b.amount || a.bogo != b.bogo || memcmp(da, db, 32)){
                    snprintf(buf, sizeof buf, "history base disagrees with the live index at height %ld (txouts %llu vs %llu, amount %llu vs %llu%s)",
                             tf, (unsigned long long)a.txouts, (unsigned long long)b.txouts, (unsigned long long)a.amount, (unsigned long long)b.amount,
                             memcmp(da, db, 32) ? ", digests differ" : ""); r = 0; }
            }
        }
    }
    if (r == 0){
        char q[128]; snprintf(q, sizeof q, "%s.broken-%lld", CSH_BASE_FILE, (long long)time(NULL));
        base_close();
        if (rename(CSH_BASE_FILE, q) == 0) fprintf(stderr, "[coinstats] %s -- quarantined as %s; the repair rebuilds it\n", buf, q);
        else fprintf(stderr, "[coinstats] %s -- could not quarantine it (%s)\n", buf, strerror(errno));
        r = -1;   /* absent now */
    }
    if (r == 1 && !buf[0]) snprintf(buf, sizeof buf, "history base complete to %ld", (long)g_base_hd.to_height);
    g_hist_state = r == 1 ? 1 : r == -1 ? -1 : -2;
    snprintf(g_hist_why, sizeof g_hist_why, "%s", buf);
    if (why && why_cap) snprintf(why, why_cap, "%s", buf);
    return r;
}
/* 2026-10-04: the base is redundant when the tail itself starts at genesis.
 * A node that synced from block 0 folded every block and wrote rows 0..tip
 * (one generation: no re-seed in between), the same numbers the builder
 * would spend ~39 min recomputing from the archive. full = check every row's
 * hash and generation (once per boot, after the download); otherwise only
 * the header and the first and last rows. 1 = the tail is the history. */
static int tail_from_genesis(int full){
    csh_header_t hd; csh_row_t row, end;
    if (!hist_open() || pread(g_hist_fd, &hd, sizeof hd, 0) != (ssize_t)sizeof hd) return 0;
    if (hd.first_height != 0 || hd.last_height < 0) return 0;
    long last = (long)hd.last_height;
    if (!tail_read_row(0, &row) || !tail_read_row(last, &end) || end.gen != row.gen){
        if (full) fprintf(stderr, "[coinstats] the live index's rows start at genesis but row 0 or row %ld is unusable -- the base is rebuilt\n", last);
        return 0;
    }
    if (full) for (long h = 1; h < last; h++){
        csh_row_t r;
        if (!tail_read_row(h, &r) || r.gen != row.gen){
            fprintf(stderr, "[coinstats] the live index's rows start at genesis but row %ld is %s -- the base is rebuilt\n", h, tail_read_row(h, &r) ? "from a later re-seed" : "torn or missing");
            return 0;
        }
    }
    snprintf(g_hist_why, sizeof g_hist_why, "history from the live index, rows 0..%ld written since genesis (no base needed)", last);
    g_hist_state = 1;
    return 1;
}

/* ---- the repair: the builder as a supervised child ----------------------------
 * Runs in the process that folds (the download worker): once a heartbeat it
 * checks the base (the header every time, every row the first time) and, when
 * the base is absent, spawns daemon/bmc_build_coinstats_hist beside the
 * daemon's own executable, niced, with the archive's chain name in the
 * environment. Never during initial block download (the archive is still
 * moving), never while another builder holds csh_tmp/lock (one that outlived
 * a restart finishes on its own and is adopted here), at most
 * CSI_REPAIR_MAX_ATTEMPTS per boot with CSI_REPAIR_BACKOFF_S between them.
 * Completion is the file, not the exit status: SIGCHLD is ignored in the
 * worker (children auto-reap), so a vanished pid means "look at the base". */
#define CSI_REPAIR_MAX_ATTEMPTS 3
#define CSI_REPAIR_BACKOFF_S    (6 * 3600)
static struct {
    int enabled, workers, configured, checked_full;
    int tail_verdict;   /* the tail-from-genesis check: 0 not yet, 1 passed its full scan, -1 failed */
    char builder[512], chaindir[512], chain[16];
    pid_t pid; long long started, next_allowed; int attempts; long to;
    int state;   /* CSI_REPAIR_* */
} g_rep;
enum { CSI_REPAIR_IDLE = 0, CSI_REPAIR_OK = 1, CSI_REPAIR_RUNNING = 2, CSI_REPAIR_WAIT_LOCK = 3, CSI_REPAIR_BACKOFF = 4, CSI_REPAIR_DISABLED = 5, CSI_REPAIR_IBD = 6, CSI_REPAIR_GAVE_UP = 7, CSI_REPAIR_NO_BUILDER = 8 };
void csi_hist_repair_configure(const char* builder, const char* chaindir, const char* chain, int workers, int enabled){
    memset(&g_rep, 0, sizeof g_rep);
    snprintf(g_rep.builder, sizeof g_rep.builder, "%s", builder ? builder : "");
    snprintf(g_rep.chaindir, sizeof g_rep.chaindir, "%s", chaindir ? chaindir : ".");
    snprintf(g_rep.chain, sizeof g_rep.chain, "%s", chain ? chain : "main");
    g_rep.workers = workers; g_rep.enabled = enabled; g_rep.configured = 1; g_rep.pid = -1;
}
int csi_hist_repair_state(void){ return g_rep.state; }
pid_t csi_hist_repair_pid(void){ return g_rep.pid; }
static int auto_workers(void){
    long n = sysconf(_SC_NPROCESSORS_ONLN); if (n < 1) n = 1;
    long w = n / 4; if (w < 2) w = 2; if (w > 8) w = 8; return (int)w;
}
static int lock_is_held(void){
    char b[600]; snprintf(b, sizeof b, "%s/" CSH_TMPDIR "/lock", g_rep.chaindir);
    int fd = open(b, O_RDONLY); if (fd < 0) return 0;
    int held = flock(fd, LOCK_EX | LOCK_NB) != 0; if (!held) flock(fd, LOCK_UN);
    close(fd); return held;
}
static int child_gone(pid_t pid){
    int st = 0; pid_t w = waitpid(pid, &st, WNOHANG);
    if (w == pid) return 1;                              /* reaped here (SIGCHLD not ignored: tests) */
    if (w < 0 && errno == ECHILD) return kill(pid, 0) != 0 && errno == ESRCH;   /* auto-reaped: the pid is simply gone */
    return 0;
}
static void repair_spawn(long to, long long now){
    int W = g_rep.workers > 0 ? g_rep.workers : auto_workers();
    char to_s[32], w_s[16]; snprintf(to_s, sizeof to_s, "%ld", to); snprintf(w_s, sizeof w_s, "%d", W);
    pid_t pid = fork();
    if (pid < 0){ fprintf(stderr, "[coinstats] repair: fork failed (%s)\n", strerror(errno)); return; }
    if (pid == 0){
        setpriority(PRIO_PROCESS, 0, 10);                 /* best-effort I/O follows the nice value */
        setenv("BMC_CHAIN", g_rep.chain, 1);
        /* HST-4 (audit 2026-10-23): the builder is a separate program that
         * opens what it needs by path; it inherited every descriptor of the
         * worker (store files, peer sockets, the datadir .lock), and held
         * the lock for as long as it ran. Closed here as notify.c does. */
        { long maxfd = sysconf(_SC_OPEN_MAX); if (maxfd < 0 || maxfd > 65536) maxfd = 65536;
#ifdef SYS_close_range
          if (syscall(SYS_close_range, 3U, ~0U, 0U) != 0)
#endif
              for (long fd = 3; fd < maxfd; fd++) close((int)fd); }   /* Darwin: no close_range, the loop is the whole path (osx port) */
        execl(g_rep.builder, "bmc_build_coinstats_hist", g_rep.chaindir, to_s, w_s, (char*)0);
        fprintf(stderr, "[coinstats] repair: exec %s failed (%s)\n", g_rep.builder, strerror(errno));
        _exit(127);
    }
    g_rep.pid = pid; g_rep.started = now; g_rep.to = to; g_rep.attempts++; g_rep.state = CSI_REPAIR_RUNNING;
    fprintf(stderr, "[coinstats] repair: history base %s -- building rows 0..%ld with %d worker(s) (pid %d, attempt %d of %d; %s)\n",
            g_hist_state == -1 ? "absent" : "broken", to, W, (int)pid, g_rep.attempts, CSI_REPAIR_MAX_ATTEMPTS, g_rep.builder);
}
/* one tick; returns the state. applied = the height the base should reach (the
 * engine's applied height, or the archive tip without an engine). */
static int repair_tick_inner(long applied, int in_ibd, long long now);
static void status_publish(void);
int csi_hist_repair_tick(long applied, int in_ibd, long long now){
    int r = repair_tick_inner(applied, in_ibd, now);
    if (g_rep.configured) status_publish();
    return r;
}
static int repair_tick_inner(long applied, int in_ibd, long long now){
    if (!g_rep.configured) return CSI_REPAIR_IDLE;
    if (g_rep.state == CSI_REPAIR_RUNNING){
        if (!child_gone(g_rep.pid)) return CSI_REPAIR_RUNNING;
        long long secs = now - g_rep.started; pid_t was = g_rep.pid; g_rep.pid = -1;
        int r = csi_hist_check(1, 0, 0);
        if (r == 1){ g_rep.state = CSI_REPAIR_OK; fprintf(stderr, "[coinstats] repair: history base rebuilt, rows 0..%ld verified (pid %d, %llds)\n", csi_hist_base_to(), (int)was, secs); return g_rep.state; }
        g_rep.next_allowed = now + CSI_REPAIR_BACKOFF_S;
        g_rep.state = g_rep.attempts >= CSI_REPAIR_MAX_ATTEMPTS ? CSI_REPAIR_GAVE_UP : CSI_REPAIR_BACKOFF;
        fprintf(stderr, "[coinstats] repair: builder pid %d ended after %llds without a usable base (%s); %s\n", (int)was, secs, g_hist_why,
                g_rep.state == CSI_REPAIR_GAVE_UP ? "no more attempts this boot" : "next attempt in 6 h");
        return g_rep.state;
    }
    int r = csi_hist_check(!g_rep.checked_full, 0, 0); g_rep.checked_full = 1;
    if (r == 1){ if (g_rep.state != CSI_REPAIR_OK) fprintf(stderr, "[coinstats] %s\n", g_hist_why); g_rep.state = CSI_REPAIR_OK; return g_rep.state; }
    /* no base, but the live index wrote every row from genesis (a node that
     * synced from block 0): those rows ARE the history, so there is nothing
     * to rebuild. Judged once the download is over, when the rows are final. */
    if (!in_ibd && g_rep.tail_verdict >= 0){
        int ok = tail_from_genesis(g_rep.tail_verdict == 0); g_rep.tail_verdict = ok ? 1 : -1;   /* a failed verdict is not rescanned this boot */
        if (ok){ if (g_rep.state != CSI_REPAIR_OK) fprintf(stderr, "[coinstats] %s\n", g_hist_why); g_rep.state = CSI_REPAIR_OK; return g_rep.state; }
    }
    if (!g_rep.enabled){ g_rep.state = CSI_REPAIR_DISABLED; return g_rep.state; }
    if (g_rep.attempts >= CSI_REPAIR_MAX_ATTEMPTS){ g_rep.state = CSI_REPAIR_GAVE_UP; return g_rep.state; }
    if (now < g_rep.next_allowed){ g_rep.state = CSI_REPAIR_BACKOFF; return g_rep.state; }
    if (in_ibd){ g_rep.state = CSI_REPAIR_IBD; return g_rep.state; }
    if (lock_is_held()){ if (g_rep.state != CSI_REPAIR_WAIT_LOCK) fprintf(stderr, "[coinstats] repair: another builder holds " CSH_TMPDIR "/lock -- waiting for it\n"); g_rep.state = CSI_REPAIR_WAIT_LOCK; return g_rep.state; }
    if (!g_rep.builder[0] || access(g_rep.builder, X_OK) != 0){ if (g_rep.state != CSI_REPAIR_NO_BUILDER) fprintf(stderr, "[coinstats] repair: builder %s not executable -- cannot rebuild the history base\n", g_rep.builder); g_rep.state = CSI_REPAIR_NO_BUILDER; return g_rep.state; }
    if (applied < 0){ g_rep.state = CSI_REPAIR_IDLE; return g_rep.state; }
    repair_spawn(applied, now);
    return g_rep.state;
}
/* one line for the RPC's refusal and the log. The supervisor runs in the fold
 * worker; the RPC answers from the parent, so the worker writes the line to
 * coinstats_hist.status on every tick and an unconfigured process reads it. */
#define CSH_STATUS_FILE "coinstats_hist.status"
static const char* status_line(void);
const char* csi_hist_status(void){
    static char s[320];
    if (g_rep.configured) return status_line();
    FILE* f = fopen(CSH_STATUS_FILE, "r");
    if (f){ if (fgets(s, sizeof s, f)){ size_t n = strlen(s); while (n && (s[n-1] == '\n' || s[n-1] == '\r')) s[--n] = 0; fclose(f); if (s[0]) return s; } fclose(f); }
    return status_line();
}
static void status_publish(void){
    char tmp[64]; snprintf(tmp, sizeof tmp, CSH_STATUS_FILE ".tmp");
    FILE* f = fopen(tmp, "w"); if (!f) return;
    fputs(status_line(), f); fputc('\n', f);   /* fputs, not fprintf: log_ts.h stamps every fprintf with the log time */
    fclose(f); rename(tmp, CSH_STATUS_FILE);
}
static const char* status_line(void){
    static char s[320];
    switch (g_rep.state){
    case CSI_REPAIR_RUNNING:   snprintf(s, sizeof s, "the history base is being rebuilt (builder pid %d, rows 0..%ld, attempt %d)", (int)g_rep.pid, g_rep.to, g_rep.attempts); break;
    case CSI_REPAIR_WAIT_LOCK: snprintf(s, sizeof s, "a history builder is running outside this process; its base is adopted when it finishes"); break;
    case CSI_REPAIR_BACKOFF:   snprintf(s, sizeof s, "%s; the rebuild failed %d time(s), next attempt in %llds", g_hist_why, g_rep.attempts, (long long)(g_rep.next_allowed - time(NULL))); break;
    case CSI_REPAIR_GAVE_UP:   snprintf(s, sizeof s, "%s; %d rebuilds failed this boot, restart to retry", g_hist_why, g_rep.attempts); break;
    case CSI_REPAIR_DISABLED:  snprintf(s, sizeof s, "%s; bmc.coinstatshistrepair=0, run daemon/bmc_build_coinstats_hist by hand", g_hist_why); break;
    case CSI_REPAIR_IBD:       snprintf(s, sizeof s, "%s; the rebuild waits for initial block download to finish", g_hist_why); break;
    case CSI_REPAIR_NO_BUILDER: snprintf(s, sizeof s, "%s; the builder binary is missing beside the daemon", g_hist_why); break;
    case CSI_REPAIR_OK:        snprintf(s, sizeof s, "%s", g_hist_why); break;
    default:                   snprintf(s, sizeof s, "%s", g_hist_why[0] ? g_hist_why : "the history base has not been checked yet"); break;
    }
    return s;
}

/* (2026-09-06 to 2026-09-10 the index was DEFERRED while the connect loop
 * was bulk-sized and seeded from one walk at the downshift; that predates
 * the fold worker, which takes the per-coin cost off the connect thread in
 * every mode. Removed: the index folds per block from block 0, like Core's
 * coinstatsindex, and the history rows exist for every height.) */
/* Every element folded into either accumulator, by this process, from any
 * path (observer or seed walk). Test instrument: the bulk-mode property is
 * that this stays 0 across the whole catch-up and equals the set size after
 * the seed. */
static u64 g_csi_folds;
u64 csi_test_fold_count(void){ return g_csi_folds; }
#define CSI_FILE "coinstats.dat"
#define CSI_MAGIC "BMCCSI1"

static u64 st_get(const u8* st, int off){ u64 v; memcpy(&v, st+off, 8); return v; }

/* den^{-1} mod p by safegcd (daemon/num3072_inv.c, Core's Num3072::GetInverse
 * step for step): ~30 us. Until 2026-09-28 this was den^(p-2) by
 * square-and-multiply over MUHASH_P_MINUS_2 -- 3,072 squarings and 3,070
 * multiplies, 1.8 ms, 66x Core's finalize -- paid on every gettxoutsetinfo
 * call and parity check. A denominator is never 0 mod p (it starts at 1 and
 * only ever multiplies in non-zero elements), so the 0 return is unreachable;
 * it leaves out untouched, and the digest computed from it would be wrong
 * rather than a crash. */
extern int num3072_inv_var(u8 out[384], const u8 in[384]);
static void num3072_inv(u8 out[384], const u8 in[384]){
    if (!num3072_inv_var(out, in)) memset(out, 0, 384);   /* unreachable: den != 0 */
}

static int csi_worker_dead(void);
static int ring_push(unsigned kind, const u8* key36, u64 value, u64 code,
                     const u8* script, unsigned long slen, const void* raw, unsigned rawlen);

/* this process's own state: drop it and the file */
static void csi_invalidate_local(const char* why){
    if (g_csi.valid)
        csi_logf("[coinstats] index INVALIDATED (%s) -- will re-seed\n", why ? why : "?");
    g_csi.valid = 0;
    unlink(CSI_FILE);
}

void csi_invalidate(const char* why){
    if (g_ring_on && g_worker_pid && !csi_worker_dead()){
        /* The worker owns the accumulators and the file: tell it, IN
         * SEQUENCE after any commit marker already pushed, and stop feeding.
         * Unlinking here would race the worker's tmp+rename of an earlier
         * marker and resurrect the file. */
        if (g_csi.valid){
            csi_logf("[coinstats] index INVALIDATED (%s) -- will re-seed\n", why ? why : "?");
            const char* r = why ? why : "?";
            ring_push(CSI_K_INVAL, 0, 0, 0, 0, 0, r, (unsigned)strlen(r) + 1);
        }
        g_csi.valid = 0;
        return;
    }
    csi_invalidate_local(why);
}

int csi_valid(void){ return g_csi.valid; }
long csi_height(void){ return g_csi.valid ? g_csi.height : -1; }

/* one coin entered the live set */
void csi_on_add(const u8 txid[32], u32 index, u64 value, u64 height, u64 coinbase,
                const u8* script, unsigned long slen){
    if (!g_csi.valid) return;
    u8 key[36]; memcpy(key, txid, 32);
    for (int i = 0; i < 4; i++) key[32+i] = (u8)(index >> (8*i));
    if (g_ring_on){
        if (ring_push(CSI_K_ADD, key, value, (height << 1) | coinbase, script, slen, 0, 0) < 0)
            csi_invalidate("fold worker gone");
        return;
    }
    utxo_stats_add(g_csi.num, key, value, (height << 1) | coinbase, script, slen);
    acct_event(1, value, (height << 1) | coinbase, script, slen);
    g_csi_folds++;
}

/* one coin left the live set (spend, or a disconnected block's creation) */
void csi_on_remove(const u8 txid[32], u32 index, u64 value, u64 height, u64 coinbase,
                   const u8* script, unsigned long slen){
    if (!g_csi.valid) return;
    u8 key[36]; memcpy(key, txid, 32);
    for (int i = 0; i < 4; i++) key[32+i] = (u8)(index >> (8*i));
    if (g_ring_on){
        if (ring_push(CSI_K_REMOVE, key, value, (height << 1) | coinbase, script, slen, 0, 0) < 0)
            csi_invalidate("fold worker gone");
        return;
    }
    utxo_stats_add(g_csi.den, key, value, (height << 1) | coinbase, script, slen);
    acct_event(0, value, (height << 1) | coinbase, script, slen);
    g_csi_folds++;
}

/* ---- persistence --------------------------------------------------------- */
#define CSI_BODY (8 + 8 + 32 + 6*8 + 384 + 384)

static long csi_serialize(u8* buf){
    u8* p = buf;
    memcpy(p, CSI_MAGIC, 8); p += 8;
    memcpy(p, &g_csi.height, 8); p += 8;
    memcpy(p, g_csi.blockhash, 32); p += 32;
    u64 v;
    v = st_get(g_csi.num, ST_TXOUTS); memcpy(p, &v, 8); p += 8;
    v = st_get(g_csi.num, ST_AMOUNT); memcpy(p, &v, 8); p += 8;
    v = st_get(g_csi.num, ST_BOGO);   memcpy(p, &v, 8); p += 8;
    v = st_get(g_csi.den, ST_TXOUTS); memcpy(p, &v, 8); p += 8;
    v = st_get(g_csi.den, ST_AMOUNT); memcpy(p, &v, 8); p += 8;
    v = st_get(g_csi.den, ST_BOGO);   memcpy(p, &v, 8); p += 8;
    memcpy(p, g_csi.num + ST_ACC, 384); p += 384;
    memcpy(p, g_csi.den + ST_ACC, 384); p += 384;
    return p - buf;
}

/* Persist the state for `height`/`blockhash`. Called from the same per-block
 * durability point as utxo_applied_height.dat. Failure invalidates rather
 * than lying about coverage. */
static void csi_persist(long height){
    if (!g_csi.valid) return;
    g_csi.height = height;
    memset(g_csi.blockhash, 0, 32);   /* the RPC resolves height->hash itself */
    static u8 buf[CSI_BODY + 32];
    long n = csi_serialize(buf);
    sha256_full(buf + n, buf, (unsigned long)n);
    int fd = open(CSI_FILE ".tmp", O_WRONLY|O_CREAT|O_TRUNC, 0644);
    if (fd < 0){ csi_invalidate_local("persist open failed"); return; }
    if (write(fd, buf, (size_t)(n + 32)) != n + 32 || bmc_fsync_durable(fd) != 0){
        close(fd); csi_invalidate_local("persist write failed"); return;
    }
    close(fd);
    if (rename(CSI_FILE ".tmp", CSI_FILE) != 0) csi_invalidate_local("persist rename failed");
    else (void)bmc_fsync_dir(".");
}
/* every applied block, after its coin events (utxo_live's apply_block_at):
 * close the block's accounting and write its row. Through the ring when the
 * worker folds (it holds the accumulators), inline otherwise. A durability
 * commit (csi_commit) may come once per batch; rows come once per block. */
void csi_on_block(long height){
    if (!g_csi.valid) return;
    if (g_ring_on){
        long long h = height;
        if (ring_push(CSI_K_ROW, 0, 0, 0, 0, 0, &h, 8) < 0) csi_invalidate("fold worker gone");
        return;
    }
    csi_hist_commit(height);
}
void csi_commit(long height){
    if (!g_csi.valid) return;
    if (g_ring_on){
        /* a marker in sequence: the worker persists when it gets there and
         * then publishes the watermark; csi_pushed_height is what the RPC
         * compares that watermark against */
        long long h = height;
        if (ring_push(CSI_K_COMMIT, 0, 0, 0, 0, 0, &h, 8) < 0){ csi_invalidate("fold worker gone"); return; }
        g_st->csi_pushed_height = h;
        return;
    }
    csi_persist(height);
}

/* Load persisted state; returns the stored height, or -1 when absent/bad.
 * Counters land in the stats structs so the running arithmetic continues
 * exactly where it stopped. */
static long csi_load(void){
    int fd = open(CSI_FILE, O_RDONLY);
    if (fd < 0) return -1;
    static u8 buf[CSI_BODY + 32];
    long r = read(fd, buf, sizeof buf);
    close(fd);
    if (r != CSI_BODY + 32) return -1;
    u8 want[32];
    sha256_full(want, buf, CSI_BODY);
    if (memcmp(want, buf + CSI_BODY, 32) != 0) return -1;
    if (memcmp(buf, CSI_MAGIC, 8) != 0) return -1;
    const u8* p = buf + 8;
    long h; memcpy(&h, p, 8); p += 8;
    memcpy(g_csi.blockhash, p, 32); p += 32;
    utxo_stats_init(g_csi.num, 1 /* muhash */, 0 /* no genesis exclusion: live set */);
    utxo_stats_init(g_csi.den, 1, 0);
    memcpy(g_csi.num + ST_TXOUTS, p, 8); p += 8;
    memcpy(g_csi.num + ST_AMOUNT, p, 8); p += 8;
    memcpy(g_csi.num + ST_BOGO,   p, 8); p += 8;
    memcpy(g_csi.den + ST_TXOUTS, p, 8); p += 8;
    memcpy(g_csi.den + ST_AMOUNT, p, 8); p += 8;
    memcpy(g_csi.den + ST_BOGO,   p, 8); p += 8;
    memcpy(g_csi.num + ST_ACC, p, 384); p += 384;
    memcpy(g_csi.den + ST_ACC, p, 384); p += 384;
    g_csi.height = h;
    return h;
}

/* ---- seed ---------------------------------------------------------------- */
/* Seed by FULL WALK of the live set (the parity tool's own machinery: the
 * walk cb IS utxo_stats_add). Only correct on a quiesced set -- the caller
 * (worker boot, before catch-up starts) guarantees that. Minutes with
 * MuHash; paid only when no valid persisted state exists. */
extern long utxo_lsm_walk(void* lst, void* u, void* cb, void* ctx);

/* progress wrapper for the seed walk (2026-09-01, "coinstats not showing any
 * updates for a long time"): a full mainnet walk folds ~166M coins into the
 * muhash over several minutes -- say so every 20M. */
static struct { void* st; long n, next, total; time_t t0; } g_csi_walkprog;
static void csi_walk_add_prog(void* st, const u8 key36[36], unsigned long value,
                              unsigned long code, const u8* script, unsigned long slen){
    utxo_stats_add(st, key36, value, code, script, slen);
    g_csi_folds++;
    if (++g_csi_walkprog.n >= g_csi_walkprog.next){
        long secs = (long)(time(NULL) - g_csi_walkprog.t0); if (secs < 1) secs = 1;
        if (g_csi_walkprog.total > 0)
            fprintf(stderr, "[coinstats] seed walk: %ldM of ~%ldM coins (%.0f%%, %.1fM/s)\n",
                    g_csi_walkprog.n / 1000000, g_csi_walkprog.total / 1000000,
                    100.0 * (double)g_csi_walkprog.n / (double)g_csi_walkprog.total,
                    (double)g_csi_walkprog.n / 1e6 / (double)secs);
        else
            fprintf(stderr, "[coinstats] seed walk: %ldM coins (%.1fM/s)\n",
                    g_csi_walkprog.n / 1000000, (double)g_csi_walkprog.n / 1e6 / (double)secs);
        g_csi_walkprog.next += 20000000;
    }
}
extern long utxo_lsm_count(void* lst);
void csi_worker_stop(void);
int csi_seed_from_walk(void* lst, void* u, long height){
    if (g_worker_pid) csi_worker_stop();   /* the worker's accumulators are superseded by this walk */
    utxo_stats_init(g_csi.num, 1, 0);
    utxo_stats_init(g_csi.den, 1, 0);
    g_csi_walkprog.n = 0; g_csi_walkprog.next = 20000000; g_csi_walkprog.t0 = time(NULL);
    g_csi_walkprog.total = utxo_lsm_count(lst);
    fprintf(stderr, "[coinstats] seeding from a full walk at height %ld (~%ldM coins; one-time)\n",
            height, g_csi_walkprog.total > 0 ? g_csi_walkprog.total / 1000000 : -1);
    long n = utxo_lsm_walk(lst, u, (void*)csi_walk_add_prog, g_csi.num);
    if (n < 0){ fprintf(stderr, "[coinstats] seed walk failed\n"); g_csi.valid = 0; return 0; }
    g_csi.valid = 1;
    g_hist_baseline = 1;               /* a new generation of cumulatives: the baseline row, written here (no worker runs during a seed) */
    csi_hist_commit(height);
    csi_commit(height);
    fprintf(stderr, "[coinstats] seeded: %ld coins, txouts=%llu at height %ld\n",
            n, (unsigned long long)st_get(g_csi.num, ST_TXOUTS), height);
    return g_csi.valid;
}

int csi_worker_start(void);

/* Boot: adopt the persisted state iff it matches the applied height exactly;
 * anything else re-seeds (the caller decides when to pay the walk). Returns
 * 1 = adopted, 0 = needs seed. */
int csi_boot(long applied_height){
    long h = csi_load();
    if (h >= 0 && h == applied_height){
        g_csi.valid = 1;
        csi_hist_adopt(h);
        fprintf(stderr, "[coinstats] adopted persisted state at height %ld\n", h);
        return 1;
    }
    if (h >= 0)
        fprintf(stderr, "[coinstats] persisted height %ld != applied %ld -- re-seed needed\n",
                h, applied_height);
    g_csi.valid = 0;
    return 0;
}

/* ---- read side ----------------------------------------------------------- */
/* Fill the caller's outputs from the running state; digest = H(num/den).
 * Also usable OUT-OF-PROCESS: csi_read_file loads coinstats.dat into the
 * same struct and finalizes, which is how the parent's RPC answers without
 * sharing memory with the worker. Returns 1 ok / 0 no valid state. */
static int csi_finalize_into(unsigned char digest[32], u64* txouts, u64* amount, u64* bogo){
    static u8 inv[384] __attribute__((aligned(16)));
    static u8 tmp[384] __attribute__((aligned(16)));
    num3072_inv(inv, g_csi.den + ST_ACC);
    memcpy(tmp, g_csi.num + ST_ACC, 384);
    num3072_mul(tmp, inv);
    muhash_finalize(digest, tmp);
    *txouts = st_get(g_csi.num, ST_TXOUTS) - st_get(g_csi.den, ST_TXOUTS);
    *amount = st_get(g_csi.num, ST_AMOUNT) - st_get(g_csi.den, ST_AMOUNT);
    *bogo   = st_get(g_csi.num, ST_BOGO)   - st_get(g_csi.den, ST_BOGO);
    return 1;
}

int csi_read_live(long* height, unsigned char digest[32], u64* txouts, u64* amount, u64* bogo){
    if (!g_csi.valid) return 0;
    *height = g_csi.height;
    return csi_finalize_into(digest, txouts, amount, bogo);
}

/* light height probe: read + checksum, no finalize. -1 = no valid state. */
long csi_file_height(void){
    csi_t save = g_csi;
    long h = csi_load();
    g_csi = save;
    return h;
}

/* Forward declaration: csi_rpc_run below calls csi_read_file, which is
 * DEFINED further down this file. Without this the call was implicit, so
 * none of its six pointer arguments was type-checked. */
int csi_read_file(long* height, unsigned char blockhash[32], unsigned char digest[32],
                  u64* txouts, u64* amount, u64* bogo);

/* RPC adapter: the same out-contract as the walk reader
 * (rpc_chain.c rpc_usi_out_t: height, txouts, bogosize, total_amount,
 * muhash[32], muhash_valid). Returns 1 served / 0 no-valid-index. */
long csi_rpc_run(int want_muhash, void* outv, char* msg, unsigned long mcap){
    struct { long height; unsigned long long txouts, bogosize, total_amount;
             unsigned char muhash[32]; int muhash_valid; } *o = outv;
#define MSG(...) do{ if (msg && mcap) snprintf(msg, mcap, __VA_ARGS__); }while(0)
    if (msg && mcap) msg[0] = 0;
    /* The watermark gate (2026-09-06). The file is written by the fold
     * worker only after it has folded everything before the commit marker
     * for that height, so a file behind csi_pushed_height is not stale --
     * it is a few milliseconds early. Wait a bounded time for the worker to
     * get there; refuse (-2: the caller does NOT fall back to the walk
     * reader) if it does not. */
    if (g_st){
        long long pushed = g_st->csi_pushed_height, folded = g_st->csi_folded_height;
        if (folded < pushed){
            long long t0 = mono_ms();
            while ((folded = g_st->csi_folded_height) < (pushed = g_st->csi_pushed_height)){
                if (mono_ms() - t0 >= g_rpc_wait_ms){
                    MSG("coinstats index still folding (folded through height %lld, applied %lld) -- retry shortly", folded, pushed);
                    return -2;
                }
                sleep_us(2000);
            }
        }
    }
    long h; unsigned char digest[32]; u64 tx, amt, bg;
    if (!csi_read_file(&h, NULL, digest, &tx, &amt, &bg)){ MSG("no valid coinstats index state"); return 0; }
#undef MSG
    o->height = h; o->txouts = tx; o->total_amount = amt; o->bogosize = bg;
    if (want_muhash){
        /* RAW finalize bytes, the same order the walk reader
         * (utxo_setinfo_rpc.c) and the per-height rows (csi_hist_query) hand
         * over: rpc_chain.c prints all three with hex_rev, which is Core's
         * uint256 order. This adapter used to reverse here (2026-08-26, when
         * the RPC layer printed forward); when the walk path's forward
         * printing was fixed at the RPC layer instead (2026-09-25, 695a719c)
         * the same line served this path too, and the no-height muhash came
         * out double-reversed -- a set identical to Core's read as different
         * at 968,807 and 968,821 (2026-09-27). One reversal, in one place. */
        memcpy(o->muhash, digest, 32);
        o->muhash_valid = 1;
    }
    else o->muhash_valid = 0;
    return 1;
}

/* out-of-process read: load the file fresh each call (one writer, atomic
 * rename; a torn read fails the checksum and reports "no state"). */
int csi_read_file(long* height, unsigned char blockhash[32], unsigned char digest[32],
                  u64* txouts, u64* amount, u64* bogo){
    csi_t save = g_csi;               /* don't disturb an in-process live state */
    long h = csi_load();
    int ok = 0;
    if (h >= 0){
        *height = h;
        if (blockhash) memcpy(blockhash, g_csi.blockhash, 32);
        ok = csi_finalize_into(digest, txouts, amount, bogo);
    }
    g_csi = save;
    return ok;
}

/* ---- the fold ring: producer side (connect process) --------------------- */
/* 0 = still running; otherwise dead (reaped here, or already reaped by the
 * download worker's SIGCHLD handler -- main.c's reap_children, inherited
 * across the fork, which waits on ANY child -- in which case waitpid says
 * ECHILD). `stopping` is csi_worker_stop's call: the exit was asked for, so
 * it is reported as the stop it is. It used to print "gone ... the index
 * cannot be maintained" on EVERY stop, because that handler usually reaps
 * the worker before this poll does -- an alarm that fired on the healthy
 * path and so meant nothing on the unhealthy one. */
static int csi_worker_dead_ex(int stopping){
    if (!g_worker_pid) return 1;
    int st; pid_t r = waitpid(g_worker_pid, &st, WNOHANG);
    if (r == 0) return 0;
    if (stopping && (r < 0 || (WIFEXITED(st) && WEXITSTATUS(st) == 0)))
        csi_logf("[coinstats] fold worker pid %d stopped (coinstats.dat through height %lld)\n",
                 (int)g_worker_pid, g_st ? (long long)g_st->csi_folded_height : -1LL);
    else
        csi_logf("[coinstats] fold worker pid %d is gone (%s) -- the index cannot be maintained\n",
                 (int)g_worker_pid, r < 0 ? "already reaped" : WIFSIGNALED(st) ? "signal" : "exited");
    g_worker_pid = 0; g_ring_on = 0;
    if (g_st) g_st->csi_worker_pid = 0;
    return 1;
}
static int csi_worker_dead(void){ return csi_worker_dead_ex(0); }

/* Wait for n free slots. 1 = room; 0 = bound hit (the push proceeds and laps
 * the worker, which detects it and invalidates); -1 = the worker is gone. */
static int ring_wait_room(unsigned long n){
    node_status_t* st = g_st;
    if (st->csi_seq + n - st->csi_folded_seq <= RPC_CSI_RING) return 1;
    long long t0 = mono_ms(); long spins = 0;
    for (;;){
        if (st->csi_seq + n - st->csi_folded_seq <= RPC_CSI_RING) return 1;
        if ((++spins & 255) == 0 && csi_worker_dead()) return -1;
        if (mono_ms() - t0 >= g_push_wait_ms) return 0;
        sleep_us(50);
    }
}

/* A sequence lock per slot: ready = 0, the body, ready = seq + 1; the worker
 * reads ready, the body, ready again. The order needs release fences here and
 * acquire fences in the worker, not full barriers (2026-10-10): x86 keeps
 * stores in order and loads in order, so these are compiler barriers there and
 * dmb on ARM. The two mfences per record were paid 7.2 billion times a sync
 * on the connect thread. */
static void slot_fill(u64 seq, unsigned kind, unsigned slen, const void* body, unsigned blen){
    volatile typeof(g_st->csi_ring[0])* e = &g_st->csi_ring[seq % RPC_CSI_RING];
    e->ready = 0;
    __atomic_thread_fence(__ATOMIC_RELEASE);
    e->kind = kind; e->slen = slen;
    if (blen) memcpy((void*)e->body, body, blen);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    e->ready = seq + 1;
}

/* One record = one head slot (+ continuation slots for a script longer than
 * the inline part), all claimed with ONE atomic increment so they are
 * consecutive in sequence. Returns 1 pushed / -1 worker gone. */
static int ring_push(unsigned kind, const u8* key36, u64 value, u64 code,
                     const u8* script, unsigned long slen, const void* raw, unsigned rawlen){
    node_status_t* st = g_st;
    if (!st) return -1;
    unsigned long n = 1;
    if ((kind == CSI_K_ADD || kind == CSI_K_REMOVE) && slen > RPC_CSI_INLINE)
        n += (slen - RPC_CSI_INLINE + RPC_CSI_BODY - 1) / RPC_CSI_BODY;
    int room = ring_wait_room(n);
    if (room < 0) return -1;
    if (room == 0){ g_push_overruns++; st->csi_overrun++; }
    u64 seq = __sync_fetch_and_add(&st->csi_seq, (u64)n);
    if (kind == CSI_K_ADD || kind == CSI_K_REMOVE){
        u8 body[RPC_CSI_BODY];
        memcpy(body, key36, 36); memcpy(body + 36, &value, 8); memcpy(body + 44, &code, 8);
        unsigned long inl = slen < RPC_CSI_INLINE ? slen : RPC_CSI_INLINE;
        if (inl) memcpy(body + RPC_CSI_HDR, script, inl);
        slot_fill(seq, kind, (unsigned)slen, body, (unsigned)(RPC_CSI_HDR + inl));
        unsigned long off = inl;
        for (unsigned long i = 1; i < n; i++){
            unsigned long c = slen - off; if (c > RPC_CSI_BODY) c = RPC_CSI_BODY;
            slot_fill(seq + i, CSI_K_CONT, (unsigned)c, script + off, (unsigned)c);
            off += c;
        }
    } else slot_fill(seq, kind, 0, raw, rawlen);
    return 1;
}

/* ---- the fold worker ------------------------------------------------------ */
/* g_w_stop means "the connect process is GONE": it is set when getppid()
 * stops being that process, never by a signal.
 *
 * It used to be set by SIGTERM, and a stop under systemd's control-group
 * kill mode SIGTERMs every process in the unit at once. The worker then
 * quit as soon as the ring was momentarily empty -- before the download
 * worker had run its shutdown (utxo_live_close's checkpoint pushes the last
 * COMMIT marker, csi_worker_stop the STOP behind it). A commit pushed after
 * that point went into a ring nobody read, coinstats.dat stayed a block
 * behind utxo_applied_height, and the next boot paid a full UTXO walk to
 * re-seed. Every production stop from 2026-09-10 on shows the worker
 * leaving first ("fold worker exiting" above the download worker's
 * "shutting down") in every production stop log we have. Now only the STOP marker ends it; a connect process that
 * dies without sending one is noticed through getppid() (PR_SET_PDEATHSIG
 * delivers its SIGTERM to wake a sleep, nothing more). */
static volatile sig_atomic_t g_w_stop;
static void w_sig(int s){ (void)s; }

static void worker_run(u64 cursor, pid_t parent){
    node_status_t* st = g_st;
    g_in_worker = 1; g_ring_on = 0;
    g_csi_folds = 0;                            /* the worker's own count (the seed's stays with the parent) */
    signal(SIGTERM, w_sig); signal(SIGINT, w_sig); signal(SIGCHLD, SIG_DFL); signal(SIGPIPE, SIG_IGN);
    prctl(PR_SET_PDEATHSIG, SIGTERM);
    if (getppid() != parent) g_w_stop = 1;      /* died between the fork and the prctl */
    static u8 script[CSI_SCRIPT_MAX + RPC_CSI_BODY];
    long long stalled_since = 0;
    int stop = 0;
    while (!stop){
        if (st->csi_pause){ sleep_us(1000); continue; }
        u64 head = st->csi_seq;
        if (head - cursor > RPC_CSI_RING){
            u64 lost = head - cursor - RPC_CSI_RING;
            st->csi_lapped += lost;
            cursor = head - RPC_CSI_RING;
            csi_logf("[coinstats] fold ring LAPPED: %llu record(s) overwritten before they were folded\n", (unsigned long long)lost);
            csi_invalidate_local("fold ring lapped");
        }
        int progressed = 0;
        while (cursor < head){
            volatile typeof(st->csi_ring[0])* e = &st->csi_ring[cursor % RPC_CSI_RING];
            if (e->ready != cursor + 1) break;                 /* claimed, not yet filled (or lapped: re-check above) */
            /* ARM64 (2026-09-25): acquire -- the payload loads below must not
             * be satisfied before `ready` is. x86 never reorders loads with
             * loads; ARM does, and a previous lap's coin would fold under this
             * seq (a wrong muhash persisted to coinstats.dat). The fence after
             * the copy only catches an overwrite AFTER it. */
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            unsigned kind = e->kind, slen = e->slen;
            u8 body[RPC_CSI_BODY]; memcpy(body, (const void*)e->body, RPC_CSI_BODY);
            __atomic_thread_fence(__ATOMIC_ACQUIRE);           /* ...and before ready is read again */
            if (e->ready != cursor + 1) break;                 /* overwritten under us */
            unsigned long n = 1;
            int coin = (kind == CSI_K_ADD || kind == CSI_K_REMOVE);
            if (coin && slen > CSI_SCRIPT_MAX){ csi_invalidate_local("fold ring: corrupt record"); slen = 0; coin = 0; }
            if (coin){
                unsigned long inl = slen < RPC_CSI_INLINE ? slen : RPC_CSI_INLINE;
                memcpy(script, body + RPC_CSI_HDR, inl);
                if (slen > RPC_CSI_INLINE){
                    n += (slen - RPC_CSI_INLINE + RPC_CSI_BODY - 1) / RPC_CSI_BODY;
                    if (head - cursor < n) break;              /* continuation not claimed yet */
                    unsigned long off = inl; int ok = 1;
                    for (unsigned long i = 1; i < n && ok; i++){
                        volatile typeof(st->csi_ring[0])* c = &st->csi_ring[(cursor + i) % RPC_CSI_RING];
                        if (c->ready != cursor + i + 1){ ok = 0; break; }
                        __atomic_thread_fence(__ATOMIC_ACQUIRE);    /* as for the head slot */
                        unsigned cl = c->slen;
                        if (c->kind != CSI_K_CONT || cl > RPC_CSI_BODY || off + cl > slen){ ok = -1; break; }
                        memcpy(script + off, (const void*)c->body, cl);
                        __atomic_thread_fence(__ATOMIC_ACQUIRE);
                        if (c->ready != cursor + i + 1){ ok = 0; break; }
                        off += cl;
                    }
                    if (ok <= 0){
                        if (ok < 0){ csi_invalidate_local("fold ring: torn continuation"); }
                        else break;                            /* not yet filled: come back */
                    }
                    if (ok > 0 && off != slen){ csi_invalidate_local("fold ring: short continuation"); ok = -1; }
                    if (ok < 0) coin = 0;
                }
            }
            if (coin && g_csi.valid){
                u64 value, code; memcpy(&value, body + 36, 8); memcpy(&code, body + 44, 8);
                utxo_stats_add(kind == CSI_K_ADD ? g_csi.num : g_csi.den, body, value, code, script, slen);
                acct_event(kind == CSI_K_ADD, value, code, script, slen);
                g_csi_folds++; st->csi_folds = g_csi_folds;
            } else if (kind == CSI_K_ROW){
                long long h; memcpy(&h, body, 8);
                if (g_csi.valid) csi_hist_commit((long)h);
            } else if (kind == CSI_K_COMMIT){
                long long h; memcpy(&h, body, 8);
                if (g_csi.valid) csi_persist((long)h);
                __sync_synchronize();
                st->csi_folded_height = h;                     /* the watermark: file (or its absence) is final for h */
            } else if (kind == CSI_K_INVAL){
                body[RPC_CSI_BODY - 1] = 0;
                csi_invalidate_local((const char*)body);
            } else if (kind == CSI_K_STOP){
                stop = 1;
            }
            cursor += n;
            st->csi_folded_seq = cursor;
            progressed = 1;
            if (stop) break;
        }
        if (!progressed){
            long long now = mono_ms();
            if (getppid() != parent) g_w_stop = 1;
            if (g_w_stop){
                if (st->csi_seq == cursor) break;              /* drained: nothing more can come */
                if (!stalled_since) stalled_since = now;
                else if (now - stalled_since > 2000) break;    /* a slot claimed by a dead producer: give up */
            }
            sleep_us(200);
        } else stalled_since = 0;
    }
    csi_logf("[coinstats] fold worker exiting: folded %llu element(s), watermark height %lld%s\n",
             (unsigned long long)g_csi_folds, (long long)st->csi_folded_height,
             g_csi.valid ? "" : " (index invalid)");
    _exit(0);
}

/* Fork the worker. Requires a status block and a VALID in-process state
 * (adopted or seeded) -- the child inherits it. 1 = running (this process
 * now pushes), 0 = inline folding continues (no block, fork failed, ...). */
int csi_worker_start(void){
    if (!g_st || g_worker_pid || g_in_worker || !g_csi.valid) return 0;
    node_status_t* st = g_st;
    u64 cursor = st->csi_seq;                 /* the child's start, fixed BEFORE the fork */
    st->csi_folded_seq = cursor;
    st->csi_folded_height = g_csi.height; st->csi_pushed_height = g_csi.height;
    st->csi_lapped = 0; st->csi_overrun = 0; st->csi_pause = 0; st->csi_folds = 0;
    g_w_stop = 0;
    pid_t parent = getpid();
    pid_t p = fork();
    if (p < 0){
        csi_logf("[coinstats] fork for the fold worker failed (%s) -- folding inline\n", strerror(errno));
        return 0;
    }
    if (p == 0) worker_run(cursor, parent);   /* never returns */
    g_worker_pid = p; g_ring_on = 1; st->csi_worker_pid = (int)p;
    csi_logf("[coinstats] fold worker pid %d started at height %ld: the connect thread pushes coin records, the worker folds\n",
             (int)p, g_csi.height);
    return 1;
}

/* Stop the worker: a STOP marker in sequence (everything pushed before it,
 * commit markers included, is folded and persisted first), then wait. The
 * connect process's own accumulators have been stale since the fork, so
 * they are marked invalid WITHOUT unlinking the worker's file. */
void csi_worker_stop(void){
    if (!g_worker_pid) return;
    pid_t p = g_worker_pid;
    if (!csi_worker_dead()){
        ring_push(CSI_K_STOP, 0, 0, 0, 0, 0, 0, 0);
        long long t0 = mono_ms();
        while (!csi_worker_dead_ex(1)){
            if (mono_ms() - t0 > 15000){
                csi_logf("[coinstats] fold worker pid %d did not stop in 15 s -- killing it (the index re-seeds if its last commit is missing)\n", (int)p);
                kill(p, SIGKILL);
                int st; while (waitpid(p, &st, 0) < 0 && errno == EINTR) {}
                break;
            }
            sleep_us(1000);
        }
    }
    g_worker_pid = 0; g_ring_on = 0;
    if (g_st) g_st->csi_worker_pid = 0;
    g_csi.valid = 0;
}
