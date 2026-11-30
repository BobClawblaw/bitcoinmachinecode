/* rpc_chain_indexes.h - extracted from rpc_chain.c (v0.4.0):
 * txindex/txospenderindex readers, BIP37 merkle proofs, decodescript,
 * createmultisig, and descriptor engine RPCs. */
/* ==== the txid index (daemon/build_tx_index.c) ===========================
 * mmap'd read-only; absent is simply "no index", never an error. Records are
 * 20 bytes sorted by an 8-byte txid PREFIX, with a sparse index every 256th
 * record -- see the builder for why the key is truncated and why that is
 * exact rather than probabilistic: a lookup reads every record sharing the
 * prefix, pulls that transaction out of the archive, recomputes its txid and
 * compares all 32 bytes. A prefix collision costs one extra read and is then
 * rejected; it can never return the wrong transaction. */
#define TXI_HDR    48
#define TXI_REC    20
#define TXI_SPARSE 16

#include "daemon/index_runs.h"
/* 2026-09-16: the txid index is a SET of sorted runs (index_runs.h): the
 * legacy txindex.dat base plus every txindex.r<from>-<to>.dat the daemon
 * builds behind the applied height, during the sync and after it. A lookup
 * asks each run, then the tail. Refreshed before every lookup (at most one
 * directory scan per second), so a run committed by the trailing builder is
 * picked up without a restart -- the property the old "latch on success"
 * open had for the single base. */
/* ---- which optional indexes the node is CONFIGURED to keep (2026-09-19) --
 * Core builds and consults an index only when its option is set: without
 * -txindex, getrawtransaction answers from the mempool (or a given block) and
 * says "Use -txindex"; without -txospenderindex, gettxspendingprevout is
 * mempool-only; without -blockfilterindex, getblockfilter refuses; and
 * getindexinfo lists only the indexes that are enabled. This reader used to
 * decide from the FILES alone, so a node whose operator never asked for an
 * index still served -- and advertised -- whatever an earlier configuration
 * (or an unconditional tail, run 27's txospender) had left in the datadir.
 *
 * The daemon passes its configuration here at start-up. -1 = never told: a
 * standalone reader (bmc_rpcd) and the unit tests, where the files decide as
 * before. */
static int g_ix_txindex = -1, g_ix_txospender = -1, g_ix_bfilter = -1, g_ix_coinstats = -1, g_ix_addrindex = -1;
void rpc_chain_set_index_config(int txindex, int txospenderindex, int blockfilterindex, int coinstatsindex, int addrindex){
    g_ix_txindex = txindex ? 1 : 0; g_ix_txospender = txospenderindex ? 1 : 0; g_ix_bfilter = blockfilterindex ? 1 : 0;
    g_ix_coinstats = coinstatsindex ? 1 : 0; g_ix_addrindex = addrindex ? 1 : 0;
}
static int ix_on(int v){ return v != 0; }        /* configured on, or not told */
static irunset_t g_txi_runs;
static int g_txi_runs_init;
/* ---- the txindex lane (2026-10-05) --------------------------------------
 * Production's exec-lock lines since deploy-20261003h were all one shape: a
 * 2.1-2.7 s wait behind holders of 0-16 ms. The Esplora facade's mempool
 * batch took the EXCLUSIVE lock twice per parent transaction -- once for
 * rpc_chain_tx_blockhash, once for the getrawtransaction it dispatched -- so
 * a 100-parent batch was 200 exclusive holds and every other caller queued
 * behind the burst (a convoy, not a slow handler).
 *
 * The txid-index reads now run in a lane of their own: g_txi_mu, a private
 * store handle (g_tst) and a private block buffer (g_tbb). What the lane
 * protects is everything the index reads touch: the run set (irs_refresh
 * rewrites g_txi_runs IN PLACE -- it zeroes each kept run's map while it
 * rebuilds the table, which is the 2026-10-02 crash when a lookup ran with
 * no lock at all), the tail map, and txi_verify_rec's static buffers. EVERY
 * path into the index takes g_txi_mu, the write-locked handlers included, so
 * a refresh is serialised against every reader whichever lock the caller
 * holds. The mutex is recursive because the lane entry and the inner guards
 * nest. Lock order: exec lock -> g_txi_mu -> g_idx_mu.
 *
 * One reader at a time inside the lane, not a reader-writer lock: the
 * verify path's 4 MB buffers are shared statics, and a lane reader costs
 * ~2-15 ms -- what matters is that it never waits for, and never holds up,
 * the exclusive lock. */
static pthread_mutex_t g_txi_mu;
static u8 g_tst[ST_SIZE]; static int g_tst_ok; static u8* g_tbb;
static void txi_mu_init(void) __attribute__((constructor));
static void txi_mu_init(void){
    pthread_mutexattr_t a; pthread_mutexattr_init(&a);
    pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&g_txi_mu, &a); pthread_mutexattr_destroy(&a);
}
typedef struct { u8* st; u8* bb; long bh; int ok; } txi_lane_t;
static txi_lane_t txi_lane_enter(void){
    txi_lane_t sv = { t_st, t_blockbuf, t_blockbuf_h, 0 };
    pthread_mutex_lock(&g_txi_mu);
    if (!g_tbb) g_tbb = malloc(BLOCKBUF_CAP);
    if (g_tbb && lane_handle_open(g_tst, &g_tst_ok)){ t_st = g_tst; t_blockbuf = g_tbb; t_blockbuf_h = -1; sv.ok = 1; }
    return sv;
}
static void txi_lane_leave(const txi_lane_t* sv){
    t_st = sv->st; t_blockbuf = sv->bb; t_blockbuf_h = sv->bh;
    pthread_mutex_unlock(&g_txi_mu);
}
long g_txi_lane_entries;   /* test seam: lane entries so far */
/* ---- the reader lane (2026-10-05): a store handle and a block buffer PER
 * THREAD, for getblock. At 32 clients getblock <hash> 2 serialised to 704 ms
 * a call behind the write lock while Core parallelised to 494 (one client:
 * 75 ms here, 88 there). getblock reads the archive (now its own handle),
 * one block (its own buffer), the hash index (g_idx_mu), chainwork.dat (a
 * pread) and the block's undo run (us_read_run, a malloc per call), and
 * renders into fresh JSON: nothing the write lock protects, so it runs with
 * no execution lock, as many at once as there are RPC threads. The handles
 * follow lanes_open (a reindex) through a generation count. */
static long g_lanes_gen;
/* 2026-10-09: the handle and the block buffer are heap blocks on the
 * thread-exit list (bmc_thread.h), and the handle's finaliser closes its
 * descriptors. The pool threads keep theirs for the process lifetime, as
 * before. An Esplora connection thread (rpc_server.c) is one thread per
 * connection and reaches this through getblock: each one used to leave an
 * open archive handle and the 8 MB buffer behind. main fixed the same leak
 * on 10-07 with a pthread-key destructor, after production reached 1,023
 * descriptors and the RPC listener stopped accepting (deploy-20261006d); the
 * 2026-11 merge keeps this version, which also frees the undo arrays and the
 * txid scratch. */
typedef struct { u8 st[ST_SIZE]; int ok; } rd_handle_t;
long g_rd_handles_closed;  /* test seam: handles closed at thread exit */
static void rd_handle_fin(void* p){ rd_handle_t* h = p; if (h->ok){ lane_handle_close(h->st); h->ok = 0; __sync_fetch_and_add(&g_rd_handles_closed, 1); } }
static __thread rd_handle_t* t_rd_h; static __thread u8* t_rd_bb; static __thread long t_rd_gen = -1;
typedef txi_lane_t rd_lane_t;
long g_rd_lane_entries;    /* test seam */
static rd_lane_t rd_lane_enter(void){
    rd_lane_t sv = { t_st, t_blockbuf, t_blockbuf_h, 0 };
    if (!t_rd_h) t_rd_h = bmc_tls_keep(calloc(1, sizeof *t_rd_h), rd_handle_fin);
    if (!t_rd_bb) t_rd_bb = bmc_tls_keep(malloc(BLOCKBUF_CAP), NULL);
    if (!t_rd_h || !t_rd_bb){ g_rd_lane_entries++; return sv; }
    if (t_rd_gen != g_lanes_gen){ if (t_rd_h->ok){ lane_handle_close(t_rd_h->st); t_rd_h->ok = 0; } t_rd_gen = g_lanes_gen; }
    if (!t_rd_h->ok){ static pthread_mutex_t open_mu = PTHREAD_MUTEX_INITIALIZER;   /* once per thread; the open is not reentrant */
        pthread_mutex_lock(&open_mu); lane_handle_open(t_rd_h->st, &t_rd_h->ok); pthread_mutex_unlock(&open_mu); }
    if (t_rd_h->ok){ t_st = t_rd_h->st; t_blockbuf = t_rd_bb; t_blockbuf_h = -1; sv.ok = 1; }
    g_rd_lane_entries++;
    return sv;
}
static void rd_lane_leave(const rd_lane_t* sv){ t_st = sv->st; t_blockbuf = sv->bb; t_blockbuf_h = sv->bh; }
static void txi_open(void){
    pthread_mutex_lock(&g_txi_mu);
    if (!g_txi_runs_init){ irs_init(&g_txi_runs, "txindex", "BMCTXIDX", TXI_REC, TXI_SPARSE); g_txi_runs_init = 1; }
    irs_refresh(&g_txi_runs);
    pthread_mutex_unlock(&g_txi_mu);
}
static void txi_tail_refresh(void);
static const u8* g_txi_tail;
static int  txi_have(void){
    if (!ix_on(g_ix_txindex)) return 0;
    pthread_mutex_lock(&g_txi_mu);
    txi_open(); int r = g_txi_runs.n > 0;
    if (!r){ txi_tail_refresh(); r = g_txi_tail != NULL; }
    pthread_mutex_unlock(&g_txi_mu); return r; }
static long txi_runs_to(void){
    pthread_mutex_lock(&g_txi_mu);
    txi_open(); long t = -1; for (int i = 0; i < g_txi_runs.n; i++) if (g_txi_runs.r[i].to > t) t = g_txi_runs.r[i].to;
    pthread_mutex_unlock(&g_txi_mu); return t; }
static long txi_runs_from(void){
    pthread_mutex_lock(&g_txi_mu);
    txi_open(); long f = -1; for (int i = 0; i < g_txi_runs.n; i++) if (f < 0 || g_txi_runs.r[i].from < f) f = g_txi_runs.r[i].from;
    pthread_mutex_unlock(&g_txi_mu); return f; }

/* ---- the incremental tail (daemon/tx_index_tail.c) ----------------------
 * Unsorted records in the same 20-byte layout, appended by the download
 * worker for every block after the base index's to_height. Remapped when
 * the file grows, so lookups see newly accepted blocks without a restart.
 * The scan is linear, which is fine because the tail only ever holds the
 * span since the last offline rebuild. */
static u64 g_txi_tail_sz;          /* mapped size, bytes (whole records only) */
static long g_txi_tail_maxh = -1;  /* highest height among mapped records */

/* ---- the tail's hash index (2026-10-06) ---------------------------------
 * "The scan is linear, which is fine because the tail only ever holds the
 * span since the last offline rebuild": it holds up to 20,000 blocks
 * between folds -- 564 MB / 28M records on production, 904 MB in run 37 --
 * and getrawtransaction for a RECENT transaction, the common query, cost
 * 14 ms against 3 ms for one in a sorted run, the lane serialising 32
 * clients to 374 ms. An open-addressing table of record numbers keyed by
 * the 8-byte prefix: 4 bytes a slot, a power of two at most 3/4 full
 * (256 MB for 45M records), built by txi_tail_refresh over the records it
 * has not seen yet -- the first refresh after a restart indexes the whole
 * tail (~1 s per 10M records, under the lane lock, once); a tail that
 * shrank (folded into runs) drops it and starts over. A lookup probes from
 * the prefix's slot to the first empty one and verifies every candidate,
 * so a stale or duplicate record is skipped exactly as the scan skipped
 * it. With no memory for the table the scan remains. */
#define TXI_TIX_EMPTY 0xFFFFFFFFu
static u32* g_txi_tix;        /* slots: a record number, or TXI_TIX_EMPTY */
static u64  g_txi_tix_cap;    /* a power of two, >= 64 */
static u64  g_txi_tix_n;      /* records indexed: [0, n) of the mapped tail */
long g_txi_tail_cmp;          /* test seam: tail records whose prefix a lookup compared */
static u64 txi_tix_slot(const u8* key8, u64 cap){
    u64 k = 0; memcpy(&k, key8, 8);
    return (k * 0x9E3779B97F4A7C15ull) >> (64 - __builtin_ctzll(cap));
}
static void txi_tix_drop(void){ free(g_txi_tix); g_txi_tix = NULL; g_txi_tix_cap = 0; g_txi_tix_n = 0; }
static void txi_tix_build(u64 to_rec){
    u64 from = g_txi_tix_n;
    u64 need = to_rec + to_rec / 3 + 64, cap = 64; while (cap < need) cap <<= 1;
    if (!g_txi_tix || cap > g_txi_tix_cap || from > to_rec){
        txi_tix_drop(); from = 0;
        if (to_rec >= TXI_TIX_EMPTY) return;
        g_txi_tix = malloc((size_t)cap * sizeof *g_txi_tix);
        if (!g_txi_tix) return;
        memset(g_txi_tix, 0xFF, (size_t)cap * sizeof *g_txi_tix); g_txi_tix_cap = cap;
    }
    for (u64 i = from; i < to_rec; i++){
        u64 sl = txi_tix_slot(g_txi_tail + i * TXI_REC, g_txi_tix_cap);
        while (g_txi_tix[sl] != TXI_TIX_EMPTY) sl = (sl + 1) & (g_txi_tix_cap - 1);
        g_txi_tix[sl] = (u32)i;
    }
    g_txi_tix_n = to_rec;
}

/* RPX-8 (audit 2026-09-03): the txid-index coverage range, in one place.
 *
 * getrawtransaction and gettxoutproof both tell a caller which heights the
 * index covers when a lookup misses, because "not found" from a PARTIAL index
 * is a different fact from "not found" on the whole chain. The two had
 * near-identical copies of the range computation and the wording, which is a
 * maintenance hazard exactly where accuracy matters: if the coverage rule ever
 * changed, one of them would keep saying the old thing.
 *
 * The MESSAGES stay separate -- Core's texts differ between the two methods
 * and each names what its own caller should do -- but the range they quote now
 * comes from one function. */
static long txi_coverage_to(void){
    long rt = txi_runs_to();
    return g_txi_tail_maxh > rt ? g_txi_tail_maxh : rt;
}


static void txi_tail_refresh(void){
    struct stat sb;
    if (stat("txindex.tail", &sb) != 0 || (u64)sb.st_size < TXI_REC) return;
    u64 sz = (u64)sb.st_size - (u64)sb.st_size % TXI_REC;  /* ignore a torn last record */
    if (g_txi_tail && sz == g_txi_tail_sz) return;
    u64 scanned = g_txi_tail ? g_txi_tail_sz : 0;
    if (g_txi_tail){ munmap((void*)g_txi_tail, (size_t)g_txi_tail_sz); g_txi_tail = NULL; g_txi_tail_sz = 0; }
    int fd = open("txindex.tail", O_RDONLY);
    if (fd < 0) return;
    void* m = mmap(NULL, (size_t)sz, PROT_READ, MAP_SHARED, fd, 0);
    close(fd);
    if (m == MAP_FAILED) return;
    g_txi_tail = m; g_txi_tail_sz = sz;
    if (scanned > sz){ scanned = 0; g_txi_tail_maxh = -1; txi_tix_drop(); }  /* shrank: folded into a rebuilt base */
    for (u64 o = scanned; o + TXI_REC <= sz; o += TXI_REC){
        const u8* r = g_txi_tail + o;
        u32 hh = 0; for (int b = 0; b < 4; b++) hh |= (u32)r[8+b] << (8*b);
        if ((long)hh > g_txi_tail_maxh) g_txi_tail_maxh = (long)hh;
    }
    txi_tix_build(sz / TXI_REC);
}

/* VERIFY one candidate record: read the transaction out of the archive and
 * compare the FULL txid. This is what makes an 8-byte key exact -- and what
 * makes the unsorted tail crash-safe: a torn or stale record simply fails
 * here instead of ever being returned as a wrong answer. */
static int txi_verify_rec(const u8* r, const u8 txid_wire[32],
                          long* h_out, u32* off_out, u32* len_out){
    u32 hh = 0, off = 0, ln = 0;
    for (int b = 0; b < 4; b++) hh  |= (u32)r[8+b]  << (8*b);
    for (int b = 0; b < 4; b++) off |= (u32)r[12+b] << (8*b);
    for (int b = 0; b < 4; b++) ln  |= (u32)r[16+b] << (8*b);
    /* 2026-10-06: the transaction's bytes alone, by the record's range.
     * This read the WHOLE block into the lane's 4 MB buffer and copied the
     * transaction out of it -- 14 ms a call on a 2 MB block against Core's
     * 4 -- and its two static 4 MB buffers were the reason the lane
     * admitted one reader at a time. A record whose range falls outside the
     * block fails here, as a stale record always did. */
    if (ln == 0 || ln > (4u << 20)) return 0;
    u8* txbuf = malloc(ln); u8* scratch = malloc(ln);
    int ok = 0;
    if (txbuf && scratch && read_block_range((long)hh, off, ln, txbuf) == 1){
        u8 got[32];
        ok = tx_txid(got, txbuf, ln, scratch, ln) == 1 && memcmp(got, txid_wire, 32) == 0;   /* a prefix collision fails the compare */
    }
    free(txbuf); free(scratch);
    if (!ok) return 0;
    *h_out = (long)hh; *off_out = off; *len_out = ln;
    return 1;
}

/* Look a WIRE-order txid up. Returns 1 and fills height/offset/len, or 0. */
static int txi_lookup_locked(const u8 txid_wire[32], long* h_out, u32* off_out, u32* len_out);
static int txi_lookup(const u8 txid_wire[32], long* h_out, u32* off_out, u32* len_out){
    if (!ix_on(g_ix_txindex)) return 0;          /* txindex=0: no index, whatever the datadir holds */
    pthread_mutex_lock(&g_txi_mu);
    int r = txi_lookup_locked(txid_wire, h_out, off_out, len_out);
    pthread_mutex_unlock(&g_txi_mu);
    return r;
}
static int txi_lookup_locked(const u8 txid_wire[32], long* h_out, u32* off_out, u32* len_out){
    txi_open();
    for (int ri = 0; ri < g_txi_runs.n; ri++){
        const irun_t* run = &g_txi_runs.r[ri];
        if (!run->n) continue;
        const u8* recs = run->map + TXI_HDR;
        const u8* sp   = run->map + run->sparse_off;
        /* binary search the sparse index for the last sample <= our prefix */
        u64 lo = 0, hi = run->nsparse ? run->nsparse - 1 : 0, start = 0;
        while (run->nsparse && lo <= hi){
            u64 mid = lo + (hi - lo) / 2;
            int c = memcmp(sp + mid * TXI_SPARSE, txid_wire, 8);
            if (c <= 0){
                u64 off = 0;
                for (int i = 0; i < 8; i++) off |= (u64)sp[mid*TXI_SPARSE + 8 + i] << (8*i);
                start = (off - TXI_HDR) / TXI_REC;
                lo = mid + 1;
            } else {
                if (mid == 0) break;
                hi = mid - 1;
            }
        }
        for (u64 i = start; i < run->n; i++){
            const u8* r = recs + i * TXI_REC;
            int c = memcmp(r, txid_wire, 8);
            if (c < 0) continue;
            if (c > 0) break;                  /* past the prefix group */
            if (txi_verify_rec(r, txid_wire, h_out, off_out, len_out)) return 1;
        }
    }
    /* not in any run -- the tail covers the heights after them */
    txi_tail_refresh();
    if (g_txi_tail && g_txi_tix && g_txi_tix_n * TXI_REC == g_txi_tail_sz){
        u64 sl = txi_tix_slot(txid_wire, g_txi_tix_cap);
        for (u64 n = 0; n < g_txi_tix_cap; n++, sl = (sl + 1) & (g_txi_tix_cap - 1)){
            u32 rec = g_txi_tix[sl];
            if (rec == TXI_TIX_EMPTY) break;
            const u8* r = g_txi_tail + (u64)rec * TXI_REC;
            g_txi_tail_cmp++;
            if (memcmp(r, txid_wire, 8)) continue;
            if (txi_verify_rec(r, txid_wire, h_out, off_out, len_out)) return 1;
        }
    } else
    for (u64 o = 0; g_txi_tail && o + TXI_REC <= g_txi_tail_sz; o += TXI_REC){   /* no table (no memory): the scan */
        const u8* r = g_txi_tail + o;
        g_txi_tail_cmp++;
        if (memcmp(r, txid_wire, 8)) continue;
        if (txi_verify_rec(r, txid_wire, h_out, off_out, len_out)) return 1;
    }
    return 0;
}


/* ---- txo-spender index reader (Core's -txospenderindex; 2026-09-01) -------
 * Base file + unsorted tail, exactly the txid index's shape (see
 * daemon/txosp_format.h). Every candidate is VERIFIED against the archive:
 * the spending transaction is read at the recorded location and must carry
 * the FULL outpoint among its inputs. */
#include "daemon/txosp_format.h"
static irunset_t g_tsp_runs; static int g_tsp_runs_init;
static void tsp_open(void){
    if (!g_tsp_runs_init){ irs_init(&g_tsp_runs, "txospender", TSP_MAGIC, TSP_REC, TSP_SPARSE); g_tsp_runs_init = 1; }
    irs_refresh(&g_tsp_runs);
}
static void tsp_tail_refresh(void);
static const u8* g_tsp_tail;
static int  tsp_have(void){ if (!ix_on(g_ix_txospender)) return 0; tsp_open(); if (g_tsp_runs.n > 0) return 1; tsp_tail_refresh(); return g_tsp_tail != NULL; }
static u64 g_tsp_tail_sz;
/* 2026-09-19: remap only. This also scanned every record for the highest
 * height -- from byte 0, every time the file grew -- for getindexinfo alone.
 * Run 27's txospender tail reached 61.6 GB during IBD and grew every block,
 * so each getindexinfo read 61 GB under the RPC execution lock; uptime took
 * 44 s behind it. getindexinfo now reads the tail's last record instead
 * (gii_tail_last), and nothing else here wanted the maximum. */
static void tsp_tail_refresh(void){
    struct stat sb;
    if (stat(TSP_TAIL_FILE, &sb) != 0 || (u64)sb.st_size < TSP_REC){ if (g_tsp_tail){ munmap((void*)g_tsp_tail, (size_t)g_tsp_tail_sz); g_tsp_tail = NULL; g_tsp_tail_sz = 0; } return; }
    u64 sz = (u64)sb.st_size - (u64)sb.st_size % TSP_REC;
    if (g_tsp_tail && sz == g_tsp_tail_sz) return;
    if (g_tsp_tail){ munmap((void*)g_tsp_tail, (size_t)g_tsp_tail_sz); g_tsp_tail = NULL; g_tsp_tail_sz = 0; }
    int fd = open(TSP_TAIL_FILE, O_RDONLY); if (fd < 0) return;
    void* m = mmap(NULL, (size_t)sz, PROT_READ, MAP_SHARED, fd, 0); close(fd);
    if (m == MAP_FAILED) return;
    g_tsp_tail = m; g_tsp_tail_sz = sz;
}
/* verify: the tx at (height, off, len) spends (txid_wire, vout); on success
 * fills the spender's txid, height, and optionally copies the tx bytes */
static int tsp_verify_rec(const u8* r, const u8 txid_wire[32], u32 vout, u8 spender[32], long* h_out, u8* txout, long txcap, long* txlen_out){
    static u8 scratch[4u << 20];
    tsp_rec rec; tsp_unpack(&rec, r);
    if (rec.vout != vout) return 0;
    long blen = read_block((long)rec.height);
    if (blen < 81 || (u64)rec.offset + rec.len > (u64)blen || rec.len < 10) return 0;
    const u8* tx = CUR_BB + rec.offset; const u8* end = tx + rec.len;
    const u8* q = tx + 4; if (q + 2 <= end && q[0] == 0 && q[1] == 1) q += 2;
    uint64_t cc = 0; u64 nin = tsp_rd_varint(q, end, &cc); if (!cc) return 0; q += cc;   /* uint64_t: tsp_rd_varint's out-param type */
    int hit = 0;
    for (u64 i = 0; i < nin && q + 36 <= end; i++){
        u32 vo = (u32)q[32] | ((u32)q[33] << 8) | ((u32)q[34] << 16) | ((u32)q[35] << 24);
        if (vo == vout && !memcmp(q, txid_wire, 32)){ hit = 1; break; }
        q += 36; u64 sl = tsp_rd_varint(q, end, &cc); if (!cc) return 0; q += cc + sl + 4;
    }
    if (!hit) return 0;
    if (tx_txid(spender, tx, rec.len, scratch, sizeof scratch) != 1) return 0;
    *h_out = (long)rec.height;
    if (txout && txlen_out){ if ((long)rec.len <= txcap){ memcpy(txout, tx, rec.len); *txlen_out = (long)rec.len; } else *txlen_out = -1; }
    return 1;
}
int rpc_chain_txospender_available(void){ return tsp_have(); }
/* 1 = spent by `spender` (wire txid) in block `height` whose hash is filled;
 * 0 = no confirmed spend known (unspent, or beyond the index's coverage). */
int rpc_chain_txospender_lookup(const unsigned char txid_wire[32], unsigned vout, unsigned char spender_wire[32],
                                long* height_out, unsigned char blockhash_wire[32], unsigned char* txout, long txcap, long* txlen_out){
    if (!ix_on(g_ix_txospender)) return 0;             /* txospenderindex=0 */
    (void)refresh();                                   /* the tail may name blocks newer than our cached tip */
    tsp_open();
    for (int ri = 0; ri < g_tsp_runs.n; ri++){
        const irun_t* run = &g_tsp_runs.r[ri];
        if (!run->n) continue;
        const u8* recs = run->map + TSP_HDR; const u8* sp = run->map + run->sparse_off;
        u64 lo = 0, hi = run->nsparse ? run->nsparse - 1 : 0, start = 0;
        while (run->nsparse && lo <= hi){
            u64 mid = lo + (hi - lo) / 2; const u8* e = sp + mid * TSP_SPARSE;
            u32 ev = (u32)e[12] | ((u32)e[13] << 8) | ((u32)e[14] << 16) | ((u32)e[15] << 24);
            int c = tsp_key_cmp(e, ev, txid_wire, vout);
            if (c <= 0){ u64 off = 0; for (int i = 0; i < 8; i++) off |= (u64)e[16+i] << (8*i); start = (off - TSP_HDR) / TSP_REC; lo = mid + 1; }
            else { if (mid == 0) break; hi = mid - 1; }
        }
        for (u64 i = start; i < run->n; i++){
            const u8* r = recs + i * TSP_REC;
            u32 rv = (u32)r[12] | ((u32)r[13] << 8) | ((u32)r[14] << 16) | ((u32)r[15] << 24);
            int c = tsp_key_cmp(r, rv, txid_wire, vout);
            if (c < 0) continue;
            if (c > 0) break;
            if (tsp_verify_rec(r, txid_wire, vout, spender_wire, height_out, txout, txcap, txlen_out)){
                u8 rec[48]; if (read_idx_rec(*height_out, rec)) memcpy(blockhash_wire, rec, 32); else memset(blockhash_wire, 0, 32);
                return 1; }
        }
    }
    tsp_tail_refresh();
    for (u64 o = 0; g_tsp_tail && o + TSP_REC <= g_tsp_tail_sz; o += TSP_REC){
        const u8* r = g_tsp_tail + o;
        if (memcmp(r, txid_wire, 12)) continue;
        if (tsp_verify_rec(r, txid_wire, vout, spender_wire, height_out, txout, txcap, txlen_out)){
            u8 rec[48]; if (read_idx_rec(*height_out, rec)) memcpy(blockhash_wire, rec, 32); else memset(blockhash_wire, 0, 32);
            return 1; }
    }
    return 0;
}

/* The block hash of a CONFIRMED transaction, from the txid index alone
 * (2026-10-01). getrawtransaction consults the mempool first (Core's order),
 * which takes the pool lock; a caller that already knows the transaction is
 * not in the mempool -- the facade's batch, which just looked -- passes this
 * hash so the lookup goes straight to the index. 1 with out_disp (64 hex + NUL),
 * 0 when the index does not hold it. 2026-10-05: runs in the txindex LANE --
 * the caller needs NO execution lock (it used to, and the facade's batch took
 * it once per parent: the convoy). The _many form resolves a whole batch
 * under ONE lane entry; out[i][0] == 0 marks a miss. Returns the hit count. */
static int tx_blockhash_in_lane(const char* txid_disp, char out_disp[65]){
    u8 disp[32], wire[32];
    out_disp[0] = 0;
    if (!txid_disp || strlen(txid_disp) != 64) return 0;
    for (int i = 0; i < 32; i++){
        unsigned v = 0;
        if (sscanf(txid_disp + 2*i, "%2x", &v) != 1) return 0;
        disp[i] = (u8)v;
    }
    for (int i = 0; i < 32; i++) wire[i] = disp[31-i];
    long th; u32 toff, tlen; u8 rec[48];
    if (!txi_lookup(wire, &th, &toff, &tlen)) return 0;
    if (!read_idx_rec(th, rec)) return 0;
    hex_rev(out_disp, rec, 32); out_disp[64] = 0;
    return 1;
}
long rpc_chain_tx_blockhash_many(const char* const* txid_disp, long n, char (*out_disp)[65]){
    long hits = 0;
    txi_lane_t sv = txi_lane_enter(); g_txi_lane_entries++;
    for (long i = 0; i < n; i++){
        if (sv.ok) hits += tx_blockhash_in_lane(txid_disp[i], out_disp[i]);
        else out_disp[i][0] = 0;
    }
    txi_lane_leave(&sv);
    return hits;
}
int rpc_chain_tx_blockhash(const char* txid_disp, char out_disp[65]){
    const char* ids[1] = { txid_disp };
    return rpc_chain_tx_blockhash_many(ids, 1, (char (*)[65])out_disp) == 1;
}

static const char GENESIS_CB_TXID[] = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b";
long g_txi_fast_hits;   /* test seam: getrawtransaction answers served from the record's range (2026-10-06) */
/* splice TxToUniv's members into our object to keep Core's order */
static void grt_splice(rj_val* o, rj_val* t){ rj_obj_splice(o, t); }   /* 2026-10-06: arena-aware (rpc_json.c) */
static int cmd_getrawtransaction(const rj_val* params, rj_val** res, long* ec, const char** em){
    long tip = refresh();
    const char* txs = rpc_param_str(params, 0, ec, em); if (!txs) return 0;
    u8 want_disp[32]; if (!parse_hash_param(txs, 1, want_disp, ec, em)) return 0;
    if (strcmp(txs, GENESIS_CB_TXID) == 0){ *ec = -5; *em = "The genesis block coinbase is not considered an ordinary transaction and cannot be retrieved"; return 0; }
    int verbosity = param_verbosity(params, 1, 0, ec, em);
    if (verbosity == -999) return 0;
    /* The transaction is located either from the caller's blockhash or from
     * the txid index; from there ONE render path serves both, so the two
     * cannot drift in what they emit. `known_off` is the index's byte offset
     * (-1 when we must scan the block for it). */
    long h = -1, known_off = -1;
    static __thread char bs_buf[65];   /* the lane and the write-locked path run this handler at once (2026-10-05) */
    const char* bs = NULL;
    const int have_blockhash = param_present(params, 2);
    if (!have_blockhash){
        u8 want_wire[32];
        for (int i = 0; i < 32; i++) want_wire[i] = want_disp[31-i];

        /* ---- MEMPOOL FIRST, which is Core's order --------------------------
         * Core's GetTransaction consults the mempool before the txid index
         * whenever no blockhash was given, and its own help says so: "By
         * default, this call only returns a transaction if it is in the
         * mempool." This node consulted only the OFFLINE index, so an
         * unconfirmed transaction -- the common case the call is reached for
         * -- came back as -5 "No such transaction", with a message about
         * index coverage that was true and beside the point.
         *
         * rpc_node_mempool_rawtx copies the bytes out under the pool lock;
         * nothing here holds a live pointer into shared memory that an
         * eviction could move.
         *
         * 2026-09-30: the copy waits on the POOL lock, which the download
         * worker holds for seconds at a new block (the lock's own log names
         * the site), and this handler held the RPC execution lock while it
         * waited -- the facade's most-dispatched call after getblock, so the
         * whole surface waited with it (2,045 ms holds in production, of
         * which the handler's own work was under 20). The execution lock is
         * released around the consult and taken back before anything it
         * protects is touched (the index, the block buffer, the tip), as
         * #349 did for the worker waits; the copy lands in a per-thread
         * buffer because another handler runs on another thread meanwhile.
         * Weak: the unit tests link this file without the server. */
        {
            static __thread u8* mraw;   /* bmc_osx: heap TLS scratch (bmc_thread.h convention), not a Mach-O TLV array */
            BMC_TLS_BUF(mraw, RPC_TXSUBMIT_MAX);
            extern void rpc_exec_yield_begin(void) __attribute__((weak));
            extern void rpc_exec_yield_end(void) __attribute__((weak));
            if (rpc_exec_yield_begin) rpc_exec_yield_begin();
            long mlen = rpc_node_mempool_rawtx(want_wire, mraw, RPC_TXSUBMIT_MAX);
            if (rpc_exec_yield_end) rpc_exec_yield_end();
            if (mlen > 0){
                if (verbosity <= 0){
                    char* hx = malloc((size_t)mlen*2 + 1);
                    if (!hx){ *ec = -7; *em = "out of memory"; return 0; }
                    hex_of(hx, mraw, (size_t)mlen);
                    *res = rj_str(hx); free(hx); return 1;
                }
                txw_t w;
                if (!tx_walk(mraw, mraw + mlen, &w)){
                    *ec = -5; *em = "Mempool transaction could not be parsed"; return 0; }
                /* Core v32.1 (#32800): mempool getrawtransaction includes vsize_adjusted. */
                rj_val* tj = tx_to_json(mraw, &w, -1);
                if (tj){
                    rj_val* vs = rj_obj_get(tj, "vsize");
                    if (vs && vs->str) rj_obj_set(tj, "vsize_adjusted", rj_numf("%s", vs->str));
                }
                *res = tj;
                return 1;
            }
            tip = refresh();     /* the tip may have moved during the yield: the block path's confirmations are counted from it */
        }

        long th; u32 toff, tlen;
        if (txi_lookup(want_wire, &th, &toff, &tlen)){
            h = th; known_off = (long)toff;
            u8 rec[48];
            if (read_idx_rec(h, rec)){ hex_rev(bs_buf, rec, 32); bs = bs_buf; }
            /* 2026-10-06: verbosity 0 and 1 need the transaction, its block
             * hash and the header's time -- not the block. Read the record's
             * range, confirm the txid (a stale record falls through to the
             * block path below, as before), and answer: two small preads
             * where this read the whole block and walked every transaction
             * before this one (14 ms on a 2 MB block against Core's 4;
             * 382 ms at 32 clients). Verbosity 2 needs the undo slice,
             * located by the transaction's index in the block, and keeps
             * the block path. */
            if (verbosity <= 1 && bs && tlen > 0 && tlen <= (4u << 20)){
                u8* tb = malloc(tlen); u8* sc = malloc(tlen);
                txw_t w; u8 got[32];
                int ok = tb && sc && read_block_range(h, toff, tlen, tb) == 1
                      && tx_walk(tb, tb + tlen, &w) && w.len == tlen
                      && tx_txid(got, tb, tlen, sc, tlen) == 1 && memcmp(got, want_wire, 32) == 0;
                if (ok){
                    g_txi_fast_hits++;
                    if (verbosity <= 0){
                        char* hx = malloc((size_t)tlen * 2 + 1);
                        if (!hx){ free(tb); free(sc); *ec = -7; *em = "out of memory"; return 0; }
                        hex_of(hx, tb, tlen); *res = rj_str(hx); free(hx); free(tb); free(sc); return 1;
                    }
                    rj_val* o = rj_obj();                          /* no in_active_chain: no blockhash was given */
                    grt_splice(o, tx_to_json_pv(tb, &w, -1, NULL, 0));
                    rj_obj_set(o, "blockhash", rj_str(bs));
                    rj_obj_set(o, "confirmations", rj_numf("%ld", h > tip ? -1L : tip - h + 1));
                    u8 hdr[80]; read_block_prefix(h, hdr, 80);
                    rj_obj_set(o, "time", rj_numf("%u", rd32(hdr + 68)));
                    rj_obj_set(o, "blocktime", rj_numf("%u", rd32(hdr + 68)));
                    free(tb); free(sc);
                    *res = o; return 1;
                }
                free(tb); free(sc);
            }
        } else {
            txi_open();
            static __thread char nomsg[288];
            if (txi_have()){
                /* An index EXISTS and does not hold it. Say which heights it
                 * covers: "not found" from a PARTIAL index is a different
                 * fact from "not found" on the whole chain, and a caller who
                 * cannot tell them apart will draw the wrong conclusion. */
                long cov_to = txi_coverage_to();     /* RPX-8 */
                snprintf(nomsg, sizeof nomsg,
                         "No such mempool or blockchain transaction. The txid index "
                         "covers heights %ld..%ld; if the transaction is outside that "
                         "range, rebuild the index over it or pass the block hash. "
                         "Use gettransaction for wallet transactions.",
                         txi_runs_from(), cov_to);
                *ec = -5; *em = nomsg; return 0;
            }
            *ec = -5; *em = "No such mempool transaction. Use -txindex or provide a block hash to enable blockchain transaction queries. Use gettransaction for wallet transactions.";
            return 0;
        }
    } else {
        bs = rpc_param_str(params, 2, ec, em); if (!bs) return 0;
        u8 bdisp[32]; if (!parse_hash_param(bs, 3, bdisp, ec, em)) return 0;
        if (!height_by_hash(bdisp, &h)){ *ec = -5; *em = "Block hash not found"; return 0; }
    }
    if (!bs){ *ec = -1; *em = "Block not available"; return 0; }
    long len = read_block(h);
    if (len < 0){ *ec = -1; *em = "Block not available"; return 0; }
    const u8* blk = CUR_BB; const u8* end = blk + len;
    u8 want[32]; for (int i = 0; i < 32; i++) want[i] = want_disp[31-i];
    u64 c; u64 ntx = read_varint(blk + 80, end, &c);
    const u8* p = blk + 80 + c;
    u64 pre = 0;                      /* transactions before p in the block */
    if (known_off > 0 && known_off < len){
        /* the index already knows where it is: start there and stop after
         * one transaction. The txid is still recomputed and compared below,
         * so a stale or wrong index entry cannot return the wrong tx.
         * 2026-09-08: the transaction's INDEX in the block still has to be
         * real -- the undo slice below is located by it, and with i == 0 for
         * every indexed lookup the prevouts were skipped as if the tx were
         * the coinbase (production's Esplora facade showed fee 0 on every
         * /tx). One pass over the block up to the offset, as the block-hash
         * path does over the whole block. */
        const u8* q = blk + 80 + c;
        while (q < blk + known_off){ txw_t kw; if (!tx_walk(q, end, &kw)) break; pre++; q += kw.len; }
        p = blk + known_off;
        ntx = 1;
    }
    for (u64 i0 = 0; i0 < ntx; i0++){
        const u64 i = i0 + pre;       /* the transaction's index in the block */
        txw_t w;
        if (!tx_walk(p, end, &w)) break;
        u8 txid[32]; u8* scratch = malloc(w.len);
        if (!scratch){ *ec = -7; *em = "out of memory"; return 0; }
        tx_txid(txid, p, w.len, scratch, w.len); free(scratch);
        if (memcmp(txid, want, 32) == 0){
            if (verbosity <= 0){
                *res = rj_hex(p, w.len); return 1;   /* 2026-10-06: encoded in place */
            }
            rj_val* o = rj_obj();
            /* Core: "only present with explicit blockhash argument". It used
             * to be emitted unconditionally here, which the mempool path
             * above makes plainly wrong -- an unconfirmed transaction is in
             * no block at all. */
            if (have_blockhash) rj_obj_set(o, "in_active_chain", rj_bool(1));
            /* RPX-2: verbosity 2 adds `fee` and per-input `prevout`, from the
             * block's undo file -- the same source getblock v2 already uses
             * for its fees. Verbosity 1 stays exactly as it was: in_total -1
             * and no prevouts, which is Core's verbosity-1 shape.
             *
             * When the undo file is absent (pruned, or below the retention
             * window) the fields are simply omitted, which is also what Core
             * does when it cannot reach the undo data. */
            long long rt_in_total = -1;
            /* 2026-09-08: this was a 1,024-entry stack array, and undo_block_load
             * refuses a run it cannot hold whole ("trailing garbage"), so every
             * mainnet block with more than 1,024 inputs -- all of them -- lost
             * its fee and prevouts on this route while getblock verbosity 3,
             * with the 600,000-entry table below, kept them. Same table size;
             * the handlers run under the server's execution lock. */
            static undo_prevout_t rt_pv[600000];
            long rt_npv = 0;
            u8* rt_raw = NULL;
            if (verbosity >= 2){   /* the mempool path returned far above */
                long all = undo_block_load(h, rt_pv, (long)(sizeof rt_pv / sizeof rt_pv[0]), &rt_raw);
                if (all > 0){
                    /* the undo file covers the WHOLE block in input order, so
                     * this transaction's slice starts after every earlier
                     * non-coinbase input. Walk the block again to find it --
                     * the same walk that located the transaction, so the cost
                     * is one extra pass over a block already in memory. */
                    /* 2026-09-08: the walk started at the block HEADER, so
                     * tx_walk failed on the first step and `skip` stayed 0:
                     * every transaction past the first got the first
                     * transaction's prevouts (and fee) on both paths. Start
                     * at the first transaction. */
                    long skip = 0; const u8* q = blk + 80 + c;
                    for (u64 k = 0; k < i; k++){
                        txw_t kw;
                        if (!tx_walk(q, end, &kw)) break;
                        if (k > 0) skip += (long)kw.n_in;      /* tx 0 is the coinbase */
                        q += kw.len;
                    }
                    if (i > 0 && skip + (long)w.n_in <= all){
                        rt_npv = (long)w.n_in;
                        memmove(rt_pv, rt_pv + skip, (size_t)rt_npv * sizeof rt_pv[0]);
                        rt_in_total = 0;
                        for (long k = 0; k < rt_npv; k++) rt_in_total += (long long)rt_pv[k].value;
                    }
                }
            }
            rj_val* t = tx_to_json_pv(p, &w, rt_in_total,
                                      rt_npv ? rt_pv : NULL, rt_npv);
            free(rt_raw);
            grt_splice(o, t);
            rj_obj_set(o, "blockhash", rj_str(bs));
            rj_obj_set(o, "confirmations", rj_numf("%ld", h > tip ? -1L : tip - h + 1));   /* -1 above the connected tip (3.1) */
            u8 hdr[80]; read_block_prefix(h, hdr, 80);
            rj_obj_set(o, "time", rj_numf("%u", rd32(hdr + 68)));
            rj_obj_set(o, "blocktime", rj_numf("%u", rd32(hdr + 68)));
            *res = o; return 1;
        }
        p += w.len;
    }
    *ec = -5; *em = "No such transaction found in the provided block. Use gettransaction for wallet transactions.";
    return 0;
}
static int cmd_uptime(rj_val** res){
    if (g_start == 0) g_start = time(NULL);
    *res = rj_numf("%lld", (long long)(time(NULL) - g_start)); return 1;
}
static int cmd_stop(rj_val** res){
    *res = rj_str("Bitcoin Machine Code stopping");
    g_stop_fn();
    return 1;
}


/* ==== gettxoutproof / verifytxoutproof: BIP37 partial merkle tree ==========
 * Core: CMerkleBlock (blockencodings/merkleblock). A proof is the 80-byte
 * header || CPartialMerkleTree{ uint32 nTx, compactsize(nHashes), hashes,
 * compactsize(nBytes), flag bytes (LSB-first bits) }. Pure block data; no
 * txindex/mempool needed, so like getrawtransaction we REQUIRE the blockhash
 * param (Core's own behaviour with no txindex). */
static u32 pmt_width(u32 ntx, int height){ return (ntx + (1u<<height) - 1) >> height; }
static int pmt_height(u32 ntx){ int h=0; while (pmt_width(ntx,h) > 1) h++; return h; }

static void pmt_calc_hash(const u8 (*leaves)[32], u32 ntx, int height, u32 pos, u8 out[32]){
    if (height == 0){ memcpy(out, leaves[pos], 32); return; }
    u8 left[32], right[32];
    pmt_calc_hash(leaves, ntx, height-1, pos*2, left);
    if (pos*2u+1u < pmt_width(ntx, height-1)) pmt_calc_hash(leaves, ntx, height-1, pos*2+1, right);
    else memcpy(right, left, 32);
    u8 cat[64]; memcpy(cat, left, 32); memcpy(cat+32, right, 32);
    sha256d(out, cat, 64);
}

typedef struct { const u8 (*leaves)[32]; const u8* match; u32 ntx;
                 u8 (*hashes)[32]; u32 nhash; u8* bits; u32 nbits; } pmt_build_t;
static int pmt_match_sub(const u8* match, u32 ntx, int height, u32 pos){
    u64 lo = (u64)pos << height, hi = lo + ((u64)1<<height); if (hi>ntx) hi=ntx;
    for (u64 i=lo;i<hi;i++) { if (match[i]) return 1; } return 0;
}
static void pmt_build(pmt_build_t* b, int height, u32 pos){
    int parent = pmt_match_sub(b->match, b->ntx, height, pos);
    b->bits[b->nbits++] = (u8)parent;
    if (height==0 || !parent){
        pmt_calc_hash(b->leaves, b->ntx, height, pos, b->hashes[b->nhash++]);
    } else {
        pmt_build(b, height-1, pos*2);
        if (pos*2u+1u < pmt_width(b->ntx, height-1)) pmt_build(b, height-1, pos*2+1);
    }
}

typedef struct { const u8 (*hashes)[32]; u32 nhash, hpos; const u8* bits; u32 nbits, bpos;
                 u8 (*matched)[32]; u32 nmatched; int bad; } pmt_extract_t;
static void pmt_extract(pmt_extract_t* e, u32 ntx, int height, u32 pos, u8 out[32]){
    if (e->bpos >= e->nbits){ e->bad=1; memset(out,0,32); return; }
    int parent = e->bits[e->bpos++];
    if (height==0 || !parent){
        if (e->hpos >= e->nhash){ e->bad=1; memset(out,0,32); return; }
        memcpy(out, e->hashes[e->hpos++], 32);
        if (height==0 && parent) memcpy(e->matched[e->nmatched++], out, 32);
    } else {
        u8 left[32], right[32];
        pmt_extract(e, ntx, height-1, pos*2, left);
        if (pos*2u+1u < pmt_width(ntx, height-1)){
            pmt_extract(e, ntx, height-1, pos*2+1, right);
            if (!memcmp(left,right,32)) e->bad=1;   /* BIP37: no duplicate right */
        } else memcpy(right, left, 32);
        u8 cat[64]; memcpy(cat,left,32); memcpy(cat+32,right,32); sha256d(out,cat,64);
    }
}

/* small compactsize writer (values here are small) */
static int pmt_put_cs(u8* d, u64 v);   /* fwd */
static int pmt_put_cs_pad(u8* d, u64 v, int force_fd){
    if (force_fd && v <= 0xffff){ d[0]=0xfd; d[1]=(u8)v; d[2]=(u8)(v>>8); return 3; }
    if (v < 0xfd){ d[0]=(u8)v; return 1; }
    if (v <= 0xffff){ d[0]=0xfd; d[1]=(u8)v; d[2]=(u8)(v>>8); return 3; }
    d[0]=0xfe; d[1]=(u8)v; d[2]=(u8)(v>>8); d[3]=(u8)(v>>16); d[4]=(u8)(v>>24); return 5;
}
static int hex1(char c){ if(c>='0'&&c<='9')return c-'0'; if(c>='a'&&c<='f')return c-'a'+10; if(c>='A'&&c<='F')return c-'A'+10; return -1; }

/* --- test hooks (exercised by tests/test_txoutproof.c) --- */
int pmt_test_root(const u8 (*leaves)[32], u32 ntx, u8 out[32]){
    if (ntx == 0) return 0;
    pmt_calc_hash(leaves, ntx, pmt_height(ntx), 0, out);
    return 1;
}
/* build a proof for the single leaf `idx`, extract it back, and return the
 * extracted root + recovered txid: a full serialise-free build/extract cycle. */
int pmt_test_roundtrip(const u8 (*leaves)[32], u32 ntx, u32 idx, u8 out_root[32], u8 out_leaf[32]){
    if (idx >= ntx) return 0;
    u8* match = calloc(ntx, 1); if (!match) return 0; match[idx] = 1;
    u8 (*hashes)[32] = malloc(sizeof(*hashes)*(ntx+64));
    u8* bits = malloc((size_t)ntx*2 + 64);
    if (!hashes || !bits){ free(match); free(hashes); free(bits); return 0; }
    pmt_build_t b = { leaves, match, ntx, hashes, 0, bits, 0 };
    pmt_build(&b, pmt_height(ntx), 0);
    free(match);
    u8 (*matched)[32] = malloc(sizeof(*matched)*ntx);
    pmt_extract_t e = { (const u8(*)[32])hashes, b.nhash, 0, bits, b.nbits, 0, matched, 0, 0 };
    pmt_extract(&e, ntx, pmt_height(ntx), 0, out_root);
    int ok = !e.bad && e.hpos == b.nhash && e.nmatched == 1;
    if (ok) memcpy(out_leaf, matched[0], 32);
    free(hashes); free(bits); free(matched);
    return ok;
}

/* merkle root for the crafted proofs (display hex), set by the test from
 * its own block-100,000 vector so the serializer's header stamp matches the
 * tree the proof carries */
static char g_pmt_root_hex[65] = "0000000000000000000000000000000000000000000000000000000000000000";
void pmt_test_set_root(const char* hex64){
    if (hex64 && strlen(hex64) == 64) memcpy(g_pmt_root_hex, hex64, 64), g_pmt_root_hex[64] = 0;
}
/* When armed via pmt_test_set_root, the crafted header carries the REAL
 * block-100,000 root: then an honest proof passes the root check and even
 * reaches the (empty, guarded) archive step -- the strongest possible proof
 * that the tightened bounds did NOT reject a legitimate serialization. */
static void pmt_root_wire(u8 out[32]){
    for (int i = 0; i < 32; i++){
        char b[3] = { g_pmt_root_hex[i*2], g_pmt_root_hex[i*2+1], 0 };
        out[31-i] = (u8)strtol(b, 0, 16);
    }
}
/* RPX-1 regression hooks (audit 2026-09-03). pmt_test_verify calls
 * cmd_verifytxoutproof DIRECTLY, bypassing the dispatcher's g_open archive
 * gate: for parse-level decisions the command is a pure function of its hex
 * argument -- the archive only participates in the final "block must be in
 * our chain" step, which merely turns an otherwise-valid proof into an empty
 * result array and cannot mask a parse accept/reject. (An empty archive
 * cannot reach the parse path at all: with tip=-1 every proof dies at the
 * "block not found" gate before the hex is walked -- which is why an earlier
 * version of this hook, routed through rpc_chain_dispatch against an empty
 * store, silently PASSED against the buggy code. The negative control for
 * these vectors -- run with the fix reverted and watch them FAIL -- is
 * mandatory, not optional.) */
static int cmd_verifytxoutproof(const rj_val* params, rj_val** res, long* ec, const char** em);

const char* pmt_test_verify_msg(const char* proof_hex, long* ec_out);

long pmt_test_verify(const char* proof_hex){
    long ec = 0;
    pmt_test_verify_msg(proof_hex, &ec);
    return (ec < 0) ? ec : 0;
}

/* same call, but ALSO hands back the error string: vectors that only assert
 * "ec == -8" cannot tell a parse-bound rejection from a coincidental one,
 * and this test suite has been burned by exactly that class of false pass */
const char* pmt_test_verify_msg(const char* proof_hex, long* ec_out){
    rj_val* params = rj_arr();
    rj_arr_push(params, rj_str(proof_hex));
    rj_val* res = 0; long ec = 0; const char* em = 0;
    int ok = cmd_verifytxoutproof(params, &res, &ec, &em);
    (void)ok; (void)res;
    *ec_out = ec;
    return em ? em : "";
}

/* Shared serializer for the crafted proofs: the same CPartialMerkleTree the
 * real command builds, but with ATTACKER-CHOSEN ntx / nhash / nFlagsBytes
 * fields (0 = the honest value) and the payload zero-padded to the lie.
 * This is the only way to construct the RPX-1 attack input: a proof-shaped
 * serialization whose nTransactions field exceeds PMT_MAX_TX while its
 * nHashes drives the copy loop past the hashes[] allocation. */
static int pmt_serialize_lie2(const u8 (*leaves)[32], u32 ntx, u32 ntx_field,
                              u32 nhash_field, u32 nfb_field, u32 idx,
                              int pad_cs, char* out, size_t outcap){
    if (idx >= ntx) return 0;
    u8* match = calloc(ntx, 1); if (!match) return 0; match[idx] = 1;
    u8 (*hashes)[32] = malloc(sizeof(*hashes)*((size_t)ntx+64));
    u8* bits = malloc((size_t)ntx*2 + 64);
    if (!hashes || !bits){ free(match); free(hashes); free(bits); return 0; }
    pmt_build_t b = { leaves, match, ntx, hashes, 0, bits, 0 };
    pmt_build(&b, pmt_height(ntx), 0);
    free(match);
    u32 nhf = nhash_field ? nhash_field : b.nhash;
    u32 nbf = nfb_field   ? nfb_field   : (b.nbits+7)/8;
    if (nhf < b.nhash || nbf*8 < b.nbits){ free(hashes); free(bits); return 0; }
    size_t need = 80 + 4 + 9 + (size_t)nhf*32 + 9 + (size_t)nbf;
    u8* big = malloc(need + 16); if (!big){ free(hashes); free(bits); return 0; }
    memset(big, 0, need + 16);
    /* byte-exact unaligned writes (no aliasing/alignment assumptions) */
    size_t o = 0; u32 v;
    v = 1;           memcpy(big+o, &v, 4); o += 4;   /* version */
    o += 32;                                          /* hashPrevBlock */
    /* the tree's merkle root, stamped into the header: honest proofs then
     * pass the root==header check, while the ntx/nhash lies remain the only
     * variables under test. Computed straight from the caller's leaves --
     * NOT the test's TXID_DISP (the serializer has no access to it; an
     * earlier version stamped the vector root and the tree computed a
     * different one, which is why every crafted proof hit "Invalid proof").
     * The test may ALSO arm the real block-100,000 root via
     * pmt_test_set_root for byte-exact vectors. */
    u8 root[32];
    pmt_calc_hash(leaves, ntx, pmt_height(ntx), 0, root);
    if (g_pmt_root_hex[0] != '0') pmt_root_wire(root);
    memcpy(big+o, root, 32); o += 32;   /* header merkleRoot field */
    v = 1300000000u; memcpy(big+o, &v, 4); o += 4;   /* time */
    v = 0x1d00ffffu; memcpy(big+o, &v, 4); o += 4;   /* bits */
    v = 0;           memcpy(big+o, &v, 4); o += 4;   /* nonce */
    v = (ntx_field ? ntx_field : ntx); memcpy(big+o, &v, 4); o += 4;  /* the attacked field */
    o += (size_t)pmt_put_cs_pad(big+o, nhf, pad_cs);
    for (u32 i=0;i<b.nhash;i++){ memcpy(big+o, hashes[i], 32); o += 32; }
    o += (size_t)(nhf - b.nhash) * 32;               /* zero-pad to the lie */
    o += (size_t)pmt_put_cs_pad(big+o, nbf, pad_cs);
    memset(big+o, 0, nbf);
    for (u32 i=0;i<b.nbits;i++) if (bits[i]) big[o + i/8] |= (u8)(1u << (i%8));
    o += nbf;
    if (o*2 + 1 > outcap){ free(big); free(hashes); free(bits); return 0; }
    hex_of(out, big, o);
    free(big); free(hashes); free(bits);
    return 1;
}

/* honest-shaped proof with only the ntx field inflated (or 0 for honest) */
int pmt_test_build_hex(const u8 (*leaves)[32], u32 ntx, u32 ntx_field, u32 idx, char* out, size_t outcap){
    return pmt_serialize_lie2(leaves, ntx, ntx_field, 0, 0, idx, 0, out, outcap);
}
/* full attacker fields: ntx, nhash and nFlagsBytes all lie */
int pmt_test_build_hex_atk(const u8 (*leaves)[32], u32 ntx, u32 ntx_field,
                           u32 nhash_field, u32 nfb_field, u32 idx, char* out, size_t outcap){
    return pmt_serialize_lie2(leaves, ntx, ntx_field, nhash_field, nfb_field, idx, 0, out, outcap);
}
/* like _atk but the nhash/nfb compactsize fields use the 0xfd two-byte form
 * for a value < 0xfd: LEGAL to this parser (like Core's, minus Core's
 * non-canonical throw -- that divergence is SER-3, tracked separately), so
 * it lets the payload carry past 0xff=255 hash slots while a naive
 * single-byte-field builder could not. */
int pmt_test_build_hex_pad(const u8 (*leaves)[32], u32 ntx, u32 ntx_field,
                           u32 nhash_field, u32 nfb_field, u32 idx, char* out, size_t outcap){
    return pmt_serialize_lie2(leaves, ntx, ntx_field, nhash_field, nfb_field, idx, 1, out, outcap);
}

/* collect ordered wire-order txids of block h into leaves (caller-sized);
 * returns ntx, or -1 on decode error. */
static long pmt_block_txids(long h, u8 (*leaves)[32], u32 cap){
    long len = read_block(h);
    if (len < 80) return -1;
    const u8* blk = CUR_BB; const u8* end = blk + len;
    u64 c; u64 ntx = read_varint(blk + 80, end, &c);
    if (!c || ntx == 0 || ntx > cap) return -1;
    const u8* p = blk + 80 + c;
    for (u64 i=0;i<ntx;i++){
        txw_t w;
        if (!tx_walk(p, end, &w)) return -1;
        u8* scratch = malloc(w.len); if (!scratch) return -1;
        tx_txid(leaves[i], p, w.len, scratch, w.len); free(scratch);
        p += w.len;
    }
    return (long)ntx;
}

#define PMT_MAX_TX 100000

/* RPX-1 canary: a guard page immediately after the hashes[] allocation, so
 * any copy past the buffer END faults instead of corrupting the heap. The
 * command's hashes[] is a lazily malloc'd static, so the only way to arm
 * the guard before the copy runs is to install an allocation hook the
 * command consults on its FIRST hashes[] allocation: g_rpx1_alloc replaces
 * malloc there. The canary mapping is [data 32*(PMT_MAX_TX+64) | PROT_NONE
 * page], so hashes[PMT_MAX_TX+64] -- the exact overflow entry -- hits the
 * guard page and SIGSEGVs. pmt_test_verify(CANARY) therefore behaves as:
 * fixed code: returns -8 before the copy, child never faults;
 * buggy code: the copy faults (caller sees a forked-child fault, reported
 * by pmt_test_verify_guarded). Production builds never set the hook. */
static void* (*g_rpx1_alloc)(size_t) = 0;
#define RPX1_HASH_ENTRIES (PMT_MAX_TX + 64)
static u8* g_rpx1_canary_base = 0;     /* mmap region (for munmap) */
static size_t g_rpx1_canary_sz = 0;
static int  g_rpx1_armed = 0;

static void* rpx1_canary_malloc(size_t n){
    size_t need = RPX1_HASH_ENTRIES * 32;
    if (n < need) return malloc(n);
    size_t pagesz = 4096;
    size_t sz = ((need + pagesz - 1) / pagesz) * pagesz + pagesz;
    u8* m = mmap(0, sz, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) return malloc(n);
    mprotect(m + sz - pagesz, pagesz, PROT_NONE);
    g_rpx1_canary_base = m; g_rpx1_canary_sz = sz;
    return m;
}

void pmt_test_arm_hashes_guard(int on){
    if (on){ g_rpx1_alloc = rpx1_canary_malloc; g_rpx1_armed = 1; }
    else   { g_rpx1_alloc = 0; g_rpx1_armed = 0; }
}

/* run the command with the guard-page canary armed, in a forked child so a
 * real overflow fault is observable rather than fatal. Returns the child's
 * outcome: 0 = exited with ec (in *ec_out), -SIG = killed by signal
 * (SIGSEGV = the copy wrote past the allocation). */
const char* pmt_test_verify_msg(const char* proof_hex, long* ec_out);
long pmt_test_verify_guarded(const char* proof_hex, int* sig_out){
    /* arm IN THE CHILD so the canary buffer is this process's to fault on */
    int pipefd[2]; if (pipe(pipefd) != 0) return -1;
    pid_t pid = fork();
    if (pid == 0){
        close(pipefd[0]);
        g_rpx1_alloc = rpx1_canary_malloc;
        long ec = 0; pmt_test_verify_msg(proof_hex, &ec);
        long out = (ec < 0) ? ec : 0;
        ssize_t w = write(pipefd[1], &out, sizeof out); (void)w;
        _exit(0);
    }
    close(pipefd[1]);
    long out = 0;
    ssize_t r = read(pipefd[0], &out, sizeof out); (void)r;
    close(pipefd[0]);
    int st = 0; waitpid(pid, &st, 0);
    if (WIFSIGNALED(st)){ if (sig_out) *sig_out = WTERMSIG(st); return -WTERMSIG(st); }
    if (sig_out) *sig_out = 0;
    return (r == (ssize_t)sizeof out) ? out : -1;
}

static int cmd_gettxoutproof(const rj_val* params, rj_val** res, long* ec, const char** em){
    if (!params || params->typ != RJ_ARR || params->nitems < 1 || params->items[0]->typ != RJ_ARR){
        *ec = -8; *em = "Invalid parameter, expected array of txids"; return 0; }
    const rj_val* txarr = params->items[0];
    if (txarr->nitems < 1){ *ec = -8; *em = "Parameter 'txids' cannot be empty"; return 0; }
    refresh(); long h;
    if (param_present(params, 1)){
        if (!lookup_block_param(params, 1, 1, &h, ec, em)) return 0;
    } else {
        /* No blockhash given. Core's own order: try the txid index (built
         * offline, daemon/bmc_build_tx_index, or maintained live by
         * daemon/tx_index_tail.c) on the FIRST requested txid -- exactly
         * one lookup, since a proof only makes sense when every txid in the
         * request lives in the SAME block, and the loop below already
         * confirms that for the rest.
         *
         * This used to be an unconditional "-5, a blockhash is required
         * with no txindex" -- true in 2026-08-21 when txindex did not
         * exist, false since 2026-08-26 when it landed (audit finding,
         * 2026-09-03: the stated REASON was wrong, not just the message). */
        if (txarr->items[0]->typ != RJ_STR || strlen(txarr->items[0]->str) != 64){
            *ec = -8; *em = "Invalid txid"; return 0; }
        u8 first_disp[32];
        for (int k = 0; k < 32; k++){
            int hi = hex1(txarr->items[0]->str[k*2]), lo = hex1(txarr->items[0]->str[k*2+1]);
            if (hi < 0 || lo < 0){ *ec = -8; *em = "Invalid txid"; return 0; }
            first_disp[k] = (u8)(hi<<4|lo);
        }
        u8 first_wire[32]; for (int i = 0; i < 32; i++) first_wire[i] = first_disp[31-i];
        long th; u32 toff, tlen;
        if (txi_lookup(first_wire, &th, &toff, &tlen)){
            (void)toff; (void)tlen; h = th;
        } else {
            txi_open();
            if (txi_have()){
                static char nomsg[288];
                long cov_to = txi_coverage_to();     /* RPX-8 */
                snprintf(nomsg, sizeof nomsg,
                         "Transaction not found in the txid index (covers heights %ld..%ld); "
                         "if the transaction is outside that range, rebuild the index over it "
                         "or pass the block hash.", txi_runs_from(), cov_to);
                *ec = -5; *em = nomsg; return 0;
            }
            /* txindex=0 is Core without -txindex: after its UTXO lookup
             * misses, Core's words are "Transaction not yet in block" */
            if (!ix_on(g_ix_txindex)){ *ec = -5; *em = "Transaction not yet in block"; return 0; }
            *ec = -5; *em = "No txid index built (daemon/bmc_build_tx_index) and no block hash given -- "
                            "pass the block hash, or build the index to locate a confirmed "
                            "transaction by txid alone."; return 0;
        }
    }

    static u8 (*leaves)[32]; if (!leaves){ leaves = malloc(sizeof(*leaves)*PMT_MAX_TX); if(!leaves){*ec=-7;*em="oom";return 0;} }
    long ntx = pmt_block_txids(h, leaves, PMT_MAX_TX);
    if (ntx < 0){ *ec = -1; *em = "Block decode failed"; return 0; }

    u8* match = calloc((size_t)ntx, 1); if (!match){ *ec=-7; *em="oom"; return 0; }
    for (size_t t=0; t<txarr->nitems; t++){
        const rj_val* e = txarr->items[t];
        if (e->typ != RJ_STR || strlen(e->str) != 64){ free(match); *ec=-8; *em="Invalid txid"; return 0; }
        u8 want[32];  /* display hex -> wire order */
        for (int k=0;k<32;k++){ int hi=hex1(e->str[k*2]), lo=hex1(e->str[k*2+1]); if(hi<0||lo<0){free(match);*ec=-8;*em="Invalid txid";return 0;} want[31-k]=(u8)(hi<<4|lo); }
        int found=0; for (long i=0;i<ntx;i++) if (!memcmp(leaves[i], want, 32)){ match[i]=1; found=1; break; }
        if (!found){ free(match); *ec=-5; *em="Transaction not found in specified block"; return 0; }
    }
    /* build the partial merkle tree */
    static u8 (*hashes)[32]; if(!hashes){ hashes=malloc(sizeof(*hashes)*(PMT_MAX_TX+64)); if(!hashes){free(match);*ec=-7;*em="oom";return 0;} }
    static u8* bits; if(!bits){ bits=malloc(PMT_MAX_TX*2+64); if(!bits){free(match);*ec=-7;*em="oom";return 0;} }
    pmt_build_t b = { (const u8(*)[32])leaves, match, (u32)ntx, hashes, 0, bits, 0 };
    pmt_build(&b, pmt_height((u32)ntx), 0);
    free(match);
    /* serialize: header(80) || u32 ntx LE || cs(nhash) || hashes || cs(nbytes) || flags */
    u8 hdr[80]; if (read_block_prefix(h, hdr, 80) != 1){ *ec=-1; *em="Block not available"; return 0; }
    u32 nflagbytes = (b.nbits + 7) / 8;
    size_t cap = 80 + 4 + 9 + (size_t)b.nhash*32 + 9 + nflagbytes;
    u8* buf = malloc(cap); if (!buf){ *ec=-7; *em="oom"; return 0; }
    size_t o = 0;
    memcpy(buf+o, hdr, 80); o += 80;
    buf[o++]=(u8)ntx; buf[o++]=(u8)(ntx>>8); buf[o++]=(u8)((u32)ntx>>16); buf[o++]=(u8)((u32)ntx>>24);
    o += pmt_put_cs(buf+o, b.nhash);
    for (u32 i=0;i<b.nhash;i++){ memcpy(buf+o, hashes[i], 32); o += 32; }
    o += pmt_put_cs(buf+o, nflagbytes);
    memset(buf+o, 0, nflagbytes);
    for (u32 i=0;i<b.nbits;i++) if (bits[i]) buf[o + i/8] |= (u8)(1u << (i%8));
    o += nflagbytes;
    char* hx = malloc(o*2 + 1); if (!hx){ free(buf); *ec=-7; *em="oom"; return 0; }
    hex_of(hx, buf, o); free(buf);
    *res = rj_str(hx); free(hx);
    return 1;
}

static int cmd_verifytxoutproof(const rj_val* params, rj_val** res, long* ec, const char** em){
    const char* proof = rpc_param_str(params, 0, ec, em); if (!proof) return 0;
    size_t hn = strlen(proof); if (hn < (80+5)*2 || (hn & 1)){ *ec=-8; *em="Invalid proof"; return 0; }
    size_t bn = hn/2; u8* buf = malloc(bn); if (!buf){ *ec=-7; *em="oom"; return 0; }
    for (size_t i=0;i<bn;i++){ int hi=hex1(proof[i*2]),lo=hex1(proof[i*2+1]); if(hi<0||lo<0){free(buf);*ec=-8;*em="Invalid proof hex";return 0;} buf[i]=(u8)(hi<<4|lo); }
    const u8* p = buf; const u8* end = buf + bn;
    if (p + 84 > end){ free(buf); *ec=-8; *em="Invalid proof"; return 0; }
    const u8* hdr = p; p += 80;
    u32 ntx = rd32(p); p += 4;
    /* RPX-1 fix (audit 2026-09-03): cap ntx BEFORE anything derived from it
     * is read or copied. nhash is bounded by ntx below, and the copy loop
     * writes into a PMT_MAX_TX+64 entry buffer, so an unbounded ntx let a
     * caller with ntx > PMT_MAX_TX drive the copy past the allocation
     * (nhash <= ntx+64 admitted PMT_MAX_TX+65 entries). Core rejects
     * nTransactions > MAX_SIZE at deserialisation and nHashes >
     * nTransactions at the CPartialMerkleTree level; our equivalents are
     * PMT_MAX_TX and nhash > ntx, both enforced before the reads
     * (merkleblock.cpp never sizes a buffer to the untrusted count). */
    if (ntx == 0 || ntx > PMT_MAX_TX){ free(buf); *ec=-8; *em="Invalid proof"; return 0; }
    u64 c; u64 nhash = read_varint(p, end, &c); if (!c || nhash > ntx){ free(buf); *ec=-8; *em="Invalid proof"; return 0; } p += c;
    if (p + nhash*32 > end){ free(buf); *ec=-8; *em="Invalid proof"; return 0; }
    static u8 (*hashes)[32];
    if(!hashes){ hashes = (g_rpx1_alloc ? (u8(*)[32])g_rpx1_alloc(sizeof(*hashes)*(PMT_MAX_TX+64))
                                        : malloc(sizeof(*hashes)*(PMT_MAX_TX+64))); }
    for (u64 i=0;i<nhash;i++){ memcpy(hashes[i], p, 32); p += 32; }
    u64 nfb = read_varint(p, end, &c); if (!c){ free(buf); *ec=-8; *em="Invalid proof"; return 0; } p += c;
    if (p + nfb > end || nfb*8 > PMT_MAX_TX*2+64){ free(buf); *ec=-8; *em="Invalid proof"; return 0; }
    static u8* bits; if(!bits){ bits=malloc(PMT_MAX_TX*2+64); }
    u32 nbits = (u32)(nfb*8);
    for (u32 i=0;i<nbits;i++) bits[i] = (p[i/8] >> (i%8)) & 1;
    static u8 (*matched)[32]; if(!matched){ matched=malloc(sizeof(*matched)*(PMT_MAX_TX)); }
    pmt_extract_t e = { (const u8(*)[32])hashes, (u32)nhash, 0, bits, nbits, 0, matched, 0, 0 };
    u8 root[32]; pmt_extract(&e, ntx, pmt_height(ntx), 0, root);
    /* BIP37 validity: every hash and every bit consumed, no error */
    int ok = !e.bad && e.hpos == nhash && ((e.bpos + 7)/8) == nfb;
    if (ok && memcmp(root, hdr + 36, 32) != 0) ok = 0;   /* root must match header */
    /* block must be in our chain */
    long h_out = -1;
    if (ok){ u8 bh[32], disp[32]; sha256d(bh, hdr, 80);   /* wire order */
        for (int i=0;i<32;i++) disp[i]=bh[31-i];           /* height_by_hash wants display order */
        if (!height_by_hash(disp, &h_out)) ok = 0; }
    rj_val* arr = rj_arr();
    if (ok){ for (u32 i=0;i<e.nmatched;i++){ char hx[65]; hex_rev(hx, matched[i], 32); rj_arr_push(arr, rj_str(hx)); } }
    free(buf);
    *res = arr;   /* empty array if the proof is invalid or not in chain, like Core */
    return 1;
}

/* ---- decodescript (util): classify a redeem/script hex like Core ----------
 * Faithful port of src/rpc/rawtransaction.cpp decodescript: ScriptToUniv
 * (no hex at top level) + the p2sh / segwit wrappers, gated exactly as Core
 * gates them (can_wrap / can_wrap_P2WSH). "desc" is the one documented
 * omission (no descriptor engine) -- everything else diffs against Core. */
static int ds_op_success(u8 op){            /* IsOpSuccess (tapscript) */
    return op==80 || op==98 || (op>=126&&op<=129) || (op>=131&&op<=134) ||
           (op>=137&&op<=138) || (op>=141&&op<=142) || (op>=149&&op<=153) ||
           (op>=187&&op<=254);
}
static int ds_valid_ops(const u8* s, size_t n){   /* CScript::HasValidOps */
    const u8* pc=s; const u8* end=s+n; u8 op; const u8* d; size_t dl;
    while (pc < end){
        if (!script_getop(&pc, end, &op, &d, &dl)) return 0;
        if (op > 0xb9 /*MAX_OPCODE=OP_NOP10*/) return 0;
        if (dl > 520 /*MAX_SCRIPT_ELEMENT_SIZE*/) return 0;
    }
    return 1;
}
static int ds_compressed_pk(const u8* d, size_t dl){ return dl==33 && (d[0]==0x02||d[0]==0x03); }
/* P2SH address of an arbitrary script; 1 on success. */
static int ds_p2sh_addr(const u8* s, size_t n, char* out, long cap){
    u8 h[20]; hash160(h, s, (long long)n);
    u8 spk[23]; spk[0]=0xa9; spk[1]=0x14; memcpy(spk+2,h,20); spk[22]=0x87;
    return wallet_script_to_address(out, cap, spk, 23) > 0 && out[0];
}

static int desc_checksum(const char* span, char out[9]);   /* defined below */
int rpc_chain_desc_checksum(const char* span, char out[9]){ return desc_checksum(span, out); }

/* InferDescriptor for a bare scriptPubKey with no keystore (Core
 * descriptor.cpp InferScript fallbacks): pk()/multi() when the key material is
 * in the script, rawtr() for a taproot output key, addr() for a hash-only
 * standard type, else raw(). Returns the inner descriptor string (no
 * checksum), malloc'd; caller frees. */
static char* desc_inner_of(const u8* s, size_t n){
    const char* type = script_type(s, n);
    char* d = NULL;
    if (!strcmp(type,"pubkey")){
        size_t pl = s[0]; d = malloc(4 + pl*2 + 2);
        if (d){ memcpy(d,"pk(",3); hex_of(d+3, s+1, pl); strcpy(d+3+pl*2, ")"); }
    } else if (!strcmp(type,"multisig")){
        int m = 0; small_int(s[0], &m);
        d = malloc(n*2 + 32);
        if (d){ int off = sprintf(d, "multi(%d", m);
            const u8* pc=s+1; const u8* end=s+n-2; u8 op; const u8* dp; size_t dl;
            while (pc<end){ if(!script_getop(&pc,end,&op,&dp,&dl)) break; d[off++]=','; hex_of(d+off,dp,dl); off += (int)dl*2; }
            d[off++]=')'; d[off]=0; }
    } else if (!strcmp(type,"witness_v1_taproot")){
        d = malloc(6 + 64 + 2);
        if (d){ memcpy(d,"rawtr(",6); hex_of(d+6, s+2, 32); strcpy(d+6+64, ")"); }
    } else if (!strcmp(type,"pubkeyhash")||!strcmp(type,"scripthash")||
               !strcmp(type,"witness_v0_keyhash")||!strcmp(type,"witness_v0_scripthash")){
        char addr[128]; addr[0]=0;
        if (wallet_script_to_address(addr, sizeof addr, s, (long)n) > 0 && addr[0]){
            d = malloc(strlen(addr)+8); if (d) sprintf(d, "addr(%s)", addr);
        }
    }
    if (!d){                                              /* raw() fallback */
        d = malloc(n*2 + 8);
        if (d){ memcpy(d,"raw(",4); hex_of(d+4, s, n); strcpy(d+4+n*2, ")"); }
    }
    return d;
}
/* wrap an inner descriptor string with Core's #checksum; malloc'd, caller frees. */
static char* desc_with_checksum(const char* inner){
    if (!inner) return NULL;
    char cks[9]; if (!desc_checksum(inner, cks)) return NULL;
    char* out = malloc(strlen(inner) + 10);
    if (out) sprintf(out, "%s#%s", inner, cks);
    return out;
}

static int cmd_decodescript(const rj_val* params, rj_val** res, long* ec, const char** em){
    const char* hex = rpc_param_str(params, 0, ec, em); if (!hex) return 0;
    size_t hn = strlen(hex);
    if (hn & 1){ *ec = -8; *em = "argument must be hexadecimal string (not '...')"; return 0; }
    size_t n = hn/2;
    u8* s = n ? malloc(n) : (u8*)"";
    if (n && !s){ *ec=-7; *em="oom"; return 0; }
    for (size_t i=0;i<n;i++){ int hi=hex1(hex[i*2]),lo=hex1(hex[i*2+1]); if(hi<0||lo<0){ if(n)free(s); *ec=-8; *em="argument must be hexadecimal string"; return 0; } s[i]=(u8)(hi<<4|lo); }

    /* --- ScriptToUniv, include_hex=false, include_address=true --- */
    rj_val* o = rj_obj();
    char* a = script_asm(s, n, 0); rj_obj_set(o,"asm", rj_str(a?a:"")); free(a);
    { char* di = desc_inner_of(s, n); char* dc = desc_with_checksum(di);
      if (dc){ rj_obj_set(o,"desc", rj_str(dc)); free(dc); } free(di); }
    const char* type = script_type(s, n);
    { char addr[128]; addr[0]=0;
      if (wallet_script_to_address(addr, sizeof addr, s, (long)n) > 0 && addr[0]) rj_obj_set(o,"address", rj_str(addr)); }
    rj_obj_set(o,"type", rj_str(type));

    /* --- can_wrap --- */
    int cand = !strcmp(type,"multisig")||!strcmp(type,"nonstandard")||!strcmp(type,"pubkey")||
               !strcmp(type,"pubkeyhash")||!strcmp(type,"witness_v0_keyhash")||!strcmp(type,"witness_v0_scripthash");
    int can_wrap = 0;
    if (cand){
        can_wrap = ds_valid_ops(s,n) && !script_unspendable(s,n);
        if (can_wrap){                                   /* no OP_CHECKSIGADD / OP_SUCCESSx */
            const u8* pc=s; const u8* end=s+n; u8 op; const u8* d; size_t dl;
            while (pc<end){ if(!script_getop(&pc,end,&op,&d,&dl)){ can_wrap=0; break; }
                            if (op==0xba || ds_op_success(op)){ can_wrap=0; break; } }
        }
    }
    if (can_wrap){
        char p2sh[128]; if (ds_p2sh_addr(s,n,p2sh,sizeof p2sh)) rj_obj_set(o,"p2sh", rj_str(p2sh));

        /* --- can_wrap_P2WSH --- */
        int wsh = 0;
        if (!strcmp(type,"nonstandard")||!strcmp(type,"pubkeyhash")) wsh = 1;
        else if (!strcmp(type,"pubkey")){ wsh = ds_compressed_pk(s+1, s[0]); }
        else if (!strcmp(type,"multisig")){
            wsh = 1; const u8* pc=s+1; const u8* end=s+n-2; u8 op; const u8* d; size_t dl;
            while (pc<end){ if(!script_getop(&pc,end,&op,&d,&dl)){ wsh=0; break; }
                            if (dl!=1 && !ds_compressed_pk(d,dl)){ wsh=0; break; } }
        }
        if (wsh){
            u8 wspk[34]; size_t wl;
            if (!strcmp(type,"pubkey")){ u8 h[20]; hash160(h, s+1, (long long)s[0]); wspk[0]=0x00; wspk[1]=0x14; memcpy(wspk+2,h,20); wl=22; }
            else if (!strcmp(type,"pubkeyhash")){ wspk[0]=0x00; wspk[1]=0x14; memcpy(wspk+2, s+3, 20); wl=22; }
            else { u8 h[32]; sha256_full(h, s, (long long)n); wspk[0]=0x00; wspk[1]=0x20; memcpy(wspk+2,h,32); wl=34; }
            rj_val* sr = script_pubkey_json_x(wspk, wl, 0);   /* segwit supplies its own desc below */
            /* segwit desc: P2WPKH -> addr() (no inner known); P2WSH -> wsh(inner
             * descriptor of the original script), matching Core's provider. */
            char* sdc;
            if (wl == 22){ char* di = desc_inner_of(wspk, wl); sdc = desc_with_checksum(di); free(di); }
            else { char* di = desc_inner_of(s, n);
                   if (di && !strncmp(di, "raw(", 4)){    /* inner not a proper descriptor -> addr() */
                       free(di); di = desc_inner_of(wspk, wl); sdc = desc_with_checksum(di); free(di);
                   } else {
                       char* w = di ? malloc(strlen(di)+6) : NULL;
                       if (w) sprintf(w, "wsh(%s)", di);
                       sdc = desc_with_checksum(w); free(w); free(di);
                   } }
            if (sdc){ rj_obj_set(sr,"desc", rj_str(sdc)); free(sdc); }
            char pss[128]; if (ds_p2sh_addr(wspk, wl, pss, sizeof pss)) rj_obj_set(sr,"p2sh-segwit", rj_str(pss));
            rj_obj_set(o,"segwit", sr);
        }
    }
    if (n) free(s);
    *res = o;
    return 1;
}

/* ---- createmultisig (util): build an m-of-n multisig address ---------------
 * Core's rpc/output_script.cpp createmultisig + rpc/util.cpp
 * AddAndGetMultisigDestination. Pure: validate the pubkeys (on-curve, via
 * pubkey_parse = CPubKey::IsFullyValid), assemble the redeemScript, and derive
 * the address for the requested output type. Uncompressed keys force legacy
 * (and, if a segwit type was asked for, add Core's warning). The "descriptor"
 * field is the one omission -- no descriptor engine (same as decodescript's
 * "desc"). */
extern int pubkey_parse(const u8* pub, unsigned long publen, u64 qx[4], u64 qy[4]);

/* CScript << int for a 0..20 count: OP_0 / OP_1..OP_16, else a 1-byte push. */
static size_t cms_push_count(u8* d, int v){
    if (v == 0){ d[0] = 0x00; return 1; }
    if (v >= 1 && v <= 16){ d[0] = (u8)(0x50 + v); return 1; }
    d[0] = 0x01; d[1] = (u8)v; return 2;             /* CScriptNum, v <= 20 */
}
static int cms_p2sh_addr(const u8* s, size_t n, char* out, long cap){
    u8 h[20]; hash160(h, s, (long long)n);
    u8 spk[23]; spk[0]=0xa9; spk[1]=0x14; memcpy(spk+2,h,20); spk[22]=0x87;
    return wallet_script_to_address(out, cap, spk, 23) > 0 && out[0];
}

/* Core's descriptor checksum (descriptor.cpp DescriptorChecksum): appends the
 * 8-char "#..." suffix to a descriptor string. Fills out[9]; 0 if `span` holds
 * a char outside the descriptor input charset. */
static u64 desc_polymod(u64 c, int val){
    u8 c0 = (u8)(c >> 35);
    c = ((c & 0x7ffffffffULL) << 5) ^ (u64)val;
    if (c0 & 1)  c ^= 0xf5dee51989ULL;
    if (c0 & 2)  c ^= 0xa9fdca3312ULL;
    if (c0 & 4)  c ^= 0x1bab10e32dULL;
    if (c0 & 8)  c ^= 0x3706b1677aULL;
    if (c0 & 16) c ^= 0x644d626ffdULL;
    return c;
}
static int desc_checksum(const char* span, char out[9]){
    static const char* IN =
        "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ";
    static const char* CK = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    u64 c = 1; int cls = 0, clscount = 0;
    for (const char* p = span; *p; p++){
        const char* q = strchr(IN, *p); if (!q) return 0;
        int pos = (int)(q - IN);
        c = desc_polymod(c, pos & 31);
        cls = cls * 3 + (pos >> 5);
        if (++clscount == 3){ c = desc_polymod(c, cls); cls = 0; clscount = 0; }
    }
    if (clscount > 0) c = desc_polymod(c, cls);
    for (int j = 0; j < 8; ++j) c = desc_polymod(c, 0);
    c ^= 1;
    for (int j = 0; j < 8; ++j) out[j] = CK[(c >> (5 * (7 - j))) & 31];
    out[8] = 0;
    return 1;
}

/* ---- descriptor engine: getdescriptorinfo + deriveaddresses ----------------
 * Core rpc/output_script.cpp over descriptor.c, this node's port of Core's
 * descriptor.cpp: pk/pkh/wpkh/combo, multi/sortedmulti, sh/wsh wrappers,
 * tr with script trees (multi_a/sortedmulti_a leaves), rawtr, addr, raw;
 * hex, x-only, WIF, xpub/xprv keys with origins, paths and ranges. Expansion
 * is byte-identical to Core on its own descriptor_tests.cpp vectors
 * (tests/test_descriptor_vectors). Miniscript and musig() are refused by
 * name. */
#include "descriptor.h"
extern int wscan_spk_h160(const unsigned char* spk, unsigned long len, const unsigned char** h);

/* parse for an RPC: Core's exact checksum messages; deriveaddresses REQUIRES
 * a checksum, getdescriptorinfo verifies one when present */
static int rpcdesc_parse(const char* in, int need_checksum, descr_t* d, long* ec, const char** em){
    static char perr[256];
    if (need_checksum && !strchr(in, '#')){ *ec=-5; *em="Missing checksum"; return 0; }
    char err[256];
    if (!descr_parse(in, d, err, sizeof err)){ snprintf(perr, sizeof perr, "%s", err); *ec=-5; *em=perr; return 0; }
    return 1;
}
/* the single address at range index idx (Core ExtractDestination: bare pk,
 * bare multisig and combo have none) */
static int rpcdesc_address_at(const descr_t* d, long idx, char* out, long cap, long* ec, const char** em){
    static char perr[256];
    descr_spk_t sp[4]; int n = descr_expand(d, idx, sp, 4);
    if (n < 0){ const char* e = descr_last_error(); snprintf(perr, sizeof perr, "%s", e[0] ? e : "Key derivation failed"); *ec=-5; *em=perr; return 0; }
    if (n != 1 || !descr_has_address(d)){ *ec=-5; *em="Descriptor does not have a corresponding address"; return 0; }
    out[0]=0;
    if (wallet_script_to_address(out, cap, sp[0].spk, sp[0].len) <= 0 || !out[0]){ *ec=-5; *em="Descriptor does not have a corresponding address"; return 0; }
    return 1;
}

static int cmd_getdescriptorinfo_impl(const rj_val* params, rj_val** res, long* ec, const char** em, descr_t* d){
    const char* in = rpc_param_str(params, 0, ec, em); if (!in) return 0;
    if (!rpcdesc_parse(in, 0, d, ec, em)) return 0;
    /* "descriptor": the public form with ITS checksum; "checksum": the
     * checksum of the descriptor as given (Core reports both) */
    static char pub[1500], full[1520];
    if (!descr_to_string(d, 0, pub, sizeof pub)){ *ec=-5; *em="Descriptor too long"; return 0; }
    char pcs[9]; descr_checksum(pub, pcs);
    snprintf(full, sizeof full, "%s#%s", pub, pcs);
    int t = d->nodes[d->root].type;
    rj_val* o = rj_obj();
    rj_obj_set(o,"descriptor", rj_str(full));
    rj_obj_set(o,"checksum", rj_str(d->checksum));
    rj_obj_set(o,"isrange", rj_bool(d->ranged));
    rj_obj_set(o,"issolvable", rj_bool(t != DN_RAW && t != DN_ADDR));   /* addr()/raw() carry no key */
    rj_obj_set(o,"hasprivatekeys", rj_bool(d->has_priv));
    if (descr_multipath_n(d) > 1){                                       /* BIP389: "descriptor" is the first expansion; all of them here */
        rj_val* arr = rj_arr();
        for (int sel = 0; sel < descr_multipath_n(d); sel++){
            descr_multipath_select(d, sel);
            if (!descr_to_string(d, 0, pub, sizeof pub)) continue;
            char c2[9]; descr_checksum(pub, c2); snprintf(full, sizeof full, "%s#%s", pub, c2);
            rj_arr_push(arr, rj_str(full));
        }
        descr_multipath_select(d, 0);
        rj_obj_set(o,"multipath_expansion", arr);
    }
    *res = o;
    return 1;
}
static int cmd_getdescriptorinfo(const rj_val* params, rj_val** res, long* ec, const char** em){
    descr_t* d = malloc(sizeof *d); if (!d){ *ec=-7; *em="oom"; return 0; }
    int r = cmd_getdescriptorinfo_impl(params, res, ec, em, d); free(d); return r;
}

static int cmd_deriveaddresses_impl(const rj_val* params, rj_val** res, long* ec, const char** em, descr_t* d){
    const char* in = rpc_param_str(params, 0, ec, em); if (!in) return 0;
    if (!rpcdesc_parse(in, 1, d, ec, em)) return 0;

    /* range argument (params[1]): int N -> [0,N]; [a,b] -> [a,b]; inclusive. */
    long begin=0, end=0; int have_range=0;
    if (params && params->typ==RJ_ARR && params->nitems>=2){
        const rj_val* r = params->items[1];
        if (r->typ==RJ_NUM){ have_range=1; begin=0; end=(long)strtoll(r->str,NULL,10); }
        else if (r->typ==RJ_ARR && r->nitems==2 && r->items[0]->typ==RJ_NUM && r->items[1]->typ==RJ_NUM){
            have_range=1; begin=(long)strtoll(r->items[0]->str,NULL,10); end=(long)strtoll(r->items[1]->str,NULL,10); }
        else if (r->typ!=RJ_NULL){ *ec=-8; *em="Invalid range"; return 0; }
    }
    if (d->ranged && !have_range){ *ec=-8; *em="Range must be specified for a ranged descriptor"; return 0; }
    if (!d->ranged && have_range){ *ec=-8; *em="Range should not be specified for an un-ranged descriptor"; return 0; }
    if (have_range){
        if (begin<0 || end<0){ *ec=-8; *em="Range should be greater or equal than 0"; return 0; }
        if (end<begin){ *ec=-8; *em="Range specified as [begin,end] must not have begin after end"; return 0; }
        if (end-begin > 100000){ *ec=-8; *em="Range is too large"; return 0; }
    }
    long lo = d->ranged?begin:0, hi = d->ranged?end:0;
    int nmp = descr_multipath_n(d);
    rj_val* outer = nmp > 1 ? rj_arr() : NULL;                           /* BIP389: one address list per expansion, in specifier order */
    for (int sel = 0; sel < nmp; sel++){
        if (nmp > 1) descr_multipath_select(d, sel);
        rj_val* arr = rj_arr();
        for (long i=lo; i<=hi; i++){
            char addr[128];
            if (!rpcdesc_address_at(d, i, addr, sizeof addr, ec, em)){ rj_free(arr); if (outer) rj_free(outer); return 0; }
            rj_arr_push(arr, rj_str(addr));
        }
        if (outer) rj_arr_push(outer, arr); else { *res = arr; return 1; }
    }
    *res = outer;
    return 1;
}
static int cmd_deriveaddresses(const rj_val* params, rj_val** res, long* ec, const char** em){
    descr_t* d = malloc(sizeof *d); if (!d){ *ec=-7; *em="oom"; return 0; }
    int r = cmd_deriveaddresses_impl(params, res, ec, em, d); free(d); return r;
}

/* ---- exported descriptor API (wallet management) ---------------------------
 * rpc_wallet_ops.c's importdescriptors / watch-only wallets use the SAME
 * engine, without a second one growing next to it. Three entry points:
 *
 *   rpc_desc_normalize  checksum-verify (or append) and classify;
 *   rpc_desc_expand     the 20 bytes to SCAN for over an index range -- the
 *                       key hash for pkh/wpkh, the script hash for sh(...),
 *                       the first 20 bytes of the 32-byte program for
 *                       wsh(...)/tr(...) (wallet_scan.c matches every one of
 *                       those forms by that 20-byte compare);
 *   rpc_desc_address_at the address at one index, byte-identical to what
 *                       deriveaddresses answers (same code path).
 *
 * Script types reported: 0 pkh, 1 wpkh, 2 sh(...), 3 wsh(...), 4 tr(...),
 * 5 addr/raw. Descriptors whose expansion has no single address (bare pk,
 * bare multisig, combo) are refused for wallet use with a reason -- a
 * watch-only wallet must only claim scripts it can recognize in the chain
 * scan; private-key descriptors are refused because this wallet holds no
 * imported keys. */
static int rpc_desc_normalize_impl(const char* in, char* out, long cap, int* is_range,
                       char* err, unsigned long errcap, descr_t* d){
    char e[256];
    if (!descr_parse(in, d, e, sizeof e)){ snprintf(err,errcap,"%s", e); return 0; }
    if (d->has_priv){ snprintf(err,errcap,"private-key descriptors are not supported for import"); return 0; }
    if (!descr_has_address(d)){
        snprintf(err,errcap,"only descriptors with one address per index (pkh, wpkh, sh, wsh, tr, addr) can be imported for watching"); return 0; }
    if (is_range) *is_range = d->ranged;
    if ((long)snprintf(out, (size_t)cap, "%s#%s", d->text, d->checksum) >= cap){
        snprintf(err,errcap,"Descriptor too long"); return 0; }
    return 1;
}
/* BIP389 for importdescriptors: the number of expansions of `in` (1 when it is
 * not multipath), writing each expansion's public form + checksum into out[]
 * (up to cap). 0 with err on a parse error. */
int rpc_desc_multipath_expand(const char* in, char (*out)[340], int cap, char* err, unsigned long errcap){
    descr_t* d = malloc(sizeof *d); if (!d){ snprintf(err,errcap,"oom"); return 0; }
    char e[256];
    if (!descr_parse(in, d, e, sizeof e)){ snprintf(err,errcap,"%s", e); free(d); return 0; }
    int n = descr_multipath_n(d); if (n > cap) n = cap;
    for (int sel = 0; sel < n; sel++){
        char pub[1500]; descr_multipath_select(d, sel);
        if (!descr_to_string(d, 0, pub, sizeof pub) || strlen(pub) + 10 > 340){ snprintf(err,errcap,"Descriptor too long"); free(d); return 0; }
        char c2[9]; descr_checksum(pub, c2); snprintf(out[sel], 340, "%s#%s", pub, c2);
    }
    free(d); return n;
}
int rpc_desc_normalize(const char* in, char* out, long cap, int* is_range,
                       char* err, unsigned long errcap){
    descr_t* d = malloc(sizeof *d); if (!d){ snprintf(err,errcap,"oom"); return 0; }
    int r = rpc_desc_normalize_impl(in, out, cap, is_range, err, errcap, d); free(d); return r;
}

static long rpc_desc_expand_impl(const char* in, long start, long count,
                     unsigned char (*h160s)[20], long cap, int* script_type,
                     char* err, unsigned long errcap, descr_t* d){
    char e[256];
    if (!descr_parse(in, d, e, sizeof e)){ snprintf(err,errcap,"%s", e); return -1; }
    if (!d->ranged){ start = 0; count = 1; }
    long n = 0;
    for (long i = start; i < start+count && n < cap; i++, n++){
        descr_spk_t sp[4]; int k = descr_expand(d, i, sp, 4);
        if (k != 1){ snprintf(err,errcap,"%s", k < 0 ? descr_last_error() : "Descriptor does not have a corresponding address"); return -1; }
        const unsigned char* h;
        if (!wscan_spk_h160(sp[0].spk, (unsigned long)sp[0].len, &h)){ snprintf(err,errcap,"Descriptor script cannot be scanned for"); return -1; }
        memcpy(h160s[n], h, 20);
        if (script_type && n == 0){
            int t = d->nodes[d->root].type;
            *script_type = t==DN_PKH ? 0 : t==DN_WPKH ? 1 : t==DN_SH ? 2 : t==DN_WSH ? 3 : (t==DN_TR||t==DN_RAWTR) ? 4 : 5;
        }
    }
    return n;
}
long rpc_desc_expand(const char* in, long start, long count,
                     unsigned char (*h160s)[20], long cap, int* script_type,
                     char* err, unsigned long errcap){
    descr_t* d = malloc(sizeof *d); if (!d){ snprintf(err,errcap,"oom"); return -1; }
    long r = rpc_desc_expand_impl(in, start, count, h160s, cap, script_type, err, errcap, d); free(d); return r;
}

static int rpc_desc_address_at_impl(const char* in, long idx, char* out, long cap,
                        char* err, unsigned long errcap, descr_t* d){
    char e[256];
    if (!descr_parse(in, d, e, sizeof e)){ snprintf(err,errcap,"%s", e); return 0; }
    long ec2; const char* em2;
    if (!rpcdesc_address_at(d, idx, out, cap, &ec2, &em2)){ snprintf(err,errcap,"%s", em2); return 0; }
    return 1;
}
int rpc_desc_address_at(const char* in, long idx, char* out, long cap,
                        char* err, unsigned long errcap){
    descr_t* d = malloc(sizeof *d); if (!d){ snprintf(err,errcap,"oom"); return 0; }
    int r = rpc_desc_address_at_impl(in, idx, out, cap, err, errcap, d); free(d); return r;
}

static int cmd_createmultisig(const rj_val* params, rj_val** res, long* ec, const char** em){
    long long req;
    if (!rpc_param_i64(params, 0, &req, ec, em)) return 0;
    if (!params || params->typ != RJ_ARR || params->nitems < 2 || params->items[1]->typ != RJ_ARR){
        *ec = -8; *em = "Invalid parameter, \"keys\" must be an array"; return 0; }
    const rj_val* keys = params->items[1];
    int n = (int)keys->nitems;

    /* 1. validate + collect every pubkey (Core: HexToPubKey before the count
     * checks, so a bad key is reported even when the count is also wrong). */
    static char keyerr[160];
    u8 (*pk)[65] = malloc((size_t)(n > 0 ? n : 1) * 65);
    int* pklen = malloc((size_t)(n > 0 ? n : 1) * sizeof(int));
    if (!pk || !pklen){ free(pk); free(pklen); *ec=-7; *em="oom"; return 0; }
    int uncompressed = 0;
    for (int i = 0; i < n; i++){
        const rj_val* e = keys->items[i];
        int bad = (e->typ != RJ_STR);
        size_t hl = bad ? 0 : strlen(e->str);
        int bytes = (int)(hl/2);
        if (bad || (hl & 1) || (bytes != 33 && bytes != 65)){
            snprintf(keyerr, sizeof keyerr, "Invalid public key: %s", bad ? "" : e->str);
            free(pk); free(pklen); *ec=-5; *em=keyerr; return 0; }
        for (int k = 0; k < bytes; k++){ int hi=hex1(e->str[k*2]),lo=hex1(e->str[k*2+1]);
            if (hi<0||lo<0){ snprintf(keyerr,sizeof keyerr,"Invalid public key: %s", e->str); free(pk);free(pklen);*ec=-5;*em=keyerr;return 0; }
            pk[i][k]=(u8)(hi<<4|lo); }
        u64 qx[4], qy[4];
        if (!pubkey_parse(pk[i], (unsigned long)bytes, qx, qy)){   /* on-curve / valid header */
            snprintf(keyerr, sizeof keyerr, "Invalid public key: %s", e->str);
            free(pk); free(pklen); *ec=-5; *em=keyerr; return 0; }
        pklen[i] = bytes;
        if (bytes == 65) uncompressed = 1;
    }

    /* 2. output type (default legacy) */
    const char* atype = "legacy";
    if (param_present(params, 2)){
        if (params->items[2]->typ != RJ_STR){ free(pk);free(pklen); *ec=-8; *em="Invalid address_type"; return 0; }
        atype = params->items[2]->str;
    }
    int otype;   /* 0 legacy, 1 p2sh-segwit, 2 bech32 */
    static char typeerr[96];
    if (!strcmp(atype,"legacy")) otype=0;
    else if (!strcmp(atype,"p2sh-segwit")) otype=1;
    else if (!strcmp(atype,"bech32")) otype=2;
    else if (!strcmp(atype,"bech32m")){ free(pk);free(pklen); *ec=-5; *em="createmultisig cannot create bech32m multisig addresses"; return 0; }
    else { snprintf(typeerr,sizeof typeerr,"Unknown address type '%s'", atype); free(pk);free(pklen); *ec=-5; *em=typeerr; return 0; }

    /* 3. count checks (AddAndGetMultisigDestination) */
    static char cnterr[160];
    if (req < 1){ free(pk);free(pklen); *ec=-8; *em="a multisignature address must require at least one key to redeem"; return 0; }
    if (n < req){ snprintf(cnterr,sizeof cnterr,"not enough keys supplied (got %d keys, but need at least %lld to redeem)", n, req); free(pk);free(pklen); *ec=-8; *em=cnterr; return 0; }
    if (n > 20){ snprintf(cnterr,sizeof cnterr,"Number of keys involved in the multisignature address creation > 20\nReduce the number"); free(pk);free(pklen); *ec=-8; *em=cnterr; return 0; }

    /* 4. redeemScript = OP_m <key>.. OP_n OP_CHECKMULTISIG */
    int requested_segwit = (otype != 0);
    if (uncompressed) otype = 0;                          /* force legacy */
    u8* redeem = malloc((size_t)n * 66 + 8); if (!redeem){ free(pk);free(pklen); *ec=-7;*em="oom"; return 0; }
    size_t rl = 0;
    rl += cms_push_count(redeem+rl, (int)req);
    for (int i=0;i<n;i++){ redeem[rl++]=(u8)pklen[i]; memcpy(redeem+rl,pk[i],pklen[i]); rl+=pklen[i]; }
    rl += cms_push_count(redeem+rl, n);
    redeem[rl++] = 0xae;
    /* descriptor inner (canonical lowercase keys): multi(m,k1,k2,...) */
    char* dinner = malloc((size_t)n * 132 + 32);
    size_t di = 0;
    if (dinner){
        di += (size_t)snprintf(dinner+di, 32, "multi(%d", (int)req);
        for (int i=0;i<n;i++){ dinner[di++]=','; hex_of(dinner+di, pk[i], (size_t)pklen[i]); di += (size_t)pklen[i]*2; }
        dinner[di++] = ')'; dinner[di] = 0;
    }
    free(pk); free(pklen);

    if (otype == 0 && rl > 520){
        static char szerr[96]; snprintf(szerr,sizeof szerr,"redeemScript exceeds size limit: %zu > 520", rl);
        free(redeem); free(dinner); *ec=-8; *em=szerr; return 0; }

    /* 5. address */
    char addr[128]; addr[0]=0;
    if (otype == 0){                                      /* legacy: P2SH(redeem) */
        cms_p2sh_addr(redeem, rl, addr, sizeof addr);
    } else if (otype == 2){                               /* bech32: P2WSH(redeem) */
        u8 h[32]; sha256_full(h, redeem, (long long)rl);
        u8 spk[34]; spk[0]=0x00; spk[1]=0x20; memcpy(spk+2,h,32);
        wallet_script_to_address(addr, sizeof addr, spk, 34);
    } else {                                              /* p2sh-segwit: P2SH(P2WSH(redeem)) */
        u8 h[32]; sha256_full(h, redeem, (long long)rl);
        u8 wspk[34]; wspk[0]=0x00; wspk[1]=0x20; memcpy(wspk+2,h,32);
        cms_p2sh_addr(wspk, 34, addr, sizeof addr);
    }

    rj_val* o = rj_obj();
    rj_obj_set(o, "address", rj_str(addr));
    { char* hx = malloc(rl*2+1); if (hx){ hex_of(hx, redeem, rl); rj_obj_set(o,"redeemScript", rj_str(hx)); free(hx); } }
    /* descriptor: sh(multi..) / wsh(multi..) / sh(wsh(multi..)) + checksum */
    if (dinner){
        char* dwrap = malloc(strlen(dinner) + 16);
        if (dwrap){
            if (otype == 0)      sprintf(dwrap, "sh(%s)", dinner);
            else if (otype == 2) sprintf(dwrap, "wsh(%s)", dinner);
            else                 sprintf(dwrap, "sh(wsh(%s))", dinner);
            char cks[9];
            if (desc_checksum(dwrap, cks)){
                char* desc = malloc(strlen(dwrap) + 10);
                if (desc){ sprintf(desc, "%s#%s", dwrap, cks); rj_obj_set(o,"descriptor", rj_str(desc)); free(desc); }
            }
            free(dwrap);
        }
    }
    if (requested_segwit && uncompressed){
        rj_val* w = rj_arr();
        rj_arr_push(w, rj_str("Unable to make chosen address type, please ensure no uncompressed public keys are present."));
        rj_obj_set(o, "warnings", w);
    }
    free(dinner);
    free(redeem);
    *res = o;
    return 1;
}

