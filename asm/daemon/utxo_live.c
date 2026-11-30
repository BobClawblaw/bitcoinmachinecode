/* daemon/utxo_live.c -- the live serve daemon's real-time UTXO application.
 *
 * Single writer: this module is only ever driven by the download worker
 * process (serve_download_worker in main.c), which owns the sole live,
 * writable utxo_lsm_* instance. Inbound serve children get their own
 * READ-ONLY view via a separate utxo_lsm_reload() at connection start (see
 * the compat shim added in a later stage) -- this file only implements the
 * writer side.
 *
 * Progress is tracked via a PERSISTED applied-height file, not a per-call
 * before/after diff of the store's tip the way do_outbound_sync tracks its
 * OWN sync progress in main.c. That distinction matters: after Stage 0
 * (idxscan_append_locked), blocks can land in the shared archive via EITHER
 * this process's own node_sync calls OR a sibling inbound-serve child's
 * .do_block write -- a local before/after diff would only ever see the
 * former. Comparing the store's true on-disk tip against a durable applied-
 * height counter picks up either path correctly.
 *
 * Sized much smaller than build_utxo.c's batch-scale memtable (millions of
 * slots) -- see UTXO_LIVE_SLOTS_LOG2 below -- so that a per-inbound-
 * connection-fork utxo_lsm_reload() (a full current-generation WAL replay)
 * stays cheap, and so manifest_n growth between compactions stays small
 * (manifest_n directly bounds .do_tx's per-lookup disk-run scan cost for
 * every inbound child once that's wired up).
 */
#include "utxo_live_sizing.h"
#include "utxo_live_compact_policy.h"
#include <sys/resource.h>
#include <sys/syscall.h>
#include "genesis_skip.h"
#include "chainparams.h"
#include "../script_flags_consts.h"   /* per-chain BIP34 activation heights
                                       * (VAL-1: coinbase height push) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#ifdef __APPLE__
#include <sys/sysctl.h>
#include <sys/mount.h>
#endif
#include <signal.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <dirent.h>
#include "node_config.h"
#include "utxo_walk.h"
#include "seqlocks.h"
#include "log_ts.h"
#include "benchlog.h"      /* benchlog_mem_name_region (M1, 2026-10-06) */
#include "hdrrules.h"      /* H-06: bad-version & BIP94 timewarp on apply_block_inner */

extern long store_reload(void* st);
extern long store_read_at(void* st, u64 height, void* buf, u64 cap);

extern int  tx_parse(void* info, const u8* tx, unsigned long txlen);
extern void tx_txid(u8 out[32], const u8* tx, unsigned long txlen, u8* buf, unsigned long buflen);

extern long utxo_struct_size(unsigned long slots);
extern void utxo_init(void* u, unsigned long slots, void* blob, unsigned long cap);

extern long utxo_lsm_init(void* lst);
extern long utxo_lsm_reload(void* lst, void* u);
extern long utxo_lsm_put(void* lst, void* u, const u8 txid[32], u32 index, u64 value,
                         u64 height, u64 is_coinbase, const u8* script, u32 slen);
extern long utxo_lsm_del(void* lst, void* u, const u8 txid[32], u32 index);
/* A flush with no accompanying put/del -- see the asm's own header for why
 * this exists and who needs it (daemon catch-up completion). */
extern long utxo_lsm_flush(void* lst, void* u);
extern long utxo_lsm_count(void* lst);
/* returns the live entry count (or -1); NOT an int -- an implicit
 * declaration here truncated it to 32 bits. */
extern long utxo_lsm_walk(void* lst, void* u, void* cb, void* ctx);
extern long utxo_lsm_compact(void* lst);
extern long utxo_lsm_compact_range(void* lst, unsigned long lo, unsigned long k);
extern void utxo_lsm_close(void* lst);

/* ---- STAGE B: per-block undo data (daemon/undo_log.c) --------------------
 * Stage A built these but deliberately left live_on_input untouched. They
 * are wired in below: every input the live daemon spends is now captured
 * (value + scriptPubKey, read out of the LSM immediately before the delete)
 * into undo_<height>.dat, which is what makes a later DISCONNECT of that
 * block possible at all. */
extern long utxo_script_unspendable(const u8* script, unsigned long slen); /* bitcoin_utxo_stats.asm: Core's IsUnspendable() */
extern void utxo_prefetch(void* u, const u8 txid[32], unsigned long index); /* bitcoin_utxo.asm: warm the home slot, pure hint */
extern long undo_capture_and_del(void* lst, void* u, long height,
                                 const u8 txid[32], u32 index);
extern long undo_discard(long height);
extern int  undo_exists(long height);         /* 2026-09-08: an index entry in the packed store */
extern long undo_commit(long height);         /* closes the block's run with the END marker */
extern long undo_sync(void);                  /* ST2-4: fdatasync the rev files written since the last call + undo.idx */
extern long undo_begin(long height);          /* STO-A: the block's slot, before its first put/del */
extern void undo_mark_dirty_heights(long lo, long hi);
extern void undo_set_discard_hook(long (*fn)(void));
extern void utxo_store_set_predrain_hook(long (*fn)(void));
extern unsigned long long utxo_store_logoff_healed;   /* STO-E: bitcoin_utxo_store.asm's reload */
extern void utxo_store_forget_buffer(void);           /* a forked child drops its parent's WAL buffer */
extern long undo_migrate_legacy(void);        /* folds pre-09-08 undo_<h>.dat files into the store */
extern long undo_prune_from(long from_height, long tip_height, long window, long max_scan);
/* utxo_walk.h supplies u8/u32/u64 but not u16 (undo records carry a u16
 * script length -- see daemon/undo_log.c's record format). */
typedef unsigned short u16;
typedef int (*undo_replay_cb)(void* ctx, const u8 txid[32], u32 index,
                              u64 value, u32 height, u8 is_coinbase,
                              const u8* script, u16 slen);
extern long undo_replay(long height, undo_replay_cb cb, void* ctx);
extern long undo_replay_tolerant(long height, undo_replay_cb cb, void* ctx, int* torn);

/* ---- STAGE D / CROSS-TX PARALLEL VERIFY (2026-08-19): per-input script
 * verification + coinbase maturity (daemon/tx_verify.c). Called ONCE per
 * block, for every non-coinbase tx at once (tx_verify_block_connect_all),
 * BEFORE any of the block's puts/dels are applied below -- exactly where
 * Core's ConnectBlock runs CheckInputs, ahead of UpdateCoins.
 *
 * A tx may spend an output created by an EARLIER tx in the SAME block;
 * since verification now runs before any of this block has been applied,
 * that can no longer resolve through the confirmed UTXO set the way the
 * old strictly-sequential verify-then-apply loop let it. build_block_index
 * below builds an in-block outpoint index BEFORE calling into tx_verify.c,
 * which consults it (via the exported bidx_get) ahead of falling back to
 * utxo_lsm_get. See tx_verify.c's own "CROSS-TRANSACTION PARALLEL
 * VERIFICATION" header comment for the full design rationale.
 *
 * Also builds/checks a whole-block duplicate-outpoint set (check_dup_
 * outpoints): the OLD interleaved loop caught an in-block double-spend only
 * as an accidental side effect (the second spender's utxo_lsm_get failed
 * once the first spender's output had already been deleted) -- that
 * detection disappears once verification runs before any apply, so this is
 * now an explicit check, run before verification, matching Core's own
 * CheckBlock (a whole-block structural check, not part of per-tx script
 * verification). */
typedef struct {
    const u8* ptr;
    u64 len;
    u8  txid[32];
    u32 pn_in;    /* tx_parse's own input count -- tx_verify.c reuses this
                    * to size its flat verify array without re-parsing */
} block_tx_t;
#include <stddef.h>
#include "block_witness.h"
#include "signet_block.h"
#include "bip30_consts.h"
/* block_witness.c reads only the (ptr, len) prefix of block_tx_t, by stride. */
_Static_assert(offsetof(block_tx_t, ptr) == 0 && offsetof(block_tx_t, len) == 8, "block_tx_t prefix must match bw_txref_t");
extern unsigned long long script_flags_for_block(unsigned long long height, const u8 hash32[32]);
extern int tx_verify_block_connect_all(const block_tx_t* txs, u64 ntx, long height,
                                       const u8 block_hash32[32], void* lst, void* u, void* bx,
                                       u64* fail_tx_index, const char** reason);
/* VAL-1 fees ledger (audit 2026-09-03): per-tx input sums (index = block tx
 * position) gathered by tx_verify_block_connect_all's Phase 1 resolve pass,
 * valid for the immediately preceding call. Returns NULL + n=0 if no call
 * has run. */
extern const u64* txvb_last_tx_in_sums(u64* n_out);
extern unsigned long long* txvb_last_tx_sigops(unsigned long long* n);   /* SCR-6 */
/* VAL-4 / BIP68: per-input prevout creation heights, flat and in block order,
 * with each input's owning transaction index alongside. Filled by the same
 * resolve loop that applies the bidx-then-LSM precedence, so an in-block spend
 * carries the current height rather than a stale one. */
extern unsigned long long* txvb_last_in_heights(unsigned long long* n, unsigned int** txidx);
/* 2026-10-05 (plan B2): the resolved prevout of flat input gi from the same
 * pass -- value, creation height, is_coinbase, the scriptPubKey copy, the
 * owning tx -- so the undo capture need not look it up a second time. The
 * pair's stage logs put that second lookup (a run lookup for any coin outside
 * the memtable) at the top of `put`: 7,812 s for the chain. Guarded by the
 * pass's generation stamp and the height it ran for. */
extern int txvb_last_in_prevout(unsigned long long gi, unsigned long long* value, unsigned long long* height, unsigned long long* is_cb,
                                const unsigned char** spk, unsigned int* spklen, unsigned int* tx_index);
extern unsigned long long txvb_last_resolve_gen(void);
extern long undo_capture_and_del_resolved(void* lst, void* u, long height, const u8 txid[32], u32 index,
                                          u64 value, u32 utxo_height, u8 is_coinbase, const u8* script, u16 slen);
extern long utxo_lsm_get(void* lst, void* u, const u8 txid[32], u32 index, u64* value,
                         unsigned long* height, unsigned long* is_coinbase, const u8** script, unsigned long* slen);
static u64  g_resolved_gen = 0;        /* the verify pass whose ledger Phase 5 may use */
static long g_resolved_height = -1;    /* ...and the height it ran for */
/* every Nth resolved input still does the full lookup and compares it to the
 * ledger: the store-inconsistency guard of 2026-09-01 (b3d47a9's bad sparse
 * samples missed 10-15% of a fresh run's coins) at 1/N of its cost. A
 * systematic miss shows within a few hundred inputs; a test seam sets N. */
static int  g_resolved_sample = 64;
static long g_test_resolved = 0, g_test_sampled = 0, g_test_unresolved = 0;
void utxo_live_test_set_resolved_sample(int n){ g_resolved_sample = n > 0 ? n : 64; }
void utxo_live_test_capture_counts(long* resolved, long* sampled, long* unresolved){
    if (resolved) *resolved = g_test_resolved;
    if (sampled) *sampled = g_test_sampled;
    if (unresolved) *unresolved = g_test_unresolved;
}
extern void block_hash(u8 out[32], const u8 hdr[80]);

/* Formerly the rolling undo-data retention window (Stage A: ~100-200
 * blocks). Since 2026-09-08 undo is kept for every block, and since CON-10
 * (2026-10-23) there is no reorg depth cap either; the constant is kept only
 * as the reference archive_verify.c's prune floor comment cites. */
#define UTXO_UNDO_WINDOW    200
/* Heights examined per prune sweep. Bounds the cold-start cost on a deep
 * store (a fresh boot starts the cursor at 0) without ever stalling the
 * download worker's loop; the cursor resumes on the next block. */
#define UTXO_UNDO_PRUNE_SCAN 20000

/* Must mirror bitcoin_utxo_lsm.asm's state struct exactly (168 bytes). */
#include "lsm_state.h"
#include "lsm_manifest.h"
#define BLOOM_MAX_BYTES  (4*1024*1024)
#define SCRIPT_MAX_BYTES 65536

/* live-daemon memtable sizing -- see file header comment. 2^16 slots is a
 * few blocks' worth of live-traffic headroom at current mainnet tx volume
 * (thousands of ops/block), not build_utxo.c's batch-scale millions. */
#define UTXO_LIVE_SLOTS_LOG2    16
#define UTXO_LIVE_BLOB_BYTES    (64UL<<20)
#define UTXO_LIVE_MANIFEST_CAP  256
/* compact once manifest_n crosses this -- bounds .do_tx's per-lookup
 * disk-run scan cost, not just disk-space hygiene (see file header). */
#define UTXO_LIVE_COMPACT_THRESHOLD 12   /* default for bmc.utxocompactthreshold */
long utxo_live_compact_threshold(void);

/* ---- BULK (far-behind) memtable sizing ---------------------------------
 * The steady-state sizing above is deliberately small so a per-inbound-child
 * utxo_lsm_reload() (a full current-generation WAL replay) stays cheap. That
 * is the right trade when we are a few blocks behind -- and badly wrong for a
 * from-scratch or long-gap replay, where it is quadratic: every flush is
 * ~49k entries, every 12th flush triggers a compaction, and until 79d4c9c
 * (2026-08-31) that merged ALL runs into one, i.e. rewrote the ENTIRE UTXO
 * set: cost per compaction grew with the set while the cadence stayed
 * fixed. The merge is leveled now (compact_pick_now below: the newest runs
 * by size ratio, the base only once the young tier reaches a quarter of
 * it), which bounds the rewrite to O(recent); the bulk sizing stays because
 * the flush count, the WAL replay and the reload cost are what it fixes.
 *
 * Measured in production on 2026-08-18: with a fixed ~590k UTXO ops between
 * compactions, wall time per compaction interval grew from ~2-4s at height
 * 125k to ~13.5s by 305k, still climbing -- 140 full-set rewrites in 21
 * minutes, and the set only ~2% of its eventual size.
 *
 * So: when we boot a long way behind, size the memtable like the batch tool
 * (daemon/build_utxo.c, whose documented production default is exactly
 * 2^22 / 1GB) and flush ~64x less often. Once caught up we downshift the
 * flush thresholds back to steady-state values (see utxo_live_catchup), which
 * restores the cheap-inbound-reload property the small sizing existed for.
 * Buffers stay allocated at bulk size -- lowering a threshold below the
 * capacity it was sized for is always safe; raising it would not be. */
#define UTXO_LIVE_BULK_SLOTS_LOG2 22
#define UTXO_LIVE_BULK_BLOB_BYTES (1024UL<<20)
#define UTXO_LIVE_BULK_GAP_BLOCKS 50000L
/* ...and independently: a current-generation WAL at least this large means the
 * RELOAD is batch-scale even when the remaining block gap is not. See
 * utxo_live_init. 256 MB is ~5x the biggest tail steady-state operation can
 * produce and ~1/7th of the one that wedged a restart on 2026-08-23. */
#define UTXO_LIVE_BULK_WAL_BYTES (256ULL<<20)

static void* g_utxo_table = 0;
static int   g_bulk_slots_log2 = 0;      /* the bulk memtable as built: dbcache, halved under the async flush (plan M2) */
static unsigned long g_bulk_blob_mb = 0;

struct lsm_state g_utxo_lst;

/* ---- per-block cost instrumentation (docs/audits/UTXO_INLINE_BUILD_PERF_SCOPE.md
 * step 0, 2026-09-06) ---------------------------------------------------------
 * Where a connect's wall time goes, per block, in nanoseconds, summed per
 * progress tick and per process. Pure bookkeeping: nothing in this file
 * branches on it, and utxo_live_set_timing(0) removes the clock reads too --
 * every accumulator then stays exactly 0 (the negative control in
 * tests/test_utxo_catchup_timing.c).
 *   read    store_read_at of the block (utxo_live_catchup)
 *   idx     Phase 0 parse + Phase 0.5 in-block outpoint index (apply_block_inner)
 *   verify  tx_verify_block_connect_all minus its Phase 1 lookup pass
 *   get     that lookup pass (bidx_get/utxo_lsm_get per input) + BIP30 gets
 *   put     the Phase 5 walk (undo capture, utxo_lsm_put/del, buffered WAL)
 *           minus any mac_flush inside it, plus the block-end WAL drain
 *   ckpt    persist_applied_height (WAL fsync + tmp/fsync/rename/dirfsync)
 *   flush   mac_flush stalls inside a put/del (timed from the flush hook to
 *           the put's return -- the flush is the tail of the put) plus
 *           compact_poll/compact_start_async per block (the inline-compaction
 *           fallback lands here; a background compaction's own time does not,
 *           apply never waits for it)
 *   csi     the coinstats-index MuHash fold: csi_on_add per created output
 *           (g_csi_add, live_on_output) and csi_on_remove per spent input
 *           (undo_log.c's coin observer, inside undo_capture_and_del) --
 *           ~1.7 us of 3072-bit modmul per coin whenever the index is valid,
 *           which on a fresh sync is from height 0. Also subtracted from
 *           `put`. Its per-block commit (g_csi_commit) runs inside
 *           persist_applied_height and so lands under `ckpt`.
 *   wall    the whole utxo_live_catchup call; "other" on the log line is
 *           wall - sum (ledgers, BIP68, hooks, the progress line itself)
 * Not split out: the second per-input utxo_lsm_get inside
 * undo_capture_and_del is part of `put` -- separating it would cost two clock
 * reads per input. Known slop: a flush that fires inside undo_capture_and_del
 * is timed to the CALLER's return, so the one fold after that del (~2 us)
 * lands in both `flush` and `csi` -- noise against a flush, and `put` absorbs
 * it (saturating), so the phases never sum past the wall. About a dozen
 * clock_gettime(CLOCK_MONOTONIC) per block, plus two per coin for `csi` (a
 * 40 ns pair against a 1.7 us fold). */
enum { TM_READ, TM_IDX, TM_VERIFY, TM_GET, TM_PUT, TM_CKPT, TM_FLUSH, TM_CSI, TM_WALL, TM_N };
static int g_tm_on = 1;
static u64 g_tm_tick[TM_N], g_tm_total[TM_N];
static u64 g_tm_total_blocks = 0;
static u64 g_tm_flush_t0 = 0;
static int g_tm_flush_armed = 0;
extern unsigned long long txvb_last_resolve_ns(void);   /* daemon/tx_verify.c */
extern void txvb_set_timing(int on);
extern unsigned long long undo_coin_observer_ns(void);  /* daemon/undo_log.c */
extern void undo_set_coin_observer_timing(int on);
/* 2026-10-05: the split of `put` under bmc.benchlog (plan B1): ins = the
 * utxo_lsm_put of each created output; get / undo / del = the three parts of
 * undo_capture_and_del per spent input (undo_log.c's counters); wal = the
 * block-end drain, which STO-A (2026-10-23) removed: the field stays in the
 * line's format and reads 0, and a drain of a full buffer is booked under the
 * put that triggered it. commit (undo_commit) is booked under undo. Not in the
 * phase enum: the enum's indices are a public contract (utxo_live_timing_us,
 * tests/test_utxo_catchup_timing). Only summed when the benchlog is on. */
enum { TMP_INS, TMP_GET, TMP_UNDO, TMP_DEL, TMP_WAL, TMP_N };
static u64 g_tmp_total[TMP_N];
extern unsigned long long undo_split_ns(int k);
extern void undo_set_split_timing(int on);
unsigned long long utxo_live_put_split_us(int k){ return (k >= 0 && k < TMP_N) ? g_tmp_total[k] / 1000ULL : 0; }
static inline u64 tm_now(void){
    if (!g_tm_on) return 0;
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    return (u64)t.tv_sec * 1000000000ULL + (u64)t.tv_nsec;
}
static inline void tm_add(int k, u64 ns){ g_tm_tick[k] += ns; g_tm_total[k] += ns; }
/* book phase k from t0 to now; returns now, the next phase's t0 */
static inline u64 tm_lap(int k, u64 t0){ u64 t1 = tm_now(); tm_add(k, t1 - t0); return t1; }
/* after a put/del: if mac_flush ran inside it (the hook armed us), book the
 * flush's span -- the walk's own lap subtracts it from `put` */
static void bench_flush_line(u64 ns);   /* bmc.benchlog's flush line, defined below g_apply_height */
static inline void tm_flush_check(void){
    if (!g_tm_flush_armed) return;
    g_tm_flush_armed = 0;
    u64 t1 = tm_now();
    if (t1 > g_tm_flush_t0) tm_add(TM_FLUSH, t1 - g_tm_flush_t0);
    if (g_cfg.benchlog) bench_flush_line(t1 > g_tm_flush_t0 ? t1 - g_tm_flush_t0 : 0);
}
void utxo_live_set_timing(int on){
    g_tm_on = on; txvb_set_timing(on); undo_set_coin_observer_timing(on); g_tm_flush_armed = 0;
}
void utxo_live_timing_reset(void){
    memset(g_tm_tick, 0, sizeof g_tm_tick); memset(g_tm_total, 0, sizeof g_tm_total);
    g_tm_total_blocks = 0;
}
/* phase 0..8 in the enum's order (8 = wall of the catch-up calls), in
 * microseconds since the last reset; 9 = blocks applied by those calls.
 * Anything else -> 0. apply paths outside utxo_live_catchup (reorg
 * reconnect, the dry-run) add to the phases but not to wall or blocks. */
unsigned long long utxo_live_timing_us(int phase){
    if (phase == TM_N) return g_tm_total_blocks;
    if (phase < 0 || phase >= TM_N) return 0;
    return g_tm_total[phase] / 1000ULL;
}
static void tm_fmt(char* out, size_t cap, const u64* v, u64 wall, u64 blocks){
    if (!g_tm_on){ snprintf(out, cap, "timing off"); return; }
    u64 sum = 0;
    for (int k = 0; k < TM_WALL; k++) sum += v[k];
    u64 other = wall > sum ? wall - sum : 0;
    double d = wall ? (double)wall : 1.0;
    snprintf(out, cap,
             "read %.0f%% idx %.0f%% verify %.0f%% get %.0f%% put %.0f%% ckpt %.0f%% flush %.0f%% csi %.0f%% other %.0f%% (%.2f ms/blk over %llu)",
             100.0*(double)v[TM_READ]/d, 100.0*(double)v[TM_IDX]/d, 100.0*(double)v[TM_VERIFY]/d,
             100.0*(double)v[TM_GET]/d, 100.0*(double)v[TM_PUT]/d, 100.0*(double)v[TM_CKPT]/d,
             100.0*(double)v[TM_FLUSH]/d, 100.0*(double)v[TM_CSI]/d, 100.0*(double)other/d,
             blocks ? (double)wall / 1e6 / (double)blocks : 0.0, (unsigned long long)blocks);
}
/* ---- compaction in the background ------------------------------------------
 * Compaction used to rewrite the whole live set -- 13 GB on production -- and
 * ran inline in the apply path: a 3-5 minute stall every ~90 blocks, measured
 * 2026-08-31, invisible only because tip-following resumed afterwards. (The
 * merge is leveled since 79d4c9c and a tail merge is a few MB, but a base
 * rewrite is still the whole set, so it still belongs in the background.) It
 * touches nothing the applier mutates (immutable runs in, one run out, then
 * the manifest), so it runs in a forked child now while apply continues.
 *
 * The one shared thing is the MANIFEST, and the protocol is:
 *   - the child merges with unlink AND publish deferred
 *     (utxo_lsm_set_defer_unlink/_publish): it writes its result manifest to
 *     utxo_manifest.child and leaves its input runs on disk. The parent still
 *     holds the old manifest and may open those runs by name; unlinking under
 *     it would turn a lookup into a false miss;
 *   - the parent keeps applying AND flushing meanwhile (a flush publishes the
 *     manifest itself; the run numbers/gens the child uses were reserved
 *     before it forked, so they cannot collide);
 *   - on exit the parent adopts (lsm_manifest_adopt_child): [child's entries]
 *     + [runs flushed since fork], live counter healed by the persisted
 *     base's movement (the file's count is RUNS-ONLY, the running one also
 *     has the WAL tail -- the inline compaction's own rule), publishes,
 *     bumps the reader-cache epoch, THEN unlinks the inputs;
 *   - mac_flush calls a hook first (utxo_lsm_set_flush_hook); the hook
 *     adopts a finished child promptly so a flush never has to wait.
 * Crash safety: a parent that dies mid-child leaves the manifest untouched
 * (inputs present, the child's output an orphan); a child that dies leaves
 * one orphan run. Orphans are swept at boot (lsm_manifest_sweep_orphans),
 * before any writer exists. Shutdown kills the child; the merge is redone.
 * that dies leaves the manifest untouched and one orphan output run. */
extern void utxo_lsm_set_defer_unlink(long on);
extern void utxo_lsm_set_defer_publish(long on);
extern void utxo_lsm_set_flush_hook(void (*fn)(void));
extern void lsm_mm_invalidate_all(void);
static pid_t   g_cmp_pid = 0;
static struct timespec g_cmp_t0;
static char g_cmp_desc[160];   /* what the running compaction is, for its completion line (2026-09-08) */
static uint64_t g_cmp_inputs[64]; static int g_cmp_nin = 0;   /* uint64_t: lsm_manifest.h's type (u64 is unsigned long, uint64_t is unsigned long long on Darwin) */
static u64     g_cmp_n_before = 0;
static long    g_cmp_height = 0;
static int     g_cmp_fallbacks = 0;
/* SIGCHLD is SIG_IGN in the download worker (children auto-reap), which would
 * make waitpid lose a child's exit status. Whoever forks first takes the
 * handler back to SIG_DFL; the last child's reaper restores it (2026-10-06:
 * the flush writer joined the compaction child, so this is counted). */
static int g_child_users = 0;
static void (*g_child_prev_sigchld)(int) = 0;
static void child_sig_acquire(void){ if (g_child_users++ == 0) g_child_prev_sigchld = signal(SIGCHLD, SIG_DFL); }
static void child_sig_release(void){ if (g_child_users > 0 && --g_child_users == 0) signal(SIGCHLD, g_child_prev_sigchld); }
static void fz_poll(void);
static void fz_shutdown(void);

/* ---- what a forked child is not given (plan M2, 2026-10-08) ----------------
 * Run 41's heap peaked at 32.2 GB against a steady 15.2: at 15:23:03Z a
 * merge child (forked 15:20:32) was running when a freeze rewrote the frozen
 * copy and the applier kept writing the live memtable. Both were still
 * shared with the child, so every 2 MB page the parent wrote was copied for
 * it -- ~17 GB in two samples -- and the child reads none of them. A merge
 * reads run files through its own mmap'd scratch (bitcoin_utxo_lsm.asm,
 * utxo_lsm_compact: "NOT lst->scratch_buf") and touches no memtable,
 * tombstone list or hash set; the flush writer (utxo_lsm_build_run) reads
 * the frozen copy, the frozen tombstone list and the sort arena and nothing
 * else of ours. So, around those two forks only, every big buffer the
 * child does not read is MADV_DONTFORK -- absent from the child, so the
 * parent's writes copy nothing -- and MADV_DOFORK again in the parent the
 * moment fork() returns, so every other fork in this process (probes,
 * passes, helpers) inherits exactly what it did before. A malloc'd buffer
 * is trimmed to its whole pages (never a neighbour's page). */
#define FORK_FOR_MERGE  1
#define FORK_FOR_WRITER 2
static void* g_fz_table;                 /* the frozen copy (defined with the async flush below) */
static u64   g_mt_table_bytes = 0;       /* the live table's mapping, header page included */
static u64   g_fz_table_bytes = 0;       /* the frozen copy's table mapping */
#ifdef __APPLE__
/* bmc_osx: no MADV_DONTFORK. Darwin's minherit(VM_INHERIT_NONE) could take a
 * buffer out of the child, but nothing restores a range's own inheritance
 * afterwards (the live table's header page is MAP_SHARED, so VM_INHERIT_COPY
 * would quietly unshare it in every later fork), and its pages are 16 KB.
 * The two forks take everything, as before M2. */
static int   g_fork_trim = 0;
#define MADV_DONTFORK 0
#define MADV_DOFORK   0
#else
static int   g_fork_trim = 1;            /* TEST-ONLY 0: fork with everything, as before M2 */
#endif
static void (*g_test_child_probe)(int who) = 0;   /* TEST-ONLY: runs first in the child */
struct fork_rgn { unsigned long a, len; };
#define FORK_RGN_MAX 12
static int fork_rgn_add(struct fork_rgn* r, int n, const void* p, u64 len){
    const unsigned long pg = 4096;
    if (!p || !len || n >= FORK_RGN_MAX) return n;
    unsigned long a = ((unsigned long)p + pg - 1) & ~(pg - 1), e = ((unsigned long)p + len) & ~(pg - 1);
    if (e > a){ r[n].a = a; r[n].len = e - a; n++; }
    return n;
}
/* a memtable-shaped buffer: its table, then the blob its header names (+16, cap +24) */
static int fork_rgn_add_table(struct fork_rgn* r, int n, void* t, u64 bytes){
    if (!t || !bytes) return n;
    n = fork_rgn_add(r, n, t, bytes);
    return fork_rgn_add(r, n, (void*)(uintptr_t)((u64*)t)[2], ((u64*)t)[3]);
}
static int fork_rgns(struct fork_rgn* r, int who){
    int n = 0;
    if (!g_fork_trim) return 0;
    n = fork_rgn_add_table(r, n, g_utxo_table, g_mt_table_bytes);
    n = fork_rgn_add(r, n, g_utxo_lst.tomb_buf, g_utxo_lst.tomb_cap * 36);
    if (g_utxo_lst.tomb_hash_buf)    n = fork_rgn_add(r, n, g_utxo_lst.tomb_hash_buf, (g_utxo_lst.tomb_hash_mask + 1) * 8);
    if (g_utxo_lst.fz_tomb_hash_buf) n = fork_rgn_add(r, n, g_utxo_lst.fz_tomb_hash_buf, (g_utxo_lst.fz_tomb_hash_mask + 1) * 8);
    if (who == FORK_FOR_MERGE){
        n = fork_rgn_add_table(r, n, g_fz_table, g_fz_table_bytes);
        n = fork_rgn_add(r, n, g_utxo_lst.fz_tomb_buf, g_utxo_lst.tomb_cap * 36);
        n = fork_rgn_add(r, n, g_utxo_lst.scratch_buf, g_utxo_lst.scratch_cap);
    }
    return n;
}
static void fork_rgns_advise(const struct fork_rgn* r, int n, int advice){
    static int warned = 0;
    for (int i = 0; i < n; i++)
        if (madvise((void*)r[i].a, r[i].len, advice) != 0 && !warned){
            warned = 1;
            fprintf(stderr, "[utxo_live] WARNING: madvise(%s) on a %.1f MB buffer failed (%s) -- a forked child may share (and copy) it\n",
                    advice == MADV_DONTFORK ? "DONTFORK" : "DOFORK", (double)r[i].len / 1e6, strerror(errno));
        }
}
/* said once per kind, for the benchmark log: what the child went without */
static void fork_rgns_note(const struct fork_rgn* r, int n, int who){
    static int said = 0;
    if (said & who) return;
    said |= who;
    u64 sum = 0; for (int i = 0; i < n; i++) sum += r[i].len;
    fprintf(stderr, "[utxo_live] the %s is forked without %d buffer(s), %.1f GB of address space it never reads (%s; plan M2)\n",
            who == FORK_FOR_MERGE ? "merge child" : "flush writer", n, (double)sum / 1e9,
            who == FORK_FOR_MERGE ? "the memtable, the frozen copy, both tombstone lists and hash sets, the sort arena"
                                  : "the live memtable, its tombstone list, both hash sets");
}
static int  g_fz_enabled = 0;          /* plan B3: the async flush is installed (see the flush writer below) */
static u64     g_cmp_old_base = ~0ULL;   /* persisted runs-only live count at fork time */
static int     g_cmp_is_full = 0;        /* the k inputs were the whole manifest at fork */
static u64     g_cmp_child_run = 0;      /* run_no reserved for the child's output */

static void unlink_run(u64 run_no){
    char n[64]; snprintf(n, sizeof n, "utxo_run_%06u.dat", (unsigned)run_no); unlink(n);
}
static int manifest_names(u64 run_no){
    const unsigned char* e = (const unsigned char*)g_utxo_lst.manifest_buf;
    for (u64 i = 0; i < g_utxo_lst.manifest_n; i++){ u64 r; memcpy(&r, e + i*16 + 8, 8); if (r == run_no) return 1; }
    return 0;
}
/* the first run the reloaded manifest names that is not a regular file in
 * the store directory, or -1 if every one is there */
static long manifest_missing_run(void){
    const unsigned char* e = (const unsigned char*)g_utxo_lst.manifest_buf;
    for (u64 i = 0; i < g_utxo_lst.manifest_n; i++){
        u64 r; memcpy(&r, e + i*16 + 8, 8);
        char n[64]; snprintf(n, sizeof n, "utxo_run_%06u.dat", (unsigned)r);
        struct stat sb;
        if (stat(n, &sb) != 0 || !S_ISREG(sb.st_mode)) return (long)r;
    }
    return -1;
}
static unsigned long g_cmp_deferred = 0;   /* merges deferred because the apply was behind (2026-09-09) */
static void compact_adopt(int st){
    struct timespec t1; clock_gettime(CLOCK_MONOTONIC, &t1);
    double secs = (t1.tv_sec - g_cmp_t0.tv_sec) + (t1.tv_nsec - g_cmp_t0.tv_nsec) / 1e9;
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0){
        uint64_t nbase = ~0ULL;
        int ar = lsm_manifest_adopt_child(&g_utxo_lst, g_cmp_inputs, g_cmp_nin, g_cmp_is_full, g_cmp_old_base, &nbase);
        if (ar < 0){
            /* keep the old manifest: its runs are all still on disk (unlink
             * was deferred), so this process stays consistent. The child's
             * output is an orphan; drop it now rather than at next boot.
             *
             * UTX-5: this unlink is only safe because lsm_manifest_adopt_child
             * publishes BEFORE committing the union to memory. On any non-zero
             * return -- reconciliation mismatch or a failed publish alike --
             * g_utxo_lst still names the input runs and has never named
             * g_cmp_child_run, so removing it cannot strand a manifest entry.
             * When the order was the other way round this line deleted a run
             * the in-memory manifest was actively pointing at. */
            unlink_run(g_cmp_child_run); unlink(LSM_MANIFEST_CHILD);
            fprintf(stderr, "[utxo_live] background compaction finished in %.1fs but its manifest did not reconcile with ours -- discarded (run %lu), old run set kept\n",
                    secs, (unsigned long)g_cmp_child_run);
        } else {
            lsm_mm_invalidate_all();
            int gone = 0;
            /* STO-D (formal/storage, 2026-10-23): the inputs go only once the
             * manifest that drops them is durable. ar = 1: its directory
             * fsync failed, a power loss may bring back the manifest that
             * names them, so they stay -- orphans to the boot sweep, which
             * makes the manifest durable before it unlinks anything. */
            if (ar == 0){
                for (int i = 0; i < g_cmp_nin; i++) if (!manifest_names(g_cmp_inputs[i])){ unlink_run(g_cmp_inputs[i]); gone++; }
            } else
                fprintf(stderr, "[utxo_live] WARNING: fsync of the chain directory after the merge's manifest failed (%s): its %d input run(s) stay on disk until the next boot's sweep\n",
                        strerror(errno), g_cmp_nin);
            long interim = (long)g_utxo_lst.manifest_n - ((long)g_cmp_n_before - g_cmp_nin + 1);   /* runs flushed since fork */
            fprintf(stderr, "[utxo_live] compaction done in %.1fs (%s; started at height %ld): manifest_n %lu -> %lu, merged into run %lu, %ld flushed meanwhile, %d input run(s) unlinked; apply never waited; %lu merge(s) deferred so far\n",
                    secs, g_cmp_desc, g_cmp_height, (unsigned long)g_cmp_n_before, (unsigned long)g_utxo_lst.manifest_n, (unsigned long)g_cmp_child_run, interim, gone, g_cmp_deferred);
        }
    } else {
        unlink_run(g_cmp_child_run); unlink(LSM_MANIFEST_CHILD);
        fprintf(stderr, "[utxo_live] background compaction FAILED after %.1fs (%s %d) -- manifest unchanged, partial run %lu removed\n",
                secs, WIFSIGNALED(st) ? "signal" : "status", WIFSIGNALED(st) ? WTERMSIG(st) : WEXITSTATUS(st), (unsigned long)g_cmp_child_run);
    }
    g_cmp_pid = 0;
    child_sig_release();
}
static void compact_poll(void){
    if (!g_cmp_pid) return;
    int st; pid_t r = waitpid(g_cmp_pid, &st, WNOHANG);
    if (r == g_cmp_pid) compact_adopt(st);
}
/* mac_flush's gate: a flush is about to rewrite the manifest. It no longer
 * waits for anything -- run numbers are reserved, adoption reconciles -- it
 * just adopts a finished child first so the flush builds on the merged set. */
static u64 g_bench_flush_ops = 0;   /* bmc.benchlog: puts+dels the flushing memtable held (op_count before the flush resets it) */
static u64 clock_ns(void);
static u64 g_gate_ns;                  /* the last compaction gate's time (the freeze's [bench] line splits it out) */
static void compact_flush_hook(void){
    u64 t0 = clock_ns();
    if (g_tm_on){ g_tm_flush_t0 = tm_now(); g_tm_flush_armed = 1; }   /* step-0 timing: the flush starts here */
    g_bench_flush_ops = g_utxo_lst.op_count;
    compact_poll();
    fz_poll();
    g_gate_ns = clock_ns() - t0;
}
/* Leveled: which runs to merge, by size ratio (lsm_compact_pick). Sizes come
 * from the run files themselves. Returns k, sets *lo. */
/* Byte budget for the mapped run files: 45% of MemTotal by default (the
 * memtable mapping, the flush scratch and the rest of the box need the
 * other half), overridable for tests. 0 = off. */
static u64 g_run_budget = ~0ULL;
u64 utxo_live_run_budget(void){
    if (g_run_budget != ~0ULL) return g_run_budget;
    u64 kb = 0;
#ifdef __APPLE__
    /* bmc_osx: /proc/meminfo is Linux-only. With kb=0 the budget came out 0
     * and lsm_compact_pick_budget treated EVERY run as over budget -- a
     * near-full background compaction forked on practically every flush,
     * which is how the first testnet4 IBD walked into the 2026-09-01
     * incident class (store answered two different things right after a
     * flush). hw.memsize is the same number in bytes. */
    size_t sz = sizeof kb;
    if (sysctlbyname("hw.memsize", &kb, &sz, NULL, 0) != 0) kb = 0;
    kb /= 1024;
#else
    FILE* f = fopen("/proc/meminfo", "r");
    if (f){ char line[128]; while (fgets(line, sizeof line, f)) if (!strncmp(line, "MemTotal:", 9)){ kb = strtoull(line + 9, NULL, 10); break; } fclose(f); }
#endif
    /* 35%, not 45%: on the 63 GB box the worker itself holds ~16 GB of anonymous
     * flush scratch plus the file-backed memtable, and at 25.7 GB of runs (4 runs)
     * lookups were already faulting from disk (2026-09-01 18:09, 3-12 blk/s). */
    g_run_budget = kb ? kb * 1024 / 100 * 35 : 0;
    return g_run_budget;
}
void utxo_live_set_run_budget(unsigned long long bytes){ g_run_budget = bytes; }
/* *over_budget = the run files' total is past the run budget (the bytes, not
 * the count: the deferral below must see it at any run count -- see there) */
static long compact_pick_now(long* lo, int* over_budget){
    *over_budget = 0;
    long n = (long)g_utxo_lst.manifest_n;
    if (n < 2) return 0;
    static uint64_t sizes[256];
    if (n > 256) n = 256;
    const unsigned char* e = (const unsigned char*)g_utxo_lst.manifest_buf;
    for (long i = 0; i < n; i++){
        u64 r; memcpy(&r, e + i*16 + 8, 8);
        char nm[64]; snprintf(nm, sizeof nm, "utxo_run_%06u.dat", (unsigned)r);
        struct stat sb; sizes[i] = stat(nm, &sb) == 0 ? (u64)sb.st_size : 0;
    }
    u64 budget = utxo_live_run_budget();
    long k = lsm_compact_pick_budget(sizes, n, utxo_live_compact_threshold(), 64, budget, lo);
    u64 total = 0; for (long i = 0; i < n; i++) total += sizes[i];
    *over_budget = budget && total > budget;
    if (k && n < utxo_live_compact_threshold()){
        static long announced = -1;
        if (announced != n){ announced = n;
            fprintf(stderr, "[utxo_live] run files total %.1f GB > budget %.1f GB (35%% of RAM) -- compacting %ld of %ld runs below the count threshold\n",
                    (double)total / 1e9, (double)budget / 1e9, k, n); }
    }
    return k;
}
static long g_cmp_lo = 0;
static long g_apply_lag = 0;            /* archive tip minus the applied height, set by the catch-up loop (2026-09-09) */
static int g_cmp_defer_logged = 0;
unsigned long utxo_live_compactions_deferred(void){ return g_cmp_deferred; }
static int compact_start_async(long height, const char* why){
    if (g_cmp_pid) return 0;
    long lo = 0; int over_budget = 0;
    long k = compact_pick_now(&lo, &over_budget);
    if (k == 0) return 0;
    /* 2026-09-09: while the apply is behind the download the disk is the
     * apply's; a merge waits, up to a ceiling on the run count and never
     * when the run files are over the memory budget.
     *
     * 2026-10-08: "over the budget" was (n < thr) -- true only when the
     * count threshold had not picked, so past the count threshold the
     * budget never overrode the wait. Harmless while the bulk runs were big
     * enough to cross the budget before the count (run 41: 27 runs at
     * 46 GB); M2 halved the memtable and so each run, the count (48) came
     * first, and run 42 waited to the ceiling of 96 runs with 72.7 GB of
     * run files against a 46.3 GB budget: lookups probed up to 96 runs and
     * faulted from disk, and blocks 600k-700k took 2 h against run 41's
     * 30 min. The bytes decide now, at any run count. */
    { long n = (long)g_utxo_lst.manifest_n, thr = utxo_live_compact_threshold();
      if (compact_should_defer(g_apply_lag, n, thr, over_budget)){
          g_cmp_deferred++;
          if (!g_cmp_defer_logged){ g_cmp_defer_logged = 1;
              fprintf(stderr, "[utxo_live] merge of %ld run(s) deferred: the apply is %ld blocks behind the archive (waits under %ld runs)\n", k, g_apply_lag, thr * COMPACT_DEFER_CEILING_MULT); }
          return 0;
      }
      g_cmp_defer_logged = 0; }
    g_cmp_nin = (int)k; g_cmp_lo = lo;
    const unsigned char* e = (const unsigned char*)g_utxo_lst.manifest_buf;
    for (int i = 0; i < g_cmp_nin; i++) memcpy(&g_cmp_inputs[i], e + (lo + i)*16 + 8, 8);
    g_cmp_n_before = g_utxo_lst.manifest_n; g_cmp_height = height;
    g_cmp_old_base = lsm_manifest_persisted_live();
    child_sig_acquire();
    struct fork_rgn rg[FORK_RGN_MAX]; int nrg = fork_rgns(rg, FORK_FOR_MERGE);
    fork_rgns_advise(rg, nrg, MADV_DONTFORK);
    pid_t p = fork();
    if (p != 0){ fork_rgns_advise(rg, nrg, MADV_DOFORK); if (p > 0) fork_rgns_note(rg, nrg, FORK_FOR_MERGE); }
    if (p < 0){
        child_sig_release();
        g_cmp_fallbacks++;
        fprintf(stderr, "[utxo_live] fork for background compaction failed (%s) -- compacting inline\n", strerror(errno));
        long cr = utxo_lsm_compact_range(&g_utxo_lst, (unsigned long)lo, (unsigned long)k);
        lsm_mm_invalidate_all();                 /* ST2-9: its unlinked inputs leave every thread's mapping cache */
        fprintf(stderr, "[utxo_live] %s compact at height %ld: manifest_n=%lu -> result=%ld\n", why, height, (unsigned long)g_utxo_lst.manifest_n, cr);
        return 1;
    }
    if (p == 0){
        /* child: no stdio (a parent thread may hold its lock at fork), no
         * atexit, nothing but the merge. 2026-09-09: and it yields to the
         * apply -- nice 10 and best-effort I/O at the lowest priority (not
         * the idle class: an idle-class writer starves outright under a
         * busy apply and the merge never lands, see the 09-08 note). */
        if (g_test_child_probe) g_test_child_probe(FORK_FOR_MERGE);
        setpriority(PRIO_PROCESS, 0, 10);
#ifndef __APPLE__
        /* macOS has no ioprio(2) and deprecated syscall(); the nice above
         * is the whole concession there (osx port, merge 2026-09-12). */
        syscall(SYS_ioprio_set, 1 /* IOPRIO_WHO_PROCESS */, 0, (2 << 13) | 7 /* best-effort, prio 7 */);
#endif
        utxo_lsm_set_flush_hook(0);
        utxo_store_set_predrain_hook(0); undo_set_discard_hook(0);
        utxo_lsm_set_defer_unlink(1);
        utxo_lsm_set_defer_publish(1);
        long cr = utxo_lsm_compact_range(&g_utxo_lst, (unsigned long)lo, (unsigned long)k);
        _exit(cr > 0 ? 0 : 2);
    }
    /* reserve the child's output number and generation: it uses the values
     * it inherited; our next flush must skip them. */
    g_cmp_child_run = g_utxo_lst.next_run_no; g_utxo_lst.next_run_no++; g_utxo_lst.next_gen++;
    g_cmp_is_full = (lo == 0 && (u64)g_cmp_nin == g_utxo_lst.manifest_n);
    g_cmp_pid = p; clock_gettime(CLOCK_MONOTONIC, &g_cmp_t0);
    /* 2026-09-08: the start is described on the completion line instead of
     * its own line (run 16: 2,720 compactions, two lines each) */
    snprintf(g_cmp_desc, sizeof g_cmp_desc, "%d run(s) [%ld..%ld) of %lu, %s, %s",
             g_cmp_nin, lo, lo + k, (unsigned long)g_utxo_lst.manifest_n, why,
             g_cmp_is_full ? "full merge" : lo == 0 ? "oldest runs" : "newest runs, tombstones kept");
    return 1;
}
/* For the daemon's shutdown path: a child mid-merge is killed, not awaited --
 * shutdown has a 90 s budget and the merge is redone next boot for free. */
void utxo_live_compact_shutdown(void){
    fz_shutdown();
    if (!g_cmp_pid) return;
    kill(g_cmp_pid, SIGKILL);
    int st; while (waitpid(g_cmp_pid, &st, 0) < 0 && errno == EINTR) {}
    fprintf(stderr, "[utxo_live] shutdown: killed background compaction pid %d (its partial run is an orphan)\n", (int)g_cmp_pid);
    g_cmp_pid = 0;
}
/* How many compactions have run in this process (for tests/status). */
int utxo_live_compaction_running(void){ return g_cmp_pid != 0; }
static long  g_applied_height = -1;
/* Height whose block is currently being applied -- the key undo records are
 * filed under. Set by apply_block_at before any walk begins. */
static long  g_apply_height = -1;
/* ---- bmc.benchlog (2026-10-04; worklog/2026-10-04-logged-ibd-runs-plan.md
 * part 2) ----------------------------------------------------------------
 * Stage timing in the log, for the logged IBD runs set against Core's
 * debug=bench. The step-0 accumulators above already time every phase of
 * every block; these lines only PRINT them, per block and per flush, so a
 * run's log carries the same split Core's "- Connect N transactions" /
 * "- Verify" / "- Flush" lines carry. Off (the default): one load and one
 * branch per block and per flush, no clock read, no format.
 *
 * Per block: tx and txin counts from apply_block_inner's Phase 0 parse
 * (txin counts the coinbase's one input, as Core's nInputs does), the
 * phases as the DIFFERENCE of the process totals across the block (a memcpy
 * of nine u64 at the block's start, the totals at its end), and the block's
 * wall from the read lap's own t0 to the compaction lap's own t1 -- no clock
 * read of its own on the normal path. Phases that land outside a block
 * (nothing between two blocks is timed) are not in any line. */
static u64 g_blk_ntx = 0, g_blk_nin = 0;
static void bench_flush_line(u64 ns){
    if (g_fz_enabled) return;              /* plan B3: the freeze and the writer's adopt print their own lines */
    /* the run just published is the manifest's last entry (a flush appends) */
    u64 bytes = 0, run_no = 0;
    if (g_utxo_lst.manifest_n > 0 && g_utxo_lst.manifest_buf){
        memcpy(&run_no, (const unsigned char*)g_utxo_lst.manifest_buf + (g_utxo_lst.manifest_n - 1) * 16 + 8, 8);
        char nm[64]; snprintf(nm, sizeof nm, "utxo_run_%06u.dat", (unsigned)run_no);
        struct stat sb; if (stat(nm, &sb) == 0) bytes = (u64)sb.st_size;
    }
    fprintf(stderr, "[bench] flush at block %ld: %.2f ms, %llu ops, run %06u %.3f MB, runs %llu, live %llu\n",
            g_apply_height, (double)ns / 1e6, (unsigned long long)g_bench_flush_ops, (unsigned)run_no,
            (double)bytes / 1e6, (unsigned long long)g_utxo_lst.manifest_n, (unsigned long long)g_utxo_lst.total_live);
}
/* ---- the flush off the applier (plan B3, 2026-10-06) -----------------------
 * A memtable flush was the applier's: sort ~30M descriptors, write a 1-2 GB
 * run with its Bloom filter and sparse index, fsync -- ~12 s inline, 109
 * times a sync (1,360 s of run 38's 13,363 applier-seconds). Now the asm's
 * threshold crossing (utxo_lsm_put/del) calls fz_hook instead of mac_flush:
 *   - utxo_lsm_freeze copies the live table and its blob prefix into a
 *     private copy (g_fz_table, sized like the live one), swaps the tombstone
 *     list with a spare, reserves the generation's gen/run numbers, records
 *     where the generation's WAL bytes end (fz_wal_end) and clears the live
 *     table -- sub-second, the applier's whole cost;
 *   - a forked writer builds the run from the copy (utxo_lsm_build_run) and
 *     exits; the parent reads through the copy meanwhile (utxo_lsm_get
 *     consults it after the live generation and before the runs);
 *   - on exit the parent adopts: the manifest entry, a publish with the
 *     persisted runs-only count moved by the frozen generation's net, then
 *     the generation's WAL bytes are RETIRED rather than truncated -- a
 *     utxo.idx checkpoint whose log_off is fz_wal_end (utxo_store_reload
 *     replays from there; the WAL keeps growing logically) and a punched
 *     hole over the dead bytes gives the space back. The WAL is never cut
 *     under a reader this way, and the live generation's bytes above
 *     fz_wal_end stay where they are.
 * One writer at a time: a threshold crossing while one runs waits for it
 * (the old inline cost, only under sustained pressure). A writer that dies
 * is replaced by an inline build from the same copy -- nothing is lost, the
 * copy is still here. Crash: before the adopt, the generation is in the WAL
 * from log_off and its run is an orphan the boot sweep removes; between the
 * manifest publish and the idx write, the generation replays over its run
 * (duplicate puts, a count the reload's recount corrects -- not a loss).
 * mac_flush's inline path (bmc.asyncflush=0, build_utxo, the tools) is
 * unchanged except that its reset also empties utxo.idx. */
extern long utxo_lsm_freeze(void* lst, void* u, void* fz);
extern long utxo_lsm_build_run(void* lst, void* u, void* tomb_buf, unsigned long long tomb_n, unsigned long long gen, unsigned long long run_no);
extern void utxo_lsm_set_freeze_hook(long (*fn)(void*, void*));
extern void utxo_lsm_fz_enable(long on);
static void*  g_fz_table = 0;          /* the copy (+168); 0 = async flush off */
static pid_t  g_fz_pid = 0;
static struct timespec g_fz_t0;
static u64    g_fz_freeze_ns = 0;      /* the applier's cost of the last freeze */
static u64    g_fz_ops = 0;            /* the ops the frozen generation held */
static long   g_fz_height = 0;
static u64    g_fz_delta = 0;          /* the frozen generation's net over the persisted runs-only count */
static int    g_fz_delta_known = 0;
static u64    g_wal_live_start = 0;    /* utxo.idx's log_off: the first byte of the unretired generations */
static int    g_fz_punch_ok = -1;      /* -1 untested, 1 the WAL's filesystem punches holes, 0 it does not */
static int    g_fz_fatal = 0;          /* an adopt failed: the next threshold crossing returns -1 (fatal, as a flush error) */
static int    g_fz_dir_unsynced = 0;   /* STO-D: a manifest was renamed, its directory fsync failed (see fz_retire_wal) */
static unsigned long g_fz_count = 0, g_fz_waits = 0, g_fz_inline = 0, g_fz_bytes_retired = 0;
#define FZ_FALLOC_KEEP_SIZE  0x01      /* linux/falloc.h: FALLOC_FL_KEEP_SIZE */
#define FZ_FALLOC_PUNCH_HOLE 0x02      /* FALLOC_FL_PUNCH_HOLE (needs KEEP_SIZE) -- by raw syscall, as the ioprio call above, so no feature macro is needed */
#ifdef __APPLE__
/* bmc_osx: F_PUNCHHOLE wants whole filesystem blocks, so the range shrinks
 * inward to them: only retired bytes are ever zeroed, and a partial block at
 * either end keeps its space until a later retire covers it. */
static int fz_punch(int fd, u64 off, u64 len){
    struct statfs sf; u64 bs = 4096;
    if (fstatfs(fd, &sf) == 0 && sf.f_bsize >= 512) bs = (u64)sf.f_bsize;
    u64 a = (off + bs - 1) / bs * bs, e = (off + len) / bs * bs;
    if (e <= a) return 0;
    struct fpunchhole ph; memset(&ph, 0, sizeof ph);
    ph.fp_offset = (off_t)a; ph.fp_length = (off_t)(e - a);
    return fcntl(fd, F_PUNCHHOLE, &ph);
}
#else
static int fz_punch(int fd, u64 off, u64 len){
    return (int)syscall(SYS_fallocate, fd, FZ_FALLOC_PUNCH_HOLE | FZ_FALLOC_KEEP_SIZE, (off_t)off, (off_t)len);
}
#endif
static u64 clock_ns(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (u64)t.tv_sec * 1000000000ULL + (u64)t.tv_nsec; }

/* retire the frozen generation's WAL bytes: utxo.idx {log_off = fz_wal_end,
 * n = 0} (tmp + fsync + rename + dir fsync), the asm's idx fd repointed at
 * the file now on disk (mac_flush's reset truncates THAT fd), the dead
 * range punched out. Every failure here is a warning: the worst outcome is
 * a replay of bytes the run also holds. */
static void fz_retire_wal(void){
    u64 off = g_utxo_lst.fz_wal_end;
    /* STO-D (formal/storage, 2026-10-23): the generations retired here must
     * be in a run a durable manifest names. When the directory fsync after
     * the manifest's rename failed, it is retried here, and while it fails
     * nothing is retired: the next call (the next adopt, or one with nothing
     * to publish) retires these generations with its own. */
    if (g_fz_dir_unsynced){
        if (lsm_dir_sync() != 0){
            fprintf(stderr, "[utxo_live] WARNING: fsync of the chain directory failed again (%s): utxo.idx keeps its log_off, the unretired generations replay on the next boot (duplicates, not a loss)\n", strerror(errno));
            return;
        }
        g_fz_dir_unsynced = 0;
    }
    /* STO-E (formal/storage, 2026-10-23): utxo.idx below names a log_off,
     * and a reload writes at the WAL's physical end. Without this fsync the
     * WAL's durable length could be below log_off after a power loss, and
     * every record appended after that boot landed below log_off, where no
     * later reload reads it -- a silently wrong set. Durable WAL first, then
     * the offset into it (Core never lets a coins-DB marker run ahead of its
     * data). One fsync per adopted flush, of bytes written since the last
     * checkpoint. A failure keeps the old log_off: the generation replays
     * over its own run on the next boot (duplicates, not a loss). */
    if (g_utxo_lst.log_fd >= 0 && fsync((int)g_utxo_lst.log_fd) != 0){
        fprintf(stderr, "[utxo_live] WARNING: fsync of the WAL before retiring its generation failed (%s): utxo.idx keeps its log_off, the retired generation replays on the next boot (duplicates, not a loss)\n", strerror(errno));
        return;
    }
    unsigned char h[20]; u32 magic = 0x55545849u; u64 n = 0;      /* "UTXI", bitcoin_utxo_store.asm's MAGIC_IDX */
    memcpy(h, &magic, 4); memcpy(h + 4, &off, 8); memcpy(h + 12, &n, 8);
    int fd = open("utxo.idx.tmp", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0 || write(fd, h, 20) != 20 || fsync(fd) != 0){
        int e = errno; if (fd >= 0) close(fd); unlink("utxo.idx.tmp");
        fprintf(stderr, "[utxo_live] WARNING: could not write utxo.idx (%s): the retired generation replays on the next boot (duplicates, not a loss)\n", strerror(e));
        return;
    }
    close(fd);
    if (rename("utxo.idx.tmp", "utxo.idx") != 0){
        fprintf(stderr, "[utxo_live] WARNING: rename utxo.idx.tmp -> utxo.idx failed (%s)\n", strerror(errno)); unlink("utxo.idx.tmp"); return;
    }
    /* STO-D (formal/storage, 2026-10-23): this result was ignored, and the
     * punch below frees the bytes the OLD log_off points at. The punch is the
     * WAL's own metadata, durable at its next fsync; the rename is durable
     * only at a directory fsync. With the fsync failed, a power loss could
     * keep the hole and the old utxo.idx: the reload would start at zeros,
     * stop there and truncate the live generation behind them. So no punch
     * until a rename is known durable: the next retire punches the whole
     * range (g_wal_live_start stays). */
    int dir_ok = lsm_dir_sync() == 0;
    if (!dir_ok)
        fprintf(stderr, "[utxo_live] WARNING: fsync of the chain directory after the utxo.idx rename failed (%s): the retired WAL bytes keep their disk space until the next retire\n", strerror(errno));
    { int nfd = open("utxo.idx", O_RDWR); if (nfd >= 0){ if (g_utxo_lst.idx_fd >= 0) close((int)g_utxo_lst.idx_fd); g_utxo_lst.idx_fd = nfd; } }
    g_utxo_lst.ckpt_log_off = off; g_utxo_lst.ckpt_n = 0;
    if (!dir_ok) return;
    if (off > g_wal_live_start && g_fz_punch_ok != 0){
        if (fz_punch((int)g_utxo_lst.log_fd, g_wal_live_start, off - g_wal_live_start) == 0){
            g_fz_punch_ok = 1; g_fz_bytes_retired += (unsigned long)(off - g_wal_live_start);
        } else {
            fprintf(stderr, "[utxo_live] WARNING: fallocate(PUNCH_HOLE) on utxo.dat failed (%s): retired WAL generations keep their disk space until an inline flush truncates the log\n", strerror(errno));
            g_fz_punch_ok = 0;
        }
    }
    g_wal_live_start = off;
}
/* The frozen copy keeps its pages between flushes (2026-10-09). Plan M2
 * gave them back at every adopt (MADV_DONTNEED), so each freeze faulted
 * ~3 GB of fresh huge pages under its copy, and on a box whose memory is
 * page cache those faults compact memory first: a freeze took 2.4 s
 * (run 45: 231 of them, 554 s on the applier) where the copy itself is
 * ~0.2 s. Measured on the 10-09 diagnostic sync: two freezes, 1,531
 * huge-page faults, 1,742 direct-compaction stalls. Holding the pages
 * costs no peak -- live + frozen are both counted in the dbcache budget
 * (half each) and both are resident at every freeze anyway -- only the
 * mean between flushes. */
/* the parent's half, once the writer is gone. how: 1 = it wrote the run,
 * 2 = it had nothing to write, 0 = it failed or was lost (build inline). */
static void fz_adopt(int how){
    double secs; { struct timespec t1; clock_gettime(CLOCK_MONOTONIC, &t1); secs = (t1.tv_sec - g_fz_t0.tv_sec) + (t1.tv_nsec - g_fz_t0.tv_nsec) / 1e9; }
    if (g_fz_pid){ g_fz_pid = 0; child_sig_release(); }
    if (how == 0){
        g_fz_inline++;
        fprintf(stderr, "[utxo_live] WARNING: the flush writer for run %lu failed after %.1fs -- writing it inline from the frozen copy\n",
                (unsigned long)g_utxo_lst.fz_run_no, secs);
        unlink_run(g_utxo_lst.fz_run_no);
        long r = utxo_lsm_build_run(&g_utxo_lst, g_utxo_lst.fz_u, g_utxo_lst.fz_tomb_buf, g_utxo_lst.fz_tomb_n, g_utxo_lst.fz_gen, g_utxo_lst.fz_run_no);
        if (r < 0){ g_fz_fatal = 1; fprintf(stderr, "[utxo_live] FATAL: the inline build of run %lu failed too -- the frozen generation stays readable in memory and in the WAL; halting at the next put\n", (unsigned long)g_utxo_lst.fz_run_no); return; }
        how = r == 1 ? 1 : 2;
    }
    if (how == 1){
        if (g_utxo_lst.manifest_n >= g_utxo_lst.manifest_cap){ g_fz_fatal = 1; fprintf(stderr, "[utxo_live] FATAL: manifest full at the adopt of run %lu\n", (unsigned long)g_utxo_lst.fz_run_no); return; }
        unsigned char* e = (unsigned char*)g_utxo_lst.manifest_buf + g_utxo_lst.manifest_n * 16;
        memcpy(e, &g_utxo_lst.fz_gen, 8); memcpy(e + 8, &g_utxo_lst.fz_run_no, 8);
        g_utxo_lst.manifest_n++;
        u64 base = lsm_manifest_persisted_live();
        u64 persist = (base != ~0ULL && g_fz_delta_known) ? base + g_fz_delta : ~0ULL;
        int pr = lsm_manifest_publish(&g_utxo_lst, persist);
        if (pr < 0){
            g_utxo_lst.manifest_n--; g_fz_fatal = 1;
            fprintf(stderr, "[utxo_live] FATAL: could not publish the manifest with run %lu (%s) -- the run is an orphan, the generation stays in the WAL; halting at the next put\n", (unsigned long)g_utxo_lst.fz_run_no, strerror(errno));
            return;
        }
        /* STO-D (formal/storage, 2026-10-23): the manifest is renamed but its
         * directory fsync failed (this result was ignored). Retiring the WAL
         * on top of it would let a power loss keep the utxo.idx rename and
         * lose this one: the generation in no named run and past log_off.
         * fz_retire_wal retries the directory fsync first and keeps the old
         * log_off if that fails too (a replay over the run, not a loss). */
        if (pr == 1){
            g_fz_dir_unsynced = 1;
            fprintf(stderr, "[utxo_live] WARNING: fsync of the chain directory after the manifest with run %lu failed (%s): retrying it before the WAL generation is retired\n",
                    (unsigned long)g_utxo_lst.fz_run_no, strerror(errno));
        } else g_fz_dir_unsynced = 0;
    }
    fz_retire_wal();
    g_utxo_lst.fz_active = 0; g_utxo_lst.fz_tomb_n = 0;
    g_fz_count++;
    if (g_cfg.benchlog){
        u64 bytes = 0; char nm[64]; snprintf(nm, sizeof nm, "utxo_run_%06u.dat", (unsigned)g_utxo_lst.fz_run_no);
        struct stat sb; if (how == 1 && stat(nm, &sb) == 0) bytes = (u64)sb.st_size;
        fprintf(stderr, "[bench] flush at block %ld: %.2f ms, %llu ops, run %06u %.3f MB, runs %llu, live %llu (async: writer %.1f s, frozen at block %ld, waits %lu, inline %lu)\n",
                g_apply_height, (double)g_fz_freeze_ns / 1e6, (unsigned long long)g_fz_ops, (unsigned)g_utxo_lst.fz_run_no,
                (double)bytes / 1e6, (unsigned long long)g_utxo_lst.manifest_n, (unsigned long long)g_utxo_lst.total_live,
                secs, g_fz_height, g_fz_waits, g_fz_inline);
    }
}
static int fz_status_how(int st){ return WIFEXITED(st) ? (WEXITSTATUS(st) == 0 ? 1 : WEXITSTATUS(st) == 3 ? 2 : 0) : 0; }
static void fz_poll(void){
    if (!g_fz_pid) return;
    int st; pid_t r = waitpid(g_fz_pid, &st, WNOHANG);
    if (r == g_fz_pid) fz_adopt(fz_status_how(st));
    else if (r < 0 && errno != EINTR) fz_adopt(0);          /* lost (ECHILD): the run is rebuilt inline */
}
/* The worker's idle rotation calls this between catch-up passes (main.c),
 * so a writer or compaction child that has exited is adopted within a
 * rotation (~200 ms) whatever the catch-up's retry backoff is doing. Both
 * polls are WNOHANG on their own pid and return at once with no child. */
void utxo_live_bg_poll(void){ compact_poll(); fz_poll(); }
static void fz_wait(void){
    if (!g_fz_pid) return;
    int st; pid_t r;
    while ((r = waitpid(g_fz_pid, &st, 0)) < 0 && errno == EINTR) {}
    fz_adopt(r == g_fz_pid ? fz_status_how(st) : 0);
}
void utxo_live_flush_wait(void){ fz_wait(); }
/* utxo_lsm_put/del's threshold crossing (bitcoin_utxo_lsm.asm's mac_freeze_hook): -1 is a flush error to the caller */
static u64 g_fz_part_ns[4];            /* the last freeze in parts: the asm freeze (gate, WAL drain, copy, clear), DONTFORK, fork, DOFORK */
static long fz_hook(void* lst, void* u){
    if (g_fz_fatal) return -1;
    if (g_fz_pid){ g_fz_waits++; fz_wait(); if (g_fz_fatal) return -1; }
    u64 t0 = clock_ns();
    g_fz_ops = g_utxo_lst.op_count; g_fz_height = g_apply_height;
    { u64 base = lsm_manifest_persisted_live(); g_fz_delta_known = (base != ~0ULL); g_fz_delta = g_fz_delta_known ? g_utxo_lst.total_live - base : 0; }
    long r = utxo_lsm_freeze(lst, u, g_fz_table);      /* the compaction gate runs inside it first, as in mac_flush */
    if (r < 0) return -1;
    if (r == 0) return 1;                               /* nothing to flush: the ops netted to an empty generation */
    u64 t1 = clock_ns();
    child_sig_acquire();
    struct fork_rgn rg[FORK_RGN_MAX]; int nrg = fork_rgns(rg, FORK_FOR_WRITER);
    fork_rgns_advise(rg, nrg, MADV_DONTFORK);
    u64 t2 = clock_ns();
    pid_t p = fork();
    u64 t3 = clock_ns();
    if (p != 0){ fork_rgns_advise(rg, nrg, MADV_DOFORK); if (p > 0) fork_rgns_note(rg, nrg, FORK_FOR_WRITER); }
    g_fz_part_ns[0] = t1 - t0; g_fz_part_ns[1] = t2 - t1; g_fz_part_ns[2] = t3 - t2; g_fz_part_ns[3] = clock_ns() - t3;
    if (p < 0){
        child_sig_release(); g_fz_inline++;
        fprintf(stderr, "[utxo_live] fork for the flush writer failed (%s) -- writing run %lu inline\n", strerror(errno), (unsigned long)g_utxo_lst.fz_run_no);
        clock_gettime(CLOCK_MONOTONIC, &g_fz_t0);
        fz_adopt(0);
        g_fz_freeze_ns = clock_ns() - t0;
        return g_fz_fatal ? -1 : 1;
    }
    if (p == 0){
        /* the writer: no stdio, no hooks, the run from the copy, then gone */
        if (g_test_child_probe) g_test_child_probe(FORK_FOR_WRITER);
        utxo_lsm_set_flush_hook(0); utxo_lsm_set_freeze_hook(0);
        utxo_store_set_predrain_hook(0); undo_set_discard_hook(0);
        long cr = utxo_lsm_build_run(lst, g_utxo_lst.fz_u, g_utxo_lst.fz_tomb_buf, g_utxo_lst.fz_tomb_n, g_utxo_lst.fz_gen, g_utxo_lst.fz_run_no);
        _exit(cr == 1 ? 0 : cr == 0 ? 3 : 2);
    }
    g_fz_pid = p; clock_gettime(CLOCK_MONOTONIC, &g_fz_t0);
    g_fz_freeze_ns = clock_ns() - t0;
    if (g_cfg.benchlog)
        fprintf(stderr, "[bench] freeze at block %ld: %.2f ms, %llu ops, gen %llu run %06u -> writer pid %d (drain+copy %.0f ms, gate %.0f, fork %.0f)\n",
                g_apply_height, (double)g_fz_freeze_ns / 1e6, (unsigned long long)g_fz_ops,
                (unsigned long long)g_utxo_lst.fz_gen, (unsigned)g_utxo_lst.fz_run_no, (int)p,
                (g_fz_part_ns[0] - g_gate_ns) / 1e6, g_gate_ns / 1e6, (g_fz_part_ns[1] + g_fz_part_ns[2] + g_fz_part_ns[3]) / 1e6);
    return 1;
}
/* a flush that is complete when it returns: the freeze + the writer awaited (the caught-up downshift, tests, ops) */
long utxo_live_flush_now(void){
    if (!g_fz_enabled) return utxo_lsm_flush(&g_utxo_lst, g_utxo_table);
    if (fz_hook(&g_utxo_lst, g_utxo_table) < 0) return -1;
    fz_wait();
    return g_fz_fatal ? -1 : 1;
}
/* TEST-ONLY (B3 at the tip, tests/test_utxo_reap_at_tip): a freeze that
 * forks the writer and returns without waiting, as a threshold crossing
 * does; the outstanding writer's pid (0 = none); the adopt count. */
long utxo_live_test_freeze_nowait(void){ return g_fz_enabled ? fz_hook(&g_utxo_lst, g_utxo_table) : -1; }
int  utxo_live_test_writer_pid(void){ return (int)g_fz_pid; }
unsigned long utxo_live_test_fz_adopted(void){ return g_fz_count; }
/* TEST-ONLY (plan M2, tests/test_utxo_fork_trim): a hook the merge child and
 * the flush writer run first; the pre-M2 fork (everything inherited); a
 * background merge started without waiting and its pid; the copy itself. */
void utxo_live_test_set_child_probe(void (*fn)(int who)){ g_test_child_probe = fn; }
#ifdef __APPLE__
void utxo_live_test_set_fork_trim(int on){ (void)on; }   /* stays 0: see g_fork_trim */
#else
void utxo_live_test_set_fork_trim(int on){ g_fork_trim = on ? 1 : 0; }
#endif
int  utxo_live_test_compact_nowait(void){ return compact_start_async(g_apply_height, "test"); }
int  utxo_live_test_compact_pid(void){ return (int)g_cmp_pid; }
void utxo_live_test_set_apply_lag(long lag){ g_apply_lag = lag; }
void* utxo_live_test_fz_table(void){ return g_fz_table; }
/* the shutdown path: the writer gets its seconds (its run is adopted, so the
 * next boot replays one generation less); past 30 s it is killed and the
 * generation replays from the WAL. */
static void fz_shutdown(void){
    if (!g_fz_pid) return;
    int st; pid_t r; int waited_ms = 0;
    while ((r = waitpid(g_fz_pid, &st, WNOHANG)) == 0 && waited_ms < 30000){ usleep(100000); waited_ms += 100; }
    if (r == g_fz_pid && fz_status_how(st) != 0){ fz_adopt(fz_status_how(st)); return; }
    if (r == 0){ kill(g_fz_pid, SIGKILL); while (waitpid(g_fz_pid, &st, 0) < 0 && errno == EINTR) {} }
    fprintf(stderr, "[utxo_live] shutdown: the flush writer pid %d %s (its run is an orphan; the generation replays from the WAL)\n",
            (int)g_fz_pid, r == 0 ? "killed after 30 s" : "had failed");
    g_fz_pid = 0; child_sig_release();
}

/* the per-block line: v0 = g_tm_total at the block's start, t0/t1 its wall */
static void bench_block_line(long h, const u64* v0, const u64* p0, u64 t0, u64 t1){
    double d[TM_WALL], e[TMP_N];
    for (int k = 0; k < TM_WALL; k++) d[k] = (double)(g_tm_total[k] - v0[k]) / 1e6;
    for (int k = 0; k < TMP_N; k++) e[k] = (double)(g_tmp_total[k] - p0[k]) / 1e6;
    fprintf(stderr, "[bench] block %ld: %llu tx, %llu txin | read %.2f | idx %.2f | verify %.2f | get %.2f | put %.2f | ckpt %.2f | flush %.2f | csi %.2f | total %.2f ms | put.ins %.2f | put.get %.2f | put.undo %.2f | put.del %.2f | put.wal %.2f\n",
            h, (unsigned long long)g_blk_ntx, (unsigned long long)g_blk_nin,
            d[TM_READ], d[TM_IDX], d[TM_VERIFY], d[TM_GET], d[TM_PUT], d[TM_CKPT], d[TM_FLUSH], d[TM_CSI],
            t1 > t0 ? (double)(t1 - t0) / 1e6 : 0.0,
            e[TMP_INS], e[TMP_GET], e[TMP_UNDO], e[TMP_DEL], e[TMP_WAL]);
}
/* -assumevalid (2026-09-01): the height of the operator's assumed-valid block,
 * resolved from the HEADER chain (2026-09-07; the archive index before that,
 * see utxo_live_resolve_assumevalid) at init and, while unresolved, every
 * 1,000 blocks (-1 = none). While applying a block
 * at or below it, tx_verify's script EVALUATION is switched off -- everything
 * else (PoW, merkle, structure, every UTXO check) runs unchanged, exactly
 * Core's semantics. A submitblock dry run always evaluates scripts. */
extern void tx_verify_set_script_checks(int on);
static long g_assumevalid_height = -1;
static int  g_av_announced_end = 0;
static unsigned char g_av_hash[32];     /* the assumed-valid block's hash (wire order) */
static int  g_av_src = 0;               /* where it was found: 1 headers.dat, 2 index.dat */
extern const chainparams_t* g_chainp;
static void utxo_live_resolve_assumevalid(void){
    g_assumevalid_height = -1; g_av_src = 0;
    unsigned char want[32];
    if (g_cfg.assumevalid_mode == 2) return;                       /* assumevalid=0 */
    if (g_cfg.assumevalid_mode == 1) memcpy(want, g_cfg.assumevalid, 32);
    else {                                                          /* the chain default, as Core ships it */
        if (!g_chainp || !g_chainp->assumevalid) return;
        const char* hx = g_chainp->assumevalid;
        for (int q = 0; q < 32; q++){
            int hi = hx[2*q], lo = hx[2*q+1];
            hi = hi>='0'&&hi<='9'?hi-'0':hi>='a'&&hi<='f'?hi-'a'+10:hi-'A'+10;
            lo = lo>='0'&&lo<='9'?lo-'0':lo>='a'&&lo<='f'?lo-'a'+10:lo-'A'+10;
            want[31-q] = (unsigned char)((hi<<4)|lo);
        }
    }
    /* Core's rule: a block is assumed valid when the assumed-valid block is
     * its DESCENDANT on the header chain (and that chain's work clears
     * -minimumchainwork -- which the header phase's low-work hold already
     * guarantees for anything in headers.dat). Until 2026-09-07 this looked
     * the block up in index.dat, i.e. among STORED blocks, and in a
     * headers-first sync the assumed-valid block is one of the last stored:
     * run 16 verified every signature at height 565,000, ~70% of the
     * connect's CPU in ECDSA, for nothing. headers.dat carries the hash at
     * +80 of each 112-byte record; index.dat stays as the fallback for a
     * datadir that has blocks but no header mirror. */
    const char* src = "the header chain";
    FILE* f = fopen("headers.dat", "rb");
    if (f){
        unsigned char rec[112]; long h = 0;
        while (fread(rec, 1, 112, f) == 112){ if (!memcmp(rec + 80, want, 32)){ g_assumevalid_height = h; break; } h++; }
        fclose(f);
    }
    if (g_assumevalid_height < 0 && (f = fopen("index.dat", "rb"))){
        src = "the archive index";
        unsigned char rec[48]; long h = 0;
        while (fread(rec, 1, 48, f) == 48){ if (!memcmp(rec, want, 32)){ g_assumevalid_height = h; break; } h++; }
        fclose(f);
    }
    if (g_assumevalid_height >= 0){
        memcpy(g_av_hash, want, 32);
        g_av_src = !strcmp(src, "the header chain") ? 1 : 2;
    }
    if (g_assumevalid_height >= 0)
        fprintf(stderr, "[utxo_live] assumevalid: block found at height %ld on %s -- script evaluation skipped through its ancestors, resumed above\n", g_assumevalid_height, src);
    else
        fprintf(stderr, "[utxo_live] assumevalid: block not on the header chain yet -- every script is evaluated; re-checked every 1,000 blocks\n");
}
long utxo_live_assumevalid_resolve_now(void){ utxo_live_resolve_assumevalid(); return g_assumevalid_height; }

/* 1 = the hash recorded at `h` in `file` (records of `rec` bytes, hash at
 * `off`) is `hash`. Read per call, never cached: headers.dat is truncated
 * and re-appended on a header reorg. */
static int av_hash_at(const char* file, long rec, long off, long h, const unsigned char hash[32]){
    int fd = open(file, O_RDONLY);
    if (fd < 0) return 0;
    unsigned char got[32];
    int ok = pread(fd, got, 32, (off_t)h * rec + off) == 32 && !memcmp(got, hash, 32);
    close(fd);
    return ok;
}
/* CON-7 (audit 2026-10-23): may block (h, hash) skip script evaluation?
 *
 * Core's ConnectBlock skips scripts only for a block that is an ANCESTOR of
 * the assumed-valid block on the best header chain (pindexBestHeader->
 * GetAncestor(h) == pindex, and the assumed-valid block's own ancestor at h
 * is the block). This decided by height alone (h <= the resolved height),
 * so a block on a side branch below that height -- reconnected through a
 * reorg -- or a block applied after the header chain moved, had its
 * scripts skipped too. Now: the assumed-valid block must still sit at its
 * height on the chain it was found on, and this block's hash must be that
 * chain's hash at h, i.e. the block is its ancestor. The header chain is
 * headers.dat (112-byte records, hash at +80); the fallback for a datadir
 * with no header mirror is the archive index (48-byte records, hash at +0).
 * Core's -minimumchainwork condition holds for anything in headers.dat (the
 * header phase's low-work hold); its two-weeks-of-work-on-top condition is
 * not modelled (see the CON-7 commit). A dry run never comes here. */
int utxo_live_assumevalid_skips(long h, const unsigned char hash[32]){
    if (g_assumevalid_height < 0 || h < 0 || h > g_assumevalid_height) return 0;
    const char* file = g_av_src == 1 ? "headers.dat" : g_av_src == 2 ? "index.dat" : 0;
    if (!file) return 0;
    long rec = g_av_src == 1 ? 112 : 48, off = g_av_src == 1 ? 80 : 0;
    return av_hash_at(file, rec, off, g_assumevalid_height, g_av_hash)
        && av_hash_at(file, rec, off, h, hash);
}



/* Mined-transaction callback: the serve worker registers a hook that removes
 * each just-CONFIRMED txid from the shared mempool, so getblocktemplate can
 * never offer an already-mined (now double-spending) transaction. Only the
 * reorg reconnect path did this before -- the normal apply path left mined
 * txs in the pool forever (found by the mining-polish template differential:
 * bmc's pool held 11 confirmed txs Core's had dropped). NULL (tools, tests,
 * catch-up-only processes) = no-op. */
static void (*g_mined_cb)(const unsigned char txid[32]) = 0;
void utxo_live_set_mined_cb(void (*cb)(const unsigned char[32])){ g_mined_cb = cb; }
/* Undo capture master switch. ON by default: the whole point of Stage B is
 * that undo data accumulates during NORMAL operation so a reorg that shows
 * up later has something to disconnect with. Turned off only while
 * REconnecting is not a thing we do -- reconnect captures undo data too, so
 * this stays on there as well; the switch exists for one-shot batch tools
 * (daemon/build_utxo.c-style archive replays) that would otherwise write a
 * million undo files they will never read. */
static int   g_undo_enabled = 1;
/* Resumable prune cursor -- see undo_prune_from's own header comment for why
 * a plain undo_prune(tip,window) per block is not viable at mainnet depth. */
/* (the 2026-09-08 change removed the undo prune cursor: retention follows the block store) */

/* TXOQ-1 (2026-09-05 benchmark): between-block quiescent hook -- set once by
 * the download worker in main.c (txoq_service). Fires in utxo_live_catchup's
 * per-block loop right after a block is applied AND its checkpoint persisted:
 * the same kill-safe moment the TEST crash hook uses, and exactly the
 * quiescence the get()/flush() invariant requires. NULL outside the worker
 * (tests, tools) -- one pointer load per block, effectively free. */
static void (*g_utxo_apply_hook)(void) = 0;
void utxo_live_set_apply_hook(void (*fn)(void)){ g_utxo_apply_hook = fn; }

/* Re-entrancy guard (TXOQ-1): txoq_service -> utxo_live_lsm_get -> (on a run
 * miss) utxo_lsm_reload, and utxo_live_catchup itself may call reload from
 * other points. A hook reentry while a reload is already on this stack would
 * reenter the writer with a query mid-reload -- never serve a query in that
 * window; the next block boundary is ~0.1s away. One flag set/cleared around
 * the reload call below; checked by the catchup loop's hook site. */
static int g_utxo_in_reload = 0;
int  utxo_live_in_reload(void){ return g_utxo_in_reload; }

/* TEST-ONLY crash injection (default disabled, -1). When armed (>=0),
 * utxo_live_catchup's per-block loop calls _exit(1) the instant `applied`
 * (this call's own count of newly-applied blocks) reaches the armed value --
 * immediately after that block's checkpoint persist, before anything else in
 * the loop or the function's own end-of-call bookkeeping. Simulates an
 * unclean process kill partway through a batch, for
 * tests/test_utxo_catchup_crash_resume.c to prove a restart never needs to
 * re-verify an already-durably-applied block. Production code never calls
 * the setter, so this is always a no-op (one integer compare) outside tests. */
static long g_test_crash_after_applied = -1;
void utxo_live_test_set_crash_after(long n){ g_test_crash_after_applied = n; }
#define UTXO_LIVE_TEST_CRASH_HOOK(applied_count) \
    do { if (g_test_crash_after_applied >= 0 && (applied_count) == g_test_crash_after_applied) _exit(1); } while (0)

/* TEST-ONLY crash injection, second generation (2026-08-22): the hook above
 * fires AFTER a block's checkpoint persist, i.e. at the one point in the
 * per-block cycle where a kill is harmless. The production failure that
 * motivated this file's crash-recovery path (see utxo_live_recover_partial_
 * block below) was a SIGKILL landing BEFORE the persist -- after the block's
 * spends were already durable in the WAL -- so the tests need to be able to
 * die there too, and mid-block. Two more arming points:
 *   UTXO_LIVE_CRASH_BEFORE_PERSIST n : _exit(1) right after the n-th block of
 *                                      this catch-up call has fully applied
 *                                      (all puts/dels in the WAL), before its
 *                                      checkpoint is written.
 *   UTXO_LIVE_CRASH_AFTER_INPUTS   n : _exit(1) right after the n-th
 *                                      non-coinbase input seen since init
 *                                      has been captured-and-deleted --
 *                                      i.e. partway through a block.
 * Always a no-op in production (one integer compare each). */
#define UTXO_LIVE_CRASH_BEFORE_PERSIST 1
#define UTXO_LIVE_CRASH_AFTER_INPUTS   2
static int  g_test_crash_mode = 0;
static long g_test_crash_n = -1;
static long g_test_input_count = 0;
void utxo_live_test_set_crash(int mode, long n){ g_test_crash_mode = mode; g_test_crash_n = n; }
#define UTXO_LIVE_TEST_CRASH_AT(mode_, count_) \
    do { if (g_test_crash_mode == (mode_) && (count_) == g_test_crash_n) _exit(1); } while (0)

/* Shutdown flag, registered by the process that owns the signal handler
 * (daemon/main.c's download worker: utxo_live_set_shutdown_flag(&g_shutdown_
 * requested)). utxo_live_catchup polls it after every block. Until
 * 2026-08-22 nothing in this file ever looked at the flag: a from-scratch
 * replay is one multi-hour utxo_live_catchup call, so SIGTERM just set a
 * bit nobody read, systemd's TimeoutStopSec (90s) expired on every single
 * stop/restart during bulk catch-up, and the worker was SIGKILLed mid-block
 * -- which is what created the checkpoint-lag window that the recovery path
 * below now also closes from the other side. A pointer rather than an
 * extern keeps this file free of main.c internals (tests register their own
 * flag). */
static const volatile sig_atomic_t* g_shutdown_flag = 0;
void utxo_live_set_shutdown_flag(const volatile sig_atomic_t* flag){ g_shutdown_flag = flag; }
static inline int shutdown_requested(void){ return g_shutdown_flag && *g_shutdown_flag; }

/* One-shot per process lifetime (reset by init/close): has the
 * partially-applied-block check run yet? */
static int g_recovery_checked = 0;
static long g_recovery_result = 0;   /* utxo_live_recover_partial_block's verdict, once */

/* The WAL bytes a reload would replay: daemon/utxo_wal_tail.h (shared with
 * tx_accept.c's snapshot sizing since 2026-11-07). */
#include "utxo_wal_tail.h"
static void* mmap_file(const char* path, u64 size){
    int fd = open(path, O_RDWR | O_CREAT, 0644);
    if (fd < 0) { fprintf(stderr, "[utxo_live] open(%s) failed: %s\n", path, strerror(errno)); return 0; }
    if (ftruncate(fd, (off_t)size) != 0) { fprintf(stderr, "[utxo_live] ftruncate(%s,%lu) failed: %s\n", path, size, strerror(errno)); close(fd); return 0; }
    void* p = mmap(0, size, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd); /* mapping stays valid after close */
    if (p == MAP_FAILED) { fprintf(stderr, "[utxo_live] mmap(%s,%lu) failed: %s\n", path, size, strerror(errno)); return 0; }
    return p;
}
/* B11 (2026-10-07): the live memtable in ANONYMOUS memory, the file kept.
 * Three runs of the same put code read 4,994 / 5,661 / 7,135 s of put
 * (runs 38 / 39 / 40), the extra time waited for, not computed, and the
 * table and blob were MAP_SHARED file mappings: every insert dirtied a
 * file page the kernel wrote back and could reclaim (utxo_init's marking
 * of 2^25 slots and each freeze's clear dirtied the whole 1.6 GB table
 * again), and a file-backed mapping gets no transparent huge pages, so a
 * random-access table of 1.6 GB paid a TLB miss per probe
 * (tests/bench_utxo_probe measures that share). Nothing reads the table
 * or blob file back: the boot and every tool rebuild their view by
 * utxo_lsm_reload (a WAL replay) into their own anonymous tables -- with
 * two exceptions the file is kept for. The tools derive the slot count
 * and the blob cap from the FILE SIZES (utxo_probe_one, utxo_dump_keys,
 * utxo_repair_del, utxo_setinfo), so the file is still created and sized.
 * And the tx-validation snapshot (tx_accept.c) cross-checks its replay
 * against the writer's live count, the first qword of the table: so the
 * table's first page IS the file's first page, mapped MAP_SHARED|MAP_FIXED
 * over the anonymous region -- the 40-byte header (count, mask, blob
 * pointer, blob cap, fill) and the first 84 slots stay visible to other
 * processes, everything else is private, huge-page eligible, never
 * written back. bmc.memtableanon=0 restores the file mappings. */
static void* mmap_anon_kept_file(const char* path, u64 size, int header_page){
    int fd = open(path, O_RDWR | O_CREAT, 0644);
    if (fd < 0) { fprintf(stderr, "[utxo_live] open(%s) failed: %s\n", path, strerror(errno)); return 0; }
    if (ftruncate(fd, (off_t)size) != 0) { fprintf(stderr, "[utxo_live] ftruncate(%s,%lu) failed: %s\n", path, size, strerror(errno)); close(fd); return 0; }
    void* p = mmap(0, size, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE, -1, 0);
    if (p == MAP_FAILED) { fprintf(stderr, "[utxo_live] mmap(anon %s,%lu) failed: %s\n", path, size, strerror(errno)); close(fd); return 0; }
#ifdef MADV_HUGEPAGE
    madvise(p, size, MADV_HUGEPAGE);
#endif
    if (header_page && size >= 4096){
        void* h = mmap(p, 4096, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_FIXED, fd, 0);
        if (h == MAP_FAILED) { fprintf(stderr, "[utxo_live] mmap(header page of %s) failed: %s\n", path, strerror(errno)); munmap(p, size); close(fd); return 0; }
    }
    close(fd);
    return p;
}

/* ---- persisted applied-height: crash-safe tmp+fsync+rename+dirfsync,
 * the same publish shape bitcoin_utxo_lsm.asm's own manifest already uses
 * (see its header comment / mac_flush's manifest-publish sequence). Only
 * ever written by this process (the single writer) after a batch of
 * puts/dels for a height range has already returned success -- so a crash
 * before the rename just means re-applying that range on next boot, which
 * is safe: utxo_lsm_put/del are themselves WAL-durable, and a duplicate
 * put / redundant tombstone are both already-defined non-error returns. ---- */
#define UTXO_APPLIED_HEIGHT_MAGIC 0x48504155u /* "UAPH" little-endian */

static long read_applied_height(void){
    int fd = open("utxo_applied_height.dat", O_RDONLY);
    if (fd < 0) return -1;
    u8 buf[12];
    long n = read(fd, buf, sizeof buf);
    close(fd);
    if (n != (long)sizeof buf) return -1;
    u32 magic; memcpy(&magic, buf, 4);
    if (magic != UTXO_APPLIED_HEIGHT_MAGIC) return -1;
    long h; memcpy(&h, buf+4, 8);
    return h;
}

/* ---- coinstats-index observers (daemon/coinstats_index.c) ---------------
 * Registered by the worker at boot; NULL everywhere else (tests, tools),
 * so no link set changes. add/remove fire only on REAL state transitions
 * (put returned 1 / del of a coin that existed) -- the property that makes
 * a crash-resumed re-apply a no-op stream and a partial-apply rollback an
 * exactly-cancelling one. invalidate fires on the paths whose events this
 * module cannot describe (pre-BIP34 coinbase overwrite, spends outside the
 * undo-capture path). */
typedef void (*csi_coin_fn)(const u8 txid[32], u32 index, u64 value, u64 height,
                            u64 coinbase, const u8* script, unsigned long slen);
static csi_coin_fn g_csi_add = 0, g_csi_rm = 0;
static void (*g_csi_inval)(const char*) = 0;
static void (*g_csi_commit)(long) = 0;   /* per-block durability point */
static void (*g_csi_block)(long) = 0;    /* after every applied block: the index closes the block's row (2026-09-08) */
void utxo_live_set_coinstats_block(void (*fn)(long)){ g_csi_block = fn; }
void utxo_live_set_coinstats(csi_coin_fn add, csi_coin_fn rm,
                             void (*inval)(const char*), void (*commit)(long)){
    g_csi_add = add; g_csi_rm = rm; g_csi_inval = inval; g_csi_commit = commit;
}
/* Bulk catch-up (2026-09-06, UTXO_INLINE_BUILD_PERF_SCOPE.md "the MuHash fold
 * is on the bulk connect path"): while the memtable is bulk-sized the index
 * does not fold per coin at all -- ~6.4 billion 1.66 us folds on a fresh
 * sync, the same order as the whole bulk phase. It is seeded ONCE from a
 * walk of the set at the moment the node becomes caught up (the downshift
 * below), exactly as csi_seed_from_walk does at boot. This hook is that
 * moment; the observers above stay registered and inert (the index is
 * invalid) until it fires. NULL outside the worker. */

extern long utxo_store_wal_drain(void* st);

/* ---- STO-A / STO-C (formal/storage, 2026-10-23): the durable prefix ----
 *
 * THE HOLES. The undo store was synced only at the checkpoint (ST2-4), the
 * archive's index.dat record never on the store_append path. But a block's
 * spends reach the disk long before its checkpoint: every memtable flush
 * fsyncs a run holding them, and the kernel may write the WAL's pages back
 * at any moment after the drain's write(2). After a power loss the ghost
 * guard (undo_exists) could not see such a block, recovery left its spends
 * in place, and the catch-up rejected -- and invalidated -- the valid block
 * on BIP30 (STO-A). And the checkpoint could make an applied height durable
 * whose archive record was not: boot then refused to start until a reindex
 * (STO-C), and a ghost block whose record was lost could not be read back
 * for its rollback.
 *
 * THE ORDER, Core's (Chainstate::FlushStateToDisk: the block and undo files,
 * then the block index, then the coins): before any byte of the UTXO state
 * can reach the disk, the archive records and blocks it was applied from
 * and the undo that reverses it are durable. "Can reach the disk" is the
 * WAL's write(2), not its fsync -- so this runs as the store's pre-drain
 * hook (bitcoin_utxo_store.asm mac_wal_predrain), i.e. before EVERY drain:
 * the buffer filling, the freeze or inline flush (which drain before they
 * build a run), the checkpoint, the rollback's discard, a reload, a close.
 *
 * THE COST is per drain, not per block: the block-end drain is gone (the
 * buffer lands when it fills or at a checkpoint), so a drain carries many
 * blocks and one prefix covers them all. Nothing is synced when no block
 * was applied since the last prefix (g_pfx_dirty).
 *
 * The archive part fdatasyncs the blk files the applied heights' records
 * name, then index.dat: the bytes before the records that point at them,
 * STO-11's order, which the download committer (store_set_sync(0), one
 * sync per chunk) would otherwise leave to the end of its chunk. */
static int  g_pfx_dirty = 0;
static long g_pfx_lo = 1, g_pfx_hi = 0;      /* the heights applied since the last prefix */
static unsigned long g_pfx_count = 0;        /* prefixes made durable (tests, benchlog) */
static void pfx_note(long lo, long hi){
    if (lo < 0) lo = 0;
    if (g_pfx_lo > g_pfx_hi){ g_pfx_lo = lo; g_pfx_hi = hi; }
    else {
        if (lo < g_pfx_lo){ g_pfx_lo = lo; }
        if (hi > g_pfx_hi){ g_pfx_hi = hi; }
    }
    g_pfx_dirty = 1;
}
static int archive_sync_heights(long lo, long hi){
    int ifd = open("index.dat", O_RDONLY | O_CLOEXEC);
    if (ifd < 0) return 0;                   /* no archive here: blocks handed in directly (tests, tools) */
    static unsigned char rb[48 * 1024];
    unsigned fmin = ~0u, fmax = 0;
    for (long h = lo; h <= hi; ){
        long n = hi - h + 1; if (n > 1024) n = 1024;
        ssize_t r = pread(ifd, rb, (size_t)n * 48, (off_t)h * 48);
        if (r < 48) break;                   /* past the archive's end: not archived blocks */
        for (long i = 0; i < r / 48; i++){
            unsigned f, sz; memcpy(&f, rb + i * 48 + 32, 4); memcpy(&sz, rb + i * 48 + 44, 4);
            if (sz == 0) continue;           /* a hole: no block there */
            if (f < fmin){ fmin = f; }
            if (f > fmax){ fmax = f; }
        }
        h += r / 48; if (r / 48 < n) break;
    }
    for (unsigned f = fmin; fmin != ~0u && f <= fmax; f++){
        char nm[32]; snprintf(nm, sizeof nm, "blk%05u.dat", f);
        int bfd = open(nm, O_RDONLY | O_CLOEXEC);
        if (bfd < 0) continue;
        int r = fdatasync(bfd); close(bfd);
        if (r != 0){ close(ifd); return -1; }
    }
    int r = fdatasync(ifd); close(ifd);
    return r == 0 ? 0 : -1;
}
static long live_durable_prefix(void){
    if (!g_pfx_dirty) return 0;
    if (archive_sync_heights(g_pfx_lo, g_pfx_hi) != 0){
        fprintf(stderr, "[utxo_live] fdatasync of the archive (blocks %ld..%ld) failed: %s -- refusing to write UTXO state those blocks' records may not back\n",
                g_pfx_lo, g_pfx_hi, strerror(errno));
        return -1;
    }
    if (undo_sync() != 0){
        fprintf(stderr, "[utxo_live] fdatasync of the undo store failed: %s -- refusing to write UTXO state its undo may not back\n", strerror(errno));
        return -1;
    }
    g_pfx_dirty = 0; g_pfx_lo = 1; g_pfx_hi = 0; g_pfx_count++;
    return 0;
}
/* STO-B: undo_discard's hook. The caller has queued a block's reversal in
 * the WAL buffer; it is on the disk before the slot that says the block's
 * effects are there goes. */
static long live_before_discard(void){
    if (utxo_store_wal_drain(&g_utxo_lst) != 0) return -1;
    if (g_utxo_lst.log_fd >= 0 && fsync((int)g_utxo_lst.log_fd) != 0){
        fprintf(stderr, "[utxo_live] fsync of the WAL before an undo discard failed: %s -- the undo slot stays (the reversal repeats on the next boot)\n", strerror(errno));
        return -1;
    }
    return 0;
}
unsigned long utxo_live_test_prefix_count(void){ return g_pfx_count; }
/* TEST-ONLY (tests/test_sto_crash.c): land the WAL buffer now, as a full
 * buffer does in the middle of a long batch */
long utxo_live_test_wal_drain(void){ return utxo_store_wal_drain(&g_utxo_lst); }
/* TEST-ONLY: called after tx 0 (the coinbase) of every block's mutation
 * walk, i.e. after the coinbase's outputs and before the first spend. Off
 * (one pointer compare per block) outside tests. */
static void (*g_test_after_tx0)(long h) = 0;
void utxo_live_test_set_after_tx0(void (*fn)(long h)){ g_test_after_tx0 = fn; }

static int persist_applied_height(long h){
    /* STO-A/STO-C: the archive and the undo the WAL's ops depend on first */
    int pfx_ran = g_pfx_dirty;
    if (live_durable_prefix() != 0) return 0;
    /* the height claims every op through h is in the WAL: land the buffer first */
    if (utxo_store_wal_drain(&g_utxo_lst) != 0) return 0;
    /* ---- UTX-4 (audit 2026-09-03): and make it DURABLE before claiming it.
     *
     * The drain is write(2) only. The height file below is written to a tmp,
     * fsynced, renamed, and the directory fsynced -- so the CHECKPOINT was
     * durable while the WAL data it certifies was merely in the page cache.
     * The design notes in utxo_store.asm and further down this file cover
     * same-machine process death, where the page cache survives; they do not
     * cover power loss or a kernel crash.
     *
     * On those, the 12-byte checkpoint can survive while the WAL pages for
     * the blocks it covers do not. The reloaded set is then BEHIND the
     * checkpoint, catch-up resumes at applied+1, and the lost blocks' spends
     * resurrect while their outputs vanish -- silently, because the ghost
     * guard reads undo files that were never fsynced either.
     *
     * Ordering, not extra work: the fsync has to precede the checkpoint that
     * asserts it. One fsync per CHECKPOINT, not per block -- ckpt_now is
     * driven by utxo_live_ckpt_due (a block batch and a time bound), so this
     * costs one flush per batch on a path that already does three fsyncs
     * (tmp file, and the directory) plus a rename. */
    /* ---- ST2-4 (audit 2026-10-23): the undo store first. The ghost guard
     * (utxo_live_recover_partial_block) finds a block applied past the
     * checkpoint only through undo_exists(h), and a reorg disconnects from
     * the undo runs -- neither was ever fsynced, so the fsync below could
     * make a batch's spends durable while their undo stayed in the page
     * cache. Undo before WAL, at the checkpoint only: one or two fdatasyncs
     * per checkpoint (every 1,024 blocks or 60 s in bulk mode), not per
     * block. A WAL page the kernel writes back on its own between two
     * checkpoints is not ordered by this; see the commit for that window.
     * (STO-A closed that window: the prefix above runs before every drain.
     * This call stays for a checkpoint with no block since the last prefix:
     * a rollback's or a disconnect's slot clears.) */
    if (g_undo_enabled && !pfx_ran && undo_sync() != 0){
        fprintf(stderr, "[utxo_live] fdatasync of the undo store before checkpoint failed: %s "
                        "-- refusing to record an applied height its undo may not back\n",
                strerror(errno));
        return 0;
    }
    if (g_utxo_lst.log_fd >= 0 && fsync((int)g_utxo_lst.log_fd) != 0){
        fprintf(stderr, "[utxo_live] fsync WAL before checkpoint failed: %s "
                        "-- refusing to record an applied height the data may not back\n",
                strerror(errno));
        return 0;
    }
    u8 buf[12];
    u32 magic = UTXO_APPLIED_HEIGHT_MAGIC;
    memcpy(buf, &magic, 4);
    memcpy(buf+4, &h, 8);
    int fd = open("utxo_applied_height.dat.tmp", O_WRONLY|O_CREAT|O_TRUNC, 0644);
    if (fd < 0) { fprintf(stderr, "[utxo_live] open tmp height file failed: %s\n", strerror(errno)); return 0; }
    long wr = write(fd, buf, sizeof buf);
    if (wr != (long)sizeof buf) { fprintf(stderr, "[utxo_live] write height file failed\n"); close(fd); return 0; }
    if (fsync(fd) != 0) { fprintf(stderr, "[utxo_live] fsync height file failed: %s\n", strerror(errno)); close(fd); return 0; }
    close(fd);
    if (rename("utxo_applied_height.dat.tmp", "utxo_applied_height.dat") != 0) {
        fprintf(stderr, "[utxo_live] rename height file failed: %s\n", strerror(errno));
        return 0;
    }
    /* STO-D (formal/storage, 2026-10-23): this result was ignored. It costs
     * redo only: a height whose rename is lost after a power loss is the
     * previous checkpoint's, every block above it has its undo durable (the
     * prefix), and recovery rolls them back and applies them again. Said, not
     * acted on. */
    if (lsm_dir_sync() != 0)
        fprintf(stderr, "[utxo_live] WARNING: fsync of the chain directory after the checkpoint at %ld failed (%s): a power loss may bring back the previous checkpoint (the blocks after it are re-applied)\n",
                h, strerror(errno));
    /* the coinstats index persists at the SAME durability point, so its
     * stored height can only ever match or trail the applied height by a
     * crash window -- which boot detects and re-seeds */
    if (g_csi_commit) g_csi_commit(h);
    return 1;
}

/* ---- per-block apply, reusing the shared walker from utxo_walk.h ---- */
static long g_store_inconsistent = 0;   /* set when a spend found no coin the verifier had just resolved (incident 2026-09-01) */
static int  g_halted = 0;               /* UTXO tracking halted for the life of the process (see utxo_live_halted) */
typedef struct {
    const u8* txid;
    long fatal;
    int  is_coinbase;   /* Stage D: true for tx index 0 of the current block --
                          * Bitcoin's own rule (coinbase is always the first tx) */
    u64  tx_index;      /* 2026-10-05: the walk's position, for the resolved ledger */
    u64  gi;            /* the next flat input index (non-coinbase inputs, block order) */
    int  ledger;        /* the verify pass's ledger is this block's */
} apply_ctx_t;

static const u8 ZERO32[32] = {0};

static void live_on_input(void* ctxv, const u8 txid[32], u32 index){
    apply_ctx_t* ctx = (apply_ctx_t*)ctxv;
    if (index == 0xFFFFFFFFu && memcmp(txid, ZERO32, 32)==0) return; /* coinbase */
    if (g_undo_enabled) {
        /* STAGE B: capture-then-delete. undo_capture_and_del is Stage A's own
         * intended shape for exactly this call site: utxo_lsm_get the prevout,
         * append (txid,index,value,script) to undo_<height>.dat, THEN
         * utxo_lsm_del. Its return contract is deliberately identical to the
         * bare utxo_lsm_del this replaces -- 1 deleted / 0 no-such-UTXO /
         * -1 error -- so the fatal condition below is unchanged. A 0 is NOT
         * fatal here for the same reason it was not before: an already-absent
         * prevout is how a re-applied (crash-resumed) block legitimately
         * reads back. */
        u64 sg0 = 0, su0 = 0, sd0 = 0, pf0 = g_tm_total[TM_FLUSH];
        if (g_cfg.benchlog){ sg0 = undo_split_ns(0); su0 = undo_split_ns(1); sd0 = undo_split_ns(2); }
        long r;
        {   /* 2026-10-05 (plan B2): the prevout Phase 1 resolved for this very
             * input, instead of a second store lookup. Falls back to the
             * looking-up capture when the ledger is not this block's (an
             * apply path that ran no verify pass) or disagrees on the owner. */
            unsigned long long pv = 0, ph = 0, pcb = 0; const u8* ps = 0; unsigned psl = 0, ptx = 0;
            int have = ctx->ledger && txvb_last_in_prevout(ctx->gi, &pv, &ph, &pcb, &ps, &psl, &ptx) && ptx == ctx->tx_index;
            ctx->gi++;
            if (have && (ctx->gi % (u64)g_resolved_sample) == 0){
                u64 gv = 0; unsigned long gh = 0, gcb = 0, gsl = 0; const u8* gs = 0;
                u64 tg0 = g_cfg.benchlog ? tm_now() : 0;
                long g = utxo_lsm_get(&g_utxo_lst, g_utxo_table, txid, index, &gv, &gh, &gcb, &gs, &gsl);
                if (g_cfg.benchlog) g_tmp_total[TMP_GET] += tm_now() - tg0;
                if (g != 1 || gv != pv || gh != ph || gcb != pcb || gsl != psl || memcmp(gs, ps, psl) != 0){
                    fprintf(stderr, "[utxo_live] FATAL h=%ld: prevout resolved by verification %s at apply (store lookup inconsistency, sampled check) -- failing the block\n",
                            g_apply_height, g == 1 ? "DIFFERS from the store" : g == 0 ? "is ABSENT" : "is unreadable");
                    g_store_inconsistent = 1; g_halted = 1; ctx->fatal = 1;
                    g_test_input_count++;
                    return;
                }
                g_test_sampled++;
            }
            if (have){ r = undo_capture_and_del_resolved(&g_utxo_lst, g_utxo_table, g_apply_height, txid, index, pv, (u32)ph, (u8)pcb, ps, (u16)psl); g_test_resolved++; }
            else { r = undo_capture_and_del(&g_utxo_lst, g_utxo_table, g_apply_height, txid, index); g_test_unresolved++; }
        }
        tm_flush_check();
        if (g_cfg.benchlog){
            /* a flush that fired inside the del is booked under flush by
             * tm_flush_check and is not the del's own time */
            u64 fl = g_tm_total[TM_FLUSH] - pf0, dd = undo_split_ns(2) - sd0;
            g_tmp_total[TMP_GET] += undo_split_ns(0) - sg0; g_tmp_total[TMP_UNDO] += undo_split_ns(1) - su0;
            g_tmp_total[TMP_DEL] += dd > fl ? dd - fl : 0; }
        if (r == -1) ctx->fatal = 1;
        /* Incident 2026-09-01 (the 2,596 resurrected coins): a 0 here used to be
         * silently accepted as "already absent, re-applied block". That rationale
         * died when Stage D started verifying every prevout BEFORE the apply and
         * utxo_live_recover_partial_block took over crash-resumed blocks: by the
         * time we are here, Phase 1 resolved this exact outpoint a moment ago, so
         * an absent coin now can only mean the store answered two different
         * things to the same question. Under b3d47a9's bad sparse samples that
         * is precisely what happened -- the lookup inside undo_capture_and_del
         * missed for ~10-15% of the coins in a freshly flushed run, the spend was
         * skipped, and the coin came back from the run. The block fails instead
         * (rollback_partial_apply restores the spends already made from this
         * block's undo records), the failure is classified as a store error, and
         * the node retries from the checkpoint -- loudly, never silently. */
        if (r == 0) {
            fprintf(stderr, "[utxo_live] FATAL h=%ld: prevout resolved by verification is ABSENT at apply (store lookup inconsistency) outpoint=%02x%02x%02x%02x%02x%02x%02x%02x:%u -- failing the block\n",
                    g_apply_height, txid[0],txid[1],txid[2],txid[3],txid[4],txid[5],txid[6],txid[7], index);
            g_store_inconsistent = 1;
            g_halted = 1;          /* nothing below (rollback, retry, recovery) can trust a lookup now */
            ctx->fatal = 1;
        }
        g_test_input_count++;
        UTXO_LIVE_TEST_CRASH_AT(UTXO_LIVE_CRASH_AFTER_INPUTS, g_test_input_count);
        return;
    }
    if (g_csi_inval) g_csi_inval("spend outside undo capture (bulk mode)");
    long r = utxo_lsm_del(&g_utxo_lst, g_utxo_table, txid, index);
    tm_flush_check();
    if (r == -1) ctx->fatal = 1;
}

static void live_on_output(void* ctxv, u32 out_index, u64 value, const u8* script, u32 slen){
    apply_ctx_t* ctx = (apply_ctx_t*)ctxv;
    /* Core parity: AddCoin returns early for provably-unspendable scripts
     * (leading OP_RETURN, or script > MAX_SCRIPT_SIZE=10000) -- they NEVER
     * enter Core's chainstate, at any height. Until 2026-08-23 we stored
     * them (~252M of ~419M entries at tip 963,762), so live_utxo read
     * ~2.5x Core's txouts and the set was only comparable through the
     * stats-time filter. Filter shared with the differential tooling:
     * bitcoin_utxo_stats.asm's utxo_script_unspendable, which mirrors
     * Core's IsUnspendable() exactly. Spends can never miss (referencing
     * an unspendable output is consensus-invalid, so no valid block does),
     * and disconnect/rollback already tolerate the absent key
     * (del_created_on_output is get-first, "only delete what is there"). */
    if (utxo_script_unspendable(script, slen)) return;
    /* g_apply_height is already the right value here -- live_on_input uses
     * the same global for undo_capture_and_del above -- and g_apply_height
     * is always >= 0 by the time apply_block_inner runs (set by its sole
     * caller, apply_block_at). */
    u64 pi0 = g_cfg.benchlog ? tm_now() : 0, pf0 = g_tm_total[TM_FLUSH];
    long r = utxo_lsm_put(&g_utxo_lst, g_utxo_table, ctx->txid, out_index, value,
                          (u64)g_apply_height, (u64)ctx->is_coinbase, script, slen);
    if (g_cfg.benchlog){
        /* a flush inside this put is booked by tm_flush_check below; its span
         * is subtracted here from the same clock pair, so ins is the insert */
        u64 pi1 = tm_now(); int armed = g_tm_flush_armed;
        if (armed) tm_flush_check();
        u64 fl = g_tm_total[TM_FLUSH] - pf0;
        g_tmp_total[TMP_INS] += (pi1 - pi0) > fl ? (pi1 - pi0) - fl : 0;
    }

    /* r == 0 means "this outpoint already exists"; utxo_put's .dup path
     * declines the write and keeps the OLD record. For a coinbase output that
     * is wrong -- Core overwrites. src/coins.cpp, AddCoins:
     *
     *     bool overwrite = check_for_overwrite ? cache.HaveCoin(...) : fCoinbase;
     *     // Coinbase transactions can always be overwritten, in order to
     *     // correctly deal with the pre-BIP30 occurrences of duplicate
     *     // coinbase transactions.
     *
     * ConnectBlock calls AddCoins with check_for_overwrite defaulted false, so
     * on the connect path `overwrite` is exactly `fCoinbase`, at every height,
     * with no reference to BIP30 at all.
     *
     * Mainnet has two such duplicates: e3bf3d07...b468:0 (91,722 then 91,880)
     * and d5d27987...8599:0 (91,812 then 91,842). Core's chainstate ends up
     * holding the LATER height; ours held the earlier one. Nothing else in the
     * set differed: at height 963,000 the MuHash over 165,847,393 entries
     * matched Core byte for byte once exactly those two height fields were
     * corrected (LOG.md incident #29). Count, amount and bogosize are all
     * blind to a height field, so only the set hash could ever have seen it.
     *
     * It is not cosmetic: height feeds the 100-block coinbase-maturity rule,
     * so between heights 91,880 and 91,980 we would have accepted a spend Core
     * rejects as immature.
     *
     * del-then-put is the overwrite: the tombstone retires the old record and
     * the second put writes the new one, which is what the WAL replays in
     * order on reload. Live-count is unchanged (one del, one put) because the
     * outpoint exists both before and after. */
    if (r == 1 && g_csi_add){
        u64 tm_a0 = tm_now();
        g_csi_add(ctx->txid, out_index, value, (u64)g_apply_height,
                  (u64)ctx->is_coinbase, script, slen);
        tm_lap(TM_CSI, tm_a0);
    }
    if (r == 0 && ctx->is_coinbase) {
        /* 2026-09-16: the OLD coin's fields ARE in scope -- it is still in the
         * set until the del below -- so the overwrite is described to the
         * coinstats index as a remove of the old coin followed by an add of
         * the new one, exactly what Core's coinstatsindex does across the
         * BIP30 overwrites at 91,842 and 91,880. The index used to be
         * INVALIDATED here on every fresh sync ("will re-seed", and the
         * re-seed only came at the next boot): run 24 and run 26 both lost
         * their coinstats index at height 91,842 and never got it back
         * during the sync. The invalidation stays only for the case the old
         * coin cannot be read, which would be a corrupt set, not BIP30. */
        { extern long utxo_lsm_get(void* lst, void* u, const u8 txid[32], u32 index, u64* value,
                                   unsigned long* height, unsigned long* is_coinbase, const u8** script, unsigned long* slen);
          u64 ov = 0; unsigned long oh = 0, ocb = 0, osl = 0; const u8* osc = 0;
          if (g_csi_rm && utxo_lsm_get(&g_utxo_lst, g_utxo_table, ctx->txid, out_index, &ov, &oh, &ocb, &osc, &osl) == 1){
              g_csi_rm(ctx->txid, out_index, ov, (u64)oh, (u64)ocb, osc, osl);
          } else if (g_csi_inval) g_csi_inval("pre-BIP34 duplicate-coinbase overwrite (old coin unreadable)"); }
        if (utxo_lsm_del(&g_utxo_lst, g_utxo_table, ctx->txid, out_index) < 0) {
            ctx->fatal = 1; return;
        }
        r = utxo_lsm_put(&g_utxo_lst, g_utxo_table, ctx->txid, out_index, value,
                         (u64)g_apply_height, (u64)ctx->is_coinbase, script, slen);
        /* ...and the NEW coin is an add. The add above did not fire (the first
         * put answered "duplicate"), so without this the index would carry
         * the removal only and drift by one coin per overwrite. */
        if (r == 1 && g_csi_add)
            g_csi_add(ctx->txid, out_index, value, (u64)g_apply_height, (u64)ctx->is_coinbase, script, slen);
        fprintf(stderr, "[utxo_live] h=%ld: duplicate coinbase outpoint overwritten (Core: AddCoins overwrite=fCoinbase); coinstats: remove old + add new\n",
                g_apply_height);
    } else if (r == 0) {
        if (g_csi_inval) g_csi_inval("non-coinbase duplicate outpoint");
        /* A NON-coinbase duplicate. Core does not tolerate this at all: its
         * AddCoin throws "Attempted to overwrite an unspent coin" when
         * possible_overwrite is false. BIP30 is what makes it unreachable, and
         * we now enforce BIP30 (incident #30) -- so reaching here means either
         * a height where Core also skips the check, or a bug. Loud, not fatal:
         * turning it fatal would be a new way to reject a block, and this has
         * never been observed. */
        fprintf(stderr, "[utxo_live] WARNING h=%ld: non-coinbase duplicate outpoint declined (Core's AddCoin would throw here)\n",
                g_apply_height);
    }
    /* UTX-3 (audit 2026-09-03): `r < 0`, not `r == -1`. utxo_lsm_put used to
     * truncate utxo_store_put's 64-bit -1 through a 32-bit register, so a
     * failed WAL drain arrived here as 4294967295 and this check let the
     * block continue with the coin written nowhere. The asm now sign-extends;
     * testing the SIGN rather than one exact value means a future widening
     * cannot silently reopen it. */
    tm_flush_check();
    if (r < 0 || r == 2) ctx->fatal = 1;   /* <0 I/O error, 2 table full (undersized memtable) */
}

/* rollback_partial_apply(): undo whatever apply_block_inner already
 * committed for transactions 0..upto_t_inclusive of the CURRENT block
 * before failing partway through it, so a retry of this same height starts
 * from the true pre-block state instead of one where the first N
 * transactions' spends already landed. Without this, a retry re-walks from
 * tx 0 and its OWN first spend of an already-consumed input fails with a
 * confusing "missing/already-spent UTXO" that masks the real rejection
 * reason -- exactly what happened live at height 212613 on 2026-08-19 (the
 * OP_NOP1 bug's real error got buried under this artifact on every retry).
 * Forward-declared here; defined below once del_created_on_output and
 * undo_restore_cb exist (this file's existing STAGE B disconnect helpers,
 * reused as-is -- not reimplemented). */
static void rollback_partial_apply(const u8* blockbuf, u64 blocklen, u64 upto_t_inclusive);

/* ---- in-block index (2026-08-19, cross-tx parallel verify; made a
 * persistent/reused arena 2026-08-19 -- see below) --------------------------
 * Two open-addressed hash sets over the same 36-byte (txid+index) outpoint
 * key shape, same technique as bitcoin_utxo_lsm.asm's tomb_hash_buf
 * (mac_tomb_hash_probe):
 *   - bidx_t: outpoint -> the output that created it (value/script/height/
 *     is_coinbase), for resolving same-block chained spends. Consulted by
 *     tx_verify.c via bidx_get, exported below.
 *   - bspent_t: outpoint -> "already claimed by an earlier input in this
 *     block", for the explicit whole-block duplicate-outpoint check.
 *
 * ORIGINALLY malloc'd fresh and freed at the end of every single block
 * (bidx_init/bidx_free, bspent_init/bspent_free) -- profiling the live
 * daemon after deploying that version showed ~4 MILLION minor page faults
 * PER SECOND, with memset (called from calloc/realloc's own zero-fill, and
 * from the manual empty-sentinel refill loop below) as the single largest
 * userspace symbol, its entire call chain resolving into kernel page-fault
 * handler addresses -- fresh malloc/calloc at bulk-mode block rates was
 * handing out brand-new virtual pages that the kernel had to fault in and
 * zero on every touch, EVERY block, more expensive than the crypto work
 * this file exists to parallelize. Fixed the same way bitcoin_utxo_lsm.asm's
 * own tomb_hash_buf already is: one process-lifetime arena per structure,
 * grown (realloc) only when a block needs more than it currently has, never
 * freed -- reused, already-resident pages cost nothing to re-touch, so
 * re-filling the empty-sentinel/zero state on each block is now cheap
 * (still O(active table size), but a pure memory write with no page fault,
 * not a fresh OS allocation). */
static u64 next_pow2_u64(u64 n){
    if (n < 2) return 2;
    u64 p = 1;
    while (p < n) p <<= 1;
    return p;
}
/* 2026-10-10: utxo_hash's mix (bitcoin_utxo.asm) -- the txid's first 8 bytes
 * ^ the index, times an odd constant, the product's high half. FNV ^ index put
 * a transaction's outputs in neighbouring slots of these linear-probed sets. */
static u64 outpoint_hash(const u8 key[36]){
    u64 q; memcpy(&q, key, 8);
    u32 idx; memcpy(&idx, key+32, 4);
    return ((q ^ idx) * 0x9E3779B97F4A7C15ULL) >> 32;
}
/* realloc()s *buf up to need_bytes if it isn't already that big, tracking
 * the arena's real capacity in *cap_bytes separately from whatever a
 * caller's CURRENT block only needs -- never shrinks, so a later smaller
 * block reuses the larger existing allocation untouched. */
static void* grow_arena(void** buf, u64* cap_bytes, u64 need_bytes){
    if (need_bytes > *cap_bytes){
        void* p = realloc(*buf, need_bytes);
        if (!p) return 0;
        *buf = p; *cap_bytes = need_bytes;
    }
    return *buf;
}

typedef struct {
    u64 value;
    const u8* spk;       /* points directly into blockbuf -- valid for the
                           * block's whole lifetime, no copy needed */
    u32 spklen;
    u32 creating_tx;     /* an input may only resolve against an output
                           * whose creating_tx is STRICTLY LESS than its own
                           * tx index -- a tx can never spend a later-in-
                           * block tx's not-yet-existing output, matching
                           * real consensus behavior (see bidx_get) */
    u8  is_coinbase;
} bidx_out_t;
typedef struct { u8 key[36]; u64 out_idx; } bidx_slot_t; /* out_idx==(u64)-1: empty */
typedef struct {
    bidx_slot_t* table; u64 table_cap; u64 mask;
    bidx_out_t*  outs;  u64 outs_cap;  u64 outs_n;
} bidx_t;

/* Resets bx for a new block, growing its two arenas only if this block's
 * sizing needs more than they already have. Only the ACTIVE tcap-sized
 * prefix of table gets refilled with the empty sentinel -- correct even
 * when the arena is larger (from an earlier, bigger block) than tcap,
 * since every lookup/insert masks its hash into exactly [0,tcap). */
/* CON-12 (audit 2026-10-23): 1 ok / 0 an arena could not grow. The result
 * of grow_arena was ignored, and the new mask then indexed the OLD, smaller
 * table -- a heap overflow on a failed realloc. The caller fails the block
 * with no reason, i.e. as a store error (the block is not at fault). */
static int bidx_reset(bidx_t* bx, u64 nout_hint){
    u64 tcap = next_pow2_u64((nout_hint ? nout_hint : 1) * 2);
    if (!grow_arena((void**)&bx->table, &bx->table_cap, tcap * sizeof(bidx_slot_t))) return 0;
    if (!grow_arena((void**)&bx->outs, &bx->outs_cap, (nout_hint ? nout_hint : 1) * sizeof(bidx_out_t))) return 0;
    bx->mask = tcap - 1;
    for (u64 i=0;i<tcap;i++) bx->table[i].out_idx = (u64)-1;
    bx->outs_n = 0;
    return 1;
}
static void bidx_insert(bidx_t* bx, const u8 key[36], u64 value, const u8* spk, u32 spklen,
                        u32 creating_tx, u8 is_coinbase){
    u64 idx = bx->outs_n++;
    bx->outs[idx].value = value; bx->outs[idx].spk = spk; bx->outs[idx].spklen = spklen;
    bx->outs[idx].creating_tx = creating_tx; bx->outs[idx].is_coinbase = is_coinbase;
    u64 h = outpoint_hash(key) & bx->mask;
    while (bx->table[h].out_idx != (u64)-1) h = (h+1) & bx->mask;
    memcpy(bx->table[h].key, key, 36);
    bx->table[h].out_idx = idx;
}

/* bidx_get: exported for tx_verify.c. Same argument/return shape as
 * utxo_lsm_get, plus the resolving tx's own 0-based block position. Returns
 * 1 hit / 0 miss (not resolvable in-block -- caller falls back to
 * utxo_lsm_get against the confirmed set). height is always this block's
 * own g_apply_height for an in-block-created output (relevant only for the
 * coinbase-maturity check: a coinbase can never be matured enough to spend
 * within the very block that created it, conf==0 < COINBASE_MATURITY,
 * correctly rejected downstream). */
long bidx_get(void* bxv, u32 caller_tx_index, const u8 txid[32], u32 index,
             u64* value, u64* height, u64* is_coinbase, const u8** script, unsigned long* slen){
    bidx_t* bx = (bidx_t*)bxv;
    u8 key[36]; memcpy(key, txid, 32); memcpy(key+32, &index, 4);
    u64 h = outpoint_hash(key) & bx->mask;
    while (bx->table[h].out_idx != (u64)-1){
        u64 oi = bx->table[h].out_idx;
        if (memcmp(bx->table[h].key, key, 36) == 0){
            if (bx->outs[oi].creating_tx >= caller_tx_index) return 0; /* forward/self reference: not resolvable in-block */
            *value = bx->outs[oi].value; *height = (u64)g_apply_height;
            *is_coinbase = bx->outs[oi].is_coinbase;
            *script = bx->outs[oi].spk; *slen = bx->outs[oi].spklen;
            return 1;
        }
        h = (h+1) & bx->mask;
    }
    return 0;
}

typedef struct { u8* used; u64 used_cap; u8* keys; u64 keys_cap; u64 mask; } bspent_t;
static int bspent_reset(bspent_t* bs, u64 nin_hint){   /* 1 ok / 0 no memory (CON-12, see bidx_reset) */
    u64 tcap = next_pow2_u64((nin_hint ? nin_hint : 1) * 2);
    if (!grow_arena((void**)&bs->used, &bs->used_cap, tcap)) return 0;
    if (!grow_arena((void**)&bs->keys, &bs->keys_cap, tcap * 36)) return 0;
    memset(bs->used, 0, tcap);   /* active tcap-sized prefix only -- see bidx_reset */
    bs->mask = tcap - 1;
    return 1;
}
/* Returns 1 the first time this exact outpoint is claimed, 0 if it was
 * already claimed earlier in this same block (an in-block double-spend). */
static int bspent_claim(bspent_t* bs, const u8 key[36]){
    u64 h = outpoint_hash(key) & bs->mask;
    while (bs->used[h]){
        if (memcmp(bs->keys + h*36, key, 36) == 0) return 0;
        h = (h+1) & bs->mask;
    }
    bs->used[h] = 1;
    memcpy(bs->keys + h*36, key, 36);
    return 1;
}

/* VAL-2 (audit 2026-09-03): Core's CAmount MAX_MONEY. Defined here (before
 * both the in-block index builder's value accumulators and the apply-path
 * helpers) so the file has ONE definition of the money ceiling. */
#define VAL_MAX_MONEY 2100000000000000ULL
typedef struct {
    bidx_t* bx; bspent_t* bs;
    const u8* txid; u32 tx_index;
    int dup_found;
    /* ---- VAL-1/VAL-2 accumulators (audit 2026-09-03) ----
     * ic is built fresh per transaction, so tx_out_sum is the per-tx running
     * output total (Core's txouttotal-toolarge checks exactly this running
     * sum). ptx_out points at a block-scope per-tx output-total array owned
     * by apply_block_inner -- the fees ledger's sum(out) side. */
    u64  tx_out_sum;
    int  money_bad;              /* output value or per-tx sum out of range */
    u64* ptx_out;
} idxbuild_ctx_t;

static void idxbuild_on_input(void* ctxv, const u8 txid[32], u32 index){
    idxbuild_ctx_t* c = (idxbuild_ctx_t*)ctxv;
    if (index == 0xFFFFFFFFu && memcmp(txid, ZERO32, 32)==0) return; /* coinbase's null prevout */
    u8 key[36]; memcpy(key, txid, 32); memcpy(key+32, &index, 4);
    if (!bspent_claim(c->bs, key)) c->dup_found = 1;
    /* Warm the memtable's home slot for this prevout NOW, a whole phase
     * before STAGE B's undo_capture_and_del and the verify workers'
     * prevout resolution probe it for real. utxo_get's probe is a chain of
     * dependent cache misses; issuing the address here overlaps that
     * latency with the rest of the index build. Pure hint -- no result can
     * change (see utxo_prefetch in bitcoin_utxo.asm). */
    utxo_prefetch(g_utxo_table, txid, index);
}
static void idxbuild_on_output(void* ctxv, u32 out_index, u64 value, const u8* script, u32 slen){
    idxbuild_ctx_t* c = (idxbuild_ctx_t*)ctxv;
    u8 key[36]; memcpy(key, c->txid, 32); memcpy(key+32, &out_index, 4);
    bidx_insert(c->bx, key, value, script, slen, c->tx_index, (u8)(c->tx_index==0));
    /* VAL-2 (audit 2026-09-03): Core's CheckTransaction runs MoneyRange on
     * every output value and on the running per-tx output total
     * (bad-txns-vout-negative / -vout-toolarge / -txouttotal-toolarge). A
     * u64 read of a signed CAmount puts "negative" values at >= 2^63, so
     * > MAX_MONEY rejects exactly what Core rejects on both arms. */
    if (value > VAL_MAX_MONEY) c->money_bad = 1;
    else {
        c->tx_out_sum += value;
        if (c->tx_out_sum > VAL_MAX_MONEY) c->money_bad = 1;
    }
    /* VAL-1 (fees ledger): block fees = sum over the NON-coinbase txs of
     * (sum(in) - sum(out)). sum(out) accumulates per tx here; sum(in) is
     * exported by tx_verify.c after Phase 1, which already resolved every
     * prevout's value for the script check. Overflow: value <= MAX_MONEY
     * and ptx_out[t] counts one tx's outputs -- a tx's own total cannot
     * exceed MAX_MONEY without money_bad already firing, and ntx x
     * MAX_MONEY still fits u64 for any ntx a 4 MB block can carry. */
    if (c->ptx_out) c->ptx_out[c->tx_index] += value;
    /* 2026-10-10: warm this output's home slot for STAGE B's insert, as
     * idxbuild_on_input does for a spend. While utxo_hash put a txid's
     * outputs side by side, the insert of output k+1 found output k's line
     * already loaded; the multiply mix spreads them, so each insert is its
     * own miss -- run 47's put.ins doubled (126 -> 242 s over 575k-775k)
     * while put.del fell 502 -> 292 s. Pure hint. */
    utxo_prefetch(g_utxo_table, c->txid, out_index);
}

/* Apply every tx's puts/dels in one block. Returns 1 on a clean apply, 0 on
 * a parse inconsistency (caller logs/skips -- matches build_utxo.c's own
 * corrupt-block handling; the Stage 0 archive-write-race fix plus the
 * corruption repair already run make this an unexpected path in practice,
 * not a normal one). Any failure ONCE THE LOOP HAS STARTED rolls back
 * whatever it already committed (see rollback_partial_apply) before
 * returning -- the two returns before the loop starts (malformed block
 * header) need no rollback since nothing has been applied yet. */
/* ========================================================================
 * BIP30 -- Core's "bad-txns-BIP30" gate (src/validation.cpp, ConnectBlock)
 *
 * A block may not create an outpoint (txid, vout) that already exists as an
 * UNSPENT coin. Until 2026-08-23 this daemon did not check it at all: the
 * rule had a shim (tests/bip30_shim.c) and a full differential against Core
 * (validation/bip30_diff.py), but the shim IMPLEMENTS the rule itself and is
 * not linked into bitcoind, so what passed was a reimplementation, not this
 * code path. See LOG.md incident #30.
 *
 * Core does NOT enforce it unconditionally, and getting that wrong in the
 * strict direction would false-REJECT real blocks. The gate is:
 *
 *     fEnforceBIP30 = !IsBIP30Repeat(pindex);
 *     pindexBIP34height = pindex->pprev->GetAncestor(BIP34Height);
 *     fEnforceBIP30 = fEnforceBIP30 &&
 *         (!pindexBIP34height ||
 *          !(pindexBIP34height->GetBlockHash() == params.BIP34Hash));
 *     if (fEnforceBIP30 || pindex->nHeight >= BIP34_IMPLIES_BIP30_LIMIT) { ... }
 *
 * which on mainnet means: enforce at heights <= 227,931; SKIP from 227,932
 * to 1,983,701 (BIP34 puts the height in the coinbase, so a duplicate
 * coinbase txid cannot recur); enforce again from 1,983,702. The two
 * grandfathered duplicate-coinbase blocks (91,842 and 91,880) are identified
 * by HASH, not height alone, and are skipped.
 *
 * `pprev->GetAncestor(H)` is NULL exactly when H > pprev->nHeight, i.e. when
 * this block's own height <= H -- that is the `height <= BIP34_HEIGHT` arm
 * below, and it is why the boundary is <= and not <.
 *
 * The BIP34-ancestor test is a real check, not an assumption that we are on
 * mainnet: if the block at BIP34Height is NOT BIP34Hash we are on some other
 * chain and Core keeps enforcing, so we must too. It is resolved once and
 * cached. If it cannot be resolved (no store handle, unreadable block) the
 * verdict is ENFORCE -- the safe direction, because over-enforcing can only
 * reject a block that does not exist on any real chain, whereas
 * under-enforcing is a false ACCEPT and a chain split.
 *
 * All constants come from validation/gen_bip30_consts.py, generated from
 * Core's own source. Never hand-transcribe a 64-hex-digit block hash --
 * same rule as asm/script_flags_consts.inc.
 * ====================================================================== */
extern long utxo_lsm_get(void* lst, void* u, const u8 txid[32], u32 index, u64* value,
                         unsigned long* height, unsigned long* is_coinbase,
                         const u8** script, unsigned long* slen);

/* Set by utxo_live_catchup / utxo_live_recover_partial_block, which are the
 * only entry points that own a store handle (utxo_live_init deliberately
 * takes none -- see its comment). NULL is handled: the gate enforces. */
static void* g_bip30_store = 0;

/* Set ONLY by the BIP30 arm below. A differential harness needs to tell a
 * BIP30 rejection apart from every other reason apply_block_inner returns 0
 * -- otherwise a block refused for, say, a bad signature would be scored as a
 * BIP30 hit and the comparison against Core would be meaningless. Read and
 * cleared by utxo_live_test_took_bip30_reject. */
static int g_bip30_rejected = 0;

/* TEST-ONLY: force the gate to "skip", so a harness can exercise the
 * grandfathered path (heights 91,842 / 91,880) without forging a block whose
 * hash matches IsBIP30Repeat. Zero effect unless a test sets it. */
static int g_test_bip30_skip = 0;
void utxo_live_test_force_bip30_skip(int on){ g_test_bip30_skip = on; }

static int bip30_enforced(long height, const u8 hash32[32])
{
    if (g_test_bip30_skip) return 0;
    static const u8 REP0[32] = BIP30_REPEAT0_HASH;
    static const u8 REP1[32] = BIP30_REPEAT1_HASH;
    static const u8 B34 [32] = BIP30_BIP34_HASH;

    if (height == BIP30_REPEAT0_HEIGHT && memcmp(hash32, REP0, 32) == 0) return 0;
    if (height == BIP30_REPEAT1_HEIGHT && memcmp(hash32, REP1, 32) == 0) return 0;

    if (height >= BIP30_IMPLIES_LIMIT) return 1;
    if (height <= BIP30_BIP34_HEIGHT)  return 1;   /* no ancestor at BIP34Height */

    /* 0 = not yet resolved, 1 = ancestor is BIP34Hash (skip), -1 = it is not,
     * or could not be read (enforce). */
    static int anc = 0;
    if (anc == 0) {
        static u8 buf[1u<<20];      /* block 227,931 is ~215 KB */
        u8 h[32];
        long len = g_bip30_store
                 ? store_read_at(g_bip30_store, (u64)BIP30_BIP34_HEIGHT, buf, sizeof buf)
                 : -1;
        if (len >= 80) {
            block_hash(h, buf);
            anc = (memcmp(h, B34, 32) == 0) ? 1 : -1;
        } else {
            anc = -1;
        }
        fprintf(stderr, "[utxo_live] BIP30: ancestor at height %d %s -- %s the duplicate-outpoint check above that height\n",
                BIP30_BIP34_HEIGHT,
                anc == 1 ? "is BIP34Hash" :
                    (len >= 80 ? "is NOT BIP34Hash" : "could not be read"),
                anc == 1 ? "skipping" : "ENFORCING");
    }
    return anc == 1 ? 0 : 1;
}

/* Last reject reason from apply_block_inner, for submitblock's BIP22 result.
 * Reset on entry; only meaningful right after a 0 return. */
static const char* g_last_reject = "";
const char* utxo_live_last_reject(void){ return g_last_reject; }
/* The reason filed for a block whose bytes do not decode the way Core's
 * deserializer requires (non-canonical CompactSize, a superfluous witness
 * record, a truncated transaction). Core never gets as far as validating
 * such a block -- the block message throws while it is read and nothing is
 * marked -- so it is always filed with g_last_mutated set (CON-1/CON-9). */
#define VAL_DECODE_FAILED "block-decode-failed"

/* ---- failure classification + honest recovery (incident 2026-09-01) ----
 * utxo_live_catchup() used to fail with a bare -1 and daemon/main.c treated
 * EVERY failure as "manifest full": compact in place, retry, and call the
 * retry's success proof that the failure was benign. On 2026-09-01 eight
 * consensus REJECTs ("input references a missing/already-spent UTXO", caused
 * by b3d47a9's sparse-index offsets) were "recovered" that way, and each
 * round silently lost the spends of the block applied just before the
 * failure: 2,596 spent coins resurrected, muhash parity broken from height
 * 539,017 to the tip. So:
 *   - every failure is CLASSIFIED (consensus reject / store error / other);
 *   - utxo_live_recovery_applicable() admits compaction ONLY for a store
 *     error with a genuinely full manifest -- the one condition compaction
 *     actually cures;
 *   - utxo_live_verify_after_recovery(count_before) walks the whole set and
 *     requires walk == counter == the pre-recovery count. A mismatch HALTS
 *     UTXO tracking for the life of the process (utxo_live_halted()); the
 *     operator drops and rebuilds. Continuing on an inconsistent set is how
 *     the damage became permanent last time. */
#define UTXO_FAIL_NONE   0
#define UTXO_FAIL_REJECT 1   /* verification refused the block: utxo_live_last_reject() names it */
#define UTXO_FAIL_STORE  2   /* a put/del/flush/WAL step returned an error */
#define UTXO_FAIL_OTHER  3   /* hole/short block, partial-block recovery failure */
#define UTXO_FAIL_MUTATED 4  /* the bytes are not the block their header names (witness mutation): Core BLOCK_MUTATED */
static int  g_last_fail_kind = UTXO_FAIL_NONE;
static int  g_last_mutated = 0;     /* set by the witness-commitment phase; classifies the failure */
/* Whether the last apply/dry-run failure was a mutation (tests; a dry run
 * leaves it set until the next call). */
long utxo_live_last_mutated(void){ return g_last_mutated; }
long utxo_live_store_inconsistencies(void){ return g_store_inconsistent; }
static long g_last_fail_height = -1;
long utxo_live_last_fail_kind(void){ return g_last_fail_kind; }
long utxo_live_last_fail_height(void){ return g_last_fail_height; }
long utxo_live_halted(void){ return g_halted; }
const char* utxo_live_fail_kind_name(long k){
    return k == UTXO_FAIL_REJECT ? "consensus-reject" : k == UTXO_FAIL_STORE ? "store-error"
         : k == UTXO_FAIL_OTHER ? "archive/recovery" : k == UTXO_FAIL_MUTATED ? "mutated" : "none";
}

/* ---- 3.3 (UTXO_INLINE_CONNECT_SCOPE, 2026-09-06): a block that fails to
 * connect is REJECTED, not fatal.
 *
 * Core marks a block whose ConnectBlock fails BLOCK_FAILED_VALID, never puts
 * it in the active chain, and moves to the next-best candidate without human
 * help. Here, until this, apply_block_at returning 0 for ANY reason stopped
 * the catch-up ("FATAL: apply_block failed"), and main.c's rotation retried
 * the same block from the checkpoint with backoff, for ever: the node sat
 * one block below an invalid block another miner produced, with that block
 * in its archive and (before 3.1) announced as its tip.
 *
 * The classification that already exists is what makes rejection safe to
 * automate: ONLY UTXO_FAIL_REJECT -- a verification phase refused the block
 * and named why in g_last_reject (bad script, bad amount, missing/spent
 * input, bad coinbase, BIP30/34/68, sigops, weight...) -- is a candidate.
 * UTXO_FAIL_STORE (a put/del/flush/WAL step failed, or the incident
 * 2026-09-01 lookup inconsistency that sets g_halted) and UTXO_FAIL_OTHER (a
 * hole/short block, partial-block recovery) keep their halt semantics: the
 * block may be perfectly valid and the STORE is what is broken, and
 * "invalidating" it would truncate a good chain.
 *
 * The rejection itself is not done here. utxo_live.c has no business
 * touching invalid.dat or headers.dat; it calls the hook the worker
 * registers (main.c -> chain_invalidate_block in reorg.c: invset mark,
 * archive truncate to h-1 through the reorg module's own disconnect path,
 * headers.dat rollback to h -- exactly what the operator's invalidateblock
 * does). No hook registered (tests, tools, the offline build_utxo) means
 * the pre-3.3 behaviour: -1, kind REJECT, the caller retries.
 *
 * KNOWN LIMIT, stated rather than hidden: a lookup that lies (b3d47a9's bad
 * sparse samples, 2026-09-01) surfaces as a verification reject
 * ("missing/already-spent UTXO") and is indistinguishable from a genuinely
 * invalid block at this layer -- Core has the same exposure with a corrupt
 * chainstate. Two things bound the damage: a mark is reversible
 * (reconsiderblock) and costs re-downloading the truncated tail, never UTXO
 * state; and a second automatic rejection within UTXO_REJECT_MIN_GAP blocks
 * of the previous one is REFUSED and falls back to the halt path, because a
 * real invalid block is a one-off and a lying store rejects everything. */
typedef long (*utxo_reject_fn)(void* store_buf, long height, const unsigned char hash[32], const char* reason);
static utxo_reject_fn g_reject_fn = 0;
void utxo_live_set_reject_fn(utxo_reject_fn fn){ g_reject_fn = fn; }
#define UTXO_REJECT_MIN_GAP 100
static long g_last_rejected_height = -1;   /* last height the hook invalidated (this process) */
static long g_rejected_total = 0;
static long g_call_rejected = -1;          /* height rejected by the CURRENT/last catch-up call, -1 none */
long utxo_live_last_rejected_height(void){ return g_last_rejected_height; }
long utxo_live_rejected_count(void){ return g_rejected_total; }
long utxo_live_call_rejected_height(void){ return g_call_rejected; }

/* A MUTATED block is not a rejected one (Core: BLOCK_MUTATED, never
 * BLOCK_FAILED_VALID). The header is the chain's; the bytes under it are not
 * the block it names -- a witness stripped, a nonce or a witness byte
 * changed, a witness where none may be. The block hash commits to none of
 * that, so marking it would refuse the REAL block for as long as the mark
 * stands: mainnet 968824 on 2026-09-27, a compact-block reconstruction with
 * a witness-less coinbase from one peer, was invalidated on this node and
 * connected from the next peer only because that path never consults the
 * mark. The hook drops the bytes (the archive back to h-1, no mark, no
 * headers rollback) so the next fetch delivers the block again; the same
 * height mutated repeatedly is said out loud, since a peer feeding it can
 * hold the tip back until it is disconnected. */
typedef long (*utxo_mutated_fn)(void* store_buf, long height, const unsigned char hash[32], const char* reason);
static utxo_mutated_fn g_mutated_fn = 0;
void utxo_live_set_mutated_fn(utxo_mutated_fn fn){ g_mutated_fn = fn; }
static long g_mutated_total = 0, g_call_mutated = -1, g_mutated_last_h = -1, g_mutated_same = 0;
long utxo_live_mutated_count(void){ return g_mutated_total; }
long utxo_live_call_mutated_height(void){ return g_call_mutated; }

/* Point query against the LIVE UTXO set, for the gettxout IPC (daemon/main.c).
 * The RPC server runs in the serve PARENT and has no handle on this state --
 * the download worker (this process) owns it. Called ONLY from the worker's
 * quiescent service point, where no put/del/flush is in flight: utxo_lsm_get
 * is thread-safe by itself but this module guarantees get() and flush() never
 * overlap by construction, and that guarantee is what keeps this sound.
 * Returns 1 found / 0 absent, and borrows the script from the LSM's own
 * per-thread buffer -- the caller must copy it before the next call. */
long utxo_live_lsm_get(const u8 txid_wire[32], unsigned int vout,
                       u64* value, unsigned long* height, unsigned long* is_coinbase,
                       const u8** script, unsigned long* slen){
    extern long utxo_lsm_get(void* lst, void* u, const u8 txid[32], u32 index, u64* value,
                             unsigned long* height, unsigned long* is_coinbase,
                             const u8** script, unsigned long* slen);
    if (!g_utxo_table) return 0;
    return utxo_lsm_get(&g_utxo_lst, g_utxo_table, txid_wire, (u32)vout,
                        value, height, is_coinbase, script, slen) == 1 ? 1 : 0;
}
/* Dry-run mode: run every verification phase (0 through 4) and STOP at the
 * Phase 5 boundary -- the first mutation -- returning 1. The whole point is
 * that this is the SAME code path a real apply takes, so a dry-run pass
 * guarantees the subsequent real apply of the same block against the same
 * state succeeds (single-threaded worker; nothing moves in between). */
static int g_dry_run = 0;

/* ---- nBits schedule enforcement (bad-diffbits) ---------------------------
 * Core's ContextualCheckBlockHeader: a block whose nBits differs from
 * GetNextWorkRequired(parent) is consensus-invalid. The rule engine is the
 * SHARED bitcoin_pow_rules.c -- the same implementation getblocktemplate
 * uses, proven against every header of the real mainnet chain (964,251
 * heights, 478 boundaries) and the real testnet4 chain (149,954 heights,
 * 101k min-difficulty blocks) by validation/pow_replay.c BEFORE being wired
 * here (LOG.md 2026-08-27).
 *
 * INJECTED, default OFF: the hermetic suites build synthetic chains whose
 * headers carry arbitrary nBits (test_reorg, test_cross_tx_verify, ...);
 * only the daemon -- which knows the selected chain -- registers the rules
 * (main.c, right after chainparams_select). Ancestor headers are read
 * straight from the block archive (g_bip30_store), 80 bytes per lookup via
 * the cached read fds; every apply path stores ancestors before applying,
 * and the submitblock dry-run's ancestors are the live chain. */
#include "../bitcoin_pow_rules.h"
extern int  store_get_at(void* st, u64 height, u64 out_meta[3]);
extern int  store_rd_fd(void* st, unsigned file_no);
static int  g_powr_enabled;
static int  g_powr_no_rt, g_powr_mindiff, g_powr_bip94;
static unsigned int g_powr_lim;
void utxo_live_set_pow_rules(int no_retarget, int allow_min_diff,
                             int enforce_bip94, unsigned int pow_limit_bits){
    g_powr_no_rt = no_retarget; g_powr_mindiff = allow_min_diff;
    g_powr_bip94 = enforce_bip94; g_powr_lim = pow_limit_bits;
    g_powr_enabled = 1;
}
static int powr_hdr_from_store(void* ctx, long h, u8 hdr[80]){
    u64 meta[3];
    if (!ctx || store_get_at(ctx, (u64)h, meta) != 1) return 0;
    int fd = store_rd_fd(ctx, (unsigned)meta[2]);
    if (fd < 0) return 0;
    /* +8 skips the [len][magic] frame header -- store_read_meta's own
     * pread does exactly this (bitcoin_store_fast.asm) */
    return pread(fd, hdr, 80, (off_t)meta[0] + 8) == 80 ? 1 : 0;
}

/* ---------------------------------------------------------------- VAL-4
 * Core's GetMedianTimePast: the median nTime of the up-to-11 blocks ending at
 * `h` (nMedianTimeSpan = 11). BIP113 makes this the time reference for
 * nLockTime once CSV is active, which is why it has to be exact rather than
 * "close enough": using the block's own timestamp instead would accept a
 * transaction Core rejects, in a direction a miner controls.
 *
 * Returns 0 if any header in the window is unreadable. Refusing to evaluate
 * is the safe answer -- the caller rejects rather than guessing -- and every
 * legitimate path has its ancestors stored (the same argument
 * pow_check_bits already relies on).
 *
 * Short chains: Core collects however many ancestors exist and takes the
 * median of those, so a chain under 11 blocks is not a special case. */
static int val_mtp(long h, u32* out){
    u32 ts[11];
    int n = 0;
    for (long k = h; k > h - 11 && k >= 0; k--){
        u8 hdr[80];
        if (!powr_hdr_from_store(g_bip30_store, k, hdr)) return 0;
        memcpy(&ts[n++], hdr + 68, 4);
    }
    if (n == 0) return 0;
    for (int i = 1; i < n; i++){                 /* insertion sort, n <= 11 */
        u32 v = ts[i]; int j = i - 1;
        while (j >= 0 && ts[j] > v){ ts[j+1] = ts[j]; j--; }
        ts[j+1] = v;
    }
    *out = ts[n / 2];
    return 1;
}


/* ========================================================================
 * VAL-1 / VAL-2 (audit 2026-09-03) -- CheckTransaction's value rules, the
 * coinbase consensus rules, and ConnectBlock's fees/subsidy cap. Until this
 * commit the connect path verified signatures and nothing else about VALUES:
 * a mined block could print money (no MAX_MONEY / MoneyRange / in>=out), a
 * coinbase could name a real outpoint and have Phase 5 delete that coin, and
 * the coinbase output total was never capped at subsidy + fees. Core's rules
 * ported here (CheckTransaction tx_check.cpp, CheckBlock/ContextualCheckBlock
 * /ConnectBlock validation.cpp):
 *
 *   - per-output value in [0, MAX_MONEY], per-tx output sum <= MAX_MONEY;
 *   - no duplicate inputs per tx (CVE-2018-17144; the whole-block
 *     duplicate-outpoint pass skips coinbase inputs, so per-tx it was
 *     unchecked);
 *   - only tx 0 may have a null prevout (bad-txns-prevout-null);
 *   - tx 0: exactly one input, null prevout, scriptSig 2..100 bytes,
 *     sequence ignored;
 *   - BIP34 (per-chain activation height): tx 0 scriptSig starts with the
 *     CScript height push;
 *   - per non-coinbase tx: input sum <= MAX_MONEY and in >= out
 *     (bad-txns-inputvalues-outofrange / bad-txns-in-belowout); the surplus
 *     accumulates as the block's fees;
 *   - coinbase outputs <= subsidy(height) + fees (bad-cb-amount), with
 *     Core's halvings>=64 -> 0 rule.
 *
 * The height/MTP-dependent contextual rules (finality, BIP68, time) are NOT
 * here -- they go in the accept-time gate where headers.dat is authoritative
 * (test harnesses mine year-2027-timestamped blocks into the store directly;
 * enforcing now+2h here would break every apply-path fixture for a rule that
 * is an admission rule in Core too).
 * ------------------------------------------------------------------------ */
static long val_bip34_height(void){
    switch (g_chainp ? g_chainp->id : CHAIN_MAIN){
        case CHAIN_REGTEST:  return SFC_R_HEIGHT_BIP34;
        case CHAIN_TESTNET4: return SFC_T_HEIGHT_BIP34;
        case CHAIN_SIGNET:   return SFC_S_HEIGHT_BIP34;
        default:             return SFC_HEIGHT_BIP34;
    }
}
static u64 val_subsidy(long height){
    if (!g_chainp || g_chainp->halving_interval <= 0) return 5000000000ULL;
    long halvings = height / g_chainp->halving_interval;
    if (halvings >= 64) return 0;                    /* Core's rule */
    return 5000000000ULL >> halvings;
}
/* Read a serialized tx's structural fields straight from its bytes (same
 * walk utxo_walk_tx_io does). Used by Phase 0.75, which needs the scriptSig
 * bounds and input shape that tx_parse's info struct does not carry.
 * (Duplicate inputs need no check here: the whole-block duplicate-outpoint
 * pass claims every non-null prevout via bspent_claim, which fires on a
 * same-tx repeat too -- the CVE-2018-17144 shape is already rejected.) */
typedef struct {
    const u8* in0_script; u64 in0_slen;
    int coinbase_shape;          /* exactly one input with the null prevout */
    int null_prevout;            /* any input after the first carries the
                                    null outpoint (Core: bad-txns-prevout-null) */
    int bad_shape;               /* truncated (a 0-input tx cannot even be
                                    walked by the merkle pass either) */
    int any_nonfinal_seq;        /* VAL-4: ANY input with nSequence !=
                                    0xffffffff. Tracked as a flag during the
                                    walk (it dates from when seqs[] was capped
                                    and the surplus defaulted FINAL -- safe for
                                    BIP68, but the WRONG direction for
                                    IsFinalTx, where missing a
                                    non-final input means accepting a block
                                    Core rejects. */
    u64 in_count;
    u64 out_count;               /* filled by the output walk the locktime
                                    read depends on being correct */
    u64 stripped_len;            /* VAL-3: serialized length with the marker,
                                    flag and witness sections removed, i.e.
                                    Core's GetSerializeSize(TX_NO_WITNESS(tx)).
                                    Equals txlen for a non-segwit tx. */
    u32 locktime;                /* trailing 4 bytes (IsFinalTx, BIP68) */
    u32 version;                 /* BIP68's version>=2 gate */
    const u32* seqs; u32 nseqs;  /* per-input sequences, every one of them:
                                    nseqs == in_count on success */
} val_txinfo_t;
/* The sequence ledger is sized to the transaction, as Core's tx.vin is a
 * vector CalculateSequenceLocks walks in full. It was a fixed 2,048-entry
 * buffer with a truncation flag, and the BIP68 pass refused any block whose
 * transaction had more inputs: mainnet block 880,338 carries one with 7,244,
 * so the bench node rejected a valid block and forked off mainnet at 91% of a
 * fresh sync (2026-09-09). Core has no cap of any size, so neither does this;
 * the input count is already bounded by the transaction's own length (41
 * bytes per input at least), so the reservation cannot outrun the buffer the
 * block was read into. One live consumer at a time (every check loop
 * finishes one transaction before starting the next). */
static u32* g_val_seqs; static u64 g_val_seqs_cap;
static int val_seqs_reserve(u64 n){
    if (n <= g_val_seqs_cap) return 1;
    u64 c = g_val_seqs_cap ? g_val_seqs_cap : 4096; while (c < n) c *= 2;
    u32* q = realloc(g_val_seqs, c * sizeof *q); if (!q) return 0;
    g_val_seqs = q; g_val_seqs_cap = c; return 1;
}
static int val_read_tx(const u8* tx, u64 txlen, val_txinfo_t* vi){
    memset(vi, 0, sizeof *vi);
    const u8* p = tx; const u8* end = tx + txlen;
    if (p + 5 > end) { vi->bad_shape = 1; return 0; }
    memcpy(&vi->version, tx, 4);
    p += 4;                                        /* version */
    int segwit = (p + 2 <= end && p[0] == 0x00 && p[1] == 0x01);
    if (segwit) p += 2;                            /* segwit marker */
    u64 used;
    u64 nin = utxo_walk_read_varint(p, end, &used); if (!used){ vi->bad_shape=1; return 0; }
    p += used; vi->in_count = nin;
    if (nin == 0) { vi->bad_shape = 1; return 0; }
    if (nin > (u64)(end - p) / 41 + 1 || !val_seqs_reserve(nin)){ vi->bad_shape = 1; return 0; }   /* more inputs than the bytes can hold */
    vi->seqs = g_val_seqs;
    for (u64 i = 0; i < nin; i++){
        if (p + 36 > end) { vi->bad_shape = 1; return 0; }
        u32 idx; memcpy(&idx, p+32, 4);
        int is_null = (memcmp(p, ZERO32, 32) == 0) && idx == 0xFFFFFFFFu;
        if (i == 0) vi->coinbase_shape = is_null && nin == 1;
        /* ANY null prevout, at any input position. Core's CheckTransaction
         * checks every vin of a non-coinbase tx (a coinbase's own null input
         * is only ever legal as tx0's vin[0]); the Phase 0.15 loop rejects
         * null_prevout for every tx after the coinbase, whichever position
         * it sits in. */
        if (is_null) vi->null_prevout = 1;
        u64 sl = utxo_walk_read_varint(p + 36, end, &used);
        if (!used){ vi->bad_shape=1; return 0; }
        const u8* sp = p + 36 + used;
        /* H-05: subtract before comparing so sl > (end-sp) cannot wrap (u64)(end-p). */
        if (sl > (u64)(end - sp) || (u64)(end - sp) - sl < 4){ vi->bad_shape=1; return 0; }
        p = sp + sl;
        if (i == 0){ vi->in0_script = sp; vi->in0_slen = sl; }
        { u32 sq; memcpy(&sq, p, 4); if (sq != 0xFFFFFFFFu) vi->any_nonfinal_seq = 1; }
        memcpy(&g_val_seqs[vi->nseqs], p, 4); vi->nseqs++;
        p += 4;                                    /* sequence */
    }
    /* ---- the OUTPUT section.
     *
     * This walk used to jump straight from the inputs to the witness
     * sections, skipping the outputs entirely (introduced with Phase 0.15 in
     * the VAL-1/VAL-2 remediation, 2026-09-03). The wire order is
     *   version | [marker flag] | n_in | inputs | n_out | outputs |
     *   [witness] | locktime
     * so omitting the outputs left `p` pointing at the output COUNT. For a
     * NON-segwit transaction that made vi->locktime the first four bytes of
     * the output section rather than the locktime. For a SEGWIT transaction
     * the witness walk below then tried to decode the output section as
     * witness stacks, which runs off the end and returns bad_shape -- and
     * Phase 0.15 turns a bad_shape into "bad-txns-prevout-null" and REJECTS
     * THE BLOCK. Every block containing a segwit transaction, i.e. every
     * mainnet block since 481,824.
     *
     * Verified rather than reasoned: a real 223-byte mainnet segwit
     * transaction from block 700,038 returned 0 from this function. No test
     * caught it because nothing in the suite drives a real segwit block
     * through apply_block_inner's Phase 0.15 -- the audit's own section 8
     * observation ("the test suite pins happy paths") landing on the
     * remediation for that same audit. tests/test_val_read_tx.c now does. */
    {
        u64 nout = utxo_walk_read_varint(p, end, &used);
        if (!used){ vi->bad_shape=1; return 0; }
        p += used; vi->out_count = nout;
        for (u64 i = 0; i < nout; i++){
            if ((u64)(end - p) < 8){ vi->bad_shape=1; return 0; }
            p += 8;                                /* value */
            u64 sl = utxo_walk_read_varint(p, end, &used);
            if (!used){ vi->bad_shape=1; return 0; }
            p += used;
            if ((u64)(end - p) < sl){ vi->bad_shape=1; return 0; }
            p += sl;
        }
    }
    /* segwit marker seen -> skip the witness sections (n_in stacks of
     * varint-count + varint-len items) before the trailing locktime.
     * tx_parse has ALREADY validated this exact structure (the tx passed
     * its walk to get here); this pass just locates the locktime, so a
     * decode disagreement is a bad_shape reject, never a skip. */
    const u8* wit_begin = p;
    if (segwit){
        for (u64 i = 0; i < nin; i++){
            u64 nitems = utxo_walk_read_varint(p, end, &used);
            if (!used){ vi->bad_shape=1; return 0; }
            p += used;
            for (u64 j = 0; j < nitems; j++){
                u64 il = utxo_walk_read_varint(p, end, &used);
                if (!used){ vi->bad_shape=1; return 0; }
                p += used;
                if ((u64)(end - p) < il){ vi->bad_shape=1; return 0; }
                p += il;
            }
        }
    }
    if ((u64)(end - p) < 4){ vi->bad_shape=1; return 0; }
    /* VAL-3: the stripped length Core weighs the block with. The witness
     * section runs from wit_begin to p; dropping it plus the 2 marker/flag
     * bytes is exactly TX_NO_WITNESS serialization. Computed from the walk
     * that is already happening rather than by re-serializing into a buffer,
     * which is what strip_witness would cost per transaction. */
    vi->stripped_len = segwit ? txlen - 2 - (u64)(p - wit_begin) : txlen;
    memcpy(&vi->locktime, p, 4);                   /* locktime */
    return 1;
}
/* MEM-1: val_mtp exported for the mempool's finality context. The policy
 * layer cannot read headers, so daemon/main.c pushes the tip's median time
 * past in at every tip change; this is the one implementation, shared with
 * the block-connect path so the two cannot disagree by a second. */
int utxo_live_median_time_past(long height, unsigned long* out){
    u32 v;
    if (height < 0 || !val_mtp(height, &v)) return 0;
    *out = (unsigned long)v;
    return 1;
}

/* VAL-4: IsFinalTx over a val_txinfo_t. The predicate itself is in
 * daemon/seqlocks.h, shared with the mempool path (MEM-1) so the two cannot
 * drift; this is only the adapter that supplies its arguments. */
static int val_is_final_tx(const val_txinfo_t* vi, long height, u32 timecutoff){
    return val_is_final((unsigned long)vi->locktime, vi->any_nonfinal_seq,
                        height, (unsigned long)timecutoff);
}


/* Test seam for tests/test_val_read_tx.c. val_read_tx is static and is not
 * reachable from a harness otherwise; exporting a thin alias (the same
 * convention bitcoin_scriptverify.c's sv_checksig_export uses) lets the test
 * drive the REAL function rather than a copy that could drift from it --
 * which matters here, because a copy is exactly what would have kept passing
 * while the real walk skipped the output section. */
int val_read_tx_probe(const u8* tx, u64 txlen, val_txinfo_t* vi){
    return val_read_tx(tx, txlen, vi);
}

/* CScript() << height, exactly Core's CScriptNum(h).serialize: OP_1..OP_16
 * for h<=16, else push-length + minimal little-endian bytes with the 0x00
 * sign pad. Returns the total byte length written to want. */
static int val_build_height_push(u64 h, u8* want){
    if (h >= 1 && h <= 16){ want[0] = (u8)(0x50 + (u8)h); return 1; }
    int n = 0; u64 vn = h;
    while (vn > 0){ want[1+n] = (u8)(vn & 0xff); vn >>= 8; n++; }
    if (want[1+n-1] & 0x80){ want[1+n] = 0; n++; }
    want[0] = (u8)n;
    return 1 + n;
}

static int apply_block_inner(const u8* blockbuf, u64 blocklen){
    g_last_reject = ""; g_last_mutated = 0;
    /* CON-9 (audit 2026-10-23): a block that does not decode -- too short,
     * a non-canonical or truncated tx count, a transaction tx_parse refuses
     * -- is Core's deserialization failure: nothing is marked, the bytes are
     * simply not a block. These returned 0 with no reason, which classifies
     * as a STORE error: the applier halted and retried the same bytes for
     * ever. They are filed as MUTATED (dropped and fetched again). */
    #define VAL_DECODE_FAIL() do { g_last_reject = VAL_DECODE_FAILED; g_last_mutated = 1; return 0; } while (0)
    if (blocklen < 81) VAL_DECODE_FAIL();
    const u8* p = blockbuf + 80;
    const u8* blkend = blockbuf + blocklen;
    u64 consumed;
    u64 ntx = utxo_walk_read_varint(p, blkend, &consumed);
    if (!consumed) VAL_DECODE_FAIL();
    p += consumed;
    g_blk_ntx = ntx; g_blk_nin = 0;   /* bmc.benchlog's per-block counts (nin filled by Phase 0) */
    if (ntx == 0) return 1;   /* matches the old loop's own (never actually
                               * hit by real chain data) empty-block behavior */

    static u8 txid_scratch[4<<20];
    u8 blk_hash[32];
    block_hash(blk_hash, blockbuf);

    /* GENESIS: its coinbase output is NOT part of the UTXO set. Core never
     * writes it to the chainstate, which is why those 50 BTC are famously
     * unspendable -- the outpoint simply does not exist to be looked up.
     * Applying it would leave this node one UTXO richer than Core forever,
     * surfacing the first time our set is compared against `gettxoutsetinfo`
     * (the intended Stage D acceptance test). Genesis has no inputs and one
     * coinbase output, so there is nothing else here to do.
     *
     * Matched by HASH, not by height: the synthetic chains in
     * tests/test_cross_tx_verify.c and tests/test_utxo_checkpoint.c use
     * height 0 as an ordinary block whose outputs later get spent, and a
     * bare `height == 0` test silently dropped those (caught by both suites
     * failing, 2026-08-22). Only reachable at all because the archive now
     * stores real genesis at index 0 as of the same day. */
    if (bmc_is_genesis_block((long)g_apply_height, blk_hash)) return 1;
    /* a CUSTOM signet's genesis hash is derived from its challenge and is in
     * no static list; ask the active chain params too (real header type --
     * a hand-mirrored struct head is how offsets rot) */
    { if (g_apply_height == 0 && g_chainp && g_chainp->genesis_hash &&
          !memcmp(blk_hash, g_chainp->genesis_hash, 32)) return 1; }

    /* nBits schedule (see the block comment above apply_block_inner). The
     * check runs for the dry-run too -- submitblock and GBT proposal answer
     * Core's "bad-diffbits" without touching state. -1 (an ancestor header
     * unreadable) also rejects: refusing to evaluate is safer than accepting
     * unevaluated, and every legitimate path has its ancestors stored. */
    if (g_powr_enabled && g_apply_height >= 1){
        int pr = pow_check_bits(g_apply_height, blockbuf,
                                powr_hdr_from_store, g_bip30_store,
                                g_powr_no_rt, g_powr_mindiff,
                                g_powr_bip94, g_powr_lim);
        if (pr != 1){ g_last_reject = "bad-diffbits"; return 0; }
        /* H-06: enforce BIP34/66/65 nVersion floors (signed int32_t) and BIP94
         * timewarp rule on every connected/submitted block (including submitblock). */
        const char* hr = 0;
        unsigned long long hflags = script_flags_for_block((unsigned long long)g_apply_height, blk_hash);
        if (!hdr_contextual_ok((long)g_apply_height, blockbuf, 0, 0, hflags, val_bip34_height(), &hr)){
            g_last_reject = hr ? hr : "bad-version"; return 0;
        }
        if (g_powr_bip94 && (g_apply_height % HDR_DIFF_ADJ_INTERVAL) == 0){
            u8 phdr[80];
            if (!powr_hdr_from_store(g_bip30_store, (long)g_apply_height - 1, phdr) ||
                !hdr_timewarp_ok((long)g_apply_height, blockbuf, phdr, 1, &hr)){
                g_last_reject = hr ? hr : "time-timewarp-attack"; return 0;
            }
        }
    }

    u64 tm_t = tm_now();   /* step-0 timing: phase laps from here (see the enum) */
    /* ---- Phase 0: parse every tx once (same tx_parse this loop always
     * used), building the tx array tx_verify.c also consumes. txs/pn_outs
     * are persistent, process-lifetime arenas (grown, never freed -- see
     * grow_arena's own comment above) instead of a fresh malloc/free every
     * block. A parse failure here means nothing has been applied yet -- no
     * rollback needed, unlike the old code's mid-loop parse failure. ---- */
    static block_tx_t* g_txs = 0; static u64 g_txs_cap = 0;
    static u32* g_pn_outs = 0;    static u64 g_pn_outs_cap = 0;
    block_tx_t* txs = grow_arena((void**)&g_txs, &g_txs_cap, ntx * sizeof(block_tx_t));
    u32* pn_outs = grow_arena((void**)&g_pn_outs, &g_pn_outs_cap, ntx * sizeof(u32));
    if (!txs || !pn_outs) return 0;
    const u8* q = p;
    u64 total_nin = 0, total_nout = 0;
    for (u64 t=0; t<ntx; t++){
        u8 info[64];
        int ok = tx_parse(info, q, (unsigned long)(blkend - q));
        if (!ok) VAL_DECODE_FAIL();
        u64 txlen; memcpy(&txlen, info, 8);
        u32 pn_in, pn_out; memcpy(&pn_in, info+12, 4); memcpy(&pn_out, info+16, 4);
        txs[t].ptr = q; txs[t].len = txlen; txs[t].pn_in = pn_in;
        pn_outs[t] = pn_out;
        tx_txid(txs[t].txid, q, txlen, txid_scratch, sizeof txid_scratch);
        total_nin += pn_in; total_nout += pn_out;
        q += txlen;
    }
    g_blk_nin = total_nin;

    /* ---- Phase 0.10 (VAL-3, audit 2026-09-03): CheckBlock's size rules and
     * ContextualCheckBlock's weight rule.
     *
     * The only 4,000,000 in this node was the P2P frame cap
     * (bitcoin_net.asm) and GBT. That bounds the SERIALIZED size but is not
     * the weight rule: a 3.9 MB block with 1.5 MB of non-witness bytes has
     * weight 3*1.5M + 3.9M = 8.4M and was accepted here while Core rejects
     * it. A miner producing one would split the chain.
     *
     * Core, exactly:
     *   CheckBlock            vtx.size() * WITNESS_SCALE_FACTOR > MAX_BLOCK_WEIGHT
     *                         GetSerializeSize(TX_NO_WITNESS(block)) * 4 > MAX_BLOCK_WEIGHT
     *                           -> "bad-blk-length"
     *   ContextualCheckBlock  GetBlockWeight(block) > MAX_BLOCK_WEIGHT
     *                           -> "bad-blk-weight"
     * where GetBlockWeight = 3 * stripped_size + total_size.
     *
     * The stripped size is the 80-byte header, the tx-count CompactSize, and
     * each transaction's TX_NO_WITNESS length -- which val_read_tx now
     * reports from the walk it already performs, so no transaction is
     * re-serialized to measure it.
     *
     * Context-free, so it runs on the dry run too: submitblock and a GBT
     * proposal answer Core's exact reason without touching state. Placed
     * before Phase 0.15 because a block that fails a size rule should be
     * refused on that rule, the way Core orders CheckBlock.
     *
     * CON-1 (audit 2026-10-23): only the two CheckBlock rules stay here.
     * Both measure the stripped serialization, which the txids -- and so the
     * header's merkle root -- commit to, so a peer cannot make a real block
     * fail them. The WEIGHT rule counts the witness bytes, which nothing has
     * proven yet at this point: junk witness items appended to a real block
     * pushed it over 4,000,000 here, the block was REJECTED, and the reject
     * hook invalidated the real block's hash. Core runs bad-blk-weight in
     * ContextualCheckBlock only AFTER CheckWitnessMalleation (validation.cpp
     * "before we've checked the coinbase witness, it would be possible for
     * the weight to be too large by filling up the coinbase witness, which
     * doesn't change the block hash"), so the weight check now sits after
     * Phase 0.25 below. And a transaction that does not decode here is a
     * deserialization failure in Core (the block message is dropped, the
     * hash is never marked), so it is filed as MUTATED, not as a reject. ---- */
    u64 stripped = 0;
    {
        const u64 MAX_BLOCK_WEIGHT = 4000000ULL;
        const u64 WITNESS_SCALE_FACTOR = 4ULL;

        if (ntx * WITNESS_SCALE_FACTOR > MAX_BLOCK_WEIGHT){
            fprintf(stderr, "[utxo_live] REJECT h=%ld: bad-blk-length (%llu txs)\n",
                    g_apply_height, (unsigned long long)ntx);
            g_last_reject = "bad-blk-length"; return 0;
        }

        /* header + CompactSize(ntx); `consumed` is that CompactSize's width,
         * read at the top of this function. */
        stripped = 80 + consumed;
        val_txinfo_t vw;
        for (u64 t = 0; t < ntx; t++){
            if (!val_read_tx(txs[t].ptr, txs[t].len, &vw)){
                fprintf(stderr, "[utxo_live] MUTATED h=%ld: tx %llu does not decode\n",
                        g_apply_height, (unsigned long long)t);
                g_last_reject = VAL_DECODE_FAILED; g_last_mutated = 1; return 0;
            }
            stripped += vw.stripped_len;
        }

        if (stripped * WITNESS_SCALE_FACTOR > MAX_BLOCK_WEIGHT){
            fprintf(stderr, "[utxo_live] REJECT h=%ld: bad-blk-length (stripped %llu B)\n",
                    g_apply_height, (unsigned long long)stripped);
            g_last_reject = "bad-blk-length"; return 0;
        }
    }

    /* ---- Phase 0.15 (VAL-1/VAL-2, audit 2026-09-03): CheckTransaction's
     * structural coinbase rules + bad-txns-prevout-null. Context-free, so
     * it runs on the dry-run too -- submitblock answers Core's exact reasons
     * without touching state. tx_parse already bounded every read these
     * checks need (a tx whose input section is malformed never gets here);
     * val_read_tx re-walks for the fields info does not carry (scriptSig
     * extent, prevout nullness). ---- */
    {
        val_txinfo_t vi0, vix;
        if (!val_read_tx(txs[0].ptr, txs[0].len, &vi0) || !vi0.coinbase_shape){
            g_last_reject = "bad-cb-missing"; return 0;
        }
        /* CON-3 (audit 2026-10-23): CheckTransaction's bad-txns-vout-empty
         * (consensus/tx_check.cpp), for every transaction, the coinbase
         * included. Only submitblock's own walk refused a zero-output tx;
         * on the connect path one was accepted. The output count is part
         * of the txid, so this is a refusal of the block as committed. */
        if (vi0.out_count == 0){ g_last_reject = "bad-txns-vout-empty"; return 0; }
        for (u64 t=1; t<ntx; t++){
            if (!val_read_tx(txs[t].ptr, txs[t].len, &vix)){
                g_last_reject = "bad-txns-prevout-null"; return 0;
            }
            if (vix.out_count == 0){ g_last_reject = "bad-txns-vout-empty"; return 0; }
            if (vix.null_prevout){ g_last_reject = "bad-txns-prevout-null"; return 0; }
        }
        /* CheckBlock: coinbase scriptSig 2..100 bytes (pre-BIP34 history
         * included -- 2 is the floor even for the genesis-era free-form
         * extranonce blocks; Core checks size() < 2 || size() > 100). */
        if (vi0.in0_slen < 2 || vi0.in0_slen > 100){
            g_last_reject = "bad-cb-length"; return 0;
        }
        /* BIP34 (ContextualCheckBlock, per-chain activation height): the
         * scriptSig must START with the serialized block-height push. */
        if (g_apply_height >= val_bip34_height()){
            u8 want[8];
            int wlen = val_build_height_push((u64)g_apply_height, want);
            if (vi0.in0_slen < (u64)wlen || memcmp(vi0.in0_script, want, (size_t)wlen) != 0){
                g_last_reject = "bad-cb-height"; return 0;
            }
        }
    }

    /* ---- Phase 0.25: BIP141 witness commitment (Core CheckWitnessMalleation).
     * A whole-block structural check, like the merkle root: with segwit
     * active and a commitment in the coinbase, sha256d(witness-merkle-root ||
     * nonce) must match it; otherwise no tx may carry witness data. This is
     * the check that rejects a witness-STRIPPED block -- which is exactly
     * what the archive held for every block >= 481824 until 2026-08-22, and
     * what the tx merkle root can never notice. Segwit-active is read from
     * the flag schedule (NULLDUMMY bit == height >= SegwitHeight), the same
     * gate Core uses (DeploymentActiveAfter(prev, SEGWIT)), not the WITNESS
     * script flag, which is on from genesis. Nothing applied yet -- no
     * rollback. ---- */
    {
        unsigned long long bflags = script_flags_for_block((unsigned long long)g_apply_height, blk_hash);
        int segwit_active = (int)((bflags >> BW_SFC_BIT_NULLDUMMY) & 1ULL);
        const char* wreason = "?";
        long wr = block_check_witness_commitment(txs, ntx, sizeof(block_tx_t), segwit_active,
                                                 txid_scratch, sizeof txid_scratch, &wreason);
        if (wr != 1) {
            /* Every outcome here is a MUTATION, never a rejection (see
             * utxo_live_set_mutated_fn): wr == 0 is Core's BLOCK_MUTATED
             * (nonce size, commitment mismatch, unexpected witness); wr == -1
             * is a transaction whose witness section does not decode -- in
             * Core that is a deserialization failure of the block message,
             * which marks nothing either (CON-1, audit 2026-10-23: it was
             * filed as a real refusal and the reject hook invalidated the
             * block). The one exception is the internal scratch bound, which
             * says nothing about the block: no reason, so it classifies as a
             * store error and the pass retries. */
            if (wr != 0 && !strcmp(wreason, "witness-commitment: scratch too small")){
                fprintf(stderr, "[utxo_live] h=%ld: %s\n", g_apply_height, wreason);
                return 0;
            }
            fprintf(stderr, "[utxo_live] MUTATED h=%ld: %s\n", g_apply_height, wreason);
            g_last_reject = wr == 0 && !strcmp(wreason, "bad-witness-nonce-size") ? "bad-witness-nonce-size"
                          : wr == 0 && !strcmp(wreason, "unexpected-witness")      ? "unexpected-witness"
                          : wr == 0                                                 ? "bad-witness-merkle-match"
                          : VAL_DECODE_FAILED;
            g_last_mutated = 1;
            return 0;
        }
    }

    /* ---- Phase 0.27 (CON-1): ContextualCheckBlock's weight rule, AFTER the
     * witness has been proven by Phase 0.25 -- exactly Core's order. Past
     * that check the coinbase witness is one 32-byte item and every other
     * witness byte is committed through the wtxids, so an overweight block
     * here is overweight as mined: a real refusal. ---- */
    {
        u64 weight = 3ULL * stripped + blocklen;
        if (weight > 4000000ULL){
            fprintf(stderr, "[utxo_live] REJECT h=%ld: bad-blk-weight (%llu > 4000000)\n",
                    g_apply_height, (unsigned long long)weight);
            g_last_reject = "bad-blk-weight"; return 0;
        }
    }

    /* ---- Phase 0.30 (VAL-4, audit 2026-09-03): ContextualCheckBlock's
     * nLockTime finality rule.
     *
     * Core rejects any transaction that is not IsFinalTx(tx, nHeight,
     * nLockTimeCutoff) with "bad-txns-nonfinal". This node implemented the
     * CLTV/CSV script OPCODES but never the TRANSACTION-level rule, so a
     * mined block carrying a transaction with nLockTime = height+100 and a
     * non-final nSequence was accepted here and rejected by Core. Signatures
     * are valid in that block; the split is purely over finality.
     *
     * nLockTimeCutoff follows Core exactly (validation.cpp):
     *     DeploymentActiveAfter(pindexPrev, CSV) ? pindexPrev->GetMedianTimePast()
     *                                            : block.GetBlockTime()
     * i.e. BIP113 moves the time reference from the block's own timestamp --
     * which a miner picks -- to the median of the previous eleven. Getting
     * that wrong in the permissive direction is a miner-controlled split, so
     * an unreadable ancestor window rejects rather than falling back.
     *
     * The coinbase is included: Core loops over every tx in the block, and a
     * coinbase has a single input with nSequence usually 0xffffffff, so it is
     * final in practice -- but the rule is not written to exclude it, and
     * neither is this. ---- */
    {
        unsigned long long bflags30 = script_flags_for_block((unsigned long long)g_apply_height, blk_hash);
        /* SFC_BIT_CSV in script_flags_consts.inc, generated from Core's
         * chainparams (CSVHeight). Cross-checked at runtime below against a
         * height either side of activation, so a regenerated .inc cannot
         * silently move the bit out from under this. */
        #define VAL_SFC_BIT_CSV 10
        int csv_active = (int)((bflags30 >> VAL_SFC_BIT_CSV) & 1ULL);

        u32 timecutoff;
        if (csv_active){
            if (g_apply_height < 1 || !val_mtp(g_apply_height - 1, &timecutoff)){
                g_last_reject = "bad-txns-nonfinal";   /* cannot evaluate -> refuse */
                fprintf(stderr, "[utxo_live] REJECT h=%ld: bad-txns-nonfinal "
                                "(median-time-past window unreadable)\n", g_apply_height);
                return 0;
            }
        } else {
            memcpy(&timecutoff, blockbuf + 68, 4);     /* the block's own nTime */
        }

        val_txinfo_t vif;
        for (u64 t = 0; t < ntx; t++){
            if (!val_read_tx(txs[t].ptr, txs[t].len, &vif)){
                g_last_reject = "bad-txns-prevout-null"; return 0;
            }
            if (!val_is_final_tx(&vif, g_apply_height, timecutoff)){
                fprintf(stderr, "[utxo_live] REJECT h=%ld: bad-txns-nonfinal "
                                "(tx %llu, nLockTime %lu, cutoff %lu)\n",
                        g_apply_height, (unsigned long long)t,
                        (unsigned long)vif.locktime, (unsigned long)timecutoff);
                g_last_reject = "bad-txns-nonfinal";
                return 0;
            }
        }
    }

    /* ---- BIP325: on signet the block SIGNATURE replaces meaningful proof of
     * work, so this is the rule that makes a block expensive to produce.
     * Core checks it in CheckBlock (validation.cpp:3947). A no-op on every
     * other chain -- signet_check_block_chain returns 1 before touching
     * anything unless CHAIN_SIGNET is selected. ---- */
    {
        const char* sreason = "?";
        long sr = signet_check_block_chain(txs, ntx, sizeof(block_tx_t),
                                           blockbuf, &sreason);
        if (sr != 1) {
            fprintf(stderr, "[utxo_live] REJECT h=%ld: %s\n", g_apply_height, sreason);
            g_last_reject = "bad-signet-blksig";
            return 0;
        }
    }

    /* ---- Phase 0.3: BIP30. Core runs this in ConnectBlock BEFORE any
     * script verification, and so do we -- it is one UTXO lookup per created
     * output against a set we have already loaded, so failing here is far
     * cheaper than failing after a block's worth of signatures.
     *
     * EVERY transaction, coinbase included: the only two blocks this has
     * ever fired on are duplicate COINBASES, so a loop starting at t=1 would
     * check exactly the wrong thing. (tx_verify_block_connect_all starts at
     * t=1 because it verifies signatures, which a coinbase has none of --
     * which is why this check lives here and not there.)
     *
     * On mainnet the gate is off from height 227,932 to 1,983,701, so for a
     * node replaying the current chain this loop does not run at all. ---- */
    tm_t = tm_lap(TM_IDX, tm_t);     /* parse (+ the signet check) */
    if (bip30_enforced(g_apply_height, blk_hash)) {
        for (u64 t=0; t<ntx; t++){
            for (u32 o=0; o<pn_outs[t]; o++){
                u64 v; unsigned long hh, cb, sl; const u8* sp;
                if (utxo_lsm_get(&g_utxo_lst, g_utxo_table, txs[t].txid, o,
                                 &v, &hh, &cb, &sp, &sl) == 1) {
                    fprintf(stderr, "[utxo_live] REJECT h=%ld tx=%lu: bad-txns-BIP30 "
                            "(tried to overwrite transaction: output %u already unspent)\n",
                            g_apply_height, (unsigned long)t, (unsigned)o);
                    g_bip30_rejected = 1;
                    g_last_reject = "bad-txns-BIP30";
                    return 0;
                }
            }
        }
    }

    tm_t = tm_lap(TM_GET, tm_t);     /* BIP30 lookups (none on the modern chain) */
    /* ---- Phase 0 cont'd / Phase 0.5: in-block output index + whole-block
     * duplicate-outpoint check, in one pass over the already-parsed array.
     * See this file's own header comment above and tx_verify.c's for why.
     * bx/bs are also persistent, process-lifetime arenas -- reset (not
     * freed+reallocated) every block. ---- */
    static bidx_t bx = {0};
    static bspent_t bs = {0};
    if (!bidx_reset(&bx, total_nout) || !bspent_reset(&bs, total_nin)){
        fprintf(stderr, "[utxo_live] h=%ld: out of memory sizing the in-block index (%llu outputs, %llu inputs)\n",
                g_apply_height, (unsigned long long)total_nout, (unsigned long long)total_nin);
        return 0;                    /* no reason: a store error, the block is not at fault */
    }
    /* VAL-1 fees ledger: per-tx output totals (sum(out) side; the sum(in)
     * side arrives from tx_verify.c's export). Persistent arena like bx/bs. */
    static u64* g_ptx_out = 0; static u64 g_ptx_out_cap = 0;
    u64* ptx_out = grow_arena((void**)&g_ptx_out, &g_ptx_out_cap, ntx * sizeof(u64));
    if (!ptx_out) return 0;
    memset(ptx_out, 0, ntx * sizeof(u64));
    int dup = 0;
    int money_bad = 0;
    for (u64 t=0; t<ntx && !dup; t++){
        idxbuild_ctx_t ic = { &bx, &bs, txs[t].txid, (u32)t, 0 };
        ic.ptx_out = ptx_out;
        u64 wnin=0, wnout=0;
        int wok = utxo_walk_tx_io(txs[t].ptr, txs[t].ptr+txs[t].len, &ic,
                                  idxbuild_on_input, idxbuild_on_output, &wnin, &wnout);
        if (!wok || wnin != txs[t].pn_in || wnout != pn_outs[t]) {
            /* utxo_walk_tx_io and tx_parse disagree on this tx's own shape
             * -- an internal consistency problem, same class of check the
             * old apply loop already made, just moved earlier (before any
             * verification/apply work happens, so still no rollback). */
            return 0;
        }
        if (ic.money_bad) money_bad = 1;   /* keep walking: dup detection
                                              still owes its reject string */
        dup = ic.dup_found;
    }
    if (dup) {
        fprintf(stderr, "[utxo_live] REJECT h=%ld: in-block double-spend (duplicate outpoint)\n", g_apply_height);
        g_last_reject = "bad-txns-inputs-duplicate";
        return 0;
    }
    if (money_bad) {
        fprintf(stderr, "[utxo_live] REJECT h=%ld: transaction output value out of range\n", g_apply_height);
        g_last_reject = "bad-txns-vout-toolarge";
        return 0;
    }

    /* ---- Phase 1-4 (tx_verify.c): verify every non-coinbase tx's
     * signatures, block-wide. Nothing applied yet -- a reject here needs no
     * rollback either. ---- */
    u64 fail_tx = 0; const char* reason = "?";
    tm_t = tm_lap(TM_IDX, tm_t);     /* the Phase 0.5 index build */
    int vok = tx_verify_block_connect_all(txs, ntx, g_apply_height, blk_hash,
                                          &g_utxo_lst, g_utxo_table, &bx, &fail_tx, &reason);
    g_resolved_gen = txvb_last_resolve_gen(); g_resolved_height = g_apply_height;   /* Phase 5 may read this pass's ledger */
    {   /* connect_all = its Phase 1 lookup pass (get) + everything else (verify) */
        u64 t1 = tm_now(), span = t1 - tm_t;
        u64 rs = g_tm_on ? (u64)txvb_last_resolve_ns() : 0;
        if (rs > span) rs = span;
        tm_add(TM_GET, rs); tm_add(TM_VERIFY, span - rs); tm_t = t1;
    }
    if (!vok) {
        fprintf(stderr, "[utxo_live] REJECT h=%ld tx=%lu: %s\n", g_apply_height, (unsigned long)fail_tx, reason);
        g_last_reject = reason;    /* tx_verify's own string, verbatim */
        return 0;
    }

    /* ---- Phase 4.5 (VAL-1/VAL-2, audit 2026-09-03): ConnectBlock's value
     * ledger. fees = sum over the NON-coinbase txs of (in - out); every
     * per-tx in >= out and both sums within MAX_MONEY (Core's
     * bad-txns-in-belowout / -inputvalues-outofrange), and the coinbase's
     * outputs capped at subsidy + fees (bad-cb-amount). The per-tx input
     * sums come from tx_verify.c's Phase 1 (every prevout value it resolved
     * for the script check); the output sums from the Phase 0.5 walk. The
     * export array must match this block's ntx -- a shorter array means the
     * Phase-1 export could not be trusted, and refusing is the only safe
     * answer (same rule as every -1 header read in this module). ---- */
    {
        u64 in_n = 0;
        const u64* tx_in = txvb_last_tx_in_sums(&in_n);
        if (!tx_in || in_n < ntx){
            fprintf(stderr, "[utxo_live] REJECT h=%ld: internal: fee ledger export missing\n", g_apply_height);
            g_last_reject = "internal: fee ledger export missing";
            return 0;
        }
        u64 fees = 0;
        for (u64 t=1; t<ntx; t++){
            u64 in_t = tx_in[t], out_t = ptx_out[t];
            if (in_t > VAL_MAX_MONEY){ g_last_reject = "bad-txns-inputvalues-outofrange"; return 0; }
            if (in_t < out_t)       { g_last_reject = "bad-txns-in-belowout";        return 0; }
            fees += in_t - out_t;
            if (fees > VAL_MAX_MONEY)  { g_last_reject = "bad-txns-fee-outofrange";  return 0; }
        }
        u64 cap = val_subsidy(g_apply_height) + fees;
        if (ptx_out[0] > cap){
            fprintf(stderr, "[utxo_live] REJECT h=%ld: bad-cb-amount (cb out %llu > subsidy+fees %llu)\n",
                    g_apply_height, (unsigned long long)ptx_out[0], (unsigned long long)cap);
            g_last_reject = "bad-cb-amount";
            return 0;
        }
    }

    /* ---- Phase 4.55 (VAL-4, BIP68 half, audit 2026-09-03): ConnectBlock's
     * relative-timelock rule.
     *
     * Core rejects "bad-txns-nonBIP68-final" for any transaction whose
     * SequenceLocks are not satisfied, for nVersion >= 2 at or after
     * CSVHeight. This node had the CSV script OPCODE but never the
     * transaction-level rule, and the opcode only runs when a script uses it.
     * So a v2 transaction with a relative lock of 1000 blocks against a fresh
     * prevout was accepted here and rejected by Core: every signature valid,
     * the split purely over relative finality.
     *
     * consensus/tx_verify.cpp, CalculateSequenceLocks, mirrored exactly:
     *   enforce only when tx.nVersion >= 2 AND the CSV deployment is active
     *   per input:
     *     SEQUENCE_LOCKTIME_DISABLE_FLAG (1<<31) set  -> input is exempt
     *     SEQUENCE_LOCKTIME_TYPE_FLAG    (1<<22) set  -> TIME-based:
     *         coinTime = MTP of the block at max(coinHeight-1, 0)
     *         minTime  = max(minTime, coinTime + ((seq & 0xffff) << 9) - 1)
     *     otherwise                                   -> HEIGHT-based:
     *         minHeight = max(minHeight, coinHeight + (seq & 0xffff) - 1)
     *   EvaluateSequenceLocks: fail if minHeight >= this height
     *                             or minTime  >= MTP(prev)
     *
     * The 1<<9 shift is BIP68's 512-second granularity, and the -1 is Core's:
     * the lock is satisfied AT the boundary, not one past it. Both are the
     * kind of off-by-one that produces a chain split rather than a test
     * failure, so they are transcribed rather than reasoned about.
     *
     * WHERE THE INPUTS COME FROM. The per-input prevout creation heights are
     * exported by tx_verify.c's resolve loop (txvb_last_in_heights), which is
     * the only place that applies the bidx-then-LSM precedence -- a spend of
     * an output created earlier in the SAME block resolves through bidx_get
     * and carries this height. Re-resolving them here would duplicate that
     * precedence rule. The per-input sequences come from val_read_tx.
     *
     * Every input's sequence is in seqs[] (the ledger is sized to the
     * transaction, like Core's vector); there is no cap and no surplus to
     * default. ---- */
    {
        unsigned long long bflags68 = script_flags_for_block((unsigned long long)g_apply_height, blk_hash);
        int csv_active68 = (int)((bflags68 >> VAL_SFC_BIT_CSV) & 1ULL);
        if (csv_active68 && ntx > 1){
            unsigned long long nin_tot = 0; unsigned int* in_txidx = 0;
            const u64* in_h = (const u64*)txvb_last_in_heights(&nin_tot, &in_txidx);
            if (!in_h || !in_txidx){
                g_last_reject = "internal: bip68 height ledger missing"; return 0;
            }
            u32 tip_mtp;
            if (g_apply_height < 1 || !val_mtp(g_apply_height - 1, &tip_mtp)){
                g_last_reject = "bad-txns-nonBIP68-final";   /* cannot evaluate -> refuse */
                return 0;
            }

            val_txinfo_t vib;
            u64 gi = 0;                       /* walks the flat input ledger */
            for (u64 t = 0; t < ntx; t++){
                if (!val_read_tx(txs[t].ptr, txs[t].len, &vib)){
                    g_last_reject = "bad-txns-prevout-null"; return 0;
                }
                if (t == 0) continue;         /* the coinbase has no prevouts */


                long long min_height = -1, min_time = -1;
                int enforce = (vib.version >= 2);

                for (u64 k = 0; k < vib.in_count; k++){
                    /* the flat ledger is in block order, so advance with it */
                    if (gi >= nin_tot || in_txidx[gi] != (unsigned)t){
                        g_last_reject = "internal: bip68 ledger desync"; return 0;
                    }
                    u64 coin_h = in_h[gi];
                    unsigned seq = (k < vib.nseqs) ? vib.seqs[k] : 0xFFFFFFFFu;
                    gi++;
                    if (!enforce) continue;
                    if (seq & VAL_SEQ_DISABLE) continue;
                    if (seq & VAL_SEQ_TYPE){
                        long anc = (long)coin_h - 1; if (anc < 0) anc = 0;
                        u32 coin_mtp;
                        if (!val_mtp(anc, &coin_mtp)){
                            g_last_reject = "bad-txns-nonBIP68-final"; return 0;
                        }
                        long long cand = val_seq_min_time(coin_mtp, seq);
                        if (cand > min_time) min_time = cand;
                    } else {
                        long long cand = val_seq_min_height((unsigned long)coin_h, seq);
                        if (cand > min_height) min_height = cand;
                    }
                }

                if (enforce &&
                    !val_seq_locks_ok(min_height, min_time,
                                      g_apply_height, (unsigned long)tip_mtp)){
                    fprintf(stderr, "[utxo_live] REJECT h=%ld: bad-txns-nonBIP68-final "
                                    "(tx %llu, minHeight %lld vs %ld, minTime %lld vs %lu)\n",
                            g_apply_height, (unsigned long long)t, min_height,
                            g_apply_height, min_time, (unsigned long)tip_mtp);
                    g_last_reject = "bad-txns-nonBIP68-final";
                    return 0;
                }
            }
        }
    }

    /* ---- Phase 4.6 (SCR-6, audit 2026-09-03): ConnectBlock's sigop budget.
     * Core accumulates GetTransactionSigOpCost(tx, view, flags) per tx in the
     * SAME loop as CheckTxInputs and rejects bad-blk-sigops the moment the
     * running total exceeds MAX_BLOCK_SIGOPS_COST (80,000). Order between
     * that and the value ledger above cannot change WHICH blocks are rejected
     * (both are block-level rejections before any apply), so this runs as its
     * own pass over tx_verify.c's per-tx cost export. -- */
    {
        unsigned long long sgn = 0;
        const u64* tx_sigops = (const u64*)txvb_last_tx_sigops(&sgn);
        if (!tx_sigops || sgn < ntx){
            g_last_reject = "internal: sigop ledger export missing";
            return 0;
        }
        u64 sigops_cost = 0;
        for (u64 t=0; t<ntx; t++){
            sigops_cost += tx_sigops[t];
            if (sigops_cost > 80000ULL){
                fprintf(stderr, "[utxo_live] REJECT h=%ld: bad-blk-sigops (%llu > 80000)\n",
                        g_apply_height, (unsigned long long)sigops_cost);
                g_last_reject = "bad-blk-sigops";
                return 0;
            }
        }
    }

    /* Dry-run stops HERE: every verification phase has passed and the next
     * line of the real path is the first put/del. */
    if (g_dry_run) return 1;

    /* ---- Phase 5: sequential apply, exactly as before, reusing the
     * already-parsed tx array instead of re-parsing. A failure HERE is the
     * only case that still needs rollback_partial_apply -- everything above
     * ran before any put/del happened. ---- */
    /* STO-A: the block is in the next durable prefix, and its undo slot
     * exists, before its first op can enter the WAL buffer (the coinbase's
     * outputs come before any spend registers the slot). */
    pfx_note(g_apply_height, g_apply_height);
    if (g_undo_enabled && g_apply_height >= 0 && undo_begin(g_apply_height) != 1){
        fprintf(stderr, "[utxo_live] could not open the undo run for height %ld: %s\n", g_apply_height, strerror(errno));
        return 0;                    /* no reason: a store error, the block is not at fault */
    }
    apply_ctx_t ctx = { 0, 0, 0, 0, 0, 0 };
    ctx.ledger = (g_resolved_height == g_apply_height && g_resolved_gen == txvb_last_resolve_gen());
    /* put = the walk minus the flushes and the coinstats folds inside it */
    u64 tm_p0 = tm_now(), tm_f0 = g_tm_total[TM_FLUSH], tm_c0 = g_tm_total[TM_CSI];
    u64 tm_o0 = g_tm_on ? (u64)undo_coin_observer_ns() : 0;
    for (u64 t=0; t<ntx && !ctx.fatal; t++){
        ctx.txid = txs[t].txid;
        ctx.is_coinbase = (t == 0);
        ctx.tx_index = t;
        u64 wnin=0, wnout=0;
        int wok = utxo_walk_tx_io(txs[t].ptr, txs[t].ptr+txs[t].len, &ctx, live_on_input, live_on_output, &wnin, &wnout);
        if (!wok || ctx.fatal) { rollback_partial_apply(blockbuf, blocklen, t); return 0; }
        if (wnin != txs[t].pn_in || wnout != pn_outs[t]) { rollback_partial_apply(blockbuf, blocklen, t); return 0; }
        if (t == 0 && g_test_after_tx0) g_test_after_tx0(g_apply_height);
    }
    {   u64 span = tm_now() - tm_p0;
        if (g_tm_on) tm_add(TM_CSI, (u64)undo_coin_observer_ns() - tm_o0);   /* the remove-side folds */
        u64 inner = (g_tm_total[TM_FLUSH] - tm_f0) + (g_tm_total[TM_CSI] - tm_c0);
        tm_add(TM_PUT, span > inner ? span - inner : 0); }
    if (!ctx.fatal && g_mined_cb)
        for (u64 t=0; t<ntx; t++) g_mined_cb(txs[t].txid);
    return ctx.fatal ? 0 : 1;
    #undef VAL_DECODE_FAIL
}

/* apply_block_at(buf, len, height): apply_block_inner, but with this block's
 * undo records filed under `height` and starting from a CLEAN undo file.
 *
 * The discard matters: a block that gets re-applied (crash-resumed catch-up
 * -- applied_height is only persisted after a whole batch, so the last block
 * of an interrupted batch is legitimately applied twice) would otherwise
 * have its second attempt's records O_APPENDed onto the first attempt's. A
 * later disconnect would then both restore duplicates AND see a record count
 * that no longer matches the block's real input count -- which the unapply
 * pre-flight gate below treats as corruption and refuses, turning a
 * survivable crash into a permanently un-disconnectable height. */
/* Reverse a ghost application of block h (undo_<h>.dat exists but its
 * checkpoint never landed). Defined below with the STAGE B disconnect
 * helpers it reuses. 1 rolled back / 0 failed. */
static int rollback_unapplied_block(const u8* blockbuf, u64 blocklen, long h);

/* Public dry-run for submitblock: verification phases only, no mutation, no
 * undo/ghost interaction. Caller must hold the same preconditions the apply
 * loop does (utxo_live_ok, single-threaded worker). 1 clean / 0 with
 * utxo_live_last_reject() set. */
long utxo_live_dryrun_block(const u8* blockbuf, u64 blocklen, long height){
    long saved = g_apply_height;
    g_apply_height = height;
    g_dry_run = 1;
    tx_verify_set_script_checks(1);           /* a proposal is never assumed valid */
    int r = apply_block_inner(blockbuf, blocklen);
    g_dry_run = 0;
    g_apply_height = saved;
    return r;
}

extern void undo_close_current(void);
static int apply_block_at_inner(const u8* blockbuf, u64 blocklen, long height);
/* Block boundary = undo file close (2026-09-01): the block's undo file stays
 * open across its inputs and is closed here, success or failure.
 *
 * The block-end WAL drain that stood here is gone (STO-A, formal/storage
 * 2026-10-23). A drain is the point where the block's ops can reach the
 * disk, so the durable prefix (undo + archive records) has to precede it,
 * and one drain per block meant one prefix -- three or four fdatasyncs --
 * per block. The buffer now lands when it fills, at a flush, and at the
 * checkpoint (which drains before it claims a height); nothing reads the
 * WAL file before those points but a reload, which drains first. A process
 * death loses the buffered suffix of the op stream, which is what it always
 * could lose: the ghost guard rolls the blocks since the checkpoint back
 * from their undo (a coin whose delete never landed is still there and is
 * not restored; an output that never landed is not there to delete). */
static int apply_block_at(const u8* blockbuf, u64 blocklen, long height){
    int r = apply_block_at_inner(blockbuf, blocklen, height);
    if (r && g_csi_block) g_csi_block(height);
    u64 tm_d0 = tm_now();
    /* 2026-09-08: a successful apply closes the block's undo run with the END
     * marker (a block that spent nothing gets an empty run, so every applied
     * height has undo); a failed one leaves it open = torn, which is what
     * boot recovery and the strict replay expect of a half-applied block. */
    if (r && g_undo_enabled && height >= 0 && undo_commit(height) != 1){
        fprintf(stderr, "[utxo_live] FATAL: could not close the undo run for height %ld\n", height);
        r = 0;
    }
    undo_close_current();
    if (g_cfg.benchlog) g_tmp_total[TMP_UNDO] += tm_now() - tm_d0;
    tm_lap(TM_PUT, tm_d0);           /* the block-end undo close is part of put */
    if (!r) {
        /* apply_block_inner clears g_last_reject at entry and sets it on
         * every verification refusal; a failure with it still empty came
         * from the store (put/del -1, table full) -- see live_on_input/output. */
        g_last_fail_kind = g_last_mutated ? UTXO_FAIL_MUTATED : g_last_reject[0] ? UTXO_FAIL_REJECT : UTXO_FAIL_STORE;
        g_last_fail_height = height;
    }
    g_last_mutated = 0;
    return r;
}
static int apply_block_at_inner(const u8* blockbuf, u64 blocklen, long height){
    g_apply_height = height;
    g_tm_flush_armed = 0;   /* a flush outside a block's walk (caught-up tail, a test's) is not this block's */
    /* headers arrive after init on a fresh sync: while unresolved, look again
     * every 1,000 blocks (one scan of headers.dat, ~100 MB at the tip) */
    if (g_assumevalid_height < 0 && g_cfg.assumevalid_mode != 2 && height > 0 && height % 1000 == 0) utxo_live_resolve_assumevalid();
    { int on = 1;
      if (g_assumevalid_height >= 0 && height <= g_assumevalid_height && blocklen >= 80){
          unsigned char bh[32]; block_hash(bh, blockbuf);
          on = !utxo_live_assumevalid_skips(height, bh);      /* CON-7: ancestry, not height */
      }
      tx_verify_set_script_checks(on);
      if (on && g_assumevalid_height >= 0 && height > g_assumevalid_height && !g_av_announced_end){ g_av_announced_end = 1;
          fprintf(stderr, "[utxo_live] assumevalid: above height %ld -- script evaluation resumed\n", g_assumevalid_height); } }
    /* GHOST GUARD (closes the multi-block WAL-vs-checkpoint window, 2026-08-25):
     * an undo_<h>.dat here can only mean h was applied -- partially or fully --
     * by a previous process whose checkpoint never landed (a clean apply +
     * checkpoint keeps its undo file, but catch-up/reorg only ever hand us
     * h > the checkpointed height, and both the in-process failure rollback
     * and the disconnect path discard the file when they finish). The old
     * code blindly undo_discard()ed it "so a fresh apply starts clean" --
     * destroying the ONE piece of data that could reverse the ghost
     * application, right before the fresh apply rejected on the ghost's
     * already-spent inputs. Seen live 2026-08-24 at height 963915: boot
     * recovery healed applied+1 but the drift was multi-block, and the
     * DEGRADED retry loop could never recover because this discard had
     * already destroyed the later ghosts' undo data. Roll the ghost back
     * instead, then apply fresh; refuse to apply on rollback failure rather
     * than proceed on inconsistent state. */
    if (g_undo_enabled && height >= 0) {
        if (undo_exists(height) && !rollback_unapplied_block(blockbuf, blocklen, height))
            return 0;
    }
    return apply_block_inner(blockbuf, blocklen);
}

/* ===========================================================================
 * STAGE B: DISCONNECT (the mirror image of apply_block).
 *
 * Unapplying block H must leave the UTXO set byte-identical to its state
 * before H was applied. Two steps, and THE ORDER IS LOAD-BEARING:
 *
 *   1. RESTORE every prevout H spent, from undo_<H>.dat (utxo_lsm_put with
 *      the exact value+scriptPubKey captured at spend time).
 *   2. THEN DELETE every output H created (utxo_lsm_del on each (txid,vout)).
 *
 * Doing it the other way round is wrong for outputs that were BOTH created
 * and spent inside H (tx B in block H spending tx A in block H -- extremely
 * common). Such an outpoint is in the undo log (it really was in the live
 * set at the moment B spent it, because apply walks tx-by-tx and A's outputs
 * land before B's inputs are processed), and it is also in H's created-output
 * set. Correct end state: ABSENT. "Delete created, then restore" leaves it
 * PRESENT -- a phantom spendable UTXO that never existed. "Restore, then
 * delete created" leaves it absent. Hence this order.
 *
 * (The one case this global ordering gets wrong is a pre-BIP30 duplicate
 * coinbase txid -- heights 91722/91880 on mainnet, where a block creates an
 * outpoint identical to one an EARLIER block created. Disconnecting the
 * later of those two would delete the earlier one's still-live output. Those
 * two heights are ~880k blocks below any tip this code will ever disconnect
 * -- the undo window is 200 blocks -- so it is documented, not handled.)
 * ======================================================================== */

/* ---- pre-flight integrity gate ----------------------------------------
 * Counts the block's non-coinbase inputs and the undo file's record count
 * and requires them to be EQUAL before any mutation happens. This is the
 * single most important safety check in the disconnect path: undo data that
 * is missing, truncated, pruned away, or left over from a different block at
 * the same height would otherwise produce a silently WRONG UTXO set -- the
 * one failure mode of a reorg that no later check would catch and that
 * corrupts real money state. Refusing to disconnect leaves the node on its
 * current chain, which is always a safe outcome.
 * Returns 1 = safe to unapply, 0 = refuse. */
typedef struct { long n_inputs; } count_ctx_t;

static void count_on_input(void* ctxv, const u8 txid[32], u32 index){
    if (index == 0xFFFFFFFFu && memcmp(txid, ZERO32, 32)==0) return; /* coinbase */
    ((count_ctx_t*)ctxv)->n_inputs++;
}

/* Walk a block's transactions, invoking the given input/output callbacks.
 * Shared by the counting pre-flight, the created-output deletion below, and
 * the partial-apply rollback further down, so all three can never drift on
 * how a block is sliced. max_tx bounds how many leading transactions get
 * walked -- pass (u64)-1 for "the whole block" (the two disconnect-path
 * callers below want that; partial-apply rollback wants only the
 * transactions it knows were actually touched). Returns 1 well-formed. */
static int walk_block_txs(const u8* blockbuf, u64 blocklen, void* ctx,
                          utxo_walk_input_cb icb, utxo_walk_output_cb ocb,
                          const u8** cur_txid_slot, u64 max_tx){
    if (blocklen < 81) return 0;
    const u8* p = blockbuf + 80;
    const u8* blkend = blockbuf + blocklen;
    u64 consumed;
    u64 ntx = utxo_walk_read_varint(p, blkend, &consumed);
    if (!consumed) return 0;
    p += consumed;

    static u8 txid_scratch2[4<<20];
    for (u64 t=0; t<ntx && t<max_tx; t++){
        u8 info[64];
        if (!tx_parse(info, p, (unsigned long)(blkend - p))) return 0;
        u64 txlen; memcpy(&txlen, info, 8);
        u32 pn_in, pn_out; memcpy(&pn_in, info+12, 4); memcpy(&pn_out, info+16, 4);
        u8 txid[32];
        tx_txid(txid, p, txlen, txid_scratch2, sizeof txid_scratch2);
        if (cur_txid_slot) *cur_txid_slot = txid;
        u64 wnin=0, wnout=0;
        if (!utxo_walk_tx_io(p, p+txlen, ctx, icb, ocb, &wnin, &wnout)) return 0;
        if (wnin != pn_in || wnout != pn_out) return 0;
        p += txlen;
    }
    return 1;
}

static int undo_count_cb(void* ctx, const u8 txid[32], u32 index, u64 value,
                         u32 height, u8 is_coinbase, const u8* script, u16 slen){
    (void)txid; (void)index; (void)value; (void)height; (void)is_coinbase; (void)script; (void)slen;
    (*(long*)ctx)++;
    return 1;
}

int utxo_live_can_unapply(const void* blockbuf, u64 blocklen, long height){
    count_ctx_t cc = { 0 };
    if (!walk_block_txs((const u8*)blockbuf, blocklen, &cc, count_on_input, 0, 0, (u64)-1)){
        fprintf(stderr, "[utxo_live] unapply pre-flight: height %ld block does not parse\n", height);
        return 0;
    }
    long nrec = 0;
    long r = undo_replay(height, undo_count_cb, &nrec);
    if (r < 0){
        fprintf(stderr, "[utxo_live] unapply pre-flight: height %ld undo file malformed\n", height);
        return 0;
    }
    if (nrec != cc.n_inputs){
        fprintf(stderr, "[utxo_live] unapply pre-flight REFUSED at height %ld: undo records=%ld but block spends %ld inputs (undo data missing, pruned, or stale)\n",
                height, nrec, cc.n_inputs);
        return 0;
    }
    return 1;
}

/* ---- the actual unapply ----
 * height/is_coinbase (2026-08-19, Stage D): restored straight from the undo
 * record -- the spent UTXO's OWN original creation height/coinbase-ness,
 * captured by undo_capture_and_del at spend time (see daemon/undo_log.c's
 * header comment). Getting this wrong would mean a reorg-restored coinbase
 * output silently loses correct maturity data. */
static long g_restore_present = 0;   /* restores skipped because the coin was still there (the spend never became durable) */
static int undo_restore_cb(void* ctx, const u8 txid[32], u32 index, u64 value,
                           u32 height, u8 is_coinbase, const u8* script, u16 slen){
    int* fatal = (int*)ctx;
    /* 2026-09-10 (CORE_DIVERGENCES row 4): restore only what is actually
     * gone. The undo record proves the spend was CAPTURED, not that its
     * delete reached the disk: a process that dies with the WAL buffer
     * unwritten leaves the coin in place, and utxo_lsm_put of a key that
     * lives in an older run counts it as new (the memtable cannot see the
     * run without a lookup; the set stays right, the tally goes one high per
     * such coin -- +2 in test_utxo_crash_recovery's mid-block scenario under
     * the bulk memtable, where the base sits in a run rather than the
     * memtable). The mirror of del_created_on_output's gate: one get per
     * restored prevout, on rollback paths only. */
    if (!g_store_inconsistent){
        u64 v=0; unsigned long hh=0, cb=0, sl=0; const u8* sc=0;
        if (utxo_lsm_get(&g_utxo_lst, g_utxo_table, txid, index, &v, &hh, &cb, &sc, &sl) == 1){ g_restore_present++; return 1; }
    }
    long r = utxo_lsm_put(&g_utxo_lst, g_utxo_table, txid, index, value,
                          (u64)height, (u64)is_coinbase, script, (u32)slen);
    if (r < 0 || r == 2) { *fatal = 1; return 0; }   /* UTX-3: sign, not one value */
    if (r == 1 && g_csi_add)
        g_csi_add(txid, index, value, (u64)height, (u64)is_coinbase, script, (unsigned long)slen);
    return 1;
}

/* UTX-10 (audit 2026-09-03): `skipped` counts created outputs the lookup
 * below said were absent, so a rollback that silently removed nothing leaves
 * a signal. See del_created_on_output. */
typedef struct { const u8* txid; int fatal; long skipped; long seen; } del_created_ctx_t;

extern long utxo_lsm_get(void* lst, void* u, const u8 txid[32], u32 index, u64* value,
                         unsigned long* height, unsigned long* is_coinbase,
                         const u8** script, unsigned long* slen);

static void del_created_on_output(void* ctxv, u32 out_index, u64 value,
                                  const u8* script, u32 slen){
    del_created_ctx_t* c = (del_created_ctx_t*)ctxv;
    (void)value;
    /* The apply never puts an unspendable output (live_on_output's
     * utxo_script_unspendable, Core's IsUnspendable), so there is nothing to
     * delete. Counting it as created made every disconnect of a block with
     * an OP_RETURN output -- every segwit coinbase's witness commitment --
     * report it ALREADY ABSENT, "the lookup is lying" (2026-10-24, the
     * regtest reorg e2e): a false alarm on the warning meant for a real
     * lookup failure. Skipped before the inconsistency path too, whose
     * unconditional delete would tombstone a key that never existed and
     * decrement the live counter for it. */
    if (utxo_script_unspendable(script, slen)) return;
    /* Only delete what is actually there. utxo_lsm_del records a tombstone
     * and decrements the LSM's live counter UNCONDITIONALLY (it cannot know
     * whether the key exists in an older run without a lookup -- see the
     * CONTRACT CHANGE note in bitcoin_utxo_lsm.asm), so deleting an output
     * that was never created (a partial apply that died before that tx's
     * outputs landed) or already spent (same-block chain, or a descendant
     * already unapplied) left the count one too low each time. The set
     * itself was never wrong -- a tombstone over an absent key is a no-op
     * for lookups -- only the tally, which the heartbeat/logs report. Found
     * by tests/test_utxo_crash_recovery.c's count check (149 vs 151, 0 vs
     * 151) after its key-by-key comparison had already passed. One get per
     * created output, on rollback/unapply paths only. */
    u64 v=0; unsigned long hh=0, cb=0, sl=0; const u8* sc=0;
    if (g_store_inconsistent) {
        /* Incident 2026-09-01: the get above is the same lookup that just lied.
         * Gating the delete on it left 122 of a rolled-back block's outputs in
         * the set in the repro. Delete unconditionally: the tally may drift by
         * the absent keys, but the node is halting and the operator rebuilds. */
        static int said = 0;
        if (!said++) fprintf(stderr, "[utxo_live] rollback under a store inconsistency: deleting created outputs without a lookup (live counter may drift; rebuild pending)\n");
        if (utxo_lsm_del(&g_utxo_lst, g_utxo_table, c->txid, out_index) < 0) c->fatal = 1;
        return;
    }
    c->seen++;
    if (utxo_lsm_get(&g_utxo_lst, g_utxo_table, c->txid, out_index, &v, &hh, &cb, &sc, &sl) != 1){
        /* ---- UTX-10 (audit 2026-09-03) ----
         * The get-gate above is deliberate and stays: utxo_lsm_del tombstones
         * and decrements the live counter unconditionally, so deleting an
         * output that was never created (a partial apply that died before
         * that tx's outputs landed) or already spent left the tally one low
         * each time. Deleting unconditionally would reintroduce exactly the
         * drift the comment above records fixing.
         *
         * But the gate also TRUSTS the lookup, and the 2026-09-01 incident
         * was a lookup that lied. On that path a miss means "never created"
         * and the delete is skipped in silence, which would leave a
         * disconnected block's outputs live -- phantom coins -- with no
         * signal at all unless g_store_inconsistent happened to be set
         * already. Counting the skips does not change the tally and gives
         * the callers something to report.
         *
         * The three callers word it differently ON PURPOSE. Ghost rollback
         * exists precisely because an apply died partway through, so some
         * created outputs never landed and absence is the NORMAL case --
         * tests/test_utxo_crash_recovery hits it every run (4 of 4, 3 of 6).
         * Crying "the lookup is lying" there would be noise on a healthy
         * crash recovery. The reorg rollback and unapply paths take a block
         * that was FULLY applied, so every created output should still be
         * present and a skip there is the incident's shape. */
        c->skipped++;
        return;
    }
    /* copy the script BEFORE the del: get()'s pointer is only valid until
     * the next LSM call, and the remove-event needs the exact bytes */
    static u8 scbuf[10000];
    unsigned long scn = sl <= sizeof scbuf ? sl : 0;
    if (scn) memcpy(scbuf, sc, scn);
    long r = utxo_lsm_del(&g_utxo_lst, g_utxo_table, c->txid, out_index);
    if (r == -1) c->fatal = 1;
    else if (r == 1 && g_csi_rm && scn == sl)
        g_csi_rm(c->txid, out_index, v, (u64)hh, (u64)cb, scbuf, sl);
}

/* rollback_partial_apply(blockbuf, blocklen, upto_t_inclusive): reverse
 * whatever apply_block_inner already committed for transactions
 * 0..upto_t_inclusive of the block CURRENTLY being applied at g_apply_height,
 * after it failed partway through. Deliberately NOT utxo_live_unapply_block:
 * that function's pre-flight gate (utxo_live_can_unapply) REQUIRES the undo
 * file's record count to equal the WHOLE block's declared input count --
 * exactly the mismatch a partial apply always produces, so it would refuse
 * every single time. This is the same restore-then-delete two-step (see the
 * STAGE B header comment above for why the order matters -- a same-block
 * spend chain needs the earlier tx's output back before its own declared
 * output gets deleted), just over a prefix of the block's transactions
 * instead of the whole thing, and reusing the disconnect path's own
 * undo_restore_cb / del_created_on_output callbacks unchanged.
 *
 * Both steps tolerate "never actually got that far": undo_replay only
 * restores whatever records this partial attempt genuinely wrote (a
 * verify-failure never reaches live_on_input, so no record exists for the
 * failing tx), and deleting a never-created output returns "already
 * absent" (0), not an error -- the same tolerance del_created_on_output
 * already relies on for the real disconnect path. */
/* rollback_unapplied_block(blockbuf, blocklen, h): reverse a GHOST
 * application of block h -- one that ran (partially or fully) in a previous
 * process without its checkpoint landing, leaving undo_<h>.dat behind. The
 * same restore-then-delete two-step as the disconnect path, with the
 * torn-tail-tolerant reader (a kill mid-undo-append leaves a torn record
 * whose delete never ran -- see utxo_live_recover_partial_block's header).
 * Discards the undo file on success so a fresh apply starts clean.
 * Returns 1 rolled back / 0 failed (undo file left in place). */
static int rollback_unapplied_block(const u8* blockbuf, u64 blocklen, long h){
    /* STO-A: the undo this reversal reads may be a dead process's page cache
     * only; the restores it queues must not reach the disk before it does */
    undo_mark_dirty_heights(h, h); pfx_note(h, h);
    if (live_durable_prefix() != 0) return 0;
    long saved_apply = g_apply_height;
    g_apply_height = h;
    int saved = g_undo_enabled;
    g_undo_enabled = 0;

    int fatal = 0, torn = 0;
    long r = undo_replay_tolerant(h, undo_restore_cb, &fatal, &torn);
    del_created_ctx_t dc = { 0, 0, 0, 0 };
    int ok = walk_block_txs(blockbuf, blocklen, &dc, 0, del_created_on_output, &dc.txid, (u64)-1);

    g_undo_enabled = saved;
    g_apply_height = saved_apply;

    if (dc.skipped)   /* UTX-10 */
        fprintf(stderr, "[utxo_live] ghost-rollback h=%ld: %ld of %ld created outputs were already absent (expected -- the apply died partway through)\n",
                h, dc.skipped, dc.seen);
    if (r < 0 || fatal || !ok || dc.fatal) {
        fprintf(stderr, "[utxo_live] ghost-rollback FAILED at height %ld: restore r=%ld fatal=%d walk ok=%d del_fatal=%d -- state may be inconsistent\n",
                h, r, fatal, ok, dc.fatal);
        return 0;
    }
    undo_discard(h);
    fprintf(stderr, "[utxo_live] rolled back ghost application of block %ld (%ld prevout(s) restored%s) -- re-applying fresh\n",
            h, r, torn ? ", torn trailing undo record ignored" : "");
    return 1;
}

static void rollback_partial_apply(const u8* blockbuf, u64 blocklen, u64 upto_t_inclusive){
    long height = g_apply_height;
    int saved = g_undo_enabled;
    g_undo_enabled = 0;

    int fatal = 0;
    long r = undo_replay(height, undo_restore_cb, &fatal);
    if (r < 0 || fatal)
        fprintf(stderr, "[utxo_live] rollback h=%ld: undo replay failed (r=%ld fatal=%d) -- state may be inconsistent\n",
                height, r, fatal);

    del_created_ctx_t dc = { 0, 0, 0, 0 };
    int ok = walk_block_txs(blockbuf, blocklen, &dc, 0, del_created_on_output,
                            &dc.txid, upto_t_inclusive + 1);
    g_undo_enabled = saved;
    if (dc.skipped)   /* UTX-10 */
        fprintf(stderr, "[utxo_live] rollback h=%ld: %ld of %ld created outputs were ALREADY ABSENT and were not deleted -- if this is not a partial apply, the lookup is lying and the set may hold phantom coins\n",
                height, dc.skipped, dc.seen);
    if (!ok || dc.fatal)
        fprintf(stderr, "[utxo_live] rollback h=%ld: created-output removal failed (ok=%d fatal=%d) -- state may be inconsistent\n",
                height, ok, dc.fatal);

    undo_discard(height);
    fprintf(stderr, "[utxo_live] rolled back partial apply at h=%ld (tx 0..%lu)\n", height, (unsigned long)upto_t_inclusive);
}

/* utxo_live_recover_partial_block(store_buf) -> 1 rolled back a partial
 * block / 0 nothing to do / -1 could not (block unreadable; undo file left in
 * place so the next call tries again).
 *
 * Boot-time repair for a process that died between "block N's puts/dels hit
 * the WAL" and "checkpoint N persisted". Per-block WAL durability plus a
 * per-block checkpoint (2fd4a14) closed the OLD unbounded window, but the
 * two writes are still sequential, and a SIGKILL/OOM/power-loss between them
 * leaves the reloaded set one block ahead of utxo_applied_height.dat. The
 * 2fd4a14 comment's "re-applying is safe, duplicate puts/dels are non-error"
 * was true of the storage layer and is false now that Stage D verifies a
 * block BEFORE applying it: tx_verify resolves every prevout first, finds
 * N's already spent, and rejects N as "missing/already-spent UTXO". That is
 * exactly what production did at height 318148 on 2026-08-22 after systemd
 * SIGKILLed a worker that was ignoring SIGTERM (now also fixed -- see
 * shutdown_requested -- but kill -9 and power loss remain).
 *
 * Detection: live_on_input appends to undo_<N>.dat BEFORE each delete
 * (undo_capture_and_del), and that file is only ever discarded by a
 * completed rollback/unapply. So "undo_<applied+1>.dat exists" means block
 * applied+1 started applying and its checkpoint never landed -- regardless
 * of whether it got all the way through. Repair is the same restore-then-
 * delete two-step rollback_partial_apply uses in-process, over the WHOLE
 * block (a never-created output deletes as "already absent", which is fine),
 * then catch-up re-applies N from a clean pre-block state.
 *
 * Flush in the middle of N: mac_flush can fire inside any utxo_lsm_put, so
 * some of N's ops may already be in an immutable run while the rest are in
 * the WAL. The rollback still works because the LSM is newest-wins: the
 * restoring put (memtable) shadows the run's tombstone, and the deleting
 * tombstone (memtable) shadows the run's put. tests/test_utxo_crash_recovery.c
 * forces exactly that layout and checks the result key-by-key against a
 * never-crashed reference.
 *
 * Torn tail: a kill between undo_append_record's two write()s (or a power
 * loss mid-write) can leave a header with a short/missing script. That
 * record's delete never happened (append precedes delete), so treating the
 * torn tail as end-of-file is exactly right -- undo_replay_tolerant does
 * that; the strict undo_replay used by the reorg pre-flight is untouched.
 *
 * Same-machine SIGKILL needs no fsync here: write() data that returned is
 * visible to the next process via the page cache. */
long utxo_live_recover_partial_block(void* store_buf){
    g_bip30_store = store_buf;   /* for BIP30's BIP34-ancestor test; see bip30_enforced */

    /* MULTI-BLOCK (2026-08-25): the drift is one block only when every
     * checkpoint persisted -- but the persist can fail (disk full, ENOSPC)
     * and the reorg reconnect's checkpoint failure also used to continue, so
     * the ghost run can be several blocks deep. Production hit exactly this
     * at height 963915 on 2026-08-24: boot recovery healed applied+1, then
     * catch-up rejected the NEXT ghost. Find the whole contiguous ghost run
     * and roll it back DESCENDING (disconnect is LIFO: a later block's undo
     * restores prevouts an earlier ghost created; deleting the earlier
     * ghost's outputs must come after). */
    long lo = g_applied_height + 1;
    long hi = lo - 1;
    for (long h = lo; ; h++){
        if (!undo_exists(h)) break;          /* 2026-09-08: an index entry, not a file (undo_store.h) */
        hi = h;
    }
    if (hi < lo) return 0;
    /* STO-A: every ghost's undo durable before the first restore can reach
     * the WAL. A restore of block h re-creates a coin an earlier ghost made;
     * if that ghost's slot were lost after the restore landed, nothing would
     * delete the coin again. */
    undo_mark_dirty_heights(lo, hi); pfx_note(lo, hi);
    if (live_durable_prefix() != 0) return -1;

    static u8 blockbuf[8<<20];
    long rolled = 0;
    for (long h = hi; h >= lo; h--){
        long len = store_read_at(store_buf, (u64)h, blockbuf, sizeof blockbuf);
        if (len < 81) {
            fprintf(stderr, "[utxo_live] RECOVERY: undo data for %ld exists (block %ld began applying before the last checkpoint) but block %ld is unreadable (len=%ld) -- cannot roll back, leaving it for retry\n",
                    h, h, h, len);
            return -1;
        }
        if (!rollback_unapplied_block(blockbuf, (u64)len, h)) {
            fprintf(stderr, "[utxo_live] RECOVERY FAILED at height %ld -- state may be inconsistent\n", h);
            return -1;
        }
        rolled++;
    }
    fprintf(stderr, "[utxo_live] RECOVERY: rolled back %ld ghost block(s) [%ld..%ld] (previous process died after their spends were durable but before their checkpoints); catch-up will re-apply them\n",
            rolled, lo, hi);
    return 1;
}
/* Boot hook (daemon/main.c): run the ghost-run repair BEFORE anything reads
 * the set as truth. The coinstats index adopts its persisted state at the
 * checkpoint height, or seeds itself from a walk -- both must see the
 * repaired set, and the rollback's own restore/delete callbacks notify the
 * index, which is right only if the index has not yet loaded. Catch-up used
 * to do this on its first call, after the index had already looked; with
 * batched checkpoints (below) a ghost run after a crash is the common case,
 * not a rarity. Idempotent; catch-up keeps its own check as the fallback. */
long utxo_live_recover_at_boot(void* store_buf){
    if (g_recovery_checked) return g_recovery_result;
    g_recovery_checked = 1;

    /* ---------------------------------------------------------------- STO-1
     * The applied height must never be AHEAD of the archive tip.
     *
     * reorg_execute unapplies heights tip..fork+1 one at a time -- each
     * utxo_live_unapply_block is durable immediately through the WAL -- but
     * rewrites the persisted applied height only AFTER the whole loop, in
     * utxo_live_rewind_to. Nothing marks "disconnect in progress". A crash
     * between archive_truncate_safe and utxo_live_rewind_to therefore leaves
     * index tip = fork while applied = the old tip T.
     *
     * utxo_live_catchup's guard is `tip <= g_applied_height`, which conflates
     * "caught up" with "applied is ahead of the archive" and returns 0 for
     * both. The node then appends the new branch's blocks and NEVER APPLIES
     * ANY OF THEM: permanent divergence, and the audit's own note is that it
     * happens "with no log line".
     *
     * Detecting it HERE rather than in catchup is deliberate. Mid-reorg,
     * tip < applied is a legitimate transient -- archive_truncate_safe lowers
     * the tip before utxo_live_rewind_to lowers applied -- so a check in
     * catchup could fire spuriously and invent a new way to stop a healthy
     * node. At boot no reorg can be in flight, so the condition is
     * unambiguous.
     *
     * This guard is not the STO-1 fix; it turns the silent half into a loud,
     * fail-closed halt. The fix is the per-block ordering the audit asked
     * for, in reorg_execute (reorg.c, "CLAIM h-1 BEFORE doing the work",
     * 355c37e): persist_applied_height(h-1) -> unapply(h) -> undo_discard(h),
     * with an idempotent replay over the retained undo file, and the WAL on
     * disk before each discard (the STO-B hook). tests/test_reorg_crash_ordering
     * builds the crash states by hand; tests/test_sto1_crash reaches them
     * with a real SIGKILL and a power loss at each step (2026-10-24). This
     * stays as the boot-time check for any other way to get here. */
    {
        long tip = *(int*)((char*)store_buf + 24);
        if (tip >= 0 && g_applied_height > tip){
            fprintf(stderr,
                "[utxo_live] FATAL: applied height %ld is AHEAD of the archive tip %ld.\n"
                "[utxo_live]   This is the signature of a crash during a reorg, between the\n"
                "[utxo_live]   archive truncation and the applied-height rewind (audit STO-1).\n"
                "[utxo_live]   Continuing would append the new branch and apply none of it,\n"
                "[utxo_live]   diverging permanently and silently. Refusing to start.\n"
                "[utxo_live]   Recover with: reindex-chainstate (rebuilds the set from the\n"
                "[utxo_live]   archive), or restore the datadir from a snapshot.\n",
                g_applied_height, tip);
            g_halted = 1;
            g_recovery_result = -1;
            return -1;
        }
    }

    g_recovery_result = utxo_live_recover_partial_block(store_buf);
    return g_recovery_result;
}

/* utxo_live_unapply_block(buf, len, height) -> 1 clean / 0 failed.
 * Caller MUST have run utxo_live_can_unapply over the whole range first --
 * see the reorg driver, which pre-flights every height it intends to
 * disconnect BEFORE it mutates anything. */
int utxo_live_unapply_block(const void* blockbuf, u64 blocklen, long height){
    /* Undo capture must be OFF for the duration: the puts/dels below are the
     * reversal of a block's effects, not the application of one, and letting
     * them write undo records would corrupt the file for the height being
     * unapplied. */
    int saved = g_undo_enabled;
    g_undo_enabled = 0;

    int fatal = 0;
    long r = undo_replay(height, undo_restore_cb, &fatal);
    if (r < 0 || fatal){
        fprintf(stderr, "[utxo_live] unapply height %ld: undo replay failed (r=%ld fatal=%d)\n", height, r, fatal);
        g_undo_enabled = saved;
        return 0;
    }

    del_created_ctx_t dc = { 0, 0, 0, 0 };
    int ok = walk_block_txs((const u8*)blockbuf, blocklen, &dc, 0,
                            del_created_on_output, &dc.txid, (u64)-1);
    g_undo_enabled = saved;
    if (dc.skipped)   /* UTX-10 */
        fprintf(stderr, "[utxo_live] unapply h=%ld: %ld of %ld created outputs were ALREADY ABSENT and were not deleted -- if this is not a partial apply, the lookup is lying and the set may hold phantom coins\n",
                height, dc.skipped, dc.seen);
    if (!ok || dc.fatal){
        fprintf(stderr, "[utxo_live] unapply height %ld: created-output removal failed (ok=%d fatal=%d)\n", height, ok, dc.fatal);
        return 0;
    }
    /* This height is no longer on our chain -- drop its undo file so a block
     * later reconnected at the same height starts clean (undo_append_record
     * opens O_APPEND). */
    undo_discard(height);
    return 1;
}

/* Public apply entry for the reorg RECONNECT path: identical to what
 * catch-up does per block, including undo capture, so a reconnected block is
 * itself disconnectable afterwards. */
int utxo_live_apply_block(const void* blockbuf, u64 blocklen, long height){
    return apply_block_at((const u8*)blockbuf, blocklen, height);
}

/* Rewind the persisted applied-height counter after a disconnect, so a
 * subsequent utxo_live_catchup re-applies from the new fork tip rather than
 * believing heights that no longer exist are already applied. */
int utxo_live_rewind_to(long height){
    g_applied_height = height;
    return persist_applied_height(height);
}

void utxo_live_set_undo_enabled(int on){ g_undo_enabled = on; }

/* TEST-ONLY: drive one raw block through the full production apply path
 * (parse -> witness commitment -> tx_verify_block_connect_all on the real
 * verify-pool threads -> UTXO mutation) against whatever the LSM currently
 * holds. Used by tests/test_block_481827_pool_stack.c to reproduce the
 * 481827 verify-pool stack overflow (incident #13) and prove the fix. Not
 * called from any production path. */
int utxo_live_test_apply_block(const unsigned char* blk, unsigned long len, long height){
    return apply_block_at(blk, (u64)len, height);
}
/* TEST-ONLY: seed one prevout into the live LSM so a real historical block
 * can be applied against a synthetic UTXO view. */
int utxo_live_test_seed(const unsigned char txid[32], unsigned int index, unsigned long long value,
                        const unsigned char* spk, unsigned int spklen){
    return (int)utxo_lsm_put(&g_utxo_lst, g_utxo_table, txid, index, value, 0, 0, spk, spklen);
}
/* TEST-ONLY: the BIP30 enforcement gate, so its height/hash arithmetic can be
 * asserted directly instead of inferred from whether a block was rejected.
 * Returns 1 = enforce, 0 = skip. NOTE: with no store handle cached (which is
 * the case unless utxo_live_catchup ran) the BIP34-ancestor arm cannot be
 * resolved and the gate deliberately answers ENFORCE -- see bip30_enforced. */
int utxo_live_test_bip30_enforced(long height, const unsigned char hash32[32]){
    return bip30_enforced(height, hash32);
}
/* TEST-ONLY: 1 if the LAST apply_block failed the BIP30 check specifically.
 * Reading clears it. */
int utxo_live_test_took_bip30_reject(void){
    int v = g_bip30_rejected; g_bip30_rejected = 0; return v;
}


/* utxo_live_init(dir): open-or-init the live LSM UTXO instance in the
 * current directory (callers have already chdir'd to the daemon's data
 * dir, matching every other store in this codebase -- `dir` is only used
 * for the log line). Returns 1 on success, 0 on failure. */
/* Stored tip height straight off index.dat's size. Each index record is 48
 * bytes (the same layout anchor_locator/locator_build read positionally), so
 * the record count is the height count. Read this way rather than from a
 * store_buf because utxo_live_init deliberately takes no store handle -- and
 * we only need it to pick a memtable size. -1 when there is no usable index. */
static long utxo_live_index_tip(void){
    struct stat sb;
    if (stat("index.dat", &sb) != 0) return -1;
    if (sb.st_size < 48) return -1;
    return (long)(sb.st_size / 48) - 1;
}

/* Set while the memtable is bulk-sized, until catch-up downshifts it. */
static int g_bulk_mode = 0;

/* How many runs the manifest may hold before a compaction merges them.
 *
 * Until 2026-08-31 this was the UTXO_LIVE_COMPACT_THRESHOLD macro, and
 * bmc.utxocompactthreshold -- parsed by node_config.c and printed at every boot
 * as "compact_at=N" -- was never read by anything. An option that is accepted,
 * printed and inert is the exact failure this codebase has shipped repeatedly;
 * it is wired now.
 *
 * BULK MODE COMPACTS LESS OFTEN, by a factor of four. When this was written
 * a compaction rewrote the ENTIRE live set (one big run; the merge folded the
 * new ones into it), through three read syscalls and several write syscalls
 * per record -- about 50 MB/s whatever the disk. Measured on signet mid
 * catch-up: 15 compactions an hour, ~105 s each, 44% of wall-clock spent
 * rewriting a 5 GB set instead of applying blocks. Since 79d4c9c the merge is
 * leveled (compact_pick_now: only the newest tier, the base once the young
 * tier reaches a quarter of it -- tests/test_utxo_tiered_compact measures
 * 6.5x the set written over a growing set against 27x for all-runs-to-one),
 * so the x4 buys less than it did; it stays because every run carries a
 * Bloom filter, so a lookup that misses costs one filter probe per extra
 * run, and while far behind that is far cheaper than any rewrite. Steady
 * state is unchanged. */
/* Test hook: g_bulk_mode is decided from the store at init, which a unit test
 * of the threshold arithmetic has no business setting up. */
static int g_test_force_sizing = -1;   /* tests: -1 decide as production does, 0 steady-state, 1 bulk (2026-09-09: a fresh datadir is bulk now, and a test that needs the small memtable says so) */
void utxo_live_test_force_sizing(int mode){ g_test_force_sizing = mode; }
void* utxo_live_test_table(void){ return g_utxo_table; }   /* test seam (B11, 2026-10-07): the live memtable, for tests/test_utxo_memtable_anon */
void utxo_live_test_set_bulk_mode(int on){ g_bulk_mode = on; }
int  utxo_live_is_bulk(void){ return g_bulk_mode; }   /* 2026-09-09: for tests and the boot line */
/* Read side (daemon/main.c decides whether the coinstats index seeds at boot
 * or defers to the caught-up hook above). */
int utxo_live_bulk_mode(void){ return g_bulk_mode; }

long utxo_live_compact_threshold(void){
    long t = g_cfg.utxo_compact_threshold > 0 ? g_cfg.utxo_compact_threshold
                                              : UTXO_LIVE_COMPACT_THRESHOLD;
    if (g_bulk_mode) t *= 4;
    if (t > 64) t = 64;   /* COMPACT_MAX_RUNS: a merge folds at most 64 runs */
    if (t < 2) t = 2;
    return t;
}

/* tx_verify.c's own parallel-verify dispatch: it must not fork() workers
 * while THIS process's memtable (and therefore its RSS) is bulk-sized and
 * still growing, since fork()'s copy-on-write cost scales with the parent's
 * resident size -- see txv_set_bulk_mode's own comment for the production
 * symptom that led to this. */
extern void txv_set_bulk_mode(int on);

int utxo_live_init(const char* dir){
    /* 2026-09-08: an upgraded node folds its per-height undo files into the
     * packed store once, so its recent history (and reorg depth) survives */
    if (g_undo_enabled){ long mig = undo_migrate_legacy(); if (mig > 0) fprintf(stderr, "[utxo_live] undo: migrated %ld legacy undo_<h>.dat file(s) into the rev store\n", mig); }
    utxo_live_resolve_assumevalid();
    g_recovery_checked = 0;
    g_test_input_count = 0;
    /* Pick the memtable size from how far behind we actually are. */
    long boot_applied = read_applied_height();
    long boot_tip     = utxo_live_index_tip();
    long boot_gap     = (boot_tip >= 0) ? (boot_tip - boot_applied) : 0;
    /* 2026-09-09: an empty set is initial block download -- a fresh datadir
     * boots with gap 1 and used to take the 64 MB steady-state memtable for
     * the whole chain while the dbcache-sized bulk memtable sat unused
     * (utxo_live_sizing.h; run 19: 300 ms a block at 700,000) */
    g_bulk_mode = g_test_force_sizing >= 0 ? g_test_force_sizing : utxo_live_pick_bulk(boot_applied, boot_tip, g_cfg.utxo_bulk_gap_blocks);

    /* ...and ALSO go bulk when the WAL tail we are about to replay is large,
     * regardless of how few blocks remain.
     *
     * The block gap alone answers "how much work is LEFT", not "how much work
     * is about to be REPLAYED", and reload replays the whole current WAL
     * generation before applying anything. Those diverge exactly once: right
     * after a long catch-up finishes, when the gap collapses to ~0 while the
     * WAL is at its largest. That is the one moment the old heuristic picked
     * the SMALL memtable for the BIGGEST replay.
     *
     * Measured 2026-08-23: the 963,000-block replay left a 1.83 GB tail; the
     * next restart had gap=750, chose 2^16 slots, filled the table, and
     * ground to a halt (LOG.md incident #32). Sizing from the tail turns that
     * restart into a normal one.
     *
     * The threshold is deliberately generous -- a WAL big enough to matter is
     * orders of magnitude past this -- and bulk sizing costs address space,
     * not resident memory, so over-selecting it is cheap and under-selecting
     * it is what wedges a restart. */
    {
        unsigned long long tail = utxo_wal_tail_bytes();
        if (!g_bulk_mode && tail >= UTXO_LIVE_BULK_WAL_BYTES) {
            fprintf(stderr, "[utxo_live] WAL tail is %lluMB -- bulk-sizing the memtable despite gap=%ld (see incident #32)\n",
                    tail >> 20, boot_gap);
            g_bulk_mode = 1;
        }
    }
    /* ...and ALSO when the STORE'S SHAPE says every lookup will be expensive:
     * the runs at or past the compaction threshold, or their bytes past the
     * run budget (issue #294: gap 3,345, WAL 0.25 GB, 17 runs of 42 GB --
     * both rules above stood down, the load ground for 25 minutes in
     * silence). The manifest is not loaded yet at this point; the run files
     * are on disk and named utxo_run_%06u.dat, so the directory is scanned.
     * Whatever the verdict, the shape is said out loud before the load, so a
     * long load has its reason in the log (utxo_lsm_reload is a WAL replay
     * against these runs and logs nothing while it runs). */
    {
        long runs = 0; unsigned long long run_bytes = 0;
        DIR* d = opendir(".");
        if (d){
            struct dirent* de;
            while ((de = readdir(d)) != NULL){
                unsigned no; char tail = 0;
                if (sscanf(de->d_name, "utxo_run_%6u.dat%c", &no, &tail) == 1){
                    struct stat rb; if (stat(de->d_name, &rb) == 0){ runs++; run_bytes += (unsigned long long)rb.st_size; }
                }
            }
            closedir(d);
        }
        unsigned long long budget = utxo_live_run_budget();
        if (runs > 0)
            fprintf(stderr, "[utxo_live] store shape: %ld run file(s), %.1f GB (compaction threshold %ld, run budget %.1f GB) -- a lookup probes up to %ld runs\n",
                    runs, (double)run_bytes / 1e9, utxo_live_compact_threshold(), (double)budget / 1e9, runs);
        if (!g_bulk_mode && utxo_live_pick_bulk_shape(runs, run_bytes, utxo_live_compact_threshold(), budget)){
            fprintf(stderr, "[utxo_live] the store is bulk-shaped -- bulk-sizing the memtable despite gap=%ld (issue #294)\n", boot_gap);
            g_bulk_mode = 1;
        }
    }
    txv_set_bulk_mode(g_bulk_mode);

    /* plan M2: with the async flush the dbcache holds two memtable-shaped
     * buffers, the live one and the frozen copy (utxo_live_sizing.h) */
    { unsigned long bmb; utxo_live_bulk_split(g_cfg.utxo_bulk_slots_log2, (unsigned long)g_cfg.utxo_bulk_blob_mb, g_cfg.async_flush, &g_bulk_slots_log2, &bmb); g_bulk_blob_mb = bmb; }
    unsigned long slots = g_bulk_mode ? (1UL << g_bulk_slots_log2)
                                      : (1UL << UTXO_LIVE_SLOTS_LOG2);
    u64 blob_cap = g_bulk_mode ? ((u64)g_bulk_blob_mb << 20) : UTXO_LIVE_BLOB_BYTES;
    fprintf(stderr, "[utxo_live] sizing: %s (applied=%ld tip=%ld gap=%ld) slots=2^%d blob=%lluMB compact_at=%ld%s\n",
            g_bulk_mode ? "BULK -- far behind, batch-sized memtable" : "steady-state",
            boot_applied, boot_tip, boot_gap,
            g_bulk_mode ? g_bulk_slots_log2 : UTXO_LIVE_SLOTS_LOG2,
            (unsigned long long)(blob_cap >> 20), utxo_live_compact_threshold(),
            g_bulk_mode && g_cfg.async_flush ? " (half the dbcache: the flush writer's frozen copy takes the other half)" : "");
    u64 fill_threshold = (u64)slots * 3 / 4;
    u64 op_threshold    = (u64)slots * 2;
    u64 tomb_cap         = op_threshold;
    u64 desc_cap         = (u64)slots * 3; /* >= fill_threshold+tomb_cap, with margin */
    u64 scratch_cap       = desc_cap*128 + BLOOM_MAX_BYTES + SCRIPT_MAX_BYTES;
    u64 manifest_cap       = UTXO_LIVE_MANIFEST_CAP;

    long ustruct = utxo_struct_size(slots);
    { extern void lsm_mm_set_reads(int); lsm_mm_set_reads(g_cfg.lsm_reads_pread); }   /* bmc.lsmreads (2026-10-11): records by pread, the run files out of the PSS */
    { extern void lsm_mm_set_max_mapped_mb(unsigned long) __attribute__((weak));
      if (lsm_mm_set_max_mapped_mb) lsm_mm_set_max_mapped_mb(g_cfg.lsm_max_map_mb); }
    { extern void undo_set_compact(int) __attribute__((weak));
      if (undo_set_compact) undo_set_compact(g_cfg.compact_undo); }
    if (g_cfg.consensus_engine != 0){
        extern int ks_init(int, const char*, const char*, const char*, int) __attribute__((weak));
        if (!ks_init || !ks_init(g_cfg.consensus_engine,
                                 g_cfg.kernel_lib[0] ? g_cfg.kernel_lib : NULL,
                                 g_cfg.chain[0] ? g_cfg.chain : "main",
                                 ".", g_cfg.kernel_halt)){
            fprintf(stderr, "[utxo_live] FATAL: consensus-engine init failed (mode=%d)\n", g_cfg.consensus_engine);
            return 0;
        }
    }
    if (g_cfg.memtable_anon){                       /* B11: anonymous table and blob, the files kept (see mmap_anon_kept_file) */
        g_utxo_table = mmap_anon_kept_file("utxo_lsm_table.map", (u64)ustruct, 1);
    } else {
        g_utxo_table = mmap_file("utxo_lsm_table.map", (u64)ustruct);
    }
    void* blob = g_cfg.memtable_anon ? mmap_anon_kept_file("utxo_lsm_blob.map", blob_cap, 0)
                                     : mmap_file("utxo_lsm_blob.map", blob_cap);
    if (!g_utxo_table || !blob) { fprintf(stderr, "[utxo_live] mmap alloc failed\n"); return 0; }
    g_mt_table_bytes = (u64)ustruct;
    utxo_init(g_utxo_table, slots, blob, blob_cap);
    if (g_cfg.memtable_anon){                       /* M1 names for the anonymous parts (the header page is the file's) */
        benchlog_mem_name_region((char*)g_utxo_table + 4096, (size_t)ustruct - 4096, "utxo-memtable-table");
        benchlog_mem_name_region(blob, (size_t)blob_cap, "utxo-memtable-blob");
    }

    void* tomb_buf = malloc(tomb_cap*36);
    void* manifest_buf = malloc(manifest_cap*16); /* [gen:8][run_no:8] per entry */
    void* scratch_buf = malloc(scratch_cap);
    if (!tomb_buf || !manifest_buf || !scratch_buf) {
        fprintf(stderr, "[utxo_live] malloc failed (tomb=%p manifest=%p scratch=%p)\n", tomb_buf, manifest_buf, scratch_buf);
        return 0;
    }
    memset(&g_utxo_lst, 0, sizeof g_utxo_lst);
    g_utxo_lst.op_threshold = op_threshold;
    g_utxo_lst.fill_threshold = fill_threshold;
    g_utxo_lst.tomb_buf = tomb_buf; g_utxo_lst.tomb_cap = tomb_cap;
    g_utxo_lst.manifest_buf = manifest_buf; g_utxo_lst.manifest_cap = manifest_cap;
    g_utxo_lst.scratch_buf = scratch_buf; g_utxo_lst.scratch_cap = scratch_cap;
    utxo_lsm_set_flush_hook(compact_flush_hook);   /* see "compaction in the background" */
    utxo_store_set_predrain_hook(live_durable_prefix);   /* STO-A/STO-C */
    undo_set_discard_hook(live_before_discard);          /* STO-B */
    g_pfx_dirty = 0; g_pfx_lo = 1; g_pfx_hi = 0;
    /* the WAL buffer now holds many blocks between drains: a child of this
     * process (a flush writer, a compaction, a reader) must never land it */
    { static int atfork_set = 0; if (!atfork_set && pthread_atfork(0, 0, utxo_store_forget_buffer) == 0) atfork_set = 1; }
    /* plan B3: the frozen copy (the applier's half of a flush copies into it)
     * and the spare tombstone list. Anonymous and private: the writer is a
     * forked child that reads it, nobody else maps it. Untouched until the
     * first freeze (NORESERVE; the header's blob pointer and cap are all
     * the freeze keeps of it). */
    g_fz_table = 0; g_fz_enabled = 0;
    if (g_cfg.async_flush){
        void* fzt  = mmap(0, (size_t)ustruct, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        void* fzb  = mmap(0, (size_t)blob_cap, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        void* tomb2 = malloc(tomb_cap * 36);
        if (fzt == MAP_FAILED || fzb == MAP_FAILED || !tomb2){
            fprintf(stderr, "[utxo_live] WARNING: no memory for the frozen memtable copy -- the flush runs inline (bmc.asyncflush=0 behaviour)\n");
            if (fzt != MAP_FAILED) munmap(fzt, (size_t)ustruct);
            if (fzb != MAP_FAILED) munmap(fzb, (size_t)blob_cap);
            free(tomb2);
        } else {
#ifdef MADV_HUGEPAGE
            madvise(fzt, (size_t)ustruct, MADV_HUGEPAGE); madvise(fzb, (size_t)blob_cap, MADV_HUGEPAGE);
#endif
            ((u64*)fzt)[2] = (u64)(uintptr_t)fzb; ((u64*)fzt)[3] = blob_cap;   /* +16 blob, +24 blob_cap: what the freeze keeps */
            g_fz_table = fzt;
            g_fz_table_bytes = (u64)ustruct;
            g_utxo_lst.fz_u = fzt; g_utxo_lst.fz_tomb_buf = tomb2;
            /* M1: named for maps/smaps and the [mem] line (the writer's copy
             * of the table and blob prefix; virtual until the first freeze) */
            benchlog_mem_name_region(fzt, (size_t)ustruct, "utxo-frozen-table");
            benchlog_mem_name_region(fzb, (size_t)blob_cap, "utxo-frozen-blob");
            benchlog_mem_name_region(tomb2, tomb_cap * 36, "utxo-frozen-tombstones");
        }
    }

    /* Prior state can exist WITHOUT a manifest: utxo_manifest.dat is only
     * ever created at the first flush, but puts/dels before that point are
     * already WAL-durable in utxo.dat (bitcoin_utxo_store.asm's log file,
     * reused as the LSM's per-generation WAL). Checking manifest existence
     * alone would miss that WAL and silently start fresh -- confirmed via a
     * standalone smoke test (init, apply <1 flush-threshold worth of puts,
     * close, re-init: count came back 0 instead of the pre-close value,
     * exactly this bug) before this check was fixed to also look at
     * utxo.dat directly. */
    struct stat sb;
    int has_wal = (stat("utxo.dat", &sb) == 0 && sb.st_size > 0);
    int has_manifest = (stat("utxo_manifest.dat", &sb) == 0);
#ifdef __APPLE__
    /* bmc_osx: the twin's lookup fallback re-reads the FULL bloom of every
     * candidate run per point lookup (4MB on a 4.5M-record run) -- the
     * catch-up apply crawled at 1-30 blk/s once runs existed. The mm fast
     * path (utxo_lsm_mm.c) caches mapped runs and is documented
     * "single-threaded byte-correct" on macOS; its unpinned failure mode is
     * CONCURRENT gets (8 threads), and this worker's LSM access is
     * single-threaded (apply loop, txoq hook at block boundaries, recount
     * -- one thread; serve children only read via their own reload).
     * Enable it here; BMC_LSM_MMAP=0 still forces the fallback off for
     * diffing (mm_enabled honours the env on first use). */
    { const char *mmenv = getenv("BMC_LSM_MMAP");
      if (!mmenv || mmenv[0] != '0') { extern void lsm_mm_set_enabled(int); lsm_mm_set_enabled(1); } }
#endif
    int have_prior_state = has_wal || has_manifest;
    /* utxo_lsm_init(lst) -> 1 ok / -1 err, but utxo_lsm_reload(lst,u) ->
     * REPLAYED RECORD COUNT / -1 err (not literally 1) -- different
     * contracts, so they need different success checks. */
    /* Statements, not a comma expression: `(flag = 1, reload(), flag = 0)`
     * has the value of its LAST operand, so from TXOQ-1 (2026-09-05) until
     * 2026-10-23 r was 0 on every reload and the UTX-2 and UTX-6 checks
     * below never saw a failure (tests/test_sto_crash UTX-2, UTX-6). */
    long r;
    if (have_prior_state){
        g_utxo_in_reload = 1;
        r = utxo_lsm_reload(&g_utxo_lst, g_utxo_table);
        g_utxo_in_reload = 0;
    } else {
        r = utxo_lsm_init(&g_utxo_lst);
    }
    /* UTX-2 (audit 2026-09-03): ANY negative reload is fatal, not just -1.
     *
     * utxo_store_reload returns -2 when the WAL replay hits utxo_put == 2 --
     * the memtable is full -- and it stops there, holding only the records up
     * to the fill point. utxo_lsm_reload propagates that -2 unchanged. This
     * check tested `r != -1`, so -2 counted as SUCCESS and was then logged as
     * a plausible "live=N".
     *
     * What followed made the loss permanent rather than merely wrong. The
     * memtable is at or above fill_threshold, so the very next utxo_lsm_put
     * -- the first block's coinbase, or a ghost-rollback restore -- runs
     * mac_flush immediately, which writes the TRUNCATED memtable to a run,
     * publishes the manifest, and ftruncates the WAL. Every record past the
     * fill point is then gone from the only place it existed, and later
     * blocks spending those outputs are rejected as "missing UTXO" forever:
     * classified as a consensus reject, retried from the checkpoint, never
     * halted. The audit reproduced it -- 300 WAL records into a 64-slot
     * table returned -2 with a count of 64.
     *
     * The window is real: a bulk catch-up killed mid-flight leaves a large
     * WAL that a steady-state-sized boot cannot hold. Refusing to start is
     * the only safe answer, so the message names the two ways out rather than
     * leaving an operator to guess. */
    int ok = have_prior_state ? (r >= 0) : (r == 1);
    if (ok && utxo_store_logoff_healed){
        fprintf(stderr, "[utxo_live] WARNING: utxo.dat ended %llu byte(s) below utxo.idx's log_off (a WAL length lost to a crash, STO-E): "
                        "extended to log_off so new records land where the replay reads them\n", utxo_store_logoff_healed);
        utxo_store_logoff_healed = 0;
    }
    if (!ok) {
        fprintf(stderr, "[utxo_live] utxo_lsm_%s failed (r=%ld)\n",
                have_prior_state ? "reload" : "init", r);
        /* A store that exists and will not reload (UTX-2's full memtable,
         * UTX-6's unreadable manifest, any other reload error) fails HALTED,
         * as a missing run does below: the untracked mode a failed init
         * otherwise leaves would advertise the stored tip, blocks this node
         * never connected. A fresh store that fails to init has no set to
         * protect and keeps the untracked mode. */
        if (have_prior_state){
            g_applied_height = read_applied_height();
            g_halted = 1;
        }
        if (have_prior_state && r == -2)
            fprintf(stderr,
                "[utxo_live] FATAL: the WAL tail does not fit this memtable "
                "(utxo_store_reload hit a full table and stopped).\n"
                "[utxo_live]   Starting anyway would flush the TRUNCATED set "
                "and ftruncate the WAL, losing every record past the fill "
                "point permanently.\n"
                "[utxo_live]   Fix: re-run with bulk sizing so the whole tail "
                "fits, or drain the tail first with daemon/flush_wal_tail.\n");
        /* UTX-6 (audit 2026-09-03): -1 with a manifest present is now also
         * reachable for a reason an operator can actually fix, so name it.
         * The reload used to treat an unreadable or over-capacity manifest as
         * "no runs" and return success; it now fails. The most likely cause
         * by far is a capacity mismatch -- build_utxo and the migration tool
         * size manifest_cap at 8192 and the read-only tools at 4096, while
         * the daemon uses UTXO_LIVE_MANIFEST_CAP -- so a store seeded in bulk
         * can carry more runs than the daemon will accept. That used to boot
         * "successfully" with an empty run set and then sweep every real run
         * as an orphan on the boot after next. */
        if (have_prior_state && r == -1 && has_manifest)
            fprintf(stderr,
                "[utxo_live] FATAL: %s exists but could not be read into a "
                "%u-entry manifest (bad magic, truncated, unreadable, or more "
                "runs than this build accepts).\n"
                "[utxo_live]   Starting anyway would treat the store as having "
                "NO runs, publish a manifest naming only the new one, and let "
                "the next boot sweep every real run away.\n"
                "[utxo_live]   Fix: if the store was seeded by build_utxo or "
                "the migration tool, compact it with those tools (they size "
                "manifest_cap at 8192) until it holds at most %u runs.\n",
                "utxo_manifest.dat", (unsigned)UTXO_LIVE_MANIFEST_CAP,
                (unsigned)UTXO_LIVE_MANIFEST_CAP);
        return 0;
    }
    /* A manifest that names a run file which is not there (deleted, or a
     * create lost to a power cut on a file system without the STO-W
     * directory fsync) reloads fine: the runs are opened by name on lookup.
     * Booting on it would answer every lookup that reaches that run with an
     * error, and the next compaction or flush would publish a manifest that
     * drops it. Core refuses to start on a damaged coins database; so does
     * this. HALTED, not merely failed: a failed init alone is the untracked
     * mode, whose public tip is the stored tip (utxo_live_public_tip), so
     * the node would advertise blocks it never connected. Halted keeps the
     * public and RPC tips at the persisted applied height and nothing is
     * applied (main gates the catch-up on a successful init). */
    { long mr = manifest_missing_run();
      if (mr >= 0){
          g_applied_height = read_applied_height();
          g_halted = 1;
          fprintf(stderr,
              "[utxo_live] FATAL: utxo_manifest.dat names utxo_run_%06u.dat, which is not in %s "
              "(%lu run(s) named). The coin set is incomplete. Refusing to start.\n"
              "[utxo_live]   Fix: restore the run file from a backup, or rebuild the chainstate "
              "(-reindex-chainstate).\n",
              (unsigned)mr, dir, (unsigned long)g_utxo_lst.manifest_n);
          return 0;
      } }
    if (g_fz_table){
        /* plan B3: from here a threshold crossing freezes and forks instead
         * of flushing inline. The unretired generations start at the
         * checkpoint offset the reload restored (0 on a fresh store). */
        g_wal_live_start = g_utxo_lst.ckpt_log_off;
        utxo_lsm_fz_enable(1);
        utxo_lsm_set_freeze_hook(fz_hook);
        g_fz_enabled = 1;
        fprintf(stderr, "[utxo_live] flush: async (a forked writer per generation; the applier pays the copy) -- unretired WAL from byte %llu\n",
                (unsigned long long)g_wal_live_start);
    }

    /* A reloaded manifest can already be at or near UTXO_LIVE_MANIFEST_CAP --
     * e.g. a batch-scale seed (build_utxo.c, much larger manifest_cap) can
     * leave exactly this many runs behind at its checkpoint, with zero
     * headroom left for the live daemon's own first flush. mac_flush's own
     * manifest-capacity guard (bitcoin_utxo_lsm.asm, right before any
     * sort/bloom/run-file work) refuses to add a run once manifest_n >=
     * manifest_cap, so utxo_lsm_put/del would return -1 (fatal, per
     * live_on_output/live_on_input) on literally the first op that crosses
     * op_threshold/fill_threshold -- and utxo_live_catchup only calls
     * utxo_lsm_compact() AFTER a successful (applied>0) batch, so a
     * catch-up call that fails on its very first block never gets a chance
     * to shrink the manifest on its own: full manifest -> fatal flush ->
     * catch-up aborts before any block succeeds -> compact() never runs ->
     * manifest stays full forever. Break that deadlock here, once, before
     * any block is applied: proactively compact down while there's still
     * more than one run to merge and we're above the same threshold normal
     * steady-state catch-up uses (UTXO_LIVE_COMPACT_THRESHOLD). Bounded by
     * manifest_cap iterations so a compact() that stops making progress
     * (e.g. every remaining run already merged) can't spin forever. */
    for (unsigned long guard = 0; g_utxo_lst.manifest_n >= 2 && guard < UTXO_LIVE_MANIFEST_CAP; guard++) {
        /* count threshold OR byte budget (2026-09-01): compact_pick_now applies both */
        u64 before = g_utxo_lst.manifest_n;
        long lo = 0; int ob = 0; long k = compact_pick_now(&lo, &ob);
        if (k == 0) break;
        long cr = utxo_lsm_compact_range(&g_utxo_lst, (unsigned long)lo, (unsigned long)k);
        lsm_mm_invalidate_all();                 /* ST2-9: as after every inline compaction */
        fprintf(stderr, "[utxo_live] init: pre-catchup compact manifest_n=%lu -> %lu (result=%ld)\n",
                (unsigned long)before, (unsigned long)g_utxo_lst.manifest_n, cr);
        if (g_utxo_lst.manifest_n >= before) break; /* no progress -- stop rather than loop */
    }

    g_applied_height = read_applied_height();
    /* reload succeeded: the in-memory manifest is the truth, so sweep run files
     * it does not name (publish-before-unlink crash leftovers, abandoned
     * background merges). Guarded: refuses unless file and memory agree. */
    { int sw = lsm_manifest_sweep_orphans(&g_utxo_lst);
      if (sw > 0) fprintf(stderr, "[utxo_live] init: swept %d orphan file(s) the manifest does not name\n", sw);
      else if (sw == -2) fprintf(stderr, "[utxo_live] init: orphan sweep skipped -- fsync of the chain directory failed (%s)\n", strerror(errno));
      else if (sw < 0) fprintf(stderr, "[utxo_live] init: orphan sweep skipped -- manifest file and memory disagree\n"); }
    /* M1 (2026-10-06): the worker's anonymous memory by purpose, for
     * /proc/PID/maps, smaps and the [mem] line. The memtable's table and
     * blob are file maps (utxo_lsm_table.map, utxo_lsm_blob.map) and name
     * themselves; the tombstone hash is the asm's own mmap, allocated by
     * utxo_lsm_init/reload (eagerly, so it exists here). */
    benchlog_mem_name_region(g_utxo_lst.tomb_buf, g_utxo_lst.tomb_cap * 36, "utxo-tombstones");
    benchlog_mem_name_region(g_utxo_lst.scratch_buf, g_utxo_lst.scratch_cap, "utxo-flush-scratch");
    benchlog_mem_name_region(g_utxo_lst.manifest_buf, g_utxo_lst.manifest_cap * 16, "utxo-manifest");
    if (g_utxo_lst.tomb_hash_buf) benchlog_mem_name_region(g_utxo_lst.tomb_hash_buf, (g_utxo_lst.tomb_hash_mask + 1) * 8, "utxo-tomb-hash");
    fprintf(stderr, "[utxo_live] init dir=%s slots=2^%d %s applied_height=%ld manifest_n=%lu live=%ld\n",
            dir, g_bulk_mode ? g_bulk_slots_log2 : UTXO_LIVE_SLOTS_LOG2,
            have_prior_state ? "reload" : "fresh",
            g_applied_height, g_utxo_lst.manifest_n, utxo_lsm_count(&g_utxo_lst));
    return 1;
}

/* utxo_live_catchup(store_buf): compare the store's TRUE on-disk tip
 * (store_reload, not a stale cached field) against the persisted applied
 * height; if behind, walk the delta applying puts/dels per block, then
 * persist the new height. Safe to call repeatedly/frequently -- a no-op
 * read (store_reload + one height comparison) when already caught up.
 * Returns the number of newly-applied heights (>=0), or -1 on a fatal
 * error (I/O or memtable-capacity failure -- see live_on_output). */
/* ---- checkpoint batching during catch-up (2026-08-31) ----------------------
 * persist_applied_height is tmp+fsync+rename+dirfsync plus the coinstats
 * commit: 1.9 ms per block on the production NVMe against a ~3 ms apply --
 * measured 2026-08-31, a third to a half of bulk catch-up. Far from the
 * archive tip the checkpoint now lands every UTXO_CKPT_BATCH_BLOCKS blocks or
 * 2 s, whichever first; within UTXO_CKPT_NEAR_TIP of the tip, and always at
 * the live tip, it stays per block. The crash window this opens is exactly
 * the multi-block ghost run utxo_live_recover_partial_block already heals
 * (descending rollback from the undo files), so the batch must stay well
 * bounded: every ghost needs its undo run (kept for every block since 2026-09-08). Loop exits and
 * utxo_live_close flush a pending checkpoint. Core's shape, for reference:
 * the UTXO batch and the best-block pointer are one atomic write, issued at
 * dbcache pressure, not per block. */
#define UTXO_CKPT_BATCH_BLOCKS 64      /* undo is kept for every block since 2026-09-08; the batch bound is a recovery-time choice now */
#define UTXO_CKPT_BATCH_MS     2000
#define UTXO_CKPT_NEAR_TIP     64
/* 2026-09-10: BULK mode (a fresh sync, a reindex) checkpoints on its own
 * cadence. During the parallel download the archive tip is the download's
 * frontier, not the chain's, and the apply reaches it every few passes -- so
 * "within 64 of the tip" made the checkpoint per block for most of run 19
 * (ckpt 13-24% of block time, 72% on some ticks; 5 fsyncs a block on the
 * bench SSD). Core writes nothing durable during initial block download and
 * a crash costs it the whole cache; ours costs a rollback of at most this
 * batch from the per-block undo files, which boot recovery already does.
 * The steady-state rule (per block at the tip) returns with the downshift. */
#define UTXO_CKPT_BULK_BLOCKS  1024
#define UTXO_CKPT_BULK_MS      60000
static long      g_ckpt_since = 0;      /* applied blocks not yet covered by a checkpoint */
static long long g_ckpt_last_ms = 0;
static long      g_test_ckpt_batch = -1;   /* test knob: -1 default, 0 per-block, n = batch n even at the tip */
void utxo_live_test_set_ckpt_batch(long n){ g_test_ckpt_batch = n; }
static long long mono_ms(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec*1000LL + t.tv_nsec/1000000; }
/* Pure so tests/test_utxo_ckpt_batch pins it without a chain. */
int utxo_live_ckpt_due(long h, long tip, long unpersisted, long long now_ms, long long last_ms, long forced, int bulk){
    long batch = forced >= 0 ? forced : bulk ? UTXO_CKPT_BULK_BLOCKS : UTXO_CKPT_BATCH_BLOCKS;
    long bound = bulk && forced < 0 ? UTXO_CKPT_BULK_MS : UTXO_CKPT_BATCH_MS;
    if (batch <= 0) return 1;
    if (forced < 0 && !bulk && tip - h < UTXO_CKPT_NEAR_TIP) return 1;
    if (unpersisted >= batch) return 1;
    if (now_ms - last_ms >= bound) return 1;
    return 0;
}
static int ckpt_now(void){
    u64 tm_c0 = tm_now();
    int ok = persist_applied_height(g_applied_height);
    tm_lap(TM_CKPT, tm_c0);
    if (!ok) return 0;
    g_ckpt_since = 0; g_ckpt_last_ms = mono_ms();
    return 1;
}

/* ---- B16 (2026-10-11, bmc.dropappends): the blk files behind the applier
 * The archive is appended in height order (archive_verify.c: monotonic
 * (file_no, data_pos)), so when the block at h lives in a later file than
 * the block before it, the earlier file has been read for the last time by
 * this loop. Its pages were written by the download minutes ago and are
 * clean or nearly so; sync_file_range finishes the rest and
 * POSIX_FADV_DONTNEED frees them, once per 128 MB file. Without this the
 * blk stream (294 GB by block 650,000) sits on the inactive list and
 * evicts the UTXO run pages the pread lookups read (see undo_log.c for the
 * measurement). A block the archive placed out of order costs one disk read
 * of its own bytes and nothing else. */
static unsigned long long g_stat_blk_drops;
unsigned long long utxo_live_blk_drop_count(void){ return g_stat_blk_drops; }
static void blk_drop_behind(void* st, long h){
    static unsigned last_file = ~0u;
    u64 meta[3];
    if (store_get_at(st, (u64)h, meta) != 1) return;
    unsigned f = (unsigned)meta[2];
    if (f == last_file) return;
    if (last_file != ~0u && f > last_file){
        int fd = store_rd_fd(st, last_file);
        if (fd >= 0){
#ifndef __APPLE__   /* bmc_osx: no sync_file_range/posix_fadvise; the drop is a no-op (see undo_log.c) */
            syscall(SYS_sync_file_range, fd, (off_t)0, (off_t)0, 1 | 2 | 4);   /* WAIT_BEFORE | WRITE | WAIT_AFTER */
            posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
            g_stat_blk_drops++;
#endif
        }
    }
    last_file = f;
}
/* ---- Step 1 of UTXO_INLINE_BUILD_PERF_SCOPE (2026-09-06): the bounded call.
 * utxo_live_catchup_bounded(store_buf, max_ms, stop_at_hole) is the SAME
 * per-block loop as utxo_live_catchup (one body, catchup_run, so the
 * verify/apply/checkpoint/hook/shutdown sequence cannot drift between the
 * two) with two differences the parallel downloader's monitor loop needs:
 *   max_ms > 0     : return at the first block boundary at or past the
 *                    budget (pending checkpoint landed, like any other exit);
 *                    the caller runs it again on its next pass;
 *   stop_at_hole   : a height store_read_at cannot serve (an all-zero index
 *                    record -- the helpers fill heights out of order, so the
 *                    contiguous prefix is what is connectable) is EXPECTED:
 *                    stop quietly, no WARNING, no failure classification.
 *                    The unbounded call keeps its behaviour: a hole is a
 *                    short archive, logged and classed archive/recovery.
 * The last call's exit is readable through utxo_live_last_stop_reason() so
 * the monitor loop (and the tests) can tell "at the hole" from "out of
 * budget" from "nothing to do". */
#define UTXO_STOP_TIP       0   /* reached the stored tip (or nothing to do) */
#define UTXO_STOP_HOLE      1   /* stop_at_hole: the next height is not on disk yet */
#define UTXO_STOP_BUDGET    2   /* max_ms elapsed */
#define UTXO_STOP_SHUTDOWN  3   /* the registered shutdown flag */
#define UTXO_STOP_REJECT    4   /* 3.3: a block was rejected and invalidated */
#define UTXO_STOP_FAIL      5   /* -1 return, a hole in the unbounded call, or a checkpoint persist failure */
static int g_last_stop_reason = UTXO_STOP_TIP;
long utxo_live_last_stop_reason(void){ return g_last_stop_reason; }
/* The loop's exit. Steady state lands whatever is pending (an exit of any
 * kind used to). In bulk mode a BOUNDED pass that stopped at the download's
 * frontier -- a hole, its budget, or the frontier itself -- carries its
 * batch to the next pass (the download loop runs one every DLC_CONNECT_
 * BUDGET_MS, and the per-block test above lands it on the time bound); the
 * unbounded drain, a failure, a rejection and shutdown land it now. A clean
 * close lands it too (utxo_live_close); a crash rolls it back at boot. */
static int ckpt_land_on_exit(long max_ms){
    if (!g_ckpt_since) return 0;
    if (!g_bulk_mode || max_ms == 0) return 1;
    if (shutdown_requested() || g_last_stop_reason == UTXO_STOP_SHUTDOWN) return 1;
    if (g_last_stop_reason == UTXO_STOP_FAIL || g_last_stop_reason == UTXO_STOP_REJECT) return 1;
    return mono_ms() - g_ckpt_last_ms >= UTXO_CKPT_BULK_MS;
}
static long catchup_run(void* store_buf, long max_ms, int stop_at_hole);
long utxo_live_catchup(void* store_buf){ return catchup_run(store_buf, 0, 0); }
/* -stopatheight (2026-10-01): connect no block above this height (0 = no cap).
 * Core shuts down from the tip notification at the height, so its connected
 * tip ends at the height (one more at most, in flight); ours applied whatever
 * was on disk -- 39 against a stop of 25 on regtest. */
static long g_apply_cap = 0;
void utxo_live_set_apply_cap(long h){ g_apply_cap = h > 0 ? h : 0; }
long utxo_live_catchup_bounded(void* store_buf, long max_ms, int stop_at_hole){
    return catchup_run(store_buf, max_ms, stop_at_hole);
}

/* ---- the body at height h must BE the block recorded at height h ----------
 * The archive's index record is [hash32][file_no u32][pos u64][size u32] at
 * height*48. The connect loop now runs INSIDE the download (2026-09-06), so
 * it reads heights while 16 helper processes are appending to the same
 * archive. If a read ever returns bytes that are not the block the record
 * names -- for any reason, a racing writer included -- applying them inserts
 * another block's coins under this height, and the next height is then
 * refused with a FALSE bad-txns-BIP30 against a coin the node mis-filed
 * itself. That is what a real sync hit at heights 48,585 and 74,765 with the
 * pipelined downloader.
 *
 * So: hash what we read and compare it with the record. A mismatch is NOT a
 * consensus failure -- it is a not-ready archive -- so it stops the pass like
 * a hole and the next pass retries. One pread of a cached page per block. */
#define UTXO_ARCH_RETRY 4       /* fresh re-reads of one height before the pass gives up */
/* P2P-1 (audit 2026-10-23): a mismatch that outlives the re-reads pass after
 * pass is not a stale reader. A writer that filed one block's body under
 * another block's hash (the keep-up pass did, until that fix) leaves an
 * archive this loop can never get past: it stopped at that height, "it
 * retries", forever, across restarts -- index.dat is durable. After
 * UTXO_ARCH_STUCK_PASSES passes giving up at the same height, the bytes are
 * dropped the way a MUTATED block's are (the mutated hook: the archive back
 * to h-1, nothing marked, the delivering peer scored) so the next fetch
 * delivers the block the headers name. */
#define UTXO_ARCH_STUCK_PASSES 3
static long g_arch_stuck_h = -1;
static int  g_arch_stuck_passes = 0;
static unsigned long long g_arch_dropped = 0;
unsigned long long utxo_live_archive_mismatch_drops(void){ return g_arch_dropped; }
static unsigned long long g_arch_mismatch = 0;
unsigned long long utxo_live_archive_mismatches(void){ return g_arch_mismatch; }
/* Opened per call, NOT cached in a static: a cached descriptor outlives the
 * store it belonged to. test_utxo_catchup_shutdown runs two stores in one
 * process, and a cached fd from the first made every block of the second
 * mismatch, stopping the pass at zero blocks. Two syscalls per block against
 * a cached page, on a path that already verifies every script in the block. */
extern void store_rd_close(void* st);
extern void store_map_close(void* st);
static int archive_hash_at(long h, unsigned char out[32]){
    int fd = open("index.dat", O_RDONLY);
    if (fd < 0) return 0;
    ssize_t n = pread(fd, out, 32, (off_t)h * 48);
    close(fd);
    return n == 32 ? 1 : 0;
}
static long catchup_run(void* store_buf, long max_ms, int stop_at_hole){
    g_bip30_store = store_buf;   /* for BIP30's BIP34-ancestor test; see bip30_enforced */
    g_call_rejected = -1;        /* 3.3: per-call report, cleared before any early return */
    g_call_mutated = -1;
    g_last_stop_reason = UTXO_STOP_TIP;
    if (g_ckpt_last_ms == 0) g_ckpt_last_ms = mono_ms();   /* the first batch is a batch, not a checkpoint on block one */
    store_reload(store_buf);
    long tip = *(int*)((char*)store_buf + 24);
    if (g_apply_cap > 0 && tip > g_apply_cap) tip = g_apply_cap;   /* -stopatheight */

    /* First call after init: if the previous process died between "block
     * N's puts/dels hit the WAL" and "checkpoint N persisted", the reloaded
     * set is one block AHEAD of g_applied_height and re-verifying N would
     * fail on its own already-spent inputs. Roll N back before touching
     * anything else (see utxo_live_recover_partial_block). Runs before the
     * tip check so a caught-up node still repairs itself. */
    if (!g_recovery_checked) {          /* normally already done by utxo_live_recover_at_boot */
        g_recovery_checked = 1;
        g_recovery_result = utxo_live_recover_partial_block(store_buf);
    }
    if (g_recovery_result < 0) { g_last_fail_kind = UTXO_FAIL_OTHER; g_last_fail_height = g_applied_height + 1; g_last_stop_reason = UTXO_STOP_FAIL; return -1; }
    if (g_halted) { g_last_stop_reason = UTXO_STOP_FAIL; return -1; }   /* utxo_live_verify_after_recovery() found the set inconsistent */
    if (tip < 0 || tip <= g_applied_height) {
        /* nothing to apply -- but a carried bulk batch still has its time
         * bound: a download that stalls must not hold the checkpoint open */
        if (g_ckpt_since && g_bulk_mode && mono_ms() - g_ckpt_last_ms >= UTXO_CKPT_BULK_MS && !ckpt_now())
            fprintf(stderr, "[utxo_live] WARNING: failed to persist the carried checkpoint at height %ld\n", g_applied_height);
        /* 2026-10-07 (B3 at the tip): the polls used to run only at the
         * end of a pass that applied something, i.e. the pass that forked
         * the writer, before it had exited; at one block an hour the
         * finished writer sat as a zombie and its run, the WAL hole punch
         * and the WAL's retirement waited for the next block
         * (production, deploy-20261006d, 01:16Z). Every pass polls. */
        compact_poll();
        fz_poll();
        return 0;
    }
    g_last_fail_kind = UTXO_FAIL_NONE;

    static u8 blockbuf[8<<20];
    long applied = 0;
    /* 0 => the first block prints immediately (restart-visible). A bounded
     * call runs every few seconds for the whole download, so it carries the
     * clock across calls: one progress line per ~30 s, not one per pass. */
    static time_t s_bounded_last_log = 0;
    time_t last_progress_log = max_ms > 0 ? s_bounded_last_log : 0;
    /* rate + ETA on the progress tick (2026-09-01): instantaneous rate over
     * the last tick interval, session-average rate since this call began
     * (the ETA uses the average -- flush pauses make the instantaneous
     * figure swing 0..80 blk/s), ETA as DD:HH:MM:SS of the remaining gap. */
    long long cu_t0 = mono_ms(), cu_last_ms = cu_t0;
    long cu_h0 = g_applied_height, cu_last_h = g_applied_height;
    /* step-0 timing: this call's phase totals are (process total at exit) -
     * (at entry); the tick totals restart at every progress line. */
    u64 tm_call0[TM_N]; memcpy(tm_call0, g_tm_total, sizeof tm_call0);
    u64 tm_call_t0 = tm_now(), tm_tick_t0 = tm_call_t0;
    memset(g_tm_tick, 0, sizeof g_tm_tick);
    int arch_retry = 0;
    /* bmc.benchlog: the process totals at this block's start (see
     * bench_block_line); read once per call, the per-block cost is the copy */
    const int bench = g_cfg.benchlog && g_tm_on;
    u64 bench_v0[TM_N], bench_p0[TMP_N];
    undo_set_split_timing(bench);
    { extern void undo_set_drop_appends(int); undo_set_drop_appends(g_cfg.drop_appends); }   /* B16: the undo stream */
    for (long h = g_applied_height + 1; h <= tip; h++){
        if (bench){ memcpy(bench_v0, g_tm_total, sizeof bench_v0); memcpy(bench_p0, g_tmp_total, sizeof bench_p0); }
        u64 tm_r0 = tm_now();
        long len = store_read_at(store_buf, h, blockbuf, sizeof blockbuf);
        tm_lap(TM_READ, tm_r0);
        if (len >= 81 && g_cfg.drop_appends) blk_drop_behind(store_buf, h);   /* B16: the blk file the applier just left, out of the page cache */
        if (len < 81) {
            if (stop_at_hole) {
                /* the contiguous prefix ends here: the helpers have not
                 * delivered height h yet. Not a failure -- the next pass
                 * resumes at h once it lands. */
                g_last_stop_reason = UTXO_STOP_HOLE;
                break;
            }
            { static long warned_h = -1;                       /* once per height: the worker retries every second */
              if(h != warned_h){ warned_h = h; fprintf(stderr, "[utxo_live] WARNING: hole/short block at height %ld (len=%ld) -- stopping catch-up short (said once per height)\n", h, len); } }
            g_last_fail_kind = UTXO_FAIL_OTHER; g_last_fail_height = h;
            g_last_stop_reason = UTXO_STOP_FAIL;
            break;
        }
        /* The body must be the block the index names at this height. A
         * mismatch means this process is looking at STALE bytes, not that the
         * archive is wrong: measured 2026-09-06 with the pipelined
         * downloader, the on-disk record and body agreed perfectly while the
         * reader kept returning something else, at the same height, for
         * minutes. The fast reader caches a read fd and an mmap window per
         * blk file (bitcoin_store_fast.asm); store_reload does not drop
         * either, so a pass that just retries reads the same stale bytes
         * forever -- the connect stuck at height 2,845 across 14 passes.
         * So: drop both caches and re-read the SAME height, a bounded number
         * of times, before giving up on the pass. */
        { unsigned char want32[32], got32[32];
          if (archive_hash_at(h, want32)){
              block_hash(got32, blockbuf);
              if (memcmp(want32, got32, 32) != 0){
                  g_arch_mismatch++;
                  if (++arch_retry <= UTXO_ARCH_RETRY){
                      store_rd_close(store_buf);      /* cached read fds */
                      store_map_close(store_buf);     /* cached mmap windows */
                      h--;                            /* re-read this height with fresh handles */
                      continue;
                  }
                  if (h == g_arch_stuck_h) g_arch_stuck_passes++; else { g_arch_stuck_h = h; g_arch_stuck_passes = 1; }
                  if (g_arch_stuck_passes >= UTXO_ARCH_STUCK_PASSES && g_mutated_fn && !g_halted){
                      fprintf(stderr, "[utxo_live] archive body at height %ld is not the block its index records, across %d passes "
                                      "of fresh re-reads: dropping it (the archive back to %ld, nothing marked) so the next fetch "
                                      "delivers the block the headers name (mismatch #%llu)\n",
                              h, g_arch_stuck_passes, h - 1, (unsigned long long)g_arch_mismatch);
                      g_arch_stuck_h = -1; g_arch_stuck_passes = 0;
                      if (g_mutated_fn(store_buf, h, want32, "archive body is not the block its index records") == 1){
                          g_arch_dropped++;
                          g_last_stop_reason = UTXO_STOP_FAIL;
                          store_reload(store_buf);          /* the archive was truncated to h-1 under us */
                          break;
                      }
                  }
                  fprintf(stderr, "[utxo_live] archive not ready at height %ld after %d fresh re-reads: the body is not the "
                                  "block the index records -- stopping this pass, it retries (mismatch #%llu)\n",
                          h, UTXO_ARCH_RETRY, (unsigned long long)g_arch_mismatch);
                  g_last_stop_reason = UTXO_STOP_HOLE;
                  break;
              }
              arch_retry = 0;
              if (h == g_arch_stuck_h){ g_arch_stuck_h = -1; g_arch_stuck_passes = 0; }
          } }
        int ok_bmc = apply_block_at(blockbuf, (u64)len, h);
        if (g_cfg.consensus_engine != 0){
            extern int ks_check_block(long, const unsigned char*, size_t, int) __attribute__((weak));
            if (ks_check_block){
                int ks_rc = ks_check_block(h, blockbuf, (size_t)len, ok_bmc ? 1 : 0);
                if (ks_rc <= 0 && ok_bmc){
                    fprintf(stderr, "[utxo_live] FATAL: libbitcoinkernel rejected/diverged at height %ld (rc=%d) -- halting catch-up\n", h, ks_rc);
                    g_last_fail_kind = UTXO_FAIL_REJECT;
                    g_last_fail_height = h;
                    g_halted = 1;
                    tm_lap(TM_WALL, tm_call_t0); if (g_tm_on) g_tm_total_blocks += (u64)applied;
                    g_last_stop_reason = UTXO_STOP_FAIL;
                    return -1;
                }
            }
        }
        if (!ok_bmc) {
            /* a MUTATED block (Core BLOCK_MUTATED): the bytes are dropped and
             * fetched again; nothing is marked -- see utxo_live_set_mutated_fn */
            if (g_last_fail_kind == UTXO_FAIL_MUTATED && !g_halted){
                unsigned char bh[32]; char hex[65];
                block_hash(bh, blockbuf);
                for (int b = 0; b < 32; b++) sprintf(hex + b*2, "%02x", bh[31-b]);
                g_mutated_same = (h == g_mutated_last_h) ? g_mutated_same + 1 : 1;
                g_mutated_last_h = h; g_mutated_total++; g_call_mutated = h;
                fprintf(stderr, "[utxo_live] MUTATED block at height %ld hash=%s: %s -- these bytes are not the block its header names "
                                "(Core: BLOCK_MUTATED, never marked invalid); dropping them so the next fetch delivers it again%s\n",
                        h, hex, g_last_reject,
                        g_mutated_same >= 3 ? " -- THE SAME HEIGHT, AGAIN: a peer keeps delivering a mutated block; disconnect it" : "");
                if (g_mutated_fn && g_mutated_fn(store_buf, h, bh, g_last_reject) == 1){
                    g_last_stop_reason = UTXO_STOP_FAIL;
                    store_reload(store_buf);          /* the archive was truncated to h-1 under us */
                    break;                            /* what was applied before h stands */
                }
                tm_lap(TM_WALL, tm_call_t0); if (g_tm_on) g_tm_total_blocks += (u64)applied;
                g_last_stop_reason = UTXO_STOP_FAIL;
                return -1;                            /* no hook (tools, tests): the caller retries */
            }
            /* 3.3: a VALIDATION failure rejects the block; see the reject
             * hook's comment above for what qualifies and what does not. */
            if (g_last_fail_kind == UTXO_FAIL_REJECT && !g_halted && g_reject_fn){
                long gap = g_last_rejected_height < 0 ? -1 : labs(h - g_last_rejected_height);
                unsigned char bh[32]; char hex[65];
                block_hash(bh, blockbuf);
                for (int b = 0; b < 32; b++) sprintf(hex + b*2, "%02x", bh[31-b]);
                if (gap >= 0 && gap < UTXO_REJECT_MIN_GAP){
                    fprintf(stderr, "[utxo_live] REJECT block at height %ld hash=%s: %s -- a second rejection within %ld blocks of the one at %ld: "
                                    "NOT invalidating automatically (a lying store rejects everything; a real invalid block is a one-off). "
                                    "Retrying from the checkpoint; operator: check the store, then invalidateblock/reconsiderblock by hand\n",
                            h, hex, g_last_reject, gap, g_last_rejected_height);
                    tm_lap(TM_WALL, tm_call_t0); if (g_tm_on) g_tm_total_blocks += (u64)applied;
                    g_last_stop_reason = UTXO_STOP_FAIL;
                    return -1;
                }
                fprintf(stderr, "[utxo_live] REJECT block at height %ld hash=%s: %s -- invalidating it (Core: BLOCK_FAILED_VALID); "
                                "the chain stays at %ld until a heavier chain avoids it\n",
                        h, hex, g_last_reject, h - 1);
                long rr = g_reject_fn(store_buf, h, bh, g_last_reject);
                if (rr == 1){
                    g_last_rejected_height = h; g_rejected_total++; g_call_rejected = h;
                    g_last_stop_reason = UTXO_STOP_REJECT;
                    /* the archive was truncated to h-1 under us: `tip` is stale,
                     * this call is done -- what was applied before h stands */
                    store_reload(store_buf);
                    break;
                }
                fprintf(stderr, "[utxo_live] REJECT at height %ld: invalidation %s -- falling back to the retry path\n",
                        h, rr == 0 ? "refused (see the chain/reorg log)" : "FAILED PART WAY (see the reorg log)");
                tm_lap(TM_WALL, tm_call_t0); if (g_tm_on) g_tm_total_blocks += (u64)applied;
                g_last_stop_reason = UTXO_STOP_FAIL;
                return -1;
            }
            fprintf(stderr, "[utxo_live] FATAL: apply_block failed at height %ld (%s) -- stopping catch-up\n",
                    h, utxo_live_fail_kind_name(g_last_fail_kind));
            tm_lap(TM_WALL, tm_call_t0); if (g_tm_on) g_tm_total_blocks += (u64)applied;
            g_last_stop_reason = UTXO_STOP_FAIL;
            return -1;
        }
        /* Block h is now fully durable in the WAL but NOT yet checkpointed:
         * this is the window a SIGKILL landed in at height 318148 on
         * 2026-08-22. The test hook lets a test die exactly here. */
        UTXO_LIVE_TEST_CRASH_AT(UTXO_LIVE_CRASH_BEFORE_PERSIST, applied + 1);
        g_applied_height = h;
        applied++;

        /* Persist the checkpoint after EVERY block, not just at a compaction
         * or at the very end of the (potentially hours-long, for a
         * from-scratch replay) call. block h's puts/dels are ALREADY durable
         * at this point -- utxo_lsm_put/del write their WAL entries
         * synchronously, and any mac_flush they triggered along the way
         * publishes its run + manifest via its own independent crash-safe
         * rename, entirely decoupled from this height marker -- so an
         * unclean process death anytime after this line can never leave the
         * on-disk UTXO state further ahead than what utxo_applied_height.dat
         * says. Before this, that gap was real and unbounded: this file's
         * own header comment used to document a "REVERTED (2026-08-19)"
         * attempt at exactly this that was pulled after production reload
         * came back "missing" entries that were genuinely applied (even a
         * checkpointed height's own coinbase gone). That was misdiagnosed as
         * data loss in the flush/compact reconstruction path; it was in fact
         * this same gap in the other direction -- the reloaded LSM state was
         * correctly further ALONG than the stale checkpoint claimed, so
         * anything the stale checkpoint's height had created that a later,
         * already-durable-but-unpersisted block had since spent legitimately
         * looked "gone". Confirmed live in production 2026-08-21: a restart
         * landing after a mid-catchup compact's checkpoint (height 363896)
         * came back rejecting height 363897's very first spend as
         * "missing/already-spent" -- because that block (and however many
         * after it) had already been durably applied before the crash, just
         * never checkpointed. See tests/test_utxo_catchup_crash_resume.c.
         * fsync-per-block is not the throughput risk it looks like: bulk
         * catch-up is already far slower than one fsync per block (observed
         * production rate tops out around a few thousand blocks/sec even in
         * the cheap early-chain stretch, and drops to single digits/sec once
         * blocks carry real transaction volume), so this adds a small,
         * bounded fraction of total replay time in exchange for closing an
         * unbounded-drift crash window. */
        g_ckpt_since++;
        if (utxo_live_ckpt_due(h, tip, g_ckpt_since, mono_ms(), g_ckpt_last_ms, g_test_ckpt_batch, g_bulk_mode) && !ckpt_now()) {
            /* STOP, don't continue (2026-08-25). The old comment claimed
             * continuing was "safe, puts/dels are idempotent" -- false since
             * Stage D verifies before applying: every un-checkpointed block
             * applied past this point re-verifies on the next boot against
             * its own already-durable spends and rejects. The ghost guard in
             * apply_block_at now heals that, but there is no reason to keep
             * growing an unbounded ghost run on a disk that cannot persist a
             * 12-byte checkpoint -- stop at the boundary and let the caller
             * retry/backoff. Block h itself IS durably applied; worst case on
             * a dead disk is a one-block ghost the guard rolls back. */
            fprintf(stderr, "[utxo_live] WARNING: failed to persist applied height %ld after block %ld -- stopping catch-up at this boundary (%ld block(s) applied this call)\n",
                    g_applied_height, h, applied);
            g_last_stop_reason = UTXO_STOP_FAIL;
            if (bench) bench_block_line(h, bench_v0, bench_p0, tm_r0, tm_now());   /* block h is applied: it gets its line */
            break;
        }
        UTXO_LIVE_TEST_CRASH_HOOK(applied);

        /* TXOQ-1 (2026-09-05, /mnt/2tbssd bmc-vs-Core benchmark): the quiescent
         * gettxout service point in main.c fires only AFTER a catch-up call
         * returns -- but a call runs for minutes on a large gap, so the
         * parent's 2s query timeout refused every gettxout for the whole pass
         * ("not ready, retry shortly" for 10+ minutes on a node whose
         * heartbeat showed a healthy tip-synced set). The same moment the
         * TEST crash hook above treats as kill-safe is exactly safe for a
         * query: block h applied AND its checkpoint persisted, no put/del in
         * flight, still single-threaded within this process (the
         * get()/flush()-never-overlap invariant holds by construction -- this
         * is not a thread reentry, it is the same thread pausing between
         * blocks). A query answered here sees the set as of a committed,
         * checkpointed block -- never a torn state. */
        if (g_utxo_apply_hook && !g_utxo_in_reload) g_utxo_apply_hook();
        /* SIGTERM/SIGINT arrived: block h is applied AND checkpointed, so
         * this is a clean boundary. Stop here -- do not start the next block
         * and do not begin a compaction -- and return the count applied so
         * far like any other bounded call; the worker's own loop sees the
         * flag and exits. The end-of-call bookkeeping below still runs
         * (prune is bounded, the compacts are guarded). */
        if (shutdown_requested()) {
            fprintf(stderr, "[utxo_live] shutdown requested -- stopping catch-up cleanly after height %ld (%ld block(s) applied this call, checkpoint persisted)\n",
                    h, applied);
            g_last_stop_reason = UTXO_STOP_SHUTDOWN;
            if (bench) bench_block_line(h, bench_v0, bench_p0, tm_r0, tm_now());
            break;
        }
        /* The time budget, checked at the same boundary the shutdown flag
         * is: block h applied, its checkpoint persisted or pending in the
         * batch the loop exit lands. The check sits AFTER the block, never
         * before it, so a bounded call always connects at least one block
         * when one is connectable -- a budget below one block's cost still
         * makes progress. */
        if (max_ms > 0 && h < tip && mono_ms() - cu_t0 >= max_ms) {   /* h == tip: the loop ends as TIP */
            g_last_stop_reason = UTXO_STOP_BUDGET;
            /* every bounded pass of the download ends here: without this line
             * the last block of each pass (one every few seconds) would be
             * missing from the log */
            if (bench) bench_block_line(h, bench_v0, bench_p0, tm_r0, tm_now());
            break;
        }

        /* Progress heartbeat -- log-only, independent of the per-block
         * checkpoint above and the compaction below. Emit at most one line
         * per ~30 s of wall-clock, AND always on a round absolute-height
         * milestone. Absolute (h), not the session-relative `applied`, so the
         * same heights print across runs and the first line lands the moment
         * a resume starts applying -- not 20000 blocks later. The old
         * `applied % 20000` was both throughput-blind (interval swung with
         * block density) and restart-delayed (a resume went silent until it
         * had applied 20000 blocks, which masked whether it was progressing).
         * time(NULL) once per applied block is negligible against a block's
         * verify+apply cost. */
        {
            time_t now = time(NULL);
            if (now - last_progress_log >= 30 || h % 20000 == 0) {
                long long nowms = mono_ms();
                double inst = nowms > cu_last_ms ? (double)(h - cu_last_h) * 1000.0 / (double)(nowms - cu_last_ms) : 0.0;
                double avg  = nowms > cu_t0     ? (double)(h - cu_h0)     * 1000.0 / (double)(nowms - cu_t0)     : 0.0;
                long rem = tip - h, eta = avg > 0.0 ? (long)((double)rem / avg) : -1;
                char etabuf[32];
                if (eta >= 0) snprintf(etabuf, sizeof etabuf, "%02ld:%02ld:%02ld:%02ld", eta / 86400, (eta / 3600) % 24, (eta / 60) % 60, eta % 60);
                else          snprintf(etabuf, sizeof etabuf, "--:--:--:--");
                /* step-0 timing: where this tick's wall went, per phase */
                char tmbuf[256];
                { u64 tnow = tm_now();
                  tm_fmt(tmbuf, sizeof tmbuf, g_tm_tick, tnow - tm_tick_t0, (u64)(h - cu_last_h));
                  memset(g_tm_tick, 0, sizeof g_tm_tick); tm_tick_t0 = tnow; }
                fprintf(stderr, "[utxo_live] catchup progress: height=%ld/%ld (%.1f%%) %.1f blk/s (avg %.1f) eta %s | %s\n",
                        h, tip, tip > 0 ? 100.0 * (double)h / (double)tip : 0.0, inst, avg, etabuf, tmbuf);
                cu_last_ms = nowms; cu_last_h = h;
                last_progress_log = now;
            }
        }
        /* Compact periodically DURING a long catch-up, not just once at the
         * end. A from-scratch (or long-gap) replay flushes far more runs
         * than a steady-state catch-up call ever would, and the manifest
         * has a hard cap (UTXO_LIVE_MANIFEST_CAP) sized for steady-state
         * gaps, not a full historical replay. Without this, a long
         * catch-up deterministically walks into the cap and utxo_lsm_put/
         * del starts returning -1 (fatal, per live_on_output/live_on_input)
         * partway through -- observed in production: a from-scratch replay
         * (applied_height reset to -1) hit this wall at height 202134. */
        u64 tm_k0 = tm_now();
        compact_poll();                                   /* adopt a finished background merge */
        fz_poll();                                        /* ...and a finished flush writer (plan B3) */
        g_apply_lag = tip > h ? tip - h : 0;
        compact_start_async(h, "mid-catchup");
        u64 tm_k1 = tm_lap(TM_FLUSH, tm_k0);              /* inline-fallback compaction, if any, lands here */
        if (bench) bench_block_line(h, bench_v0, bench_p0, tm_r0, tm_k1);   /* the block's wall: its read lap's t0 to this lap's t1 */
    }
    /* Caught up while bulk-sized: drop the flush thresholds back to
     * steady-state so the current WAL generation stops growing to bulk size.
     * That is what keeps a per-inbound-child utxo_lsm_reload() cheap -- the
     * whole reason the steady-state memtable is small. We do NOT shrink the
     * allocations: the next put/del simply sees live-count over the new, lower
     * threshold and flushes naturally, which also resets the WAL. Lowering a
     * threshold under buffers sized for a bigger one is safe; the reverse
     * would not be. */
    if (ckpt_land_on_exit(max_ms) && !ckpt_now())   /* land the pending batch (bulk bounded passes carry it: see ckpt_land_on_exit) */
        fprintf(stderr, "[utxo_live] WARNING: failed to persist the batched checkpoint at height %ld\n", g_applied_height);
    if (max_ms > 0) s_bounded_last_log = last_progress_log;
    /* step-0 timing: the call's own breakdown, once. Two or more blocks so a
     * steady-state one-block call (every ~10 min at the tip) stays one line.
     * A bounded call prints none: it returns every few seconds for hours,
     * and the 30 s progress heartbeat above already carries the breakdown. */
    { u64 tm_wall = tm_lap(TM_WALL, tm_call_t0) - tm_call_t0;
      if (g_tm_on) g_tm_total_blocks += (u64)applied;
      if (applied >= 2 && max_ms == 0) {
          u64 v[TM_N]; for (int k = 0; k < TM_N; k++) v[k] = g_tm_total[k] - tm_call0[k];
          char tmbuf[256]; tm_fmt(tmbuf, sizeof tmbuf, v, tm_wall, (u64)applied);
          fprintf(stderr, "[utxo_live] catchup timing: %ld block(s) %ld..%ld in %.1fs -- %s\n",
                  applied, g_applied_height - applied + 1, g_applied_height,
                  (double)(mono_ms() - cu_t0) / 1000.0, tmbuf);
      } }
    /* 2026-09-10: ...and only from the UNBOUNDED drain. A bounded pass is the
     * download loop's, and its tip is the download's frontier: on a fresh
     * sync the apply reaches it within minutes, and this downshift threw the
     * dbcache-sized memtable away right there (bulk sizing had never run on
     * a fresh sync before PR #153, so nothing showed it). The rotation's
     * drain after the download is the call that is at the chain's tip. */
    if (g_bulk_mode && g_applied_height >= tip && max_ms == 0) {
        unsigned long ss = 1UL << UTXO_LIVE_SLOTS_LOG2;
        g_utxo_lst.fill_threshold = (u64)ss * 3 / 4;
        g_utxo_lst.op_threshold   = (u64)ss * 2;
        g_bulk_mode = 0;
        txv_set_bulk_mode(0);
        fprintf(stderr, "[utxo_live] caught up at height %ld -- downshifting to steady-state flush thresholds (fill=%llu op=%llu)\n",
                g_applied_height, (unsigned long long)g_utxo_lst.fill_threshold,
                (unsigned long long)g_utxo_lst.op_threshold);
        /* ...and FLUSH, rather than wait for the next put/del to notice the
         * lower threshold.
         *
         * The comment above used to end "the next put/del simply sees
         * live-count over the new, lower threshold and flushes naturally,
         * which also resets the WAL". True only if another block arrives.
         * Caught up on a quiet chain there IS no next put/del, so the current
         * WAL generation stays BULK-sized for as long as the node idles --
         * while the steady-state memtable this downshift just selected is
         * 2^16 slots, far too small to replay such a tail.
         *
         * A restart in that window reloads a batch-scale WAL into a
         * 65,536-slot open-addressed table and degenerates to a full-table
         * probe per record. Measured 2026-08-23 after the 963,000-block
         * replay completed: 100% CPU inside utxo_del's probe loop, no
         * progress after five minutes, and SIGTERM ignored because the reload
         * never reaches a shutdown check. daemon/flush_wal_tail.c exists
         * because build_utxo.c left exactly this kind of tail -- the live
         * path can leave one too, and nothing collected it.
         *
         * One flush per catch-up completion: a bounded cost, paid at the one
         * moment we know the WAL is at its largest and the node is idle. */
        if (g_utxo_lst.log_len > 0) {
            unsigned long long before_n   = (unsigned long long)g_utxo_lst.manifest_n;
            unsigned long long before_len = (unsigned long long)g_utxo_lst.log_len;
            long fr = utxo_live_flush_now();              /* plan B3: the freeze + the writer awaited (inline when async is off) */
            unsigned long long left = g_utxo_lst.log_len - g_utxo_lst.ckpt_log_off;   /* the bytes a reload would replay */
            if (fr == 1 && left == 0)
                fprintf(stderr, "[utxo_live] caught up: flushed the WAL tail (%llu bytes, manifest_n %llu -> %llu) so the next reload has nothing to replay\n",
                        before_len - (unsigned long long)g_wal_live_start, before_n, (unsigned long long)g_utxo_lst.manifest_n);
            else
                fprintf(stderr, "[utxo_live] WARNING: catch-up WAL flush did not complete (r=%ld, %llu bytes left of %llu): a restart before the next block will replay that tail into a steady-state memtable and be very slow -- daemon/flush_wal_tail is the manual remedy\n",
                        fr, left, before_len);
        }
        /* (The coinstats index used to seed HERE from a walk; since
         * 2026-09-10 it folds per block from block 0 through the fold
         * worker, in every mode, like Core's coinstatsindex.) */
    }
    if (applied > 0) {
        /* STAGE B: steady-state undo-data retention. Bounded and resumable
         * (see undo_prune_from) so this stays O(1) per catch-up call at
         * mainnet depth instead of re-sweeping from height 0 every time. */
        /* 2026-09-08: no steady-state undo pruning. Undo is kept for every
         * block, like Core's rev files; the block store's prune gate is the
         * only thing that removes it (undo_prune_below, from the prune path). */
        /* 2026-09-10: the loop exit above IS the checkpoint; this was a second
         * one on every call (five more fsyncs a pass). Retry only if it failed. */
        if (g_ckpt_since && ckpt_land_on_exit(max_ms) && !ckpt_now()) {
            fprintf(stderr, "[utxo_live] WARNING: failed to persist applied height %ld (will re-apply from the prior persisted height on next boot -- safe, puts/dels are idempotent)\n", g_applied_height);
        }
        compact_poll();
        fz_poll();
        if (!shutdown_requested()) compact_start_async(g_applied_height, "post-catchup");
    }
    return applied;
}

/* utxo_live_recover(): try to unstick a catch-up that just failed, in place.
 *
 * The dominant catch-up failure is a FULL MANIFEST: once manifest_n reaches
 * manifest_cap, mac_flush refuses to add a run, so utxo_lsm_put/del start
 * returning -1 and every subsequent block fails. A compaction collapses the
 * runs and clears exactly that condition -- which means the failure is
 * usually recoverable without operator involvement, and the node has no
 * business giving up on UTXO tracking for its whole lifetime over it.
 *
 * Returns the number of compaction rounds that actually reduced manifest_n
 * (0 = nothing moved, so a retry will probably fail the same way). Bounded
 * by manifest_cap, and stops the moment a round stops making progress, so a
 * compact() that can no longer merge cannot spin here. */
long utxo_live_recover(void){
    long rounds = 0;
    for (unsigned long guard = 0; guard < UTXO_LIVE_MANIFEST_CAP; guard++){
        u64 before = g_utxo_lst.manifest_n;
        if (before < 2) break;
        long cr = utxo_lsm_compact(&g_utxo_lst);
        /* ST2-9 (audit 2026-10-23): the compaction unlinked its inputs, but
         * every thread's run-mapping cache (utxo_lsm_mm.c) still held them,
         * pinning their disk space until each slot happened to be evicted.
         * The background adopt (compact_poll) bumps the cache epoch after
         * its unlinks; the inline paths did not. */
        lsm_mm_invalidate_all();
        fprintf(stderr, "[utxo_live] recover: compact manifest_n=%lu -> %lu (result=%ld)\n",
                (unsigned long)before, (unsigned long)g_utxo_lst.manifest_n, cr);
        if (g_utxo_lst.manifest_n >= before) break;   /* no progress -- stop */
        rounds++;
    }
    return rounds;
}

/* Is compaction the right answer to the last failure? Only for a store
 * error with a full manifest (mac_flush refuses to add a run once manifest_n
 * reaches manifest_cap, and every later put/del fails). Anything else --
 * a consensus reject above all -- is NOT cured by merging runs, and merging
 * runs under a failure we do not understand is exactly what lost 2,596
 * spends on 2026-09-01. Logs its verdict either way so the operator sees
 * WHY the node did or did not compact. */
long utxo_live_recovery_applicable(void){
    unsigned long n = (unsigned long)g_utxo_lst.manifest_n, cap = (unsigned long)g_utxo_lst.manifest_cap;
    if (g_last_fail_kind == UTXO_FAIL_STORE && cap && n >= cap){
        fprintf(stderr, "[utxo_live] recovery applicable: store error at height %ld with a FULL manifest (%lu/%lu runs)\n",
                g_last_fail_height, n, cap);
        return 1;
    }
    fprintf(stderr, "[utxo_live] recovery REFUSED: failure at height %ld is %s (%s), manifest %lu/%lu -- compaction would not cure it\n",
            g_last_fail_height, utxo_live_fail_kind_name(g_last_fail_kind),
            g_last_fail_kind == UTXO_FAIL_REJECT ? g_last_reject : "-", n, cap);
    return 0;
}

/* After a recovery compaction: the set must be exactly what it was before
 * (the failed block was rolled back before recovery ran), by the ground-
 * truth walk, and the O(1) counter must agree. Any other outcome means the
 * merge changed the set -- halt, loudly, permanently for this process. */
long utxo_live_walk_count(void);
long utxo_live_verify_after_recovery(long count_before){
    if (g_halted){ fprintf(stderr, "[utxo_live] post-recovery check: already HALTED -- stays halted\n"); return 0; }
    long walk = utxo_live_walk_count();
    long counter = utxo_lsm_count(&g_utxo_lst);
    if (walk >= 0 && walk == count_before && counter == count_before){
        fprintf(stderr, "[utxo_live] post-recovery check OK: walk=%ld == counter=%ld == pre-recovery count\n", walk, counter);
        return 1;
    }
    g_halted = 1;
    fprintf(stderr, "[utxo_live] POST-RECOVERY CHECK FAILED: walk=%ld counter=%ld pre-recovery=%ld -- the compaction changed the set. "
                    "UTXO tracking HALTED for this process; operator: drop and rebuild the UTXO state (archive_drop_utxo_state), do not trust gettxoutsetinfo until then\n",
            walk, counter, count_before);
    return 0;
}

long utxo_live_applied_height(void){ return g_applied_height; }
/* TEST-ONLY: raise/clear the halt flag, so test_public_tip can drive the
 * halted branch of utxo_live_public_tip without corrupting a real store. */
void utxo_live_test_set_halted(int h){ g_halted = h ? 1 : 0; }

/* ---- 3.1 (UTXO_INLINE_CONNECT_SCOPE, 2026-09-06): the node's PUBLIC tip is
 * the CONNECTED tip, never the stored one.
 *
 * Core keeps AcceptBlock (to disk) and ConnectBlock (against the UTXO view)
 * apart, and everything it says to the outside -- announces, getheaders
 * answers, getblockcount, getbestblockhash, ZMQ hashblock -- is the connected
 * tip. Here the two are decoupled by a backlog (the parallel downloader can
 * put 100k blocks on disk before the first is connected), and until this
 * function existed every outward-facing site read *(int*)(store+24): a
 * height the node had never validated was announced, served and counted.
 *
 * One rule, read by every outward-facing site: with live tracking on, the
 * tip is min(stored, applied); with it off (the "continuing WITHOUT live
 * UTXO tracking" degraded mode) the stored tip, as before. The store's own
 * tip stays the archive's high-water mark for the downloader.
 *
 * A HALT is not that degraded mode. The halt path turns tracking off too,
 * but the set was live up to a known height and every block past it is
 * unvalidated -- so the tip freezes at the applied height. Mac Studio mainnet,
 * 2026-09-24: the h=274443 store-inconsistency halt switched tracking off
 * and the public tip jumped 274442 -> 968338 in one step; getblockcount /
 * getbestblockhash / announces / header serving all spoke for ~694k blocks
 * the node never connected, and getblockstats on them failed "Can't read
 * undo data" (undo is written at connect) -- reported as missing undo. The
 * never-tracked modes (init / archive-integrity failure) have no applied
 * height to freeze at and keep the stored tip. */
long utxo_live_public_tip(void* store_buf, long live){
    long stored = (long)*(int*)((char*)store_buf + 24);
    if (!live && !g_halted) return stored;
    long ah = g_applied_height;
    return ah < stored ? ah : stored;
}
/* The persisted applied height (utxo_applied_height.dat in the cwd), -1 if
 * absent. For the serve parent, which never loads the set: it seeds the
 * shared connected-tip field before the worker starts publishing. */
long utxo_live_persisted_height(void){ return read_applied_height(); }
/* TEST-ONLY: the live LSM handles, so a test can read a specific outpoint back
 * out of the real store rather than infer it from counts. */
void* utxo_live_test_lst(void){ return &g_utxo_lst; }
void* utxo_live_test_tbl(void){ return g_utxo_table; }
long utxo_live_count(void){ return utxo_lsm_count(&g_utxo_lst); }

/* GROUND-TRUTH live count: a full dedup walk (same primitive the setinfo
 * tool and the capstone used), vs utxo_lsm_count()'s O(1) incremental
 * counter. Added for incident #45 (the counter drifted +7,890,418 during
 * the ghost-heavy rebuild while the walk stayed Core-exact). O(set size) --
 * a diagnostic, never for the hot path. */
static void ulwc_cb(void* ctx, const u8 key36[36], u64 value, u64 code,
                    const u8* script, u64 slen){
    (void)key36; (void)value; (void)code; (void)script; (void)slen;
    (*(long*)ctx)++;
}
long utxo_live_walk_count(void){
    long n = 0;
    fz_wait();                                            /* plan B3: the walk reads the memtable and the runs; a frozen set must be in a run first */
    if (utxo_lsm_walk(&g_utxo_lst, g_utxo_table, (void*)ulwc_cb, &n) < 0) return -1;
    return n;
}

/* Test/ops knob: drop the flush thresholds live (the caught-up downshift in
 * utxo_live_catchup is the same operation). Incident #45's repro needs
 * flushes DURING a ghost/heal cycle, which production hit at bulk scale and
 * the default test-sized thresholds never reach. */
/* Test/ops: force a flush now (same call catch-up's own cadence makes). */
long utxo_live_flush(void){ return utxo_live_flush_now(); }

void utxo_live_set_flush_thresholds(u64 fill, u64 op){
    g_utxo_lst.fill_threshold = fill;
    g_utxo_lst.op_threshold = op;
}

/* Handles onto the ONE live writable LSM instance, so a caller that needs to
 * read the confirmed set (tests/test_reorg.c's expected-vs-actual UTXO diff,
 * and any in-process mempool prevout resolution) queries exactly the
 * instance this module writes to, rather than a second reloaded snapshot
 * that could lag it. */
void* utxo_live_table(void){ return g_utxo_table; }
void* utxo_live_lst(void){ return &g_utxo_lst; }

/* Resolve one confirmed prevout against the LIVE writer state -- the
 * in-process mempool resolution the comment above promises. Matches
 * tx_accept.c's resolver contract (value/script/slen; height and coinbase
 * discarded there by its own stated contract). The returned script pointer
 * is valid until the next LSM operation, so callers must copy before
 * yielding -- mv_resolve does. Incident #48: the worker validated relayed
 * transactions against a SECOND, boot-latched LSM snapshot of the same
 * datadir this writer mutates in place; lookups went incoherent within
 * minutes (missing entries, garbage script lengths). utxo_setinfo's
 * quiescence discipline exists precisely because a live LSM cannot be
 * snapshot-read while written -- resolving against the writer itself is
 * the coherent (and cheaper) alternative. */
long utxo_live_resolve(const u8 txid[32], unsigned long index,
                       unsigned long long* value, unsigned long* height,
                       unsigned long* is_coinbase, const u8** script,
                       unsigned long* slen){
    if (!g_utxo_table) return 0;
    u64 v;
    if (utxo_lsm_get(&g_utxo_lst, g_utxo_table, txid, (u32)index,
                     &v, height, is_coinbase, script, slen) != 1) return 0;
    *value = (unsigned long long)v;
    return 1;
}

void utxo_live_close(void){
    if (g_ckpt_since) ckpt_now();            /* a clean close mid-batch persists */
    utxo_live_compact_shutdown();
    utxo_lsm_close(&g_utxo_lst);
    utxo_store_set_predrain_hook(0); undo_set_discard_hook(0);
    g_recovery_checked = 0;
}
