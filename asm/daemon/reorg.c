/* daemon/reorg.c -- Stage B: fork detection, fork-point location, block
 * disconnect, block reconnect, and mempool reconciliation. Plain C glue over
 * the Stage A assembly primitives (bitcoin_chainwork.asm's block_work /
 * chainwork_add / chainwork_cmp / store_chainwork_*, bitcoin_store.asm's
 * store_validates_prevhash / store_truncate_to, daemon/locator_build.c's
 * locator_build, daemon/undo_log.c's undo data) plus the pre-existing
 * cons_verify / block_hash / pow_check / tx_parse / mpool_* machinery.
 *
 * ===========================================================================
 * ORDER OF OPERATIONS -- this is the safety property of the whole stage.
 *
 * This module can delete real blocks and rewrite a real UTXO set. Every
 * expensive, fallible or attacker-influenced step therefore happens BEFORE
 * the first destructive one, and any failure at any point before that line
 * leaves the node exactly as it was:
 *
 *   1. getheaders with a REAL multi-hash locator (fork discovery).
 *   2. Validate the candidate headers standalone: PoW on every header, and
 *      hdr[i].prev == blockhash(hdr[i-1]) across the whole run.       [cheap]
 *   3. Locate the fork point by walking OUR chain forward from the ancestor
 *      the peer answered from, comparing hashes height by height.
 *   4. (No depth cap -- CON-10: step 7's pre-flight is the bound.)
 *   5. Compare cumulative chainwork. Not strictly heavier -> stop, no action.
 *   6. Download and cons_verify EVERY replacement block into a staging file,
 *      checking each one hashes to the header we already validated.
 *   7. Pre-flight the disconnect: prove undo data exists and is complete for
 *      every height we are about to unapply.
 *   ------------------------- point of no return -------------------------
 *   8. Unapply those heights (undo replay + created-output removal).
 *   9. store_truncate_to + store_chainwork_truncate + index rebuild.
 *  10. Connect the staged blocks (store, chainwork, UTXO apply w/ undo).
 *  11. Reconcile the mempool.
 *
 * A crash between 8 and 10 leaves a SHORTER but internally consistent chain
 * (store tip, chainwork tip and applied UTXO height are all rewound
 * together), which the normal sync loop then re-extends from scratch. That
 * is the reason step 9 truncates chainwork and rewinds the applied height in
 * the same breath as the block store: a chain that is short in one of the
 * three and long in the others is the state that would actually corrupt.
 * ===========================================================================
 */
#include <stdio.h>
#include "log_ts.h"
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <time.h>
#include <sys/file.h>
#include <sys/stat.h>
#include "hdrrules.h"      /* VAL-5: ContextualCheckBlockHeader rules */
#include "reorg.h"
#include "../bitcoin_pow_rules.h"
#include "../mempool_slot.h"   /* the structural mempool's slot layout */
#include "mempool_seq.h"    /* the ZMQ sequence topic: D per disconnected block, the reconcile's net A/R */
#include "utxo_walk.h"
#include "hdr_tree.h"      /* 2026-09-09: the fork tree -- branches off the best chain, retained like Core's block index */

/* ---------------- externs: assembly + sibling C modules ------------------ */
extern long store_reload(void* st);
extern int  store_get_at(void* st, uint64_t height, uint64_t out_meta[3]);
extern long store_truncate_to(void* st, long target_height);
extern int  archive_truncate_safe(void* st, long target_height, int* out_used_index_only);
extern void store_rd_close(void* st);   /* bitcoin_store_fast.asm read-fd cache */
extern int  store_validates_prevhash(void* st, const unsigned char header[80]);
extern int  store_get_tip_hash(void* st, unsigned char out[32]);
extern long idxscan_append_locked(void* st, const unsigned char hash[32],
                                  const void* raw, long len);
/* Same append, minus the per-call flock/unflock pair -- for use only while
 * this module is already holding that lock across the whole reorg. See
 * bitcoin_idxscan.asm's header for why the plain variant cannot be used
 * here (its internal LOCK_UN would drop our outer hold after block one). */
extern long idxscan_append_nolocked(void* st, const unsigned char hash[32],
                                    const void* raw, long len);

extern void block_work(unsigned char work[16], unsigned bits);
extern void chainwork_add(unsigned char out[16], const unsigned char a[16], const unsigned char b[16]);
extern long chainwork_cmp(const unsigned char a[16], const unsigned char b[16]);
extern int  store_chainwork_init(void* st);
extern int  store_chainwork_append(void* st, long height, const unsigned char work[16]);
extern int  store_chainwork_get_at(void* st, long height, unsigned char out[16]);
extern int  store_chainwork_get_tip(void* st, unsigned char out[16]);
extern long store_chainwork_reload(void* st);
extern long store_chainwork_truncate(void* st, long target_height);

extern void block_hash(unsigned char out[32], const unsigned char hdr[80]);
extern long utxo_live_applied_height(void);   /* 3.3: the connected tip -- heights above it were never applied */
extern long undo_discard(long height);        /* daemon/undo_log.c */
extern int  hst_init(void* hst);              /* bitcoin_headers.asm (headers.dat mirror) */
extern int  hst_reload(void* hst);
extern long hst_count(void* hst);
#include "invalid_set.h"                      /* CC-10: invalid.dat */

/* ---- operator alerts (Core -alertnotify) ---------------------------------
 * reorg.c raises; it does not decide what an alert MEANS or how to deliver
 * one, so it takes a callback rather than reaching for the config. main()
 * installs one that runs the -alertnotify command. */
static void (*g_alert_fn)(const char*);
void reorg_set_alert_fn(void (*fn)(const char*)){ g_alert_fn = fn; }
void reorg_alert(const char* msg){ if (g_alert_fn && msg) g_alert_fn(msg); }




extern unsigned long long script_flags_for_block(unsigned long long height, const unsigned char hash32[32]);
extern int  pow_check(const unsigned char hdr[80]);
extern int  cons_verify(const void* block, long len, void* scratch, unsigned cap);
extern long locator_build(void* store_buf, unsigned char* out_hashes); /* [REORG_LOCATOR_MAX*32] */

extern long p2p_write(int fd, const char* cmd, unsigned cmdlen, const void* pl, unsigned plen);
extern int  p2p_read(int fd, char cmd[12], void* pl, unsigned cap, unsigned* len);
extern long p2p_getheaders(void* out, const void* locator, int count, const void* stop);
extern long p2p_getdata_block(void* out, const unsigned char hash[32]);
extern long p2p_headers_count(const void* payload, long plen);

extern int  tx_parse(void* info, const unsigned char* tx, unsigned long txlen);
/* RETURNS int (1 ok / 0 malformed); bitcoin_tx.asm's .fail path is
 * `xor eax, eax`. Declared void here until 2026-08-27, which made a failed
 * txid computation invisible to this caller. */
extern int tx_txid(unsigned char out[32], const unsigned char* tx, unsigned long txlen,
                   unsigned char* buf, unsigned long buflen);

/* daemon/utxo_live.c */
extern int  utxo_live_can_unapply(const void* blockbuf, uint64_t blocklen, long height);
extern int  utxo_live_unapply_block(const void* blockbuf, uint64_t blocklen, long height);
extern int  utxo_live_apply_block(const void* blockbuf, uint64_t blocklen, long height);
extern int  utxo_live_rewind_to(long height);

/* bitcoin_mempool.asm / bitcoin_mempool_policy.c */
extern long mpool_del(void* mp, const unsigned char txid[32]);
/* shared-mempool cross-process lock (daemon/mempool_cfg.c; no-op fallback) */
#include "mempool_lock.h"
extern long mpool_count(void* mp);
extern long mpool_policy_add(void* pol, void* st, void* mp,
                             const unsigned char* tx, unsigned long txlen,
                             const unsigned char txid[32], void* utxo);
extern void mpool_policy_state_init(void* st, unsigned n);
extern const unsigned char* mpool_get(const void* mp, const unsigned char txid[32], unsigned long* out_len);

/* ---------------- tunables ---------------------------------------------- */
/* Distinct getheaders pages we will pull while trying to establish whether a
 * detected fork is heavier. Bounded so a hostile peer cannot make us spin. */
#define REORG_MAX_PAGES        6
/* Bounded retry budget for one p2p_read that must produce a specific message
 * type. Matches node_sync's own 20-timeout budget (see bitcoind.asm's
 * .hdr_drain comment for why a single -1 must not abandon the exchange). */
#define REORG_READ_TRIES       24
#define REORG_NET_BUF          (6<<20)
#define REORG_BLOCK_BUF        (8<<20)
#define REORG_STAGE_PATH       "reorg_stage.dat"
/* 2026-09-09: how long a replacement branch this will STAGE from the one
 * peer that announced it (sequential getdata, under the leg's 60 s budget --
 * about the mainnet blocks a leg delivers in that time). A longer replacement
 * is handed off: the node rewinds to the fork point on the strength of the
 * candidate's headers (PoW-checked, heavier than ours, above
 * -minimumchainwork -- the same evidence Core switches its header chain on)
 * and the parallel downloader fetches the replacement from the whole pool.
 * The bench sat on an 8-block stale branch for four hours because the
 * replacement was 4,500 blocks and "peer did not deliver replacement block
 * 19 -- aborting BEFORE any change" fired every probe. A rewound chain is
 * the shorter-but-consistent state this module's own design names as safe. */
#define REORG_STAGE_MAX        32
static long g_stage_max = REORG_STAGE_MAX;
void reorg_set_stage_max(long n){ g_stage_max = n > 0 ? n : REORG_STAGE_MAX; }
static void (*g_headers_truncate)(long keep_records);            /* the header mirror follows the archive */
void reorg_set_headers_truncate(void (*cb)(long)){ g_headers_truncate = cb; }
/* the header mirror (headers.dat) is the BEST header chain: a handoff appends
 * the winner's headers to it, and a keep-up leg that stores blocks off it is
 * rewound. Both reach the file through these; tests register arrays. */
static int (*g_mirror_append)(const unsigned char hdr80[80], long height);
static int (*g_mirror_hash_at)(long height, unsigned char out[32]);
void reorg_set_mirror_append(int (*cb)(const unsigned char*, long)){ g_mirror_append = cb; }
void reorg_set_mirror_hash_at(int (*cb)(long, unsigned char*)){ g_mirror_hash_at = cb; }
static long g_last_handoff_fork = -1;
long reorg_last_handoff_fork(void){ return g_last_handoff_fork; }
static int read_stored_header(void* st, long h, unsigned char out[80]);
static unsigned read_stored_ntx(void* st, long h);
static unsigned hdr_bits(const unsigned char hdr[80]);
/* retain OUR blocks [from..to] in the fork tree with their recorded work and
 * transaction count (getblockheader's nTx for a block reorged off) */
static long retain_branch(void* st, long from, long to){
    long n = 0; unsigned char hdr[80], w[16];
    for (long h = from; h <= to; h++){
        if (!read_stored_header(st, h, hdr) || store_chainwork_get_at(st, h, w) != 1) break;
        if (hdrtree_add_ntx(hdr, h, w, read_stored_ntx(st, h)) == 1) n++;
    }
    return n;
}
/* retain a candidate's headers above the fork with cumulative work from the fork base */
static long retain_candidate(void* st, const reorg_cand_t* c){
    unsigned char cum[16]; memset(cum, 0, 16);
    if (c->fork_height >= 0 && store_chainwork_get_at(st, c->fork_height, cum) != 1) return 0;
    long n = 0;
    for (long k = c->first_new; k < c->n; k++){
        unsigned char w[16]; block_work(w, hdr_bits(c->hdr[k])); chainwork_add(cum, cum, w);
        if (hdrtree_add(c->hdr[k], c->fork_height + 1 + (k - c->first_new), cum) == 1) n++;
    }
    return n;
}

static void (*g_index_rebuild)(void) = 0;
void reorg_set_index_rebuild(void (*cb)(void)){ g_index_rebuild = cb; }

/* ---- STO-7: the mempool this process should reconcile after a reorg ----
 *
 * INJECTED, exactly like g_index_rebuild, and default-OFF. The hermetic
 * suites drive reorg_mempool_reconcile directly with their own objects and
 * must not have reorg_execute reach into a pool they never built; only the
 * daemon, which knows the shared mempool exists in this process, registers
 * one (main.c, once the policy layer is up). */
static reorg_mempool_t g_reorg_mp;
static int             g_reorg_mp_set = 0;
void reorg_set_mempool(const reorg_mempool_t* m){
    if (!m || !m->mp){ g_reorg_mp_set = 0; return; }
    g_reorg_mp = *m; g_reorg_mp_set = 1;
}

/* Disconnected-block capture for that reconciliation. Core bounds its
 * DisconnectedBlockTransactions the same way (MAX_DISCONNECTED_TX_POOL_BYTES,
 * 20 MB) and, on overflow, drops the whole thing rather than re-offering an
 * arbitrary subset -- a partial re-offer is worse than none because it looks
 * complete. Same choice here.
 *
 * The buffer is allocated once and KEPT. A reorg is rare and this is the
 * single-threaded worker, so caching costs one 20 MB mapping in a process
 * that already maps far more, and it buys freedom from having to free on
 * each of reorg_execute's many fatal return paths -- a leak on exactly the
 * path where the operator most needs the log, not the heap, to be right. */
#define REORG_DISC_MAX_BYTES  (20u << 20)
#define REORG_DISC_MAX_BLOCKS 256
static unsigned char* g_disc_buf = 0;

/* The txids the REPLACEMENT blocks confirm, gathered as each one is
 * reconnected. The reconcile needs them to tell the two reasons a pool
 * transaction can fail to come back apart: the new branch MINED it (Core:
 * removeForBlock, BLOCK -- numbered, not published on the ZMQ sequence topic)
 * or it is simply no longer valid (conflict / reorg -- published as 'R').
 * Grown on demand and kept, like g_disc_buf. */
static unsigned char (*g_conf_ids)[32] = 0;
static long g_conf_n = 0, g_conf_cap = 0;
static void conf_collect(const unsigned char* blk, uint64_t len){
    if (len < 81) return;
    const unsigned char* p = blk + 80;
    const unsigned char* end = blk + len;
    u64 consumed;
    u64 ntx = utxo_walk_read_varint(p, end, &consumed);
    if (!consumed) return;
    p += consumed;
    static unsigned char scratch[4<<20];
    for (u64 t = 0; t < ntx; t++){
        unsigned char info[64];
        if (!tx_parse(info, p, (unsigned long)(end - p))) return;
        u64 txlen; memcpy(&txlen, info, 8);
        if (t > 0){                                    /* a coinbase is never in a pool */
            if (g_conf_n == g_conf_cap){
                long want = g_conf_cap ? g_conf_cap * 2 : 4096;
                unsigned char (*nb)[32] = realloc(g_conf_ids, (size_t)want * 32);
                if (!nb) return;   /* then those read as 'R': over-reports a departure, never hides one */
                g_conf_ids = nb; g_conf_cap = want;
            }
            if (tx_txid(g_conf_ids[g_conf_n], p, (unsigned long)txlen, scratch, sizeof scratch) == 1)
                g_conf_n++;
        }
        p += txlen;
    }
}

/* STO-7 (second half): the fork height of the most recently COMPLETED reorg,
 * -1 if none. daemon/main.c's new-block choke point processes only heights
 * last_seen_tip+1..now_tip, so after a reorg the replacement blocks at or
 * below the old tip would never reach tx_accept_block_connect_h -- and a
 * same-height replacement (possible across a retarget boundary) would fire
 * nothing at all, since now_tip never exceeds last_seen_tip. The daemon reads
 * this and rewinds its baseline to the fork so those heights are replayed. */
static long g_last_fork_height = -1;
long reorg_last_fork_height(void){ return g_last_fork_height; }

/* Has reorg_chainwork_open succeeded in THIS process? Every chainwork entry
 * point below refuses to act until it has, and this is not a nicety: the
 * chainwork fd lives at store_buf+144, and an unopened store_buf is all
 * zeroes -- so an ungated call would lseek/pwrite on FILE DESCRIPTOR 0,
 * i.e. stdin. daemon/main.c's do_outbound_sync is shared between the
 * download worker (which does open chainwork) and serve_mux's outbound legs
 * (which do not), so this is a reachable path, not a theoretical one.
 * The second thing it protects is fork choice itself: an unopened store
 * reports ZERO cumulative work for our own tip, which would make every
 * candidate chain compare as heavier. Refusing outright is the only safe
 * default for a function that can trigger a rewrite of real chain state. */
static int g_cw_open = 0;

/* ---------------- small helpers ----------------------------------------- */

/* Block hashes are printed the way explorers/RPC show them: byte-reversed,
 * WHOLE. Identical convention (and identical helper shape) to daemon/main.c's
 * log_hash_short so reorg lines can be grep-correlated against [block] lines
 * -- widened with it 2026-09-16, because eight display bytes of a mainnet hash
 * are all zeros and both helpers were emitting the same useless constant. */
static void hash_short(char out[65], const unsigned char h[32]){
    static const char hexd[]="0123456789abcdef";
    for(int k=0;k<32;k++){ unsigned char b=h[31-k]; out[k*2]=hexd[b>>4]; out[k*2+1]=hexd[b&0xf]; }
    out[64]=0;
}
/* 128-bit cumulative work, printed as fixed-width hex (high limb then low).
 * Hex rather than decimal because there is no portable 128-bit printf. */
static void work_str(char out[40], const unsigned char w[16]){
    unsigned long long lo, hi;
    memcpy(&lo, w, 8); memcpy(&hi, w+8, 8);
    snprintf(out, 40, "0x%016llx%016llx", hi, lo);
}

static long store_tip(void* st){ return (long)*(int*)((char*)st + 24); }
static int  store_idx_fd(void* st){ return *(int*)((char*)st + 8); }
static int  store_flock_fd(void* st){ return *(int*)((char*)st + 40); }

/* Our stored block hash at `h`, straight out of index.dat's positional
 * record (bytes [0..31] of the 48-byte record at h*48). Same technique
 * daemon/main.c's anchor_locator and bitcoin_store.asm's store_get_tip_hash
 * use, and for the same reason: it is readable even immediately after an
 * append, unlike the block body. */
static int our_hash_at(void* st, long h, unsigned char out[32]){
    if (h < 0) return 0;
    return pread(store_idx_fd(st), out, 32, (off_t)h * 48) == 32;
}

/* ---- read a stored block's 80-byte header without disturbing `st` -------
 * Deliberately NOT via store_get_file_fd/store_read_at: store_get_file_fd
 * goes through open_file, which closes and reassigns st's cur_blk_fd (the
 * descriptor store_append is about to keep using), and store_read_at owns
 * the +56..+127 read-fd cache region of the same struct. A private one-slot
 * fd cache keeps this loop completely side-effect-free on `st`, which
 * matters because reorg_chainwork_sync runs on the live daemon's store_buf
 * while other code is using it. */
static int  g_hdr_fd = -1;
static unsigned g_hdr_fileno = 0xffffffffu;

static void hdr_fd_close(void){
    if (g_hdr_fd >= 0) close(g_hdr_fd);
    g_hdr_fd = -1; g_hdr_fileno = 0xffffffffu;
}
static int hdr_fd_for(unsigned file_no){
    if (g_hdr_fd >= 0 && g_hdr_fileno == file_no) return g_hdr_fd;
    if (g_hdr_fd >= 0) close(g_hdr_fd);
    char name[16];
    snprintf(name, sizeof name, "blk%05u.dat", file_no);
    g_hdr_fd = open(name, O_RDONLY);
    g_hdr_fileno = (g_hdr_fd >= 0) ? file_no : 0xffffffffu;
    return g_hdr_fd;
}

/* -> 1 ok / -3 pruned (block data deliberately deleted) / 0 unavailable.
 * Block frames are [u32 len][u32 magic][raw], so the header starts at
 * data_pos+8 (same +8 skip node_serve_block uses). */
static int read_stored_header(void* st, long h, unsigned char out[80]){
    uint64_t meta[3];
    int r = store_get_at(st, (uint64_t)h, meta);
    if (r == -3) return -3;                 /* pruned: distinguishable, see below */
    if (r != 1) return 0;
    int fd = hdr_fd_for((unsigned)meta[2]);
    if (fd < 0) return 0;
    return pread(fd, out, 80, (off_t)meta[0] + 8) == 80 ? 1 : 0;
}

/* The block's transaction count (the varint after its header), 0 when the
 * block cannot be read. */
static unsigned read_stored_ntx(void* st, long h){
    uint64_t meta[3];
    if (store_get_at(st, (uint64_t)h, meta) != 1 || meta[1] < 81) return 0;
    int fd = hdr_fd_for((unsigned)meta[2]);
    if (fd < 0) return 0;
    unsigned char p[9]; size_t want = meta[1] - 80 < 9 ? (size_t)(meta[1] - 80) : 9;
    if (pread(fd, p, want, (off_t)meta[0] + 8 + 80) != (ssize_t)want) return 0;
    if (p[0] < 0xfd) return p[0];
    if (p[0] == 0xfd && want >= 3) return (unsigned)p[1] | (unsigned)p[2] << 8;
    if (p[0] == 0xfe && want >= 5) return (unsigned)p[1] | (unsigned)p[2] << 8 | (unsigned)p[3] << 16 | (unsigned)p[4] << 24;
    return 0;
}

/* Full block body, same framing skip. -> length or -1. */
static long read_stored_block(void* st, long h, unsigned char* out, uint64_t cap){
    uint64_t meta[3];
    if (store_get_at(st, (uint64_t)h, meta) != 1) return -1;
    if (meta[1] > cap) return -1;
    int fd = hdr_fd_for((unsigned)meta[2]);
    if (fd < 0) return -1;
    if (pread(fd, out, (size_t)meta[1], (off_t)meta[0] + 8) != (ssize_t)meta[1]) return -1;
    return (long)meta[1];
}

static unsigned hdr_bits(const unsigned char hdr[80]){
    unsigned b; memcpy(&b, hdr+72, 4); return b;
}

/* ===========================================================================
 * 1. CHAINWORK MAINTENANCE
 *
 * Design note (this differs from the literal wording of the stage brief, on
 * purpose). The brief suggests appending a chainwork record at each of the
 * two places a block gets stored -- node_sync's idxscan_append_locked call
 * and bitcoin_serve.asm's inbound .do_block. Instead this is a CATCH-UP
 * function that walks index.dat forward from wherever chainwork.dat ends and
 * fills the gap, called from the same loop that already calls
 * utxo_live_catchup. Reasons:
 *   - it covers BOTH writers (and any future one) with a single call site,
 *     in the one process that owns the reorg decision, instead of editing two
 *     real-time assembly paths -- one of which (.do_block) runs in a forked
 *     inbound child that has no business owning chainwork state;
 *   - it is inherently self-healing: a record missed for any reason (crash
 *     between the two writes, a block stored by a sibling process, a store
 *     restored from backup) is simply filled in on the next pass, whereas a
 *     write-time hook that misses once stays wrong forever;
 *   - the ~974k-block backfill the brief asks for as a separate one-time
 *     tool is then just this same function with max_blocks<=0, so the
 *     backfill path and the steady-state path are the same tested code.
 * The invariant it maintains is the one that actually matters: chainwork.dat
 * has exactly one cumulative record per index.dat height, always.
 * ======================================================================== */

/* ---- chainwork.dat spot check (2026-11-18) -------------------------------
 * chainwork.dat is only as good as the build that wrote it, and nothing else
 * checks it: a wrong file makes fork choice refuse a valid reorg (or accept
 * a lighter chain) while every other part of the node looks healthy. An
 * early Windows-port build wrote wrong per-header work, and that node refused
 * a valid reorg as "below -minimumchainwork". (This node's own file once
 * diverged from Core above segwit activation, 481,824, and was rewritten by
 * daemon/chainwork_build.c; block_work was not at fault there.)
 *
 * At open, a sample of records is checked: the work a record adds over the
 * one below it must equal block_work() of that height's stored header. The
 * sample is the last CW_SPOT_TAIL records and CW_SPOT_SPREAD heights spread
 * evenly from 0 to the end, so a file written by a wrong work computation is
 * caught at once. A few wrong records between samples are not; this is a
 * spot check, a few dozen header reads, not a scan.
 *
 * A header is used only when it hashes to its own index record: a corrupt
 * blk frame (block 970,357 carried our own HTTP replies over its header from
 * 2026-10-07 to 11-08) would otherwise condemn a correct file. Pruned and
 * unreadable heights are skipped; a pruned height's record may hold zero or
 * real work depending on when it was written (reorg_chainwork_sync).
 *
 * Returns the number of records checked, or -1 with *bad_h, got and want set
 * at the first record that disagrees. */
#define CW_SPOT_TAIL   8
#define CW_SPOT_SPREAD 32
static void cw_sub(unsigned char out[16], const unsigned char a[16], const unsigned char b[16]){
    uint64_t alo, ahi, blo, bhi;
    memcpy(&alo, a, 8); memcpy(&ahi, a+8, 8); memcpy(&blo, b, 8); memcpy(&bhi, b+8, 8);
    uint64_t lo = alo - blo, hi = ahi - bhi - (alo < blo);
    memcpy(out, &lo, 8); memcpy(out+8, &hi, 8);
}
static long chainwork_spot_check(void* st, long nrec, long* bad_h,
                                 unsigned char got[16], unsigned char want[16]){
    long last = nrec - 1, tip = store_tip(st), checked = 0;
    if (last > tip) last = tip;               /* records past the archive tip have no header to check */
    if (last < 0) return 0;
    long hs[CW_SPOT_TAIL + CW_SPOT_SPREAD]; int nh = 0;
    for (int i = 0; i < CW_SPOT_TAIL && last - i >= 0; i++) hs[nh++] = last - i;
    for (int i = 0; i < CW_SPOT_SPREAD; i++){
        long h = last * i / CW_SPOT_SPREAD;
        if (h < last - (CW_SPOT_TAIL - 1)) hs[nh++] = h;   /* the tail is already in */
    }
    for (int i = 0; i < nh; i++){
        long h = hs[i];
        unsigned char hdr[80], bh[32], ih[32], cum[16], below[16];
        if (read_stored_header(st, h, hdr) != 1) continue;
        block_hash(bh, hdr);
        if (!our_hash_at(st, h, ih) || memcmp(bh, ih, 32) != 0) continue;
        if (store_chainwork_get_at(st, h, cum) != 1) continue;
        if (h == 0) memset(below, 0, 16);
        else if (store_chainwork_get_at(st, h - 1, below) != 1) continue;
        cw_sub(got, cum, below);
        block_work(want, hdr_bits(hdr));
        checked++;
        if (memcmp(got, want, 16) != 0){ *bad_h = h; hdr_fd_close(); return -1; }
    }
    hdr_fd_close();
    return checked;
}

long reorg_chainwork_open(void* st){
    g_cw_open = 0;
    if (store_chainwork_init(st) != 1) return -1;
    /* store_chainwork_init zeroes the cache even when the file already has
     * records. Without this reload our own tip would look weightless and
     * EVERY candidate chain would compare as heavier. */
    long nrec = store_chainwork_reload(st);
    if (nrec < 0) return -1;
    long tip = store_tip(st);
    if (tip >= 0 && nrec > tip + 1){
        fprintf(stderr, "[chainwork] chainwork.dat (%ld records) ahead of index.dat (tip %ld) -- truncating to match\n",
                nrec, tip);
        if (store_chainwork_truncate(st, tip) != 1) return -1;
        nrec = tip + 1;
    }
    long bad_h = -1; unsigned char got[16], want[16];
    long checked = chainwork_spot_check(st, nrec, &bad_h, got, want);
    if (checked < 0){
        /* Every cumulative record from bad_h up is wrong, and the records
         * below it cannot be trusted either: the file was written by
         * something that computed work wrongly. Empty it; the caller's
         * reorg_chainwork_sync rebuilds it from the stored headers, the same
         * path that backfilled it the first time. */
        char gs[40], ws[40]; work_str(gs, got); work_str(ws, want);
        fprintf(stderr, "[chainwork] record %ld adds %s over the one below it, but its header's nBits give %s -- "
                        "chainwork.dat does not match this archive's headers; emptied it (%ld record(s)) to rebuild\n",
                bad_h, gs, ws, nrec);
        if (store_chainwork_truncate(st, -1) != 1) return -1;
    } else if (nrec > 0){
        fprintf(stderr, "[chainwork] spot check: %ld of %ld record(s) agree with their headers\n", checked, nrec);
    }
    g_cw_open = 1;
    return 1;
}

long reorg_chainwork_sync(void* st, long max_blocks){
    if (!g_cw_open) return 0;                 /* see g_cw_open's comment */
    long have = store_chainwork_reload(st);   /* == number of records present */
    if (have < 0) return -1;
    long tip = store_tip(st);
    if (tip < 0) return 0;
    long appended = 0, pruned = 0;
    for (long h = have; h <= tip; h++){
        if (max_blocks > 0 && appended >= max_blocks) break;
        unsigned char hdr[80];
        unsigned char w[16];
        int rh = read_stored_header(st, h, hdr);
        if (rh == 1){
            block_work(w, hdr_bits(hdr));
        } else if (rh == -3){
            /* PRUNED HEIGHT: recover the exact 80-byte header from headers.dat
             * (112-byte records: 80-byte header + 32-byte hash) and verify it
             * matches index.dat before computing exact block_work. Only fall
             * back to zero work if headers.dat is absent or mismatches. */
            int got_hdr = 0;
            int hfd = open("headers.dat", O_RDONLY);
            if (hfd >= 0){
                unsigned char hrec[112], bh[32], ih[32];
                if (pread(hfd, hrec, 112, (off_t)h * 112) == 112){
                    block_hash(bh, hrec);
                    if (our_hash_at(st, h, ih) && memcmp(bh, ih, 32) == 0){
                        block_work(w, hdr_bits(hrec));
                        got_hdr = 1;
                    }
                }
                close(hfd);
            }
            if (!got_hdr){
                memset(w, 0, 16);
                pruned++;
            }
        } else {
            fprintf(stderr, "[chainwork] cannot read header at height %ld -- stopping sync short (tip=%ld)\n", h, tip);
            break;
        }
        if (store_chainwork_append(st, h, w) != 1){
            fprintf(stderr, "[chainwork] append failed at height %ld\n", h);
            hdr_fd_close();
            return -1;
        }
        appended++;
    }
    hdr_fd_close();
    if (pruned)
        fprintf(stderr, "[chainwork] %ld of %ld height(s) were pruned; their work is recorded as zero (see reorg_chainwork_sync -- fork COMPARISONS stay exact, absolute totals do not)\n",
                pruned, appended);
    return appended;
}

/* ===========================================================================
 * 2. LOCATOR + HEADER INGEST
 * ======================================================================== */

/* The height sequence below MUST stay identical to daemon/locator_build.c's
 * own walk (tip, tip-1, tip-2, tip-4, tip-8, ... capped at LOCATOR_MAX,
 * clamped at 0). locator_build returns only the hashes; we need the heights
 * too, so that "the peer replied from hash X" becomes "the peer replied from
 * height H" in O(1) instead of a chain scan. The two are cross-checked below
 * (same count, and each hash re-read from the height we derived), so a future
 * change to one without the other fails loudly instead of silently locating
 * the wrong fork point. */
long reorg_build_locator(void* st, reorg_cand_t* c){
    long n = locator_build(st, (unsigned char*)c->loc);
    if (n < 0) return -1;
    c->loc_n = n;
    if (n == 0) return 0;

    long height = store_tip(st), step = 1, transitions = 0, k = 0;
    while (k < n) {
        c->loc_h[k] = height;
        k++;
        if (height == 0) break;
        long next = height - step;
        transitions++;
        if (transitions >= 2) step *= 2;
        if (next < 0) next = 0;
        height = next;
    }
    if (k != n){
        fprintf(stderr, "[reorg] INTERNAL: locator height walk (%ld) disagrees with locator_build (%ld)\n", k, n);
        return -1;
    }
    for (long i = 0; i < n; i++){
        unsigned char h32[32];
        if (!our_hash_at(st, c->loc_h[i], h32) || memcmp(h32, c->loc[i], 32) != 0){
            fprintf(stderr, "[reorg] INTERNAL: locator entry %ld does not match index.dat height %ld\n", i, c->loc_h[i]);
            return -1;
        }
    }
    return n;
}

long reorg_headers_ingest(reorg_cand_t* c, const unsigned char* payload, long plen){
    long cnt = p2p_headers_count(payload, plen);
    if (cnt < 0) return -1;
    if (cnt == 0) return 0;
    /* p2p_headers_count already proved plen >= varintlen + cnt*81, so the
     * varint length is recoverable by subtraction -- the same derivation
     * node_sync does (and, as there, the RAW count must be used, never a
     * post-cap one). */
    long varlen = plen - cnt * 81;
    if (varlen < 1 || varlen > 9) return -1;
    long added = 0;
    for (long i = 0; i < cnt && c->n < REORG_MAX_HEADERS; i++){
        const unsigned char* e = payload + varlen + i*81;
        memcpy(c->hdr[c->n], e, 80);
        block_hash(c->hash[c->n], c->hdr[c->n]);
        c->n++; added++;
    }
    return added;
}

/* ===========================================================================
 * 3. ANALYSIS
 * ======================================================================== */

/* Standalone header-chain validation: every header must satisfy its own
 * claimed PoW target, and every header after the first must chain to its
 * predecessor. This runs BEFORE anything else looks at work or heights, so a
 * garbage or hostile headers page is discarded at the cheapest possible
 * point.
 *
 * What this deliberately does NOT check: that nBits follows Bitcoin's
 * difficulty-retarget rules. Neither does cons_verify (it calls pow_check
 * against whatever target the header itself claims). A peer is therefore free
 * to serve a long chain of trivially-mined low-difficulty headers -- which is
 * exactly why fork choice below is CUMULATIVE WORK and not height: such a
 * chain scores near zero and can never out-weigh ours.
 *
 * Retarget validation is NO LONGER the gap it used to be (2026-08-27):
 * reorg_analyze below checks every candidate header's nBits against
 * GetNextWorkRequired via the shared rule engine (bitcoin_pow_rules.c, the
 * same implementation getblocktemplate and the apply path use, proven over
 * every real mainnet + testnet4 header) once base_height is known -- this
 * function cannot, because a header's REQUIRED bits depend on its height.
 * The apply path (utxo_live) enforces the same rule again at reconnect, so
 * even a path that skips analyze cannot land a bad-diffbits block. */
static int headers_chain_valid(const reorg_cand_t* c){
    for (long i = 0; i < c->n; i++){
        if (!pow_check(c->hdr[i])){
            fprintf(stderr, "[reorg] candidate REJECTED: header %ld fails proof-of-work\n", i);
            return 0;
        }
        if (i > 0 && memcmp(c->hdr[i]+4, c->hash[i-1], 32) != 0){
            fprintf(stderr, "[reorg] candidate REJECTED: header %ld prevhash does not chain to header %ld\n", i, i-1);
            return 0;
        }
    }
    return 1;
}

/* nBits schedule knobs -- INJECTED (default off) because the hermetic reorg
 * suites build synthetic chains with arbitrary bits; the daemon arms this
 * right after chainparams_select (main.c), same pattern as utxo_live's. */
static int g_rg_powr_enabled, g_rg_no_rt, g_rg_mindiff, g_rg_bip94;
static unsigned int g_rg_lim;
void reorg_set_pow_rules(int no_retarget, int allow_min_diff,
                         int enforce_bip94, unsigned int pow_limit_bits){
    g_rg_no_rt = no_retarget; g_rg_mindiff = allow_min_diff;
    g_rg_bip94 = enforce_bip94; g_rg_lim = pow_limit_bits;
    g_rg_powr_enabled = 1;
}

/* ---- VAL-5 (rest): the non-PoW header rules on the REORG path ----
 *
 * VAL-5 was closed for the boot header fetch (daemon/main.c) and for block
 * connect, and left open here: reorg_analyze checked PoW, linkage and the
 * nBits schedule, but not Core's ContextualCheckBlockHeader trio --
 * "time-too-old" (nTime <= the parent's median-time-past), "time-too-new"
 * (nTime > now + 2h) and "bad-version" (a legacy nVersion at or above a
 * BIP34/66/65 activation). A candidate chain carrying such a header was
 * evaluated on work alone, and if it won, every one of its blocks was
 * connected -- blocks Core rejects outright.
 *
 * INJECTED and default-OFF, exactly like the pow rules and for the same
 * reason: the hermetic suites build synthetic chains with arbitrary
 * timestamps and versions, and only the daemon knows the chain. */
static long g_rg_bip34_h = -1;
static int  g_rg_hdrrules_enabled = 0;
/* A NEGATIVE bip34_height disarms, so a caller that armed the rules can put
 * them back exactly as they were. Without that, "disarm" would have to be
 * spelled as some sentinel height, and a bip34_h of -1 with the rules still
 * on means `height >= -1` for every header -- i.e. the version rules firing
 * on chains that have no BIP34 at all. */
void reorg_set_header_rules(long bip34_height){
    if (bip34_height < 0){ g_rg_hdrrules_enabled = 0; return; }
    g_rg_bip34_h = bip34_height;
    g_rg_hdrrules_enabled = 1;
}

/* composite header reader for a candidate: heights above base_height come
 * from the candidate's own header run, everything at or below it from the
 * archive (80-byte pread via the cached read fds). */
typedef struct { void* st; const reorg_cand_t* c; } rg_powr_ctx;
extern int store_rd_fd(void* st, unsigned file_no);
static int rg_hdr_at(void* vctx, long h, unsigned char hdr[80]){
    const rg_powr_ctx* x = (const rg_powr_ctx*)vctx;
    if (h > x->c->base_height){
        long i = h - x->c->base_height - 1;
        if (i < 0 || i >= x->c->n) return 0;
        memcpy(hdr, x->c->hdr[i], 80);
        return 1;
    }
    uint64_t meta[3];                       /* store_get_at's declared out type */
    if (store_get_at(x->st, (uint64_t)h, meta) != 1) return 0;
    int fd = store_rd_fd(x->st, (unsigned)meta[2]);
    if (fd < 0) return 0;
    /* +8 skips the [len][magic] frame header -- store_read_meta's own
     * pread does exactly this (bitcoin_store_fast.asm) */
    return pread(fd, hdr, 80, (off_t)meta[0] + 8) == 80 ? 1 : 0;
}

/* Median-time-past of the 11 headers ENDING at `h`, read through the
 * composite reader so ancestors come from the candidate run above the attach
 * point and from the archive at or below it -- the same view pow_check_bits
 * uses for the retarget window. Returns 0 if the window is not fully
 * readable, and the caller then skips the floor for that header rather than
 * evaluating it against a window that does not exist. */
/* Core's GetMedianTimePast at h: the median of the up-to-11 headers ending
 * there -- fewer below height 10, exactly as Core's window is (CON-13, audit
 * 2026-10-23: a short window used to disable the floor). 0 = a header in the
 * window is unreadable; the caller refuses. */
static int rg_mtp_at(void* vctx, long h, unsigned long* out){
    unsigned int t[11];
    int n = 0;
    for (long k = h; k > h - 11 && k >= 0; k--){
        unsigned char hdr[80];
        if (!rg_hdr_at(vctx, k, hdr)) return 0;
        memcpy(&t[n++], hdr + 68, 4);
    }
    if (n == 0) return 0;
    for (int a2 = 1; a2 < n; a2++){                    /* insertion sort, n <= 11 */
        unsigned int v = t[a2]; int j = a2 - 1;
        while (j >= 0 && t[j] > v){ t[j+1] = t[j]; j--; }
        t[j+1] = v;
    }
    *out = (unsigned long)t[n/2];
    return 1;
}

static int g_pure_disconnect = 0;                 /* CC-10: reorg_disconnect_to() */
static int g_no_retain = 0;                       /* chain_drop_mutated_block: the branch is not left */
static int (*g_invalid_fn)(const unsigned char[32]) = 0;
void reorg_set_invalid_fn(int (*fn)(const unsigned char hash[32])){ g_invalid_fn = fn; }
long reorg_analyze(void* st, reorg_cand_t* c){
    if (c->n <= 0) return 0;
    if (g_invalid_fn)                                   /* CC-10: invalidateblock */
        for (long k = 0; k < c->n; k++)
            if (g_invalid_fn(c->hash[k])){
                fprintf(stderr, "[reorg] candidate REFUSED: it contains a block the operator invalidated (index %ld of %ld)\n", k, c->n);
                return 0;
            }
    if (!g_cw_open){
        fprintf(stderr, "[reorg] refusing to evaluate a candidate chain: chainwork is not open in this process (our own tip would weigh zero, so EVERY chain would look heavier)\n");
        return -1;
    }
    if (!headers_chain_valid(c)) return -1;

    if (reorg_chainwork_sync(st, 0) < 0){
        fprintf(stderr, "[reorg] chainwork sync failed -- refusing to evaluate candidate\n");
        return -1;
    }
    long tip = store_tip(st);
    c->our_tip = tip;
    if (tip < 0) return 0;              /* empty store: plain IBD, not a reorg */

    /* ---- where does hdr[0] attach to OUR chain? The peer answers a
     * getheaders from the first locator hash it recognises, so hdr[0]'s
     * prevhash is normally one of the hashes we sent -- an O(loc_n) lookup
     * that yields the height directly. ---- */
    c->base_height = -1;
    for (long i = 0; i < c->loc_n; i++){
        if (memcmp(c->hdr[0]+4, c->loc[i], 32) == 0){ c->base_height = c->loc_h[i]; break; }
    }
    if (c->base_height < 0){
        /* Fall back to a bounded scan back from our tip, for a peer that
         * answered from something other than a locator entry (an unsolicited
         * headers announcement, say). Bounded by REORG_SCAN_BACK: a search
         * bound only -- a deeper fork attaches through the locator, which
         * reaches genesis. */
        for (long h = tip; h >= 0 && h > tip - REORG_SCAN_BACK - 1; h--){
            unsigned char h32[32];
            if (!our_hash_at(st, h, h32)) break;
            if (memcmp(c->hdr[0]+4, h32, 32) == 0){ c->base_height = h; break; }
        }
    }
    if (c->base_height < 0){
        fprintf(stderr, "[reorg] candidate REJECTED: its first header attaches to no locator entry and no block within %d of our tip\n",
                REORG_SCAN_BACK);
        return -1;
    }

    /* ---- nBits schedule: every candidate header must carry exactly the
     * bits GetNextWorkRequired demands for its height (Core's bad-diffbits).
     * Heights are known now that base_height is: hdr[i] sits at
     * base_height+1+i. The composite reader serves ancestors from the
     * candidate run itself above the attach point and from the archive at or
     * below it. -1 (unreadable ancestor) rejects: refusing to evaluate is
     * safer than accepting unevaluated. ---- */
    if (g_rg_powr_enabled){
        rg_powr_ctx x = { st, c };
        for (long i = 0; i < c->n; i++){
            long h = c->base_height + 1 + i;
            int pr = pow_check_bits(h, c->hdr[i], rg_hdr_at, &x,
                                    g_rg_no_rt, g_rg_mindiff, g_rg_bip94, g_rg_lim);
            if (pr != 1){
                fprintf(stderr, "[reorg] candidate REJECTED: header %ld (height %ld) bad-diffbits\n", i, h);
                return -1;
            }
        }
    }

    /* ---- VAL-5 (rest): ContextualCheckBlockHeader on every candidate ---- */
    if (g_rg_hdrrules_enabled){
        rg_powr_ctx x = { st, c };
        long now = (long)time(NULL);
        for (long i = 0; i < c->n; i++){
            long h = c->base_height + 1 + i;
            const char* why = "?";
            unsigned long pmtp = 0;
            unsigned char phdr[80];
            /* CON-13: an unreadable parent window refuses (it used to pass a
             * 0 floor, i.e. accept the header unevaluated) */
            if (!rg_mtp_at(&x, h - 1, &pmtp) || !rg_hdr_at(&x, h - 1, phdr)){
                fprintf(stderr, "[reorg] candidate REJECTED: header %ld (height %ld): the parent's median-time-past window is unreadable\n", i, h);
                return -1;
            }
            unsigned long long hflags = script_flags_for_block((unsigned long long)h, c->hash[i]);
            if (!hdr_contextual_ok(h, c->hdr[i], pmtp, now, hflags, g_rg_bip34_h, &why)
                || !hdr_timewarp_ok(h, c->hdr[i], phdr, g_rg_bip94, &why)){   /* CON-8 */
                fprintf(stderr, "[reorg] candidate REJECTED: header %ld (height %ld) %s\n", i, h, why);
                return -1;
            }
        }
    }

    /* ---- FORK-POINT WALK: advance along both chains together from
     * base_height while the hashes agree. The first disagreement is the
     * divergence; the height below it is the true common ancestor, which may
     * be well ABOVE base_height because the locator is sparse. ---- */
    long h = c->base_height, i = 0;
    while (i < c->n && h + 1 <= tip){
        unsigned char ours[32];
        if (!our_hash_at(st, h+1, ours)) break;
        if (memcmp(ours, c->hash[i], 32) != 0) break;
        h++; i++;
    }
    c->fork_height = h;
    c->first_new = i;

    if (i >= c->n){
        /* every candidate header is already on our chain -- peer is behind or level */
        return 0;
    }
    if (h >= tip){
        /* the candidate simply continues our tip: ordinary sync, not a reorg */
        return 0;
    }

    /* CON-10: no depth gate. Core has none; the pre-flight in
     * reorg_execute refuses a disconnect whose blocks or undo are missing
     * before anything is changed. */

    /* ---- defensive re-assert: the first genuinely-new header must chain to
     * the fork point we just computed. Implied by the walk above, but this is
     * the hinge the entire disconnect depends on, so it is checked outright
     * rather than reasoned about. ---- */
    {
        unsigned char fh[32];
        if (!our_hash_at(st, c->fork_height, fh) ||
            memcmp(c->hdr[c->first_new]+4, fh, 32) != 0){
            fprintf(stderr, "[reorg] candidate REJECTED: first new header does not chain to fork point %ld\n", c->fork_height);
            return -1;
        }
    }

    /* ---- CUMULATIVE WORK. cand = work(fork_height) + sum of per-header work
     * over the replacement branch; ours = the cached cumulative tip work.
     * Computed from headers alone -- no block bodies needed to decide. ---- */
    unsigned char base[16];
    memset(base, 0, 16);
    if (c->fork_height >= 0 && store_chainwork_get_at(st, c->fork_height, base) != 1){
        fprintf(stderr, "[reorg] candidate REJECTED: no chainwork record at fork height %ld\n", c->fork_height);
        return -1;
    }
    unsigned char cand[16];
    memcpy(cand, base, 16);
    for (long k = c->first_new; k < c->n; k++){
        unsigned char w[16];
        block_work(w, hdr_bits(c->hdr[k]));
        chainwork_add(cand, cand, w);
    }
    memcpy(c->cand_work, cand, 16);
    store_chainwork_get_tip(st, c->our_work);

    char cw[40], ow[40];
    work_str(cw, c->cand_work); work_str(ow, c->our_work);
    fprintf(stderr, "[reorg] detected competing chain at height %ld, work=%s vs ours=%s (our tip=%ld, candidate adds %ld blocks)\n",
            c->fork_height, cw, ow, tip, c->n - c->first_new);

    /* Heavier than ours is necessary but not sufficient: a candidate that
     * does not clear -minimumchainwork is a low-work chain we refuse to
     * commit to, however it compares to our tip. */
    if (chainwork_cmp(c->cand_work, c->our_work) > 0){
        if (!reorg_work_meets_minimum(c->cand_work)){
            char cwb[40]; work_str(cwb, c->cand_work);
            fprintf(stderr, "[reorg] REFUSED: candidate work=%s is below -minimumchainwork; "
                            "not reorganising onto a low-work chain\n", cwb);
            reorg_alert("low-work-chain-refused");
            return 1;
        }
        return 2;
    }
    return 1;
}

/* ===========================================================================
 * 4. EXECUTION (disconnect + reconnect)
 * ======================================================================== */

static double now_s(void){
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + ts.tv_nsec/1e9;
}

long reorg_execute(void* st, long fork_height, long nblocks,
                   reorg_block_src src, void* srcctx){
    double t0 = now_s();
    long tip = store_tip(st);
    if (fork_height > tip){
        fprintf(stderr, "[reorg] refusing: fork height %ld is above our tip %ld\n", fork_height, tip);
        return 0;
    }
    if (fork_height < 0){   /* genesis is never disconnected (this was implied by the old depth cap on short chains) */
        fprintf(stderr, "[reorg] refusing: fork height %ld is below genesis\n", fork_height);
        return 0;
    }
    /* 3.3 (UTXO_INLINE_CONNECT_SCOPE, 2026-09-06): heights above the
     * CONNECTED tip were stored but never applied -- the parallel downloader
     * runs the archive far ahead of utxo_live, and a block that failed to
     * connect sits at applied+1. There is nothing to unapply for them: no
     * undo file, no coins to restore. They are dropped from the archive by
     * the truncate below, and only the connected part [fork+1 .. applied]
     * goes through pre-flight and unapply. Before this the pre-flight
     * refused ("undo records=0 but block spends N inputs") and an
     * invalidateblock -- or 3.3's own rejection of a bad block -- was
     * impossible during any backlog. */
    long applied = utxo_live_applied_height();
    long conn_top = applied < tip ? applied : tip;      /* highest CONNECTED height in the archive */
    /* CON-10: no disconnect-depth cap (Core has none); the pre-flight below
     * proves every height in (fork_height, conn_top] unappliable first. */
    if (tip > conn_top){
        long drop_lo = (fork_height > conn_top ? fork_height : conn_top) + 1;   /* 2026-09-24: never below the fork */
        fprintf(stderr, "[reorg] heights %ld..%ld are stored but were never connected (applied %ld): dropped without unapply\n",
                drop_lo, tip, applied);
    }
    if (nblocks <= 0 && !g_pure_disconnect){
        fprintf(stderr, "[reorg] refusing: no replacement blocks supplied\n");
        return 0;
    }

    static unsigned char blkbuf[REORG_BLOCK_BUF];

    /* ---------------- TAKE THE APPEND LOCK FOR THE WHOLE OPERATION ------
     * The other writer into this archive is an inbound serve child's
     * .do_block, which appends through store_append_shared and takes this
     * same flock (st+40, main.c's append.lock). A reorg must exclude it for
     * the ENTIRE window -- pre-flight, disconnect, truncate AND the whole
     * reconnect loop -- because a block appended by a sibling at any point
     * in that window lands on a chain that is mid-rewrite.
     *
     * This originally only covered disconnect+truncate, and even that hold
     * was illusory once reconnect started: idxscan_append_locked delegates to
     * store_append_shared, whose unconditional LOCK_UN on the way out would
     * have released OUR outer hold after the very first reconnected block.
     * The reconnect loop below therefore uses idxscan_append_nolocked, which
     * is the same append with the flock pair removed, so the hold taken here
     * survives to the single release at the end.
     *
     * If no flock fd is configured (st+40 unset -- standalone tools and some
     * tests), `locked` stays 0 and the reconnect loop falls back to the
     * self-locking append: strictly no worse than before, and correct in a
     * single-writer setting. */
    int lfd = store_flock_fd(st);
    int locked = 0;
    if (lfd > 0 && flock(lfd, LOCK_EX) == 0) locked = 1;
    else if (lfd > 0) fprintf(stderr, "[reorg] WARNING: could not take the append lock; proceeding with per-append locking only\n");

    /* ---------------- PRE-FLIGHT (non-destructive) ----------------------
     * Prove, for every height we intend to disconnect, that (a) the block is
     * readable and (b) its undo data is present and record-for-record
     * complete. Failing here costs nothing; failing halfway through step 8
     * would leave a corrupted UTXO set. */
    for (long h = conn_top; h > fork_height; h--){
        long len = read_stored_block(st, h, blkbuf, sizeof blkbuf);
        if (len < 81){
            fprintf(stderr, "[reorg] refusing: cannot read block at height %ld (len=%ld)\n", h, len);
            hdr_fd_close();
            if (locked) flock(lfd, LOCK_UN);
            return 0;
        }
        if (!utxo_live_can_unapply(blkbuf, (uint64_t)len, h)){
            fprintf(stderr, "[reorg] refusing: height %ld cannot be safely unapplied (see the pre-flight line above)\n", h);
            hdr_fd_close();
            if (locked) flock(lfd, LOCK_UN);
            return 0;
        }
    }

    /* STO-7: capture the blocks about to be disconnected so their
     * transactions can be re-offered to the mempool once the new branch is
     * connected (Core's disconnectpool). Captured HERE and not re-read
     * afterwards because archive_truncate_safe below unlinks the bytes. */
    size_t         disc_off[REORG_DISC_MAX_BLOCKS];
    uint32_t       disc_len[REORG_DISC_MAX_BLOCKS];
    long           ndisc = 0;
    size_t         disc_used = 0;
    int            disc_overflow = 0;
    if (g_reorg_mp_set){
        if (!g_disc_buf) g_disc_buf = (unsigned char*)malloc(REORG_DISC_MAX_BYTES);
        if (!g_disc_buf){
            disc_overflow = 1;
            fprintf(stderr, "[reorg] disconnect capture: %u-byte buffer allocation failed; "
                            "the disconnected branch's transactions will not be re-offered\n",
                    REORG_DISC_MAX_BYTES);
        }
    }

    /* The branch about to be disconnected stays known (Core keeps every
     * header it has seen): getblockheader answers for its blocks with
     * confirmations -1, which LND's wallet needs to walk back to the fork.
     * 2026-11-04: only the large-reorg handoff and the best-header gate
     * retained it before (they still do; a second add is a no-op); the
     * staged reorg and invalidateblock dropped it. Not for a mutated block:
     * its hash is the real chain's, fetched again next. */
    if (!g_no_retain){
        long kept = retain_branch(st, fork_height + 1, tip);
        if (kept > 0) fprintf(stderr, "[reorg] %ld header(s) of the branch being disconnected retained in the fork tree\n", kept);
    }

    /* ------------------------ point of no return ------------------------ */
    /* never-connected heights (3.3): no unapply, no applied-height step; a
     * stale undo file from a failed apply attempt is discarded so a block
     * later reconnected at that height starts clean */
    for (long h = tip; h > conn_top && h > fork_height; h--){
        if (undo_discard(h) < 0){
            fprintf(stderr, "[reorg] FATAL: undo_discard(%ld) failed during disconnect\n", h);
            if (locked) flock(lfd, LOCK_UN);
            hdr_fd_close();
            return -1;
        }
    }
    for (long h = conn_top; h > fork_height; h--){
        long len = read_stored_block(st, h, blkbuf, sizeof blkbuf);
        if (len < 81){
            fprintf(stderr, "[reorg] FATAL: block at height %ld became unreadable mid-disconnect\n", h);
            if (locked) flock(lfd, LOCK_UN);
            hdr_fd_close();
            return -1;
        }
        unsigned char bh[32]; block_hash(bh, blkbuf);
        char hs[65]; hash_short(hs, bh);
        fprintf(stderr, "[reorg] disconnecting height %ld hash=%s..\n", h, hs);
        if (g_reorg_mp_set && !disc_overflow){
            if (ndisc >= REORG_DISC_MAX_BLOCKS ||
                disc_used + (size_t)len > REORG_DISC_MAX_BYTES){
                disc_overflow = 1;
                fprintf(stderr, "[reorg] disconnect capture exceeded %u bytes / %d blocks at height %ld; "
                                "dropping the whole capture -- a partial re-offer would read as complete\n",
                        REORG_DISC_MAX_BYTES, REORG_DISC_MAX_BLOCKS, h);
            } else {
                memcpy(g_disc_buf + disc_used, blkbuf, (size_t)len);
                disc_off[ndisc] = disc_used;
                disc_len[ndisc] = (uint32_t)len;
                ndisc++;
                disc_used += (size_t)len;
            }
        }
        /* ---- STO-1 (audit 2026-09-03): CLAIM h-1 BEFORE doing the work ----
         *
         * Each utxo_live_unapply_block is durable the instant it returns --
         * its restores and deletes go through the WAL -- but the persisted
         * applied height used to be rewritten only ONCE, after the whole
         * loop. Nothing marked "disconnect in progress". A crash partway
         * through left the set at T-k while utxo_applied_height.dat still
         * said T, with the undo files for those heights already discarded:
         * boot's recovery looked for undo_(T+1), found nothing, reported
         * "nothing to do", and catch-up saw tip <= applied and did nothing
         * either. Coins spent in T-k+1..T were live again, and nothing said
         * so -- the failure was silent because tip == applied, so even the
         * boot guard added earlier cannot see it.
         *
         * Persisting h-1 FIRST inverts which way a crash can leave things.
         * The window becomes "applied says h-1, the set still has h applied,
         * and undo_h is still on disk" -- which is exactly the state
         * utxo_live_recover_partial_block already repairs: it scans upward
         * from applied+1 for undo files and rolls those heights back,
         * descending. This reuses that machinery rather than adding a second
         * recovery path.
         *
         * It needs unapply to be IDEMPOTENT, because a crash between the
         * unapply and its undo_discard leaves undo_h present and recovery
         * will replay it. It is: del_created_on_output looks the output up
         * and no-ops when it is absent (its own comment covers exactly this
         * "already spent / never created" case), and undo_restore_cb treats
         * a duplicate put (r == 0) as success. Both were written for the
         * crash-mid-APPLY path and hold here unchanged.
         *
         * A failed persist is fatal rather than a warning: continuing would
         * unapply h with applied still claiming h, which is the very state
         * this ordering exists to make unreachable. */
        if (!utxo_live_rewind_to(h - 1)){
            fprintf(stderr, "[reorg] FATAL: could not persist applied height %ld before "
                            "disconnecting %ld -- refusing to unapply, because a crash now "
                            "would leave the set rewound with a stale applied height\n",
                    h - 1, h);
            reorg_alert("applied-height-persist-failed-before-disconnect");
            if (locked) flock(lfd, LOCK_UN);
            hdr_fd_close();
            return -1;
        }
        if (!utxo_live_unapply_block(blkbuf, (uint64_t)len, h)){
            fprintf(stderr, "[reorg] FATAL: unapply failed at height %ld -- UTXO set is now PARTIALLY rewound and must be rebuilt from the archive\n", h);
        reorg_alert("utxo-partially-rewound-rebuild-required");
            if (locked) flock(lfd, LOCK_UN);
            hdr_fd_close();
            return -1;
        }
        /* ZMQ `sequence`: Core's BlockDisconnected, one 'D' per block, tip
         * first -- for CONNECTED heights only, which are the ones that were
         * announced with a 'C' (the never-connected heights above conn_top
         * were stored, not connected, and are dropped without one). */
        mempool_seq_block(bh, 'D');
    }
    hdr_fd_close();   /* the blk files may be about to be truncated/unlinked */

    /* Rewind all three tips together -- block store, chainwork, applied UTXO
     * height. Any one of them left ahead of the others is the state that
     * actually corrupts (see this file's header comment).
     *
     * archive_truncate_safe, not a bare store_truncate_to: on an archive
     * that isn't laid out in height order below fork_height (the parallel
     * chunked downloader can produce this -- see PLAN_SCRIPT_VERIFY.md's
     * "Related known issues"), a bare store_truncate_to safely refuses
     * (see store_layout_monotonic's header comment for why it must refuse
     * rather than guess) and this reorg would FATAL out here, leaving a
     * won reorg it cannot actually complete. archive_truncate_safe instead
     * falls back to the always-safe, index-only store_truncate_index_only
     * in that case -- disconnected heights' block bytes go unreclaimed on
     * disk rather than the reorg failing outright. */
    int used_index_only = 0;
    if (archive_truncate_safe(st, fork_height, &used_index_only) != 1){
        fprintf(stderr, "[reorg] FATAL: archive_truncate_safe(%ld) failed\n", fork_height);
        if (locked) flock(lfd, LOCK_UN);
        return -1;
    }
    if (used_index_only){
        fprintf(stderr, "[reorg] NOTE: archive below height %ld is not laid out in height order -- used the\n", fork_height);
        fprintf(stderr, "[reorg]   index-only truncate fallback; disconnected block bytes remain on disk, unreclaimed.\n");
    }
    if (store_chainwork_truncate(st, fork_height) != 1){
        fprintf(stderr, "[reorg] FATAL: store_chainwork_truncate(%ld) failed\n", fork_height);
        if (locked) flock(lfd, LOCK_UN);
        return -1;
    }
    /* Invalidate bitcoin_store_fast.asm's read-fd cache. store_truncate_to
     * ftruncates the boundary blk file and UNLINKS every later one, but a
     * descriptor cached in that region still refers to the old inode -- so a
     * subsequent store_read_at (which is how daemon/utxo_live.c reads every
     * block) could keep serving bytes out of a file that is no longer part of
     * the chain, or out of a deleted inode that a later rollover has since
     * replaced by a same-named new file. Same invalidation store_prune needs,
     * and the reason store_rd_close documents itself as "shutdown / post-prune
     * invalidation". */
    store_rd_close(st);
    /* STO-1: the applied height was already walked down to fork_height one
     * block at a time by the loop above, each step persisted BEFORE its
     * unapply. This call is now a confirmation rather than the only commit --
     * kept because the loop does not run at all when tip == fork_height, and
     * because a redundant write of the value it already holds costs nothing
     * and keeps the invariant obvious at the end of the disconnect. */
    /* 2026-09-24: a rewind never moves the apply FORWARD. With the fork
     * above the connected tip nothing was disconnected, and this call used to
     * set -- and persist -- the applied height to the fork, marking every
     * block between as connected without applying one (testnet4 node B,
     * Mac Studio: 153,876 -> the fork, 153,877..887 never applied). */
    { long ap_after = utxo_live_applied_height();
      if (ap_after < 0 || fork_height <= ap_after){
          if (!utxo_live_rewind_to(fork_height)){
              fprintf(stderr, "[reorg] WARNING: could not persist the rewound applied height %ld (next boot may re-apply from an older height, which is safe)\n", fork_height);
          }
      } }
    if (g_index_rebuild) g_index_rebuild();

    /* NOTE: the append lock is deliberately NOT released here -- it is held
     * through the reconnect loop below and dropped once at the very end. */

    /* ---------------- RECONNECT ---------------- */
    long connected = 0;
    g_conf_n = 0;                      /* this reorg's confirmed set starts empty */
    for (long i = 0; i < nblocks; i++){
        long len = src(srcctx, i, blkbuf, sizeof blkbuf);
        if (len < 81){
            fprintf(stderr, "[reorg] FATAL: replacement block %ld unavailable (len=%ld) -- chain left at height %ld\n",
                    i, len, store_tip(st));
            if (locked) flock(lfd, LOCK_UN);
            return -1;
        }
        /* Re-verify at connect time even though the staging path already
         * did: staging and connecting are separated by every destructive
         * step above, and this is the last chance to refuse bad bytes before
         * they enter the archive. */
        static unsigned char scratch[1<<20];
        if (!cons_verify(blkbuf, len, scratch, (unsigned)(sizeof scratch / 32))){   /* CON-14: a count of 32-byte slots, not bytes */
            fprintf(stderr, "[reorg] FATAL: replacement block %ld failed cons_verify -- chain left at height %ld\n",
                    i, store_tip(st));
            if (locked) flock(lfd, LOCK_UN);
            return -1;
        }
        if (store_validates_prevhash(st, blkbuf) != 1){
            fprintf(stderr, "[reorg] FATAL: replacement block %ld does not chain to the current tip -- chain left at height %ld\n",
                    i, store_tip(st));
            if (locked) flock(lfd, LOCK_UN);
            return -1;
        }
        unsigned char bh[32]; block_hash(bh, blkbuf);
        long ap_pre = utxo_live_applied_height();
        long next_h = store_tip(st) + 1;
        if (ap_pre >= 0 && next_h == ap_pre + 1){
            extern long utxo_live_dryrun_block(const unsigned char*, uint64_t, long) __attribute__((weak));
            if (utxo_live_dryrun_block && utxo_live_dryrun_block(blkbuf, (uint64_t)len, next_h) != 1){
                fprintf(stderr, "[reorg] FATAL: replacement block %ld failed UTXO dry-run before archive append (height %ld)\n",
                        i, next_h);
                if (locked) flock(lfd, LOCK_UN);
                return -1;
            }
        }
        long h = locked ? idxscan_append_nolocked(st, bh, blkbuf, len)
                        : idxscan_append_locked(st, bh, blkbuf, len);
        if (h < 0){
            fprintf(stderr, "[reorg] FATAL: store append failed for replacement block %ld\n", i);
            if (locked) flock(lfd, LOCK_UN);
            return -1;
        }
        unsigned char w[16];
        block_work(w, hdr_bits(blkbuf));
        if (store_chainwork_append(st, h, w) != 1){
            int rb_io = 0;
            (void)archive_truncate_safe(st, h - 1, &rb_io);
            store_rd_close(st);
            fprintf(stderr, "[reorg] FATAL: chainwork append failed at height %ld\n", h);
            if (locked) flock(lfd, LOCK_UN);
            return -1;
        }
        long ap_now = utxo_live_applied_height();
        int apply_now = ap_now < 0 || h == ap_now + 1;
        if (apply_now){
            if (!utxo_live_apply_block(blkbuf, (uint64_t)len, h)){
                int rb_io = 0;
                (void)archive_truncate_safe(st, h - 1, &rb_io);
                (void)store_chainwork_truncate(st, h - 1);
                store_rd_close(st);
                fprintf(stderr, "[reorg] FATAL: UTXO apply failed at height %ld (archive rolled back to %ld)\n", h, h - 1);
                if (locked) flock(lfd, LOCK_UN);
                return -1;
            }
            if (!utxo_live_rewind_to(h)){
                fprintf(stderr, "[reorg] FATAL: could not persist applied height %ld -- aborting reorg\n", h);
                if (locked) flock(lfd, LOCK_UN);
                return -1;
            }
        }
        char hs[65]; hash_short(hs, bh);
        if (apply_now) fprintf(stderr, "[reorg] reconnecting height %ld hash=%s..\n", h, hs);
        else           fprintf(stderr, "[reorg] storing height %ld hash=%s.. (the apply is at %ld: the catch-up connects it in order)\n", h, hs, ap_now);
        connected++;
        /* the txids this replacement block confirms, for the reconcile's
         * mined-vs-removed call (reorg_mempool_reconcile_ex) */
        if (g_reorg_mp_set) conf_collect(blkbuf, (uint64_t)len);
    }

    if (g_index_rebuild) g_index_rebuild();

    /* ---- STO-7: MEMPOOL RECONCILIATION ----
     *
     * The old note here said there was no mempool in this process to
     * reconcile, because bitcoin_serve.asm's mp_area is a private BSS object
     * per inbound child. That stopped being true when the shared pool landed:
     * mempool_configure allocates mp_ext_area/mp_ext_polstate before the fork
     * and the download worker -- this process, the one that owns the reorg
     * decision -- writes to it through tx_accept. The stale rationale was
     * leaving a real gap: transactions confirmed only on the losing branch
     * were dropped from relay, and transactions the replacement blocks
     * confirmed at heights <= last_seen_tip were never removed from the pool,
     * so getblocktemplate could build a block spending already-spent prevouts.
     *
     * reorg_mempool_reconcile does a full rebuild against the CURRENT
     * confirmed UTXO set -- which is why it runs HERE, after the reconnect
     * loop has applied every replacement block, and not between the disconnect
     * and the reconnect. Transactions the new branch confirmed simply fail to
     * re-add (their prevouts are spent); transactions only the losing branch
     * held are offered from the capture above and re-enter if they are still
     * valid. Both directions fall out of the one rebuild.
     *
     * Blocks are offered oldest-first, so an intra-branch parent is seen
     * before its child. */
    if (g_reorg_mp_set){
        extern void tx_accept_set_tip(long) __attribute__((weak));
        long new_ap = utxo_live_applied_height();
        if (tx_accept_set_tip && new_ap >= 0) tx_accept_set_tip(new_ap);
        const unsigned char* dptr[REORG_DISC_MAX_BLOCKS];
        uint32_t             dlen[REORG_DISC_MAX_BLOCKS];
        long                 n = disc_overflow ? 0 : ndisc;
        /* The capture loop ran newest-first (h descending); reverse it. */
        for (long i = 0; i < n; i++){
            dptr[i] = g_disc_buf + disc_off[n - 1 - i];
            dlen[i] = disc_len[n - 1 - i];
        }
        long after = reorg_mempool_reconcile_ex(&g_reorg_mp, n ? dptr : NULL, n ? dlen : NULL, n,
                                                (const unsigned char (*)[32])g_conf_ids, g_conf_n);
        if (after < 0){
            /* Not fatal: the chain is already correct and durable. A failed
             * rebuild leaves the pool possibly holding now-invalid entries,
             * which the accept path and the next block connect will shed. */
            fprintf(stderr, "[reorg] WARNING: mempool reconcile failed (allocation); the pool may briefly hold transactions the new branch invalidates\n");
        } else {
            fprintf(stderr, "[reorg] mempool reconciled: %ld transaction(s) remain%s\n",
                    after,
                    disc_overflow ? " (disconnected branch NOT re-offered: capture overflowed)"
                                  : "");
        }
    } else {
        fprintf(stderr, "[reorg] mempool NOT reconciled: no mempool registered in this process (reorg_set_mempool was never called). Any pool in this process may hold transactions that the new branch invalidates.\n");
    }

    g_last_fork_height = fork_height;

    unsigned char tiph[32]; char hs[65] = "(none)";
    if (store_get_tip_hash(st, tiph) == 1) hash_short(hs, tiph);
    fprintf(stderr, "[reorg] complete: new tip height=%ld hash=%s.. (%.2fs, -%ld +%ld blocks)\n",
            store_tip(st), hs, now_s()-t0, tip - fork_height, connected);
    /* The single release for the whole operation. Everything above -- the
     * pre-flight, the disconnect, the truncate and every reconnect append --
     * ran under one continuous hold of this lock. */
    if (locked) flock(lfd, LOCK_UN);
    return 1;
}

/* ===========================================================================
 * 5. MEMPOOL RECONCILIATION
 *
 * Strategy: FULL REBUILD, not a surgical unregister.
 *
 * bitcoin_mempool_policy.c has no public way to remove one transaction from
 * its ancestor/descendant graph (daemon/tx_accept.c's own header comment
 * calls this out). Adding one would mean unwinding anc_cnt/anc_bytes/
 * desc_cnt/desc_bytes across a parent chain, plus compacting three parallel
 * arrays whose entries reference each other by INDEX -- every claim's
 * `claimer` and every node's `parent[]` would have to be renumbered. That is
 * a lot of new, subtly-order-dependent code on a path that runs at most a
 * few times a year.
 *
 * The policy state is a flat, zero-initialisable buffer, so a rebuild is
 * simply: snapshot the current mempool, add the disconnected blocks'
 * transactions to the candidate list, empty the structural mempool,
 * mpool_policy_state_init the policy state, and offer every candidate back
 * through the NORMAL mpool_policy_add path. That gets both required
 * behaviours out of one mechanism and with zero new policy code:
 *   - EVICTION: a transaction whose prevouts the winning branch already
 *     spent no longer resolves, so mpool_policy_add rejects it. This also
 *     covers transactions that are simply confirmed on the new branch --
 *     their inputs are spent there too.
 *   - REINJECTION: a transaction that was confirmed only on the losing
 *     branch is now unconfirmed again; if its inputs still resolve it is
 *     re-accepted, with fees/RBF/ancestor limits re-checked exactly as they
 *     would be for a freshly relayed transaction.
 *
 * Ordering: parents must be offered before children or the child is rejected
 * for an unresolvable input. Rather than topologically sorting, the offer
 * pass simply repeats while it keeps making progress (a child accepted on
 * pass 2 after its parent landed on pass 1), bounded by the candidate count.
 *
 * THE ZMQ `sequence` TOPIC (2026-09-19) is why this section had to change,
 * and why it changed the way it did. The rebuild was the one mempool
 * mutation with no removal events at all -- raw mpool_del -- which is what
 * kept -zmqpubsequence refused. Two ways to close it:
 *   (a) make the reconcile SURGICAL, as Core's is (re-add the disconnected
 *       blocks' transactions, then remove only what the new tip invalidates)
 *       and let the policy hook publish as it goes; or
 *   (b) keep the rebuild, hold the hook while it runs, and publish the NET
 *       difference between the pool before and after.
 * (b) is what is here. The two produce the same events -- a subscriber can
 * only observe membership, and the net difference IS the membership change
 * -- while (a) would replace a validated, audited reconcile (MEM-8, STO-7)
 * with new policy code on a path that runs a few times a year, which is the
 * trade this section's first paragraph already declined. What (b) cannot
 * reproduce exactly is the INTERLEAVING of a multi-block reorg: Core
 * publishes D, then per connected block its conflict R's, then the re-adds,
 * then C; here the D's come from the disconnect loop, the R's and A's from
 * this one reconcile, and the C's from the daemon's block-connect choke point
 * afterwards. A pure one-block disconnect (invalidateblock) is identical.
 * docs/CORE_DIVERGENCES.md records the rest.
 * ======================================================================== */

typedef struct { unsigned char txid[32]; const unsigned char* tx; unsigned long len; } rtx_t;

/* Enumerate the structural mempool directly. Layout per mempool_slot.h and
 * bitcoin_mempool.asm's header comment: +0 n, +8 mask, +16 blob, +24 blob_cap,
 * +32 fill, then (mask+1) MPOOL_SLOT_BYTES slots at +40 -- [+0 len]
 * [+8 txid[32]][+40 blob_off][+48 wtxid[32]], with
 * len == 0xFFFFFFFFFFFFFFFF marking an empty slot. mpool_del uses
 * backward-shift deletion (no tombstones), so "not EMPTY" is exactly "live". */
static long mempool_snapshot(void* mp, rtx_t* out, long max){
    unsigned char* m = (unsigned char*)mp;
    unsigned long long mask; memcpy(&mask, m+8, 8);
    unsigned char* blob; memcpy(&blob, m+16, 8);
    long n = 0;
    for (unsigned long long i = 0; i <= mask && n < max; i++){
        unsigned char* slot = MPOOL_SLOT_AT(m, i);
        unsigned long long len; memcpy(&len, slot, 8);
        if (len == MPOOL_SLOT_EMPTY) continue;
        unsigned long long off; memcpy(&off, slot+MPOOL_SLOT_OFF, 8);
        memcpy(out[n].txid, slot+MPOOL_SLOT_TXID, 32);
        out[n].tx  = blob + off;
        out[n].len = (unsigned long)len;
        n++;
    }
    return n;
}

/* Collect every non-coinbase transaction of one block into `out`, copying the
 * bytes into `arena` (the block buffer the caller holds may be reused). */
static long collect_block_txs(const unsigned char* blk, uint64_t len,
                              rtx_t* out, long max, long nout,
                              unsigned char* arena, size_t arena_cap, size_t* arena_used){
    if (len < 81) return nout;
    const unsigned char* p = blk + 80;
    const unsigned char* end = blk + len;
    u64 consumed;
    u64 ntx = utxo_walk_read_varint(p, end, &consumed);
    if (!consumed) return nout;
    p += consumed;
    static unsigned char txid_scratch[4<<20];
    for (u64 t = 0; t < ntx && nout < max; t++){
        unsigned char info[64];
        if (!tx_parse(info, p, (unsigned long)(end - p))) break;
        u64 txlen; memcpy(&txlen, info, 8);
        if (t > 0){   /* index 0 is the coinbase; it can never re-enter a mempool */
            if (*arena_used + txlen > arena_cap) break;
            unsigned char* dst = arena + *arena_used;
            memcpy(dst, p, (size_t)txlen);
            *arena_used += (size_t)txlen;
            /* a txid we could not compute must not be handed back as one */
            if (tx_txid(out[nout].txid, dst, (unsigned long)txlen,
                        txid_scratch, sizeof txid_scratch) != 1) break;
            out[nout].tx = dst;
            out[nout].len = (unsigned long)txlen;
            nout++;
        }
        p += txlen;
    }
    return nout;
}

#define REORG_MEMPOOL_MAX_TX   8192
#define REORG_MEMPOOL_ARENA    (16u<<20)

static int cmp_txid32(const void* a, const void* b){ return memcmp(a, b, 32); }

long reorg_mempool_reconcile(reorg_mempool_t* m,
                             const unsigned char* const* disc_blocks,
                             const uint32_t* disc_lens, long ndisc){
    return reorg_mempool_reconcile_ex(m, disc_blocks, disc_lens, ndisc, NULL, 0);
}

long reorg_mempool_reconcile_ex(reorg_mempool_t* m,
                                const unsigned char* const* disc_blocks,
                                const uint32_t* disc_lens, long ndisc,
                                const unsigned char (*conf)[32], long nconf){
    if (!m || !m->mp) return 0;

    unsigned char* arena = (unsigned char*)malloc(REORG_MEMPOOL_ARENA);
    if (!arena){
        fprintf(stderr, "[reorg] mempool reconcile: allocation failed\n");
        return -1;
    }
    size_t arena_used = 0;

    /* Shared-mempool coherence: the snapshot->wipe->rebuild below must be one
     * atomic step from every other process's point of view -- an inbound
     * child's policy-add or the RPC thread's iteration landing mid-rebuild
     * would see a half-emptied pool. mp_lock is a no-op for the per-process
     * static fallback. */
    mp_lock_at(__func__);

    /* ---- MEM-8 (audit 2026-09-03): size the snapshot from the POOL ----
     *
     * The candidate array was a fixed 8,192 entries and the copy arena a
     * fixed 16 MB, and both truncated silently. A pool holding more than that
     * left the surplus as GHOSTS: still present in the structural mempool
     * (mpool_del was called only for the snapshotted prefix) but with no
     * registry node, no outreg and no claims after
     * mpool_policy_state_init wiped the graph. Ghosts are served to getdata,
     * counted by mpool_count, never expire (mempool_forget is only reached
     * through the registry, so mempool_expire_now just clears their arrival
     * time), never evict, and -- because their inputs are unclaimed -- a
     * later double-spend of those inputs is admitted alongside them.
     *
     * Both are now sized from the live pool: the array from mpool_count and
     * the arena from the actual snapshot bytes. The mempool contribution can
     * no longer truncate, so no live entry is ever left behind. The
     * DISCONNECTED-block contribution keeps a constant bound -- truncating
     * there only means a transaction is not re-offered, which costs relay
     * reach, not pool integrity -- and is reported when it bites.
     *
     * Every allocation happens before a single mpool_del, so a failure
     * leaves the pool exactly as it was. */
    long pool_n = mpool_count(m->mp);
    if (pool_n < 0) pool_n = 0;
    long cand_cap = pool_n + REORG_MEMPOOL_MAX_TX;
    rtx_t* cand = (rtx_t*)malloc(sizeof(rtx_t) * (size_t)(cand_cap ? cand_cap : 1));
    if (!cand){
        mp_unlock(); free(arena);
        fprintf(stderr, "[reorg] mempool reconcile: candidate array (%ld entries) allocation failed\n", cand_cap);
        return -1;
    }
    long ncand = mempool_snapshot(m->mp, cand, cand_cap);
    /* The pool's own bytes, measured rather than assumed. */
    size_t snap_need = 0;
    for (long i = 0; i < ncand; i++) snap_need += cand[i].len;
    /* The mempool's own blob is about to be logically emptied, and the policy
     * rebuild re-adds through mpool_put, which copies into that same blob at
     * a fresh `fill` offset. Snapshotted transaction bytes must therefore be
     * copied OUT first, not referenced in place. */
    unsigned char* snap_arena = (unsigned char*)malloc(snap_need ? snap_need : 1);
    if (!snap_arena){
        mp_unlock(); free(cand); free(arena);
        fprintf(stderr, "[reorg] mempool reconcile: snapshot arena (%zu bytes for %ld tx) allocation failed\n",
                snap_need, ncand);
        return -1;
    }
    size_t snap_used = 0;
    for (long i = 0; i < ncand; i++){
        memcpy(snap_arena + snap_used, cand[i].tx, cand[i].len);
        cand[i].tx = snap_arena + snap_used;
        snap_used += cand[i].len;
    }
    long from_mempool = ncand;

    /* Disconnected blocks are offered oldest-first so an in-block parent is
     * naturally offered before its in-block child. */
    for (long b = 0; b < ndisc; b++){
        ncand = collect_block_txs(disc_blocks[b], disc_lens[b], cand,
                                  cand_cap, ncand, arena,
                                  REORG_MEMPOOL_ARENA, &arena_used);
    }
    if (ncand >= cand_cap || arena_used >= REORG_MEMPOOL_ARENA){
        /* MEM-8: only the disconnected-block contribution can hit these
         * bounds now -- say so, because it means some losing-branch
         * transactions are not being re-offered. */
        fprintf(stderr, "[reorg] mempool reconcile: disconnected-branch candidates truncated "
                        "(%ld of %ld slots, %zu of %u arena bytes); some transactions will not be re-offered\n",
                ncand, cand_cap, arena_used, REORG_MEMPOOL_ARENA);
    }

    /* ZMQ `sequence` (2026-09-19): the rebuild below empties the pool and
     * re-adds nearly all of it, and if the policy layer's hook saw that it
     * would publish an 'R' and an 'A' for every transaction that never
     * actually left -- a stream that is true about this implementation and
     * false about the mempool. So the hook is held for the rebuild, and what
     * is published afterwards is the NET change (see below the offer pass),
     * which is what Core's surgical reorg produces. */
    mempool_seq_hold(1);

    /* Empty the structural mempool and reset the policy graph. */
    for (long i = 0; i < from_mempool; i++) mpool_del(m->mp, cand[i].txid);
    if (m->pol_state && m->pol_n) mpool_policy_state_init(m->pol_state, m->pol_n);

    /* Offer everything back; repeat while progress is being made so a child
     * whose parent landed on an earlier pass still gets in. */
    char* done = (char*)calloc((size_t)ncand ? (size_t)ncand : 1, 1);
    long accepted = 0;
    if (done){
        extern int  tx_accept_reorg_check_candidate(void*, const unsigned char*, unsigned long) __attribute__((weak));
        extern void tx_accept_reorg_note_accepted(void*, const unsigned char[32], const unsigned char*, unsigned long) __attribute__((weak));
        int use_txacc = (tx_accept_reorg_check_candidate != NULL && m->utxo_arg == (void*)1);
        for (long pass = 0; pass < ncand + 1; pass++){
            long progress = 0;
            for (long i = 0; i < ncand; i++){
                if (done[i]) continue;
                if (use_txacc && !tx_accept_reorg_check_candidate(m->mp, cand[i].tx, cand[i].len))
                    continue;
                if (mpool_policy_add(m->pol, m->pol_state, m->mp,
                                     cand[i].tx, cand[i].len, cand[i].txid, m->utxo_arg) == 1){
                    if (use_txacc && tx_accept_reorg_note_accepted)
                        tx_accept_reorg_note_accepted(m->mp, cand[i].txid, cand[i].tx, cand[i].len);
                    done[i] = 1; accepted++; progress++;
                }
            }
            if (!progress) break;
        }
        free(done);
    }
    mempool_seq_hold(0);

    /* The NET change, published in Core's order for a reorg: removals first
     * (Core's removeForBlock/removeConflicts run inside ConnectTip, before
     * MaybeUpdateMempoolForReorg re-adds), then the re-entries from the
     * disconnected blocks, oldest block first, in block order -- the order
     * MaybeUpdateMempoolForReorg walks its disconnectpool in.
     *   held before, held after      nothing (Core never touched it)
     *   held before, gone after      'M' if a replacement block confirmed it
     *                                (Core: BLOCK -- numbered, unpublished),
     *                                else 'R' (conflict / no longer valid)
     *   from a disconnected block,   'A'
     *   held after
     * Membership is read back from the pool rather than from the offer
     * pass's verdicts: an add can be undone by a later add's eviction within
     * the same rebuild, and only the pool knows the final answer. Still under
     * mp_lock, so the numbers these take are contiguous and in ring order. */
    { unsigned char (*cs)[32] = NULL;
      if (conf && nconf > 0){
          cs = malloc((size_t)nconf * 32);
          if (cs){ memcpy(cs, conf, (size_t)nconf * 32); qsort(cs, (size_t)nconf, 32, cmp_txid32); }
      }
      long n_rm = 0, n_mined = 0, n_add = 0;
      for (long i = 0; i < from_mempool; i++){
          unsigned long l = 0;
          if (mpool_get(m->mp, cand[i].txid, &l)) continue;
          int mined = cs && bsearch(cand[i].txid, cs, (size_t)nconf, 32, cmp_txid32);
          mempool_seq_emit(cand[i].txid, mined ? 'M' : 'R');
          if (mined) n_mined++; else n_rm++;
      }
      for (long i = from_mempool; i < ncand; i++){
          unsigned long l = 0;
          if (mpool_get(m->mp, cand[i].txid, &l)){ mempool_seq_emit(cand[i].txid, 'A'); n_add++; }
      }
      free(cs);
      fprintf(stderr, "[reorg] mempool net change: %ld re-entered from disconnected blocks, %ld mined by the new branch, %ld removed\n",
              n_add, n_mined, n_rm); }

    long final_n = mpool_count(m->mp);
    mp_unlock();
    fprintf(stderr, "[reorg] mempool reconciled: %ld offered (%ld held + %ld from disconnected blocks), %ld accepted, %ld evicted, now %ld\n",
            ncand, from_mempool, ncand - from_mempool, accepted,
            ncand - accepted, final_n);

    free(cand); free(arena); free(snap_arena);
    return final_n;
}

/* ===========================================================================
 * 6. NETWORK DRIVER
 * ======================================================================== */

/* Read messages until one with command `want` arrives. Mirrors node_sync's
 * .hdr_drain/.blk_drain behaviour exactly: a -1 (SO_RCVTIMEO expiry) is a
 * transient gap in a busy peer's chatter and must be retried, not treated as
 * a dead connection; ping is answered with pong; everything else is ignored.
 * -> 1 got it / 0 gave up. */
static int read_until(int fd, const char* want, unsigned char* buf, unsigned cap, unsigned* plen){
    size_t wl = strlen(want);
    for (int i = 0; i < REORG_READ_TRIES; i++){
        char cmd[12];
        int r = p2p_read(fd, cmd, buf, cap, plen);
        if (r == -1) continue;
        if (r <= 0) return 0;
        if (strncmp(cmd, want, wl) == 0) return 1;
        if (strncmp(cmd, "ping", 4) == 0) p2p_write(fd, "pong", 4, buf, 8);
    }
    return 0;
}

/* One getheaders round trip. `loc` is loc_count*32 contiguous hashes. */
static int getheaders_once(int fd, const unsigned char* loc, int loc_count,
                           unsigned char* buf, unsigned cap, unsigned* plen){
    unsigned char gh[5 + REORG_LOCATOR_MAX*32 + 32];
    unsigned char stop[32]; memset(stop, 0, 32);
    long glen = p2p_getheaders(gh, loc, loc_count, stop);
    if (glen <= 0) return 0;
    if (p2p_write(fd, "getheaders", 10, gh, (unsigned)glen) < 24) return 0;
    return read_until(fd, "headers", buf, cap, plen);
}

/* Staging file: replacement blocks are downloaded and verified into
 * reorg_stage.dat BEFORE anything is disconnected, so a peer that stalls or
 * lies half way through costs us nothing. Framed [u32 len][bytes]. */
typedef struct { int fd; long n; long off[REORG_MAX_HEADERS]; uint32_t len[REORG_MAX_HEADERS]; } stage_t;

static long stage_read(void* ctx, long i, unsigned char* out, uint64_t cap){
    stage_t* s = (stage_t*)ctx;
    if (i < 0 || i >= s->n) return -1;
    if (s->len[i] > cap) return -1;
    if (pread(s->fd, out, s->len[i], s->off[i]) != (ssize_t)s->len[i]) return -1;
    return (long)s->len[i];
}

long reorg_disconnect_to(void* st, long fork_height);
long reorg_probe_peer(int fd, void* st, const char* peer){
    if (!g_cw_open) return 0;
    static reorg_cand_t cand;
    static unsigned char netbuf[REORG_NET_BUF];
    memset(&cand, 0, sizeof cand);
    if (!peer) peer = "?";

    store_reload(st);
    if (reorg_build_locator(st, &cand) <= 0) return 0;   /* empty store: nothing to fork from */

    unsigned plen = 0;
    if (!getheaders_once(fd, (const unsigned char*)cand.loc, (int)cand.loc_n, netbuf, sizeof netbuf, &plen)) return 0;
    if (reorg_headers_ingest(&cand, netbuf, plen) < 0) return -1;

    long verdict = reorg_analyze(st, &cand);
    if (verdict <= 0) return verdict;   /* 0 = no fork, -1 = rejected */

    /* Fork found but not yet heavier: pull further pages of the candidate
     * chain (anchored on its own last header) before concluding. Bounded. */
    for (int page = 1; verdict == 1 && page < REORG_MAX_PAGES && cand.n < REORG_MAX_HEADERS; page++){
        long before = cand.n;
        if (!getheaders_once(fd, cand.hash[cand.n-1], 1, netbuf, sizeof netbuf, &plen)) break;
        long added = reorg_headers_ingest(&cand, netbuf, plen);
        if (added <= 0) break;
        verdict = reorg_analyze(st, &cand);
        if (verdict <= 0) return verdict;
        if (cand.n == before) break;
    }
    if (verdict != 2){
        long kept = retain_candidate(st, &cand);
        fprintf(stderr, "[reorg] competing chain at height %ld from %s is NOT heavier -- no action; %ld header(s) retained in the fork tree\n",
                cand.fork_height, peer, kept);
        return 0;
    }

    /* ---- download + verify every replacement block into the staging file
     * BEFORE touching anything. ---- */
    long nnew = cand.n - cand.first_new;
    if (nnew > g_stage_max){
        fprintf(stderr, "[reorg] the competing chain from %s adds %ld blocks, more than the %ld this stages from one peer: "
                        "rewinding to fork height %ld on the strength of its headers; the parallel downloader fetches the replacement\n",
                peer, nnew, g_stage_max, cand.fork_height);
        long old_tip = store_tip(st);
        long kept = retain_branch(st, cand.fork_height + 1, old_tip);             /* the branch we leave stays known (Core keeps every header) */
        long r = reorg_disconnect_to(st, cand.fork_height);
        if (r < 0){ fprintf(stderr, "[reorg] rewind to %ld refused (%ld) -- no change\n", cand.fork_height, r); return r; }
        if (g_headers_truncate) g_headers_truncate(cand.fork_height + 1);
        long appended = 0;
        if (g_mirror_append) for (long k = cand.first_new; k < cand.n; k++){ if (g_mirror_append(cand.hdr[k], cand.fork_height + 1 + (k - cand.first_new)) != 1) break; appended++; }
        fprintf(stderr, "[reorg] handoff: %ld header(s) of the branch we left retained in the fork tree; %ld of the winner's appended to the best header chain (now to %ld)\n",
                kept, appended, cand.fork_height + appended);
        g_last_handoff_fork = cand.fork_height;
        return 3;
    }
    stage_t stg; memset(&stg, 0, sizeof stg);
    stg.fd = open(REORG_STAGE_PATH, O_RDWR|O_CREAT|O_TRUNC, 0644);
    if (stg.fd < 0){
        fprintf(stderr, "[reorg] cannot open staging file %s: %s\n", REORG_STAGE_PATH, strerror(errno));
        return -1;
    }
    long stage_off = 0;
    int ok = 1;
    static unsigned char scratch[1<<20];
    for (long k = 0; k < nnew && ok; k++){
        long hi = cand.first_new + k;
        unsigned char gd[64];
        long gl = p2p_getdata_block(gd, cand.hash[hi]);
        if (gl <= 0 || p2p_write(fd, "getdata", 7, gd, (unsigned)gl) < 24){ ok = 0; break; }
        if (!read_until(fd, "block", netbuf, sizeof netbuf, &plen)){
            fprintf(stderr, "[reorg] peer %s did not deliver replacement block %ld -- aborting BEFORE any change\n", peer, hi);
            ok = 0; break;
        }
        unsigned char bh[32]; block_hash(bh, netbuf);
        if (memcmp(bh, cand.hash[hi], 32) != 0){
            fprintf(stderr, "[reorg] peer %s sent a block that is not the header it announced -- aborting BEFORE any change\n", peer);
            ok = 0; break;
        }
        if (!cons_verify(netbuf, (long)plen, scratch, (unsigned)(sizeof scratch / 32))){   /* CON-14: slots, not bytes */
            fprintf(stderr, "[reorg] replacement block at index %ld fails cons_verify -- aborting BEFORE any change\n", hi);
            ok = 0; break;
        }
        if (pwrite(stg.fd, netbuf, plen, stage_off) != (ssize_t)plen){ ok = 0; break; }
        stg.off[stg.n] = stage_off;
        stg.len[stg.n] = plen;
        stg.n++;
        stage_off += plen;
    }
    if (!ok || stg.n != nnew){
        close(stg.fd); unlink(REORG_STAGE_PATH);
        return -1;
    }

    long r = reorg_execute(st, cand.fork_height, stg.n, stage_read, &stg);
    close(stg.fd); unlink(REORG_STAGE_PATH);
    return r;
}

/* CC-10: the disconnect half of reorg_execute, for invalidateblock. */
/* A keep-up leg stored blocks (tip_before, tip]. Any of them off the best
 * header chain -- the mirror names a different block at that height -- came
 * from a peer on a lighter branch (the stuck peer that re-offered the eight
 * stale blocks thirty seconds after the handoff, 2026-09-09). Retain them
 * in the fork tree and rewind to the last height on the best chain. Returns
 * the height rewound to, or -1 when every new block is on the best chain or
 * beyond the mirror's knowledge. */
long reorg_gate_best_header(void* st, long tip_before){
    if (!g_mirror_hash_at) return -1;
    long tip = store_tip(st); unsigned char want[32], have[32];
    for (long h = tip_before + 1; h <= tip; h++){
        if (!g_mirror_hash_at(h, want)) return -1;                    /* the mirror ends: an extension it does not know is fine */
        if (!our_hash_at(st, h, have)) return -1;
        if (memcmp(want, have, 32) == 0) continue;
        long kept = retain_branch(st, h, tip);
        fprintf(stderr, "[reorg] block(s) %ld..%ld are off the best header chain (a lighter branch; %ld header(s) retained in the fork tree) -- rewinding to %ld\n", h, tip, kept, h - 1);
        long r = reorg_disconnect_to(st, h - 1);
        return r < 0 ? -1 : h - 1;
    }
    return -1;
}
long reorg_disconnect_to(void* st, long fork_height){
    g_pure_disconnect = 1;
    long r = reorg_execute(st, fork_height, 0, NULL, NULL);
    g_pure_disconnect = 0;
    return r;
}

/* ---- 3.3 (UTXO_INLINE_CONNECT_SCOPE, 2026-09-06): mark a block invalid ----
 * The one path behind BOTH the operator's invalidateblock (main.c's
 * txoq_mark_block) and the node's own rejection of a block that fails to
 * connect (utxo_live_catchup's reject hook) -- Core's InvalidateBlock and
 * BLOCK_FAILED_VALID are the same mechanism too. Steps, in the order that
 * keeps every crash point recoverable:
 *   1. invset_add(hash) + invset_save: the CC-10 mark. From here the header
 *      fetch (dlc_take_page) and the reorg analyzer refuse any chain
 *      through this block, so nothing below can re-admit it.
 *   2. if the block is in the archive (h <= stored tip): disconnect down to
 *      its parent through reorg_disconnect_to -- unapply of whatever was
 *      connected above the parent (usually nothing: a rejected block is at
 *      applied+1), archive_truncate_safe to h-1, chainwork truncate, the
 *      hash index rebuild.
 *   3. headers.dat rolled back to h records (heights 0..h-1), so the next
 *      header fetch asks peers from the parent and takes the heavier chain
 *      that avoids the mark. The file is the mirror's backing store; every
 *      user re-inits its handle from the file per call (main.c's
 *      dlc_headers / dl_header_mirror_topup) or reloads after this returns.
 * Returns 1 done, 0 refused (the reorg log says why), -1 failed part way
 * (the reorg log says where). The caller logs the reason and the height;
 * this function is deliberately silent about WHY the block is invalid. */
long chain_invalidate_block(void* st, long h, const unsigned char hash[32]){
    if (h < 0 || !hash) return 0;
    int added = invset_add(hash);
    if (added < 0){ fprintf(stderr, "[chain] invalidate: out of memory adding the mark (%ld held) -- refusing\n", invset_count()); return -1; }
    invset_save("invalid.dat");
    long tip = store_tip(st);
    if (h <= tip){
        long applied = utxo_live_applied_height();
        fprintf(stderr, "[chain] invalidate: height %ld is in the archive (tip %ld, connected %ld) -- disconnecting to %ld\n",
                h, tip, applied, h - 1);
        long r = reorg_disconnect_to(st, h - 1);
        if (r != 1){
            fprintf(stderr, "[chain] invalidate: disconnect %s\n", r == 0 ? "refused (see the reorg log)" : "FAILED PART WAY -- see the reorg log");
            return r == 0 ? 0 : -1;
        }
    }
    { static unsigned char hb[4096];
      if (hst_init(hb) == 1){
          struct stat hs;
          if (stat("headers.dat", &hs) == 0 && hs.st_size >= 112) hst_reload(hb);
          long n = hst_count(hb);
          if (n > h){
              if (truncate("headers.dat", (off_t)h * 112) != 0)
                  fprintf(stderr, "[chain] invalidate: could not roll headers.dat back to %ld record(s): %s\n", h, strerror(errno));
          }
          close((int)*(long*)hb);                   /* hst_init opened it: one-shot, so close (main.c hst_close) */
      } }
    fprintf(stderr, "[chain] invalidate: marked height %ld (%s); archive at %ld; headers rolled back to %ld; the chain stays below it until a heavier chain avoids the mark\n",
            h, added ? "new mark" : "already marked", store_tip(st), h);
    return 1;
}

/* A MUTATED block (2026-09-27; utxo_live's mutated hook): the bytes stored at
 * h are not the block their header names -- a witness mutation, which the
 * block hash does not commit to. Step 2 of chain_invalidate_block alone: the
 * archive back to h-1 through the reorg module's disconnect. NO mark (the
 * hash is the real chain's; a mark would refuse it for as long as it stood)
 * and NO headers rollback (the header chain is right; the next fetch
 * delivers the block again, from whichever peer answers). 1 done, 0
 * refused, -1 failed part way (the reorg log says where). */
long chain_drop_mutated_block(void* st, long h){
    if (h < 0) return 0;
    long tip = store_tip(st);
    if (h > tip) return 1;                              /* nothing stored at h: nothing to drop */
    long applied = utxo_live_applied_height();
    fprintf(stderr, "[chain] mutated block at height %ld (tip %ld, connected %ld) -- dropping the archive back to %ld, no mark\n",
            h, tip, applied, h - 1);
    g_no_retain = 1;
    long r = reorg_disconnect_to(st, h - 1);
    g_no_retain = 0;
    if (r != 1){
        fprintf(stderr, "[chain] mutated: disconnect %s\n", r == 0 ? "refused (see the reorg log)" : "FAILED PART WAY -- see the reorg log");
        return r == 0 ? 0 : -1;
    }
    return 1;
}
