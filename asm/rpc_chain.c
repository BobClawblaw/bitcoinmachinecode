/* rpc_chain.c -- blockchain-query / node-status JSON-RPC methods over the
 * on-disk archive. See rpc_chain.h for why this is a separate, read-only
 * module (bitcoin_rpcd is a standalone process with no in-memory chain).
 *
 * Implemented (Core v31 shapes, src/rpc/blockchain.cpp + rawtransaction.cpp
 * + core_io.cpp):
 *   getblockcount, getbestblockhash, getblockhash, getblockheader, getblock,
 *   getblockchaininfo, getdifficulty, getrawtransaction (block-hash form),
 *   gettxoutproof / verifytxoutproof (BIP37 partial merkle tree; proofs are
 *   byte-identical to Core's), decodescript (util; identical to Core modulo
 *   the omitted descriptor), createmultisig (util; identical modulo the
 *   omitted descriptor), uptime, stop.
 *
 * How chain state reaches this process: bitcoin_store.asm's store_init +
 * store_reload on -datadir's index.dat (positional 48-byte records:
 * [0..32) hash, [32..36) file_no, [36..44) data_pos, [44..48) data_size),
 * bitcoin_store_fast.asm's pread-based read path for block bytes, a
 * bitcoin_idx.asm hash->height table that THIS module fills from the raw
 * record bytes (built at open, extended incrementally as the live daemon
 * appends), chainwork.dat
 * (positional 16-byte LE cumulative work; recomputed from headers when the
 * file is absent/short), headers.dat (112-byte records) for the "headers"
 * count. store_reload is called on every request so the answers track the
 * live daemon's appends without a restart.
 *
 * Byte order, verified against the production archive rather than trusted
 * from comments: index.dat stores the hash in WIRE (raw sha256d) order.
 * bitcoin_idx.asm's idx_build_from_file comment claims DISPLAY order and
 * byte-reverses every record before idx_put; that is inconsistent with what
 * the writers actually persist, so this module deliberately does not use it
 * -- it keys the table on the raw record bytes and reverses only the RPC
 * parameter (display order) at lookup time, which is self-consistent
 * whichever way the archive was written. RPC output reverses record bytes
 * into display order.
 *
 * Known, deliberate divergences from Core (each a fabrication we refuse to
 * make rather than a bug):
 *   - scriptPubKey "desc": Core emits an inferred output descriptor with
 *     checksum; we have no descriptor engine, so the key is OMITTED.
 *   - "address" for witness_unknown / anchor outputs is omitted (no bech32m
 *     encoder for unknown versions in wallet_script_to_address).
 *   - getblockchaininfo "verificationprogress" is blocks/headers, not Core's
 *     tx-count-weighted GuessVerificationProgress. "initialblockdownload" is
 *     "tip older than 24h" (Core also requires min chainwork).
 *   - getblock verbosity 3 now carries Core's per-input `prevout`
 *     {generated, height, value, scriptPubKey}, from the same undo_<h>.dat
 *     the v2 fees come from. (RPX-2 corrected the old claim here that v3
 *     behaved like v2 for want of undo data -- never true; the fees beside it
 *     always came from that file. Wired 2026-09-05.) When the undo file is
 *     pruned the fields are omitted, which is what Core does too.
 *   - uptime/stop apply to THIS RPC process (bitcoin_rpcd), which is not the
 *     block-relaying node; stop's reply names this project, not Core.
 */
#include "daemon/undo_store.h"
#include "daemon/hdr_tree.h"   /* 2026-11-04: blocks reorged off, from the fork tree file */
#include "daemon/snapshot_load.h"
#include "bmc_cursor.h"
#include "rpc_chain.h"
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#include "bitcoin_pow_rules.h"
#include "mempool_cluster.h"   /* the one linearization/chunking implementation */
#include "rpc_node.h"     /* rpc_mempool_hooks: getblocktemplate reads the shared pool */
#include "bmc_thread.h"  /* BMC_TLS_BUF (bmc_osx) */
#include "script_flags_consts.h"
#include "block_filter.h"   /* BIP158 basic filters, Core-byte-validated */  /* buried-deployment heights, generated from
                                   * Core's chainparams -- the SAME parse the
                                   * script-flag path assembles against */
#include "mempool_entry.h"
#include "mempool_slot.h"    /* the structural mempool's slot layout */
#include "rpc_commands.h"
#include "version_gen.h"

#include <stdio.h>
#include "daemon/log_ts.h"
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <stdint.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <signal.h>
#include <dirent.h>
#include <sys/stat.h>
#include <limits.h>
#include <pthread.h>



typedef unsigned char u8;
typedef unsigned long long u64;
typedef unsigned int u32;

/* ---- asm primitives ---- */
extern int  store_init(void* st);
extern int  store_reload(void* st);
extern int  store_get_at(void* st, u64 height, u64 out_meta[3]);
extern void store_rd_init(void* st);
extern int  store_rd_fd(void* st, unsigned file_no);
extern long store_read_at(void* st, unsigned long height, void* buf, unsigned long cap);
extern void idx_init(void* idx, unsigned long slots);
extern int  idx_put(void* idx, const u8 hash[32], long height);
extern int  idx_get(void* idx, const u8 hash[32], long* height);
extern int  tx_txid(void* out, const void* tx, unsigned long txlen, void* buf, unsigned long buflen);
extern void sha256d(u8 out[32], const void* data, unsigned long len);
extern void block_work(u8 work[16], unsigned bits);
extern void chainwork_add(u8 out[16], const u8 a[16], const u8 b[16]);
extern int  wallet_script_to_address(char* out, long cap, const u8* script, long slen);
extern int  wallet_validate_address(const char* str, int* type_, unsigned char* version,
                                    unsigned char h160[20], unsigned char prog32[32]);
extern void hash160(u8 out[20], const void* in, long long len);
extern void sha256_full(u8 out[32], const void* msg, long long len);

/* ---- module state ---- */
#define ST_SIZE 4096
static u8   g_st[ST_SIZE];
static int  g_open = 0;
static void* g_idx = NULL;
static unsigned long g_idx_slots = 0;
static long g_idx_tip = -1;          /* highest height folded into g_idx */
static int  g_cw_fd = -1;            /* chainwork.dat, read-only, or -1 */
static u8 (*g_cw_cache)[16] = NULL;  /* computed cumulative work fallback */
static long g_cw_cache_n = 0;        /* entries valid in g_cw_cache */
static long g_cw_cache_cap = 0;
static long g_prune_mib = 0;
static time_t g_start = 0;
static u8*  g_blockbuf = NULL;
#define BLOCKBUF_CAP (8u<<20)

/* ---- lanes: which store handle a thread reads through (2026-09-19) -------
 * Every handler here used to share g_st, the hash index, one block buffer and
 * a handful of static caches, so the RPC server ran them all under ONE write
 * lock. Any slow call -- getchaintxstats re-walking 960k blocks (46 s on
 * production), getindexinfo rescanning a 61 GB txospender tail (run 27),
 * waitfornewblock sleeping 30 s -- therefore stalled uptime and getblockcount
 * behind it. uptime took 44 s on run 27 during IBD.
 *
 * A LANE is a private store handle plus the mutex that owns it. A method that
 * runs in a lane reads the archive through that handle and touches nothing
 * the write-locked handlers share, so the server can run it without the
 * execution lock:
 *   - the fast lane (g_fast_mu, g_fst): getblockcount, getbestblockhash,
 *     getblockchaininfo, getdifficulty, getindexinfo -- bounded, a few preads;
 *   - the chain-tx lane (g_ctx_mu, g_ctx_st): getchaintxstats and the
 *     cumulative-count cache behind it;
 *   - a per-call handle: waitfornewblock / waitforblockheight / waitforblock,
 *     which may legitimately wait 30 s and must not hold anything shared.
 * The handle a thread reads through is t_st; NULL means g_st (the write-locked
 * handlers). read_idx_rec / read_block_prefix / refresh all go through CUR_ST.
 *
 * Shared by every lane, and so locked on its own: the hash->height table
 * (g_idx_mu -- folded by refresh, read by the by-hash lookups) and the
 * computed-chainwork fallback (g_cw_mu). read_block writes CUR_BB: the
 * shared g_blockbuf under the write lock, the txindex lane's own buffer in
 * that lane (2026-10-05); no other lane method calls it.
 *
 * Lock order: exec lock -> a lane mutex -> g_idx_mu / g_cw_mu. No lane mutex
 * is ever held while taking the exec lock or another lane's mutex. */
static __thread u8* t_st = NULL;
#define CUR_ST (t_st ? t_st : g_st)
/* 2026-10-05: the block buffer a thread reads through, by the same rule as
 * t_st: the txindex lane's private buffer (g_tbb, below) when a thread is
 * in that lane, the shared g_blockbuf -- write-lock-only -- otherwise. Every
 * read_block and every reader of its bytes goes through CUR_BB, and the
 * "which height does it hold" mark follows the buffer (cur_bb_h). */
static __thread u8* t_blockbuf = NULL; static __thread long t_blockbuf_h = -1;
#define CUR_BB (t_blockbuf ? t_blockbuf : g_blockbuf)
static long g_blockbuf_h = -1;
static long* cur_bb_h(void){ return t_blockbuf ? &t_blockbuf_h : &g_blockbuf_h; }
static pthread_mutex_t g_idx_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_cw_mu  = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_fast_mu = PTHREAD_MUTEX_INITIALIZER;
static u8  g_fst[ST_SIZE];  static int g_fst_ok;
extern void store_rd_close(void* st);
/* Open a lane's private handle on the archive in the cwd (rpc_chain_open
 * chdir()ed there). Its own index.dat descriptor -- store_reload lseeks it,
 * so two handles must never share one -- and its own block-file fd cache. */
static int lane_handle_open(u8* st, int* ok){
    if (*ok) return 1;
    memset(st, 0, ST_SIZE);
    if (store_init(st) != 1) return 0;
    store_reload(st);
    store_rd_init(st);
    *ok = 1;
    return 1;
}
static void lanes_open(void);   /* after the chain-tx lane's state, below */
static void lane_handle_close(u8* st){
    store_rd_close(st);
    long fd = *(long*)(st + 8);   if (fd > 0) close((int)fd);     /* +8 idx_fd       */
    long bf = *(long*)st;          if (bf >= 0) close((int)bf);    /* +0 cur_blk_fd   */
}

static void default_stop(void){ kill(getpid(), SIGTERM); }
static void (*g_stop_fn)(void) = default_stop;
void rpc_chain_set_stop_handler(void (*fn)(void)){ g_stop_fn = fn ? fn : default_stop; }
void rpc_chain_set_prune_mib(long mib){ g_prune_mib = mib; }
/* -blockmaxweight/-blockreservedweight/-blockmintxfee/-blockversion/-printpriority
 * and -maxtipage: injected by main.c from the config (this file never includes
 * node_config.h). Defaults are Core's. */
static long g_gbt_maxweight = 4000000, g_gbt_reserved = 8000, g_gbt_minfee_satkvb = 1;
/* the last template's totals, for getmininginfo. Core omits both fields until
 * a template has been built, and so do we -- reporting 0 would assert an empty
 * block rather than "not asked yet". */
static long g_last_tmpl_tx = 0, g_last_tmpl_weight = 0; static int g_last_tmpl_seen = 0;
static long long g_tmpl_used_w = 0;   /* the selection loop's running weight, read back above */
/* getmininginfo is defined before the template builder; these are its two
   dependencies from further down the file. */
static u32 gbt_next_bits(long tip, long curtime);
static rpc_mempool_hooks g_gbt_mph;
static int  g_gbt_version = 0, g_gbt_printpriority = 0;
/* Core honours -blockversion ONLY where blocks are mined on demand:
 *   node/miner.cpp:148  if (chainparams.MineBlocksOnDemand()) {
 *                           pblock->nVersion = args.GetIntArg("-blockversion", ...); }
 *   kernel/chainparams.h:107  MineBlocksOnDemand() { return consensus.fPowNoRetargeting; }
 * so on mainnet, testnet and signet Core ignores the setting entirely. This
 * node applied it on every chain until 2026-09-06, which let a mainnet
 * operator change the version this node hands out in getblocktemplate where
 * Core would not. Set from g_chainp->pow_no_retargeting at boot. */
static int  g_gbt_mine_on_demand = 0;
void rpc_chain_set_mine_on_demand(int on){ g_gbt_mine_on_demand = on ? 1 : 0; }
/* the version getblocktemplate will report: -blockversion only where Core
 * would honour it, else 0 meaning "the node decides" (0x20000000). */
int rpc_chain_gbt_version_effective(void){
    return g_gbt_mine_on_demand ? g_gbt_version : 0;
}
static long g_maxtipage = 86400;
void rpc_chain_set_gbt_policy(long maxweight, long reserved, long minfee_satkvb, int version, int printpriority){
    if (maxweight < 4000) { maxweight = 4000; } if (maxweight > 4000000) { maxweight = 4000000; }
    if (reserved < 2000) { reserved = 2000; } if (reserved > maxweight) { reserved = maxweight; }
    g_gbt_maxweight = maxweight; g_gbt_reserved = reserved;
    g_gbt_minfee_satkvb = minfee_satkvb < 0 ? 0 : minfee_satkvb;
    g_gbt_version = version; g_gbt_printpriority = printpriority;
}
void rpc_chain_set_maxtipage(long seconds){ g_maxtipage = seconds < 0 ? 0 : seconds; }
/* node_status_t.ibd_left: Core's latched IBD state (2026-10-01). NULL in
 * harnesses without a worker: the tip-age rule alone, as before. */
static const volatile int* g_ibd_left = NULL;
void rpc_chain_set_ibd_left_ptr(const volatile int* p){ g_ibd_left = p; }
/* 3.1 (UTXO_INLINE_CONNECT_SCOPE, 2026-09-06): the tip every chain RPC reports
 * is the CONNECTED tip. refresh() below is the one place the stored tip is
 * read for getblockcount, getbestblockhash, getblockchaininfo.blocks,
 * getchaintips, getblockhash's range, confirmations -- so the cap is applied
 * there, once. main.c registers a reader of the shared status block's
 * connected_tip; a value of NODE_TIP_UNTRACKED (-2, live tracking off) or no
 * reader at all means the stored tip, the pre-3.1 behaviour. "headers" in
 * getblockchaininfo keeps reading headers.dat, as Core's does. */
static long (*g_public_tip_fn)(void) = 0;
void rpc_chain_set_public_tip_fn(long (*fn)(void)){ g_public_tip_fn = fn; }
static long public_tip_cap(long stored){
    if (!g_public_tip_fn) return stored;
    long cap = g_public_tip_fn();
    if (cap == -2L /* NODE_TIP_UNTRACKED */) return stored;
    return cap < stored ? cap : stored;
}

#define ST_IDX_FD(st)     (*(long*)((u8*)(st)+8))
#define ST_TIP(st)        (*(int*)((u8*)(st)+24))
#define ST_PRUNE_H(st)    (*(int*)((u8*)(st)+48))

/* ---- small helpers ---- */
static const char HEXD[] = "0123456789abcdef";
/* two digits per byte from one 512-byte table (2026-10-06: getblock v2 hex-
 * encodes the block once per transaction plus every script and witness item,
 * 3.3 MB of output on a full block; the per-nibble loop was 4% of its render) */
static const char HEX2[512] =
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
    "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"
    "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
    "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";
static void hex_of(char* out, const u8* b, size_t n){
    for (size_t i = 0; i < n; i++) memcpy(out + i*2, HEX2 + b[i]*2, 2);
    out[n*2] = 0;
}
static void hex_rev(char* out, const u8* b, size_t n){ /* display order of a wire hash */
    for (size_t i = 0; i < n; i++){ u8 c = b[n-1-i]; out[i*2] = HEXD[c>>4]; out[i*2+1] = HEXD[c&15]; }
    out[n*2] = 0;
}
static int hexv(char c){
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static int is_hex_str(const char* s){ for (; *s; s++) if (hexv(*s) < 0) return 0; return 1; }
static u32 rd32(const u8* p){ return (u32)p[0] | ((u32)p[1]<<8) | ((u32)p[2]<<16) | ((u32)p[3]<<24); }
static u64 rd64(const u8* p){ u64 v = 0; for (int i = 7; i >= 0; i--) v = (v<<8) | p[i]; return v; }
static u64 read_varint(const u8* p, const u8* end, u64* consumed){
    if (p >= end){ *consumed = 0; return 0; }
    u8 c = p[0];
    if (c < 0xfd){ *consumed = 1; return c; }
    if (c == 0xfd){ if (p+3 > end){ *consumed = 0; return 0; } *consumed = 3; return (u64)p[1] | ((u64)p[2]<<8); }
    if (c == 0xfe){ if (p+5 > end){ *consumed = 0; return 0; } *consumed = 5; return rd32(p+1); }
    if (p+9 > end){ *consumed = 0; return 0; }
    *consumed = 9; return rd64(p+1);
}

/* Core ParseHashV: "parameter N must be of length 64 (not M, for 'x')" /
 * "parameter N must be hexadecimal string (not 'x')". Writes the 32-byte
 * DISPLAY-order bytes to out. */
static __thread char g_hasherr[256];   /* per thread: lanes run concurrently */
static int parse_hash_param(const char* s, int pnum, u8 out[32], long* ec, const char** em){
    size_t n = strlen(s);
    if (n != 64){
        snprintf(g_hasherr, sizeof g_hasherr, "parameter %d must be of length 64 (not %zu, for '%s')", pnum, n, s);
        *ec = -8; *em = g_hasherr; return 0;
    }
    if (!is_hex_str(s)){
        snprintf(g_hasherr, sizeof g_hasherr, "parameter %d must be hexadecimal string (not '%s')", pnum, s);
        *ec = -8; *em = g_hasherr; return 0;
    }
    for (int i = 0; i < 32; i++) out[i] = (u8)((hexv(s[i*2])<<4) | hexv(s[i*2+1]));
    return 1;
}

/* ---- archive access ---- */
static int read_idx_rec(long h, u8 rec[48]){
    long fd = ST_IDX_FD(CUR_ST);
    if (fd < 0) return 0;
    if (pread(fd, rec, 48, (off_t)h * 48) != 48) return 0;
    return 1;
}
static int rec_present(const u8 rec[48]){ return rd32(rec) != 0; }

/* Load index.dat records [from, to] into the table, keyed by the RAW record
 * hash bytes (wire order). Returns 0 ok / 2 table full. */
/* fold counters for the [idx] trace: what the last idx_load_range saw */
static long g_lr_read, g_lr_present, g_lr_new, g_lr_dup, g_lr_short, g_lr_err;
/* Load index.dat records [from, to] into the table, keyed by the RAW record
 * hash bytes (wire order). Returns 0 ok / 2 table full.
 *
 * *folded_to is the highest height h such that EVERY record in [from, h] was
 * present (from-1 when the first is absent). It is the only thing the caller
 * may advance the fold point to. Records above the first hole are still
 * inserted when present (idx_put dedups a re-read), but they do not move the
 * fold point, so the hole is read again next time.
 *
 * Why (run 24/25 and the probe node, 2026-09-16): the downloader pre-extends
 * index.dat with ZERO records up to the header count, and the store's tip
 * follows the file's extent. The fold once ran over 1..967,314 when 13,880
 * records existed, inserted those, and marked the whole extent folded -- so no
 * fold ever ran again and every block stored afterwards was "Block not found"
 * by hash for the rest of IBD. A read error is not a fold either: it used to
 * return "ok" and advance past whatever it failed to read. */
static int idx_load_range(void* idx, long from, long to, long* folded_to){
    long fd = ST_IDX_FD(g_st);
    enum { CHUNK = 4096 };
    static u8 buf[CHUNK * 48];
    long contiguous = from - 1; int hole = 0;
    g_lr_read = g_lr_present = g_lr_new = g_lr_dup = g_lr_short = g_lr_err = 0;
    for (long h = from; h <= to; h += CHUNK){
        long n = to - h + 1; if (n > CHUNK) n = CHUNK;
        ssize_t got = pread(fd, buf, (size_t)n * 48, (off_t)h * 48);
        if (got < 0){ g_lr_err = errno; *folded_to = contiguous; return 0; }
        long have = got / 48;
        if (have < n){ g_lr_short++; }
        g_lr_read += have;
        for (long i = 0; i < have; i++){
            const u8* rec = buf + i * 48;
            if (!rec_present(rec)){ hole = 1; continue; }
            g_lr_present++;
            int r = idx_put(idx, rec, h + i);
            if (r == 2){ *folded_to = contiguous; return 2; }
            if (r == 1) g_lr_new++; else g_lr_dup++;
            if (!hole) contiguous = h + i;
        }
        if (have < n) hole = 1;                 /* short read: the rest is absent */
        /* Past the first hole nothing can move the fold point, and everything
         * above it is read again next time anyway -- so stop here. Without
         * this every refresh read the whole pre-extended extent (46 MB on
         * mainnet) from the fold point to end-of-file, on every RPC call. */
        if (hole) break;
    }
    *folded_to = contiguous;
    return 0;
}
static int idx_alloc(unsigned long slots){
    void* n = malloc(24 + (size_t)slots*48 + 64);
    if (!n) return 0;
    idx_init(n, slots);
    free(g_idx); g_idx = n; g_idx_slots = slots; g_idx_tip = -1;
    return 1;
}
/* Fold every present height in (g_idx_tip, tip] into the hash index,
 * rebuilding bigger if it fills. The fold point advances only over records
 * that were actually there (see idx_load_range). */
static void idx_sync(long tip){
    if (!g_idx) return;
    long from = g_idx_tip + 1, folded = g_idx_tip;
    int r = idx_load_range(g_idx, from, tip, &folded);
    /* [idx] trace. Measured on run 26 (2026-09-18): this subsystem wrote 10,017
     * of the log's 41,810 lines -- 24% of the whole node log -- and 7,922 of
     * them (79.1%) said present=0 new=0, i.e. nothing happened. err and short
     * were non-zero ZERO times in 30 hours, and folded_to had only 3,907
     * distinct values across those 10,017 lines, so most of them did not even
     * report progress. A fifth of the log was one subsystem saying it was idle.
     *
     * Two rules now, not one:
     *   trouble (err/short) and the present-but-not-inserted anomaly are NEVER
     *     throttled. They were before -- the old condition was
     *     `anomaly || now - last >= 5`, so a non-zero err landing inside the
     *     5 s window was dropped and never reported anywhere. That never bit
     *     because err stayed zero, which is luck rather than design.
     *   a pass that did something keeps the 5 s throttle; a pass that did
     *     nothing gets a 5-minute heartbeat instead, and the heartbeat carries
     *     how many quiet passes it stands for, so the silence is still counted
     *     rather than simply absent. */
    { static time_t last, last_quiet; static long quiet_n, quiet_read;
      time_t now = time(NULL);
      int anomaly = g_lr_present > 0 && g_lr_new + g_lr_dup == 0;
      int trouble = g_lr_err > 0 || g_lr_short > 0;
      int active  = g_lr_present > 0 || g_lr_new > 0 || g_lr_dup > 0;
      if (anomaly || trouble || (active && now - last >= 5) || (!active && now - last_quiet >= 300)){
          char quiet[80]; quiet[0] = 0;
          if (quiet_n) snprintf(quiet, sizeof quiet, "  (+%ld quiet pass(es), read=%ld)", quiet_n, quiet_read);
          last = now; if (!active) last_quiet = now;
          fprintf(stderr, "[idx] fold %ld..%ld: read=%ld present=%ld new=%ld dup=%ld short=%ld err=%ld r=%d folded_to=%ld slots=%lu%s%s\n",
                  from, tip, g_lr_read, g_lr_present, g_lr_new, g_lr_dup, g_lr_short, g_lr_err, r, folded, g_idx_slots,
                  anomaly ? "  <-- PRESENT BUT NOT INSERTED" : "", quiet);
          quiet_n = 0; quiet_read = 0;
      } else if (!active){ quiet_n++; quiet_read += g_lr_read; }
    }
    if (r == 2){
        if (!idx_alloc(g_idx_slots * 2)){ fprintf(stderr, "[idx] grow to %lu slots FAILED (malloc)\n", g_idx_slots * 2); return; }
        int r2 = idx_load_range(g_idx, 0, tip, &folded);
        fprintf(stderr, "[idx] table full; grew to %lu slots, reload 0..%ld: present=%ld new=%ld r=%d folded_to=%ld\n",
                g_idx_slots, tip, g_lr_present, g_lr_new, r2, folded);
        if (r2 != 0) return;
    }
    if (folded > g_idx_tip) g_idx_tip = folded;
}

/* A reorg rewrites index.dat records at heights the table has already folded
 * (reorg.c truncates the store and appends the new branch), and the fold only
 * ever moved forward -- so a block reorged IN below the old fold point was
 * never findable by hash. Before folding, confirm the record at the fold
 * point is still the block the table has there; walk the fold point down
 * until one is, and the fold re-reads everything above it. One pread and one
 * probe per refresh when nothing changed. Caller holds g_idx_mu. */
#define IDX_UNFOLD_MAX 10000   /* deeper than any reorg; past it, something else is wrong */
static void idx_unfold_reorged(void){
    long fd = ST_IDX_FD(g_st);
    if (!g_idx || fd < 0) return;
    long from = g_idx_tip, walked = 0;
    while (g_idx_tip >= 0 && walked < IDX_UNFOLD_MAX){
        u8 rec[48]; long hh = -1;
        if (pread(fd, rec, 48, (off_t)g_idx_tip * 48) == 48 && rec_present(rec) &&
            idx_get(g_idx, rec, &hh) == 1 && hh == g_idx_tip) break;
        g_idx_tip--; walked++;
    }
    if (walked){
        /* a 10,000-deep walk is not a reorg: refold from where it stopped
         * rather than walking on (and re-reading the archive) every call */
        fprintf(stderr, "[idx] records rewritten below the fold (reorg?): fold point %ld -> %ld%s\n",
                from, g_idx_tip, walked >= IDX_UNFOLD_MAX ? "  <-- WALK CAPPED" : "");
    }
}

/* Re-sync with the live daemon's appends. Returns current tip (-1 empty).
 * Reloads the CALLING lane's handle (CUR_ST); the fold into the shared hash
 * index reads g_st's index.dat descriptor with pread only, under g_idx_mu. */
static long refresh(void){
    store_reload(CUR_ST);
    long tip = ST_TIP(CUR_ST);
    pthread_mutex_lock(&g_idx_mu);
    idx_unfold_reorged();
    if (tip > g_idx_tip) idx_sync(tip);       /* the index follows the ARCHIVE: by-hash lookups see every stored block */
    pthread_mutex_unlock(&g_idx_mu);
    return public_tip_cap(tip);               /* the tip the RPCs report is the CONNECTED one (3.1) */
}

int rpc_chain_open(const char* dir){
    if (dir && chdir(dir) != 0) return 0;
    if (g_start == 0) g_start = time(NULL);
    memset(g_st, 0, sizeof g_st);
    struct stat sb;
    if (stat("index.dat", &sb) != 0) return 0;  /* store_init would create an empty one; don't */
    if (store_init(g_st) != 1) return 0;
    store_reload(g_st);
    store_rd_init(g_st);
    long tip = ST_TIP(g_st);
    unsigned long slots = 1u << 16;
    while (slots < (unsigned long)(tip + 1) * 4) slots <<= 1;
    if (!idx_alloc(slots)) return 0;
    fprintf(stderr, "[idx] chain view open: stored tip=%ld, by-hash table %lu slots\n", tip, slots);
    pthread_mutex_lock(&g_idx_mu);
    idx_sync(tip);
    pthread_mutex_unlock(&g_idx_mu);
    g_cw_fd = open("chainwork.dat", O_RDONLY);
    if (!g_blockbuf) g_blockbuf = malloc(BLOCKBUF_CAP);
    g_open = g_blockbuf != NULL;
    if (g_open) lanes_open();
    return g_open;
}

/* Records are keyed by their raw (wire-order) bytes; an RPC hash string is
 * display order, so reverse it to look up. */
/* The table as it stands: a hash it has ever folded, and the height it was
 * folded at. A block reorged OUT keeps its entry (the table never forgets). */
static int height_by_hash_raw(const u8 display[32], long* h){
    u8 wire[32]; for (int i = 0; i < 32; i++) wire[i] = display[31-i];
    pthread_mutex_lock(&g_idx_mu);
    int ok = g_idx && idx_get(g_idx, wire, h) == 1;   /* no index built: not-found, never crash */
    pthread_mutex_unlock(&g_idx_mu);
    return ok;
}
/* ... and only if the archive still holds that block at that height. Before
 * 2026-09-19 a reorged-out hash resolved to its old height, and getblock
 * served whatever block the new branch had put there. This archive keeps no
 * stale blocks, so "not found" is the honest answer. */
static int height_by_hash(const u8 display[32], long* h){
    if (!height_by_hash_raw(display, h)) return 0;
    u8 rec[48];
    if (!read_idx_rec(*h, rec)) return 0;
    for (int i = 0; i < 32; i++) if (rec[i] != display[31-i]) return 0;
    return 1;
}

/* First `n` bytes of block at `h` (header + tx-count prefix). 1 ok / -3 pruned
 * or hole / -1 error. */
static int read_block_prefix(long h, u8* out, size_t n){
    u64 meta[3];
    int r = store_get_at(CUR_ST, (u64)h, meta);
    if (r != 1) return r == -3 ? -3 : -1;
    if (meta[1] == 0) return -3;                       /* hole record */
    if (n > meta[1]) n = (size_t)meta[1];
    int fd = store_rd_fd(CUR_ST, (unsigned)meta[2]);
    if (fd < 0) return -1;
    if (pread(fd, out, n, (off_t)(meta[0] + 8)) != (ssize_t)n) return -1;
    return 1;
}
/* `len` bytes of block `h` from byte `off` of its serialisation (2026-10-06:
 * one transaction by the txindex record's offset, as Core's GetTransaction
 * reads it from the block file at its position -- not the whole block into
 * CUR_BB). 1 ok / -3 unavailable or hole / -2 outside the block / -1 error. */
static int read_block_range(long h, u64 off, u32 len, u8* out){
    u64 meta[3];
    int r = store_get_at(CUR_ST, (u64)h, meta);
    if (r != 1) return r == -3 ? -3 : -1;
    if (meta[1] == 0) return -3;                       /* hole record */
    if (off + len > meta[1]) return -2;
    int fd = store_rd_fd(CUR_ST, (unsigned)meta[2]);
    if (fd < 0) return -1;
    if (pread(fd, out, len, (off_t)(meta[0] + 8 + off)) != (ssize_t)len) return -1;
    return 1;
}
/* Whole block into CUR_BB. Returns size, or -3 unavailable / -1 error. */
/* Which height CUR_BB currently holds, -1 when its contents are unknown.
 * read_block is the only writer of CUR_BB, so this is the whole truth,
 * and it lets a caller that parsed a block keep using its offsets without
 * copying the bytes out: it can ask whether the buffer still holds its
 * block and re-read only if something else has been through since. */
static long read_block(long h){
    long r = store_read_at(CUR_ST, (unsigned long)h, CUR_BB, BLOCKBUF_CAP);
    if (r == -3 || r == -2){ (*cur_bb_h()) = -1; return -3; }
    if (r < 0){ (*cur_bb_h()) = -1; return -1; }
    if (r < 81){ (*cur_bb_h()) = -1; return -3; } /* hole / short */
    (*cur_bb_h()) = h;
    return r;
}

/* ---- chainwork ---- */
long g_cw_header_reads;                 /* test seam: headers the fallbacks read */
static int chainwork_at(long h, u8 out[16]){
    if (g_cw_fd >= 0 && pread(g_cw_fd, out, 16, (off_t)h * 16) == 16) return 1;
    /* Past the end of chainwork.dat (2026-10-03): continue from its LAST
     * record and walk only the missing tail. The fallback below starts at
     * genesis, so a height the file did not cover yet -- the connected tip
     * running ahead of it after a 23-hour outage -- cost a pread per block of
     * the whole chain: getmininginfo's networkhashps held the exclusive exec
     * lock for 149.5 s on 10-03 and every RPC waited behind it. */
    if (g_cw_fd >= 0){
        struct stat sb;
        if (fstat(g_cw_fd, &sb) == 0){
            long nf = (long)(sb.st_size / 16);
            u8 acc[16];
            if (nf > 0 && h >= nf && pread(g_cw_fd, acc, 16, (off_t)(nf - 1) * 16) == 16){
                for (long i = nf; i <= h; i++){
                    u8 hdr[80], w[16], t[16];
                    g_cw_header_reads++;
                    if (read_block_prefix(i, hdr, 80) != 1) return 0;
                    block_work(w, rd32(hdr + 72));
                    chainwork_add(t, acc, w); memcpy(acc, t, 16);
                }
                memcpy(out, acc, 16);
                return 1;
            }
        }
    }
    /* fallback: accumulate from headers, cached -- shared by every lane */
    pthread_mutex_lock(&g_cw_mu);
    if (h >= g_cw_cache_n){
        if (h >= g_cw_cache_cap){
            long cap = g_cw_cache_cap ? g_cw_cache_cap : 4096;
            while (cap <= h) cap *= 2;
            void* n = realloc(g_cw_cache, (size_t)cap * 16);
            if (!n){ pthread_mutex_unlock(&g_cw_mu); return 0; }
            g_cw_cache = n; g_cw_cache_cap = cap;
        }
        for (long i = g_cw_cache_n; i <= h; i++){
            u8 hdr[80];
            g_cw_header_reads++;
            if (read_block_prefix(i, hdr, 80) != 1){ pthread_mutex_unlock(&g_cw_mu); return 0; }
            u8 w[16]; block_work(w, rd32(hdr + 72));
            if (i == 0) memcpy(g_cw_cache[0], w, 16);
            else chainwork_add(g_cw_cache[i], g_cw_cache[i-1], w);
            g_cw_cache_n = i + 1;
        }
    }
    memcpy(out, g_cw_cache[h], 16);
    pthread_mutex_unlock(&g_cw_mu);
    return 1;
}
/* test seam: re-open chainwork.dat (a test writes it after the chain view
 * opened) and drop the genesis-walk cache */
void rpc_chain_test_cw_reset(void){
    pthread_mutex_lock(&g_cw_mu);
    if (g_cw_fd >= 0) close(g_cw_fd);
    g_cw_fd = open("chainwork.dat", O_RDONLY);
    g_cw_cache_n = 0;
    pthread_mutex_unlock(&g_cw_mu);
}
static void chainwork_hex(const u8 w[16], char out[65]){
    memset(out, '0', 32);
    hex_rev(out + 32, w, 16);
}

/* ---- header math (Core GetDifficulty / DeriveTarget / GetMedianTimePast) ---- */
/* ---- chain parameters (runtime-selected; daemon/chainparams.c) ----------
 * Statics default to MAINNET so every existing consumer of rpc_chain.o
 * (standalone rpcd, tests) behaves exactly as before without linking
 * chainparams.c; the daemon calls rpc_chain_set_chainparams() after
 * chainparams_select(). Regtest: name "regtest", halving 150,
 * fPowNoRetargeting (GBT keeps the tip's nBits forever). */
/* getblocktemplate proposal mode: evaluation runs in the download worker
 * (the chain-state owner) via the same staging channel submitblock uses;
 * rpc_node.c owns that channel, so the daemon injects its helper here.
 * NULL (standalone rpcd, tests) => an honest "unavailable". Returns 1 valid,
 * 0 reason filled, -2 decode, -3 timeout, -1 unavailable. */
static long (*g_gbt_proposal)(const char* hex, char* reason, unsigned long rcap) = 0;
void rpc_chain_set_proposal(long (*fn)(const char*, char*, unsigned long)){ g_gbt_proposal = fn; }

static const char* g_chain_name = "main";
static long g_halving_interval  = 210000;
static int  g_pow_no_retarget   = 0;
static int  g_allow_min_diff    = 0;          /* testnet4: 20-min exception  */
static u32  g_pow_limit_bits    = 0x1d00ffff; /* compact powLimit            */
static int  g_enforce_bip94     = 0;          /* testnet4: retarget from the
                                                 FIRST block of the period   */
void rpc_chain_set_chainparams(const char* name, long halving_interval, int pow_no_retargeting,
                               int allow_min_difficulty, unsigned int pow_limit_bits,
                               int enforce_bip94){
    g_chain_name = name; g_halving_interval = halving_interval;
    g_pow_no_retarget = pow_no_retargeting;
    g_allow_min_diff = allow_min_difficulty;
    g_pow_limit_bits = pow_limit_bits;
    g_enforce_bip94 = enforce_bip94;
}

static double difficulty_of(u32 bits){
    int shift = (bits >> 24) & 0xff;
    double d = (double)0x0000ffff / (double)(bits & 0x00ffffff);
    while (shift < 29){ d *= 256.0; shift++; }
    while (shift > 29){ d /= 256.0; shift--; }
    return d;
}
static void target_bytes(u32 bits, u8 t[32]){ /* arith_uint256::SetCompact, big-endian */
    memset(t, 0, 32);
    int size = bits >> 24;
    u32 word = bits & 0x007fffff;
    if (size <= 3){
        word >>= 8 * (3 - size);
        t[31] = (u8)word; t[30] = (u8)(word>>8); t[29] = (u8)(word>>16);
    } else {
        int shift = size - 3; /* bytes */
        /* word occupies 3 bytes, placed so its LSB lands `shift` bytes from the end */
        for (int i = 0; i < 3; i++){
            int pos = 31 - shift - i;
            if (pos >= 0 && pos < 32) t[pos] = (u8)(word >> (8*i));
        }
    }
}
static void target_hex(u32 bits, char out[65]){
    u8 t[32]; target_bytes(bits, t); hex_of(out, t, 32);
}
static int cmp_u32(const void* a, const void* b){ u32 x = *(const u32*)a, y = *(const u32*)b; return x < y ? -1 : x > y; }
static long median_time_past(long h){
    u32 t[11]; int n = 0;
    for (long i = h; i >= 0 && n < 11; i--){
        u8 hdr[80];
        if (read_block_prefix(i, hdr, 80) != 1) break;
        t[n++] = rd32(hdr + 68);
    }
    if (n == 0) return 0;
    qsort(t, (size_t)n, sizeof t[0], cmp_u32);
    return (long)t[n/2];
}
/* UniValue::setFloat: ostringstream << setprecision(16) */
static rj_val* rj_double(double v){ return rj_numf("%.16g", v); }

/* ---- transaction walker (witness-aware) ---- */
#define TX_MAX_IN  65536
typedef struct {
    u32 version, locktime;
    int segwit;
    size_t len, stripped;           /* full serialized size; size without marker/flag/witness */
    u64 n_in, n_out;
    const u8* vin;                  /* start of input count varint */
    const u8* vout;                 /* start of output count varint */
    const u8* wit;                  /* start of witness section (segwit only) */
} txw_t;

/* Walks one tx at p; returns 1 and fills w, or 0 if malformed/truncated. */
static int tx_walk(const u8* p, const u8* end, txw_t* w){
    const u8* s = p;
    u64 c;
    if (p + 4 > end) return 0;
    w->version = rd32(p); p += 4;
    w->segwit = 0;
    if (p + 2 <= end && p[0] == 0x00 && p[1] != 0x00){ w->segwit = 1; p += 2; }
    w->vin = p;
    w->n_in = read_varint(p, end, &c); if (!c) return 0; p += c;
    if (w->n_in > TX_MAX_IN) return 0;
    for (u64 i = 0; i < w->n_in; i++){
        if (p + 36 > end) { return 0; } p += 36;
        u64 sl = read_varint(p, end, &c); if (!c) return 0; p += c;
        { u64 avail=(u64)(end - p); if (avail < sl || avail - sl < 4) return 0; } p += sl + 4;  /* split bound (incident #38) */
    }
    w->vout = p;
    w->n_out = read_varint(p, end, &c); if (!c) return 0; p += c;
    for (u64 i = 0; i < w->n_out; i++){
        if (p + 8 > end) { return 0; } p += 8;
        u64 sl = read_varint(p, end, &c); if (!c) return 0; p += c;
        if ((u64)(end - p) < sl) { return 0; } p += sl;
    }
    size_t witbytes = 0;
    w->wit = NULL;
    if (w->segwit){
        w->wit = p;
        for (u64 i = 0; i < w->n_in; i++){
            u64 ni = read_varint(p, end, &c); if (!c) return 0; p += c;
            for (u64 j = 0; j < ni; j++){
                u64 il = read_varint(p, end, &c); if (!c) return 0; p += c;
                if ((u64)(end - p) < il) { return 0; } p += il;
            }
        }
        witbytes = (size_t)(p - w->wit);
    }
    if (p + 4 > end) return 0;
    w->locktime = rd32(p); p += 4;
    w->len = (size_t)(p - s);
    w->stripped = w->segwit ? w->len - 2 - witbytes : w->len;
    return 1;
}

/* ---- script rendering (Core ScriptToAsmStr / Solver / GetTxnOutputType) ---- */
static const char* opname(u8 op){
    /* H-16: compile-time constant table eliminates lazy-init data race across
     * concurrent RPC/Esplora worker threads. */
    static const char* const names[256] = {
        [0x00]="0", [0x4c]="OP_PUSHDATA1", [0x4d]="OP_PUSHDATA2", [0x4e]="OP_PUSHDATA4",
        [0x4f]="-1", [0x50]="OP_RESERVED",
        [0x51]="1",  [0x52]="2",  [0x53]="3",  [0x54]="4",
        [0x55]="5",  [0x56]="6",  [0x57]="7",  [0x58]="8",
        [0x59]="9",  [0x5a]="10", [0x5b]="11", [0x5c]="12",
        [0x5d]="13", [0x5e]="14", [0x5f]="15", [0x60]="16",
        [0x61]="OP_NOP", [0x62]="OP_VER", [0x63]="OP_IF", [0x64]="OP_NOTIF", [0x65]="OP_VERIF",
        [0x66]="OP_VERNOTIF", [0x67]="OP_ELSE", [0x68]="OP_ENDIF", [0x69]="OP_VERIFY", [0x6a]="OP_RETURN",
        [0x6b]="OP_TOALTSTACK", [0x6c]="OP_FROMALTSTACK", [0x6d]="OP_2DROP", [0x6e]="OP_2DUP", [0x6f]="OP_3DUP",
        [0x70]="OP_2OVER", [0x71]="OP_2ROT", [0x72]="OP_2SWAP", [0x73]="OP_IFDUP", [0x74]="OP_DEPTH",
        [0x75]="OP_DROP", [0x76]="OP_DUP", [0x77]="OP_NIP", [0x78]="OP_OVER", [0x79]="OP_PICK",
        [0x7a]="OP_ROLL", [0x7b]="OP_ROT", [0x7c]="OP_SWAP", [0x7d]="OP_TUCK", [0x7e]="OP_CAT",
        [0x7f]="OP_SUBSTR", [0x80]="OP_LEFT", [0x81]="OP_RIGHT", [0x82]="OP_SIZE", [0x83]="OP_INVERT",
        [0x84]="OP_AND", [0x85]="OP_OR", [0x86]="OP_XOR", [0x87]="OP_EQUAL", [0x88]="OP_EQUALVERIFY",
        [0x89]="OP_RESERVED1", [0x8a]="OP_RESERVED2", [0x8b]="OP_1ADD", [0x8c]="OP_1SUB", [0x8d]="OP_2MUL",
        [0x8e]="OP_2DIV", [0x8f]="OP_NEGATE", [0x90]="OP_ABS", [0x91]="OP_NOT", [0x92]="OP_0NOTEQUAL",
        [0x93]="OP_ADD", [0x94]="OP_SUB", [0x95]="OP_MUL", [0x96]="OP_DIV", [0x97]="OP_MOD",
        [0x98]="OP_LSHIFT", [0x99]="OP_RSHIFT", [0x9a]="OP_BOOLAND", [0x9b]="OP_BOOLOR", [0x9c]="OP_NUMEQUAL",
        [0x9d]="OP_NUMEQUALVERIFY", [0x9e]="OP_NUMNOTEQUAL", [0x9f]="OP_LESSTHAN", [0xa0]="OP_GREATERTHAN",
        [0xa1]="OP_LESSTHANOREQUAL", [0xa2]="OP_GREATERTHANOREQUAL", [0xa3]="OP_MIN", [0xa4]="OP_MAX", [0xa5]="OP_WITHIN",
        [0xa6]="OP_RIPEMD160", [0xa7]="OP_SHA1", [0xa8]="OP_SHA256", [0xa9]="OP_HASH160", [0xaa]="OP_HASH256",
        [0xab]="OP_CODESEPARATOR", [0xac]="OP_CHECKSIG", [0xad]="OP_CHECKSIGVERIFY", [0xae]="OP_CHECKMULTISIG",
        [0xaf]="OP_CHECKMULTISIGVERIFY", [0xb0]="OP_NOP1", [0xb1]="OP_CHECKLOCKTIMEVERIFY", [0xb2]="OP_CHECKSEQUENCEVERIFY",
        [0xb3]="OP_NOP4", [0xb4]="OP_NOP5", [0xb5]="OP_NOP6", [0xb6]="OP_NOP7", [0xb7]="OP_NOP8",
        [0xb8]="OP_NOP9", [0xb9]="OP_NOP10", [0xba]="OP_CHECKSIGADD", [0xff]="OP_INVALIDOPCODE",
    };
    return names[op] ? names[op] : "OP_UNKNOWN";
}
/* CScript::GetOp. Returns 1 ok (opcode, push data span), 0 error. */
static int script_getop(const u8** pc, const u8* end, u8* op, const u8** data, size_t* dlen){
    if (*pc >= end) return 0;
    u8 o = *(*pc)++;
    *op = o; *data = NULL; *dlen = 0;
    if (o <= 0x4e){
        size_t n;
        if (o < 0x4c) n = o;
        else if (o == 0x4c){ if (end - *pc < 1) return 0; n = **pc; *pc += 1; }
        else if (o == 0x4d){ if (end - *pc < 2) return 0; n = (*pc)[0] | ((*pc)[1]<<8); *pc += 2; }
        else { if (end - *pc < 4) return 0; n = rd32(*pc); *pc += 4; }
        if ((size_t)(end - *pc) < n) return 0;
        *data = *pc; *dlen = n; *pc += n;
    }
    return 1;
}
/* CScriptNum(vch, false).getint() for |vch| <= 4 */
static long scriptnum_int(const u8* d, size_t n){
    if (n == 0) return 0;
    long long v = 0;
    for (size_t i = 0; i < n; i++) v |= (long long)d[i] << (8*i);
    if (d[n-1] & 0x80) v = -(v & ~(0x80LL << (8*(n-1))));
    if (v > INT_MAX) return INT_MAX;
    if (v < INT_MIN) return INT_MIN;
    return (long)v;
}
/* IsValidSignatureEncoding (strict DER, Core interpreter.cpp) */
static int der_sig_ok(const u8* s, size_t n){
    if (n < 9 || n > 73) return 0;
    if (s[0] != 0x30 || s[1] != n - 3) return 0;
    size_t lr = s[3]; if (5 + lr >= n) return 0;
    size_t ls = s[5 + lr]; if (lr + ls + 7 != n) return 0;
    if (s[2] != 0x02 || lr == 0 || (s[4] & 0x80)) return 0;
    if (lr > 1 && s[4] == 0 && !(s[5] & 0x80)) return 0;
    if (s[lr+4] != 0x02 || ls == 0 || (s[lr+6] & 0x80)) return 0;
    if (ls > 1 && s[lr+6] == 0 && !(s[lr+7] & 0x80)) return 0;
    return 1;
}
static const char* sighash_name(u8 t){
    switch (t){
        case 0x01: return "ALL"; case 0x02: return "NONE"; case 0x03: return "SINGLE";
        case 0x81: return "ALL|ANYONECANPAY"; case 0x82: return "NONE|ANYONECANPAY"; case 0x83: return "SINGLE|ANYONECANPAY";
        default: return NULL;
    }
}
static int script_unspendable(const u8* s, size_t n){ return (n > 0 && s[0] == 0x6a) || n > 10000; }

static int sa_grow(char** out, size_t* cap, size_t len, size_t need){
    if (need > SIZE_MAX - len - 1) return 0;
    size_t req = len + need + 1;
    if (req <= *cap) return 1;
    size_t ncap = *cap ? *cap : 64;
    while (ncap < req){
        if (ncap > SIZE_MAX / 2){ ncap = req; break; }
        ncap *= 2;
    }
    char* n2 = realloc(*out, ncap);
    if (!n2) return 0;
    *out = n2; *cap = ncap;
    return 1;
}
static int sa_append(char** out, size_t* cap, size_t* len, const char* s, size_t slen){
    if (!sa_grow(out, cap, *len, slen)) return 0;
    memcpy(*out + *len, s, slen);
    *len += slen;
    (*out)[*len] = 0;
    return 1;
}
static char* script_asm(const u8* s, size_t n, int sighash_decode){
    /* CRIT-03: grow dynamically before EVERY append; never add unchecked
     * snprintf truncation returns to len (which overflowed heap & underflowed cap-len). */
    size_t cap = n * 3 + 64;
    char* out = malloc(cap); if (!out) return NULL;
    size_t len = 0; out[0] = 0;
    const u8* pc = s; const u8* end = s + n;
    int unspendable = script_unspendable(s, n);
    while (pc < end){
        if (len && !sa_append(&out, &cap, &len, " ", 1)){ free(out); return NULL; }
        u8 op; const u8* d; size_t dl;
        if (!script_getop(&pc, end, &op, &d, &dl)){
            if (!sa_append(&out, &cap, &len, "[error]", 7)){ free(out); return NULL; }
            return out;
        }
        if (op <= 0x4e){
            if (dl <= 4){
                char num[32];
                int nn = snprintf(num, sizeof num, "%ld", scriptnum_int(d, dl));
                if (nn < 0 || !sa_append(&out, &cap, &len, num, (size_t)nn)){ free(out); return NULL; }
            } else {
                size_t hl = dl; const char* tag = NULL;
                if (sighash_decode && !unspendable && der_sig_ok(d, dl) && (tag = sighash_name(d[dl-1])) != NULL) hl = dl - 1;
                if (hl > SIZE_MAX / 2 || !sa_grow(&out, &cap, len, hl * 2 + 32)){ free(out); return NULL; }
                hex_of(out + len, d, hl); len += hl * 2; out[len] = 0;
                if (tag){
                    char tbuf[40];
                    int tn = snprintf(tbuf, sizeof tbuf, "[%s]", tag);
                    if (tn < 0 || !sa_append(&out, &cap, &len, tbuf, (size_t)tn)){ free(out); return NULL; }
                }
            }
        } else {
            const char* on = opname(op);
            if (!sa_append(&out, &cap, &len, on, strlen(on))){ free(out); return NULL; }
        }
    }
    return out;
}
static int pubkey_size_ok(const u8* p, size_t n){
    return (n == 33 && (p[0] == 0x02 || p[0] == 0x03)) || (n == 65 && p[0] == 0x04);
}
static int small_int(u8 op, int* v){
    if (op == 0x00){ *v = 0; return 1; }
    if (op >= 0x51 && op <= 0x60){ *v = op - 0x50; return 1; }
    return 0;
}
static const char* script_type(const u8* s, size_t n){
    if (n == 25 && s[0]==0x76 && s[1]==0xa9 && s[2]==0x14 && s[23]==0x88 && s[24]==0xac) return "pubkeyhash";
    if (n == 23 && s[0]==0xa9 && s[1]==0x14 && s[22]==0x87) return "scripthash";
    if (n == 4 && s[0]==0x51 && s[1]==0x02 && s[2]==0x4e && s[3]==0x73) return "anchor";
    if (n >= 4 && n <= 42 && (s[0] == 0x00 || (s[0] >= 0x51 && s[0] <= 0x60)) && s[1] >= 2 && s[1] <= 40 && (size_t)s[1] + 2 == n){
        int ver = s[0] == 0 ? 0 : s[0] - 0x50;
        if (ver == 0 && s[1] == 20) return "witness_v0_keyhash";
        if (ver == 0 && s[1] == 32) return "witness_v0_scripthash";
        if (ver == 1 && s[1] == 32) return "witness_v1_taproot";
        if (ver != 0) return "witness_unknown";
    }
    if ((n == 35 && s[0]==33 && s[34]==0xac && pubkey_size_ok(s+1, 33)) || (n == 67 && s[0]==65 && s[66]==0xac && pubkey_size_ok(s+1, 65))) return "pubkey";
    if (n >= 1 && s[0] == 0x6a){
        const u8* pc = s + 1; u8 op; const u8* d; size_t dl; int ok = 1;
        while (pc < s + n){ if (!script_getop(&pc, s+n, &op, &d, &dl) || op > 0x60){ ok = 0; break; } }
        if (ok) return "nulldata";
    }
    if (n >= 3 && s[n-1] == 0xae){
        int k, m; const u8* pc = s; u8 op; const u8* d; size_t dl;
        if (small_int(s[0], &k) && small_int(s[n-2], &m)){
            pc = s + 1; int keys = 0, ok = 1;
            while (pc < s + n - 2){
                if (!script_getop(&pc, s+n-2, &op, &d, &dl) || op > 0x4e || !pubkey_size_ok(d, dl)){ ok = 0; break; }
                keys++;
            }
            if (ok && keys == m && k >= 1 && k <= m) return "multisig";
        }
    }
    return "nonstandard";
}
static char* desc_inner_of(const u8* s, size_t n);        /* InferDescriptor, defined below */
static char* desc_with_checksum(const char* inner);

/* ScriptToUniv(include_hex=true, include_address=true). want_desc adds the
 * inferred "desc" (after asm) as Core does for tx outputs; decodescript's
 * segwit passes 0 because it supplies its own provider-aware desc. */
static rj_val* script_pubkey_json_x(const u8* s, size_t n, int want_desc){
    rj_val* o = rj_obj();
    char* a = script_asm(s, n, 0);
    rj_obj_set(o, "asm", rj_str(a ? a : "")); free(a);
    if (want_desc){ char* di = desc_inner_of(s, n); char* dc = desc_with_checksum(di);
                    if (dc){ rj_obj_set(o, "desc", rj_str(dc)); free(dc); } free(di); }
    rj_obj_set(o, "hex", rj_hex(s, n));
    const char* type = script_type(s, n);
    if (strcmp(type, "pubkey") != 0){
        char addr[128]; addr[0] = 0;
        if (wallet_script_to_address(addr, sizeof addr, s, (long)n) > 0 && addr[0]) rj_obj_set(o, "address", rj_str(addr));
    }
    rj_obj_set(o, "type", rj_str(type));
    return o;
}
/* exported for decodepsbt (witness_utxo.scriptPubKey), the tx-output shape with desc */
rj_val* rpc_chain_script_pubkey_json(const unsigned char* sc, unsigned long n){ return script_pubkey_json_x(sc, (size_t)n, 1); }
/* ScriptToAsmStr(script, attempt_sighash_decode) -- decodepsbt final_scriptSig */
char* rpc_chain_script_asm(const unsigned char* sc, unsigned long n, int sighash){ return script_asm(sc, (size_t)n, sighash); }
/* ScriptToUniv(include_hex=true, include_address=false): decodepsbt's redeem_script / witness_script */
rj_val* rpc_chain_script_json_noaddr(const unsigned char* sc, unsigned long n){
    rj_val* o = rj_obj();
    char* a = script_asm(sc, n, 0); rj_obj_set(o, "asm", rj_str(a ? a : "")); free(a);
    /* no "desc": Core's decodepsbt calls the ScriptToUniv overload without a provider for these */
    rj_obj_set(o, "hex", rj_hex(sc, n));
    rj_obj_set(o, "type", rj_str(script_type(sc, n)));
    return o;
}

/* ---- TxToUniv (core_io.cpp), include_hex=true, no undo data ---- */
static rj_val* amount_json(u64 sats){ return rj_numf("%llu.%08llu", sats / 100000000ULL, sats % 100000000ULL); }

/* Read the per-input prevout VALUES from undo_<h>.dat, in block order (all
 * non-coinbase inputs, tx-by-tx). Lets getblock v2 report per-tx fees without
 * a UTXO lookup. Record layout (daemon/undo_log.c): txid[32] index(4)
 * value(8) height(4) is_coinbase(1) script_len(2) script[len] -- 51-byte
 * header + script. Returns count, or -1 if the file is absent/pruned (Core
 * always has undo; we keep only a window, so fees are recent-blocks-only). */
/* RPX-2 (audit 2026-09-03): Core's getrawtransaction verbosity 2 adds `fee`
 * and, per input, a `prevout` sub-object {generated, height, value,
 * scriptPubKey}. This node passed in_total = -1 for every verbosity, so
 * verbosity 2 was byte-identical to verbosity 1 and a caller asking for the
 * details silently got the shape without them.
 *
 * Everything needed is already on disk. The undo record (daemon/undo_log.c)
 * is txid[32] | index u32 | value u64 | height u32 | is_coinbase u8 |
 * script_len u16 | script -- value, height, coinbase AND the scriptPubKey,
 * which is exactly Core's prevout. undo_block_values already walks this file
 * for getblock v2's fees and throws everything but the value away. */
typedef struct {
    u64 value;
    u32 height;
    u8  is_coinbase;
    const u8* spk;
    u32 spklen;
} undo_prevout_t;

/* Loads one block's undo file whole and points the entries INTO it. The
 * caller frees *raw when done; entries are invalid after that. Returns the
 * entry count, or -1 (absent/pruned/garbage) with *raw NULL. */
static long undo_block_load(long h, undo_prevout_t* out, long cap, u8** raw){
    *raw = NULL;
    /* 2026-09-08: the block's run from the packed store (undo_store.h); a
     * torn run (no END marker) is unusable, as trailing garbage was. */
    u8* buf = 0; int torn = 0;
    long run_len = us_read_run(h, &buf, &torn);
    if (run_len < 0) return -1;
    if (torn){ free(buf); return -1; }
    struct { long st_size; } sb = { run_len };
    long n = 0, off = 0;
    while (off + 51 <= sb.st_size && n < cap){
        u32 slen = (u32)buf[off+49] | ((u32)buf[off+50] << 8);
        if (off + 51 + (long)slen > sb.st_size) break;      /* truncated tail */
        out[n].value       = rd64(buf + off + 36);
        out[n].height      = (u32)rd32(buf + off + 44);
        out[n].is_coinbase = buf[off + 48];
        out[n].spk         = buf + off + 51;
        out[n].spklen      = slen;
        n++;
        off += 51 + (long)slen;
    }
    if (off != sb.st_size){ free(buf); return -1; }         /* trailing garbage -> unusable */
    *raw = buf;
    return n;
}

static long undo_block_values(long h, u64* out, long cap){
    /* 2026-09-08: the block's run from the packed store (undo_store.h); a
     * torn run (no END marker) is unusable, as trailing garbage was. */
    u8* buf = 0; int torn = 0;
    long run_len = us_read_run(h, &buf, &torn);
    if (run_len < 0) return -1;
    if (torn){ free(buf); return -1; }
    struct { long st_size; } sb = { run_len };
    long off = 0;
    long n = 0;
    while (off + 51 <= sb.st_size && n < cap){
        out[n++] = rd64(buf + off + 36);            /* value at offset 36 */
        u32 slen = (u32)buf[off+49] | ((u32)buf[off+50] << 8);
        off += 51 + (long)slen;
    }
    free(buf);
    return (off == sb.st_size) ? n : -1;            /* trailing garbage -> unusable */
}

/* Like undo_block_values but also returns each spent prevout's script length
 * (for getblockstats' utxo_size_inc). Fills vals[] and slens[] in block order;
 * returns count or -1 (absent/pruned/garbage). */
static long undo_block_prevouts(long h, u64* vals, u32* slens, long cap){
    /* 2026-09-08: the block's run from the packed store (undo_store.h); a
     * torn run (no END marker) is unusable, as trailing garbage was. */
    u8* buf = 0; int torn = 0;
    long run_len = us_read_run(h, &buf, &torn);
    if (run_len < 0) return -1;
    if (torn){ free(buf); return -1; }
    struct { long st_size; } sb = { run_len };
    long off = 0;
    long n = 0;
    while (off + 51 <= sb.st_size && n < cap){
        u32 slen = (u32)buf[off+49] | ((u32)buf[off+50] << 8);
        vals[n] = rd64(buf + off + 36);
        slens[n] = slen;
        n++;
        off += 51 + (long)slen;
    }
    free(buf);
    return (off == sb.st_size) ? n : -1;
}

/* RPX-2: `prevouts` (may be NULL) is this transaction's spent outputs in
 * input order, from the block's undo file. When present each non-coinbase
 * input gains Core's `prevout` sub-object. NULL keeps the pre-RPX-2 shape,
 * which is what verbosity 1 and the mempool/decode paths still want. */
static rj_val* tx_to_json_pv(const u8* tx, const txw_t* w, long long in_total,
                             const undo_prevout_t* prevouts, long nprevouts){
    rj_val* o = rj_obj();
    u8 txid[32], wtxid[32]; char hx[65];
    /* 2026-10-06: a per-thread scratch for the stripped copy, grown as
     * needed -- a malloc per transaction went to mmap above 128 KB. Freed at
     * thread exit (bmc_thread.h): Esplora runs this on a thread per
     * connection (2026-10-09) */
    static __thread bmc_tls_grow* scr; BMC_TLS_GROW(scr);
    if (scr->cap < w->len){ size_t nc = w->len < (256u << 10) ? (256u << 10) : w->len; u8* ns = realloc(scr->buf, nc); if (ns){ scr->buf = ns; scr->cap = nc; } }
    if (scr->buf && scr->cap >= w->len){ tx_txid(txid, tx, w->len, scr->buf, w->len); } else memset(txid, 0, 32);
    if (w->segwit) sha256d(wtxid, tx, w->len); else memcpy(wtxid, txid, 32);
    hex_rev(hx, txid, 32);  rj_obj_set(o, "txid", rj_str(hx));
    hex_rev(hx, wtxid, 32); rj_obj_set(o, "hash", rj_str(hx));
    rj_obj_set(o, "version", rj_numf("%u", w->version));
    size_t weight = w->stripped * 3 + w->len;
    rj_obj_set(o, "size", rj_numf("%zu", w->len));
    rj_obj_set(o, "vsize", rj_numf("%zu", (weight + 3) / 4));
    rj_obj_set(o, "weight", rj_numf("%zu", weight));
    rj_obj_set(o, "locktime", rj_numf("%u", w->locktime));

    int coinbase = 0;
    const u8* p = w->vin; u64 c; read_varint(p, tx + w->len, &c); p += c;
    const u8* wp = w->wit;
    rj_val* vin = rj_arr();
    for (u64 i = 0; i < w->n_in; i++){
        rj_val* in = rj_obj();
        const u8* prev = p; u32 vout = rd32(p + 32); p += 36;
        u64 sl = read_varint(p, tx + w->len, &c); p += c;
        const u8* ss = p; p += sl;
        u32 seq = rd32(p); p += 4;
        static const u8 zero32[32] = {0};
        if (i == 0 && vout == 0xffffffffu && memcmp(prev, zero32, 32) == 0) coinbase = 1;
        if (coinbase){
            rj_obj_set(in, "coinbase", rj_hex(ss, sl));
        } else {
            hex_rev(hx, prev, 32); rj_obj_set(in, "txid", rj_str(hx));
            rj_obj_set(in, "vout", rj_numf("%u", vout));
            rj_val* sso = rj_obj();
            char* a = script_asm(ss, sl, 1); rj_obj_set(sso, "asm", rj_str(a ? a : "")); free(a);
            rj_obj_set(sso, "hex", rj_hex(ss, sl));
            rj_obj_set(in, "scriptSig", sso);
        }
        if (wp){
            u64 ni = read_varint(wp, tx + w->len, &c); wp += c;
            if (ni > 0){
                rj_val* arr = rj_arr();
                for (u64 j = 0; j < ni; j++){
                    u64 il = read_varint(wp, tx + w->len, &c); wp += c;
                    rj_arr_push(arr, rj_hex(wp, il));
                    wp += il;
                }
                rj_obj_set(in, "txinwitness", arr);
            }
        }
        /* RPX-2: Core's TxToUniv with TxVerbosity::SHOW_DETAILS. Coinbase
         * inputs have no prevout to show -- they spend nothing. The prevout
         * comes BEFORE sequence (2026-09-08: the REST differential against
         * Core caught the two the other way round). */
        if (!coinbase && prevouts && (long)i < nprevouts){
            const undo_prevout_t* pv = &prevouts[i];
            rj_val* po = rj_obj();
            rj_obj_set(po, "generated", rj_bool(pv->is_coinbase != 0));
            rj_obj_set(po, "height", rj_numf("%u", pv->height));
            rj_obj_set(po, "value", amount_json(pv->value));
            rj_obj_set(po, "scriptPubKey", script_pubkey_json_x(pv->spk, pv->spklen, 1));
            rj_obj_set(in, "prevout", po);
        }
        rj_obj_set(in, "sequence", rj_numf("%u", seq));
        rj_arr_push(vin, in);
    }
    rj_obj_set(o, "vin", vin);

    p = w->vout; read_varint(p, tx + w->len, &c); p += c;
    rj_val* vout = rj_arr();
    u64 out_total = 0;
    for (u64 i = 0; i < w->n_out; i++){
        u64 val = rd64(p); p += 8; out_total += val;
        u64 sl = read_varint(p, tx + w->len, &c); p += c;
        rj_val* out = rj_obj();
        rj_obj_set(out, "value", amount_json(val));
        rj_obj_set(out, "n", rj_numf("%llu", i));
        rj_obj_set(out, "scriptPubKey", script_pubkey_json_x(p, sl, 1));
        p += sl;
        rj_arr_push(vout, out);
    }
    rj_obj_set(o, "vout", vout);
    /* fee = sum(prevout values) - sum(output values), when the caller supplied
     * the input total from the block's undo data (getblock v2). in_total < 0
     * means "not available" (coinbase, or undo file pruned/absent). */
    if (in_total >= 0 && (u64)in_total >= out_total)
        rj_obj_set(o, "fee", amount_json((u64)in_total - out_total));
    rj_obj_set(o, "hex", rj_hex(tx, w->len));
    return o;
}
/* The pre-RPX-2 shape: no prevouts. Every existing caller keeps it. */
static rj_val* tx_to_json(const u8* tx, const txw_t* w, long long in_total){
    return tx_to_json_pv(tx, w, in_total, NULL, 0);
}

/* ---- blockheaderToJSON ---- */
/* Core's getblockheader object, in Core's field order, for the active chain
 * and for a block reorged off alike. cw and next may be NULL (omitted). */
static rj_val* render_header(const u8 hash_wire[32], const u8 hdr[80], long h, long confirmations,
                             long mtp, const u8* cw, u64 ntx, const u8* next_wire){
    char hx[65];
    rj_val* o = rj_obj();
    hex_rev(hx, hash_wire, 32); rj_obj_set(o, "hash", rj_str(hx));
    rj_obj_set(o, "confirmations", rj_numf("%ld", confirmations));
    rj_obj_set(o, "height", rj_numf("%ld", h));
    u32 ver = rd32(hdr);
    rj_obj_set(o, "version", rj_numf("%d", (int)ver));
    rj_obj_set(o, "versionHex", rj_strf("%08x", ver));
    hex_rev(hx, hdr + 36, 32); rj_obj_set(o, "merkleroot", rj_str(hx));
    rj_obj_set(o, "time", rj_numf("%u", rd32(hdr + 68)));
    rj_obj_set(o, "mediantime", rj_numf("%ld", mtp));
    rj_obj_set(o, "nonce", rj_numf("%u", rd32(hdr + 76)));
    u32 bits = rd32(hdr + 72);
    rj_obj_set(o, "bits", rj_strf("%08x", bits));
    target_hex(bits, hx); rj_obj_set(o, "target", rj_str(hx));
    rj_obj_set(o, "difficulty", rj_double(difficulty_of(bits)));
    if (cw){ chainwork_hex(cw, hx); rj_obj_set(o, "chainwork", rj_str(hx)); }
    rj_obj_set(o, "nTx", rj_numf("%llu", ntx));
    if (h > 0){ hex_rev(hx, hdr + 4, 32); rj_obj_set(o, "previousblockhash", rj_str(hx)); }
    if (next_wire){ hex_rev(hx, next_wire, 32); rj_obj_set(o, "nextblockhash", rj_str(hx)); }
    return o;
}
static int header_json(long h, long tip, rj_val** out, long* ec, const char** em){
    u8 pre[89 + 9];
    int r = read_block_prefix(h, pre, sizeof pre);
    if (r != 1){ *ec = -1; *em = "Block not available"; return 0; }
    u8 rec[48]; if (!read_idx_rec(h, rec)){ *ec = -1; *em = "Block not available"; return 0; }
    u8 cw[16]; int have_cw = chainwork_at(h, cw);
    u64 c; u64 ntx = read_varint(pre + 80, pre + sizeof pre, &c);
    u8 nrec[48]; int have_next = h < tip && read_idx_rec(h + 1, nrec) && rec_present(nrec);
    /* Core: a block that is stored but not in the active chain (here: above
     * the connected tip) reports confirmations -1, never 0 or negative. */
    *out = render_header(rec, pre, h, h > tip ? -1L : tip - h + 1, median_time_past(h),
                         have_cw ? cw : NULL, ntx, have_next ? nrec : NULL);
    return 1;
}

/* ---- blocks reorged off (2026-11-04) ----
 * The archive keeps the active chain only; a block a reorg disconnected (or
 * invalidateblock removed) is kept in the fork tree with its header, work and
 * transaction count (daemon/hdr_tree.h). Core answers getblockheader for such
 * a block with confirmations -1, and LND's wallet relies on it: it processes
 * a reorg by fetching the header of the block it last saw and walking its
 * prev links back to the fork. */
static int stale_lookup(const u8 wire[32], u8 hdr[80], long* h, u8 work[16], unsigned* ntx){
    return hdrtree_file_lookup(wire, hdr, h, work, ntx);
}
/* Median time past along the block's OWN branch: the block and up to ten
 * ancestors, through the fork tree until the branch rejoins the active chain. */
static long stale_median_time_past(const u8 hdr[80]){
    u32 t[11]; int n = 0;
    u8 cur[80]; memcpy(cur, hdr, 80);
    t[n++] = rd32(cur + 68);
    while (n < 11){
        u8 disp[32]; for (int i = 0; i < 32; i++) disp[i] = cur[4 + 31 - i];
        long ah;
        if (height_by_hash(disp, &ah)){
            for (long i = ah; i >= 0 && n < 11; i--){
                u8 ph[80];
                if (read_block_prefix(i, ph, 80) != 1) break;
                t[n++] = rd32(ph + 68);
            }
            break;
        }
        u8 ph[80];
        if (!stale_lookup(cur + 4, ph, NULL, NULL, NULL)) break;
        t[n++] = rd32(ph + 68);
        memcpy(cur, ph, 80);
    }
    qsort(t, (size_t)n, sizeof t[0], cmp_u32);
    return (long)t[n/2];
}

/* ---- param helpers ---- */
static int param_present(const rj_val* params, size_t i){
    return params && params->typ == RJ_ARR && i < params->nitems && params->items[i]->typ != RJ_NULL;
}
/* Core ParseVerbosity(allow_bool) */
static int param_verbosity(const rj_val* params, size_t i, int dflt, long* ec, const char** em){
    if (!param_present(params, i)) return dflt;
    const rj_val* e = params->items[i];
    if (e->typ == RJ_BOOL) return e->str[0] == '1' ? 1 : 0;
    long long v;
    if (!rpc_param_i64(params, i, &v, ec, em)) return -999;
    return (int)v;
}
static int lookup_block_param(const rj_val* params, size_t i, int pnum, long* h, long* ec, const char** em){
    const char* s = rpc_param_str(params, i, ec, em); if (!s) return 0;
    u8 disp[32]; if (!parse_hash_param(s, pnum, disp, ec, em)) return 0;
    if (!height_by_hash(disp, h)){ *ec = -5; *em = "Block not found"; return 0; }
    return 1;
}

/* ---- commands ---- */
static int cmd_getblockcount(rj_val** res){ *res = rj_numf("%ld", refresh()); return 1; }
static int cmd_getdifficulty(rj_val** res, long* ec, const char** em){
    long tip = refresh();
    if (tip < 0){ *ec = -28; *em = "Loading block index..."; return 0; }
    u8 hdr[80]; if (read_block_prefix(tip, hdr, 80) != 1){ *ec = -1; *em = "Block not available"; return 0; }
    u32 bits = rd32(hdr + 72);
    *res = rj_double(difficulty_of(bits));   /* Core: difficulty of the current tip */
    return 1;
}

/* getnetworkhashps (Core rpc/mining.cpp GetNetworkHashPS): estimated network
 * hashes/sec from the cumulative-work delta over a window of `nblocks` blocks
 * ending at `height` (defaults 120, tip). Computed from chainwork.dat + header
 * timestamps -- no UTXO dependency, so verifiable now. arith_uint256.getdouble()
 * replicated word-by-word (high 32-bit word first). */
static double gnh_getdouble(const u8 w[16]){
    double r=0; for (int i=3;i>=0;i--) r = r*4294967296.0 + (double)rd32(w+i*4); return r;
}
static int cmd_getnetworkhashps(const rj_val* params, rj_val** res, long* ec, const char** em){
    long tip = refresh();
    if (tip < 0){ *ec=-28; *em="Loading block index..."; return 0; }
    long nblocks=120, height=-1;
    if (param_present(params,0)){ long long v; if(!rpc_param_i64(params,0,&v,ec,em)) return 0; nblocks=(long)v; }
    if (param_present(params,1)){ long long v; if(!rpc_param_i64(params,1,&v,ec,em)) return 0; height=(long)v; }
    if (nblocks < -1 || nblocks == 0){ *ec=-8; *em="Invalid nblocks. Must be a positive number or -1."; return 0; }
    if (height < -1 || height > tip){ *ec=-8; *em="Block does not exist at specified height"; return 0; }
    long pbh = (height>=0) ? height : tip;
    if (pbh == 0){ *res=rj_numf("%d",0); return 1; }
    if (nblocks == -1) nblocks = pbh % 2016 + 1;
    if (nblocks > pbh) nblocks = pbh;
    u8 hdr[80];
    if (read_block_prefix(pbh, hdr, 80) != 1){ *ec=-1; *em="Block not available"; return 0; }
    long mn=(long)rd32(hdr+68), mx=mn, pb0=pbh;
    for (long i=0;i<nblocks;i++){ pb0--;
        if (read_block_prefix(pb0, hdr, 80) != 1){ *ec=-1; *em="Block not available"; return 0; }
        long t=(long)rd32(hdr+68); if(t<mn)mn=t; if(t>mx)mx=t; }
    if (mn==mx){ *res=rj_numf("%d",0); return 1; }
    u8 cw1[16], cw0[16];
    if (!chainwork_at(pbh,cw1) || !chainwork_at(pb0,cw0)){ *ec=-1; *em="Chainwork not available"; return 0; }
    u8 wd[16]; int borrow=0;
    for (int i=0;i<16;i++){ int d=(int)cw1[i]-(int)cw0[i]-borrow; if(d<0){d+=256;borrow=1;}else borrow=0; wd[i]=(u8)d; }
    *res = rj_double(gnh_getdouble(wd) / (double)(mx-mn));
    return 1;
}

/* getmininginfo (Core rpc/mining.cpp).
 *
 * 2026-09-12: this used to stop at blocks/bits/difficulty/networkhashps/
 * pooledtx/chain/warnings, and the comment here called target, next and
 * blockmintxfee "bleeding-edge fields the project policy does not chase". That
 * was an ASSUMPTION, and it was wrong: Bitcoin Core v31.1 run on regtest
 * returns all three, plus currentblocktx and currentblockweight once a
 * template exists. The assumption survived because the parity register
 * compared method NAMES and nothing compared response shape -- the same gap
 * that left getrawmempool at four fields. See docs/PARITY_RPC_FIELDS.md.
 *
 * currentblocktx/currentblockweight are omitted until a template has actually
 * been built, exactly as Core omits them: reporting 0 would assert an empty
 * block rather than "nobody has asked for a template yet". */
/* 2026-10-03: getmininginfo held the exclusive exec lock 149.5 s once after
 * a restart (10-03 13:17:27-13:19:57, during catch-up and the mempool.dat
 * reload) and nothing named the slow step: no pool-lock wait was logged and
 * chainwork.dat was in step. Each step is timed; a call over 1 s says which. */
static long long gmi_ms(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000; }
static int cmd_getmininginfo(rj_val** res, long* ec, const char** em){
    long long t0 = gmi_ms(), t_ref, t_hps = 0, t_nb = 0, t_cnt = 0;
    long tip = refresh();
    t_ref = gmi_ms();
    if (tip < 0){ *ec=-28; *em="Loading block index..."; return 0; }
    u8 hdr[80]; if (read_block_prefix(tip, hdr, 80) != 1){ *ec=-1; *em="Block not available"; return 0; }
    u32 bits = rd32(hdr+72);
    rj_val* o = rj_obj();
    rj_obj_set(o,"blocks", rj_numf("%ld", tip));
    { char b[9]; snprintf(b,sizeof b,"%08x",(unsigned)bits); rj_obj_set(o,"bits", rj_str(b)); }
    rj_obj_set(o,"difficulty", rj_double(difficulty_of(bits)));
    { long long a = gmi_ms(); rj_val* nh=NULL; long e2; const char* m2;
      if (cmd_getnetworkhashps(NULL,&nh,&e2,&m2)) rj_obj_set(o,"networkhashps", nh);
      else rj_obj_set(o,"networkhashps", rj_numf("%d",0));
      t_hps = gmi_ms() - a; }
    { char hx[65]; target_hex(bits, hx); rj_obj_set(o,"target", rj_str(hx)); }
    /* -blockmintxfee is carried in sat/kvB; Core prints it as a BTC amount */
    { long long s = g_gbt_minfee_satkvb;
      rj_obj_set(o,"blockmintxfee", rj_numf("%lld.%08lld", s/100000000LL, s%100000000LL)); }
    /* the block that would be mined NEXT: its retargeted bits, and what they mean */
    { long long a = gmi_ms(); u32 nb = gbt_next_bits(tip, (long)time(NULL)); t_nb = gmi_ms() - a;
      rj_val* nx = rj_obj();
      rj_obj_set(nx,"height", rj_numf("%ld", tip+1));
      { char b[9]; snprintf(b,sizeof b,"%08x",(unsigned)nb); rj_obj_set(nx,"bits", rj_str(b)); }
      rj_obj_set(nx,"difficulty", rj_double(difficulty_of(nb)));
      { char hx[65]; target_hex(nb, hx); rj_obj_set(nx,"target", rj_str(hx)); }
      rj_obj_set(o,"next", nx); }
    if (g_last_tmpl_seen){
        rj_obj_set(o,"currentblocktx", rj_numf("%ld", g_last_tmpl_tx));
        rj_obj_set(o,"currentblockweight", rj_numf("%ld", g_last_tmpl_weight));
    }
    /* pooledtx is the mempool's transaction count, not a constant. It was
     * hard-coded to 0, which the key-level differential could never catch --
     * a field present and always wrong is invisible to a shape diff. */
    { long long a = gmi_ms(); long pooled = 0;
      if (g_gbt_mph.mp && g_gbt_mph.count) pooled = (long)g_gbt_mph.count(g_gbt_mph.mp);
      t_cnt = gmi_ms() - a;
      rj_obj_set(o,"pooledtx", rj_numf("%ld", pooled)); }
    rj_obj_set(o,"chain", rj_str(g_chain_name));
    rj_obj_set(o,"warnings", rj_arr());     /* v31: empty array */
    *res = o;
    { long long tot = gmi_ms() - t0;
      if (tot > 1000)
          fprintf(stderr, "[rpc] getmininginfo took %lld ms: refresh %lld, networkhashps %lld, next bits %lld, pool count %lld, other %lld\n",
                  tot, t_ref - t0, t_hps, t_nb, t_cnt, tot - (t_ref - t0) - t_hps - t_nb - t_cnt); }
    return 1;
}

#include "rpc_chain_mining.h"
#include "rpc_chain_indexes.h"
/* ---- getblockstats (Core rpc/blockchain.cpp) -------------------------------
 * Per-block statistics. Block-only fields (sizes/weights/counts/subsidy/times/
 * total_out/utxo_increase) are computed from block data and match Core exactly.
 * The fee/feerate fields and utxo_size_inc{,_actual} need the block's spent
 * prevout values+sizes (undo data). Without undo Core's GetUndoChecked throws
 * RPC_MISC_ERROR "Can't read undo data from disk" (the genesis block excepted:
 * it has no undo and answers), and so does this, since 2026-09-08: the eleven
 * keys used to be OMITTED, which mempool.space's block indexer read as
 * `stats.feerate_percentiles[2]` of undefined and died on the first block
 * below production's undo history. A caller that must have the block-only
 * fields for such a height has getblock (whose fee omission matches Core).
 * Constants match Core: PER_UTXO_OVERHEAD = sizeof(COutPoint) +
 * sizeof(uint32_t) + sizeof(bool) = 36+4+1 = 41 (rpc/blockchain.cpp). It was
 * 40 here -- the coinbase bool missing -- so utxo_size_inc{,_actual} ran
 * short by exactly (outputs - inputs) bytes on every block (caught against
 * a local Core 29.4 on 2026-09-24: h=170 232 vs 234, h=812400 -73742 vs
 * -74799). */
#define GBS_PER_UTXO_OVERHEAD 41
static u64 gbs_subsidy(long h){ long era=h/g_halving_interval; if (era>=64) return 0; return 5000000000ULL >> era; }
static long gbs_cs(u64 n){ if (n<253) return 1; if (n<=0xffff) return 3; if (n<=0xffffffffULL) return 5; return 9; }
static int gbs_unspendable(const u8* s, u64 len){ return (len>0 && s[0]==0x6a) || len>10000; }
/* Core's IsBIP30Repeat (validation.cpp): the two mainnet blocks whose
 * coinbase repeats an earlier coinbase's txid and so OVERWRITES that coin
 * instead of adding one. getblockstats leaves their coinbase outputs out of
 * utxo_increase_actual / utxo_size_inc_actual ("don't change the UTXO set
 * counts"); matched by height AND hash, so no other chain can trip it.
 * Caught against a local Core 29.4 on 2026-09-24: h=91842 actual 116 vs 0. */
static int gbs_bip30_repeat(long h, const u8* hdr){
    static const struct { long h; const char* hash; } k[] = {
        { 91842, "00000000000a4d0a398161ffc163c503763b1f4360639393e0e4c8e300e0caec" },
        { 91880, "00000000000743f190a18c5577a3c2d2a1f610ae9601ac046a38084ccb7cd721" },
    };
    for (unsigned i = 0; i < sizeof k / sizeof k[0]; i++){
        if (h != k[i].h) continue;
        u8 d[32]; char hx[65]; sha256d(d, hdr, 80); hex_rev(hx, d, 32);
        return !strcmp(hx, k[i].hash);
    }
    return 0;
}
static int gbs_cmp_u64(const void* a, const void* b){ u64 x=*(const u64*)a, y=*(const u64*)b; return (x<y)?-1:(x>y)?1:0; }
typedef struct { long long fr, wt; } gbs_frp;
static int gbs_cmp_frp(const void* a, const void* b){ long long x=((const gbs_frp*)a)->fr, y=((const gbs_frp*)b)->fr; return (x<y)?-1:(x>y)?1:0; }
static long long gbs_median(u64* a, long n){ if (n==0) return 0; qsort(a,(size_t)n,sizeof(u64),gbs_cmp_u64); if (n%2==0) return (long long)((a[n/2-1]+a[n/2])/2); return (long long)a[n/2]; }

static int gbs_cmp_str(const void* a, const void* b){ return strcmp(*(const char* const*)a, *(const char* const*)b); }
static int cmd_getblockstats(const rj_val* params, rj_val** res, long* ec, const char** em){
    /* stats (position 2): Core's RPCHelpMan type-checks it before anything
     * runs -- an array (or null / absent = every stat) of strings. */
    static char gbs_eb[256];
    const rj_val* a1 = (params && params->typ==RJ_ARR && params->nitems>=2) ? params->items[1] : NULL;
    if (a1 && a1->typ != RJ_NULL && a1->typ != RJ_ARR){ *ec=-3; *em=rj_wrong_type_msg(gbs_eb, sizeof gbs_eb, 2, "stats", a1, "array"); return 0; }
    if (a1 && a1->typ == RJ_ARR)
        for (size_t i = 0; i < a1->nitems; i++)
            if (!a1->items[i] || a1->items[i]->typ != RJ_STR){ *ec=-3; *em=rj_wrong_type_msg_bare(gbs_eb, sizeof gbs_eb, a1->items[i], "string"); return 0; }
    long tip = refresh(); long h;
    const rj_val* a0 = (params && params->typ==RJ_ARR && params->nitems>=1) ? params->items[0] : NULL;
    if (a0 && a0->typ==RJ_NUM){            /* height form */
        h = strtol(a0->str,0,10);
        if (h < 0 || h > tip){ *ec=-8; *em="Target block height out of range"; return 0; }
    } else {                                /* blockhash form */
        if (!lookup_block_param(params, 0, 1, &h, ec, em)) return 0;
    }
    long len = read_block(h);
    if (len < 0){ *ec=-1; *em="Block not available"; return 0; }
    const u8* blk=CUR_BB; const u8* end=blk+len;
    u64 c; u64 ntx=read_varint(blk+80, end, &c);
    const u8* p = blk+80+c;

    static u64 uvals[600000]; static u32 uslens[600000];
    long undo_n = undo_block_prevouts(h, uvals, uslens, 600000);
    int have_undo = (undo_n >= 0); long undo_cur = 0;
    if (!have_undo && h > 0){ *ec=-1; *em="Can't read undo data from disk"; return 0; }   /* Core: GetUndoChecked */

    const int bip30_repeat = gbs_bip30_repeat(h, blk);
    long long inputs=0, outputs=0, total_out=0, total_size=0, total_weight=0;
    long long swtotal_size=0, swtotal_weight=0, swtxs=0;
    long long maxtxsize=0, mintxsize=0; int have_txsz=0;
    long long utxos=0, utxo_size_inc=0, utxo_size_inc_actual=0;
    long long maxfee=0, minfee=0, totalfee=0, maxfeerate=0, minfeerate=0; int have_fee=0;
    static u64 txsize_arr[600000]; long txsize_n=0;
    static u64 fee_arr[600000]; long fee_n=0;
    static gbs_frp frp[600000]; long frp_n=0;

    for (u64 i=0;i<ntx;i++){
        txw_t w;
        if (!tx_walk(p, end, &w)){ *ec=-1; *em="Block decode failed"; return 0; }
        int coinbase=(i==0);
        const u8* op=w.vout; u64 ccx; read_varint(op, end, &ccx); op += ccx;   /* skip vout count varint */
        u64 tx_total_out=0;
        for (u64 j=0;j<w.n_out;j++){
            u64 val=rd64(op); op+=8; u64 cc2; u64 sl=read_varint(op,end,&cc2); const u8* spk=op+cc2; op+=cc2+sl;
            tx_total_out += val;
            long out_size = 8 + gbs_cs(sl) + (long)sl + GBS_PER_UTXO_OVERHEAD;
            outputs++; utxo_size_inc += out_size;
            if (h==0 || (coinbase && bip30_repeat)) continue;   /* Core: genesis + IsBIP30Repeat coinbases */
            if (gbs_unspendable(spk, sl)) continue;
            utxos++; utxo_size_inc_actual += out_size;
        }
        if (coinbase){ p += w.len; continue; }
        inputs += (long long)w.n_in;
        total_out += (long long)tx_total_out;
        long long tx_size=(long long)w.len, weight=3*(long long)w.stripped+(long long)w.len;
        txsize_arr[txsize_n++]=(u64)tx_size;
        if (!have_txsz){ maxtxsize=mintxsize=tx_size; have_txsz=1; } else { if(tx_size>maxtxsize)maxtxsize=tx_size; if(tx_size<mintxsize)mintxsize=tx_size; }
        total_size += tx_size; total_weight += weight;
        if (w.segwit){ swtxs++; swtotal_size+=tx_size; swtotal_weight+=weight; }
        if (have_undo && undo_cur+(long)w.n_in <= undo_n){
            u64 tx_total_in=0;
            for (u64 k=0;k<w.n_in;k++){ tx_total_in += uvals[undo_cur+k];
                long ps=8+gbs_cs(uslens[undo_cur+k])+(long)uslens[undo_cur+k]+GBS_PER_UTXO_OVERHEAD; utxo_size_inc-=ps; utxo_size_inc_actual-=ps; }
            long long txfee=(long long)tx_total_in-(long long)tx_total_out;
            fee_arr[fee_n++]=(u64)txfee;
            if (!have_fee){ maxfee=minfee=txfee; have_fee=1; } else { if(txfee>maxfee)maxfee=txfee; if(txfee<minfee)minfee=txfee; }
            totalfee += txfee;
            long long feerate = weight ? (txfee*4)/weight : 0;
            frp[frp_n].fr=feerate; frp[frp_n].wt=weight; frp_n++;
            if (frp_n==1||feerate>maxfeerate) maxfeerate=feerate;
            if (frp_n==1||feerate<minfeerate) minfeerate=feerate;
        }
        if (have_undo) undo_cur += (long)w.n_in;
        p += w.len;
    }

    rj_val* o=rj_obj();
    long long vtxm1 = (long long)ntx - 1;
    char hx[65]; { u8 rec[48]; if (read_idx_rec(h, rec)) hex_rev(hx, rec, 32); else hx[0]=0; }
    if (have_undo){
        rj_obj_set(o,"avgfee", rj_numf("%lld", vtxm1>0 ? totalfee/vtxm1 : 0));
        rj_obj_set(o,"avgfeerate", rj_numf("%lld", total_weight ? (totalfee*4)/total_weight : 0));
    }
    rj_obj_set(o,"avgtxsize", rj_numf("%lld", vtxm1>0 ? total_size/vtxm1 : 0));
    if (hx[0]) rj_obj_set(o,"blockhash", rj_str(hx));
    if (have_undo){
        gbs_frp* a=frp; qsort(a,(size_t)frp_n,sizeof(gbs_frp),gbs_cmp_frp);
        long long pr[5]={0,0,0,0,0};
        if (frp_n>0){
            double wts[5]={total_weight/10.0,total_weight/4.0,total_weight/2.0,(total_weight*3.0)/4.0,(total_weight*9.0)/10.0};
            int idx=0; long long cum=0;
            for (long e=0;e<frp_n;e++){ cum+=a[e].wt; while(idx<5 && (double)cum>=wts[idx]){ pr[idx]=a[e].fr; idx++; } }
            for (int k=idx;k<5;k++) pr[k]=a[frp_n-1].fr;
        }
        rj_val* fa=rj_arr(); for(int k=0;k<5;k++) rj_arr_push(fa, rj_numf("%lld", pr[k])); rj_obj_set(o,"feerate_percentiles", fa);
    }
    rj_obj_set(o,"height", rj_numf("%ld", h));
    rj_obj_set(o,"ins", rj_numf("%lld", inputs));
    if (have_undo){
        rj_obj_set(o,"maxfee", rj_numf("%lld", maxfee));
        rj_obj_set(o,"maxfeerate", rj_numf("%lld", maxfeerate));
    }
    rj_obj_set(o,"maxtxsize", rj_numf("%lld", maxtxsize));
    if (have_undo) rj_obj_set(o,"medianfee", rj_numf("%lld", gbs_median(fee_arr, fee_n)));
    rj_obj_set(o,"mediantime", rj_numf("%ld", median_time_past(h)));
    rj_obj_set(o,"mediantxsize", rj_numf("%lld", gbs_median(txsize_arr, txsize_n)));
    if (have_undo){
        rj_obj_set(o,"minfee", rj_numf("%lld", have_fee?minfee:0));
        rj_obj_set(o,"minfeerate", rj_numf("%lld", have_fee?minfeerate:0));
    }
    rj_obj_set(o,"mintxsize", rj_numf("%lld", have_txsz?mintxsize:0));
    rj_obj_set(o,"outs", rj_numf("%lld", outputs));
    rj_obj_set(o,"subsidy", rj_numf("%llu", (unsigned long long)gbs_subsidy(h)));
    rj_obj_set(o,"swtotal_size", rj_numf("%lld", swtotal_size));
    rj_obj_set(o,"swtotal_weight", rj_numf("%lld", swtotal_weight));
    rj_obj_set(o,"swtxs", rj_numf("%lld", swtxs));
    { u8 hdr[80]; long t=0; if (read_block_prefix(h,hdr,80)==1) t=rd32(hdr+68); rj_obj_set(o,"time", rj_numf("%ld", t)); }
    rj_obj_set(o,"total_out", rj_numf("%lld", total_out));
    rj_obj_set(o,"total_size", rj_numf("%lld", total_size));
    rj_obj_set(o,"total_weight", rj_numf("%lld", total_weight));
    if (have_undo) rj_obj_set(o,"totalfee", rj_numf("%lld", totalfee));
    rj_obj_set(o,"txs", rj_numf("%llu", (unsigned long long)ntx));
    rj_obj_set(o,"utxo_increase", rj_numf("%lld", outputs-inputs));
    if (have_undo) rj_obj_set(o,"utxo_size_inc", rj_numf("%lld", utxo_size_inc));
    rj_obj_set(o,"utxo_increase_actual", rj_numf("%lld", utxos-inputs));
    if (have_undo) rj_obj_set(o,"utxo_size_inc_actual", rj_numf("%lld", utxo_size_inc_actual));
    /* The stats filter (2026-09-24; it used to be ignored -- every call got
     * all 31 keys). Core collects the names into a std::set -- so the reply
     * is in byte order with duplicates folded, whatever order they were
     * asked in -- and an empty list means every stat. A name that is not a
     * statistic is -8 "Invalid selected statistic '<name>'". */
    if (a1 && a1->typ == RJ_ARR && a1->nitems > 0){
        const char** names = malloc(a1->nitems * sizeof *names); size_t nn = 0;
        if (!names){ rj_free(o); *ec=-32603; *em="Out of memory"; return 0; }
        for (size_t i = 0; i < a1->nitems; i++) names[nn++] = a1->items[i]->str;
        qsort(names, nn, sizeof names[0], gbs_cmp_str);
        rj_val* sel = rj_obj();
        for (size_t i = 0; i < nn; i++){
            if (i && !strcmp(names[i], names[i-1])) continue;
            const rj_val* v = rj_obj_get(o, names[i]);
            if (!v){
                snprintf(gbs_eb, sizeof gbs_eb, "Invalid selected statistic '%s'", names[i]);
                free(names); rj_free(sel); rj_free(o); *ec=-8; *em=gbs_eb; return 0;
            }
            rj_obj_set(sel, names[i], rj_clone(v));
        }
        free(names); rj_free(o); o = sel;
    }
    *res=o;
    return 1;
}

/* ==== the remaining Blockchain category (2026-08-25) =====================
 * Same rule as the network and wallet slices: real state, or Core's exact
 * answer for this node's situation, or an explicit refusal naming the gap.
 * Shapes taken off the running oracle, not from memory. */

/* ---- getchainstates -----------------------------------------------------
 * Core reports one entry per chainstate; a node with no assumeutxo snapshot
 * loaded has exactly one, which is this node's permanent condition (there is
 * no snapshot loader -- see loadtxoutset below). So the single-element array
 * is the complete answer, not a first element. */
static int cmd_getchainstates(rj_val** res, long* ec, const char** em){
    long tip = refresh();
    if (tip < 0){ *ec = -28; *em = "Loading block index..."; return 0; }
    u8 hdr[80]; if (read_block_prefix(tip, hdr, 80) != 1){ *ec = -1; *em = "Block not available"; return 0; }
    u8 rec[48]; read_idx_rec(tip, rec);
    char hx[65];
    long hh = headers_height(tip);
    rj_val* cs = rj_obj();
    rj_obj_set(cs, "blocks", rj_numf("%ld", tip));
    hex_rev(hx, rec, 32); rj_obj_set(cs, "bestblockhash", rj_str(hx));
    u32 bits = rd32(hdr + 72);
    rj_obj_set(cs, "bits", rj_strf("%08x", bits));
    target_hex(bits, hx); rj_obj_set(cs, "target", rj_str(hx));
    rj_obj_set(cs, "difficulty", rj_double(difficulty_of(bits)));
    double prog = hh >= 0 ? (double)(tip + 1) / (double)(hh + 1) : 1.0;
    if (prog > 1.0) prog = 1.0;
    rj_obj_set(cs, "verificationprogress", rj_double(prog));
    /* coins_db_cache_bytes / coins_tip_cache_bytes are Core's LevelDB and
     * in-memory coin cache sizes. This node has neither -- its UTXO set is
     * an LSM with its own sizing -- so the fields are OMITTED rather than
     * filled with a number that would describe a cache that does not exist.
     * Re-checked 2026-09-18 against v31.1: there is no coins-DB read cache
     * here at all (reads go through the page cache), and the memtable is a
     * write buffer sized by mode inside the download worker, not a coin
     * cache this process could report. docs/CORE_DIVERGENCES.md. */
    rj_obj_set(cs, "validated", rj_bool(1));
    rj_val* arr = rj_arr(); rj_arr_push(arr, cs);
    rj_val* o = rj_obj();
    rj_obj_set(o, "headers", rj_numf("%ld", hh));
    rj_obj_set(o, "chainstates", arr);
    *res = o;
    return 1;
}

/* ---- getdeploymentinfo --------------------------------------------------
 * The heights come from script_flags_consts.h, which validation/
 * gen_script_flags.py generates from Core's own kernel/chainparams.cpp --
 * the SAME parse that produces the .inc the script-flag path assembles
 * against. So this reports what the node actually ENFORCES; it cannot drift
 * from consensus behaviour by being edited on its own, and a Core upgrade
 * that moved a height would move both together.
 *
 * P2SH and WITNESS are not listed: Core buries them at height 0
 * unconditionally (with two by-hash exceptions). TAPROOT's script flag is
 * unconditional in the same way, but v31.1 still LISTS taproot, as a BIP9
 * deployment -- see gdi_bip9 below.
 *
 * 2026-09-18: this comment used to say "this Core reports exactly the five
 * below", and a test pinned the count at five. "This Core" was the v31.99
 * development oracle, where taproot has since been buried and dropped from
 * the list. v31.1 -- the release this node tracks -- reports six on mainnet:
 * the five buried ones and taproot. */
static void gdi_dep(rj_val* o, const char* name, long h, long tip){
    rj_val* d = rj_obj();
    rj_obj_set(d, "type", rj_str("buried"));
    rj_obj_set(d, "active", rj_bool(tip + 1 >= h));   /* active AT the next block */
    rj_obj_set(d, "height", rj_numf("%ld", h));
    rj_obj_set(o, name, d);
}
/* ---- BIP9 deployments (Core v31.1 versionbits.cpp) ----------------------
 * v31.1 lists two: testdummy and taproot, in that order (DeploymentInfo).
 * Master has since buried taproot, which is how its absence here went
 * unnoticed -- the v31.99 oracle lists neither on mainnet.
 *
 * The parameters are per chain, from v31.1's kernel/chainparams.cpp:
 *   main      taproot    bit 2, start 1619222400, timeout 1628640000,
 *                        min_activation_height 709632, 1815 of 2016
 *   testnet4  taproot    ALWAYS_ACTIVE, 1512 of 2016
 *   signet    taproot    ALWAYS_ACTIVE, 1815 of 2016
 *   regtest   testdummy  bit 28, start 0, NO_TIMEOUT, 0, 108 of 144
 *             taproot    ALWAYS_ACTIVE, 108 of 144
 * testdummy is NEVER_ACTIVE outside regtest, and Core lists nothing for a
 * NEVER_ACTIVE deployment (DeploymentEnabled).
 *
 * TRANSCRIBED, not generated like the buried heights: gen_script_flags.py
 * reads a master tree, where DEPLOYMENT_TAPROOT no longer exists. The
 * values are checked against a live v31.1 instead (mainnet at the boundary
 * heights, and the regtest differential). Taproot's SCRIPT flag does not
 * come from this table -- it is unconditional, as in Core -- so an error
 * here could misreport, never misvalidate.
 *
 * The state of the block after `prev` is decided at period boundaries from
 * the previous period's blocks, exactly as GetStateFor walks them. The walk
 * runs forward from genesis and stops at a terminal state (ACTIVE, FAILED):
 * on mainnet that is one MTP per boundary until taproot's start, three
 * signalling periods, and a few LOCKED_IN boundaries -- ~10k header reads. */
typedef struct {
    const char* name;
    int bit;
    long long start, timeout;          /* Core's nStartTime / nTimeout */
    long min_act, period, threshold;
} b9_dep;
#define B9_ALWAYS_ACTIVE (-1LL)
#define B9_NO_TIMEOUT    9223372036854775807LL
static const b9_dep B9_REG_TESTDUMMY = { "testdummy", 28, 0,                B9_NO_TIMEOUT, 0,      144,  108  };

enum { TS_DEFINED, TS_STARTED, TS_LOCKED_IN, TS_ACTIVE, TS_FAILED };
static const char* ts_name(int s){ return s == TS_DEFINED ? "defined" : s == TS_STARTED ? "started" : s == TS_LOCKED_IN ? "locked_in" : s == TS_ACTIVE ? "active" : "failed"; }
/* 2026-10-06: THE STATE WALK IS CACHED PER PERIOD BOUNDARY, as Core's
 * VersionBitsCache. Production's getdeploymentinfo held the exclusive
 * execution lock 2.0-2.1 s per call, seven times a day with one or two
 * callers queued behind each: b9_state_for re-read ~10k headers from
 * genesis on every call (an MTP per boundary to taproot's start, three
 * signalling periods), twice per call for the current and the next state.
 * Each boundary's decided state is kept with the boundary block's hash;
 * a lookup checks the highest cached boundary at or below `prev` is still
 * in the chain (one 48-byte index read -- the hash chain vouches for every
 * boundary below it) and walks only the boundaries above. A failed check
 * (a reorg past a boundary) drops that deployment's cache. ~480 entries
 * on mainnet, 56 bytes each, keyed by the deployment's parameter block. */
typedef struct { long p; u8 hash[32]; int state; long since; } b9_ent;
typedef struct { const b9_dep* d; b9_ent* e; long n, cap; } b9_cache_t;
static b9_cache_t g_b9c[8]; static int g_b9c_n;
static pthread_mutex_t g_b9_mu = PTHREAD_MUTEX_INITIALIZER;
long g_b9_walk_reads;                 /* test seam: headers b9_state_for's walk read */
static int g_b9_in_walk;
static b9_cache_t* b9_cache_for(const b9_dep* d){
    for (int i = 0; i < g_b9c_n; i++) if (g_b9c[i].d == d) return &g_b9c[i];
    if (g_b9c_n >= (int)(sizeof g_b9c / sizeof g_b9c[0])) return NULL;
    g_b9c[g_b9c_n].d = d; return &g_b9c[g_b9c_n++];
}
static void b9_cache_put(b9_cache_t* c, long p, int state, long since){
    if (!c || (c->n > 0 && c->e[c->n - 1].p >= p)) return;
    u8 rec[48]; if (!read_idx_rec(p, rec)) return;    /* no hash to key it by: not cached */
    if (c->n == c->cap){
        long nc = c->cap ? c->cap * 2 : 64;
        b9_ent* ne = realloc(c->e, (size_t)nc * sizeof *ne); if (!ne) return;
        c->e = ne; c->cap = nc;
    }
    b9_ent* e = &c->e[c->n++]; e->p = p; memcpy(e->hash, rec, 32); e->state = state; e->since = since;
}
void rpc_chain_b9_cache_reset(void){
    pthread_mutex_lock(&g_b9_mu);
    for (int i = 0; i < g_b9c_n; i++) g_b9c[i].n = 0;
    pthread_mutex_unlock(&g_b9_mu);
}
/* 1 signals, 0 does not, -1 the header is not readable (pruned / hole) */
static int b9_signals(const b9_dep* d, long h){
    if (g_b9_in_walk) g_b9_walk_reads++;
    u8 v4[4]; if (read_block_prefix(h, v4, sizeof v4) != 1) return -1;
    u32 v = rd32(v4);
    return (v & 0xE0000000u) == 0x20000000u && (v & (1u << d->bit)) != 0;
}
/* median_time_past, except that a header it cannot read is a failure rather
 * than a shorter window: a state machine fed a wrong MTP reports a wrong
 * state. */
static int b9_mtp(long h, long* out){
    u32 t[11]; int n = 0;
    for (long i = h; i >= 0 && n < 11; i--){
        u8 hdr[80];
        if (g_b9_in_walk) g_b9_walk_reads++;
        if (read_block_prefix(i, hdr, 80) != 1) return 0;
        t[n++] = rd32(hdr + 68);
    }
    if (n == 0) return 0;
    qsort(t, (size_t)n, sizeof t[0], cmp_u32);
    *out = (long)t[n/2]; return 1;
}
/* The state of the block after `prev` (-1: genesis, whose parent is null),
 * and in *since the first height of the period it has held since
 * (GetStateSinceHeightFor: 0 for DEFINED and for ALWAYS_ACTIVE). -1 when a
 * header the walk needs cannot be read. */
static int b9_state_for(const b9_dep* d, long prev, long* since){
    *since = 0;
    if (d->start == B9_ALWAYS_ACTIVE) return TS_ACTIVE;
    int state = TS_DEFINED; long s = 0, b = d->period;
    pthread_mutex_lock(&g_b9_mu);
    b9_cache_t* c = b9_cache_for(d);
    if (c && c->n > 0){
        long k = c->n - 1; while (k >= 0 && c->e[k].p > prev) k--;   /* the highest cached boundary at or below prev */
        if (k >= 0){
            u8 rec[48];
            if (read_idx_rec(c->e[k].p, rec) && memcmp(rec, c->e[k].hash, 32) == 0){
                state = c->e[k].state; s = c->e[k].since; b = c->e[k].p + 1 + d->period;
            } else c->n = 0;                                          /* a reorg past a cached boundary: start over */
        }
    }
    int fail = 0;
    g_b9_in_walk = 1;
    if (state != TS_ACTIVE && state != TS_FAILED)
    for (; b - 1 <= prev; b += d->period){
        long p = b - 1, m; int next = state;
        switch (state){
        case TS_DEFINED:
            if (!b9_mtp(p, &m)){ fail = 1; break; }
            if (m >= d->start) next = TS_STARTED;
            break;
        case TS_STARTED: {
            long count = 0;
            for (long k = b - d->period; k <= p; k++){ int sg = b9_signals(d, k); if (sg < 0){ fail = 1; break; } count += sg; }
            if (fail) break;
            if (count >= d->threshold) next = TS_LOCKED_IN;
            else { if (!b9_mtp(p, &m)){ fail = 1; break; } if (m >= d->timeout) next = TS_FAILED; }
        } break;
        case TS_LOCKED_IN:
            if (p + 1 >= d->min_act) next = TS_ACTIVE;
            break;
        default: break;
        }
        if (fail) break;
        if (next != state){ state = next; s = b; }
        b9_cache_put(c, p, state, s);
        if (state == TS_ACTIVE || state == TS_FAILED) break;   /* terminal */
    }
    g_b9_in_walk = 0;
    pthread_mutex_unlock(&g_b9_mu);
    if (fail) return -1;
    *since = s; return state;
}
/* test seam (2026-10-06): regtest's testdummy with a short period, so a
 * four-block fixture crosses boundaries */
static b9_dep g_b9_test_dummy; static int g_b9_test_dummy_on;
void rpc_chain_b9_test_dummy(long period, long threshold){
    g_b9_test_dummy = B9_REG_TESTDUMMY;
    g_b9_test_dummy.period = period; g_b9_test_dummy.threshold = threshold;
    g_b9_test_dummy_on = period > 0;
    rpc_chain_b9_cache_reset();
}
/* One deployment, shaped as rpc/blockchain.cpp SoftForkDescPushBack (BIP9).
 * A walk that hits an unreadable header (a pruned node asked about taproot's
 * signalling window) OMITS the deployment: every field here is derived from
 * those headers, and there is nothing true to put in their place. */
static void gdi_bip9(rj_val* o, const b9_dep* d, long tip){
    long since = 0, since_next = 0;
    int cur = b9_state_for(d, tip - 1, &since), next = b9_state_for(d, tip, &since_next);
    if (cur < 0 || next < 0) return;
    int has_signal = (cur == TS_STARTED || cur == TS_LOCKED_IN);
    rj_val* b9 = rj_obj();
    if (has_signal) rj_obj_set(b9, "bit", rj_numf("%d", d->bit));
    rj_obj_set(b9, "start_time", rj_numf("%lld", d->start));
    rj_obj_set(b9, "timeout", rj_numf("%lld", d->timeout));
    rj_obj_set(b9, "min_activation_height", rj_numf("%ld", d->min_act));
    rj_obj_set(b9, "status", rj_str(ts_name(cur)));
    rj_obj_set(b9, "since", rj_numf("%ld", since));
    rj_obj_set(b9, "status_next", rj_str(ts_name(next)));
    if (has_signal){
        long in_period = 1 + (tip % d->period), elapsed = 0, count = 0;
        char* sig = malloc((size_t)in_period + 1);
        if (!sig){ rj_free(b9); return; }
        memset(sig, '-', (size_t)in_period); sig[in_period] = 0;
        for (long k = tip; in_period > 0; k--){
            elapsed++; in_period--;
            int sg = b9_signals(d, k);
            if (sg < 0){ free(sig); rj_free(b9); return; }
            if (sg){ count++; sig[in_period] = '#'; }
        }
        rj_val* st = rj_obj(); rj_obj_set(st, "period", rj_numf("%ld", d->period)); rj_obj_set(st, "elapsed", rj_numf("%ld", elapsed)); rj_obj_set(st, "count", rj_numf("%ld", count));
        /* LOCKED_IN zeroes threshold and possible, and Core then prints neither */
        if (cur == TS_STARTED){ int possible = (d->period - d->threshold) >= (elapsed - count); rj_obj_set(st, "threshold", rj_numf("%ld", d->threshold)); rj_obj_set(st, "possible", rj_bool(possible)); }
        rj_obj_set(b9, "statistics", st); rj_obj_set(b9, "signalling", rj_str(sig));
        free(sig);
    }
    rj_val* rv = rj_obj(); rj_obj_set(rv, "type", rj_str("bip9"));
    int active = 0;
    if (cur == TS_ACTIVE){ rj_obj_set(rv, "height", rj_numf("%ld", since)); active = since <= tip + 1; }
    else if (next == TS_ACTIVE){ rj_obj_set(rv, "height", rj_numf("%ld", tip + 1)); active = 1; }
    rj_obj_set(rv, "active", rj_bool(active));
    rj_obj_set(rv, "bip9", b9);
    rj_obj_set(o, d->name, rv);
}

static int cmd_getdeploymentinfo(const rj_val* params, rj_val** res, long* ec, const char** em){
    long tip = refresh();
    if (tip < 0){ *ec = -28; *em = "Loading block index..."; return 0; }
    /* Core takes an optional blockhash; default is the tip. */
    if (params && params->typ == RJ_ARR && params->nitems >= 1 &&
        params->items[0]->typ == RJ_STR){
        long h;
        if (!lookup_block_param(params, 0, 1, &h, ec, em)) return 0;
        tip = h;
    }
    u8 rec[48]; if (!read_idx_rec(tip, rec)){ *ec = -1; *em = "Block not available"; return 0; }
    char hx[65]; hex_rev(hx, rec, 32);
    rj_val* o = rj_obj();
    rj_obj_set(o, "hash", rj_str(hx));
    rj_obj_set(o, "height", rj_numf("%ld", tip));
    /* the chain's heights (script_flags_consts.h carries every chain's;
     * 2026-09-08: this reported mainnet's on regtest -- bip34 at 227,931) */
    long h_bip34 = SFC_HEIGHT_BIP34, h_dersig = SFC_HEIGHT_DERSIG, h_cltv = SFC_HEIGHT_CLTV, h_csv = SFC_HEIGHT_CSV, h_segwit = SFC_HEIGHT_SEGWIT;
    int regtest = !strcmp(g_chain_name, "regtest");
    if (regtest){ h_bip34 = SFC_R_HEIGHT_BIP34; h_dersig = SFC_R_HEIGHT_DERSIG; h_cltv = SFC_R_HEIGHT_CLTV; h_csv = SFC_R_HEIGHT_CSV; h_segwit = SFC_R_HEIGHT_SEGWIT; }
    else if (!strcmp(g_chain_name, "testnet4")){ h_bip34 = SFC_T_HEIGHT_BIP34; h_dersig = SFC_T_HEIGHT_DERSIG; h_cltv = SFC_T_HEIGHT_CLTV; h_csv = SFC_T_HEIGHT_CSV; h_segwit = SFC_T_HEIGHT_SEGWIT; }
    else if (!strcmp(g_chain_name, "signet")){ h_bip34 = SFC_S_HEIGHT_BIP34; h_dersig = SFC_S_HEIGHT_DERSIG; h_cltv = SFC_S_HEIGHT_CLTV; h_csv = SFC_S_HEIGHT_CSV; h_segwit = SFC_S_HEIGHT_SEGWIT; }
    /* script_flags: Core's GetBlockScriptFlags for THIS block, names in
     * Core's sorted order. P2SH, WITNESS and TAPROOT are on for every block
     * except CMainParams' two script_flag_exceptions, which replace them
     * (by hash; generated into script_flags_consts.h); the buried four are
     * on from their height, DeploymentActiveAt the block itself.
     *
     * 2026-09-18: this reported the flags for the NEXT block, held WITNESS
     * back until segwit's height, and knew nothing of the two exceptions.
     * All three agree at the tip once everything is buried, which is the only
     * height the old differential asked about; a blockhash argument showed
     * them against v31.1 on mainnet (363724 listed DERSIG a block early,
     * 170060 must be empty, 692261 must lack TAPROOT). */
    unsigned f = (1u << SFC_BIT_P2SH) | (1u << SFC_BIT_WITNESS) | (1u << SFC_BIT_TAPROOT);
    if (!strcmp(g_chain_name, "main")){
        if (!strcmp(hx, SFC_EXC_BIP16_HASH_HEX))        f = SFC_EXC_BIP16_FLAGS;
        else if (!strcmp(hx, SFC_EXC_TAPROOT_HASH_HEX)) f = SFC_EXC_TAPROOT_FLAGS;
    }
    if (tip >= h_dersig) f |= 1u << SFC_BIT_DERSIG;
    if (tip >= h_cltv)   f |= 1u << SFC_BIT_CLTV;
    if (tip >= h_csv)    f |= 1u << SFC_BIT_CSV;
    if (tip >= h_segwit) f |= 1u << SFC_BIT_NULLDUMMY;
    static const struct { const char* name; int bit; } SFN[] = {
        { "CHECKLOCKTIMEVERIFY", SFC_BIT_CLTV }, { "CHECKSEQUENCEVERIFY", SFC_BIT_CSV },
        { "DERSIG", SFC_BIT_DERSIG }, { "NULLDUMMY", SFC_BIT_NULLDUMMY }, { "P2SH", SFC_BIT_P2SH },
        { "TAPROOT", SFC_BIT_TAPROOT }, { "WITNESS", SFC_BIT_WITNESS } };
    rj_val* sf = rj_arr();
    for (size_t i = 0; i < sizeof SFN / sizeof SFN[0]; i++)
        if (f & (1u << SFN[i].bit)) rj_arr_push(sf, rj_str(SFN[i].name));
    rj_obj_set(o, "script_flags", sf);
    rj_val* dep = rj_obj();
    gdi_dep(dep, "bip34",  h_bip34,  tip);
    gdi_dep(dep, "bip66",  h_dersig, tip);
    gdi_dep(dep, "bip65",  h_cltv,   tip);
    gdi_dep(dep, "csv",    h_csv,    tip);
    gdi_dep(dep, "segwit", h_segwit, tip);
    /* Core v32.1 (#26201): taproot removed from deployments (unconditional in script_flags);
     * regtest keeps testdummy. */
    if (regtest) gdi_bip9(dep, g_b9_test_dummy_on ? &g_b9_test_dummy : &B9_REG_TESTDUMMY, tip);
    rj_obj_set(o, "deployments", dep);
    *res = o;
    return 1;
}

/* ---- getchaintxstats ----------------------------------------------------
 * Core keeps the cumulative transaction count (m_chain_tx_count, "nChainTx")
 * in every block-index entry, so getchaintxstats is O(1) there. This node
 * stores no such field, and until 2026-09-19 this handler cached the count for
 * exactly ONE height -- the tip it last answered -- and re-walked every block
 * from genesis whenever the tip moved. On production that was 46,616 ms after
 * each new block (12 ms the evening before, while the tip happened to stand
 * still), under the RPC execution lock, so every other call waited too.
 *
 * Now the count is a per-height cumulative array, built once and extended by
 * exactly the new blocks:
 *   cum[h] = transactions in blocks 0..h, tag[h] = first 8 bytes of block
 *   h's hash (sha256d of its header, which is what index.dat records).
 * The tip case costs O(new blocks) block-prefix reads (header + tx-count
 * varint, ~89 bytes); any historical height already covered is O(1).
 *
 * REORGS. The array is only ever read at a height whose tag still matches the
 * block index.dat names there; a mismatch means the chain changed under the
 * cache. Matching is monotone along a chain (true up to the fork, false
 * above), so the fork point is found by binary search over index records and
 * everything above it is dropped and re-walked. While extending, each new
 * header must link (prevhash prefix) to the tag below it; a break means a
 * reorg landed mid-walk, handled the same way.
 *
 * MEMORY: 16 bytes per height (15.5 MB at 967k heights), growing only with
 * the chain.
 *
 * THREADS. Everything here -- the array, the counters, and a private store
 * handle (g_ctx_st) -- belongs to g_ctx_mu. The handler touches nothing the
 * write-locked handlers share (the hash->height lookup takes g_idx_mu), so
 * the server runs it WITHOUT the execution lock: a cold first build blocks
 * only other getchaintxstats callers, never uptime or getblock.
 *
 * UNKNOWN COUNTS. If any height up to the one asked for is unreadable -- a
 * pruned or holed archive -- the count is unknown, and Core's rule for an
 * unknown m_chain_tx_count applies: txcount, window_tx_count and txrate are
 * omitted. A short count that looks like a real one would be worse than an
 * absent one, because the caller cannot tell the difference. */
static pthread_mutex_t g_ctx_mu = PTHREAD_MUTEX_INITIALIZER;
static u8   g_ctx_st[ST_SIZE]; static int g_ctx_st_ok;
static unsigned long long* g_ctx_cum;      /* cum[h]: txs in blocks 0..h */
static u64* g_ctx_tag;                     /* first 8 bytes (wire) of block h's hash */
static long g_ctx_n, g_ctx_cap;            /* heights [0, g_ctx_n) are cached */
static unsigned long long g_ctx_reads;     /* block prefixes read: the cost, for tests */
#define CTX_PREFETCH 4096                  /* prefixes requested ahead per batch */

static u64 ctx_tag_of(const u8* hash_wire){ u64 t; memcpy(&t, hash_wire, 8); return t; }

/* Is cached height h still the block the archive has at h? */
static int ctx_matches(long h){
    u8 rec[48];
    if (h < 0 || h >= g_ctx_n) return 0;
    if (!read_idx_rec(h, rec) || !rec_present(rec)) return 0;
    return ctx_tag_of(rec) == g_ctx_tag[h];
}
/* `bad` is a height known not to match (or the first one past the cache):
 * keep the longest prefix that still matches. */
static void ctx_unwind(long bad){
    long lo = 0, hi = (bad < g_ctx_n ? bad : g_ctx_n) - 1, keep = -1;
    while (lo <= hi){
        long mid = lo + (hi - lo) / 2;
        if (ctx_matches(mid)){ keep = mid; lo = mid + 1; } else hi = mid - 1;
    }
    g_ctx_n = keep + 1;
}
/* Extend the cache through height `to`. 1 covered, 0 some height is
 * unreadable (pruned, a hole, not stored yet), -1 the headers stopped linking
 * (a reorg landed mid-walk; the caller unwinds and retries). */
static int ctx_extend(long to){
    if (to < g_ctx_n) return 1;
    if (to >= g_ctx_cap){
        long cap = g_ctx_cap ? g_ctx_cap : 4096;
        while (cap <= to) cap *= 2;
        unsigned long long* c = realloc(g_ctx_cum, (size_t)cap * sizeof *c);
        if (!c) return 0;
        g_ctx_cum = c;
        u64* t = realloc(g_ctx_tag, (size_t)cap * sizeof *t);
        if (!t) return 0;
        g_ctx_tag = t; g_ctx_cap = cap;
    }
    long prefetched_to = g_ctx_n - 1;
    for (long h = g_ctx_n; h <= to; h++){
        /* A cold build is ~967k scattered 89-byte reads, one at a time --
         * 145 s against production's archive, all of it waiting on the disk
         * at queue depth 1. So ask for the next batch's prefixes up front
         * (POSIX_FADV_WILLNEED queues the reads asynchronously) and then
         * read them in order; the disk sees the whole batch at once. */
        if (h > prefetched_to && to - h >= 64){
            long end = h + CTX_PREFETCH - 1; if (end > to) end = to;
            prefetched_to = end;
            for (long k = h; k <= end; k++){
                u64 meta[3];
                if (store_get_at(CUR_ST, (u64)k, meta) != 1 || meta[1] == 0) continue;
                int fd = store_rd_fd(CUR_ST, (unsigned)meta[2]);
#ifdef __APPLE__
                /* Darwin has no posix_fadvise; F_RDADVISE is the same hint (osx port) */
                if (fd >= 0){ struct radvisory rv; memset(&rv, 0, sizeof rv); rv.ra_offset = (off_t)(meta[0] + 8); rv.ra_count = 89; fcntl(fd, F_RDADVISE, &rv); }
#else
                if (fd >= 0) posix_fadvise(fd, (off_t)(meta[0] + 8), 89, POSIX_FADV_WILLNEED);
#endif
            }
        }
        u8 pre[89]; memset(pre, 0, sizeof pre);
        if (read_block_prefix(h, pre, sizeof pre) != 1) return 0;
        g_ctx_reads++;
        u64 c; u64 n = read_varint(pre + 80, pre + sizeof pre, &c);
        if (c == 0) return 0;
        if (h > 0 && memcmp(pre + 4, &g_ctx_tag[h - 1], 8) != 0) return -1;
        u8 id[32]; sha256d(id, pre, 80);
        g_ctx_tag[h] = ctx_tag_of(id);
        g_ctx_cum[h] = (h ? g_ctx_cum[h - 1] : 0) + n;
        g_ctx_n = h + 1;
    }
    return 1;
}
/* Cumulative count through height h on the CURRENT chain, -1 if unknown.
 * Caller holds g_ctx_mu with t_st == g_ctx_st (and has refreshed it). */
static long long ctx_at(long h){
    for (int attempt = 0; attempt < 4; attempt++){
        if (h < g_ctx_n){
            if (ctx_matches(h)) return (long long)g_ctx_cum[h];
            ctx_unwind(h);
            continue;
        }
        /* extending: the cached top must still be on the chain first */
        if (g_ctx_n > 0 && !ctx_matches(g_ctx_n - 1)){ ctx_unwind(g_ctx_n - 1); continue; }
        int r = ctx_extend(h);
        if (r == 0) return -1;
        if (r < 0){ ctx_unwind(g_ctx_n - 1); continue; }
        /* the walked headers must be the chain the index names at h */
        if (ctx_matches(h)) return (long long)g_ctx_cum[h];
        ctx_unwind(h);
    }
    return -1;
}
/* Test/diagnostic hook: block prefixes the cache has read so far. */
unsigned long long rpc_chain_chaintx_reads(void){
    pthread_mutex_lock(&g_ctx_mu); unsigned long long n = g_ctx_reads; pthread_mutex_unlock(&g_ctx_mu); return n;
}
/* The cumulative count through height h, -1 unknown -- the cache's own entry
 * point, safe from any thread. */
long long rpc_chain_chaintx_at(long h){
    if (!g_open || h < 0) return -1;
    pthread_mutex_lock(&g_ctx_mu);
    long long v = -1;
    if (lane_handle_open(g_ctx_st, &g_ctx_st_ok)){
        u8* prev = t_st; t_st = g_ctx_st;
        store_reload(g_ctx_st);
        v = ctx_at(h);
        t_st = prev;
    }
    pthread_mutex_unlock(&g_ctx_mu);
    return v;
}

/* Open every lane's handle now, while the cwd is certainly the archive
 * (rpc_chain_open chdir()ed there) -- not lazily on a first call. A reopen
 * replaces the handles and forgets the counts: it may be a different chain. */
static void lanes_open(void){
    pthread_mutex_lock(&g_fast_mu);
    if (g_fst_ok){ lane_handle_close(g_fst); g_fst_ok = 0; }
    lane_handle_open(g_fst, &g_fst_ok);
    pthread_mutex_unlock(&g_fast_mu);
    pthread_mutex_lock(&g_ctx_mu);
    if (g_ctx_st_ok){ lane_handle_close(g_ctx_st); g_ctx_st_ok = 0; }
    lane_handle_open(g_ctx_st, &g_ctx_st_ok);
    g_ctx_n = 0;
    pthread_mutex_unlock(&g_ctx_mu);
    pthread_mutex_lock(&g_txi_mu);
    if (g_tst_ok){ lane_handle_close(g_tst); g_tst_ok = 0; }
    lane_handle_open(g_tst, &g_tst_ok);
    pthread_mutex_unlock(&g_txi_mu);
    g_lanes_gen++;   /* every thread's reader-lane handle reopens on its next entry */
}

/* Core ParseHashV(v, "blockhash"): the NAME, not a position, in the text. */
static int ctx_parse_blockhash(const char* s, u8 disp[32], long* ec, const char** em){
    size_t n = strlen(s);
    if (n != 64){
        snprintf(g_hasherr, sizeof g_hasherr, "blockhash must be of length 64 (not %zu, for '%s')", n, s);
        *ec = -8; *em = g_hasherr; return 0;
    }
    if (!is_hex_str(s)){
        snprintf(g_hasherr, sizeof g_hasherr, "blockhash must be hexadecimal string (not '%s')", s);
        *ec = -8; *em = g_hasherr; return 0;
    }
    for (int i = 0; i < 32; i++) disp[i] = (u8)((hexv(s[i*2])<<4) | hexv(s[i*2+1]));
    return 1;
}

/* The body, under g_ctx_mu with t_st == g_ctx_st. Core v31.1
 * rpc/blockchain.cpp getchaintxstats, statement for statement:
 *   - the window defaults to one month of blocks (30*24*60*60 / 600), clamped
 *     to max(0, min(that, height - 1));
 *   - an explicit window must satisfy 0 <= n and (n == 0 or n < height);
 *   - window_interval is the MEDIAN-TIME-PAST difference between the final
 *     block and the block `window` below it (not the header times);
 *   - window_tx_count = count(final) - count(past), only when both are known;
 *     txrate only when window_interval > 0 as well. */
static int gcts_body(const rj_val* params, rj_val** res, long* ec, const char** em){
    long tip = refresh();
    if (tip < 0){ *ec = -28; *em = "Loading block index..."; return 0; }
    long final_h = tip;
    if (param_present(params, 1)){
        u8 disp[32]; long h;
        if (!ctx_parse_blockhash(params->items[1]->str, disp, ec, em)) return 0;
        if (!height_by_hash_raw(disp, &h)){ *ec = -5; *em = "Block not found"; return 0; }
        /* the by-hash table never forgets a hash, so a block reorged away still
         * resolves to its old height -- Core knows such a block and says -8, not
         * -5; and a stored block above the connected tip is not in the active
         * chain either */
        u8 rec[48], wire[32];
        for (int i = 0; i < 32; i++) wire[i] = disp[31 - i];
        if (h > tip || !read_idx_rec(h, rec) || memcmp(rec, wire, 32) != 0){
            *ec = -8; *em = "Block is not in main chain"; return 0; }
        final_h = h;
    }
    long window;
    if (!param_present(params, 0)){
        window = 30L * 24 * 60 * 60 / 600;              /* 4320 */
        if (window > final_h - 1) window = final_h - 1;
        if (window < 0) window = 0;
    } else {
        long long v; if (!rpc_param_i64(params, 0, &v, ec, em)) return 0;
        if (v < 0 || (v > 0 && v >= final_h)){
            *ec = -8; *em = "Invalid block count: should be between 0 and the block's height - 1";
            return 0; }
        window = (long)v;
    }

    u8 hdr[80];
    if (read_block_prefix(final_h, hdr, 80) != 1){ *ec = -1; *em = "Block not available"; return 0; }
    u8 rec[48];
    if (!read_idx_rec(final_h, rec)){ *ec = -1; *em = "Block not available"; return 0; }
    char hx[65]; hex_rev(hx, rec, 32);

    long long total = ctx_at(final_h);
    long long past  = window > 0 && total >= 0 ? ctx_at(final_h - window) : -1;

    rj_val* o = rj_obj();
    rj_obj_set(o, "time", rj_numf("%u", rd32(hdr + 68)));
    if (total > 0) rj_obj_set(o, "txcount", rj_numf("%lld", total));
    rj_obj_set(o, "window_final_block_hash", rj_str(hx));
    rj_obj_set(o, "window_final_block_height", rj_numf("%ld", final_h));
    rj_obj_set(o, "window_block_count", rj_numf("%ld", window));
    if (window > 0){
        long interval = median_time_past(final_h) - median_time_past(final_h - window);
        rj_obj_set(o, "window_interval", rj_numf("%ld", interval));
        if (total > 0 && past > 0){
            long long wtx = total - past;
            rj_obj_set(o, "window_tx_count", rj_numf("%lld", wtx));
            if (interval > 0)
                rj_obj_set(o, "txrate", rj_double((double)wtx / (double)interval));
        }
    }
    *res = o;
    return 1;
}

static int cmd_getchaintxstats(const rj_val* params, rj_val** res, long* ec, const char** em){
    /* Core type-checks both arguments before the body runs (RPCHelpMan) */
    rj_typeerrs te; rj_typeerr_init(&te);
    if (param_present(params, 0) && params->items[0]->typ != RJ_NUM)
        rj_typeerr_add(&te, 1, "nblocks", params->items[0], "number");
    if (param_present(params, 1) && params->items[1]->typ != RJ_STR)
        rj_typeerr_add(&te, 2, "blockhash", params->items[1], "string");
    if (rj_typeerr_fail(&te, ec, em)) return 0;
    pthread_mutex_lock(&g_ctx_mu);
    int r;
    if (!lane_handle_open(g_ctx_st, &g_ctx_st_ok)){ *ec = -28; *em = "Loading block index..."; r = 0; }
    else {
        u8* prev = t_st; t_st = g_ctx_st;
        r = gcts_body(params, res, ec, em);
        t_st = prev;
    }
    pthread_mutex_unlock(&g_ctx_mu);
    return r;
}

/* ---- verifychain --------------------------------------------------------
 * Core's checklevels are cumulative: 0 read from disk, 1 verify block
 * validity, 2 verify undo data, 3 disconnect, 4 reconnect. This node
 * implements 0-2 for real -- it reads each block, recomputes its header
 * hash and checks it against the index, checks the PoW against the header's
 * own bits, recomputes the merkle root from the transactions, and (level 2)
 * requires the undo file to be present and non-empty.
 *
 * Levels 3 and 4 need a full disconnect/reconnect through the UTXO writer,
 * which lives in the forked download worker and is not reachable from the
 * RPC thread. They are REFUSED rather than silently downgraded: verifychain
 * returns a bare boolean with no room to say "I did less than you asked",
 * so a `true` from a downgraded level 4 would be a straight untruth. Core's
 * default checklevel is 3, so a bare `verifychain` gets that refusal, with
 * the supported range named. */
static int vc_merkle_ok(const u8* blk, long blen, const u8 want_root[32]){
    const u8* p = blk + 80; const u8* end = blk + blen;
    u64 c; u64 ntx = read_varint(p, end, &c);
    if (c == 0 || ntx == 0 || ntx > 100000) return 0;
    p += c;
    u8 (*leaves)[32] = malloc((size_t)ntx * 32);
    if (!leaves) return 0;
    u8* scratch = NULL; size_t scap = 0;
    int ok = 1;
    for (u64 i = 0; i < ntx; i++){
        txw_t w;
        if (!tx_walk(p, end, &w)){ ok = 0; break; }
        if (w.len > scap){ u8* g = realloc(scratch, w.len); if (!g){ ok = 0; break; } scratch = g; scap = w.len; }
        if (tx_txid(leaves[i], p, w.len, scratch, w.len) != 1){ ok = 0; break; }
        p += w.len;
    }
    free(scratch);
    if (ok){
        u64 n = ntx;
        while (n > 1){
            u64 w2 = 0;
            for (u64 i = 0; i < n; i += 2){
                u8 pair[64];
                memcpy(pair, leaves[i], 32);
                memcpy(pair + 32, leaves[(i + 1 < n) ? i + 1 : i], 32);
                sha256d(leaves[w2++], pair, 64);
            }
            n = w2;
        }
        ok = memcmp(leaves[0], want_root, 32) == 0;
    }
    free(leaves);
    return ok;
}

/* PoW: sha256d(header) <= target(bits), both compared big-endian-wise over
 * the display order of the hash. */
static int vc_pow_ok(const u8 hash_wire[32], u32 bits){
    u8 tgt[32]; target_bytes(bits, tgt);          /* big-endian target */
    for (int i = 0; i < 32; i++){
        u8 hb = hash_wire[31 - i];                /* -> big-endian */
        if (hb < tgt[i]) return 1;
        if (hb > tgt[i]) return 0;
    }
    return 1;                                     /* exactly equal is valid */
}

static int cmd_verifychain(const rj_val* params, rj_val** res, long* ec, const char** em){
    long tip = refresh();
    if (tip < 0){ *ec = -28; *em = "Loading block index..."; return 0; }
    long level = 3, nblocks = 6;                  /* Core's defaults */
    if (params && params->typ == RJ_ARR){
        if (params->nitems >= 1 && params->items[0]->typ == RJ_NUM) level = atol(params->items[0]->str);
        if (params->nitems >= 2 && params->items[1]->typ == RJ_NUM) nblocks = atol(params->items[1]->str);
    }
    if (level < 0 || level > 4){ *ec = -8; *em = "Invalid checklevel: must be 0-4"; return 0; }
    if (level > 2){
        *ec = -1;
        *em = "this node implements verifychain checklevel 0-2 (read, "
              "header/PoW/merkle, undo data present). Levels 3 and 4 disconnect "
              "and reconnect blocks through the UTXO writer, which lives in the "
              "forked download worker and is not reachable from the RPC thread. "
              "verifychain answers with a bare boolean, so returning true for a "
              "level it did not perform would be a plain untruth -- pass "
              "checklevel 2 or lower";
        return 0;
    }
    if (nblocks <= 0 || nblocks > tip + 1) nblocks = tip + 1;

    int ok = 1;
    for (long h = tip; h > tip - nblocks && h >= 0 && ok; h--){
        long blen = read_block(h);
        if (blen < 81){ ok = 0; break; }          /* level 0: readable */
        if (level >= 1){
            u8 hash[32]; sha256d(hash, CUR_BB, 80);
            u8 rec[48];
            if (!read_idx_rec(h, rec) || memcmp(hash, rec, 32) != 0){ ok = 0; break; }
            u32 bits = rd32(CUR_BB + 72);
            if (!vc_pow_ok(hash, bits)){ ok = 0; break; }
            if (!vc_merkle_ok(CUR_BB, blen, CUR_BB + 36)){ ok = 0; break; }
        }
        if (level >= 2){
            /* 2026-09-08: the block's undo run must exist and be closed (END) */
            { u8* ub = 0; int torn = 0; long ul = us_read_run(h, &ub, &torn); free(ub);
              if (ul < 0 || torn){ ok = 0; break; } }
        }
    }
    *res = rj_bool(ok);
    return 1;
}

/* ---- waitforblock / waitforblockheight / waitfornewblock ----------------
 * Real: the tip is polled through the same refresh() every other method
 * uses, so these see a new block as soon as the index does.
 *
 * DOCUMENTED DIVERGENCE: Core treats timeout 0 as "wait indefinitely". The
 * wait is capped at WFB_CAP_MS here. On expiry these return the CURRENT tip,
 * which is exactly what Core returns when its own timeout expires -- the
 * result shape is identical; only the ceiling on how long it will wait
 * differs, and the caller can simply call again.
 *
 * 2026-09-19: the wait no longer holds anything shared. It used to run under
 * the RPC execution lock like every chain handler, so one waitfornewblock
 * stalled every other RPC -- uptime included -- for up to 30 s. Core waits on
 * a condition variable without cs_main. Each wait now polls through a store
 * handle of its own (wfb_run), and the server runs these three without the
 * execution lock; a wait occupies one RPC thread, as it does in Core. */
#define WFB_CAP_MS 30000

/* Run a wait on a private handle, opened for this call and closed after. */
static int wfb_run(int (*body)(const rj_val*, rj_val**, long*, const char**),
                   const rj_val* params, rj_val** res, long* ec, const char** em){
    u8* st = malloc(ST_SIZE); int ok = 0;
    if (!st || !lane_handle_open(st, &ok)){ free(st); *ec = -28; *em = "Loading block index..."; return 0; }
    u8* prev = t_st; t_st = st;
    int r = body(params, res, ec, em);
    t_st = prev;
    lane_handle_close(st); free(st);
    return r;
}

static void wfb_result(long h, rj_val** res){
    u8 rec[48]; char hx[65];
    rj_val* o = rj_obj();
    if (read_idx_rec(h, rec)){ hex_rev(hx, rec, 32); rj_obj_set(o, "hash", rj_str(hx)); }
    rj_obj_set(o, "height", rj_numf("%ld", h));
    *res = o;
}

/* Poll until `done(tip)`, or the deadline. Returns the tip it stopped at. */
static long wfb_poll(long timeout_ms, int (*done)(long, const void*), const void* ctx){
    if (timeout_ms <= 0 || timeout_ms > WFB_CAP_MS) timeout_ms = WFB_CAP_MS;
    long waited = 0;
    for (;;){
        long tip = refresh();
        if (tip >= 0 && done(tip, ctx)) return tip;
        if (waited >= timeout_ms) return tip;
        struct timespec ts = {0, 100L * 1000 * 1000};   /* 100 ms */
        nanosleep(&ts, NULL);
        waited += 100;
    }
}
static int wfb_changed(long tip, const void* ctx){ return tip != *(const long*)ctx; }
static int wfb_atleast(long tip, const void* ctx){ return tip >= *(const long*)ctx; }
/* ctx is the caller's hash in WIRE order (already reversed from the display
 * string), matching how index.dat stores it -- comparing a display-order
 * buffer here would simply never match and the call would always time out. */
static int wfb_hash_is(long tip, const void* ctx){
    u8 rec[48];
    return read_idx_rec(tip, rec) && memcmp(rec, ctx, 32) == 0;
}

static long wfb_timeout_arg(const rj_val* params, size_t i){
    if (params && params->typ == RJ_ARR && params->nitems > i &&
        params->items[i]->typ == RJ_NUM) return atol(params->items[i]->str);
    return 0;
}

static int cmd_waitfornewblock(const rj_val* params, rj_val** res, long* ec, const char** em){
    long start = refresh();
    if (start < 0){ *ec = -28; *em = "Loading block index..."; return 0; }
    long tip = wfb_poll(wfb_timeout_arg(params, 0), wfb_changed, &start);
    wfb_result(tip < 0 ? start : tip, res);
    return 1;
}

static int cmd_waitforblockheight(const rj_val* params, rj_val** res, long* ec, const char** em){
    if (refresh() < 0){ *ec = -28; *em = "Loading block index..."; return 0; }
    if (!params || params->typ != RJ_ARR || params->nitems < 1 ||
        params->items[0]->typ != RJ_NUM){
        *ec = -8; *em = "waitforblockheight requires a height"; return 0; }
    long want = atol(params->items[0]->str);
    long tip = wfb_poll(wfb_timeout_arg(params, 1), wfb_atleast, &want);
    wfb_result(tip, res);
    return 1;
}

static int cmd_waitforblock(const rj_val* params, rj_val** res, long* ec, const char** em){
    if (refresh() < 0){ *ec = -28; *em = "Loading block index..."; return 0; }
    const char* hs = rpc_param_str(params, 0, ec, em); if (!hs) return 0;
    u8 disp[32], wire[32];
    if (!parse_hash_param(hs, 1, disp, ec, em)) return 0;
    for (int i = 0; i < 32; i++) wire[i] = disp[31-i];
    long tip = wfb_poll(wfb_timeout_arg(params, 1), wfb_hash_is, wire);
    wfb_result(tip, res);
    return 1;
}

/* ==== BIP158 filters: getblockfilter / scanblocks / getdescriptoractivity =
 * The construction lives in block_filter.c and is validated byte-for-byte
 * against Core's own filters (tests/test_block_filter.c). What this layer
 * adds is the DATA: the block from the archive, and the spent-prevout
 * scripts from undo_<h>.dat via an injected undo_replay -- injected, like
 * every other cross-module dependency here, so rpc_chain does not pull the
 * daemon's undo module into every target that links it.
 *
 * THE HONEST BOUNDS, stated once here and enforced below:
 *   - undo files exist only inside the daemon's retention window (~200
 *     blocks below the tip). A filter for an older block cannot include the
 *     spent-prevout elements, and a filter missing elements is WRONG -- a
 *     light client would conclude "nothing relevant here" about a block that
 *     spends its coins. So getblockfilter refuses outside the window rather
 *     than serving a filter that lies by omission.
 *   - the filter HEADER chains from genesis, so computing it needs every
 *     filter before this one -- unknowable without a full index. The header
 *     field is OMITTED, never fabricated.
 *   - scanblocks/getdescriptoractivity walk the BLOCKS directly instead of
 *     a filter index. Exact (no false positives), and spends are detected
 *     for outpoints received within the scanned range (the same forward
 *     walk wallet_scan.c uses); a block that only spends a coin received
 *     BEFORE the range is not flagged. Each result says what was scanned. */
typedef int (*ch_undo_cb)(void* ctx, const unsigned char* txid, unsigned int index,
                          unsigned long long value, unsigned int height, unsigned char is_coinbase,
                          const unsigned char* script, unsigned short slen);
static long (*g_undo_replay)(long height, ch_undo_cb cb, void* ctx);
void rpc_chain_set_undo(long (*replay)(long, ch_undo_cb, void*)){ g_undo_replay = replay; }

#define GBF_MAX_PREV 40000
typedef struct {
    bf_script* v;
    unsigned char (*buf)[128];
    unsigned long n;
    int overflow;
} gbf_ctx;

static int gbf_cb(void* ctxp, const u8* txid, u32 index, u64 value, u32 height,
                  u8 is_coinbase, const u8* script, unsigned short slen){
    (void)txid; (void)index; (void)value; (void)height; (void)is_coinbase;
    gbf_ctx* c = (gbf_ctx*)ctxp;
    if (c->n >= GBF_MAX_PREV || slen > 128){ c->overflow = 1; return 1; }
    memcpy(c->buf[c->n], script, slen);
    c->v[c->n].script = c->buf[c->n];
    c->v[c->n].len = slen;
    c->n++;
    return 1;
}

/* STO-8 (audit 2026-09-03): how many prevouts this block spends.
 *
 * Same shape as STO-3's bfi_count_spends. undo_replay returns 0 for an ABSENT
 * file, which is indistinguishable from a block that genuinely spends nothing,
 * so the getblockfilter fallback below built a filter from OUTPUT scripts only
 * and returned it with a header computed from the wrong filter -- while its
 * own error text promises "no filter is served rather than a wrong one".
 *
 * Returns -1 on a malformed block, which the caller treats as unavailable. */
static long gbf_count_spends(const u8* blk, unsigned long blen){
    bmc_cur_t cur;
    bmc_cur_init(&cur, blk, (size_t)blen);
    uint64_t ntx = 0;
    if (!bmc_cur_skip(&cur, 80) || !bmc_cur_cs_relaxed(&cur, &ntx)) return -1;
    long spends = 0;
    for (uint64_t t = 0; t < ntx; t++){
        if (!bmc_cur_skip(&cur, 4)) return -1;
        int sw = (bmc_cur_rem(&cur) >= 2 && cur.p[0] == 0x00 && cur.p[1] == 0x01);
        if (sw) bmc_cur_skip(&cur, 2);
        uint64_t nin = 0;
        if (!bmc_cur_cs_relaxed(&cur, &nin)) return -1;
        for (uint64_t i = 0; i < nin; i++){
            uint64_t sl = 0;
            if (!bmc_cur_skip(&cur, 36) || !bmc_cur_cs_relaxed(&cur, &sl) ||
                sl > bmc_cur_rem(&cur) || !bmc_cur_skip(&cur, (size_t)sl) ||
                !bmc_cur_skip(&cur, 4)) return -1;
            if (t != 0) spends++;
        }
        uint64_t nout = 0;
        if (!bmc_cur_cs_relaxed(&cur, &nout)) return -1;
        for (uint64_t i = 0; i < nout; i++){
            uint64_t sl = 0;
            if (!bmc_cur_skip(&cur, 8) || !bmc_cur_cs_relaxed(&cur, &sl) ||
                sl > bmc_cur_rem(&cur) || !bmc_cur_skip(&cur, (size_t)sl)) return -1;
        }
        if (sw){
            for (uint64_t i = 0; i < nin; i++){
                uint64_t items = 0;
                if (!bmc_cur_cs_relaxed(&cur, &items)) return -1;
                for (uint64_t k = 0; k < items; k++){
                    uint64_t il = 0;
                    if (!bmc_cur_cs_relaxed(&cur, &il) || il > bmc_cur_rem(&cur) ||
                        !bmc_cur_skip(&cur, (size_t)il)) return -1;
                }
            }
        }
        if (!bmc_cur_skip(&cur, 4)) return -1;
    }
    return spends;
}

static int cmd_getblockfilter(const rj_val* params, rj_val** res, long* ec, const char** em){
    long h;
    if (!ix_on(g_ix_bfilter)){
        /* blockfilterindex=0: Core's order -- the hash's format, the
         * filter type, then "Index is not enabled", before any lookup */
        const char* bs = rpc_param_str(params, 0, ec, em); if (!bs) return 0;
        u8 bd[32]; if (!parse_hash_param(bs, 1, bd, ec, em)) return 0;
        const char* ft = (params->nitems >= 2 && params->items[1]->typ == RJ_STR) ? params->items[1]->str : "basic";
        if (strcmp(ft, "basic")){ *ec = -5; *em = "Unknown filtertype"; return 0; }
        *ec = -1; *em = "Index is not enabled for filtertype basic"; return 0;
    }
    if (!lookup_block_param(params, 0, 1, &h, ec, em)) return 0;
    if (params->nitems >= 2 && params->items[1]->typ == RJ_STR &&
        strcmp(params->items[1]->str, "basic")){
        *ec = -5; *em = "Unknown filtertype"; return 0; }
    long blen = read_block(h);
    if (blen < 81){ *ec = -1; *em = "Block not available"; return 0; }
    /* the persistent index serves filter AND header without undo data --
     * try it before the undo-window path even collects prevouts */
    { extern int bfi_get_file(long, unsigned char*, unsigned long, unsigned long*, unsigned char*);
      static unsigned char iflt[1 << 20]; unsigned long ifl; unsigned char ihdr[32];
      if (bfi_get_file(h, iflt, sizeof iflt, &ifl, ihdr)){
          char* hx = malloc(ifl * 2 + 1);
          if (!hx){ *ec = -7; *em = "oom"; return 0; }
          for (unsigned long i = 0; i < ifl; i++){
              static const char* H = "0123456789abcdef";
              hx[i*2] = H[iflt[i]>>4]; hx[i*2+1] = H[iflt[i]&15];
          }
          hx[ifl*2] = 0;
          rj_val* o = rj_obj();
          rj_obj_set(o, "filter", rj_str(hx));
          free(hx);
          char hh[65]; hex_rev(hh, ihdr, 32);
          rj_obj_set(o, "header", rj_str(hh));
          *res = o;
          return 1;
      } }
    /* the spent-prevout scripts, from undo data */
    gbf_ctx c;
    c.v = malloc(GBF_MAX_PREV * sizeof *c.v);
    c.buf = malloc((size_t)GBF_MAX_PREV * 128);
    if (!c.v || !c.buf){ free(c.v); free(c.buf); *ec = -7; *em = "oom"; return 0; }
    c.n = 0; c.overflow = 0;
    long ur = g_undo_replay ? g_undo_replay(h, gbf_cb, &c) : -1;
    /* h == 0 is the one height with legitimately no undo data (the genesis
     * coinbase spends nothing), so an absent file there is not a gap */
    /* STO-8: an ABSENT undo file returns 0, exactly like a block that spends
     * nothing. The block itself says how many prevouts to expect; fewer undo
     * records than that means the data is missing or short, and this path
     * must then serve NOTHING rather than a filter without its prevout
     * elements. Core's getblockfilter errors "Filter not found" when the
     * index has no entry; it never constructs one ad hoc. */
    long want_sp = gbf_count_spends(CUR_BB, (unsigned long)blen);
    if (want_sp < 0 || (ur >= 0 && ur < want_sp)) ur = -1;
    if ((ur < 0 && h != 0) || c.overflow){
        free(c.v); free(c.buf);
        *ec = -1;
        *em = ur < 0
            ? "no undo data for this block: it is outside the daemon's undo "
              "retention window (~200 blocks below the tip). A filter built "
              "without the spent-prevout scripts would be missing elements, and "
              "a light client would wrongly conclude the block does not touch "
              "its coins -- so no filter is served rather than a wrong one"
            : "this block's undo data exceeds the filter builder's bounds";
        return 0;
    }
    unsigned char hash[32]; sha256d(hash, CUR_BB, 80);
    static unsigned char flt[1 << 20];
    long fl = bf_basic_build(CUR_BB, (unsigned long)blen, hash,
                             c.v, c.n, flt, sizeof flt);
    free(c.v); free(c.buf);
    if (fl < 0){ *ec = -1; *em = "filter construction failed"; return 0; }
    char* hx = malloc((size_t)fl * 2 + 1);
    if (!hx){ *ec = -7; *em = "oom"; return 0; }
    for (long i = 0; i < fl; i++){
        static const char* H = "0123456789abcdef";
        hx[i*2] = H[flt[i]>>4]; hx[i*2+1] = H[flt[i]&15];
    }
    hx[fl*2] = 0;
    rj_val* o = rj_obj();
    rj_obj_set(o, "filter", rj_str(hx));
    free(hx);
    /* header: chains from genesis; unknowable without every prior filter.
     * OMITTED -- a fabricated chain head would poison every later link. */
    *res = o;
    return 1;
}

/* ---- scanblocks / getdescriptoractivity ---------------------------------
 * Direct block walk. The scan objects are expanded to concrete scriptPubKeys
 * through the SAME expansion cmd_scantxoutset uses (scan_expand_objects), so
 * addr()/raw()/wpkh()/ranged descriptors behave identically across the two. */
#define SB_MAX_OWN  65536

typedef struct { unsigned char txid[32]; unsigned int vout; } sb_op;

/* Scan ONE block, sharing the caller's matched-outpoint set so a spend of a
 * coin received in an earlier scanned block is recognised. */
static int sb_scan_block(long h,
                         unsigned char (*spks)[128], unsigned int* spklens, int nspk,
                         sb_op* own, unsigned long* nown_io,
                         rj_val* hits_arr, rj_val* activity_arr,
                         long* ec, const char** em){
    unsigned long nown = *nown_io;
    static const char* HEXC = "0123456789abcdef";
    static char sberr[128];
    {
        long blen = read_block(h);
        if (blen < 81){
            snprintf(sberr, sizeof sberr, "block %ld could not be read; the scan would be incomplete", h);
            *ec = -1; *em = sberr; return 0;
        }
        unsigned char bh[32]; sha256d(bh, CUR_BB, 80);
        int block_hit = 0;
        const u8* p = CUR_BB + 80;
        const u8* end = CUR_BB + blen;
        u64 cc;
        u64 ntx = read_varint(p, end, &cc);
        if (cc == 0){ *ec = -1; *em = "malformed block"; return 0; }
        p += cc;
        for (u64 t = 0; t < ntx; t++){
            txw_t w;
            if (!tx_walk(p, end, &w)){ *ec = -1; *em = "malformed tx"; return 0; }
            u8 txid[32];
            { u8* scratch = malloc(w.len ? w.len : 1);
              if (scratch){ tx_txid(txid, p, w.len, scratch, w.len); free(scratch); }
              else memset(txid, 0, 32); }
            /* inputs: a spend of an outpoint matched earlier in this range */
            { const u8* q = w.vin;
              u64 n_in = read_varint(q, end, &cc); q += cc;
              for (u64 i = 0; i < n_in; i++){
                  unsigned int vo = (unsigned int)q[32] | ((unsigned int)q[33]<<8) |
                                    ((unsigned int)q[34]<<16) | ((unsigned int)q[35]<<24);
                  for (unsigned long k = 0; k < nown; k++)
                      if (own[k].vout == vo && !memcmp(own[k].txid, q, 32)){
                          block_hit = 1;
                          if (activity_arr){
                              rj_val* e = rj_obj();
                              rj_obj_set(e, "type", rj_str("spend"));
                              rj_obj_set(e, "height", rj_numf("%ld", h));
                              char hx[65];
                              for (int b2 = 0; b2 < 32; b2++){ unsigned char v2 = txid[31-b2];
                                  hx[b2*2]=HEXC[v2>>4]; hx[b2*2+1]=HEXC[v2&15]; }
                              hx[64]=0;
                              rj_obj_set(e, "txid", rj_str(hx));
                              rj_arr_push(activity_arr, e);
                          }
                          break;
                      }
                  u64 sl = read_varint(q + 36, end, &cc);
                  q += 36 + cc + sl + 4;
              } }
            /* outputs paying a watched script */
            { const u8* q = w.vout;
              u64 n_out = read_varint(q, end, &cc); q += cc;
              for (u64 i = 0; i < n_out; i++){
                  u64 val = 0;
                  for (int b2 = 0; b2 < 8; b2++) val |= (u64)q[b2] << (8*b2);
                  q += 8;
                  u64 sl = read_varint(q, end, &cc); q += cc;
                  const u8* spk = q; q += sl;
                  for (int k = 0; k < nspk; k++){
                      if ((u64)spklens[k] != sl || memcmp(spks[k], spk, sl)) continue;
                      block_hit = 1;
                      if (nown < SB_MAX_OWN){
                          memcpy(own[nown].txid, txid, 32);
                          own[nown].vout = (unsigned int)i;
                          nown++;
                      }
                      if (activity_arr){
                          rj_val* e = rj_obj();
                          rj_obj_set(e, "type", rj_str("receive"));
                          rj_obj_set(e, "height", rj_numf("%ld", h));
                          char hx[65];
                          for (int b2 = 0; b2 < 32; b2++){ unsigned char v2 = txid[31-b2];
                              hx[b2*2]=HEXC[v2>>4]; hx[b2*2+1]=HEXC[v2&15]; }
                          hx[64]=0;
                          rj_obj_set(e, "txid", rj_str(hx));
                          rj_obj_set(e, "vout", rj_numf("%llu", (unsigned long long)i));
                          { char am[32]; rpc_amounts((long long)val, am, sizeof am);
                            rj_obj_set(e, "amount", rj_numf("%s", am)); }
                          rj_arr_push(activity_arr, e);
                      }
                      break;
                  }
              } }
            p += w.len;
        }
        if (block_hit && hits_arr){
            char hx[65];
            for (int b2 = 0; b2 < 32; b2++){ unsigned char v2 = bh[31-b2];
                hx[b2*2]=HEXC[v2>>4]; hx[b2*2+1]=HEXC[v2&15]; }
            hx[64]=0;
            rj_arr_push(hits_arr, rj_str(hx));
        }
    }
    *nown_io = nown;
    return 1;
}

static int sb_scan_range(long from, long to,
                         unsigned char (*spks)[128], unsigned int* spklens, int nspk,
                         rj_val* hits_arr, rj_val* activity_arr,
                         long* ec, const char** em){
    sb_op* own = malloc((size_t)SB_MAX_OWN * sizeof *own);
    if (!own){ *ec = -7; *em = "oom"; return 0; }
    unsigned long nown = 0;
    for (long h = from; h <= to; h++)
        if (!sb_scan_block(h, spks, spklens, nspk, own, &nown, hits_arr, activity_arr, ec, em)){
            free(own); return 0; }
    free(own);
    return 1;
}

/* Defined with cmd_scantxoutset below; identical redefinition there is
 * permitted by C and keeps the two textually adjacent uses in sync. */
#define SCAN_MAX_TARGETS 4096
static int scan_expand_objects(const rj_val* objs, u8 (*targets)[128], u32* tlens,
                               int cap, int* ntgt_io, long* ec, const char** em);

/* scanblocks "start" [scanobjects] ( start_height stop_height ) --
 * a direct, EXACT walk over the blocks in range rather than a probabilistic
 * filter-index match (no false positives to re-check). DOCUMENTED
 * DIVERGENCES from Core's filter-backed form, also stated in the result:
 * spends are recognised for outpoints received WITHIN the scanned range (the
 * same forward walk wallet_scan.c uses); a block that only spends a coin
 * received before the range is not flagged. The walk reads every block, so
 * the range is capped where Core's index lookup is not. */
#define SB_MAX_RANGE 250000

static int cmd_scanblocks(const rj_val* params, rj_val** res, long* ec, const char** em){
    const char* action = rpc_param_str(params, 0, ec, em); if (!action) return 0;
    if (!strcmp(action, "status")){ *res = rj_null(); return 1; }
    if (!strcmp(action, "abort")){ *res = rj_bool(0); return 1; }
    if (strcmp(action, "start")){ *ec = -8; *em = "Invalid action"; return 0; }
    if (!ix_on(g_ix_bfilter)){
        /* blockfilterindex=0: Core refuses a scan outright, whatever this
         * node's exact block walk could have done without the index */
        const char* ft = (params && params->nitems >= 5 && params->items[4]->typ == RJ_STR) ? params->items[4]->str : "basic";
        if (strcmp(ft, "basic")){ *ec = -5; *em = "Unknown filtertype"; return 0; }
        *ec = -1; *em = "Index is not enabled for filtertype basic"; return 0;
    }
    if (!params || params->typ != RJ_ARR || params->nitems < 2 || params->items[1]->typ != RJ_ARR){
        *ec = -8; *em = "scanobjects argument is required for the start action"; return 0; }
    long tip = refresh();
    if (tip < 0){ *ec = -28; *em = "Loading block index..."; return 0; }
    long from = 0, to = tip;
    if (params->nitems >= 3 && params->items[2]->typ == RJ_NUM) from = atol(params->items[2]->str);
    if (params->nitems >= 4 && params->items[3]->typ == RJ_NUM) to = atol(params->items[3]->str);
    if (from < 0 || to < from){ *ec = -8; *em = "Invalid height range"; return 0; }
    if (to > tip) to = tip;
    if (to - from + 1 > SB_MAX_RANGE){
        *ec = -8;
        *em = "range too large: this node scans the blocks themselves (exact, no "
              "filter index), and this range would read too much. Narrow "
              "start_height/stop_height";
        return 0;
    }
    static u8 targets[SCAN_MAX_TARGETS][128];
    static u32 tlens[SCAN_MAX_TARGETS];
    int ntgt = 0;
    if (!scan_expand_objects(params->items[1], targets, tlens, SCAN_MAX_TARGETS, &ntgt, ec, em))
        return 0;
    if (!ntgt){ *ec = -8; *em = "scanobjects argument is required for the start action"; return 0; }
    rj_val* hits = rj_arr();
    if (!sb_scan_range(from, to, targets, tlens, ntgt, hits, NULL, ec, em)){
        rj_free(hits); return 0; }
    rj_val* o = rj_obj();
    rj_obj_set(o, "from_height", rj_numf("%ld", from));
    rj_obj_set(o, "to_height", rj_numf("%ld", to));
    rj_obj_set(o, "relevant_blocks", hits);
    rj_obj_set(o, "completed", rj_bool(1));
    /* the divergence, in the result itself, so a caller who never read the
     * docs still sees it */
    rj_obj_set(o, "note",
        rj_str("exact block scan (not a filter index): spends are detected only "
               "for outputs received within the scanned range"));
    *res = o;
    return 1;
}

/* getdescriptoractivity [blockhashes] [scanobjects] -- the same walk,
 * reporting the individual receives and spends instead of block hashes.
 * The given blocks are scanned in HEIGHT order sharing one matched-outpoint
 * set, so a spend in a later given block of a coin received in an earlier
 * given block is recognised. */
static int cmd_getdescriptoractivity(const rj_val* params, rj_val** res, long* ec, const char** em){
    if (!params || params->typ != RJ_ARR || params->nitems < 2 ||
        params->items[0]->typ != RJ_ARR || params->items[1]->typ != RJ_ARR){
        *ec = -8; *em = "getdescriptoractivity requires a blockhashes array and a scanobjects array";
        return 0; }
    if (refresh() < 0){ *ec = -28; *em = "Loading block index..."; return 0; }
    const rj_val* bhs = params->items[0];
    if (bhs->nitems > 1024){ *ec = -8; *em = "too many blocks"; return 0; }
    long heights[1024]; int nh = 0;
    for (size_t i = 0; i < bhs->nitems; i++){
        if (bhs->items[i]->typ != RJ_STR){ *ec = -8; *em = "blockhash must be a string"; return 0; }
        u8 disp[32];
        if (!parse_hash_param(bhs->items[i]->str, 1, disp, ec, em)) return 0;
        long h;
        if (!height_by_hash(disp, &h)){ *ec = -5; *em = "Block not found"; return 0; }
        heights[nh++] = h;
    }
    /* height order, so the shared outpoint set sees receives before spends */
    for (int i = 1; i < nh; i++){
        long k = heights[i]; int j = i - 1;
        while (j >= 0 && heights[j] > k){ heights[j+1] = heights[j]; j--; }
        heights[j+1] = k;
    }
    static u8 targets[SCAN_MAX_TARGETS][128];
    static u32 tlens[SCAN_MAX_TARGETS];
    int ntgt = 0;
    if (!scan_expand_objects(params->items[1], targets, tlens, SCAN_MAX_TARGETS, &ntgt, ec, em))
        return 0;
    rj_val* act = rj_arr();
    sb_op* own = malloc((size_t)SB_MAX_OWN * sizeof *own);
    if (!own){ rj_free(act); *ec = -7; *em = "oom"; return 0; }
    unsigned long nown = 0;
    for (int i = 0; i < nh; i++)
        if (!sb_scan_block(heights[i], targets, tlens, ntgt, own, &nown, NULL, act, ec, em)){
            free(own); rj_free(act); return 0; }
    free(own);
    rj_val* o = rj_obj();
    rj_obj_set(o, "activity", act);
    *res = o;
    return 1;
}

/* ---- dumptxoutset --------------------------------------------------------
 * Streams the live UTXO set to a file in Core's snapshot serialization --
 * asm/utxo_snapshot.c's encoder, pinned byte-for-byte against a snapshot
 * the oracle Core actually wrote. The walk itself is the injected runner in
 * daemon/utxo_setinfo_rpc.c, under the same quiescence discipline as
 * gettxoutsetinfo (fingerprint before and after; a set that changed mid-walk
 * discards the file rather than publishing a torn snapshot).
 *
 * Only type "latest" is supported: "rollback" reconstructs a historical
 * state, which is the reorg machinery's job and it lives in the forked
 * worker. txoutset_hash is OMITTED from the result -- computing it is a
 * second full walk (gettxoutsetinfo muhash), and gluing a hash from a
 * different walk onto this file would claim a correspondence nothing
 * verified. Core's nchaintx is omitted for the same reason (it comes from a
 * block-index field this node does not keep; getchaintxstats computes it on
 * request). */
static long (*g_utxo_dump)(const char*, int (*)(long, unsigned char*),
                           long*, unsigned long long*, char*, unsigned long);
void rpc_chain_set_utxodump(long (*run)(const char*, int (*)(long, unsigned char*),
                                        long*, unsigned long long*, char*, unsigned long)){
    g_utxo_dump = run;
}

static int gdump_hash_at(long height, unsigned char out[32]){
    u8 rec[48];
    if (!read_idx_rec(height, rec)) return 0;
    memcpy(out, rec, 32);                       /* index stores wire order */
    return 1;
}

/* RPX-4: the same lookup, exported. gettxout needs the tip hash for
 * `bestblock` and the tip height for `confirmations`; both were hardcoded
 * (all-zero hash, 0 confirmations) while this file already had the index
 * open. Returns wire order, like the index record it reads. */
int rpc_chain_hash_at(long height, unsigned char out[32]){ return gdump_hash_at(height, out); }

static int cmd_dumptxoutset(const rj_val* params, rj_val** res, long* ec, const char** em){
    const char* path = rpc_param_str(params, 0, ec, em); if (!path) return 0;
    if (params->nitems >= 2 && params->items[1]->typ == RJ_STR &&
        strcmp(params->items[1]->str, "latest")){
        *ec = -8;
        *em = "only type \"latest\" is supported: \"rollback\" reconstructs a "
              "historical UTXO state, which is the reorg machinery's job and it "
              "lives in the forked download worker";
        return 0;
    }
    if (!g_utxo_dump){ *ec = -1; *em = "UTXO dump unavailable in this process"; return 0; }
    /* ST2-3 (audit 2026-10-23): resolve the path the way Core does --
     * fsbridge::AbsPathJoin(GetDataDirNet(), path): an absolute path stands,
     * a relative one (an empty one included) is joined to the per-chain
     * datadir, which is this process's working directory (main.c chdir()s
     * into it). The runner then refuses an existing file exactly as Core
     * does (-2 here -> RPC_INVALID_PARAMETER) and the reply names the
     * resolved path, as Core's "path" field does. */
    static char abspath[1024];
    if (path[0] == '/'){
        if (snprintf(abspath, sizeof abspath, "%s", path) >= (int)sizeof abspath){ *ec = -8; *em = "path too long"; return 0; }
    } else {
        char cwd[PATH_MAX];
        if (!getcwd(cwd, sizeof cwd)){ *ec = -1; *em = "cannot resolve the datadir"; return 0; }
        int w = path[0] ? snprintf(abspath, sizeof abspath, "%s%s%s", cwd, strcmp(cwd, "/") ? "/" : "", path)
                        : snprintf(abspath, sizeof abspath, "%s", cwd);
        if (w < 0 || w >= (int)sizeof abspath){ *ec = -8; *em = "path too long"; return 0; }
    }
    long height = 0; unsigned long long coins = 0;
    static char msg[1280];
    long r = g_utxo_dump(abspath, gdump_hash_at, &height, &coins, msg, sizeof msg);
    if (r == -2){ *ec = -8; *em = msg[0] ? msg : "invalid path"; return 0; }
    if (r == 0){ *ec = -1; *em = msg[0] ? msg : "UTXO set busy"; return 0; }
    if (r != 1){ *ec = -1; *em = msg[0] ? msg : "UTXO dump failed"; return 0; }
    rj_val* o = rj_obj();
    rj_obj_set(o, "coins_written", rj_numf("%llu", coins));
    { u8 rec[48]; char hx[65];
      if (read_idx_rec(height, rec)){ hex_rev(hx, rec, 32); rj_obj_set(o, "base_hash", rj_str(hx)); } }
    rj_obj_set(o, "base_height", rj_numf("%ld", height));
    rj_obj_set(o, "path", rj_str(abspath));
    *res = o;
    return 1;
}

/* ---- loadtxoutset ----------------------------------------------------------
 * Validates a Bitcoin Core H2TXOUT v2 UTXO snapshot (exact inverse of
 * dumptxoutset / asm/utxo_snapshot.c): verifies magic, version, network
 * magic, every coin record, total amount bounds, and absence of trailing
 * garbage. Full-chainstate activation remains guarded by full validation from
 * genesis; this RPC returns the verified snapshot summary with Core-aligned
 * fields (coins_loaded, base_hash, path) plus total_txids and total_amount. */
static uint32_t chain_net_magic(void){
    if (!g_chain_name || !strcmp(g_chain_name, "main")) return 0xd9b4bef9u;
    if (!strcmp(g_chain_name, "test") || !strcmp(g_chain_name, "testnet3")) return 0x0709110bu;
    if (!strcmp(g_chain_name, "testnet4")) return 0x283f161cu;
    if (!strcmp(g_chain_name, "signet")) return 0x40cf030au;
    if (!strcmp(g_chain_name, "regtest")) return 0xdab5bffau;
    return 0;
}

static int cmd_loadtxoutset(const rj_val* params, rj_val** res, long* ec, const char** em){
    const char* path = rpc_param_str(params, 0, ec, em); if (!path) return 0;
    static char abspath[1024];
    if (path[0] == '/'){
        if (snprintf(abspath, sizeof abspath, "%s", path) >= (int)sizeof abspath){ *ec = -8; *em = "path too long"; return 0; }
    } else {
        char cwd[PATH_MAX];
        if (!getcwd(cwd, sizeof cwd)){ *ec = -1; *em = "cannot resolve the datadir"; return 0; }
        int w = path[0] ? snprintf(abspath, sizeof abspath, "%s%s%s", cwd, strcmp(cwd, "/") ? "/" : "", path)
                        : snprintf(abspath, sizeof abspath, "%s", cwd);
        if (w < 0 || w >= (int)sizeof abspath){ *ec = -8; *em = "path too long"; return 0; }
    }
    sl_result_t sr;
    static char perr[300];
    if (!sl_verify_snapshot(abspath, chain_net_magic(), &sr)){
        snprintf(perr, sizeof perr, "Unable to load UTXO snapshot: %s", sr.err);
        *ec = -32603; *em = perr;
        return 0;
    }
    rj_val* o = rj_obj();
    rj_obj_set(o, "coins_loaded", rj_numf("%llu", (unsigned long long)sr.parsed_coins));
    { char hx[65]; hex_rev(hx, sr.base_hash, 32); rj_obj_set(o, "base_hash", rj_str(hx)); }
    rj_obj_set(o, "path", rj_str(abspath));
    rj_obj_set(o, "total_txids", rj_numf("%llu", (unsigned long long)sr.total_txids));
    rj_obj_set(o, "total_amount", rj_numf("%llu.%08llu",
        (unsigned long long)(sr.total_amount_sat / 100000000ULL),
        (unsigned long long)(sr.total_amount_sat % 100000000ULL)));
    rj_obj_set(o, "verified", rj_bool(1));
    *res = o;
    return 1;
}

/* ---- refusals -----------------------------------------------------------
 * Each names the specific thing that is missing, not "unimplemented". */
#define CH_NO_FORKCHOICE_RPC \
    "fork choice is owned by the forked download worker (daemon/reorg.c), " \
    "which is not reachable from the RPC thread; there is no channel for the " \
    "parent to steer it, so this call would change nothing"
#define CH_NO_MEMPOOL_FILE \
    "this node does not persist its mempool: there is no mempool.dat writer " \
    "or reader, and Core's serialization is not implemented. The pool is " \
    "rebuilt from the network on restart"

/* ---- submitheader --------------------------------------------------------
 * Core decodes the header, and if it already knows it, returns null without
 * doing anything. That case this node can answer exactly: look the hash up
 * in the index and return null when it is a header we already have.
 *
 * A header we do NOT have would have to be added to the chain, and the
 * header chain belongs to the forked download worker (headers.dat is its
 * file). There is no channel for the parent to hand it one, so that case is
 * refused rather than answered with the null that means "accepted". */
static int cmd_submitheader(const rj_val* params, rj_val** res, long* ec, const char** em){
    const char* hx = rpc_param_str(params, 0, ec, em); if (!hx) return 0;
    if (strlen(hx) != 160 || !is_hex_str(hx)){
        *ec = -22; *em = "Block header decode failed"; return 0; }
    u8 hdr[80];
    for (int i = 0; i < 80; i++){
        int a = hx[i*2], b = hx[i*2+1];
        a = (a<='9') ? a-'0' : ((a|32)-'a'+10);
        b = (b<='9') ? b-'0' : ((b|32)-'a'+10);
        hdr[i] = (u8)((a<<4)|b);
    }
    u8 hash[32]; sha256d(hash, hdr, 80);
    u8 disp[32]; for (int i = 0; i < 32; i++) disp[i] = hash[31-i];
    long h;
    if (height_by_hash(disp, &h)){ *res = rj_null(); return 1; }
    *ec = -1;
    *em = "this header is not already in the chain, and adding one is the "
          "forked download worker's job -- headers.dat is its file and there "
          "is no parent-to-worker channel for a submitted header. A header "
          "this node already has returns null, as Core does";
    return 0;
}

static int ch_unsupported(const char* msg, long* ec, const char** em){
    *ec = -1; *em = msg; return 0;
}

/* Expose the archive to the wallet rescan (rpc_wallet_ops.c). The scan needs
 * exactly two things -- read a block by height, and know the tip -- and both
 * already exist here behind the same store handle every chain RPC uses, so
 * this hands them over rather than opening a second handle on the same
 * files. Returns < 81 for a height that cannot be read, which the scanner
 * treats as fatal (a skipped height would understate every total). */
long rpc_chain_read_block_at(long h, unsigned char* buf, long cap){
    if (!g_open) return -1;
    long r = store_read_at(g_st, (unsigned long)h, buf, cap);
    if (r < 0) return -3;
    return r;
}
long rpc_chain_tip_height(void){ return refresh(); }

/* ---- dispatch ---- */
static const char* const CHAIN_METHODS[] = {
    "getblockcount","getbestblockhash","getblockhash","getblockheader","getblock",
    "getblockchaininfo","getdifficulty","getrawtransaction","gettxoutproof","verifytxoutproof","decodescript","createmultisig",
    "getdescriptorinfo","deriveaddresses","getblockstats","getnetworkhashps","getmininginfo","getblocktemplate","gettxoutsetinfo","scantxoutset","getchaintips","getindexinfo","uptime","stop",
    /* the rest of Core's Blockchain category (2026-08-25) */
    "getchainstates","getdeploymentinfo","getchaintxstats","verifychain",
    /* EXTENSIONS (no Core equivalent): served from the live address index,
     * daemon/addr_index_tail.c, only when the operator set addrindex=1 */
    "getaddressbalance","getaddresstxids",
    "waitforblock","waitforblockheight","waitfornewblock",
    "getblockfilter","scanblocks","getdescriptoractivity",
    "dumptxoutset","loadtxoutset","preciousblock","pruneblockchain",
    "submitheader", NULL
};

const char* rpc_chain_method_at(int i){
    int n = 0;
    while (CHAIN_METHODS[n]) n++;
    return (i >= 0 && i < n) ? CHAIN_METHODS[i] : NULL;
}
int rpc_chain_known_method(const char* m){
    for (int i = 0; CHAIN_METHODS[i]; i++) if (!strcmp(m, CHAIN_METHODS[i])) return 1;
    return 0;
}

/* Public full-tx decoder (Core decoderawtransaction shape: txid/hash/version/
 * size/vsize/weight/locktime/vin/vout with scriptPubKey asm+desc+address). The
 * same tx_to_json getblock verbosity>=1 uses, so it is Core-verified. Standalone
 * (no chain state). Returns 1, or 0 with *ec / *em on a malformed/trailing tx. */
int rpc_chain_decode_rawtx(const u8* tx, long txlen, rj_val** result, long* ec, const char** em){
    txw_t w;
    if (txlen < 10 || !tx_walk(tx, tx + txlen, &w) || (long)w.len != txlen){
        *ec = -22; *em = "TX decode failed"; return 0; }
    rj_val* o = tx_to_json(tx, &w, -1);
    if (!o){ *ec = -7; *em = "out of memory"; return 0; }
    /* tx_to_json emits "hex" for getblock/getrawtransaction; decoderawtransaction
     * and decodepsbt's tx do NOT include it. Strip it. */
    rj_obj_del(o, "hex");   /* 2026-10-06: arena-aware (rpc_json.c) */
    *result = o;
    return 1;
}

/* getindexinfo (Core rpc/blockchain.cpp): status of every optional index the
 * node runs (txindex, coinstatsindex, blockfilterindex). This node runs NONE
 * of them -- getrawtransaction requires a blockhash (no txindex), there is no
 * coinstatsindex or blockfilterindex -- so, exactly as Core does when no such
 * index is enabled, the result is an empty object (an optional index_name
 * filter cannot match anything either). The block/UTXO index that IS present
 * is core chainstate, not one of getindexinfo's optional indexes. */
/* The coinstats-index fast path (daemon/coinstats_index.c, via the daemon's
 * adapter): same out-contract as the walk. Tried FIRST; returns 1 with the
 * running state (instant), or 0 meaning "no valid index -- walk instead".
 * Coverage semantics are identical: both describe the UTXO APPLIED height. */
static long (*g_csi_run)(int, void*, char*, unsigned long);
#include "daemon/coinstats_hist_fmt.h"
static int  (*g_csi_hist)(long, int, csi_hist_out_t*) = 0;   /* the per-height rows (2026-09-08) */
static long (*g_csi_hist_first)(void) = 0, (*g_csi_hist_last)(void) = 0;
void rpc_chain_set_coinstats_hist(int (*q)(long, int, csi_hist_out_t*), long (*first)(void), long (*last)(void)){ g_csi_hist = q; g_csi_hist_first = first; g_csi_hist_last = last; }
static const char* (*g_csi_hist_status)(void) = 0;   /* one line on the history base's health / repair (2026-09-08) */
void rpc_chain_set_coinstats_hist_status(const char* (*fn)(void)){ g_csi_hist_status = fn; }
void rpc_chain_set_coinstats(long (*run)(int, void*, char*, unsigned long)){
    g_csi_run = run;
}
static long (*g_csi_h)(void);           /* light height probe for getindexinfo */
void rpc_chain_set_coinstats_height(long (*fn)(void)){ g_csi_h = fn; }

#include "rpc_chain_addr.h"
