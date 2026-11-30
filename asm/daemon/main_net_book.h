/* daemon/main_net_book.h - extracted from daemon/main.c (v0.4.0):
 * non-witness peer tracking, UTXO inline connect scope, address book v2,
 * block hash->height index, NET-3 peer scoring, and connection budget. */
/* ---- remember who lacks NODE_WITNESS (2026-09-06) --------------------------
 * A peer without NODE_WITNESS is useless to us forever -- the bit does not
 * come and go -- but nothing recorded that, so the dialler kept picking the
 * same addresses out of the pool and re-handshaking them. Measured on a live
 * benchmark: 7,891 of 8,630 log lines in nine minutes were this one message,
 * 91% of the log, from 28 distinct addresses, one of them dialled 819 times.
 * That is a wasted handshake each time, not just noise.
 *
 * So: a small per-run set of addresses already known to lack the bit. The
 * message is printed ONCE per address; after that the peer is skipped before
 * the socket is opened, and a periodic line reports the running count so the
 * behaviour stays visible without drowning the log. Not persisted -- a node
 * may be upgraded between runs, and Core re-learns services on every
 * connection too. */
#define NOWIT_MAX 512
/* The download forks 16 helpers, so a per-process set is learned 16 times over
 * and the message still repeats once per helper (measured: exactly 16). The
 * set therefore lives in a MAP_SHARED page the parent creates before the fork,
 * alongside claimed[] and banned[]; when it is absent (the parent's own dials
 * before any download) the process-local arrays below are used instead. */
typedef struct { volatile int n; char a[NOWIT_MAX][64]; volatile unsigned long long skips; } nowit_set_t;
static nowit_set_t* g_nowit_sh = 0;
void peer_nowit_attach(void* shared){ g_nowit_sh = (nowit_set_t*)shared; }
/* 2026-09-09: what every dial attempt taught us (daemon/dial_memory.h) --
 * MAP_SHARED so the dial helpers and the worker consult one table */
#include "dial_memory.h"
#define DIALMEM_CAP 4096
static dm_table_t* g_dialmem = 0;
static long long dialmem_now(void){ return (long long)time(NULL); }
unsigned long peer_nowit_bytes(void){ return (unsigned long)sizeof(nowit_set_t); }
static char  g_nowit[NOWIT_MAX][64];
static int   g_nowit_n = 0;
static unsigned long long g_nowit_skips = 0;
static void nowit_key(char* out, unsigned long n, const char* who){
    snprintf(out, n, "%s", who ? who : "?");
    char* c = strrchr(out, ':'); if (c && strchr(out, '.')) *c = 0;   /* strip :port, keep IPv6 */
}
/* 1 if this address already failed the witness check in this run */
static int nowit_lookup(const char* k){
    if (g_nowit_sh){
        int n = g_nowit_sh->n; if (n > NOWIT_MAX) n = NOWIT_MAX;
        for (int i = 0; i < n; i++) if (!strcmp(g_nowit_sh->a[i], k)) return 1;
        return 0;
    }
    for (int i = 0; i < g_nowit_n; i++) if (!strcmp(g_nowit[i], k)) return 1;
    return 0;
}
int peer_known_no_witness(const char* who){
    char k[64]; nowit_key(k, sizeof k, who);
    if (!nowit_lookup(k)) return 0;
    if (g_nowit_sh) __sync_fetch_and_add(&g_nowit_sh->skips, 1ULL); else g_nowit_skips++;
    return 1;
}
unsigned long long peer_no_witness_skips(void){ return g_nowit_sh ? g_nowit_sh->skips : g_nowit_skips; }
int peer_no_witness_count(void){
    if (!g_nowit_sh) return g_nowit_n;
    int n = g_nowit_sh->n; return n > NOWIT_MAX ? NOWIT_MAX : n;
}
static void nowit_remember(const char* who){
    char k[64]; nowit_key(k, sizeof k, who);
    if (nowit_lookup(k)) return;
    if (g_nowit_sh){
        /* a duplicate here is harmless (the lookup is a scan), so a plain
         * atomic claim of the next slot is enough -- no lock on a dial path. */
        int slot = __sync_fetch_and_add(&g_nowit_sh->n, 1);
        if (slot < NOWIT_MAX) snprintf(g_nowit_sh->a[slot], sizeof g_nowit_sh->a[0], "%s", k);
        else __sync_fetch_and_sub(&g_nowit_sh->n, 1);
        return;
    }
    if (g_nowit_n < NOWIT_MAX) snprintf(g_nowit[g_nowit_n++], sizeof g_nowit[0], "%s", k);
}
static int peer_has_witness(const char* who){
    unsigned long long services = 0;
    if (g_peer_version_len >= 12)
        memcpy(&services, g_peer_version_payload + 4, 8);
    if (services & 0x8ULL) return 1;
    char k[64]; nowit_key(k, sizeof k, who);
    int known = nowit_lookup(k);
    if (!known)
        fprintf(stderr, "[dial] %s lacks NODE_WITNESS (services=0x%llx) -- dropping, and not dialling it again this run\n",
                who ? who : "?", services);
    nowit_remember(who);
    if (g_dialmem) dialmem_note_failure(g_dialmem, who, DM_NO_WITNESS, dialmem_now());
    return 0;
}
extern long node_sync(int fd, void* st, void* locator, void* buf, long buflen, long* out_count);
/* STAGE B: the real multi-hash-locator entry point. node_sync is now a
 * count==1 shim over this (see bitcoind.asm). A single-hash locator is what
 * made fork DISCOVERY impossible: a peer whose chain diverged below our tip
 * recognises none of it and answers from its own genesis. */
extern long node_sync_multi(int fd, void* st, void* locator, long loc_count,
                            void* buf, long buflen, long* out_count);
extern long locator_build(void* store_buf, unsigned char* out_hashes); /* daemon/locator_build.c */
extern long node_serve_block(void* st, long height, void* out, long cap);
extern long node_serve_block_by_hash(void* st, const void* hash32, void* out, long cap);
extern long node_serve_loop(int fd, int lfd, void* st, void* ht_idx, void* out, long cap);
extern long node_announce_tip(int fd, void* st, void* ht_idx, long use_headers);
extern int  tcp_connect_ip(unsigned ip_le, unsigned short port_be);
extern long store_init(void* st);
extern long store_reload(void* st);
extern int  utxo_live_init(const char* dir);           /* daemon/utxo_live.c */
extern long utxo_live_catchup(void* store_buf);        /* daemon/utxo_live.c */
extern long utxo_live_catchup_bounded(void* store_buf, long max_ms, int stop_at_hole);   /* step 1: the interleaved connect */
extern long utxo_live_last_stop_reason(void);           /* why the last catch-up call returned (UTXO_STOP_*) */
extern long utxo_live_call_rejected_height(void);       /* 3.3: the height the last call rejected, or -1 */
extern long utxo_live_call_mutated_height(void);        /* the height the last call dropped as MUTATED, or -1 (2026-09-27) */
extern void utxo_live_set_shutdown_flag(const volatile sig_atomic_t* flag); /* daemon/utxo_live.c */
extern long utxo_live_count(void);                      /* daemon/utxo_live.c */
extern long utxo_live_recovery_applicable(void);         /* daemon/utxo_live.c: incident 2026-09-01 */
extern long utxo_live_verify_after_recovery(long count_before);
extern long utxo_live_halted(void);
extern long utxo_live_last_fail_kind(void);
extern const char* utxo_live_fail_kind_name(long k);
extern const char* utxo_live_last_reject(void);
/* Clamp the DISPLAYED live-UTXO count at 0. Backstop only: the count itself
 * is now kept accurate across restarts by the manifest persist/restore in
 * bitcoin_utxo_lsm.asm (this replaced the WAL-tail-only reload seed that let
 * live_utxo go negative, e.g. -2610837). This just guarantees a future
 * accounting drift can never surface a nonsensical negative in the logs. */
static long live_utxo_disp(void){ long c = utxo_live_count(); return c < 0 ? 0 : c; }
extern long utxo_live_applied_height(void);              /* daemon/utxo_live.c */
extern long utxo_live_public_tip(void* store_buf, long live);   /* daemon/utxo_live.c (3.1) */
extern long utxo_live_persisted_height(void);            /* daemon/utxo_live.c (3.1) */
extern long utxo_live_recover(void);                     /* daemon/utxo_live.c */
/* ---- 3.1 (UTXO_INLINE_CONNECT_SCOPE, 2026-09-06): the node's tip is the
 * CONNECTED tip. Until this, every outward-facing site read *(int*)(store+24)
 * -- the ARCHIVE's high-water mark, which the parallel downloader runs
 * hundreds of thousands of blocks past the last block this node has actually
 * validated against its UTXO set. Core announces, serves and reports only
 * what ActivateBestChain has connected; so does this node now, through this
 * one function: min(stored, applied) while live UTXO tracking is on, the
 * stored tip when it is off (the "continuing WITHOUT live UTXO tracking"
 * degraded mode -- the pre-3.1 behaviour, kept as the negative control).
 * g_utxo_live_on mirrors the worker's utxo_live_ok (set at init, cleared at
 * the two HALT sites). The store's own tip remains what the downloader and
 * the header mirror key on. */
static int g_utxo_live_on = 0;
static long node_public_tip(void* st){ return utxo_live_public_tip(st, g_utxo_live_on); }
/* Publish the connected tip for the two other processes that speak for this
 * node: the parent's chain RPCs (rpc_chain refresh) and the inbound serve
 * children (serve_public_tip). Called at the rotation top and from the
 * catch-up apply hook, so a long catch-up call keeps it fresh per block. */
static void dl_publish_connected_tip(void){
    if(!g_node_status) return;
    /* halted (tracking switched off by the halt path) is still TRACKED: the
     * RPC and the serve children must stay at the last connected height --
     * see utxo_live_public_tip; UNTRACKED would hand them the stored tip */
    g_node_status->connected_tip = (g_utxo_live_on || utxo_live_halted()) ? utxo_live_applied_height() : NODE_TIP_UNTRACKED;
}
static long rpc_public_tip(void){ return g_node_status ? (long)g_node_status->connected_tip : (long)NODE_TIP_UNTRACKED; }
extern int  archive_verify_and_repair(void* store_buf, int repair); /* daemon/archive_verify.c */
extern long archive_repair_bad_bodies(long nblocks, int level);  /* STO-11 */
/* 2026-09-24: heights this boot's repairs (STO-11 bad bodies, duplicate
 * hashes) blanked into holes. Both repairs rely on the boot catch-up to
 * re-fetch them, so a nonzero count runs it even under bmc.bootcatchup=0 --
 * the worker's far-behind trigger never fires for a hole of a few blocks
 * below the stored tip (testnet4 node B, Mac Studio: stuck at 153,876 for an
 * hour below two blanked heights). */
static long g_boot_repaired_holes = 0;
extern long archive_drop_utxo_state(void);                /* daemon/archive_verify.c */
#include "archive_verify.h"                               /* archive_* + prune verdict */
extern int  store_set_prune(void* st, int h);             /* bitcoin_store.asm       */
extern int  store_prune(void* st, int h);                 /* bitcoin_store.asm       */
extern long p2p_write(int fd,const char*cmd,unsigned cmdlen,const void*pl,unsigned plen);
extern int  p2p_read(int fd,char cmd[12],void*pl,unsigned cap,unsigned*len);
/* 2026-09-09: what a peer that hung up left unread in the socket -- the
 * message types, in order, and a reject's text. Bounded: at most 12
 * messages, and a hung-up socket answers every read at once. */
static void leg_drain_unread(int fd, char* out, unsigned long cap){
    static unsigned char buf[1 << 20]; char cmd[12]; unsigned len = 0; unsigned long o = 0; int n = 0;
    out[0] = 0;
    for(; n < 12; n++){
        struct pollfd pf = { fd, POLLIN, 0 };
        if(poll(&pf, 1, 0) <= 0 || !(pf.revents & POLLIN)) break;
        int r = p2p_read(fd, cmd, buf, sizeof buf, &len);
        if(r != 1) break;
        char c[13]; memcpy(c, cmd, 12); c[12] = 0;
        for(int k = 0; k < 12; k++) if(c[k] && (c[k] < 0x20 || c[k] > 0x7e)) c[k] = '.';
        int w = snprintf(out + o, cap - o, "%s%s", o ? " " : "", c); if(w < 0 || (unsigned long)w >= cap - o) break; o += (unsigned long)w;
        if(!strncmp(cmd, "reject", 12) && len > 1){ unsigned ml = buf[0]; unsigned p = 1 + ml; if(p < len){ unsigned rl = buf[p]; p += 2; if(p + rl <= len){ w = snprintf(out + o, cap - o, "(%.*s)", rl > 60 ? 60 : rl, (const char*)buf + p); if(w > 0 && (unsigned long)w < cap - o) o += (unsigned long)w; } } }
    }
    if(!o) snprintf(out, cap, "%s", n == 0 ? "(nothing)" : "(nothing readable)");
}
extern long p2p_getheaders(void* out, const void* locator, int count, const void* stop);
extern int  node_log_open(const char* path);
extern void node_log_event(int fd, int kind, unsigned a, unsigned b, unsigned c);
extern void node_log_str(int fd, int kind, const char* s, long len);
extern void block_hash(unsigned char out[32], const unsigned char hdr[80]);
extern int  cons_verify(const void* block, long len, void* scratch, unsigned cap);
extern int  amr_init(void* ab);
/* ---- address book, version 2 (daemon/addrbook.c, peers2.dat): every BIP155
 * network. The legacy amr_* (peers.dat, IPv4 only) is migrated on first open
 * and no longer written. addr_book() is the worker's read-write handle
 * (daemon/addr_ingest.c). */
#include "netaddr.h"
#include "addrbook.h"
#include "dialer.h"
#include "net6.h"
extern ab2_t* addr_book(void);
static int book_add_ipv4(unsigned ip_netorder, int port){
    bmc_addr_t a; memset(&a, 0, sizeof a);
    a.net = BMC_NET_IPV4; a.len = 4; memcpy(a.addr, &ip_netorder, 4); a.port = (unsigned short)port;
    ab2_t* b = addr_book(); if(!b) return -1;
    return ab2_add(b, &a, 1, (unsigned)time(NULL));
}
extern long amr_count(void* ab);
extern int  amr_get_i(void* ab, long i, void* out);
extern long p2p_addr_v1(void* out, const void* src, long n);
/* peer-discovery externs (bitcoin_addrmgr.asm): amr_* is the persisted address
 * manager ("peers.dat" book), p2p_addr_count parses an `addr` payload. The DNS
 * seeds are used ONLY as BOOTSTRAPS -- we getaddr from them, ingest discovered
 * peers into the amr book, then download across DISCOVERED peers (not seeds). */
extern int  amr_add(void* ab, unsigned ip, unsigned short port, unsigned long long svc, unsigned lastseen);
extern long addr_replenish(void* ab, char peers[][64], int npeers, int max_try, int wait_s, long target); /* daemon/addr_ingest.c */
extern long addr_gather_from(void* ab, const char* ip_str, int wait_s);              /* daemon/addr_ingest.c */
extern int  mempool_configure(void);                     /* daemon/mempool_cfg.c */
extern long mempool_expire_now(void);                    /* daemon/mempool_cfg.c */
extern long      upload_note_and_check(long bytes_added); /* daemon/upload_cap.c */
extern long long upload_proc_wchar(int pid);              /* daemon/upload_cap.c */
extern long long upload_bytes_this_window(void);          /* daemon/upload_cap.c */
extern int  net_feeler_probe(const char* ip_str);                             /* daemon/net_policy.c */
extern unsigned net_netgroup_v4(unsigned ip);                                 /* daemon/net_policy.c */
extern long p2p_addr_count(const void* pl, long plen);
extern long store_append(void* st, const unsigned char* hash32, const void* blk, long len);
/* STO-5: the CONCURRENT-SAFE appender. store_append above is single-writer
 * only -- it seeks to a cached cur_file_pos and takes no flock -- so every
 * live writer in this daemon uses this one instead. Returns the height, -1 on
 * error, or -2 when the block does not link to the current tip (which means
 * another writer stored one first). */
extern long idxscan_append_locked(void* st, const unsigned char hash32[32],
                                  const void* raw, long len);
extern long store_get_tip(void* st, long out_meta[3]);   /* -> 1 ok / -1 empty; a one-arg call SEGVs (2026-09-01 r boot) */
extern int  store_get_tip_hash(void* st, unsigned char out[32]);   /* bitcoin_store.asm */
/* ZMQ notifications: publisher (daemon/zmq_pub.c) + the cross-process
 * staging ring (daemon/zmq_notify.c). The publisher owns sockets and so runs
 * in the download worker ONLY; the ring is what lets the serve children
 * contribute the transactions they accept. */
extern int  zmqpub_add(const char* topic, const char* addr);
extern int  zmqpub_start(void);
extern int  zmqpub_active(void);
extern void zmqpub_poll(void);
extern void txit_boot(void* store_buf);                                       /* daemon/tx_index_tail.c */
extern void axt_boot(void* store_buf);                                        /* daemon/addr_index_tail.c (EXTENSION index) */
extern void axt_on_block(void* store_buf, long h, const unsigned char* blk, long blen);
extern int  axt_active(void);
extern int  txit_active(void);
extern void tsp_boot(void* store_buf);                                        /* daemon/txosp_tail.c */
extern int  tsp_active(void);
extern void tsp_on_block(void* store_buf, long h, const unsigned char* blk, long blen);
extern void txit_on_block(void* store_buf, long h, const unsigned char* blk, long blen);
extern void bfi_on_block(void* store_buf, long h, const unsigned char* blk, unsigned long blen);  /* daemon/bfilter_index.c */
extern long txit_covered(void);                                               /* daemon/tx_index_tail.c: runs + tail, -1 off */
typedef int (*bfi_undo_cb_t)(void*, const unsigned char*, unsigned int, unsigned long long,
                             unsigned int, unsigned char, const unsigned char*, unsigned short);
extern void bfi_set_undo_replay(long (*fn)(long, bfi_undo_cb_t, void*));
extern void bfi_on_truncate(long new_tip);
extern void zmqpub_notify(const char* topic, const void* body, unsigned long blen);
extern void zmqn_set_status(node_status_t* st);
extern int  zmqn_drain(void);
extern int  zmqn_publish_block_txs(const unsigned char* blk, unsigned long blen);
extern long store_read_at(void* st, unsigned long h, void* out, long cap);
extern long node_ibd(int fd, void* st, void* hst, void* buf, long buflen); /* bitcoind.asm */
extern long node_drain(int fd, void* st, void* buf, long buflen);          /* bitcoind.asm */
extern long node_sync(int fd, void* st, void* locator, void* buf, long buflen, long* out_count); /* bitcoind.asm */
extern int  hst_init(void* hst);
extern long hst_count(void* hst);
extern int  hst_get_at(void* hst, unsigned long long height, void* out);
/* built-in catch-up engine externs (bitcoind.asm / bitcoin_headers.asm) --
 * same primitives the standalone unified_ibd.c tool already uses. */
extern long node_ibd_headers(int fd, void* hst, void* locator32, void* buf, unsigned long buflen);
extern long node_ibd_blocks_s(int fd, void* st, void* hst, long lo_real, long nloc,
                              void* buf, unsigned long buflen, void* scratch, unsigned cap);
extern int  hst_reload(void* hst);
extern int  hst_append(void* hst, const unsigned char hdr[80], const unsigned char hash[32]);
/* hst_init OPENS headers.dat and stores the fd at +0 without closing the one
 * already there, so every re-init of a long-lived hst kept a descriptor: the
 * worker's mirror top-up re-inits once per stored block, and production's
 * worker held 65 on headers.dat after 65 blocks (2026-11-05, soft limit
 * 1024 -- about a week of blocks). Close before every re-init, and after a
 * one-shot use. A zeroed static has fd 0, which is never ours: skipped. */
static void hst_close(void* hst){ long fd = *(long*)hst; if(fd > 0) close((int)fd); *(long*)hst = -1; }

#define L_HDRS   2
#define L_BLOCK  3
#define L_STORE  5
#define L_ERROR  6
#define L_SERVE  7

static unsigned char store_buf[4096];
/* a mempool entry's height (getmempoolentry, 2026-11-06): the tip every chain
 * RPC reports -- the connected tip, or the stored one when live tracking is
 * off (rpc_chain.c public_tip_cap) */
static long mempool_entry_tip(void){
    long t = rpc_public_tip();
    if(t >= 0) return t;
    long st = (long)*(int*)(store_buf + 24);
    return st > 0 ? st : 0;
}

/* ---- block hash -> height index (for O(1) getdata/by-hash serving). ----
 * The table itself is 100% assembly (asm/bitcoin_idx.asm: idx_init/idx_put/
 * idx_get/idx_count, an open-addressing hash table with full 32-byte keys).
 * The build loop here is thin file orchestration over index.dat. This lets us
 * serve a requested block by hash in O(1) instead of a linear height scan. */
#define HT_SLOTS (8u<<20)
static unsigned char* ht_idx;            /* 24 + HT_SLOTS*48 bytes */
static unsigned char out_buf[1<<20];     /* serve-loop output scratch */
extern void idx_init(void* idx, unsigned long slots);
extern int  idx_put(void* idx, const unsigned char hash[32], long height);
extern int  idx_get(void* idx, const unsigned char hash[32], long* height);
extern long idx_count(void* idx);
extern long idx_build_from_file(void* idx, const char* path);

/* bitcoin_idxscan.asm -- buffered index.dat positional scans, replacing the
 * dlc_* stdio versions below (kept as reference/fallback docs in comments
 * at each call site; see asm/bitcoin_idxscan.asm for the perf rationale). */
extern long idxscan_tip(void);
extern long idxscan_first_hole(long tip);
extern long idxscan_all_present(long lo, long hi);
extern void idxscan_progress(long* out_tip, long* out_present);
/* asm/bitcoin_idx.asm:idx_build_from_file -- buffered pread64 bulk loader,
 * replacing the per-record fread+reverse+idx_put loop that used to live
 * here. Drops the periodic "[hashidx] N/M" progress print: the whole build
 * is now a small fraction of a second on the real archive (was ~186s), so
 * there's nothing left to show progress on. */
/* Heights already folded into ht_idx. The boot build covers [0, this), and
 * serve_idx_topup carries it forward from there. */
static long g_htidx_next;

static long htidx_file_heights(void){
    struct stat sb;
    if (stat("index.dat", &sb) != 0) return 0;
    return (long)(sb.st_size / 48);
}

static int build_hash_index(void){
    ht_idx=malloc(24 + (size_t)HT_SLOTS*48 + 64);   /* last slot may need a full --- actually over-allocate */
    if(!ht_idx){ fprintf(stderr,"alloc idx failed\n"); return -1; }
    benchlog_mem_name_region(ht_idx, 24 + (size_t)HT_SLOTS*48 + 64, "block-hash-index");   /* M1: 384 MiB, inherited by every fork */
    idx_init(ht_idx, HT_SLOTS);
    if(idx_build_from_file(ht_idx, "index.dat")<0){ fprintf(stderr,"no index.dat for hash index\n"); return -1; }
    g_htidx_next = htidx_file_heights();
    fprintf(stderr,"[hashidx] indexed %ld stored heights\n", (long)idx_count(ht_idx));
    return 0;
}

/* serve_height_of_hash -- the height for a block hash, from the serve path's
 * own hash index. Behind daemon/serve_cfilters.c, which needs to turn a
 * BIP157 request's stop_hash into a height and has no business reaching into
 * ht_idx itself. Returns -1 when the hash is unknown. */
long serve_height_of_hash(const unsigned char hash[32]){
    if (!ht_idx) return -1;
    long h = 0;
    if (idx_get(ht_idx, hash, &h) != 1) return -1;
    return h;
}

/* serve_idx_topup -- fold every height index.dat has gained since this
 * process last looked into the serve path's hash index.
 *
 * WHY THIS EXISTS: the hash index the serve path answers `getdata` from was
 * built ONCE, at boot. New blocks are appended by the DOWNLOAD WORKER, which
 * is a different process, so neither the serve parent nor any serve child
 * forked from it ever learned about them. The result, found 2026-08-28 by
 * validation/p2p_inbound_probe.py: a block that was in the archive at
 * startup is served, and a block downloaded during the run is answered with
 * silence -- so this node never helped propagate RECENT blocks, which is the
 * only propagation that matters. Block serving had been verified the day
 * before and passed, because a caught-up node mostly answers for historical
 * blocks and those WERE in the archive at boot.
 *
 * This is the same incremental top-up rpc_chain.c's refresh() already does
 * for the RPC side, which is why the RPC layer never had the bug.
 *
 * Cheap when nothing is new: one stat(2), then a return. Called from
 * bitcoin_serve.asm at the top of getdata handling, so a long-lived
 * connection cannot go stale either. */
long serve_idx_topup(void){
    if (!ht_idx) return 0;
    long have = htidx_file_heights();
    if (have <= g_htidx_next) return 0;
    int fd = open("index.dat", O_RDONLY);
    if (fd < 0) return 0;
    long added = 0;
    unsigned char rec[48];
    for (long h = g_htidx_next; h < have; h++){
        if (pread(fd, rec, 48, (off_t)h * 48) != 48) break;
        /* an all-zero record is a hole -- a height the store has not filled
         * yet. Indexing it would map the zero hash to a height. */
        int present = 0;
        for (int i = 0; i < 32; i++) if (rec[i]){ present = 1; break; }
        if (present && idx_put(ht_idx, rec, h) == 2){
            /* index full: stop, and do NOT advance the cursor past the
             * height we failed to add */
            fprintf(stderr,"[hashidx] WARNING: hash index full at height %ld; "
                           "blocks above it cannot be served until restart\n", h);
            break;
        }
        g_htidx_next = h + 1;
        if (present) added++;
    }
    close(fd);
    if (added)
        fprintf(stderr,"[hashidx] +%ld height(s) now servable (through %ld)\n",
                added, g_htidx_next - 1);   /* parent-side; a child normally adds 0 */
    return added;
}

/* STAGE B: rebuild the hash index in place after a reorg truncated the store.
 * Deliberately reuses build_hash_index's EXACT construction (idx_init +
 * idx_build_from_file) rather than re-deriving keys some other way, so a
 * post-reorg index is byte-identical to a fresh boot's -- reorg.c does not
 * guess at this, it calls back through reorg_set_index_rebuild. Reuses the
 * already-allocated buffer instead of mallocing a new one each time (a reorg
 * can happen repeatedly over a process's lifetime). */
/* the reorg generation this process's hash index reflects (node_status_t.reorg_gen) */
static unsigned long long g_htidx_gen;
/* The serve side's half of a reorg (2026-10-04): when the worker has rebuilt
 * after one, rebuild this process's hash index from index.dat. Called by the
 * serve parent at each accept (so children fork with a fresh copy) and by
 * serve_store_follow in the children. 1 = rebuilt (the caller then lets the
 * store tip move BACK, once), 0 = nothing to do. */
long serve_reorg_check(void){
    if (!g_node_status || !ht_idx) return 0;
    unsigned long long g = g_node_status->reorg_gen;
    if (g == g_htidx_gen) return 0;
    g_htidx_gen = g;
    idx_init(ht_idx, HT_SLOTS);
    if (idx_build_from_file(ht_idx, "index.dat") < 0){
        fprintf(stderr, "[hashidx] serve side: rebuild after a reorg FAILED; block-by-hash serving is degraded until restart\n");
        return 1;
    }
    g_htidx_next = htidx_file_heights();
    fprintf(stderr, "[hashidx] serve side: rebuilt after a reorg (generation %llu, %ld heights)\n", g, (long)idx_count(ht_idx));
    return 1;
}
static void rebuild_hash_index_after_reorg(void){
    if(!ht_idx) return;
    idx_init(ht_idx, HT_SLOTS);
    g_htidx_next = 0;             /* the rebuild re-reads the file from 0 */
    if(idx_build_from_file(ht_idx, "index.dat")<0)
        fprintf(stderr,"[reorg] WARNING: hash index rebuild failed; block-by-hash serving is degraded until restart\n");
    else {
        g_htidx_next = htidx_file_heights();
        fprintf(stderr,"[reorg] hash index rebuilt: %ld heights\n", (long)idx_count(ht_idx));
    }
    /* tell the serve side (its own copies rebuild on the next check) */
    if (g_node_status) g_htidx_gen = __sync_add_and_fetch(&g_node_status->reorg_gen, 1ULL);
    /* ---- STO-9 (audit 2026-09-03): rewind headers.dat too ----
     * Nothing here touched the header mirror, so after a reorg it kept the
     * LOSING branch's headers at fork+1..old_tip, and dl_header_mirror_topup
     * only ever appends above hst_count -- so the new blocks landed above the
     * stale ones, with a prev that does not link to the record beneath them.
     * archive_trim_derived_tails repairs it on the NEXT BOOT, which means a
     * long-running node carries a mirror that disagrees with its own archive
     * until it restarts.
     *
     * Truncating the file is enough: the top-up re-derives everything above
     * what remains. Only the file is touched, not a mirror buffer -- unlike
     * dlc_headers_rollback below, which also reloads the download worker's
     * hst, and which this path has no handle for.
     *
     * The store tip IS the fork height on the mid-reorg invocation (the same
     * property the watermark comment below relies on), so (tip+1)*112 is the
     * record count to keep. Guarded by a size check so the post-reconnect
     * invocation, where the mirror is already shorter, does nothing.
     *
     * Same process as the top-up and the connect path, so no writer races
     * this truncate. */
    { long rtip = (long)*(int*)((char*)store_buf + 24);
      if (rtip >= 0){
          off_t want = (off_t)(rtip + 1) * 112;
          struct stat hst_stt;
          if (stat("headers.dat", &hst_stt) == 0 && hst_stt.st_size > want){
              if (truncate("headers.dat", want) != 0)
                  fprintf(stderr, "[reorg] WARNING: could not roll headers.dat back to %ld records: %s -- the mirror keeps the losing branch until the next boot's self-heal\n",
                          rtip + 1, strerror(errno));
              else
                  fprintf(stderr, "[reorg] headers.dat rolled back to %ld records (dropped %lld bytes of the losing branch)\n",
                          rtip + 1, (long long)(hst_stt.st_size - want));
          }
      } }

    /* the txid-index tail's covered-height watermark must follow a
     * truncation too, or the reconnected blocks would be skipped as
     * already-indexed (fires with tip == fork height on the mid-reorg
     * invocation; the post-reconnect invocation is a no-op) */
    if (ixw_on()) ixw_catchup_stop("store truncated (reorg): the tails roll back in this process");   /* 2026-10-06 */
    { extern void txit_on_truncate(void*); txit_on_truncate(store_buf); }
    { extern void tsp_on_truncate(void*); tsp_on_truncate(store_buf); }
    { extern void axt_on_truncate(void*); axt_on_truncate(store_buf); }
    { extern void bfi_on_truncate(long); bfi_on_truncate(*(int*)(store_buf+24)); }
}

/* Build the hash->height index from the IN-MEMORY store (used where the chain
 * lives only in store_buf, e.g. the socketpair server-test, not on disk yet).
 * Iterates heights 0..tip, serves each block via node_serve_block, hashes its
 * header with block_hash, and idx_put -> same O(1) hash index disk mode builds. */
static int build_inmem_hash_index(void){
    ht_idx=malloc(24 + (size_t)HT_SLOTS*48 + 64);
    if(!ht_idx){ fprintf(stderr,"alloc idx failed\n"); return -1; }
    benchlog_mem_name_region(ht_idx, 24 + (size_t)HT_SLOTS*48 + 64, "block-hash-index");
    idx_init(ht_idx, HT_SLOTS);
    int tip = *(int*)(store_buf+24);        /* same tip source the rest of main.c uses */
    static unsigned char sb[8<<20];
    int hashed = 0;
    for(int h=0; h<=tip; h++){
        long L = node_serve_block(store_buf, h, sb, sizeof sb);
        if(L<80){ continue; }                /* hole: skip, don't abandon the range */
        unsigned char bhash[32]; block_hash(bhash, sb);
        if(idx_put(ht_idx, bhash, h)) hashed++;
    }
    fprintf(stderr,"[inmem idx] indexed %d stored heights (tip %d)\n", hashed, tip);
    return 0;
}

/* The onion service's target. Core binds 127.0.0.1:<port+1> and tags anything
 * arriving there as an incoming Tor connection -- classification by ACCEPTING
 * SOCKET, never by source address, because tor forwards from 127.0.0.1 and a
 * source-address heuristic cannot tell an onion peer from a local one.
 *
 * Loopback-only and deliberately NOT bindable elsewhere: this socket exists
 * for tor to connect to. Core additionally marks its onion bind
 * BF_DONT_ADVERTISE so the loopback address is never gossiped as ours; here
 * the equivalent is that addr_self never sees this listener at all. */
/* Core -maxreceivebuffer / -maxsendbuffer, both in units of 1000 bytes.
 *
 * -maxreceivebuffer was PARSED AND READ NOWHERE: the option existed in the
 * config surface and did nothing, which is the defect this codebase keeps
 * reproducing. Both are applied here, to every peer socket in both
 * directions, so a peer cannot make this node buffer without bound.
 *
 * Core enforces its limits in userspace against its own message queues; this
 * node has no such queue -- it reads and writes the socket directly -- so the
 * kernel's own buffer IS the queue and the setting sizes it. Stated rather
 * than pretended: the effect is the same bound on memory per peer, reached by
 * a different mechanism. */
static void peer_sock_buffers(int fd){
    if (fd < 0) return;
    if (g_cfg.maxrecvbuffer_kb > 0){
        int v = g_cfg.maxrecvbuffer_kb * 1000;
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &v, sizeof v);
    }
    if (g_cfg.maxsendbuffer_kb > 0){
        int v = g_cfg.maxsendbuffer_kb * 1000;
        setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &v, sizeof v);
    }
}

/* ---------------------------------------------------------------- NET-3
 * An inactivity bound on an ACCEPTED socket.
 *
 * An accepted socket had no SO_RCVTIMEO, no alarm, and no per-child deadline,
 * and fd_read_full (bitcoin_net.asm) blocks in read(2) with no poll. So a
 * peer that completed the version handshake and then went silent held its
 * inbound slot and its forked child forever. CFG_INBOUND_LIMIT() such
 * connections -- 189 by default -- and the parent logs "inbound at capacity"
 * and refuses every honest peer until the attacker closes. The cost to the
 * attacker is 189 idle sockets.
 *
 * Core's CConnman::InactivityCheck uses TIMEOUT_INTERVAL, 20 minutes, and
 * that is what this mirrors. It is safe against real peers precisely because
 * Core PINGS every 2 minutes: any live peer resets the timer an order of
 * magnitude before it expires. Our serve loop answers pings but never
 * initiates them (bitcoin_serve.asm), so this bound is what stands in for the
 * liveness check we do not perform.
 *
 * fd_read_full returns -1 on any read error, EAGAIN included, and does not
 * retry -- so the timeout propagates as a read failure and the child exits
 * its serve loop. No change is needed in the assembly.
 *
 * SO_SNDTIMEO too: a peer that stops reading stalls us in write(2) exactly
 * the same way, and holds the same slot.
 *
 * INBOUND ONLY. Applying this to outbound would be wrong: an outbound sync
 * leg is legitimately quiet while waiting on blocks, and dropping it would
 * damage the thing that keeps this node following the chain.
 *
 * BMC_PEER_IDLE_SECS overrides it, following the BMC_LSM_MMAP /
 * BMC_ECDSA_GLV kill-switch idiom, so tests can drive the path in seconds.
 * Note this is NOT Core's -peertimeout, which bounds the HANDSHAKE: that one
 * is g_cfg.peer_timeout_s, applied by peer_handshake_deadline() from socket
 * open until verack (CC-7, 2026-09-06; it was parsed and unread before --
 * DMN-14). Once the handshake completes this idle bound takes over. */
#define PEER_IDLE_SECS_DEFAULT 1200      /* Core TIMEOUT_INTERVAL, 20 minutes */
static void peer_inbound_deadline(int fd){
    if (fd < 0) return;
    long secs = PEER_IDLE_SECS_DEFAULT;
    const char* e = getenv("BMC_PEER_IDLE_SECS");
    if (e && *e){
        long v = atol(e);
        if (v > 0) secs = v;
    }
    struct timeval tv;
    tv.tv_sec = (time_t)secs;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
}

static int lsock_onion(int want_port, int* got_port){
    int l = socket(AF_INET,SOCK_STREAM,0);
    /* DMN-14 (audit 2026-09-03): socket() was never checked. On failure `l` is
     * -1, bind(-1) fails with EBADF, and the operator is told "bind failed" --
     * a diagnosis pointing at the address and port when the real cause is fd
     * exhaustion or an unavailable address family. Two minutes of the wrong
     * investigation, for one branch. */
    if (l < 0){ fprintf(stderr,"[net] socket() failed: %s\n", strerror(errno)); return -1; }
    if(l < 0) return -1;
    int one=1; setsockopt(l,SOL_SOCKET,SO_REUSEADDR,&one,sizeof one);
    struct sockaddr_in a; memset(&a,0,sizeof a);
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    /* Core's default is chain default port + 1, so try that first for
     * familiarity. But nothing REQUIRES a particular local port: ADD_ONION
     * tells tor where to forward, so any free loopback port works. Rather
     * than fail when the preferred one is taken -- a smoke test hit exactly
     * that, port+1 landing on the configured rpcport -- fall back to an
     * ephemeral port and tell tor the one we actually got. */
    a.sin_port = htons((unsigned short)want_port);
    if(bind(l,(struct sockaddr*)&a,sizeof a) < 0){
        fprintf(stderr,"[tor] 127.0.0.1:%d is taken (%s) -- using an ephemeral port instead\n",
                want_port, strerror(errno));
        a.sin_port = 0;
        if(bind(l,(struct sockaddr*)&a,sizeof a) < 0){
            fprintf(stderr,"[tor] onion listener bind failed: %s\n", strerror(errno));
            close(l); return -1;
        }
    }
    socklen_t al = sizeof a;
    if(getsockname(l,(struct sockaddr*)&a,&al) != 0){ close(l); return -1; }
    if(listen(l,8)<0){
        fprintf(stderr,"[tor] onion listener listen failed: %s\n", strerror(errno));
        close(l); return -1;
    }
    if(got_port) *got_port = ntohs(a.sin_port);
    return l;
}

static int lsock(int port){
    int l = socket(AF_INET,SOCK_STREAM,0);
    /* DMN-14 (audit 2026-09-03): socket() was never checked. On failure `l` is
     * -1, bind(-1) fails with EBADF, and the operator is told "bind failed" --
     * a diagnosis pointing at the address and port when the real cause is fd
     * exhaustion or an unavailable address family. Two minutes of the wrong
     * investigation, for one branch. */
    if (l < 0){ fprintf(stderr,"[net] socket() failed: %s\n", strerror(errno)); return -1; }
    struct sockaddr_in a; memset(&a,0,sizeof a); a.sin_family=AF_INET; a.sin_port=htons((unsigned short)port);
    /* Core -bind: listen on one address instead of every interface. Empty (the
     * default) keeps the previous INADDR_ANY behaviour. A malformed value is
     * refused rather than silently widening the bind to every interface --
     * failing closed is the safe direction for a listen address. */
    if(g_cfg.bind_addr[0]){
        if(inet_pton(AF_INET, g_cfg.bind_addr, &a.sin_addr) != 1){
            fprintf(stderr,"[net] bind=%s is not a valid IPv4 address -- refusing to listen\n", g_cfg.bind_addr);
            close(l); return -1;
        }
    } else a.sin_addr.s_addr=htonl(INADDR_ANY);
    int one=1; setsockopt(l,SOL_SOCKET,SO_REUSEADDR,&one,sizeof one);
    if(bind(l,(struct sockaddr*)&a,sizeof a)<0){ fprintf(stderr,"[net] bind failed: %s\n", strerror(errno)); return -1; }
    if(listen(l,8)<0){ fprintf(stderr,"[net] listen failed: %s\n", strerror(errno)); return -1; }
    return l;
}
/* -whitebind listeners. One socket per entry, bound to the exact address and
 * port the operator named -- NOT sharing the main listener, because a peer's
 * permissions here come from which socket accepted it, and a shared socket
 * would grant them to everyone.
 *
 * Failure to bind one is FATAL rather than a warning. An operator who wrote
 * whitebind expects those peers to be unbannable; silently not listening
 * there would look identical to listening and would fail only when a
 * misbehaviour score eventually disconnected a peer that was supposed to be
 * exempt -- long after the cause. */
static int g_wb_fd[NETPERM_MAX_BIND];
static int g_wb_n;

static void wb_listen_open(void){
    g_wb_n = 0;
    for(int i = 0; i < netperm_whitebind_count(); i++){
        const char* addr = netperm_whitebind_addr(i);
        int port = netperm_whitebind_port(i);
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if(fd < 0){ fprintf(stderr,"[net] FATAL: whitebind socket: %s\n", strerror(errno)); exit(1); }
        struct sockaddr_in a; memset(&a,0,sizeof a);
        a.sin_family = AF_INET; a.sin_port = htons((unsigned short)port);
        if(inet_pton(AF_INET, addr, &a.sin_addr) != 1){
            fprintf(stderr,"[net] FATAL: whitebind address %s is not valid\n", addr); exit(1); }
        int one = 1; setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        if(bind(fd,(struct sockaddr*)&a,sizeof a) < 0){
            fprintf(stderr,"[net] FATAL: whitebind %s:%d: %s\n", addr, port, strerror(errno));
            exit(1);
        }
        if(listen(fd,8) < 0){
            fprintf(stderr,"[net] FATAL: whitebind listen %s:%d: %s\n", addr, port, strerror(errno));
            exit(1);
        }
        netperm_bind_fd(fd, netperm_whitebind_flags(i));
        g_wb_fd[g_wb_n++] = fd;
        fprintf(stderr,"[net] whitebind listening on %s:%d (grants noban)\n", addr, port);
    }
}

/* The IPv6 half of the listener (2026-08-28). Separate socket, v6-only, so
 * it cannot collide with the IPv4 one above; -1 when the host has no IPv6,
 * which is not an error -- the node simply serves v4 only. A CJDNS peer
 * reaches us here, on the fc00::/8 address of the tun interface. */
static int lsock_v6(int port){
    unsigned char any[16]; memset(any, 0, 16);
    const unsigned char* bindaddr = NULL;
    if(g_cfg.bind_addr[0]){
        bmc_addr_t b;
        if(bmc_addr_from_string(&b, g_cfg.bind_addr) && (b.net == BMC_NET_IPV6 || b.net == BMC_NET_CJDNS)){
            memcpy(any, b.addr, 16); bindaddr = any;
        } else return -1;            /* bind= names a v4 address: no v6 listener */
    }
    int l = lsock6(bindaddr, port, 8);
    if(l >= 0) fprintf(stderr,"[net] listening on IPv6 %s:%d (cjdns peers arrive here)\n",
                       bindaddr ? g_cfg.bind_addr : "[::]", port);
    return l;
}
/* DNS seed hostnames come from the SELECTED CHAIN (daemon/chainparams.c owns
 * the per-chain lists, mainnet's being the set that always lived here).
 * These two are set right after chainparams_select() in main(); the static
 * defaults keep every pre-chain-selection tool path on mainnet behaviour. */
static const char* const catchup_seeds_default[] = { "seed.bitcoin.sipa.be" };
static const char* const* g_seed_hosts = catchup_seeds_default;
static int g_n_seed_hosts = 1;
static void anchor_locator(unsigned char loc[32]);   /* fwd decl (defined below) */
/* Wall-clock alarm handler: raise SIGALRM after CATCHUP_MAX_SECS so the
 * synchronous node_sync catch-up (blocking on a real seed) is interrupted and
 * the mux loop can start. node_sync's blocking p2p_read is interrupted by the
 * signal (EINTR), so it returns and the parent proceeds to the mux loop. */


static unsigned char fake_blocks[8][4096]; static long fake_blen[8]; static unsigned char fake_bh[8][32]; static int fake_NB=0;
static void put_u32(unsigned char*p,unsigned v){p[0]=v;p[1]=v>>8;p[2]=v>>16;p[3]=v>>24;}
static void put_u64(unsigned char*p,unsigned long long v){for(int i=0;i<8;i++)p[i]=v>>(8*i);}
extern void sha256d(unsigned char o[32],const void*m,long l);
extern int  pow_check(const unsigned char h[80]);
extern void block_hash(unsigned char out[32], const unsigned char hdr[80]);
static void build_fake_chain(void){
    /* build an 8-block coinbase chain up front. fake_NB starts at 2 and grows by
     * 1 per getheaders in the growing peer; full_serve bumps it to 8 to expose
     * the whole chain. */
    static int built=0;
    if(built) return;
    unsigned char prev[32]; memset(prev,0,32);
    for(int i=0;i<8;i++){
        unsigned char* b=fake_blocks[i]; unsigned char* o=b; unsigned char t[200]; memset(t,0,200); unsigned char* q=t;
        put_u32(q,1);q+=4; q[0]=1;q+=1; memset(q,0,32);q+=32; put_u32(q,0xffffffff);q+=4;
        q[0]=3; q[1]=(unsigned char)i; q[2]=0; q[3]=0; q+=4; put_u32(q,0xffffffff);q+=4;
        q[0]=1;q+=1; put_u64(q,8*1000000);q+=8; q[0]=1;q[1]=0x51;q+=2; put_u32(q,0);q+=4;
        long tl=q-t; unsigned char mr[32]; sha256d(mr,t,tl);
        put_u32(o,1);o+=4; memcpy(o,prev,32);o+=32; memcpy(o,mr,32);o+=32;
        put_u32(o,1300000000u);o+=4; put_u32(o,0x207fffff);o+=4; put_u32(o,0);o+=4;
        o[0]=1; o+=1;                /* tx-count varint (1 tx) -- REQUIRED wire field */
        memcpy(o,t,tl);o+=tl; fake_blen[i]=o-b;
        unsigned nz=0; while(!pow_check(fake_blocks[i])){ nz++; put_u32(fake_blocks[i]+76,nz); }
        block_hash(fake_bh[i],fake_blocks[i]); memcpy(prev,fake_bh[i],32);
    }
    fake_NB=2;
    built=1;
}
static void fake_serve(int cfd){
    /* build an 8-block chain up front, but only expose the first `fake_NB`.
     * fake_NB grows by 1 on each getheaders, so a client that keeps re-syncing
     * observes new blocks being mined over time (realtime keep-up demo). */
    build_fake_chain();
    char cmd[12]; unsigned char pl[65536]; unsigned plen=0;
    plen=0; p2p_read(cfd,cmd,pl,sizeof pl,&plen); /* client version */
    unsigned char v[102]; memset(v,0,sizeof v); v[4]=9; p2p_write(cfd,"version",7,v,86);
    p2p_write(cfd,"verack",6,"",0);
    plen=0; p2p_read(cfd,cmd,pl,sizeof pl,&plen); /* client verack */
    for(int n=0;n<64;n++){
        plen=0; if(p2p_read(cfd,cmd,pl,sizeof pl,&plen)<=0) return; cmd[11]=0;
        if(strncmp(cmd,"getheaders",10)==0){
            if(fake_NB<8) fake_NB++;          /* a new block is "mined" */
            int zero=1; for(int z=0;z<32;z++) if(pl[5+z]){zero=0;break;}
            int from=0; if(zero) from=0; else { from=fake_NB; for(int i=0;i<fake_NB;i++) if(memcmp(pl+5,fake_bh[i],32)==0) from=i+1; }
            int cnt=fake_NB-from; if(cnt<0)cnt=0;
            if(cnt>0){ unsigned char hp[300]; hp[0]=cnt; int p=1; for(int i=from;i<fake_NB;i++){memcpy(hp+p,fake_blocks[i],80);hp[p+80]=0;p+=81;} p2p_write(cfd,"headers",7,hp,p);}
            else p2p_write(cfd,"headers",7,"\x00",1);
        } else if(strncmp(cmd,"getdata",7)==0){
            int found=-1; for(int i=0;i<fake_NB;i++) if(memcmp(pl+5,fake_bh[i],32)==0) found=i;
            if(found>=0) p2p_write(cfd,"block",5,fake_blocks[found],(unsigned)fake_blen[found]);
            else p2p_write(cfd,"block",5,"",0);
        } else if(strncmp(cmd,"ping",4)==0){
            p2p_write(cfd,"pong",4, pl, (plen>=8)?8:0);
        }
    }
}
/* whole-chain peer for the `ibd` mode: serves ALL fake_NB=8 stored blocks and
 * their headers (no growth) so the full machine-code node_ibd pass can pull the
 * entire persisted chain in one go -- the daemon-side analogue of test_ibd_full. */
static void full_serve(int cfd){
    build_fake_chain();
    fake_NB=8;                                   /* expose the WHOLE chain now */
    char cmd[12]; unsigned char pl[65536]; unsigned plen=0;
    plen=0; p2p_read(cfd,cmd,pl,sizeof pl,&plen); /* client version */
    unsigned char v[102]; memset(v,0,sizeof v); v[4]=9; p2p_write(cfd,"version",7,v,86);
    p2p_write(cfd,"verack",6,"",0);
    plen=0; p2p_read(cfd,cmd,pl,sizeof pl,&plen); /* client verack */
    int gd=0;
    for(int n=0;n<64;n++){
        plen=0; if(p2p_read(cfd,cmd,pl,sizeof pl,&plen)<=0) return; cmd[11]=0;
        if(strncmp(cmd,"getheaders",10)==0){
            int zero=1; for(int z=0;z<32;z++) if(pl[5+z]){zero=0;break;}
            int from=0; if(!zero){ from=fake_NB; for(int i=0;i<fake_NB;i++) if(memcmp(pl+5,fake_bh[i],32)==0){from=i+1;break;} }
            int cnt=fake_NB-from; if(cnt<0)cnt=0;
            if(cnt>0){ unsigned char hp[300]; hp[0]=cnt; int p=1; for(int i=from;i<fake_NB;i++){memcpy(hp+p,fake_blocks[i],80);hp[p+80]=0;p+=81;} p2p_write(cfd,"headers",7,hp,p);}
            else p2p_write(cfd,"headers",7,"\x00",1);
        } else if(strncmp(cmd,"getdata",7)==0){
            int found=-1; for(int i=0;i<fake_NB;i++) if(memcmp(pl+5,fake_bh[i],32)==0) found=i; gd++;
            fprintf(stderr,"[full_serve] getdata#%d found=%d\n", gd, found);
            if(found>=0) p2p_write(cfd,"block",5,fake_blocks[found],(unsigned)fake_blen[found]);
            else p2p_write(cfd,"block",5,"",0);
        } else if(strncmp(cmd,"ping",4)==0){
            p2p_write(cfd,"pong",4, pl, (plen>=8)?8:0);
        }
    }
}
static int serve_loop(int fd, int lfd){
    char cmd[12]; static unsigned char pl[8<<20]; unsigned plen=0; static unsigned char out[8<<20];
    int served=0;
    for(int n=0; n<10000; n++){
        plen=0;
        int r=p2p_read(fd,cmd,pl,sizeof pl,&plen);
        if(r<=0) break;                                  /* eof/err */
        cmd[11]=0;
        if(memcmp(cmd,"ping",4)==0){
            p2p_write(fd,"pong",4, pl, (plen>=8)?8:0);   /* echo nonce */
        } else if(memcmp(cmd,"getaddr",7)==0){
            /* the same reply the asm serve loop gives (daemon/serve_addr.c,
             * from the version-2 book); this test-mode loop never learns the
             * peer's BIP155 preference, so legacy addr */
            extern long serve_getaddr(int, int);
            serve_getaddr(fd, 0);
        } else if(memcmp(cmd,"getdata",7)==0){
            /* payload: count varint then per item: [type int32 LE][hash32].
             * The wire inventory `type` is a 4-byte little-endian int32
             * (verified byte-exact vs p2p_oracle.py and LIVE: this is what the
             * reference client and real nodes send). One MSG_BLOCK inventory is
             * [count=0x01][type=0x02 0000][hash at +5] = 37 bytes total.
             * Match the requested hash against each stored block's header hash
             * (via the verified block_hash asm) and serve the exact block. */
            if(plen>=37){
                unsigned cnt = pl[0];                       /* count varint (1B here) */
                if(cnt>=1 && 1+cnt*36 <= plen){
                    for(unsigned item=0; item<cnt; item++){
                        size_t off = 1 + item*36;           /* [type 4B][hash 32] */
                        unsigned int type = pl[off]|pl[off+1]<<8|pl[off+2]<<16|pl[off+3]<<24;
                        if(type!=2 || off+32>=plen) continue;
                        long gl=-1;
                        long fh;
                        if(idx_get(ht_idx, pl+off+4, &fh)){
                            static unsigned char sb[8<<20];
                            long L = node_serve_block(store_buf, fh, sb, sizeof sb);
                            if(L>0){ gl=L; memcpy(out,sb,(size_t)L); }
                        }
                        if(gl>0){ p2p_write(fd,"block",5,out,(unsigned)gl); served++;
                                  node_log_event(lfd, L_SERVE, (unsigned)gl, 0, 1); }
                    }
                }
            }
        } else if(memcmp(cmd,"getheaders",10)==0){
            /* headers payload: key_count(1) hash_count(1) hashes[] stop(32).
             * First locator hash at +5. Respond with headers for the blocks
             * AFTER that locator (headers msg = count varint + per-hdr 81B). */
            int from=-1;
            if(plen>=5){ int tip = *(int*)(store_buf+24);
                long fh;
                if(idx_get(ht_idx, pl+5,&fh)){ from=(int)fh+1; }
                if(from<0 && tip>0) from=0;   /* unknown locator: from genesis */
            }
            if(from>=0){ int tip=*(int*)(store_buf+24); unsigned char hp[2000*81+4]; int p=1;
                int n=0; for(int h=from; h<=tip && n<2000; h++,n++){ static unsigned char sb[8<<20];
                    long L=node_serve_block(store_buf,h,sb,sizeof sb); if(L<0)break;
                    memcpy(hp+p, sb, 80); hp[p+80]=0; p+=81;                  /* hdr + tx-count */
                }
                hp[0]=(unsigned char)(n&0xff);                                 /* count varint */
                p2p_write(fd,"headers",7,hp,p);
                node_log_event(lfd, L_HDRS, (unsigned)n, (unsigned)from, 0);
            } else {
                p2p_write(fd,"headers",7,"\x00",1);
            }
        } else if(memcmp(cmd,"inv",3)==0){
            /* Peer announced new blocks: inv = count(1) [type u32 LE + hash32].
             * Request each MSG_BLOCK(2) we don't already store, receive the
             * block, cons_verify, and store_append -> realtime keep-up driven by
             * peer push (event-driven), not polling. */
            if(plen>=5){ unsigned n=pl[0];
                for(unsigned i=0;i<n && i<50;i++){
                    size_t off=1+i*36;
                    unsigned int type=pl[off]|pl[off+1]<<8|pl[off+2]<<16|pl[off+3]<<24;
                    if(type==2 && off+32<plen){
                        /* duplicate check via O(1) hash index */
                        long fh; int have = idx_get(ht_idx, pl+off+4, &fh)?1:0;
                        if(!have){
                            /* build real getdata payload with the hash */
                            static unsigned char gd[37]; gd[0]=1; gd[1]=2; gd[2]=0; gd[3]=0; gd[4]=0;
                            memcpy(gd+5, pl+off+4, 32);
                            p2p_write(fd,"getdata",7,gd,37);
                            char c2[12]; static unsigned char blk[8<<20]; unsigned bl=0;
                            int rr=p2p_read(fd,c2,blk,sizeof blk,&bl);
                            if(rr>0 && strncmp(c2,"block",5)==0){
                                static unsigned char scratch[2048];
                                if(cons_verify(blk,bl,scratch,64)==1){
                                    unsigned char hdr[32]; block_hash(hdr,blk);
                                    /* STO-5 (audit 2026-09-03): this is a forked
                                     * serve CHILD appending to the shared archive,
                                     * so it must use the locked appender like every
                                     * other live writer. store_append seeks to the
                                     * in-memory cur_file_pos and takes NO flock, so
                                     * two writers that both believe the tip is T
                                     * write the same file offset -- and if one block
                                     * is larger, its tail overruns the next frame and
                                     * that height's index record points at rubbish.
                                     * -2 means the block does not link to the current
                                     * tip, which here just means somebody else got
                                     * there first: not an error, nothing to log. */
                                    long ar = idxscan_append_locked(store_buf,hdr,blk,bl);
                                    if (ar >= 0) node_log_event(lfd, L_BLOCK, (unsigned)bl, 1, i);
                                }
                            }
                        }
                    }
                }
            }
        } else if(memcmp(cmd,"verack",6)==0){
            /* already handshaken; ignore */
        }
    }
    return served;
}

/* ============================================================================
 * OUTBOUND MULTIPLEXER (stays-current-while-serving).
 *
 * The serve loop above is inbound-only (fork-per-peer). This block adds the
 * persistent OUTBOUND legs the node needs to stay current on its own: N
 * long-lived connections to real seeds, multiplexed with the listening socket
 * in ONE poll() loop. On each rotation pass we run the now-hardened asm
 * node_sync (getheaders-from-stored-tip -> cons_verify -> store_append ->
 * advance locator) to pull any newly mined blocks, then maintain the hash
 * index and announce the new tip back to the peer (node_announce_tip, BIP130
 * honored by the peer's own negotiation). Inbound connections are still forked
 * off to node_serve_loop children so concurrent serving is unaffected.
 *
 * The outbound legs are NOT forked -- they are multiplexed inline in the one
 * parent loop, so the node simultaneously serves AND downloads. Each outbound
 * fd carries a short SO_RCVTIMEO so a node_sync pass returns promptly when the
 * peer is already at the chain tip (empty headers page) instead of blocking
 * the accept loop.
 * ========================================================================== */
/* ---- connection budget, matching Bitcoin Core's shape -------------------
 *   full-relay        8   ordinary outbound: tx + block relay, addr gossip
 *   block-relay-only  2   headers/blocks only (relay=0), never addr-gossiped
 *   feeler            1   short-lived liveness probe, ~every 2 minutes
 *   -------------------
 *   outbound         11, leaving MAX_CONNECTIONS-11 inbound slots.
 *
 * There was previously NO inbound limit at all: the accept loop forked a
 * child per connection with nothing bounding it, so an attacker could open
 * connections until the host ran out of processes or memory. */
/* These are HARD BOUNDS (array sizing). The live values come from g_cfg,
 * loaded from bitcoin.conf at boot and clamped to these -- see
 * daemon/node_config.c. An array cannot be sized from a runtime value, so the
 * ceiling stays compiled while the operator tunes underneath it. */
#define MAX_BLOCK_RELAY_ONLY       8         /* ceiling; g_cfg picks the live count */
#define CFG_INBOUND_LIMIT() \
    (g_cfg.max_connections - g_cfg.max_outbound - g_cfg.max_block_relay_only - g_cfg.max_feeler)

/* -shrinkdebugfile (2026-09-01): Core truncates a debug.log over 10 MB to
 * its last 200 KB at start-up. This node's own leveled log is g_logpath;
 * the stderr stream systemd appends is that unit's file, not ours. */
static void log_shrink(const char* path){
    struct stat sb;
    if (!path || !*path || !strcmp(path, "/dev/null") || stat(path, &sb) != 0 || !S_ISREG(sb.st_mode)) return;
    if (sb.st_size <= 10L * 1000 * 1000) return;
    FILE* f = fopen(path, "rb"); if (!f) return;
    static char tail[200000];
    fseek(f, -(long)sizeof tail, SEEK_END);
    size_t n = fread(tail, 1, sizeof tail, f); fclose(f);
    f = fopen(path, "wb"); if (!f) return;
    fwrite(tail, 1, n, f); fclose(f);
    fprintf(stderr, "[boot] shrinkdebugfile: %s was %ld bytes -- kept the last %zu\n", path, (long)sb.st_size, n);
}
/* -walletnotify (2026-09-01): run the command with %s = txid for every
 * transaction that concerns the wallet -- on mempool acceptance (txsub and
 * the relay legs) and again when it confirms (walletnotify_block). */
static long wn_varint(const unsigned char* p, long n, unsigned long long* v){
    if (n < 1) return 0;
    if (p[0] < 0xfd){ *v = p[0]; return 1; }
    if (p[0] == 0xfd){ if (n < 3) return 0; *v = p[1] | (p[2] << 8); return 3; }
    if (p[0] == 0xfe){ if (n < 5) return 0; *v = p[1] | (p[2]<<8) | ((unsigned long long)p[3]<<16) | ((unsigned long long)p[4]<<24); return 5; }
    if (n < 9) return 0;
    *v = 0; for (int i = 0; i < 8; i++) *v |= (unsigned long long)p[1+i] << (8*i); return 9;
}
/* serialized length of the tx at p (segwit-aware); 0 if malformed */
static long wn_tx_len(const unsigned char* p, long n){
    long q = 4; unsigned long long v; long k; int segwit = 0;
    if (q + 2 <= n && p[q] == 0x00 && p[q+1] == 0x01){ segwit = 1; q += 2; }
    if (!(k = wn_varint(p + q, n - q, &v))) return 0;
    q += k; unsigned long long nin = v;
    for (unsigned long long i = 0; i < nin; i++){
        q += 36;
        if (q > n) return 0;
        if (!(k = wn_varint(p + q, n - q, &v))) return 0;
        q += k + (long)v + 4;
        if (q > n) return 0;
    }
    if (!(k = wn_varint(p + q, n - q, &v))) return 0;
    q += k; unsigned long long nout = v;
    for (unsigned long long i = 0; i < nout; i++){
        q += 8;
        if (q > n) return 0;
        if (!(k = wn_varint(p + q, n - q, &v))) return 0;
        q += k + (long)v;
        if (q > n) return 0;
    }
    if (segwit) for (unsigned long long i = 0; i < nin; i++){
        if (!(k = wn_varint(p + q, n - q, &v))) return 0;
        q += k;
        for (unsigned long long j = 0; j < v; j++){ unsigned long long l;
            if (!(k = wn_varint(p + q, n - q, &l))) return 0;
            q += k + (long)l;
            if (q > n) return 0; }
    }
    q += 4;
    return q <= n ? q : 0;
}
static void walletnotify_tx(const unsigned char* tx, long len){
    if (!g_cfg.walletnotify[0] || !g_rpc_wallet.seed || len < 10) return;
    if (!rpc_wops_tx_touches_wallet(&g_rpc_wallet, tx, (unsigned long)len)) return;
    extern int tx_txid(unsigned char* out, const unsigned char* tx, unsigned long txlen, unsigned char* scratch, unsigned long scratchcap);
    unsigned char id[32]; unsigned char* scratch = malloc((size_t)len + 64); if (!scratch) return;
    tx_txid(id, tx, (unsigned long)len, scratch, (unsigned long)len + 64); free(scratch);
    char hx[65]; for (int b = 0; b < 32; b++) snprintf(hx + b*2, 3, "%02x", id[31-b]);
    notify_run(g_cfg.walletnotify, hx, "walletnotify");
}
static void walletnotify_block(const unsigned char* blk, long blen){
    if (blen < 81) return;
    unsigned long long ntx; long p = 80, k = wn_varint(blk + p, blen - p, &ntx);
    if (!k) return;
    p += k;
    for (unsigned long long i = 0; i < ntx && p < blen; i++){
        long tl = wn_tx_len(blk + p, blen - p);
        if (tl <= 0) return;
        walletnotify_tx(blk + p, tl);
        p += tl;
    }
}
static void txr_walletnotify_hook(const unsigned char* txid, const unsigned char* tx, unsigned long len){ (void)txid; walletnotify_tx(tx, (long)len); }
/* BIP324 v2 transport. Off means the node behaves exactly as it did before
 * this existed: p2p_read/p2p_write never register an fd, so their dispatch
 * falls straight through to v1. */
#define CFG_V2TRANSPORT() (g_cfg.v2transport)
/* Core -persistmempool: reload mempool.dat at boot, write it at shutdown. */
#define CFG_PERSISTMEMPOOL() (g_cfg.persistmempool)
/* Core -reindex-chainstate: rebuild the UTXO set from the archive. One-shot. */
#define CFG_REINDEX_CHAINSTATE() (g_cfg.reindex_chainstate)
/* Array capacity for outbound legs. The TARGET is g_cfg.max_outbound
 * (bitcoin.conf `bmc.maxoutbound`, Core's 8 full-relay by default); this is
 * only the ceiling those arrays can hold, and must be >= the knob's clamp.
 *
 * Until 2026-08-23 this was 8 AND the dial loops carried a literal 8 beside
 * it, so g_cfg.max_outbound -- which has existed and been parseable all along
 * -- reached nothing except the inbound budget calculation. Setting it did
 * nothing. Two numbers for one concept, in four places. */
#define MUX_MAX_OUT 64
/* The live target, clamped to what the arrays can hold. */
#define MUX_WANT_OUT() ((int)(g_cfg.max_outbound > MUX_MAX_OUT ? MUX_MAX_OUT : \
                              (g_cfg.max_outbound < 1 ? 1 : g_cfg.max_outbound)))
static int   mux_out_fd[MUX_MAX_OUT];       /* persistent outbound seed fds  */
/* per-leg BIP155 verdict from the handshake: 1 = the peer sent sendaddrv2,
 * so it gets addrv2-encoded self-announcements (daemon/addr_self.c) */
static unsigned char mux_out_wants_v2[MUX_MAX_OUT];
static unsigned char mux_out_kind[MUX_MAX_OUT];         /* CC-4: LEG_FULL / LEG_BLOCK_ONLY */
static void bo_forget(const char* host);                /* the block-only registry, below (2026-10-01) */
static unsigned char mux_out_cmpct[MUX_MAX_OUT];        /* CC-2: the peer sent sendcmpct on this leg */
/* 2026-09-10, Core's shape at the tip: a block announced on the leg since its
 * last pass (inv, or a pushed `headers`: we send sendheaders), and whether the
 * leg is one of the three high-bandwidth compact-block sources */
static unsigned char mux_out_announced[MUX_MAX_OUT];
static unsigned char mux_out_announced_hash[MUX_MAX_OUT][32];   /* the last block announced on the leg that we did not have */
static unsigned char mux_out_hb[MUX_MAX_OUT];
static long long     mux_out_hb_since[MUX_MAX_OUT];
/* Core sends getheaders only with cause (a new peer, a header that does not
 * connect); a synced node is told of blocks. Ours sent one per leg per
 * rotation. A leg now gets a pass when a block was announced on it, else at
 * most every LEG_PASS_EVERY_MS as the safety net (inventory row 1). */
static long long     mux_out_lastpass_ms[MUX_MAX_OUT];
#define LEG_PASS_EVERY_MS 30000LL
extern void* g_cmpct_hook_cmpct;                        /* bitcoind.asm: non-NULL once the receive side is installed */
extern long  g_peer_sendcmpct;                          /* bitcoind.asm: set by the sync drains when the peer sends sendcmpct */
extern void* g_sync_mp;                                 /* bitcoind.asm: the mempool node_sync_multi reconstructs from */
static void* txsub_pool(void);                           /* defined with the tx-submit worker below */
static int   txsub_worker_ready(void);
/* each leg's BMC_NET_*, derived from its host string. We announce ONE
 * address -- this node's clearnet IPv4 -- and telling an onion or i2p peer
 * that address links the two, which is exactly what running over those
 * networks is meant to prevent. Core's GetLocal has the same guard.
 * (2026-08-28 pre-deploy review.) */
static unsigned char mux_out_net[MUX_MAX_OUT];
static unsigned char mux_out_loc[MUX_MAX_OUT][32];  /* per-peer locator (tip) */
static char  mux_out_host[MUX_MAX_OUT][128]   /* "host:port" of a v3 onion is 67 bytes; 64 truncated it and broke the top-up dedupe (2026-09-01) */;
static int   g_in_dial_helper = 0;          /* set in a dial-helper child: no book writes, no shared-status writes */
static int   mux_n_out = 0;
extern void txrelay_leg_reset(int fd);   /* a (re)dialled leg starts its own announce timer */
static int   mux_out_peer[MUX_MAX_OUT];     /* index into the peer pool (for re-dial rotation) */
static int   g_reorg_ok = 0;                /* the worker opened chainwork: the reorg module is usable (2026-09-09) */
static void  dl_after_gate_rewind(long back);   /* defined with the choke-point state below */
static long long mux_out_nextretry[MUX_MAX_OUT];
/* consecutive failed sync passes per leg; surfaced in the heartbeat as
 * sync_failing=N and used to drop a leg that will not answer (see
 * do_outbound_sync). */
static int g_sync_fail_streak[MUX_MAX_OUT]; /* consecutive failing sync passes of the leg in the slot (reset per peer) */
static long long mux_out_since[MUX_MAX_OUT];      /* 2026-09-09: when the leg in the slot connected (epoch s) */
/* 2026-09-09: one request per block across the legs (daemon/inflight.h); the
 * sync loop asks g_block_fetch_hook before every getdata */
#include "inflight.h"
/* 2026-11-07: the tip has stopped while the legs announce blocks (daemon/tip_watch.h) */
#include "tip_watch.h"
static tipw_t g_tipw;
/* 2026-11-07: the table is a MAP_SHARED mapping from the worker's setup on
 * (inflight_shared), so the claims a pass helper takes and the blocks it
 * stores reach the worker and every sibling pass; before then each helper
 * claimed into its own copy-on-write copy and no sibling ever saw it
 * (daemon/inflight.h). g_inflight names whichever table is current: the
 * private one until the mapping exists (tests, a failed mmap). */
static inflight_t g_inflight_own, *g_inflight_p = &g_inflight_own;
#define g_inflight (*g_inflight_p)
static int g_sync_leg = -1;
extern void* g_block_fetch_hook;
static void leg_note_best_known(int k, long h);   /* getpeerinfo's synced_headers; defined with the leg hooks */
static long block_fetch_gate(const unsigned char* hash){
    long h;
    if(ht_idx && idx_get(ht_idx, hash, &h)) {                                   /* already stored (a sibling leg landed it): nothing to fetch -- */
        leg_note_best_known(g_sync_leg, h);                                     /* but this peer's headers named it: it has the block (2026-09-25) */
        g_inflight.refused++; return 0; }
    return inflight_claim(&g_inflight, hash, g_sync_leg, (long long)time(NULL));
}
/* 2026-09-09: we ping every leg, as Core does (2 min), and a leg that has not
 * answered in 20 min is closed. Until now a dead peer was found only when a
 * pass failed, and we had no ping time to offer an inbound-full node's
 * eviction protection. */
static long long dh_now_ms(void);   /* defined with the dial helper below */
#define LEG_PING_EVERY_S 120L
#define LEG_PING_TIMEOUT_S 1200L
static long long mux_out_ping_sent[MUX_MAX_OUT], mux_out_pong_at[MUX_MAX_OUT]; static unsigned long long mux_out_ping_nonce[MUX_MAX_OUT]; static long mux_out_ping_ms[MUX_MAX_OUT];
static long long mux_out_ping_sent_ms[MUX_MAX_OUT];
static int leg_ping_due(long long now, long long sent){ return sent == 0 || now - sent >= LEG_PING_EVERY_S; }
static int leg_ping_timed_out(long long now, long long sent, long long pong_at){ return sent != 0 && pong_at < sent && now - sent >= LEG_PING_TIMEOUT_S; }
static unsigned char mux_out_good[MUX_MAX_OUT];   /* it lived DM_GOOD_S: its address's failure streak was cleared */
extern int sync_fail_code;                        /* bitcoind.asm: where the last node_sync_multi pass failed */
/* a new peer in the slot: its own clock, its own streak. Before 2026-09-09 the
 * streak was never reset when the slot changed hands, so a fresh leg whose
 * first pass failed was closed on the spot -- silently -- as the third
 * strike of two predecessors (production, 16:30-16:42Z: eight legs closed by
 * us within 50-160 s, none logged). */
static unsigned char g_pass_last_empty[MUX_MAX_OUT];   /* the leg's last pass report stored nothing (the reorg probe's trigger, 2026-09-10) */
static int dl_announce_allowed(unsigned long tip_time, long long now, long maxtipage);   /* defined with the new-block choke point */
/* leg_note_installed's recency test -- Core asks every new peer for headers
 * when its best header is under a day old. Not dl_tip_is_ibd: that reads the
 * tip block through the worker's store handle and fails CLOSED, and the
 * handle lags a block a pass child appended moments before -- exactly when
 * the rotation installs legs (signet 2026-09-25: boot legs installed at
 * 08:05:41 saw ibd=0, the two background legs 3 s later, after a pass
 * stored 323,615, saw ibd=1 and were never asked). So: a block or two back
 * answers the same question to within a block interval; node_serve_block
 * (what the pass report itself reads fresh blocks with) when store_read_at
 * fails; and the last tip time read, when every read fails -- the window
 * is a day, a time from minutes ago decides it the same way. */
static int leg_tip_recent(void){
    static unsigned char hb[8u<<20]; static unsigned long last_t = 0;
    long tip = *(int*)(store_buf+24);
    for(long h = tip; h >= 0 && h > tip - 6; h--){
        if(store_read_at(store_buf, (unsigned long)h, hb, (long)sizeof hb) < 80 &&
           node_serve_block(store_buf, h, hb, (long)sizeof hb) < 80) continue;
        last_t = (unsigned long)hb[68] | ((unsigned long)hb[69]<<8) | ((unsigned long)hb[70]<<16) | ((unsigned long)hb[71]<<24);
        break;
    }
    return last_t && dl_announce_allowed(last_t, (long long)time(NULL), g_cfg.maxtipage > 0 ? g_cfg.maxtipage : 86400);
}
/* Core: index.nHeight >= m_stop_at_height, and 0 means "no stop". Measured on
 * v31.1 (2026-10-01): a node restarted with its tip already past the height
 * shuts down at startup, before the next block -- so no "has the tip moved"
 * guard. The parent seeds tip_height from the persisted applied height at
 * boot (-1 on a fresh datadir), so the first read is the real tip. */
static int stopatheight_reached(long long tip, long stop){ return stop > 0 && tip >= 0 && tip >= stop; }
static void leg_note_installed(int i){
    mux_out_since[i] = (long long)time(NULL); mux_out_good[i] = 0; g_sync_fail_streak[i] = 0; mux_out_ping_sent[i] = 0; mux_out_pong_at[i] = 0; mux_out_ping_ms[i] = -1;
    mux_out_announced[i] = 0; mux_out_hb[i] = 0; mux_out_hb_since[i] = 0; mux_out_lastpass_ms[i] = 0; g_pass_last_empty[i] = 0;
    memset(mux_out_announced_hash[i], 0, 32);   /* the previous peer's announcement is not this one's best-known block */
    /* 2026-09-10: Core sends sendheaders after verack so peers PUSH new
     * headers instead of announcing by inv; the sweep acts on either. Only
     * with the receive side installed, like sendcmpct: the sync harnesses'
     * fake peers depend on the bare stream. */
    if(mux_out_fd[i] >= 0 && g_cmpct_hook_cmpct){
        p2p_write(mux_out_fd[i], "sendheaders", 11, 0, 0);
        /* 2026-09-25, Core's initial getheaders (net_processing SendMessages,
         * fSyncStarted): with a recent tip every new peer is asked for
         * headers from the block BELOW our best -- "so that we get at least
         * one header back" -- and a synced peer answers with our tip.
         * Without it a leg that announced nothing read synced_headers -1 for
         * as long as it stayed quiet (mainnet: 20 min, 2cb7a418). The reply
         * lands in the sweep (leg_on_headers) or in a pass that reads it
         * first (block_fetch_gate); both record the peer's best-known
         * block. In IBD Core does not ask every peer, and neither do we. */
        if(leg_tip_recent()){
            unsigned char loc[REORG_LOCATOR_MAX*32]; long n = locator_build(store_buf, loc);
            if(n >= 2){
                static unsigned char gh[5 + REORG_LOCATOR_MAX*32 + 32 + 16]; unsigned char stop[32] = {0};
                long plen = p2p_getheaders(gh, loc + 32, (int)(n - 1), stop);   /* the locator minus the tip: it starts at pprev */
                if(plen > 0) p2p_write(mux_out_fd[i], "getheaders", 10, gh, (unsigned)plen);
            }
        }
    }
}
static long long leg_age_s(int i){ return mux_out_since[i] ? (long long)time(NULL) - mux_out_since[i] : -1; }
static int legs_live(void){ int n = 0; for(int k = 0; k < mux_n_out; k++) if(mux_out_fd[k] >= 0) n++; return n; }
/* every deliberate close of a leg says so: "closed ours/<reason>", never a
 * later "connection dropped" that reads as the peer's doing (a socket we
 * shutdown() ourselves presents POLLIN|POLLERR|POLLHUP to our own poll) */
/* 2026-09-09 (second leg batch, from the first hour of labels on production):
 * a leg's socket keeps the 300 ms read timeout of its dial, so the sync
 * drains' tick counts -- 8 for headers, 20 for a block, designed as 3 s
 * ticks (24 s / 60 s) -- gave a peer 2.4 s to answer getheaders; seven
 * legs in twenty minutes were closed as "no headers" (where=3 in 2.4s).
 * After the handshake the socket ticks at 3 s. */
#define LEG_READ_TICK_S 3
static void leg_settle_socket(int fd){ struct timeval tv = { LEG_READ_TICK_S, 0 }; setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv); }
#ifndef POLLRDHUP
#define POLLRDHUP 0x2000
#endif
/* Has the peer hung up? A half-close (FIN, the common Core disconnect)
 * raises POLLRDHUP, not POLLHUP: eight legs in twenty minutes sat dead for
 * three rotations after the peer's FIN, each pass failing at once with
 * where=4 (EOF), until the streak retired them as "ours". */
static int leg_peer_hung_up(int fd, short* revents_out){
    struct pollfd pf = { fd, POLLIN | POLLRDHUP, 0 };
    int r = poll(&pf, 1, 0);
    if(revents_out) *revents_out = pf.revents;
    return r > 0 && (pf.revents & (POLLHUP | POLLERR | POLLNVAL | POLLRDHUP)) ? 1 : 0;
}
