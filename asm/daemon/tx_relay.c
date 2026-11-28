/* daemon/tx_relay.c -- receive-side transaction relay on the worker's
 * outbound legs.
 *
 * WHY: the daemon advertised relay=1 in its version message, so peers have
 * been announcing transactions to us on all eight full-relay legs the whole
 * time -- and node_sync_multi's drains read those invs off the socket and
 * threw them away unexamined. The production mempool had therefore never
 * held a single P2P transaction: getrawmempool answered from an empty pool,
 * estimatesmartfee's accepted-feerate EMA never fed, getblocktemplate built
 * empty templates. This module is the missing receive half: between sync
 * passes it drains a leg's buffered messages, requests announced
 * transactions, and feeds the replies through the same tx_accept_validate
 * (full signature + policy validation) the inbound serve path uses.
 *
 * MSG_WITNESS_TX, not MSG_TX: requesting type 1 hands back the WITNESS-
 * STRIPPED serialization -- the exact bug shape that silently stripped the
 * whole segwit-era block archive (incident #10) -- and a stripped segwit
 * transaction fails signature validation, so every segwit tx would be
 * fetched, rejected, and re-fetched forever. Peers that did not negotiate
 * BIP339 announce with type 1, and the REQUEST flags the witness bit, exactly
 * as the block fetch asks for MSG_WITNESS_BLOCK; a peer that negotiated
 * wtxidrelay announces MSG_WTX and is asked with MSG_WTX (2026-10-03: we send
 * wtxidrelay again, and announce to such a peer by wtxid -- txrelay_announce,
 * txann.c's map -- because Core drops MSG_TX invs from it).
 *
 * WHAT THIS DOES NOT DO, deliberately, stated rather than implied:
 *   - block-type inv entries are ignored here exactly as the sync drains
 *     ignore them today -- block keep-up is headers-driven per rotation.
 *
 * MEM-22 (audit 2026-09-03): this list used to open with two more items --
 * "no re-announcement of accepted transactions" and "no BIP339 wtxidrelay
 * negotiation" -- and BOTH were implemented, one of them in this very file:
 *
 *   - re-announcement is txrelay_announce (:562), called once per worker
 *     rotation from daemon/main.c:5837;
 *   - wtxidrelay IS negotiated -- bitcoind.asm:370 sends it after version and
 *     before verack on outbound, bitcoin_serve.asm:433 accepts it inbound --
 *     and TXR_MSG_WTX (:91) is handled on both the request and serve paths.
 *
 * A "what this does not do" list is the most load-bearing kind of comment in
 * this tree, because it is what a reader trusts INSTEAD of reading the code.
 * These two had been false since the features landed.
 *
 * A getdata's replies may not all arrive within this pass's budget; the
 * remainder are read -- and discarded -- by the next sync pass's drain.
 * That is an accepted loss: the txid stays out of the request ring's most
 * recent window only briefly, and mempool traffic re-announces from other
 * legs continuously. The ring is a bounded FIFO, so nothing is remembered
 * forever and a dropped tx becomes requestable again as the window rolls.
 */
#include <string.h>
#include <stdio.h>
#include "log_ts.h"
#include "../rpc_node.h"   /* the orphan mirror lives in the shared status block */   /* timestamped fprintf(stderr), like every other daemon line */
#include <stdlib.h>
#include <poll.h>
#include <time.h>
#include <fcntl.h>     /* /dev/urandom seed for the per-leg announce timer */
#include <unistd.h>

typedef unsigned char u8;
typedef unsigned int u32;

extern int  p2p_read(int fd, char cmd_out[12], void* payload, unsigned cap, unsigned* plen);
extern long p2p_write(int fd, const char* cmd, unsigned cmdlen, const void* pl, unsigned plen);
extern const u8* mpool_get(void* mp, const u8* txid, unsigned long* len_out);
extern long tx_accept_validate(void* mp, const u8 txid[32], const u8* tx, unsigned long len);
extern long tx_accept_validate_p2p(void* mp, const u8 txid[32], const u8* tx,
                                   unsigned long len);
extern int  tx_txid(u8 out[32], const u8* tx, unsigned long txlen, u8* scratch, unsigned long scratchcap);
/* -walletnotify hook (2026-09-01): main.c installs it; NULL = nothing */
void (*txr_on_accept)(const u8* txid, const u8* tx, unsigned long len) = 0;
/* -blocksonly (daemon/relay_policy.c); weak so the relay test binaries that
 * do not link the policy module keep building (then: never blocksonly) */
extern int rp_blocksonly(void) __attribute__((weak));
static int txr_blocksonly(void){ return rp_blocksonly ? rp_blocksonly() : 0; }
/* package validation, shared verbatim with the submitpackage RPC path so a
 * package that arrives over the wire and one that arrives over RPC are held
 * to exactly the same rules */
extern int  mpol_package_well_formed(const u8* const* txs, const unsigned long* lens,
                                     int n, u8* txids, unsigned long long* vsz,
                                     const char** why);
extern void mpol_package_fee_context(unsigned long long fee, unsigned long long vsize);
extern void mpol_package_context(const u8* const* txs, const unsigned long* lens,
                                 const u8* txids, int n);
extern void txacc_package_overlay(const u8* const* txs, const unsigned long* lens,
                                  const u8* txids, int n);
extern long tx_accept_test_reason(void* mp, const u8* txid, const u8* tx, unsigned long len,
                                  char* reason, unsigned long rcap, unsigned long long* fee,
                                  unsigned long long* vsize_out);
extern int  txacc_fee_reconsiderable(const char* reason);
extern int  txacc_package_floor_check(unsigned long long fee, unsigned long long vsize, char* why, unsigned long wcap);
extern int  txacc_package_rbf_check(const u8* const* txs, const unsigned long* lens, const u8* txids, int n,
                                    unsigned long long pkg_fee, unsigned long long pkg_vsize,
                                    unsigned long long parent_fee, unsigned long long parent_vsize,
                                    char* why, unsigned long wcap);
extern void mpol_package_rbf_context(int on);

extern long strip_witness(const unsigned char* tx, long long txlen,
                          unsigned char* out, long cap);   /* MEM-24 */
/* MEM-24: a stripped tx is never larger than the witness form it came
 * from, so the mempool's own per-tx cap bounds this. */
#define TXR_MAX_TX_BYTES (400*1000)
#define TXR_MSG_TX          1u
#define TXR_MSG_WITNESS_TX  0x40000001u
#define TXR_MSG_WTX         5u          /* BIP339: wtxid-based tx inv/getdata */
#define TXR_MAX_REQ         32          /* getdata entries per pass */
#define TXR_MAX_MSGS        64          /* messages per pass -- a leg cannot monopolise the rotation */
#define TXR_PAYLOAD_CAP     ((4u << 20) + (64u << 10))  /* > max consensus tx size; and since 2026-09-10 a pushed blocktxn or block (up to 4 MB) */

/* Recently-requested ring: 8-byte txid prefixes, FIFO. A false positive
 * (prefix collision) skips one fetch of one tx on one pass -- it will be
 * re-announced. Deliberately NOT a permanent set: entries age out by
 * wrap-around, so a tx whose reply was lost becomes requestable again. */
#define TXR_RING 4096
#define TXR_REQ_TTL_MS 60000            /* Core's GETDATA_TX_INTERVAL: a request is forgotten after 60 s */
static u8  txr_ring[TXR_RING][8];
static long long txr_ring_t[TXR_RING];
static unsigned txr_ring_w;

/* ---- MEM-9 (audit 2026-09-03): index both hot tables ----------------------
 *
 * txr_ring_has scanned all TXR_RING (4,096) entries and txr_want_find all
 * TXR_WANT_MAX (4,096), and BOTH ran for every entry of every inv -- up to
 * ~58,000 in a 2 MB message -- BEFORE the `want < TXR_MAX_REQ` cap could
 * take effect, because an entry that is already known or already requested
 * `continue`s without counting. That is on the order of 10^8 byte-compares
 * per message; TXR_MAX_MSGS allows 64 per pass, and the drain runs in the
 * single-threaded download worker between block-sync passes, so tip-following
 * stalled for minutes. A peer needs no privilege to send it: any leg we dial,
 * or anyone who gets us to dial them.
 *
 * Both tables get a chained hash index keyed on the first 8 bytes of the
 * hash. Chaining rather than open addressing because both tables DELETE --
 * the ring overwrites slots on wrap, the want table evicts the oldest slot
 * and txr_want_clear removes by hash -- and tombstones in an open-addressed
 * table of this size degrade into the linear scan they replace. Chains are
 * short: 4,096 entries over 8,192 buckets.
 *
 * The index is a pure accelerator. Every mutation goes through the helpers
 * below, and the tables themselves keep their exact previous contents and
 * eviction behaviour, so nothing about WHICH entry is evicted changes. */
#define TXR_HBUCKETS 8192u
static int txr_ring_head[TXR_HBUCKETS];
static int txr_ring_next[TXR_RING];
static int txr_hash_ready;
static unsigned txr_h8(const u8* p){
    /* FNV-1a over 8 bytes, the model bitcoin_mempool.asm already uses. */
    unsigned h = 2166136261u;
    for (int i = 0; i < 8; i++){ h ^= p[i]; h *= 16777619u; }
    return h & (TXR_HBUCKETS - 1u);
}
static void txr_hash_init(void){
    if (txr_hash_ready) return;
    for (unsigned i = 0; i < TXR_HBUCKETS; i++) txr_ring_head[i] = -1;
    for (unsigned i = 0; i < TXR_RING; i++) txr_ring_next[i] = -1;
    txr_hash_ready = 1;
}
static void txr_ring_unlink(unsigned slot){
    unsigned b = txr_h8(txr_ring[slot]);
    int* pp = &txr_ring_head[b];
    unsigned guard = 0;
    while (*pp >= 0 && guard++ < TXR_RING){
        if ((unsigned)*pp == slot){ *pp = txr_ring_next[slot]; txr_ring_next[slot] = -1; return; }
        pp = &txr_ring_next[*pp];
    }
}
static void txr_ring_link(unsigned slot){
    unsigned b = txr_h8(txr_ring[slot]);
    txr_ring_next[slot] = txr_ring_head[b];
    txr_ring_head[b] = (int)slot;
}
static long long txr_req_ttl_ms = TXR_REQ_TTL_MS;
static long txr_req_refetch;            /* announcements re-requested because the earlier request timed out */
static long long txr_now_ms(void);
/* "Did we request this recently?" -- recently meaning within the request
 * TTL. Without the TTL a getdata whose reply never came (the leg dropped and
 * re-dialed, the peer ignored it) blocked every later announcement of that
 * tx until 4,096 other requests aged the entry out (~14 minutes at 5 tx/s),
 * and every child announced meanwhile died as an orphan. Core forgets a
 * request after 60 s and asks the next announcer. */
/* Every chain walk is bounded by the table size.
 *
 * A chain can only be corrupted by a link without a matching unlink, which
 * this file never does -- but the bound is not there for this file's own
 * correctness. A self-link makes next[slot] == slot and the walk never
 * terminates: an INFINITE LOOP in the download worker, reached from data a
 * peer sends. Discovered by the negative control for this fix, which hung
 * instead of reporting a mismatch. A bound turns the worst case of a future
 * mistake back into the linear scan this index replaced -- slow, which is
 * survivable, rather than wedged, which is not. */
static int txr_ring_lookup(const u8* txid, int count_refetch){
    txr_hash_init();
    unsigned guard = 0;
    for (int i = txr_ring_head[txr_h8(txid)]; i >= 0 && guard < TXR_RING; i = txr_ring_next[i], guard++)
        if (!memcmp(txr_ring[i], txid, 8)){
            if (txr_now_ms() - txr_ring_t[i] < txr_req_ttl_ms) return 1;
            if (count_refetch) txr_req_refetch++;
            return 0;                                   /* timed out: ask again */
        }
    return 0;
}
static int txr_ring_has(const u8* txid){ return txr_ring_lookup(txid, 1); }
static void txr_ring_add(const u8* txid){
    txr_hash_init();
    unsigned slot = txr_ring_w % TXR_RING;
    /* MEM-9: the slot being overwritten still carries the previous key's
     * index entry. Unlink before the memcpy or the chain keeps pointing at a
     * slot whose bytes no longer match, and txr_ring_has starts missing
     * entries that are genuinely present -- which would re-request every
     * transaction and be far worse than the scan this replaces. */
    txr_ring_unlink(slot);
    memcpy(txr_ring[slot], txid, 8);
    txr_ring_t[slot] = txr_now_ms();
    txr_ring_link(slot);
    txr_ring_w++;
}
void txrelay_test_set_req_ttl_ms(long long ms){ txr_req_ttl_ms = ms; }   /* tests shrink the 60 s */

/* A `notfound` for something we asked for: forget that we asked, so the
 * next announcement (or the next orphan wanting it as a parent) requests it
 * again. Core does the same by dropping the in-flight entry. Without this,
 * an orphan whose parent was too fresh for the peer to serve (Core will not
 * hand out a tx it has not announced to us unless it is 2 minutes old) could
 * never be resolved: the ring suppressed every later fetch and the child
 * expired -- production 2026-08-31: 6,324 parked, 538 resolved, 5,530 dropped
 * in one hour AFTER the fee-floor fix. */
static void txr_ring_del(const u8* txid){
    txr_hash_init();
    unsigned guard = 0;
    for (int i = txr_ring_head[txr_h8(txid)]; i >= 0 && guard < TXR_RING; guard++){
        int nxt = txr_ring_next[i];
        if (!memcmp(txr_ring[i], txid, 8)){
            txr_ring_unlink((unsigned)i);
            memset(txr_ring[i], 0xff, 8);   /* never a real prefix in practice */
            txr_ring_link((unsigned)i);     /* the 0xff key still occupies the slot */
        }
        i = nxt;
    }
}
static long txr_notfound_seen;              /* counter for the stats line */

/* ---- per-peer notfound memory ---------------------------------------------
 * A notfound is this peer saying it cannot serve THAT transaction. The
 * failover asks someone else immediately (below), but once the want entry
 * is gone nothing remembered the refusal: the next announcement -- or the
 * next parked orphan naming it as a parent -- happily asked the same peer
 * again, burning a 5 s retry round on an answer already given. Remember
 * (peer, tx) pairs for ten minutes; the picker and the parent fetch skip
 * them. Keyed by fd + 8-byte prefix like the request ring; an fd reused by
 * a NEW peer inside the window costs at worst one skipped candidate. */
#define TXR_NF_MAX    512
#define TXR_NF_TTL_MS 600000
static struct { int fd; u8 h8[8]; long long t; } txr_nf_mem[TXR_NF_MAX];
static unsigned txr_nf_w;
static long long txr_nf_ttl_ms = TXR_NF_TTL_MS;
static void txr_nf_note(int fd, const u8* h){
    txr_nf_mem[txr_nf_w % TXR_NF_MAX].fd = fd;
    memcpy(txr_nf_mem[txr_nf_w % TXR_NF_MAX].h8, h, 8);
    txr_nf_mem[txr_nf_w % TXR_NF_MAX].t = txr_now_ms();
    txr_nf_w++;
}
static int txr_nf_has(int fd, const u8* h){
    for (int i = 0; i < TXR_NF_MAX; i++)
        if (txr_nf_mem[i].fd == fd && !memcmp(txr_nf_mem[i].h8, h, 8) &&
            txr_now_ms() - txr_nf_mem[i].t < txr_nf_ttl_ms) return 1;
    return 0;
}
void txrelay_test_set_nf_ttl_ms(long long ms){ txr_nf_ttl_ms = ms; }

/* ---- reconsiderable set (Core's m_lazy_recent_rejects_reconsiderable) ----
 * A transaction rejected ONLY because it did not clear a fee floor is the
 * one reject a CPFP child can overturn, so it must not be treated like any
 * other reject. Core keeps those identifiers in a filter SEPARATE from its
 * ordinary recent-rejects filter for exactly one reason: AlreadyHaveTx must
 * answer "no" for them, so that when a child turns up later the parent can
 * be requested AGAIN and the pair resubmitted as a package.
 *
 * Our request ring is the analogue of that already-have check, and it would
 * otherwise suppress precisely the re-fetch 1p1c depends on. So membership
 * here buys a bounded number of ring bypasses -- bounded, because an
 * unbounded one is a re-fetch loop with a peer that keeps sending a tx we
 * keep rejecting. Entries expire on the same 120 s clock as the orphan pool
 * they pair with; nothing is remembered longer than the child that might
 * rescue it. */
static long long txr_now_ms(void);      /* defined with the orphan pool below */

#define TXR_RECON_MAX      64
#define TXR_RECON_TTL_MS   120000
#define TXR_RECON_REFETCH  2            /* ring bypasses granted per entry */
typedef struct { u8 txid[32], wtxid[32]; int used; int refetch; long long t_ms, gen; } txr_recon_t;
static txr_recon_t txr_recon[TXR_RECON_MAX];
static long txr_recon_n, txr_1p1c_ok, txr_1p1c_fail;   /* counters for the caller's log */
/* the shared recent-rejects filter's block generation: Core resets both
 * reject filters on every tip change, and so does this set's "do not
 * validate it alone again" (MPL-2) */
extern long long serve_rejects_generation(void) __attribute__((weak));
static long long txr_block_gen(void){ return serve_rejects_generation ? serve_rejects_generation() : 0; }

static void txr_recon_add(const u8 txid[32], const u8 wtxid[32]){
    long long now = txr_now_ms();
    int oldest = 0;
    for (int i = 0; i < TXR_RECON_MAX; i++){
        if (txr_recon[i].used && !memcmp(txr_recon[i].txid, txid, 32)){
            memcpy(txr_recon[i].wtxid, wtxid, 32); txr_recon[i].gen = txr_block_gen();
            txr_recon[i].t_ms = now; txr_recon[i].refetch = TXR_RECON_REFETCH; return; }
        if (!txr_recon[i].used){ oldest = i; goto place; }
        if (txr_recon[i].t_ms < txr_recon[oldest].t_ms) oldest = i;
    }
place:
    memcpy(txr_recon[oldest].txid, txid, 32);
    memcpy(txr_recon[oldest].wtxid, wtxid, 32);
    txr_recon[oldest].used = 1;
    txr_recon[oldest].refetch = TXR_RECON_REFETCH;
    txr_recon[oldest].t_ms = now;
    txr_recon[oldest].gen = txr_block_gen();
    txr_recon_n++;
}
/* MPL-2: this exact transaction (by wtxid) failed on fee alone since the
 * last block -- Core's m_lazy_recent_rejects_reconsiderable: it is not
 * validated by itself again, only offered with a child as a package */
static int txr_recon_holds(const u8 wtxid[32]){
    long long now = txr_now_ms(), gen = txr_block_gen();
    for (int i = 0; i < TXR_RECON_MAX; i++)
        if (txr_recon[i].used && !memcmp(txr_recon[i].wtxid, wtxid, 32))
            return now - txr_recon[i].t_ms <= TXR_RECON_TTL_MS && txr_recon[i].gen == gen;
    return 0;
}

/* is this txid a fee-only reject worth re-fetching? consumes one bypass */
static int txr_recon_allow_refetch(const u8 txid[32]){
    long long now = txr_now_ms();
    for (int i = 0; i < TXR_RECON_MAX; i++){
        if (!txr_recon[i].used || memcmp(txr_recon[i].txid, txid, 32)) continue;
        if (now - txr_recon[i].t_ms > TXR_RECON_TTL_MS){ txr_recon[i].used = 0; return 0; }
        if (txr_recon[i].refetch <= 0) return 0;
        txr_recon[i].refetch--;
        return 1;
    }
    return 0;
}

static void txr_recon_expire(void){
    long long now = txr_now_ms();
    for (int i = 0; i < TXR_RECON_MAX; i++)
        if (txr_recon[i].used && now - txr_recon[i].t_ms > TXR_RECON_TTL_MS)
            txr_recon[i].used = 0;
}

/* ---- orphan pool ---------------------------------------------------------
 * Out-of-order relay is ordinary: a child is announced moments after (or
 * alongside) its parent, and whichever fetch completes first can arrive
 * with its parent still in flight -- Core parks these in its orphanage and
 * resolves them when the parent lands; without one, every such child is a
 * "missing-inputs" reject and a re-fetch cycle. This pool is deliberately
 * small and disposable: bounded count and bytes, evicted from the peer using
 * the most (MPL-5, below), 5-minute expiry -- an orphan that cannot be
 * resolved quickly will be re-announced
 * by the network anyway. Parents are requested immediately on the same leg
 * (MSG_WITNESS_TX, same reasoning as every other fetch here). On every
 * accepted transaction the pool is re-swept, so multi-level chains resolve
 * in cascade. */
/* Sized against Core v31's orphanage reservations: 404,000 weight units per
 * peer (~101 kvB) and a 3,000-announcement latency score per peer -- with 8
 * outbound legs that is ~800 kvB / 24k announcements. 256 slots / 2 MB pinned
 * at capacity after every restart (production 2026-08-31: 1,198 of 1,209
 * drops were evictions once nothing expired by TTL any more). */
#define TXR_ORPHAN_MAX       2048
#define TXR_ORPHAN_BYTES     (8u << 20)
#define TXR_ORPHAN_TTL_MS    300000    /* 5 min: deep chains resolve slower than 2 min; 2048 slots absorb the residency */
typedef struct {
    u8* buf; u32 len;
    u8 txid[32], wtxid[32];
    /* MPL-7 (audit 2026-10-23): EVERY distinct parent, as Core's
     * GetUniqueParents, sorted for lookup. This kept the first 8 -- and the
     * parser stepped over each scriptSig one byte short, so in fact only the
     * first parent was recorded right -- and a child was never retried when
     * a parent it had not recorded arrived. */
    u8 (*parent)[32]; u32 nparent;
    int peer;                  /* MPL-5: who sent it (txr_peer_key) */
    long long t_ms;
} txr_orphan_t;
static txr_orphan_t txr_orph[TXR_ORPHAN_MAX];

/* MPL-5: one key per peer. An outbound leg is its fd; a transaction handed
 * over by an inbound serve child is keyed by that child's announce slot, in a
 * range no fd can take. */
static int txr_peer_key(int fd, int src_slot){ return fd >= 0 ? fd : -2 - src_slot; }

/* ---- orphan mirror for getorphantxs --------------------------------------
 * This pool is process-local to the download worker and is touched from one
 * thread (txrelay_poll_leg is driven sequentially per leg), so publishing a
 * snapshot needs no lock. Only republish when something actually changed --
 * a generation counter, not a timer, so the RPC never shows a stale pool and
 * the copy does not run on every poll for nothing. */
static void*         txr_status;
static unsigned long txr_orph_gen, txr_orph_gen_pub = (unsigned long)-1;
void txrelay_set_status(void* st){ txr_status = st; }
void txrelay_publish_orphans(void){
    if (!txr_status || txr_orph_gen == txr_orph_gen_pub) return;
    node_status_t* ns = (node_status_t*)txr_status;
    int n = 0;
    for (int i = 0; i < TXR_ORPHAN_MAX && n < RPC_MAX_ORPHANS; i++){
        if (!txr_orph[i].buf) continue;
        memcpy((void*)ns->orphans[n].txid, txr_orph[i].txid, 32);
        ns->orphans[n].len     = txr_orph[i].len;
        ns->orphans[n].nparent = txr_orph[i].nparent;
        ns->orphans[n].t_ms    = txr_orph[i].t_ms;
        n++;
    }
    __sync_synchronize();
    ns->n_orphans = n;                 /* count published last */
    txr_orph_gen_pub = txr_orph_gen;
}
static unsigned txr_orph_bytes;
static long txr_orph_parked, txr_orph_resolved, txr_orph_dropped;   /* counters for the caller's log */
static long txr_drop_ttl, txr_drop_evict, txr_drop_reject, txr_parent_req;   /* why they dropped; how many parents we asked for */

/* ---- announce queue ------------------------------------------------------
 * A transaction we accepted should propagate onward: queue its txid (with
 * the fd it CAME from, so the sender is not told about its own tx) and let
 * txrelay_announce -- called once per worker rotation -- send invs out.
 * Announcements use MSG_TX (type 1): we do not negotiate BIP339, so txid-
 * based announcement is the correct dialect, and a peer that wants the tx
 * asks with getdata -- which the drain below now answers from the pool
 * (the pool stores the full witness serialization we validated). Bounded:
 * a rotation that accepts more than the queue holds simply announces the
 * first TXR_ANN_MAX; the rest still propagate through every other node
 * that accepted them.
 *
 * WHEN each leg is told is as load-bearing as whether it is told, and this
 * is why the flush below is per-leg and not one pass over all of them.
 * Announcing the same txid to every peer in the same instant is the
 * signature of the node that ORIGINATED it: a relayer's announcements are
 * already spread out by the hop that reached it, so simultaneous delivery
 * on every leg says "this started here". Core spreads its announcements
 * with an independent Poisson timer per peer (PeerManagerImpl's
 * m_next_inv_send_time, mean OUTBOUND_INVENTORY_BROADCAST_INTERVAL = 2 s
 * outbound), which is memoryless: seeing one announcement tells an observer
 * nothing about when the next is due. We do the same, per leg, from the
 * moment the leg appears -- so the first transaction of a session is
 * staggered too, rather than fanning out to everything at once.
 *
 * The exponential deviate is computed WITHOUT libm, which nothing in this
 * build links: for a uniform 64-bit r, u = r/2^64 lies in
 * [2^-(k+1), 2^-k) where k = clz(r), and -ln(u) = (k+1)*ln2 - ln(m) for the
 * normalised mantissa m = (r << k)/2^63 in [1,2). ln(m) comes from a
 * 65-entry table with linear interpolation, which is far finer than a jitter
 * timer needs. */
#define TXR_ANN_MAX  64
#define TXR_ANN_LEGS 64            /* matches main.c's MUX_MAX_OUT */
#define TXR_ANN_MEAN_MS 2000       /* Core OUTBOUND_INVENTORY_BROADCAST_INTERVAL */
static u8  txr_ann[TXR_ANN_MAX][32];
static int txr_ann_src[TXR_ANN_MAX];
static int txr_ann_n;

static long long txr_now_ms(void);

/* per-leg pending announcements and the leg's own next-send time */
static int       txr_leg_fd[TXR_ANN_LEGS];
static long long txr_leg_next[TXR_ANN_LEGS];
static u8        txr_leg_pend[TXR_ANN_LEGS][TXR_ANN_MAX][32];
static int       txr_leg_pend_n[TXR_ANN_LEGS];
static int       txr_leg_ready;          /* slots initialised (fd 0 is legal) */

/* Mean of the per-leg timer. 0 makes every flush immediate, which is how the
 * tests get a deterministic announcement without sleeping; production never
 * calls this and keeps Core's 2 s. */
static long txr_ann_mean_ms = TXR_ANN_MEAN_MS;
void txrelay_test_set_announce_mean_ms(long ms){
    txr_ann_mean_ms = ms < 0 ? 0 : ms;
    /* re-arm every live slot against the new mean, so a test that shortens
     * the interval is not held up by a timer drawn under the old one */
    if (txr_ann_mean_ms == 0)
        for (int i = 0; i < TXR_ANN_LEGS; i++) txr_leg_next[i] = 0;
}

static unsigned long long txr_rng_s;
static unsigned long long txr_rng64(void){
    if (!txr_rng_s){
        int fd = open("/dev/urandom", O_RDONLY);
        if (fd >= 0){ if (read(fd, &txr_rng_s, 8) != 8) txr_rng_s = 0; close(fd); }
        if (!txr_rng_s) txr_rng_s = (unsigned long long)txr_now_ms() * 6364136223846793005ULL + 1;
    }
    unsigned long long z = (txr_rng_s += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

/* ln(1 + j/64) for j = 0..64 */
static const double txr_ln_tab[65] = {
    0, 0.015504186535965254, 0.030771658666753687, 0.045809536031294201,
    0.06062462181643484, 0.075223421237587532, 0.089612158689687138, 0.10379679368164356,
    0.11778303565638346, 0.13157635778871926, 0.14518200984449789, 0.15860503017663857,
    0.17185025692665923, 0.18492233849401199, 0.19782574332991987, 0.21056476910734964,
    0.22314355131420976, 0.23556607131276691, 0.24783616390458127, 0.25995752443692605,
    0.27193371548364176, 0.28376817313064462, 0.2954642128938359, 0.30702503529491187,
    0.31845373111853459, 0.32975328637246798, 0.34092658697059319, 0.3519764231571782,
    0.36290549368936847, 0.37371640979358406, 0.38441169891033206, 0.39499380824086899,
    0.40546510810816438, 0.41582789514371099, 0.42608439531090009, 0.43623676677491807,
    0.44628710262841953, 0.45623743348158757, 0.46608972992459924, 0.47584590486996392,
    0.48550781578170082, 0.49507726679785152, 0.50455601075239531, 0.51394575110223428,
    0.52324814376454787, 0.53246479886947184, 0.54159728243274441, 0.5506471179526623,
    0.55961578793542266, 0.56850473535266877, 0.57731536503482361, 0.58604904500357824,
    0.59470710774669278, 0.60329085143808425, 0.61180154110599294, 0.62024040975185757,
    0.62860865942237409, 0.63690746223706918, 0.6451379613735847, 0.65330127201274568,
    0.66139848224536502, 0.66943065394262924, 0.67739882359180614, 0.68530400309891937,
    0.69314718055994529
};

/* an exponentially distributed delay with the given mean, in milliseconds */
static long long txr_exp_ms(long mean_ms){
    if (mean_ms <= 0) return 0;
    unsigned long long r = txr_rng64();
    if (!r) r = 1;
    int k = __builtin_clzll(r);
    unsigned long long n = r << k;              /* MSB set: m = n/2^63 in [1,2) */
    /* 6 bits of table index, the next 16 bits interpolate between entries */
    unsigned idx  = (unsigned)((n >> 57) & 63);
    unsigned frac = (unsigned)((n >> 41) & 0xFFFF);
    double lnm = txr_ln_tab[idx] +
                 (txr_ln_tab[idx+1] - txr_ln_tab[idx]) * ((double)frac / 65536.0);
    double d = ((double)(k + 1) * 0.69314718055994531 - lnm) * (double)mean_ms;
    if (d < 0) d = 0;
    if (d > (double)mean_ms * 20.0) d = (double)mean_ms * 20.0;   /* bound the tail */
    return (long long)d;
}

/* test hook: one raw draw from the announce timer's distribution, so a test
 * can check the shape of it (exponential, mean as asked) rather than only
 * the behaviour that rides on it. */
long long txrelay_test_exp_draw(long mean_ms){ return txr_exp_ms(mean_ms); }

/* Set by the daemon: per-connection counters for getpeerinfo. Declared here,
   above every use, because these are C function POINTERS -- an implicit
   declaration makes the compiler treat them as functions and the later
   definition then conflicts. */
extern void (*txrelay_on_addr_stats)(int fd, long processed, long rate_limited);
extern void (*txrelay_on_tx_accepted)(int fd);
extern void (*txrelay_on_inv_sent)(int fd, unsigned sent, int still_queued);
extern void rpc_note_msg_recv(int fd, const char* cmd, unsigned plen) __attribute__((weak));

static void txr_ann_add(const u8 txid[32], int src_fd){
    if (txr_ann_n >= TXR_ANN_MAX) return;
    memcpy(txr_ann[txr_ann_n], txid, 32);
    txr_ann_src[txr_ann_n] = src_fd;
    txr_ann_n++;
}

/* BIP339 (2026-10-03): did the peer on this fd negotiate wtxidrelay? Set by
 * main.c at every leg install from the handshake's g_peer_wtxidrelay (and the
 * dial helper's copy of it). A wtxid peer is announced to by MSG_WTX -- Core
 * drops our MSG_TX invs from it -- and its getdata(MSG_WTX) is served through
 * txann's wtxid map (txann.c, the same map the inbound children use). */
#define TXR_WTX_FDS 65536
static unsigned char txr_fd_wtxid[TXR_WTX_FDS];
void txrelay_fd_set_wtxid(int fd, int on){ if (fd >= 0 && fd < TXR_WTX_FDS) txr_fd_wtxid[fd] = on ? 1 : 0; }
int  txrelay_fd_wtxid(int fd){ return (fd >= 0 && fd < TXR_WTX_FDS) ? txr_fd_wtxid[fd] : 0; }
extern int txann_wtxid_of(const u8 txid[32], u8 wtxid_out[32]) __attribute__((weak));
/* a whole v2 message already decrypted from an earlier recv: poll() cannot
 * see it, so a poll-gated read loop must ask first (daemon/v2transport.c;
 * the inbound serve loop's txann_wait got this 2026-10-03, these outbound
 * loops 2026-10-04) */
extern int bmc_v2_has_message(int fd) __attribute__((weak));
static int txr_v2_buffered(int fd){ return bmc_v2_has_message && bmc_v2_has_message(fd); }
extern int txann_txid_for_wtxid(const u8 wtxid[32], u8 txid_out[32]) __attribute__((weak));

/* A transaction WE originated: no source leg to hold back from, so it is
 * announced on every one. Called by daemon/tx_submit.c, which reaches it
 * through a weak stub so the socketpair unit test links without this TU. */
void txrelay_announce_own(const u8 txid[32]){ txr_ann_add(txid, -1); }

/* A peer asked for a transaction and was sent it: Core's ProcessGetData
 * takes it out of the unbroadcast set (RemoveUnbroadcastTx). Weak, so the
 * link sets without daemon/mempool_cfg.c keep building. */
extern void mempool_unbroadcast_clear(const u8 txid[32]) __attribute__((weak));
static void txr_served(const u8 txid[32]){ if (mempool_unbroadcast_clear) mempool_unbroadcast_clear(txid); }

/* find (or claim) this leg's slot; -1 when the table is full */
static int txr_leg_slot(int fd, long long now){
    if (!txr_leg_ready){
        for (int i = 0; i < TXR_ANN_LEGS; i++) txr_leg_fd[i] = -1;
        txr_leg_ready = 1;
    }
    for (int i = 0; i < TXR_ANN_LEGS; i++) if (txr_leg_fd[i] == fd) return i;
    for (int i = 0; i < TXR_ANN_LEGS; i++) if (txr_leg_fd[i] < 0){
        txr_leg_fd[i] = fd; txr_leg_pend_n[i] = 0;
        /* a NEW leg starts its own timer immediately, so the first
         * announcement of a session is already staggered against the others */
        txr_leg_next[i] = now + txr_exp_ms(txr_ann_mean_ms);
        return i;
    }
    return -1;
}

/* Forget everything we knew about this fd. The dial sites call it the moment
 * an outbound leg is (re)connected, because a descriptor is recycled the
 * instant the old leg closes: without this the NEW peer inherits the OLD
 * peer's timer -- typically one already due -- and gets announced to at once,
 * which is precisely the fan-out the per-leg timer exists to prevent. It also
 * inherits pending txids that were queued for someone else. */
void txrelay_leg_reset(int fd){
    if (!txr_leg_ready || fd < 0) return;
    for (int i = 0; i < TXR_ANN_LEGS; i++)
        if (txr_leg_fd[i] == fd){ txr_leg_fd[i] = -1; txr_leg_pend_n[i] = 0; }
}

/* The fd set seen on the previous call, so a leg that was absent and is now
 * present is treated as new even if nobody called txrelay_leg_reset. That is
 * belt and braces on purpose: a dial site added later and not wired up would
 * otherwise degrade the stagger silently, with nothing failing. */
static int txr_leg_prev[TXR_ANN_LEGS];
static int txr_leg_prev_n;

/* drop slots whose fd is no longer among the live legs, and re-arm any fd
 * that has just appeared */
static void txr_leg_reap(const int* fds, int nfds){
    if (!txr_leg_ready) return;
    for (int i = 0; i < TXR_ANN_LEGS; i++){
        if (txr_leg_fd[i] < 0) continue;
        int live = 0;
        for (int f = 0; f < nfds; f++) if (fds[f] == txr_leg_fd[i]){ live = 1; break; }
        if (!live){ txr_leg_fd[i] = -1; txr_leg_pend_n[i] = 0; }
    }
    for (int f = 0; f < nfds; f++){
        if (fds[f] < 0) continue;
        int seen = 0;
        for (int i = 0; i < txr_leg_prev_n; i++) if (txr_leg_prev[i] == fds[f]){ seen = 1; break; }
        if (!seen) txrelay_leg_reset(fds[f]);
    }
    txr_leg_prev_n = 0;
    for (int f = 0; f < nfds && txr_leg_prev_n < TXR_ANN_LEGS; f++)
        if (fds[f] >= 0) txr_leg_prev[txr_leg_prev_n++] = fds[f];
}

/* Distribute anything queued since the last call into the per-leg pending
 * sets, then send an inv to each leg whose own timer has come due. Returns
 * the number of queue entries taken in (not the number of legs written). */
long txrelay_announce(const int* fds, int nfds){
    long long now = txr_now_ms();
    txr_leg_reap(fds, nfds);

    long taken = txr_ann_n;
    for (int f = 0; f < nfds; f++){
        if (fds[f] < 0) continue;
        int sl = txr_leg_slot(fds[f], now);
        if (sl < 0) continue;
        for (int i = 0; i < txr_ann_n; i++){
            if (txr_ann_src[i] == fds[f]) continue;      /* not back to the sender */
            if (txr_leg_pend_n[sl] >= TXR_ANN_MAX) break;
            int dup = 0;                                  /* same tx twice in one window */
            for (int j = 0; j < txr_leg_pend_n[sl]; j++)
                if (!memcmp(txr_leg_pend[sl][j], txr_ann[i], 32)){ dup = 1; break; }
            if (dup) continue;
            memcpy(txr_leg_pend[sl][txr_leg_pend_n[sl]], txr_ann[i], 32);
            txr_leg_pend_n[sl]++;
        }
    }
    txr_ann_n = 0;

    static u8 inv[1 + TXR_ANN_MAX*36];
    for (int f = 0; f < nfds; f++){
        if (fds[f] < 0) continue;
        int sl = txr_leg_slot(fds[f], now);
        if (sl < 0 || !txr_leg_pend_n[sl]) continue;
        if (now < txr_leg_next[sl]) continue;             /* this leg's turn has not come */
        unsigned n = 0;
        int wtx = txrelay_fd_wtxid(fds[f]);
        for (int i = 0; i < txr_leg_pend_n[sl]; i++){
            u8* e = inv + 1 + n*36;
            if (wtx){                                     /* BIP339: MSG_WTX by wtxid */
                if (!txann_wtxid_of || !txann_wtxid_of(txr_leg_pend[sl][i], e + 4)) continue;   /* left the pool */
                e[0] = 5; e[1] = 0; e[2] = 0; e[3] = 0;
            } else {
                e[0] = 1; e[1] = 0; e[2] = 0; e[3] = 0;   /* MSG_TX */
                memcpy(e + 4, txr_leg_pend[sl][i], 32);
            }
            n++;
        }
        if (n){ inv[0] = (u8)n; p2p_write(fds[f], "inv", 3, inv, 1 + n*36); }
        /* getpeerinfo's inv_to_send (what is still queued for this peer) and
         * last_inv_sequence (how many we have announced to it). The queue
         * depth was per-leg all along; nothing published it. */
        if (txrelay_on_inv_sent) txrelay_on_inv_sent(fds[f], n, txr_leg_pend_n[sl] - (int)n);
        txr_leg_pend_n[sl] = 0;
        txr_leg_next[sl] = now + txr_exp_ms(txr_ann_mean_ms);
    }
    return taken;
}

static long long txr_now_ms(void){
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec*1000 + ts.tv_nsec/1000000;
}

static unsigned long txr_varint(const u8* p, const u8* end, unsigned* consumed){
    *consumed = 0;
    if (p >= end) return 0;
    if (p[0] < 0xfd){ *consumed = 1; return p[0]; }
    if (p[0] == 0xfd){ if (p+3 > end) return 0; *consumed = 3;
        return (unsigned long)p[1] | ((unsigned long)p[2]<<8); }
    /* longer counts than 0xfffe entries are not real inv messages */
    return 0;
}

/* every distinct parent txid of a raw tx (MPL-7), sorted, in a malloc'd
 * array the caller frees: as many as the transaction has inputs, which the
 * size cap on what is parked bounds */
static int txr_h32_cmp(const void* a, const void* b){ return memcmp(a, b, 32); }
static u32 txr_tx_parents(const u8* tx, unsigned long len, u8 (**out)[32]){
    *out = 0;
    const u8* p = tx + 4; const u8* end = tx + len;
    if (len < 10) return 0;
    if (p + 2 <= end && p[0] == 0x00 && p[1] == 0x01) p += 2;
    unsigned cc; unsigned long nin = txr_varint(p, end, &cc);
    if (!cc || !nin) return 0;
    p += cc;
    if (nin > len / 41) nin = len / 41;                /* an input is at least 41 bytes */
    u8 (*v)[32] = malloc((nin ? nin : 1) * 32);
    if (!v) return 0;
    u32 n = 0;
    for (unsigned long i = 0; i < nin && p + 36 <= end; i++){
        memcpy(v[n++], p, 32);
        p += 36;
        /* past the scriptSig's length prefix too: stepping only sl + 4 left
         * every later input read one prefix-width early, so only the FIRST
         * parent of a multi-input orphan was ever recorded right */
        unsigned long sl = txr_varint(p, end, &cc); if (!cc) break;
        if ((unsigned long)(end - p) < cc + sl + 4) break;
        p += cc + sl + 4;
    }
    if (n > 1){
        qsort(v, n, 32, txr_h32_cmp);
        u32 w = 1;
        for (u32 i = 1; i < n; i++) if (memcmp(v[i], v[w-1], 32)) memcpy(v[w++], v[i], 32);
        n = w;
    }
    if (!n){ free(v); return 0; }
    *out = v;
    return n;
}
static int txr_orphan_names(const txr_orphan_t* o, const u8 parent[32]){
    return o->nparent && bsearch(parent, o->parent, o->nparent, 32, txr_h32_cmp) != 0;
}

static void txr_orphan_free(txr_orphan_t* o){
    txr_orph_gen++;
    if (o->buf){ free(o->buf); txr_orph_bytes -= o->len; }
    free(o->parent);
    memset(o, 0, sizeof *o);
}

/* ---- MPL-5 (audit 2026-10-23): eviction charges the peer using the most --
 *
 * The pool was global and oldest-first, so one peer sending orphans as fast
 * as it liked flushed everyone else's: every honest child waiting for its
 * parent was evicted by the flood. Core v31's TxOrphanage gives each peer an
 * equal share of the global limits and, when they are exceeded, evicts the
 * OLDEST orphan of the peer with the highest DoS score -- its usage over its
 * share, the worse of count and bytes -- so a peer inside its share is never
 * evicted by another's flood. Same rule here over this pool's limits
 * (TXR_ORPHAN_MAX entries, TXR_ORPHAN_BYTES bytes), the share being the
 * limit over the number of peers holding orphans. The newcomer counts
 * towards its own peer; when that peer is the worst and holds nothing older,
 * the newcomer itself is what does not fit. Ties go to the larger key, as
 * Core's go to the more recent peer.
 *
 * Simplification against Core: one announcer per orphan (the first to send
 * it), and no preference for keeping reconsiderable orphans. */
typedef struct { int peer; int idx; } txr_peer_idx_t;
static int txr_peer_idx_cmp(const void* a, const void* b){
    const txr_peer_idx_t* x = a; const txr_peer_idx_t* y = b;
    if (x->peer != y->peer) return x->peer < y->peer ? -1 : 1;
    return x->idx < y->idx ? -1 : x->idx > y->idx;
}
/* the slot to evict, or -1 when the newcomer is the one to refuse */
static int txr_orphan_victim(int new_peer, unsigned long new_len){
    static txr_peer_idx_t v[TXR_ORPHAN_MAX + 1];
    int nv = 0;
    for (int i = 0; i < TXR_ORPHAN_MAX; i++) if (txr_orph[i].buf){ v[nv].peer = txr_orph[i].peer; v[nv].idx = i; nv++; }
    v[nv].peer = new_peer; v[nv].idx = -1; nv++;
    qsort(v, (size_t)nv, sizeof *v, txr_peer_idx_cmp);
    unsigned long long best_key = 0; int best_peer = 0, have = 0;
    for (int a = 0; a < nv; ){
        int b = a; unsigned long long cnt = 0, bytes = 0;
        while (b < nv && v[b].peer == v[a].peer){
            cnt++; bytes += v[b].idx >= 0 ? txr_orph[v[b].idx].len : new_len; b++;
        }
        /* max(cnt / MAX, bytes / BYTES), compared over the common denominator */
        unsigned long long kc = cnt * (unsigned long long)TXR_ORPHAN_BYTES,
                           kb = bytes * (unsigned long long)TXR_ORPHAN_MAX;
        unsigned long long key = kc > kb ? kc : kb;
        if (!have || key > best_key || (key == best_key && v[a].peer > best_peer)){
            best_key = key; best_peer = v[a].peer; have = 1; }
        a = b;
    }
    int victim = -1; long long oldest = 0;
    for (int i = 0; i < TXR_ORPHAN_MAX; i++)
        if (txr_orph[i].buf && txr_orph[i].peer == best_peer &&
            (victim < 0 || txr_orph[i].t_ms < oldest)){ victim = i; oldest = txr_orph[i].t_ms; }
    return victim;
}

static void txr_orphan_add(const u8 txid[32], const u8 wtxid[32], const u8* tx, unsigned long len, int peer){
    txr_orph_gen++;
    if (len == 0 || len > (TXR_ORPHAN_BYTES / 4)) return;   /* one tx may not hog the pool */
    for (int i = 0; i < TXR_ORPHAN_MAX; i++)
        if (txr_orph[i].buf && !memcmp(txr_orph[i].txid, txid, 32)) return;   /* already parked */
    /* a free slot inside the byte budget, else evict from the peer with the
     * highest score until there is one */
    for (;;){
        int slot = -1;
        for (int i = 0; i < TXR_ORPHAN_MAX; i++) if (!txr_orph[i].buf){ slot = i; break; }
        if (slot >= 0 && txr_orph_bytes + len <= TXR_ORPHAN_BYTES){
            txr_orphan_t* o = &txr_orph[slot];
            o->buf = malloc(len);
            if (!o->buf){ memset(o, 0, sizeof *o); return; }
            memcpy(o->buf, tx, len); o->len = (u32)len;
            memcpy(o->txid, txid, 32); memcpy(o->wtxid, wtxid, 32);
            o->nparent = txr_tx_parents(tx, len, &o->parent);
            o->peer = peer;
            o->t_ms = txr_now_ms();
            txr_orph_bytes += (u32)len;
            txr_orph_parked++;
            return;
        }
        int victim = txr_orphan_victim(peer, len);
        if (victim < 0){ txr_orph_dropped++; txr_drop_evict++; return; }   /* the newcomer is over its share */
        txr_orphan_free(&txr_orph[victim]); txr_orph_dropped++; txr_drop_evict++;
    }
}

/* Retry every orphan that names `accepted` as a parent, and then the
 * children of whatever that let in, until nothing new is accepted.
 *
 * MPL-7 (audit 2026-10-23): a WORKLIST of newly accepted txids, as Core's
 * per-peer orphan work set (AddChildrenToWorkSet). The sweep used to stop at
 * the first child it accepted and restart with want = that child, so the
 * accepted parent's OTHER children were never tried. Each orphan is accepted
 * at most once, so the list is bounded by the pool. */
static long txr_orphan_resolve(void* mp, const u8 accepted[32]){
    static u8 scratch2[2000*81 + 8];
    static u8 work[TXR_ORPHAN_MAX + 1][32];
    unsigned wn = 0, wh = 0;
    long got = 0;
    memcpy(work[wn++], accepted, 32);
    while (wh < wn){
        u8 want[32]; memcpy(want, work[wh++], 32);
        for (int i = 0; i < TXR_ORPHAN_MAX; i++){
            txr_orphan_t* o = &txr_orph[i];
            if (!o->buf || !txr_orphan_names(o, want)) continue;
            u8 id[32];
            long rr = -26;
            if (tx_txid(id, o->buf, o->len, scratch2, sizeof scratch2) == 1 &&
                (rr = tx_accept_validate_p2p(mp, id, o->buf, o->len)) == 1){
                got++; txr_orph_resolved++;
                txr_ann_add(id, -1);           /* cascaded accepts announce everywhere */
                if (wn < TXR_ORPHAN_MAX + 1) memcpy(work[wn++], id, 32);   /* its children next */
                txr_orphan_free(o);
                continue;
            }
            /* still unresolvable (another parent missing, or a real reject):
             * leave it for the TTL; a definitive non-missing reject frees it.
             * -28 is NOT definitive -- a fee-only reject is the verdict a
             * descendant can still overturn, so that child stays parked. */
            if (rr != -25 && rr != -28){ txr_orphan_free(o); txr_orph_dropped++; txr_drop_reject++; }
        }
    }
    return got;
}

/* ---- 1p1c package relay (Core's Find1P1CPackage) -------------------------
 * The case this exists for: a parent that pays too little to enter the
 * mempool on its own, and a child that pays for both. Validated one at a
 * time -- which is all the drain could do before this -- the parent is
 * rejected on fee and the child is then a permanent orphan, so the pair
 * never propagates no matter how much the child pays. Core's answer is to
 * notice that a just-rejected-for-fee parent has a child waiting in the
 * orphanage and submit the two together as a package, where the child's fee
 * is allowed to lift the parent over the floor.
 *
 * One parent and one child is the whole of it, deliberately: that is the
 * shape Core relays (package relay proper, with sendpackages negotiation,
 * is a separate protocol) and it covers ordinary CPFP. Deeper chains still
 * resolve the way they always did, through the orphan pool, whenever every
 * member clears the floor by itself.
 *
 * The validation is not a second implementation -- it is the same
 * well-formedness check, the same overlay, the same two passes, and the
 * same fee context that submitpackage runs. A package off the wire and a
 * package off the RPC socket must not be able to disagree. */
/* *child_class: what the child's own verdict was when the package failed --
 * -26 a final refusal, -28 fee only (or the package's aggregate floor), -25
 * missing inputs, 0 not learned (the parent failed first, or a later step) */
static int txr_submit_1p1c(void* mp, const u8* parent, unsigned long plen,
                           const u8* child, unsigned long clen, int* child_class){
    const u8* txs[2]  = { parent, child };
    unsigned long lens[2] = { plen, clen };
    u8 txids[64];
    unsigned long long vsz[2];
    const char* why = "";
    int rbf = -1;

    *child_class = 0;
    if (!mpol_package_well_formed(txs, lens, 2, txids, vsz, &why)) return 0;

    /* pass 1: dry run under the overlay, to learn the real fees. The overlay
     * is what lets the child resolve its prevout against a parent that is
     * not in the mempool yet. */
    unsigned long long tot_fee = 0, tot_vsize = 0, pfee = 0, pvs = 0;
    int all_ok = 1;
    mpol_package_context(txs, lens, txids, 2);
    txacc_package_overlay(txs, lens, txids, 2);
    for (int i = 0; i < 2; i++){
        char r[128]; r[0] = 0; unsigned long long fee = 0, avs = 0;
        long rc = tx_accept_test_reason(mp, txids + i*32, txs[i], lens[i], r, sizeof r, &fee, &avs);
        if (i == 0){ pfee = fee; pvs = avs ? avs : vsz[0]; }   /* the parent's own feerate, for package RBF */
        /* the SIGOP-ADJUSTED vsize, as Core's package feerate uses: vsz[] is
         * the structural walker's figure and cannot count sigops (they need
         * the UTXO view), so it only stands in when the policy layer was
         * never reached -- and that member is not counted below anyway. */
        if (rc == 1 || txacc_fee_reconsiderable(r)){ tot_fee += fee; tot_vsize += (avs ? avs : vsz[i]); }
        else { all_ok = 0;              /* not something a package can rescue */
               if (i == 1) *child_class = rc == -25 ? -25 : -26;
               break; }
        if (i == 1 && rc != 1) *child_class = -28;
    }
    txacc_package_overlay(NULL, NULL, NULL, 0);
    mpol_package_context(NULL, NULL, NULL, 0);
    if (!all_ok) return 0;

    /* 2026-10-02: the aggregate floor, then package RBF -- Core's 1p1c goes
     * through the same AcceptPackage as submitpackage, so a parent that must
     * REPLACE a mempool transaction can do it with its child's fee
     * (PackageRBFChecks). Without this the commit priced the parent's
     * replacement on its own fee and refused it. */
    { char why[320];
      if (!txacc_package_floor_check(tot_fee, tot_vsize, why, sizeof why)){ *child_class = -28; return 0; }
      *child_class = 0;                 /* past the floor, a failure is not the child's own verdict */
      rbf = txacc_package_rbf_check(txs, lens, txids, 2, tot_fee, tot_vsize, pfee, pvs, why, sizeof why);
      if (rbf == 0) return 0; }

    /* pass 2: commit with the package feerate in effect (CRIT-10: atomic
     * rollback of earlier members if any later member fails to commit). */
    extern void tx_accept_rollback_tx(void* mp_area, const unsigned char txid[32]) __attribute__((weak));
    int committed = 1;
    int accepted[2] = { 0, 0 };
    mpol_package_fee_context(tot_fee, tot_vsize);
    mpol_package_context(txs, lens, txids, 2);
    txacc_package_overlay(txs, lens, txids, 2);
    if (rbf == 1) mpol_package_rbf_context(1);
    for (int i = 0; i < 2; i++){
        if (tx_accept_validate_p2p(mp, txids + i*32, txs[i], lens[i]) == 1) accepted[i] = 1;
        else { committed = 0; break; }
    }
    /* ALWAYS cleared, on every path: a fee context left set would relax the
     * floor for ordinary single-transaction relay, and an overlay left set
     * would let an unrelated transaction resolve against a package member. */
    mpol_package_rbf_context(0);
    txacc_package_overlay(NULL, NULL, NULL, 0);
    mpol_package_context(NULL, NULL, NULL, 0);
    mpol_package_fee_context(0, 0);
    if (!committed && tx_accept_rollback_tx){
        for (int i = 1; i >= 0; i--)
            if (accepted[i]) tx_accept_rollback_tx(mp, txids + i*32);
    }

    if (committed){
        txr_ann_add(txids,      -1);    /* both are new to the network: */
        txr_ann_add(txids + 32, -1);    /* announce on every leg */
        txr_1p1c_ok++;
        /* Worth a line each time: a 1p1c acceptance is a rare event, not the
         * per-transaction firehose the drain deliberately keeps out of the
         * log. Txids are printed the way Core displays them -- byte-reversed
         * from the wire order they are stored in. */
        char ph[17], ch[17];
        for (int b = 0; b < 8; b++){
            sprintf(ph + b*2, "%02x", txids[31 - b]);
            sprintf(ch + b*2, "%02x", txids[63 - b]);
        }
        fprintf(stderr, "[txrelay] 1p1c accepted: parent %s.. + child %s.. "
                        "(package %llu sat / %llu vB)\n",
                ph, ch, (unsigned long long)tot_fee, (unsigned long long)tot_vsize);
    } else {
        txr_1p1c_fail++;
    }
    return committed;
}

/* ---- MPL-2 (audit 2026-10-23): one package per parent arrival, never the
 * same one twice ------------------------------------------------------------
 *
 * Each arrival of a fee-rejected parent ran a full test of EVERY parked
 * orphan naming it, and a child that failed was left parked for the 5-minute
 * TTL -- so re-sending one cheap parent re-verified the same invalid children
 * over and over (fee-only parents are deliberately kept out of the reject
 * filter, so nothing stopped the re-sends either).
 *
 * Core (TxDownloadManagerImpl::Find1P1CPackage, ProcessPackageResult):
 *   - a parent in the reconsiderable filter is not validated alone again;
 *     its arrival only looks for a child (txr_take_tx);
 *   - ONE candidate per arrival: a child from the same peer, newest first --
 *     here, the same peer's children first, then any, newest first;
 *   - never a package that already failed (MempoolRejectedPackage), nor a
 *     child in the reject filter;
 *   - a child that fails inside the package leaves the orphanage unless it
 *     is still missing inputs, and its verdict is recorded: a final one in
 *     the reject filter, a fee-only one as reconsiderable.
 * So every (parent, child) pair is tried at most once per block. */
#define TXR_PKGFAIL_MAX 512
static struct { u8 p8[8], c8[8]; long long gen; } txr_pkgfail[TXR_PKGFAIL_MAX];
static unsigned txr_pkgfail_w;
static long txr_1p1c_tries;               /* package attempts, for tests */
long txrelay_1p1c_attempts(void){ return txr_1p1c_tries; }
static int txr_pkgfail_has(const u8 pw[32], const u8 cw[32]){
    long long gen = txr_block_gen();
    for (unsigned i = 0; i < TXR_PKGFAIL_MAX; i++)
        if (txr_pkgfail[i].gen == gen && !memcmp(txr_pkgfail[i].p8, pw, 8) && !memcmp(txr_pkgfail[i].c8, cw, 8))
            return 1;
    return 0;
}
static void txr_pkgfail_note(const u8 pw[32], const u8 cw[32]){
    unsigned i = txr_pkgfail_w++ % TXR_PKGFAIL_MAX;
    memcpy(txr_pkgfail[i].p8, pw, 8); memcpy(txr_pkgfail[i].c8, cw, 8);
    txr_pkgfail[i].gen = txr_block_gen();
}
extern int  serve_reject_has(const unsigned char txid[32]) __attribute__((weak));
extern void serve_reject_note(const unsigned char txid[32]) __attribute__((weak));
/* A parent has just been rejected for fee alone, or arrived again after
 * such a rejection. Returns transactions accepted (2 + cascade on success). */
static long txr_try_1p1c(void* mp, const u8 parent_txid[32], const u8 parent_wtxid[32],
                         const u8* parent, unsigned long plen, int peer){
    int pick = -1, pick_same = 0; long long pick_t = 0;
    for (int i = 0; i < TXR_ORPHAN_MAX; i++){
        txr_orphan_t* o = &txr_orph[i];
        if (!o->buf || !txr_orphan_names(o, parent_txid)) continue;
        if (txr_pkgfail_has(parent_wtxid, o->wtxid)) continue;
        if (serve_reject_has && serve_reject_has(o->wtxid)) continue;
        int same = o->peer == peer;
        if (pick < 0 || same > pick_same || (same == pick_same && o->t_ms > pick_t)){
            pick = i; pick_same = same; pick_t = o->t_ms; }
    }
    if (pick < 0) return 0;
    txr_orphan_t* o = &txr_orph[pick];
    int cclass = 0;
    txr_1p1c_tries++;
    if (txr_submit_1p1c(mp, parent, plen, o->buf, o->len, &cclass)){
        u8 cid[32]; memcpy(cid, o->txid, 32);
        txr_orphan_free(o);
        txr_orph_resolved++;
        /* the CHILD is what a grandchild names as its parent, so the
         * cascade sweep has to run on the child's txid, not the
         * parent's -- sweeping the parent would find nothing. */
        return 2 + txr_orphan_resolve(mp, cid);
    }
    txr_pkgfail_note(parent_wtxid, o->wtxid);
    if (cclass == -26){
        if (serve_reject_note) serve_reject_note(o->wtxid);
        txr_orphan_free(o); txr_orph_dropped++; txr_drop_reject++;
    } else if (cclass == -28){
        txr_recon_add(o->txid, o->wtxid);
        txr_orphan_free(o); txr_orph_dropped++; txr_drop_reject++;
    }
    return 0;
}

#define txr_orphan_resolve_ann(mp, id, fd) txr_orphan_resolve((mp), (id))

static void txr_orphan_expire(void){
    long long now = txr_now_ms();
    for (int i = 0; i < TXR_ORPHAN_MAX; i++)
        if (txr_orph[i].buf && now - txr_orph[i].t_ms > TXR_ORPHAN_TTL_MS){
            txr_orphan_free(&txr_orph[i]); txr_orph_dropped++; txr_drop_ttl++;
        }
}

/* ---- addr gossip on outbound legs (2026-08-28) ----------------------------
 * A peer announces itself (Core's AdvertiseLocal) and relays a trickle of
 * addresses it learned, as `addr` or -- to a peer that negotiated BIP155 --
 * `addrv2`. This drain discarded both, so every leg's gossip was lost and
 * the book only ever grew through the separate replenish connections
 * (daemon/addr_ingest.c). Now folded into the book through the same parsers,
 * with Core's per-peer token bucket (MAX_ADDR_PROCESSING_TOKEN_BUCKET = 1000
 * to start, refilled at MAX_ADDR_RATE_PER_SECOND = 0.1) so a flooding peer
 * cannot fill the book. Per address, as in Core: a message that declares
 * more entries than the bucket holds is processed up to the budget and the
 * rest is dropped (the parser takes a record limit).
 * The book (daemon/addrbook.c, peers2.dat) is owned by daemon/addr_ingest.c
 * in this single-threaded worker; the serve children and the RPC parent
 * open it read-only. */
extern long addr_ingest_msg_n(void* ab, const char* cmd, const unsigned char* pl, long plen, long limit);
extern long addr_ingest_msg_v(void* ab, const char* cmd, const unsigned char* pl, long plen, long limit, int* viol);
extern long p2p_addr_count(const void* pl, long plen);
/* audit 2026-09-02 N3: an addr/addrv2 holding more than MAX_ADDR_TO_SEND
 * entries is misbehaviour (Core: Misbehaving "addr message size = %u").
 * A MALFORMED one is not (formal/parsers F2, 2026-10-23): Core's
 * deserializer throws and the message is dropped unscored, and so is it here.
 * The worker knows the peer only by fd; main.c owns the leg
 * table and the shared misbehaviour table, so it supplies the strong
 * definition. A weak reference resolves to NULL in the standalone tests. */
extern void txr_report_violation_fd(int fd, const char* reason) __attribute__((weak));
/* NET-10: the netgroup of the peer on this fd, so ingested addresses can be
 * attributed to their source and capped. Weak, and supplied by the daemon
 * exactly like the violation hook above; 0 (never capped) when absent. */
extern unsigned txr_source_group_fd(int fd) __attribute__((weak));
extern long addr_ingest_msg_vg(void* ab, const char* cmd, const unsigned char* pl, long plen,
                               long limit, int* viol, unsigned src_group) __attribute__((weak));
/* daemon/addr_ingest.c: the record count of a payload Core deserializes
 * whole, or -1 (F2). Weak: targets without addr_ingest.c fall back to the
 * count prefix below. */
extern long addr_msg_records(const char* cmd, const unsigned char* pl, long plen) __attribute__((weak));
#define TXR_ADDR_VIOL_REASON "addr/addrv2 message size above MAX_ADDR_TO_SEND"
/* weak default: targets that link tx_relay.c without daemon/addr_ingest.c
 * (a strong definition anywhere in the link wins) */
__attribute__((weak)) long addr_ingest_msg_n(void* ab, const char* cmd, const unsigned char* pl, long plen, long limit){
    (void)ab; (void)cmd; (void)pl; (void)plen; (void)limit; return 0;
}
__attribute__((weak)) long addr_ingest_msg_v(void* ab, const char* cmd, const unsigned char* pl, long plen, long limit, int* viol){
    (void)ab; (void)cmd; (void)pl; (void)plen; (void)limit; if (viol) *viol = 0; return 0;
}
#define TXR_ADDR_BUCKET_MAX   1000.0     /* Core MAX_ADDR_PROCESSING_TOKEN_BUCKET */
#define TXR_ADDR_RATE_PER_S   0.1        /* Core MAX_ADDR_RATE_PER_SECOND */
#define TXR_ADDR_LEGS         64
static struct { int fd; double tokens; long long t_ms; } txr_addr_bucket[TXR_ADDR_LEGS];
long txr_addr_gossip_added, txr_addr_gossip_msgs, txr_addr_gossip_limited;

/* number of entries in a payload that deserializes as Core reads it, or -1
 * (addr_msg_records; without it, v1: 30-byte records; v2: CompactSize count
 * only) */
static long txr_addr_declared(const char* cmd, const u8* pl, unsigned plen){
    if (addr_msg_records) return addr_msg_records(cmd, pl, (long)plen);
    if (!memcmp(cmd, "addrv2", 7)){
        if (plen < 1) return -1;
        if (pl[0] < 0xfd) return pl[0];
        if (pl[0] == 0xfd && plen >= 3) return (long)pl[1] | ((long)pl[2] << 8);
        return -1;                                   /* > 65535: not a real message */
    }
    return p2p_addr_count(pl, plen);
}

static long txr_addr_ingest(int fd, const char* cmd, const u8* pl, unsigned plen){
    long n = txr_addr_declared(cmd, pl, plen);
    if (n < 0) return 0;                             /* Core: does not deserialize -- dropped, unscored (F2) */
    if (n > 1000){                                   /* Core: > MAX_ADDR_TO_SEND misbehaves */
        if (txr_report_violation_fd) txr_report_violation_fd(fd, TXR_ADDR_VIOL_REASON);
        return 0;
    }
    if (n == 0) return 0;
    /* per-leg token bucket, keyed by fd (a leg's fd is stable for its life) */
    long long now = txr_now_ms();
    int slot = -1, free_slot = -1;
    for (int i = 0; i < TXR_ADDR_LEGS; i++){
        if (txr_addr_bucket[i].fd == fd){ slot = i; break; }
        if (free_slot < 0 && txr_addr_bucket[i].fd == 0) free_slot = i;
    }
    if (slot < 0){
        if (free_slot < 0) free_slot = (int)(fd % TXR_ADDR_LEGS);
        slot = free_slot;
        txr_addr_bucket[slot].fd = fd; txr_addr_bucket[slot].tokens = TXR_ADDR_BUCKET_MAX;
        txr_addr_bucket[slot].t_ms = now;
    }
    double* tk = &txr_addr_bucket[slot].tokens;
    *tk += (double)(now - txr_addr_bucket[slot].t_ms) / 1000.0 * TXR_ADDR_RATE_PER_S;
    if (*tk > TXR_ADDR_BUCKET_MAX) *tk = TXR_ADDR_BUCKET_MAX;
    txr_addr_bucket[slot].t_ms = now;
    long budget = (long)*tk;                          /* whole tokens available */
    if (budget <= 0){ txr_addr_gossip_limited += n;
        if (txrelay_on_addr_stats) txrelay_on_addr_stats(fd, 0, n);   /* wholly rate-limited is not 'quiet' */
        return 0; }
    if (budget > n) budget = n;
    else txr_addr_gossip_limited += n - budget;         /* the tail Core would drop too */
    *tk -= (double)budget;
    int viol = 0;
    unsigned srcg = txr_source_group_fd ? txr_source_group_fd(fd) : 0u;      /* NET-10 */
    long added = addr_ingest_msg_vg ? addr_ingest_msg_vg(NULL, cmd, pl, (long)plen, budget, &viol, srcg)
                                    : addr_ingest_msg_v(NULL, cmd, pl, (long)plen, budget, &viol);
    if (viol && txr_report_violation_fd) txr_report_violation_fd(fd, TXR_ADDR_VIOL_REASON);
    txr_addr_gossip_msgs++;
    if (added > 0) txr_addr_gossip_added += added;
    /* Per-PEER counts for getpeerinfo. The three totals above are global and
     * always were, so a peer flooding addresses looked exactly like the whole
     * pool being busy. Core reports addr_processed and addr_rate_limited per
     * connection; `limited` here is the same tail this function already drops. */
    if (txrelay_on_addr_stats)
        txrelay_on_addr_stats(fd, added > 0 ? added : 0, n - budget > 0 ? n - budget : 0);
    return added;
}

/* Drain one leg's buffered messages; fetch + validate announced txs.
 * Called between sync passes, single-threaded, so it cannot interleave with
 * node_sync_multi on the same fd. `max_ms` bounds the wait for getdata
 * replies; with nothing buffered and nothing requested the cost is one
 * poll(2) returning empty. Returns the number of transactions accepted. */
/* ---- replies still owed to us, per leg ------------------------------------
 * A getdata's reply can arrive after this poll's wait expires. The very next
 * thing the worker does on that fd is the header-sync pass, whose drain
 * discards every message that is not a header or block -- so a parent fetched
 * for a parked orphan from any peer slower than the wait was eaten every
 * time (production 2026-08-31: 822 parents requested, 65 notfound, 37
 * resolved). Remember what is outstanding per fd, carry it into the next
 * poll so it keeps waiting, and let the worker ask (txrelay_replies_pending)
 * before it runs a sync pass on that leg. Bounded: an entry expires after
 * TXR_PEND_TTL_MS so a peer that never answers cannot stall the sync. */
#define TXR_PEND_MAX    64
#define TXR_PEND_TTL_MS 1500
static struct { int fd; int n; long long t; } txr_pend[TXR_PEND_MAX];
static long long txr_pend_ttl_ms = TXR_PEND_TTL_MS;
static long txr_sync_deferred;
static int txr_pend_get(int fd){
    for (int i = 0; i < TXR_PEND_MAX; i++)
        if (txr_pend[i].fd == fd && txr_pend[i].n > 0){
            if (txr_now_ms() - txr_pend[i].t < txr_pend_ttl_ms) return txr_pend[i].n;
            txr_pend[i].n = 0;                          /* gave up on that peer */
        }
    return 0;
}
static void txr_pend_set(int fd, int n){
    int free_i = -1;
    for (int i = 0; i < TXR_PEND_MAX; i++){
        if (txr_pend[i].fd == fd){ txr_pend[i].n = n; txr_pend[i].t = txr_now_ms(); return; }
        if (free_i < 0 && txr_pend[i].n == 0) free_i = i;
    }
    if (free_i >= 0){ txr_pend[free_i].fd = fd; txr_pend[free_i].n = n; txr_pend[free_i].t = txr_now_ms(); }
}
int txrelay_replies_pending(int fd){ return txr_pend_get(fd) > 0; }
void txrelay_note_sync_deferred(void){ txr_sync_deferred++; }
long txrelay_sync_deferred_count(void){ return txr_sync_deferred; }
void txrelay_test_set_pending_ttl_ms(long long ms){ txr_pend_ttl_ms = ms; }

/* ---- per-peer request tracking (Core's TxRequestTracker, simplified) ------
 * Every announcement is remembered with WHO announced it (up to 4 legs). A
 * request that is not answered within TXR_REQ_RETRY_MS is retried on a
 * DIFFERENT leg -- an announcer not yet tried, else any other live leg (any
 * peer with the tx in its mempool serves getdata) -- and a notfound fails
 * over immediately. Before this, a lost or refused request simply waited for
 * the next announcement of the same tx, which for a parked orphan's parent
 * usually never came: production 2026-08-31 logged ~1,500 re-requests-after-
 * timeout per 10 minutes with 690 orphans dropping on TTL. Bounded: at most
 * TXR_WANT_TRIES requests per tx, then the entry is dropped (a later inv
 * recreates it). Entries clear on arrival -- keyed by txid AND wtxid, since
 * BIP339 peers announce by wtxid (sha256d of the full serialization). */
#define TXR_WANT_MAX    4096
#define TXR_WANT_PEERS  4
#define TXR_WANT_TRIES  4
#define TXR_REQ_RETRY_MS_DEF 5000
typedef struct {
    u8  hash[32];
    u32 rtype;                  /* the getdata type to use (WITNESS_TX or WTX) */
    int fds[TXR_WANT_PEERS];    /* announcers */
    u8  nfd, tries, inflight, used, ntried;
    int req_fd;                 /* where the in-flight request went */
    int tried_fd[6];            /* every fd this entry was ever requested from */
    int owner;                  /* MPL-5: the peer whose announcement or orphan created it */
    long long t_req, t_seen;
} txr_want_t;
/* MPL-5 (audit 2026-10-23): one peer's share of the want table. Every inv
 * entry and every parent an orphan names takes a slot, and a full table
 * evicted the globally oldest -- so one peer announcing (or parking orphans
 * with many parents) as fast as it liked pushed everyone else's pending
 * requests out. Core bounds what it tracks per peer (TxRequestTracker,
 * MAX_PEER_TX_ANNOUNCEMENTS). Here a peer at its share recycles its OWN
 * oldest entry, and a full table evicts from the peer holding the most. */
#define TXR_WANT_PEER_MAX (TXR_WANT_MAX / 4)
static txr_want_t txr_want_tab[TXR_WANT_MAX];
static long long txr_req_retry_ms = TXR_REQ_RETRY_MS_DEF;
static long long txr_retry_last;            /* driver throttle (below) */
static long txr_retry_other, txr_want_gaveup;
void txrelay_test_set_retry_ms(long long ms){ txr_req_retry_ms = ms; txr_retry_last = 0; }
/* legs learned from the polls themselves; "live" = polled within 5 s */
#define TXR_LEG_MAX 16
static struct { int fd; long long t; } txr_legs[TXR_LEG_MAX];
static void txr_note_leg(int fd){
    long long now = txr_now_ms(); int free_i = -1;
    for (int i = 0; i < TXR_LEG_MAX; i++){
        if (txr_legs[i].fd == fd){ txr_legs[i].t = now; return; }
        if (free_i < 0 && now - txr_legs[i].t > 5000) free_i = i;
    }
    if (free_i >= 0){ txr_legs[free_i].fd = fd; txr_legs[free_i].t = now; }
}
/* MEM-9: the same chained index over the want table, keyed on the first 8
 * bytes of the 32-byte hash. A bucket hit still compares all 32, so an 8-byte
 * collision costs one extra memcmp and never a wrong answer. */
static int txr_want_head[TXR_HBUCKETS];
static int txr_want_next[TXR_WANT_MAX];
static int txr_want_hash_ready;
static void txr_want_hash_init(void){
    if (txr_want_hash_ready) return;
    for (unsigned i = 0; i < TXR_HBUCKETS; i++) txr_want_head[i] = -1;
    for (int i = 0; i < TXR_WANT_MAX; i++) txr_want_next[i] = -1;
    txr_want_hash_ready = 1;
}
static void txr_want_unlink(int slot){
    unsigned b = txr_h8(txr_want_tab[slot].hash);
    int* pp = &txr_want_head[b];
    int guard = 0;
    while (*pp >= 0 && guard++ < TXR_WANT_MAX){
        if (*pp == slot){ *pp = txr_want_next[slot]; txr_want_next[slot] = -1; return; }
        pp = &txr_want_next[*pp];
    }
}
static void txr_want_link(int slot){
    unsigned b = txr_h8(txr_want_tab[slot].hash);
    txr_want_next[slot] = txr_want_head[b];
    txr_want_head[b] = slot;
}
static txr_want_t* txr_want_find(const u8* h){
    txr_want_hash_init();
    int guard = 0;
    for (int i = txr_want_head[txr_h8(h)]; i >= 0 && guard < TXR_WANT_MAX; i = txr_want_next[i], guard++)
        if (txr_want_tab[i].used && !memcmp(txr_want_tab[i].hash, h, 32)) return &txr_want_tab[i];
    return 0;
}
/* MEM-9: the ONE way to retire a want entry. Every site that used to write
 * `memset(w, 0, sizeof *w)` goes through this, because clearing the bytes
 * without unlinking leaves the chain pointing at a slot whose hash no longer
 * matches -- txr_want_find would then walk a chain of stale slots, and a
 * later entry hashing to the same bucket could be shadowed by one of them. */
static void txr_want_forget(txr_want_t* w){
    if (!w) return;
    int slot = (int)(w - txr_want_tab);
    if (w->used) txr_want_unlink(slot);
    memset(w, 0, sizeof *w);
}
static void txr_want_clear(const u8* h){
    txr_want_forget(txr_want_find(h));
}
static int txr_cur_owner = -1;            /* the owner of an fd < 0 note (set by txr_take_tx) */
static int txr_want_slot_for(int owner){
    /* one pass: a free slot, the owner's own count and oldest entry */
    int free_slot = -1, own_n = 0, own_old = -1;
    for (int i = 0; i < TXR_WANT_MAX; i++){
        const txr_want_t* e = &txr_want_tab[i];
        if (!e->used){ if (free_slot < 0) free_slot = i; continue; }
        if (e->owner != owner) continue;
        own_n++;
        if (own_old < 0 || e->t_seen < txr_want_tab[own_old].t_seen) own_old = i;
    }
    if (own_n >= TXR_WANT_PEER_MAX) return own_old;          /* at its share: its own oldest goes */
    if (free_slot >= 0) return free_slot;
    /* full: the oldest entry of the peer holding the most */
    static struct { int owner, n, oldest; } tally[64];
    int nt = 0, worst = -1;
    for (int i = 0; i < TXR_WANT_MAX; i++){
        const txr_want_t* e = &txr_want_tab[i];
        int t = 0; while (t < nt && tally[t].owner != e->owner) t++;
        if (t == nt){
            if (nt == 64){ t = -1; }
            else { tally[nt].owner = e->owner; tally[nt].n = 0; tally[nt].oldest = i; nt++; }
        }
        if (t < 0) continue;                                  /* more owners than tallied: counted out */
        tally[t].n++;
        if (e->t_seen < txr_want_tab[tally[t].oldest].t_seen) tally[t].oldest = i;
    }
    for (int t = 0; t < nt; t++) if (worst < 0 || tally[t].n > tally[worst].n) worst = t;
    return worst >= 0 ? tally[worst].oldest : 0;
}
static void txr_want_note(const u8* h, u32 rtype, int fd, int requested){
    txr_want_t* w = txr_want_find(h);
    if (!w){
        int owner = fd >= 0 ? fd : txr_cur_owner;
        int slot = txr_want_slot_for(owner);
        w = &txr_want_tab[slot];
        /* MEM-9: unlink the evicted entry's key before its bytes are
         * replaced, and link the new one after. Which slot is chosen is
         * unchanged -- this only keeps the index honest about it. */
        if (w->used) txr_want_unlink(slot);
        memset(w, 0, sizeof *w);
        memcpy(w->hash, h, 32); w->rtype = rtype; w->used = 1; w->owner = owner;
        txr_want_link(slot);
    }
    w->t_seen = txr_now_ms();
    int have = 0;
    for (int i = 0; i < w->nfd; i++) if (w->fds[i] == fd) have = 1;
    if (!have && w->nfd < TXR_WANT_PEERS) w->fds[w->nfd++] = fd;
    if (requested){
        w->req_fd = fd; w->t_req = txr_now_ms(); w->inflight = 1;
        if (w->tries < 255) w->tries++;
        if (w->ntried < 6) w->tried_fd[w->ntried++] = fd;
    }
}
static int txr_want_tried(const txr_want_t* w, int fd){
    for (int i = 0; i < w->ntried; i++) if (w->tried_fd[i] == fd) return 1;
    return 0;
}
static void txr_leg_dead(int fd){
    for (int i = 0; i < TXR_LEG_MAX; i++) if (txr_legs[i].fd == fd){ txr_legs[i].fd = 0; txr_legs[i].t = 0; }
}
static int txr_leg_alive(int fd){
    for (int i = 0; i < TXR_LEG_MAX; i++)
        if (txr_legs[i].fd == fd && txr_now_ms() - txr_legs[i].t <= 5000) return 1;
    return 0;
}
/* an announcer this entry has not asked yet, else any other live leg it has
 * not asked yet */
static int txr_want_pick(txr_want_t* w){
    for (int i = 0; i < w->nfd; i++)
        if (!txr_want_tried(w, w->fds[i]) && !txr_nf_has(w->fds[i], w->hash) &&
            txr_leg_alive(w->fds[i])) return w->fds[i];
    for (int i = 0; i < TXR_LEG_MAX; i++)
        if (txr_legs[i].fd > 0 && !txr_want_tried(w, txr_legs[i].fd) &&
            !txr_nf_has(txr_legs[i].fd, w->hash) &&
            txr_now_ms() - txr_legs[i].t <= 5000) return txr_legs[i].fd;
    return -1;
}
/* fail over now (timeout or notfound), walking candidates until a write
 * lands: a dead leg is dropped from the registry and the next one is tried,
 * so a stale fd never eats the entry. Drop the entry when candidates or the
 * try budget run out -- a later announcement recreates it. */
static void txr_want_failover(txr_want_t* w){
    for (;;){
        if (w->tries >= TXR_WANT_TRIES){ txr_want_gaveup++; txr_want_forget(w); return; }
        int fd = txr_want_pick(w);
        if (fd < 0){ txr_want_gaveup++; txr_want_forget(w); return; }
        if (w->ntried < 6) w->tried_fd[w->ntried++] = fd;
        u8 gd[37]; gd[0] = 1;
        gd[1] = (u8)w->rtype; gd[2] = (u8)(w->rtype >> 8); gd[3] = (u8)(w->rtype >> 16); gd[4] = (u8)(w->rtype >> 24);
        memcpy(gd + 5, w->hash, 32);
        if (p2p_write(fd, "getdata", 7, gd, 37) > 0){
            txr_ring_del(w->hash); txr_ring_add(w->hash);   /* refresh the dedup window */
            w->req_fd = fd; w->t_req = txr_now_ms(); w->inflight = 1; w->tries++;
            txr_retry_other++;
            return;
        }
        txr_leg_dead(fd);                                   /* try the next candidate */
    }
}
/* the retry driver: runs from any leg's poll, at most twice a second */
static void txr_retry_timeouts(void* mp){
    long long now = txr_now_ms();
    long long gap = txr_req_retry_ms / 2 < 500 ? txr_req_retry_ms / 2 : 500;
    if (now - txr_retry_last < gap) return;
    txr_retry_last = now;
    for (int i = 0; i < TXR_WANT_MAX; i++){
        txr_want_t* w = &txr_want_tab[i];
        if (!w->used || !w->inflight) continue;
        if (now - w->t_req < txr_req_retry_ms) continue;
        unsigned long got_len;
        if (w->rtype == TXR_MSG_WITNESS_TX && mpool_get(mp, w->hash, &got_len)){ txr_want_forget(w); continue; }
        txr_want_failover(w);
    }
}
/* test-only introspection */
void txrelay_debug_dump(void){
    long long now = txr_now_ms();
    fprintf(stderr, "[txr_dump] legs:");
    for (int i = 0; i < TXR_LEG_MAX; i++) if (txr_legs[i].fd) fprintf(stderr, " %d(age %lldms)", txr_legs[i].fd, now - txr_legs[i].t);
    fprintf(stderr, "\n");
    for (int i = 0; i < TXR_WANT_MAX; i++){
        txr_want_t* w = &txr_want_tab[i];
        if (!w->used) continue;
        fprintf(stderr, "[txr_dump] want %02x.. req_fd=%d inflight=%d tries=%d ntried=%d age_req=%lldms announcers:", w->hash[0], w->req_fd, w->inflight, w->tries, w->ntried, now - w->t_req);
        for (int k = 0; k < w->nfd; k++) fprintf(stderr, " %d", w->fds[k]);
        fprintf(stderr, "\n");
    }
}
void txrelay_stats3(long* retried_other, long* gaveup, long* active){
    long n = 0;                 /* requests IN FLIGHT (announcement-only memory is not counted) */
    for (int i = 0; i < TXR_WANT_MAX; i++) if (txr_want_tab[i].used && txr_want_tab[i].inflight) n++;
    if (retried_other) *retried_other = txr_retry_other;
    if (gaveup) *gaveup = txr_want_gaveup;
    if (active) *active = n;
}

void (*txrelay_on_pong)(int fd, const unsigned char nonce[8]) = 0;   /* set by the daemon (2026-09-09) */
/* 2026-09-29: Core records no transaction announcements while it is in initial
 * block download (net_processing.cpp: AddTxAnnouncement only when
 * !IsInitialBlockDownload()), so it never fetches a mempool it cannot
 * validate. This node fetched every announced tx on its legs during a sync
 * and rejected them all for missing inputs (run 30: "+0 accepted | rejected:
 * N missing-inputs" every pass). The daemon sets the hook to its IBD flag
 * (the tip older than maxtipage); with it set, a tx inv is dropped whole --
 * not noted, not requested -- and the block entries are still scanned. */
int (*txrelay_in_ibd_hook)(void) = 0;
static long txr_ibd_dropped = 0;
long txrelay_ibd_dropped_count(void){ return txr_ibd_dropped; }
/* ---- 2026-09-10, CORE_DIVERGENCES row 2: the request queue drains --------
 * Core's TxRequestTracker keeps every announcement and requests as the
 * in-flight budget frees up. Ours requested at most TXR_MAX_REQ per pass and
 * left the rest noted as announced but never requested: 106 of a block's
 * missing transactions on production (2026-09-10 05:12Z). Each poll of a leg
 * now requests, from what that leg announced and nothing has fetched, up to
 * TXR_MAX_REQ more while the per-peer in-flight budget (100) has room. */
static long txr_drained = 0;
long txrelay_drained_count(void){ return txr_drained; }
static int txr_drain_pending(int fd, void* mp, int outstanding){
    static u8 gd[1 + TXR_MAX_REQ*36];
    unsigned want = 0;
    for (int i = 0; i < TXR_WANT_MAX && want < TXR_MAX_REQ && outstanding + (int)want < 100; i++){
        txr_want_t* w = &txr_want_tab[i];
        if (!w->used || w->inflight) continue;
        int mine = 0; for (int k = 0; k < w->nfd; k++) if (w->fds[k] == fd) mine = 1;
        if (!mine || txr_want_tried(w, fd) || txr_nf_has(fd, w->hash) || txr_ring_lookup(w->hash, 0)) continue;   /* the drain is not a re-request after a timeout */
        unsigned long got_len;
        if (w->rtype == TXR_MSG_WITNESS_TX && mpool_get(mp, w->hash, &got_len)){ txr_want_forget(w); continue; }
        u8* o = gd + 1 + want*36;
        o[0] = (u8)w->rtype; o[1] = (u8)(w->rtype >> 8); o[2] = (u8)(w->rtype >> 16); o[3] = (u8)(w->rtype >> 24);
        memcpy(o + 4, w->hash, 32);
        txr_ring_add(w->hash);
        txr_want_note(w->hash, w->rtype, fd, 1);
        want++;
    }
    if (!want) return 0;
    gd[0] = (u8)want;
    if (p2p_write(fd, "getdata", 7, gd, 1 + want*36) <= 0) return 0;
    txr_drained += want;
    return (int)want;
}
/* ---- 2026-09-10: Core's shape at the tip ---------------------------------
 * Block announcements and pushed blocks reach the daemon from the SWEEP
 * instead of waiting for the leg's rotation turn (5-20 s behind Core on
 * production, measured against the oracle on the same box). An inv naming
 * a block and a pushed `headers` (the daemon sends sendheaders after the
 * handshake) name a block the daemon may not have; cmpctblock / blocktxn /
 * block are a high-bandwidth peer's push and its follow-ups. NULL = the
 * old discard. The hooks own the response; this file only recognises. */
void (*txrelay_on_block_inv)(int fd, const unsigned char hash[32]) = 0;
void (*txrelay_on_headers)(int fd, const unsigned char* hdrs81, unsigned long n) = 0;
long (*txrelay_on_cmpctblock)(int fd, const unsigned char* pl, unsigned long plen) = 0;
long (*txrelay_on_blocktxn)(int fd, const unsigned char* pl, unsigned long plen) = 0;
long (*txrelay_on_block)(int fd, const unsigned char* pl, unsigned long plen) = 0;
/* 2026-09-10: the peer's sendcmpct arrives right after verack, and since the
 * sweep reads a leg before its first pass, the sync drains that used to
 * record it never saw it -- every leg installed since #159 fetched FULL
 * blocks (11.5 s for 1.6 MB from one peer on block 966,302). */
void (*txrelay_on_sendcmpct)(int fd, const unsigned char* pl, unsigned long plen) = 0;
void (*txrelay_on_feefilter)(int fd, const unsigned char* pl, unsigned long plen) = 0;
void (*txrelay_on_addr_stats)(int fd, long processed, long rate_limited) = 0;
void (*txrelay_on_tx_accepted)(int fd) = 0;
void (*txrelay_on_inv_sent)(int fd, unsigned sent, int still_queued) = 0;
static void txr_block_inv_scan(int fd, const u8* pl, unsigned plen){
    if (!txrelay_on_block_inv) return;
    unsigned cc; unsigned long n = txr_varint(pl, pl + plen, &cc);
    if (!cc || n > 50000UL) return;
    for (unsigned long i = 0; i < n; i++){
        const u8* e = pl + cc + i*36; if (cc + (i+1)*36 > plen) break;
        unsigned t = (unsigned)e[0] | ((unsigned)e[1]<<8) | ((unsigned)e[2]<<16) | ((unsigned)e[3]<<24);
        if (t == 2u || t == 0x40000002u) txrelay_on_block_inv(fd, e + 4);   /* MSG_BLOCK / MSG_WITNESS_BLOCK */
    }
}
/* the command names compare WITH their terminator (2026-09-09: "block" vs "blocktxn") */
static int txr_block_msg(int fd, const char* cmd, const u8* pl, unsigned plen){
    if (!memcmp(cmd, "headers", 8)){
        unsigned cc; unsigned long n = txr_varint(pl, pl + plen, &cc);
        if (cc && n && n <= 2000UL && cc + n * 81 <= plen && txrelay_on_headers) txrelay_on_headers(fd, pl + cc, n);
        return 1;
    }
    if (!memcmp(cmd, "cmpctblock", 11)){ if (txrelay_on_cmpctblock) txrelay_on_cmpctblock(fd, pl, plen); return 1; }
    if (!memcmp(cmd, "blocktxn", 9)){ if (txrelay_on_blocktxn) txrelay_on_blocktxn(fd, pl, plen); return 1; }
    if (!memcmp(cmd, "block", 6)){ if (txrelay_on_block) txrelay_on_block(fd, pl, plen); return 1; }
    if (!memcmp(cmd, "sendcmpct", 10)){ if (txrelay_on_sendcmpct) txrelay_on_sendcmpct(fd, pl, plen); return 1; }
    /* feefilter (BIP133): the peer's minimum relay rate, for getpeerinfo's
     * minfeefilter. We already SEND one; nothing read the peer's. */
    if (!memcmp(cmd, "feefilter", 10)){ if (txrelay_on_feefilter) txrelay_on_feefilter(fd, pl, plen); return 1; }
    return 0;
}
static u8 txr_pl[TXR_PAYLOAD_CAP];      /* the sweep's payload buffer (the worker is single-threaded) */
/* 2026-09-10, CORE_DIVERGENCES row 5: where did a transaction a block
 * carried, and the mempool did not hold, go? 4 refused by policy (the shared
 * recent-rejects filter), 3 parked as an orphan, 2 requested and never
 * answered (in flight, or in the request ring), 1 announced by a leg but
 * never requested, 0 never announced to us at all. */
extern int serve_reject_has(const unsigned char txid[32]) __attribute__((weak));
int txrelay_classify_missing(const unsigned char* tx, unsigned long len){
    static u8 scratch[2000*81 + 8];
    u8 txid[32], wtxid[32];
    if (len < 60 || tx_txid(txid, tx, len, scratch, sizeof scratch) != 1) return 0;
    { extern void sha256d(u8 out[32], const void* p, unsigned long n); sha256d(wtxid, tx, len); }
    if (serve_reject_has && (serve_reject_has(wtxid) || serve_reject_has(txid))) return 4;   /* MPL-1: refusals are filed by wtxid */
    for (int i = 0; i < TXR_ORPHAN_MAX; i++) if (txr_orph[i].buf && !memcmp(txr_orph[i].txid, txid, 32)) return 3;
    txr_want_t* w = txr_want_find(txid); if (!w) w = txr_want_find(wtxid);
    if (txr_ring_has(txid) || txr_ring_has(wtxid) || (w && w->inflight)) return 2;
    if (w) return 1;
    return 0;
}
/* a block-relay-only leg's sweep: what is already buffered, blocks only --
 * ping/pong, block invs, pushed headers, compact blocks and their follow-ups;
 * a tx inv is ignored (we told the peer fRelay=0) */
long txrelay_poll_block_only_leg(int fd){
    char cmd[12]; unsigned plen; long seen = 0;
    for (int msgs = 0; msgs < TXR_MAX_MSGS; msgs++){
        if (!txr_v2_buffered(fd)){
            struct pollfd pf = { fd, POLLIN, 0 };
            if (poll(&pf, 1, 0) <= 0 || !(pf.revents & POLLIN)) break;
        }
        if (p2p_read(fd, cmd, txr_pl, sizeof txr_pl, &plen) != 1) break;
        seen++;
        /* getpeerinfo bytesrecv_per_msg: the command is in hand here, and the
         * asm read path has two exits whose frames are not worth disturbing. */
        if (rpc_note_msg_recv) rpc_note_msg_recv(fd, cmd, plen);
        if (!memcmp(cmd, "ping", 5)){ if (plen == 8) p2p_write(fd, "pong", 4, txr_pl, 8); continue; }
        if (!memcmp(cmd, "pong", 5)){ if (plen == 8 && txrelay_on_pong) txrelay_on_pong(fd, txr_pl); continue; }
        if (!memcmp(cmd, "inv", 4)){ txr_block_inv_scan(fd, txr_pl, plen); continue; }
        txr_block_msg(fd, cmd, txr_pl, plen);
    }
    return seen;
}
/* One received transaction through the relay pipeline: validate against the
 * live set, then announce / cascade orphans / 1p1c / park and fetch parents.
 *
 * fd >= 0: it came in on this outbound leg (txrelay_poll_leg), and a missing
 * parent is requested from the same leg, as Core asks the peer that sent the
 * orphan. fd < 0: an inbound serve child handed it over (daemon/tx_handoff.c)
 * -- that peer's socket belongs to another process, so missing parents go
 * through the want table to whichever live leg can serve them, and the
 * accept is announced through the shared ann ring under the child's slot
 * (src_slot), which is what keeps it from being announced back to the peer
 * that sent it. *outstanding counts getdata entries written on fd. */
extern void txann_set_my_slot(int slot) __attribute__((weak));
static long txr_rej_filtered;              /* MPL-1: copies dropped by the reject filter */
long txrelay_reject_filtered_count(void){ return txr_rej_filtered; }
static long txr_take_tx(void* mp, const u8* pl, unsigned long plen, int fd, int src_slot, int* outstanding){
    static u8 scratch[2000*81 + 8];      /* worker is single-threaded */
    long accepted = 0;
    u8 txid[32], wtxid[32];
    if (plen < 60 || tx_txid(txid, pl, plen, scratch, sizeof scratch) != 1) return 0;
    { extern void sha256d(u8 out[32], const void* p, unsigned long n);
      sha256d(wtxid, pl, plen);                     /* BIP339 announcements key by this */
      txr_want_clear(txid); txr_want_clear(wtxid); }
    int peer = txr_peer_key(fd, src_slot);
    /* MPL-1 (audit 2026-10-23): a transaction we already refused is dropped
     * before anything else is spent on it, requested or not -- Core's
     * ReceivedTx (AlreadyHaveTx on the wtxid against the recent-rejects
     * filter). Only the request path consulted the filter, so pushing the
     * same invalid transaction unasked cost a full validation every time. By
     * WTXID, as Core: a txid entry would let a copy with a mangled witness
     * shut out the valid transaction. */
    if (serve_reject_has && serve_reject_has(wtxid)){ txr_rej_filtered++; return 0; }
    /* already in the pool (Core AlreadyHaveTx): two inbound peers can both
     * hand over the same tx before the first is accepted, and a duplicate
     * that reaches the policy check costs a full script verify and ends in
     * the recent-rejects filter as "txn-already-in-mempool" */
    { unsigned long have_len; if (mpool_get(mp, txid, &have_len)) return 0; }
    /* MPL-2: refused on fee alone since the last block -- not validated by
     * itself again (Core's reconsiderable filter); it can only go in with a
     * child, as a package */
    if (txr_recon_holds(wtxid)) return txr_try_1p1c(mp, txid, wtxid, pl, plen, peer);
    /* a handed-off tx is attributed to its inbound peer's slot for the one
     * validation: txann_push records it as the source (no echo to that peer,
     * and CC-3's last_tx_time eviction protection credits the right peer) */
    if (fd < 0 && txann_set_my_slot) txann_set_my_slot(src_slot);
    long r = tx_accept_validate_p2p(mp, txid, pl, plen);
    if (fd < 0 && txann_set_my_slot) txann_set_my_slot(-1);
    if (r == 1){
        accepted++;
        if (fd >= 0 && txrelay_on_tx_accepted) txrelay_on_tx_accepted(fd);   /* getpeerinfo last_transaction */
        if (txr_on_accept) txr_on_accept(txid, pl, plen);   /* -walletnotify */
        if (fd >= 0) txr_ann_add(txid, fd);   /* handed off: txann_worker_drain announces it from the ring */
        accepted += txr_orphan_resolve_ann(mp, txid, fd);   /* cascade waiting children */
    } else if (r == -28){
        /* fee-only reject -- the one verdict a CPFP child can overturn.
         * Remembered as reconsiderable (so a child turning up may fetch the
         * parent again, and the parent is not validated alone again); if a
         * child is already parked, the two go in together. */
        txr_recon_add(txid, wtxid);
        accepted += txr_try_1p1c(mp, txid, wtxid, pl, plen, peer);
    } else if (r == -25){
        /* missing inputs: ordinary out-of-order relay. Park the child and
         * fetch its parents from THIS leg right now -- the resolve sweep on
         * the parent's accept finishes the job. */
        u8 (*par)[32] = 0;
        u32 npar = txr_tx_parents(pl, plen, &par);
        /* Core (MempoolRejectedTx, fRejectedParents): a parent we already
         * refused means this child can never be valid -- do not park it, do
         * not chase its parents, and refuse it by txid AND wtxid (no witness
         * makes it acceptable) */
        for (u32 k = 0; k < npar && serve_reject_has; k++)
            if (serve_reject_has(par[k])){
                free(par);
                if (serve_reject_note){ serve_reject_note(txid); serve_reject_note(wtxid); }
                return 0;
            }
        txr_orphan_add(txid, wtxid, pl, plen, peer);
        static u8 gd[1 + TXR_MAX_REQ*36];
        unsigned want = 0;
        txr_cur_owner = peer;
        for (u32 k = 0; k < npar; k++){
            unsigned long got_len;
            /* a parent we rejected on fee alone is exactly the
             * one we DO want again, now that its child is here:
             * the ring would otherwise suppress the re-fetch
             * that 1p1c is built on */
            if (txr_ring_has(par[k]) && !txr_recon_allow_refetch(par[k])) continue;
            if (mpool_get(mp, par[k], &got_len)) continue;
            if (fd < 0 || txr_nf_has(fd, par[k])){
                /* THIS peer already notfounded that parent (or the
                 * peer is an inbound child's): do not ask it --
                 * route the request to another leg through the want
                 * table instead. */
                txr_want_note(par[k], TXR_MSG_WITNESS_TX, fd, 0);
                { txr_want_t* w = txr_want_find(par[k]);
                  if (w && !w->inflight){ txr_parent_req++; txr_want_failover(w); } }
                continue;
            }
            if (want >= TXR_MAX_REQ){
                /* MPL-7: every parent is chased, not just the first eight;
                 * past one message's worth they are noted against this leg
                 * and txr_drain_pending asks for them on its next polls */
                txr_want_note(par[k], TXR_MSG_WITNESS_TX, fd, 0);
                continue;
            }
            u8* o = gd + 1 + want*36;
            o[0] = (u8)(TXR_MSG_WITNESS_TX);       o[1] = 0;
            o[2] = 0; o[3] = (u8)(TXR_MSG_WITNESS_TX >> 24);
            memcpy(o + 4, par[k], 32);
            txr_ring_add(par[k]);
            txr_want_note(par[k], TXR_MSG_WITNESS_TX, fd, 1);
            want++;
        }
        txr_cur_owner = -1;
        free(par);
        if (want){
            gd[0] = (u8)want;
            if (p2p_write(fd, "getdata", 7, gd, 1 + want*36) > 0){
                *outstanding += (int)want; txr_parent_req += (long)want;
            }
        }
    }
    /* other rejects are counted in tx_accept's own summary */
    return accepted;
}

/* The worker's half of daemon/tx_handoff.c: validate what the inbound serve
 * children queued since the last rotation. Weak, so link sets without the
 * ring (the relay unit tests) build and simply drain nothing. */
extern long txho_drain(void (*fn)(const u8*, unsigned long, int, void*), void* ctx, long max) __attribute__((weak));
static long txr_handoff_accepted;
static void txr_handoff_one(const u8* tx, unsigned long len, int src_slot, void* mp){
    int unused = 0;
    txr_handoff_accepted += txr_take_tx(mp, tx, len, -1, src_slot, &unused);
}
long txrelay_drain_handoff(void* mp, long max){
    if (!txho_drain || !mp) return 0;
    txr_handoff_accepted = 0;
    txho_drain(txr_handoff_one, mp, max);
    return txr_handoff_accepted;
}

/* 2026-09-26: an fd the relay poll also watches while it waits for getdata
 * replies (the download worker's gettxout channel). When it becomes readable
 * the poll returns at once so the caller can answer; the outstanding replies
 * are carried to the next poll (txr_pend), as when the deadline passes. */
int txrelay_wake_fd = -1;
int txrelay_wake_pid = -1;       /* only the process that set it: forked helpers inherit the fd but do not answer */
long txrelay_poll_leg(int fd, void* mp, int max_ms){
    u8* pl = txr_pl;
    char cmd[12];
    unsigned plen;
    long accepted = 0;
    txr_note_leg(fd);
    txr_retry_timeouts(mp);
    int outstanding = txr_pend_get(fd);  /* getdata entries awaiting replies, carried from the last poll */
    txr_orphan_expire();
    txr_recon_expire();
    outstanding += txr_drain_pending(fd, mp, outstanding);   /* row 2: what this leg announced and nothing fetched */
    long long deadline = txr_now_ms() + max_ms;

    for (int msgs = 0; msgs < TXR_MAX_MSGS; msgs++){
        /* wait only while replies to OUR requests are outstanding;
         * otherwise just take what is already buffered */
        int wait = 0;
        if (outstanding > 0){
            long long left = deadline - txr_now_ms();
            if (left <= 0) break;
            wait = (int)left;
        }
        if (!txr_v2_buffered(fd)){
            int wk = txrelay_wake_fd >= 0 && txrelay_wake_pid == (int)getpid();
            struct pollfd pf[2] = { { fd, POLLIN, 0 }, { txrelay_wake_fd, POLLIN, 0 } };
            int pr = poll(pf, wk ? 2 : 1, wait);
            if (pr <= 0) break;
            if (wk && (pf[1].revents & POLLIN) && !(pf[0].revents & POLLIN)) break;   /* a query cuts the WAIT short; buffered leg messages are still read (bounded by TXR_MAX_MSGS) */
            if (!(pf[0].revents & POLLIN)) break;
        }
        if (p2p_read(fd, cmd, pl, TXR_PAYLOAD_CAP, &plen) != 1) break;
        /* getpeerinfo bytesrecv_per_msg: the command is in hand here, and the
         * asm read path has two exits whose frames are not worth disturbing. */
        if (rpc_note_msg_recv) rpc_note_msg_recv(fd, cmd, plen);

        if (!memcmp(cmd, "ping", 5)){
            /* consumed a keepalive meant for the sync loop -- answer it,
             * or the peer times this connection out */
            if (plen == 8) p2p_write(fd, "pong", 4, pl, 8);
            continue;
        }
        if (!memcmp(cmd, "pong", 5)){
            /* 2026-09-09: the reply to OUR ping (the daemon tracks liveness and
             * the round trip per leg, as Core does) */
            if (plen == 8 && txrelay_on_pong) txrelay_on_pong(fd, pl);
            continue;
        }
        if (!memcmp(cmd, "inv", 4)){
            unsigned cc;
            unsigned long n = txr_varint(pl, pl + plen, &cc);
            txr_block_inv_scan(fd, pl, plen);            /* 2026-09-10: a block inv is an announcement, blocksonly or not */
            if (txrelay_in_ibd_hook && txrelay_in_ibd_hook()){ txr_ibd_dropped += (long)n; continue; }   /* 2026-09-29: Core's rule -- no tx announcements are taken in IBD */
            if (txr_blocksonly()){                       /* -blocksonly: a tx inv from a leg we told fRelay=0 is a violation */
                for (unsigned long i = 0; i < n; i++){
                    const u8* e = pl + cc + i*36; if (cc + (i+1)*36 > plen) break;
                    unsigned t = (unsigned)e[0] | ((unsigned)e[1]<<8) | ((unsigned)e[2]<<16) | ((unsigned)e[3]<<24);
                    if (t == 1 || t == 5 || t == 0x40000001u) return -2;
                }
                continue;
            }
            if (!cc) continue;
            /* getdata payload: count(1) + 36 per entry */
            static u8 gd[1 + TXR_MAX_REQ*36];
            unsigned want = 0;
            /* ---- MEM-9: Core's own bounds on how much inv work a peer can
             * ask for ----
             *
             * MAX_INV_SZ is 50,000 and Core treats an oversize vector as
             * misbehaviour; MAX_PEER_TX_ANNOUNCEMENTS caps at 5,000 the
             * announcements it will track from one peer. This loop had
             * neither, and the `want < TXR_MAX_REQ` cap below does not bound
             * it either, because an entry that is already known or already
             * requested `continue`s WITHOUT counting -- so the per-entry work
             * ran for all ~58,000 entries of a 2 MB message.
             *
             * The indexed lookups above make each entry cheap; these bounds
             * make the COUNT bounded too, which is the half an index cannot
             * fix. Both are needed: 58,000 cheap lookups, 64 messages per
             * pass, is still work a peer chose for us. */
            if (n > 50000UL){
                fprintf(stderr, "[txrelay] inv from fd %d announces %lu entries (Core MAX_INV_SZ is 50000): ignoring the message\n",
                        fd, n);
                continue;
            }
            unsigned long scanned_cap = n < 5000UL ? n : 5000UL;
            /* 2026-09-10: every entry is NOTED (Core keeps every announcement);
             * only the request stops at the per-pass and per-peer caps, and
             * txr_drain_pending requests the rest on later polls */
            for (unsigned long i = 0; i < scanned_cap; i++){
                const u8* e = pl + cc + i*36;
                if (e + 36 > pl + plen) break;
                unsigned type = (unsigned)e[0] | (unsigned)e[1]<<8 |
                                (unsigned)e[2]<<16 | (unsigned)e[3]<<24;
                /* accept BOTH txid (MSG_TX) and wtxid (MSG_WTX, BIP339)
                 * announcements; blocks are headers-driven keep-up */
                unsigned req_type;
                if (type == TXR_MSG_TX) req_type = TXR_MSG_WITNESS_TX;   /* request witness form */
                else if (type == TXR_MSG_WTX) req_type = TXR_MSG_WTX;    /* wtxid: the getdata echoes it */
                else continue;
                unsigned long got_len;
                /* MPL-1: Core's AlreadyHaveTx -- an announcement of a hash we
                 * refused is not requested, nor remembered (by txid this only
                 * matches a transaction without a witness, as in Core) */
                if (serve_reject_has && serve_reject_has(e + 4)) continue;
                txr_want_note(e + 4, req_type, fd, 0);           /* remember the announcer either way */
                if (want >= TXR_MAX_REQ || outstanding + (int)want >= 100) continue;   /* the caps: noted, requested by the drain later */
                if (txr_ring_has(e + 4)) continue;     /* recently requested */
                /* pool-dedup only makes sense for a txid announcement; a
                 * wtxid keys differently, so a wtxid we already hold may be
                 * re-fetched once -- tx_accept's own dedup absorbs it */
                if (type == TXR_MSG_TX && mpool_get(mp, e + 4, &got_len)) continue;
                u8* o = gd + 1 + want*36;
                o[0] = (u8)req_type; o[1] = (u8)(req_type >> 8);
                o[2] = (u8)(req_type >> 16); o[3] = (u8)(req_type >> 24);
                memcpy(o + 4, e + 4, 32);
                txr_ring_add(e + 4);
                txr_want_note(e + 4, req_type, fd, 1);
                want++;
            }
            if (want){
                gd[0] = (u8)want;
                if (p2p_write(fd, "getdata", 7, gd, 1 + want*36) > 0)
                    outstanding += (int)want;
            }
            continue;
        }
        if (!memcmp(cmd, "tx", 3)){
            if (txr_blocksonly()) return -2;             /* Core: "transaction sent in violation of protocol" */
            if (outstanding > 0) outstanding--;
            accepted += txr_take_tx(mp, pl, plen, fd, -1, &outstanding);
            continue;
        }
        if (!memcmp(cmd, "getdata", 8)){
            /* a peer we announced to is asking: serve MSG_TX/MSG_WITNESS_TX
             * from the pool (we store the full witness serialization), and
             * answer misses with one notfound so the peer's in-flight
             * bookkeeping is not left hanging. Block-type entries are not
             * ours -- the serve path owns those. */
            unsigned cc;
            unsigned long n = txr_varint(pl, pl + plen, &cc);
            if (!cc) continue;
            static u8 nf[1 + TXR_MAX_REQ*36];
            unsigned nmiss = 0;
            for (unsigned long i = 0; i < n && i < TXR_MAX_REQ; i++){
                const u8* e = pl + cc + i*36;
                if (e + 36 > pl + plen) break;
                unsigned type = (unsigned)e[0] | (unsigned)e[1]<<8 |
                                (unsigned)e[2]<<16 | (unsigned)e[3]<<24;
                if (type != TXR_MSG_TX && type != TXR_MSG_WITNESS_TX && type != TXR_MSG_WTX) continue;
                unsigned long got_len = 0;
                const u8* bytes = 0;
                u8 tid[32];
                const u8* served_id = e + 4;              /* the txid, for the unbroadcast set */
                if (type == TXR_MSG_WTX){                 /* BIP339: the wtxid we announced -> txid -> pool */
                    if (txann_txid_for_wtxid && txann_txid_for_wtxid(e + 4, tid)){ bytes = mpool_get(mp, tid, &got_len); served_id = tid; }
                } else bytes = mpool_get(mp, e + 4, &got_len);
                if (bytes && got_len){
                    /* MEM-24 (audit 2026-09-03): a bare MSG_TX (witness bit
                     * CLEAR) asks for the NON-WITNESS serialization. Core
                     * serializes TX_NO_WITNESS for it; this served the stored
                     * witness bytes to everyone, which a strict pre-segwit
                     * peer -- the only kind that asks with type 1 -- cannot
                     * parse.
                     *
                     * This file's own header states the rule from the other
                     * side: "requesting type 1 hands back the WITNESS-STRIPPED
                     * serialization" is why the FETCH path asks for
                     * MSG_WITNESS_TX. The receive half knew what type 1 means;
                     * the serve half did not.
                     *
                     * Same shape as the block arm in bitcoin_serve.asm, which
                     * has always stripped for a bare MSG_BLOCK. A strip
                     * failure serves NOTHING rather than the wrong form. */
                    if (type == TXR_MSG_TX){
                        static u8 stripped[TXR_MAX_TX_BYTES];
                        long sl = strip_witness(bytes, (long long)got_len,
                                                stripped, (long)sizeof stripped);
                        if (sl > 0){ p2p_write(fd, "tx", 2, stripped, (unsigned)sl); txr_served(served_id); }
                        else { memcpy(nf + 1 + nmiss*36, e, 36); nmiss++; }
                    } else {
                        p2p_write(fd, "tx", 2, bytes, (unsigned)got_len);
                        txr_served(served_id);
                    }
                } else {
                    memcpy(nf + 1 + nmiss*36, e, 36);
                    nmiss++;
                }
            }
            if (nmiss){ nf[0] = (u8)nmiss; p2p_write(fd, "notfound", 8, nf, 1 + nmiss*36); }
            continue;
        }
        if (!memcmp(cmd, "notfound", 9)){
            if (outstanding > 0) outstanding = 0;      /* stop waiting */
            unsigned cc;
            unsigned long n = txr_varint(pl, pl + plen, &cc);
            for (unsigned long i = 0; cc && i < n; i++){
                const u8* e = pl + cc + i*36;
                if (e + 36 > pl + plen) break;
                unsigned type = (unsigned)e[0] | (unsigned)e[1]<<8 | (unsigned)e[2]<<16 | (unsigned)e[3]<<24;
                if (type == TXR_MSG_TX || type == TXR_MSG_WITNESS_TX || type == TXR_MSG_WTX){
                    txr_ring_del(e + 4); txr_notfound_seen++;
                    txr_nf_note(fd, e + 4);                   /* never ask this peer for it again */
                    { txr_want_t* w = txr_want_find(e + 4);       /* this peer cannot serve it: ask another NOW */
                      if (w && w->inflight && w->req_fd == fd) txr_want_failover(w); }
                }
            }
            continue;
        }
        if (!memcmp(cmd, "addr", 5) || !memcmp(cmd, "addrv2", 7)){
            long added = txr_addr_ingest(fd, cmd, pl, plen);
            if (added > 0)
                fprintf(stderr, "[txrelay] %s gossip: +%ld address(es) to the book\n", cmd, added);
            continue;
        }
        /* headers / cmpctblock / blocktxn / block: the daemon's hooks
         * (2026-09-10); anything else is the discard the sync drains apply */
        txr_block_msg(fd, cmd, pl, plen);
    }
    txr_pend_set(fd, outstanding);
    return accepted;
}

/* Relay-pool counters for the heartbeat. These existed from the start but
 * nothing ever read them, so the orphan pool's behaviour was invisible in
 * the log -- a pool that was silently dropping everything would have looked
 * exactly like a quiet one. Returns non-zero if anything is worth printing. */
long txrelay_notfound_count(void){ return txr_notfound_seen; }
/* The second stats line: why orphans dropped, and how the parent fetching went. */
void txrelay_stats2(long* ttl, long* evict, long* reject, long* parent_req, long* notfound, long* refetch){
    if (ttl) *ttl = txr_drop_ttl;
    if (evict) *evict = txr_drop_evict;
    if (reject) *reject = txr_drop_reject;
    if (parent_req) *parent_req = txr_parent_req;
    if (notfound) *notfound = txr_notfound_seen;
    if (refetch) *refetch = txr_req_refetch;
}
long txrelay_stats(long* parked, long* resolved, long* dropped,
                   long* p1c_ok, long* p1c_fail, long* orphans_held){
    long held = 0;
    for (int i = 0; i < TXR_ORPHAN_MAX; i++) if (txr_orph[i].buf) held++;
    if (parked)   *parked   = txr_orph_parked;
    if (resolved) *resolved = txr_orph_resolved;
    if (dropped)  *dropped  = txr_orph_dropped;
    if (p1c_ok)   *p1c_ok   = txr_1p1c_ok;
    if (p1c_fail) *p1c_fail = txr_1p1c_fail;
    if (orphans_held) *orphans_held = held;
    return txr_orph_parked || txr_1p1c_ok || txr_1p1c_fail || held;
}

/* ---- MEM-9 test hooks ----------------------------------------------------
 * The request ring and the want table are file-local, and their hash index is
 * a pure accelerator: it must answer EXACTLY what the linear scan answered.
 * That is a property worth pinning directly rather than inferring from the
 * relay's end-to-end behaviour, so these expose the four operations. They are
 * the same shape as txrelay_test_set_req_ttl_ms and txrelay_debug_dump above:
 * test-only entry points, no state of their own. */
int  txrelay_test_ring_has(const u8* h){ return txr_ring_has(h); }
void txrelay_test_ring_add(const u8* h){ txr_ring_add(h); }
void txrelay_test_ring_del(const u8* h){ txr_ring_del(h); }
int  txrelay_test_ring_size(void){ return (int)TXR_RING; }
int  txrelay_test_want_present(const u8* h){ return txr_want_find(h) != 0; }
void txrelay_test_want_note(const u8* h, int fd){ txr_want_note(h, TXR_MSG_WITNESS_TX, fd, 0); }
void txrelay_test_want_clear(const u8* h){ txr_want_clear(h); }
int  txrelay_test_want_max(void){ return (int)TXR_WANT_MAX; }
/* The ORIGINAL linear scans, kept for the differential in
 * tests/test_txrelay_invscale.c. The whole claim of MEM-9's index is that it
 * answers exactly what these answered, so the test compares them on every
 * query of a randomized workload rather than trying to hand-construct the
 * one interleaving that would break a chain. */
int txrelay_test_ring_has_linear(const u8* txid){
    for (unsigned i = 0; i < TXR_RING; i++)
        if (!memcmp(txr_ring[i], txid, 8)){
            if (txr_now_ms() - txr_ring_t[i] < txr_req_ttl_ms) return 1;
            return 0;
        }
    return 0;
}
int txrelay_test_want_present_linear(const u8* h){
    for (int i = 0; i < TXR_WANT_MAX; i++)
        if (txr_want_tab[i].used && !memcmp(txr_want_tab[i].hash, h, 32)) return 1;
    return 0;
}
