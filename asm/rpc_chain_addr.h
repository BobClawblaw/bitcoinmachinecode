/* rpc_chain_addr.h - extracted from rpc_chain.c (v0.4.0):
 * live addrindex extension RPCs, gettxoutsetinfo, and scantxoutset. */
/* ---- EXTENSION RPCs: the live address index --------------------------------
 * Bitcoin Core has NO address index and no RPC of these names; these exist in
 * the spirit of the old addrindex patch set (getaddressbalance /
 * getaddresstxids) and are served from daemon/addr_index_tail.c's journal.
 * They answer only when the operator enabled addrindex=1; otherwise the error
 * says exactly how to turn the index on. Input: a single address string, an
 * array of addresses, or the addrindex patch's {"addresses":[...]} object.
 * getaddressbalance: {"balance","received","utxos"} summed over the inputs
 * (satoshis; "received" = every output ever created for the address).
 * getaddresstxids: deduplicated txids (display hex) of every transaction that
 * created an output for -- or spent one from -- the given addresses, in index
 * (chain) order. */
extern long axt_read_address(int type, const unsigned char hash[32],
                             unsigned long long* balance, unsigned long long* received,
                             long* nutxo, unsigned char* txids, long txid_cap);
extern long axt_probe_covered(void);

#define AXR_TXID_CAP 100000
#include "daemon/addr_hist_fmt.h"    /* ah_lookup / ah_to_height / ah_available: the history runs */
#include "daemon/addr_index_fmt.h"   /* AXF_OP_* : the journal records */
#include "daemon/txi_format.h"       /* txi_rd_varint */

/* collect the address strings from any accepted param shape; returns count
 * or -1 on a malformed request */
static long axr_collect(const rj_val* params, const rj_val** out, long cap){
    if (!params || params->typ != RJ_ARR || params->nitems < 1) return -1;
    const rj_val* a = params->items[0];
    if (a->typ == RJ_STR){ out[0] = a; return 1; }
    if (a->typ == RJ_OBJ){
        const rj_val* arr = rj_obj_get((rj_val*)a, "addresses");
        if (!arr || arr->typ != RJ_ARR) return -1;
        a = arr;
    }
    if (a->typ != RJ_ARR) return -1;
    long n = 0;
    for (unsigned long i = 0; i < a->nitems && n < cap; i++){
        if (a->items[i]->typ != RJ_STR) return -1;
        out[n++] = a->items[i];
    }
    return n;
}

/* decode one address into the index key; 1 ok / 0 invalid */
static int axr_key(const char* addr, int* type, unsigned char key[32]){
    int t = 0; unsigned char ver, h160[20], prog[32];
    if (!wallet_validate_address(addr, &t, &ver, h160, prog)) return 0;
    if (t < 1 || t > 5) return 0;               /* WAL_ADDR_* 1..5 == AXF_* */
    memset(key, 0, 32);
    if (t == 4 || t == 5) memcpy(key, prog, 32);        /* P2WSH / P2TR */
    else                  memcpy(key, h160, 20);        /* 20-byte types */
    *type = t;
    return 1;
}

static int axr_enabled(long* ec, const char** em){
    if (axt_probe_covered() >= 0 || ah_available()) return 1;
    *ec = -1;
    *em = "Address index not available (extension; set addrindex=1 in bitcoin.conf "
          "before the node syncs -- Core itself has no address index)";
    return 0;
}

/* ---- 2026-09-16: balances and txids from the history RUNS + the journal --
 * The journal (addrindex.tail) used to hold the whole chain and every query
 * scanned all of it (89 GB at 43% of mainnet on run 24: one getaddressbalance
 * starved the sync for ten minutes). Now the trailing builder folds it into
 * sorted history runs (addr_hist_fmt.h) and rotates the journal, so a query
 * is: the key's events from the runs (sparse-indexed), then the journal
 * above the runs' reach. Balance = funds - spends, received = funds, utxos =
 * #funds - #spends; the two sources carry the same facts in two shapes
 * (events name the transaction by (height, txpos); journal records carry
 * the txid), so getaddresstxids resolves a run event's txid by reading its
 * block -- one read per distinct height, cached across the call. */
extern long axt_read_events(int type, const unsigned char hash[32], long min_height,
                            int (*cb)(void* ctx, int op, const unsigned char txid[32], unsigned vout, unsigned long long value, unsigned height), void* ctx);
typedef struct { unsigned long long bal_fund, bal_spend; long nfund, nspend; unsigned char* txids; long ntxid, cap;
                 long lo, hi;   /* txid window, inclusive; hi < 0 = open end */ } axr_acc;
/* Deduplication used to be a linear scan of everything pushed so far, which is
 * O(n^2) in the number of distinct txids: at the AXR_TXID_CAP of 100,000 that
 * is 5e9 32-byte compares for one call. An open-addressed set keyed on the
 * first 8 bytes of the txid makes it O(n). The table holds indices into
 * a->txids (so the txid bytes live in one place) and is reset per call --
 * the RPC server services one call at a time on one thread, which is what
 * lets it be static, exactly as axr_txid_at's block cache below is. */
#define AXR_TXID_HASHN (1u << 18)          /* > 2 * AXR_TXID_CAP, power of two */
static int32_t axr_txid_tab[AXR_TXID_HASHN];
static void axr_txid_reset(void){ memset(axr_txid_tab, 0xff, sizeof axr_txid_tab); }
static void axr_txid_push(axr_acc* a, const unsigned char txid[32]){
    if (a->cap <= 0 || a->ntxid >= a->cap) return;
    uint64_t k; memcpy(&k, txid, 8);
    uint32_t i = (uint32_t)((k * 0x9E3779B97F4A7C15ULL) >> 46) & (AXR_TXID_HASHN - 1);
    while (axr_txid_tab[i] >= 0){
        if (!memcmp(a->txids + (size_t)axr_txid_tab[i] * 32, txid, 32)) return;   /* already have it */
        i = (i + 1) & (AXR_TXID_HASHN - 1);
    }
    memcpy(a->txids + a->ntxid * 32, txid, 32);
    axr_txid_tab[i] = (int32_t)a->ntxid;
    a->ntxid++;
}
static int axr_tail_cb(void* ctx, int op, const unsigned char txid[32], unsigned vout, unsigned long long value, unsigned height){
    axr_acc* a = ctx; (void)vout;
    /* The balance is a property of the whole address and is always summed over
     * everything; only the txid LIST is windowed. */
    int in = ((long)height >= a->lo) && (a->hi < 0 || (long)height <= a->hi);
    if (op == AXF_OP_ADD){ a->bal_fund += value; a->nfund++; if (in) axr_txid_push(a, txid); }
    else if (op == AXF_OP_DEL){ a->bal_spend += value; a->nspend++; }
    else if (op == AXF_OP_TOUCH){ if (in) axr_txid_push(a, txid); }
    return 1;
}
/* the txid of the txpos-th transaction of block h (wire order), or 0.
 *
 * This used to compute tx_txid() for EVERY transaction in the block in order
 * to return one of them. A modern block carries ~3,000 transactions, so one
 * event cost ~3,000 double-SHA256 passes over full transaction bytes, and the
 * cache held a single height -- so a getaddresstxids over N distinct heights
 * hashed N whole blocks. Measured on run 26 at the tip, that was 13 s for a
 * busy address and 15 s for a nearly empty one: the cost tracked how many
 * BLOCKS the address touched, not how many events it had, which is the shape
 * that gave it away.
 *
 * Now the block is walked once per height to record each transaction's extent
 * -- pointer arithmetic, no hashing -- and a txid is computed lazily, only for
 * the txpos actually asked for, then memoised. Several events in one block
 * still share the walk, which is what the original cache was for.
 *
 * Only the transaction EXTENTS are cached, not the bytes. Copying each block
 * out cost more than it saved on an address that touches ~100,000 distinct
 * heights -- that is ~100,000 whole-block memcpys. (*cur_bb_h()) says which
 * block the shared buffer holds, so the lazy hash re-reads only when something
 * else has been through the buffer since the parse, which inside one query is
 * never. */
static int axr_txid_at(long h, long txpos, unsigned char out[32]){
    static long cached_h = -1; static long cached_n, cached_cap;
    static unsigned char* cached;        /* cached_cap * 32 txids                 */
    static unsigned char* have;          /* cached_cap flags: txid computed yet   */
    static unsigned long* txoff;         /* per-tx offset into the block          */
    static unsigned long* txlen;         /* per-tx length                         */
    if (h != cached_h){
        cached_h = -1;                   /* invalid until the walk completes */
        long blen = read_block(h); if (blen < 81) return 0;
        const u8* blk = CUR_BB;
        const u8* p = blk + 80; const u8* end = blk + blen; uint64_t cc;
        uint64_t ntx = txi_rd_varint(p, end, &cc); if (!cc) return 0; p += cc;
        if ((long)ntx > cached_cap){
            long cap = (long)ntx + 64;
            unsigned char* c1 = realloc(cached, (size_t)cap * 32); if (!c1) return 0; cached = c1;
            unsigned char* h1 = realloc(have, (size_t)cap);        if (!h1) return 0; have = h1;
            unsigned long* o1 = realloc(txoff, (size_t)cap * sizeof *txoff); if (!o1) return 0; txoff = o1;
            unsigned long* l1 = realloc(txlen, (size_t)cap * sizeof *txlen); if (!l1) return 0; txlen = l1;
            cached_cap = cap;
        }
        cached_n = 0;
        for (uint64_t t = 0; t < ntx; t++){
            const u8* s0 = p;
            if (p + 4 > end) return 0;
            p += 4;
            int sw = (p + 2 <= end && p[0] == 0x00 && p[1] == 0x01);
            if (sw) p += 2;
            uint64_t nin = txi_rd_varint(p, end, &cc); if (!cc) return 0;
            p += cc;
            for (uint64_t i = 0; i < nin; i++){ if (p + 36 > end) return 0; p += 36; uint64_t sl = txi_rd_varint(p, end, &cc); if (!cc) return 0; p += cc + sl + 4; if (p > end) return 0; }
            uint64_t nout = txi_rd_varint(p, end, &cc); if (!cc) return 0;
            p += cc;
            for (uint64_t i = 0; i < nout; i++){ if (p + 8 > end) return 0; p += 8; uint64_t sl = txi_rd_varint(p, end, &cc); if (!cc) return 0; p += cc + sl; if (p > end) return 0; }
            if (sw){ for (uint64_t i = 0; i < nin; i++){ uint64_t items = txi_rd_varint(p, end, &cc); if (!cc) return 0; p += cc; for (uint64_t k = 0; k < items; k++){ uint64_t il = txi_rd_varint(p, end, &cc); if (!cc) return 0; p += cc + il; if (p > end) return 0; } } }
            if (p + 4 > end) return 0;
            p += 4;
            txoff[cached_n] = (unsigned long)(s0 - blk);
            txlen[cached_n] = (unsigned long)(p - s0);
            cached_n++;
        }
        memset(have, 0, (size_t)cached_n);
        cached_h = h;
    }
    if (txpos < 0 || txpos >= cached_n) return 0;
    if (!have[txpos]){
        static u8 scratch[4u << 20];
        /* the extents are this block's; make sure the shared buffer still is */
        if ((*cur_bb_h()) != h && read_block(h) < 81) return 0;
        if (tx_txid(cached + (size_t)txpos * 32, CUR_BB + txoff[txpos], txlen[txpos], scratch, sizeof scratch) != 1) return 0;
        have[txpos] = 1;
    }
    memcpy(out, cached + (size_t)txpos * 32, 32);
    return 1;
}
/* runs + journal for one key. txid_cap 0 = counts only. -1 on a read failure */
/* runs + journal for one key, into an accumulator that may already hold txids
 * from a previous address in the same call (ntxid_seed). [lo,hi] windows the
 * TXID LIST only -- hi < 0 means "to the tip". Windowing before axr_txid_at is
 * the point of it: an event outside the window costs nothing, where resolving
 * its txid costs a block read. */
static long axr_read(int type, const unsigned char key[32], axr_acc* a, unsigned char* txids, long txid_cap,
                     long ntxid_seed, long lo, long hi){
    memset(a, 0, sizeof *a); a->txids = txids; a->cap = txid_cap;
    a->ntxid = ntxid_seed; a->lo = lo; a->hi = hi;
    const ah_event* ev = 0; long n = ah_lookup((uint8_t)type, key, &ev);
    long runs_to = ah_to_height();
    for (long i = 0; i < n; i++){
        ah_event e; memcpy(&e, (const unsigned char*)ev + i * AH_EVENT_BYTES, sizeof e);
        if (e.kind == AH_FUND){ a->bal_fund += e.value; a->nfund++; } else { a->bal_spend += e.value; a->nspend++; }
        if (txid_cap > 0 && a->ntxid < txid_cap && (long)e.height >= lo && (hi < 0 || (long)e.height <= hi)){
            unsigned char t[32]; if (axr_txid_at((long)e.height, (long)e.txpos, t)) axr_txid_push(a, t);
        }
    }
    /* A journal read failure must NEVER be swallowed. This used to be
     * `... < 0 && n < 0`, so whenever the history runs had anything at all the
     * journal's error was discarded and the answer was computed from the runs
     * alone -- a confidently wrong balance, with no error and nothing logged.
     * That is exactly how the pread() truncation below went unseen: once the
     * journal passed 2 GB every query silently ignored up to a full run
     * interval of address activity. A failure here is an error to the caller. */
    if (axt_read_events(type, key, runs_to, axr_tail_cb, a) < 0) return -1;
    /* ah_lookup answers -1 both for "the runs are unreadable" and for "there
     * are no run files", and the second is the normal state of a node that has
     * not built its first history run yet -- the whole early sync. Only the
     * first is an error, so ask whether runs exist before treating it as one.
     * Getting this wrong made every address query fail on a journal-only node. */
    if (n < 0 && ah_available()) return -1;
    return a->ntxid;
}

static int cmd_getaddressbalance(const rj_val* params, rj_val** res, long* ec, const char** em){
    const rj_val* addrs[64];
    long na = axr_collect(params, addrs, 64);
    if (na < 1){ *ec = -8; *em = "getaddressbalance(address | [addresses] | {\"addresses\":[...]})"; return 0; }
    if (!axr_enabled(ec, em)) return 0;
    unsigned long long bal = 0, rcv = 0; long utxos = 0;
    for (long i = 0; i < na; i++){
        int t; unsigned char key[32];
        if (!axr_key(addrs[i]->str, &t, key)){ *ec = -5; *em = "Invalid address"; return 0; }
        axr_acc a;
        if (axr_read(t, key, &a, 0, 0, 0, 0, -1) < 0){ *ec = -1; *em = "Address index unreadable"; return 0; }
        bal += a.bal_fund - a.bal_spend; rcv += a.bal_fund; utxos += a.nfund - a.nspend;
    }
    rj_val* o = rj_obj();
    rj_obj_set(o, "balance",  rj_numf("%llu", bal));
    rj_obj_set(o, "received", rj_numf("%llu", rcv));
    rj_obj_set(o, "utxos",    rj_numf("%ld", utxos));
    *res = o;
    return 1;
}

/* getaddresstxids(address | [addresses] | {"addresses":[...], "start":h, "end":h})
 *
 * `start`/`end` are inclusive block heights and page the result the way the
 * addrindex patch set and its descendants do -- Core has no address index, so
 * that lineage is the only convention there is to match. Both are optional:
 * without them the call behaves exactly as before, up to AXR_TXID_CAP txids.
 *
 * The window is not sugar over a full read. It is applied BEFORE a run event's
 * txid is resolved, and resolving one costs a block read: on run 26 at the tip
 * an unwindowed query for a heavily-used address resolved 100,000 txids from
 * 100,000 distinct blocks across a 716 GB archive. Asking for a range of
 * heights reads only that range's blocks.
 *
 * Dedup spans the whole call through one hash set (axr_txid_reset once, and
 * each address seeded with the running count), so the result is unique across
 * addresses. It used to be a strcmp() scan of the JSON array built so far --
 * O(n^2), ~5e9 compares at the cap, the same shape as the two other quadratic
 * dedups this path had. */
static int cmd_getaddresstxids(const rj_val* params, rj_val** res, long* ec, const char** em){
    const rj_val* addrs[64];
    long na = axr_collect(params, addrs, 64);
    if (na < 1){ *ec = -8; *em = "getaddresstxids(address | [addresses] | {\"addresses\":[...], \"start\":h, \"end\":h})"; return 0; }
    if (!axr_enabled(ec, em)) return 0;
    long lo = 0, hi = -1;
    if (params->items[0]->typ == RJ_OBJ){
        const rj_val* s = rj_obj_get((rj_val*)params->items[0], "start");
        const rj_val* e = rj_obj_get((rj_val*)params->items[0], "end");
        if (s && s->typ != RJ_NULL){
            if (s->typ != RJ_NUM){ *ec = -3; *em = "start must be a block height"; return 0; }
            lo = (long)strtoll(s->str, NULL, 10);
            if (lo < 0){ *ec = -8; *em = "start must not be negative"; return 0; }
        }
        if (e && e->typ != RJ_NULL){
            if (e->typ != RJ_NUM){ *ec = -3; *em = "end must be a block height"; return 0; }
            hi = (long)strtoll(e->str, NULL, 10);
            if (hi < 0){ *ec = -8; *em = "end must not be negative"; return 0; }
        }
        if (hi >= 0 && hi < lo){ *ec = -8; *em = "end must not be below start"; return 0; }
    }
    static unsigned char txids[AXR_TXID_CAP * 32];
    axr_txid_reset();
    long total = 0;
    for (long i = 0; i < na; i++){
        int t; unsigned char key[32];
        if (!axr_key(addrs[i]->str, &t, key)){ *ec = -5; *em = "Invalid address"; return 0; }
        axr_acc a;
        long n = axr_read(t, key, &a, txids, AXR_TXID_CAP, total, lo, hi);
        if (n < 0){ *ec = -1; *em = "Address index unreadable"; return 0; }
        total = n;
    }
    rj_val* arr = rj_arr();
    for (long k = 0; k < total; k++){
        char hx[65];
        hex_rev(hx, txids + k * 32, 32);        /* wire -> display order */
        rj_arr_push(arr, rj_str(hx));
    }
    *res = arr;
    return 1;
}

/* getindexinfo runs in the FAST lane (no execution lock), so it reads the
 * index files through state of its own rather than the txid/txo-spender
 * readers the lookups use:
 *   - its own run sets (irs_* is single-threaded per set), and
 *   - an O(1) probe of each tail: the height of its LAST whole record. The
 *     writers append in strictly ascending height order, one block per
 *     write(2) (tx_index_tail.c, txosp_tail.c), so the last record carries
 *     the tail's highest height -- the same fact bfi_probe_count and
 *     axt_probe_covered already read that way.
 * It used to call txi_have()/tsp_have(), which map and scan the tails. The
 * txospender scan restarted from byte 0 whenever the file grew, and on run 27
 * (2026-09-19, IBD) the file was 61.6 GB and grew every block: every
 * getindexinfo read it end to end under the execution lock, the RPC process
 * held 15.7 GB of it resident, and uptime took 44 s behind it. */
static irunset_t g_gii_txi, g_gii_tsp; static int g_gii_init;
static long gii_txi_height(const u8* r){ u32 hh = 0; for (int b = 0; b < 4; b++) hh |= (u32)r[8+b] << (8*b); return (long)hh; }
static long gii_tsp_height(const u8* r){ tsp_rec x; tsp_unpack(&x, r); return (long)x.height; }
static long gii_tail_last(const char* file, int rec, long (*height_of)(const u8*), int* present){
    *present = 0;
    int fd = open(file, O_RDONLY);
    if (fd < 0) return -1;
    struct stat sb; long h = -1; u8 r[64];
    if (fstat(fd, &sb) == 0 && sb.st_size >= rec && rec <= (int)sizeof r){
        long n = (long)(sb.st_size / rec);
        *present = 1;
        if (pread(fd, r, (size_t)rec, (off_t)(n - 1) * rec) == rec) h = height_of(r);
    }
    close(fd);
    return h;
}
static int cmd_getindexinfo(const rj_val* params, rj_val** res, long* ec, const char** em){
    (void)ec; (void)em;
    /* Core does not type-check the arg -- it returns {} for a non-matching
     * or nonsense filter (verified live: `getindexinfo 123` gives {}). */
    const char* want = NULL;
    if (params && params->typ == RJ_ARR && params->nitems >= 1 &&
        params->items[0]->typ == RJ_STR) want = params->items[0]->str;
    rj_val* o = rj_obj();
    if (!g_gii_init){
        irs_init(&g_gii_txi, "txindex", "BMCTXIDX", TXI_REC, TXI_SPARSE);
        irs_init(&g_gii_tsp, "txospender", TSP_MAGIC, TSP_REC, TSP_SPARSE);
        g_gii_init = 1;
    }
    long tip = g_open ? refresh() : -1;
    if (ix_on(g_ix_txindex) && (!want || !strcmp(want, "txindex"))){
        /* Core reports {synced, best_block_height}. Coverage is the index's
         * sorted runs plus the daemon-maintained tail (contiguous by
         * construction -- the tail backfills any gap above the runs), so
         * "synced" means that combined range reaches the tip; a partial
         * index reports false with its own best height, which is the honest
         * reading and what a caller needs to decide whether to trust a
         * miss. */
        int present; long th = gii_tail_last("txindex.tail", TXI_REC, gii_txi_height, &present);
        long rt = irs_covered_to(&g_gii_txi);
        if (g_gii_txi.n > 0 || present){
            long cov_to = th > rt ? th : rt;
            rj_val* e = rj_obj();
            rj_obj_set(e, "synced", rj_bool(tip >= 0 && cov_to >= tip));
            rj_obj_set(e, "best_block_height", rj_numf("%ld", cov_to));
            rj_obj_set(o, "txindex", e);
        }
    }
    if (ix_on(g_ix_txospender) && (!want || !strcmp(want, "txospenderindex"))){
        int present; long th = gii_tail_last(TSP_TAIL_FILE, TSP_REC, gii_tsp_height, &present);
        long rt = irs_covered_to(&g_gii_tsp);
        if (g_gii_tsp.n > 0 || present){
            long cov_to = th > rt ? th : rt;
            rj_val* e = rj_obj();
            rj_obj_set(e, "synced", rj_bool(tip >= 0 && cov_to >= tip));
            rj_obj_set(e, "best_block_height", rj_numf("%ld", cov_to));
            rj_obj_set(o, "txospenderindex", e);
        }
    }
    { extern long bfi_probe_count(void);
      long bn = ix_on(g_ix_bfilter) ? bfi_probe_count() : -1;
      if (bn >= 0 && (!want || !strcmp(want, "basic block filter index"))){
          rj_val* e = rj_obj();
          rj_obj_set(e, "synced", rj_bool(tip >= 0 && bn - 1 >= tip));
          rj_obj_set(e, "best_block_height", rj_numf("%ld", bn - 1));
          rj_obj_set(o, "basic block filter index", e);
      } }
    { long an = ix_on(g_ix_addrindex) ? axt_probe_covered() : -1;
      if (an >= 0 && (!want || !strcmp(want, "addressindex"))){
          /* EXTENSION index (Core has no address index); reported here so an
           * operator can see coverage the same way as the real Core indexes */
          rj_val* e = rj_obj();
          rj_obj_set(e, "synced", rj_bool(tip >= 0 && an >= tip));
          rj_obj_set(e, "best_block_height", rj_numf("%ld", an));
          rj_obj_set(o, "addressindex", e);
      } }
    if (g_csi_h && ix_on(g_ix_coinstats) && (!want || !strcmp(want, "coinstatsindex"))){
        long ch = g_csi_h();
        if (ch >= 0){
            rj_val* e = rj_obj();
            /* "synced" against the UTXO applied height would always be true
             * by construction; against the CHAIN tip it reports whether the
             * apply loop itself is caught up -- the honest reading. */
            rj_obj_set(e, "synced", rj_bool(tip >= 0 && ch >= tip));
            rj_obj_set(e, "best_block_height", rj_numf("%ld", ch));
            rj_obj_set(o, "coinstatsindex", e);
        }
    }
    *res = o;
    return 1;
}

/* ---- gettxoutsetinfo -------------------------------------------------------
 * The reader (daemon/utxo_setinfo_rpc.c -- the SAME machinery as the
 * standalone parity tool) is injected by the daemon; the standalone rpcd has
 * none and reports unavailable. DOCUMENTED DIVERGENCES from Core: our default
 * hash_type is muhash (the one hash we implement; Core defaults
 * hash_serialized_3, which we refuse by name), and the coinstatsindex-only
 * extras (total_unspendable_amount, block_info) are absent -- we run no such
 * index, matching Core-without-the-index behavior. height is the UTXO
 * APPLIED height (the state the numbers describe), which on a catching-up
 * node intentionally lags the header tip.
 *
 * CSI-2 (2026-09-05, /mnt/2tbssd benchmark): Core's height/blockhash second
 * argument works ONLY with coinstatsindex because Core's index persists a
 * digest at EVERY height. This index (coinstats.dat, CSI_MAGIC "BMCCSI1")
 * persists ONE record: the running state at the applied tip. Computing
 * historical digests would mean either persisting 448 bytes/height x 965k
 * (~430 MB) or replaying undo from the tip backward -- both are genuine
 * feature work, not a gap to paper over. Until then historical queries are
 * REFUSED (the guard in cmd_gettxoutsetinfo, Core's own error text), which
 * is why getindexinfo's coinstatsindex entry means "current-state O(1)",
 * not Core's "any-height O(1)". The seam for the feature: append-per-height
 * records in this file + the guard lifted for heights <= best_block_height
 * of the index. */
typedef struct {
    long height;
    unsigned long long txouts, bogosize, total_amount;
    unsigned char muhash[32];
    int muhash_valid;
} rpc_usi_out_t;
static long (*g_usi_run)(int, void*, char*, unsigned long);
void rpc_chain_set_utxosetinfo(long (*run)(int, void*, char*, unsigned long)){
    g_usi_run = run;
}
static int cmd_gettxoutsetinfo(const rj_val* params, rj_val** res, long* ec, const char** em){
    static char embuf[256];   /* >= msg[256]: the snprintf below copies it whole */
    /* CSI-1 (2026-09-05, /mnt/2tbssd bmc-vs-Core benchmark): Core's second
     * argument selects a HEIGHT or BLOCKHASH and is ONLY valid with
     * coinstatsindex, whose per-height digests make the query O(1). This
     * node's index persists the running digest for the APPLIED tip only
     * (coinstats.dat: one record), and the LSM walk has no height history.
     * The previous behavior accepted the parameter and returned the TIP set
     * -- a silently wrong answer: the caller asked for 963,967 and received
     * 965,626 with the right "height" field but the wrong data for what
     * they actually queried. Core's own error text, same meaning. */
    int want_muhash = 1;   /* OUR default (documented divergence, see above) */
    /* EVERY argument's TYPE is checked before ANY argument's VALUE, and the
     * lowest-positioned type failure wins. Measured against Core v31.1 on
     * 2026-09-15 across five methods: `gettxoutsetinfo "bogus" null "x"`
     * reports Position 3 (use_index), not the invalid hash_type at position 1.
     * These checks therefore sit ahead of the block-specific refusals below,
     * which are value errors. */
    if (params && params->typ == RJ_ARR){
        rj_typeerrs te; rj_typeerr_init(&te);
        if (params->nitems >= 1 && params->items[0]->typ != RJ_STR &&
            params->items[0]->typ != RJ_NULL)
            rj_typeerr_add(&te, 1, "hash_type", params->items[0], "string");
        if (params->nitems >= 3 && params->items[2]->typ != RJ_BOOL &&
            params->items[2]->typ != RJ_NULL)
            rj_typeerr_add(&te, 3, "use_index", params->items[2], "bool");
        if (rj_typeerr_fail(&te, ec, em)) return 0;
    }
    if (params && params->typ == RJ_ARR && params->nitems >= 2 && params->items[1]->typ != RJ_NULL){   /* Core's order: the block-specific refusals first */
        if (params->items[0]->typ == RJ_STR && !strncmp(params->items[0]->str, "hash_serialized", 15)){
            *ec = -8; *em = "hash_serialized_3 hash type cannot be queried for a specific block"; return 0; }
        if (params->nitems >= 3 && params->items[2]->typ == RJ_BOOL && params->items[2]->str[0] == '0'){
            *ec = -8; *em = "Cannot set use_index to false when querying for a specific block"; return 0; }
    }
    if (params && params->typ == RJ_ARR && params->nitems >= 1){
        const char* ht = params->items[0]->str;
        if (!strcmp(ht, "muhash")) want_muhash = 1;
        else if (!strcmp(ht, "none")) want_muhash = 0;
        else if (!strcmp(ht, "hash_serialized_3") || !strcmp(ht, "hash_serialized_2") || !strcmp(ht, "hash_serialized")){
            snprintf(embuf, sizeof embuf, "%s hash type not implemented (this node computes muhash)", ht);
            *ec = -8; *em = embuf; return 0; }
        else {
            snprintf(embuf, sizeof embuf, "'%s' is not a valid hash_type", ht);
            *ec = -8; *em = embuf; return 0; }
    }
    /* ---- a specific block (Core's hash_or_height, 2026-09-08) --------------
     * Answered from the index's per-height rows (coinstats_hist.dat; the
     * design note above described the seam). Core's checks and texts first;
     * then Core's output shape: the set at that height, and block_info as
     * the difference from the previous row. total_unspendable_amount is
     * sum(subsidy 0..h) - total_amount, an identity of Core's accounting
     * (verified against the oracle at 800,000 and 966,000). */
    if (params && params->typ == RJ_ARR && params->nitems >= 2 && params->items[1]->typ != RJ_NULL){
        if (!g_csi_hist){ *ec = -8; *em = "Querying specific block heights requires coinstatsindex"; return 0; }
        long h; long tip = refresh();
        if (params->items[1]->typ == RJ_NUM){                       /* a height (Core: ParseHashOrHeight) */
            long long v; if (!rpc_param_i64(params, 1, &v, ec, em)) return 0;
            if (v < 0){ *ec = -8; snprintf(embuf, sizeof embuf, "Target block height %lld is negative", v); *em = embuf; return 0; }
            if (v > tip){ *ec = -8; snprintf(embuf, sizeof embuf, "Target block height %lld after current tip %ld", v, tip); *em = embuf; return 0; }
            h = (long)v;
        } else if (!lookup_block_param(params, 1, 1, &h, ec, em)) return 0;   /* a block hash */
        csi_hist_out_t ho; int r = g_csi_hist(h, want_muhash, &ho);
        if (r == 0){
            long f = g_csi_hist_first ? g_csi_hist_first() : -1, l = g_csi_hist_last ? g_csi_hist_last() : -1;
            snprintf(embuf, sizeof embuf, "coinstatsindex has no record for height %ld (its rows cover heights %ld to %ld; %s)", h, f, l,
                     g_csi_hist_status ? g_csi_hist_status() : "earlier heights need the history build");
            *ec = -8; *em = embuf; return 0; }
        if (r < 0){ snprintf(embuf, sizeof embuf, "coinstatsindex row %ld is the baseline of its generation: block_info needs the previous row", h); *ec = -8; *em = embuf; return 0; }
        rj_val* out = rj_obj();
        rj_obj_set(out, "height", rj_numf("%ld", h));
        { u8 hdr[80]; char hx[65];
          if (read_block_prefix(h, hdr, 80) == 1){ u8 hh[32]; sha256d(hh, hdr, 80); hex_rev(hx, hh, 32); rj_obj_set(out, "bestblock", rj_str(hx)); } }
        rj_obj_set(out, "txouts", rj_numf("%llu", (unsigned long long)ho.txouts));
        rj_obj_set(out, "bogosize", rj_numf("%llu", (unsigned long long)ho.bogo));
        if (want_muhash && ho.digest_valid){ char mh[65]; hex_rev(mh, ho.digest, 32); rj_obj_set(out, "muhash", rj_str(mh)); }
        rj_obj_set(out, "total_amount", amount_json(ho.amount));
        { unsigned long long sum = 0; long hh = 0; unsigned long long sub = 5000000000ULL;
          while (hh <= h){ long n = g_halving_interval - (hh % g_halving_interval); if (hh + n > h + 1) n = h + 1 - hh; sum += sub * (unsigned long long)n; hh += n; sub >>= 1; }
          rj_obj_set(out, "total_unspendable_amount", amount_json(sum - ho.amount)); }
        rj_val* bi = rj_obj();
        rj_obj_set(bi, "prevout_spent", amount_json(ho.d_prevout));
        rj_obj_set(bi, "coinbase", amount_json(ho.d_coinbase));
        rj_obj_set(bi, "new_outputs_ex_coinbase", amount_json(ho.d_new_ex_cb));
        rj_obj_set(bi, "unspendable", amount_json(ho.d_genesis + ho.d_bip30 + ho.d_scripts + ho.d_unclaimed));
        rj_val* un = rj_obj();
        rj_obj_set(un, "genesis_block", amount_json(ho.d_genesis));
        rj_obj_set(un, "bip30", amount_json(ho.d_bip30));
        rj_obj_set(un, "scripts", amount_json(ho.d_scripts));
        rj_obj_set(un, "unclaimed_rewards", amount_json(ho.d_unclaimed));
        rj_obj_set(bi, "unspendables", un);
        rj_obj_set(out, "block_info", bi);
        *res = out; return 1;
    }
    if (!g_usi_run && !g_csi_run){ *ec = -1; *em = "UTXO set info unavailable in this process"; return 0; }
    rpc_usi_out_t o; memset(&o, 0, sizeof o);
    static char msg[256];
    long r = 0;
    if (g_csi_run) r = g_csi_run(want_muhash, &o, msg, sizeof msg);
    /* -2 (2026-09-06, fold worker): the index EXISTS but cannot answer for
     * the applied height yet -- the fold worker's watermark is behind the
     * connect thread's last commit (waited, still behind), or the index is
     * deferred for the whole bulk catch-up. Refuse, in Core's warm-up code;
     * do NOT fall through to the walk reader, which would either refuse as
     * busy or spend minutes walking a set the index is seconds from
     * describing. */
    if (r == -2){ *ec = -28; snprintf(embuf, sizeof embuf, "%s", msg[0] ? msg : "coinstats index not ready"); *em = embuf; return 0; }
    if (r != 1 && g_usi_run) r = g_usi_run(want_muhash, &o, msg, sizeof msg);
    if (r == 0){ *ec = -1; snprintf(embuf, sizeof embuf, "%s", msg[0] ? msg : "UTXO set busy"); *em = embuf; return 0; }
    if (r != 1){ *ec = -1; snprintf(embuf, sizeof embuf, "%s", msg[0] ? msg : "UTXO set read failed"); *em = embuf; return 0; }
    rj_val* out = rj_obj();
    rj_obj_set(out, "height", rj_numf("%ld", o.height));
    { u8 hdr[80]; char hx[65];
      if (read_block_prefix(o.height, hdr, 80) == 1){
          u8 hh[32]; sha256d(hh, hdr, 80); hex_rev(hx, hh, 32);
          rj_obj_set(out, "bestblock", rj_str(hx));
      } }
    rj_obj_set(out, "txouts", rj_numf("%llu", o.txouts));
    rj_obj_set(out, "bogosize", rj_numf("%llu", o.bogosize));
    /* Core prints the digest as a uint256 (GetHex: byte-reversed), as the
     * coinstatsindex path above already does with hex_rev. This live-walk
     * path printed it forward, so a set identical to Core's read as a
     * mismatch (2026-09-25: Mac mainnet at 968,570, every other field equal;
     * reversed, the digest was Core's exactly). */
    if (o.muhash_valid){ char mh[65]; hex_rev(mh, o.muhash, 32); rj_obj_set(out, "muhash", rj_str(mh)); }
    rj_obj_set(out, "total_amount", rj_numf("%llu.%08llu",
        o.total_amount/100000000ULL, o.total_amount%100000000ULL));
    *res = out;
    return 1;
}

/* ---- scantxoutset ----------------------------------------------------------
 * action start: expand the scanobjects (descriptor strings or {desc,range})
 * into concrete scriptPubKeys with the SAME descriptor engine
 * deriveaddresses uses, hand them to the injected whole-set scanner
 * (daemon/utxo_setinfo_rpc.c's utxo_scan_rpc_run -- the tool-derived reader
 * with the fingerprint/quiescence discipline), and render Core's exact
 * result shape. Scans here are SYNCHRONOUS (the walk takes ~90s), so
 * "status" is always null and "abort" always false, exactly what Core
 * answers when no scan is in progress. Checksums on scan descriptors are
 * optional (verified when present), unlike deriveaddresses.
 * height/confirmations are relative to the UTXO APPLIED height -- the state
 * that was scanned. */
typedef struct {
    unsigned char txid[32]; unsigned int vout;
    unsigned long long value; unsigned long long height; int coinbase;
    unsigned char spk[128]; unsigned int spklen;
} rpc_scan_hit_t;
static long (*g_scan_run)(const unsigned char*, const unsigned int*, int,
                          void*, long, long*, long*, unsigned long long*,
                          unsigned long long*, int*, char*, unsigned long);
void rpc_chain_set_utxoscan(long (*run)(const unsigned char*, const unsigned int*, int,
                                        void*, long, long*, long*, unsigned long long*,
                                        unsigned long long*, int*, char*, unsigned long)){
    g_scan_run = run;
}
#define SCAN_MAX_TARGETS 4096
#define SCAN_MAX_HITS    32768
/* Expand scanobjects (descriptor strings or {desc,range}) into concrete
 * scriptPubKeys. Shared by scantxoutset, scanblocks and
 * getdescriptoractivity so the three cannot drift in what they accept. */
static int scan_expand_objects(const rj_val* objs, u8 (*targets)[128], u32* tlens,
                               int cap, int* ntgt_io, long* ec, const char** em){
    static char perr[320];
    int ntgt = *ntgt_io;
    for (unsigned long oi = 0; oi < objs->nitems; oi++){
        const rj_val* ob = objs->items[oi];
        const char* dstr = 0; long rbegin = 0, rend = -1;
        if (ob->typ == RJ_STR) dstr = ob->str;
        else if (ob->typ == RJ_OBJ){
            rj_val* dv = rj_obj_get((rj_val*)ob, "desc");
            if (!dv || dv->typ != RJ_STR){ *ec=-8; *em="Descriptor needs to be provided in scan object"; return 0; }
            dstr = dv->str;
            rj_val* rv = rj_obj_get((rj_val*)ob, "range");
            if (rv){
                if (rv->typ==RJ_NUM){ rbegin=0; rend=(long)strtoll(rv->str,NULL,10); }
                else if (rv->typ==RJ_ARR && rv->nitems==2 && rv->items[0]->typ==RJ_NUM && rv->items[1]->typ==RJ_NUM){
                    rbegin=(long)strtoll(rv->items[0]->str,NULL,10);
                    rend=(long)strtoll(rv->items[1]->str,NULL,10); }
                else { *ec=-8; *em="Invalid range"; return 0; }
                if (rbegin<0 || rend<rbegin){ *ec=-8; *em="Invalid range"; return 0; }
                if (rend-rbegin > 100000){ *ec=-8; *em="Range is too large"; return 0; }
            }
        } else { *ec=-8; *em="Invalid scan object"; return 0; }
        /* checksum optional here (Core scan accepts bare descriptors) */
        char core[320];
        { const char* hash = strchr(dstr, '#');
          size_t cl = hash ? (size_t)(hash-dstr) : strlen(dstr);
          if (cl >= sizeof core){ *ec=-5; *em="Descriptor too long"; return 0; }
          memcpy(core, dstr, cl); core[cl]=0;
          if (hash){
              char cks[9];
              if (!desc_checksum(core, cks)){ *ec=-5; *em="Invalid characters in descriptor"; return 0; }
              if (strlen(hash+1)!=8 || strcmp(hash+1,cks)){
                  snprintf(perr,sizeof perr,"Provided checksum '%s' does not match computed checksum '%s'", hash+1, cks);
                  *ec=-5; *em=perr; return 0; } } }
        static descr_t d;   /* ~45 KB: not on the RPC thread's stack; the dispatcher is single-threaded */
        { char e[256]; if (!descr_parse(core, &d, e, sizeof e)){ snprintf(perr,sizeof perr,"%s",e); *ec=-5; *em=perr; return 0; } }
        long lo = 0, hi = 0;
        if (d.ranged){ lo = rbegin; hi = (rend >= 0) ? rend : 1000; }   /* Core's default range */
        for (int sel = 0; sel < descr_multipath_n(&d); sel++){          /* BIP389: every expansion is scanned */
        descr_multipath_select(&d, sel);
        for (long i = lo; i <= hi; i++){
            descr_spk_t sp[4]; int n = descr_expand(&d, i, sp, 4);   /* combo: all four forms are scanned */
            if (n < 0){ snprintf(perr,sizeof perr,"%s", descr_last_error()); *ec=-5; *em=perr; return 0; }
            for (int q = 0; q < n; q++){
                if (ntgt >= cap){ *ec=-8; *em="Too many scan targets"; return 0; }
                if (sp[q].len > 128){ *ec=-5; *em="Descriptor script too large"; return 0; }
                memcpy(targets[ntgt], sp[q].spk, (size_t)sp[q].len); tlens[ntgt] = (u32)sp[q].len; ntgt++;
            }
        }
        }   /* expansions */
    }
    *ntgt_io = ntgt;
    return 1;
}

static int cmd_scantxoutset(const rj_val* params, rj_val** res, long* ec, const char** em){
    static char perr[256];   /* >= msg[256] */
    const char* action = rpc_param_str(params, 0, ec, em); if (!action) return 0;
    if (!strcmp(action, "status")){ *res = rj_null(); return 1; }
    if (!strcmp(action, "abort")){ *res = rj_bool(0); return 1; }
    if (strcmp(action, "start")){
        snprintf(perr, sizeof perr, "Invalid action '%s'", action);
        *ec = -8; *em = perr; return 0; }
    if (!params || params->typ != RJ_ARR || params->nitems < 2 || params->items[1]->typ != RJ_ARR){
        *ec = -8; *em = "scanobjects argument is required for the start action"; return 0; }
    if (!g_scan_run){ *ec = -1; *em = "UTXO scan unavailable in this process"; return 0; }

    static u8 targets[SCAN_MAX_TARGETS][128];
    static u32 tlens[SCAN_MAX_TARGETS];
    int ntgt = 0;
    const rj_val* objs = params->items[1];
    if (!scan_expand_objects(objs, targets, tlens, SCAN_MAX_TARGETS, &ntgt, ec, em)) return 0;
    if (!ntgt){ *ec=-8; *em="scanobjects argument is required for the start action"; return 0; }

    static rpc_scan_hit_t hits[SCAN_MAX_HITS];
    long hits_n = 0, sheight = 0; int overflow = 0;
    unsigned long long scanned = 0, total_sat = 0;
    static char msg[256];
    long r = g_scan_run(&targets[0][0], tlens, ntgt, hits, SCAN_MAX_HITS, &hits_n,
                        &sheight, &scanned, &total_sat, &overflow, msg, sizeof msg);
    if (r == 0){ *ec=-1; snprintf(perr,sizeof perr,"%s",msg[0]?msg:"UTXO set busy"); *em=perr; return 0; }
    if (r != 1){ *ec=-1; snprintf(perr,sizeof perr,"%s",msg[0]?msg:"UTXO scan failed"); *em=perr; return 0; }
    if (overflow){ *ec=-1; *em="Scan matched more outputs than this node can return"; return 0; }

    rj_val* o = rj_obj();
    rj_obj_set(o, "success", rj_bool(1));
    rj_obj_set(o, "txouts", rj_numf("%llu", scanned));
    rj_obj_set(o, "height", rj_numf("%ld", sheight));
    { u8 hdr[80]; char hx[65];
      if (read_block_prefix(sheight, hdr, 80) == 1){
          u8 hh[32]; sha256d(hh, hdr, 80); hex_rev(hx, hh, 32);
          rj_obj_set(o, "bestblock", rj_str(hx)); } }
    rj_val* uns = rj_arr();
    for (long i = 0; i < hits_n; i++){
        rpc_scan_hit_t* h = &hits[i];
        rj_val* e = rj_obj();
        { char hx[65]; hex_rev(hx, h->txid, 32); rj_obj_set(e, "txid", rj_str(hx)); }
        rj_obj_set(e, "vout", rj_numf("%u", h->vout));
        { char* sh2 = malloc((size_t)h->spklen*2+1);
          if (sh2){ hex_of(sh2, h->spk, h->spklen); rj_obj_set(e, "scriptPubKey", rj_str(sh2)); free(sh2); } }
        { char* di = desc_inner_of(h->spk, h->spklen); char* dc = desc_with_checksum(di);
          if (dc){ rj_obj_set(e, "desc", rj_str(dc)); free(dc); } free(di); }
        rj_obj_set(e, "amount", rj_numf("%llu.%08llu", h->value/100000000ULL, h->value%100000000ULL));
        rj_obj_set(e, "coinbase", rj_bool(h->coinbase));
        rj_obj_set(e, "height", rj_numf("%llu", h->height));
        { u8 hdr[80]; char hx[65];
          if (read_block_prefix((long)h->height, hdr, 80) == 1){
              u8 hh[32]; sha256d(hh, hdr, 80); hex_rev(hx, hh, 32);
              rj_obj_set(e, "blockhash", rj_str(hx)); } }
        rj_obj_set(e, "confirmations", rj_numf("%lld", (long long)sheight - (long long)h->height + 1));
        rj_arr_push(uns, e);
    }
    rj_obj_set(o, "unspents", uns);
    rj_obj_set(o, "total_amount", rj_numf("%llu.%08llu", total_sat/100000000ULL, total_sat%100000000ULL));
    *res = o;
    return 1;
}

/* The fast lane: g_fast_mu and its private handle (see "lanes" at the top).
 * Everything run here is a handful of preads and stats, never a walk. */
#define FAST_LANE(call) do {                                                  \
        pthread_mutex_lock(&g_fast_mu);                                       \
        int r_;                                                               \
        if (!lane_handle_open(g_fst, &g_fst_ok)){                             \
            *ec = -28; *em = "Loading block index..."; r_ = 0; }              \
        else { u8* p_ = t_st; t_st = g_fst; r_ = (call); t_st = p_; }        \
        pthread_mutex_unlock(&g_fast_mu);                                     \
        return r_;                                                            \
    } while (0)

/* Methods whose handlers here need NO execution lock: they run in a lane of
 * their own (see "lanes" at the top). rpc_server.c asks this to decide how to
 * dispatch; 1 = fast (bounded, may run on the connection's own thread),
 * 2 = lock-free but possibly slow (a first getchaintxstats build, a 30 s
 * wait), 0 = the execution lock is required. */
/* getrawtransaction runs in the txindex lane at verbosity 0 and 1: the
 * mempool consult (its own lock), the index (the lane's mutex), the block
 * (the lane's handle and buffer), and a render with no shared state.
 * Verbosity 2 reads the undo file through the write-locked path and stays
 * there. Decided from the PARAMS, so the server's classifier passes them
 * (rpc_chain_method_lane_p); with no params in hand the answer is the
 * write lock, never the lane. */
static int grt_lane_ok(const rj_val* params){
    if (!params) return 0;
    long ec = 0; const char* em = 0;
    int v = param_verbosity(params, 1, 0, &ec, &em);
    return v != -999 && v < 2;
}
int rpc_chain_method_lane_p(const char* m, const rj_val* params){
    if (!strcmp(m, "getrawtransaction")) return grt_lane_ok(params) ? 2 : 0;
    return rpc_chain_method_lane(m);
}
int rpc_chain_method_lane(const char* m){
    if (!strcmp(m, "uptime") || !strcmp(m, "getblockcount") || !strcmp(m, "getbestblockhash")
     || !strcmp(m, "getblockchaininfo") || !strcmp(m, "getdifficulty") || !strcmp(m, "getindexinfo")
     || !strcmp(m, "getblockhash") || !strcmp(m, "getblockheader"))   /* 2026-09-30: the pollers' block lookups; a few preads on the lane handle, the hash index under g_idx_mu, stack buffers. 2026-11-04: a getblockheader MISS also reads the fork tree file (at most HDRTREE_MAX records, ~1.5 MB, its own fd), up to 11 times for a replaced block's median time */
        return 1;
    if (!strcmp(m, "getchaintxstats") || !strcmp(m, "waitfornewblock")
     || !strcmp(m, "waitforblockheight") || !strcmp(m, "waitforblock")
     || !strcmp(m, "getblock"))   /* 2026-10-05: the per-thread reader lane; a block render is bounded but not trivial, so the pool, not the intake thread */
        return 2;
    return 0;
}

int rpc_chain_dispatch(const char* m, const rj_val* params, rj_val** res, long* ec, const char** em){
    if (!rpc_chain_known_method(m)) return -1;
    if (!strcmp(m, "uptime")) return cmd_uptime(res);
    if (!strcmp(m, "stop")) return cmd_stop(res);
    /* pure util methods: no chain state needed (Core serves them always). */
    if (!strcmp(m, "getdescriptorinfo")) return cmd_getdescriptorinfo(params, res, ec, em);
    if (!strcmp(m, "deriveaddresses")) return cmd_deriveaddresses(params, res, ec, em);
    if (!strcmp(m, "decodescript")) return cmd_decodescript(params, res, ec, em);
    if (!strcmp(m, "createmultisig")) return cmd_createmultisig(params, res, ec, em);
    if (!strcmp(m, "getindexinfo")){
        if (!g_open){ pthread_mutex_lock(&g_fast_mu); int r = cmd_getindexinfo(params, res, ec, em); pthread_mutex_unlock(&g_fast_mu); return r; }
        FAST_LANE(cmd_getindexinfo(params, res, ec, em));
    }
    if (!strcmp(m, "getaddressbalance")) return cmd_getaddressbalance(params, res, ec, em);
    if (!strcmp(m, "getaddresstxids")) return cmd_getaddresstxids(params, res, ec, em);
    if (!g_open){ *ec = -28; *em = "Loading block index..."; return 0; }
    if (!strcmp(m, "getblockcount")) FAST_LANE(cmd_getblockcount(res));
    if (!strcmp(m, "getbestblockhash")) FAST_LANE(cmd_getbestblockhash(res, ec, em));
    if (!strcmp(m, "getchaintips")) return cmd_getchaintips(res, ec, em);
    if (!strcmp(m, "getblockhash")) FAST_LANE(cmd_getblockhash(params, res, ec, em));       /* 2026-09-30: off the execution lock */
    if (!strcmp(m, "getblockheader")) FAST_LANE(cmd_getblockheader(params, res, ec, em));
    if (!strcmp(m, "getblock")){                                                     /* the per-thread reader lane (2026-10-05) */
        rd_lane_t sv = rd_lane_enter(); int r;
        if (!sv.ok){ *ec = -28; *em = "Loading block index..."; r = 0; }
        else r = cmd_getblock(params, res, ec, em);
        rd_lane_leave(&sv);
        return r;
    }
    if (!strcmp(m, "getblockstats")) return cmd_getblockstats(params, res, ec, em);
    if (!strcmp(m, "getnetworkhashps")) return cmd_getnetworkhashps(params, res, ec, em);
    if (!strcmp(m, "getmininginfo")) return cmd_getmininginfo(res, ec, em);
    if (!strcmp(m, "getblocktemplate")) return cmd_getblocktemplate(params, res, ec, em);
    if (!strcmp(m, "gettxoutsetinfo")) return cmd_gettxoutsetinfo(params, res, ec, em);
    if (!strcmp(m, "scantxoutset")) return cmd_scantxoutset(params, res, ec, em);
    if (!strcmp(m, "getblockchaininfo")) FAST_LANE(cmd_getblockchaininfo(res, ec, em));
    if (!strcmp(m, "getdifficulty")) FAST_LANE(cmd_getdifficulty(res, ec, em));
    if (!strcmp(m, "submitheader")) return cmd_submitheader(params, res, ec, em);
    if (!strcmp(m, "getchainstates")) return cmd_getchainstates(res, ec, em);
    if (!strcmp(m, "getdeploymentinfo")) return cmd_getdeploymentinfo(params, res, ec, em);
    if (!strcmp(m, "getchaintxstats")) return cmd_getchaintxstats(params, res, ec, em);
    if (!strcmp(m, "verifychain")) return cmd_verifychain(params, res, ec, em);
    if (!strcmp(m, "waitfornewblock")) return wfb_run(cmd_waitfornewblock, params, res, ec, em);
    if (!strcmp(m, "waitforblockheight")) return wfb_run(cmd_waitforblockheight, params, res, ec, em);
    if (!strcmp(m, "waitforblock")) return wfb_run(cmd_waitforblock, params, res, ec, em);
    if (!strcmp(m, "getblockfilter")) return cmd_getblockfilter(params, res, ec, em);
    if (!strcmp(m, "scanblocks")) return cmd_scanblocks(params, res, ec, em);
    if (!strcmp(m, "getdescriptoractivity")) return cmd_getdescriptoractivity(params, res, ec, em);
    if (!strcmp(m, "dumptxoutset")) return cmd_dumptxoutset(params, res, ec, em);
    if (!strcmp(m, "loadtxoutset")) return cmd_loadtxoutset(params, res, ec, em);
    if (!strcmp(m, "preciousblock") || !strcmp(m, "pruneblockchain"))
        return ch_unsupported(CH_NO_FORKCHOICE_RPC, ec, em);
    if (!strcmp(m, "getrawtransaction")){
        if (!grt_lane_ok(params)) return cmd_getrawtransaction(params, res, ec, em);
        txi_lane_t sv = txi_lane_enter(); g_txi_lane_entries++;
        int r;
        if (!sv.ok){ *ec = -28; *em = "Loading block index..."; r = 0; }
        else r = cmd_getrawtransaction(params, res, ec, em);
        txi_lane_leave(&sv);
        return r;
    }
    if (!strcmp(m, "gettxoutproof")) return cmd_gettxoutproof(params, res, ec, em);
    if (!strcmp(m, "verifytxoutproof")) return cmd_verifytxoutproof(params, res, ec, em);
    return -1;
}

static int pmt_put_cs(u8* d, u64 v){ return pmt_put_cs_pad(d, v, 0); }
