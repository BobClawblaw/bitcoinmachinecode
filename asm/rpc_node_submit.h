/* asm/rpc_node_submit.h -- block/tx submission, prioritisation, mempool persistence, package accept RPCs (modularized in v0.5.0 from asm/rpc_node.c). */
static int cmd_submitblock(const rj_val* params, rj_val** res, long* ec, const char** em){
    if (!params || params->typ != RJ_ARR || params->nitems < 1 ||
        params->items[0]->typ != RJ_STR){
        *ec = -1; *em = "submitblock requires a hex block"; return 0; }
    int result = 0;
    char reason[64]; reason[0] = 0;                 /* 2026-09-30: filled under the mutex, read after it */
    long r = sbk_stage(params->items[0]->str, 0, &result, reason, sizeof reason);
    if (r == -2){ *ec = -22; *em = "Block decode failed"; return 0; }
    if (r == -1){ *ec = -4; *em = "Block submission unavailable (no download worker)"; return 0; }
    if (r == -3){ *ec = -4; *em = "Block submission timed out (node may be catching up)"; return 0; }
    if (result == 1){ *res = rj_null(); return 1; }          /* Core: null */
    *res = rj_str(reason[0] ? reason : "rejected");
    return 1;
}

/* ---- prioritisetransaction / getprioritisedtransactions ------------------
 * (Core rpc/mining.cpp). A fee-delta map consulted by getmempoolentry's
 * fees.modified. PARENT-LOCAL by design: the deltas only influence what THIS
 * process reports (entry/template views) -- like Core's, they are in-memory
 * operator hints, not consensus state; a restart clears them. Deltas
 * ACCUMULATE across calls and an entry whose sum returns to zero is erased
 * (both oracle-verified). The tx need not be in the mempool (the delta
 * simply waits -- in_mempool:false until it shows up). */
#define PRI_MAX 256
static struct { unsigned char txid[32]; long long delta; int used; } g_pri[PRI_MAX];
static pthread_mutex_t g_pri_mu = PTHREAD_MUTEX_INITIALIZER; /* H-16: guards g_pri across NOLOCK mempool lane and EXCL writers */

static long long pri_delta_of(const unsigned char txid[32]){
    long long d = 0;
    pthread_mutex_lock(&g_pri_mu);
    for (int i = 0; i < PRI_MAX; i++)
        if (g_pri[i].used && !memcmp(g_pri[i].txid, txid, 32)){ d = g_pri[i].delta; break; }
    pthread_mutex_unlock(&g_pri_mu);
    return d;
}
/* shared txid-arg validation; display -> internal. The caller has already
 * rejected a missing argument with -1, so a non-string here is Core's -3. */
static int pri_parse_txid(const rj_val* v, unsigned char txid[32], long* ec, const char** em){
    static __thread char embuf[256];
    if (!v || v->typ != RJ_STR)
        return rpc_wrong_type(ec, em, embuf, sizeof embuf, 1, "txid", v, "string");
    size_t hl = strlen(v->str);
    if (hl != 64){
        snprintf(embuf, sizeof embuf, "txid must be of length 64 (not %zu, for '%s')", hl, v->str);
        *ec = -8; *em = embuf; return 0; }
    for (int i = 0; i < 32; i++){
        int a = srt_hex1(v->str[i*2]), b = srt_hex1(v->str[i*2+1]);
        if (a < 0 || b < 0){
            snprintf(embuf, sizeof embuf, "txid must be hexadecimal string (not '%s')", v->str);
            *ec = -8; *em = embuf; return 0; }
        txid[31-i] = (unsigned char)((a<<4)|b);
    }
    return 1;
}

static int cmd_prioritisetransaction(const rj_val* params, rj_val** res, long* ec, const char** em){
    if (!params || params->typ != RJ_ARR || params->nitems < 3){
        *ec = -1; *em = "prioritisetransaction requires txid, dummy, fee_delta"; return 0; }
    { rj_typeerrs te; rj_typeerr_init(&te);
      if (params->items[0]->typ != RJ_STR)
          rj_typeerr_add(&te, 1, "txid", params->items[0], "string");
      if (params->items[2]->typ != RJ_NUM)
          rj_typeerr_add(&te, 3, "fee_delta", params->items[2], "number");
      if (rj_typeerr_fail(&te, ec, em)) return 0; }
    unsigned char txid[32];
    if (!pri_parse_txid(params->items[0], txid, ec, em)) return 0;
    /* dummy must be 0/null (Core-exact message) */
    { const rj_val* d = params->items[1];
      int zero = (d->typ == RJ_NULL) ||
                 (d->typ == RJ_NUM && atof(d->str) == 0.0);
      if (!zero){
          *ec = -8; *em = "Priority is no longer supported, dummy argument to prioritisetransaction must be 0.";
          return 0; } }
    if (params->items[2]->typ != RJ_NUM){
        static __thread char dbuf[256];
        return rpc_wrong_type(ec, em, dbuf, sizeof dbuf, 3, "fee_delta", params->items[2], "number"); }
    long long delta = atoll(params->items[2]->str);
    pthread_mutex_lock(&g_pri_mu);
    int slot = -1;
    for (int i = 0; i < PRI_MAX; i++){
        if (g_pri[i].used && !memcmp(g_pri[i].txid, txid, 32)){ slot = i; break; }
        if (slot < 0 && !g_pri[i].used) slot = i;
    }
    if (slot < 0){ pthread_mutex_unlock(&g_pri_mu); *ec = -1; *em = "prioritisation table full"; return 0; }
    if (!g_pri[slot].used){ memcpy(g_pri[slot].txid, txid, 32); g_pri[slot].delta = 0; g_pri[slot].used = 1; }
    g_pri[slot].delta += delta;                       /* ACCUMULATES (Core) */
    if (g_pri[slot].delta == 0) g_pri[slot].used = 0; /* zero-sum erased (Core) */
    pthread_mutex_unlock(&g_pri_mu);
    *res = rj_bool(1);
    return 1;
}

static int cmd_getprioritisedtransactions(rj_val** res){
    /* H-16: snapshot under g_pri_mu so we never hold g_pri_mu across mpl(). */
    struct { unsigned char txid[32]; long long delta; } snap[PRI_MAX];
    int nsnap = 0;
    pthread_mutex_lock(&g_pri_mu);
    for (int i = 0; i < PRI_MAX; i++){
        if (!g_pri[i].used) continue;
        memcpy(snap[nsnap].txid, g_pri[i].txid, 32);
        snap[nsnap].delta = g_pri[i].delta;
        nsnap++;
    }
    pthread_mutex_unlock(&g_pri_mu);
    rj_val* o = rj_obj();
    for (int i = 0; i < nsnap; i++){
        char hx[65]; mpe_hex(hx, snap[i].txid);
        rj_val* e = rj_obj();
        rj_obj_set(e, "fee_delta", rj_numf("%lld", snap[i].delta));
        unsigned long len = 0; int inpool = 0;
        unsigned long long base = 0, fsz = 0;
        if (g_mph.mp && g_mph.get){
            mpl();
            inpool = g_mph.get(g_mph.mp, snap[i].txid, &len) != NULL;
            if (inpool && g_mph.polstate && g_mph.pol_entry)
                g_mph.pol_entry(g_mph.polstate, snap[i].txid, &base, &fsz);
            mpu();
        }
        rj_obj_set(e, "in_mempool", rj_bool(inpool));
        if (inpool)
            rj_obj_set(e, "modified_fee", rj_numf("%lld", (long long)base + snap[i].delta));
        rj_obj_set(o, hx, e);
    }
    *res = o;
    return 1;
}

/* sendrawtransaction: parse the raw-tx hex, stage it into the shared
 * submission channel, and block on the download worker's verdict (mempool
 * accept + relay to peers). Core rpc/rawtransaction.cpp: returns the txid on
 * success; -22 on decode failure, -25 missing inputs, -26 policy/consensus
 * reject (reason surfaced), -27 already known. Only meaningful inside the serve
 * daemon (which has the worker + peer legs); the standalone bitcoin_rpcd has no
 * worker, so g_status_rw is NULL and this reports the node as unavailable. */
#define SRT_WAIT_MS   90000     /* worker pickup can wait behind a 60s leg sync */
/* the submit wait in microseconds; a test shortens it (2026-09-30) */
static long g_srt_wait_us = SRT_WAIT_MS * 1000L;
void rpc_node_set_submit_wait_ms_for_test(long ms){ g_srt_wait_us = ms > 0 ? ms * 1000L : SRT_WAIT_MS * 1000L; }
#define SRT_POLL_US   500       /* was 3000: a 10k-entry mempool.dat reload took ~20 min at the submitter's poll rate (2026-09-01) */

/* ==== savemempool / importmempool -- Core's mempool.dat ====================
 * The pool is shared memory the parent can read directly under the same lock
 * getrawmempool uses, so the DUMP happens here. The LOAD cannot: admitting a
 * transaction is the worker's job, so import re-submits each one through the
 * same channel sendrawtransaction uses and every entry gets the full
 * consensus and policy treatment on the way back in. Core re-validates on
 * load too -- a dump is a hint about what was interesting, never a licence
 * to skip checks.
 *
 * Paths are relative to the process CWD, which is the per-chain datadir (the
 * daemon chdirs there at boot, the same reason bmcwallet.dat resolves), so
 * "mempool.dat" lands beside the chain data exactly as in Core.
 */
extern long mempool_dump_write(const char* path, const unsigned char* const* txs,
                               const unsigned long* lens, const long long* times,
                               const long long* deltas, long n,
                               const unsigned char* extra_txids,
                               const long long* extra_deltas, long n_extra);
extern long mempool_dump_read(const char* path,
                              int (*sink)(void*, const unsigned char*, unsigned long,
                                          long long, long long),
                              void* ctx, char* err, unsigned long errcap);
extern long mempool_dump_write_ub(const char* path, const unsigned char* const* txs,
                                  const unsigned long* lens, const long long* times,
                                  const long long* deltas, long n,
                                  const unsigned char* extra_txids,
                                  const long long* extra_deltas, long n_extra,
                                  const unsigned char* ub_txids, long n_ub);
extern long mempool_dump_read_ub(const char* path,
                                 int (*sink)(void*, const unsigned char*, unsigned long,
                                             long long, long long),
                                 void* ctx, char* err, unsigned long errcap,
                                 unsigned char** ub_out, long* n_ub_out);
/* The unbroadcast set for a dump (Core DumpMempool writes GetUnbroadcastTxs()).
 * Into a malloc'd array the caller frees; *n = 0 and NULL when there is none
 * or nothing tracks it. */
static unsigned char* mpd_unbroadcast_snapshot(long* n){
    *n = 0;
    if (!g_mph.unbroadcast_count || !g_mph.unbroadcast_list) return NULL;
    long want = g_mph.unbroadcast_count();
    if (want <= 0) return NULL;
    unsigned char (*ids)[32] = malloc((size_t)(want + 64) * 32);
    if (!ids) return NULL;
    *n = g_mph.unbroadcast_list(ids, want + 64);
    return (unsigned char*)ids;
}
/* Core LoadMempool with apply_unbroadcast_set: each txid read joins the set
 * if the transaction is in the pool by now. Returns how many were read --
 * Core's "N waiting for initial broadcast" counts the file's set, not how
 * many joined. */
static long mpd_unbroadcast_apply(const unsigned char* ids, long n){
    if (!ids || n <= 0) return 0;
    if (g_mph.unbroadcast_add) for (long i = 0; i < n; i++) g_mph.unbroadcast_add(ids + (size_t)i*32);
    return n;
}

#define MPD_MAX_DUMP 200000

/* The dump itself, without the RPC wrapper, so the daemon's own
 * -persistmempool path at shutdown and the savemempool RPC cannot drift apart
 * -- two copies of a serialiser is precisely how one of them quietly stops
 * matching the format. Returns transactions written, or -1. */
long rpc_node_mempool_save(const char* path){
    if (!g_mph.mp) return -1;
    static const unsigned char* txs[MPD_MAX_DUMP];
    static unsigned long        lens[MPD_MAX_DUMP];
    static long long            times[MPD_MAX_DUMP], deltas[MPD_MAX_DUMP];
    long n = 0;
    mpl();
    unsigned long slots = mp_slot_count(g_mph.mp);
    for (unsigned long i = 0; i < slots && n < MPD_MAX_DUMP; i++){
        mp_ent e;
        if (mp_slot(g_mph.mp, i, &e) != 1) continue;
        txs[n]    = e.tx;
        lens[n]   = e.len;
        times[n]  = g_mph.time_of ? (long long)g_mph.time_of(e.txid) : 0;
        deltas[n] = (long long)pri_delta_of(e.txid);
        n++;
    }
    /* Written under the pool lock ON PURPOSE: the entry pointers above are
     * into the shared blob, and releasing first would let an eviction move
     * the bytes out from under the writer. */
    long nub = 0; unsigned char* ub = mpd_unbroadcast_snapshot(&nub);
    long w = mempool_dump_write_ub(path ? path : "mempool.dat",
                                   txs, lens, times, deltas, n, NULL, NULL, 0, ub, nub);
    mpu();
    free(ub);
    return w;
}

static int cmd_savemempool(rj_val** res, long* ec, const char** em){
    if (!g_mph.mp){ *ec = -4; *em = "no mempool is attached to this RPC server"; return 0; }
    static const unsigned char* txs[MPD_MAX_DUMP];
    static unsigned long        lens[MPD_MAX_DUMP];
    static long long            times[MPD_MAX_DUMP], deltas[MPD_MAX_DUMP];
    long n = 0;
    mpl();
    unsigned long slots = mp_slot_count(g_mph.mp);
    for (unsigned long i = 0; i < slots && n < MPD_MAX_DUMP; i++){
        mp_ent e;
        if (mp_slot(g_mph.mp, i, &e) != 1) continue;
        txs[n]    = e.tx;
        lens[n]   = e.len;
        times[n]  = g_mph.time_of ? (long long)g_mph.time_of(e.txid) : 0;
        deltas[n] = (long long)pri_delta_of(e.txid);
        n++;
    }
    /* The write happens under the pool lock ON PURPOSE: the entry pointers
     * above are into the shared blob, and releasing the lock first would let
     * an eviction move the bytes out from under the writer. */
    long nub = 0; unsigned char* ub = mpd_unbroadcast_snapshot(&nub);
    long w = mempool_dump_write_ub("mempool.dat", txs, lens, times, deltas, n, NULL, NULL, 0, ub, nub);
    mpu();
    free(ub);
    if (w < 0){ *ec = -1; *em = "unable to dump mempool to disk"; return 0; }

    char cwd[1024]; char full[1200];
    if (getcwd(cwd, sizeof cwd)) snprintf(full, sizeof full, "%s/mempool.dat", cwd);
    else snprintf(full, sizeof full, "mempool.dat");
    rj_val* o = rj_obj();
    rj_obj_set(o, "filename", rj_str(full));
    *res = o;
    return 1;
}

typedef struct {
    long accepted, rejected;
    /* entries rejected for MISSING INPUTS are kept for retry passes: the dump
     * is written in pool order, not parent-before-child, so a child ahead of
     * its parent fails on the first pass and succeeds once the parent is in. */
    unsigned char** retry; unsigned long* retry_len; long long* retry_time;
    long nretry, retry_cap;
    int collecting;
    int aborted;            /* shutdown requested, or the worker stopped answering */
    int consec_timeouts;    /* entries in a row that drew no ack at all */
    long restored_times;    /* accepts whose persisted arrival time was applied */
    /* WHY entries were refused. The load already orders parents before children
     * (mpd_order_parents_first), so "it arrived before its parent" is not the
     * explanation any more and the old log line saying so was misleading. These
     * count what the worker actually said. */
    long rej_missing, rej_conflict, rej_policy, rej_other, rej_noack;
    long already;           /* in the pool already -- present, not refused */
    const char* abort_why;
} mpd_import_ctx;
/* The parent's shutdown flag (main.c installs it): a reload that waits 90 s
 * per entry for a worker that is gone would otherwise hold SIGTERM off for
 * hours -- the 2026-09-01 01:07 "deactivating" stall. */
static const volatile sig_atomic_t* g_mpd_shutdown_flag;
void rpc_node_set_shutdown_flag(const volatile sig_atomic_t* f){ g_mpd_shutdown_flag = f; }
#define MPD_POLL_US 200      /* reload ack poll: 3 ms per entry was 30 s of pure waiting on a 10k dump */
/* ---- parents-first ordering (2026-09-01) --------------------------------
 * mempool.dat is written in pool order, not parent-before-child, so on a
 * real dump about half the entries were rejected once for a missing input
 * and re-offered in retry passes (8018 entries: 4203 waited). Collect the
 * dump first, then emit every entry after the in-dump parents it spends
 * (Kahn's algorithm, file order preserved among the ready ones). */
typedef struct { unsigned char* tx; unsigned long len; long long t, d; unsigned char txid[32]; } mpd_ent;
typedef struct { mpd_ent* v; long n, cap; int oom; } mpd_collect_ctx;
static int mpd_collect_sink(void* vctx, const unsigned char* tx, unsigned long len, long long t, long long d){
    mpd_collect_ctx* c = (mpd_collect_ctx*)vctx;
    if (c->n == c->cap){ long nc = c->cap ? c->cap * 2 : 256; mpd_ent* nv = realloc(c->v, (size_t)nc * sizeof *nv); if (!nv){ c->oom = 1; return -1; } c->v = nv; c->cap = nc; }
    unsigned char* cp = malloc(len); if (!cp){ c->oom = 1; return -1; }
    memcpy(cp, tx, len);
    static unsigned char scratch[RPC_TXID_SCRATCH];   /* RPC-20 */
    mpd_ent* e = &c->v[c->n]; e->tx = cp; e->len = len; e->t = t; e->d = d;
    if (!tx_txid(e->txid, cp, len, scratch, sizeof scratch)) memset(e->txid, 0, 32);
    c->n++; return 0;
}
/* every prevout txid of `tx`: cb(ctx, txid_wire) per input */
static void mpd_each_prevout(const unsigned char* tx, unsigned long len, void (*cb)(void*, const unsigned char*), void* ctx){
    if (len < 10) return;
    unsigned long p = 4; if (len > 6 && tx[4] == 0x00 && tx[5] == 0x01) p = 6;
    unsigned long cc; unsigned long n_in = mp_varint(tx + p, &cc); p += cc;
    if (n_in == 0 || n_in > 100000) return;
    for (unsigned long i = 0; i < n_in; i++){
        if (p + 36 > len) return;
        cb(ctx, tx + p); p += 36;
        unsigned long ssl = mp_varint(tx + p, &cc); p += cc + ssl + 4;
        if (p > len) return;
    }
}
typedef struct { const mpd_ent* v; long n; const long* slot; unsigned long mask; long* indeg; long self; long* children; long* child_head; long* child_next; long nchild; } mpd_topo_ctx;
static long mpd_find(const mpd_topo_ctx* T, const unsigned char* txid){
    unsigned long h = 0; for (int i = 0; i < 8; i++) h = (h << 8) | txid[i];
    for (unsigned long k = h & T->mask;; k = (k + 1) & T->mask){ long s = T->slot[k]; if (s < 0) return -1; if (!memcmp(T->v[s].txid, txid, 32)) return s; }
}
static void mpd_topo_edge(void* vctx, const unsigned char* prev){
    mpd_topo_ctx* T = (mpd_topo_ctx*)vctx; long p = mpd_find(T, prev);
    if (p < 0 || p == T->self) return;
    T->indeg[T->self]++;
    T->children[T->nchild] = T->self; T->child_next[T->nchild] = T->child_head[p]; T->child_head[p] = T->nchild; T->nchild++;
}
/* fills order[0..n) with entry indexes, parents before children; returns the
 * number placed (entries in a cycle -- impossible for valid txs -- go last) */
long mpd_order_parents_first(const mpd_ent* v, long n, long* order){
    unsigned long cap = 1; while (cap < (unsigned long)n * 2) cap <<= 1;
    long* slot = malloc(cap * sizeof *slot); long* indeg = calloc((size_t)n, sizeof *indeg);
    long total_in = 0; for (long i = 0; i < n; i++){ /* upper bound on edges: count inputs */ unsigned long p = 4; if (v[i].len > 6 && v[i].tx[4] == 0 && v[i].tx[5] == 1) p = 6; unsigned long cc; total_in += (long)mp_varint(v[i].tx + p, &cc); }
    long* children = malloc((size_t)(total_in + 1) * sizeof *children); long* child_next = malloc((size_t)(total_in + 1) * sizeof *child_next); long* child_head = malloc((size_t)n * sizeof *child_head);
    if (!slot || !indeg || !children || !child_next || !child_head){ free(slot); free(indeg); free(children); free(child_next); free(child_head); for (long i = 0; i < n; i++) order[i] = i; return n; }
    for (unsigned long k = 0; k < cap; k++) slot[k] = -1;
    for (long i = 0; i < n; i++){ unsigned long h = 0; for (int b = 0; b < 8; b++) h = (h << 8) | v[i].txid[b]; unsigned long k = h & (cap - 1); while (slot[k] >= 0) k = (k + 1) & (cap - 1); slot[k] = i; child_head[i] = -1; }
    mpd_topo_ctx T = { v, n, slot, cap - 1, indeg, 0, children, child_head, child_next, 0 };
    for (long i = 0; i < n; i++){ T.self = i; mpd_each_prevout(v[i].tx, v[i].len, mpd_topo_edge, &T); }
    long placed = 0, head = 0; long* q = order;
    for (long i = 0; i < n; i++) if (indeg[i] == 0) q[placed++] = i;
    while (head < placed){ long u = q[head++]; for (long e = child_head[u]; e >= 0; e = child_next[e]){ long c = children[e]; if (--indeg[c] == 0) q[placed++] = c; } }
    if (placed < n) for (long i = 0; i < n; i++) if (indeg[i] > 0){ q[placed++] = i; indeg[i] = 0; }
    free(slot); free(indeg); free(children); free(child_next); free(child_head);
    return placed;
}
/* mempool.dat's per-transaction entry_time, applied after the accept succeeds.
 * Weak so the test binaries that link rpc_node.o without daemon/mempool_cfg.c
 * still build; absent, the arrival time simply stays as stamped. */
extern int mempool_restore_accept_time(const unsigned char txid[32], long t) __attribute__((weak));

static int mpd_import_one(void* vctx, const unsigned char* tx, unsigned long len,
                          long long t, long long d){
    (void)d;            /* fee deltas are still not restorable: there is no
                         * prioritisetransaction path to replay one into */
    mpd_import_ctx* c = (mpd_import_ctx*)vctx;
    { mpd_import_ctx* c0 = (mpd_import_ctx*)vctx;
      /* counted as "other": the worker was never asked, so there is no reason
       * to classify -- but it IS a refused entry and has to appear in the
       * histogram, or the parts stop summing to the total */
      if (c0->aborted){ c0->rejected++; c0->rej_other++; return 0; } }   /* aborted: drain the rest */
    if (!g_status_rw) return -1;
    node_status_t* st = g_status_rw;
    submit_lock();
    if (len > RPC_TXSUBMIT_MAX){ submit_unlock(); c->rejected++; c->rej_other++; return 0; }
    memcpy((void*)st->tx_submit_buf, tx, len);
    st->tx_submit_len = len;
    st->tx_submit_test = 0;
    st->tx_submit_pkg_n = 0;
    st->tx_submit_local = 0;             /* a reload is not a broadcast: the set comes from the file */
    st->tx_submit_norelay = 1;           /* ...and announces nothing: Core's LoadMempool never relays */
    st->tx_submit_reason[0] = 0;
    unsigned long long myseq = st->tx_submit_seq + 1;
    __sync_synchronize();
    st->tx_submit_seq = myseq;
    int waited = 0, ok = 0, acked = 0;
    while (waited < g_srt_wait_us){
        if (st->tx_submit_ack == myseq){ __atomic_thread_fence(__ATOMIC_ACQUIRE);   /* ARM64: the result/reason loads after the ack (the worker fenced before publishing it) */ ok = (st->tx_submit_result == 1); acked = 1; break; }
        if (g_mpd_shutdown_flag && *g_mpd_shutdown_flag){ c->aborted = 1; c->abort_why = "shutdown requested"; break; }
        struct timespec ts = {0, MPD_POLL_US*1000L}; nanosleep(&ts, NULL);   /* the worker acks within ~0.5 ms once it is servicing the stream */
        waited += MPD_POLL_US;
    }
    if (ok && t > 0 && mempool_restore_accept_time){
        /* The worker stamped "now" when it admitted this. Put the time the
         * transaction ACTUALLY arrived back, so a restart does not reset the
         * pool's sense of age -- the departure journal's `waited` and
         * -mempoolexpiry both read this field. The helper vets the value; a
         * future or already-expired time is refused there, not here. */
        unsigned char id[32];
        static unsigned char scratch[RPC_TXSUBMIT_MAX];
        if (tx_txid(id, tx, len, scratch, sizeof scratch) &&
            mempool_restore_accept_time(id, (long)t)) c->restored_times++;
    }
    if (acked) c->consec_timeouts = 0;
    else if (!c->aborted && ++c->consec_timeouts >= 2){ c->aborted = 1; c->abort_why = "the worker is not answering"; }
    int missing = !ok && strstr((const char*)st->tx_submit_reason, "missing") != NULL;
    /* Classify now, while the worker's reason is still in the shared slot, but
     * do NOT count it yet: an entry about to be DEFERRED comes back through
     * here on the retry pass and would be counted twice. The first live
     * histogram showed exactly that -- "16 refused" over a list summing to 23,
     * the gap being the 7 re-offered entries. These counters must describe
     * ENTRIES, not attempts, or they do not reconcile with the total they sit
     * beside. */
    int why_class = 0;              /* 1 noack, 2 missing, 3 conflict, 4 already, 5 policy, 6 other */
    if (!ok){
        const char* why = (const char*)st->tx_submit_reason;
        if (!acked)                       why_class = 1;
        else if (missing)                 why_class = 2;
        else if (strstr(why, "conflict")) why_class = 3;
        else if (strstr(why, "already"))  why_class = 4;
        else if (why[0])                  why_class = 5;
        else                              why_class = 6;
    }
    submit_unlock();
    #define MPD_COUNT_REFUSAL() do { switch (why_class){ \
            case 1: c->rej_noack++;    break; case 2: c->rej_missing++;  break; \
            case 3: c->rej_conflict++; break; case 5: c->rej_policy++;   break; \
            default: c->rej_other++;   break; } } while (0)
    /* "already known" is NOT a refusal: the transaction IS in the pool, it just
     * arrived from a peer during boot before the dump was read. Counting it as
     * rejected understated the load badly -- 665 of 753 "refusals" on
     * 2026-09-16 were duplicates, so 17,122 of 17,210 entries were really in
     * the pool while the line claimed 753 had failed. */
    if (why_class == 4){ c->already++; return 0; }      /* present already: not a refusal */
    if (ok) c->accepted++;
    else if (missing && c->collecting){
        if (c->nretry == c->retry_cap){
            long ncap = c->retry_cap ? c->retry_cap * 2 : 64;
            unsigned char** nr = realloc(c->retry, (size_t)ncap * sizeof *nr);
            unsigned long* nl = realloc(c->retry_len, (size_t)ncap * sizeof *nl);
            long long*     nt = realloc(c->retry_time, (size_t)ncap * sizeof *nt);
            if (!nr || !nl || !nt){
                /* keep whatever realloc DID move, or the next free() is on a
                 * stale pointer; only the failed one is discarded */
                if (nr) c->retry = nr;
                if (nl) c->retry_len = nl;
                if (nt) c->retry_time = nt;
                c->rejected++; MPD_COUNT_REFUSAL(); return 0; }
            c->retry = nr; c->retry_len = nl; c->retry_time = nt; c->retry_cap = ncap;
        }
        unsigned char* cp = malloc(len);
        if (!cp){ c->rejected++; MPD_COUNT_REFUSAL(); return 0; }
        memcpy(cp, tx, len); c->retry[c->nretry] = cp; c->retry_len[c->nretry] = len;
        c->retry_time[c->nretry] = t; c->nretry++;
    } else { c->rejected++; MPD_COUNT_REFUSAL(); }
    #undef MPD_COUNT_REFUSAL
    return 0;                       /* a rejected entry is not a file error */
}
/* Re-offer the missing-input rejects until a pass admits nothing more. Each
 * pass can only shrink the list, so this terminates; in practice 1-2 passes. */
static long mpd_retry_passes(mpd_import_ctx* c){
    long passes = 0, gained = 0;
    c->collecting = 0;
    while (c->nretry){
        long n = c->nretry, before = c->accepted;
        unsigned char** list = c->retry; unsigned long* lens = c->retry_len;
        c->retry = 0; c->retry_len = 0; c->nretry = c->retry_cap = 0; c->collecting = 1;
        /* the persisted time travels with the deferred entry: a child held back
         * for its parent is exactly as old as the file says, and dropping the
         * time here would leave a subset of the pool silently re-aged */
        long long* tms = c->retry_time; c->retry_time = 0;
        for (long i = 0; i < n; i++){ mpd_import_one(c, list[i], lens[i], tms ? tms[i] : 0, 0); free(list[i]); }
        free(list); free(lens); free(tms);
        passes++; gained += c->accepted - before;
        c->collecting = 0;
        /* No progress: the entries still deferred are real refusals, for the
         * reason they were deferred -- missing inputs. ADD them: this pass has
         * already counted its other refusals (total and reason both), and
         * resetting the total to "before the pass + still deferred" dropped
         * those from it and gave the deferred ones no reason. On 2026-11-18 a
         * production reload logged "7534 refused" over a histogram of zeros. */
        if (c->accepted == before){ c->rejected += c->nretry; c->rej_missing += c->nretry; break; }
    }
    for (long i = 0; i < c->nretry; i++) free(c->retry[i]);
    free(c->retry); free(c->retry_len); free(c->retry_time);
    c->retry = 0; c->retry_len = 0; c->retry_time = 0; c->nretry = 0;
    return passes ? gained : 0;
}

/* The load half, likewise shared with the boot path. Returns transactions
 * ACCEPTED, or -1 if the file could not be read at all. A dump that is
 * missing is not an error -- a node that has never saved one, or a fresh
 * datadir, is the ordinary case.
 *
 * A file that turns malformed partway through keeps what was read before
 * the fault (2026-10-24). Core's LoadMempool admits each transaction as it
 * reads it; when a later read throws it logs "Failed to deserialize mempool
 * data on file ... Continuing anyway." and the ones already admitted stay in
 * the pool. This collected the whole file first and, on any error, admitted
 * nothing -- one torn entry at the end of a 30,000-transaction dump emptied
 * the pool across the restart. -1 only when nothing could be read. */
long rpc_node_mempool_load(const char* path){
    if (!g_status_rw) return -1;
    mpd_import_ctx c; memset(&c, 0, sizeof c); c.collecting = 1;
    char err[160]; err[0] = 0;
    mpd_collect_ctx col; memset(&col, 0, sizeof col);
    unsigned char* ub = NULL; long nub = 0;
    long r = mempool_dump_read_ub(path ? path : "mempool.dat", mpd_collect_sink, &col, err, sizeof err, &ub, &nub);
    if (col.oom || (r < 0 && col.n == 0)){ free(ub); for (long i = 0; i < col.n; i++) free(col.v[i].tx); free(col.v); return -1; }
    if (r < 0){
        fprintf(stderr, "[mempool] %s is malformed after %ld transaction(s) (%s); loading those, as Core does\n",
                path ? path : "mempool.dat", col.n, err[0] ? err : "parse error");
        r = col.n;
    }
    long* order = malloc((size_t)(col.n + 1) * sizeof *order);
    if (order) mpd_order_parents_first(col.v, col.n, order);
    for (long k = 0; k < col.n; k++){ long i = order ? order[k] : k; mpd_import_one(&c, col.v[i].tx, col.v[i].len, col.v[i].t, col.v[i].d); }
    for (long i = 0; i < col.n; i++) free(col.v[i].tx);
    free(col.v); free(order);
    long deferred = c.nretry;
    long gained = mpd_retry_passes(&c);
    long waiting = mpd_unbroadcast_apply(ub, nub);     /* after admission, as Core's LoadMempool */
    free(ub);
    /* The old line read "%ld waited for a parent, %ld of them then accepted",
     * which said the refusals were an ORDERING problem. They are not: this
     * function topologically sorts parents before children before submitting
     * anything, so a child's in-dump parent has always been offered first, and
     * the retry passes have recovered ZERO entries on every real load since
     * that sort landed (1,622 deferred on 2026-09-16 03:08 and 3,630 at 06:09,
     * both zero). The refusals are inputs that genuinely are not there. Saying
     * which is the difference between a number and a diagnosis. */
    fprintf(stderr, "[mempool] loaded %s: %ld of %ld in the pool (%ld admitted, %ld already there); "
                    "%ld refused: %ld missing-inputs, %ld conflicting, %ld policy, %ld no-ack, %ld other "
                    "(%ld re-offered, %ld then accepted); %ld arrival time(s) restored; "
                    "%ld waiting for initial broadcast\n",
            path ? path : "mempool.dat", c.accepted + c.already, r, c.accepted, c.already,
            c.rejected, c.rej_missing, c.rej_conflict, c.rej_policy, c.rej_noack, c.rej_other,
            deferred, gained, c.restored_times, waiting);
    return c.accepted;
}

/* rpc_chain.c; weak so the node-only test binaries link without it (no
 * chain module: not in IBD) */
extern int rpc_chain_in_ibd(void) __attribute__((weak));
/* Core v31.1 (rpc/mempool.cpp): refused in IBD with -10; any load failure is
 * -1 "Unable to import mempool file, see debug.log for details." with the
 * reason in the log. As in Core, the transactions read before a mid-file
 * fault stay admitted. */
static int cmd_importmempool(const rj_val* params, rj_val** res, long* ec, const char** em){
    const char* path = NULL;
    if (params && params->typ == RJ_ARR && params->nitems > 0 &&
        params->items[0]->typ == RJ_STR) path = params->items[0]->str;
    if (!path || !path[0]){ *ec = -8; *em = "filepath is required"; return 0; }
    if (rpc_chain_in_ibd && rpc_chain_in_ibd()){
        *ec = -10; *em = "Can only import the mempool after the block download and sync is done."; return 0; }
    if (!g_status_rw){
        *ec = -4; *em = "no download worker is attached, so nothing can admit these transactions"; return 0; }
    /* options.apply_unbroadcast_set (Core: default false for this RPC, true
     * for the startup load): whether the file's unbroadcast set joins this
     * node's. use_current_time / apply_fee_delta_priority are not read: the
     * arrival times are always restored (vetted against the expiry window)
     * and fee deltas have no restore path. */
    int apply_ub = 0;
    if (params && params->typ == RJ_ARR && params->nitems > 1 && params->items[1] &&
        params->items[1]->typ == RJ_OBJ){
        const rj_val* v = rj_obj_get(params->items[1], "apply_unbroadcast_set");
        if (v && v->typ != RJ_NULL){
            if (v->typ != RJ_BOOL){
                extern const char* rj_type_name(const rj_val*);
                static __thread char tb[160];
                snprintf(tb, sizeof tb, "JSON value of type %s is not of expected type bool", rj_type_name(v));
                *ec = -3; *em = tb; return 0; }                       /* Core: RPC_TYPE_ERROR, its option type check */
            apply_ub = v->str && v->str[0] == '1';
        }
    }
    mpd_import_ctx c; memset(&c, 0, sizeof c); c.collecting = 1;
    char err[160]; err[0] = 0;
    unsigned char* ub = NULL; long nub = 0;
    long r = mempool_dump_read_ub(path, mpd_import_one, &c, err, sizeof err, &ub, &nub);
    mpd_retry_passes(&c);
    if (r < 0){
        free(ub);
        fprintf(stderr, "[rpc] importmempool %s: %s (%ld accepted before it)\n",
                path, err[0] ? err : "malformed file", c.accepted);
        *ec = -1; *em = "Unable to import mempool file, see debug.log for details."; return 0; }
    long waiting = apply_ub ? mpd_unbroadcast_apply(ub, nub) : 0;
    free(ub);
    fprintf(stderr, "[rpc] importmempool %s: %ld accepted, %ld already there, %ld rejected of %ld; %ld waiting for initial broadcast\n",
            path, c.accepted, c.already, c.rejected, r, waiting);
    *res = rj_obj();               /* Core returns an empty object */
    return 1;
}

/* Core's decode-failure messages (2026-10-03, rpc/mempool.cpp v31.1):
 * sendrawtransaction "TX decode failed. Make sure the tx has at least one
 * input."; testmempoolaccept and submitpackage name the offending hex,
 * "TX decode failed: <hex> Make sure the tx has at least one input.", and
 * refuse the whole call. Returned through *em, so per thread and sized to
 * the hex. */
#define CORE_DECODE_MSG "TX decode failed. Make sure the tx has at least one input."
static const char* core_decode_msg_hex(const char* hex){
    static __thread bmc_tls_grow* g; BMC_TLS_GROW(g);   /* freed at thread exit */
    size_t need = strlen(hex) + 80;
    if (need > g->cap){ char* nb = (char*)realloc(g->buf, need); if (!nb) return "TX decode failed"; g->buf = nb; g->cap = need; }
    snprintf(g->buf, g->cap, "TX decode failed: %s Make sure the tx has at least one input.", hex);
    return g->buf;
}

static int cmd_sendrawtransaction(const rj_val* params, rj_val** res, long* ec, const char** em){
    if (!params || params->typ != RJ_ARR || params->nitems < 1 ||
        params->items[0]->typ != RJ_STR){
        *ec = -8; *em = "Invalid parameter, hexstring required"; return 0; }
    const char* hex = params->items[0]->str;
    size_t hl = strlen(hex);
    if ((hl & 1) || hl/2 == 0 || hl/2 > RPC_TXSUBMIT_MAX){ *ec = -22; *em = CORE_DECODE_MSG; return 0; }
    unsigned long n = (unsigned long)(hl/2);
    static unsigned char stage[RPC_TXSUBMIT_MAX];   /* under g_submit_lock */
    char                 txidhex[65];               /* 2026-09-30: read after the wait, so not shared */
    char                 reason[128];

    if (!g_status_rw){ *ec = -4; *em = "Transaction relay unavailable (no download worker)"; return 0; }

    submit_lock();
    int okhex = 1;
    for (unsigned long i=0;i<n;i++){ int hi=srt_hex1(hex[i*2]),lo=srt_hex1(hex[i*2+1]); if(hi<0||lo<0){okhex=0;break;} stage[i]=(unsigned char)((hi<<4)|lo); }
    if (!okhex){ submit_unlock(); *ec=-22; *em=CORE_DECODE_MSG; return 0; }

    /* txid for the success result (display order) */
    { unsigned char id[32]; static unsigned char scratch[RPC_TXID_SCRATCH];   /* RPC-20 */
      if (!tx_txid(id, stage, n, scratch, sizeof scratch)){ submit_unlock(); *ec=-22; *em=CORE_DECODE_MSG; return 0; }
      static const char* HEXD = "0123456789abcdef";
      for (int i=0;i<32;i++){ unsigned char b=id[31-i]; txidhex[i*2]=HEXD[b>>4]; txidhex[i*2+1]=HEXD[b&15]; }
      txidhex[64]=0; }

    /* stage into shared memory: buffer + len published BEFORE the seq bump */
    node_status_t* s = g_status_rw;
    /* Core v30 -privatebroadcast: the tx is validated and QUEUED for short-lived
     * Tor/I2P connections instead of entering the mempool; refused up front when
     * neither anonymity network is reachable (Core's exact words). */
    if (s->pb_enabled && !s->pb_reachable){
        submit_unlock();
        *ec = -1;
        *em = "-privatebroadcast is enabled, but none of the Tor or I2P networks is "
              "reachable. Maybe the location of the Tor proxy couldn't be retrieved "
              "from the Tor daemon at startup. Check whether the Tor daemon is running "
              "and that -torcontrol, -torpassword and -i2psam are configured properly.";
        return 0;
    }
    memcpy((void*)s->tx_submit_buf, stage, n);
    s->tx_submit_len = n;
    s->tx_submit_result = 0;
    s->tx_submit_private = s->pb_enabled ? 1 : 0;
    /* Core BroadcastTransaction(MEMPOOL_AND_BROADCAST_TO_ALL) puts a newly
     * accepted submission in the unbroadcast set; private broadcast does not
     * touch the mempool at all */
    s->tx_submit_local = s->pb_enabled ? 0 : 1;
    s->tx_submit_norelay = 0;
    /* explicit: a stale 1 left by a previous testmempoolaccept would turn a
     * real submission into a dry run and report a txid for a tx that was
     * never accepted or relayed. */
    s->tx_submit_test = 0;
    s->tx_submit_reason[0] = 0;
    unsigned long long myseq = s->tx_submit_seq + 1;
    __sync_synchronize();
    s->tx_submit_seq = myseq;                        /* worker wakes on this */

    /* wait for the worker to ack this exact seq */
    int waited = 0, done = 0, result = 0;
    char detail[512]; detail[0] = 0;
    reason[0] = 0;
    while (waited < g_srt_wait_us){
        if (s->tx_submit_ack == myseq){ __atomic_thread_fence(__ATOMIC_ACQUIRE);   /* ARM64: the result/reason loads after the ack (the worker fenced before publishing it) */
            result = s->tx_submit_result;
            memcpy(reason, (const void*)s->tx_submit_reason, sizeof reason);
            reason[sizeof reason-1]=0;
            memcpy(detail, (const void*)s->tx_submit_detail, sizeof detail);
            detail[sizeof detail-1] = 0;
            done = 1; break;
        }
        struct timespec ts = {0, SRT_POLL_US*1000L}; nanosleep(&ts, NULL);
        waited += SRT_POLL_US;
    }
    submit_unlock();

    if (!done){ *ec=-4; *em="Transaction submission timed out"; return 0; }
    if (result == 1){ *res = rj_str(txidhex); return 1; }
    /* worker put a negative Core error code in result and the reason text */
    static __thread char embuf[640];                /* returned through *em: per thread since the wait released the lock (2026-09-30) */
    /* Core: the error is TxValidationState::ToString() -- "reason, debug"
     * when there is a debug message (2026-10-03) */
    if (reason[0] && detail[0]) snprintf(embuf, sizeof embuf, "%s, %s", reason, detail);
    else snprintf(embuf, sizeof embuf, "%s", reason[0] ? reason : "transaction rejected");
    *ec = result < 0 ? result : -26; *em = embuf;
    return 0;
}

/* ==== testmempoolaccept ==================================================
 * Rides the SAME parent->worker channel as sendrawtransaction, with
 * tx_submit_test set, so the worker runs tx_accept_test_reason: identical
 * consensus/script validation and identical mempool policy checks, stopping
 * at the policy commit boundary. The verdict therefore comes from the real
 * mempool, not from a parallel copy of its rules.
 *
 * An array of more than one transaction is validated as a PACKAGE, the way
 * Core validates it: a child may spend a parent that appears earlier in the
 * same call, and the members are weighed against the fee floors together.
 * That runs through the SAME staged package path submitpackage uses, stopped
 * after its dry run -- a separate "test" implementation would be a second
 * copy of the rules, free to drift from the one that decides real
 * admissions, which is the one thing this call must never do.
 *
 * Until 2026-08-27 each member was checked independently against the mempool
 * as it stood, so a child spending an in-array parent came back
 * missing-inputs and every entry carried a package-error saying the node did
 * not implement package policy. `package-error` now means what it means in
 * Core: a genuine package-level rejection (bad ordering, an internal
 * conflict, too many transactions).
 */
#define TMA_MAX 25

static int tma_stage(node_status_t* s, const unsigned char* tx, unsigned long n,
                     int* result_out, char reason[128], unsigned long long* fee_out, char detail[512]){
    memcpy((void*)s->tx_submit_buf, tx, n);
    s->tx_submit_len = n;
    s->tx_submit_result = 0;
    s->tx_submit_fee = 0;
    s->tx_submit_test = 1;
    s->tx_submit_local = 0;
    s->tx_submit_norelay = 0;
    s->tx_submit_reason[0] = 0;
    unsigned long long myseq = s->tx_submit_seq + 1;
    __sync_synchronize();
    s->tx_submit_seq = myseq;
    int waited = 0;
    while (waited < g_srt_wait_us){
        if (s->tx_submit_ack == myseq){ __atomic_thread_fence(__ATOMIC_ACQUIRE);   /* ARM64: the result/reason loads after the ack (the worker fenced before publishing it) */
            *result_out = s->tx_submit_result;
            *fee_out = s->tx_submit_fee;
            memcpy(reason, (const void*)s->tx_submit_reason, 128);
            reason[127] = 0;
            if (detail){ memcpy(detail, (const void*)s->tx_submit_detail, 512); detail[511] = 0; }
            return 1;
        }
        struct timespec ts = {0, SRT_POLL_US*1000L}; nanosleep(&ts, NULL);
        waited += SRT_POLL_US;
    }
    return 0;
}

/* ==== submitpackage =========================================================
 * Core's shape: a package-level verdict plus one result per transaction,
 * keyed by WTXID exactly as Core keys them.
 *
 * The whole package rides one staging of the submit channel (concatenated,
 * each transaction self-delimiting) so the worker sees it as a unit -- which
 * is the point. Submitting the members one at a time is what this node could
 * already do, and it cannot accept a parent whose fee only clears the floor
 * because of its child.
 *
 * The result follows Core's schema rather than a reduced one of our own:
 * package_msg, tx-results keyed by wtxid with txid / vsize /
 * fees{base, effective-feerate, effective-includes} / error, and Core's own
 * "package-not-validated" for members that never got an individual verdict
 * because the package was rejected as a whole.
 *
 * effective-feerate is the feerate the package was actually evaluated
 * against -- the aggregate the worker used for the fee floors -- and
 * effective-includes lists every member whose fee and vsize went into it.
 * That is exactly what the number means, so it is reported rather than
 * omitted.
 *
 * "replaced-transactions" is absent, which is Core's own convention: the
 * field is optional there and Core omits it when nothing was replaced. This
 * node does not track package-driven RBF evictions, so it never emits it.
 */
static int cmd_submitpackage(const rj_val* params, rj_val** res, long* ec, const char** em){
    /* VOID: bitcoin_cmpct.asm sets no return value (tests/test_bip152.c has
     * had it right all along). Declaring it int and checking for 1 reads
     * whatever happened to be in rax -- which silently dropped every result.
     *
     * WEAK because many targets link rpc_node.o without bitcoin_cmpct.o, and
     * the same trick bitcoin_mempool_policy.c uses for tx_parse/tx_txid keeps
     * them linking. Core keys tx-results by wtxid, so without it this call
     * cannot answer in Core's shape -- it refuses rather than keying the
     * results by something else. */
    extern void tx_wtxid(unsigned char out[32], const unsigned char* tx, unsigned long txlen)
        __attribute__((weak));
    if (!params || params->typ != RJ_ARR || params->nitems < 1 ||
        params->items[0]->typ != RJ_ARR || params->items[0]->nitems < 1){
        *ec = -8; *em = "Invalid parameter, package must be a non-empty array"; return 0; }
    const rj_val* list = params->items[0];
    if (list->nitems > RPC_PKG_MAX){
        *ec = -8; *em = "Array must contain between 1 and 25 transactions"; return 0; }
    /* AFTER the parameter checks: a malformed call gets Core's -8 whatever
     * this build links. */
    if (!tx_wtxid){
        *ec = -1;
        *em = "submitpackage is unavailable in this build: results are keyed by "
              "wtxid and the wtxid primitive is not linked in";
        return 0;
    }
    if (!g_status_rw){
        *ec = -4; *em = "no download worker is attached, so nothing can validate a package"; return 0; }

    int n = (int)list->nitems;
    submit_lock();   /* 2026-09-30: from here to the reply -- raw/off/tlen and the r_* arrays are statics read after the wait */
    static unsigned char raw[RPC_TXSUBMIT_MAX];
    static unsigned long off[RPC_PKG_MAX];
    static unsigned long tlen[RPC_PKG_MAX];
    unsigned long total = 0;
    for (int i = 0; i < n; i++){
        const rj_val* e = list->items[i];
        if (!e || e->typ != RJ_STR || !e->str){
            submit_unlock(); *ec = -22; *em = "TX decode failed"; return 0; }
        size_t hl = strlen(e->str);
        if (hl % 2 || hl/2 == 0 || total + hl/2 > sizeof raw){
            submit_unlock(); *ec = -22; *em = core_decode_msg_hex(e->str); return 0; }
        for (size_t k = 0; k < hl/2; k++){
            int a = srt_hex1(e->str[k*2]), b = srt_hex1(e->str[k*2+1]);
            if (a < 0 || b < 0){ submit_unlock(); *ec = -22; *em = core_decode_msg_hex(e->str); return 0; }
            raw[total + k] = (unsigned char)((a<<4)|b);
        }
        off[i] = total; tlen[i] = hl/2; total += hl/2;
    }

    node_status_t* st = g_status_rw;
    memcpy((void*)st->tx_submit_buf, raw, total);
    st->tx_submit_len = total;
    st->tx_submit_test = 0;
    st->tx_submit_pkg_n = n;
    st->tx_submit_local = 0;          /* Core's submitpackage broadcasts what is already in the pool: no unbroadcast entry */
    st->tx_submit_norelay = 0;
    st->tx_submit_reason[0] = 0;
    st->pkg_msg[0] = 0;
    unsigned long long myseq = st->tx_submit_seq + 1;
    __sync_synchronize();
    st->tx_submit_seq = myseq;
    int waited = 0, got = 0;
    while (waited < g_srt_wait_us){
        if (st->tx_submit_ack == myseq){ __atomic_thread_fence(__ATOMIC_ACQUIRE);   /* ARM64: the result/reason loads after the ack (the worker fenced before publishing it) */ got = 1; break; }
        struct timespec ts = {0, SRT_POLL_US*1000L}; nanosleep(&ts, NULL);
        waited += SRT_POLL_US;
    }
    static int  r_result[RPC_PKG_MAX];
    static unsigned long long r_fee[RPC_PKG_MAX], r_vsize[RPC_PKG_MAX];
    static char r_reason[RPC_PKG_MAX][64];
    static char r_detail[RPC_PKG_MAX][512];          /* Core's debug message per member (2026-10-03) */
    char pmsg[320]; pmsg[0] = 0;
    unsigned long long eff_fee = 0, eff_vsize = 0;
    static unsigned char replaced[RPC_PKG_REPLACED_MAX][32];
    int n_replaced = 0;
    if (got){
        for (int i = 0; i < n; i++){
            r_result[i] = st->pkg_result[i];
            r_fee[i]    = st->pkg_fee[i];
            r_vsize[i]  = st->pkg_vsize[i];
            snprintf(r_reason[i], sizeof r_reason[i], "%s", (const char*)st->pkg_reason[i]);
            snprintf(r_detail[i], sizeof r_detail[i], "%s", (const char*)st->pkg_detail[i]);
        }
        snprintf(pmsg, sizeof pmsg, "%s", st->pkg_msg_full[0] ? (const char*)st->pkg_msg_full   /* the full package_msg (2026-10-01) */
                                                         : (const char*)st->tx_submit_reason);
        eff_fee = st->pkg_eff_fee; eff_vsize = st->pkg_eff_vsize;
        n_replaced = st->pkg_replaced_n;
        if (n_replaced > RPC_PKG_REPLACED_MAX) n_replaced = RPC_PKG_REPLACED_MAX;
        if (n_replaced > 0) memcpy(replaced, (const void*)st->pkg_replaced, (size_t)n_replaced * 32);
    }
    st->tx_submit_pkg_n = 0;          /* leave the channel as a single-tx one */

    if (!got){
        submit_unlock(); *ec = -4; *em = "the download worker did not answer within the submission timeout"; return 0; }

    rj_val* o = rj_obj();
    rj_obj_set(o, "package_msg", rj_str(pmsg[0] ? pmsg : "success"));
    rj_val* results = rj_obj();
    for (int i = 0; i < n; i++){
        unsigned char w[32], t[32]; char whex[65], thex[65];
        tx_wtxid(w, raw + off[i], tlen[i]);
        { static unsigned char sc[1<<20];
          if (tx_txid(t, raw + off[i], tlen[i], sc, sizeof sc) != 1) continue; }
        mpe_hex(whex, w);            /* mpe_hex writes DISPLAY order already */
        mpe_hex(thex, t);
        rj_val* e = rj_obj();
        rj_obj_set(e, "txid", rj_str(thex));
        unsigned long raw_vsz = (mp_tx_weight(raw + off[i], tlen[i]) + 3UL) / 4UL;
        rj_obj_set(e, "vsize", rj_numf("%llu", (unsigned long long)r_vsize[i]));
        rj_obj_set(e, "vsize_adjusted", rj_numf("%llu", (unsigned long long)r_vsize[i]));
        rj_obj_set(e, "vsize_bip141", rj_numf("%lu", raw_vsz));
        if (r_result[i] > 0){
            /* 2026-10-01, Core AcceptPackage's three valid kinds (the worker's
             * txsub_package_accept): 1 accepted alone -- its own feerate,
             * including only itself; 2 accepted in the package evaluation --
             * the package feerate over those members; 3 already in the
             * mempool -- base fee only (Core: "unknown whether package
             * feerate was used when it was originally submitted"). */
            rj_val* f = rj_obj();
            rj_obj_set(f, "base", mpe_amount(r_fee[i]));
            if (r_result[i] == 1 && r_vsize[i]){
                rj_obj_set(f, "effective-feerate", mpe_amount(r_fee[i] * 1000ULL / r_vsize[i]));
                rj_val* inc = rj_arr(); rj_arr_push(inc, rj_str(whex));
                rj_obj_set(f, "effective-includes", inc);
            } else if (r_result[i] == 2 && eff_vsize){
                /* Core reports this per KvB, as an amount */
                unsigned long long per_kvb = eff_fee * 1000ULL / eff_vsize;
                rj_obj_set(f, "effective-feerate", mpe_amount(per_kvb));
                rj_val* inc = rj_arr();
                for (int k = 0; k < n; k++){
                    if (r_result[k] != 2) continue;
                    unsigned char wk[32]; char wkhex[65];
                    tx_wtxid(wk, raw + off[k], tlen[k]);
                    mpe_hex(wkhex, wk);
                    rj_arr_push(inc, rj_str(wkhex));
                }
                rj_obj_set(f, "effective-includes", inc);
            }
            rj_obj_set(e, "fees", f);
        } else if (r_reason[i][0]){
            /* Core: it->second.m_state.ToString() -- "reason, debug" */
            if (r_detail[i][0]){ char full[600]; snprintf(full, sizeof full, "%.63s, %.511s", r_reason[i], r_detail[i]);
                                 rj_obj_set(e, "error", rj_str(full)); }
            else rj_obj_set(e, "error", rj_str(r_reason[i]));
        }
        rj_obj_set(results, whex, e);
    }
    rj_obj_set(o, "tx-results", results);
    /* Top level, not per member: a package's replacements are reported once,
     * as the union across its members. Always present, empty array included
     * -- Core pushes it unconditionally on this path, and a caller that
     * checks "did this replace anything" should not have to distinguish
     * "replaced nothing" from "field missing". */
    { rj_val* rep = rj_arr();
      for (int k = 0; k < n_replaced; k++){
          char rhex[65]; mpe_hex(rhex, replaced[k]);
          rj_arr_push(rep, rj_str(rhex));
      }
      rj_obj_set(o, "replaced-transactions", rep); }
    *res = o;
    submit_unlock();
    return 1;
}

/* Core emits reject-details alongside reject-reason for a refused tx
 * (rpc/mempool.cpp): the value is TxValidationState::ToString(), which is the
 * reject reason on its own when there is no debug message, and "reason, debug"
 * when there is. It is OMITTED for missing-inputs, where Core takes the other
 * branch and pushes only the reason. 2026-10-03: the worker returns Core's
 * debug message beside the reason (tx_submit_detail); empty means Core has
 * none, and details is then the reason alone, as in Core. */
static void tma_set_reject(rj_val* e, const char* rsn, const char* detail){
    rj_obj_set(e, "reject-reason", rj_str(rsn));
    if (strcmp(rsn, "missing-inputs") != 0){
        if (detail && detail[0]){
            char full[640]; snprintf(full, sizeof full, "%s, %s", rsn, detail);
            rj_obj_set(e, "reject-details", rj_str(full));
        } else rj_obj_set(e, "reject-details", rj_str(rsn));
    }
}

static int cmd_testmempoolaccept(const rj_val* params, rj_val** res, long* ec, const char** em){
    if (!params || params->typ != RJ_ARR || params->nitems < 1 ||
        params->items[0]->typ != RJ_ARR || params->items[0]->nitems < 1){
        *ec = -8; *em = "Invalid parameter, rawtxs must be a non-empty array"; return 0; }
    const rj_val* list = params->items[0];
    if (list->nitems > TMA_MAX){
        *ec = -8; *em = "Array must contain between 1 and 25 transactions"; return 0; }
    if (!g_status_rw){
        *ec = -4; *em = "Mempool acceptance testing unavailable (no download worker)"; return 0; }
    submit_lock();   /* 2026-09-30: from here to the reply -- stage[][] and the r_* arrays are statics read after the wait */

    /* decode every transaction BEFORE staging any of them: a bad hex string
     * in the middle would otherwise leave the caller with a half-length
     * array whose positions no longer line up with the input. */
    static unsigned char stage[TMA_MAX][RPC_TXSUBMIT_MAX];
    unsigned long lens[TMA_MAX];
    for (size_t i = 0; i < list->nitems; i++){
        if (list->items[i]->typ != RJ_STR){ submit_unlock(); *ec = -22; *em = "TX decode failed"; return 0; }
        const char* hex = list->items[i]->str; size_t hl = strlen(hex);
        if ((hl & 1) || hl/2 < 10 || hl/2 > RPC_TXSUBMIT_MAX){ submit_unlock(); *ec = -22; *em = core_decode_msg_hex(hex); return 0; }
        lens[i] = (unsigned long)(hl/2);
        for (unsigned long k = 0; k < lens[i]; k++){
            int hi = srt_hex1(hex[k*2]), lo = srt_hex1(hex[k*2+1]);
            if (hi < 0 || lo < 0){ submit_unlock(); *ec = -22; *em = core_decode_msg_hex(hex); return 0; }
            stage[i][k] = (unsigned char)((hi<<4)|lo);
        }
        /* Core decodes every entry before validating any, and an undecodable
         * one refuses the whole call (2026-10-03: this reported it as one
         * entry's reject-reason) */
        { unsigned char id_[32]; static unsigned char sc_[RPC_TXID_SCRATCH];
          if (tx_txid(id_, stage[i], lens[i], sc_, sizeof sc_) != 1){ submit_unlock(); *ec = -22; *em = core_decode_msg_hex(hex); return 0; } }
    }

    static const char* HEXD = "0123456789abcdef";
    node_status_t* s = g_status_rw;
    rj_val* arr = rj_arr();

    /* ---- package mode: more than one transaction ------------------------
     * Staged as one unit and dry-run by txsub_package, so in-array parents
     * are visible to their children and the fee floors see the aggregate. */
    if (list->nitems > 1){
        int n = (int)list->nitems;
        static unsigned char raw[RPC_TXSUBMIT_MAX];
        unsigned long off[TMA_MAX]; unsigned long total = 0;
        for (int i = 0; i < n; i++){
            if (total + lens[i] > sizeof raw){
                submit_unlock(); *ec = -22; *em = "TX decode failed"; return 0; }
            memcpy(raw + total, stage[i], lens[i]);
            off[i] = total; total += lens[i];
        }
        memcpy((void*)s->tx_submit_buf, raw, total);
        s->tx_submit_len   = total;
        s->tx_submit_test  = 1;          /* dry run: pass 1 only, commits nothing */
        s->tx_submit_pkg_n = n;
        s->tx_submit_local = 0;
        s->tx_submit_norelay = 0;
        s->tx_submit_reason[0] = 0;
        s->pkg_msg[0] = 0;
        unsigned long long myseq = s->tx_submit_seq + 1;
        __sync_synchronize();
        s->tx_submit_seq = myseq;
        int waited = 0, got = 0;
        while (waited < g_srt_wait_us){
            if (s->tx_submit_ack == myseq){ __atomic_thread_fence(__ATOMIC_ACQUIRE);   /* ARM64: the result/reason loads after the ack (the worker fenced before publishing it) */ got = 1; break; }
            struct timespec ts = {0, SRT_POLL_US*1000L}; nanosleep(&ts, NULL);
            waited += SRT_POLL_US;
        }
        static int r_result[TMA_MAX];
        static unsigned long long r_fee[TMA_MAX], r_vsize[TMA_MAX];
        static char r_reason[TMA_MAX][64];
        static char r_detail[TMA_MAX][512];
        char pmsg[128]; pmsg[0] = 0;
        unsigned long long eff_fee = 0, eff_vsize = 0;
        if (got){
            for (int i = 0; i < n; i++){
                r_result[i] = s->pkg_result[i];
                r_fee[i]    = s->pkg_fee[i];
                r_vsize[i]  = s->pkg_vsize[i];
                snprintf(r_reason[i], sizeof r_reason[i], "%s", (const char*)s->pkg_reason[i]);
                snprintf(r_detail[i], sizeof r_detail[i], "%s", (const char*)s->pkg_detail[i]);
            }
            snprintf(pmsg, sizeof pmsg, "%s", (const char*)s->tx_submit_reason);
            eff_fee = s->pkg_eff_fee; eff_vsize = s->pkg_eff_vsize;
        }
        s->tx_submit_pkg_n = 0;
        s->tx_submit_test  = 0;
        if (!got){
            submit_unlock(); *ec = -4; *em = "the download worker did not answer within the submission timeout"; return 0; }

        /* a package-level rejection is reported on EVERY entry, because none
         * of them got an individual verdict -- that is what Core's
         * package-error means */
        /* "transaction failed" is the one package_msg that means "the
         * members were each judged, look at their own verdicts". Everything
         * else -- ill-formed package, TRUC violation -- is a statement about
         * the package as a whole, and Core gives no member an `allowed`. */
        int pkg_failed = (pmsg[0] && strcmp(pmsg, "success") != 0);
        int pkg_level  = pkg_failed && strcmp(pmsg, "transaction failed") != 0;
        for (int i = 0; i < n; i++){
            rj_val* e = rj_obj();
            unsigned char id[32], wid[32];
            static unsigned char sc[RPC_TXID_SCRATCH];   /* RPC-20 */
            char hx[65];
            if (tx_txid(id, raw + off[i], lens[i], sc, sizeof sc) == 1){
                for (int k=0;k<32;k++){ unsigned char b=id[31-k]; hx[k*2]=HEXD[b>>4]; hx[k*2+1]=HEXD[b&15]; }
                hx[64]=0; rj_obj_set(e, "txid", rj_str(hx));
                int segwit = lens[i] > 6 && raw[off[i]+4] == 0x00 && raw[off[i]+5] == 0x01;
                if (segwit && g_mph.sha256d) g_mph.sha256d(wid, raw + off[i], lens[i]);
                else memcpy(wid, id, 32);
                for (int k=0;k<32;k++){ unsigned char b=wid[31-k]; hx[k*2]=HEXD[b>>4]; hx[k*2+1]=HEXD[b&15]; }
                hx[64]=0; rj_obj_set(e, "wtxid", rj_str(hx));
            }
            if (pkg_level){
                /* no member was individually validated: `allowed` is OMITTED,
                 * which is exactly how Core marks that */
                rj_obj_set(e, "package-error", rj_str(pmsg));
            } else if (r_result[i] < 0){
                /* not evaluated: an earlier member failed and Core's
                 * AcceptMultipleTransactions stopped there (2026-10-01) --
                 * Core prints only the txid and wtxid for such a member */
            } else if (r_result[i] == 1){
                unsigned long raw_vsz = (mp_tx_weight(raw + off[i], lens[i]) + 3UL) / 4UL;
                rj_obj_set(e, "allowed", rj_bool(1));
                rj_obj_set(e, "vsize", rj_numf("%llu", (unsigned long long)r_vsize[i]));
                rj_obj_set(e, "vsize_adjusted", rj_numf("%llu", (unsigned long long)r_vsize[i]));
                rj_obj_set(e, "vsize_bip141", rj_numf("%lu", raw_vsz));
                rj_val* f = rj_obj();
                rj_obj_set(f, "base", mpe_amount(r_fee[i]));
                if (!eff_vsize && r_vsize[i]){
                    /* no package aggregate (testmempoolaccept validates each
                     * member alone): the effective feerate is the member's own
                     * and it includes only itself, as Core reports for
                     * PackageTestAccept (2026-10-01) */
                    rj_obj_set(f, "effective-feerate", mpe_amount(r_fee[i] * 1000ULL / r_vsize[i]));
                    unsigned char ik[32], wk[32]; char wkhex[65]; rj_val* inc = rj_arr();
                    if (tx_txid(ik, raw + off[i], lens[i], sc, sizeof sc) == 1){
                        int sw = lens[i] > 6 && raw[off[i]+4] == 0x00 && raw[off[i]+5] == 0x01;
                        if (sw && g_mph.sha256d) g_mph.sha256d(wk, raw + off[i], lens[i]); else memcpy(wk, ik, 32);
                        mpe_hex(wkhex, wk); rj_arr_push(inc, rj_str(wkhex)); }
                    rj_obj_set(f, "effective-includes", inc);
                }
                if (eff_vsize){
                    /* the feerate the package was ACTUALLY weighed against,
                     * and the members whose fee and vsize went into it */
                    rj_obj_set(f, "effective-feerate", mpe_amount(eff_fee * 1000ULL / eff_vsize));
                    rj_val* inc = rj_arr();
                    for (int k = 0; k < n; k++){
                        if (r_result[k] != 1) continue;   /* -1 = not evaluated */
                        unsigned char ik[32], wk[32]; char wkhex[65];
                        if (tx_txid(ik, raw + off[k], lens[k], sc, sizeof sc) != 1) continue;
                        int sw = lens[k] > 6 && raw[off[k]+4] == 0x00 && raw[off[k]+5] == 0x01;
                        if (sw && g_mph.sha256d) g_mph.sha256d(wk, raw + off[k], lens[k]);
                        else memcpy(wk, ik, 32);
                        mpe_hex(wkhex, wk);
                        rj_arr_push(inc, rj_str(wkhex));
                    }
                    rj_obj_set(f, "effective-includes", inc);
                }
                rj_obj_set(e, "fees", f);
            } else {
                rj_obj_set(e, "allowed", rj_bool(0));
                tma_set_reject(e, r_reason[i][0] ? r_reason[i] : "transaction rejected", r_detail[i]);
            }
            rj_arr_push(arr, e);
        }
        *res = arr;
        submit_unlock();
        return 1;
    }

    for (size_t i = 0; i < list->nitems; i++){
        rj_val* e = rj_obj();
        unsigned char id[32], wid[32];
        static unsigned char scratch[RPC_TXID_SCRATCH];   /* RPC-20 */
        int have_id = tx_txid(id, stage[i], lens[i], scratch, sizeof scratch) == 1;
        char hx[65];
        if (have_id){
            for (int k=0;k<32;k++){ unsigned char b=id[31-k]; hx[k*2]=HEXD[b>>4]; hx[k*2+1]=HEXD[b&15]; }
            hx[64]=0; rj_obj_set(e, "txid", rj_str(hx));
            /* wtxid: sha256d of the full serialization for a segwit tx, else
             * the txid itself */
            int segwit = lens[i] > 6 && stage[i][4] == 0x00 && stage[i][5] == 0x01;
            if (segwit && g_mph.sha256d) g_mph.sha256d(wid, stage[i], lens[i]);
            else memcpy(wid, id, 32);
            for (int k=0;k<32;k++){ unsigned char b=wid[31-k]; hx[k*2]=HEXD[b>>4]; hx[k*2+1]=HEXD[b&15]; }
            hx[64]=0; rj_obj_set(e, "wtxid", rj_str(hx));
        }
        int result = 0; char reason[128] = {0}; char detail[512] = {0}; unsigned long long fee = 0;
        if (!have_id){
            rj_obj_set(e, "allowed", rj_bool(0));
            rj_obj_set(e, "reject-reason", rj_str("TX decode failed"));
        } else if (!tma_stage(s, stage[i], lens[i], &result, reason, &fee, detail)){
            /* no verdict: `allowed` is OMITTED, which is exactly how Core
             * marks a transaction it could not fully validate */
            rj_obj_set(e, "reject-reason", rj_str("mempool acceptance test timed out"));
        } else if (result == 1){
            unsigned long w = mp_tx_weight(stage[i], lens[i]);
            unsigned long vsz = (w + 3) / 4;
            rj_obj_set(e, "allowed", rj_bool(1));
            rj_obj_set(e, "vsize", rj_numf("%lu", vsz));
            rj_obj_set(e, "vsize_adjusted", rj_numf("%lu", vsz));
            rj_obj_set(e, "vsize_bip141", rj_numf("%lu", vsz));
            rj_val* fees = rj_obj();
            rj_obj_set(fees, "base", rj_numf("%llu.%08llu", fee/100000000ULL, fee%100000000ULL));
            /* effective-feerate/effective-includes describe package feerate,
             * which this node does not compute -- omitted, not guessed. */
            rj_obj_set(e, "fees", fees);
        } else {
            rj_obj_set(e, "allowed", rj_bool(0));
            tma_set_reject(e, reason[0] ? reason : "transaction rejected", detail);
        }
        rj_arr_push(arr, e);
    }
    s->tx_submit_test = 0;
    submit_unlock();
    *res = arr;
    return 1;
}
