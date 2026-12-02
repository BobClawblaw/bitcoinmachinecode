/* asm/mempool_pkg_rbf.h -- mempool RPC read helpers, package RBF, and full-graph walk (modularized in v0.5.0 from asm/bitcoin_mempool_policy.c). */
/* ---- RPC read helpers ----------------------------------------------------- */
long mpool_policy_entry(void* st, const unsigned char txid[32],
                        unsigned long long* fee, unsigned long long* size){
    if (!st || *(uint32_t*)st != MPOL_MAGIC) return 0;
    mpol_node* t = mpol_nodes_base(st);
    /* MEM-12's node index has been maintained at every link/unlink since it
     * landed, and find_node() walks it with the full key re-verified -- but
     * this function, and the three below, kept scanning the array. Every
     * caller that asks per transaction was therefore O(n^2): getmempoolinfo
     * summing fees, getblocktemplate pricing candidates. Use the index. */
    int self = find_node(st, txid);
    if (self < 0) return 0;
    if (fee)  *fee  = t[self].fee;
    if (size) *size = t[self].size;          /* vsize (Core reports vsize) */
    return 1;
}

/* Sum fee and vsize over every policy entry in ONE pass.
 *
 * getmempoolinfo used to call mpool_policy_entry() once per mempool slot, and
 * that function is a LINEAR SCAN of this node array -- so the call was O(n^2).
 * Measured on run 26 with 5,914 transactions it cost 15 ms against Bitcoin
 * Core's 2 ms for the same RPC; at the oracle's 77,736 transactions the same
 * loop is ~6 billion 32-byte compares. It ran under both the mempool lock and
 * the single RPC execution lock, on a call every monitoring tool polls.
 *
 * The same "per-txid call x n" shape is already called out above
 * mpool_policy_graph_all, for the same reason. Returns the entry count.
 * The policy registry and the structural pool are maintained together
 * (mpool_policy_remove_package takes both), so this covers the same
 * transactions the per-slot loop did. */
long mpool_policy_totals(void* st, unsigned long long* total_fee,
                         unsigned long long* total_vsize){
    if (total_fee) *total_fee = 0;
    if (total_vsize) *total_vsize = 0;
    if (!st || *(uint32_t*)st != MPOL_MAGIC) return -1;
    mpol_node* t = mpol_nodes_base(st);
    uint32_t n = *(uint32_t*)((char*)st+16);
    unsigned long long f = 0, s = 0;
    for (uint32_t i = 0; i < n; i++){ f += t[i].fee; s += t[i].size; }
    if (total_fee) *total_fee = f;
    if (total_vsize) *total_vsize = s;
    return (long)n;
}

#include "mempool_entry.h"

static int mpe_seen(unsigned char set[][32], int n, const unsigned char* txid){
    for (int i=0;i<n;i++) if (!memcmp(set[i],txid,32)) return 1;
    return 0;
}

/* Record a tx's exact BIP141 sigop cost (x4 units) after acceptance.
 * tx_accept.c computes it with the prevout scripts in hand (P2SH redeem +
 * witness portions need them); the GBT template reads it back through
 * mpool_policy_entry_info. Caller holds mp_lock. (mining-polish graft,
 * re-attached at the 2026-08-27 policy-parity merge.) */
/* fee estimation (daemon/fee_estimator.c): Core tracks a tx only when it
 * has no in-mempool parents and was not submitted as part of a package. */
long mpool_policy_n_parents(void* st, const unsigned char txid[32]){
    if (!st || *(uint32_t*)st != MPOL_MAGIC) return -1;
    mpol_node* t = mpol_nodes_base(st);
    int self = find_node(st, txid);
    return self < 0 ? -1 : (long)t[self].n_parents;
}
int mpol_in_package_context(void){ return g_pkg_n > 0; }

/* ---- package RBF: Core v31.1 MemPoolAccept::PackageRBFChecks -----------
 * (2026-10-01) For the package-evaluation step of submitpackage, after the
 * members' prechecks and the aggregate fee floor. Returns -1 when no member
 * conflicts with the mempool (no package RBF), 1 when the replacement may go
 * ahead, 0 when it is refused -- `why` then holds Core's package_msg,
 * reason + ", " + debug exactly as PackageValidationState::ToString prints
 * it. The rules, in Core's order:
 *   - the package is 1 parent + 1 child;
 *   - neither has an in-mempool parent (a cluster larger than 2);
 *   - at most MAX_REPLACEMENT_CANDIDATES (100) direct conflicts -- Core
 *     counts distinct CLUSTERS; each conflict is at most one cluster, so this
 *     can only refuse what Core would also refuse at > 100 clusters, and it
 *     refuses 101+ conflicts sharing a cluster that Core would allow;
 *   - PaysForRBF over the package's fee and vsize;
 *   - package feerate > parent feerate (the child is not just paying the
 *     anti-DoS fee);
 *   - the feerate diagram improves, with the package as one chunk -- exact,
 *     since it has no mempool ancestors and out-pays its parent. */
/* Core CheckFeeRate over a package's aggregate (AcceptMultipleTransactions,
 * package_feerates): 1 ok, 0 refused with Core's state string in `why`. */
int mpol_package_floor_check(mpol_cfg* pol, void* st, uint64_t fee, uint64_t vsize,
                             char* why, unsigned long wcap){
    if (why && wcap) why[0] = 0;
    uint64_t fl = mpool_policy_min_fee_ex(st, pol->incremental_fee);
    if (fl > 0){
        uint64_t need = fee_at_rate(fl, vsize);
        if (fee < need){ snprintf(why, wcap, "mempool min fee not met, %llu < %llu", (unsigned long long)fee, (unsigned long long)need); return 0; }
    }
    uint64_t need = fee_at_rate((uint64_t)pol->relay_fee_rate, vsize);
    if (fee < need){ snprintf(why, wcap, "min relay fee not met, %llu < %llu", (unsigned long long)fee, (unsigned long long)need); return 0; }
    return 1;
}
/* a mempool entry's fee and vsize (submitpackage reports them for a member
 * already in the mempool, Core's MempoolTx result) */
int mpol_entry_fee_vsize(void* st, const unsigned char txid[32], uint64_t* fee, uint64_t* vsize){
    int i = st ? find_node(st, txid) : -1;
    if (i < 0) return 0;
    mpol_node* t = mpol_nodes_base(st);
    if (fee) *fee = t[i].fee;
    if (vsize) *vsize = t[i].size;
    return 1;
}
static void pkgrbf_money(char* out, size_t cap, uint64_t sat){    /* Core FormatMoney */
    char b[40]; int n = snprintf(b, sizeof b, "%llu.%08llu", (unsigned long long)(sat / 100000000ULL), (unsigned long long)(sat % 100000000ULL));
    while (n > 2 && b[n-1] == '0' && b[n-3] >= '0' && b[n-3] <= '9') b[--n] = 0;
    snprintf(out, cap, "%s", b);
}
static void pkgrbf_feerate(char* out, size_t cap, uint64_t fee, uint64_t vsize){   /* CFeeRate::ToString */
    uint64_t k = vsize ? fee * 1000 / vsize : 0;                                    /* GetFeePerK: rounded down */
    snprintf(out, cap, "%llu.%08llu BTC/kvB", (unsigned long long)(k / 100000000ULL), (unsigned long long)(k % 100000000ULL));
}
static void pkgrbf_hex(char out[65], const unsigned char txid[32]){
    static const char H[] = "0123456789abcdef";
    for (int k = 0; k < 32; k++){ out[k*2] = H[txid[31-k] >> 4]; out[k*2+1] = H[txid[31-k] & 15]; }
    out[64] = 0;
}
int mpol_package_rbf_check(mpol_cfg* pol, void* st,
                           const unsigned char* const* txs, const unsigned long* lens,
                           const unsigned char* txids, int n,
                           uint64_t pkg_fee, uint64_t pkg_vsize,
                           uint64_t parent_fee, uint64_t parent_vsize,
                           char* why, unsigned long wcap){
    if (why && wcap) why[0] = 0;
    if (n <= 0 || !st) return -1;
    static unsigned char prev[MPOL_MAX_IN][32];
    static uint32_t idx[MPOL_MAX_IN], seq[MPOL_MAX_IN];
    static unsigned char outer[2 * MPOL_MAX_IN][32];   /* inputs from outside the package (a package RBF is 2 txs) */
    int n_outer = 0;
    uint32_t conf[MPOL_MAX_IN * 2]; int n_conf = 0;
    int has_mempool_parent = 0;
    for (int m = 0; m < n; m++){
        mpol_txmeta meta;
        int ni = parse_tx(txs[m], lens[m], prev, idx, seq, &meta);
        if (ni < 0) return -1;
        for (int i = 0; i < ni; i++){
            int internal = 0;
            for (int q = 0; q < n; q++) if (!memcmp(prev[i], txids + q*32, 32)){ internal = 1; break; }
            if (internal) continue;
            if (n_outer < (int)(sizeof outer / sizeof outer[0])) memcpy(outer[n_outer++], prev[i], 32);
            if (find_node(st, prev[i]) >= 0) has_mempool_parent = 1;
            int cl = find_claim(st, prev[i], idx[i]);
            if (cl < 0) continue;
            int seen = 0; for (int k = 0; k < n_conf; k++) if (conf[k] == (uint32_t)cl){ seen = 1; break; }
            if (!seen && n_conf < (int)(sizeof conf / sizeof conf[0])) conf[n_conf++] = (uint32_t)cl;
        }
    }
    if (n_conf == 0) return -1;                                    /* nothing to replace */
    char chex[65]; pkgrbf_hex(chex, txids + (n-1)*32);             /* Core attributes errors to the child */
    if (n != 2){ snprintf(why, wcap, "package RBF failed: package must be 1-parent-1-child"); return 0; }
    if (has_mempool_parent){ snprintf(why, wcap, "package RBF failed: new transaction cannot have mempool ancestors"); return 0; }
    if (n_conf > MPOL_MAX_REPLACEMENTS){
        int ncl = mpol_conflict_clusters(st, conf, n_conf);
        if (ncl > MPOL_MAX_REPLACEMENTS){
            snprintf(why, wcap, "package RBF failed: too many potential replacements, rejecting replacement %s; too many conflicting clusters (%d > %d)", chex, ncl, MPOL_MAX_REPLACEMENTS);
            return 0; } }
    /* everything the package would evict: the conflicts and their descendants */
    static unsigned char evict[MPOL_MAX_EVICT + MPOL_PKG_MAX][32];
    int n_evict = 0; uint64_t conflicting = 0;
    mpol_node* t = mpol_nodes_base(st);
    for (int k = 0; k < n_conf; k++){
        int ci = (int)conf[k];
        int dup = 0; for (int e = 0; e < n_evict; e++) if (!memcmp(evict[e], t[ci].txid, 32)){ dup = 1; break; }
        if (!dup && n_evict < (int)(sizeof evict / sizeof evict[0])){ memcpy(evict[n_evict++], t[ci].txid, 32); conflicting += t[ci].fee; }
        static unsigned char dts[MPOL_PKG_MAX][32];
        int nd = collect_descendant_txids(st, ci, dts, MPOL_PKG_MAX);
        for (int d = 0; d < nd; d++){
            int dd = 0; for (int e = 0; e < n_evict; e++) if (!memcmp(evict[e], dts[d], 32)){ dd = 1; break; }
            if (dd || n_evict >= (int)(sizeof evict / sizeof evict[0])) continue;
            int di = find_node(st, dts[d]);
            if (di >= 0) conflicting += t[di].fee;
            memcpy(evict[n_evict++], dts[d], 32);
        }
    }
    /* PaysForRBF(original_fees, replacement_fees, replacement_vsize) */
    if (pkg_fee < conflicting){
        char a[40], b[40]; pkgrbf_money(a, sizeof a, pkg_fee); pkgrbf_money(b, sizeof b, conflicting);
        snprintf(why, wcap, "package RBF failed: insufficient anti-DoS fees, rejecting replacement %s, less fees than conflicting txs; %s < %s", chex, a, b);
        return 0; }
    { uint64_t add = pkg_fee - conflicting, need = fee_at_rate(pol->incremental_fee, pkg_vsize);
      if (add < need){
          char a[40], b[40]; pkgrbf_money(a, sizeof a, add); pkgrbf_money(b, sizeof b, need);
          snprintf(why, wcap, "package RBF failed: insufficient anti-DoS fees, rejecting replacement %s, not enough additional fees to relay; %s < %s", chex, a, b);
          return 0; } }
    /* package feerate <= parent feerate, compared exactly (FeeRateCompare) */
    if ((unsigned __int128)pkg_fee * parent_vsize <= (unsigned __int128)parent_fee * pkg_vsize){
        char a[48], b[48]; pkgrbf_feerate(a, sizeof a, pkg_fee, pkg_vsize); pkgrbf_feerate(b, sizeof b, parent_fee, parent_vsize);
        snprintf(why, wcap, "package RBF failed: package feerate is less than or equal to parent feerate, package feerate %s <= parent feerate is %s", a, b);
        return 0; }
    int d = mpol_replacement_improves(st, (const unsigned char (*)[32])evict, n_evict,
                                      (const unsigned char (*)[32])outer, n_outer, pkg_fee, pkg_vsize);
    if (d < 0){ snprintf(why, wcap, "too-large-cluster"); return 0; }
    if (d == 0){ snprintf(why, wcap, "package RBF failed: insufficient feerate: does not improve feerate diagram"); return 0; }
    return 1;
}

long mpool_policy_set_sigops(void* st, const unsigned char txid[32], unsigned int cost){
    if (!st || *(uint32_t*)st != MPOL_MAGIC) return 0;
    mpol_node* t = mpol_nodes_base(st);
    int self = find_node(st, txid);
    if (self < 0) return 0;
    t[self].sigop_cost = cost;
    return 1;
}

/* ---- the WHOLE graph in one pass -----------------------------------------
 * mpool_policy_entry_info answers for ONE transaction, and every question it
 * asks costs a full scan of the node array: the self lookup, the spentby
 * sweep, and a fresh sweep per node popped during the descendant walk. That
 * is the right shape for getmempoolentry, which is called for one txid.
 *
 * Calling it once per entry, as a verbose getrawmempool must, makes the whole
 * call O(n^2). Measured 2026-09-11 on a live pool: 13,343 entries took 7.6 s,
 * against Bitcoin Core's 0.38 s for 22,992 -- roughly 33x per entry. On a node
 * whose RPC server handles one request at a time, that is an outage for every
 * other consumer, which is how a previous gettxout change starved this same
 * server.
 *
 * This fills every entry in one pass instead. The children of each node are
 * indexed once (counting sort over the parent edges), so both sweeps become
 * walks of an adjacency list and the closures are bounded by MPE_MAX_SET.
 * Returns the number of entries written, or -1 on a bad state / allocation
 * failure, in which case the caller falls back to the per-entry path.
 *
 * g->node[i] carries its own txid; the caller matches by it. Caller holds
 * mp_lock, exactly as for the single-entry call, and frees g with
 * mp_graph_free.
 *
 * 2026-10-06: the output is the compact mp_graph (mempool_entry.h), sized by
 * the registry itself. It was an mp_entry_info per node in a caller-sized
 * buffer -- ~8.3 KB each, ~+790 MB peak RSS per verbose getrawmempool at a
 * 68k pool -- and a buffer smaller than the registry (stale nodes) was
 * refused with -1, which the caller had to retry at full capacity. */
long mpool_policy_graph_all(void* st, mp_graph* g)
{
    if (!st || *(uint32_t*)st != MPOL_MAGIC || !g) return -1;
    memset(g, 0, sizeof *g);
    mpol_node* t = mpol_nodes_base(st);
    uint32_t n = *(uint32_t*)((char*)st+16);
    if (n == 0) return 0;
    /* sized for the common shape (most nodes are singletons: self in anc
     * and in desc, plus an edge or two); mp_graph_append grows past it */
    g->node = (mp_graph_node*)malloc((size_t)n * sizeof *g->node);
    g->mem  = (unsigned int*)malloc((size_t)n * 4 * sizeof *g->mem);
    /* ONE scratch record, reused per node: only its counted members are
     * written, so it is not cleared between nodes either */
    mp_entry_info* o = (mp_entry_info*)malloc(sizeof *o);
    /* each set's members as node indices: node q is registry node q, since
     * every node is appended, in order (2026-10-07: mempool_entry.h) */
    uint32_t (*ix)[MPE_MAX_SET] = (uint32_t (*)[MPE_MAX_SET])malloc(4 * sizeof *ix);
    if (!g->node || !g->mem || !o || !ix){ free(o); free(ix); mp_graph_free(g); return -1; }
    g->cap = n; g->cap_mem = (unsigned long)n * 4;

    /* children index: head[i] is the first child slot, nxt[] chains the rest */
    uint32_t* head = (uint32_t*)malloc((size_t)n * sizeof *head);
    uint32_t  edges = 0;
    for (uint32_t i=0;i<n;i++) edges += t[i].n_parents;
    uint32_t* nxt  = (uint32_t*)malloc((size_t)(edges?edges:1) * sizeof *nxt);
    uint32_t* chld = (uint32_t*)malloc((size_t)(edges?edges:1) * sizeof *chld);
    if (!head || !nxt || !chld){ free(head); free(nxt); free(chld); free(o); free(ix); mp_graph_free(g); return -1; }
    for (uint32_t i=0;i<n;i++) head[i] = 0xFFFFFFFFu;
    uint32_t e = 0;
    for (uint32_t i=0;i<n;i++)
        for (uint32_t k=0;k<t[i].n_parents;k++){
            uint32_t p = mpol_par_at(st, &t[i], k);
            if (p >= n) continue;
            chld[e] = i; nxt[e] = head[p]; head[p] = e; e++;
        }

    for (uint32_t s=0;s<n;s++){
        o->fee = t[s].fee; o->size = t[s].size; o->sigop_cost = t[s].sigop_cost;
        o->n_depends = o->n_spentby = o->n_anc = o->n_desc = 0;
        o->anc_fee = o->anc_size = o->desc_fee = 0;

        for (uint32_t k=0; k<t[s].n_parents && o->n_depends<MPE_MAX_SET; k++){
            uint32_t p = mpol_par_at(st, &t[s], k);
            if (p >= n) continue;
            if (!mpe_seen(o->depends, o->n_depends, t[p].txid)){
                ix[0][o->n_depends] = p; memcpy(o->depends[o->n_depends++], t[p].txid, 32); }
        }
        for (uint32_t c = head[s]; c != 0xFFFFFFFFu && o->n_spentby<MPE_MAX_SET; c = nxt[c]){
            uint32_t i = chld[c];
            if (!mpe_seen(o->spentby, o->n_spentby, t[i].txid)){
                ix[1][o->n_spentby] = i; memcpy(o->spentby[o->n_spentby++], t[i].txid, 32); }
        }
        { uint32_t stack[MPE_MAX_SET]; int sp=0;
          ix[2][o->n_anc] = s; memcpy(o->anc[o->n_anc++], t[s].txid, 32);
          o->anc_fee = t[s].fee; o->anc_size = t[s].size;
          stack[sp++] = s;
          while (sp > 0){
              uint32_t cur = stack[--sp];
              for (uint32_t k=0; k<t[cur].n_parents; k++){
                  uint32_t p = mpol_par_at(st, &t[cur], k);
                  if (p >= n || mpe_seen(o->anc, o->n_anc, t[p].txid)) continue;
                  if (o->n_anc >= MPE_MAX_SET) break;
                  ix[2][o->n_anc] = p; memcpy(o->anc[o->n_anc++], t[p].txid, 32);
                  o->anc_fee += t[p].fee; o->anc_size += t[p].size;
                  if (sp < MPE_MAX_SET) stack[sp++] = p;
              }
          } }
        { uint32_t stack[MPE_MAX_SET]; int sp=0;
          ix[3][o->n_desc] = s; memcpy(o->desc[o->n_desc++], t[s].txid, 32); o->desc_fee = t[s].fee;
          stack[sp++] = s;
          while (sp > 0){
              uint32_t cur = stack[--sp];
              for (uint32_t c = head[cur]; c != 0xFFFFFFFFu; c = nxt[c]){
                  uint32_t i = chld[c];
                  if (mpe_seen(o->desc, o->n_desc, t[i].txid)) continue;
                  if (o->n_desc >= MPE_MAX_SET) break;
                  ix[3][o->n_desc] = i; memcpy(o->desc[o->n_desc++], t[i].txid, 32);
                  o->desc_fee += t[i].fee;
                  if (sp < MPE_MAX_SET) stack[sp++] = i;
              }
          } }
        { uint32_t all[4 * MPE_MAX_SET]; uint32_t k = 0;   /* in mp_graph's order */
          memcpy(all + k, ix[0], (size_t)o->n_depends * 4); k += (uint32_t)o->n_depends;
          memcpy(all + k, ix[1], (size_t)o->n_spentby * 4); k += (uint32_t)o->n_spentby;
          memcpy(all + k, ix[2], (size_t)o->n_anc * 4);     k += (uint32_t)o->n_anc;
          memcpy(all + k, ix[3], (size_t)o->n_desc * 4);
          if (mp_graph_append(g, t[s].txid, o, all) != 0){
              free(head); free(nxt); free(chld); free(o); free(ix); mp_graph_free(g); return -1; } }
    }
    free(head); free(nxt); free(chld); free(o); free(ix);
    return (long)n;
}

long mpool_policy_entry_info(void* st, const unsigned char txid[32], mp_entry_info* out){
    if (!st || *(uint32_t*)st != MPOL_MAGIC || !out) return 0;
    mpol_node* t = mpol_nodes_base(st);
    uint32_t n = *(uint32_t*)((char*)st+16);
    long self = find_node(st, txid);       /* was a scan; MEM-12's index answers it */
    if (self < 0) return 0;
    memset(out, 0, sizeof *out);
    out->fee  = t[self].fee;
    out->size = t[self].size;
    out->sigop_cost = t[self].sigop_cost;   /* mining-polish graft: template
                                               reads the accept-time cost back */

    for (uint32_t k=0; k<t[self].n_parents && out->n_depends<MPE_MAX_SET; k++){
        uint32_t p = mpol_par_at(st, &t[self], k);
        if (p >= n) continue;
        if (!mpe_seen(out->depends, out->n_depends, t[p].txid))
            memcpy(out->depends[out->n_depends++], t[p].txid, 32);
    }
    uint32_t *ch_head = 0, *ch_nxt = 0, *ch_chld = 0;
    int have_ch = mpol_children_build(st, n, &ch_head, &ch_nxt, &ch_chld);
    if (have_ch){
        for (uint32_t e = ch_head[self]; e != MPOL_IDX_NONE && out->n_spentby < MPE_MAX_SET; e = ch_nxt[e]){
            uint32_t i = ch_chld[e];
            if ((long)i == self) continue;
            if (!mpe_seen(out->spentby, out->n_spentby, t[i].txid))
                memcpy(out->spentby[out->n_spentby++], t[i].txid, 32);
        }
    } else {                                   /* allocation failed: the old sweep */
        for (uint32_t i=0; i<n && out->n_spentby<MPE_MAX_SET; i++){
            if ((long)i == self) continue;
            for (uint32_t k=0; k<t[i].n_parents; k++)
                if (mpol_par_at(st, &t[i], k) == (uint32_t)self){
                    if (!mpe_seen(out->spentby, out->n_spentby, t[i].txid))
                        memcpy(out->spentby[out->n_spentby++], t[i].txid, 32);
                    break;
                }
        }
    }
    { uint32_t stack[MPE_MAX_SET]; int sp=0;
      memcpy(out->anc[out->n_anc++], t[self].txid, 32); out->anc_fee = t[self].fee;
      out->anc_size = t[self].size;          /* mining-polish graft: package
                                                vsize over the enumerated set */
      stack[sp++] = (uint32_t)self;
      while (sp > 0){
          uint32_t cur = stack[--sp];
          for (uint32_t k=0; k<t[cur].n_parents; k++){
              uint32_t p = mpol_par_at(st, &t[cur], k);
              if (p >= n || mpe_seen(out->anc, out->n_anc, t[p].txid)) continue;
              if (out->n_anc >= MPE_MAX_SET) break;
              memcpy(out->anc[out->n_anc++], t[p].txid, 32);
              out->anc_fee += t[p].fee;
              out->anc_size += t[p].size;
              if (sp < MPE_MAX_SET) stack[sp++] = p;
          }
      } }
    { uint32_t stack[MPE_MAX_SET]; int sp=0;
      memcpy(out->desc[out->n_desc++], t[self].txid, 32); out->desc_fee = t[self].fee;
      stack[sp++] = (uint32_t)self;
      while (sp > 0){
          uint32_t cur = stack[--sp];
          if (have_ch){
              for (uint32_t e = ch_head[cur]; e != MPOL_IDX_NONE; e = ch_nxt[e]){
                  uint32_t i = ch_chld[e];
                  if (mpe_seen(out->desc, out->n_desc, t[i].txid)) continue;
                  if (out->n_desc >= MPE_MAX_SET) break;
                  memcpy(out->desc[out->n_desc++], t[i].txid, 32);
                  out->desc_fee += t[i].fee;
                  if (sp < MPE_MAX_SET) stack[sp++] = i;
              }
          } else {
              for (uint32_t i=0; i<n; i++){
                  if (mpe_seen(out->desc, out->n_desc, t[i].txid)) continue;
                  int child = 0;
                  for (uint32_t k=0; k<t[i].n_parents; k++)
                      if (mpol_par_at(st, &t[i], k) == cur){ child = 1; break; }
                  if (!child) continue;
                  if (out->n_desc >= MPE_MAX_SET) break;
                  memcpy(out->desc[out->n_desc++], t[i].txid, 32);
                  out->desc_fee += t[i].fee;
                  if (sp < MPE_MAX_SET) stack[sp++] = i;
              }
          }
      } }
    free(ch_head); free(ch_nxt); free(ch_chld);
    return 1;
}

/* Fee, size, sigop cost, direct parents and the ancestor set, for MANY txids
 * in one call -- and NOTHING else.
 *
 * getblocktemplate asked mpool_policy_entry_info() once per candidate. That
 * function also finds `spentby` by scanning EVERY node in the registry, and
 * enumerates the DESCENDANT set with a nested walk over every node per stack
 * entry. The template reads neither: it uses fee, size, sigop_cost, depends
 * and anc. So each call paid two or more full passes over the registry to
 * build fields nobody looked at, n times over -- measured on run 26, 1,664 ms
 * to build one template against Bitcoin Core's 53 ms on a mempool eight times
 * larger.
 *
 * Here the self-lookup is a hash built once for the whole batch (it was a
 * linear scan per call), and the only graph work left is the ancestor DFS,
 * which is bounded by MPE_MAX_SET. out[] and found[] are sized by the CALLER's
 * query count, not the registry, so this stays usable on a full mempool --
 * mp_entry_info is ~8 KB, and one per registry entry is why entry_info_all
 * refuses a registry larger than the caller's cap.
 *
 * found[q] is 1 when the txid was in the registry. Returns nq, or -1. */
long mpool_policy_entry_pkg_many(void* st, const unsigned char (*txids)[32], uint32_t nq,
                                 mp_entry_info* out, unsigned char* found){
    if (!st || *(uint32_t*)st != MPOL_MAGIC || !txids || !out || !found) return -1;
    mpol_node* t = mpol_nodes_base(st);
    uint32_t n = *(uint32_t*)((char*)st+16);
    uint32_t cap = 16; while (cap < (n ? n * 2 : 16)) cap <<= 1;
    uint32_t* tab = (uint32_t*)malloc((size_t)cap * sizeof *tab);
    if (!tab) return -1;
    for (uint32_t i = 0; i < cap; i++) tab[i] = 0xFFFFFFFFu;
    for (uint32_t i = 0; i < n; i++){
        uint64_t k; memcpy(&k, t[i].txid, 8);
        uint32_t h = (uint32_t)((k * 0x9E3779B97F4A7C15ULL) >> 40) & (cap - 1);
        while (tab[h] != 0xFFFFFFFFu) h = (h + 1) & (cap - 1);
        tab[h] = i;
    }
    for (uint32_t q = 0; q < nq; q++){
        found[q] = 0;
        uint64_t k; memcpy(&k, txids[q], 8);
        uint32_t h = (uint32_t)((k * 0x9E3779B97F4A7C15ULL) >> 40) & (cap - 1);
        long self = -1;
        while (tab[h] != 0xFFFFFFFFu){
            if (!memcmp(t[tab[h]].txid, txids[q], 32)){ self = (long)tab[h]; break; }
            h = (h + 1) & (cap - 1);
        }
        if (self < 0) continue;
        mp_entry_info* o = &out[q];
        memset(o, 0, sizeof *o);
        o->fee = t[self].fee; o->size = t[self].size; o->sigop_cost = t[self].sigop_cost;
        for (uint32_t kk = 0; kk < t[self].n_parents && o->n_depends < MPE_MAX_SET; kk++){
            uint32_t pp = mpol_par_at(st, &t[self], kk);
            if (pp >= n) continue;
            if (!mpe_seen(o->depends, o->n_depends, t[pp].txid))
                memcpy(o->depends[o->n_depends++], t[pp].txid, 32);
        }
        { uint32_t stack[MPE_MAX_SET]; int sp = 0;
          memcpy(o->anc[o->n_anc++], t[self].txid, 32);
          o->anc_fee = t[self].fee; o->anc_size = t[self].size;
          stack[sp++] = (uint32_t)self;
          while (sp > 0){
              uint32_t cur = stack[--sp];
              for (uint32_t kk = 0; kk < t[cur].n_parents; kk++){
                  uint32_t pp = mpol_par_at(st, &t[cur], kk);
                  if (pp >= n || mpe_seen(o->anc, o->n_anc, t[pp].txid)) continue;
                  if (o->n_anc >= MPE_MAX_SET) break;
                  memcpy(o->anc[o->n_anc++], t[pp].txid, 32);
                  o->anc_fee += t[pp].fee;
                  o->anc_size += t[pp].size;
                  if (sp < MPE_MAX_SET) stack[sp++] = pp;
              }
          } }
        found[q] = 1;
    }
    free(tab);
    return (long)nq;
}

/* ==========================================================================
 * PACKAGE policy -- context-free checks (Core policy/packages.cpp).
 *
 * These are the checks that need no chain state: they look only at the
 * transactions handed in together. Everything stateful (in-package parent
 * resolution, package feerate) is layered on top elsewhere; this is the part
 * that can be settled by reading the bytes.
 *
 * Lives here rather than in a new file so it reuses parse_tx -- the same
 * walker the single-transaction policy path uses. A second parser is how a
 * package and a lone transaction start disagreeing about what a transaction
 * IS, which is exactly the class of bug this module exists to avoid.
 *
 * Reason strings are Core's, verbatim, so a caller can diff them.
 * ========================================================================== */
#define PKG_MAX_COUNT   25
#define PKG_MAX_WEIGHT  404000

/* 1 = well formed. 0 = not, with *reason set to Core's exact string.
 * txids_out (optional, n*32 bytes) receives each transaction's txid in wire
 * order and vsize_out (optional, n entries) each transaction's BIP141 vsize,
 * so a caller that needs them does not walk the package a second time. */
int mpol_package_well_formed(const unsigned char* const* txs,
                             const unsigned long* lens, int n,
                             unsigned char* txids_out,
                             unsigned long long* vsize_out, const char** reason){
    static const char* dummy; if (!reason) reason = &dummy;
    *reason = "";
    if (n <= 0){ *reason = "package-not-sorted"; return 0; }   /* nothing sane to say */
    /* tx_txid is weak here (targets link this file without bitcoin_tx.o). No
     * txids means no duplicate or topology check, and answering "well formed"
     * without having run them would be a lie. */
    if (!tx_txid){ *reason = "package-checks-unavailable"; return 0; }
    if (n > PKG_MAX_COUNT){ *reason = "package-too-many-transactions"; return 0; }

    static unsigned char txid[PKG_MAX_COUNT][32];
    static unsigned char prev[MPOL_MAX_IN][32];
    static uint32_t idx[MPOL_MAX_IN], seq[MPOL_MAX_IN];
    /* every input of every tx, kept for the conflict and topology passes */
    static unsigned char all_prev[PKG_MAX_COUNT][MPOL_MAX_IN][32];
    static uint32_t all_idx[PKG_MAX_COUNT][MPOL_MAX_IN];
    static int all_n[PKG_MAX_COUNT];

    unsigned long long total_weight = 0;
    static unsigned char scratch[1 << 20];
    for (int i = 0; i < n; i++){
        mpol_txmeta m;
        int n_in = parse_tx(txs[i], lens[i], prev, idx, seq, &m);
        /* A malformed member is not a package-policy failure -- Core would
         * have rejected it in CheckTransaction long before this. Say what is
         * true rather than inventing a package reason for it. */
        if (n_in <= 0){ *reason = "package-contains-unparseable-transaction"; return 0; }
        total_weight += m.weight;
        all_n[i] = n_in;
        for (int k = 0; k < n_in; k++){ memcpy(all_prev[i][k], prev[k], 32); all_idx[i][k] = idx[k]; }
        if (tx_txid(txid[i], txs[i], lens[i], scratch, sizeof scratch) != 1){
            *reason = "package-contains-unparseable-transaction"; return 0; }
        if (txids_out) memcpy(txids_out + (size_t)i * 32, txid[i], 32);
        /* BIP141 vsize from the SAME walker the fee floors are charged
         * against -- deriving it a second way is how a package and a lone
         * transaction start disagreeing about what a transaction costs. */
        if (vsize_out) vsize_out[i] = m.vsize;
    }

    /* A single transaction reports its own weight violation, not a package
     * one -- Core is explicit that this reads better for the caller. */
    if (n > 1 && total_weight > PKG_MAX_WEIGHT){ *reason = "package-too-large"; return 0; }

    for (int i = 0; i < n; i++)
        for (int j = i + 1; j < n; j++)
            if (!memcmp(txid[i], txid[j], 32)){ *reason = "package-contains-duplicates"; return 0; }

    /* TOPOLOGY: parents must precede children. Core keeps a set of "this tx
     * and everything after it" and fails if an input names anything in it --
     * note the current tx's OWN txid is still present while its inputs are
     * checked, so a transaction spending itself is caught here too. */
    for (int i = 0; i < n; i++)
        for (int k = 0; k < all_n[i]; k++)
            for (int j = i; j < n; j++)          /* j starts at i, deliberately */
                if (!memcmp(all_prev[i][k], txid[j], 32)){ *reason = "package-not-sorted"; return 0; }

    /* CONFLICTS: no two transactions may spend the same outpoint. Inputs are
     * compared ACROSS transactions only -- Core batch-adds each tx's inputs
     * after checking it, precisely so a duplicate input WITHIN one tx is not
     * reported here; that is a consensus error (bad-txns-inputs-duplicate)
     * and belongs to CheckTransaction. Comparing one input at a time would
     * silently relabel it. */
    for (int i = 0; i < n; i++)
        for (int k = 0; k < all_n[i]; k++)
            for (int j = 0; j < i; j++)
                for (int q = 0; q < all_n[j]; q++)
                    if (all_idx[i][k] == all_idx[j][q] &&
                        !memcmp(all_prev[i][k], all_prev[j][q], 32)){
                        *reason = "conflict-in-package"; return 0; }
    return 1;
}
