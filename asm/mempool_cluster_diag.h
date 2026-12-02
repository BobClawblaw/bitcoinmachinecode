/* asm/mempool_cluster_diag.h -- cluster linearization and feerate-diagram checks (modularized in v0.5.0 from asm/bitcoin_mempool_policy.c). */
/* ---- cluster linearization and the worst chunk (Core v31 TrimToSize) -----
 * Core evicts by CHUNK: every cluster (connected component of the spend
 * graph) has a linearization -- a topological order cut into chunks of
 * non-increasing feerate, a child that pays for its parent sharing the
 * parent's chunk -- and TrimToSize removes the worst chunk of all clusters
 * (GetWorstMainChunk), setting the floor to that chunk's feerate plus the
 * incremental relay fee. Per-leaf eviction scored a child by its own
 * descendant package, so a cheap parent whose child paid for it could be
 * kept while a better-paying single transaction was evicted -- the wrong
 * transaction under load. The linearization here is the ancestor-set
 * greedy (best ancestor-set feerate first, bumped chunks merged), which is
 * Core's own pre-cluster ordering and optimal for the chains and small
 * trees that dominate real pools; Core's exact search only differs on
 * pathological wide clusters. Clusters larger than CHUNK_MAX_CLUSTER fall
 * back to the per-leaf score for that cluster alone. */
/* 2026-09-14: was 128. The accept path already refuses anything that would
 * build a cluster above 64 (CLUSTER_LIMIT below, Core's DEFAULT_CLUSTER_LIMIT),
 * so 128 was unreachable headroom that merely disagreed with the two other
 * cluster bounds in this tree. One bound, Core's, everywhere. */
#define CHUNK_MAX_CLUSTER 64
typedef struct { uint32_t idx[CHUNK_MAX_CLUSTER]; int n; uint64_t fee, size; } mpol_chunk;

/* the connected component containing node `seed` (indices), via parent links
 * and a caller-built child adjacency: PER-EDGE lists, as mpol_children_build
 * makes them -- head[node] is the node's first edge, nxt[edge] the next edge of
 * the same parent, chld[edge] that edge's child. (2026-10-01: these were lists
 * threaded through ONE next slot per child node, so a child with two parents
 * was relinked into the second parent's list and the first parent's earlier
 * children fell out of its walk -- eviction scored a cluster without them.) */
static int cluster_members(void* st, uint32_t seed, const uint32_t* child_head, const uint32_t* edge_next,
                           const uint32_t* edge_child,
                           uint32_t* stamp_mark, uint32_t stamp, uint32_t* out, int cap){
    mpol_node* t = mpol_nodes_base(st);
    int n = 0, sp = 0; uint32_t stack[CHUNK_MAX_CLUSTER + 1];
    stamp_mark[seed] = stamp; stack[sp++] = seed;
    while (sp > 0){
        uint32_t cur = stack[--sp];
        if (n >= cap) return -1;
        out[n++] = cur;
        for (uint32_t k = 0; k < t[cur].n_parents; k++){
            uint32_t pp = mpol_par_at(st, &t[cur], k);
            if (pp == 0xFFFFFFFFu || stamp_mark[pp] == stamp) continue;
            if (sp >= CHUNK_MAX_CLUSTER) return -1;
            stamp_mark[pp] = stamp; stack[sp++] = pp;
        }
        for (uint32_t e = child_head[cur]; e != 0xFFFFFFFFu; e = edge_next[e]){
            uint32_t c = edge_child[e];
            if (stamp_mark[c] == stamp) continue;
            if (sp >= CHUNK_MAX_CLUSTER) return -1;
            stamp_mark[c] = stamp; stack[sp++] = c;
        }
    }
    return n;
}

/* The LAST chunk of the cluster's linearization -- its worst, which is what
 * TrimToSize evicts.
 *
 * UNIFIED 2026-09-14: the linearization and chunking are mempool_cluster.c's.
 * This file, rpc_chain.c and that module each carried their own copy of the
 * same idea; the module is the one tested to the letter (74 tests, 3,000
 * randomised DAGs), and which transaction gets evicted under load should be
 * decided by tested code.
 *
 * The feerate denominator is deliberately UNCHANGED: `size` (vsize) is handed
 * to the module as its weight, so today's eviction arithmetic is preserved
 * exactly. Core chunks by sigops-ADJUSTED WEIGHT; changing that changes which
 * transaction is evicted, and it belongs in its own commit with its own
 * justification -- not smuggled in alongside a change of implementation.
 *
 * Returns 1 with *out filled, 0 if the cluster yields nothing. */
static int cluster_last_chunk(void* st, const uint32_t* mem, int n, mpol_chunk* out){
    mpol_node* t = mpol_nodes_base(st);
    if (n <= 0 || n > MPC_MAX_CLUSTER) return 0;

    mpc_cluster cl; memset(&cl, 0, sizeof cl); cl.n = n;
    for (int m = 0; m < n; m++){
        cl.m[m].fee = t[mem[m]].fee;
        cl.m[m].weight = t[mem[m]].size;          /* see the note above */
        cl.m[m].ancestors = (uint64_t)1 << m;
        memcpy(cl.txid[m], t[mem[m]].txid, 32);
    }
    /* direct parent edges, restricted to the cluster; the module closes them */
    for (int m = 0; m < n; m++){
        for (uint32_t k = 0; k < t[mem[m]].n_parents; k++){
            uint32_t pp = mpol_par_at(st, &t[mem[m]], k);
            if (pp == 0xFFFFFFFFu) continue;
            for (int q = 0; q < n; q++)
                if (mem[q] == pp){ cl.m[m].ancestors |= (uint64_t)1 << q; break; }
        }
    }
    /* transitive closure, bounded: a cycle returns rather than spinning */
    for (int pass = 0; pass < n + 1; pass++){
        int changed = 0;
        for (int m = 0; m < n; m++){
            uint64_t acc = cl.m[m].ancestors, d = cl.m[m].ancestors;
            while (d){ int p = __builtin_ctzll(d); d &= d - 1; acc |= cl.m[p].ancestors; }
            if (acc != cl.m[m].ancestors){ cl.m[m].ancestors = acc; changed = 1; }
        }
        if (!changed) break;
        if (pass == n) return 0;
    }
    for (int m = 0; m < n; m++)
        for (int q = 0; q < n; q++)
            if (cl.m[q].ancestors & ((uint64_t)1 << m)) cl.m[m].descendants |= (uint64_t)1 << q;

    int lin[MPC_MAX_CLUSTER]; mpc_chunking ch;
    g_ck_relin++;                                         /* MPL-3 test counter */
    if (mpc_linearize_optimal(&cl, lin) != 0) return 0;   /* 2026-10-01: was ancestor-score greedy */
    mpc_post_linearize(&cl, lin);
    if (mpc_chunk_linearization(&cl, lin, &ch) != 0 || ch.n == 0) return 0;

    const mpc_chunk* last = &ch.c[ch.n - 1];
    out->n = 0; out->fee = last->fee; out->size = last->weight;
    for (int k = 0; k < n && out->n < CHUNK_MAX_CLUSTER; k++){
        int idx = lin[k];
        if (last->members & ((uint64_t)1 << idx)) out->idx[out->n++] = mem[idx];
    }
    return out->n ? 1 : 0;
}

/* ---- the feerate-diagram check (Core v31.1 ImprovesFeerateDiagram) -------
 * 2026-10-01. A replacement must strictly improve the mempool's feerate
 * diagram over the clusters it touches: Core takes every main cluster that
 * conflicts with staging (those holding an evicted transaction, and those the
 * new transaction joins through its parents), chunks them, and compares that
 * diagram against the chunks of the same members after the evictions and the
 * addition. Sizes here are this node's sigop-adjusted VSIZE where Core uses
 * sigop-adjusted weight (mempool_cluster.h, docs/CORE_DIVERGENCES.md). */
typedef struct { uint64_t fee, size; } mpol_ff;

/* one member's position in a member list, by node index: open addressing */
static int mpol_pos_find(const uint32_t* key, const int* val, uint32_t mask, uint32_t node){
    for (uint32_t h = (node * 2654435761u) & mask; ; h = (h + 1) & mask){
        if (key[h] == 0xFFFFFFFFu) return -1;
        if (key[h] == node) return val[h];
    }
}

/* Chunk feerates of the components formed by `mem` (pool node indices) plus,
 * when with_new, one new transaction whose in-pool parents are new_par.
 * Appends (fee, size) per chunk to out. Returns the count, or -1 when a
 * component exceeds MPC_MAX_CLUSTER or memory runs out (uncalculable). */
static int mpol_chunks_of(void* st, const uint32_t* mem, int n, int with_new,
                          uint64_t new_fee, uint64_t new_size, const uint32_t* new_par, int n_new_par,
                          mpol_ff* out, int cap){
    mpol_node* t = mpol_nodes_base(st);
    int total = n + (with_new ? 1 : 0);
    if (total <= 0) return 0;
    uint32_t hsz = 16; while (hsz < (uint32_t)total * 2) hsz <<= 1;
    uint32_t* key = (uint32_t*)malloc(hsz * sizeof *key);
    int* val = (int*)malloc(hsz * sizeof *val);
    int* uf = (int*)malloc((size_t)total * sizeof *uf);
    int* comp = (int*)malloc((size_t)total * sizeof *comp);
    int rc = -1;
    if (!key || !val || !uf || !comp) goto done;
    for (uint32_t h = 0; h < hsz; h++) key[h] = 0xFFFFFFFFu;
    for (int i = 0; i < n; i++){
        uint32_t h = (mem[i] * 2654435761u) & (hsz - 1);
        while (key[h] != 0xFFFFFFFFu) h = (h + 1) & (hsz - 1);
        key[h] = mem[i]; val[h] = i;
    }
    /* components: union-find over parent edges inside the member set */
    for (int i = 0; i < total; i++) uf[i] = i;
    #define UF_FIND(x) ({ int _x = (x); while (uf[_x] != _x){ uf[_x] = uf[uf[_x]]; _x = uf[_x]; } _x; })
    for (int i = 0; i < n; i++)
        for (uint32_t k = 0; k < t[mem[i]].n_parents; k++){
            uint32_t pp = mpol_par_at(st, &t[mem[i]], k);
            int j = pp == 0xFFFFFFFFu ? -1 : mpol_pos_find(key, val, hsz - 1, pp);
            if (j >= 0){ int a = UF_FIND(i), b = UF_FIND(j); if (a != b) uf[a] = b; }
        }
    if (with_new)
        for (int k = 0; k < n_new_par; k++){
            int j = mpol_pos_find(key, val, hsz - 1, new_par[k]);
            if (j >= 0){ int a = UF_FIND(n), b = UF_FIND(j); if (a != b) uf[a] = b; }
        }
    for (int i = 0; i < total; i++) comp[i] = UF_FIND(i);
    #undef UF_FIND
    int nout = 0;
    for (int root = 0; root < total; root++){
        if (comp[root] != root) continue;
        int pos[MPC_MAX_CLUSTER]; int m = 0;
        mpc_cluster cl; memset(&cl, 0, sizeof cl);
        for (int i = 0; i < total; i++){
            if (comp[i] != root) continue;
            if (m >= MPC_MAX_CLUSTER) goto done;          /* uncalculable: over the bound */
            pos[m] = i;
            cl.m[m].fee    = i < n ? t[mem[i]].fee  : new_fee;
            cl.m[m].weight = i < n ? t[mem[i]].size : new_size;
            cl.m[m].ancestors = (uint64_t)1 << m;
            m++;
        }
        cl.n = m;
        /* direct parent edges within the component */
        for (int a = 0; a < m; a++){
            int i = pos[a];
            if (i < n){
                for (uint32_t k = 0; k < t[mem[i]].n_parents; k++){
                    uint32_t pp = mpol_par_at(st, &t[mem[i]], k);
                    int j = pp == 0xFFFFFFFFu ? -1 : mpol_pos_find(key, val, hsz - 1, pp);
                    if (j < 0) continue;
                    for (int b = 0; b < m; b++) if (pos[b] == j){ cl.m[a].ancestors |= (uint64_t)1 << b; break; }
                }
            } else {
                for (int k = 0; k < n_new_par; k++){
                    int j = mpol_pos_find(key, val, hsz - 1, new_par[k]);
                    if (j < 0) continue;
                    for (int b = 0; b < m; b++) if (pos[b] == j){ cl.m[a].ancestors |= (uint64_t)1 << b; break; }
                }
            }
        }
        for (int pass = 0; pass <= m; pass++){                 /* transitive closure */
            int changed = 0;
            for (int a = 0; a < m; a++){
                uint64_t acc = cl.m[a].ancestors, d = acc;
                while (d){ int q = __builtin_ctzll(d); d &= d - 1; acc |= cl.m[q].ancestors; }
                if (acc != cl.m[a].ancestors){ cl.m[a].ancestors = acc; changed = 1; }
            }
            if (!changed) break;
            if (pass == m) goto done;                          /* a cycle */
        }
        for (int a = 0; a < m; a++)
            for (int b = 0; b < m; b++)
                if (cl.m[b].ancestors & ((uint64_t)1 << a)) cl.m[a].descendants |= (uint64_t)1 << b;
        int lin[MPC_MAX_CLUSTER]; mpc_chunking ch;
        if (mpc_linearize_optimal(&cl, lin) != 0) goto done;
        mpc_post_linearize(&cl, lin);
        if (mpc_chunk_linearization(&cl, lin, &ch) != 0) goto done;
        for (int c = 0; c < ch.n; c++){
            if (nout >= cap) goto done;
            out[nout].fee = ch.c[c].fee; out[nout].size = ch.c[c].weight; nout++;
        }
    }
    rc = nout;
done:
    free(key); free(val); free(uf); free(comp);
    return rc;
}

static int mpol_ff_desc(const void* a, const void* b){
    const mpol_ff* x = a; const mpol_ff* y = b;
    int c = mpc_feerate_cmp(x->fee, x->size, y->fee, y->size);
    return c > 0 ? -1 : (c < 0 ? 1 : 0);
}

/* Core's CompareChunks (util/feefrac.cpp), ported line for line, over two
 * chunk lists sorted by decreasing feerate. Returns 1 when diagram 0 is
 * better somewhere and worse nowhere, -1 for the reverse, 0 when equal, and
 * 2 when each is better somewhere (incomparable). */
static int mpol_compare_chunks(const mpol_ff* c0, int n0, const mpol_ff* c1, int n1){
    const mpol_ff* chunk[2] = { c0, c1 }; int cnt[2] = { n0, n1 };
    int next[2] = { 0, 0 };
    __int128 af[2] = { 0, 0 }, as[2] = { 0, 0 };       /* accumulated fee / size */
    int better[2] = { 0, 0 };
    for (;;){
        int done0 = next[0] == cnt[0], done1 = next[1] == cnt[1];
        if (done0 && done1) break;
        #define NP_F(d) (af[d] + (__int128)chunk[d][next[d]].fee)
        #define NP_S(d) (as[d] + (__int128)chunk[d][next[d]].size)
        int u = (done0 || done1) ? done0 : (NP_S(0) > NP_S(1));
        __int128 pf = NP_F(u), ps = NP_S(u);               /* P: next point on side u */
        __int128 sapf = pf - af[!u], saps = ps - as[!u];   /* slope A->P, A = last point on !u */
        int cmp;
        if (done0 || done1){
            cmp = sapf > 0 ? 1 : (sapf < 0 ? -1 : 0);      /* against a slope of 0 */
        } else {
            __int128 bf = NP_F(!u), bs = NP_S(!u);
            __int128 sabf = bf - af[!u], sabs = bs - as[!u];
            __int128 l = sapf * sabs, r = sabf * saps;     /* FeeRateCompare(slope_ap, slope_ab) */
            cmp = l > r ? 1 : (l < r ? -1 : 0);
            if (bs == ps){ af[!u] += chunk[!u][next[!u]].fee; as[!u] += chunk[!u][next[!u]].size; next[!u]++; }
        }
        #undef NP_F
        #undef NP_S
        if (cmp > 0) better[u] = 1;
        if (cmp < 0) better[!u] = 1;
        af[u] += chunk[u][next[u]].fee; as[u] += chunk[u][next[u]].size; next[u]++;
        if (better[0] && better[1]) return 2;
    }
    return better[0] - better[1];
}

/* 1: the replacement strictly improves the diagram; 0: it does not;
 * -1: uncalculable (a component over the cluster bound, or no memory). */
static int mpol_replacement_improves(void* st, const unsigned char (*evict)[32], int n_evict,
                                     const unsigned char (*prev)[32], int n_in,
                                     uint64_t fee, uint64_t vsize){
    mpol_node* t = mpol_nodes_base(st);
    uint32_t nn = *(uint32_t*)((char*)st+16);
    /* MPL-6 (audit 2026-10-23): the persistent children index. This built a
     * whole-pool one (mpol_children_build, O(n + edges)) for every
     * replacement CANDIDATE, accepted or not -- so a stream of replacements
     * that fail the diagram check cost a full pass over the pool each. */
    if (!mpol_cx_get(st)) return -1;
    int seed_cap = n_evict + n_in, mem_cap = seed_cap * MPC_MAX_CLUSTER + 1;
    uint32_t* seeds = (uint32_t*)malloc((size_t)(seed_cap ? seed_cap : 1) * sizeof *seeds);
    uint32_t* mem = (uint32_t*)malloc((size_t)mem_cap * sizeof *mem);
    uint32_t* after = (uint32_t*)malloc((size_t)mem_cap * sizeof *after);
    uint32_t* par = (uint32_t*)malloc((size_t)(n_in ? n_in : 1) * sizeof *par);
    mpol_ff* cb = (mpol_ff*)malloc((size_t)mem_cap * sizeof *cb);
    mpol_ff* ca = (mpol_ff*)malloc((size_t)mem_cap * sizeof *ca);
    int rc = -1, n_seed = 0, n_mem = 0, n_par = 0;
    if (!seeds || !mem || !after || !par || !cb || !ca) goto out;
    uint32_t* mark = (uint32_t*)((char*)st + MPOL_HDR);
    uint32_t stamp = *(uint32_t*)((char*)st+20) + 1;
    if (stamp == 0xFFFFFFFFu) stamp = 1;
    *(uint32_t*)((char*)st+20) = stamp;
    for (int e = 0; e < n_evict; e++){ int ci = find_node(st, evict[e]); if (ci >= 0) seeds[n_seed++] = (uint32_t)ci; }
    for (int i = 0; i < n_in; i++){
        int pi = find_node(st, prev[i]); if (pi < 0) continue;
        int dup = 0; for (int k = 0; k < n_par; k++) if (par[k] == (uint32_t)pi){ dup = 1; break; }
        if (!dup){ par[n_par++] = (uint32_t)pi; seeds[n_seed++] = (uint32_t)pi; }
    }
    /* every main cluster the replacement touches: BFS over parent and child edges */
    for (int sdx = 0; sdx < n_seed; sdx++){
        uint32_t sd = seeds[sdx];
        if (mark[sd] == stamp) continue;
        int base = n_mem;
        mark[sd] = stamp; mem[n_mem++] = sd;
        for (int q = base; q < n_mem; q++){
            uint32_t cur = mem[q];
            if (n_mem - base > MPC_MAX_CLUSTER) goto out;      /* a cluster over the bound */
            for (uint32_t k = 0; k < t[cur].n_parents; k++){
                uint32_t pp = mpol_par_at(st, &t[cur], k);
                if (pp >= nn || mark[pp] == stamp) continue;
                if (n_mem >= mem_cap) goto out;
                mark[pp] = stamp; mem[n_mem++] = pp;
            }
            /* children in ASCENDING index order, as mpol_children_build's
             * lists gave them (g_cx lists run descending): the member order
             * feeds the linearization, and the verdict must not move */
            { uint32_t kid[MPC_MAX_CLUSTER + 1]; int nk = 0;
              for (uint32_t e = g_cx.head[cur]; e != MPOL_IDX_NONE; e = g_cx.nxt[e]){
                  if (nk > MPC_MAX_CLUSTER) goto out;          /* more children than a cluster may hold */
                  kid[nk++] = g_cx.chld[e];
              }
              while (nk > 0){
                  uint32_t c = kid[--nk];
                  if (mark[c] == stamp) continue;
                  if (n_mem >= mem_cap) goto out;
                  mark[c] = stamp; mem[n_mem++] = c;
              } }
        }
    }
    /* the same members after: evicted ones gone (the new one is added by mpol_chunks_of) */
    int n_after = 0;
    for (int i = 0; i < n_mem; i++){
        int gone = 0;
        for (int e = 0; e < n_evict && !gone; e++) if (!memcmp(t[mem[i]].txid, evict[e], 32)) gone = 1;
        if (!gone) after[n_after++] = mem[i];
    }
    int nb = mpol_chunks_of(st, mem, n_mem, 0, 0, 0, 0, 0, cb, mem_cap);
    int na = mpol_chunks_of(st, after, n_after, 1, fee, vsize, par, n_par, ca, mem_cap);
    if (nb < 0 || na < 0) goto out;
    qsort(cb, (size_t)nb, sizeof *cb, mpol_ff_desc);
    qsort(ca, (size_t)na, sizeof *ca, mpol_ff_desc);
    rc = mpol_compare_chunks(ca, na, cb, nb) == 1 ? 1 : 0;   /* staging (after) must be strictly better */
out:
    free(seeds); free(mem); free(after); free(par); free(cb); free(ca);
    return rc;
}

/* The worst chunk across all clusters: 1 with *out filled, 0 if the pool is
 * empty. Clusters beyond CHUNK_MAX_CLUSTER contribute their per-leaf worst
 * (the old score) as a one-member chunk. */
/* MEM-6: `excl`/`n_excl` name transactions the caller is ABOUT to remove.
 * Any chunk containing one of them is skipped, so the answer is the worst
 * chunk that would still be there afterwards. Skipping errs upward -- the
 * reported chunk is never cheaper than the truth -- which makes a caller
 * using this for an early refusal strictly more permissive, never less.
 * worst_chunk() passes NULL and behaves exactly as before. */
/* MPL-3: this is the ORIGINAL algorithm, kept verbatim as the reference the
 * cached worst_chunk_excl below must agree with (tests compare the two) and
 * as its fallback for a cluster wider than CHUNK_MAX_CLUSTER, which the
 * accept path's cluster limit keeps out of the pool in the first place. */
static int worst_chunk_excl_scan(void* st, mpol_chunk* out,
                                 const unsigned char (*excl)[32], int n_excl){
    mpol_node* t = mpol_nodes_base(st);
    uint32_t n = *(uint32_t*)((char*)st+16);
    if (n == 0) return 0;
    /* MEM-2 (audit 2026-09-03): the working arrays GROW; they no longer cap
     * the evictor at 64K entries.
     *
     * These were `static uint32_t child_head[65536] ...` with `if (n > 65536)
     * return 0;` in front. The structural pool and the policy graph are sized
     * for ~1M entries (mempool_cfg.c sizes slots to blob_cap/512 -- 1,048,576
     * for the default 300 MB maxmempool), so the evictor hard-failed at a
     * sixteenth of the pool's capacity. At ~400 raw bytes per transaction the
     * pool holds more than 64K entries at ~26 MB, long before the blob is
     * full.
     *
     * What that produced: mpool_put returns 2 when fill + txlen > blob_cap,
     * and `fill` only shrinks in mpool_compact, which the accept path calls
     * only AFTER a successful eviction. So once the blob filled, worst_chunk
     * returned 0, the accept loop reported "mempool full" and returned, and
     * every subsequent accept at ANY feerate failed. No eviction, no
     * compaction, no floor_bump -- getmempoolinfo went on reporting
     * mempoolminfee 0 while rejecting everything. Recovery needed n to fall
     * back to 65,536 through confirmation or the 336-hour expiry, and the
     * low-fee filler that causes it is exactly what does not confirm. An
     * attacker reaches it for the price of 300 MB at the 0.1 sat/vB floor,
     * because the floor never rises until an eviction happens.
     *
     * Growing on demand rather than sizing to a compile-time maximum: the
     * arrays are 12 bytes per entry together, so a 1M-entry pool costs 12 MB
     * -- worth allocating when the pool actually gets there, not worth
     * reserving in .bss for every process that links this file (bmc_cli
     * links it too). A failed grow degrades exactly the way the old ceiling
     * did, which is the honest fallback: the caller's `worst_chunk() == 0`
     * arm is still there. */
    static uint32_t *child_head, *mark, *edge_next, *edge_child;
    static uint32_t work_cap, edge_cap;
    uint64_t n_edges = 0;
    for (uint32_t i = 0; i < n; i++) n_edges += t[i].n_parents;
    if (n_edges > 0xFFFFFFF0u) return 0;
    if (n_edges > edge_cap){
        uint32_t want = edge_cap ? edge_cap : 65536;
        while (want < n_edges){
            if (want > 0x80000000u){ want = (uint32_t)n_edges; break; }
            want *= 2;
        }
        uint32_t* en = realloc(edge_next,  (size_t)want * sizeof *en);
        uint32_t* ec = realloc(edge_child, (size_t)want * sizeof *ec);
        if (en) edge_next = en;
        if (ec) edge_child = ec;
        if (!en || !ec) return 0;                         /* caller reports "mempool full", as for the node arrays */
        edge_cap = want;
    }
    if (n > work_cap){
        uint32_t want = work_cap ? work_cap : 65536;
        while (want < n){
            if (want > 0x80000000u){ want = n; break; }   /* no overflow on the doubling */
            want *= 2;
        }
        uint32_t* nh = realloc(child_head, (size_t)want * sizeof *nh);
        uint32_t* nm = realloc(mark,       (size_t)want * sizeof *nm);
        /* Keep whichever grew: realloc'ing the survivors on a partial failure
         * would leak the ones that succeeded, and the arrays are independent. */
        if (nh) child_head = nh;
        if (nm) mark       = nm;
        if (!nh || !nm) return 0;                         /* as before: caller reports "mempool full" */
        work_cap = want;
    }
    for (uint32_t i = 0; i < n; i++){ child_head[i] = 0xFFFFFFFFu; mark[i] = 0; }
    /* one EDGE per parent link (2026-10-01): a child with two parents sits in
     * both parents' lists. The old lists threaded child_next through the
     * child node itself, so its second parent link overwrote the first. */
    { uint32_t e = 0;
      for (uint32_t i = 0; i < n; i++)
          for (uint32_t k = 0; k < t[i].n_parents; k++){
              uint32_t pp = mpol_par_at(st, &t[i], k);
              if (pp == 0xFFFFFFFFu || pp >= n) continue;
              edge_child[e] = i; edge_next[e] = child_head[pp]; child_head[pp] = e; e++;
          } }
    int have = 0; mpol_chunk best; best.n = 0; best.fee = 0; best.size = 1;
    uint32_t stamp = 1;
    static uint32_t mem[CHUNK_MAX_CLUSTER + 1];
    for (uint32_t i = 0; i < n; i++){
        if (mark[i]) continue;
        stamp++;
        int cn = cluster_members(st, i, child_head, edge_next, edge_child, mark, stamp, mem, CHUNK_MAX_CLUSTER);
        mpol_chunk c;
        if (cn < 0){
            /* too wide: per-leaf worst inside this cluster, marks already set for the visited part */
            int w = (int)i; uint64_t wf, ws; node_score(&t[i], &wf, &ws);
            c.n = 1; c.idx[0] = (uint32_t)w; c.fee = wf; c.size = ws;
        } else if (!cluster_last_chunk(st, mem, cn, &c)) continue;
        if (n_excl > 0){
            int hit = 0;
            for (int q = 0; q < c.n && !hit; q++)
                for (int e = 0; e < n_excl; e++)
                    if (!memcmp(t[c.idx[q]].txid, excl[e], 32)){ hit = 1; break; }
            if (hit) continue;
        }
        if (!have || (unsigned __int128)c.fee * best.size < (unsigned __int128)best.fee * c.size){ best = c; have = 1; }
    }
    if (have) *out = best;
    return have;
}
