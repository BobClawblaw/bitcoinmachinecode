/* rpc_chain_mining.h - extracted from rpc_chain.c (v0.4.0):
 * getblocktemplate (BIP22/23) and mining candidate assembly. */
/* ==== getblocktemplate (BIP22/23, Core rpc/mining.cpp) =====================
 * The deterministic frame -- previousblockhash, height, bits (incl the 2016-
 * block retarget), target, mintime (MTP+1), version/rules/limits -- comes
 * from our own chain state and is diffable against the oracle at the same
 * tip. The transaction list comes from the SHARED mempool via the same
 * injected hooks rpc_node uses (rpc_chain_set_mempool); with no pool
 * injected the template is simply empty -- valid, just feeless. NOT
 * implemented (documented): longpoll blocking (longpollid is emitted and
 * changes per tip/template, but a hanging longpoll request is not honored),
 * BIP23 proposal mode, and tx priority/ordering beyond parents-before-
 * children (Core package-feerate-orders; any parent-first order is a VALID
 * template, just not fee-optimal -- honesty note, not a correctness gap). */
static rpc_mempool_hooks g_gbt_mph;
static long (*g_gbt_sigop_cost)(const unsigned char*, unsigned long);
static u64 gbs_subsidy(long h);        /* defined with getblockstats below */
void rpc_chain_set_mempool(const void* hooks_rpc_mempool,
                           long (*sigop_cost)(const unsigned char*, unsigned long)){
    const rpc_mempool_hooks* h = (const rpc_mempool_hooks*)hooks_rpc_mempool;
    if (h) g_gbt_mph = *h; else memset(&g_gbt_mph, 0, sizeof g_gbt_mph);
    g_gbt_sigop_cost = sigop_cost;
}


/* Pure retarget arithmetic -- MOVED to bitcoin_pow_rules.c (one
 * implementation for GBT and validation; proven against every header of the
 * real mainnet and testnet4 chains, see validation/pow_replay.c). This
 * wrapper keeps the hermetic KAT surface (vectors frozen from an
 * arith_uint256-faithful reference) at its historical name/signature,
 * pinned to the mainnet powLimit the KATs were generated under. */
u32 rpc_chain_retarget(u32 old_bits, long ts){
    return pow_retarget_bits(old_bits, ts, 0x1d00ffff);
}
/* Core pow.cpp GetNextWorkRequired via the SHARED rule engine
 * (bitcoin_pow_rules.c) -- the same pow_expected_bits validation enforces,
 * so a template this node builds is by construction one its own validator
 * accepts. The adapter reads ancestor headers out of the archive. */
static int gbt_hdr_at(void* ctx, long h, u8 hdr[80]){
    (void)ctx; return read_block_prefix(h, hdr, 80) == 1 ? 1 : 0;
}
static u32 gbt_next_bits(long tip, long curtime){
    return pow_expected_bits(tip + 1, curtime, gbt_hdr_at, NULL,
                             g_pow_no_retarget, g_allow_min_diff,
                             g_enforce_bip94, g_pow_limit_bits);
}

/* Slot walk of the shared structural pool (bitcoin_mempool.asm's documented
 * layout; the same walk daemon/reorg.c and rpc_node.c use). */
typedef struct { const u8* txid; const u8* tx; unsigned long len; } gbt_ent;
static long gbt_slot(void* mp, unsigned long i, gbt_ent* e){
    u8* m = (u8*)mp;
    unsigned long long mask; memcpy(&mask, m+8, 8);
    if (i > mask) return -1;
    u8* sl = MPOOL_SLOT_AT(m, i);
    unsigned long long len; memcpy(&len, sl, 8);
    if (len == MPOOL_SLOT_EMPTY) return 0;
    u8* blob; memcpy(&blob, m+16, 8);
    unsigned long long off; memcpy(&off, sl+MPOOL_SLOT_OFF, 8);
    e->txid = sl+8; e->tx = blob+off; e->len = (unsigned long)len;
    return 1;
}

#define GBT_MAX_TX 4000
/* txid -> position in the emitted template order, so `depends` resolves in
 * O(1). It used to be a scan of every earlier emitted entry, for every
 * dependency of every transaction. Open-addressed, rebuilt per template;
 * 16384 slots against GBT_MAX_TX 4000 keeps the load factor under a quarter. */
#define GBT_POS_N (1u << 14)
static int g_gbt_pos[GBT_POS_N];
static unsigned gbt_pos_h(const u8* t){
    unsigned long long k; memcpy(&k, t, 8);
    return (unsigned)((k * 0x9E3779B97F4A7C15ULL) >> 50) & (GBT_POS_N - 1);
}
static int cmd_getblocktemplate(const rj_val* params, rj_val** res, long* ec, const char** em){
    /* template_request: rules MUST include "segwit" (Core-exact error) */
    int segwit_rule = 0;
    if (params && params->typ == RJ_ARR && params->nitems >= 1 && params->items[0]->typ == RJ_OBJ){
        const rj_val* req = params->items[0];
        const rj_val* rules = rj_obj_get((rj_val*)req, "rules");
        if (rules && rules->typ == RJ_ARR)
            for (unsigned long i = 0; i < rules->nitems; i++)
                if (rules->items[i]->typ == RJ_STR && !strcmp(rules->items[i]->str, "segwit")) segwit_rule = 1;
        const rj_val* mode = rj_obj_get((rj_val*)req, "mode");
        if (mode && mode->typ == RJ_STR && !strcmp(mode->str, "proposal")){
            /* BIP23 proposal: full validation of a caller-built block WITHOUT
             * PoW and WITHOUT connecting -- Core's TestBlockValidity via the
             * worker's dry-run path. null = valid, else the BIP22 reason. */
            const rj_val* data = rj_obj_get((rj_val*)req, "data");
            if (!data || data->typ != RJ_STR){
                *ec = -8; *em = "Missing data String key for proposal"; return 0; }
            if (!g_gbt_proposal){
                *ec = -1; *em = "Block proposal evaluation unavailable (no download worker)"; return 0; }
            /* on the stack (2026-10-04): the proposal stages through
             * submit_lock, which YIELDS the exec lock, so a static buffer here
             * could be filled by a second proposal before this one reads it */
            char reason[64]; reason[0] = 0;
            long pr = g_gbt_proposal(data->str, reason, sizeof reason);
            if (pr == 1){ *res = rj_null(); return 1; }
            if (pr == -2){ *ec = -22; *em = "Block decode failed"; return 0; }
            if (pr == -3){ *ec = -4; *em = "Block proposal timed out (node may be catching up)"; return 0; }
            if (pr == -1){ *ec = -1; *em = "Block proposal evaluation unavailable (no download worker)"; return 0; }
            *res = rj_str(reason[0] ? reason : "rejected");
            return 1;
        }
        if (mode && mode->typ == RJ_STR && strcmp(mode->str, "template")){
            *ec = -8; *em = "Invalid mode"; return 0; }
    }
    if (!segwit_rule){
        *ec = -8; *em = "getblocktemplate must be called with the segwit rule set (call with {\"rules\": [\"segwit\"]})";
        return 0; }

    long tip = refresh();
    if (tip < 0){ *ec = -28; *em = "Loading block index..."; return 0; }
    u8 hdr[80];
    if (read_block_prefix(tip, hdr, 80) != 1){ *ec = -1; *em = "Block not available"; return 0; }
    u8 tiphash[32]; sha256d(tiphash, hdr, 80);
    long height = tip + 1;
    long mintime = median_time_past(tip) + 1;
    long curtime = (long)time(NULL); if (curtime < mintime) curtime = mintime;
    u32 bits = gbt_next_bits(tip, curtime);
    if (!bits){ *ec = -1; *em = "Block not available"; return 0; }

    rj_val* o = rj_obj();
    { rj_val* caps = rj_arr(); rj_arr_push(caps, rj_str("proposal"));
      rj_obj_set(o, "capabilities", caps); }
    { int ev = rpc_chain_gbt_version_effective();
      rj_obj_set(o, "version", rj_numf("%d", ev ? ev : 536870912)); }  /* 0x20000000 unless -blockversion, and only where Core honours it */
    { rj_val* rls = rj_arr();
      rj_arr_push(rls, rj_str("csv")); rj_arr_push(rls, rj_str("!segwit"));
      rj_arr_push(rls, rj_str("taproot"));
      rj_obj_set(o, "rules", rls); }
    rj_obj_set(o, "vbavailable", rj_obj());
    rj_obj_set(o, "vbrequired", rj_numf("%d", 0));
    { char hx[65]; hex_rev(hx, tiphash, 32);
      rj_obj_set(o, "previousblockhash", rj_str(hx));
      static unsigned long long lp_ctr = 0;                  /* template id */
      char lp[80]; snprintf(lp, sizeof lp, "%s%llu", hx, ++lp_ctr);
      rj_obj_set(o, "longpollid", rj_str(lp)); }

    /* ---- transaction list: shared pool, parents before children ---- */
    unsigned long long fees_total = 0;
    rj_val* txs = rj_arr();
    if (g_gbt_mph.mp && g_gbt_mph.get){
        static gbt_ent ents[GBT_MAX_TX];
        static int order[GBT_MAX_TX];
        long n = 0;
        if (g_gbt_mph.lock) g_gbt_mph.lock();
        { u8* m = (u8*)g_gbt_mph.mp; unsigned long long mask; memcpy(&mask, m+8, 8);
          for (unsigned long i = 0; i <= mask && n < GBT_MAX_TX; i++){
              gbt_ent e; if (gbt_slot(g_gbt_mph.mp, i, &e) == 1) ents[n++] = e; } }
        /* ---- chunk selection (Core v31 cluster mempool: BlockAssembler over
         * the linearization) ----
         * Each cluster (connected component of the spend graph) is
         * linearized -- ancestor-set greedy, a later chunk that pays more
         * than the one before it merged into it -- into chunks of
         * non-increasing feerate. The block is filled with WHOLE chunks in
         * feerate order across clusters, parents-first inside a chunk. A
         * chunk that does not fit is skipped together with the rest of its
         * cluster (later chunks depend on it) and selection continues with
         * other clusters' chunks: Core's BlockBuilder::Skip. Ancestor-
         * package greedy (Core's addPackageTxs before v31) scored a package
         * by its ancestor set alone and skipped per package; the chunk view
         * is what lifts a cheap parent by the chunk it ends up in, and what
         * keeps a skipped cluster's descendants out. Weight and sigop budgets
         * are Core's (4M weight / 80k cost, minus the 4000-weight / 400-sigop
         * coinbase reservation). Tie-break among equal feerates: the cluster
         * seen first (slot order), then the smaller txid -- Core's exact tie
         * order is not part of the protocol. Clusters wider than
         * GBT_CLUSTER_MAX are linearized without the merge step (each
         * ancestor set is its own chunk), which is the pre-v31 order. */
        static mp_entry_info infs[GBT_MAX_TX];
        static unsigned char have_inf[GBT_MAX_TX];
        static unsigned long long tfee[GBT_MAX_TX], tsize[GBT_MAX_TX];
        static long tweight[GBT_MAX_TX], tsig[GBT_MAX_TX];
        /* One batched call for every candidate. This was pol_entry_info per
         * entry, and that scans the registry to locate the transaction, then
         * scans it AGAIN for spentby, then walks the descendant set with a
         * nested pass over every node -- none of which this template reads. */
        static unsigned char pkg_txids[GBT_MAX_TX][32];
        long pkg_got = -1;
        if (g_gbt_mph.polstate && g_gbt_mph.pol_pkg_many && n <= GBT_MAX_TX){
            for (long i = 0; i < n; i++) memcpy(pkg_txids[i], ents[i].txid, 32);
            pkg_got = g_gbt_mph.pol_pkg_many(g_gbt_mph.polstate,
                        (const unsigned char (*)[32])pkg_txids, (unsigned)n, infs, have_inf);
        }
        for (long i = 0; i < n; i++){
            if (pkg_got < 0){
                have_inf[i] = 0;
                if (g_gbt_mph.polstate && g_gbt_mph.pol_entry_info &&
                    g_gbt_mph.pol_entry_info(g_gbt_mph.polstate, ents[i].txid, &infs[i]))
                    have_inf[i] = 1;
            }
            tfee[i] = 0; tsize[i] = 1;
            if (have_inf[i]){
                tfee[i] = infs[i].fee; tsize[i] = infs[i].size ? infs[i].size : 1;
            }
            { const u8* tp = ents[i].tx; const u8* tend = tp + ents[i].len; txw_t w;
              tweight[i] = tx_walk(tp, tend, &w) ? (long)(w.stripped * 3 + w.len) : (long)(ents[i].len * 4); }
            tsig[i] = (have_inf[i] && infs[i].sigop_cost)
                        ? (long)infs[i].sigop_cost
                        : (g_gbt_sigop_cost ? g_gbt_sigop_cost(ents[i].tx, ents[i].len) : 0);
        }
        /* ancestor index lists (self excluded), resolved once; an entry
         * whose ancestor is not in the registry is left out (registry-stale) */
        static int anc_idx[GBT_MAX_TX][MPE_MAX_SET]; static int anc_n[GBT_MAX_TX];
        static unsigned char usable[GBT_MAX_TX];
        for (long i = 0; i < n; i++){
            anc_n[i] = 0; usable[i] = have_inf[i];
            if (!have_inf[i]) continue;
            for (int a = 0; a < infs[i].n_anc; a++){
                if (!memcmp(infs[i].anc[a], ents[i].txid, 32)) continue;
                long j = -1;
                for (long m = 0; m < n; m++) if (!memcmp(ents[m].txid, infs[i].anc[a], 32)){ j = m; break; }
                if (j < 0){ usable[i] = 0; break; }
                anc_idx[i][anc_n[i]++] = (int)j;
            }
        }
        /* clusters: union-find over ancestor links */
        static int uf[GBT_MAX_TX];
        for (long i = 0; i < n; i++) uf[i] = (int)i;
        #define UF_FIND(x) ({ int r_ = (x); while (uf[r_] != r_) r_ = uf[r_]; int q_ = (x); while (uf[q_] != r_){ int t_ = uf[q_]; uf[q_] = r_; q_ = t_; } r_; })
        for (long i = 0; i < n; i++){
            if (!usable[i]) continue;
            for (int a = 0; a < anc_n[i]; a++){ int ra = UF_FIND(anc_idx[i][a]), ri = UF_FIND((int)i); if (ra != ri) uf[ra] = ri; }
        }
        /* group members by cluster root (stable in slot order) */
        static int byroot[GBT_MAX_TX]; long nb = 0;
        static int root_of[GBT_MAX_TX];
        for (long i = 0; i < n; i++){ if (!usable[i]) continue; root_of[i] = UF_FIND((int)i); byroot[nb++] = (int)i; }
        /* insertion sort by root (n <= 4000; clusters are small in practice) */
        for (long i = 1; i < nb; i++){ int v = byroot[i]; long j = i - 1; while (j >= 0 && root_of[byroot[j]] > root_of[v]){ byroot[j+1] = byroot[j]; j--; } byroot[j+1] = v; }
        /* chunks: contiguous member runs in cmem; merging two adjacent chunks
         * of one cluster is a run extension */
        /* 2026-09-14: was 512. Accept refuses a cluster above 64 (Core's
         * DEFAULT_CLUSTER_LIMIT), so this was unreachable and disagreed with
         * the eviction and RPC bounds. One bound, Core's, everywhere. */
        #define GBT_CLUSTER_MAX 64
        typedef struct { int start, cnt; unsigned long long fee, size; long long w, s; int cluster, seq; } gbt_chunk;
        static gbt_chunk chunks[GBT_MAX_TX]; long nch = 0;
        static int cmem[GBT_MAX_TX]; long ncm = 0;
        static unsigned char done[GBT_MAX_TX];
        for (long i = 0; i < n; i++) done[i] = 0;
        long gi = 0; int cluster_no = 0;
        while (gi < nb){
            long gj = gi; while (gj < nb && root_of[byroot[gj]] == root_of[byroot[gi]]) gj++;
            long msz = gj - gi; const int* mem = &byroot[gi];
            long first_chunk = nch;

            /* UNIFIED 2026-09-14: the linearization and chunking are
             * mempool_cluster.c's, not a second copy of the same idea. This
             * file, bitcoin_mempool_policy.c and mempool_cluster.c each carried
             * their own; one of them is tested to the letter (74 tests, 3,000
             * randomised DAGs) and that is the one that should decide which
             * transactions a block holds.
             *
             * The feerate denominator is deliberately UNCHANGED: tsize (vsize)
             * is handed to the module as its weight, so today's ordering
             * arithmetic is preserved exactly. Core chunks by sigops-ADJUSTED
             * WEIGHT and this node should too, but that is a change to what the
             * numbers MEAN, and doing it in the same commit as a change to
             * WHICH CODE computes them would make the diff unreadable. Separate
             * commit, separate justification.
             *
             * A cluster above the bound cannot occur -- accept refuses one
             * (too-large-cluster, Core's DEFAULT_CLUSTER_LIMIT) -- but if the
             * registry ever handed us one, falling back to per-member chunks is
             * the honest answer: no ordering claim we cannot support. */
            if (msz > MPC_MAX_CLUSTER){
                for (long m = 0; m < msz; m++){
                    int t = mem[m]; if (done[t]) continue;
                    gbt_chunk* c = &chunks[nch++];
                    c->start = (int)ncm; c->cnt = 1; c->cluster = cluster_no;
                    c->seq = (int)(nch - 1 - first_chunk);
                    c->fee = tfee[t]; c->size = tsize[t]; c->w = tweight[t]; c->s = tsig[t];
                    done[t] = 1; cmem[ncm++] = t;
                }
            } else {
                mpc_cluster cl; memset(&cl, 0, sizeof cl); cl.n = (int)msz;
                for (long m = 0; m < msz; m++){
                    int t = mem[m];
                    cl.m[m].fee = tfee[t];
                    cl.m[m].weight = tsize[t];          /* see the note above */
                    cl.m[m].ancestors = (uint64_t)1 << m;
                    memcpy(cl.txid[m], ents[t].txid, 32);
                }
                /* ancestor bitsets, restricted to this cluster */
                for (long m = 0; m < msz; m++){
                    int t = mem[m];
                    for (int a = 0; a < anc_n[t]; a++){
                        int at = anc_idx[t][a];
                        for (long q = 0; q < msz; q++)
                            if (mem[q] == at){ cl.m[m].ancestors |= (uint64_t)1 << q; break; }
                    }
                }
                for (long m = 0; m < msz; m++)
                    for (long q = 0; q < msz; q++)
                        if (cl.m[q].ancestors & ((uint64_t)1 << m)) cl.m[m].descendants |= (uint64_t)1 << q;

                int lin[MPC_MAX_CLUSTER]; mpc_chunking mch;
                /* optimal, then PostLinearize for connected chunks (2026-10-01) */
                if (mpc_linearize_optimal(&cl, lin) == 0 &&
                    (mpc_post_linearize(&cl, lin), 1) &&
                    mpc_chunk_linearization(&cl, lin, &mch) == 0){
                    for (int ci2 = 0; ci2 < mch.n; ci2++){
                        gbt_chunk* c = &chunks[nch++];
                        c->start = (int)ncm; c->cnt = 0; c->fee = 0; c->size = 0; c->w = 0; c->s = 0;
                        c->cluster = cluster_no; c->seq = (int)(nch - 1 - first_chunk);
                        /* members in LINEARIZATION order: a chunk is an ordered
                         * run, and depends[] downstream is built from it */
                        for (long k = 0; k < msz; k++){
                            int idx = lin[k];
                            if (!(mch.c[ci2].members & ((uint64_t)1 << idx))) continue;
                            int t = mem[idx];
                            done[t] = 1; cmem[ncm++] = t; c->cnt++;
                            c->fee += tfee[t]; c->size += tsize[t];
                            c->w += tweight[t]; c->s += tsig[t];
                        }
                    }
                } else {
                    /* the module refused: emit per-member rather than guess */
                    for (long m = 0; m < msz; m++){
                        int t = mem[m]; if (done[t]) continue;
                        gbt_chunk* c = &chunks[nch++];
                        c->start = (int)ncm; c->cnt = 1; c->cluster = cluster_no;
                        c->seq = (int)(nch - 1 - first_chunk);
                        c->fee = tfee[t]; c->size = tsize[t]; c->w = tweight[t]; c->s = tsig[t];
                        done[t] = 1; cmem[ncm++] = t;
                    }
                }
            }
            cluster_no++; gi = gj;
        }
        /* chunk order across clusters: feerate descending; ties by cluster (slot order) then sequence */
        static int corder[GBT_MAX_TX];
        for (long i = 0; i < nch; i++) corder[i] = (int)i;
        for (long i = 1; i < nch; i++){
            int v = corder[i]; long j = i - 1;
            while (j >= 0){
                const gbt_chunk* A = &chunks[corder[j]]; const gbt_chunk* B = &chunks[v];
                int a_before = ((unsigned __int128)A->fee * B->size > (unsigned __int128)B->fee * A->size) ||
                               ((unsigned __int128)A->fee * B->size == (unsigned __int128)B->fee * A->size &&
                                (A->cluster < B->cluster || (A->cluster == B->cluster && A->seq < B->seq)));
                if (a_before) break;
                corder[j+1] = corder[j]; j--;
            }
            corder[j+1] = v;
        }
        long emitted_n = 0;
        /* Core: MAX_BLOCK_WEIGHT - reserved (the coinbase and header the
         * miner adds); -blockmaxweight caps the template lower. Sigops keep
         * the same proportional reserve. */
        long long budget_w = g_gbt_maxweight - g_gbt_reserved, budget_s = 80000 - (80000LL * g_gbt_reserved) / 4000000;
        long long used_w = 0, used_s = 0;
        static unsigned char cluster_skipped[GBT_MAX_TX];
        for (int i = 0; i < cluster_no; i++) cluster_skipped[i] = 0;
        for (long ci = 0; ci < nch; ci++){
            const gbt_chunk* c = &chunks[corder[ci]];
            if (cluster_skipped[c->cluster]) continue;
            if (used_w + c->w > budget_w || used_s + c->s > budget_s){ cluster_skipped[c->cluster] = 1; continue; }
            /* -blockmintxfee: a chunk paying below it is left out (Core's
             * BlockAssembler stops at the first package under the floor) */
            if (c->size && (unsigned __int128)c->fee * 1000 < (unsigned __int128)g_gbt_minfee_satkvb * c->size){ cluster_skipped[c->cluster] = 1; continue; }
            if (g_gbt_printpriority)
                fprintf(stderr, "[gbt] chunk of %d tx: fee %llu sat, %llu vB, %.8f BTC/kvB\n", c->cnt,
                        (unsigned long long)c->fee, (unsigned long long)c->size,
                        c->size ? (double)c->fee / (double)c->size * 1000.0 / 1e8 : 0.0);
            for (int k = 0; k < c->cnt; k++){ order[emitted_n++] = cmem[c->start + k]; }
            used_w += c->w; used_s += c->s; g_tmpl_used_w = used_w;
        }
        #undef UF_FIND
        /* render in order; depends[] are 1-based indices into this array */
        memset(g_gbt_pos, 0, sizeof g_gbt_pos);
        for (long oj = 0; oj < emitted_n; oj++){
            unsigned h = gbt_pos_h(ents[order[oj]].txid);
            while (g_gbt_pos[h]) h = (h + 1) & (GBT_POS_N - 1);
            g_gbt_pos[h] = (int)(oj + 1);                 /* 0 means empty */
        }
        #define GBT_POS_FIND(TXID, OUT) do {                                       \
            (OUT) = -1; unsigned h_ = gbt_pos_h(TXID);                             \
            while (g_gbt_pos[h_]){                                                 \
                long p_ = g_gbt_pos[h_] - 1;                                       \
                if (!memcmp(ents[order[p_]].txid, (TXID), 32)){ (OUT) = p_; break; }\
                h_ = (h_ + 1) & (GBT_POS_N - 1);                                   \
            } } while (0)
        for (long oi = 0; oi < emitted_n; oi++){
            long i = order[oi];
            /* Everything this loop needs was already resolved, per entry, in
             * the pass above: tfee/tsig/tweight and infs[]. It used to ask the
             * registry again -- pol_entry for the fee, pol_entry_info for the
             * depends, pol_entry_info a THIRD time for the sigops -- and each
             * of those is a linear scan of the node array, so the render was
             * three more O(n^2) passes on top of the one that built the data.
             * Measured on run 26 at 10,311 transactions, getblocktemplate took
             * 1,664 ms against Bitcoin Core's 53 ms at 78,342. */
            if (!have_inf[i]) continue;    /* can't price it -> don't offer it */
            unsigned long long fee = tfee[i];
            rj_val* t = rj_obj();
            { char* dhex = malloc(ents[i].len*2 + 1);
              if (dhex){ hex_of(dhex, ents[i].tx, ents[i].len);
                         rj_obj_set(t, "data", rj_str(dhex)); free(dhex); } }
            { char hx[65]; hex_rev(hx, ents[i].txid, 32); rj_obj_set(t, "txid", rj_str(hx)); }
            { u8 wt[32]; char hx[65];
              int is_segwit = ents[i].len > 5 && ents[i].tx[4] == 0x00 && ents[i].tx[5] == 0x01;
              if (is_segwit) sha256d(wt, ents[i].tx, ents[i].len); else memcpy(wt, ents[i].txid, 32);
              hex_rev(hx, wt, 32); rj_obj_set(t, "hash", rj_str(hx)); }
            { rj_val* dep = rj_arr();
              const mp_entry_info* pi = &infs[i];          /* from the pass above */
              for (int k = 0; k < pi->n_depends; k++){
                  long pj; GBT_POS_FIND(pi->depends[k], pj);   /* O(1), was a scan of every earlier entry */
                  if (pj >= 0 && pj < oi) rj_arr_push(dep, rj_numf("%ld", pj + 1));
              }
              rj_obj_set(t, "depends", dep); }
            rj_obj_set(t, "fee", rj_numf("%llu", fee));
            fees_total += fee;
            /* exact BIP141 cost stamped at accept time (tx_accept.c);
             * legacy-x4 lower bound only if the stamp is absent */
            /* tsig[] and tweight[] were computed by the pass above with
             * exactly this logic (stamped BIP141 cost, else the legacy x4
             * bound; tx_walk weight, else len*4). */
            rj_obj_set(t, "sigops", rj_numf("%ld", tsig[i]));
            rj_obj_set(t, "weight", rj_numf("%ld", tweight[i]));
            rj_arr_push(txs, t);
        }
        #undef GBT_POS_FIND
        if (g_gbt_mph.unlock) g_gbt_mph.unlock();
    }
    rj_obj_set(o, "transactions", txs);
    /* Core's getmininginfo reports currentblocktx/currentblockweight from the
     * LAST BLOCK TEMPLATE assembled, and omits both until one exists. Record
     * them here, which is the only place a template is built. */
    g_last_tmpl_tx = (long)txs->nitems;
    g_last_tmpl_weight = (long)g_tmpl_used_w;
    g_last_tmpl_seen = 1;

    rj_obj_set(o, "coinbaseaux", rj_obj());
    rj_obj_set(o, "coinbasevalue", rj_numf("%llu", (unsigned long long)gbs_subsidy(height) + fees_total));
    { char hx[65]; target_hex(bits, hx); rj_obj_set(o, "target", rj_str(hx)); }
    rj_obj_set(o, "mintime", rj_numf("%ld", mintime));
    { rj_val* mut = rj_arr();
      rj_arr_push(mut, rj_str("time")); rj_arr_push(mut, rj_str("transactions"));
      rj_arr_push(mut, rj_str("prevblock"));
      rj_obj_set(o, "mutable", mut); }
    rj_obj_set(o, "noncerange", rj_str("00000000ffffffff"));
    rj_obj_set(o, "sigoplimit", rj_numf("%d", 80000));
    rj_obj_set(o, "sizelimit", rj_numf("%d", 4000000));
    rj_obj_set(o, "weightlimit", rj_numf("%d", 4000000));
    rj_obj_set(o, "curtime", rj_numf("%ld", curtime));
    { char bx[9]; snprintf(bx, sizeof bx, "%08x", bits); rj_obj_set(o, "bits", rj_str(bx)); }
    rj_obj_set(o, "height", rj_numf("%ld", height));

    /* default_witness_commitment: BIP141 -- wtxid merkle root with the
     * coinbase's wtxid as 32 zero bytes, committed with a zero nonce:
     * OP_RETURN 0x24 aa21a9ed sha256d(root || 0x00*32). Recomputed over the
     * template's own tx order. */
    { u8 (*leaves)[32] = malloc(32u * (unsigned)(txs->nitems + 1));
      if (leaves){
          memset(leaves[0], 0, 32);
          for (unsigned long i = 0; i < txs->nitems; i++){
              const char* hh = rj_obj_get(txs->items[i], "hash")->str;
              for (int b = 0; b < 32; b++){
                  unsigned hv; sscanf(hh + 2*b, "%2x", &hv);
                  leaves[i+1][31-b] = (u8)hv;              /* display -> wire */
              }
          }
          unsigned long cnt = txs->nitems + 1;
          while (cnt > 1){
              unsigned long w2 = 0;
              for (unsigned long i = 0; i < cnt; i += 2){
                  u8 pair[64];
                  memcpy(pair, leaves[i], 32);
                  memcpy(pair + 32, leaves[i + 1 < cnt ? i + 1 : i], 32);
                  sha256d(leaves[w2++], pair, 64);
              }
              cnt = w2;
          }
          u8 pair[64], commit[32];
          memcpy(pair, leaves[0], 32); memset(pair + 32, 0, 32);   /* nonce 0 */
          sha256d(commit, pair, 64);
          char spk[13 + 64 + 1];
          memcpy(spk, "6a24aa21a9ed", 12);
          hex_of(spk + 12, commit, 32);
          rj_obj_set(o, "default_witness_commitment", rj_str(spk));
          free(leaves);
      } }

    *res = o;
    return 1;
}

static int cmd_getbestblockhash(rj_val** res, long* ec, const char** em){
    long tip = refresh();
    u8 rec[48];
    if (tip < 0 || !read_idx_rec(tip, rec)){ *ec = -1; *em = "Block not available"; return 0; }
    char hx[65]; hex_rev(hx, rec, 32); *res = rj_str(hx); return 1;
}
/* getchaintips: Core lists the active tip plus any known side-branch tips.
 * This node does not persist non-active tips (reorg candidates are dropped
 * once the best chain is chosen), so we report exactly the active tip -- which
 * is Core's output for a node with no stored forks (the common case). */
static int cmd_getchaintips(rj_val** res, long* ec, const char** em){
    long tip = refresh();
    u8 rec[48];
    if (tip < 0 || !read_idx_rec(tip, rec)){ *ec = -1; *em = "Block not available"; return 0; }
    rj_val* arr = rj_arr();
    rj_val* o = rj_obj();
    rj_obj_set(o, "height", rj_numf("%ld", tip));
    char hx[65]; hex_rev(hx, rec, 32); rj_obj_set(o, "hash", rj_str(hx));
    rj_obj_set(o, "branchlen", rj_numf("%d", 0));
    rj_obj_set(o, "status", rj_str("active"));
    rj_arr_push(arr, o);
    *res = arr;
    return 1;
}
static int cmd_getblockhash(const rj_val* params, rj_val** res, long* ec, const char** em){
    long long h; if (!rpc_param_i64(params, 0, &h, ec, em)) return 0;
    long tip = refresh();
    if (h < 0 || h > tip){ *ec = -8; *em = "Block height out of range"; return 0; }
    u8 rec[48];
    if (!read_idx_rec((long)h, rec) || !rec_present(rec)){ *ec = -1; *em = "Block not available"; return 0; }
    char hx[65]; hex_rev(hx, rec, 32); *res = rj_str(hx); return 1;
}
static int cmd_getblockheader(const rj_val* params, rj_val** res, long* ec, const char** em){
    long tip = refresh(); long h;
    /* Core type-checks EVERY argument before running the body, and the LOWEST
     * position that fails its type wins -- measured against v31.1, 2026-09-15:
     *   getblockheader 5 5        -> Position 1 (blockhash)
     *   getblockheader <bad hash> 5 -> Position 2 (verbose), NOT the hash
     * A bad hash VALUE is a body error and loses to a type error anywhere. So
     * both type checks run first, in position order, and lookup_block_param --
     * which does the value work -- runs after. (Its own type refusal comes from
     * the shared rpc_param_str, which cannot name a position; the explicit
     * check below is what produces Core's message for this method.) */
    rj_typeerrs te; rj_typeerr_init(&te);
    if (param_present(params, 0) && params->items[0]->typ != RJ_STR)
        rj_typeerr_add(&te, 1, "blockhash", params->items[0], "string");
    if (param_present(params, 1) && params->items[1]->typ != RJ_BOOL)
        rj_typeerr_add(&te, 2, "verbose", params->items[1], "bool");
    if (rj_typeerr_fail(&te, ec, em)) return 0;
    int verbose = param_present(params, 1) ? params->items[1]->str[0] == '1' : 1;
    if (!lookup_block_param(params, 0, 1, &h, ec, em)){
        /* not in the active chain: a block reorged off still has its header */
        u8 disp[32], wire[32], hdr[80], cw[16]; unsigned ntx = 0; long sh;
        if (*ec != -5 || !parse_hash_param(params->items[0]->str, 1, disp, ec, em)) return 0;
        for (int i = 0; i < 32; i++) wire[i] = disp[31 - i];
        if (!stale_lookup(wire, hdr, &sh, cw, &ntx)) return 0;          /* the error still says -5 "Block not found" */
        *ec = 0; *em = NULL;
        if (!verbose){ char hx[161]; hex_of(hx, hdr, 80); *res = rj_str(hx); return 1; }
        *res = render_header(wire, hdr, sh, -1, stale_median_time_past(hdr), cw, ntx, NULL);
        return 1;
    }
    if (!verbose){
        u8 hdr[80];
        if (read_block_prefix(h, hdr, 80) != 1){ *ec = -1; *em = "Block not available"; return 0; }
        char hx[161]; hex_of(hx, hdr, 80); *res = rj_str(hx); return 1;
    }
    return header_json(h, tip, res, ec, em);
}
static int cmd_getblock(const rj_val* params, rj_val** res, long* ec, const char** em){
    long tip = refresh(); long h;
    if (!lookup_block_param(params, 0, 1, &h, ec, em)){
        /* a block reorged off is known (getblockheader answers for it) but its
         * body left with the archive truncation: Core's answer for a known
         * block whose data is gone. Core itself keeps stale bodies and would
         * return the block; this node does not (docs/FEATURE_GAPS.md). */
        u8 disp[32], wire[32];
        if (*ec == -5 && params->items[0]->typ == RJ_STR && parse_hash_param(params->items[0]->str, 1, disp, ec, em)){
            for (int i = 0; i < 32; i++) wire[i] = disp[31 - i];
            if (stale_lookup(wire, NULL, NULL, NULL, NULL)){ *ec = -1; *em = "Block not available (pruned data)"; return 0; }
            *ec = -5; *em = "Block not found";
        }
        return 0;
    }
    int verbosity = param_verbosity(params, 1, 1, ec, em);
    if (verbosity == -999) return 0;
    long len = read_block(h);
    if (len == -3){ *ec = -1; *em = "Block not available (pruned data)"; return 0; }
    if (len < 0){ *ec = -1; *em = "Block not found on disk"; return 0; }
    const u8* blk = CUR_BB; const u8* end = blk + len;
    if (verbosity <= 0){
        *res = rj_hex(blk, (size_t)len); return 1;   /* 2026-10-06: encoded in place */
    }
    rj_val* o;
    if (!header_json(h, tip, &o, ec, em)) return 0;
    u64 c; u64 ntx = read_varint(blk + 80, end, &c);
    const u8* p = blk + 80 + c;
    size_t stripped = 80 + c;
    rj_val* txs = rj_arr();
    rj_val* cb = NULL;
    /* per-tx fees for verbosity 2: prevout values from the block's undo file
     * (in block order, non-coinbase inputs). undo_n < 0 -> undo pruned/absent
     * (fee omitted, honest -- we keep only a recent-heights window). */
    enum { UNDO_CAP = 600000 };
    /* per thread, not static: getblock runs in the reader lane, several at
     * once (2026-10-05); allocated on a thread's first verbosity >= 2 call,
     * freed when the thread exits (bmc_thread.h, 2026-10-09) */
    static __thread u64* undo_vals; long undo_n = -1, undo_cur = 0;
    if (verbosity >= 2){
        if (!undo_vals) undo_vals = bmc_tls_keep(malloc(UNDO_CAP * sizeof *undo_vals), NULL);
        if (!undo_vals){ rj_free(txs); if (cb) rj_free(cb); rj_free(o); *ec = -7; *em = "out of memory"; return 0; }
        undo_n = undo_block_values(h, undo_vals, UNDO_CAP);
    }
    /* verbosity 3 additionally carries Core's per-input `prevout`
     * {generated, height, value, scriptPubKey}. Same undo file the fees above
     * come from -- undo_block_load reads the WHOLE record (value, height,
     * coinbase flag and the scriptPubKey) where undo_block_values keeps only
     * the value.
     *
     * This file's own header used to explain verbosity 3 behaving like 2 as
     * "no undo data => no prevout/fee". That was never the reason -- the fees
     * beside it have always come from undo_<h>.dat. RPX-2 corrected the
     * comment and wired getRAWtransaction's verbosity 2; this wires getblock's
     * verbosity 3, from the same loader. */
    static __thread undo_prevout_t* undo_pv; long undo_pn = -1;
    u8* undo_raw = NULL;
    if (verbosity >= 3){
        if (!undo_pv) undo_pv = bmc_tls_keep(malloc(UNDO_CAP * sizeof *undo_pv), NULL);
        if (undo_pv) undo_pn = undo_block_load(h, undo_pv, UNDO_CAP, &undo_raw);
    }
    for (u64 i = 0; i < ntx; i++){
        txw_t w;
        if (!tx_walk(p, end, &w)){ rj_free(txs); if (cb) rj_free(cb); rj_free(o); *ec = -1; *em = "Block decode failed"; return 0; }
        stripped += w.stripped;
        if (i == 0){
            cb = rj_obj();
            rj_obj_set(cb, "version", rj_numf("%u", w.version));
            rj_obj_set(cb, "locktime", rj_numf("%u", w.locktime));
            const u8* q = w.vin; u64 cc; read_varint(q, end, &cc); q += cc; q += 36;
            u64 sl = read_varint(q, end, &cc); q += cc;
            rj_obj_set(cb, "sequence", rj_numf("%u", rd32(q + sl)));
            char* hx = malloc(sl*2 + 1); if (hx){ hex_of(hx, q, sl); rj_obj_set(cb, "coinbase", rj_str(hx)); free(hx); }
            if (w.wit){
                const u8* wq = w.wit; u64 ni = read_varint(wq, end, &cc); wq += cc;
                if (ni >= 1){ u64 il = read_varint(wq, end, &cc); wq += cc; char* wh = malloc(il*2+1); if (wh){ hex_of(wh, wq, il); rj_obj_set(cb, "witness", rj_str(wh)); free(wh); } }
            }
        }
        if (verbosity == 1){
            u8 txid[32]; u8* scratch = malloc(w.len); char hx[65];
            if (scratch){ tx_txid(txid, p, w.len, scratch, w.len); free(scratch); } else memset(txid, 0, 32);
            hex_rev(hx, txid, 32); rj_arr_push(txs, rj_str(hx));
        } else {
            long long in_total = -1;
            if (i > 0 && undo_n >= 0 && undo_cur + (long)w.n_in <= undo_n){
                in_total = 0;
                for (u64 k = 0; k < w.n_in; k++) in_total += (long long)undo_vals[undo_cur + k];
            }
            /* the prevout slice for THIS transaction starts where the fee
             * accumulator is, since both walk the same undo file in the same
             * block order -- read it before undo_cur advances below. */
            const undo_prevout_t* pv = NULL; long pvn = 0;
            if (verbosity >= 3 && i > 0 && undo_pn >= 0 &&
                undo_cur + (long)w.n_in <= undo_pn){
                pv = undo_pv + undo_cur; pvn = (long)w.n_in;
            }
            if (i > 0 && undo_n >= 0) undo_cur += (long)w.n_in;   /* advance even if capped */
            rj_arr_push(txs, tx_to_json_pv(p, &w, in_total, pv, pvn));
        }
        p += w.len;
    }
    free(undo_raw);                      /* verbosity 3 prevout backing store */
    rj_obj_set(o, "strippedsize", rj_numf("%zu", stripped));
    rj_obj_set(o, "size", rj_numf("%ld", len));
    rj_obj_set(o, "weight", rj_numf("%zu", stripped * 3 + (size_t)len));
    /* coinbase_tx: Core v31.1 DOES emit this, and we used to build it and
     * throw it away.
     *
     * The 2026-09-03 audit removed it on the reasoning that "Core's
     * blockToJSON has no such member" and that an additive field is what a
     * strict field-set diff would flag. The reasoning was sound; the premise
     * was not checked. Bitcoin Core v31.1 run on regtest returns coinbase_tx
     * at verbosity 1, 2 and 3, with exactly these five members -- version,
     * locktime, sequence, coinbase, witness -- which is the object built
     * above, unchanged.
     *
     * It survived a year as a wrong assumption because the parity register
     * compared method NAMES and nothing compared response shape. The
     * differential that would have caught it in either direction is
     * validation/rpc_field_parity.py; see docs/PARITY_RPC_FIELDS.md. */
    if (cb) rj_obj_set(o, "coinbase_tx", cb);
    rj_obj_set(o, "tx", txs);
    *res = o;
    return 1;
}
static long headers_height(long tip){
    struct stat sb;
    if (stat("headers.dat", &sb) == 0 && sb.st_size >= 112){
        long n = (long)(sb.st_size / 112) - 1;
        if (n > tip) return n;
    }
    return tip;
}
/* Total bytes of blk*.dat.
 *
 * This read the whole directory and stat()ed every file, EVERY call: 5,763
 * stat syscalls on a 716 GB archive, inside getblockchaininfo, under the RPC
 * execution lock. It was most of that call's 5 ms, and with execution
 * serialised it was most of what 32 concurrent callers waited on.
 *
 * The archive is append-only: blk files are written in order and only the
 * NEWEST one grows -- once the writer rolls over to the next, the previous is
 * immutable. So the sum of everything but the newest is cached, and the steady
 * state costs two stats: the newest file, and a probe for the next one having
 * appeared.
 *
 * Two escapes back to the full scan, because "append-only" stops being true:
 * with pruning enabled files are DELETED, and a reindex can truncate. Pruning
 * takes the slow path always; everything else revalidates on a timer, so any
 * drift is bounded by SOD_REVALIDATE_S rather than lasting until restart. */
#define SOD_REVALIDATE_S 300
static long long sod_full_scan(void){
    long long total = 0;
    DIR* d = opendir("."); if (!d) return 0;
    struct dirent* e;
    while ((e = readdir(d))){
        if (strncmp(e->d_name, "blk", 3) == 0 && strstr(e->d_name, ".dat")){
            struct stat sb; if (stat(e->d_name, &sb) == 0) total += sb.st_size;
        }
    }
    closedir(d);
    return total;
}
static long long size_on_disk(void){
    static long long prefix = -1;      /* bytes in files [0, newest)          */
    static long  newest = -1;          /* index of the file still being written */
    static time_t last_full = 0;
    time_t now = time(NULL);
    int pruning = (g_prune_mib != 0 || ST_PRUNE_H(CUR_ST) > 0);

    if (pruning) return sod_full_scan();          /* files can vanish */
    if (prefix < 0 || now - last_full >= SOD_REVALIDATE_S){
        /* full scan, and re-derive which file is newest */
        long long total = sod_full_scan();
        long n = 0;
        for (;;){
            char nm[32]; struct stat sb;
            snprintf(nm, sizeof nm, "blk%05ld.dat", n);
            if (stat(nm, &sb) != 0) break;
            n++;
        }
        if (n == 0) return total;
        newest = n - 1;
        struct stat sb; char lastnm[32];
        snprintf(lastnm, sizeof lastnm, "blk%05ld.dat", newest);
        prefix = (stat(lastnm, &sb) == 0) ? total - sb.st_size : total;
        last_full = now;
        return total;
    }
    /* steady state: has the writer rolled over? then fold the old newest in */
    for (;;){
        char nm[32]; struct stat sb;
        snprintf(nm, sizeof nm, "blk%05ld.dat", newest + 1);
        if (stat(nm, &sb) != 0) break;
        char cur[32]; struct stat cs;
        snprintf(cur, sizeof cur, "blk%05ld.dat", newest);
        if (stat(cur, &cs) == 0) prefix += cs.st_size;
        newest++;
    }
    char nm[32]; struct stat sb;
    snprintf(nm, sizeof nm, "blk%05ld.dat", newest);
    if (stat(nm, &sb) != 0) return sod_full_scan();
    return prefix + sb.st_size;
}
/* -maxtipage, latched as Core's m_cached_is_ibd: once the node has left IBD
 * it does not go back (v31.1 UpdateIBDStatus). `tip_time` is the tip
 * header's nTime. */
static int ibd_at(u32 tip_time){
    return !(g_ibd_left && *g_ibd_left) && (time_t)tip_time < time(NULL) - g_maxtipage;
}
/* getblockchaininfo's "initialblockdownload", for the node-side RPCs that
 * Core refuses in IBD (importmempool, 2026-10-25). No tip yet counts as IBD. */
int rpc_chain_in_ibd(void){
    long tip = refresh();
    if (tip < 0) return 1;
    u8 hdr[80]; if (read_block_prefix(tip, hdr, 80) != 1) return 1;
    return ibd_at(rd32(hdr + 68));
}
static int cmd_getblockchaininfo(rj_val** res, long* ec, const char** em){
    long tip = refresh();
    if (tip < 0){ *ec = -28; *em = "Loading block index..."; return 0; }
    u8 hdr[80]; if (read_block_prefix(tip, hdr, 80) != 1){ *ec = -1; *em = "Block not available"; return 0; }
    u8 rec[48]; read_idx_rec(tip, rec);
    char hx[65];
    rj_val* o = rj_obj();
    rj_obj_set(o, "chain", rj_str(g_chain_name));
    rj_obj_set(o, "blocks", rj_numf("%ld", tip));
    long hh = headers_height(tip);
    rj_obj_set(o, "headers", rj_numf("%ld", hh));
    hex_rev(hx, rec, 32); rj_obj_set(o, "bestblockhash", rj_str(hx));
    u32 bits = rd32(hdr + 72);
    rj_obj_set(o, "bits", rj_strf("%08x", bits));
    target_hex(bits, hx); rj_obj_set(o, "target", rj_str(hx));
    rj_obj_set(o, "difficulty", rj_double(difficulty_of(bits)));
    u32 t = rd32(hdr + 68);
    rj_obj_set(o, "time", rj_numf("%u", t));
    rj_obj_set(o, "mediantime", rj_numf("%ld", median_time_past(tip)));
    double prog = hh >= 0 ? (double)(tip + 1) / (double)(hh + 1) : 1.0;
    if (prog > 1.0) prog = 1.0;
    rj_obj_set(o, "verificationprogress", rj_double(prog));
    rj_obj_set(o, "initialblockdownload", rj_bool(ibd_at(t)));
    u8 cw[16]; if (chainwork_at(tip, cw)){ chainwork_hex(cw, hx); rj_obj_set(o, "chainwork", rj_str(hx)); }
    rj_obj_set(o, "size_on_disk", rj_numf("%lld", size_on_disk()));
    int pruned = g_prune_mib != 0 || ST_PRUNE_H(CUR_ST) > 0;
    rj_obj_set(o, "pruned", rj_bool(pruned));
    if (pruned){
        rj_obj_set(o, "pruneheight", rj_numf("%d", ST_PRUNE_H(CUR_ST)));
        int automatic = g_prune_mib > 1;
        rj_obj_set(o, "automatic_pruning", rj_bool(automatic));
        if (automatic) rj_obj_set(o, "prune_target_size", rj_numf("%lld", (long long)g_prune_mib * 1024 * 1024));
    }
    rj_obj_set(o, "warnings", rj_arr());
    *res = o;
    return 1;
}

