/* fuzz/fuzz_cluster_mempool.c -- Coverage-guided ASan+UBSan stateful DAG
 * invariant fuzzer for bmc's Core v31.1 cluster mempool linearizer
 * (`asm/mempool_cluster.c`).
 *
 * Constructs arbitrary acyclic dependency graphs (1..32 transactions, arbitrary
 * fees & weights including 0-fee ephemeral/parent txs, CPFP chains, diamonds)
 * and enforces strict mathematical invariants after every single run:
 *   1. Every linearization is strictly topologically valid (parents before children)
 *   2. Chunking conserves exact total cluster fee and weight
 *   3. Chunks are strictly non-increasing in feerate
 *   4. Post-linearization NEVER degrades ancestor-score feerate diagram
 *   5. Optimal Dinkelbach linearization ALWAYS dominates both ancestor-score and post-lin
 */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "mempool_cluster.h"

static void compute_closure(mpc_cluster* cl) {
    /* Transitive closure of ancestors/descendants from direct edges (DAG: i < j) */
    for (int i = 0; i < cl->n; i++) {
        cl->m[i].ancestors |= (1ULL << i);
        cl->m[i].descendants |= (1ULL << i);
    }
    for (int i = 0; i < cl->n; i++) {
        for (int j = i + 1; j < cl->n; j++) {
            if (cl->m[j].ancestors & (1ULL << i)) {
                cl->m[j].ancestors |= cl->m[i].ancestors;
            }
        }
    }
    for (int i = cl->n - 1; i >= 0; i--) {
        for (int j = i + 1; j < cl->n; j++) {
            if (cl->m[j].ancestors & (1ULL << i)) {
                cl->m[i].descendants |= cl->m[j].descendants;
            }
        }
    }
}

static void check_chunking(const mpc_cluster* cl, const int* lin, uint64_t tot_fee, uint64_t tot_wt) {
    if (!mpc_is_topological(cl, lin)) {
        fprintf(stderr, "CLUSTER INVARIANT VIOLATION: non-topological linearization!\n");
        abort();
    }
    mpc_chunking ch;
    memset(&ch, 0, sizeof(ch));
    if (mpc_chunk_linearization(cl, lin, &ch) != 0) {
        fprintf(stderr, "CLUSTER INVARIANT VIOLATION: mpc_chunk_linearization failed!\n");
        abort();
    }
    uint64_t seen = 0, sf = 0, sw = 0;
    for (int i = 0; i < ch.n; i++) {
        if (ch.c[i].members == 0 || (seen & ch.c[i].members) != 0) abort();
        seen |= ch.c[i].members;
        sf += ch.c[i].fee;
        sw += ch.c[i].weight;
        if (i > 0) {
            /* Chunks must have non-increasing feerate */
            if (mpc_feerate_cmp(ch.c[i - 1].fee, ch.c[i - 1].weight,
                                ch.c[i].fee, ch.c[i].weight) < 0) {
                fprintf(stderr, "CLUSTER INVARIANT VIOLATION: increasing chunk feerate!\n");
                abort();
            }
        }
    }
    uint64_t all_mask = (cl->n == 64) ? ~0ULL : ((1ULL << cl->n) - 1ULL);
    if (seen != all_mask || sf != tot_fee || sw != tot_wt) {
        fprintf(stderr, "CLUSTER INVARIANT VIOLATION: fee/weight/member conservation failed!\n");
        abort();
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 6) return 0;

    int n = (data[0] % 24) + 1; /* 1..24 members (fast enough for Dinkelbach optimal at high exec/s) */
    size_t off = 1;

    mpc_cluster cl;
    memset(&cl, 0, sizeof(cl));
    cl.n = n;

    uint64_t tot_fee = 0, tot_wt = 0;
    for (int i = 0; i < n; i++) {
        uint32_t fraw = 0;
        uint16_t wraw = 100;
        if (off + 4 <= size) { memcpy(&fraw, data + off, 4); off += 4; }
        if (off + 2 <= size) { memcpy(&wraw, data + off, 2); off += 2; }
        /* Keep fees bounded so sums never overflow uint64 while exercising 0-fee & high-fee */
        uint64_t fee = (uint64_t)(fraw % 100000000U);
        uint64_t wt  = (uint64_t)(wraw % 40000U) + 60ULL;
        cl.m[i].fee = fee;
        cl.m[i].weight = wt;
        cl.m[i].ancestors = (1ULL << i);
        cl.m[i].descendants = (1ULL << i);
        cl.txid[i][0] = (unsigned char)i;
        tot_fee += fee;
        tot_wt += wt;
    }

    /* Wire random forward edges i -> j (strictly i < j => guaranteed DAG) */
    for (int j = 1; j < n && off < size; j++) {
        uint8_t eb = data[off++];
        for (int b = 0; b < 8 && b < j; b++) {
            if (eb & (1u << b)) {
                int parent = (j - 1 - b);
                cl.m[j].ancestors |= (1ULL << parent);
            }
        }
    }
    compute_closure(&cl);

    int lin_anc[MPC_MAX_CLUSTER], lin_post[MPC_MAX_CLUSTER], lin_opt[MPC_MAX_CLUSTER];
    if (mpc_linearize_ancestor_score(&cl, lin_anc) != 0) abort();
    check_chunking(&cl, lin_anc, tot_fee, tot_wt);

    memcpy(lin_post, lin_anc, sizeof(lin_post));
    if (mpc_post_linearize(&cl, lin_post) != 0) abort();
    check_chunking(&cl, lin_post, tot_fee, tot_wt);

    if (!mpc_diagram_at_least_as_good(&cl, lin_post, lin_anc)) {
        fprintf(stderr, "CLUSTER INVARIANT VIOLATION: post_linearize degraded diagram!\n");
        abort();
    }

    if (mpc_linearize_optimal(&cl, lin_opt) != 0) abort();
    check_chunking(&cl, lin_opt, tot_fee, tot_wt);

    if (!mpc_diagram_at_least_as_good(&cl, lin_opt, lin_anc) ||
        !mpc_diagram_at_least_as_good(&cl, lin_opt, lin_post)) {
        fprintf(stderr, "CLUSTER INVARIANT VIOLATION: optimal linearization did not dominate!\n");
        abort();
    }
    return 0;
}
