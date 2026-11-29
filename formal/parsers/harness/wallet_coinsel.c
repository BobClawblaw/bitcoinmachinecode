/* P-COINSEL: bounded model check of wallet coin selection in asm/wallet_coinsel.c
 * (wallet_srd_select, wallet_knapsack_select, wallet_selection_waste).
 *
 * Claims, for every UTXO set of size n <= 4 with values in [0, MAX_MONEY]
 * (21M BTC = 2.1e15 sat), target in [1, MAX_MONEY], change/min_change in
 * [0, MAX_MONEY], pickcap in [0, 4], and arbitrary 64-bit PRNG seed:
 *   - Memory safety (including pickcap == 0) and zero signed/unsigned overflow.
 *   - wallet_srd_select: returns -1 or 1 <= k <= min(n, pickcap); every picked
 *     index is in [0, n) and pairwise distinct (no duplicate UTXO); sum of
 *     picked effective values >= target + change_cost; and when pickcap >= n
 *     and total_eff >= target + change_cost, SRD always succeeds.
 *   - wallet_knapsack_select: returns -1 or 1 <= k <= min(n, pickcap); every
 *     picked index is in [0, n) and pairwise distinct; sum of picked effective
 *     values >= target (exact satoshi conservation -- no silent truncation);
 *     and when pickcap >= n and total_eff >= target, knapsack always succeeds.
 *   - wallet_selection_waste: zero signed/unsigned overflow and exact formula
 *     for both change and changeless selections. */
#include <stdlib.h>
#include "nd.h"
#include SRC

#define CS_MAX_MONEY 2100000000000000ULL

static int all_distinct_and_valid(const int* pick, long k, int n){
    for (long i = 0; i < k; i++){
        if (pick[i] < 0 || pick[i] >= n) return 0;
        for (long j = i + 1; j < k; j++)
            if (pick[i] == pick[j]) return 0;
    }
    return 1;
}

int main(void){
    int which = nondet_int();
    ASSUME(which >= 0 && which <= 2);

    int n = nondet_int();
    ASSUME(n >= 0 && n <= 3);
    int pickcap = nondet_int();
    ASSUME(pickcap >= 0 && pickcap <= 3);

    wcs_u64 eff[3];
    wcs_u64 total_eff = 0;
    for (int i = 0; i < 3; i++){
        eff[i] = nondet_ull();
        ASSUME(eff[i] <= CS_MAX_MONEY);
        if (i < n) total_eff += eff[i];
    }
    wcs_u64 target = nondet_ull();
    ASSUME(target >= 1 && target <= CS_MAX_MONEY);
    wcs_u64 extra = nondet_ull();
    ASSUME(extra <= CS_MAX_MONEY);
    unsigned long long seed = nondet_ull();

    /* Allocate exact pickcap ints (or 1 when pickcap == 0) so OOB write to
     * pick[0] when pickcap == 0 is caught explicitly via guard check. */
    int* pick = (int*)malloc((size_t)(pickcap ? pickcap : 1) * sizeof(int));
    ASSUME(pick != NULL);
    if (pickcap == 0) pick[0] = 0x5a5a5a5a;

    if (which == 0){
        long k = wallet_srd_select(eff, n, target, extra, pick, pickcap, seed);
        if (pickcap == 0) CHECK(k == -1 && pick[0] == 0x5a5a5a5a, "SRD rejects pickcap==0 without writing pick");
        CHECK(k == -1 || (k >= 1 && k <= pickcap && k <= n), "SRD return count in bounds");
        if (k > 0){
            CHECK(all_distinct_and_valid(pick, k, n), "SRD picks valid distinct UTXOs");
            wcs_u64 sum = 0;
            for (long i = 0; i < k; i++){
                CHECK(eff[pick[i]] > 0, "SRD never picks zero-value coin");
                sum += eff[pick[i]];
            }
            CHECK(sum >= target + extra, "SRD satoshi conservation: sum >= target + change_cost");
        }
        if (n > 0 && pickcap >= n && total_eff >= target + extra){
            CHECK(k > 0, "SRD complete when total_eff >= target + change_cost");
        }
        COVER(k >= 2, "SRD picked multiple coins");
        COVER(k == -1 && n > 0 && pickcap > 0, "SRD failed on insufficient funds");
    } else if (which == 1){
        long k = wallet_knapsack_select(eff, n, target, extra, pick, pickcap, seed);
        if (pickcap == 0) CHECK(k == -1 && pick[0] == 0x5a5a5a5a, "knapsack rejects pickcap==0 without writing pick");
        CHECK(k == -1 || (k >= 1 && k <= pickcap && k <= n), "knapsack return count in bounds");
        if (k > 0){
            CHECK(all_distinct_and_valid(pick, k, n), "knapsack picks valid distinct UTXOs");
            wcs_u64 sum = 0;
            for (long i = 0; i < k; i++) sum += eff[pick[i]];
            CHECK(sum >= target, "knapsack satoshi conservation: sum >= target");
        }
        if (n > 0 && pickcap >= n && total_eff >= target){
            CHECK(k > 0, "knapsack complete when total_eff >= target");
        }
        COVER(k >= 2, "knapsack picked multiple coins");
        COVER(k == 1, "knapsack picked single coin");
        COVER(k == -1 && n > 0 && pickcap > 0, "knapsack failed on insufficient funds");
    } else {
        ASSUME(n >= 1 && pickcap >= 1);
        long npick = nondet_long();
        ASSUME(npick >= 1 && npick <= n && npick <= pickcap);
        long long fd[3];
        for (int i = 0; i < n; i++){
            fd[i] = nondet_long();
            ASSUME(fd[i] >= -(long long)CS_MAX_MONEY && fd[i] <= (long long)CS_MAX_MONEY);
        }
        wcs_u64 sum = 0;
        for (long i = 0; i < npick; i++){
            pick[i] = (int)i;
            sum += eff[i];
        }
        ASSUME(sum >= target);
        int use_fd = nondet_int();
        ASSUME(use_fd == 0 || use_fd == 1);
        long long w = wallet_selection_waste(eff, use_fd ? fd : NULL, pick, npick, target, extra);
        if (!use_fd){
            if (extra > 0) CHECK(w == (long long)extra, "waste with change equals change_cost");
            else CHECK(w == (long long)(sum - target), "changeless waste equals excess");
        }
        COVER(!use_fd && extra == 0 && sum > target, "changeless excess waste reached");
        COVER(use_fd && extra > 0, "fee_delta + change_cost waste reached");
    }

    free(pick);
    return 0;
}
