/* P-COINSEL-BNB: bounded model check of Branch-and-Bound coin selection in
 * asm/wallet_bnb.c (wallet_bnb_select).
 *
 * Claims, for every UTXO set of size n <= 4 with values in [1, MAX_MONEY],
 * target in [1, MAX_MONEY], cost_of_change in [0, MAX_MONEY], pickcap in [0, 4]:
 *   - Memory safety (including pickcap == 0) and zero signed/unsigned overflow.
 *   - Unsorted (non-descending) input is always rejected with -1.
 *   - On descending input with pickcap >= 1:
 *       * returns 0 or 1 <= k <= min(n, pickcap);
 *       * picked indices are strictly increasing (0 <= pick[0] < ... < n, hence
 *         pairwise distinct);
 *       * exact changeless window: sum(eff[pick[0..k-1]]) is in
 *         [target, target + cost_of_change];
 *       * exact soundness & completeness (when pickcap >= n): returns k > 0
 *         IF AND ONLY IF some non-empty subset of eff[0..n-1] has sum in
 *         [target, target + cost_of_change]. */
#include <stdlib.h>
#include "nd.h"
#include SRC

#define BNB_MAX_MONEY 2100000000000000ULL

int main(void){
    int which = nondet_int();
    ASSUME(which == 0 || which == 1);

    int n = nondet_int();
    ASSUME(n >= 0 && n <= 4);
    int pickcap = nondet_int();
    ASSUME(pickcap >= 0 && pickcap <= 4);

    u64c eff[4];
    long long fd[4];
    for (int i = 0; i < 4; i++){
        eff[i] = nondet_ull();
        ASSUME(eff[i] >= 1 && eff[i] <= BNB_MAX_MONEY);
        fd[i] = nondet_long();
        ASSUME(fd[i] >= -1000000LL && fd[i] <= 1000000LL);
    }
    u64c target = nondet_ull();
    ASSUME(target >= 1 && target <= BNB_MAX_MONEY);
    u64c cost = nondet_ull();
    ASSUME(cost <= BNB_MAX_MONEY);

    int* pick = (int*)malloc((size_t)(pickcap ? pickcap : 1) * sizeof(int));
    ASSUME(pick != NULL);
    if (pickcap == 0) pick[0] = 0x5a5a5a5a;

    int use_fd = nondet_int();
    ASSUME(use_fd == 0 || use_fd == 1);

    if (which == 0){
        for (int i = 1; i < n; i++) ASSUME(eff[i] <= eff[i - 1]);
        long k = wallet_bnb_select(eff, use_fd ? fd : NULL, n, target, cost, pick, pickcap);
        if (pickcap == 0){
            CHECK(k == -1 && pick[0] == 0x5a5a5a5a, "BnB rejects pickcap==0 without writing pick");
        } else {
            CHECK(k >= 0 && k <= pickcap && k <= n, "BnB return count in [0, min(n, pickcap)]");
            if (k > 0){
                u64c sum = 0;
                for (long i = 0; i < k; i++){
                    CHECK(pick[i] >= 0 && pick[i] < n, "BnB pick index in bounds");
                    if (i > 0) CHECK(pick[i] > pick[i - 1], "BnB picks strictly increasing (distinct)");
                    sum += eff[pick[i]];
                }
                CHECK(sum >= target && sum <= target + cost, "BnB exact changeless window [target, target+cost]");
            }
            if (pickcap >= n){
                int exists = 0;
                for (int mask = 1; mask < (1 << n); mask++){
                    u64c s = 0;
                    for (int b = 0; b < n; b++) if (mask & (1 << b)) s += eff[b];
                    if (s >= target && s <= target + cost) exists = 1;
                }
                CHECK((k > 0) == exists, "BnB exact subset-sum completeness & soundness");
            }
        }
        COVER(k >= 2, "BnB found multi-coin changeless solution");
        COVER(k == 0 && n >= 2 && pickcap >= n, "BnB returned 0 when no subset in window");
    } else {
        ASSUME(n >= 2 && pickcap >= 1);
        int bad_idx = nondet_int();
        ASSUME(bad_idx >= 1 && bad_idx < n);
        ASSUME(eff[bad_idx] > eff[bad_idx - 1]);
        long k = wallet_bnb_select(eff, NULL, n, target, cost, pick, pickcap);
        CHECK(k == -1, "BnB rejects unsorted effective values");
        COVER(k == -1, "BnB rejected unsorted input");
    }

    free(pick);
    return 0;
}
