/* fuzz/fuzz_wallet_coinsel.c -- Coverage-guided ASan+UBSan invariant fuzzer for
 * bmc's wallet coin selection algorithms (`wallet_bnb.c` + `wallet_coinsel.c`):
 *   - Branch-and-Bound (`wallet_bnb_select`)
 *   - Single Random Draw (`wallet_srd_select`)
 *   - Knapsack (`wallet_knapsack_select`)
 *   - Selection Waste (`wallet_selection_waste`)
 *
 * Enforces exact satoshi accounting, zero int64/uint64 overflow, valid unique
 * pick indices, and target satisfaction across adversarial UTXO distributions.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "wallet_coinsel.h"

extern long wallet_bnb_select(const unsigned long long* eff, const long long* fee_delta, int n,
                              unsigned long long target, unsigned long long cost_of_change,
                              int* pick, int pickcap);

static void verify_selection(const wcs_u64* eff, int n, wcs_u64 target,
                             const int* pick, long npick, const char* algo) {
    /* BnB returns 0 on no-solution; SRD and Knapsack return -1 on insufficient funds. */
    if (npick == -1 || npick == 0) return;
    if (npick < -1 || npick > n) {
        fprintf(stderr, "COINSEL INVARIANT FAIL (%s): bad npick=%ld n=%d\n", algo, npick, n);
        abort();
    }
    unsigned char seen[256] = {0};
    unsigned __int128 sum = 0;
    for (long i = 0; i < npick; i++) {
        int idx = pick[i];
        if (idx < 0 || idx >= n || seen[idx]) {
            fprintf(stderr, "COINSEL INVARIANT FAIL (%s): bad/dup idx=%d\n", algo, idx);
            abort();
        }
        seen[idx] = 1;
        sum += eff[idx];
    }
    if (sum < (unsigned __int128)target) {
        fprintf(stderr, "COINSEL INVARIANT FAIL (%s): selected sum < target!\n", algo);
        abort();
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 25) return 0;

    uint64_t target = 0, change_cost = 0, seed = 0;
    memcpy(&target, data + 0, 8);
    memcpy(&change_cost, data + 8, 8);
    memcpy(&seed, data + 16, 8);
    /* Bound values to realistic Bitcoin MAX_MONEY range (21M BTC = 2.1e15 sats) */
    target = (target % 2100000000000000ULL) + 546ULL;
    change_cost = (change_cost % 1000000ULL);

    int n = (data[24] % 128) + 1;
    size_t off = 25;
    wcs_u64 eff[128];
    long long fdelta[128];
    for (int i = 0; i < n; i++) {
        uint64_t v = 0;
        int16_t fd = 0;
        if (off + 8 <= size) { memcpy(&v, data + off, 8); off += 8; }
        else if (off + 4 <= size) { uint32_t v32 = 0; memcpy(&v32, data + off, 4); v = v32; off += 4; }
        else { v = (uint64_t)(i + 1) * 10000ULL; }
        if (off + 2 <= size) { memcpy(&fd, data + off, 2); off += 2; }
        eff[i] = (v % 210000000000000ULL) + 1ULL;
        fdelta[i] = (long long)fd * 10LL;
    }

    int pick[128];
    long nb = wallet_bnb_select(eff, fdelta, n, target, change_cost, pick, 128);
    verify_selection(eff, n, target, pick, nb, "BnB");
    if (nb > 0) {
        (void)wallet_selection_waste(eff, fdelta, pick, nb, target, 0);
    }

    long ns = wallet_srd_select(eff, n, target, change_cost, pick, 128, seed);
    verify_selection(eff, n, target, pick, ns, "SRD");
    if (ns > 0) {
        (void)wallet_selection_waste(eff, fdelta, pick, ns, target, change_cost);
    }

    long nk = wallet_knapsack_select(eff, n, target, change_cost, pick, 128, seed ^ 0x5A5AULL);
    verify_selection(eff, n, target, pick, nk, "Knapsack");
    if (nk > 0) {
        (void)wallet_selection_waste(eff, fdelta, pick, nk, target, change_cost);
    }
    return 0;
}
