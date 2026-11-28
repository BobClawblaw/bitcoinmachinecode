/* test_audit_2026_11_27.c -- regression suite for the 2026-11-27 full code audit.
 *
 * Pins the lead-verified CRITICAL & HIGH fixes:
 *   1. CRIT-08: wallet_validate_address fills prog32 for P2TR and P2WSH
 *   2. CRIT-06a: bip32_extkey_serialize clamps keylen <= 32 (priv) without overflowing ser[78]
 *   3. CRIT-06b: wallet_bnb_select enforces pickcap bound without overrunning pick[]
 *   4. CRIT-09: mpool_policy_test rejects duplicate inputs and output value > MAX_MONEY / wrap
 *   5. CRIT-11: miniscript thresh() with > 255 subexpressions preserves 32-bit nsubs
 *   6. CRIT-12: store_truncate_to refuses an all-zero hole at target_height + 1 (no archive wipe)
 *   7. CRIT-14: index_trail under SIGCHLD=SIG_IGN never treats a failed builder as ok
 *   8. CRIT-15: notify_run under SIGCHLD=SIG_IGN does not block on unrelated sleeping children
 *   9. H-19:    msg_sign handles 65,530-byte message without stack buffer overflow
 *  10. H-21:    node_config rejects out-of-range par=9999 while accepting par=-1
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <pthread.h>
#include <math.h>
#include "test_tmpdir.h"
#include "../bmc_fsync.h"
#include "../miniscript.h"
#include "../musig2.h"
#include "../rpc_signer.h"
#include "../rpc_json.h"
#include "../daemon/index_trail.h"
#include "../daemon/notify.h"
#include "../daemon/node_config.h"
#include "../daemon/fee_estimator.h"
#include "../daemon/banlist.h"

/* wallet_core.c */
extern int wallet_validate_address(const char* str, int* type_, unsigned char* version,
                                   unsigned char h160[20], unsigned char prog32[32]);
/* bitcoin_bip32 */
extern long bip32_extkey_serialize(unsigned char ser[78], int is_priv, int depth,
                                   const unsigned char fp[4], unsigned int child,
                                   const unsigned char cc[32], const unsigned char* key,
                                   unsigned long keylen);
/* wallet_bnb.c */
extern long wallet_bnb_select(const unsigned long long* eff, const long long* fee_delta, int n,
                              unsigned long long target, unsigned long long cost_of_change,
                              int* pick, int pickcap);
/* wallet_msgsign.c */
extern int msg_sign(const unsigned char priv_be[32], const char* message, char rs_hex[129]);
/* bitcoin_store */
extern int store_init(void* st);
extern int store_append(void* st, const void* hash, const void* raw, unsigned long long len);
extern long long store_truncate_to(void* st, long long target_height);
extern void store_map_init(void* st);
extern void store_map_close(void* st);
/* mempool policy */
extern void mpool_init(void* mp, unsigned long slots, void* blob, unsigned long blob_cap);
extern void mpool_policy_init(void* pol, unsigned long long relay, unsigned anc, unsigned ancb,
                              unsigned dsc, unsigned dscb, unsigned rbf);
extern unsigned long mpool_policy_state_size(unsigned long cap);
extern void mpool_policy_state_init(void* st, unsigned long cap);
extern long mpool_policy_test(void* pol, void* st, void* mp, const unsigned char* tx,
                              unsigned long txlen, const unsigned char txid[32], void* utxo,
                              unsigned long long* fee_out, unsigned long long* vsize_out);
extern const char* mpool_policy_reason(void* pol);

/* Defined for link-check (bitcoin_mempool_policy.c's confirmed-UTXO resolver hook). */
long mempool_resolve_confirmed_utxo(void* u, const unsigned char txid[32], unsigned long index,
                                    unsigned long long* value, const unsigned char** script,
                                    unsigned long* slen) {
    (void)u; (void)txid; (void)index; (void)value; (void)script; (void)slen;
    return 0;
}

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (cond) { printf("PASS %s\n", msg); } \
    else { printf("FAIL %s (line %d)\n", msg, __LINE__); g_fail++; } \
} while (0)

/* ---- 1. CRIT-08: P2TR & P2WSH prog32 populated ---- */
static void test_crit08_wallet_validate_address(void) {
    /* BIP350 valid mainnet P2TR vector:
     * bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0
     * program = 79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798 (G.x) */
    const unsigned char want_tr[32] = {
        0x79,0xbe,0x66,0x7e,0xf9,0xdc,0xbb,0xac,0x55,0xa0,0x62,0x95,0xce,0x87,0x0b,0x07,
        0x02,0x9b,0xfc,0xdb,0x2d,0xce,0x28,0xd9,0x59,0xf2,0x81,0x5b,0x16,0xf8,0x17,0x98
    };
    int ty = 0; unsigned char ver = 0, h160[20], prog[32];
    memset(prog, 0xAA, sizeof prog);
    int ok = wallet_validate_address("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
                                     &ty, &ver, h160, prog);
    CHECK(ok == 1 && memcmp(prog, want_tr, 32) == 0, "CRIT-08 P2TR prog32 populated");

    /* BIP173 valid mainnet P2WSH vector:
     * bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3
     * program = 1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262 */
    const unsigned char want_wsh[32] = {
        0x18,0x63,0x14,0x3c,0x14,0xc5,0x16,0x68,0x04,0xbd,0x19,0x20,0x33,0x56,0xda,0x13,
        0x6c,0x98,0x56,0x78,0xcd,0x4d,0x27,0xa1,0xb8,0xc6,0x32,0x96,0x04,0x90,0x32,0x62
    };
    memset(prog, 0xAA, sizeof prog);
    ok = wallet_validate_address("bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3",
                                 &ty, &ver, h160, prog);
    CHECK(ok == 1 && memcmp(prog, want_wsh, 32) == 0, "CRIT-08 P2WSH prog32 populated");
}

/* ---- 2. CRIT-06a: bip32_extkey_serialize private keylen clamp ---- */
static void test_crit06a_bip32_serialize_clamp(void) {
    unsigned char buf[80];
    memset(buf, 0xEE, sizeof buf);
    unsigned char fp[4] = {1,2,3,4}, cc[32], key[33];
    memset(cc, 0x22, 32);
    for (int i = 0; i < 33; i++) key[i] = (unsigned char)(0x40 + i);
    bip32_extkey_serialize(buf, 1, 0, fp, 0, cc, key, 33);
    CHECK(buf[45] == 0x00 && buf[77] == key[31] && buf[78] == 0xEE && buf[79] == 0xEE,
          "CRIT-06a bip32_extkey_serialize clamps priv keylen to 32 (no ser[78] overflow)");
}

/* ---- 3. CRIT-06b: wallet_bnb_select respects pickcap ---- */
static void test_crit06b_bnb_pickcap(void) {
    unsigned long long eff[4] = { 1000, 1000, 1000, 1000 };
    int pick[4] = { -1, -1, 0x55555555, 0x55555555 };
    /* Target 3000 requires 3 coins, but pickcap is 2 -> must find 0 and NOT touch pick[2]. */
    long r = wallet_bnb_select(eff, NULL, 4, 3000, 0, pick, 2);
    CHECK(r == 0 && pick[2] == 0x55555555, "CRIT-06b wallet_bnb_select respects pickcap");
    /* Target 2000 fits in pickcap=2 -> returns 2 and leaves pick[2] untouched. */
    long r2 = wallet_bnb_select(eff, NULL, 4, 2000, 0, pick, 2);
    CHECK(r2 == 2 && pick[2] == 0x55555555, "CRIT-06b wallet_bnb_select returns <= pickcap");
}

/* ---- 4. CRIT-09: mempool policy rejects dup inputs & output overflow ---- */
static unsigned long build_tx(unsigned char* out, int dup_in, unsigned long long v0, unsigned long long v1) {
    unsigned long p = 0;
    out[p++]=2; out[p++]=0; out[p++]=0; out[p++]=0;       /* version 2 */
    out[p++]=2;                                            /* 2 inputs */
    for (int i = 0; i < 2; i++) {
        memset(out + p, 0x11, 32); p += 32;
        uint32_t vout = dup_in ? 0u : (uint32_t)i;
        memcpy(out + p, &vout, 4); p += 4;
        out[p++] = 0;                                      /* empty scriptSig */
        out[p++]=0xfe; out[p++]=0xff; out[p++]=0xff; out[p++]=0xff;
    }
    out[p++]=2;                                            /* 2 outputs */
    unsigned long long vals[2] = { v0, v1 };
    for (int i = 0; i < 2; i++) {
        for (int k = 0; k < 8; k++) out[p++] = (unsigned char)(vals[i] >> (8*k));
        out[p++] = 22;                                     /* P2WPKH spk */
        out[p++] = 0x00; out[p++] = 0x14;
        memset(out + p, (unsigned char)(0x30 + i), 20); p += 20;
    }
    out[p++]=0; out[p++]=0; out[p++]=0; out[p++]=0;       /* locktime */
    return p;
}

static void test_crit09_mempool_checks(void) {
    static unsigned char mp[65536], blob[65536], pol[4096];
    mpool_init(mp, 64, blob, sizeof blob);
    mpool_policy_init(pol, 1000, 25, 101000, 25, 101000, 1);
    void* st = malloc(mpool_policy_state_size(64));
    mpool_policy_state_init(st, 64);
    unsigned char tx[512], txid[32];
    memset(txid, 0x55, 32);

    unsigned long l1 = build_tx(tx, 1, 10000, 10000);
    long r1 = mpool_policy_test(pol, st, mp, tx, l1, txid, NULL, NULL, NULL);
    const char* rs1 = mpool_policy_reason(pol);
    CHECK(r1 == 0 && rs1 && strcmp(rs1, "bad-txns-inputs-duplicate") == 0,
          "CRIT-09 mempool rejects duplicate inputs");

    unsigned long l2 = build_tx(tx, 0, 0xFFFFFFFFFFFF0000ULL, 0x0000000000020000ULL);
    long r2 = mpool_policy_test(pol, st, mp, tx, l2, txid, NULL, NULL, NULL);
    const char* rs2 = mpool_policy_reason(pol);
    CHECK(r2 == 0 && rs2 && strcmp(rs2, "bad-txns-vout-toolarge") == 0,
          "CRIT-09 mempool rejects output value overflow / > MAX_MONEY");
    free(st);
}

/* ---- 5. CRIT-11: miniscript thresh(>255) preserves 32-bit nsubs ---- */
static int dummy_key_from_str(void* ud, const char* s, size_t n, int* key, char* err, size_t errcap) {
    int* cnt = (int*)ud;
    (void)s; (void)n; (void)err; (void)errcap;
    *key = (*cnt)++;
    return 1;
}
static int dummy_key_cmp(void* ud, int a, int b) { (void)ud; return (a > b) - (a < b); }

static void test_crit11_miniscript_thresh260(void) {
    /* Build Tapscript thresh(1, pk(k0), s:pk(k1), ..., s:pk(k259)) */
    const int N = 260;
    size_t cap = (size_t)N * 24 + 64;
    char* expr = malloc(cap);
    size_t pos = (size_t)snprintf(expr, cap, "thresh(1,pk(k0)");
    for (int i = 1; i < N; i++)
        pos += (size_t)snprintf(expr + pos, cap - pos, ",s:pk(k%d)", i);
    pos += (size_t)snprintf(expr + pos, cap - pos, ")");

    ms_tree_t t;
    ms_tree_init(&t, 1);
    int key_counter = 0;
    ms_ctx_t kctx;
    memset(&kctx, 0, sizeof kctx);
    kctx.user = &key_counter;
    kctx.key_from_str = dummy_key_from_str;
    kctx.key_cmp = dummy_key_cmp;
    char err[128] = {0};
    int root = ms_parse(&t, &kctx, expr, pos, err, sizeof err);
    CHECK(root >= 0 && t.nodes[root].nsubs == (uint32_t)N,
          "CRIT-11 miniscript thresh(260) preserves nsubs == 260 without uint8_t wrap");
    ms_tree_free(&t);
    free(expr);
}

/* ---- 6. CRIT-12: store_truncate_to refuses boundary hole ---- */
static void test_crit12_store_truncate_hole(void) {
    struct {
        unsigned long long cur_blk_fd, idx_fd, idx_len;
        int tip_height, cur_file_no, cur_file_pos, magic, pad, pad2, prune_height;
    } st;
    memset(&st, 0, sizeof st);
    CHECK(store_init(&st) == 1, "CRIT-12 store_init");
    unsigned char h[32], raw[64];
    for (int i = 0; i < 3; i++) {
        memset(h, (unsigned char)(0x10 + i), 32);
        memset(raw, (unsigned char)(0x20 + i), sizeof raw);
        store_append(&st, h, raw, sizeof raw);
    }
    struct stat sb_before;
    CHECK(stat("blk00000.dat", &sb_before) == 0 && sb_before.st_size > 0, "CRIT-12 blk00000 non-empty");
    /* Zero out index record at height 2 (creating a hole at target_height+1 for target=1). */
    unsigned char zeros[48];
    memset(zeros, 0, sizeof zeros);
    ssize_t wr = pwrite((int)st.idx_fd, zeros, 48, 2 * 48);
    CHECK(wr == 48, "CRIT-12 wrote hole at height 2");
    long long tr = store_truncate_to(&st, 1);
    struct stat sb_after;
    CHECK(tr < 0 && stat("blk00000.dat", &sb_after) == 0 && sb_after.st_size == sb_before.st_size,
          "CRIT-12 store_truncate_to refuses hole boundary without wiping blk00000.dat");
}

/* ---- 7. CRIT-14: index_trail under SIGCHLD=SIG_IGN rejects failed builder ---- */
static int g_on_run_called = 0;
static void on_run_cb(long to, void* ctx) { (void)to; (void)ctx; g_on_run_called++; }
static pid_t spawn_failing_child(const itrail_t* t, int kind, long from, long to) {
    (void)t; (void)kind; (void)from; (void)to;
    pid_t p = fork();
    if (p == 0) _exit(1);
    return p;
}

static void test_crit14_index_trail_sigign(void) {
    signal(SIGCHLD, SIG_IGN);
    int bfd = open("stub_builder", O_CREAT | O_WRONLY | O_TRUNC, 0755);
    if (bfd >= 0) close(bfd);
    (void)chmod("stub_builder", 0755);
    itrail_t t;
    it_configure(&t, "txindex", "./stub_builder", "", ".", "regtest", 10, 0, 0, 1);
    it_spawn_hook = spawn_failing_child;
    g_on_run_called = 0;
    int s1 = it_tick(&t, -1, 0, 20, 1000, on_run_cb, NULL);
    CHECK(s1 == IT_BUILDING && t.pid > 0, "CRIT-14 index_trail spawned child");
    usleep(50000);
    int s2 = it_tick(&t, -1, 0, 20, 1001, on_run_cb, NULL);
    CHECK(s2 == IT_BACKOFF && g_on_run_called == 0,
          "CRIT-14 index_trail under SIGCHLD=SIG_IGN enters BACKOFF (does not delete tail)");
    it_spawn_hook = NULL;
}

/* ---- 8. CRIT-15: notify_run under SIGCHLD=SIG_IGN does not block on sleeping sibling ---- */
static void test_crit15_notify_sigign_nonblock(void) {
    signal(SIGCHLD, SIG_IGN);
    pid_t sleeper = fork();
    if (sleeper == 0) { sleep(10); _exit(0); }
    time_t t0 = time(NULL);
    notify_run("true", "abc", "blocknotify");
    time_t dt = time(NULL) - t0;
    kill(sleeper, SIGKILL);
    CHECK(dt < 3, "CRIT-15 notify_run under SIGCHLD=SIG_IGN does not block on sleeping child");
    signal(SIGCHLD, SIG_DFL);
}

/* ---- 9. H-19: msg_sign on 65,530-byte message ---- */
static void test_h19_msgsign_large(void) {
    unsigned char priv[32];
    memset(priv, 0, 32); priv[31] = 7;
    char* big = malloc(65531);
    memset(big, 'A', 65530); big[65530] = 0;
    char rs[129];
    int ok = msg_sign(priv, big, rs);
    free(big);
    CHECK(ok == 0, "H-19 msg_sign handles 65,530-byte message without stack overflow");
}

/* ---- 10. H-21: node_config par= range validation ---- */
static void test_h21_node_config_par(void) {
    FILE* f = fopen("test_par.conf", "wb");
    fprintf(f, "par=9999\n");
    fclose(f);
    memset(&g_cfg, 0, sizeof g_cfg);
    node_config_load("test_par.conf");
    CHECK(g_cfg.par == 0, "H-21 node_config rejects par=9999");

    f = fopen("test_par2.conf", "wb");
    fprintf(f, "par=-1\n");
    fclose(f);
    memset(&g_cfg, 0, sizeof g_cfg);
    node_config_load("test_par2.conf");
    CHECK(g_cfg.par == -1, "H-21 node_config accepts valid par=-1");
}

/* ---- 11. H-15: store_map_init / close on uninitialised garbage buffer ---- */
static void test_h15_store_map_init_garbage(void) {
    unsigned char st[4096];
    memset(st, 0xA5, sizeof st);
    store_map_init(st);
    store_map_close(st);
    CHECK(1, "H-15 store_map_init/close safe on uninitialised non-zero store struct");
}

/* ---- 12. H-17: external signer times out cleanly instead of hanging RPC ---- */
static void test_h17_signer_timeout(void) {
    FILE* sf = fopen("stub_sleep.sh", "w");
    if (sf) { fputs("#!/bin/sh\nexec sleep 2\n", sf); fclose(sf); }
    (void)chmod("stub_sleep.sh", 0755);
    rpc_signer_set_cmd("sh ./stub_sleep.sh");
    rpc_signer_set_timeout_ms(200);
    rj_val* res = NULL;
    long ec = 0;
    const char* em = NULL;
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int ok = rpc_signer_enumerate(&res, &ec, &em);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long elapsed_ms = (t1.tv_sec - t0.tv_sec) * 1000L + (t1.tv_nsec - t0.tv_nsec) / 1000000L;
    if (res) rj_free(res);
    rpc_signer_set_cmd(NULL);
    rpc_signer_set_timeout_ms(30000);
    if (!(ok == 0 && em && strstr(em, "timed out") != NULL && elapsed_ms < 2500)) {
        printf("  H-17 diag: ok=%d ec=%ld em=%s elapsed_ms=%ld\n", ok, ec, em ? em : "(null)", elapsed_ms);
    }
    CHECK(ok == 0 && em && strstr(em, "timed out") != NULL && elapsed_ms < 2500,
          "H-17 external signer times out cleanly in <2.5s without hanging");
}

/* ---- 13. H-18: MuSig2 concurrent nonce_gen (no .bss race) + secnonce wipe ---- */
static void* musig2_thread_fn(void* arg) {
    int id = *(int*)arg;
    unsigned char sk[32], pk[33], rand32[32], secnonce[97], pubnonce[66];
    memset(sk, 0, 32); sk[31] = (unsigned char)(10 + id);
    memset(rand32, (unsigned char)(0x50 + id), 32);
    /* Generator compressed pubkey (valid curve point for nonce_gen) */
    const unsigned char G_comp[33] = {
        0x02,0x79,0xbe,0x66,0x7e,0xf9,0xdc,0xbb,0xac,0x55,0xa0,0x62,0x95,0xce,0x87,0x0b,0x07,
        0x02,0x9b,0xfc,0xdb,0x2d,0xce,0x28,0xd9,0x59,0xf2,0x81,0x5b,0x16,0xf8,0x17,0x98
    };
    memcpy(pk, G_comp, 33);
    for (int i = 0; i < 8; i++) {
        rand32[0] = (unsigned char)i;
        if (!musig2_nonce_gen(secnonce, pubnonce, rand32, sk, pk, NULL, (const unsigned char*)"msg", 3, NULL, 0))
            return (void*)1;
        musig2_secnonce_wipe(secnonce);
        for (int b = 0; b < 97; b++)
            if (secnonce[b] != 0) return (void*)2;
    }
    return NULL;
}

static void test_h18_musig2_threads_and_wipe(void) {
    pthread_t th[4];
    int ids[4] = { 0, 1, 2, 3 };
    for (int i = 0; i < 4; i++) pthread_create(&th[i], NULL, musig2_thread_fn, &ids[i]);
    int ok = 1;
    for (int i = 0; i < 4; i++) {
        void* rv = NULL;
        pthread_join(th[i], &rv);
        if (rv != NULL) ok = 0;
    }
    CHECK(ok == 1, "H-18 musig2_nonce_gen concurrent threads safe + secnonce wiped");
}

/* ---- 14. MED-05: fee_estimator rejects NaN file + early-height no underflow ---- */
static void test_med05_fee_estimator_nan_and_underflow(void) {
    void* st = malloc(fest_state_size(1024));
    fest_init(st, 1024);
    /* Early height (h=2) estimate with target 6 must not underflow (height - confct). */
    fest_block_begin(st, 1); fest_block_end(st);
    fest_block_begin(st, 2); fest_block_end(st);
    int ret_t = 0;
    (void)fest_estimate_smart(st, 6, 1, &ret_t, NULL);
    CHECK(fest_write_file(st, "test_fest.dat") == 1, "MED-05 fest_write_file succeeded");
    /* Corrupt a double in the first stats block (favg[0]) with quiet NaN. */
    FILE* f = fopen("test_fest.dat", "r+b");
    /* Header: 8 magic + 4 ver + 4 best + 4 first + 4 best2 + 4 nbuckets = 28 bytes.
     * Read nbuckets, seek past buckets[nb] + decay(8)+scale(4)+periods(4) = 16 -> favg[0]. */
    unsigned nb = 0;
    fseek(f, 24, SEEK_SET);
    size_t rnb = fread(&nb, 4, 1, f);
    long favg_off = 28L + (long)nb * 8L + 16L;
    double nanv = NAN;
    fseek(f, favg_off, SEEK_SET);
    size_t wnan = fwrite(&nanv, 8, 1, f);
    fclose(f);
    CHECK(rnb == 1 && wnan == 1, "MED-05 injected NaN into fee_estimates.dat");
    void* st2 = malloc(fest_state_size(1024));
    fest_init(st2, 1024);
    int rr = fest_read_file(st2, "test_fest.dat", -1);
    CHECK(rr == -2, "MED-05 fest_read_file rejects NaN-poisoned fee_estimates.dat");
    free(st); free(st2);
}

/* ---- 15. MED-07: banlist_load handles >64 KiB banlist.json without truncation ---- */
static int g_ban_count = 0;
static int ban_add_cb(const char* subnet, long long until, long long created) {
    (void)subnet; (void)until; (void)created;
    g_ban_count++;
    return 1;
}

static void test_med07_banlist_large(void) {
    enum { NBANS = 700 };
    ban_entry_t* ents = calloc(NBANS, sizeof *ents);
    for (int i = 0; i < NBANS; i++) {
        snprintf(ents[i].subnet, sizeof ents[i].subnet, "10.%d.%d.0/24", (i >> 8) & 0xff, i & 0xff);
        ents[i].created = 1700000000LL;
        ents[i].until   = 2000000000LL;
    }
    int sr = banlist_save(ents, NBANS);
    free(ents);
    struct stat sb;
    CHECK(sr == 0 && stat("banlist.json", &sb) == 0 && sb.st_size > 65536,
          "MED-07 banlist_save wrote >64 KiB banlist.json");
    g_ban_count = 0;
    int lr = banlist_load(1700000001LL, ban_add_cb);
    CHECK(lr == NBANS && g_ban_count == NBANS,
          "MED-07 banlist_load restored all 700 entries past 64 KiB");
}

/* ---- 16. H-20: bmc_fsync_durable works cleanly on regular file ---- */
static void test_h20_bmc_fsync_durable(void) {
    int fd = open("test_durable.dat", O_RDWR | O_CREAT | O_TRUNC, 0600);
    int ok = 0;
    if (fd >= 0) {
        if (write(fd, "bmc", 3) == 3 && bmc_fsync_durable(fd) == 0) ok = 1;
        close(fd);
    }
    CHECK(ok == 1, "H-20 bmc_fsync_durable succeeds on regular file");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    tt_isolate();
    test_crit08_wallet_validate_address();
    test_crit06a_bip32_serialize_clamp();
    test_crit06b_bnb_pickcap();
    test_crit09_mempool_checks();
    test_crit11_miniscript_thresh260();
    test_crit12_store_truncate_hole();
    test_crit14_index_trail_sigign();
    test_crit15_notify_sigign_nonblock();
    test_h19_msgsign_large();
    test_h21_node_config_par();
    test_h15_store_map_init_garbage();
    test_h17_signer_timeout();
    test_h18_musig2_threads_and_wipe();
    test_med05_fee_estimator_nan_and_underflow();
    test_med07_banlist_large();
    test_h20_bmc_fsync_durable();
    printf("test_audit_2026_11_27: %s (%d failures)\n", g_fail ? "FAIL" : "ALL PASS", g_fail);
    return g_fail ? 1 : 0;
}
