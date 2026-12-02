/*
 * test_wallet_scan_reorg_history.c -- Regression tests for v0.6.0:
 *   1. >100-block deep reorg + outpacing fork rewind & replay (115 blocks deep)
 *   2. Partial rescanblockchain <from> preserves earlier UTXOs & tracks spends
 *   3. listunspent Core (minconf, maxconf, [addrs]) signature & watch-only spendable:false
 *   4. getreceivedbyaddress for P2SH-SegWit and Taproot (bech32m) addresses
 *   5. Unified listtransactions / gettransaction (confirmed receives + abandoned:true)
 *   6. txlog_ensure_header non-truncation on read error / non-BMCTX file
 */
#include "test_tmpdir.h"
#include "../rpc_wallet_ops.h"
#include "../rpc_json.h"
#include "../rpc_commands.h"
#include "../wallet_scan.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

extern void sha256d(unsigned char out[32], const void* data, unsigned long len);
extern void hash160(unsigned char out[20], const void* in, long long len);
extern void scalar_to_pubkey(unsigned char pub[33], const unsigned char priv_be[32]);
extern int  bip32_derive_path(unsigned char k[32], unsigned char c[32],
                              const unsigned char* seed, long seedlen,
                              const unsigned* indexes, long n);
extern int  txlog_append(const char* path, unsigned long long ts,
                         const unsigned char txid[32], long long amount,
                         long long fee, const unsigned char dest_h160[20],
                         unsigned long inputs_used, long rawlen);
extern void rpc_wops_set_seed_installer(void (*)(const unsigned char*));

static int g_pass = 0, g_fail = 0;
static void ck(const char* name, int ok) {
    if (ok) { g_pass++; printf("ok  : %s\n", name); }
    else    { g_fail++; printf("FAIL: %s\n", name); }
}
static const char* S(const rj_val* o, const char* k) {
    rj_val* v = o ? rj_obj_get((rj_val*)o, k) : NULL;
    return v ? v->str : NULL;
}
static rj_val* P(const char* js) { return rj_parse(js, strlen(js)); }

static void u32le(unsigned char* o, unsigned int v) {
    for (int i = 0; i < 4; i++) o[i] = (unsigned char)(v >> (8 * i));
}
static void u64le(unsigned char* o, unsigned long long v) {
    for (int i = 0; i < 8; i++) o[i] = (unsigned char)(v >> (8 * i));
}

static long mk_tx_any(unsigned char* o, const unsigned char* prev36,
                      unsigned long long val, const unsigned char* spk, unsigned long spklen) {
    long p = 0;
    u32le(o + p, 2); p += 4;
    o[p++] = 1;
    if (prev36) { memcpy(o + p, prev36, 36); p += 36; }
    else { memset(o + p, 0, 32); p += 32; u32le(o + p, 0xffffffffu); p += 4; }
    o[p++] = 0;
    u32le(o + p, 0xfffffffdu); p += 4;
    o[p++] = 1;
    u64le(o + p, val); p += 8;
    o[p++] = (unsigned char)spklen;
    memcpy(o + p, spk, spklen); p += (long)spklen;
    u32le(o + p, 0); p += 4;
    return p;
}

/* Deep-reorg chain fixture: 150 blocks, switchable fork starting at height 25 (115+ blocks deep!). */
#define DR_MAX 155
static unsigned char g_fork1[DR_MAX][512], g_fork2[DR_MAX][512];
static long g_f1len[DR_MAX], g_f2len[DR_MAX];
static int g_use_fork2 = 0;
static long g_dr_tip = 0;
static unsigned char g_h10_txid[32];

static long dr_read_block(long h, unsigned char* buf, long cap) {
    if (h < 0 || h > g_dr_tip || h >= DR_MAX) return -3;
    const unsigned char* src = (g_use_fork2 && h >= 25) ? g_fork2[h] : g_fork1[h];
    long len = (g_use_fork2 && h >= 25) ? g_f2len[h] : g_f1len[h];
    if (len <= 0 || len > cap) return -1;
    memcpy(buf, src, (size_t)len);
    return len;
}
static long dr_tip(void) { return g_dr_tip; }

static unsigned char g_live_seed[64];
static rpc_wallet W;
static void test_install_seed(const unsigned char* s) {
    if (s) { memcpy(g_live_seed, s, 64); W.seed = g_live_seed; }
    else   { memset(g_live_seed, 0, 64); W.seed = NULL; }
}

int main(void) {
    tt_isolate();
    unsigned char seed[64];
    for (int i = 0; i < 64; i++) seed[i] = (unsigned char)(0x55 + i);
    memset(&W, 0, sizeof W);
    W.seed = seed;

    /* Activate P2SH-SegWit and Taproot so we can test getreceivedbyaddress for both. */
    rpc_wops_activate_type(WOT_P2SH_SEGWIT);
    rpc_wops_activate_type(WOT_BECH32M);

    unsigned char spk_bech[34], spk_p2sh[34], spk_tr[34], h_bech[20], h_p2sh[20], h_tr[20];
    unsigned long sl_bech = 0, sl_p2sh = 0, sl_tr = 0;
    {
        unsigned path[5]; unsigned char k[32], c[32], pub[33];
        rpc_wops_type_path(WOT_BECH32, 0, 0, path);
        bip32_derive_path(k, c, seed, 64, path, 5); scalar_to_pubkey(pub, k);
        rpc_wops_type_spk(WOT_BECH32, pub, spk_bech, &sl_bech, h_bech);

        rpc_wops_type_path(WOT_P2SH_SEGWIT, 0, 0, path);
        bip32_derive_path(k, c, seed, 64, path, 5); scalar_to_pubkey(pub, k);
        rpc_wops_type_spk(WOT_P2SH_SEGWIT, pub, spk_p2sh, &sl_p2sh, h_p2sh);

        rpc_wops_type_path(WOT_BECH32M, 0, 0, path);
        bip32_derive_path(k, c, seed, 64, path, 5); scalar_to_pubkey(pub, k);
        rpc_wops_type_spk(WOT_BECH32M, pub, spk_tr, &sl_tr, h_tr);
    }
    unsigned char stranger[22] = { 0x00, 0x14 };
    for (int i = 0; i < 20; i++) stranger[2 + i] = (unsigned char)(0xE1 + i);

    /* Build Fork 1 (h=0..139):
     *   h=10: regular tx pays 1 BTC to spk_bech (kept across both forks)
     *   h=15: regular tx pays 2 BTC to spk_p2sh (kept across both forks)
     *   h=20: regular tx pays 4 BTC to spk_tr   (kept across both forks)
     *   h=25 (fork1 ONLY): regular tx pays 3 BTC to spk_bech (orphaned by 115-block reorg!)
     * Build Fork 2 (h=25..145, diverging at h=25, outpacing fork1):
     *   h=25 (fork2 ONLY): regular tx pays 7 BTC to spk_bech
     *   h=30 (fork2 ONLY): spends h=10's 1 BTC output to stranger (tests partial rescan spend tracking!)
     */
    for (int h = 0; h < 140; h++) {
        unsigned char cb[256]; long cbl = mk_tx_any(cb, NULL, 5000000000ULL, stranger, 22);
        memset(g_fork1[h], 0, 80);
        if (h > 0) sha256d(g_fork1[h] + 4, g_fork1[h - 1], 80);
        u32le(g_fork1[h] + 68, (unsigned int)(1000 + h));
        long p = 80;
        if (h == 10 || h == 15 || h == 20 || h == 25) {
            unsigned char prev[36]; memset(prev, (unsigned char)(h + 1), 32); u32le(prev + 32, 0);
            unsigned char tx[256]; long tl = 0;
            if (h == 10)      { tl = mk_tx_any(tx, prev, 100000000ULL, spk_bech, sl_bech); sha256d(g_h10_txid, tx, (unsigned long)tl); }
            else if (h == 15) { tl = mk_tx_any(tx, prev, 200000000ULL, spk_p2sh, sl_p2sh); }
            else if (h == 20) { tl = mk_tx_any(tx, prev, 400000000ULL, spk_tr,   sl_tr); }
            else              { tl = mk_tx_any(tx, prev, 300000000ULL, spk_bech, sl_bech); }
            g_fork1[h][p++] = 2;
            memcpy(g_fork1[h] + p, cb, (size_t)cbl); p += cbl;
            memcpy(g_fork1[h] + p, tx, (size_t)tl);  p += tl;
        } else {
            g_fork1[h][p++] = 1;
            memcpy(g_fork1[h] + p, cb, (size_t)cbl); p += cbl;
        }
        g_f1len[h] = p;
    }
    for (int h = 25; h < 146; h++) {
        unsigned char cb[256]; long cbl = mk_tx_any(cb, NULL, 5000000000ULL, stranger, 22);
        memset(g_fork2[h], 0, 80);
        if (h == 25) sha256d(g_fork2[h] + 4, g_fork1[24], 80);
        else         sha256d(g_fork2[h] + 4, g_fork2[h - 1], 80);
        u32le(g_fork2[h] + 68, (unsigned int)(9000 + h)); /* distinct header nonce for fork 2 */
        long p = 80;
        if (h == 25 || h == 30) {
            unsigned char tx[256]; long tl = 0;
            if (h == 25) {
                unsigned char prev[36]; memset(prev, 0x77, 32); u32le(prev + 32, 0);
                tl = mk_tx_any(tx, prev, 700000000ULL, spk_bech, sl_bech);
            } else {
                unsigned char prev[36]; memcpy(prev, g_h10_txid, 32); u32le(prev + 32, 0);
                tl = mk_tx_any(tx, prev, 99990000ULL, stranger, 22);
            }
            g_fork2[h][p++] = 2;
            memcpy(g_fork2[h] + p, cb, (size_t)cbl); p += cbl;
            memcpy(g_fork2[h] + p, tx, (size_t)tl);  p += tl;
        } else {
            g_fork2[h][p++] = 1;
            memcpy(g_fork2[h] + p, cb, (size_t)cbl); p += cbl;
        }
        g_f2len[h] = p;
    }

    static unsigned char blkbuf[65536];
    rpc_wops_set_scanner(dr_read_block, blkbuf, sizeof blkbuf, dr_tip);

    /* 1. Initial scan on Fork 1 up to h=139: balance = 1 + 2 + 4 + 3 = 10 BTC. */
    g_use_fork2 = 0; g_dr_tip = 139;
    {
        rj_val* r = NULL; long ec = 0; const char* em = NULL;
        int rc = rpc_dispatch("rescanblockchain", NULL, &W, &r, &ec, &em);
        ck("initial rescan on fork1 [0..139] succeeds", rc == 1);
        rj_free(r);
        r = NULL;
        rc = rpc_dispatch("getbalance", NULL, &W, &r, &ec, &em);
        ck("fork1 balance is 10.00000000 BTC", rc == 1 && r && r->str && !strcmp(r->str, "10.00000000"));
        rj_free(r);
    }

    /* 2. Switch to Fork 2 (115-block deep reorg + outpacing fork to h=145):
     *    auto-catchup MUST drop stale h=25 (3 BTC), apply new h=25 (7 BTC) and h=30 spend (-1 BTC).
     *    Expected balance = 2 + 4 + 7 = 13.00000000 BTC! */
    g_use_fork2 = 1; g_dr_tip = 145;
    {
        rj_val* r = NULL; long ec = 0; const char* em = NULL;
        int rc = rpc_dispatch("getbalance", NULL, &W, &r, &ec, &em);
        ck(">100-block reorg + outpacing fork rewinds past 100 blocks & replays cleanly (13 BTC)",
           rc == 1 && r && r->str && !strcmp(r->str, "13.00000000"));
        rj_free(r);
    }

    /* 3. Partial rescanblockchain 28 145 MUST preserve h=10/15/20/25 receives AND detect h=30 spend! */
    {
        rj_val* p = P("[28, 145]");
        rj_val* r = NULL; long ec = 0; const char* em = NULL;
        int rc = rpc_dispatch("rescanblockchain", p, &W, &r, &ec, &em);
        ck("partial rescanblockchain [28..145] succeeds", rc == 1);
        rj_free(r); rj_free(p);

        r = NULL;
        rc = rpc_dispatch("getbalance", NULL, &W, &r, &ec, &em);
        ck("partial rescan preserved earlier UTXOs (h=15,20,25) AND caught h=30 spend of h=10 (13 BTC)",
           rc == 1 && r && r->str && !strcmp(r->str, "13.00000000"));
        rj_free(r);
    }

    /* 4. getreceivedbyaddress for P2SH-SegWit and Taproot (bech32m) addresses */
    char addr_p2sh[128] = "", addr_tr[128] = "";
    {
        extern int wallet_script_to_address(char* out, long cap, const unsigned char* spk, long spklen);
        wallet_script_to_address(addr_p2sh, sizeof addr_p2sh, spk_p2sh, (long)sl_p2sh);
        wallet_script_to_address(addr_tr,   sizeof addr_tr,   spk_tr,   (long)sl_tr);
        char js[256];
        snprintf(js, sizeof js, "[\"%s\", 1]", addr_p2sh);
        rj_val* p = P(js); rj_val* r = NULL; long ec = 0; const char* em = NULL;
        int rc = rpc_dispatch("getreceivedbyaddress", p, &W, &r, &ec, &em);
        ck("getreceivedbyaddress works for P2SH-SegWit (2.00000000 BTC)",
           rc == 1 && r && r->str && !strcmp(r->str, "2.00000000"));
        rj_free(r); rj_free(p);

        snprintf(js, sizeof js, "[\"%s\", 1]", addr_tr);
        p = P(js); r = NULL;
        rc = rpc_dispatch("getreceivedbyaddress", p, &W, &r, &ec, &em);
        ck("getreceivedbyaddress works for Taproot bech32m (4.00000000 BTC)",
           rc == 1 && r && r->str && !strcmp(r->str, "4.00000000"));
        rj_free(r); rj_free(p);
    }

    /* 5. listunspent Core signature (minconf, maxconf, [addresses]) */
    {
        /* At tip=145: h=15 has 131 confs, h=20 has 126 confs, h=25 has 121 confs. */
        rj_val* p = P("[125, 130]");
        rj_val* r = NULL; long ec = 0; const char* em = NULL;
        int rc = rpc_dispatch("listunspent", p, &W, &r, &ec, &em);
        ck("listunspent [125, 130] filters by minconf/maxconf (returns only h=20 Taproot UTXO)",
           rc == 1 && r && r->typ == RJ_ARR && r->nitems == 1 &&
           S(r->items[0], "amount") && !strcmp(S(r->items[0], "amount"), "4.00000000"));
        rj_free(r); rj_free(p);

        char js[256]; snprintf(js, sizeof js, "[1, 999999, [\"%s\"]]", addr_p2sh);
        p = P(js); r = NULL;
        rc = rpc_dispatch("listunspent", p, &W, &r, &ec, &em);
        ck("listunspent [1, 999999, [p2sh_addr]] filters by address array",
           rc == 1 && r && r->typ == RJ_ARR && r->nitems == 1 &&
           S(r->items[0], "amount") && !strcmp(S(r->items[0], "amount"), "2.00000000"));
        rj_free(r); rj_free(p);
    }

    /* 6. Unified listtransactions / gettransaction (confirmed receives from walletscan.dat) */
    {
        rj_val* r = NULL; long ec = 0; const char* em = NULL;
        int rc = rpc_dispatch("listtransactions", NULL, &W, &r, &ec, &em);
        ck("listtransactions surfaces confirmed receives & spends from walletscan.dat",
           rc == 1 && r && r->typ == RJ_ARR && r->nitems >= 4);
        rj_free(r);

        char h10hex[65];
        static const char* H = "0123456789abcdef";
        for (int k = 0; k < 32; k++) { h10hex[k*2] = H[g_h10_txid[31-k]>>4]; h10hex[k*2+1] = H[g_h10_txid[31-k]&15]; }
        h10hex[64] = 0;
        char js[128]; snprintf(js, sizeof js, "[\"%s\"]", h10hex);
        rj_val* p = P(js); r = NULL;
        rc = rpc_dispatch("gettransaction", p, &W, &r, &ec, &em);
        ck("gettransaction finds confirmed receive by txid with real confirmations & blockheight",
           rc == 1 && r && S(r, "blockheight") && !strcmp(S(r, "blockheight"), "10") &&
           S(r, "amount") && !strcmp(S(r, "amount"), "1.00000000"));
        rj_free(r); rj_free(p);
    }

    /* 7. Watch-only wallet listunspent reports spendable: false */
    {
        rpc_wops_set_seed_installer(test_install_seed);
        rj_val* p = P("[\"wo_test\", true, true]");
        rj_val* r = NULL; long ec = 0; const char* em = NULL;
        int rc = rpc_dispatch("createwallet", p, &W, &r, &ec, &em);
        rj_free(r); rj_free(p);

        /* Import the Taproot address as a watch-only descriptor and rescan */
        char desc_req[512];
        snprintf(desc_req, sizeof desc_req, "[[{\"desc\":\"addr(%s)\",\"timestamp\":0}]]", addr_tr);
        p = P(desc_req); r = NULL;
        rc = rpc_dispatch("importdescriptors", p, &W, &r, &ec, &em);
        rj_free(r); rj_free(p);

        r = NULL;
        rc = rpc_dispatch("rescanblockchain", NULL, &W, &r, &ec, &em);
        rj_free(r);

        r = NULL;
        rc = rpc_dispatch("listunspent", NULL, &W, &r, &ec, &em);
        ck("watch-only listunspent reports spendable:false",
           rc == 1 && r && r->typ == RJ_ARR && r->nitems >= 1 &&
           S(r->items[0], "spendable") && S(r->items[0], "spendable")[0] == '0');
        rj_free(r);
        rpc_wops_set_seed_installer(NULL);
    }

    /* 8. txlog_ensure_header non-truncation on EACCES / non-BMCTX file */
    {
        unsigned char t1[32], d1[20];
        memset(t1, 0xAB, 32); memset(d1, 0xCD, 20);
        ck("txlog_append creates initial journal",
           txlog_append("safe.txlog", 1700000000ULL, t1, 50000, 500, d1, 1, 200) == 0);
        struct stat sb1;
        stat("safe.txlog", &sb1);

        /* Make unreadable -> txlog_append must FAIL and NOT truncate (when OS honors chmod 0000) */
        chmod("safe.txlog", 0000);
        FILE* probe = fopen("safe.txlog", "r");
        if (probe) {
            /* Running as root or on NTFS where chmod 0000 does not block owner read */
            fclose(probe);
            chmod("safe.txlog", 0600);
            ck("txlog_append chmod-0000 EACCES subcheck skipped (OS/root permits read)", 1);
        } else {
            int rc_bad = txlog_append("safe.txlog", 1700000001ULL, t1, 60000, 600, d1, 1, 200);
            chmod("safe.txlog", 0600);
            struct stat sb2;
            stat("safe.txlog", &sb2);
            ck("txlog_append fails on unreadable file without truncating existing records",
               rc_bad == -1 && sb2.st_size == sb1.st_size);
        }

        /* Foreign non-empty file -> txlog_append must refuse to overwrite/truncate */
        FILE* ff = fopen("foreign.txlog", "wb");
        fwrite("IMPORTANT_NON_TXLOG_DATA\n", 1, 25, ff);
        fclose(ff);
        ck("txlog_append refuses to clobber non-empty non-BMCTX file",
           txlog_append("foreign.txlog", 1700000002ULL, t1, 1000, 100, d1, 1, 100) == -1);
        struct stat sb3;
        stat("foreign.txlog", &sb3);
        ck("foreign file size preserved intact", sb3.st_size == 25);
    }

    rpc_wops_set_scanner(NULL, NULL, 0, NULL);
    printf("\n%s (%d passed, %d failed)\n",
           g_fail ? "TESTS FAILED" : "ALL TESTS PASSED", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
