/*
 * test_wallet_backup_restore_multi.c -- Regression tests for v0.6.0:
 *   1. Multi-wallet per-wallet BMCWENC3 encryption (createwallet with passphrase,
 *      walletlock, walletpassphrase, walletpassphrasechange)
 *   2. Passphrase non-conflation (BMC_WALLET_PASS never mixed into BIP39 seed)
 *   3. Session isolation across wallet switches (locks, types, avoid_reuse cleared)
 *   4. BMCWBAK1 checksummed atomic backup + tamper rejection + restorewallet round-trip
 */
#include "test_tmpdir.h"
#include "../rpc_wallet_ops.h"
#include "../rpc_json.h"
#include "../rpc_commands.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

extern void rpc_wops_set_seed_installer(void (*)(const unsigned char*));
extern int  wallet_store_create(const char* path, const char* mnemonic, const char* pass);
extern int  wallet_mnemonic_seed(unsigned char out[64], const char* mnemonic,
                                 const char* pass, unsigned long passlen);
extern int  bip32_derive_path(unsigned char k[32], unsigned char c[32],
                              const unsigned char* seed, long seedlen,
                              const unsigned* indexes, long n);
extern void scalar_to_pubkey(unsigned char pub[33], const unsigned char priv_be[32]);
extern void hash160(unsigned char out[20], const void* in, long long len);
extern long wallet_p2wpkh_address(char* out, long cap, const unsigned char h160[20]);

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

static unsigned char g_live_seed[64];
static int g_has_seed = 0;
static rpc_wallet W;

static void test_install_seed(const unsigned char* s) {
    if (s) {
        memcpy(g_live_seed, s, 64);
        g_has_seed = 1;
        W.seed = g_live_seed;
    } else {
        memset(g_live_seed, 0, 64);
        g_has_seed = 0;
        W.seed = NULL;
    }
}

int main(void) {
    tt_isolate();
    memset(&W, 0, sizeof W);
    rpc_wops_set_seed_installer(test_install_seed);

    /* 1. createwallet with passphrase -> encrypted BMCWENC3 named wallet */
    char addr_a0[128] = "";
    {
        rj_val* p = P("[\"enc_alpha\", false, false, \"pass-alpha-1\"]");
        rj_val* r = NULL; long ec = 0; const char* em = NULL;
        int rc = rpc_dispatch("createwallet", p, &W, &r, &ec, &em);
        ck("createwallet with passphrase succeeds", rc == 1 && r && S(r, "name") && !strcmp(S(r, "name"), "enc_alpha"));
        rj_free(r); rj_free(p);

        struct stat st;
        ck("named encrypted wallet file created with 0600 perms",
           stat("wallets/enc_alpha/bmcwallet.enc", &st) == 0 && (st.st_mode & 0777) == 0600);
        ck("encrypted named wallet starts locked (W.seed == NULL)", W.seed == NULL);

        /* Unlock with wrong passphrase fails */
        p = P("[\"wrong-pass\", 60]"); r = NULL;
        rc = rpc_dispatch("walletpassphrase", p, &W, &r, &ec, &em);
        ck("walletpassphrase rejects wrong passphrase", rc == 0 && ec == -14);
        rj_free(r); rj_free(p);

        /* Unlock with correct passphrase installs seed */
        p = P("[\"pass-alpha-1\", 60]"); r = NULL;
        rc = rpc_dispatch("walletpassphrase", p, &W, &r, &ec, &em);
        ck("walletpassphrase unlocks named wallet", rc == 1 && W.seed != NULL);
        rj_free(r); rj_free(p);

        /* Capture address 0 and add companion state (label, legacy type, avoid_reuse, lock) */
        r = NULL;
        rc = rpc_dispatch("getnewaddress", NULL, &W, &r, &ec, &em);
        ck("getnewaddress works on unlocked encrypted wallet", rc == 1 && r && r->str && r->str[0]);
        if (rc == 1 && r && r->str) snprintf(addr_a0, sizeof addr_a0, "%s", r->str);
        rj_free(r);

        char ljs[256]; snprintf(ljs, sizeof ljs, "[\"%s\",\"vault-label\"]", addr_a0);
        p = P(ljs); r = NULL;
        rc = rpc_dispatch("setlabel", p, &W, &r, &ec, &em);
        ck("setlabel persists on named wallet", rc == 1);
        rj_free(r); rj_free(p);

        p = P("[\"legacy\"]"); r = NULL;
        rc = rpc_dispatch("createwalletdescriptor", p, &W, &r, &ec, &em);
        ck("createwalletdescriptor legacy succeeds", rc == 1);
        rj_free(r); rj_free(p);

        p = P("[\"avoid_reuse\", true]"); r = NULL;
        rc = rpc_dispatch("setwalletflag", p, &W, &r, &ec, &em);
        ck("setwalletflag avoid_reuse succeeds", rc == 1);
        rj_free(r); rj_free(p);

        p = P("[false, [{\"txid\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"vout\":0}]]");
        r = NULL;
        rc = rpc_dispatch("lockunspent", p, &W, &r, &ec, &em);
        ck("lockunspent locks outpoint in enc_alpha", rc == 1);
        rj_free(r); rj_free(p);

        /* walletpassphrasechange works on named wallet */
        p = P("[\"pass-alpha-1\", \"pass-alpha-2\"]"); r = NULL;
        rc = rpc_dispatch("walletpassphrasechange", p, &W, &r, &ec, &em);
        ck("walletpassphrasechange rotates passphrase on named wallet", rc == 1);
        rj_free(r); rj_free(p);

        /* Lock -> seed cleared -> unlock with new passphrase */
        r = NULL;
        rc = rpc_dispatch("walletlock", NULL, &W, &r, &ec, &em);
        ck("walletlock clears active seed", rc == 1 && W.seed == NULL);
        rj_free(r);

        p = P("[\"pass-alpha-2\", 60]"); r = NULL;
        rc = rpc_dispatch("walletpassphrase", p, &W, &r, &ec, &em);
        ck("wallet unlocks with rotated passphrase", rc == 1 && W.seed != NULL);
        rj_free(r); rj_free(p);
    }

    /* 2. BMCWBAK1 backup + tamper rejection + restorewallet round-trip */
    {
        rj_val* p = P("[\"alpha.bak\"]");
        rj_val* r = NULL; long ec = 0; const char* em = NULL;
        int rc = rpc_dispatch("backupwallet", p, &W, &r, &ec, &em);
        ck("backupwallet writes BMCWBAK1 container", rc == 1);
        rj_free(r); rj_free(p);

        struct stat st;
        ck("backup file has 0600 permissions", stat("alpha.bak", &st) == 0 && (st.st_mode & 0777) == 0600);
        FILE* f = fopen("alpha.bak", "rb");
        unsigned char hdr[8] = {0};
        size_t nhdr = 0;
        if (f) { nhdr = fread(hdr, 1, 8, f); fclose(f); }
        ck("backup file starts with BMCWBAK1 magic", nhdr == 8 && memcmp(hdr, "BMCWBAK1", 8) == 0);

        /* Tamper 1 byte in a copy and verify restorewallet rejects it */
        FILE* src = fopen("alpha.bak", "rb");
        FILE* dst = fopen("alpha_tampered.bak", "wb");
        if (src && dst) {
            unsigned char buf[65536];
            size_t n = fread(buf, 1, sizeof buf, src);
            if (n > 40) buf[n - 10] ^= 0x01;
            fwrite(buf, 1, n, dst);
        }
        if (src) fclose(src);
        if (dst) fclose(dst);

        p = P("[\"tampered_w\", \"alpha_tampered.bak\"]"); r = NULL;
        rc = rpc_dispatch("restorewallet", p, &W, &r, &ec, &em);
        ck("restorewallet rejects tampered BMCWBAK1 checksum", rc == 0);
        rj_free(r); rj_free(p);

        /* Restore valid backup into new wallet name */
        p = P("[\"restored_alpha\", \"alpha.bak\"]"); r = NULL;
        rc = rpc_dispatch("restorewallet", p, &W, &r, &ec, &em);
        ck("restorewallet restores valid BMCWBAK1 container", rc == 1 && r && S(r, "name") && !strcmp(S(r, "name"), "restored_alpha"));
        rj_free(r); rj_free(p);

        /* Unlock restored wallet with rotated passphrase and check address + companion label */
        p = P("[\"pass-alpha-2\", 60]"); r = NULL;
        rc = rpc_dispatch("walletpassphrase", p, &W, &r, &ec, &em);
        ck("restored encrypted wallet unlocks with original passphrase", rc == 1 && W.seed != NULL);
        rj_free(r); rj_free(p);

        /* Derive address 0 directly from restored seed and confirm exact match with enc_alpha */
        unsigned path[5] = { 0x80000000u | 84u, 0x80000000u, 0x80000000u, 0, 0 };
        unsigned char k[32], c[32], pub[33], h[20];
        char r_addr0[128] = "";
        if (W.seed && bip32_derive_path(k, c, W.seed, 64, path, 5) == 1) {
            scalar_to_pubkey(pub, k);
            hash160(h, pub, 33);
            wallet_p2wpkh_address(r_addr0, sizeof r_addr0, h);
        }
        ck("restored wallet derives identical BIP84 address 0",
           addr_a0[0] && !strcmp(addr_a0, r_addr0));

        /* Check companion label survived backup/restore */
        p = P("[\"vault-label\"]"); r = NULL;
        rc = rpc_dispatch("getaddressesbylabel", p, &W, &r, &ec, &em);
        ck("restored wallet preserved companion labels.dat",
           rc == 1 && r && rj_obj_get(r, addr_a0) != NULL);
        rj_free(r); rj_free(p);
    }

    /* 3. Session isolation when switching to a fresh wallet beta */
    {
        rj_val* p = P("[\"beta_clean\"]");
        rj_val* r = NULL; long ec = 0; const char* em = NULL;
        int rc = rpc_dispatch("createwallet", p, &W, &r, &ec, &em);
        ck("createwallet beta_clean succeeds", rc == 1);
        rj_free(r); rj_free(p);

        r = NULL;
        rc = rpc_dispatch("listlockunspent", NULL, &W, &r, &ec, &em);
        ck("wallet switch cleared UTXO locks from previous wallet",
           rc == 1 && r && r->typ == RJ_ARR && r->nitems == 0);
        rj_free(r);

        r = NULL;
        rc = rpc_dispatch("getwalletinfo", NULL, &W, &r, &ec, &em);
        ck("wallet switch reset avoid_reuse to false",
           rc == 1 && r && S(r, "avoid_reuse") && S(r, "avoid_reuse")[0] == '0');
        rj_free(r);
        ck("wallet switch reset active output types to default (bech32 only)",
           rpc_wops_active_types() == (1 << WOT_BECH32));
    }

    /* 4. Passphrase non-conflation: BMC_WALLET_PASS must NOT alter BIP39 seed derivation */
    {
        const char* mn = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        unsigned char want_seed[64];
        wallet_mnemonic_seed(want_seed, mn, NULL, 0);

        mkdir("wallets/pass_test", 0700);
        setenv("BMC_WALLET_PASS", "file-enc-pass-only", 1);
        ck("save BMCWAL encrypted with BMC_WALLET_PASS",
           wallet_store_create("wallets/pass_test/bmcwallet.dat", mn, "file-enc-pass-only") == 0);

        rj_val* p = P("[\"pass_test\"]");
        rj_val* r = NULL; long ec = 0; const char* em = NULL;
        int rc = rpc_dispatch("loadwallet", p, &W, &r, &ec, &em);
        ck("loadwallet with BMC_WALLET_PASS succeeds", rc == 1 && W.seed != NULL);
        ck("BMC_WALLET_PASS did NOT conflate into BIP39 mnemonic passphrase",
           W.seed != NULL && memcmp(W.seed, want_seed, 64) == 0);
        rj_free(r); rj_free(p);
        unsetenv("BMC_WALLET_PASS");
    }

    rpc_wops_set_seed_installer(NULL);
    printf("\n%s (%d passed, %d failed)\n",
           g_fail ? "TESTS FAILED" : "ALL TESTS PASSED", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
