/* asm/tests/test_v070_consensus_kernel.c -- v0.7.0 consensus & kernel regression tests:
 *  1. DISCOURAGE_UPGRADABLE_NOPS (bit 7): consensus accepts OP_NOP1..OP_NOP10,
 *     policy flag (1ULL<<7) rejects with SCRIPT_ERR_DISCOURAGE_UPGRADABLE_NOPS (33).
 *  2. WITNESS_PUBKEYTYPE (bit 15): uncompressed 65-byte pubkey in SegWit v0
 *     OP_CHECKSIG fails with SCRIPT_ERR_WITNESS_PUBKEYTYPE (44) when bit 15 is set.
 *  3. Taproot policy flags:
 *     - TS_FLAG_DISCOURAGE_TAPROOT_ANNEX (bit 21) rejects annex in mempool policy,
 *       while consensus (flags = 0) allows annex.
 *     - DISCOURAGE_UPGRADABLE_TAPROOT_VERSION (bit 18) rejects unknown leaf version 0xc2
 *       with SCRIPT_ERR_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION (35).
 *     - DISCOURAGE_UPGRADABLE_PUBKEYTYPE (bit 20) rejects unknown-length tapscript
 *       pubkey and preserves SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE (37) in g_tap_serr.
 *  4. kernel_shadow: ks_verify_or_catchup tip-hash verification + replay catchup
 *     against a dynamic mock libbitcoinkernel shared library. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include "script_error_codes.h"
#include "daemon/kernel_shadow.h"

extern int sv_verify_script(const unsigned char* ss, unsigned long ssl,
                            const unsigned char* spk, unsigned long spl,
                            uint64_t flags, unsigned long nIn,
                            const unsigned char* tx, unsigned long txlen,
                            unsigned char* work, unsigned long workcap);

extern int taproot_verify_input_flags(
    const uint8_t* spk,
    const uint8_t* const* wit, const uint32_t* witlen, uint32_t nwit,
    const uint8_t* tx, int64_t txlen, int64_t n_in,
    const uint8_t* prevouts, const uint8_t* amounts,
    const uint8_t* spks, int64_t num_inputs,
    const char** reason, uint64_t flags);

extern __thread int g_tap_serr;

/* Exact script_eval struct layout matching asm/bitcoin_interp.asm & port/osx/bitcoin_interp.S */
typedef struct {
    uint8_t*  main_elems; uint64_t main_sp;
    uint8_t*  alt_elems;  uint64_t alt_sp;
    uint8_t*  script;     uint64_t script_len;
    int       sigversion; uint64_t flags;
    uint8_t*  work;       uint64_t work_cap;
    uint64_t* error_out;
    void*     checksig_ctx;
    uint64_t (*checksig_fn)(void*, const uint8_t*, size_t,
                            const uint8_t*, size_t, const void*);
    uint32_t  tx_locktime;
    uint32_t  in_sequence;
    uint32_t  tx_version;
} interp_state_t;

extern int script_eval(interp_state_t* st);
extern void sha256_full(uint8_t* out, const void* msg, int64_t len);
extern long taproot_tweak_pubkey(uint8_t* out_x, const uint8_t* internal_x,
                                 const uint8_t* merkle_root);

static int g_pass = 0, g_fail = 0;
static void ck(const char* name, int ok){
    if (ok){ g_pass++; printf("  PASS: %s\n", name); }
    else   { g_fail++; printf("  FAIL: %s\n", name); }
}

static uint64_t dummy_checksig(void* ctx, const uint8_t* sig, size_t sl,
                               const uint8_t* pk, size_t pl, const void* sc){
    (void)ctx; (void)sig; (void)sl; (void)pk; (void)pl; (void)sc;
    return 1;
}

static void tagged_hash(const char* tag, const uint8_t* m1, size_t l1,
                        const uint8_t* m2, size_t l2, uint8_t out[32]){
    uint8_t th[32];
    sha256_full(th, tag, (int64_t)strlen(tag));
    size_t tot = 64 + l1 + l2;
    uint8_t* buf = malloc(tot);
    memcpy(buf, th, 32);
    memcpy(buf + 32, th, 32);
    if (l1) memcpy(buf + 64, m1, l1);
    if (l2) memcpy(buf + 64 + l1, m2, l2);
    sha256_full(out, buf, (int64_t)tot);
    free(buf);
}

/* Mock reader for ks_verify_or_catchup */
static long mock_block_reader(void* ctx, long height, unsigned char* buf, size_t cap){
    (void)ctx;
    if (height < 1 || height > 3 || cap < 81) return -1;
    memset(buf, 0, 81);
    buf[0] = (unsigned char)height;
    return 81;
}

int main(void){
    printf("=== test_v070_consensus_kernel ===\n");
    static uint8_t work[1 << 20];
    uint8_t dummytx[13] = {1,0,0,0, 0, 0,0,0,0, 0,0,0,0};

    /* 1. DISCOURAGE_UPGRADABLE_NOPS (bit 7) */
    {
        uint8_t sc[2] = { 0x51 /* OP_1 */, 0xb0 /* OP_NOP1 */ };
        int rc_cons = sv_verify_script((const uint8_t*)"", 0, sc, 2, 0ULL, 0,
                                       dummytx, sizeof dummytx, work, sizeof work);
        int rc_pol  = sv_verify_script((const uint8_t*)"", 0, sc, 2, (1ULL << 7), 0,
                                       dummytx, sizeof dummytx, work, sizeof work);
        ck("OP_NOP1 accepted under consensus flags (bit 7 = 0)", rc_cons == SCRIPT_ERR_OK);
        ck("OP_NOP1 rejected with DISCOURAGE_UPGRADABLE_NOPS under policy bit 7",
           rc_pol == SCRIPT_ERR_DISCOURAGE_UPGRADABLE_NOPS);
    }

    /* 2. WITNESS_PUBKEYTYPE (bit 15) in SIGVERSION_WITNESS_V0 */
    {
        static uint8_t main_e[64 * 528], alt_e[64 * 528], wbuf[65536];
        /* Push 1-byte sig (0x55) + uncompressed 65-byte pubkey (0x04...) + OP_CHECKSIG */
        uint8_t sc[1 + 1 + 1 + 65 + 1];
        size_t o = 0;
        sc[o++] = 0x01; sc[o++] = 0x55;
        sc[o++] = 65; sc[o++] = 0x04; memset(sc + o, 0x11, 64); o += 64;
        sc[o++] = 0xac; /* OP_CHECKSIG */

        uint64_t err1 = 0, err2 = 0;
        interp_state_t st;
        memset(&st, 0, sizeof st);
        st.main_elems = main_e; st.alt_elems = alt_e;
        st.script = sc; st.script_len = o;
        st.flags = 0ULL; st.sigversion = 1; /* SIGVERSION_WITNESS_V0 */
        st.work = wbuf; st.work_cap = sizeof wbuf;
        st.checksig_fn = dummy_checksig; st.error_out = &err1;
        int ok_no_flag = script_eval(&st);

        memset(&st, 0, sizeof st);
        st.main_elems = main_e; st.alt_elems = alt_e;
        st.script = sc; st.script_len = o;
        st.flags = (1ULL << 15); st.sigversion = 1; /* SIGVERSION_WITNESS_V0 + WITNESS_PUBKEYTYPE */
        st.work = wbuf; st.work_cap = sizeof wbuf;
        st.checksig_fn = dummy_checksig; st.error_out = &err2;
        int ok_with_flag = script_eval(&st);

        ck("uncompressed pubkey in v0 accepted when bit 15 = 0", ok_no_flag == 1);
        ck("uncompressed pubkey in v0 rejected with SCRIPT_ERR_WITNESS_PUBKEYTYPE (44) when bit 15 = 1",
           ok_with_flag == 0 && err2 == SCRIPT_ERR_WITNESS_PUBKEYTYPE);
    }

    /* 3. Taproot policy flags: annex (bit 21), upgradable leaf version (bit 18),
     *    and upgradable tapscript pubkey type (bit 20 + hard_err preservation). */
    {
        /* Use secp256k1 generator G's x-coordinate as a valid x-only internal pubkey */
        static const uint8_t G_X[32] = {
            0x79,0xbe,0x66,0x7e,0xf9,0xdc,0xbb,0xac,0x55,0xa0,0x62,0x95,0xce,0x87,0x0b,0x07,
            0x02,0x9b,0xfc,0xdb,0x2d,0xce,0x28,0xd9,0x59,0xf2,0x81,0x5b,0x16,0xf8,0x17,0x98
        };
        /* Minimal 1-in 1-out tx */
        uint8_t tx[60]; memset(tx, 0, sizeof tx);
        tx[0] = 2; tx[4] = 1; tx[41] = 0; tx[42] = 0xff; tx[43] = 0xff; tx[44] = 0xff; tx[45] = 0xff;
        tx[46] = 1; tx[55] = 0;
        uint8_t prevouts[36]; memset(prevouts, 0, sizeof prevouts);
        uint8_t amounts[8]; memset(amounts, 0, sizeof amounts);
        uint8_t spks[36]; memset(spks, 0, sizeof spks);

        /* 3a: Taproot annex rejection under bit 21 */
        {
            uint8_t tapscript[1] = { 0x51 }; /* OP_1 */
            uint8_t leaf_pre[3] = { 0xc0, 0x01, 0x51 };
            uint8_t leaf_hash[32], out_x[32];
            tagged_hash("TapLeaf", leaf_pre, sizeof leaf_pre, NULL, 0, leaf_hash);
            long tw = taproot_tweak_pubkey(out_x, G_X, leaf_hash);
            uint8_t parity = (tw == 2) ? 1 : 0;
            ck("taproot tweak computed for annex test", tw == 1 || tw == 2);

            uint8_t spk[34]; spk[0] = 0x51; spk[1] = 0x20; memcpy(spk + 2, out_x, 32);
            spks[0] = 34; memcpy(spks + 1, spk, 34);
            uint8_t ctrl[33]; ctrl[0] = (uint8_t)(0xc0 | (parity & 1)); memcpy(ctrl + 1, G_X, 32);
            uint8_t annex[2] = { 0x50, 0x01 };
            const uint8_t* wit[3] = { tapscript, ctrl, annex };
            uint32_t wlen[3] = { 1, 33, 2 };
            const char* reason = NULL;

            int ok_cons = taproot_verify_input_flags(spk, wit, wlen, 3, tx, sizeof tx, 0,
                                                     prevouts, amounts, spks, 1, &reason, 0ULL);
            int ok_pol  = taproot_verify_input_flags(spk, wit, wlen, 3, tx, sizeof tx, 0,
                                                     prevouts, amounts, spks, 1, &reason, (1ULL << 21));
            ck("taproot annex accepted under consensus flags (0)", ok_cons == 1);
            ck("taproot annex rejected under mempool policy bit 21", ok_pol == 0);
        }

        /* 3b: DISCOURAGE_UPGRADABLE_TAPROOT_VERSION (bit 18) with unknown leaf version 0xc2 */
        {
            uint8_t tapscript[1] = { 0x51 };
            uint8_t leaf_pre[3] = { 0xc2, 0x01, 0x51 };
            uint8_t leaf_hash[32], out_x[32];
            tagged_hash("TapLeaf", leaf_pre, sizeof leaf_pre, NULL, 0, leaf_hash);
            long tw = taproot_tweak_pubkey(out_x, G_X, leaf_hash);
            uint8_t parity = (tw == 2) ? 1 : 0;

            uint8_t spk[34]; spk[0] = 0x51; spk[1] = 0x20; memcpy(spk + 2, out_x, 32);
            spks[0] = 34; memcpy(spks + 1, spk, 34);
            uint8_t ctrl[33]; ctrl[0] = (uint8_t)(0xc2 | (parity & 1)); memcpy(ctrl + 1, G_X, 32);
            const uint8_t* wit[2] = { tapscript, ctrl };
            uint32_t wlen[2] = { 1, 33 };
            const char* reason = NULL;

            int ok_cons = taproot_verify_input_flags(spk, wit, wlen, 2, tx, sizeof tx, 0,
                                                     prevouts, amounts, spks, 1, &reason, 0ULL);
            g_tap_serr = 0;
            int ok_pol  = taproot_verify_input_flags(spk, wit, wlen, 2, tx, sizeof tx, 0,
                                                     prevouts, amounts, spks, 1, &reason, (1ULL << 18));
            ck("unknown tapleaf version 0xc2 accepted under consensus flags (0)", ok_cons == 1);
            ck("unknown tapleaf version 0xc2 rejected with err 35 under policy bit 18",
               ok_pol == 0 && g_tap_serr == SCRIPT_ERR_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION);
        }

        /* 3c: DISCOURAGE_UPGRADABLE_PUBKEYTYPE (bit 20) + hard_err preservation */
        {
            /* Tapscript: <1-byte non-empty sig> <2-byte unknown pubkey> OP_CHECKSIG */
            uint8_t tapscript[6] = { 0x01, 0xaa, 0x02, 0xbb, 0xcc, 0xac };
            uint8_t leaf_pre[8];
            leaf_pre[0] = 0xc0; leaf_pre[1] = 6; memcpy(leaf_pre + 2, tapscript, 6);
            uint8_t leaf_hash[32], out_x[32];
            tagged_hash("TapLeaf", leaf_pre, sizeof leaf_pre, NULL, 0, leaf_hash);
            long tw = taproot_tweak_pubkey(out_x, G_X, leaf_hash);
            uint8_t parity = (tw == 2) ? 1 : 0;

            uint8_t spk[34]; spk[0] = 0x51; spk[1] = 0x20; memcpy(spk + 2, out_x, 32);
            spks[0] = 34; memcpy(spks + 1, spk, 34);
            uint8_t ctrl[33]; ctrl[0] = (uint8_t)(0xc0 | (parity & 1)); memcpy(ctrl + 1, G_X, 32);
            const uint8_t* wit[2] = { tapscript, ctrl };
            uint32_t wlen[2] = { 6, 33 };
            const char* reason = NULL;

            int ok_cons = taproot_verify_input_flags(spk, wit, wlen, 2, tx, sizeof tx, 0,
                                                     prevouts, amounts, spks, 1, &reason, 0ULL);
            g_tap_serr = 0;
            int ok_pol  = taproot_verify_input_flags(spk, wit, wlen, 2, tx, sizeof tx, 0,
                                                     prevouts, amounts, spks, 1, &reason, (1ULL << 20));
            ck("unknown-length tapscript pubkey accepted under consensus flags (0)", ok_cons == 1);
            ck("unknown-length tapscript pubkey rejected with preserved err 37 under bit 20",
               ok_pol == 0 && g_tap_serr == SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE);
        }
    }

    /* 4. kernel_shadow: ks_verify_or_catchup + ks_get_tip with mock shared lib */
    {
        char tmpdir[] = "/tmp/bmc_v070_ks_XXXXXX";
        char* td = mkdtemp(tmpdir);
        ck("created temp dir for mock libbitcoinkernel", td != NULL);
        if (td){
            char cpath[256], sopath[256], cmd[1024];
            snprintf(cpath, sizeof cpath, "%s/mock_btck.c", td);
            snprintf(sopath, sizeof sopath, "%s/libmock_btck.so", td);
            FILE* f = fopen(cpath, "w");
            if (f){
                fprintf(f,
                    "#include <stdint.h>\n"
                    "#include <string.h>\n"
                    "static int g_h = 0;\n"
                    "static uint8_t g_hash[32];\n"
                    "void* btck_chain_parameters_create(int t){ (void)t; return (void*)1; }\n"
                    "void  btck_chain_parameters_destroy(void* p){ (void)p; }\n"
                    "void* btck_context_options_create(void){ return (void*)1; }\n"
                    "void  btck_context_options_set_chainparams(void* o, const void* c){ (void)o; (void)c; }\n"
                    "void  btck_context_options_destroy(void* o){ (void)o; }\n"
                    "void* btck_context_create(const void* o){ (void)o; return (void*)1; }\n"
                    "void  btck_context_destroy(void* c){ (void)c; }\n"
                    "void* btck_chainstate_manager_options_create(const void* c, const char* d, size_t dl, const char* b, size_t bl){\n"
                    "  (void)c;(void)d;(void)dl;(void)b;(void)bl; return (void*)1; }\n"
                    "void  btck_chainstate_manager_options_destroy(void* o){ (void)o; }\n"
                    "void* btck_chainstate_manager_create(const void* o){ (void)o; g_h = 0; memset(g_hash, 0xaa, 32); return (void*)1; }\n"
                    "void  btck_chainstate_manager_destroy(void* m){ (void)m; }\n"
                    "void* btck_block_create(const void* r, size_t l){ (void)l; return (void*)(uintptr_t)(((const uint8_t*)r)[0] + 10); }\n"
                    "void  btck_block_destroy(void* b){ (void)b; }\n"
                    "int   btck_chainstate_manager_process_block(void* m, const void* b, int* nb){\n"
                    "  (void)m; int h = (int)((uintptr_t)b - 10); if (h > g_h){ g_h = h; memset(g_hash, (uint8_t)(0x40 + h), 32); }\n"
                    "  if (nb) *nb = 1; return 0; }\n"
                    "const void* btck_chainstate_manager_get_active_chain(const void* m){ (void)m; return (const void*)1; }\n"
                    "const void* btck_chain_get_tip(const void* ch){ (void)ch; return (const void*)1; }\n"
                    "int   btck_block_tree_entry_get_height(const void* e){ (void)e; return g_h; }\n"
                    "const void* btck_block_tree_entry_get_block_hash(const void* e){ (void)e; return (const void*)g_hash; }\n"
                    "void  btck_block_hash_to_bytes(const void* bh, uint8_t out[32]){ memcpy(out, bh, 32); }\n"
                );
                fclose(f);
            }
            snprintf(cmd, sizeof cmd, "cc -shared -fPIC -O2 '%s' -o '%s' 2>/dev/null", cpath, sopath);
            int cc_rc = system(cmd);
            ck("compiled mock libbitcoinkernel shared library", cc_rc == 0);
            if (cc_rc == 0){
                int ir = ks_init(KS_MODE_DUAL, sopath, "regtest", td, 1);
                ck("ks_init(KS_MODE_DUAL) loaded mock kernel with tip-query symbols", ir == 1);

                uint8_t expected_h3[32]; memset(expected_h3, 0x43, 32);
                int vr = ks_verify_or_catchup(3, expected_h3, mock_block_reader, NULL);
                ck("ks_verify_or_catchup replayed blocks 1..3 and matched tip hash", vr == 1);

                long kh = -1; uint8_t khash[32];
                int gr = ks_get_tip(&kh, khash);
                ck("ks_get_tip reports height 3 and matching hash",
                   gr == 1 && kh == 3 && memcmp(khash, expected_h3, 32) == 0);

                uint8_t wrong_hash[32]; memset(wrong_hash, 0x99, 32);
                int vr_bad = ks_verify_or_catchup(3, wrong_hash, mock_block_reader, NULL);
                ck("ks_verify_or_catchup rejects mismatched tip hash (returns 0)", vr_bad == 0);

                ks_shutdown();
                ks_stats_t kst; ks_get_stats(&kst);
                ck("ks_shutdown leaves kernel unloaded", kst.loaded == 0);
            }
            unlink(cpath); unlink(sopath); rmdir(td);
        }
    }

    printf("test_v070_consensus_kernel: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
