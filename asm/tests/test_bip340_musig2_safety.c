/*
 * test_bip340_musig2_safety.c -- Regression tests for v0.6.0 BIP340 aux CSPRNG,
 * scalar validation, MuSig2 secnonce zeroization, reuse rejection, and slot cap.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../musig2.h"
#include "../rpc_json.h"
#include "../rpc_commands.h"

extern int bip340_sign(unsigned char sig64[64], const unsigned char* msg, unsigned long msglen,
                       const unsigned char seckey32[32], const unsigned char aux32[32]);
extern int schnorr_verify(const unsigned char* sig64, const unsigned char* xonly32,
                          const unsigned char* msg, int msglen);
extern void scalar_to_pubkey(unsigned char pub33[33], const unsigned char sk[32]);

static int g_pass = 0, g_fail = 0;
static void ck(const char* name, int ok) {
    if (ok) { g_pass++; printf("ok  : %s\n", name); }
    else    { g_fail++; printf("FAIL: %s\n", name); }
}

static const unsigned char SECP_N[32] = {
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFE,
    0xBA,0xAE,0xDC,0xE6,0xAF,0x48,0xA0,0x3B,0xBF,0xD2,0x5E,0x8C,0xD0,0x36,0x41,0x41
};

static int all_zero(const unsigned char* p, size_t n) {
    for (size_t i = 0; i < n; i++) if (p[i] != 0) return 0;
    return 1;
}

int main(void) {
    /* 1. BIP340 invalid scalar rejection & fresh CSPRNG aux_rand when aux==NULL. */
    unsigned char zero[32], sk1[32], sk2[32], msg[32], aux[32];
    memset(zero, 0, 32);
    memset(sk1, 0, 32); sk1[31] = 3;
    memset(sk2, 0, 32); sk2[31] = 7;
    memset(msg, 0x5A, 32);
    memset(aux, 0xA5, 32);

    unsigned char sigA[64], sigB[64], sigDet1[64], sigDet2[64], xpk1[32], pub1_tmp[33];
    ck("BIP340 rejects k = 0", bip340_sign(sigA, msg, 32, zero, aux) == 0);
    ck("BIP340 rejects k = n", bip340_sign(sigA, msg, 32, SECP_N, aux) == 0);
    scalar_to_pubkey(pub1_tmp, sk1);
    memcpy(xpk1, pub1_tmp + 1, 32);

    ck("BIP340 sign with NULL aux #1 succeeds", bip340_sign(sigA, msg, 32, sk1, NULL) == 1);
    ck("BIP340 sign with NULL aux #2 succeeds", bip340_sign(sigB, msg, 32, sk1, NULL) == 1);
    ck("BIP340 NULL aux uses fresh CSPRNG randomness (sigA != sigB)",
       memcmp(sigA, sigB, 64) != 0);
    ck("BIP340 sigA verifies", schnorr_verify(sigA, xpk1, msg, 32) == 1);
    ck("BIP340 sigB verifies", schnorr_verify(sigB, xpk1, msg, 32) == 1);

    ck("BIP340 explicit aux is deterministic",
       bip340_sign(sigDet1, msg, 32, sk1, aux) == 1 &&
       bip340_sign(sigDet2, msg, 32, sk1, aux) == 1 &&
       memcmp(sigDet1, sigDet2, 64) == 0 &&
       schnorr_verify(sigDet1, xpk1, msg, 32) == 1);

    /* 2. MuSig2 2-of-2 ceremony + unconditional secnonce zeroization + reuse refusal. */
    unsigned char pk1[33], pk2[33];
    scalar_to_pubkey(pk1, sk1);
    scalar_to_pubkey(pk2, sk2);
    unsigned char pks[2][33];
    memcpy(pks[0], pk1, 33);
    memcpy(pks[1], pk2, 33);

    musig2_keyagg_t ka;
    ck("musig2_key_agg succeeds", musig2_key_agg(&ka, pks, 2) == 1);
    unsigned char qx[32];
    musig2_agg_xonly(qx, &ka);

    unsigned char rand1[32], rand2[32];
    memset(rand1, 0x11, 32);
    memset(rand2, 0x22, 32);
    unsigned char sn1[97], sn2[97];
    unsigned char pn1[66], pn2[66];
    ck("musig2_nonce_gen signer 1", musig2_nonce_gen(sn1, pn1, rand1, sk1, pk1, qx, msg, 32, NULL, 0) == 1);
    ck("musig2_nonce_gen signer 2", musig2_nonce_gen(sn2, pn2, rand2, sk2, pk2, qx, msg, 32, NULL, 0) == 1);
    ck("secnonce 1 is non-zero before signing", !all_zero(sn1, sizeof sn1));

    unsigned char pns[2][66];
    memcpy(pns[0], pn1, 66);
    memcpy(pns[1], pn2, 66);
    unsigned char aggnonce[66];
    ck("musig2_nonce_agg succeeds", musig2_nonce_agg(aggnonce, pns, 2) == 1);

    musig2_session_t sess;
    ck("musig2_session succeeds", musig2_session(&sess, &ka, aggnonce, msg, 32) == 1);

    unsigned char ps1[32], ps2[32], ps_reuse[32];
    ck("musig2_partial_sign signer 1 succeeds", musig2_partial_sign(ps1, sn1, sk1, &ka, &sess) == 1);
    ck("secnonce 1 is unconditionally zeroized after partial_sign", all_zero(sn1, sizeof sn1));
    ck("secnonce 1 reuse is rejected", musig2_partial_sign(ps_reuse, sn1, sk1, &ka, &sess) == 0);

    ck("musig2_partial_sign signer 2 succeeds", musig2_partial_sign(ps2, sn2, sk2, &ka, &sess) == 1);
    ck("secnonce 2 is unconditionally zeroized after partial_sign", all_zero(sn2, sizeof sn2));

    ck("partial sig 1 verifies", musig2_partial_sig_verify(ps1, pn1, pk1, &ka, &sess) == 1);
    ck("partial sig 2 verifies", musig2_partial_sig_verify(ps2, pn2, pk2, &ka, &sess) == 1);

    unsigned char psigs[2][32];
    memcpy(psigs[0], ps1, 32);
    memcpy(psigs[1], ps2, 32);
    unsigned char final_sig[64];
    ck("musig2_partial_sig_agg succeeds", musig2_partial_sig_agg(final_sig, &sess, &ka, psigs, 2) == 1);
    ck("aggregated MuSig2 signature passes schnorr_verify", schnorr_verify(final_sig, qx, msg, 32) == 1);

    /* 3. MuSig2 secmem session table: 64 slots fill cleanly, 65th fails without evicting slot 0. */
    {
        extern void rpc_musig2_forget_sessions(void);
        extern int  rpc_musig2_test_session_put(const unsigned char id[32], const unsigned char secnonce[97]);
        extern int  rpc_musig2_test_session_exists(const unsigned char id[32]);
        rpc_musig2_forget_sessions();
        unsigned char id0[32], id65[32], sn_dummy[97];
        memset(sn_dummy, 0x33, sizeof sn_dummy);
        int ok64 = 1;
        for (int i = 0; i < 64; i++) {
            unsigned char id[32];
            memset(id, 0, sizeof id);
            id[0] = (unsigned char)(i + 1);
            if (i == 0) memcpy(id0, id, 32);
            if (rpc_musig2_test_session_put(id, sn_dummy) != 1) ok64 = 0;
        }
        ck("MuSig2 secmem session table accepts 64 active sessions", ok64);
        memset(id65, 0, sizeof id65); id65[0] = 65;
        ck("65th MuSig2 session is rejected (no silent eviction)",
           rpc_musig2_test_session_put(id65, sn_dummy) == 0);
        ck("slot 0 session remains intact after 65th rejection",
           rpc_musig2_test_session_exists(id0) == 1 && rpc_musig2_test_session_exists(id65) == 0);
        rpc_musig2_forget_sessions();
        ck("rpc_musig2_forget_sessions wipes all slots and allows new session",
           rpc_musig2_test_session_exists(id0) == 0 && rpc_musig2_test_session_put(id65, sn_dummy) == 1);
        rpc_musig2_forget_sessions();
    }

    printf("\n%s (%d passed, %d failed)\n",
           g_fail ? "TESTS FAILED" : "ALL TESTS PASSED", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
