/* rpc_cmd_musig_desc.h - extracted from rpc_commands.c (v0.4.0):
 * MuSig2 (BIP327/BIP373), descriptorprocesspsbt, Control, and echo RPCs. */
/* ==== MuSig2 (BIP327 crypto, BIP373 PSBT fields) =========================
 * Everything MuSig2 in the PSBT signer lives between these markers.
 *
 * Fields: PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS 0x1a (key = agg33, value =
 * participants 33*n), PSBT_IN_MUSIG2_PUB_NONCE 0x1b and
 * PSBT_IN_MUSIG2_PARTIAL_SIG 0x1c (key = part33 || agg33 [|| leaf_hash],
 * value = 66-byte pubnonce / 32-byte partial sig), PSBT_OUT_MUSIG2_
 * PARTICIPANT_PUBKEYS 0x08. As in Core, 0x1a is keyed by the UNTWEAKED
 * aggregate while 0x1b/0x1c are keyed by the key that is actually in the
 * script (after BIP32 derivation of the synthetic xpub and the taproot
 * tweak) -- "plain_pub" below.
 *
 * Flow (Core's SignMuSig2, key path only -- leaf scripts are not signed
 * here): for every aggregate on a P2TR input: if every participant's
 * partial signature is present, aggregate into the BIP340 signature and
 * set PSBT_IN_TAP_KEY_SIG; else, for every participant whose private key
 * this signer holds: with every pubnonce present and our secret nonce for
 * this session still in memory, produce our partial signature; with our
 * pubnonce absent, generate a nonce (getrandom + BIP327 derivation from
 * the key, the aggregate and the sighash) and publish it. Secret nonces
 * live only in this process, keyed by Core's session id (aggregate ||
 * participant || sighash || pubnonce), and are erased the moment they are
 * used -- a PSBT never carries one, and a lost session simply means that
 * participant restarts round 1. */
#include "musig2.h"
extern int  bip32_ckdpub_step_pub(const unsigned char Kpar[33], const unsigned char ccpar[32], unsigned index, unsigned char Kout[33], unsigned char ccout[32]);
extern void hmac_sha512(unsigned char out[64], const void* key, long long keylen, const void* data, long long datalen);
typedef int (*psbt_keyfn)(void* sctx, const unsigned char pub33[33], unsigned char priv[32]);

#define MU_SESSIONS 64
typedef struct { unsigned char id[32]; unsigned char secnonce[97]; int used; } mu_sess_t;
static mu_sess_t* g_mu_sess = NULL;
static mu_sess_t* mu_sessions_ensure(void){
    if (!g_mu_sess) g_mu_sess = (mu_sess_t*)bmc_secmem_alloc(sizeof(mu_sess_t) * MU_SESSIONS);
    return g_mu_sess;
}
static void mu_session_id(unsigned char id[32], const unsigned char plain[33], const unsigned char part[33],
                          const unsigned char sighash[32], const unsigned char pubnonce[66]){
    unsigned char b[33+33+32+66]; memcpy(b, plain, 33); memcpy(b+33, part, 33); memcpy(b+66, sighash, 32); memcpy(b+98, pubnonce, 66);
    sha256_full(id, b, sizeof b);
}
/* Store a new MuSig2 secret nonce in a free slot; returns 0 if full (never silently evicts live nonces). */
static int mu_session_put(const unsigned char id[32], const unsigned char secnonce[97]){
    mu_sess_t* pool = mu_sessions_ensure();
    if (!pool) return 0;
    for (int i = 0; i < MU_SESSIONS; i++){
        if (!pool[i].used){
            memcpy(pool[i].id, id, 32);
            memcpy(pool[i].secnonce, secnonce, 97);
            pool[i].used = 1;
            return 1;
        }
    }
    return 0;
}
static mu_sess_t* mu_session_get(const unsigned char id[32]){
    if (!g_mu_sess) return NULL;
    for (int i = 0; i < MU_SESSIONS; i++) if (g_mu_sess[i].used && !memcmp(g_mu_sess[i].id, id, 32)) return &g_mu_sess[i];
    return NULL;
}
static void mu_session_erase(mu_sess_t* e){ if (e) secure_zero(e, sizeof *e); }
/* exported for tests: forget every session (simulates a restart) and verify slot cap */
void rpc_musig2_forget_sessions(void){
    if (g_mu_sess) secure_zero(g_mu_sess, sizeof(mu_sess_t) * MU_SESSIONS);
}
int rpc_musig2_test_session_put(const unsigned char id[32], const unsigned char secnonce[97]){
    return mu_session_put(id, secnonce);
}
int rpc_musig2_test_session_exists(const unsigned char id[32]){
    return mu_session_get(id) != NULL ? 1 : 0;
}

static unsigned long mu_rd_varint(const unsigned char* p, unsigned long* cc){ return srw_varint(p, cc); }
/* value + scriptPubKey of an input's witness_utxo; 0 if absent */
static int mu_witness_utxo(const psbt_kv* kv, int n, unsigned long long* amount, const unsigned char** spk, unsigned long* spklen){
    const psbt_kv* wu = fin_find(kv, n, 0x01);
    if (!wu || wu->vl < 9) return 0;
    unsigned long long a = 0; for (int k = 0; k < 8; k++) a |= (unsigned long long)wu->v[k] << (8*k);
    unsigned long cc; unsigned long sl = mu_rd_varint(wu->v + 8, &cc);
    if (8 + cc + sl > wu->vl) return 0;
    *amount = a; *spk = wu->v + 8 + cc; *spklen = sl; return 1;
}
static void mu_taptweak(unsigned char t[32], const unsigned char x[32], const unsigned char* root){
    unsigned char th[32]; sha256_full(th, "TapTweak", 8);
    unsigned char b[128]; memcpy(b, th, 32); memcpy(b+32, th, 32); memcpy(b+64, x, 32); unsigned long n = 96;
    if (root){ memcpy(b+96, root, 32); n = 128; }
    sha256_full(t, b, n);
}
/* BIP32 unhardened derivation of the synthetic musig() xpub along `path`,
 * applying each step's scalar as a plain tweak to the key aggregation.
 * -> 1 ok / 0 hardened step or derivation failure. */
static int mu_apply_derivation(musig2_keyagg_t* ka, const unsigned char agg33[33], const unsigned* path, int plen){
    static const unsigned char MUSIG_CC[32] = { 0x86,0x80,0x87,0xca,0x02,0xa6,0xf9,0x74,0xc4,0x59,0x89,0x24,0xc3,0x6b,0x57,0x76,
                                                0x2d,0x32,0xcb,0x45,0x71,0x71,0x67,0xe3,0x00,0x62,0x2c,0x71,0x67,0xe3,0x89,0x65 };
    unsigned char K[33], cc[32]; memcpy(K, agg33, 33); memcpy(cc, MUSIG_CC, 32);
    for (int i = 0; i < plen; i++){
        if (path[i] >= 0x80000000u) return 0;
        unsigned char data[37]; memcpy(data, K, 33);
        data[33] = (unsigned char)(path[i] >> 24); data[34] = (unsigned char)(path[i] >> 16); data[35] = (unsigned char)(path[i] >> 8); data[36] = (unsigned char)path[i];
        unsigned char I[64]; hmac_sha512(I, cc, 32, data, 37);
        if (!musig2_tweak(ka, I, 0)) return 0;
        unsigned char K2[33], cc2[32];
        if (bip32_ckdpub_step_pub(K, cc, path[i], K2, cc2) != 1) return 0;
        memcpy(K, K2, 33); memcpy(cc, cc2, 32);
    }
    return 1;
}
#define MU_MAX_PART MUSIG2_MAX_KEYS
#define MU_EXTRA 4
static unsigned char g_mu_kbuf[FIN_MAXIO][MU_EXTRA][100]; static unsigned char g_mu_vbuf[FIN_MAXIO][MU_EXTRA][80]; static int g_mu_extra_n[FIN_MAXIO];
static int mu_append(psbt_kv* kv, int* n, int i, const unsigned char* k, unsigned long kl, const unsigned char* v, unsigned long vl){
    if (*n >= FIN_MAXKV || g_mu_extra_n[i] >= MU_EXTRA || kl > 100 || vl > 80) return 0;
    int e = g_mu_extra_n[i]++;
    memcpy(g_mu_kbuf[i][e], k, kl); memcpy(g_mu_vbuf[i][e], v, vl);
    kv[*n].k = g_mu_kbuf[i][e]; kv[*n].kl = kl; kv[*n].v = g_mu_vbuf[i][e]; kv[*n].vl = vl; (*n)++;
    return 1;
}
/* One aggregate on one input. Returns 1 when it produced the final
 * signature (wit = [sig]), 0 otherwise (nonce/partial-sig rounds or nothing
 * to do). */
static int mu_process_aggregate(psbt_kv* kv, int* kn, int i, const psbt_kv* agg_kv,
                                const unsigned char* utx, unsigned long utxl, crt_in_t* uin, int n_in,
                                unsigned long ost, unsigned long oen, srw_prev_t* const* prev_of, int tht,
                                psbt_keyfn keyfn, void* sctx, unsigned char* wit, unsigned long* witlen){
    const unsigned char* agg33 = agg_kv->k + 1;
    int np = (int)(agg_kv->vl / 33); if (np < 1 || np > MU_MAX_PART || agg_kv->vl % 33) return 0;
    unsigned char parts[MU_MAX_PART][33]; for (int p = 0; p < np; p++) memcpy(parts[p], agg_kv->v + 33*p, 33);
    musig2_keyagg_t ka; if (!musig2_key_agg(&ka, parts, np)) return 0;
    unsigned char plain_agg[33]; musig2_agg_plain(plain_agg, &ka);
    if (memcmp(plain_agg, agg33, 33)) return 0;                      /* the field's aggregate must be the participants' */
    unsigned long long amount; const unsigned char* spk; unsigned long spklen;
    if (!mu_witness_utxo(kv, *kn, &amount, &spk, &spklen)) return 0;
    if (spklen != 34 || spk[0] != 0x51 || spk[1] != 0x20) return 0;  /* key path of a P2TR output only */
    const psbt_kv* ik = fin_find(kv, *kn, 0x17); const psbt_kv* mr = fin_find(kv, *kn, 0x18);
    if (ik && ik->vl != 32) return 0;
    if (mr && mr->vl != 32) return 0;
    const unsigned char* script_x = ik ? ik->v : spk + 2;          /* the key the aggregate must reach before the taptweak */
    unsigned char ax[32]; musig2_agg_xonly(ax, &ka);
    if (memcmp(ax, script_x, 32)){
        /* derived aggregate: find the tap bip32 derivation of script_x whose fingerprint is ours */
        unsigned char fp[20]; hash160(fp, agg33, 33);
        int done = 0;
        for (int q = 0; q < *kn && !done; q++){
            if (kv[q].kl != 33 || kv[q].k[0] != 0x16 || memcmp(kv[q].k + 1, script_x, 32)) continue;
            unsigned long cc; unsigned long nl = mu_rd_varint(kv[q].v, &cc); unsigned long o = cc + 32 * nl;
            if (o + 4 > kv[q].vl || memcmp(kv[q].v + o, fp, 4)) continue;
            o += 4; int plen = (int)((kv[q].vl - o) / 4); if (plen < 1 || plen > 32) continue;
            unsigned path[32]; for (int t = 0; t < plen; t++){ const unsigned char* z = kv[q].v + o + 4*t; path[t] = (unsigned)z[0] | ((unsigned)z[1]<<8) | ((unsigned)z[2]<<16) | ((unsigned)z[3]<<24); }
            if (!mu_apply_derivation(&ka, agg33, path, plen)) return 0;
            musig2_agg_xonly(ax, &ka);
            if (memcmp(ax, script_x, 32)) return 0;
            done = 1;
        }
        if (!done) return 0;
    }
    if (ik){                                                          /* taproot tweak (BIP341), x-only */
        unsigned char t[32]; mu_taptweak(t, script_x, mr ? mr->v : NULL);
        if (!musig2_tweak(&ka, t, 1)) return 0;
        musig2_agg_xonly(ax, &ka);
        if (memcmp(ax, spk + 2, 32)) return 0;                        /* must land on the output key */
    }
    unsigned char plain[33]; musig2_agg_plain(plain, &ka);          /* the 0x1b/0x1c "aggregate_pubkey" */

    /* collect pubnonces / partial sigs for (plain, no leaf) in participant order */
    unsigned char pn[MU_MAX_PART][66]; int has_pn[MU_MAX_PART]; int n_pn = 0;
    unsigned char ps[MU_MAX_PART][32]; int has_ps[MU_MAX_PART]; int n_ps = 0;
    for (int p = 0; p < np; p++){
        has_pn[p] = has_ps[p] = 0;
        for (int q = 0; q < *kn; q++){
            if (kv[q].kl != 67 || memcmp(kv[q].k + 1, parts[p], 33) || memcmp(kv[q].k + 34, plain, 33)) continue;
            if (kv[q].k[0] == 0x1b && kv[q].vl == 66 && !has_pn[p]){ memcpy(pn[p], kv[q].v, 66); has_pn[p] = 1; n_pn++; }
            if (kv[q].k[0] == 0x1c && kv[q].vl == 32 && !has_ps[p]){ memcpy(ps[p], kv[q].v, 32); has_ps[p] = 1; n_ps++; }
        }
    }
    /* sighash (BIP341 key path, SIGHASH_DEFAULT unless one was asked for) */
    unsigned char z[32];
    { const unsigned char* ops[FIN_MAXIO]; unsigned seqs[FIN_MAXIO];
      for (int j = 0; j < n_in; j++){ ops[j] = uin[j].op; seqs[j] = uin[j].seq; }
      unsigned long locktime = (unsigned long)utx[utxl-4] | ((unsigned long)utx[utxl-3]<<8) | ((unsigned long)utx[utxl-2]<<16) | ((unsigned long)utx[utxl-1]<<24);
      if (!srw_tap_sighash(z, utx, utxl, (unsigned long)i, (unsigned long)n_in, ops, seqs, prev_of, ost, oen, locktime, tht, NULL)) return 0; }

    if (n_ps == np && n_pn == np){                                    /* round 3: aggregate */
        unsigned char aggnonce[66]; if (!musig2_nonce_agg(aggnonce, pn, np)) return 0;
        musig2_session_t ss; if (!musig2_session(&ss, &ka, aggnonce, z, 32)) return 0;
        unsigned char sig[65]; if (!musig2_partial_sig_agg(sig, &ss, &ka, ps, np)) return 0;
        unsigned long sl = 64; if (tht){ sig[64] = (unsigned char)tht; sl = 65; }
        unsigned char k13 = 0x13;
        if (!fin_find(kv, *kn, 0x13)) mu_append(kv, kn, i, &k13, 1, sig, sl);
        wit[0] = 0x01; wit[1] = (unsigned char)sl; memcpy(wit + 2, sig, sl); *witlen = 2 + sl;
        return 1;
    }
    if (!keyfn) return 0;
    for (int p = 0; p < np; p++){
        unsigned char priv[32];
        if (has_ps[p] || !keyfn(sctx, parts[p], priv)){ secure_zero(priv, sizeof priv); continue; }
        if (n_pn == np){                                              /* round 2: our partial signature */
            unsigned char id[32]; mu_session_id(id, plain, parts[p], z, pn[p]);
            mu_sess_t* se = mu_session_get(id);
            if (!se){ secure_zero(priv, sizeof priv); continue; }     /* not our nonce, or a session this process never had */
            unsigned char aggnonce[66];
            if (!musig2_nonce_agg(aggnonce, pn, np)){ secure_zero(priv, sizeof priv); continue; }
            musig2_session_t ss;
            if (!musig2_session(&ss, &ka, aggnonce, z, 32)){ secure_zero(priv, sizeof priv); continue; }
            unsigned char psig[32]; int ok = musig2_partial_sign(psig, se->secnonce, priv, &ka, &ss);
            mu_session_erase(se);                                     /* never twice with the same nonce */
            if (!ok){ secure_zero(priv, sizeof priv); continue; }
            unsigned char k[67]; k[0] = 0x1c; memcpy(k+1, parts[p], 33); memcpy(k+34, plain, 33);
            mu_append(kv, kn, i, k, 67, psig, 32);
        } else if (!has_pn[p]){                                       /* round 1: our nonce */
            unsigned char rnd[32];
            if (!bmc_csprng_fill(rnd, sizeof rnd)){ secure_zero(priv, sizeof priv); continue; }
            unsigned char aggx[32]; musig2_keyagg_t k0;
            if (!musig2_key_agg(&k0, parts, np)){ secure_zero(rnd, sizeof rnd); secure_zero(priv, sizeof priv); continue; }
            musig2_agg_xonly(aggx, &k0);
            unsigned char sec[97], pub[66];
            int ng = musig2_nonce_gen(sec, pub, rnd, priv, parts[p], aggx, z, 32, NULL, 0);
            secure_zero(rnd, sizeof rnd);
            if (!ng){ secure_zero(sec, sizeof sec); secure_zero(priv, sizeof priv); continue; }
            unsigned char id[32]; mu_session_id(id, plain, parts[p], z, pub);
            int stored = mu_session_put(id, sec);
            secure_zero(sec, sizeof sec);
            if (!stored){ secure_zero(priv, sizeof priv); continue; }
            unsigned char k[67]; k[0] = 0x1b; memcpy(k+1, parts[p], 33); memcpy(k+34, plain, 33);
            mu_append(kv, kn, i, k, 67, pub, 66);
        }
        secure_zero(priv, sizeof priv);
    }
    return 0;
}
/* The stage: runs over every input before the raw signer is delegated to.
 * mu_witlen[i] != 0 marks an input this stage finished (wit = [sig]). */
static void psbt_musig_stage(psbt_kv (*ikv)[FIN_MAXKV], int* in_n, int n_in,
                             const unsigned char* utx, unsigned long utxl, crt_in_t* uin,
                             unsigned long ost, unsigned long oen, const char* sht,
                             psbt_keyfn keyfn, void* sctx,
                             unsigned char (*mu_wit)[80], unsigned long* mu_witlen){
    int any = 0;
    for (int i = 0; i < n_in; i++){ mu_witlen[i] = 0; g_mu_extra_n[i] = 0; if (fin_find(ikv[i], in_n[i], 0x1a)) any = 1; }
    if (!any) return;
    int tht = 0;
    if (sht){ int h = srw_hashtype(sht); if (h < 0) return; tht = h; }
    static srw_prev_t prev[FIN_MAXIO]; static srw_prev_t* prev_of[FIN_MAXIO];
    for (int j = 0; j < n_in; j++){
        prev_of[j] = NULL; unsigned long long a; const unsigned char* spk; unsigned long sl;
        if (!mu_witness_utxo(ikv[j], in_n[j], &a, &spk, &sl) || sl > sizeof prev[j].spk) continue;
        memset(&prev[j], 0, sizeof prev[j]); prev[j].amount = a; memcpy(prev[j].spk, spk, sl); prev[j].spklen = sl; prev_of[j] = &prev[j];
    }
    for (int i = 0; i < n_in; i++){
        for (int q = 0; q < in_n[i]; q++){
            const psbt_kv* a = &ikv[i][q];
            if (a->kl != 34 || a->k[0] != 0x1a) continue;
            if (mu_process_aggregate(ikv[i], &in_n[i], i, a, utx, utxl, uin, n_in, ost, oen, prev_of, tht, keyfn, sctx, mu_wit[i], &mu_witlen[i])) break;
        }
    }
}
/* network serialization of utx with the given final scriptSigs/witnesses */
/* ==== end MuSig2 ========================================================= */

static char* dpp_musig_update(const char* b64, dpp_desc_t* dv, int nd);
static int psbt_process(const char* b64, int sign, const char* sht, int finalize,
                        psbt_signer_fn signer, void* sctx, psbt_keyfn keyfn,
                        dpp_desc_t* upd_dv, int upd_nd,
                        long* ec, const char** em, rj_val** result){

    static unsigned char buf[400000]; long blen = 0; psbt_v2meta vm;
    if (!psbt_load(b64, buf, sizeof buf, &blen, &vm, ec, em)) return 0;
    if (vm.locktime_conflict){ *ec = -22; *em = "PSBT cannot be made into a valid transaction"; return 0; }
    if (upd_nd > 0){
        /* ==== Updater (psbt_update.c) on the v0-shaped buffer: scripts, bip32
         * origins, taproot leaves/control blocks/derivs; then the musig()
         * updater (BIP390/BIP373), which speaks v0 base64 -- shim through it.
         * The caller's version (vm) is preserved on output. */
        static unsigned char ub[400000];
        long un = psbt_update_bytes_from_descs(buf, blen, (pu_desc_t*)upd_dv, upd_nd, ub, sizeof ub);
        if (un > 0){ memcpy(buf, ub, (size_t)un); blen = un; }
        char* v0b = malloc((size_t)((blen + 2) / 3) * 4 + 1);
        if (v0b){
            crt_b64(v0b, buf, blen);
            char* mu = dpp_musig_update(v0b, upd_dv, upd_nd);
            if (mu){ long nl = 0; static unsigned char mb[400000];
                     if (crt_b64dec(mu, mb, sizeof mb, &nl) && nl >= 5 && !memcmp(mb, "psbt\xff", 5)){ memcpy(buf, mb, (size_t)nl); blen = nl; }
                     free(mu); }
            free(v0b);
        }
    }
    long p = 5;
    static psbt_kv gkv[FIN_MAXKV]; int gn = psbt_parse_map(buf, blen, &p, gkv, FIN_MAXKV);
    const psbt_kv* utxk = fin_find(gkv, gn, 0x00);
    if (!utxk){ *ec = -22; *em = "TX decode failed"; return 0; }
    const unsigned char* utx = utxk->v; unsigned long utxl = utxk->vl;

    static crt_in_t uin[FIN_MAXIO];
    int n_in, sw; unsigned long ost, oen;
    if (!crt_walk(utx, utxl, uin, FIN_MAXIO, &n_in, &ost, &oen, &sw)){
        *ec = -22; *em = "TX decode failed"; return 0; }
    static psbt_kv ikv[FIN_MAXIO][FIN_MAXKV]; static int in_n[FIN_MAXIO];
    for (int i = 0; i < n_in; i++) in_n[i] = psbt_parse_map(buf, blen, &p, ikv[i], FIN_MAXKV);
    unsigned long n_out;
    { unsigned long q = oen; unsigned long cc; (void)q; (void)cc; }
    /* output count from the unsigned tx's own outputs section */
    { unsigned long cc; n_out = srw_varint(utx + ost, &cc); }
    static psbt_kv okv[FIN_MAXIO][FIN_MAXKV]; static int out_n[FIN_MAXIO];
    for (unsigned long i = 0; i < n_out && i < FIN_MAXIO; i++)
        out_n[i] = psbt_parse_map(buf, blen, &p, okv[i], FIN_MAXKV);

    if (!sign){
        /* Return the descriptor-updated PSBT (with BIP32 derivations, redeem/witness
         * scripts, and Taproot metadata) rather than discarding the Updater output. */
        char* ub64 = psbt_b64_out(buf, blen, &vm);
        if (!ub64){ *ec = -7; *em = "oom"; return 0; }
        rj_val* r = rj_obj();
        rj_obj_set(r, "psbt", rj_str(ub64));
        rj_obj_set(r, "complete", rj_bool(0));
        free(ub64);
        *result = r;
        return 1;
    }

    /* MuSig2 (BIP327/BIP373): nonces, partial signatures, or the final
     * key-path signature for aggregates this signer participates in */
    static unsigned char mu_wit[FIN_MAXIO][80]; static unsigned long mu_witlen[FIN_MAXIO];
    psbt_musig_stage(ikv, in_n, n_in, utx, utxl, uin, ost, oen, sht, keyfn, sctx, mu_wit, mu_witlen);

    /* taproot fields per input (2026-09-01): leaves (0x15), bip32 origins
     * (0x16), internal key (0x17), merkle root (0x18). Signing runs in
     * ROUNDS: round 0 offers every input its key path (internal key + root),
     * round r>=1 offers leaf r-1; each input keeps the first round that
     * signed it (a complete signature beats a partial one). The rounds are
     * re-assembled into one transaction below. */
    typedef struct { const unsigned char* leaf[8]; unsigned long leaflen[8]; const unsigned char* ctrl[8]; unsigned long ctrllen[8]; int nleaf;
                     const unsigned char* internal; const unsigned char* merkle;
                     struct { unsigned char fp[4]; unsigned path[32]; int n; } deriv[8]; int nderiv;
                     const unsigned char* keysig; unsigned long keysiglen;
                     const unsigned char* psig_k[32]; const unsigned char* psig_v[32]; unsigned long psig_vl[32]; int npsig; } ptap_t;
    static ptap_t ptap[FIN_MAXIO]; int max_leaf = 0;
    for (int i = 0; i < n_in; i++){
        ptap_t* T = &ptap[i]; memset(T, 0, sizeof *T);
        for (int k2 = 0; k2 < in_n[i]; k2++){
            const psbt_kv* kv = &ikv[i][k2]; if (!kv->kl) continue;
            switch (kv->k[0]){
            case 0x15: if (kv->kl >= 34 && ((kv->kl - 34) % 32) == 0 && kv->vl >= 2 && T->nleaf < 8){
                           T->ctrl[T->nleaf] = kv->k + 1; T->ctrllen[T->nleaf] = kv->kl - 1;
                           T->leaf[T->nleaf] = kv->v; T->leaflen[T->nleaf] = kv->vl - 1; T->nleaf++; } break;
            case 0x16: if (kv->kl == 33 && T->nderiv < 8){
                           unsigned long cc; unsigned long nlh = srw_varint(kv->v, &cc); unsigned long q = cc + nlh * 32;
                           if (q + 4 <= kv->vl && ((kv->vl - q - 4) % 4) == 0 && (kv->vl - q - 4) / 4 <= 32){
                               memcpy(T->deriv[T->nderiv].fp, kv->v + q, 4); q += 4; int n = 0;
                               while (q + 4 <= kv->vl){ T->deriv[T->nderiv].path[n++] = (unsigned)kv->v[q] | ((unsigned)kv->v[q+1]<<8) | ((unsigned)kv->v[q+2]<<16) | ((unsigned)kv->v[q+3]<<24); q += 4; }
                               T->deriv[T->nderiv].n = n; T->nderiv++; } } break;
            case 0x17: if (kv->vl == 32) T->internal = kv->v; break;
            case 0x18: if (kv->vl == 32) T->merkle = kv->v; break;
            case 0x13: if (kv->vl == 64 || kv->vl == 65){ T->keysig = kv->v; T->keysiglen = kv->vl; } break;
            case 0x14: if (kv->kl == 65 && (kv->vl == 64 || kv->vl == 65) && T->npsig < 32){ T->psig_k[T->npsig] = kv->k + 1; T->psig_v[T->npsig] = kv->v; T->psig_vl[T->npsig] = kv->vl; T->npsig++; } break;
            default: break;
            }
        }
        if (T->nleaf > max_leaf) max_leaf = T->nleaf;
    }
    static unsigned char in_spk[FIN_MAXIO][128]; static unsigned long in_spklen[FIN_MAXIO];
    static unsigned char rec_ss[FIN_MAXIO][4096]; static unsigned long rec_sslen[FIN_MAXIO];
    static unsigned char rec_wit[FIN_MAXIO][4096]; static unsigned long rec_witlen[FIN_MAXIO];
    static int rec_state[FIN_MAXIO];   /* 0 unsigned, 1 partial, 2 complete */
    /* signatures the delegate placed (its "_sigs"): PARTIAL_SIG (0x02|pub33) or TAP_SCRIPT_SIG (0x14|x|leafhash) */
    #define SG_MAX 8
    static unsigned char sg_k[FIN_MAXIO][SG_MAX][67]; static unsigned long sg_kl[FIN_MAXIO][SG_MAX];
    static unsigned char sg_v[FIN_MAXIO][SG_MAX][80]; static unsigned long sg_vl[FIN_MAXIO][SG_MAX]; static int sg_n[FIN_MAXIO];
    for (int i = 0; i < n_in; i++){ in_spklen[i] = 0; rec_sslen[i] = rec_witlen[i] = 0; rec_state[i] = 0; sg_n[i] = 0; }
    /* inputs the MuSig2 stage finished are complete before any round: their
     * witness is the aggregated key-path signature, and the delegate's
     * "keys not provided" for them is ignored by the per-input record */
    for (int i = 0; i < n_in; i++) if (mu_witlen[i] && mu_witlen[i] <= sizeof rec_wit[i]){
        memcpy(rec_wit[i], mu_wit[i], mu_witlen[i]); rec_witlen[i] = mu_witlen[i]; rec_state[i] = 2; }
    rj_val* sres = NULL;
    for (int round = 0; round <= max_leaf; round++){
    if (sres){ rj_free(sres); sres = NULL; }
    /* prevtxs from the PSBT's own utxo fields (witness_utxo first, else
     * index the non-witness parent at the outpoint's vout); an input with
     * neither is left to the delegate's wallet-coin synthesis */
    rj_val* pv = rj_arr();
    for (int i = 0; i < n_in; i++){
        const unsigned char* spk = NULL; unsigned long spklen = 0;
        unsigned long long amount = 0;
        int inv = 0;
        if (!psbt_resolve_utxo(ikv[i], in_n[i], uin[i].op, &amount, &spk, &spklen, &inv)){
            if (inv){
                rj_free(pv); if (sres) rj_free(sres);
                *ec = -22; *em = "Invalid non_witness_utxo or witness_utxo mismatch";
                return 0;
            }
            continue;
        }
        if (!spk || spklen == 0 || spklen > 128) continue;
        rj_val* e = rj_obj();
        char tid[65];
        for (int k2 = 0; k2 < 32; k2++){
            static const char* H = "0123456789abcdef";
            unsigned char b2 = uin[i].op[31-k2];
            tid[k2*2] = H[b2>>4]; tid[k2*2+1] = H[b2&15];
        }
        tid[64] = 0;
        rj_obj_set(e, "txid", rj_str(tid));
        { unsigned long vo = (unsigned long)uin[i].op[32] | ((unsigned long)uin[i].op[33]<<8)
                           | ((unsigned long)uin[i].op[34]<<16) | ((unsigned long)uin[i].op[35]<<24);
          rj_obj_set(e, "vout", rj_numf("%lu", vo)); }
        { char* sh = malloc(spklen*2+1);
          if (sh){ bin_to_hex(sh, spk, spklen); rj_obj_set(e, "scriptPubKey", rj_str(sh)); free(sh); } }
        { char am[32]; rpc_amounts((long long)amount, am, sizeof am);
          rj_obj_set(e, "amount", rj_numf("%s", am)); }
        if (spklen <= sizeof in_spk[i]){ memcpy(in_spk[i], spk, spklen); in_spklen[i] = spklen; }
        { const ptap_t* T = &ptap[i]; char hx[2*(33+32*16)+1];
          if (T->internal){ bin_to_hex(hx, T->internal, 32); rj_obj_set(e, "tapInternalKey", rj_str(hx)); }
          if (T->merkle){ bin_to_hex(hx, T->merkle, 32); rj_obj_set(e, "tapMerkleRoot", rj_str(hx)); }
          if (round >= 1 && round - 1 < T->nleaf && T->leaflen[round-1] <= 1024 && T->ctrllen[round-1] <= 33 + 32*128){
              char* lh = malloc(T->leaflen[round-1]*2+1);
              if (lh){ bin_to_hex(lh, T->leaf[round-1], T->leaflen[round-1]); rj_obj_set(e, "tapLeafScript", rj_str(lh)); free(lh); }
              /* CRIT-05: heap-allocate hex for control block (supports full BIP341 depth 128 without overflowing hx[]). */
              char* ch = malloc(T->ctrllen[round-1]*2+1);
              if (ch){ bin_to_hex(ch, T->ctrl[round-1], T->ctrllen[round-1]); rj_obj_set(e, "tapControlBlock", rj_str(ch)); free(ch); } }
          if (T->keysig){ char kh[131]; bin_to_hex(kh, T->keysig, T->keysiglen); rj_obj_set(e, "tapKeySig", rj_str(kh)); }
          { rj_val* arr = NULL;   /* PARTIAL_SIG (0x02 | pub33) entries: carried into multisig / miniscript witnesses */
            for (int k2 = 0; k2 < in_n[i]; k2++){ const psbt_kv* kv = &ikv[i][k2];
                if (kv->kl != 34 || kv->k[0] != 0x02 || kv->vl < 8 || kv->vl > 80) continue;
                if (!arr) arr = rj_arr();
                rj_val* d = rj_obj(); char h1[67], h2[161]; bin_to_hex(h1, kv->k + 1, 33); bin_to_hex(h2, kv->v, kv->vl);
                rj_obj_set(d, "pubkey", rj_str(h1)); rj_obj_set(d, "sig", rj_str(h2)); rj_arr_push(arr, d); }
            if (arr) rj_obj_set(e, "partialSigs", arr); }
          if (T->npsig){ rj_val* arr = rj_arr();
              for (int q = 0; q < T->npsig; q++){ rj_val* d = rj_obj(); char h1[65], h2[65], h3[131]; bin_to_hex(h1, T->psig_k[q], 32); bin_to_hex(h2, T->psig_k[q] + 32, 32); bin_to_hex(h3, T->psig_v[q], T->psig_vl[q]);
                  rj_obj_set(d, "pubkey", rj_str(h1)); rj_obj_set(d, "leaf_hash", rj_str(h2)); rj_obj_set(d, "sig", rj_str(h3)); rj_arr_push(arr, d); }
              rj_obj_set(e, "tapPartialSigs", arr); }
          if (T->nderiv){ rj_val* arr = rj_arr();
              for (int q = 0; q < T->nderiv; q++){ rj_val* d = rj_obj(); char fp[9]; bin_to_hex(fp, T->deriv[q].fp, 4); rj_obj_set(d, "fingerprint", rj_str(fp));
                  rj_val* pa = rj_arr(); for (int z = 0; z < T->deriv[q].n; z++) rj_arr_push(pa, rj_numf("%u", T->deriv[q].path[z]));
                  rj_obj_set(d, "path", pa); rj_arr_push(arr, d); }
              rj_obj_set(e, "tapBip32", arr); } }
        /* the PSBT's own redeem/witness scripts (0x04/0x05) and hash preimages
         * (0x0a ripemd160, 0x0b sha256, 0x0c hash160, 0x0d hash256): what a
         * miniscript input needs beyond keys (2026-09-01) */
        { const psbt_kv* rs = fin_find(ikv[i], in_n[i], 0x04);
          if (rs && rs->vl && rs->vl <= 128){ char* h = malloc(rs->vl*2+1); if (h){ bin_to_hex(h, rs->v, rs->vl); rj_obj_set(e, "redeemScript", rj_str(h)); free(h); } }
          const psbt_kv* wsf = fin_find(ikv[i], in_n[i], 0x05);
          if (wsf && wsf->vl && wsf->vl <= 3700){ char* h = malloc(wsf->vl*2+1); if (h){ bin_to_hex(h, wsf->v, wsf->vl); rj_obj_set(e, "witnessScript", rj_str(h)); free(h); } }
          rj_val* pa = NULL;
          for (int k2 = 0; k2 < in_n[i]; k2++){
              const psbt_kv* kv = &ikv[i][k2];
              if (kv->kl < 1 || kv->k[0] < 0x0a || kv->k[0] > 0x0d) continue;
              unsigned long hl = kv->kl - 1; if ((hl != 20 && hl != 32) || kv->vl != 32) continue;
              if (!pa) pa = rj_arr();
              rj_val* po = rj_obj(); char hh[65], ph[65];
              bin_to_hex(hh, kv->k + 1, hl); bin_to_hex(ph, kv->v, 32);
              rj_obj_set(po, "hash", rj_str(hh)); rj_obj_set(po, "preimage", rj_str(ph));
              rj_arr_push(pa, po);
          }
          if (pa) rj_obj_set(e, "preimages", pa); }
        rj_arr_push(pv, e);
    }

    /* delegate the signing */
    char* uhex = malloc(utxl*2+1);
    if (!uhex){ rj_free(pv); *ec = -7; *em = "oom"; return 0; }
    bin_to_hex(uhex, utx, utxl);
    rj_val* fwd = rj_arr();
    rj_arr_push(fwd, rj_str(uhex));
    free(uhex);
    rj_arr_push(fwd, pv);
    if (sht) rj_arr_push(fwd, rj_str(sht));
    int rc = signer(fwd, sctx, ec, em, &sres);
    rj_free(fwd);
    if (!rc) return 0;
    rj_val* rhex = rj_obj_get(sres, "hex");
    if (!rhex || !rhex->str){ rj_free(sres); *ec = -22; *em = "signing produced no transaction"; return 0; }
    if (getenv("PSBT_DEBUG")){ long jl = 0; char* js = rj_write_alloc(sres, 0, &jl); fprintf(stderr, "[psbt_debug] round %d signer result: %.1500s\n", round, js ? js : "?"); free(js); }
    /* record what this round signed, per input */
    { static unsigned char rbuf[200000]; unsigned long rhl = strlen(rhex->str);
      if ((rhl & 1) || rhl/2 > sizeof rbuf || !hex_to_bytes(rbuf, rhex->str, rhl)){ rj_free(sres); *ec = -22; *em = "TX decode failed"; return 0; }
      static crt_in_t rin[FIN_MAXIO]; int rn, rsw; unsigned long rost, roen;
      if (!crt_walk(rbuf, rhl/2, rin, FIN_MAXIO, &rn, &rost, &roen, &rsw) || rn != n_in){ rj_free(sres); *ec = -22; *em = "signed transaction shape mismatch"; return 0; }
      rj_val* errs = rj_obj_get(sres, "errors");
      { rj_val* sa = rj_obj_get(sres, "_sigs");
        for (unsigned long q = 0; sa && sa->typ == RJ_ARR && q < sa->nitems; q++){
            rj_val* e = sa->items[q]; rj_val* et = rj_obj_get(e, "txid"); rj_val* ev = rj_obj_get(e, "vout"); rj_val* ep = rj_obj_get(e, "pubkey"); rj_val* es = rj_obj_get(e, "sig"); rj_val* el = rj_obj_get(e, "leaf_hash");
            if (!et || !ev || !ep || !es || et->typ != RJ_STR || ep->typ != RJ_STR || es->typ != RJ_STR) continue;
            for (int i = 0; i < n_in; i++){
                char tid[65]; for (int k2 = 0; k2 < 32; k2++){ static const char* H = "0123456789abcdef"; unsigned char b2 = uin[i].op[31-k2]; tid[k2*2] = H[b2>>4]; tid[k2*2+1] = H[b2&15]; } tid[64] = 0;
                unsigned long vo = (unsigned long)uin[i].op[32] | ((unsigned long)uin[i].op[33]<<8) | ((unsigned long)uin[i].op[34]<<16) | ((unsigned long)uin[i].op[35]<<24);
                if (strcmp(et->str, tid) || strtoul(ev->str, 0, 10) != vo) continue;
                if (sg_n[i] >= SG_MAX) break;
                unsigned char key[67]; unsigned long kl = 0; size_t pl = strlen(ep->str), sl = strlen(es->str);
                if (el && el->typ == RJ_STR && pl == 64 && strlen(el->str) == 64){ key[0] = 0x14; if (!hex_to_bytes(key+1, ep->str, 64) || !hex_to_bytes(key+33, el->str, 64)) break; kl = 65; }
                else if (pl == 66){ key[0] = 0x02; if (!hex_to_bytes(key+1, ep->str, 66)) break; kl = 34; }
                else break;
                if ((sl & 1) || sl/2 > 80) break;
                int dup = 0; for (int z = 0; z < sg_n[i]; z++) if (sg_kl[i][z] == kl && !memcmp(sg_k[i][z], key, kl)) dup = 1;
                if (dup) break;
                memcpy(sg_k[i][sg_n[i]], key, kl); sg_kl[i][sg_n[i]] = kl; hex_to_bytes(sg_v[i][sg_n[i]], es->str, sl); sg_vl[i][sg_n[i]] = sl/2; sg_n[i]++;
                break;
            }
        } }
      for (int i = 0; i < n_in; i++){
          int signed_i = (rin[i].sslen > 0) || (rin[i].witlen > 0 && rin[i].witems > 0);
          if (!signed_i) continue;
          int partial = 0, failed = 0;
          if (errs && errs->typ == RJ_ARR){
              char tid[65]; for (int k2 = 0; k2 < 32; k2++){ static const char* H = "0123456789abcdef"; unsigned char b2 = uin[i].op[31-k2]; tid[k2*2] = H[b2>>4]; tid[k2*2+1] = H[b2&15]; } tid[64] = 0;
              unsigned long vo = (unsigned long)uin[i].op[32] | ((unsigned long)uin[i].op[33]<<8) | ((unsigned long)uin[i].op[34]<<16) | ((unsigned long)uin[i].op[35]<<24);
              for (unsigned long q = 0; q < errs->nitems; q++){
                  rj_val* eo = errs->items[q]; rj_val* et = rj_obj_get(eo, "txid"); rj_val* ev = rj_obj_get(eo, "vout"); rj_val* ee = rj_obj_get(eo, "error");
                  if (!et || !ev || et->typ != RJ_STR || strcmp(et->str, tid) || strtoul(ev->str, 0, 10) != vo) continue;
                  if (ee && ee->str && strstr(ee->str, "Missing signatures")) partial = 1; else failed = 1;
              }
          }
          if (failed) continue;
          int st = partial ? 1 : 2;
          if (st <= rec_state[i]) continue;
          if (rin[i].sslen > sizeof rec_ss[i] || rin[i].witlen > sizeof rec_wit[i]) continue;
          memcpy(rec_ss[i], rin[i].ss, rin[i].sslen); rec_sslen[i] = rin[i].sslen;
          memcpy(rec_wit[i], rin[i].wit, rin[i].witlen); rec_witlen[i] = rin[i].witlen;
          rec_state[i] = st;
      }
    }
    { int all = 1; for (int i = 0; i < n_in; i++) if (rec_state[i] != 2) all = 0; if (all) break; }
    }   /* rounds */
    if (!sres){ *ec = -22; *em = "signing produced no transaction"; return 0; }

    /* re-assemble one transaction from the per-input records */
    static unsigned char sbuf[200000]; unsigned long shl = 0;
    int complete = 1, anywit = 0;
    for (int i = 0; i < n_in; i++){ if (rec_state[i] != 2) complete = 0; if (rec_witlen[i]) anywit = 1; }
    { unsigned long o = 0; memcpy(sbuf + o, utx, 4); o += 4;
      if (anywit){ sbuf[o++] = 0x00; sbuf[o++] = 0x01; }
      o += crt_varint(sbuf + o, (unsigned long long)n_in);
      for (int i = 0; i < n_in; i++){
          if (o + 36 + 9 + rec_sslen[i] + 4 > sizeof sbuf){ rj_free(sres); *ec = -22; *em = "transaction too large"; return 0; }
          memcpy(sbuf + o, uin[i].op, 36); o += 36;
          o += crt_varint(sbuf + o, rec_sslen[i]); memcpy(sbuf + o, rec_ss[i], rec_sslen[i]); o += rec_sslen[i];
          unsigned sq = uin[i].seq; sbuf[o++] = (unsigned char)sq; sbuf[o++] = (unsigned char)(sq>>8); sbuf[o++] = (unsigned char)(sq>>16); sbuf[o++] = (unsigned char)(sq>>24);
      }
      if (o + (oen - ost) + 4 > sizeof sbuf){ rj_free(sres); *ec = -22; *em = "transaction too large"; return 0; }
      memcpy(sbuf + o, utx + ost, oen - ost); o += oen - ost;
      if (anywit){ for (int i = 0; i < n_in; i++){
          if (o + rec_witlen[i] + 1 > sizeof sbuf){ rj_free(sres); *ec = -22; *em = "transaction too large"; return 0; }
          if (rec_witlen[i]){ memcpy(sbuf + o, rec_wit[i], rec_witlen[i]); o += rec_witlen[i]; } else sbuf[o++] = 0x00; } }
      memcpy(sbuf + o, utx + utxl - 4, 4); o += 4;
      shl = o * 2; }
    static char shexbuf[400001]; bin_to_hex(shexbuf, sbuf, shl/2);
    static crt_in_t sin[FIN_MAXIO];
    int sn, ssw; unsigned long sost, soen;
    if (!crt_walk(sbuf, shl/2, sin, FIN_MAXIO, &sn, &sost, &soen, &ssw) || sn != n_in){
        rj_free(sres); *ec = -22; *em = "signed transaction shape mismatch"; return 0; }

    static unsigned char fss[FIN_MAXIO][4096]; static unsigned long fsslen[FIN_MAXIO];
    static unsigned char fwit[FIN_MAXIO][6000]; static unsigned long fwitlen[FIN_MAXIO];
    #define PX_MAX (SRW_TAP_MAXKEYS + 2)
    static unsigned char px_k[FIN_MAXIO][PX_MAX][67]; static unsigned long px_kl[FIN_MAXIO][PX_MAX];
    static unsigned char px_v[FIN_MAXIO][PX_MAX][80]; static unsigned long px_vl[FIN_MAXIO][PX_MAX]; static int px_n[FIN_MAXIO];
    for (int i = 0; i < n_in; i++){
        fsslen[i] = fwitlen[i] = 0; px_n[i] = 0;
        int signed_i = (sin[i].sslen > 0) || (sin[i].witlen > 0 && sin[i].witems > 0);
        if (!signed_i) continue;
        int is_p2tr = in_spklen[i] == 34 && in_spk[i][0] == 0x51 && in_spk[i][1] == 0x20;
        if (finalize && rec_state[i] == 2){
            if (sin[i].sslen > 0 && sin[i].sslen <= sizeof fss[i]){ memcpy(fss[i], sin[i].ss, sin[i].sslen); fsslen[i] = sin[i].sslen; }
            if (sin[i].witlen > 0 && sin[i].witlen <= sizeof fwit[i]){ memcpy(fwit[i], sin[i].wit, sin[i].witlen); fwitlen[i] = sin[i].witlen; }
        } else if (is_p2tr){
            /* taproot partials: key path -> PSBT_IN_TAP_KEY_SIG (0x13); script
             * path -> one PSBT_IN_TAP_SCRIPT_SIG (0x14 | xonly | leafhash) per
             * signature present in the witness [sigs..., script, control] */
            const unsigned char* it[SRW_TAP_MAXKEYS + 2]; unsigned long il[SRW_TAP_MAXKEYS + 2]; int nit = 0;
            { const unsigned char* q = sin[i].wit; unsigned long cc; unsigned long cnt = srw_varint(q, &cc); q += cc;
              for (unsigned long z = 0; z < cnt && nit < SRW_TAP_MAXKEYS + 2; z++){ il[nit] = srw_varint(q, &cc); q += cc; it[nit] = q; q += il[nit]; nit++; } }
            if (nit == 1 && (il[0] == 64 || il[0] == 65)){
                px_k[i][0][0] = 0x13; px_kl[i][0] = 1; memcpy(px_v[i][0], it[0], il[0]); px_vl[i][0] = il[0]; px_n[i] = 1;
            } else if (nit >= 3 && il[nit-1] >= 33){
                unsigned char keys[SRW_TAP_MAXKEYS][32]; int kth = 0;
                int nk = srw_tap_leaf_keys(it[nit-2], il[nit-2], keys, &kth);
                unsigned char lh[32]; srw_tapleaf_hash(lh, it[nit-1][0] & 0xfe, it[nit-2], il[nit-2]);
                for (int a = 0; a < nk && px_n[i] < PX_MAX; a++){
                    int idx = (nk == 1 && kth == 1) ? 0 : (nk - 1 - a);
                    if (idx >= nit - 2 || (il[idx] != 64 && il[idx] != 65)) continue;
                    int n2 = px_n[i]; px_k[i][n2][0] = 0x14; memcpy(px_k[i][n2]+1, keys[a], 32); memcpy(px_k[i][n2]+33, lh, 32); px_kl[i][n2] = 65;
                    memcpy(px_v[i][n2], it[idx], il[idx]); px_vl[i][n2] = il[idx]; px_n[i]++;
                }
            }
        } else {
            /* PARTIAL_SIG extraction: P2WPKH witness [sig, pub] or P2PKH
             * scriptSig push(sig) push(pub) */
            const unsigned char* sig = NULL; unsigned long sigl = 0;
            const unsigned char* pub = NULL; unsigned long publ = 0;
            if (sin[i].witems == 2 && sin[i].witlen > 2){
                const unsigned char* q = sin[i].wit; unsigned long cc;
                unsigned long c0 = srw_varint(q, &cc); q += cc;   /* count (=2) */
                (void)c0;
                sigl = srw_varint(q, &cc); q += cc; sig = q; q += sigl;
                publ = srw_varint(q, &cc); q += cc; pub = q;
            } else if (sin[i].sslen > 2){
                const unsigned char* q = sin[i].ss;
                sigl = q[0]; sig = q + 1;
                if (1 + sigl < sin[i].sslen){ publ = q[1+sigl]; pub = q + 2 + sigl; }
            }
            if (!sig || !pub || sigl > 79 || (publ != 33 && publ != 65)){
                /* a partially signed multisig under finalize=true: nothing
                 * final to write and no per-key partial this node can name
                 * without verifying each signature -- the input is left as
                 * supplied and the result says complete=false */
                if (rec_state[i] == 1) continue;   /* partial multisig/miniscript: the Updater's fields stay, no per-key partial is named (see _sigs below) */
                rj_free(sres); *ec = -8;
                *em = "finalize=false: partial-signature extraction is supported only for "
                      "P2WPKH, P2PKH and P2TR inputs on this node";
                return 0;
            }
            px_k[i][0][0] = 0x02; memcpy(px_k[i][0]+1, pub, publ); px_kl[i][0] = 1 + publ;
            memcpy(px_v[i][0], sig, sigl); px_vl[i][0] = sigl; px_n[i] = 1;
        }
    }

    static unsigned char out[220000]; long o = 0;
    out[o++]=0x70; out[o++]=0x73; out[o++]=0x62; out[o++]=0x74; out[o++]=0xff;
    { long m = psbt_ser_map_b(out + o, (long)sizeof out - o, gkv, gn);
      if (m < 0){ rj_free(sres); *ec=-22; *em="PSBT too large"; return 0; } o += m; }
    for (int i = 0; i < n_in; i++){
        psbt_kv keep[FIN_MAXKV]; int kn = 0;
        int finalized = fsslen[i] || fwitlen[i];
        for (int k2 = 0; k2 < in_n[i] && kn < FIN_MAXKV; k2++){
            unsigned char t = ikv[i][k2].kl ? ikv[i][k2].k[0] : 0xff;
            if (finalized && (t==0x02||t==0x03||t==0x04||t==0x05||t==0x06||t==0x07||t==0x08||(t>=0x13&&t<=0x1c)))
                continue;
            /* a partial we produce replaces the same key already present */
            { int dup = 0; for (int q = 0; q < px_n[i]; q++) if (ikv[i][k2].kl == px_kl[i][q] && !memcmp(ikv[i][k2].k, px_k[i][q], px_kl[i][q])) dup = 1; if (dup) continue; }
            keep[kn++] = ikv[i][k2];
        }
        if (!finalized){   /* the delegate's own signatures become PARTIAL_SIG / TAP_SCRIPT_SIG entries */
            for (int q = 0; q < sg_n[i] && px_n[i] < PX_MAX; q++){
                int dup = 0; for (int z = 0; z < px_n[i]; z++) if (px_kl[i][z] == sg_kl[i][q] && !memcmp(px_k[i][z], sg_k[i][q], sg_kl[i][q])) dup = 1;
                if (dup) continue;
                memcpy(px_k[i][px_n[i]], sg_k[i][q], sg_kl[i][q]); px_kl[i][px_n[i]] = sg_kl[i][q];
                memcpy(px_v[i][px_n[i]], sg_v[i][q], sg_vl[i][q]); px_vl[i][px_n[i]] = sg_vl[i][q]; px_n[i]++;
            }
            /* ...and replace the same keys already in the map (a partial from a previous pass) */
            int kn2 = 0; for (int z = 0; z < kn; z++){ int rep = 0; for (int q = 0; q < px_n[i]; q++) if (keep[z].kl == px_kl[i][q] && !memcmp(keep[z].k, px_k[i][q], px_kl[i][q])) rep = 1; if (!rep) keep[kn2++] = keep[z]; } kn = kn2;
        }
        static psbt_kv extra[PX_MAX + 2]; int en = 0;
        static unsigned char k7 = 0x07, k8 = 0x08;
        if (fsslen[i]){ extra[en].k=&k7; extra[en].kl=1; extra[en].v=fss[i]; extra[en].vl=fsslen[i]; en++; }
        if (fwitlen[i]){ extra[en].k=&k8; extra[en].kl=1; extra[en].v=fwit[i]; extra[en].vl=fwitlen[i]; en++; }
        for (int q = 0; q < px_n[i]; q++){ extra[en].k=px_k[i][q]; extra[en].kl=px_kl[i][q]; extra[en].v=px_v[i][q]; extra[en].vl=px_vl[i][q]; en++; }
        for (int k2 = 0; k2 < en && kn < FIN_MAXKV; k2++) keep[kn++] = extra[k2];
        long m = psbt_ser_map_b(out + o, (long)sizeof out - o, keep, kn);
        if (m < 0){ rj_free(sres); *ec=-22; *em="PSBT too large"; return 0; }
        o += m;
    }
    for (unsigned long i = 0; i < n_out && i < FIN_MAXIO; i++){
        long m = psbt_ser_map_b(out + o, (long)sizeof out - o, okv[i], out_n[i]);
        if (m < 0){ rj_free(sres); *ec=-22; *em="PSBT too large"; return 0; }
        o += m;
    }

    char* b = psbt_b64_out(out, o, &vm);
    if (!b){ rj_free(sres); *ec=-7; *em="oom"; return 0; }
    rj_val* r = rj_obj();
    rj_obj_set(r, "psbt", rj_str(b));
    rj_obj_set(r, "complete", rj_bool(complete));
    if (complete && finalize) rj_obj_set(r, "hex", rj_str(shexbuf));
    free(b);
    rj_free(sres);
    *result = r;
    return 1;
}

static int wallet_psbt_signer(rj_val* fwd, void* ctx, long* ec, const char** em, rj_val** sres){
    return cmd_signrawtransactionwithwallet(fwd, (const rpc_wallet*)ctx, ec, em, sres);
}
/* MuSig2 key oracle for the wallet: O(log N) lookup across the full dynamic
 * keyset + imported HD keys, deriving only the matching private key on demand. */
static int wallet_musig_keyfn(void* vctx, const unsigned char pub33[33], unsigned char priv[32]){
    const rpc_wallet* w = (const rpc_wallet*)vctx;
    if (!w || !w->seed) return 0;
    return rpc_wops_derive_priv_for_pubkey(w, pub33, priv);
}
int rpc_cmd_walletprocesspsbt(const rj_val* params, const rpc_wallet* w,
                              long* ec, const char** em, rj_val** result){
    extern int rpc_wops_watchonly(void);
    extern int rpc_signer_configured(void) __attribute__((weak));
    extern int rpc_signer_signtx(const char*, const char*, char**, long*, const char**) __attribute__((weak));
    const char* b64 = rpc_param_str(params, 0, ec, em); if (!b64) return 0;
    int sign = 1, finalize = 1;
    if (params->nitems >= 2 && params->items[1]->typ == RJ_BOOL) sign = params->items[1]->str[0]=='1';
    const char* sht = (params->nitems >= 3 && params->items[2]->typ == RJ_STR) ? params->items[2]->str : NULL;
    if (params->nitems >= 5 && params->items[4]->typ == RJ_BOOL) finalize = params->items[4]->str[0]=='1';
    int watch = rpc_wops_watchonly() && (!w || !w->seed);
    if (!watch && (!w || !w->seed)){ *ec = RPC_NO_WALLET_CODE; *em = RPC_NO_WALLET_MSG; return 0; }
    /* ==== Updater from the wallet's own descriptors (listdescriptors): scripts, origins, taproot fields ==== */
    static dpp_desc_t* g_wupd_dv; static int g_wupd_nd; g_wupd_nd = 0;
    { rj_val* ld = NULL; long e2 = 0; const char* m2 = NULL; rj_val* np = rj_arr();
      if (rpc_wops_dispatch("listdescriptors", np, w, &ld, &e2, &m2) && ld){
          rj_val* arr = rj_obj_get(ld, "descriptors");
          static descr_t wdescs[16]; static dpp_desc_t wdv[16]; int wnd = 0;
          for (unsigned long i = 0; arr && i < arr->nitems && wnd < 16; i++){
              rj_val* e = arr->items[i]; rj_val* ds = rj_obj_get(e, "desc"); rj_val* rg = rj_obj_get(e, "range");
              if (!ds || ds->typ != RJ_STR) continue;
              char err[256]; if (!descr_parse(ds->str, &wdescs[wnd], err, sizeof err)) continue;
              long lo = 0, hi = 0;
              if (wdescs[wnd].ranged){ hi = 1000; if (rg && rg->typ == RJ_ARR && rg->nitems == 2){ lo = strtol(rg->items[0]->str, NULL, 10); hi = strtol(rg->items[1]->str, NULL, 10); } if (hi - lo > 5000) hi = lo + 5000; }
              wdv[wnd].d = &wdescs[wnd]; wdv[wnd].lo = lo; wdv[wnd].hi = hi; wnd++;
          }
          g_wupd_dv = wdv; g_wupd_nd = wnd;
      }
      if (ld) rj_free(ld);
      rj_free(np); }
    if (watch){
        /* Watch-only wallet: run descriptor Updater pass (fills witness_utxo,
         * bip32_derivation, tap_bip32_derivation, redeem_script). */
        rj_val* upd = NULL;
        if (!psbt_process(b64, 0, sht, 0, wallet_psbt_signer, (void*)w, wallet_musig_keyfn, g_wupd_dv, g_wupd_nd, ec, em, &upd))
            return 0;
        if (!sign){
            *result = upd;
            return 1;
        }
        /* sign=true on watch-only: delegate signing to configured HWI signer (-signer=<cmd>). */
        if (!(&rpc_signer_configured) || !rpc_signer_configured || !rpc_signer_configured() ||
            !(&rpc_signer_signtx) || !rpc_signer_signtx){
            rj_free(upd);
            *ec = -4;
            *em = "Error: Private keys are disabled for this wallet (pass sign=false to export PSBT or configure -signer=<cmd>)";
            return 0;
        }
        rj_val* up_psbt = rj_obj_get(upd, "psbt");
        const char* to_sign = (up_psbt && up_psbt->typ == RJ_STR && up_psbt->str) ? up_psbt->str : b64;
        char* signed_b64 = NULL;
        if (!rpc_signer_signtx(NULL, to_sign, &signed_b64, ec, em)){
            rj_free(upd);
            return 0;
        }
        rj_free(upd);
        if (finalize){
            rj_val* fp = rj_arr(); rj_arr_push(fp, rj_str(signed_b64));
            rj_val* fr = NULL; long fec = 0; const char* fem = NULL;
            int frc = cmd_finalizepsbt(fp, &fec, &fem, &fr);
            rj_free(fp);
            if (frc == 1 && fr){
                rj_val* comp = rj_obj_get(fr, "complete");
                rj_val* fhex = rj_obj_get(fr, "hex");
                rj_val* fpsbt = rj_obj_get(fr, "psbt");
                rj_val* o = rj_obj();
                rj_obj_set(o, "psbt", rj_str((fpsbt && fpsbt->typ == RJ_STR && fpsbt->str) ? fpsbt->str : signed_b64));
                rj_obj_set(o, "complete", rj_bool(comp && comp->str && comp->str[0] == '1'));
                if (fhex && fhex->typ == RJ_STR && fhex->str) rj_obj_set(o, "hex", rj_str(fhex->str));
                rj_free(fr);
                free(signed_b64);
                *result = o;
                return 1;
            }
            if (fr) rj_free(fr);
        }
        rj_val* o = rj_obj();
        rj_obj_set(o, "psbt", rj_str(signed_b64));
        rj_obj_set(o, "complete", rj_bool(0));
        free(signed_b64);
        *result = o;
        return 1;
    }
    int rc = psbt_process(b64, sign, sht, finalize, wallet_psbt_signer, (void*)w, wallet_musig_keyfn, g_wupd_dv, g_wupd_nd, ec, em, result);
    return rc;
}

/* ==== descriptorprocesspsbt ==============================================
 * Core's wallet-less Signer: the private keys come from the descriptors
 * themselves (WIF keys, or xprv-derived at the index whose expansion IS an
 * input's scriptPubKey). For every prevtx the PSBT supplied, the descriptor
 * and index that produce its script are found by expansion, that
 * descriptor's private keys at that index go to signrawtransactionwithkey,
 * and a sh() descriptor's redeemScript is supplied alongside. Inputs no
 * descriptor covers stay unsigned and the result reports complete=false,
 * as Core does. The script forms that can be signed are the raw signer's:
 * P2PKH, P2WPKH, P2SH-P2WPKH. */
#include "descriptor.h"
#include "psbt_update.h"
typedef struct { dpp_desc_t* v; int n; } dpp_ctx_t;
static void dpp_wif(char* out, const unsigned char priv[32], int compressed){
    unsigned char pay[34]; pay[0] = 0x80; memcpy(pay+1, priv, 32); pay[33] = 1;   /* the raw signer reads the 0x80 form on every chain */
    base58check_encode(out, pay, compressed ? 34 : 33);
}
static int dpp_signer(rj_val* fwd, void* vctx, long* ec, const char** em, rj_val** sres){
    dpp_ctx_t* c = (dpp_ctx_t*)vctx;
    rj_val* keys = rj_arr();
    rj_val* pv = (fwd->nitems >= 2 && fwd->items[1]->typ == RJ_ARR) ? rj_clone(fwd->items[1]) : rj_arr();
    int nkeys = 0;
    for (unsigned long i = 0; i < pv->nitems; i++){
        rj_val* e = pv->items[i]; rj_val* sh = rj_obj_get(e, "scriptPubKey");
        if (!sh || sh->typ != RJ_STR) continue;
        unsigned char spk[128]; size_t shl = strlen(sh->str);
        if ((shl & 1) || shl/2 > sizeof spk || !hex_to_bytes(spk, sh->str, shl)) continue;
        int done = 0;
        for (int di = 0; di < c->n && !done; di++){
            descr_t* d = c->v[di].d;
            for (long idx = c->v[di].lo; idx <= c->v[di].hi && !done; idx++){
                descr_spk_t sp[4]; int n = descr_expand(d, idx, sp, 4);
                for (int q = 0; q < n && !done; q++){
                    if (sp[q].len != (int)(shl/2) || memcmp(sp[q].spk, spk, (size_t)sp[q].len)) continue;
                    done = 1;
                    rj_val* pubs = rj_arr();
                    for (int k = 0; k < d->nk && nkeys < 64; k++){
                        unsigned char priv[32]; int comp = 1;
                        { unsigned char pub[65]; int pl; if (descr_key_pub_at(d, k, idx, pub, &pl) && pl == 33){ char ph[67]; bin_to_hex(ph, pub, 33); rj_arr_push(pubs, rj_str(ph)); } }
                        if (!descr_key_priv_at(d, k, idx, priv, &comp)) continue;
                        char wif[64]; dpp_wif(wif, priv, comp); rj_arr_push(keys, rj_str(wif)); nkeys++;
                    }
                    if (pubs->nitems && !rj_obj_get(e, "pubkeys")) rj_obj_set(e, "pubkeys", pubs); else rj_free(pubs);
                    unsigned char inner[1400]; int which = 0;
                    int il = descr_inner_script_at(d, idx, inner, (int)sizeof inner, &which);
                    if (il > 0 && which == 1 && !rj_obj_get(e, "redeemScript")){
                        char* h = malloc((size_t)il * 2 + 1);
                        if (h){ bin_to_hex(h, inner, (size_t)il); rj_obj_set(e, "redeemScript", rj_str(h)); free(h); }
                    }
                    if (il > 0 && (which == 2 || which == 3) && !rj_obj_get(e, "witnessScript")){
                        char* h = malloc((size_t)il * 2 + 1);
                        if (h){ bin_to_hex(h, inner, (size_t)il); rj_obj_set(e, "witnessScript", rj_str(h)); free(h); }
                        if (which == 3 && !rj_obj_get(e, "redeemScript")){          /* sh(wsh(...)): redeemScript = 0 <sha256(ws)> */
                            unsigned char rd[34]; rd[0] = 0x00; rd[1] = 0x20; sha256_full(rd + 2, inner, (unsigned long)il);
                            char rh[69]; bin_to_hex(rh, rd, 34); rj_obj_set(e, "redeemScript", rj_str(rh));
                        }
                    }
                }
            }
        }
    }
    rj_val* f2 = rj_arr();
    rj_arr_push(f2, rj_str(fwd->items[0]->str));
    rj_arr_push(f2, keys);
    rj_arr_push(f2, pv);
    if (fwd->nitems >= 3 && fwd->items[2]->typ == RJ_STR) rj_arr_push(f2, rj_str(fwd->items[2]->str));
    int rc = cmd_signrawtransactionwithkey(f2, ec, em, sres);
    rj_free(f2);
    return rc;
}
/* MuSig2 key oracle for descriptorprocesspsbt: any key of any supplied
 * descriptor, at any index of its range (a participant's key is handed in
 * as its own descriptor, e.g. tr(<xprv>/0/<wildcard>) or pk(<WIF>)) */
static int dpp_musig_keyfn(void* vctx, const unsigned char pub33[33], unsigned char priv[32]){
    dpp_ctx_t* c = (dpp_ctx_t*)vctx;
    for (int di = 0; di < c->n; di++){
        descr_t* d = c->v[di].d;
        for (long idx = c->v[di].lo; idx <= c->v[di].hi; idx++)
            for (int k = 0; k < d->nk; k++){
                unsigned char pub[65]; int pl = 0;
                if (!descr_key_pub_at(d, k, idx, pub, &pl) || pl != 33 || memcmp(pub, pub33, 33)) continue;
                int comp = 1; if (descr_key_priv_at(d, k, idx, priv, &comp)) return 1;
            }
    }
    return 0;
}
/* descriptorprocesspsbt's Updater step for musig() (2026-09-01): for every
 * input whose witness_utxo is a tr(musig(...)) / rawtr(musig(...)) expansion
 * of one of the descriptors, add what Core's UpdatePSBTInput adds and the
 * MuSig2 signer consumes: PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS (0x1a, keyed by
 * the untweaked, underived aggregate; the sorted participants), a
 * PSBT_IN_TAP_BIP32_DERIVATION (0x16) for the derived key with fingerprint
 * hash160(aggregate)[0..4] and the musig() path (only when there is one),
 * and PSBT_IN_TAP_INTERNAL_KEY (0x17) for tr(). Fields already present are
 * left alone. Returns a malloc'd base64 PSBT, or NULL when nothing changed. */
static char* dpp_musig_update(const char* b64, dpp_desc_t* dv, int nd){
    static unsigned char buf[200000]; long blen = 0;
    if (!crt_b64dec(b64, buf, sizeof buf, &blen) || blen < 5 || memcmp(buf, "psbt\xff", 5)) return NULL;
    long p = 5;
    static psbt_kv gkv[FIN_MAXKV]; int gn = psbt_parse_map(buf, blen, &p, gkv, FIN_MAXKV);
    const psbt_kv* utxk = fin_find(gkv, gn, 0x00); if (!utxk) return NULL;
    static crt_in_t uin[FIN_MAXIO]; int n_in, sw; unsigned long ost, oen;
    if (!crt_walk(utxk->v, utxk->vl, uin, FIN_MAXIO, &n_in, &ost, &oen, &sw)) return NULL;
    static psbt_kv ikv[FIN_MAXIO][FIN_MAXKV]; static int in_n[FIN_MAXIO];
    for (int i = 0; i < n_in; i++) in_n[i] = psbt_parse_map(buf, blen, &p, ikv[i], FIN_MAXKV);
    unsigned long n_out; { unsigned long cc; n_out = srw_varint(utxk->v + ost, &cc); }
    static psbt_kv okv[FIN_MAXIO][FIN_MAXKV]; static int out_n[FIN_MAXIO];
    for (unsigned long i = 0; i < n_out && i < FIN_MAXIO; i++) out_n[i] = psbt_parse_map(buf, blen, &p, okv[i], FIN_MAXKV);
    /* new field storage: at most one aggregate per input */
    static unsigned char k1a[FIN_MAXIO][34], v1a[FIN_MAXIO][33 * MUSIG2_MAX_KEYS], k16[FIN_MAXIO][33], v16[FIN_MAXIO][1 + 4 + 4 * 40], k17[FIN_MAXIO], v17[FIN_MAXIO][32];
    static unsigned char k16p[FIN_MAXIO][MUSIG2_MAX_KEYS][33], v16p[FIN_MAXIO][MUSIG2_MAX_KEYS][5 + 4 * (DESCR_MAX_PATH * 2 + 1)];
    int changed = 0;
    for (int i = 0; i < n_in; i++){
        unsigned long long amount; const unsigned char* spk; unsigned long spklen;
        if (!mu_witness_utxo(ikv[i], in_n[i], &amount, &spk, &spklen)) continue;
        if (spklen != 34 || spk[0] != 0x51 || spk[1] != 0x20) continue;
        if (fin_find(ikv[i], in_n[i], 0x1a)) continue;                        /* already updated */
        for (int di = 0; di < nd; di++){
            descr_t* d = dv[di].d; int kx = descr_top_key(d);
            if (kx < 0 || d->keys[kx].kind != DK_MUSIG) continue;
            int is_tr = d->nodes[d->root].type == DN_TR;
            if (is_tr && d->nodes[d->root].child[0] >= 0) continue;           /* key-path musig with a script tree: not updated here */
            int hit = 0;
            for (long idx = dv[di].lo; idx <= dv[di].hi && !hit; idx++){
                descr_spk_t sp[4]; if (descr_expand(d, idx, sp, 4) != 1 || sp[0].len != 34 || memcmp(sp[0].spk, spk, 34)) continue;
                unsigned char agg[33], parts[MUSIG2_MAX_KEYS][33], der[33]; int np = 0, plen = 0; unsigned path[40];
                if (!descr_musig_info(d, kx, idx, agg, parts, &np, der, path, &plen)) break;
                hit = 1;
                k1a[i][0] = 0x1a; memcpy(k1a[i] + 1, agg, 33); memcpy(v1a[i], parts, (size_t)np * 33);
                if (in_n[i] + 3 > FIN_MAXKV) break;
                ikv[i][in_n[i]].k = k1a[i]; ikv[i][in_n[i]].kl = 34; ikv[i][in_n[i]].v = v1a[i]; ikv[i][in_n[i]].vl = (unsigned long)np * 33; in_n[i]++;
                if (plen > 0){
                    k16[i][0] = 0x16; memcpy(k16[i] + 1, der + 1, 32);
                    unsigned char fp[20]; hash160(fp, agg, 33);
                    v16[i][0] = 0; memcpy(v16[i] + 1, fp, 4);
                    for (int t = 0; t < plen; t++){ unsigned char* z = v16[i] + 5 + 4 * t; z[0] = (unsigned char)path[t]; z[1] = (unsigned char)(path[t] >> 8); z[2] = (unsigned char)(path[t] >> 16); z[3] = (unsigned char)(path[t] >> 24); }
                    int dup = 0; for (int q = 0; q < in_n[i]; q++) if (ikv[i][q].kl == 33 && ikv[i][q].k[0] == 0x16 && !memcmp(ikv[i][q].k + 1, der + 1, 32)) dup = 1;
                    if (!dup){ ikv[i][in_n[i]].k = k16[i]; ikv[i][in_n[i]].kl = 33; ikv[i][in_n[i]].v = v16[i]; ikv[i][in_n[i]].vl = 5 + 4 * (unsigned long)plen; in_n[i]++; }
                }
                if (is_tr && !fin_find(ikv[i], in_n[i], 0x17)){
                    k17[i] = 0x17; memcpy(v17[i], der + 1, 32);
                    ikv[i][in_n[i]].k = &k17[i]; ikv[i][in_n[i]].kl = 1; ikv[i][in_n[i]].v = v17[i]; ikv[i][in_n[i]].vl = 32; in_n[i]++;
                }
                /* one TAP_BIP32_DERIVATION per participant, as Core's UpdatePSBTInput writes them: the
                 * key's origin when it has one, else the xpub's own fingerprint + path, else the bare
                 * key's hash160 prefix with an empty path -- what lets every signer find its key */
                const descr_key_t* mk = &d->keys[kx];
                for (int q = 0; q < mk->musig_n && in_n[i] + 1 <= FIN_MAXKV; q++){
                    const descr_key_t* pkey = &d->keys[mk->musig_parts[q]];
                    unsigned char ppub[65]; int ppl = 0;
                    if (!descr_key_pub_at(d, mk->musig_parts[q], idx, ppub, &ppl) || ppl != 33) continue;
                    unsigned char* kk = k16p[i][q]; unsigned char* vv = v16p[i][q];
                    kk[0] = 0x16; memcpy(kk + 1, ppub + 1, 32);
                    int dup = 0; for (int z = 0; z < in_n[i]; z++) if (ikv[i][z].kl == 33 && ikv[i][z].k[0] == 0x16 && !memcmp(ikv[i][z].k + 1, ppub + 1, 32)) dup = 1;
                    if (dup) continue;
                    unsigned pp[DESCR_MAX_PATH * 2 + 1]; int pn = 0;
                    vv[0] = 0;
                    if (pkey->has_origin){ memcpy(vv + 1, pkey->origin_fp, 4); for (int z = 0; z < pkey->origin_len && pn < DESCR_MAX_PATH * 2; z++) pp[pn++] = pkey->origin[z]; }
                    else { unsigned char h[20]; hash160(h, pkey->pub, (pkey->kind == DK_XPUB || pkey->kind == DK_XPRV) ? 33 : pkey->publen); memcpy(vv + 1, h, 4); }
                    if (pkey->kind == DK_XPUB || pkey->kind == DK_XPRV){
                        for (int z = 0; z < pkey->pathlen && pn < DESCR_MAX_PATH * 2; z++) pp[pn++] = pkey->path[z];
                        if (pkey->ranged && pn < DESCR_MAX_PATH * 2) pp[pn++] = (unsigned)idx | (pkey->range_hard ? 0x80000000u : 0);
                    }
                    for (int z = 0; z < pn; z++){ unsigned char* w = vv + 5 + 4 * z; w[0] = (unsigned char)pp[z]; w[1] = (unsigned char)(pp[z] >> 8); w[2] = (unsigned char)(pp[z] >> 16); w[3] = (unsigned char)(pp[z] >> 24); }
                    ikv[i][in_n[i]].k = kk; ikv[i][in_n[i]].kl = 33; ikv[i][in_n[i]].v = vv; ikv[i][in_n[i]].vl = 5 + 4 * (unsigned long)pn; in_n[i]++;
                }
                changed = 1;
            }
            if (hit) break;
        }
    }
    if (!changed) return NULL;
    static unsigned char out[220000]; long o = 0;
    memcpy(out, "psbt\xff", 5); o = 5;
    { long m = psbt_ser_map_b(out + o, (long)sizeof out - o, gkv, gn); if (m < 0) return NULL; o += m; }
    for (int i = 0; i < n_in; i++){ long m = psbt_ser_map_b(out + o, (long)sizeof out - o, ikv[i], in_n[i]); if (m < 0) return NULL; o += m; }
    for (unsigned long i = 0; i < n_out && i < FIN_MAXIO; i++){ long m = psbt_ser_map_b(out + o, (long)sizeof out - o, okv[i], out_n[i]); if (m < 0) return NULL; o += m; }
    char* b = malloc((size_t)((o + 2) / 3) * 4 + 1); if (!b) return NULL;
    crt_b64(b, out, o);
    return b;
}

/* Attach prevtxs UTXO metadata (witness_utxo, optional non_witness_utxo,
 * redeemScript) to a PSBT for walletcreatefundedpsbt / HWI hardware signers. */
int rpc_psbt_attach_utxos(const char* b64, const rj_val* pv,
                          const unsigned char* const* nwus, const unsigned long* nwulens, int n_nwu,
                          char** out_b64, long* ec, const char** em){
    *out_b64 = NULL;
    if (!b64 || !pv || pv->typ != RJ_ARR) return 0;
    static unsigned char buf[400000]; long blen = 0; psbt_v2meta vm;
    if (!psbt_load(b64, buf, sizeof buf, &blen, &vm, ec, em)) return 0;
    long p = 5;
    static psbt_kv gkv[FIN_MAXKV]; int gn = psbt_parse_map(buf, blen, &p, gkv, FIN_MAXKV);
    const psbt_kv* utxk = fin_find(gkv, gn, 0x00);
    if (!utxk){ *ec = -22; *em = "TX decode failed"; return 0; }
    static crt_in_t uin[FIN_MAXIO]; int n_in = 0, sw = 0; unsigned long ost = 0, oen = 0;
    if (!crt_walk(utxk->v, utxk->vl, uin, FIN_MAXIO, &n_in, &ost, &oen, &sw)){
        *ec = -22; *em = "TX decode failed"; return 0;
    }
    static psbt_kv ikv[FIN_MAXIO][FIN_MAXKV]; static int in_n[FIN_MAXIO];
    for (int i = 0; i < n_in; i++) in_n[i] = psbt_parse_map(buf, blen, &p, ikv[i], FIN_MAXKV);
    unsigned long n_out = 0; { unsigned long cc; n_out = srw_varint(utxk->v + ost, &cc); }
    static psbt_kv okv[FIN_MAXIO][FIN_MAXKV]; static int out_n[FIN_MAXIO];
    for (unsigned long i = 0; i < n_out && i < FIN_MAXIO; i++)
        out_n[i] = psbt_parse_map(buf, blen, &p, okv[i], FIN_MAXKV);

    static unsigned char wu_buf[FIN_MAXIO][160]; static unsigned long wu_len[FIN_MAXIO];
    static unsigned char rd_buf[FIN_MAXIO][128]; static unsigned long rd_len[FIN_MAXIO];
    static unsigned char K0 = 0x00, K1 = 0x01, K4 = 0x04;
    for (int i = 0; i < n_in; i++){
        wu_len[i] = 0; rd_len[i] = 0;
        if ((unsigned long)i >= pv->nitems || !pv->items[i] || pv->items[i]->typ != RJ_OBJ) continue;
        rj_val* e = pv->items[i];
        rj_val* spk_v = rj_obj_get(e, "scriptPubKey");
        rj_val* amt_v = rj_obj_get(e, "amount");
        rj_val* rd_v  = rj_obj_get(e, "redeemScript");
        if (spk_v && spk_v->typ == RJ_STR && spk_v->str && amt_v && amt_v->str){
            size_t hl = strlen(spk_v->str);
            if (!(hl & 1) && hl > 0 && hl/2 <= 128){
                unsigned char spk[128];
                if (hex_to_bytes(spk, spk_v->str, hl)){
                    long long sat = rpc_amount_to_sat(amt_v->str);
                    if (sat >= 0){
                        unsigned long o = 0;
                        for (int b = 0; b < 8; b++) wu_buf[i][o++] = (unsigned char)(((unsigned long long)sat) >> (8*b));
                        o += (unsigned long)crt_varint(wu_buf[i] + o, (unsigned long long)(hl/2));
                        memcpy(wu_buf[i] + o, spk, hl/2); o += (unsigned long)(hl/2);
                        wu_len[i] = o;
                    }
                }
            }
        }
        if (rd_v && rd_v->typ == RJ_STR && rd_v->str){
            size_t hl = strlen(rd_v->str);
            if (!(hl & 1) && hl > 0 && hl/2 <= sizeof rd_buf[i]){
                if (hex_to_bytes(rd_buf[i], rd_v->str, hl)) rd_len[i] = (unsigned long)(hl/2);
            }
        }
    }

    static unsigned char out[400000]; long o = 0;
    memcpy(out, "psbt\xff", 5); o = 5;
    { long m = psbt_ser_map_b(out + o, (long)sizeof out - o, gkv, gn);
      if (m < 0){ *ec=-22; *em="PSBT too large"; return 0; } o += m; }
    for (int i = 0; i < n_in; i++){
        psbt_kv keep[FIN_MAXKV]; int kn = 0;
        for (int k = 0; k < in_n[i] && kn < FIN_MAXKV; k++) keep[kn++] = ikv[i][k];
        if (nwus && nwulens && i < n_nwu && nwus[i] && nwulens[i] > 0 && !fin_find(keep, kn, 0x00) && kn < FIN_MAXKV){
            keep[kn].k = &K0; keep[kn].kl = 1; keep[kn].v = nwus[i]; keep[kn].vl = nwulens[i]; kn++;
        }
        if (wu_len[i] && !fin_find(keep, kn, 0x01) && kn < FIN_MAXKV){
            keep[kn].k = &K1; keep[kn].kl = 1; keep[kn].v = wu_buf[i]; keep[kn].vl = wu_len[i]; kn++;
        }
        if (rd_len[i] && !fin_find(keep, kn, 0x04) && kn < FIN_MAXKV){
            keep[kn].k = &K4; keep[kn].kl = 1; keep[kn].v = rd_buf[i]; keep[kn].vl = rd_len[i]; kn++;
        }
        long m = psbt_ser_map_b(out + o, (long)sizeof out - o, keep, kn);
        if (m < 0){ *ec=-22; *em="PSBT too large"; return 0; }
        o += m;
    }
    for (unsigned long i = 0; i < n_out && i < FIN_MAXIO; i++){
        long m = psbt_ser_map_b(out + o, (long)sizeof out - o, okv[i], out_n[i]);
        if (m < 0){ *ec=-22; *em="PSBT too large"; return 0; }
        o += m;
    }
    char* b = psbt_b64_out(out, o, &vm);
    if (!b){ *ec = -7; *em = "oom"; return 0; }
    *out_b64 = b;
    return 1;
}
#define DPP_MAX_DESCS 16
/* the descriptors argument -> parsed descriptors with ranges; a multipath descriptor expands to one entry per path */
static int dpp_load_descs(const rj_val* da, descr_t* descs, dpp_desc_t* dv, int cap, int* nd_out, long* ec, const char** em){
    int nd = 0;
    static char perr[300];
    if ((int)da->nitems > cap){ *ec = -8; *em = "Too many descriptors"; return 0; }
    for (unsigned long i = 0; i < da->nitems; i++){
        const rj_val* o = da->items[i]; const char* ds = NULL; long lo = 0, hi = 1000;
        if (o->typ == RJ_STR) ds = o->str;
        else if (o->typ == RJ_OBJ){
            rj_val* dv0 = rj_obj_get(o, "desc"); if (dv0 && dv0->typ == RJ_STR) ds = dv0->str;
            rj_val* rv = rj_obj_get(o, "range");
            if (rv && rv->typ == RJ_NUM) hi = strtol(rv->str, NULL, 10);
            else if (rv && rv->typ == RJ_ARR && rv->nitems == 2 && rv->items[0]->typ == RJ_NUM && rv->items[1]->typ == RJ_NUM){
                lo = strtol(rv->items[0]->str, NULL, 10); hi = strtol(rv->items[1]->str, NULL, 10); }
        }
        if (!ds){ *ec = -8; *em = "Descriptor needs to be provided in scan object"; return 0; }
        char e[256];
        if (nd >= cap){ *ec = -8; *em = "Too many descriptors"; return 0; }
        if (!descr_parse(ds, &descs[nd], e, sizeof e)){ snprintf(perr, sizeof perr, "%s", e); *ec = -5; *em = perr; return 0; }
        if (!descs[nd].ranged){ lo = 0; hi = 0; }
        if (lo < 0 || hi < lo || hi - lo > 100000){ *ec = -8; *em = "Invalid range"; return 0; }
        dv[nd].d = &descs[nd]; dv[nd].lo = lo; dv[nd].hi = hi; nd++;
        /* BIP389: every further expansion is a descriptor of its own */
        for (int sel = 1; sel < descr_multipath_n(&descs[nd-1]); sel++){
            if (nd >= cap){ *ec = -8; *em = "Too many descriptors"; return 0; }
            descs[nd] = descs[nd-1]; descr_multipath_select(&descs[nd], sel);
            dv[nd].d = &descs[nd]; dv[nd].lo = lo; dv[nd].hi = hi; nd++;
        }
    }
    *nd_out = nd; return 1;
}
int rpc_cmd_descriptorprocesspsbt(const rj_val* params, long* ec, const char** em, rj_val** result){
    const char* b64 = rpc_param_str(params, 0, ec, em); if (!b64) return 0;
    if (params->nitems < 2 || params->items[1]->typ != RJ_ARR){ *ec = -8; *em = "descriptors must be an array of descriptor strings or {desc,range} objects"; return 0; }
    const char* sht = (params->nitems >= 3 && params->items[2]->typ == RJ_STR) ? params->items[2]->str : NULL;
    int finalize = 1;
    if (params->nitems >= 5 && params->items[4]->typ == RJ_BOOL) finalize = params->items[4]->str[0]=='1';
    static descr_t descs[DPP_MAX_DESCS]; static dpp_desc_t dv[DPP_MAX_DESCS]; int nd = 0;
    if (!dpp_load_descs(params->items[1], descs, dv, DPP_MAX_DESCS, &nd, ec, em)) return 0;
    dpp_ctx_t ctx = { dv, nd };
    /* ==== Updater (psbt_update.c): scripts, bip32 origins, taproot leaves/control blocks/derivs ==== */
    /* the Updater runs inside psbt_process, on the v0-shaped buffer, version preserved */
    int rc = psbt_process(b64, 1, sht, finalize, dpp_signer, &ctx, dpp_musig_keyfn, dv, nd, ec, em, result);
    return rc;
}

/* The wallet/util subset rpc_commands.c dispatches itself. At file scope
 * so `help` can enumerate it alongside the other modules' tables --
 * one list, no second copy to fall out of step. */
static const char* const WALLET_METHODS[] = {
        "getnewaddress","getrawchangeaddress","validateaddress","getaddressinfo",
        "gettxout","invalidateblock","reconsiderblock","listunspent","getbalance","decoderawtransaction",
        "signmessagewithprivkey","verifymessage","createrawtransaction","signrawtransactionwithkey","createpsbt","decodepsbt","converttopsbt","combinepsbt","joinpsbts","analyzepsbt",
        "listtransactions","gettransaction","getwalletinfo","getbalances",
        "signrawtransactionwithwallet","simulaterawtransaction",
        "combinerawtransaction","finalizepsbt","utxoupdatepsbt",
        "descriptorprocesspsbt",
    /* Control, plus the three singletons Core files elsewhere */
    "help","logging","getrpcinfo","getmemoryinfo","getopenrpcinfo","rpc.discover",
    "exportasmap","enumeratesigners",
    /* Core's hidden test category: served, though Core's help omits it */
    "echo","echojson","echoipc",
        /* createrawtransaction / signraw / sendraw are wired by the server card
         * which owns the tx-store lookup; the pure-wallet subset is dispatched
         * here. */
    NULL
};

/* ==== Core's Control category, plus the three singletons (2026-08-25) ====
 * These live here because rpc_commands.c is the only translation unit that
 * can see every module's method table, which `help` needs. */

/* Every method this node serves, merged from the four tables and sorted.
 * Built from the tables themselves, so a method added to a dispatcher shows
 * up here automatically and a hand-maintained second list cannot drift. */
#define CTL_MAXM 512
static int ctl_all_methods(const char* out[CTL_MAXM]){
    int n = 0;
    const char* m;
    for (int i = 0; (m = rpc_wallet_method_at(i)) != NULL && n < CTL_MAXM; i++) out[n++] = m;
    for (int i = 0; (m = rpc_wops_method_at(i))   != NULL && n < CTL_MAXM; i++) out[n++] = m;
    for (int i = 0; (m = rpc_node_method_at(i))   != NULL && n < CTL_MAXM; i++) out[n++] = m;
    for (int i = 0; (m = rpc_chain_method_at(i))  != NULL && n < CTL_MAXM; i++) out[n++] = m;
    /* insertion sort; n is ~150 and this runs once per help call */
    for (int i = 1; i < n; i++){
        const char* k = out[i]; int j = i - 1;
        while (j >= 0 && strcmp(out[j], k) > 0){ out[j+1] = out[j]; j--; }
        out[j+1] = k;
    }
    /* de-duplicate: a name could legitimately appear in two tables */
    int w = 0;
    for (int i = 0; i < n; i++){
        if (w > 0 && !strcmp(out[w-1], out[i])) continue;
        out[w++] = out[i];
    }
    return w;
}

/* help ( "command" )
 * Core answers with per-method usage text grouped by category. This node
 * carries neither -- the usage strings are ~150 hand-written blocks that
 * would have to be kept in step with the implementations by hand, and a
 * usage string that has drifted from its method is worse than none. What it
 * does have is the authoritative list of what it serves, taken from the
 * dispatch tables themselves. */
static int cmd_help(const rj_val* params, long* ec, const char** em, rj_val** result){
    const char* want = NULL;
    if (params && params->typ == RJ_ARR && params->nitems >= 1 &&
        params->items[0]->typ == RJ_STR && params->items[0]->str[0])
        want = params->items[0]->str;
    if (want){
        static char line[256];
        if (!rpc_known_method(want)){
            /* Core's exact text for an unknown command */
            snprintf(line, sizeof line, "help: unknown command: %s", want);
            *result = rj_str(line);
            return 1;
        }
        const char* doc = rpc_help_lookup(want);
        if (doc){
            static char full[1024];
            snprintf(full, sizeof full,
                     "%s\n\nSee docs/RPC_LIVE_NODE.md for node-specific notes and divergences.", doc);
            *result = rj_str(full);
            return 1;
        }
        snprintf(line, sizeof line,
                 "%s\n\nServed by bmcbitcoind. See docs/RPC_LIVE_NODE.md for "
                 "argument and result shapes.", want);
        *result = rj_str(line);
        return 1;
    }
    const char* all[CTL_MAXM];
    int n = ctl_all_methods(all);
    /* header + one line each */
    size_t cap = 512 + (size_t)n * 40;
    char* buf = malloc(cap);
    if (!buf){ *ec = -7; *em = "oom"; return 0; }
    int o = snprintf(buf, cap,
        "== Methods served by this node (%d) ==\n"
        "This list is generated from the dispatch tables, so it is exactly what\n"
        "will be answered. Per-method usage text is not carried here; see\n"
        "Core's own help for argument shapes and docs/RPC_LIVE_NODE.md for the\n"
        "places this node deliberately diverges or refuses.\n\n", n);
    for (int i = 0; i < n && o < (int)cap - 2; i++)
        o += snprintf(buf + o, cap - (size_t)o, "%s\n", all[i]);
    *result = rj_str(buf);
    free(buf);
    return 1;
}

/* The daemon's resolved debug-log name, pushed across by main.c (see
 * rpc_set_logpath in rpc_commands.h). Empty until then. */
static char g_rpc_logpath[512];
void rpc_set_logpath(const char* p){
    snprintf(g_rpc_logpath, sizeof g_rpc_logpath, "%s", p && *p ? p : "");
}

/* getrpcinfo -- Core reports the commands currently executing and the log
 * path. This node's RPC server accepts and services ONE connection at a time
 * on a single thread (rpc_server.c), so at the moment getrpcinfo runs it is
 * necessarily the only active command: the single-element array is the
 * complete truth here, not a simplification. */
static int cmd_getrpcinfo(rj_val** result){
    rj_val* cmds = rj_arr();
    rj_val* c = rj_obj();
    rj_obj_set(c, "method", rj_str("getrpcinfo"));
    rj_obj_set(c, "duration", rj_numf("%d", 0));
    rj_arr_push(cmds, c);
    rj_val* o = rj_obj();
    rj_obj_set(o, "active_commands", cmds);
    /* The log's NAME is the daemon's to know: it defaults to "debug.log"
     * (Core's -debuglogfile default, since 2026-09-06 -- it was
     * logs/bitcoind.log before that) and -debuglogfile= overrides it, with
     * "0" meaning /dev/null. Hardcoding "bitcoind.log" here reported a file
     * that had not existed for eleven days and ignored the override
     * entirely. main.c pushes the resolved name across with
     * rpc_set_logpath(); if nobody did (a tool linking rpc_commands.o
     * without the daemon), fall back to the documented default rather than
     * omitting the field. An absolute path is reported as-is; a relative one
     * is resolved against the cwd, which is the chain directory the daemon
     * chdir()s into. */
    { const char* name = g_rpc_logpath[0] ? g_rpc_logpath : "debug.log";
      if (name[0] == '/') rj_obj_set(o, "logpath", rj_str(name));
      else { char cwd[1024];
             if (getcwd(cwd, sizeof cwd)){
                 char path[1600];
                 snprintf(path, sizeof path, "%s/%s", cwd, name);
                 rj_obj_set(o, "logpath", rj_str(path));
             } }
    }
    *result = o;
    return 1;
}

/* logging ( ["include"] ["exclude"] )
 * node_log.asm emits eight fixed kinds (INFO HSHK HDRS BLOCK CONS STORE
 * ERROR SERVE) and has no runtime gate: every event is written
 * unconditionally, by design -- the logger holds no global mutable state so
 * it can link anywhere. The read form therefore reports this node's real
 * kinds, all true because they really are all emitted. The mutating form is
 * refused rather than accepted-and-ignored: a caller who turned a category
 * "off" and kept seeing it in the log would be worse off than one told the
 * switch does not exist. Note these are NOT Core's category names, because
 * they are not Core's categories. */
static int cmd_logging(const rj_val* params, long* ec, const char** em, rj_val** result){
    if (params && params->typ == RJ_ARR && params->nitems >= 1){
        *ec = -1;
        *em = "this node's logger (node_log.asm) has no runtime category gate: "
              "its eight kinds are always emitted, deliberately, so that it "
              "holds no global mutable state and can link anywhere. Call "
              "logging with no arguments to see them; there is nothing to "
              "switch on or off";
        return 0;
    }
    static const char* KINDS[] = { "info","hshk","hdrs","block","cons","store","error","serve" };
    rj_val* o = rj_obj();
    for (int i = 0; i < 8; i++) rj_obj_set(o, KINDS[i], rj_bool(1));
    *result = o;
    return 1;
}

/* getmemoryinfo ( "mode" )
 * Core's default mode reports its SECURE ALLOCATOR's locked pool. This node
 * has no secure allocator, so those six numbers describe nothing here and
 * are refused rather than zeroed. Mode "mallocinfo" is real: glibc's
 * malloc_info(3) emits the same XML Core forwards. Without glibc (macOS) it
 * is refused as Core refuses it there: -8 "mallocinfo mode not available". */
static int cmd_getmemoryinfo(const rj_val* params, long* ec, const char** em, rj_val** result){
    const char* mode = "stats";
    if (params && params->typ == RJ_ARR && params->nitems >= 1 &&
        params->items[0]->typ == RJ_STR) mode = params->items[0]->str;
    if (!strcmp(mode, "mallocinfo")){
#ifndef __GLIBC__
        /* No malloc_info(3) outside glibc (macOS). Core's rpc/node.cpp answers
         * exactly this when built without HAVE_MALLOC_INFO, which is every
         * non-glibc build, so a Mac node now refuses the way a Mac Core does. */
        *ec = -8; *em = "mallocinfo mode not available";
        return 0;
#else
        char* buf = NULL; size_t len = 0;
        FILE* f = open_memstream(&buf, &len);
        if (!f){ *ec = -7; *em = "oom"; return 0; }
        int r = malloc_info(0, f);
        fclose(f);
        if (r != 0){ free(buf); *ec = -1; *em = "malloc_info failed"; return 0; }
        *result = rj_str(buf ? buf : "");
        free(buf);
        return 1;
#endif
    }
    if (!strcmp(mode, "stats")){
        *ec = -1;
        *em = "getmemoryinfo \"stats\" reports Bitcoin Core's SECURE ALLOCATOR "
              "locked-page pool. This node has no secure allocator, so those "
              "numbers would describe nothing."
#ifdef __GLIBC__
              " Use mode \"mallocinfo\", which returns glibc's real malloc_info(3) XML"
#endif
              ;
        return 0;
    }
    *ec = -8; *em = "mode must be \"stats\" or \"mallocinfo\"";
    return 0;
}

/* ==== Core's hidden test category: echo, echojson, echoipc (2026-11-04) ====
 * Core Lightning's bcli plugin calls `echo` at startup to learn that the node
 * answers; until this node served it, CLN could not start against it.
 *
 * Measured against v31.1 on regtest (validation/echo_core_diff.py):
 *   - the result is the request's params array, verbatim (number text kept);
 *     absent, null or {} params give [];
 *   - more than ten arguments: -1 with the method's usage text;
 *   - named arguments arg0..arg9 land at their index, holes filled with null,
 *     trailing holes not added; a key named "args" holding an array supplies
 *     the leading positional values (any other "args" is ignored); an unknown
 *     name is -8 "Unknown named parameter X", a name given twice -8
 *     "Parameter X specified multiple times", a name also covered by "args" -8
 *     "Parameter X specified twice both as positional and named argument".
 *     This node has no general named-argument layer (every other method reads
 *     positional arrays only), so the transform lives here, for these methods.
 * echojson differs from echo only in bitcoin-cli's argument conversion; on
 * the server they are the same method.
 * One divergence, deliberate: Core's arg9 == "trigger_internal_bug" fires its
 * own CHECK_NONFATAL and returns an "Internal bug detected" report naming
 * Core's source file. That hook tests Core's bug reporting; here the string
 * is echoed like any other. */
static const char ECHO_USAGE_TAIL[] =
    " ( \"arg0\" \"arg1\" \"arg2\" \"arg3\" \"arg4\" \"arg5\" \"arg6\" \"arg7\" \"arg8\" \"arg9\" )\n\n"
    "Simply echo back the input arguments. This command is for testing.\n\n"
    "It will return an internal bug report when arg9='trigger_internal_bug' is passed.\n\n"
    "The difference between echo and echojson is that echojson has argument conversion "
    "enabled in the client-side table in bitcoin-cli and the GUI. There is no server-side difference.\n\n"
    "Arguments:\n"
    "1. arg0     (string, optional)\n"
    "2. arg1     (string, optional)\n"
    "3. arg2     (string, optional)\n"
    "4. arg3     (string, optional)\n"
    "5. arg4     (string, optional)\n"
    "6. arg5     (string, optional)\n"
    "7. arg6     (string, optional)\n"
    "8. arg7     (string, optional)\n"
    "9. arg8     (string, optional)\n"
    "10. arg9    (string, optional)\n";
static const char ECHOIPC_USAGE[] =
    "echoipc \"arg\"\n\n"
    "Echo back the input argument, passing it through a spawned process in a multiprocess build.\n"
    "This command is for testing.\n\n"
    "Arguments:\n"
    "1. arg    (string, required) The string to echo\n\n"
    "Result:\n"
    "\"str\"    (string) The echoed string.\n\n"
    "Examples:\n"
    "> bitcoin-cli echo \"Hello world\"\n"
    "> curl --user myusername --data-binary '{\"jsonrpc\": \"2.0\", \"id\": \"curltest\", "
    "\"method\": \"echo\", \"params\": [\"Hello world\"]}' -H 'content-type: application/json' "
    "http://127.0.0.1:8332/\n";

/* Named arguments (2026-11-06): Core's transformNamedArguments
 * (rpc/server.cpp), for every method in asm/rpc_argnames.h -- each method's
 * argument names in Core's order, generated from Core v31.1's help by
 * validation/gen_rpc_argnames.py. Until now only the echo methods converted
 * a params object (echo_positional, a subset of this, now echo_args below);
 * every other handler
 * reads a positional array and got the object unconverted.
 *
 * Core's rules, kept: names fill their positions; a gap BEFORE a named
 * argument becomes JSON null, a gap at the end stays absent; a named-only
 * name (an options object's field, '*' in the table) is gathered into an
 * object pushed at the options position, and a name given both ways there
 * is "conflicts with parameter"; "args" supplies the leading positional
 * values; a repeated name, a name given both positionally and by name, or
 * an unknown name answers -8 with Core's message. A method with no table
 * entry (one Core does not have) gets its object unchanged, as before;
 * Core looks the method up first, so an unknown one stays "Method not
 * found". params that is neither an array nor an object answers -32600
 * for every method, as Core's request parser does.
 *
 * Returns 1 with *out a new array, or *out NULL to use params as it is;
 * 0 with *ec and *em set. */
#include "rpc_argnames.h"
static int argnames_cmp(const void* k, const void* e){ return strcmp((const char*)k, ((const rpc_argnames_t*)e)->method); }
static const char* rpc_argnames_of(const char* method){
    const rpc_argnames_t* e = bsearch(method, RPC_ARGNAMES, sizeof RPC_ARGNAMES / sizeof RPC_ARGNAMES[0], sizeof RPC_ARGNAMES[0], argnames_cmp);
    return e ? e->names : NULL;
}
/* the unconsumed member whose key is one of the '|'-separated names in [p, p+len) */
static long named_find(const rj_val* params, const unsigned char* used, const char* p, size_t len){
    while (len){
        const char* bar = memchr(p, '|', len); size_t n = bar ? (size_t)(bar - p) : len;
        for (size_t i = 0; i < params->nmembers; i++)
            if (!used[i] && strlen(params->members[i].key) == n && !memcmp(params->members[i].key, p, n)) return (long)i;
        if (!bar) break;
        len -= n + 1; p = bar + 1;
    }
    return -1;
}
int rpc_named_params(const char* method, const rj_val* params, rj_val** out, long* ec, const char** em){
    static __thread char msg[192];
    *out = NULL;
    if (!params || params->typ == RJ_NULL || params->typ == RJ_ARR) return 1;
    if (params->typ != RJ_OBJ){ *ec = -32600; *em = "Params must be an array or object"; return 0; }
    const char* names = rpc_argnames_of(method);
    if (!names) return 1;
    for (size_t i = 0; i < params->nmembers; i++)
        for (size_t j = 0; j < i; j++)
            if (!strcmp(params->members[j].key, params->members[i].key)){
                snprintf(msg, sizeof msg, "Parameter %s specified multiple times", params->members[i].key);
                *ec = -8; *em = msg; return 0; }
    unsigned char used_small[64]; unsigned char* used = params->nmembers <= sizeof used_small ? used_small : calloc(params->nmembers, 1);
    if (!used){ *ec = -32603; *em = "out of memory"; return 0; }
    memset(used, 0, params->nmembers <= sizeof used_small ? sizeof used_small : params->nmembers);
    rj_val* arr = rj_arr(); rj_val* options = rj_obj();
    int hole = 0, initial_hole_size = 0, ok = 0;
    const char* initial_param = NULL; size_t initial_len = 0;
    for (const char* p = names; *p; ){
        const char* comma = strchr(p, ','); size_t len = comma ? (size_t)(comma - p) : strlen(p);
        int named_only = (*p == '*');
        const char* pat = named_only ? p + 1 : p; size_t plen = named_only ? len - 1 : len;
        long f = plen ? named_find(params, used, pat, plen) : -1;
        if (named_only){
            if (f >= 0){
                const char* key = params->members[f].key;
                if (rj_obj_get(options, key)){ snprintf(msg, sizeof msg, "Parameter %s specified multiple times", key); *ec = -8; *em = msg; goto done; }
                rj_obj_set(options, key, rj_clone(params->members[f].val)); used[f] = 1;
            }
        } else {
            if (options->nmembers || f >= 0){
                for (; hole > 0; hole--) rj_arr_push(arr, rj_null());
                if (!initial_param){ initial_param = pat; initial_len = plen; }
            } else {
                hole++;
                if (!arr->nitems) initial_hole_size = hole;
            }
            if (f >= 0){
                if (options->nmembers){
                    snprintf(msg, sizeof msg, "Parameter %s conflicts with parameter %s", params->members[f].key, options->members[0].key);
                    *ec = -8; *em = msg; goto done; }
                rj_arr_push(arr, rj_clone(params->members[f].val)); used[f] = 1;
            }
            if (options->nmembers){ rj_arr_push(arr, options); options = rj_obj(); }
        }
        if (!comma) break;
        p = comma + 1;
    }
    for (size_t i = 0; i < params->nmembers; i++){
        if (used[i] || strcmp(params->members[i].key, "args")) continue;
        used[i] = 1;                                   /* extracted whatever its type, as Core's */
        const rj_val* pos = params->members[i].val;
        if (pos->typ != RJ_ARR) break;
        if ((size_t)initial_hole_size < pos->nitems && initial_param){
            snprintf(msg, sizeof msg, "Parameter %.*s specified twice both as positional and named argument", (int)initial_len, initial_param);
            *ec = -8; *em = msg; goto done; }
        rj_val* merged = rj_clone(pos);
        for (size_t k = merged->nitems; k < arr->nitems; k++) rj_arr_push(merged, rj_clone(arr->items[k]));
        rj_free(arr); arr = merged;
        break;
    }
    for (size_t i = 0; i < params->nmembers; i++)
        if (!used[i]){ snprintf(msg, sizeof msg, "Unknown named parameter %s", params->members[i].key); *ec = -8; *em = msg; goto done; }
    *out = arr; arr = NULL; ok = 1;
done:
    if (arr) rj_free(arr);
    rj_free(options);
    if (used != used_small) free(used);
    return ok;
}

/* the echo methods' arguments as a new array, whatever form params took
 * (rpc_dispatch's own callers pass arrays; the server converts first) */
static rj_val* echo_args(const char* method, const rj_val* params, long* ec, const char** em){
    rj_val* conv = NULL;
    if (!rpc_named_params(method, params, &conv, ec, em)) return NULL;
    if (conv) return conv;
    return params && params->typ == RJ_ARR ? rj_clone(params) : rj_arr();
}

static int cmd_echo(const char* method, const rj_val* params, long* ec, const char** em, rj_val** result){
    static __thread char usage[sizeof ECHO_USAGE_TAIL + 16];
    rj_val* a = echo_args(method, params, ec, em);
    if (!a) return 0;
    if (a->nitems > 10){
        rj_free(a);
        snprintf(usage, sizeof usage, "%s%s", method, ECHO_USAGE_TAIL);
        *ec = -1; *em = usage; return 0;
    }
    *result = a;
    return 1;
}

static int cmd_echoipc(const rj_val* params, long* ec, const char** em, rj_val** result){
    rj_val* a = echo_args("echoipc", params, ec, em);
    if (!a) return 0;
    if (a->nitems != 1){ rj_free(a); *ec = -1; *em = ECHOIPC_USAGE; return 0; }
    if (a->items[0]->typ != RJ_STR){
        rj_typeerrs te; rj_typeerr_init(&te);
        rj_typeerr_add(&te, 1, "arg", a->items[0], "string");
        rj_typeerr_fail(&te, ec, em);
        rj_free(a); return 0;
    }
    *result = rj_clone(a->items[0]);
    rj_free(a);
    return 1;
}

static int ctl_unsupported(const char* msg, long* ec, const char** em){
    *ec = -1; *em = msg; return 0;
}

const char* rpc_wallet_method_at(int i){
    int n = 0;
    while (WALLET_METHODS[n]) n++;
    return (i >= 0 && i < n) ? WALLET_METHODS[i] : NULL;
}

int rpc_known_method(const char* method) {
    for (int i = 0; WALLET_METHODS[i]; i++) if (!strcmp(method, WALLET_METHODS[i])) return 1;
    if (rpc_wops_known_method(method)) return 1;
    if (rpc_node_known_method(method)) return 1;
    return rpc_chain_known_method(method);
}

int rpc_dispatch(const char* method, const rj_val* params,
                 const rpc_wallet* w,
                 rj_val** result, long* err_code, const char** err_msg) {
    *err_code = 0; *err_msg = NULL; *result = NULL;
    if (!strcmp(method, "getnewaddress") || !strcmp(method, "getrawchangeaddress")) {
        if (!w->seed) {
            /* a WATCH-ONLY wallet (multi-wallet, 2026-08-27) hands out the
             * next unused address of its first imported descriptor -- the
             * same derivation deriveaddresses answers, so getnewaddress and
             * deriveaddresses can never disagree */
            extern int rpc_wops_watchonly(void);
            extern int rpc_wops_watch_newaddress(char*, long, long*, const char**);
            if (rpc_wops_watchonly()){
                char a[128];
                int r = !strcmp(method, "getrawchangeaddress")
                      ? rpc_wops_watch_changeaddress(a, sizeof a, err_code, err_msg)
                      : rpc_wops_watch_newaddress(a, sizeof a, err_code, err_msg);
                if (r != 1) return 0;
                *result = rj_str(a);
                return 1;
            }
            *err_code = 32603; *err_msg = "wallet seed not configured"; return 0;
        }
        return cmd_getnewaddr(method, params, w, err_code, err_msg, result);
    }
    if (!strcmp(method, "validateaddress") || !strcmp(method, "getaddressinfo"))
        return cmd_validate(method, params, w, err_code, err_msg, result);
    if (!strcmp(method, "gettxout"))
        return cmd_gettxout_w(params, w, err_code, err_msg, result);
    if (!strcmp(method, "invalidateblock"))
        return cmd_invalidateblock(params, err_code, err_msg, result);
    if (!strcmp(method, "reconsiderblock"))
        return cmd_reconsiderblock(params, err_code, err_msg, result);
    if (!strcmp(method, "listunspent"))
        return cmd_listunspent(params, w, err_code, err_msg, result);
    if (!strcmp(method, "getbalance"))
        return cmd_getbalance(params, w, err_code, err_msg, result);
    if (!strcmp(method, "decoderawtransaction"))
        return cmd_decoderaw(params, err_code, err_msg, result);
    if (!strcmp(method, "signmessagewithprivkey"))
        return cmd_signmessagewithprivkey(params, err_code, err_msg, result);
    if (!strcmp(method, "verifymessage"))
        return cmd_verifymessage(params, err_code, err_msg, result);
    if (!strcmp(method, "createrawtransaction"))
        return cmd_createrawtransaction(params, err_code, err_msg, result);
    if (!strcmp(method, "createpsbt"))
        return cmd_createpsbt(params, err_code, err_msg, result);
    if (!strcmp(method, "decodepsbt"))
        return cmd_decodepsbt(params, err_code, err_msg, result);
    if (!strcmp(method, "converttopsbt"))
        return cmd_converttopsbt(params, err_code, err_msg, result);
    if (!strcmp(method, "combinepsbt"))
        return cmd_combinepsbt(params, err_code, err_msg, result);
    if (!strcmp(method, "joinpsbts"))
        return cmd_joinpsbts(params, err_code, err_msg, result);
    if (!strcmp(method, "analyzepsbt"))
        return cmd_analyzepsbt(params, err_code, err_msg, result);
    if (!strcmp(method, "listtransactions"))
        return cmd_listtransactions(params, w, err_code, err_msg, result);
    if (!strcmp(method, "gettransaction"))
        return cmd_gettransaction(params, w, err_code, err_msg, result);
    if (!strcmp(method, "getwalletinfo"))
        return cmd_getwalletinfo(w, result);
    if (!strcmp(method, "getbalances"))
        return cmd_getbalances(w, result);
    if (!strcmp(method, "signrawtransactionwithkey"))
        return cmd_signrawtransactionwithkey(params, err_code, err_msg, result);
    if (!strcmp(method, "signrawtransactionwithwallet"))
        return cmd_signrawtransactionwithwallet(params, w, err_code, err_msg, result);
    if (!strcmp(method, "simulaterawtransaction"))
        return cmd_simulaterawtransaction(params, w, err_code, err_msg, result);
    if (!strcmp(method, "help"))
        return cmd_help(params, err_code, err_msg, result);
    if (!strcmp(method, "getrpcinfo"))
        return cmd_getrpcinfo(result);
    if (!strcmp(method, "logging"))
        return cmd_logging(params, err_code, err_msg, result);
    if (!strcmp(method, "getmemoryinfo"))
        return cmd_getmemoryinfo(params, err_code, err_msg, result);
    if (!strcmp(method, "echo") || !strcmp(method, "echojson"))
        return cmd_echo(method, params, err_code, err_msg, result);
    if (!strcmp(method, "echoipc"))
        return cmd_echoipc(params, err_code, err_msg, result);
    if (!strcmp(method, "getopenrpcinfo") || !strcmp(method, "rpc.discover"))
        return ctl_unsupported(
            "this node publishes no OpenRPC service description: that document "
            "restates every method's argument and result schema, which would be "
            "a second specification to keep in step with the implementations by "
            "hand. `help` lists what is served, generated from the dispatch "
            "tables themselves", err_code, err_msg);
    if (!strcmp(method, "exportasmap"))
        return ctl_unsupported(
            "this node uses no asmap: peer diversity is not bucketed by AS, so "
            "there is no mapping to export", err_code, err_msg);
    if (!strcmp(method, "enumeratesigners")){
        extern int rpc_signer_enumerate(rj_val**, long*, const char**);
        return rpc_signer_enumerate(result, err_code, err_msg);
    }
    if (!strcmp(method, "combinerawtransaction"))
        return cmd_combinerawtransaction(params, err_code, err_msg, result);
    if (!strcmp(method, "finalizepsbt"))
        return cmd_finalizepsbt(params, err_code, err_msg, result);
    if (!strcmp(method, "utxoupdatepsbt"))
        return cmd_utxoupdatepsbt(params, err_code, err_msg, result);
    if (!strcmp(method, "descriptorprocesspsbt"))
        return rpc_cmd_descriptorprocesspsbt(params, err_code, err_msg, result);
    /* the rest of Core's Wallet category (rpc_wallet_ops.c) -- labels, wallet
     * inventory, output locks, message signing, descriptor reporting, and the
     * lifecycle methods a single-seed wallet cannot honour. */
    {
        int r = rpc_wops_dispatch(method, params, w, result, err_code, err_msg);
        if (r >= 0) return r;
    }
    /* live-node-state methods (rpc_node.c) -- peers/network/mempool from the
     * serve daemon's shared status; -1 means "not one of its methods". */
    {
        int r = rpc_node_dispatch(method, params, result, err_code, err_msg);
        if (r >= 0) return r;
    }
    /* blockchain-query / node-status methods (rpc_chain.c) -- read-only over
     * the on-disk archive; -1 means "not one of its methods". */
    {
        int r = rpc_chain_dispatch(method, params, result, err_code, err_msg);
        if (r >= 0) return r;
    }
    *err_code = -32601; *err_msg = "Method not found";
    return 0;
}

/* 2026-09-08: the Esplora facade's /address/:addr/utxo reads the reverse
 * index through this; the lookup itself stays static. Records are
 * (txid, vout, value) of the base snapshot; the tail journal adjusts them. */
int rpc_addr_idx_utxos(unsigned char type_tag, const unsigned char hash[32], void* out_recs, int cap){
    return addr_idx_lookup(type_tag, hash, (addr_idx_rec*)out_recs, cap);
}

