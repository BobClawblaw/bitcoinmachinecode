/* rpc_cmd_signing.h - extracted from rpc_commands.c (v0.4.0):
 * signrawtransactionwithkey, CHECKMULTISIG, and taproot signing helpers. */
/* ---- signrawtransactionwithkey (pure, no wallet state) ---------------------
 * Core rpc/rawtransaction.cpp signrawtransactionwithkey. Signs an unsigned tx
 * with explicitly provided keys against provided prevtxs, returning
 * {hex, complete, errors}. This increment covers the ECDSA single-sig types:
 * P2PKH, P2WPKH, and P2SH-P2WPKH (nested segwit). P2WSH/P2SH multisig and P2TR
 * (Schnorr) are not signed here -- they surface in `errors` with complete:false
 * -- because full multisig assembly and a BIP340 signer are separate tasks (the
 * tree has no Schnorr signer today). Non-wallet in Core, so validity is
 * cross-checked: a tx signed here is accepted by our own txval_modern (itself
 * differentially tested against Core consensus). ECDSA nonce is not RFC6979, so
 * signatures are valid but not byte-identical to Core's. */
static unsigned long srw_varint(const unsigned char* p, unsigned long* consumed){
    if (p[0] < 0xfd){ *consumed=1; return p[0]; }
    if (p[0]==0xfd){ *consumed=3; return (unsigned long)p[1] | ((unsigned long)p[2]<<8); }
    if (p[0]==0xfe){ *consumed=5; return (unsigned long)p[1]|((unsigned long)p[2]<<8)|((unsigned long)p[3]<<16)|((unsigned long)p[4]<<24); }
    *consumed=9; unsigned long v=0; for(int i=0;i<8;i++) v|=((unsigned long)p[1+i])<<(8*i); return v;
}
/* WIF -> 32-byte priv; *comp=1 if compressed. Accepts mainnet (0x80) and
 * testnet/signet/regtest (0xEF) WIFs, validates 1 <= priv < n, wipes decode buf. */
static int srw_priv_valid(const unsigned char k[32]){
    static const unsigned char N_BE[32] = {
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFE,
        0xBA,0xAE,0xDC,0xE6,0xAF,0x48,0xA0,0x3B,0xBF,0xD2,0x5E,0x8C,0xD0,0x36,0x41,0x41
    };
    unsigned char nz = 0;
    for (int i = 0; i < 32; i++) nz |= k[i];
    return nz != 0 && memcmp(k, N_BE, 32) < 0;
}
static int srw_wif(const char* wif, unsigned char priv[32], int* comp){
    unsigned char pay[64]; long pl=0;
    if (!wallet_base58check_decode(pay,(long)sizeof pay,&pl,wif) || pl<33 ||
        (pay[0]!=0x80 && pay[0]!=0xEF)){
        secure_zero(pay, sizeof pay); return 0;
    }
    if (pl==34){ if (pay[33]!=0x01){ secure_zero(pay, sizeof pay); return 0; } *comp=1; }
    else if (pl==33){ *comp=0; }
    else { secure_zero(pay, sizeof pay); return 0; }
    if (!srw_priv_valid(pay + 1)){ secure_zero(pay, sizeof pay); return 0; }
    memcpy(priv, pay+1, 32);
    secure_zero(pay, sizeof pay);
    return 1;
}
/* parse SIGHASH type string -> byte; default ALL. -1 on error. */
static int srw_hashtype(const char* s){
    if (!s) return 0x01;
    if (!strcmp(s,"DEFAULT")) return 0x100;   /* Core: SIGHASH_DEFAULT -- ALL for ECDSA, the 64-byte default for taproot */
    int base=0, acp=0; const char* bar=strchr(s,'|');
    size_t bl = bar ? (size_t)(bar-s) : strlen(s);
    if (bl==3 && !strncmp(s,"ALL",3)) base=1;
    else if (bl==4 && !strncmp(s,"NONE",4)) base=2;
    else if (bl==6 && !strncmp(s,"SINGLE",6)) base=3;
    else return -1;
    if (bar){ if (!strcmp(bar+1,"ANYONECANPAY")) acp=0x80; else return -1; }
    return base|acp;
}
#include "miniscript_sign.h"
#define SRW_WITCAP 4200            /* per-input witness buffer: items + a witnessScript of up to 3600 bytes */
typedef struct { unsigned char txid_wire[32]; unsigned long vout; unsigned char spk[64]; unsigned long spklen;
                 unsigned long long amount; unsigned char redeem[128]; unsigned long redeemlen;
                 unsigned char wscript[3700]; unsigned long wscriptlen;   /* a P2WSH witnessScript is at most 3600 bytes (miniscript reaches it) */
                 /* taproot (2026-09-01): a script-path leaf + its control block, and/or the
                  * key-path tweak inputs. Fed by the PSBT layer through the prevtx object's
                  * internal keys tapLeafScript/tapControlBlock/tapMerkleRoot/tapInternalKey. */
                 unsigned char tapleaf[1024]; unsigned long tapleaflen;
                 unsigned char tapctrl[33+32*16]; unsigned long tapctrllen;
                 unsigned char tapmerkle[32]; int has_merkle;
                 unsigned char tapinternal[32]; int has_internal;
                 /* partial signatures already in the PSBT (TAP_SCRIPT_SIG / TAP_KEY_SIG), carried
                  * into the witness for the keys this call does not hold */
                 struct { unsigned char x[32], lh[32], sig[65]; int sl; } tap_psig[32]; int n_tap_psig;
                 unsigned char tap_keysig[65]; int tap_keysig_len;
                 ms_preimages_t pre;                                      /* PSBT hash preimages (miniscript satisfier) */
                 unsigned char pubs[64][33]; int npubs;
                 /* PARTIAL_SIGs (0x02) carried from the PSBT for P2WSH / P2SH multisig and miniscript inputs */
                 struct { unsigned char pub[33]; unsigned char sig[80]; int sl; } v0_psig[32]; int n_v0_psig; } srw_prev_t;     /* pubkeys known without a key: pk_h() resolution */

/* ---- CHECKMULTISIG / taproot signing helpers (2026-09-01) ------------------
 * The raw signer used to sign P2PKH, P2WPKH and P2SH-P2WPKH only. It now
 * also signs: legacy P2SH multisig (redeemScript = OP_k <pubs> OP_n
 * OP_CHECKMULTISIG), P2WSH and P2SH-P2WSH (witnessScript = the same template
 * or a single <pub> OP_CHECKSIG), and P2TR key-path spends whose internal
 * key is a given key with no script tree (tr(KEY)) -- the BIP341 tweak is
 * TapTweak(P), the signing key P's private key tweaked, the signature BIP340
 * (bip340_sign.c). Signatures for a multisig are emitted in the script's key
 * order, at most k; fewer than k leaves the input incomplete. */
extern void sha256_full(unsigned char out[32], const void* msg, unsigned long len);
extern int  bip32_pubkey_decompress(const unsigned char pub33[33], unsigned char out65[65]);
extern int  bip32_xonly_tweak_add(const unsigned char x[32], const unsigned char t[32], unsigned char out_x[32]);
extern int  bip340_sign(unsigned char sig[64], const unsigned char* msg, unsigned long msglen, const unsigned char priv_be[32], const unsigned char aux[32]);
extern int  bip340_tweak_privkey(unsigned char out_priv[32], const unsigned char priv_be[32], const unsigned char tweak[32]);
extern int  wallet_ecdsa_sign(unsigned long long out_r[4], unsigned long long out_s[4], const unsigned char z[32], const unsigned char priv[32]);
extern int  der_signature_export(unsigned char* out, const unsigned long long r[4], const unsigned long long s[4]);
/* OP_k <pub>... OP_n OP_CHECKMULTISIG -> k, the key pointers/lengths, n; -1 if not that template */
static int srw_parse_multisig(const unsigned char* sc, unsigned long sl, int* k, const unsigned char* keys[20], int keylen[20]){
    if (sl < 4 || sc[sl-1] != 0xae) return -1;
    if (sc[0] < 0x51 || sc[0] > 0x60) return -1;
    int kk = sc[0] - 0x50;
    unsigned long tail; int n;
    if (sc[sl-2] >= 0x51 && sc[sl-2] <= 0x60){ n = sc[sl-2] - 0x50; tail = 2; }
    else if (sl >= 5 && sc[sl-3] == 0x01 && sc[sl-2] >= 17 && sc[sl-2] <= 20){ n = sc[sl-2]; tail = 3; }
    else return -1;
    unsigned long q = 1; int cnt = 0;
    while (q < sl - tail){
        unsigned l = sc[q];
        if ((l != 33 && l != 65) || q + 1 + l > sl - tail || cnt >= 20) return -1;
        keys[cnt] = sc + q + 1; keylen[cnt] = (int)l; cnt++; q += 1 + l;
    }
    if (cnt != n || kk < 1 || kk > n) return -1;
    *k = kk; return n;
}
/* the held key matching a script key (compressed or uncompressed), or -1 */
static const char* srw_sign_wsh(const srw_prev_t* P, unsigned char* wit, unsigned long* witlen, int* wititems,
                                const unsigned char* tx, const unsigned char hp[32], const unsigned char hs[32],
                                const unsigned char outpoint36[36], unsigned seq, const unsigned char ho[32], unsigned long locktime, int hashtype,
                                unsigned char (*kpriv)[32], unsigned char (*kpub)[33], const int* ncomp, int nkeys);
static int srw_tap_sighash(unsigned char z[32], const unsigned char* tx, unsigned long txlen,
                           unsigned long i, unsigned long n_in, const unsigned char* const* outpoints, const unsigned* seqs,
                           srw_prev_t* const* prev_of, unsigned long out_start, unsigned long out_end,
                           unsigned long locktime, int hashtype, const unsigned char* leafhash);
/* ---- taproot script path (2026-09-01) --------------------------------------
 * The leaf forms this node signs on its own: pk(KEY) -> <x> CHECKSIG, and
 * multi_a(k, K1..Kn) -> <x1> CHECKSIG <x2> CHECKSIGADD .. <k> NUMEQUAL. Any
 * other leaf is left to the miniscript satisfier (separate workstream). */
#define SRW_TAP_MAXKEYS 32
typedef struct { unsigned char pub[33]; int publen; unsigned char sig[80]; int sl; unsigned char lh[32]; int has_lh; } srw_rec_t;
#define SRW_RECS 8
static srw_rec_t* g_srw_rec; static int* g_srw_nrec;   /* the current input's record sink (the raw signer is single-threaded) */
static int srw_tap_leaf_keys(const unsigned char* sc, unsigned long n, unsigned char (*keys)[32], int* k_of){
    /* returns the key count (>0) and the threshold in *k_of; 0 = not a form we sign */
    int nk = 0; unsigned long p = 0;
    if (n == 34 && sc[0] == 0x20 && sc[33] == 0xac){ memcpy(keys[0], sc+1, 32); *k_of = 1; return 1; }
    while (p + 34 <= n && nk < SRW_TAP_MAXKEYS && sc[p] == 0x20){
        unsigned char op = sc[p+33];
        if (nk == 0 ? op != 0xac : op != 0xba) return 0;
        memcpy(keys[nk++], sc+p+1, 32); p += 34;
    }
    if (nk < 1 || p >= n) return 0;
    int k;
    if (sc[p] >= 0x51 && sc[p] <= 0x60){ k = sc[p] - 0x50; p++; }
    else if (sc[p] == 0x01 && p + 1 < n){ k = sc[p+1]; p += 2; }
    else return 0;
    if (p + 1 != n || sc[p] != 0x9c || k < 1 || k > nk) return 0;
    *k_of = k; return nk;
}
static void srw_tapleaf_hash(unsigned char out[32], unsigned char ver, const unsigned char* sc, unsigned long n){
    unsigned char th[32]; sha256_full(th, "TapLeaf", 7);
    unsigned char* b = malloc(64 + 1 + 9 + n); unsigned long m = 0;
    memcpy(b, th, 32); m += 32; memcpy(b + m, th, 32); m += 32; b[m++] = ver;
    m += crt_varint(b + m, n); memcpy(b + m, sc, n); m += n;
    sha256_full(out, b, m); free(b);
}
static void srw_tapbranch(unsigned char out[32], const unsigned char* a, const unsigned char* b){
    unsigned char th[32]; sha256_full(th, "TapBranch", 9);
    unsigned char buf[128]; memcpy(buf, th, 32); memcpy(buf+32, th, 32);
    if (memcmp(a, b, 32) <= 0){ memcpy(buf+64, a, 32); memcpy(buf+96, b, 32); } else { memcpy(buf+64, b, 32); memcpy(buf+96, a, 32); }
    sha256_full(out, buf, 128);
}
static void srw_taptweak(unsigned char t[32], const unsigned char* xonly, const unsigned char* root /* NULL = no tree */){
    unsigned char th[32]; sha256_full(th, "TapTweak", 8);
    unsigned char tb[128]; memcpy(tb, th, 32); memcpy(tb+32, th, 32); memcpy(tb+64, xonly, 32);
    if (root){ memcpy(tb+96, root, 32); sha256_full(t, tb, 128); } else sha256_full(t, tb, 96);
}
/* Sign one P2TR script-path input. Builds the witness [sig..., script, control]
 * (multi_a: one slot per key, empty where we hold no key, at most k filled),
 * even when incomplete, so the PSBT layer can extract partial signatures.
 * Returns NULL or an error string ("Missing signatures: ..." is partial). */
static const char* srw_sign_tap_script(const srw_prev_t* P, const unsigned char* spk, unsigned char* wit, unsigned long* witlen, int* wititems,
                                       const unsigned char* tx, unsigned long txlen, unsigned long i, unsigned long n_in,
                                       const unsigned char* const* outpoints, const unsigned* seqs, srw_prev_t* const* prev_of,
                                       unsigned long out_start, unsigned long out_end, unsigned long locktime, int tht,
                                       unsigned char (*kpriv)[32], unsigned char (*kpub)[33], const int* ncomp, int nkeys){
    const unsigned char* ctrl = P->tapctrl; unsigned long cl = P->tapctrllen;
    unsigned char ver = ctrl[0] & 0xfe;
    unsigned char lh[32]; srw_tapleaf_hash(lh, ver, P->tapleaf, P->tapleaflen);
    unsigned char k[32]; memcpy(k, lh, 32);
    for (unsigned long q = 33; q + 32 <= cl; q += 32) srw_tapbranch(k, k, ctrl + q);
    unsigned char t[32], qx[32]; srw_taptweak(t, ctrl + 1, k);
    if (!bip32_xonly_tweak_add(ctrl + 1, t, qx) || memcmp(qx, spk + 2, 32)) return "tapControlBlock does not commit to this scriptPubKey";
    unsigned char keys[SRW_TAP_MAXKEYS][32]; int kth = 0;
    int nk = srw_tap_leaf_keys(P->tapleaf, P->tapleaflen, keys, &kth);
    unsigned char z[32];
    if (!srw_tap_sighash(z, tx, txlen, i, n_in, outpoints, seqs, prev_of, out_start, out_end, locktime, tht, lh))
        return "P2TR sighash needs scriptPubKey and amount for every input";
    if (nk <= 0){
        /* any other leaf is a miniscript (2026-09-01): the satisfier signs with the keys we hold,
         * the partial signatures the PSBT carries for this leaf, its preimages and the tx's timelocks */
        ms_psig_t ps[32]; int nps = 0;
        for (int q = 0; q < P->n_tap_psig && nps < 32; q++) if (!memcmp(P->tap_psig[q].lh, lh, 32)){ ps[nps].x = P->tap_psig[q].x; ps[nps].sig = P->tap_psig[q].sig; ps[nps].sl = P->tap_psig[q].sl; nps++; }
        const char* merr = NULL; unsigned long ml = 0; int mi = 0;
        unsigned long need = 3 + P->tapleaflen + 3 + cl; if (need + 64 > SRW_WITCAP) return "P2TR leaf too large for this node's witness buffer";
        static ms_sigrec_t mr[SRW_RECS]; int nmr = 0;
        int r = ms_sign_witness_tapleaf(P->tapleaf, P->tapleaflen, z, tht, seqs[i], locktime, kpriv, kpub, nkeys,
                                        (const unsigned char (*)[33])P->pubs, P->npubs, ps, nps, &P->pre, mr, SRW_RECS, &nmr, wit, SRW_WITCAP - need, &ml, &mi, &merr);
        if (g_srw_rec && g_srw_nrec){ for (int q = 0; q < nmr && *g_srw_nrec < SRW_RECS; q++){ srw_rec_t* rr = &g_srw_rec[*g_srw_nrec]; memcpy(rr->pub, mr[q].pub, (size_t)mr[q].publen); rr->publen = mr[q].publen; memcpy(rr->sig, mr[q].sig, (size_t)mr[q].sl); rr->sl = mr[q].sl; memcpy(rr->lh, lh, 32); rr->has_lh = 1; (*g_srw_nrec)++; } }
        if (r == 0) return "P2TR script-path: pk(), multi_a() and miniscript leaves are signed on this node; this leaf is none of those";
        if (r == -1) return merr;
        unsigned long o = ml;
        o += crt_varint(wit + o, P->tapleaflen); memcpy(wit + o, P->tapleaf, P->tapleaflen); o += P->tapleaflen;
        o += crt_varint(wit + o, cl); memcpy(wit + o, ctrl, cl); o += cl;
        *witlen = o; *wititems = mi + 2;
        return NULL;
    }
    static unsigned char sigs[SRW_TAP_MAXKEYS][65]; int sl[SRW_TAP_MAXKEYS]; int got = 0;
    for (int a = 0; a < nk; a++){
        sl[a] = 0;
        if (got >= kth) continue;
        for (int b = 0; b < nkeys; b++){
            if (!ncomp[b] || memcmp(kpub[b] + 1, keys[a], 32)) continue;
            unsigned char aux[32];
            if (!bmc_csprng_fill(aux, sizeof aux)) return "csprng failed";
            int sok = bip340_sign(sigs[a], z, 32, kpriv[b], aux);
            secure_zero(aux, sizeof aux);
            if (!sok) return "schnorr signing failed";
            sl[a] = 64; if (tht != 0){ sigs[a][64] = (unsigned char)tht; sl[a] = 65; }
            got++; break;
        }
    }
    for (int a = 0; a < nk && got < kth; a++){                       /* slots we could not sign: partials from the PSBT */
        if (sl[a]) continue;
        for (int q = 0; q < P->n_tap_psig; q++){
            if (memcmp(P->tap_psig[q].x, keys[a], 32) || memcmp(P->tap_psig[q].lh, lh, 32)) continue;
            memcpy(sigs[a], P->tap_psig[q].sig, (size_t)P->tap_psig[q].sl); sl[a] = P->tap_psig[q].sl; got++; break;
        }
    }
    if (got == 0) return "Keys not provided for this input";   /* nothing signed and nothing carried: no partial witness to keep
                                                                * (a 0-of-k "partial" from one leaf must not shadow a real partial
                                                                * from another leaf in the PSBT layer's signing rounds) */
    unsigned long o = 0; int items = 0;
    if (nk == 1 && kth == 1){ if (sl[0]){ wit[o++] = (unsigned char)sl[0]; memcpy(wit+o, sigs[0], sl[0]); o += sl[0]; items++; } }
    else { for (int a = nk - 1; a >= 0; a--){ wit[o++] = (unsigned char)sl[a]; if (sl[a]){ memcpy(wit+o, sigs[a], sl[a]); o += sl[a]; } items++; } }
    o += crt_varint(wit + o, P->tapleaflen); memcpy(wit + o, P->tapleaf, P->tapleaflen); o += P->tapleaflen; items++;
    o += crt_varint(wit + o, cl); memcpy(wit + o, ctrl, cl); o += cl; items++;
    *witlen = o; *wititems = items;
    if (got < kth){ static char mbuf[64]; snprintf(mbuf, sizeof mbuf, "Missing signatures: have %d of %d", got, kth); return mbuf; }
    return NULL;
}

static int srw_key_index(const unsigned char* key, int klen, unsigned char (*kpub)[33], const int* ncomp, int nkeys){
    for (int h = 0; h < nkeys; h++){
        if (klen == 33){ if (ncomp[h] && !memcmp(key, kpub[h], 33)) return h; }
        else { unsigned char u[65]; if (!ncomp[h] && bip32_pubkey_decompress(kpub[h], u) && !memcmp(key, u, 65)) return h; }
    }
    return -1;
}
/* DER signature + hashtype byte for sighash z under held key h; 0 on failure */
static int srw_ecdsa(unsigned char* der, const unsigned char z[32], const unsigned char priv[32], int hashtype){
    unsigned long long r[4], sv[4];
    if (wallet_ecdsa_sign(r, sv, z, priv) != 1) return 0;
    int dl = der_signature_export(der, r, sv); der[dl++] = (unsigned char)hashtype; return dl;
}
/* the signatures we can produce for a multisig script (key order, at most k); returns how many */
/* the same, merging PARTIAL_SIGs the PSBT carries for keys we do not hold, in script order;
 * rec[]/nrec receive (pubkey, sig) for every signature placed (2026-09-01) */
static int srw_multisig_sigs2(unsigned char (*sigs)[80], int* siglens, int k, const unsigned char* keys[], const int* keylen, int n,
                              const unsigned char z[32], unsigned char (*kpriv)[32], unsigned char (*kpub)[33], const int* ncomp, int nkeys, int hashtype,
                              const srw_prev_t* P, srw_rec_t* rec, int reccap, int* nrec){
    int got = 0;
    for (int i = 0; i < n && got < k; i++){
        int h = srw_key_index(keys[i], keylen[i], kpub, ncomp, nkeys);
        if (h >= 0){
            int dl = srw_ecdsa(sigs[got], z, kpriv[h], hashtype);
            if (dl <= 0) continue;
            siglens[got] = dl;
        }
        else {
            int found = -1;
            if (keylen[i] == 33) for (int q = 0; q < P->n_v0_psig; q++) if (!memcmp(P->v0_psig[q].pub, keys[i], 33)){ found = q; break; }
            if (found < 0) continue;
            memcpy(sigs[got], P->v0_psig[found].sig, (size_t)P->v0_psig[found].sl); siglens[got] = P->v0_psig[found].sl;
        }
        if (rec && *nrec < reccap && keylen[i] == 33){ srw_rec_t* r = &rec[*nrec]; memcpy(r->pub, keys[i], 33); r->publen = 33; memcpy(r->sig, sigs[got], (size_t)siglens[got]); r->sl = siglens[got]; r->has_lh = 0; (*nrec)++; }
        got++;
    }
    return got;
}
/* push data with a minimal length prefix (< 0x4c, else OP_PUSHDATA1/2) */
static unsigned long srw_push(unsigned char* o, const unsigned char* d, unsigned long n){
    unsigned long w = 0;
    if (n < 0x4c) o[w++] = (unsigned char)n;
    else if (n <= 0xff){ o[w++] = 0x4c; o[w++] = (unsigned char)n; }
    else { o[w++] = 0x4d; o[w++] = (unsigned char)n; o[w++] = (unsigned char)(n >> 8); }
    memcpy(o + w, d, n); return w + n;
}
/* BIP341 key-path sighash (ext_flag 0, no annex) for input i. prev_of[j] is
 * the prevtx of input j (all needed unless ANYONECANPAY). 1 ok / 0 missing data. */
static int srw_tap_sighash(unsigned char z[32], const unsigned char* tx, unsigned long txlen,
                           unsigned long i, unsigned long n_in, const unsigned char* const* outpoints, const unsigned* seqs,
                           srw_prev_t* const* prev_of, unsigned long out_start, unsigned long out_end,
                           unsigned long locktime, int hashtype, const unsigned char* leafhash /* NULL = key path */){
    int base = hashtype & 3, acp = hashtype & 0x80;
    if (hashtype != 0 && !(base == 1 || base == 2 || base == 3)) return 0;   /* DEFAULT, ALL, NONE, SINGLE (+ACP) */
    unsigned char* msg = malloc(300 + txlen); if (!msg) return 0; unsigned long m = 0;
    msg[m++] = 0x00;                                   /* epoch */
    msg[m++] = (unsigned char)hashtype;
    memcpy(msg + m, tx, 4); m += 4;                    /* nVersion */
    msg[m++] = (unsigned char)locktime; msg[m++] = (unsigned char)(locktime >> 8); msg[m++] = (unsigned char)(locktime >> 16); msg[m++] = (unsigned char)(locktime >> 24);
    if (!acp){
        for (unsigned long j = 0; j < n_in; j++) if (!prev_of[j]){ free(msg); return 0; }
        unsigned char* b = calloc(1, n_in * 36 + 64 * n_in + 16); if (!b){ free(msg); return 0; }   /* zeroed: n_in may be 0 */
        unsigned long bl = 0;
        for (unsigned long j = 0; j < n_in; j++){ memcpy(b + bl, outpoints[j], 36); bl += 36; }
        sha256_full(msg + m, b, bl); m += 32;                                   /* sha_prevouts */
        bl = 0; for (unsigned long j = 0; j < n_in; j++){ unsigned long long a = prev_of[j]->amount; for (int q = 0; q < 8; q++) b[bl++] = (unsigned char)(a >> (8*q)); }
        sha256_full(msg + m, b, bl); m += 32;                                   /* sha_amounts */
        bl = 0; for (unsigned long j = 0; j < n_in; j++){ bl += crt_varint(b + bl, prev_of[j]->spklen); memcpy(b + bl, prev_of[j]->spk, prev_of[j]->spklen); bl += prev_of[j]->spklen; }
        sha256_full(msg + m, b, bl); m += 32;                                   /* sha_scriptpubkeys */
        bl = 0; for (unsigned long j = 0; j < n_in; j++){ unsigned sq = seqs[j]; b[bl++] = (unsigned char)sq; b[bl++] = (unsigned char)(sq >> 8); b[bl++] = (unsigned char)(sq >> 16); b[bl++] = (unsigned char)(sq >> 24); }
        sha256_full(msg + m, b, bl); m += 32;                                   /* sha_sequences */
        free(b);
    }
    unsigned long cc; unsigned long n_out = srw_varint(tx + out_start, &cc);
    const unsigned char* outs = tx + out_start + cc; unsigned long outs_len = out_end - (out_start + cc);
    if (base != 2 && base != 3){ sha256_full(msg + m, outs, outs_len); m += 32; }   /* sha_outputs */
    msg[m++] = leafhash ? 0x02 : 0x00;                 /* spend_type: ext_flag (1 = tapscript) * 2 + annex (never) */
    if (acp){
        if (!prev_of[i]){ free(msg); return 0; }
        memcpy(msg + m, outpoints[i], 36); m += 36;
        unsigned long long a = prev_of[i]->amount; for (int q = 0; q < 8; q++) msg[m++] = (unsigned char)(a >> (8*q));
        m += crt_varint(msg + m, prev_of[i]->spklen); memcpy(msg + m, prev_of[i]->spk, prev_of[i]->spklen); m += prev_of[i]->spklen;
        unsigned sq = seqs[i]; msg[m++] = (unsigned char)sq; msg[m++] = (unsigned char)(sq >> 8); msg[m++] = (unsigned char)(sq >> 16); msg[m++] = (unsigned char)(sq >> 24);
    } else { msg[m++] = (unsigned char)i; msg[m++] = (unsigned char)(i >> 8); msg[m++] = (unsigned char)(i >> 16); msg[m++] = (unsigned char)(i >> 24); }
    if (base == 3){                                    /* SINGLE: sha256 of this input's output */
        if (i >= n_out){ free(msg); return 0; }
        const unsigned char* q = outs; unsigned long left = outs_len;
        for (unsigned long oi = 0; ; oi++){
            if (left < 9){ free(msg); return 0; }
            unsigned long c2; unsigned long sl = srw_varint(q + 8, &c2); unsigned long olen = 8 + c2 + sl;
            if (olen > left){ free(msg); return 0; }
            if (oi == i){ sha256_full(msg + m, q, olen); m += 32; break; }
            q += olen; left -= olen;
        }
    }
    if (leafhash){                                     /* BIP342 extension: tapleaf_hash, key_version, codesep_pos */
        memcpy(msg + m, leafhash, 32); m += 32;
        msg[m++] = 0x00;
        msg[m++] = 0xff; msg[m++] = 0xff; msg[m++] = 0xff; msg[m++] = 0xff;
    }
    /* TaggedHash("TapSighash", msg) */
    unsigned char th[32]; sha256_full(th, "TapSighash", 10);
    unsigned char* pre = malloc(64 + m); if (!pre){ free(msg); return 0; }
    memcpy(pre, th, 32); memcpy(pre + 32, th, 32); memcpy(pre + 64, msg, m);
    sha256_full(z, pre, 64 + m);
    free(pre); free(msg);
    return 1;
}

/* BIP143 segwit-v0 sighash. hp/hs/ho are the caller-selected hashPrevouts /
 * hashSequence / hashOutputs (zeroed per the SIGHASH type). */
static void srw_bip143(unsigned char z[32], const unsigned char ver4[4],
                       const unsigned char hp[32], const unsigned char hs[32],
                       const unsigned char outpoint36[36], const unsigned char* scode,
                       unsigned long sclen, unsigned long long amount, unsigned seq,
                       const unsigned char ho[32], unsigned long locktime, int hashtype){
    unsigned char* pre=malloc((size_t)sclen+256); unsigned long n=0;
    memcpy(pre+n,ver4,4); n+=4;
    memcpy(pre+n,hp,32); n+=32;
    memcpy(pre+n,hs,32); n+=32;
    memcpy(pre+n,outpoint36,36); n+=36;
    n+=crt_varint(pre+n,(unsigned long long)sclen); memcpy(pre+n,scode,sclen); n+=sclen;
    for(int k=0;k<8;k++) pre[n++]=(unsigned char)(amount>>(8*k));
    pre[n++]=(unsigned char)seq;pre[n++]=(unsigned char)(seq>>8);pre[n++]=(unsigned char)(seq>>16);pre[n++]=(unsigned char)(seq>>24);
    memcpy(pre+n,ho,32); n+=32;
    pre[n++]=(unsigned char)locktime;pre[n++]=(unsigned char)(locktime>>8);pre[n++]=(unsigned char)(locktime>>16);pre[n++]=(unsigned char)(locktime>>24);
    unsigned ht=(unsigned)hashtype; pre[n++]=(unsigned char)ht;pre[n++]=(unsigned char)(ht>>8);pre[n++]=(unsigned char)(ht>>16);pre[n++]=(unsigned char)(ht>>24);
    sha256d(z,pre,n); free(pre);
}

/* sign a P2WSH input: witnessScript = CHECKMULTISIG template (witness: <> sigs... ws)
 * or <pub> OP_CHECKSIG (witness: sig ws). NULL on success, else the error. */
static const char* srw_sign_wsh(const srw_prev_t* P, unsigned char* wit, unsigned long* witlen, int* wititems,
                                const unsigned char* tx, const unsigned char hp[32], const unsigned char hs[32],
                                const unsigned char outpoint36[36], unsigned seq, const unsigned char ho[32], unsigned long locktime, int hashtype,
                                unsigned char (*kpriv)[32], unsigned char (*kpub)[33], const int* ncomp, int nkeys){
    const unsigned char* ws=P->wscript; unsigned long wl=P->wscriptlen;
    unsigned char z[32]; srw_bip143(z, tx, hp, hs, outpoint36, ws, wl, P->amount, seq, ho, locktime, hashtype);
    unsigned long o=0;
    if (wl==35 && ws[0]==33 && ws[34]==0xac){                                   /* <pub> CHECKSIG */
        int h=srw_key_index(ws+1,33,kpub,ncomp,nkeys); if (h<0) return "Keys not provided for this input";
        unsigned char der[80]; int dl=srw_ecdsa(der,z,kpriv[h],hashtype);
        wit[o++]=(unsigned char)dl; memcpy(wit+o,der,(size_t)dl); o+=dl;
        o+=crt_varint(wit+o,wl); memcpy(wit+o,ws,wl); o+=wl; *witlen=o; *wititems=2; return NULL;   /* witness items are varint-prefixed, not script pushes */
    }
    int k; const unsigned char* keys[20]; int kl[20]; int n=srw_parse_multisig(ws,wl,&k,keys,kl);
    if (n<0){
        /* miniscript (2026-09-01): the satisfier builds the witness from the keys we hold, the
         * PSBT's preimages, partial signatures and the tx's timelock fields; the witnessScript is appended here */
        const char* merr=NULL; unsigned long ml=0; int mi=0;
        ms_psig_t ps[32]; int nps=0; for (int q=0;q<P->n_v0_psig&&nps<32;q++){ ps[nps].x=P->v0_psig[q].pub; ps[nps].sig=P->v0_psig[q].sig; ps[nps].sl=P->v0_psig[q].sl; nps++; }
        static ms_sigrec_t mr[SRW_RECS]; int nmr=0;
        int r=ms_sign_witness_v0(ws,wl,z,hashtype,seq,locktime,kpriv,kpub,ncomp,nkeys,(const unsigned char (*)[33])P->pubs,P->npubs,ps,nps,&P->pre,mr,SRW_RECS,&nmr,wit,SRW_WITCAP-(3+wl),&ml,&mi,&merr);
        if (g_srw_rec && g_srw_nrec){ for (int q=0;q<nmr&&*g_srw_nrec<SRW_RECS;q++){ srw_rec_t* rr=&g_srw_rec[*g_srw_nrec]; memcpy(rr->pub,mr[q].pub,(size_t)mr[q].publen); rr->publen=mr[q].publen; memcpy(rr->sig,mr[q].sig,(size_t)mr[q].sl); rr->sl=mr[q].sl; rr->has_lh=0; (*g_srw_nrec)++; } }
        if (r==1){ o=ml; o+=crt_varint(wit+o,wl); memcpy(wit+o,ws,wl); o+=wl; *witlen=o; *wititems=mi+1; return NULL; }
        if (r==-1) return merr;
        return "Unsupported witnessScript (CHECKMULTISIG, <pub> CHECKSIG or miniscript only)";
    }
    unsigned char sigs[20][80]; int sls[20];
    int got=srw_multisig_sigs2(sigs,sls,k,keys,kl,n,z,kpriv,kpub,ncomp,nkeys,hashtype,P,g_srw_rec,g_srw_rec?SRW_RECS:0,g_srw_nrec?g_srw_nrec:&(int){0});
    wit[o++]=0x00;                                                              /* the empty dummy element */
    for (int q=0;q<got;q++){ wit[o++]=(unsigned char)sls[q]; memcpy(wit+o,sigs[q],(size_t)sls[q]); o+=sls[q]; }
    o+=crt_varint(wit+o,wl); memcpy(wit+o,ws,wl); o+=wl; *witlen=o; *wititems=2+got;
    if (got<k){ static char mbuf[64]; snprintf(mbuf,sizeof mbuf,"Missing signatures: have %d of %d",got,k); return mbuf; }
    return NULL;
}
/* An `errors` entry carries the input AS IT STANDS after signing was attempted.
 * That is what Core does: TxInErrorToJSON reads scriptSig and scriptWitness off
 * mtx.vin[i] AFTER UpdateInput has written back whatever sigdata was produced,
 * so a partially-signed input reports its partial data, and an input nothing
 * could be done with reports the bytes it arrived with. These must therefore be
 * the same bytes this function is about to serialize into `hex` for that input,
 * never the bare/empty values.
 *
 * Core's field order in the entry is txid, vout, witness, scriptSig, sequence,
 * error (rpc/rawtransaction_util.cpp TxInErrorToJSON). */
static rj_val* srw_witness_json(const unsigned char* w, unsigned long wlen, unsigned long items){
    rj_val* a=rj_arr();
    unsigned long p=0, cc;
    for (unsigned long k=0;k<items && p<wlen;k++){
        unsigned long il=srw_varint(w+p,&cc); p+=cc;
        if (p>wlen || il>wlen-p) break;                  /* truncated stack: emit what parsed */
        char* h=malloc((size_t)il*2+1); if (!h) break;
        bin_to_hex(h,w+p,(size_t)il);
        rj_arr_push(a,rj_str(h)); free(h);
        p+=il;
    }
    return a;
}

static int cmd_signrawtransactionwithkey(const rj_val* params, long* ec, const char** em, rj_val** result){
    if (!params || params->typ!=RJ_ARR || params->nitems<2 || params->items[0]->typ!=RJ_STR || params->items[1]->typ!=RJ_ARR){
        *ec=-8; *em="Invalid parameters, expected hexstring and privkeys array"; return 0; }
    /* --- raw tx --- */
    const char* txhex=params->items[0]->str; size_t thl=strlen(txhex);
    if ((thl&1)||thl/2<10||thl/2>200000){ *ec=-22; *em="TX decode failed"; return 0; }
    unsigned long txlen=(unsigned long)(thl/2);
    static unsigned char tx[200000];
    if (!hex_to_bytes(tx,txhex,thl)){ *ec=-22; *em="TX decode failed"; return 0; }
    /* --- keys --- */
    const rj_val* pk=params->items[1];
    /* 512 keys: the wallet signer hands over its whole window for every
     * active output type (4 types x 2 chains x SRWW_WINDOW); the old cap of
     * 64 silently dropped the 49'/86' keys. Static: the RPC thread's stack
     * is small (see project_tls_thread_stacks). */
    #define SRW_MAX_KEYS 1024
    unsigned char (*kpriv)[32] = (unsigned char (*)[32])bmc_secmem_alloc(SRW_MAX_KEYS * 32u);
    if (!kpriv){ *ec=-7; *em="out of memory"; return 0; }
    static unsigned char kpub[SRW_MAX_KEYS][33]; static unsigned char kh[SRW_MAX_KEYS][20]; static int ncomp[SRW_MAX_KEYS]; int nkeys=0;
    rj_val* errors = NULL;
    unsigned char* pre = NULL;
    #define SRW_FAIL(code, msg) do { *ec=(code); *em=(msg); goto srw_fail; } while(0)
    for (int i=0;i<(int)pk->nitems && nkeys<SRW_MAX_KEYS;i++){
        if (pk->items[i]->typ!=RJ_STR) continue;
        int comp=1; if (!srw_wif(pk->items[i]->str,kpriv[nkeys],&comp)){ SRW_FAIL(-8, "Invalid private key"); }
        scalar_to_pubkey(kpub[nkeys],kpriv[nkeys]); wallet_key_h160(kh[nkeys],kpriv[nkeys]); ncomp[nkeys]=comp; nkeys++;
    }
    /* --- prevtxs --- */
    static srw_prev_t prev[10000]; int nprev=0;
    if (params->nitems>=3 && params->items[2]->typ==RJ_ARR){
        const rj_val* pv=params->items[2];
        for (size_t i=0;i<pv->nitems && nprev<10000;i++){
            const rj_val* e=pv->items[i]; if (e->typ!=RJ_OBJ) continue;
            rj_val* tid=rj_obj_get(e,"txid"); rj_val* vo=rj_obj_get(e,"vout"); rj_val* spk=rj_obj_get(e,"scriptPubKey");
            if (!tid||tid->typ!=RJ_STR||strlen(tid->str)!=64||!vo||vo->typ!=RJ_NUM||!spk||spk->typ!=RJ_STR) continue;
            srw_prev_t* P=&prev[nprev];
            unsigned char idd[32]; if (!hex_to_bytes(idd,tid->str,64)) continue;
            for (int k=0;k<32;k++) P->txid_wire[k]=idd[31-k];
            P->vout=strtoul(vo->str,0,10);
            size_t sl=strlen(spk->str); if ((sl&1)||sl/2>64) continue; P->spklen=(unsigned long)(sl/2);
            if (!hex_to_bytes(P->spk,spk->str,sl)) continue;
            rj_val* am=rj_obj_get(e,"amount"); P->amount = (am&&am->typ==RJ_NUM)? (unsigned long long)crt_amount_to_sat(am->str) : 0;
            rj_val* rs=rj_obj_get(e,"redeemScript"); P->redeemlen=0;
            if (rs&&rs->typ==RJ_STR){ size_t rl=strlen(rs->str); if (!(rl&1)&&rl/2<=128){ P->redeemlen=(unsigned long)(rl/2); hex_to_bytes(P->redeem,rs->str,rl); } }
            rj_val* ws=rj_obj_get(e,"witnessScript"); P->wscriptlen=0;
            if (ws&&ws->typ==RJ_STR){ size_t wl=strlen(ws->str); if (!(wl&1)&&wl/2<=sizeof P->wscript){ P->wscriptlen=(unsigned long)(wl/2); hex_to_bytes(P->wscript,ws->str,wl); } }
            P->tapleaflen=0; P->tapctrllen=0; P->has_merkle=0; P->has_internal=0;
            { rj_val* tl=rj_obj_get(e,"tapLeafScript"); rj_val* tc=rj_obj_get(e,"tapControlBlock");
              if (tl&&tl->typ==RJ_STR&&tc&&tc->typ==RJ_STR){ size_t a=strlen(tl->str), b=strlen(tc->str);
                  if (!(a&1)&&a/2<=sizeof P->tapleaf&&!(b&1)&&b/2>=33&&b/2<=sizeof P->tapctrl&&((b/2-33)%32)==0
                      &&hex_to_bytes(P->tapleaf,tl->str,a)&&hex_to_bytes(P->tapctrl,tc->str,b)){ P->tapleaflen=a/2; P->tapctrllen=b/2; } }
              rj_val* tm=rj_obj_get(e,"tapMerkleRoot"); if (tm&&tm->typ==RJ_STR&&strlen(tm->str)==64&&hex_to_bytes(P->tapmerkle,tm->str,64)) P->has_merkle=1;
              rj_val* ti=rj_obj_get(e,"tapInternalKey"); if (ti&&ti->typ==RJ_STR&&strlen(ti->str)==64&&hex_to_bytes(P->tapinternal,ti->str,64)) P->has_internal=1;
              P->n_tap_psig=0; P->tap_keysig_len=0;
              rj_val* tp=rj_obj_get(e,"tapPartialSigs");
              if (tp&&tp->typ==RJ_ARR){ for (unsigned long q=0;q<tp->nitems&&P->n_tap_psig<32;q++){ rj_val* d=tp->items[q]; if (d->typ!=RJ_OBJ) continue;
                  rj_val* px=rj_obj_get(d,"pubkey"); rj_val* pl=rj_obj_get(d,"leaf_hash"); rj_val* pg=rj_obj_get(d,"sig");
                  if (!px||!pl||!pg||px->typ!=RJ_STR||pl->typ!=RJ_STR||pg->typ!=RJ_STR||strlen(px->str)!=64||strlen(pl->str)!=64) continue;
                  size_t gl=strlen(pg->str); if (gl!=128&&gl!=130) continue;
                  int n2=P->n_tap_psig; if (!hex_to_bytes(P->tap_psig[n2].x,px->str,64)||!hex_to_bytes(P->tap_psig[n2].lh,pl->str,64)||!hex_to_bytes(P->tap_psig[n2].sig,pg->str,gl)) continue;
                  P->tap_psig[n2].sl=(int)(gl/2); P->n_tap_psig++; } }
              P->n_v0_psig=0;
              { rj_val* ps0=rj_obj_get(e,"partialSigs");
                if (ps0&&ps0->typ==RJ_ARR){ for (unsigned long q=0;q<ps0->nitems&&P->n_v0_psig<32;q++){ rj_val* d=ps0->items[q]; if (d->typ!=RJ_OBJ) continue;
                    rj_val* px=rj_obj_get(d,"pubkey"); rj_val* pg=rj_obj_get(d,"sig");
                    if (!px||!pg||px->typ!=RJ_STR||pg->typ!=RJ_STR||strlen(px->str)!=66) continue;
                    size_t gl=strlen(pg->str); if (gl<16||gl>160||(gl&1)) continue;
                    int n2=P->n_v0_psig; if (!hex_to_bytes(P->v0_psig[n2].pub,px->str,66)||!hex_to_bytes(P->v0_psig[n2].sig,pg->str,gl)) continue;
                    P->v0_psig[n2].sl=(int)(gl/2); P->n_v0_psig++; } } }
              rj_val* tk=rj_obj_get(e,"tapKeySig"); if (tk&&tk->typ==RJ_STR&&(strlen(tk->str)==128||strlen(tk->str)==130)&&hex_to_bytes(P->tap_keysig,tk->str,strlen(tk->str))) P->tap_keysig_len=(int)(strlen(tk->str)/2); }
            /* "preimages": [{"hash":hex20|hex32,"preimage":hex32},...] -- what a PSBT's
             * PSBT_IN_*_PREIMAGES fields carry, for miniscript hash challenges */
            /* "pubkeys": [hex33,...] -- keys a descriptor names without a private key (pk_h needs them) */
            rj_val* pk2=rj_obj_get(e,"pubkeys"); P->npubs=0;
            if (pk2&&pk2->typ==RJ_ARR){ for (size_t q=0;q<pk2->nitems&&P->npubs<64;q++){ rj_val* v=pk2->items[q]; if (v->typ!=RJ_STR||strlen(v->str)!=66) continue; if (hex_to_bytes(P->pubs[P->npubs],v->str,66)) P->npubs++; } }
            rj_val* pm=rj_obj_get(e,"preimages"); P->pre.n=0;
            if (pm&&pm->typ==RJ_ARR){
                for (size_t q=0;q<pm->nitems&&P->pre.n<MS_PRE_MAX;q++){
                    rj_val* po=pm->items[q]; if (po->typ!=RJ_OBJ) continue;
                    rj_val* h=rj_obj_get(po,"hash"); rj_val* pr=rj_obj_get(po,"preimage");
                    if (!h||h->typ!=RJ_STR||!pr||pr->typ!=RJ_STR) continue;
                    size_t hl=strlen(h->str), pl=strlen(pr->str);
                    if ((hl!=40&&hl!=64)||pl!=64) continue;
                    int m=P->pre.n;
                    if (!hex_to_bytes(P->pre.hash[m],h->str,hl)||!hex_to_bytes(P->pre.pre[m],pr->str,pl)) continue;
                    P->pre.hlen[m]=(int)(hl/2); P->pre.n++;
                }
            }
            nprev++;
        }
    }
    int hashtype = (params->nitems>=4 && params->items[3]->typ==RJ_STR) ? srw_hashtype(params->items[3]->str) : 0x01;
    int ht_explicit = (params->nitems>=4 && params->items[3]->typ==RJ_STR);   /* taproot signs SIGHASH_DEFAULT unless one was asked for */
    if (hashtype<0){ SRW_FAIL(-8, "Invalid sighash param"); }
    if (hashtype==0x100){ hashtype=0x01; ht_explicit=0; }                     /* "DEFAULT": ALL for ECDSA, no hashtype byte for taproot */

    unsigned long p=4, cc;
    if (txlen > 6 && tx[4] == 0x00 && tx[5] != 0x00) p = 6;
    /* CRIT-05: bounds-checked varint & slice reads across the entire tx parse. */
    #define SRW_VARINT_CHECK(val_out) do { \
        if (p >= txlen){ SRW_FAIL(-22, "TX decode failed"); } \
        unsigned char _fb = tx[p]; \
        unsigned long _need = (_fb < 0xfd) ? 1UL : (_fb == 0xfd ? 3UL : (_fb == 0xfe ? 5UL : 9UL)); \
        if (txlen - p < _need){ SRW_FAIL(-22, "TX decode failed"); } \
        (val_out) = srw_varint(tx+p, &cc); p += cc; \
    } while(0)
    unsigned long n_in = 0;
    SRW_VARINT_CHECK(n_in);
    if (n_in>10000){ SRW_FAIL(-22, "TX decode failed"); }
    const unsigned char* in_outpoint[10000]; unsigned in_seq[10000];
    const unsigned char* orig_ss[10000]; unsigned long orig_sslen[10000];
    const unsigned char* orig_wit[10000]; unsigned long orig_witlen[10000]; unsigned long orig_witn[10000];
    for (unsigned long i=0;i<n_in;i++){
        orig_wit[i]=NULL; orig_witlen[i]=0; orig_witn[i]=0;
        if (txlen - p < 36){ SRW_FAIL(-22, "TX decode failed"); }
        in_outpoint[i]=tx+p; p+=36;
        unsigned long ssl = 0;
        SRW_VARINT_CHECK(ssl);
        if (ssl > txlen - p){ SRW_FAIL(-22, "TX decode failed"); }
        orig_ss[i]=tx+p; orig_sslen[i]=ssl; p+=ssl;
        if (txlen - p < 4){ SRW_FAIL(-22, "TX decode failed"); }
        in_seq[i]=(unsigned)tx[p]|((unsigned)tx[p+1]<<8)|((unsigned)tx[p+2]<<16)|((unsigned)tx[p+3]<<24); p+=4;
    }
    unsigned long out_start=p; unsigned long n_out = 0;
    SRW_VARINT_CHECK(n_out);
    for (unsigned long i=0;i<n_out;i++){
        if (txlen - p < 8){ SRW_FAIL(-22, "TX decode failed"); }
        p+=8;
        unsigned long sl = 0;
        SRW_VARINT_CHECK(sl);
        if (sl > txlen - p){ SRW_FAIL(-22, "TX decode failed"); }
        p+=sl;
    }
    unsigned long out_end=p;
    /* the witness section, one stack per input, BEFORE the locktime */
    int in_segwit = (txlen > 6 && tx[4] == 0x00 && tx[5] != 0x00);
    if (in_segwit){
        for (unsigned long i=0;i<n_in;i++){
            unsigned long items = 0;
            SRW_VARINT_CHECK(items);
            orig_witn[i]=items; orig_wit[i]=tx+p;
            for (unsigned long k=0;k<items;k++){
                unsigned long il = 0;
                SRW_VARINT_CHECK(il);
                if (il > txlen - p){ SRW_FAIL(-22, "TX decode failed"); }
                p+=il;
            }
            orig_witlen[i]=(unsigned long)((tx+p)-orig_wit[i]);
        }
    }
    #undef SRW_VARINT_CHECK
    if (txlen - p != 4){ SRW_FAIL(-22, "TX decode failed"); }
    unsigned long locktime=(unsigned long)tx[p]|((unsigned long)tx[p+1]<<8)|((unsigned long)tx[p+2]<<16)|((unsigned long)tx[p+3]<<24);

    /* --- BIP143 mid-hashes (SIGHASH_ALL, non-ACP baseline) --- */
    unsigned char zero32[32]; memset(zero32,0,32);
    unsigned char hashPrevouts[32], hashSequence[32], hashOutputs[32];
    { static unsigned char b[10000*36]; unsigned long m=0; for(unsigned long i=0;i<n_in;i++){ memcpy(b+m,in_outpoint[i],36); m+=36; } sha256d(hashPrevouts,b,m); }
    { static unsigned char b[10000*4]; unsigned long m=0; for(unsigned long i=0;i<n_in;i++){ unsigned sq=in_seq[i]; b[m++]=(unsigned char)sq;b[m++]=(unsigned char)(sq>>8);b[m++]=(unsigned char)(sq>>16);b[m++]=(unsigned char)(sq>>24);} sha256d(hashSequence,b,m); }
    { unsigned long cc2; srw_varint(tx+out_start,&cc2); sha256d(hashOutputs, tx+out_start+cc2, out_end-(out_start+cc2)); }
    /* H-19: compute BIP143 hashOutputs per-input for SIGHASH_SINGLE (0x03):
     * sha256d(serialized output[i]) when i < n_out, else zero32. */
    unsigned long out_pos_list[10000]; unsigned long out_len_list[10000];
    unsigned long n_out_recorded = 0;
    { unsigned long q = out_start, cc2 = 0;
      unsigned long no = srw_varint(tx + q, &cc2); q += cc2;
      for (unsigned long oi = 0; oi < no && oi < 10000 && q < out_end; oi++){
          unsigned long os = q;
          if (out_end - q < 8) break;
          q += 8;
          unsigned long sl = srw_varint(tx + q, &cc2); q += cc2;
          if (sl > out_end - q) break;
          q += sl;
          out_pos_list[oi] = os; out_len_list[oi] = q - os; n_out_recorded++;
      } }
    int ht_base = hashtype & 0x1f, ht_acp = hashtype & 0x80;
    const unsigned char* bip_hp = ht_acp ? zero32 : hashPrevouts;
    const unsigned char* bip_hs = (ht_acp || ht_base!=1) ? zero32 : hashSequence;
    const unsigned char* bip_ho_all = (ht_base==1) ? hashOutputs : zero32;

    /* --- sign each input --- */
    static unsigned char ss[10000][1400]; unsigned long sslen[10000];      /* scriptSig per input (a 3-sig P2SH multisig is ~330 bytes) */
    static unsigned char witbuf[10000][SRW_WITCAP]; unsigned long witlen[10000]; int wititems[10000]; /* witness items (the count goes in front at assembly) */
    /* the signatures placed per input (own or carried), for the PSBT's partial-signature fields */
    static srw_rec_t srec[10000][SRW_RECS]; static int nsrec[10000];
    for (unsigned long i=0;i<n_in;i++) nsrec[i]=0;
    /* prevtx of every input, for the taproot sighash (which commits to all spent outputs) */
    static srw_prev_t* prev_of[10000];
    for (unsigned long i=0;i<n_in;i++){
        prev_of[i]=NULL;
        unsigned long vo=(unsigned long)in_outpoint[i][32]|((unsigned long)in_outpoint[i][33]<<8)|((unsigned long)in_outpoint[i][34]<<16)|((unsigned long)in_outpoint[i][35]<<24);
        for (int k=0;k<nprev;k++) if (prev[k].vout==vo && !memcmp(prev[k].txid_wire,in_outpoint[i],32)){ prev_of[i]=&prev[k]; break; }
    }
    /* the marker is needed if we PRODUCE a witness or if one ARRIVED: dropping
     * it would serialize a transaction whose witnesses are silently discarded */
    int any_segwit=in_segwit, complete=1;
    errors=rj_arr();
    pre=malloc((size_t)txlen+8192); if (!pre){ SRW_FAIL(-7, "oom"); }
    for (unsigned long i=0;i<n_in;i++){
        g_srw_rec=srec[i]; g_srw_nrec=&nsrec[i];   /* signature records for this input (PSBT partials) */
        sslen[i]=0; witlen[i]=0; wititems[i]=0;
        unsigned char single_ho[32];
        const unsigned char* bip_ho = bip_ho_all;
        if (ht_base == 3){
            if (i < n_out_recorded){ sha256d(single_ho, tx + out_pos_list[i], out_len_list[i]); bip_ho = single_ho; }
            else bip_ho = zero32;
        }
        /* match prevout */
        srw_prev_t* P=NULL; unsigned long vo=(unsigned long)in_outpoint[i][32]|((unsigned long)in_outpoint[i][33]<<8)|((unsigned long)in_outpoint[i][34]<<16)|((unsigned long)in_outpoint[i][35]<<24);
        for (int k=0;k<nprev;k++) if (prev[k].vout==vo && !memcmp(prev[k].txid_wire,in_outpoint[i],32)){ P=&prev[k]; break; }
        const char* err=NULL;
        if (!P){ err="Input not found or already spent"; }
        else {
            const unsigned char* spk=P->spk; unsigned long sl=P->spklen;
            int found=-1;
            unsigned char z[32]; unsigned long long r[4],s[4]; unsigned char der[80]; int dl;
            if (sl==25 && spk[0]==0x76&&spk[1]==0xa9&&spk[2]==0x14&&spk[23]==0x88&&spk[24]==0xac){        /* P2PKH */
                for (int k=0;k<nkeys;k++) if (!memcmp(kh[k],spk+3,20)){ found=k; break; }
                if (found<0){ err="Keys not provided for this input"; }
                else if (!legacy_sighash(z,tx,txlen,i,spk,25,hashtype,pre,(unsigned long)txlen+8192)){ err="sighash failed"; }
                else if (wallet_ecdsa_sign(r,s,z,kpriv[found])!=1){ err="ecdsa signing failed"; }
                else { dl=der_signature_export(der,r,s); der[dl]=(unsigned char)hashtype; dl++;
                    unsigned long o=0; ss[i][o++]=(unsigned char)dl; memcpy(ss[i]+o,der,dl); o+=dl;
                    ss[i][o++]=(unsigned char)33; memcpy(ss[i]+o,kpub[found],33); o+=33; sslen[i]=o; }
            } else if (sl==22 && spk[0]==0x00&&spk[1]==0x14){                                             /* P2WPKH */
                for (int k=0;k<nkeys;k++) if (!memcmp(kh[k],spk+2,20)){ found=k; break; }
                if (found<0){ err="Keys not provided for this input"; }
                else { unsigned char scode[25]={0x76,0xa9,0x14}; memcpy(scode+3,spk+2,20); scode[23]=0x88; scode[24]=0xac;
                    srw_bip143(z, tx, bip_hp, bip_hs, in_outpoint[i], scode, 25, P->amount, in_seq[i], bip_ho, locktime, hashtype);
                    if (wallet_ecdsa_sign(r,s,z,kpriv[found])!=1){ err="ecdsa signing failed"; }
                    else { dl=der_signature_export(der,r,s); der[dl]=(unsigned char)hashtype; dl++;
                        unsigned long o=0; witbuf[i][o++]=(unsigned char)dl; memcpy(witbuf[i]+o,der,dl); o+=dl;
                        witbuf[i][o++]=33; memcpy(witbuf[i]+o,kpub[found],33); o+=33; witlen[i]=o; wititems[i]=2; any_segwit=1; } }
            } else if (sl==23 && spk[0]==0xa9&&spk[1]==0x14&&spk[22]==0x87 && P->redeemlen==22 && P->redeem[0]==0x00 && P->redeem[1]==0x14){ /* P2SH-P2WPKH */
                unsigned char rh[20]; hash160(rh,P->redeem,22);
                if (memcmp(rh,spk+2,20)){ err="redeemScript does not match scriptPubKey"; }
                else { for (int k=0;k<nkeys;k++) if (!memcmp(kh[k],P->redeem+2,20)){ found=k; break; }
                    if (found<0){ err="Keys not provided for this input"; }
                    else { unsigned char scode[25]={0x76,0xa9,0x14}; memcpy(scode+3,P->redeem+2,20); scode[23]=0x88; scode[24]=0xac;
                        srw_bip143(z, tx, bip_hp, bip_hs, in_outpoint[i], scode, 25, P->amount, in_seq[i], bip_ho, locktime, hashtype);
                        if (wallet_ecdsa_sign(r,s,z,kpriv[found])!=1){ err="ecdsa signing failed"; }
                        else { dl=der_signature_export(der,r,s); der[dl]=(unsigned char)hashtype; dl++;
                            unsigned long o=0; witbuf[i][o++]=(unsigned char)dl; memcpy(witbuf[i]+o,der,dl); o+=dl;
                            witbuf[i][o++]=33; memcpy(witbuf[i]+o,kpub[found],33); o+=33; witlen[i]=o; wititems[i]=2; any_segwit=1;
                            /* scriptSig = push(redeemScript) */
                            ss[i][0]=(unsigned char)P->redeemlen; memcpy(ss[i]+1,P->redeem,P->redeemlen); sslen[i]=1+P->redeemlen; } } }
            } else if (sl==23 && spk[0]==0xa9&&spk[1]==0x14&&spk[22]==0x87 && P->redeemlen>0){     /* P2SH: P2SH-P2WSH or legacy multisig */
                unsigned char rh[20]; hash160(rh,P->redeem,P->redeemlen);
                if (memcmp(rh,spk+2,20)){ err="redeemScript does not match scriptPubKey"; }
                else if (P->redeemlen==34 && P->redeem[0]==0x00 && P->redeem[1]==0x20){                 /* P2SH-P2WSH */
                    if (!P->wscriptlen) err="witnessScript needed for P2SH-P2WSH";
                    else { unsigned char wh[32]; sha256_full(wh,P->wscript,P->wscriptlen);
                        if (memcmp(wh,P->redeem+2,32)) err="witnessScript does not match redeemScript";
                        else { err=srw_sign_wsh(P, witbuf[i], &witlen[i], &wititems[i], tx, bip_hp, bip_hs, in_outpoint[i], in_seq[i], bip_ho, locktime, hashtype, kpriv, kpub, ncomp, nkeys);
                               if (!err || strstr(err,"Missing signatures")){ sslen[i]=srw_push(ss[i],P->redeem,P->redeemlen); any_segwit=1; } } }
                } else {                                                                                  /* legacy P2SH multisig */
                    int k; const unsigned char* keys[20]; int kl[20]; int n=srw_parse_multisig(P->redeem,P->redeemlen,&k,keys,kl);
                    if (n<0) err="Unsupported redeemScript (CHECKMULTISIG, P2WPKH or P2WSH only)";
                    else if (!legacy_sighash(z,tx,txlen,i,P->redeem,P->redeemlen,hashtype,pre,(unsigned long)txlen+8192)) err="sighash failed";
                    else { unsigned char sigs[20][80]; int sls[20];
                        int got=srw_multisig_sigs2(sigs,sls,k,keys,kl,n,z,kpriv,kpub,ncomp,nkeys,hashtype,P,(srw_rec_t*)srec[i],SRW_RECS,&nsrec[i]);
                        unsigned long o=0; ss[i][o++]=0x00;                                             /* CHECKMULTISIG's dummy */
                        for (int q=0;q<got;q++) o+=srw_push(ss[i]+o,sigs[q],(unsigned long)sls[q]);
                        o+=srw_push(ss[i]+o,P->redeem,P->redeemlen); sslen[i]=o;
                        if (got<k){ static char mbuf[64]; snprintf(mbuf,sizeof mbuf,"Missing signatures: have %d of %d",got,k); err=mbuf; } }
                }
            } else if (sl==34 && spk[0]==0x00 && spk[1]==0x20){                                          /* P2WSH */
                if (!P->wscriptlen) err="witnessScript needed for P2WSH";
                else { unsigned char wh[32]; sha256_full(wh,P->wscript,P->wscriptlen);
                    if (memcmp(wh,spk+2,32)) err="witnessScript does not match scriptPubKey";
                    else { err=srw_sign_wsh(P, witbuf[i], &witlen[i], &wititems[i], tx, bip_hp, bip_hs, in_outpoint[i], in_seq[i], bip_ho, locktime, hashtype, kpriv, kpub, ncomp, nkeys);
                           if (!err || strstr(err,"Missing signatures")) any_segwit=1; } }
            } else if (sl==34 && spk[0]==0x51 && spk[1]==0x20 && P->tapleaflen){                        /* P2TR script path: a leaf + control block were supplied */
                int tht = ht_explicit ? hashtype : 0x00;
                err=srw_sign_tap_script(P, spk, witbuf[i], &witlen[i], &wititems[i], tx, txlen, i, n_in, (const unsigned char* const*)in_outpoint, in_seq, prev_of, out_start, out_end, locktime, tht, kpriv, kpub, ncomp, nkeys);
                if (!err || strstr(err,"Missing signatures")) any_segwit=1;
            } else if (sl==34 && spk[0]==0x51 && spk[1]==0x20){                                          /* P2TR key path: tr(KEY) with no tree, or with the merkle root supplied */
                unsigned char tweak[32];
                for (int k=0;k<nkeys;k++){
                    if (!ncomp[k]) continue;
                    if (P->has_internal && memcmp(kpub[k]+1,P->tapinternal,32)) continue;
                    unsigned char t[32]; srw_taptweak(t,kpub[k]+1,P->has_merkle?P->tapmerkle:NULL);
                    unsigned char q[32]; if (bip32_xonly_tweak_add(kpub[k]+1,t,q) && !memcmp(q,spk+2,32)){ found=k; memcpy(tweak,t,32); break; }
                }
                if (found<0 && P->tap_keysig_len){                                                    /* already signed by another signer: carry it */
                    unsigned long o=0; witbuf[i][o++]=(unsigned char)P->tap_keysig_len; memcpy(witbuf[i]+o,P->tap_keysig,(size_t)P->tap_keysig_len); o+=P->tap_keysig_len;
                    witlen[i]=o; wititems[i]=1; any_segwit=1; }
                else if (found<0) err=P->has_merkle ? "Keys not provided for this input (a P2TR key path with a script tree needs its internal key)"
                                               : "Keys not provided for this input (a P2TR key path needs the internal key of tr(KEY) with no script tree)";
                else { int tht = ht_explicit ? hashtype : 0x00;
                    if (!srw_tap_sighash(z,tx,txlen,i,n_in,(const unsigned char* const*)in_outpoint,in_seq,prev_of,out_start,out_end,locktime,tht,NULL))
                        err="P2TR sighash needs scriptPubKey and amount for every input";
                    else { unsigned char dq[32], aux[32], sig[65];
                        if (!bip340_tweak_privkey(dq,kpriv[found],tweak)) err="taproot tweak failed";
                        else if (!bmc_csprng_fill(aux, sizeof aux)) err="csprng failed";
                        else {
                            if (!bip340_sign(sig,z,32,dq,aux)) err="schnorr signing failed";
                            else { int sl2=64; if (tht!=0){ sig[64]=(unsigned char)tht; sl2=65; }
                                unsigned long o=0; witbuf[i][o++]=(unsigned char)sl2; memcpy(witbuf[i]+o,sig,(size_t)sl2); o+=sl2; witlen[i]=o; wititems[i]=1; any_segwit=1; }
                        }
                        secure_zero(dq, sizeof dq); secure_zero(aux, sizeof aux); } }
            } else {
                err="Unsupported script type (bare multisig / P2TR script-path signing not implemented)";
            }
        }
        if (err){
            complete=0;
            rj_val* eo=rj_obj();
            char idh[65]; unsigned char disp[32]; for(int k=0;k<32;k++) disp[k]=in_outpoint[i][31-k]; bin_to_hex(idh,disp,32);
            rj_obj_set(eo,"txid",rj_str(idh));
            rj_obj_set(eo,"vout",rj_numf("%lu",vo));
            { const unsigned char* wp = wititems[i] ? witbuf[i] : orig_wit[i];
              unsigned long wl = wititems[i] ? witlen[i] : orig_witlen[i];
              unsigned long wn = wititems[i] ? wititems[i] : orig_witn[i];
              rj_obj_set(eo,"witness", wp ? srw_witness_json(wp,wl,wn) : rj_arr()); }
            { const unsigned char* sp = sslen[i] ? ss[i] : orig_ss[i];
              unsigned long sl2 = sslen[i] ? sslen[i] : orig_sslen[i];
              char* h=malloc((size_t)sl2*2+1);
              if (!h){ rj_free(eo); SRW_FAIL(-7, "out of memory"); }
              bin_to_hex(h,sp,(size_t)sl2);
              rj_obj_set(eo,"scriptSig",rj_str(h)); free(h); }
            rj_obj_set(eo,"sequence",rj_numf("%u",in_seq[i]));
            rj_obj_set(eo,"error",rj_str(err));
            rj_arr_push(errors,eo);
        }
    }
    free(pre); pre = NULL;

    /* --- serialize signed tx with explicit capacity check --- */
    static unsigned char out[400000]; unsigned long n=0;
    const unsigned long out_cap = sizeof out;
    #define SRW_NEED(bytes) do { if ((unsigned long)(bytes) > out_cap - n){ SRW_FAIL(-22, "Signed transaction exceeds maximum serialized size"); } } while(0)
    SRW_NEED(4 + 2 + 9);
    out[n++]=tx[0];out[n++]=tx[1];out[n++]=tx[2];out[n++]=tx[3];        /* version */
    if (any_segwit){ out[n++]=0x00; out[n++]=0x01; }
    n+=crt_varint(out+n,(unsigned long long)n_in);
    for (unsigned long i=0;i<n_in;i++){
        const unsigned char* sp = sslen[i] ? ss[i] : orig_ss[i];
        unsigned long sl2 = sslen[i] ? sslen[i] : orig_sslen[i];
        SRW_NEED(36 + 9 + sl2 + 4);
        memcpy(out+n,in_outpoint[i],36); n+=36;
        n+=crt_varint(out+n,(unsigned long long)sl2); memcpy(out+n,sp,sl2); n+=sl2;
        out[n++]=(unsigned char)in_seq[i];out[n++]=(unsigned char)(in_seq[i]>>8);out[n++]=(unsigned char)(in_seq[i]>>16);out[n++]=(unsigned char)(in_seq[i]>>24);
    }
    SRW_NEED(out_end - out_start);
    memcpy(out+n,tx+out_start,out_end-out_start); n+=out_end-out_start;    /* outputs region verbatim */
    if (any_segwit){
        for (unsigned long i=0;i<n_in;i++){
            if (wititems[i]){ SRW_NEED(9 + witlen[i]); n+=crt_varint(out+n,(unsigned long long)wititems[i]); memcpy(out+n,witbuf[i],witlen[i]); n+=witlen[i]; }
            else if (orig_witn[i]){                                        /* keep what arrived */
                SRW_NEED(9 + orig_witlen[i]);
                n+=crt_varint(out+n,(unsigned long long)orig_witn[i]);
                memcpy(out+n,orig_wit[i],orig_witlen[i]); n+=orig_witlen[i];
            }
            else { SRW_NEED(1); out[n++]=0x00; }                           /* empty stack */
        }
    }
    SRW_NEED(4);
    out[n++]=(unsigned char)locktime;out[n++]=(unsigned char)(locktime>>8);out[n++]=(unsigned char)(locktime>>16);out[n++]=(unsigned char)(locktime>>24);
    #undef SRW_NEED

    char* hex=malloc((size_t)n*2+1); if (!hex){ SRW_FAIL(-7, "oom"); }
    bin_to_hex(hex,out,(size_t)n);
    rj_val* o=rj_obj();
    rj_obj_set(o,"hex",rj_str(hex)); free(hex);
    rj_obj_set(o,"complete",rj_bool(complete));
    if (errors->nitems>0) rj_obj_set(o,"errors",errors); else rj_free(errors);
    errors = NULL;
    /* "_sigs" (internal, consumed by the PSBT layer): every signature placed per input, keyed by
     * pubkey (33-byte for ECDSA, x-only + leaf_hash for tapscript) -- the PARTIAL_SIG / TAP_SCRIPT_SIG fields */
    { rj_val* sa=rj_arr(); int any=0;
      for (unsigned long i=0;i<n_in;i++) for (int q=0;q<nsrec[i];q++){
          rj_val* e=rj_obj(); char idh[65]; unsigned char disp[32]; for(int b=0;b<32;b++) disp[b]=in_outpoint[i][31-b]; bin_to_hex(idh,disp,32);
          unsigned long vo=(unsigned long)in_outpoint[i][32]|((unsigned long)in_outpoint[i][33]<<8)|((unsigned long)in_outpoint[i][34]<<16)|((unsigned long)in_outpoint[i][35]<<24);
          rj_obj_set(e,"txid",rj_str(idh)); rj_obj_set(e,"vout",rj_numf("%lu",vo));
          char ph[67]; bin_to_hex(ph,srec[i][q].pub,(size_t)srec[i][q].publen); rj_obj_set(e,"pubkey",rj_str(ph));
          char sh[161]; bin_to_hex(sh,srec[i][q].sig,(size_t)srec[i][q].sl); rj_obj_set(e,"sig",rj_str(sh));
          if (srec[i][q].has_lh){ char lh[65]; bin_to_hex(lh,srec[i][q].lh,32); rj_obj_set(e,"leaf_hash",rj_str(lh)); }
          rj_arr_push(sa,e); any=1; }
      if (any) rj_obj_set(o,"_sigs",sa); else rj_free(sa); }
    bmc_secmem_free(kpriv, SRW_MAX_KEYS * 32u);
    #undef SRW_FAIL
    *result=o;
    return 1;

srw_fail:
    if (errors) rj_free(errors);
    if (pre) free(pre);
    bmc_secmem_free(kpriv, SRW_MAX_KEYS * 32u);
    return 0;
}

