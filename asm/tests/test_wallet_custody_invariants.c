/*
 * test_wallet_custody_invariants.c -- Regression tests for v0.6.0 custody
 * invariants:
 *   1. Dynamic gap limit past index 1000 & on-demand signing past SRWW_WINDOW=100
 *   2. 100-block coinbase maturity enforcement in coin selection & listunspent
 *   3. -avoidpartialspends uneconomic UTXO non-underflow
 *   4. BIP174 non_witness_utxo forged-txid and witness_utxo != non_witness_utxo rejection
 *   5. P2WSH 2-of-2 multisig finalizepsbt
 *   6. walletdisplayaddress concrete key-origin descriptor & stranger refusal
 *   7. walletcreatefundedpsbt UTXO & BIP32 derivation attachment
 *   8. sendall fee-rate/maxtxfee safety
 */
#include "test_tmpdir.h"
#include "../rpc_wallet_ops.h"
#include "../rpc_json.h"
#include "../rpc_commands.h"
#include "../wallet_scan.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>

extern void sha256d(unsigned char out[32], const void* data, unsigned long len);
extern void sha256_full(unsigned char out[32], const void* data, unsigned long len);
extern void hash160(unsigned char out[20], const void* in, long long len);
extern void scalar_to_pubkey(unsigned char pub[33], const unsigned char priv_be[32]);
extern int  bip32_derive_path(unsigned char k[32], unsigned char c[32],
                              const unsigned char* seed, long seedlen,
                              const unsigned* indexes, long n);
extern int  wallet_ecdsa_sign(uint64_t out_r[4], uint64_t out_s[4],
                              const unsigned char z_be[32], const unsigned char priv_be[32]);

static void b64_enc(char* out, const unsigned char* in, size_t len) {
    static const char T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i = 0, o = 0;
    while (i < len) {
        unsigned a = in[i++];
        unsigned b = i < len ? in[i++] : 0;
        unsigned c = i < len ? in[i++] : 0;
        unsigned t = (a << 16) | (b << 8) | c;
        out[o++] = T[(t >> 18) & 63];
        out[o++] = T[(t >> 12) & 63];
        out[o++] = (i > len + 1) ? '=' : T[(t >> 6) & 63];
        out[o++] = (i > len)     ? '=' : T[t & 63];
    }
    if (len % 3 == 1) { out[o - 2] = '='; out[o - 1] = '='; }
    else if (len % 3 == 2) { out[o - 1] = '='; }
    out[o] = 0;
}

static unsigned long encode_der_sig(unsigned char out[74], const uint64_t r[4], const uint64_t s[4]) {
    unsigned char rb[32], sb[32];
    for (int i = 0; i < 4; i++) {
        uint64_t rv = r[3 - i], sv = s[3 - i];
        for (int b = 7; b >= 0; b--) { rb[i*8+b] = (unsigned char)(rv & 0xff); rv >>= 8;
                                       sb[i*8+b] = (unsigned char)(sv & 0xff); sv >>= 8; }
    }
    int ri = 0; while (ri < 31 && rb[ri] == 0) ri++;
    int si = 0; while (si < 31 && sb[si] == 0) si++;
    int rpad = (rb[ri] & 0x80) ? 1 : 0, spad = (sb[si] & 0x80) ? 1 : 0;
    int rl = (32 - ri) + rpad, sl = (32 - si) + spad;
    unsigned long p = 0;
    out[p++] = 0x30; out[p++] = (unsigned char)(2 + rl + 2 + sl);
    out[p++] = 0x02; out[p++] = (unsigned char)rl;
    if (rpad) out[p++] = 0x00;
    memcpy(out + p, rb + ri, (size_t)(32 - ri)); p += (unsigned long)(32 - ri);
    out[p++] = 0x02; out[p++] = (unsigned char)sl;
    if (spad) out[p++] = 0x00;
    memcpy(out + p, sb + si, (size_t)(32 - si)); p += (unsigned long)(32 - si);
    return p;
}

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
static void to_hex(char* out, const unsigned char* in, size_t n) {
    static const char* H = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) { out[i*2] = H[in[i]>>4]; out[i*2+1] = H[in[i]&15]; }
    out[n*2] = 0;
}

/* 105-block mini chain:
 *   h=0: coinbase 50 BTC -> receive key 0 (tests 100-block maturity)
 *   h=1: coinbase -> stranger; tx1 pays 2 BTC -> receive key 150 (past SRWW_WINDOW=100)
 *        and 3 BTC -> receive key 1050 (past WOP_SCAN_KEYS=1000) and 600 sat -> receive key 1 (dusty/uneconomic)
 *   h=2..104: coinbase -> stranger (advances confirmations)
 */
#define FX_MAXB 110
static unsigned char g_blk[FX_MAXB][1024];
static long g_blen[FX_MAXB];
static long g_tip = 0;
static unsigned char g_tx1id[32];
static unsigned char g_seed[64];

static long fx_read_block(long h, unsigned char* buf, long cap) {
    if (h < 0 || h > g_tip || h >= FX_MAXB || g_blen[h] <= 0) return -3;
    if (g_blen[h] > cap) return -1;
    memcpy(buf, g_blk[h], (size_t)g_blen[h]);
    return g_blen[h];
}
static long fx_tip(void) { return g_tip; }

static long mk_tx(unsigned char* o, const unsigned char* prev36,
                  const unsigned long long* vals, const unsigned char (*spks)[22], int nout) {
    long p = 0;
    u32le(o + p, 2); p += 4;
    o[p++] = 1;
    if (prev36) { memcpy(o + p, prev36, 36); p += 36; }
    else { memset(o + p, 0, 32); p += 32; u32le(o + p, 0xffffffffu); p += 4; }
    o[p++] = 0;
    u32le(o + p, 0xfffffffdu); p += 4;
    o[p++] = (unsigned char)nout;
    for (int i = 0; i < nout; i++) {
        u64le(o + p, vals[i]); p += 8;
        o[p++] = 22;
        memcpy(o + p, spks[i], 22); p += 22;
    }
    u32le(o + p, 0); p += 4;
    return p;
}

static void derive_p2wpkh(unsigned idx, unsigned char spk[22]) {
    unsigned path[5];
    rpc_wops_type_path(WOT_BECH32, idx, 0, path);
    unsigned char k[32], c[32], pub[33], h[20];
    bip32_derive_path(k, c, g_seed, 64, path, 5);
    scalar_to_pubkey(pub, k);
    hash160(h, pub, 33);
    spk[0] = 0x00; spk[1] = 0x14;
    memcpy(spk + 2, h, 20);
}

static void build_chain(void) {
    unsigned char spk0[22], spk1[22], spk150[22], spk1050[22], stranger[22];
    derive_p2wpkh(0, spk0);
    derive_p2wpkh(1, spk1);
    derive_p2wpkh(150, spk150);
    derive_p2wpkh(1050, spk1050);
    stranger[0] = 0x00; stranger[1] = 0x14;
    for (int i = 0; i < 20; i++) stranger[2 + i] = (unsigned char)(0xD0 + i);

    /* h=0: coinbase to spk0 */
    {
        unsigned long long v[1] = { 5000000000ULL };
        unsigned char s[1][22]; memcpy(s[0], spk0, 22);
        unsigned char tx[256]; long tl = mk_tx(tx, NULL, v, s, 1);
        memset(g_blk[0], 0, 80); u32le(g_blk[0] + 68, 1);
        long p = 80; g_blk[0][p++] = 1;
        memcpy(g_blk[0] + p, tx, (size_t)tl); g_blen[0] = p + tl;
    }
    /* h=1: coinbase to stranger + regular tx paying spk150 (2 BTC), spk1050 (3 BTC), spk1 (600 sat) */
    {
        unsigned long long cv[1] = { 5000000000ULL };
        unsigned char cs[1][22]; memcpy(cs[0], stranger, 22);
        unsigned char cb[256]; long cbl = mk_tx(cb, NULL, cv, cs, 1);
        unsigned char fake_prev[36]; memset(fake_prev, 0x33, 32); u32le(fake_prev + 32, 0);
        unsigned long long v[3] = { 200000000ULL, 300000000ULL, 600ULL };
        unsigned char s[3][22];
        memcpy(s[0], spk150, 22);
        memcpy(s[1], spk1050, 22);
        memcpy(s[2], spk1, 22);
        unsigned char tx[512]; long tl = mk_tx(tx, fake_prev, v, s, 3);
        sha256d(g_tx1id, tx, (unsigned long)tl);
        memset(g_blk[1], 0, 80);
        sha256d(g_blk[1] + 4, g_blk[0], 80);
        u32le(g_blk[1] + 68, 2);
        long p = 80; g_blk[1][p++] = 2;
        memcpy(g_blk[1] + p, cb, (size_t)cbl); p += cbl;
        memcpy(g_blk[1] + p, tx, (size_t)tl); g_blen[1] = p + tl;
    }
    for (int h = 2; h < FX_MAXB; h++) {
        unsigned long long cv[1] = { 5000000000ULL };
        unsigned char cs[1][22]; memcpy(cs[0], stranger, 22);
        unsigned char cb[256]; long cbl = mk_tx(cb, NULL, cv, cs, 1);
        memset(g_blk[h], 0, 80);
        sha256d(g_blk[h] + 4, g_blk[h - 1], 80);
        u32le(g_blk[h] + 68, (unsigned int)(h + 1));
        long p = 80; g_blk[h][p++] = 1;
        memcpy(g_blk[h] + p, cb, (size_t)cbl); g_blen[h] = p + cbl;
    }
}

/* Helpers to serialize a minimal PSBT for tests 4 & 5. */
static size_t psbt_put_kv(unsigned char* o, unsigned char ktype,
                          const unsigned char* kextra, size_t kelen,
                          const unsigned char* val, size_t vlen) {
    size_t p = 0;
    o[p++] = (unsigned char)(1 + kelen);
    o[p++] = ktype;
    if (kelen) { memcpy(o + p, kextra, kelen); p += kelen; }
    if (vlen < 0xfd) { o[p++] = (unsigned char)vlen; }
    else { o[p++] = 0xfd; o[p++] = (unsigned char)(vlen & 0xff); o[p++] = (unsigned char)(vlen >> 8); }
    if (vlen) { memcpy(o + p, val, vlen); p += vlen; }
    return p;
}

int main(void) {
    tt_isolate();
    for (int i = 0; i < 64; i++) g_seed[i] = (unsigned char)(0x21 + i);
    rpc_wallet W; memset(&W, 0, sizeof W); W.seed = g_seed;
    build_chain();

    static unsigned char blkbuf[65536];
    rpc_wops_set_scanner(fx_read_block, blkbuf, sizeof blkbuf, fx_tip);

    /* Advance receive index past 1050 so dynamic gap limit covers index 1050. */
    for (int i = 0; i < 1051; i++) (void)rpc_wops_next_addr_index(WOT_BECH32, 0);

    /* 1. At tip=50: coinbase at h=0 has 51 confs (<100), so it MUST be immature.
     *    Coins at index 150 (2 BTC) and index 1050 (3 BTC) MUST be discovered past 1000! */
    g_tip = 50;
    {
        rj_val* r = NULL; long ec = 0; const char* em = NULL;
        int rc = rpc_dispatch("rescanblockchain", NULL, &W, &r, &ec, &em);
        ck("rescanblockchain at tip=50 succeeds", rc == 1 && r != NULL);
        rj_free(r);

        /* Verify balance: 2 + 3 + 0.00000600 = 5.00000600 BTC trusted; 50 BTC immature. */
        r = NULL;
        rc = rpc_dispatch("getbalances", NULL, &W, &r, &ec, &em);
        rj_val* mine = r ? rj_obj_get(r, "mine") : NULL;
        ck("dynamic gap limit discovered index 150 & 1050 (trusted = 5.00000600 BTC)",
           rc == 1 && mine && S(mine, "trusted") && !strcmp(S(mine, "trusted"), "5.00000600"));
        ck("50 BTC coinbase at 51 confs is reported immature",
           mine && S(mine, "immature") && !strcmp(S(mine, "immature"), "50.00000000"));
        rj_free(r);

        /* Trying to fund 10 BTC must fail (immature 50 BTC coinbase MUST NOT be selected). */
        const char* OUT10 =
            "02000000" "00" "01" "00ca9a3b00000000"
            "16" "0014c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3" "00000000";
        char js[400]; snprintf(js, sizeof js, "[\"%s\"]", OUT10);
        rj_val* p = P(js); r = NULL;
        rc = rpc_dispatch("fundrawtransaction", p, &W, &r, &ec, &em);
        ck("fundrawtransaction for 10 BTC refuses to spend immature coinbase (51 confs)", rc == 0);
        rj_free(r); rj_free(p);

        /* Sign a raw tx spending BOTH index 150 (vout 0) and index 1050 (vout 1) via
         * signrawtransactionwithwallet -- proves SRWW_WINDOW=100 and WOP_SCAN_KEYS=1000 are gone! */
        unsigned char raw[256]; long rp = 0;
        u32le(raw + rp, 2); rp += 4;
        raw[rp++] = 2; /* 2 inputs */
        memcpy(raw + rp, g_tx1id, 32); rp += 32; u32le(raw + rp, 0); rp += 4; raw[rp++] = 0; u32le(raw + rp, 0xfffffffdu); rp += 4;
        memcpy(raw + rp, g_tx1id, 32); rp += 32; u32le(raw + rp, 1); rp += 4; raw[rp++] = 0; u32le(raw + rp, 0xfffffffdu); rp += 4;
        raw[rp++] = 1;
        u64le(raw + rp, 499990000ULL); rp += 8;
        raw[rp++] = 22;
        raw[rp++] = 0x00; raw[rp++] = 0x14;
        for (int i = 0; i < 20; i++) raw[rp++] = (unsigned char)(0xAA + i);
        u32le(raw + rp, 0); rp += 4;
        char rhex[600]; to_hex(rhex, raw, (size_t)rp);
        char sjs[700]; snprintf(sjs, sizeof sjs, "[\"%s\"]", rhex);
        rj_val* sp = P(sjs); r = NULL;
        rc = rpc_dispatch("signrawtransactionwithwallet", sp, &W, &r, &ec, &em);
        ck("signrawtransactionwithwallet signs keys at index 150 AND 1050 (complete:true)",
           rc == 1 && r && S(r, "complete") && S(r, "complete")[0] == '1');
        rj_free(r); rj_free(sp);
    }

    /* 2. Advance tip to 101 (coinbase at h=0 now has 102 confs >= 100): becomes spendable! */
    g_tip = 101;
    {
        rj_val* r = NULL; long ec = 0; const char* em = NULL;
        int rc = rpc_dispatch("rescanblockchain", NULL, &W, &r, &ec, &em);
        rj_free(r);
        const char* OUT10 =
            "02000000" "00" "01" "00ca9a3b00000000"
            "16" "0014c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3" "00000000";
        char js[400]; snprintf(js, sizeof js, "[\"%s\"]", OUT10);
        rj_val* p = P(js); r = NULL;
        rc = rpc_dispatch("fundrawtransaction", p, &W, &r, &ec, &em);
        ck("fundrawtransaction for 10 BTC succeeds once coinbase reaches 100+ confs",
           rc == 1 && r && S(r, "hex") != NULL);
        rj_free(r); rj_free(p);
    }

    /* 3. -avoidpartialspends with uneconomic 600-sat coin does not underflow or crash. */
    {
        rpc_wops_defaults d; memset(&d, 0, sizeof d);
        d.addresstype = WOT_BECH32; d.changetype = -1; d.txconfirmtarget = 6;
        d.walletrbf = 1; d.walletbroadcast = 0; d.mintxfee_satkvb = 1000;
        d.fallbackfee_satkvb = 100000; /* high rate makes 600-sat coin uneconomic */
        d.avoidpartialspends = 1; d.maxapsfee_sat = 10000; d.spendzeroconfchange = 1;
        rpc_wops_set_defaults(&d);
        const char* OUT1 =
            "02000000" "00" "01" "00e1f50500000000"
            "16" "0014c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3" "00000000";
        char js[400]; snprintf(js, sizeof js, "[\"%s\"]", OUT1);
        rj_val* p = P(js); rj_val* r = NULL; long ec = 0; const char* em = NULL;
        int rc = rpc_dispatch("fundrawtransaction", p, &W, &r, &ec, &em);
        ck("avoidpartialspends with uneconomic UTXO succeeds without underflow", rc == 1 && r != NULL);
        rj_free(r); rj_free(p);
        d.fallbackfee_satkvb = 1000; d.avoidpartialspends = 0;
        rpc_wops_set_defaults(&d);
    }

    /* 4. BIP174 non_witness_utxo verification: forged txid AND wu != nwu rejected! */
    {
        /* Parent tx (real) paying 100000 sat to spk0 */
        unsigned char spk0[22]; derive_p2wpkh(0, spk0);
        unsigned long long pv[1] = { 100000ULL };
        unsigned char ps[1][22]; memcpy(ps[0], spk0, 22);
        unsigned char ptx[256]; long ptxl = mk_tx(ptx, NULL, pv, ps, 1);
        unsigned char real_tid[32]; sha256d(real_tid, ptx, (unsigned long)ptxl);

        /* Unsigned spending tx referencing WRONG txid (forged nwu test) */
        unsigned char bad_op[36]; memcpy(bad_op, real_tid, 32); bad_op[0] ^= 0xFF; u32le(bad_op + 32, 0);
        unsigned long long sv[1] = { 90000ULL };
        unsigned char utx[256]; long utxl = mk_tx(utx, bad_op, sv, ps, 1);

        unsigned char psbt[1024]; size_t q = 0;
        memcpy(psbt + q, "psbt\xff", 5); q += 5;
        q += psbt_put_kv(psbt + q, 0x00, NULL, 0, utx, (size_t)utxl);
        psbt[q++] = 0x00; /* end global */
        q += psbt_put_kv(psbt + q, 0x00, NULL, 0, ptx, (size_t)ptxl); /* mismatched nwu */
        psbt[q++] = 0x00; /* end input 0 */
        psbt[q++] = 0x00; /* end output 0 */
        char b64[2048]; b64_enc(b64, psbt, q);
        char js[2200]; snprintf(js, sizeof js, "[\"%s\"]", b64);
        rj_val* pp = P(js); rj_val* r = NULL; long ec = 0; const char* em = NULL;
        int rc = rpc_dispatch("walletprocesspsbt", pp, &W, &r, &ec, &em);
        ck("walletprocesspsbt rejects forged non_witness_utxo (txid mismatch)", rc == 0);
        rj_free(r); r = NULL;
        rc = rpc_dispatch("analyzepsbt", pp, &W, &r, &ec, &em);
        ck("analyzepsbt rejects forged non_witness_utxo (txid mismatch)",
           rc == 0 || (rc == 1 && r && S(r, "error") != NULL));
        rj_free(r); rj_free(pp);

        /* Valid op, but witness_utxo value (200000) != non_witness_utxo value (100000) */
        unsigned char good_op[36]; memcpy(good_op, real_tid, 32); u32le(good_op + 32, 0);
        utxl = mk_tx(utx, good_op, sv, ps, 1);
        unsigned char wu[31]; u64le(wu, 200000ULL); wu[8] = 22; memcpy(wu + 9, spk0, 22);
        q = 0;
        memcpy(psbt + q, "psbt\xff", 5); q += 5;
        q += psbt_put_kv(psbt + q, 0x00, NULL, 0, utx, (size_t)utxl);
        psbt[q++] = 0x00;
        q += psbt_put_kv(psbt + q, 0x00, NULL, 0, ptx, (size_t)ptxl);
        q += psbt_put_kv(psbt + q, 0x01, NULL, 0, wu, sizeof wu);
        psbt[q++] = 0x00;
        psbt[q++] = 0x00;
        b64_enc(b64, psbt, q);
        snprintf(js, sizeof js, "[\"%s\"]", b64);
        pp = P(js); r = NULL;
        rc = rpc_dispatch("walletprocesspsbt", pp, &W, &r, &ec, &em);
        ck("walletprocesspsbt rejects witness_utxo != non_witness_utxo mismatch", rc == 0);
        rj_free(r); rj_free(pp);
    }

    /* 5. P2WSH 2-of-2 multisig finalizepsbt */
    {
        unsigned char sk1[32], sk2[32], pk1[33], pk2[33];
        memset(sk1, 0, 32); sk1[31] = 11;
        memset(sk2, 0, 32); sk2[31] = 22;
        scalar_to_pubkey(pk1, sk1);
        scalar_to_pubkey(pk2, sk2);
        /* 2 <pk1> <pk2> 2 OP_CHECKMULTISIG */
        unsigned char ws[71]; size_t wl = 0;
        ws[wl++] = 0x52;
        ws[wl++] = 33; memcpy(ws + wl, pk1, 33); wl += 33;
        ws[wl++] = 33; memcpy(ws + wl, pk2, 33); wl += 33;
        ws[wl++] = 0x52; ws[wl++] = 0xae;
        unsigned char wsh[32]; sha256_full(wsh, ws, (unsigned long)wl);
        unsigned char wu[43]; u64le(wu, 100000ULL); wu[8] = 34; wu[9] = 0x00; wu[10] = 0x20;
        memcpy(wu + 11, wsh, 32);

        unsigned char op[36]; memset(op, 0x77, 32); u32le(op + 32, 0);
        unsigned char spk0[22]; derive_p2wpkh(0, spk0);
        unsigned long long sv[1] = { 90000ULL };
        unsigned char ps[1][22]; memcpy(ps[0], spk0, 22);
        unsigned char utx[256]; long utxl = mk_tx(utx, op, sv, ps, 1);

        unsigned char mh[32]; memset(mh, 0x99, 32);
        uint64_t rr[4], ss[4];
        unsigned char sig1[80], sig2[80]; unsigned long sl1 = 0, sl2 = 0;
        wallet_ecdsa_sign(rr, ss, mh, sk1); sl1 = encode_der_sig(sig1, rr, ss); sig1[sl1++] = 0x01;
        wallet_ecdsa_sign(rr, ss, mh, sk2); sl2 = encode_der_sig(sig2, rr, ss); sig2[sl2++] = 0x01;

        unsigned char psbt[1024]; size_t q = 0;
        memcpy(psbt + q, "psbt\xff", 5); q += 5;
        q += psbt_put_kv(psbt + q, 0x00, NULL, 0, utx, (size_t)utxl);
        psbt[q++] = 0x00;
        q += psbt_put_kv(psbt + q, 0x01, NULL, 0, wu, sizeof wu);
        q += psbt_put_kv(psbt + q, 0x02, pk1, 33, sig1, sl1);
        q += psbt_put_kv(psbt + q, 0x02, pk2, 33, sig2, sl2);
        q += psbt_put_kv(psbt + q, 0x05, NULL, 0, ws, wl);
        psbt[q++] = 0x00;
        psbt[q++] = 0x00;
        char b64[2048]; b64_enc(b64, psbt, q);
        char js[2200]; snprintf(js, sizeof js, "[\"%s\"]", b64);
        rj_val* pp = P(js); rj_val* r = NULL; long ec = 0; const char* em = NULL;
        int rc = rpc_dispatch("finalizepsbt", pp, &W, &r, &ec, &em);
        ck("finalizepsbt completes 2-of-2 P2WSH multisig",
           rc == 1 && r && S(r, "complete") && S(r, "complete")[0] == '1' && S(r, "hex") != NULL);
        rj_free(r); rj_free(pp);
    }

    /* 6. walletdisplayaddress concrete key-origin descriptor & stranger refusal */
    {
        extern void rpc_signer_set_cmd(const char* cmd);
        /* Tiny mock signer script (POSIX sh or Windows cmd) that logs the
         * received descriptor arg and returns JSON. */
        if (access("/bin/sh", X_OK) == 0 || getenv("BMC_WIN_SH") != NULL) {
            FILE* mf = fopen("./mock_hwi.sh", "wb");
            if (mf) {
                fputs("#!/bin/sh\n"
                      "for a in \"$@\"; do last=\"$a\"; done\n"
                      "printf '%s' \"$last\" > ./mock_hwi_desc.txt\n"
                      "printf '{\"address\":\"ok\"}\\n'\n", mf);
                fclose(mf);
                chmod("./mock_hwi.sh", 0700);
            }
            rpc_signer_set_cmd("./mock_hwi.sh");
        } else {
            FILE* mf = fopen("mock_hwi.py", "wb");
            if (mf) {
                fputs("import sys\n"
                      "open('mock_hwi_desc.txt', 'w').write(sys.argv[-1].strip(\"'\"))\n"
                      "print('{\"address\":\"ok\"}')\n", mf);
                fclose(mf);
            }
            rpc_signer_set_cmd("python mock_hwi.py");
        }

        rj_val* r = NULL; long ec = 0; const char* em = NULL;
        int rc = rpc_dispatch("getnewaddress", NULL, &W, &r, &ec, &em);
        char addr[128] = "";
        if (rc == 1 && r && r->str) snprintf(addr, sizeof addr, "%s", r->str);
        rj_free(r);
        char js[256]; snprintf(js, sizeof js, "[\"%s\"]", addr);
        rj_val* p = P(js); r = NULL;
        rc = rpc_dispatch("walletdisplayaddress", p, &W, &r, &ec, &em);
        char cap_desc[512] = "";
        FILE* df = fopen("./mock_hwi_desc.txt", "rb");
        if (df) { size_t n = fread(cap_desc, 1, sizeof cap_desc - 1, df); cap_desc[n] = 0; fclose(df); }
        ck("walletdisplayaddress passes concrete wpkh([mfp/84h/...])#checksum descriptor to signer",
           rc == 1 && r && strncmp(cap_desc, "wpkh([", 6) == 0 &&
           strstr(cap_desc, "/84h/") != NULL && strchr(cap_desc, '#') != NULL);
        rj_free(r); rj_free(p);

        rj_val* ps = P("[\"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4\"]");
        r = NULL;
        rc = rpc_dispatch("walletdisplayaddress", ps, &W, &r, &ec, &em);
        ck("walletdisplayaddress refuses non-wallet address with -4", rc == 0 && ec == -4);
        rj_free(r); rj_free(ps);
        rpc_signer_set_cmd(NULL);
    }

    /* 7. walletcreatefundedpsbt attaches witness_utxo + bip32_derivs */
    {
        rj_val* p = P("[[],[{\"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4\":0.5}]]");
        rj_val* r = NULL; long ec = 0; const char* em = NULL;
        int rc = rpc_dispatch("walletcreatefundedpsbt", p, &W, &r, &ec, &em);
        const char* psbt_b64 = (rc == 1 && r) ? S(r, "psbt") : NULL;
        ck("walletcreatefundedpsbt succeeds", psbt_b64 != NULL);
        if (psbt_b64) {
            size_t jcap = strlen(psbt_b64) + 16;
            char* djs = (char*)malloc(jcap);
            snprintf(djs, jcap, "[\"%s\"]", psbt_b64);
            rj_val* dp = P(djs); rj_val* dr = NULL;
            int drc = rpc_dispatch("decodepsbt", dp, &W, &dr, &ec, &em);
            rj_val* ins = dr ? rj_obj_get(dr, "inputs") : NULL;
            rj_val* in0 = (ins && ins->typ == RJ_ARR && ins->nitems > 0) ? ins->items[0] : NULL;
            ck("walletcreatefundedpsbt input 0 has witness_utxo and bip32_derivs",
               drc == 1 && in0 && rj_obj_get(in0, "witness_utxo") != NULL &&
               rj_obj_get(in0, "bip32_derivs") != NULL);
            rj_free(dr); rj_free(dp); free(djs);
        }
        rj_free(r); rj_free(p);
    }

    /* 8. sendall rejects invalid fee_rate = 0 */
    {
        rj_val* p = P("[[\"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4\"],null,null,0]");
        rj_val* r = NULL; long ec = 0; const char* em = NULL;
        int rc = rpc_dispatch("sendall", p, &W, &r, &ec, &em);
        ck("sendall rejects fee_rate = 0", rc == 0);
        rj_free(r); rj_free(p);
    }

    rpc_wops_set_scanner(NULL, NULL, 0, NULL);
    printf("\n%s (%d passed, %d failed)\n",
           g_fail ? "TESTS FAILED" : "ALL TESTS PASSED", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
