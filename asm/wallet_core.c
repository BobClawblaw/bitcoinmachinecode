/* wallet_core.c -- wallet CLI core logic.
 *
 * Implements the three wallet commands by wiring the VERIFIED assembly
 * primitives (scalar_to_pubkey, hash160, base58check_encode, sighash_all,
 * ecdsa_verify) plus direct use of the verified scalar/point/field primitives
 * (point_scalar_mul, fe_*, sc_*) to build ECDSA signatures.
 *
 * All multi-limb buffers follow the asm convention: 4 LITTLE-ENDIAN u64 limbs,
 * ascending (limb0 = least significant). Byte-string scalars that are inputs to
 * the asm primitives (e.g. scalar_to_pubkey's 32-byte key) are BIG-ENDIAN bytes.
 *
 * No external crypto libraries. Pure C glue over the repo's own verified asm.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "daemon/secure_zero.h"   /* CRY-3: the signer wipes its secrets */
#include "bmc_csprng.h"           /* v0.6.0: unified fail-closed OS CSPRNG */
#include "bmc_ctgrind.h"          /* v0.8.0: ctgrind public-output declassify */

/* ---------------- verified asm primitives (declared, resolved at link) ------ */
extern void scalar_to_pubkey(unsigned char pub[33], const unsigned char k[32]);
extern void hash160(unsigned char out[20], const void* in, long long len);
extern void base58check_encode(char* out, const unsigned char* payload, long long paylen);
extern void sha256_full(unsigned char out[32], const void* msg, unsigned long len);
extern void sha256d(unsigned char out[32], const void* msg, long len);
extern int  sighash_all(unsigned char out32[32], const unsigned char* tx,
                        unsigned long txlen, unsigned long input_index,
                        const unsigned char* script, unsigned long script_len,
                        unsigned char* preimg, unsigned long cap);
/* scalar ops over secp256k1 order n: r,a,b = 4 ascending little-endian u64 */
extern void sc_add(uint64_t r[4], const uint64_t a[4], const uint64_t b[4]);
extern void sc_sub(uint64_t r[4], const uint64_t a[4], const uint64_t b[4]);
extern void sc_mul(uint64_t r[4], const uint64_t a[4], const uint64_t b[4]);
extern void sc_inv(uint64_t r[4], const uint64_t a[4]);
/* point ops: point_scalar_mul(r_jac[12], xy_aff[8], k[4])
 * FINDING 1: signing multiplies by the SECRET nonce k, so it must use the
 * constant-time ladder (secp256k1_point_ct.asm), not the variable-time
 * windowed point_scalar_mul used on public-scalar verification paths. */
extern void point_scalar_mul_gen_ct(uint64_t r[12], const uint64_t k[4]);   /* k*G, constant time (the comb, 2026-09-28) */
/* field ops over prime p: r,a,b = 4 ascending little-endian u64 */
extern void fe_mul(uint64_t r[4], const uint64_t a[4], const uint64_t b[4]);
extern void fe_sqr(uint64_t r[4], const uint64_t a[4]);
extern void fe_inv(uint64_t r[4], const uint64_t a[4]);
/* ecdsa_verify(z[4], r[4], s[4], Qx[4], Qy[4]) -> 1 if valid */
extern int  ecdsa_verify(const uint64_t z[4], const uint64_t r[4],
                         const uint64_t s[4], const uint64_t Qx[4], const uint64_t Qy[4]);
/* scalar_small_nonzero: BIP32 range check 0<k<n */
extern int  scalar_small_nonzero(const unsigned char k[32]);
/* BIP39 mnemonic <-> seed (bitcoin_bip39.asm) */
extern int  bip39_generate(char* out, const unsigned char* entropy, long ent_bits);
extern int  bip39_validate(const char* mnemonic);
extern int  bip39_mnemonic_to_seed(unsigned char seed[64], const char* mnemonic,
                                   const char* passphrase, long passlen);
/* BIP32 seeds/longest path (bitcoin_bip32.asm) for pairing with BIP39 */
extern int  bip32_master(unsigned char k[32], unsigned char c[32],
                         const unsigned char* seed, long seedlen);
extern int  bip32_derive_path(unsigned char k[32], unsigned char c[32],
                              const unsigned char* seed, long seedlen,
                              const unsigned* indexes, long n);
extern int  bip32_extkey_serialize(unsigned char ser[78], int is_priv,
                                   unsigned char depth,
                                   const unsigned char parent_fp[4],
                                   unsigned child, const unsigned char c[32],
                                   const unsigned char* key, long keylen);

/* ---------------- constants ------------------------------------------------ */
/* secp256k1 curve order n, 4 ascending LE limbs. */
static const uint64_t N_LIMBS[4] = {
    0xBFD25E8CD0364141ULL, 0xBAAEDCE6AF48A03BULL,
    0xFFFFFFFFFFFFFFFEULL, 0xFFFFFFFFFFFFFFFFULL
};
/* n/2 for low-S normalization */
static const uint64_t N_HALF[4] = {
    0xDFE92F46681B20A0ULL, 0x5D576E7357A4501DULL,
    0xFFFFFFFFFFFFFFFFULL, 0x7FFFFFFFFFFFFFFFULL
};
/* generator G affine (LE limbs): [x0..x3, y0..y3] */

/* ---------------- byte/limb helpers (C, endianness glue) ------------------- */
/* 32 big-endian bytes -> 4 ascending little-endian limbs */
static void be32_to_limbs(uint64_t out[4], const unsigned char be[32]) {
    for (int i = 0; i < 4; i++) out[i] = 0;
    for (int i = 0; i < 32; i++) {
        int limb = i / 8;          /* 0 = least significant group */
        int sh   = (i % 8) * 8;
        out[limb] |= ((uint64_t)be[31 - i]) << sh;   /* be[31]=LSB */
    }
}
/* 4 ascending little-endian limbs -> 32 big-endian bytes */
static void limbs_to_be32(unsigned char be[32], const uint64_t in[4]) {
    for (int i = 0; i < 32; i++) {
        int limb = i / 8;
        int sh   = (i % 8) * 8;
        be[31 - i] = (unsigned char)((in[limb] >> sh) & 0xff);
    }
}
typedef unsigned __int128 wc_u128;

/* Constant-time 4-limb subtraction r = a - b; returns borrow (0 or 1). */
static uint64_t wc_sub4(uint64_t r[4], const uint64_t a[4], const uint64_t b[4]) {
    uint64_t c = 0;
    for (int i = 0; i < 4; i++) {
        wc_u128 t = (wc_u128)a[i] - b[i] - c;
        r[i] = (uint64_t)t;
        c = (uint64_t)(t >> 64) & 1u;
    }
    return c;
}
static void wc_sel4(uint64_t r[4], uint64_t mask, const uint64_t a[4], const uint64_t b[4]) {
    for (int i = 0; i < 4; i++) r[i] = (a[i] & mask) | (b[i] & ~mask);
}
/* Constant-time r = a mod n (for a < 2n). */
static void wc_reduce_n_ct(uint64_t r[4], const uint64_t a[4]) {
    uint64_t s[4];
    uint64_t borrow = wc_sub4(s, a, N_LIMBS);
    wc_sel4(r, borrow - 1u, s, a);
    secure_zero(s, sizeof s);
}
/* Constant-time check: returns 1 iff 1 <= a < n. */
static int wc_scalar_valid_ct(const uint64_t a[4]) {
    uint64_t tmp[4];
    uint64_t borrow = wc_sub4(tmp, a, N_LIMBS); /* 1 iff a < n */
    uint64_t nz = a[0] | a[1] | a[2] | a[3];
    uint64_t is_nz = (nz | (0u - nz)) >> 63;
    secure_zero(tmp, sizeof tmp);
    return (int)(borrow & is_nz);
}
/* HMAC-SHA256 for RFC 6979 DRBG (keylen <= 64, msglen <= 160). */
static void wc_hmac_sha256(unsigned char out[32],
                           const unsigned char* key, size_t keylen,
                           const unsigned char* msg, size_t msglen) {
    unsigned char kpad[64], buf[64 + 160], inner[32];
    memset(kpad, 0, sizeof kpad);
    if (keylen > 64) {
        sha256_full(kpad, key, (unsigned long)keylen);
    } else if (keylen) {
        memcpy(kpad, key, keylen);
    }
    for (size_t i = 0; i < 64; i++) buf[i] = (unsigned char)(kpad[i] ^ 0x36u);
    if (msglen) memcpy(buf + 64, msg, msglen);
    sha256_full(inner, buf, (unsigned long)(64 + msglen));
    for (size_t i = 0; i < 64; i++) buf[i] = (unsigned char)(kpad[i] ^ 0x5cu);
    memcpy(buf + 64, inner, 32);
    sha256_full(out, buf, 96);
    secure_zero(kpad, sizeof kpad);
    secure_zero(buf, sizeof buf);
    secure_zero(inner, sizeof inner);
}

/* ---------------- public wallet API ---------------------------------------- */
/* Derive compressed pubkey from a 32-byte big-endian private key. */
void wallet_pubkey(unsigned char pub[33], const unsigned char priv_be[32]) {
    scalar_to_pubkey(pub, priv_be);
}

/* ---- chain address parameters (runtime-selected) -------------------------
 * Statics default to MAINNET ("bc", 0x00, 0x05): every existing consumer of
 * this file behaves exactly as before unless the daemon selects another chain
 * (daemon/chainparams.c calls wallet_set_chain after chainparams_select).
 * Regtest: hrp "bcrt", P2PKH 0x6f, P2SH 0xc4 (Core CRegTestParams). */
static const char*   g_wal_hrp      = "bc";
static long long     g_wal_hrplen   = 2;
static unsigned char g_wal_p2pkh_ver = 0x00;
static unsigned char g_wal_p2sh_ver  = 0x05;
void wallet_set_chain(const char* hrp, unsigned char p2pkh_ver, unsigned char p2sh_ver){
    g_wal_hrp = hrp; g_wal_hrplen = (long long)strlen(hrp);
    g_wal_p2pkh_ver = p2pkh_ver; g_wal_p2sh_ver = p2sh_ver;
}

/* P2PKH address (chain version byte) for a 32-byte BE private key. */
int wallet_address(char out[64], const unsigned char priv_be[32]) {
    unsigned char pub[33], h[20], payload[21];
    scalar_to_pubkey(pub, priv_be);
    hash160(h, pub, 33);
    payload[0] = g_wal_p2pkh_ver;            /* chain version byte */
    memcpy(payload + 1, h, 20);
    base58check_encode(out, payload, 21);    /* verified primitive */
    return 0;
}

/* P2PKH address with an explicit version byte (network-parameterized). Use 0x00
 * for mainnet, 0x6F for testnet/regtest (the version byte Core's regtest accepts).
 * Added so the wallet can produce addresses a regtest node will mine/validate to,
 * enabling a real send test. */
int wallet_address_net(char out[64], const unsigned char priv_be[32],
                       unsigned pk_version) {
    unsigned char pub[33], h[20], payload[21];
    scalar_to_pubkey(pub, priv_be);
    hash160(h, pub, 33);
    payload[0] = (unsigned char)(pk_version & 0xff);
    memcpy(payload + 1, h, 20);
    base58check_encode(out, payload, 21);    /* verified primitive */
    return 0;
}

/* Build the P2PKH prevout script (the signing script) for a compressed pubkey:
 *   OP_DUP 0xA9, OP_HASH160 0xA9, PUSH20 <h160>, OP_EQUALVERIFY 0x88, OP_CHECKSIG 0xAC
 * length = 25. */
static void wallet_p2pkh_script(unsigned char script[25], const unsigned char priv_be[32]) {
    unsigned char pub[33], h[20];
    scalar_to_pubkey(pub, priv_be);
    hash160(h, pub, 33);
    script[0] = 0x76; script[1] = 0xa9; script[2] = 0x14;
    memcpy(script + 3, h, 20);
    script[23] = 0x88; script[24] = 0xac;
}

/* Legacy SIGHASH_ALL message hash for a tx, its target input index, and the
 * signing (prevout) script. Returns 1 on success and fills out32 (BE bytes). */
int wallet_sighash(unsigned char out32[32], const unsigned char* tx, unsigned long txlen,
                   unsigned long input_index, const unsigned char* script,
                   unsigned long script_len) {
    static unsigned char preimg[4096];
    return sighash_all(out32, tx, txlen, input_index, script, script_len,
                       preimg, sizeof preimg);
}

/* ECDSA sign with RFC 6979 HMAC-SHA256 DRBG (+ optional 32-byte extra entropy
 * per libsecp256k1). Enforces 1 <= d < n, rejection loop on k/r/s, constant-time
 * low-S normalization, and mandatory self-verification before returning 1. */
int wallet_ecdsa_sign_ex(uint64_t out_r[4], uint64_t out_s[4],
                         const unsigned char z_be[32], const unsigned char priv_be[32],
                         const unsigned char* extra_entropy32) {
    unsigned char V[32], K[32], h1[32], seedbuf[32 + 1 + 32 + 32 + 32];
    uint64_t k[4], d[4], zraw[4], z[4], R[12], Q[12];
    uint64_t z2[4], z3[4], zi2[4], zi3[4], px[4], qx[4], qy[4];
    uint64_t r[4], rd[4], zrd[4], sval[4], negs[4];
    int ok = 0;

    if (!out_r || !out_s || !z_be || !priv_be) return 0;

    be32_to_limbs(d, priv_be);
    int d_ok = wc_scalar_valid_ct(d);
    BMC_CT_DECLASSIFY(&d_ok, sizeof d_ok);
    if (!d_ok) goto out;

    be32_to_limbs(zraw, z_be);
    wc_reduce_n_ct(z, zraw);
    limbs_to_be32(h1, z);

    /* Precompute public key Q = d*G for mandatory verify-after-sign */
    point_scalar_mul_gen_ct(Q, d);
    int q_fin = ((Q[8] | Q[9] | Q[10] | Q[11]) != 0);
    BMC_CT_DECLASSIFY(&q_fin, sizeof q_fin);
    if (!q_fin) goto out;
    fe_sqr(z2, Q + 8);
    fe_mul(z3, z2, Q + 8);
    fe_inv(zi2, z2);
    fe_inv(zi3, z3);
    fe_mul(qx, Q, zi2);
    fe_mul(qy, Q + 4, zi3);

    /* RFC 6979 Section 3.2: initialize V = 0x01^32, K = 0x00^32 */
    memset(V, 0x01, 32);
    memset(K, 0x00, 32);

    size_t seedlen = extra_entropy32 ? (32 + 1 + 32 + 32 + 32) : (32 + 1 + 32 + 32);
    memcpy(seedbuf, V, 32);
    seedbuf[32] = 0x00;
    memcpy(seedbuf + 33, priv_be, 32);
    memcpy(seedbuf + 65, h1, 32);
    if (extra_entropy32) memcpy(seedbuf + 97, extra_entropy32, 32);
    wc_hmac_sha256(K, K, 32, seedbuf, seedlen);
    wc_hmac_sha256(V, K, 32, V, 32);

    memcpy(seedbuf, V, 32);
    seedbuf[32] = 0x01;
    wc_hmac_sha256(K, K, 32, seedbuf, seedlen);
    wc_hmac_sha256(V, K, 32, V, 32);

    for (int tries = 0; tries < 1000; tries++) {
        wc_hmac_sha256(V, K, 32, V, 32);
        be32_to_limbs(k, V);
        int k_ok = wc_scalar_valid_ct(k);
        BMC_CT_DECLASSIFY(&k_ok, sizeof k_ok);
        if (k_ok) {
            /* R = k*G (Jacobian 12 limbs) - constant time in k */
            point_scalar_mul_gen_ct(R, k);
            int r_fin = ((R[8] | R[9] | R[10] | R[11]) != 0);
            BMC_CT_DECLASSIFY(&r_fin, sizeof r_fin);
            if (r_fin) {
                fe_sqr(z2, R + 8);
                fe_inv(zi2, z2);
                fe_mul(px, R, zi2);
                wc_reduce_n_ct(r, px);
                int r_nz = ((r[0] | r[1] | r[2] | r[3]) != 0);
                BMC_CT_DECLASSIFY(&r_nz, sizeof r_nz);
                if (r_nz) {
                    sc_mul(rd, r, d);
                    sc_add(zrd, z, rd);
                    sc_inv(k, k);
                    sc_mul(sval, zrd, k);
                    int s_nz = ((sval[0] | sval[1] | sval[2] | sval[3]) != 0);
                    BMC_CT_DECLASSIFY(&s_nz, sizeof s_nz);
                    if (s_nz) {
                        /* Branchless low-S normalization: if sval > N_HALF then n - sval */
                        uint64_t tmp[4];
                        uint64_t hi_borrow = wc_sub4(tmp, N_HALF, sval); /* 1 iff sval > N_HALF */
                        (void)wc_sub4(negs, N_LIMBS, sval);
                        wc_sel4(sval, (uint64_t)0 - hi_borrow, negs, sval);
                        secure_zero(tmp, sizeof tmp);

                        /* Verify-after-sign (fail closed): only public signature/pubkey enter */
                        BMC_CT_DECLASSIFY(r, sizeof r);
                        BMC_CT_DECLASSIFY(sval, sizeof sval);
                        BMC_CT_DECLASSIFY(qx, sizeof qx);
                        BMC_CT_DECLASSIFY(qy, sizeof qy);
                        if (ecdsa_verify(z, r, sval, qx, qy) == 1) {
                            memcpy(out_r, r, 32);
                            memcpy(out_s, sval, 32);
                            ok = 1;
                            break;
                        }
                        goto out;
                    }
                }
            }
        }
        /* RFC 6979 step 3.2.h.3: re-key on rejected candidate */
        memcpy(seedbuf, V, 32);
        seedbuf[32] = 0x00;
        wc_hmac_sha256(K, K, 32, seedbuf, 33);
        wc_hmac_sha256(V, K, 32, V, 32);
    }

out:
    if (!ok) {
        memset(out_r, 0, 32);
        memset(out_s, 0, 32);
    }
    secure_zero(V, sizeof V); secure_zero(K, sizeof K);
    secure_zero(h1, sizeof h1); secure_zero(seedbuf, sizeof seedbuf);
    secure_zero(k, sizeof k); secure_zero(d, sizeof d);
    secure_zero(zraw, sizeof zraw); secure_zero(z, sizeof z);
    secure_zero(R, sizeof R); secure_zero(Q, sizeof Q);
    secure_zero(z2, sizeof z2); secure_zero(z3, sizeof z3);
    secure_zero(zi2, sizeof zi2); secure_zero(zi3, sizeof zi3);
    secure_zero(px, sizeof px); secure_zero(qx, sizeof qx); secure_zero(qy, sizeof qy);
    secure_zero(r, sizeof r); secure_zero(rd, sizeof rd);
    secure_zero(zrd, sizeof zrd); secure_zero(sval, sizeof sval); secure_zero(negs, sizeof negs);
    return ok;
}

int wallet_ecdsa_sign(uint64_t out_r[4], uint64_t out_s[4],
                      const unsigned char z_be[32], const unsigned char priv_be[32]) {
    return wallet_ecdsa_sign_ex(out_r, out_s, z_be, priv_be, NULL);
}

/* --- DER + tx assembly helpers --- */

/* Encode an integer limb array as a minimal big-endian, canonical-DER integer
 * (prepend 0x00 if the high bit is set). Returns length written to out (>=1).
 * out must have room for 33 bytes. */
static int der_int(unsigned char* out, const uint64_t v[4]) {
    unsigned char be[32];
    int i, n;
    limbs_to_be32(be, v);
    i = 0;
    while (i < 31 && be[i] == 0) i++;      /* skip leading zeros */
    n = 0;
    if (be[i] & 0x80) out[n++] = 0x00;
    for (; i < 32; i++) out[n++] = be[i];
    return n;
}

/* DER-encode (r,s) into out (max 72 bytes). Returns length. */
/* Phase 2 slice 11 seam (2026-08-24): tests/test_checksig_diff.c needs to
 * MAKE real signatures so its accept cases are real accepts. Exported
 * wrapper; the static implementation is unchanged. */
int der_signature_export(unsigned char* out, const uint64_t r[4], const uint64_t s[4]);
static int der_signature(unsigned char* out, const uint64_t r[4], const uint64_t s[4]) {
    unsigned char rb[33], sb[33];
    int rl = der_int(rb, r), sl = der_int(sb, s);
    int body = 2 + rl + 2 + sl;
    out[0] = 0x30; out[1] = (unsigned char)body;
    out[2] = 0x02; out[3] = (unsigned char)rl; memcpy(out + 4, rb, rl);
    out[4 + rl] = 0x02; out[5 + rl] = (unsigned char)sl; memcpy(out + 6 + rl, sb, sl);
    return 2 + body;
}

/* Little varint writer (tx reconstruction). n < 0xfd in all our test cases but
 * handle the general forms to be safe. Returns bytes used. */
static int put_varint(unsigned char* p, unsigned long n) {
    if (n < 0xfd) { p[0] = (unsigned char)n; return 1; }
    else if (n <= 0xffff) { p[0] = 0xfd; p[1] = n & 0xff; p[2] = (n >> 8) & 0xff; return 3; }
    else if (n <= 0xffffffffUL) { p[0] = 0xfe; for (int i = 0; i < 4; i++) p[1+i] = (n >> (8*i)) & 0xff; return 5; }
    else { p[0] = 0xff; for (int i = 0; i < 8; i++) p[1+i] = (n >> (8*i)) & 0xff; return 9; }
}
static unsigned long get_varint(const unsigned char* p, unsigned long* consumed) {
    unsigned long n = p[0]; *consumed = 1;
    if (n < 0xfd) return n;
    if (n == 0xfd) { *consumed = 3; return (unsigned long)p[1] | ((unsigned long)p[2] << 8); }
    if (n == 0xfe) { *consumed = 5; unsigned long v = 0; for (int i = 0; i < 4; i++) v |= (unsigned long)p[1+i] << (8*i); return v; }
    *consumed = 9; 
    { unsigned long long v = 0; for (int i = 0; i < 8; i++) v |= (unsigned long long)p[1+i] << (8*i); return (unsigned long)v; }
}

/* ============================================================================
 * Wallet-core/RPC surface (address + raw-tx commands), building toward
 * bitcoin-cli parity. Kept in C over the verified asm crypto (wallet_ prefix).
 * ==========================================================================*/

/* base58 alphabet index lookup: returns 0..57 or -1 for an invalid char. */
static int b58_val(char c) {
    const char* A = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    for (int i = 0; i < 58; i++) if (A[i] == c) return i;
    return -1;
}

/* base58check_decode(out, cap, &outlen, str): decode a base58check string to
 * its raw payload bytes (version||hash, e.g. 25 bytes for P2PKH). Verifies the
 * trailing 4-byte double-SHA256 checksum and leading '1' (zero) preservation.
 * Returns 1 on a valid, checksum-correct string (outlen = payload length);
 * 0 on any failure. out must hold at least cap bytes. */
int wallet_base58check_decode(unsigned char* out, long cap, long* outlen, const char* str) {
    long slen = (long)strlen(str);
    if (slen == 0 || slen > 128) return 0;
    /* count leading '1's */
    long zeros = 0;
    while (zeros < slen && str[zeros] == '1') zeros++;
    /* convert remainder base58->big-endian bytes: number = sum(digit_i * 58^i) */
    unsigned char buf[128];
    long blen = 0;                      /* number of significant bytes */
    for (long i = zeros; i < slen; i++) {
        int d = b58_val(str[i]);
        if (d < 0) return 0;
        unsigned carry = (unsigned)d;
        for (long j = 0; j < blen; j++) {
            unsigned t = (unsigned)buf[j] * 58u + carry;
            buf[j] = (unsigned char)(t & 0xff);
            carry = t >> 8;
        }
        while (carry) { buf[blen++] = (unsigned char)(carry & 0xff); carry >>= 8; }
    }
    /* total payload = zeros leading-zero bytes + blen significant bytes */
    long total = zeros + blen;
    if (total < 5 || total > cap) return 0;
    /* assemble payload bytes big-endian: [zeros zeros...][signif reversed] */
    unsigned char* pay = out;           /* caller's buffer is the payload dst */
    for (long i = 0; i < zeros; i++) pay[i] = 0;
    for (long i = 0; i < blen; i++) pay[zeros + i] = buf[blen - 1 - i];
    long paylen = total - 4;            /* payload = all but last 4 checksum bytes */
    /* verify checksum: sha256d(pay, paylen)[0..4] == last 4 bytes */
    unsigned char chk[32];
    sha256d(chk, pay, paylen);
    if (chk[0] != pay[paylen] || chk[1] != pay[paylen+1] ||
        chk[2] != pay[paylen+2] || chk[3] != pay[paylen+3]) return 0;
    *outlen = paylen;
    return 1;
}

/* bech32 externs (verified asm codec) */
extern void bech32_init(void);
extern long long bech32_encode(char* out, const char* hrp, long long hrplen,
                               const unsigned char* data5, long long datalen, long long spec);
extern long long bech32_convert_bits(unsigned char* out, const unsigned char* in,
                                     long long inlen, long long frombits,
                                     long long tobits, long long pad);
extern long long bech32_decode(unsigned char* out5, char* out_hrp,
                               long long hrp_cap, const char* in);
extern long long bech32_verify_checksum(const char* hrp, long long hrplen,
                                        const unsigned char* data5,
                                        long long datalen, long long spec);

/* Encode the bech32 (BIP173) witness-v0 P2WPKH address "bc1" + 20-byte h160.
 * Returns string length or -1. */
long wallet_p2wpkh_address(char* out, long cap, const unsigned char h160[20]) {
    unsigned char d5[40];
    long long n5 = bech32_convert_bits(d5, h160, 20, 8, 5, 1);
    if (n5 < 0) return -1;
    unsigned char data[40];
    long long dl = 0;
    data[dl++] = 0;                     /* witness version v0 */
    for (long long i = 0; i < n5; i++) data[dl++] = d5[i];
    bech32_init();
    long long sl = bech32_encode(out, g_wal_hrp, g_wal_hrplen, data, dl, 0);  /* spec 0 = bech32 */
    return (sl >= 0 && sl < cap) ? (long)sl : -1;
}

/* P2WPKH address with an explicit bech32 HRP (network-parameterized). Use "bc"
 * for mainnet, "bcrt" for regtest (Core regtest rejects mainnet "bc" addresses;
 * it requires the "bcrt" HRP). Needed so the wallet can produce a regtest-valid
 * bech32 address for a real send test. */
long wallet_p2wpkh_address_hrp(char* out, long cap, const unsigned char h160[20],
                               const char* hrp) {
    long long hrplen = (long long)strlen(hrp);
    unsigned char d5[40];
    long long n5 = bech32_convert_bits(d5, h160, 20, 8, 5, 1);
    if (n5 < 0) return -1;
    unsigned char data[40];
    long long dl = 0;
    data[dl++] = 0;                     /* witness version v0 */
    for (long long i = 0; i < n5; i++) data[dl++] = d5[i];
    bech32_init();
    long long sl = bech32_encode(out, hrp, hrplen, data, dl, 0);  /* spec 0 = bech32 */
    return (sl >= 0 && sl < cap) ? (long)sl : -1;
}

/* Encode the bech32 (BIP141) P2WSH address "bc1q" + 32-byte script hash.
 * SegWit v0 like P2WPKH, just a 32-byte program instead of 20. */
long wallet_p2wsh_address(char* out, long cap, const unsigned char h256[32]) {
    unsigned char d5[64];
    long long n5 = bech32_convert_bits(d5, h256, 32, 8, 5, 1);
    if (n5 < 0) return -1;
    unsigned char data[64];
    long long dl = 0;
    data[dl++] = 0;                     /* witness version v0 */
    for (long long i = 0; i < n5; i++) data[dl++] = d5[i];
    bech32_init();
    long long sl = bech32_encode(out, g_wal_hrp, g_wal_hrplen, data, dl, 0);  /* spec 0 = bech32 */
    return (sl >= 0 && sl < cap) ? (long)sl : -1;
}

/* Encode the bech32m (BIP350) P2PKH-style ... unused here; keep P2WPKH only. */

/* Encode the bech32m (BIP350) witness-v1 P2TR address "bc1p" + 32-byte xonly key.
 * BIP341/350: hrp "bc", bech32m (spec=1), witness version 1, 32-byte program.
 * Returns string length or -1. */
long wallet_p2tr_address(char* out, long cap, const unsigned char xonly[32]) {
    unsigned char d5[64];
    long long n5 = bech32_convert_bits(d5, xonly, 32, 8, 5, 1);
    if (n5 < 0) return -1;
    unsigned char data[64];
    long long dl = 0;
    data[dl++] = 1;                     /* witness version v1 (taproot) */
    for (long long i = 0; i < n5; i++) data[dl++] = d5[i];
    bech32_init();
    long long sl = bech32_encode(out, g_wal_hrp, g_wal_hrplen, data, dl, 1);  /* spec 1 = bech32m */
    return (sl >= 0 && sl < cap) ? (long)sl : -1;
}

/* Build the 22-byte P2WPKH scriptPubKey: OP_0 PUSH20 <h160>. */
int wallet_p2wpkh_script_pubkey(unsigned char out[22], const unsigned char h160[20]) {
    out[0] = 0x00; out[1] = 0x14;
    memcpy(out + 2, h160, 20);
    return 22;
}

static unsigned wallet_bip44_coin(void) {
    return (g_wal_hrp && strcmp(g_wal_hrp, "bc") != 0) ? 1u : 0u;
}

/* Derive the standard BIP84 native-segwit m/84'/<coin>'/0'/0/<index> receive keypath
 * from a seed and render its P2WPKH bech32 address. Returns string length or -1. */
long wallet_derive_p2wpkh_address(char* out, long cap, const unsigned char seed[64],
                                  unsigned index) {
    unsigned indexes[5] = {0x80000000u | 84u, 0x80000000u | wallet_bip44_coin(),
                           0x80000000u, 0u, index};
    unsigned char k[32], c[32], pub[33], h[20];
    if (bip32_derive_path(k, c, seed, 64, indexes, 5) != 1) return -1;
    scalar_to_pubkey(pub, k);
    hash160(h, pub, 33);
    return wallet_p2wpkh_address(out, cap, h);
}

/* Derive the standard BIP84 change-keypath m/84'/<coin>'/0'/1/<index> P2WPKH address. */
long wallet_derive_p2wpkh_change(char* out, long cap, const unsigned char seed[64],
                                 unsigned index) {
    unsigned indexes[5] = {0x80000000u | 84u, 0x80000000u | wallet_bip44_coin(),
                           0x80000000u, 1u, index};
    unsigned char k[32], c[32], pub[33], h[20];
    if (bip32_derive_path(k, c, seed, 64, indexes, 5) != 1) return -1;
    scalar_to_pubkey(pub, k);
    hash160(h, pub, 33);
    return wallet_p2wpkh_address(out, cap, h);
}

/* Reported address type from wallet_validate_address. */
enum wal_addr_type { WAL_ADDR_INVALID = 0, WAL_ADDR_P2PKH, WAL_ADDR_P2WPKH,
                     WAL_ADDR_P2SH, WAL_ADDR_P2WSH, WAL_ADDR_P2TR, WAL_ADDR_UNKNOWN,
                     /* WAL-9 (audit 2026-09-03): a checksum-valid bech32m address for
                      * witness version 2..16. Core's IsValidDestination accepts these
                      * (WitnessUnknown) -- validateaddress reports isvalid:true with the
                      * version and program, and sendtoaddress PAYS them. This node
                      * answered isvalid:false, which is a definite wrong answer about a
                      * well-formed address, not a missing feature.
                      *
                      * Reachable ONLY through wallet_validate_address_ex. The old
                      * entry point still reports these INVALID, deliberately: it hands
                      * back a fixed 32-byte program buffer and a v2..16 program is
                      * 2..40 bytes (BIP141), so a caller that did not ask for the
                      * length cannot be handed one safely. */
                     WAL_ADDR_WITNESS_UNKNOWN };

/* Parse + validate an address string. Fills:
 *   *type_   - WAL_ADDR_P2PKH / WAL_ADDR_P2WPKH / WAL_ADDR_P2SH / WAL_ADDR_P2WSH
 *              / WAL_ADDR_P2TR / WAL_ADDR_UNKNOWN (valid but unclassified)
 *              / WAL_ADDR_INVALID (bad).
 *   version[1] - base58 version byte (P2PKH address->1) for base58 types.
 *   h160[20]   - the 20-byte hash (P2PKH h160 / P2WPKH h160 / P2SH redeem-hash).
 *   prog32[32] - (may be NULL) the 32-byte program/commitment for P2TR (and
 *                P2WSH script-hash) / key for P2TR. For P2TR this is the
 *                x-only output key (BIP341).
 * Returns 1 if the string is a CHECKSUM-VALID address (any recognized type), 0 if not. */
int wallet_validate_address_ex(const char* str, int* type_, unsigned char* version,
                               unsigned char h160[20], unsigned char* prog,
                               unsigned long progcap, unsigned long* proglen,
                               int* witver) {
    if (proglen) *proglen = 0;
    if (witver)  *witver  = -1;
    long plen;
    unsigned char pay[128];
    /* try base58check first */
    if (wallet_base58check_decode(pay, (long)sizeof pay, &plen, str)) {
        version[0] = pay[0];
        if (plen == 21) {                       /* version + 20 hash */
            memcpy(h160, pay + 1, 20);
            *type_ = (pay[0] == g_wal_p2pkh_ver) ? WAL_ADDR_P2PKH
                   : (pay[0] == g_wal_p2sh_ver)  ? WAL_ADDR_P2SH : WAL_ADDR_UNKNOWN;
            return 1;
        }
        *type_ = WAL_ADDR_UNKNOWN;
        return 1;                               /* checksum ok, odd payload size */
    }
    /* try bech32 (P2WPKH/P2WSH bech32; P2TR bech32m) -- bech32_decode gives
     * data5 WITHOUT verifying the checksum; accept only if it verifies. */
    bech32_init();
    unsigned char d5[256];
    char hrp[32];
    long long n5 = bech32_decode(d5, hrp, (long long)sizeof hrp, str);
    if (n5 >= 0) {
        /* normalize HRP to lowercase for the checksum + "bc" match */
        for (char* p = hrp; *p; p++) if (*p >= 'A' && *p <= 'Z') *p = (char)(*p + 32);
        long long hrplen = (long long)strlen(hrp);
        /* witness v0 uses bech32 (spec 0); witness v1 (taproot) uses bech32m (spec 1). */
        if (hrplen == g_wal_hrplen && !strcmp(hrp, g_wal_hrp) && n5 >= 8) {
            if (bech32_verify_checksum(hrp, hrplen, d5, n5, 1) == 1 && d5[0] == 1) {
                /* P2TR: witness version 1, 32-byte program, bech32m. */
                unsigned char bytes[64];
                long long bl = bech32_convert_bits(bytes, d5 + 1, n5 - 7, 5, 8, 0);
                if (bl == 32) {
                    /* CRIT-08: set *proglen = 32 so wallet_validate_address copies prog32. */
                    if (prog && progcap >= 32) memcpy(prog, bytes, 32);
                    if (proglen) *proglen = 32;
                    *type_ = WAL_ADDR_P2TR;
                    return 1;
                }
            }
            if (bech32_verify_checksum(hrp, hrplen, d5, n5, 0) == 1 && d5[0] == 0) {
                /* witness v0: the LAST SIX groups are the checksum, and the rest
                 * is the 5-bit program: 32 groups -> P2WPKH (20 byte), 52 -> P2WSH. */
                unsigned char bytes[64];
                long long bl = bech32_convert_bits(bytes, d5 + 1, n5 - 7, 5, 8, 0);
                if (bl == 20) {                         /* P2WPKH */
                    memcpy(h160, bytes, 20);
                    *type_ = WAL_ADDR_P2WPKH;
                    return 1;
                }
                if (bl == 32) {                         /* P2WSH */
                    /* CRIT-08: set *proglen = 32 so wallet_validate_address copies prog32. */
                    if (prog && progcap >= 32) memcpy(prog, bytes, 32);
                    if (proglen) *proglen = 32;
                    *type_ = WAL_ADDR_P2WSH;
                    return 1;
                }
            }
            /* WAL-9: witness versions 2..16, bech32m. d5[0] is the version
             * as a 5-bit group; BIP350 requires bech32m (spec 1) for every
             * version but 0, and BIP141 bounds the program at 2..40 bytes. */
            if (d5[0] >= 2 && d5[0] <= 16 &&
                bech32_verify_checksum(hrp, hrplen, d5, n5, 1) == 1) {
                unsigned char bytes[64];
                long long bl = bech32_convert_bits(bytes, d5 + 1, n5 - 7, 5, 8, 0);
                if (bl >= 2 && bl <= 40) {
                    if (witver) *witver = (int)d5[0];
                    if (prog && progcap >= (unsigned long)bl) {
                        memcpy(prog, bytes, (size_t)bl);
                        if (proglen) *proglen = (unsigned long)bl;
                    } else if (proglen) {
                        *proglen = (unsigned long)bl;   /* report the size even if it did not fit */
                    }
                    *type_ = WAL_ADDR_WITNESS_UNKNOWN;
                    return 1;
                }
            }
        }
    }
    *type_ = WAL_ADDR_INVALID;
    return 0;
}

/* The pre-WAL-9 entry point, unchanged for every caller that uses it: a
 * 32-byte program buffer and no length. Witness v2..16 is reported INVALID
 * here exactly as it was, because those programs are 2..40 bytes and this
 * signature cannot describe one. Callers that want them (validateaddress,
 * getaddressinfo, and the address->scriptPubKey builder) go through
 * wallet_validate_address_ex. */
int wallet_validate_address(const char* str, int* type_, unsigned char* version,
                            unsigned char h160[20], unsigned char prog32[32]) {
    unsigned char prog[40];
    unsigned long plen = 0;
    int wv = -1;
    int ok = wallet_validate_address_ex(str, type_, version, h160, prog,
                                        sizeof prog, &plen, &wv);
    if (ok && *type_ == WAL_ADDR_WITNESS_UNKNOWN){ *type_ = WAL_ADDR_INVALID; return 0; }
    if (ok && prog32 && plen && plen <= 32) memcpy(prog32, prog, plen);
    return ok;
}

/* ---- UTXO-query surface: gettxout / listunspent -------------------------- */

/* Render the ADDRESS for a scriptPubKey if it is a recognized P2PKH (25-byte
 * OP_DUP HASH160 PUSH20 h160 EQUALVERIFY CHECKSIG) or P2WPKH (22-byte
 * OP_0 PUSH20 h160) script. Fills out (>= 96 bytes) and returns the address
 * type (WAL_ADDR_P2PKH / WAL_ADDR_P2WPKH / WAL_ADDR_INVALID=0). */
int wallet_script_to_address(char* out, long cap, const unsigned char* script, long slen) {
    if (slen == 25 && script[0] == 0x76 && script[1] == 0xa9 && script[2] == 0x14 &&
        script[23] == 0x88 && script[24] == 0xac) {
        /* P2PKH: version 0x00 || h160 */
        unsigned char payload[21];
        payload[0] = g_wal_p2pkh_ver;
        memcpy(payload + 1, script + 3, 20);
        base58check_encode(out, payload, 21);
        return WAL_ADDR_P2PKH;
    }
    if (slen == 22 && script[0] == 0x00 && script[1] == 0x14) {
        /* P2WPKH */
        if (wallet_p2wpkh_address(out, cap, script + 2) < 0) return WAL_ADDR_INVALID;
        return WAL_ADDR_P2WPKH;
    }
    if (slen == 23 && script[0] == 0xa9 && script[1] == 0x14 && script[22] == 0x87) {
        /* P2SH: OP_HASH160 PUSH20 <h160> OP_EQUAL -- version 0x05 || h160 */
        unsigned char payload[21];
        payload[0] = g_wal_p2sh_ver;
        memcpy(payload + 1, script + 2, 20);
        base58check_encode(out, payload, 21);
        return WAL_ADDR_P2SH;
    }
    if (slen == 34 && script[0] == 0x00 && script[1] == 0x20) {
        /* P2WSH: OP_0 PUSH32 <script hash> -- distinguished from P2TR (OP_1
         * PUSH32) by the leading opcode, not just the length. */
        if (wallet_p2wsh_address(out, cap, script + 2) < 0) return WAL_ADDR_INVALID;
        return WAL_ADDR_P2WSH;
    }
    if (slen == 34 && script[0] == 0x51 && script[1] == 0x20) {
        /* P2TR: OP_1 PUSH32 <xonly output key> (BIP341), bech32m */
        if (wallet_p2tr_address(out, cap, script + 2) < 0) return WAL_ADDR_INVALID;
        return WAL_ADDR_P2TR;
    }
    return WAL_ADDR_INVALID;
}

/* extern in-memory UTXO set primitives */
extern void utxo_init(void* u, unsigned long slots, void* blob, unsigned long cap);
extern long utxo_get(void* u, const unsigned char txid[32], unsigned long index,
                     unsigned long long* value, unsigned long* height,
                     unsigned long* is_coinbase, const unsigned char** script, unsigned long* slen);
extern long utxo_put(void* u, const unsigned char txid[32], unsigned long index,
                     unsigned long long value, unsigned long height,
                     unsigned long is_coinbase, const unsigned char* script, unsigned long slen);
extern long utxo_del(void* u, const unsigned char txid[32], unsigned long index);

/* gettxout: query the outpoint (txid, index) in the UTXO store. On a hit fills
 * value / script (points into the store) / slen, and (if addr != NULL and the
 * script classifies) the address string. Returns 1 on a live unspent outpoint,
 * 0 if absent/spent (like Core's gettxout null), -1 on error. */
int wallet_gettxout(void* u, const unsigned char txid[32], unsigned long index,
                    unsigned long long* value, const unsigned char** script, unsigned long* slen,
                    char* addr, long addr_cap) {
    unsigned long long v; const unsigned char* s; unsigned long sl, h_unused, cb_unused;
    long r = utxo_get(u, txid, index, &v, &h_unused, &cb_unused, &s, &sl);
    if (r != 1) return 0;
    if (value) *value = v;
    if (script) *script = s;
    if (slen)   *slen   = sl;
    if (addr) {
        int t = wallet_script_to_address(addr, addr_cap, s, (long)sl);
        if (t == WAL_ADDR_INVALID) addr[0] = 0;   /* unspendable/other script */
    }
    return 1;
}

/* One listunspent entry renderer: given an outpoint + resolved value + its
 * scriptPubKey, render a single line like Core's listunspent:
 *   <txid> <vout> <amount_sat> <scriptPubKey_hex> <address>
 * The caller enumerates the wallet's owned UTXOs (the wallet tracks its own
 * outputs; the in-memory store is an outpoint hash-map with no all-scan).
 * Returns bytes written to out (not incl. NUL). */
long wallet_listunspent_entry(char* out, long cap,
                              const unsigned char txid[32], unsigned long index,
                              unsigned long long value,
                              const unsigned char* script, unsigned long slen) {
    char addr[96];
    int t = (script && slen) ? wallet_script_to_address(addr, 96, script, (long)slen) : WAL_ADDR_INVALID;
    if (t == WAL_ADDR_INVALID) addr[0] = 0;
    long n = 0;
    for (int i = 0; i < 32; i++) n += snprintf(out + n, (size_t)(cap - n), "%02x", txid[i]);
    n += snprintf(out + n, (size_t)(cap - n), " %lu %llu ", index, value);
    for (unsigned long i = 0; i < slen && n < cap - 3; i++) n += snprintf(out + n, (size_t)(cap - n), "%02x", script[i]);
    n += snprintf(out + n, (size_t)(cap - n), " %s", addr);
    return n;
}

/* ---- decoderawtransaction ------------------------------------------------ */

/* Decode a raw serialized tx into a human-readable dump (bitcoin-cli
 * decoderawtransaction parity): version, every input (prev txid, prev vout,
 * scriptSig hex, sequence) with the input's address when the scriptSig is a
 * P2PKH spend, every output (value, scriptPubKey hex + address), and locktime.
 * Returns bytes written to out (not incl. NUL), or -1 if the tx is malformed.
 * The witness flag is left 0 for a plain legacy decode (segwit handled by
 * tx_parse in the wider validator; here we decode the legacy transaction
 * layout). */
static int wc_get_varint_b(const unsigned char* tx, unsigned long txlen,
                           unsigned long* pos, unsigned long* out) {
    unsigned long p = *pos;
    if (p >= txlen) return 0;
    unsigned char b = tx[p];
    if (b < 0xfd) { *out = b; *pos = p + 1; return 1; }
    if (b == 0xfd) {
        if (p + 3 > txlen) return 0;
        *out = (unsigned long)tx[p+1] | ((unsigned long)tx[p+2] << 8);
        *pos = p + 3; return 1;
    }
    if (b == 0xfe) {
        if (p + 5 > txlen) return 0;
        *out = (unsigned long)tx[p+1] | ((unsigned long)tx[p+2] << 8)
             | ((unsigned long)tx[p+3] << 16) | ((unsigned long)tx[p+4] << 24);
        *pos = p + 5; return 1;
    }
    if (p + 9 > txlen) return 0;
    unsigned long long v = 0;
    for (int i = 0; i < 8; i++) v |= ((unsigned long long)tx[p+1+i]) << (8*i);
    if (v > (unsigned long long)txlen) return 0;
    *out = (unsigned long)v;
    *pos = p + 9;
    return 1;
}

#define WDEC_APP(...) do { \
    if (cap > 0 && n < cap - 1) { \
        int _w = snprintf(out + n, (size_t)(cap - n), __VA_ARGS__); \
        if (_w < 0) n = cap - 1; \
        else if ((long)_w >= cap - n) n = cap - 1; \
        else n += (long)_w; \
    } \
} while (0)

long wallet_decoderawtx(char* out, long cap, const unsigned char* tx, unsigned long txlen) {
    unsigned long p = 0;
    long n = 0;
    if (!out || cap <= 0 || !tx || txlen < 10) return -1;
    out[0] = 0;
    unsigned long v = (unsigned long)tx[0] | ((unsigned long)tx[1] << 8)
                    | ((unsigned long)tx[2] << 16) | ((unsigned long)tx[3] << 24);
    WDEC_APP("version: %lu\n", v);
    p = 4;
    int is_segwit = 0;
    if (p + 2 <= txlen && tx[p] == 0x00 && tx[p+1] == 0x01) {
        is_segwit = 1;
        p += 2;
    }
    unsigned long n_in = 0;
    if (!wc_get_varint_b(tx, txlen, &p, &n_in)) return -1;
    WDEC_APP("num_inputs: %lu\n", n_in);
    for (unsigned long i = 0; i < n_in; i++) {
        if (p + 36 > txlen) return -1;
        WDEC_APP("  in[%lu]: prev_txid ", i);
        for (int j = 31; j >= 0; j--) WDEC_APP("%02x", tx[p + j]);
        unsigned long pv = (unsigned long)tx[p+32] | ((unsigned long)tx[p+33] << 8)
                         | ((unsigned long)tx[p+34] << 16) | ((unsigned long)tx[p+35] << 24);
        WDEC_APP(" prev_vout %lu\n", pv);
        p += 36;
        unsigned long sl = 0;
        if (!wc_get_varint_b(tx, txlen, &p, &sl) || sl > txlen - p) return -1;
        WDEC_APP("       scriptSig[%lu]: ", sl);
        for (unsigned long j = 0; j < sl; j++) WDEC_APP("%02x", tx[p + j]);
        WDEC_APP("\n");
        p += sl;
        if (p + 4 > txlen) return -1;
        unsigned long seq = (unsigned long)tx[p] | ((unsigned long)tx[p+1] << 8)
                          | ((unsigned long)tx[p+2] << 16) | ((unsigned long)tx[p+3] << 24);
        p += 4;
        WDEC_APP("       sequence: %lu\n", seq);
    }
    unsigned long n_out = 0;
    if (!wc_get_varint_b(tx, txlen, &p, &n_out)) return -1;
    WDEC_APP("num_outputs: %lu\n", n_out);
    for (unsigned long i = 0; i < n_out; i++) {
        if (p + 8 > txlen) return -1;
        unsigned long long val = 0;
        for (int j = 0; j < 8; j++) val |= (unsigned long long)tx[p + j] << (8 * j);
        p += 8;
        unsigned long sl = 0;
        if (!wc_get_varint_b(tx, txlen, &p, &sl) || sl > txlen - p) return -1;
        char addr[96]; addr[0] = 0;
        wallet_script_to_address(addr, 96, tx + p, (long)sl);
        WDEC_APP("  out[%lu]: value %llu\n", i, val);
        WDEC_APP("       scriptPubKey[%lu]: ", sl);
        for (unsigned long j = 0; j < sl; j++) WDEC_APP("%02x", tx[p + j]);
        if (addr[0]) WDEC_APP(" (address %s)\n", addr);
        else         WDEC_APP("\n");
        p += sl;
    }
    if (is_segwit) {
        for (unsigned long i = 0; i < n_in; i++) {
            unsigned long wc = 0;
            if (!wc_get_varint_b(tx, txlen, &p, &wc)) return -1;
            WDEC_APP("  witness[%lu]: %lu item(s)\n", i, wc);
            for (unsigned long j = 0; j < wc; j++) {
                unsigned long wl = 0;
                if (!wc_get_varint_b(tx, txlen, &p, &wl) || wl > txlen - p) return -1;
                WDEC_APP("       item[%lu][%lu]: ", j, wl);
                for (unsigned long k = 0; k < wl; k++) WDEC_APP("%02x", tx[p + k]);
                WDEC_APP("\n");
                p += wl;
            }
        }
    }
    if (p + 4 > txlen) return -1;
    unsigned long lock = (unsigned long)tx[p] | ((unsigned long)tx[p+1] << 8)
                       | ((unsigned long)tx[p+2] << 16) | ((unsigned long)tx[p+3] << 24);
    WDEC_APP("locktime: %lu\n", lock);
    return n;
}
#undef WDEC_APP


/* Sign a P2PKH tx: replace the scriptSig of input `input_index` with
 *   <push> <DER sig> 0x01 <push> <33-byte pubkey>
 * and write the complete re-serialized tx to `out_tx` (caller sizes: cap).
 * Returns length, or -1 on error.
 */
long wallet_sign_tx(unsigned char* out_tx, long cap,
                    const unsigned char* tx, unsigned long txlen,
                    long input_index, const unsigned char priv_be[32]) {
    long pos = 0, i;
    unsigned long ncons, c;
    unsigned char* tmp0 = malloc(txlen * 2 + 512);
    unsigned char* tmp  = tmp0;
    if (!tmp0) return -1;

    /* ---- sign: z = sighash_all(prevout script) ---- */
    unsigned char script[25], z[32];
    uint64_t r[4], s[4];
    wallet_p2pkh_script(script, priv_be);
    if (!wallet_sighash(z, tx, txlen, (unsigned long)input_index, script, 25)) { free(tmp0); return -1; }
    if (wallet_ecdsa_sign(r, s, z, priv_be) != 1) { free(tmp0); return -1; }

    /* DER sig + sighash type byte -> scriptSig body */
    unsigned char der[80], sbody[96];
    int dl = der_signature(der, r, s);
    memcpy(sbody, der, dl); sbody[dl] = 0x01;      /* SIGHASH_ALL */
    int sb_len = dl + 1;

    /* full replacement scriptSig:
     *   <push sb_len> <body> <push 33> <pubkey>   (single-byte pushes; sb_len<=75) */
    unsigned char newsig[160];
    int nsl = 0;
    newsig[nsl++] = (unsigned char)sb_len;
    memcpy(newsig + nsl, sbody, sb_len); nsl += sb_len;
    newsig[nsl++] = 0x21;
    scalar_to_pubkey(newsig + nsl, priv_be); nsl += 33;

    /* ---- reconstruct tx ----
     * version(4) | vin count | inputs | vout count | outputs | locktime(4) */
    pos = 0;
    memcpy(tmp + pos, tx, 4); pos += 4;                                   /* version */
    ncons = get_varint(tx + pos, &c); memcpy(tmp + pos, tx + pos, c); pos += (long)c; /* vin count */
    {
        unsigned long pos_in = 4 + c;
        for (i = 0; i < (long)ncons; i++) {
            unsigned long cc, slen;
            if (pos_in + 36 > txlen) { free(tmp0); return -1; }
            memcpy(tmp + pos, tx + pos_in, 36); pos += 36; pos_in += 36;   /* prev txid + vout */
            slen = get_varint(tx + pos_in, &cc);
            if (pos_in + cc + slen + 4 > txlen) { free(tmp0); return -1; }
            if (i == input_index) {
                /* write new scriptSig varint + bytes */
                unsigned char lenbf[9]; int ll = put_varint(lenbf, (unsigned long)nsl);
                memcpy(tmp + pos, lenbf, ll); pos += ll;
                memcpy(tmp + pos, newsig, nsl); pos += nsl;
            } else {
                memcpy(tmp + pos, tx + pos_in, cc); pos += (long)cc;       /* sig len varint */
                memcpy(tmp + pos, tx + pos_in + cc, slen); pos += (long)slen; /* sig */
            }
            pos_in += cc + slen;
            memcpy(tmp + pos, tx + pos_in, 4); pos += 4; pos_in += 4;      /* sequence */
        }
        /* vout count + outputs + locktime: copy verbatim */
        if (pos_in >= txlen) { free(tmp0); return -1; }
        memcpy(tmp + pos, tx + pos_in, txlen - pos_in);
        pos += (long)(txlen - pos_in);
    }

    if (pos > cap) { free(tmp0); return -1; }
    memcpy(out_tx, tmp, (size_t)pos);
    free(tmp0);
    return pos;
}

/* ---- public "send" layer: createrawtx + sign-all-inputs ---- */

/* Public P2PKH prevout-script builder for a given compressed private key
 * (25-byte script): OP_DUP HASH160 PUSH20 <h160> EQUALVERIFY CHECKSIG. */
void wallet_make_p2pkh_script(unsigned char script[25], const unsigned char priv_be[32]) {
    wallet_p2pkh_script(script, priv_be);
}

/* Encode a P2PKH output script for a RAW destination pubkey hash:
 *   OP_DUP 0x76 OP_HASH160 0xa9 PUSH20 <h20> OP_EQUALVERIFY 0x88 OP_CHECKSIG 0xac
 * Returns 25 (the script length). */
int wallet_p2pkh_output_script(unsigned char out[25], const unsigned char h160[20]) {
    out[0] = 0x76; out[1] = 0xa9; out[2] = 0x14;
    memcpy(out + 3, h160, 20);
    out[23] = 0x88; out[24] = 0xac;
    return 25;
}

/* HASH160(pubkey) of a compressed private key (the P2PKH address hash). */
void wallet_key_h160(unsigned char h[20], const unsigned char priv_be[32]) {
    unsigned char pub[33];
    scalar_to_pubkey(pub, priv_be);
    hash160(h, pub, 33);
}

/* Sum a wallet's unspent prevout values (satoshis). The caller supplies the
 * wallet's UTXO set (the resolution of "which outputs are ours" lives in the
 * caller that owns the UTXO store). Returns the total. */
unsigned long long wallet_get_balance(const unsigned long long* tval, unsigned long n) {
    unsigned long long sum = 0;
    for (unsigned long i = 0; i < n; i++) sum += tval[i];
    return sum;
}

/* Build an UNSIGNED P2PKH transaction that spends `n` inputs, paying `amount`
 * to a destination P2PKH script (`to_script`, 25 bytes = wallet_p2pkh_output_script)
 * and returning change (sum(inputs) - amount - fee) to our own change script.
 *
 * Inputs  : toutid[i][32] == prevout txid, tidx[i] == prevout index,
 *           tval[i]       == prevout value (for the fee/change math)
 * Caller  : passes explicit prevout values; the wallet resolves them from its
 *           UTXO set (that resolution lives in the CLI, which owns the store).
 *          Each input's scriptSig is left EMPTY (to be filled by
 *          wallet_sign_all_inputs).
 *
 * Returns the unsigned tx length, or -1 on error (fee>0 required, and change
 * must be >= 0; coinbase-like zero outputs are allowed but discouraged).
 */
long wallet_createrawtx(unsigned char* out_tx, long cap,
                        const unsigned char toutid[][32], const unsigned long* tidx,
                        const unsigned long long* tval, unsigned long n,
                        const unsigned char to_script[25], unsigned long long amount,
                        const unsigned char change_script[25],
                        unsigned long long fee, unsigned long locktime) {
    unsigned long long total_in = 0;
    for (unsigned long i = 0; i < n; i++) {
        if (tval[i] > 2100000000000000ULL - total_in) return -1;
        total_in += tval[i];
    }
    if (fee == 0 || fee > 10000000ULL /* 0.1 BTC sanity cap */) return -1;
    if (amount > total_in || fee > total_in - amount) return -1; /* overflow-free */
    unsigned long long change = total_in - amount - fee;

    unsigned char* t = out_tx;
    long pos = 0;
    /* nVersion. WAL-18 (audit 2026-09-03): this wrote LOCKTIME into the
     * version field -- under a comment that said "version" -- so an ordinary
     * `wallet_cli send` (locktime 0) produced a VERSION-0 transaction. Core's
     * IsStandardTx rejects nVersion < 1 ("version"), so it would never relay
     * through a Core peer. Version 2 to match the RPC builder
     * (wf_build_unsigned), which is what every other path here produces.
     * The real locktime is written at the END of the transaction, below. */
    t[pos++] = 2; t[pos++] = 0; t[pos++] = 0; t[pos++] = 0;
    /* vin count */
    pos += put_varint(t + pos, n);
    for (unsigned long i = 0; i < n && pos + 41 < cap; i++) {
        memcpy(t + pos, toutid[i], 32); pos += 32;           /* prev txid */
        t[pos++] = (unsigned char)(tidx[i] & 0xff);          /* prev index LE */
        t[pos++] = (unsigned char)((tidx[i] >> 8) & 0xff);
        t[pos++] = (unsigned char)((tidx[i] >> 16) & 0xff);
        t[pos++] = (unsigned char)((tidx[i] >> 24) & 0xff);
        t[pos++] = 0;                                        /* scriptSig len = 0 */
        t[pos++] = 0xff; t[pos++] = 0xff; t[pos++] = 0xff; t[pos++] = 0xff; /* seq */
    }
    if (n && pos + 1 >= cap) return -1;
    /* vout count */
    pos += put_varint(t + pos, (change > 0) ? 2 : 1);
    /* output 0: destination */
    {
        for (int j = 0; j < 8; j++) t[pos++] = (unsigned char)((amount >> (8*j)) & 0xff);
        pos += put_varint(t + pos, 25);
        memcpy(t + pos, to_script, 25); pos += 25;
    }
    /* output 1: change (if any) */
    if (change > 0) {
        for (int j = 0; j < 8; j++) t[pos++] = (unsigned char)((change >> (8*j)) & 0xff);
        pos += put_varint(t + pos, 25);
        memcpy(t + pos, change_script, 25); pos += 25;
    }
    /* locktime */
    t[pos++] = (unsigned char)(locktime & 0xff);
    t[pos++] = (unsigned char)((locktime >> 8) & 0xff);
    t[pos++] = (unsigned char)((locktime >> 16) & 0xff);
    t[pos++] = (unsigned char)((locktime >> 24) & 0xff);
    if (pos > cap) return -1;
    return pos;
}

/* Sign EVERY input of an unsigned P2PKH tx in place, replacing each scriptSig
 * with <push><DER sig><sighash-all><push><pubkey>. All inputs are signed with
 * `priv_be` (same key owns all our inputs). Each input's SIGHASH_ALL digest is
 * built against the pure-unsigned tx (all other scriptSigs empty) with that
 * input's prevout script -- the standard legacy multi-input signing procedure.
 *
 * `prevout_script[i]` must be each input's 25-byte P2PKH script.
 *
 * Returns the final signed tx length, or -1 on error.
 */
long wallet_sign_all_inputs(unsigned char* tx, long txlen, long cap,
                            const unsigned char priv_be[32],
                            const unsigned char prevout_script[][25], unsigned long n) {
    /* parse the unsigned tx: version, vin count, per-input outpoint, then out */
    unsigned long pos = 4;
    unsigned long n_in = get_varint(tx + pos, &pos);
    if (n_in != n) return -1;
    /* We must rebuild the tx once per input. Sign every input against the
     * pure-unsigned form (all scriptSigs empty), stashing each resulting
     * scriptSig, then assemble the final signed tx.
     */
    size_t stx_cap = (size_t)txlen + (size_t)n * 160u + 256u;
    if (stx_cap < 4096u) stx_cap = 4096u;
    unsigned char* signedtx = malloc(stx_cap);
    long* sizes = malloc(sizeof(long) * (n + 1));
    unsigned char** bodies = malloc(sizeof(unsigned char*) * (n + 1));
    if (!signedtx || !sizes || !bodies) {
        free(signedtx); free(sizes); free(bodies); return -1;
    }
    /* First pass: produce and stash all scriptSigs (from the unsigned tx). */
    for (unsigned long i = 0; i < n; i++) {
        unsigned char* body = malloc(200);
        if (!body) { for (unsigned long j = 0; j < i; j++) free(bodies[j]); free(signedtx); free(sizes); free(bodies); return -1; }
        bodies[i] = body;
        /* z = sighash_all(unsigned tx, input i, prevout_script i) */
        unsigned char z[32];
        if (!wallet_sighash(z, tx, (unsigned long)txlen, i, prevout_script[i], 25)) {
            free(body); for (unsigned long j = 0; j < i; j++) free(bodies[j]); free(signedtx); free(sizes); free(bodies); return -1;
        }
        uint64_t r[4], sval[4];
        if (wallet_ecdsa_sign(r, sval, z, priv_be) != 1) {
            free(body); for (unsigned long j = 0; j < i; j++) free(bodies[j]); free(signedtx); free(sizes); free(bodies); return -1;
        }
        int dl = der_signature(body, r, sval);
        /* body = <push dl+1> <DER><0x01> <push 33> <pubkey 33> */
        unsigned char tmp[200];
        int tl = 0;
        tmp[tl++] = (unsigned char)(dl + 1);
        memcpy(tmp + tl, body, dl); tl += dl;
        tmp[tl++] = 0x01;                          /* SIGHASH_ALL */
        tmp[tl++] = 0x21;
        scalar_to_pubkey(tmp + tl, priv_be); tl += 33;
        memcpy(body, tmp, tl);
        sizes[i] = tl;
    }

    /* Second pass: assemble the final tx. Copy input forward from the unsigned
     * tx; when reaching input i, write sizes[i] as the scriptSig len and the
     * body instead of the empty slot. */
    {
        unsigned long rp = 4;
        memcpy(signedtx, tx, 4); long slen = 4;   /* version */
        unsigned long cc;
        unsigned long vi = get_varint(tx + rp, &cc);
        rp += cc;                                  /* advance past vin-count varint */
        slen += put_varint(signedtx + slen, vi);  /* vin count */
        for (unsigned long i = 0; i < n; i++) {
            memcpy(signedtx + slen, tx + rp, 36); slen += 36; rp += 36; /* outpoint */
            unsigned long sl = get_varint(tx + rp, &cc); rp += cc;     /* sig len varint */
            /* write our sig length + body */
            slen += put_varint(signedtx + slen, (unsigned long)sizes[i]);
            memcpy(signedtx + slen, bodies[i], sizes[i]); slen += sizes[i];
            rp += sl;                              /* skip original sig (empty) */
            memcpy(signedtx + slen, tx + rp, 4); slen += 4; rp += 4;  /* seq */
        }
        /* outputs + locktime verbatim (up to the unsigned tx's true length) */
        memcpy(signedtx + slen, tx + rp, (unsigned long)txlen - rp);
        slen += (long)((unsigned long)txlen - rp);
        for (unsigned long j = 0; j < n; j++) free(bodies[j]);
        free(sizes); free(bodies);
        if (slen > cap) { free(signedtx); return -1; }
        memcpy(tx, signedtx, (size_t)slen);
        free(signedtx);
        return slen;
    }
}

/* One-call "send": build an unsigned P2PKH tx spending `n` of our UTXOs to a
 * destination and back to our change address (fee = total_in - amount), then
 * sign every input. `cap` bounds both the intermediate unsigned tx and the
 * final signed tx. Returns the signed tx length, or -1.
 *
 *   toutid[][32]/tidx[]/tval[]  -- the prevouts to spend (resolved by caller
 *                                  from its UTXO store).
 *   to_h160[20]                 -- destination P2PKH address hash.
 *   amount / fee                -- recipient amount and (exact) fee in sat.
 *   priv_be[32]                 -- the spending key (owns every prevout script
 *                                  = standard P2PKH pubkey-hash of priv_be).
 *   locktime                    -- 0 for a normal payment.
 */
long wallet_send_tx(unsigned char* out_tx, long cap,
                    const unsigned char toutid[][32], const unsigned long* tidx,
                    const unsigned long long* tval, unsigned long n,
                    const unsigned char to_h160[20],
                    unsigned long long amount, unsigned long long fee,
                    const unsigned char priv_be[32], unsigned long locktime) {
    /* our own change script (spending key's P2PKH) */
    unsigned char change_script[25];
    wallet_p2pkh_script(change_script, priv_be);
    /* destination output script */
    unsigned char to_script[25];
    wallet_p2pkh_output_script(to_script, to_h160);

    unsigned char* raw = malloc((size_t)cap + 1024);
    if (!raw) return -1;
    long rawlen = wallet_createrawtx(raw, cap, toutid, tidx, tval, n,
                                     to_script, amount, change_script, fee, locktime);
    if (rawlen < 0) { free(raw); return -1; }

    /* per-input prevout scripts: all are the spending key's P2PKH script */
    unsigned char (*prev)[25] = malloc((size_t)n * 25);
    if (!prev) { free(raw); return -1; }
    for (unsigned long i = 0; i < n; i++) wallet_p2pkh_script(prev[i], priv_be);

    unsigned char* signedtx = malloc((size_t)cap + 1024);
    if (!signedtx) { free(raw); free(prev); return -1; }
    memcpy(signedtx, raw, (size_t)rawlen);
    long slen = wallet_sign_all_inputs(signedtx, rawlen, cap + 1024, priv_be, prev, n);

    free(raw); free(prev);
    if (slen < 0) { free(signedtx); return -1; }
    if (slen > cap) { free(signedtx); return -1; }
    memcpy(out_tx, signedtx, (size_t)slen);
    free(signedtx);
    return slen;
}

/* ============================================================================
 * !!! LEGACY-P2PKH-ONLY -- NEVER WIRE TO THE RPC WALLET !!!
 * Every prevout here is assumed to be the spending key's P2PKH script, the
 * signatures are legacy SIGHASH_ALL scriptSigs with NO witness, and the
 * destination/change are P2PKH. The RPC wallet's own addresses are P2WPKH:
 * a transaction built here against its coins would carry an empty witness
 * against a v0 witness prevout -- the RPC would return a txid, the network
 * would reject the transaction. The RPC spend family signs via the
 * delegated signrawtransactionwithwallet path instead (rpc_wallet_ops.c,
 * WOP_NO_FUNDING's history). Legitimate callers today: the offline
 * wallet_cli tool (explicitly legacy) and the test fixtures that need a
 * deterministic legacy signer (test_send, test_mempool_consensus_verify,
 * test_tx_relay's chain cases).
 *
 * sendtoaddress -- pay `amount` to a destination from the wallet's own UTXOs,
 * doing greedy input selection (Core sendtoaddress within our wallet model).
 * Picks a subset of the wallet's UNSPENT P2PKH outputs (provided as a list of
 * caller-obtained UTXOs: outpoint txid/index + value) whose combined value
 * covers amount + fee, then builds + signs the send (wallet_send_tx) and
 * reports the change and the selected-input count/value.
 *
 *   our_txid[][32] / our_idx[] / our_val[] -- the wallet's own unspent prevouts
 *                                             (e.g. from gettxout/listunspent).
 *   n_ours -- count.
 *   to_h160[20] -- destination P2PKH address hash.
 *   amount / fee -- recipient amount and exact miner fee (sat).
 *   priv_be[32] -- the wallet spending key (owns every our P2PKH output).
 *   out_tx / cap -- destination for the signed tx.
 *   *out_change -- receives the change value (may be 0).
 *   *out_picked / *out_picked_val -- receives how many inputs / total value
 *                                    were selected (for reporting).
 *
 * Returns the signed tx length, or -1 if the wallet lacks enough UTXOs to cover
 * amount + fee (insufficient funds) or a rebuild fails.
 * ========================================================================== */
long wallet_sendtoaddress(unsigned char* out_tx, long cap,
                          const unsigned char our_txid[][32], const unsigned long* our_idx,
                          const unsigned long long* our_val, unsigned long n_ours,
                          const unsigned char to_h160[20],
                          unsigned long long amount, unsigned long long fee,
                          const unsigned char priv_be[32],
                          unsigned long long* out_change,
                          unsigned long* out_picked, unsigned long long* out_picked_val) {
    size_t maxin = (n_ours < 16) ? n_ours : 16;
    /* greedy: take the largest-value outputs first until they cover amount+fee */
    unsigned long pick[16];
    unsigned long np = 0;
    unsigned long long sum = 0;
    /* index sort desc by value */
    unsigned long order[16];
    for (unsigned long i = 0; i < n_ours && i < 16; i++) order[i] = i;
    for (unsigned long i = 0; i < n_ours && i < 16; i++)
        for (unsigned long j = i + 1; j < n_ours && j < 16; j++)
            if (our_val[order[j]] > our_val[order[i]]) { unsigned long t = order[i]; order[i] = order[j]; order[j] = t; }
    for (unsigned long k = 0; k < maxin && sum < amount + fee; k++) {
        unsigned long i = order[k];
        pick[np++] = i;
        sum += our_val[i];
    }
    if (sum < amount + fee) return -1;        /* insufficient funds */

    unsigned char (*tid)[32] = malloc(np * 32);
    unsigned long* tidx = malloc(np * sizeof(unsigned long));
    unsigned long long* tval = malloc(np * sizeof(unsigned long long));
    if (!tid || !tidx || !tval) { free(tid); free(tidx); free(tval); return -1; }
    for (unsigned long k = 0; k < np; k++) {
        memcpy(tid[k], our_txid[pick[k]], 32);
        tidx[k] = our_idx[pick[k]];
        tval[k] = our_val[pick[k]];
    }
    long sl = wallet_send_tx(out_tx, cap, tid, tidx, tval, np, to_h160, amount, fee, priv_be, 0);
    free(tid); free(tidx); free(tval);
    if (sl < 0) return -1;
    if (out_change) *out_change = sum - amount - fee;
    if (out_picked) *out_picked = np;
    if (out_picked_val) *out_picked_val = sum;
    return sl;
}

/* ============================================================================
 * signrawtransactionwithkey -- sign selected inputs of an arbitrary raw tx with
 * provided private keys (legacy SIGHASH_ALL, low-S). Mirrors Core's
 * signrawtransactionwithkey within our P2PKH scope.
 *
 *   tx / txlen            -- the raw tx (unsigned scriptSigs, or partially
 *                            signed; already-signed inputs are left untouched).
 *   keys[][32]            -- candidate private keys (big-endian bytes).
 *   nkeys                 -- number of keys.
 *   prevout[][25]         -- per-INPUT prevout P2PKH script (n_in entries); all
 *                            provided by the caller (the prevout script is what
 *                            SIGHASH_ALL is committed over). NULL entries mean
 *                            the input's prevout is not a P2PKH we can sign.
 *   out_tx / cap          -- destination for the signed tx.
 *   signed_mask_out       -- optional bitmask: bit i set if input i now carries
 *                            a (re)built signature; caller may use for detail.
 *
 * Returns the signed tx length, or -1 on error. Inputs whose scriptSig is
 * already non-empty are treated as already signed and left as-is. Keys are
 * tried in order for each blank input; the first key whose P2PKH h160 matches
 * is used (we sign with every matching key's signature, which for P2PKH is just
 * the one signature). Because SIGHASH_ALL commits over the whole tx, each
 * signature is built against the CURRENT tx (other inputs' existing scriptSigs
 * preserved, this input's slot = its prevout script) then re-serialized.
 * ========================================================================== */
long wallet_signrawtx_withkeys(unsigned char* out_tx, long cap,
                               const unsigned char* tx, unsigned long txlen,
                               const unsigned char keys[][32], unsigned long nkeys,
                               const unsigned char prevout[][25], unsigned long n_in,
                               unsigned char* signed_mask_out) {
    if (n_in == 0 || !prevout || !out_tx || !tx || cap <= 0 || txlen < 10 || txlen > (unsigned long)cap)
        return -1;
    size_t bufcap = (size_t)cap + 2048;
    unsigned char* work = malloc(bufcap);
    unsigned char* next = malloc(bufcap);
    if (!work || !next) { free(work); free(next); return -1; }
    memcpy(work, tx, (size_t)txlen);
    long wlen = (long)txlen;

    for (unsigned long i = 0; i < n_in; i++) {
        /* locate input i scriptSig len offset in `work` with strict bounds */
        unsigned long p = 4, ni = 0;
        if (!wc_get_varint_b(work, (unsigned long)wlen, &p, &ni) || ni != n_in) {
            free(work); free(next); return -1;
        }
        unsigned long sig_len = 0;
        for (unsigned long k = 0; k < n_in; k++) {
            if (p + 36 > (unsigned long)wlen) { free(work); free(next); return -1; }
            p += 36;
            unsigned long sl = 0;
            if (!wc_get_varint_b(work, (unsigned long)wlen, &p, &sl) ||
                sl > (unsigned long)wlen - p || (unsigned long)wlen - p - sl < 4) {
                free(work); free(next); return -1;
            }
            if (k == i) sig_len = sl;
            p += sl + 4;
        }
        /* if already signed (non-empty scriptSig), skip */
        if (sig_len > 0) continue;
        /* find a key that owns this input's prevout P2PKH */
        const unsigned char* key = NULL;
        unsigned char want_h[20], kh[20];
        memcpy(want_h, prevout[i] + 3, 20);   /* P2PKH h160 in prevout script */
        for (unsigned long kk = 0; kk < nkeys; kk++) {
            wallet_key_h160(kh, keys[kk]);
            if (memcmp(kh, want_h, 20) == 0) { key = keys[kk]; break; }
        }
        if (!key) continue;                    /* no key owns this input */

        /* build SIGHASH_ALL sig over the CURRENT tx (this input's slot replaced
         * by its prevout script; others preserved) */
        unsigned char z[32];
        if (!wallet_sighash(z, work, (unsigned long)wlen, i, prevout[i], 25))
            { free(work); free(next); return -1; }
        uint64_t r[4], s[4];
        if (wallet_ecdsa_sign(r, s, z, key) != 1)
            { free(work); free(next); return -1; }
        unsigned char der[80];
        int dl = der_signature(der, r, s);
        unsigned char body[200];
        int bl = 0;
        body[bl++] = (unsigned char)(dl + 1);
        memcpy(body + bl, der, (unsigned long)dl); bl += dl;
        body[bl++] = 0x01;                     /* SIGHASH_ALL */
        body[bl++] = 0x21;
        scalar_to_pubkey(body + bl, key); bl += 33;

        /* rebuild tx with input i's scriptSig = <push bl> body */
        if ((size_t)wlen + (size_t)bl + 16 > bufcap) { free(work); free(next); return -1; }
        unsigned char* np = next;
        unsigned long rp = 4, nv = 0;
        long nn = 0;
        memcpy(np + nn, work, 4); nn += 4;
        if (!wc_get_varint_b(work, (unsigned long)wlen, &rp, &nv)) { free(work); free(next); return -1; }
        nn += put_varint(np + nn, nv);
        for (unsigned long k = 0; k < n_in; k++) {
            memcpy(np + nn, work + rp, 36); nn += 36; rp += 36;
            unsigned long osl_start = rp, osl = 0;
            if (!wc_get_varint_b(work, (unsigned long)wlen, &rp, &osl) ||
                osl > (unsigned long)wlen - rp || (unsigned long)wlen - rp - osl < 4) {
                free(work); free(next); return -1;
            }
            if (k == i) {
                nn += put_varint(np + nn, (unsigned long)bl);
                memcpy(np + nn, body, (unsigned long)bl); nn += bl;
            } else {
                unsigned long cc_len = rp - osl_start;
                memcpy(np + nn, work + osl_start, cc_len); nn += (long)cc_len;
                memcpy(np + nn, work + rp, osl); nn += (long)osl;
            }
            rp += osl;
            memcpy(np + nn, work + rp, 4); nn += 4; rp += 4;
        }
        memcpy(np + nn, work + rp, (unsigned long)wlen - rp); nn += (long)((unsigned long)wlen - rp);
        /* swap work <-> next */
        unsigned char* t = work; work = next; next = t;
        wlen = nn;
        if (signed_mask_out) signed_mask_out[i] = 1;
    }

    if (wlen > cap) { free(work); free(next); return -1; }
    memcpy(out_tx, work, (size_t)wlen);
    free(work); free(next);
    return wlen;
}

/* ============================================================================
 * BIP39 mnemonic <-> seed, paired with BIP32 (recoverable wallets).
 * ==========================================================================*/

/* Generate a fresh 128-bit (12-word) BIP39 mnemonic from /dev/urandom.
 * Returns 1 on success (out receives the mnemonic string), 0 on error. */
static void wallet_core_wipe(void* p, size_t n){
    secure_zero(p, n);
}
int  wallet_mnemonic_generate_bits(char out[256], int bits) {
    if (bits != 128 && bits != 160 && bits != 192 && bits != 224 && bits != 256) return 0;
    size_t nbytes = (size_t)(bits / 8);
    unsigned char ent[32];
    if (!bmc_csprng_fill(ent, nbytes)) {
        wallet_core_wipe(ent, sizeof ent);
        return 0;
    }
    int r = bip39_generate(out, ent, bits);
    wallet_core_wipe(ent, sizeof ent);
    return r;
}
int  wallet_mnemonic_generate(char out[256]) {
    return wallet_mnemonic_generate_bits(out, 128);
}

/* Derive the 64-byte BIP39 seed from a mnemonic + optional passphrase. */
/* CRY-4 (audit 2026-09-03): the passphrase has a hard limit, because the
 * BIP39 salt buffer does. bip39_mnemonic_to_seed now refuses anything longer
 * rather than writing past m39_salt; this mirrors the bound in C so callers
 * that check only this function's return still get the right answer, and so
 * the limit is visible to anyone reading the wallet API rather than only to
 * someone reading the assembly. 504 is the assembly's real capacity, not a
 * smaller round number: a shorter limit would make a wallet whose passphrase
 * is longer than the new limit but shorter than the old capacity permanently
 * unopenable. */
#define WALLET_MAX_PASSPHRASE 504
int  wallet_mnemonic_seed(unsigned char seed[64], const char* mn,
                          const char* pass, long passlen) {
    if (passlen < 0 || passlen > WALLET_MAX_PASSPHRASE) return 0;
    return bip39_mnemonic_to_seed(seed, mn, pass, passlen);
}

/* Validate a mnemonic (wordlist + checksum). Returns word count or -1. */
int  wallet_mnemonic_validate(const char* mn) {
    return bip39_validate(mn);
}

/* Derive the BIP32 master extended private key (xprv) from a seed. */
int  wallet_seed_master_xprv(char xprv[128], const unsigned char seed[64]) {
    unsigned char k[32], c[32], ser[78];
    unsigned char zero4[4] = {0, 0, 0, 0};
    if (bip32_master(k, c, seed, 64) != 1) {
        secure_zero(k, sizeof k); secure_zero(c, sizeof c);
        return 0;
    }
    bip32_extkey_serialize(ser, 1, 0, zero4, 0, c, k, 32);
    base58check_encode(xprv, ser, 78);
    secure_zero(k, sizeof k); secure_zero(c, sizeof c); secure_zero(ser, sizeof ser);
    return 1;
}

/* Derive the BIP44 m/44'/0'/0'/0/0 receive ADDRESS from a seed. */
int  wallet_seed_bip44_address(char addr[64], const unsigned char seed[64]) {
    unsigned indexes[5] = {0x80000000u | 44u, 0x80000000u, 0x80000000u, 0, 0};
    unsigned char k[32], c[32], pub[33], h[20], payload[21];
    char b58[128];
    if (bip32_derive_path(k, c, seed, 64, indexes, 5) != 1) {
        secure_zero(k, sizeof k); secure_zero(c, sizeof c);
        return 0;
    }
    scalar_to_pubkey(pub, k);
    secure_zero(k, sizeof k); secure_zero(c, sizeof c);
    hash160(h, pub, 33);
    payload[0] = 0x00; memcpy(payload + 1, h, 20);
    base58check_encode(b58, payload, 21);
    memcpy(addr, b58, 64);
    return 1;
}

int der_signature_export(unsigned char* out, const uint64_t r[4], const uint64_t s[4]){
    return der_signature(out, r, s);
}
