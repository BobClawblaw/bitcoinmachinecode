/* rpc_commands.c -- shared JSON-RPC command dispatch + Core-bit-exact rendering.
 *
 * Renders Core-shaped result values for the in-scope wallet commands using
 * asm/wallet_core.c. Amounts use Core's ValueFromAmount string form. Field
 * names and ordering follow Bitcoin Core's current RPC result schemas so the
 * emitted JSON matches what bitcoin-cli would print (modulo the deterministic
 * fields -- address-derivation, txid, hashes, values -- which are computed from
 * the actual command-layer data, never fabricated).
 */
#include "rpc_commands.h"
#include "rpc_chain.h"
#include "rpc_node.h"
#include "rpc_wallet_ops.h"
#include "rpc_help.h"
#include "bmc_cursor.h"
#include "bmc_csprng.h"
#include "bmc_secmem.h"
#include "daemon/secure_zero.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <stdint.h>
#include <unistd.h>
#include <malloc.h>

/* ---- extern wallet_core command layer (from asm/wallet_core.c) ---- */
extern long wallet_derive_p2wpkh_address(char* out, long cap, const unsigned char seed[64], unsigned index);
#include "rpc_wallet_ops.h"   /* output types: rpc_wops_type_path / rpc_wops_type_spk / rpc_wops_active_types */

/* Core's positional argument type error: -3 with rj_wrong_type_msg's wrapper,
 * naming the position, the argument and the type ACTUALLY passed. Measured
 * against v31.1 on 2026-09-15; the same helper exists in rpc_node.c. */
static int rpc_wrong_type(long* ec, const char** em, char* buf, size_t cap,
                          int position, const char* name,
                          const rj_val* got, const char* expected){
    *ec = -3; *em = rj_wrong_type_msg(buf, cap, position, name, got, expected); return 0;
}

extern long wallet_derive_p2wpkh_change(char* out, long cap, const unsigned char seed[64], unsigned index);
extern int  wallet_validate_address(const char* str, int* type_, unsigned char* version, unsigned char h160[20], unsigned char prog32[32]);
extern long rpc_chain_tip_height(void);
extern int  rpc_chain_hash_at(long height, unsigned char out[32]);      /* RPX-4 */
extern rj_val* rpc_chain_script_pubkey_json(const unsigned char* sc, unsigned long n); /* RPX-4 */
extern int  wallet_validate_address_ex(const char* str, int* type_, unsigned char* version,
                                      unsigned char h160[20], unsigned char* prog,
                                      unsigned long progcap, unsigned long* proglen, int* witver);
extern int  wallet_script_to_address(char* out, long cap, const unsigned char* script, long slen);
extern long wallet_decoderawtx(char* out, long cap, const unsigned char* tx, unsigned long txlen);
extern int  wallet_base58check_decode(unsigned char* out, long cap, long* outlen, const char* str);
/* message signing (asm/wallet_msgsign.c): Core-byte-compatible compact sigs. */
extern int  msg_sign_core(const unsigned char priv_be[32], const char* message, char sig_b64[96]);
extern int  msg_verify_core(const char* address, const char* message, const char* sig_b64);
/* tx-signing primitives for signrawtransactionwithkey. */
extern int  legacy_sighash(unsigned char out32[32], const unsigned char* tx, unsigned long txlen,
                           unsigned long nIn, const unsigned char* scriptCode, unsigned long scLen,
                           int hashtype, unsigned char* preimg, unsigned long cap);
extern void sha256d(unsigned char out[32], const void* data, unsigned long len);
extern int  wallet_ecdsa_sign(unsigned long long r[4], unsigned long long s[4],
                              const unsigned char z_be[32], const unsigned char priv_be[32]);
extern int  der_signature_export(unsigned char* out, const unsigned long long r[4], const unsigned long long s[4]);
extern void scalar_to_pubkey(unsigned char pub[33], const unsigned char priv_be[32]);
extern void wallet_key_h160(unsigned char h[20], const unsigned char priv_be[32]);
extern void hash160(unsigned char out[20], const void* in, long long len);
extern void base58check_encode(char* out, const unsigned char* payload, long long paylen);
extern int  bip32_derive_path(unsigned char k[32], unsigned char c[32],
                              const unsigned char* seed, long seedlen,
                              const unsigned* indexes, long n);

/* extern LSM UTXO store lookup (asm/bitcoin_utxo_lsm.asm) -- see
 * rpc_commands_set_utxo_store's own doc comment in the header. */
extern long utxo_lsm_get(void* lst, void* u, const unsigned char txid[32], unsigned index,
                          unsigned long long* value, unsigned long* height, unsigned long* is_coinbase,
                          const unsigned char** script, unsigned long* slen);

/* wallet address type enum mirrors asm/wallet_core.c */
#define WAL_ADDR_INVALID 0
#define WAL_ADDR_P2PKH   1
#define WAL_ADDR_P2WPKH  2
#define WAL_ADDR_P2SH    3
#define WAL_ADDR_P2WSH   4
#define WAL_ADDR_P2TR    5
#define WAL_ADDR_UNKNOWN 6
#define WAL_ADDR_WITNESS_UNKNOWN 7   /* WAL-9: bech32m witness v2..16 */

static void* g_utxo_lst = NULL;
static void* g_utxo_u = NULL;
void rpc_commands_set_utxo_store(void* lst, void* u) { g_utxo_lst = lst; g_utxo_u = u; }

/* gettxout's out-of-process path. The embedded RPC server (serve parent) has
 * no UTXO handle -- the download worker owns that state -- so daemon/main.c
 * installs a query that asks the worker over a socketpair. 1 found /
 * 0 genuinely absent / -1 cannot answer (no worker, busy, timeout). The
 * standalone rpcd sets the store above instead and never uses this. */
#define TXO_SPK_CAP 16384u
typedef long (*rpc_txo_query_fn)(const unsigned char txid_wire[32], unsigned int vout,
                                 unsigned long long* value, unsigned long* height,
                                 unsigned long* is_coinbase, unsigned char* spk,
                                 unsigned long spk_cap, unsigned long* spk_len);
static rpc_txo_query_fn g_txo_query = NULL;
void rpc_commands_set_txo_query(rpc_txo_query_fn fn) { g_txo_query = fn; }
/* CC-10: invalidateblock / reconsiderblock reach the download worker over the
 * same channel gettxout uses. op 1 = invalidate, 2 = reconsider. Returns
 * 1 done (height in *height), 0 block not found, -1 error (text in err). */
typedef long (*rpc_block_mark_fn)(const unsigned char hash_wire[32], int op, long* height, char* err, unsigned long errcap);
static rpc_block_mark_fn g_block_mark = NULL;
static int hex_to_bytes(unsigned char* out, const char* hex, size_t hexlen);   /* defined below */
void rpc_commands_set_block_mark(rpc_block_mark_fn fn) { g_block_mark = fn; }
static int cmd_block_mark(const rj_val* params, int op, long* ec, const char** em, rj_val** result) {
    const char* hex = rpc_param_str(params, 0, ec, em);
    if (!hex) return 0;
    if (strlen(hex) != 64) { *ec = -8; *em = "Invalid parameter: blockhash must be 64 hex chars"; return 0; }
    unsigned char disp[32], wire[32];
    if (!hex_to_bytes(disp, hex, 64)) { *ec = -8; *em = "Invalid parameter: blockhash must be hexadecimal"; return 0; }
    for (int i = 0; i < 32; i++) wire[i] = disp[31 - i];
    if (!g_block_mark) { *ec = -1; *em = "invalidateblock unavailable: no download worker channel"; return 0; }
    static char err[160]; long h = -1;
    long r = g_block_mark(wire, op, &h, err, sizeof err);
    if (r == 0) { *ec = -5; *em = "Block not found"; return 0; }
    if (r < 0) { *ec = -1; *em = err; return 0; }
    *result = rj_null(); return 1;
}
static int cmd_invalidateblock(const rj_val* params, long* ec, const char** em, rj_val** result) { return cmd_block_mark(params, 1, ec, em, result); }
static int cmd_reconsiderblock(const rj_val* params, long* ec, const char** em, rj_val** result) { return cmd_block_mark(params, 2, ec, em, result); }

/* ---- scriptPubKey(hash) -> UTXO reverse index (asm/daemon/build_addr_
 * index.c) backing listunspent/getbalance. Same "opaque handle, separate
 * from rpc_wallet" pattern as the UTXO store above. Mmap'd read-only by
 * the caller (bitcoin_rpcd.c); the on-disk layout is documented in build_
 * addr_index.c's own header comment -- mirrored exactly here (packed,
 * type_tag(1)+hash(32) sort key, sparse index sampled every 256th
 * record). */
static const unsigned char* g_addr_idx_base = NULL;
static unsigned long long g_addr_idx_size = 0;
void rpc_commands_set_addr_index(const void* base, unsigned long long size) {
    g_addr_idx_base = base; g_addr_idx_size = size;
}

#pragma pack(push,1)
typedef struct { unsigned char type_tag; unsigned char hash[32]; unsigned char txid[32]; unsigned int vout; unsigned long long value; } addr_idx_rec;
#pragma pack(pop)
#define ADDR_IDX_REC_SIZE 77
#define ADDR_IDX_SPARSE_ENT_SIZE 41
#define ADDR_IDX_HDR_SIZE 28

static int addr_idx_cmp(const unsigned char* p /* type_tag+hash, 33 bytes */,
                        unsigned char type_tag, const unsigned char hash[32]) {
    if (p[0] != type_tag) return p[0] < type_tag ? -1 : 1;
    return memcmp(p + 1, hash, 32);
}

/* Binary search the sparse index for the largest sampled key <= target,
 * then linear-scan forward from there collecting every record whose key
 * exactly matches (an address can own more than one UTXO). Returns the
 * number of matches written to out[] (capped at max_out). */
static int addr_idx_lookup(unsigned char type_tag, const unsigned char hash[32],
                           addr_idx_rec* out, int max_out) {
    if (!g_addr_idx_base || g_addr_idx_size < ADDR_IDX_HDR_SIZE) return 0;
    const unsigned char* base = g_addr_idx_base;
    unsigned long long sparse_off, sparse_n;
    memcpy(&sparse_off, base + 12, 8);
    memcpy(&sparse_n, base + 20, 8);

    unsigned long long best_off = ADDR_IDX_HDR_SIZE;
    if (sparse_n > 0) {
        long long lo = 0, hi = (long long)sparse_n - 1;
        while (lo <= hi) {
            long long mid = lo + (hi - lo) / 2;
            const unsigned char* ent = base + sparse_off + (unsigned long long)mid * ADDR_IDX_SPARSE_ENT_SIZE;
            int c = addr_idx_cmp(ent, type_tag, hash);
            if (c <= 0) {
                unsigned long long off; memcpy(&off, ent + 33, 8);
                best_off = off;
                lo = mid + 1;
            } else {
                hi = mid - 1;
            }
        }
    }

    int n = 0;
    unsigned long long off = best_off;
    while (off < sparse_off && n < max_out) {
        const unsigned char* rec = base + off;
        int c = addr_idx_cmp(rec, type_tag, hash);
        if (c == 0) {
            memcpy(&out[n], rec, ADDR_IDX_REC_SIZE);
            n++;
        } else if (c > 0) {
            break;
        }
        off += ADDR_IDX_REC_SIZE;
    }
    return n;
}

/* Resolve an optional address-string RPC param into a (type_tag, hash)
 * query key. NULL addr_param -> the wallet's own default receive address
 * (m/84'/0'/0'/0/0, matching cmd_getnewaddr's bare-call convention). */
static int addr_idx_resolve(const char* addr_param, const rpc_wallet* w,
                            unsigned char* type_tag_out, unsigned char hash_out[32]) {
    char addrbuf[96];
    const char* addr = addr_param;
    if (!addr) {
        if (!w->seed || wallet_derive_p2wpkh_address(addrbuf, sizeof addrbuf, w->seed, 0) < 0) return 0;
        addr = addrbuf;
    }
    int type; unsigned char ver, h160[20], prog32[32];
    if (!wallet_validate_address(addr, &type, &ver, h160, prog32)) return 0;
    memset(hash_out, 0, 32);
    switch (type) {
        case WAL_ADDR_P2PKH: case WAL_ADDR_P2WPKH: case WAL_ADDR_P2SH:
            memcpy(hash_out, h160, 20);
            break;
        case WAL_ADDR_P2WSH: case WAL_ADDR_P2TR:
            memcpy(hash_out, prog32, 32);
            break;
        default:
            return 0;
    }
    *type_tag_out = (unsigned char)type;
    return 1;
}

#define RPC_SATOSHI 100000000LL

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static int hex_to_bytes(unsigned char* out, const char* hex, size_t hexlen) {
    if (strlen(hex) != hexlen) return 0;
    for (size_t i = 0; i < hexlen / 2; i++) {
        int hi = hexval(hex[i*2]), lo = hexval(hex[i*2+1]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    return 1;
}
static void bin_to_hex(char* out, const unsigned char* b, size_t n) {
    static const char* d = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) { out[i*2] = d[b[i] >> 4]; out[i*2+1] = d[b[i] & 15]; }
    out[n*2] = 0;
}

/* ---- Core ValueFromAmount ---- */
void rpc_amounts(long long sats, char* out, size_t outcap) {
    char sign = sats < 0 ? '-' : 0;
    unsigned long long absv = sats < 0 ? (unsigned long long)(-(sats + 1)) + 1ULL : (unsigned long long)sats;
    unsigned long long q = absv / (unsigned long long)RPC_SATOSHI;
    unsigned long long r = absv % (unsigned long long)RPC_SATOSHI;
    if (sign) snprintf(out, outcap, "-%llu.%08llu", q, r);
    else      snprintf(out, outcap,  "%llu.%08llu", q, r);
}

/* ---- param helpers ---- */
const char* rpc_param_str(const rj_val* params, size_t i, long* ec, const char** em) {
    if (!params || params->typ != RJ_ARR || i >= params->nitems) { *ec = -8; *em = "missing parameter"; return NULL; }
    rj_val* e = params->items[i];
    if (e->typ != RJ_STR) { *ec = -3; *em = "expected string parameter"; return NULL; }
    return e->str;
}
int rpc_param_i64(const rj_val* params, size_t i, long long* out, long* ec, const char** em) {
    if (!params || params->typ != RJ_ARR || i >= params->nitems) { *ec = -8; *em = "missing parameter"; return 0; }
    rj_val* e = params->items[i];
    if (e->typ != RJ_NUM) { *ec = -3; *em = "expected numeric parameter"; return 0; }
    int neg = 0; const char* p = e->str; unsigned long long v = 0;
    if (*p == '-') { neg = 1; p++; }
    if (!*p) { *ec = -3; *em = "bad number"; return 0; }
    for (; *p; p++) { if (*p < '0' || *p > '9') { *ec = -3; *em = "bad number"; return 0; } v = v * 10 + (unsigned)(*p - '0'); }
    *out = neg ? -(long long)v : (long long)v;
    return 1;
}

/* RPX-4 (audit 2026-09-03): spk_type() lived here to name the "type" field
 * for gettxout's hand-built scriptPubKey. gettxout now uses
 * rpc_chain_script_pubkey_json -- the SAME builder every other output shape
 * goes through -- which derives the type from the script itself rather than
 * from a wallet address classification.
 *
 * That is not just deduplication: this table mapped anything it did not
 * recognise to "nonstandard", where rpc_chain's script_type distinguishes
 * the real Core names (pubkey, multisig, nulldata, witness_unknown, ...).
 * Deleted rather than kept as a second opinion that can drift from the first.
 */

/* ---- getnewaddress / getrawchangeaddress ---- */
/* getnewaddress ( "label" "address_type" ) / getrawchangeaddress ( "address_type" ):
 * bech32 by default; legacy / p2sh-segwit / bech32m once createwalletdescriptor
 * activated them (Core: an inactive type is "No <type> addresses available"). */
static int cmd_getnewaddr(const char* method, const rj_val* params, const rpc_wallet* w, long* ec, const char** em, rj_val** result) {
    if (!w->seed) { return 0; }
    int is_change = !strcmp(method, "getrawchangeaddress");
    const char* tname = NULL;
    if (params && params->typ == RJ_ARR){
        int ai = is_change ? 0 : 1;
        if ((int)params->nitems > ai && params->items[ai]->typ == RJ_STR && params->items[ai]->str[0]) tname = params->items[ai]->str;
    }
    int t = rpc_wops_default_type(is_change);       /* -addresstype / -changetype */
    static char msg[160];
    if (tname){
        t = rpc_wops_type_from_name(tname);
        if (t < 0){ snprintf(msg, sizeof msg, "Unknown address type '%s'", tname); *ec = -5; *em = msg; return 0; }
        if (!(rpc_wops_active_types() & (1 << t))){ snprintf(msg, sizeof msg, "Error: No %s addresses available for this wallet", tname); *ec = -4; *em = msg; return 0; }
    }
    unsigned key_i = rpc_wops_next_addr_index(t, is_change);
    unsigned idx[5]; rpc_wops_type_path(t, key_i, is_change, idx);
    unsigned char k[32], c[32], pub[33], spk[34], h20[20]; unsigned long sl;
    if (bip32_derive_path(k, c, w->seed, 64, idx, 5) != 1) return 0;
    scalar_to_pubkey(pub, k);
    if (!rpc_wops_type_spk(t, pub, spk, &sl, h20)) return 0;
    char addr[96]; addr[0] = 0;
    if (wallet_script_to_address(addr, sizeof addr, spk, (long)sl) <= 0 || !addr[0]) return 0;
    /* Persist optional label argument on getnewaddress("label", ...) */
    if (!is_change && params && params->typ == RJ_ARR && params->nitems >= 1 &&
        params->items[0]->typ == RJ_STR && params->items[0]->str[0]){
        rj_val* lp = rj_arr(); rj_arr_push(lp, rj_str(addr)); rj_arr_push(lp, rj_str(params->items[0]->str));
        rj_val* lr = NULL; long lec = 0; const char* lem = NULL;
        rpc_wops_dispatch("setlabel", lp, w, &lr, &lec, &lem);
        if (lr) rj_free(lr);
        rj_free(lp);
    }
    *result = rj_str(addr);
    return 1;
}

/* ---- validateaddress / getaddressinfo ---- */
static int cmd_validate(const char* method, const rj_val* params, const rpc_wallet* w, long* ec, const char** em, rj_val** result) {
    const char* addr = rpc_param_str(params, 0, ec, em);
    if (!addr) return 0;
    int type; unsigned char ver, h160[20], prog32[40];
    unsigned long wprog_len = 0; int witver = -1;
    memset(prog32, 0, sizeof prog32);
    int ok = wallet_validate_address_ex(addr, &type, &ver, h160, prog32,
                                        sizeof prog32, &wprog_len, &witver);
    /* Only P2PKH/P2SH/P2WPKH/P2WSH/P2TR are decodable destinations; an
     * unknown base58 version passes the checksum but is not a valid address
     * (Core: isvalid=false), matching DecodeDestination.
     *
     * WAL-9 (audit 2026-09-03): a bech32m address for witness version 2..16
     * IS a valid destination to Core (WitnessUnknown), and this node answered
     * isvalid:false -- a definite wrong answer about a well-formed address.
     * It is accepted here now, and the scriptPubKey below is built the way
     * Core's GetScriptForDestination builds it: OP_n PUSH<program>. */
    int valid = ok && ((type >= WAL_ADDR_P2PKH && type <= WAL_ADDR_P2TR) ||
                       type == WAL_ADDR_WITNESS_UNKNOWN);
    /* The scriptPubKey the address decodes to -- built once here rather
     * than only inside the validateaddress branch, because getaddressinfo's
     * real ismine/iswatchonly/ischange (below) need it too, to look the
     * address up in the wallet's own key window by the SAME identity the
     * wallet uses everywhere else. */
    unsigned char s[42]; size_t sl = 0;   /* WAL-9: OP_n + len + up to 40 */
    if (valid){
        switch (type) {
            case WAL_ADDR_P2PKH:  s[0]=0x76;s[1]=0xa9;s[2]=0x14;memcpy(s+3,h160,20);s[23]=0x88;s[24]=0xac; sl=25; break;
            case WAL_ADDR_P2SH:   s[0]=0xa9;s[1]=0x14;memcpy(s+2,h160,20);s[22]=0x87;                     sl=23; break;
            case WAL_ADDR_P2WPKH: s[0]=0x00;s[1]=0x14;memcpy(s+2,h160,20);                                sl=22; break;
            case WAL_ADDR_P2WSH:  s[0]=0x00;s[1]=0x20;memcpy(s+2,prog32,32);                              sl=34; break;
            case WAL_ADDR_P2TR:   s[0]=0x51;s[1]=0x20;memcpy(s+2,prog32,32);                              sl=34; break;
            case WAL_ADDR_WITNESS_UNKNOWN:
                if (witver >= 2 && witver <= 16 && wprog_len >= 2 && wprog_len <= 40){
                    s[0] = (unsigned char)(0x50 + witver);           /* OP_2 .. OP_16 */
                    s[1] = (unsigned char)wprog_len;
                    memcpy(s + 2, prog32, wprog_len);
                    sl = wprog_len + 2;
                } else {
                    valid = 0;                                       /* cannot render it: not a destination */
                }
                break;
        }
    }
    rj_val* o = rj_obj();
    /* isvalid is validateaddress's field. Core's getaddressinfo does not carry
     * it -- it errors instead (see the branch below) -- and emitting it here
     * invited exactly the misreading that branch describes. */
    if (!strcmp(method, "validateaddress")) rj_obj_set(o, "isvalid", rj_bool(valid));
    if (!strcmp(method, "validateaddress")) {
        if (valid) {
            /* Core echoes the CANONICAL encoding (bech32 lower-cased) */
            char canon[128]; canon[0] = 0; wallet_script_to_address(canon, sizeof canon, s, (long)sl);
            /* WAL-9: wallet_script_to_address has no witness v2..16 arm, so it
             * returns nothing for those and the raw input would be echoed --
             * uppercase and all, where Core echoes the canonical form. bech32's
             * canonical form IS all-lowercase (BIP173), and the string already
             * passed a checksum that only verifies in one case, so lowering it
             * is the canonical encoding rather than a guess at one. */
            if (!canon[0] && type == WAL_ADDR_WITNESS_UNKNOWN){
                size_t ci = 0;
                for (; addr[ci] && ci + 1 < sizeof canon; ci++)
                    canon[ci] = (addr[ci] >= 'A' && addr[ci] <= 'Z') ? (char)(addr[ci] + 32) : addr[ci];
                canon[ci] = 0;
            }
            rj_obj_set(o, "address", rj_str(canon[0] ? canon : addr));
            char spkhex[128]; bin_to_hex(spkhex, s, sl);
            rj_obj_set(o, "scriptPubKey", rj_str(spkhex));
            /* DescribeAddress: P2SH/P2WSH/P2TR are scripts; witness types carry
             * the program (P2WSH/P2TR use the 32-byte prog, not h160). */
            /* WAL-9: Core reports isscript:false for WitnessUnknown -- it is
             * not a script destination, it is an unrecognised witness output. */
            int isscript = (type == WAL_ADDR_P2SH || type == WAL_ADDR_P2WSH || type == WAL_ADDR_P2TR);
            int isw      = (type == WAL_ADDR_P2WPKH || type == WAL_ADDR_P2WSH ||
                            type == WAL_ADDR_P2TR   || type == WAL_ADDR_WITNESS_UNKNOWN);
            rj_obj_set(o, "isscript", rj_bool(isscript));
            rj_obj_set(o, "iswitness", rj_bool(isw));
            if (isw) {
                const unsigned char* prog = (type == WAL_ADDR_P2WPKH) ? h160 : prog32;
                size_t plen = (type == WAL_ADDR_P2WPKH) ? 20
                            : (type == WAL_ADDR_WITNESS_UNKNOWN) ? (size_t)wprog_len : 32;
                unsigned wv = (type == WAL_ADDR_WITNESS_UNKNOWN) ? (unsigned)witver
                            : (type == WAL_ADDR_P2TR) ? 1u : 0u;
                rj_obj_set(o, "witness_version", rj_numf("%u", wv));
                char proghex[82]; bin_to_hex(proghex, prog, plen);
                rj_obj_set(o, "witness_program", rj_str(proghex));
            }
        } else {
            /* Core's invalid shape (error text / bech32 error_locations are not
             * reproduced -- we report the classification, not the diagnostics). */
            rj_obj_set(o, "error_locations", rj_arr());
            rj_obj_set(o, "error", rj_str("Invalid address"));
        }
    } else { /* getaddressinfo */
        /* CORE ERRORS HERE. getaddressinfo throws -5 for an address it cannot
         * decode; only validateaddress reports the verdict as a field. This
         * returned {"address":..,"isvalid":false} with a success status, so a
         * caller testing for an error saw none and read isvalid off a reply it
         * had no reason to inspect. Measured against v31.1 on 2026-09-16:
         * getaddressinfo("notanaddress") is -5, not an object.
         *
         * Core's texts are per-decoder ("Invalid checksum or length of Base58
         * address (P2PKH or P2SH)", "Invalid Base 32 character"); this node
         * reports the classification rather than the diagnostics, the same
         * choice already made for validateaddress's error_locations. */
        if (!valid){ rj_free(o); *ec = -5; *em = "Invalid address"; return 0; }
        rj_obj_set(o, "address", rj_str(addr));
        if (valid) {
            /* Real wallet lookup (audit finding, 2026-09-03: these four
             * fields were hardcoded false/empty regardless of the actual
             * wallet -- a correctness bug against a live wallet, not merely
             * an absent feature). */
            int is_mine = 0, is_watchonly = 0, is_change = 0, has_pub = 0;
            unsigned char pub[33];
            int own = rpc_wops_address_ownership(w, s, (unsigned long)sl,
                                                 &is_mine, &is_watchonly, &is_change, pub, &has_pub);
            /* WAL-6 (audit 2026-09-03): -1 means the wallet CANNOT ANSWER --
             * the seed is locked and no watch-only descriptors are loaded --
             * as distinct from a confident "not yours". Reporting
             * ismine:false there is a definite answer the wallet has not
             * earned. Core has no such state (it always holds its keyset), so
             * there is no field to copy; the fields are omitted, which is at
             * least not a false claim, and the reason is said in the log. */
            if (own < 0)
                fprintf(stderr, "[wallet]  getaddressinfo: the wallet is locked and has no watch-only "
                                "descriptors, so ownership cannot be determined for this address\n");
            /* RPX-3 (audit 2026-09-03): pubkey/iscompressed ONLY when the
             * wallet actually holds the key.
             *
             * This used to emit "pubkey" for any valid P2PKH address --
             * empty when has_pub was 0 -- and "iscompressed": true
             * unconditionally. So getaddressinfo on an address the node does
             * not own answered `"pubkey":"", "iscompressed":true`: a
             * compressed-key claim about a key it does not have, and an empty
             * string where Core emits no field at all.
             *
             * Core's DescribeAddress emits both only under ismine, with a
             * real KeyOriginInfo. 699e244 fixed ismine/iswatchonly/ischange to
             * use a real ownership lookup and left this pair behind; the
             * audit's diff review flagged it then and it was still here.
             *
             * iscompressed is derived from the key itself -- 33 bytes
             * compressed, 65 uncompressed -- rather than asserted. */
            if (type == WAL_ADDR_P2PKH && has_pub) {
                char pubhex[136];
                int plen = (pub[0] == 0x04) ? 65 : 33;
                bin_to_hex(pubhex, pub, plen);
                rj_obj_set(o, "pubkey", rj_str(pubhex));
                rj_obj_set(o, "iscompressed", rj_bool(plen == 33));
            }
            /* scriptPubKey / isscript / witness_program are ADDRESS DECODING,
             * not wallet state: Core reports them whether or not a wallet is
             * loaded, and this branch omitted all three. validateaddress above
             * already computes them from the same inputs. */
            { char spkhex[210]; bin_to_hex(spkhex, s, sl);
              rj_obj_set(o, "scriptPubKey", rj_str(spkhex)); }
            rj_obj_set(o, "isscript", rj_bool(type == WAL_ADDR_P2SH || type == WAL_ADDR_P2WSH ||
                                              type == WAL_ADDR_P2TR));
            int isw_gai = (type == WAL_ADDR_P2WPKH || type == WAL_ADDR_P2WSH ||
                           type == WAL_ADDR_P2TR   || type == WAL_ADDR_WITNESS_UNKNOWN);
            rj_obj_set(o, "iswitness", rj_bool(isw_gai));
            if (isw_gai){
                rj_obj_set(o, "witness_version", rj_numf("%u",
                    (type == WAL_ADDR_WITNESS_UNKNOWN) ? (unsigned)witver
                  : (type == WAL_ADDR_P2TR) ? 1u : 0u));
                const unsigned char* prog_gai = (type == WAL_ADDR_P2WPKH) ? h160 : prog32;
                size_t plen_gai = (type == WAL_ADDR_P2WPKH) ? 20
                                : (type == WAL_ADDR_WITNESS_UNKNOWN) ? (size_t)wprog_len : 32;
                char proghex[82]; bin_to_hex(proghex, prog_gai, plen_gai);
                rj_obj_set(o, "witness_program", rj_str(proghex));
            }
            /* WAL-6: omitted rather than answered false when the wallet
             * cannot tell (own < 0). See the note above. */
            if (own >= 0){
                rj_obj_set(o, "ismine", rj_bool(is_mine));
                rj_obj_set(o, "iswatchonly", rj_bool(is_watchonly));
                rj_obj_set(o, "ischange", rj_bool(is_change));
            }
        }
    }
    *result = o;
    return 1;
}

/* Rebuild a scriptPubKey from the address index's (type_tag, hash) key --
 * the index stores only txid/vout/value, not the original script bytes,
 * so listunspent's scriptPubKey/address fields are reconstructed rather
 * than looked up. Writes out_len bytes into out (caller-sized >= 34) and
 * returns out_len, or 0 for an unrecognized type_tag. */
static int addr_idx_build_script(unsigned char type_tag, const unsigned char hash[32], unsigned char* out) {
    switch (type_tag) {
        case WAL_ADDR_P2PKH:
            out[0]=0x76; out[1]=0xa9; out[2]=0x14; memcpy(out+3, hash, 20); out[23]=0x88; out[24]=0xac;
            return 25;
        case WAL_ADDR_P2WPKH:
            out[0]=0x00; out[1]=0x14; memcpy(out+2, hash, 20);
            return 22;
        case WAL_ADDR_P2SH:
            out[0]=0xa9; out[1]=0x14; memcpy(out+2, hash, 20); out[22]=0x87;
            return 23;
        case WAL_ADDR_P2WSH:
            out[0]=0x00; out[1]=0x20; memcpy(out+2, hash, 32);
            return 34;
        case WAL_ADDR_P2TR:
            out[0]=0x51; out[1]=0x20; memcpy(out+2, hash, 32);
            return 34;
        default:
            return 0;
    }
}

#define ADDR_IDX_MAX_MATCHES 200000

#define WOP_COIN_CAP 200000

/* RPX-9 (audit 2026-09-03): decoderawtransaction / converttopsbt /
 * simulaterawtransaction refused anything over 200,000 bytes with
 * "TX decode failed". Core decodes up to the block serialized-size limit
 * (MAX_BLOCK_SERIALIZED_SIZE, consensus/consensus.h = 4,000,000), so a
 * transaction Core happily decodes was rejected here as malformed -- and the
 * error said DECODE FAILED, which is a claim about the bytes rather than
 * about a limit, so a caller had no way to tell the two apart.
 *
 * These are pure DECODE paths: they inspect bytes and return JSON, admitting
 * nothing to the mempool and relaying nothing, so the cap was never a policy
 * bound. It is the consensus ceiling now. */
#define RPC_DECODE_MAX_TX 4000000
/* Core matures a coinbase at 100 confirmations; everything else is spendable
 * as soon as it is in a block, and the scan only records confirmed outputs.
 * A scan file older than format 3 carries no coinbase flag (wscan_flags_known
 * is 0): those coins are treated as spendable, which is right for any wallet
 * that has never been paid a coinbase and is corrected by one rescan for one
 * that has. Overstating here is bounded and visible; refusing to answer at
 * all until every wallet rescans would be worse. */
static int wallet_coin_mature(const rpc_wops_coin* c, long tip){
    if (!c->is_coinbase) return 1;
    if (tip < 0) return 0;                         /* unknown tip: do not claim */
    return (tip - (long)c->height + 1) >= 100;
}

/* ---- getbalance: sum of the address index's entries for the resolved
 * address (param, or the wallet's own default address if omitted). ---- */
static int cmd_getbalance(const rj_val* params, const rpc_wallet* w, long* ec, const char** em, rj_val** result) {
    const char* addr_param = NULL;
    if (params && params->typ == RJ_ARR && params->nitems > 0) {
        addr_param = rpc_param_str(params, 0, ec, em);
        if (!addr_param) return 0;
    }
    /* No address argument = Core's shape: the WHOLE WALLET. Answer from the
     * rescan records + the live UTXO set, not the address index -- the index
     * is an extension that is off by default, which used to make a funded
     * wallet report 0.00000000. An explicit address still uses the index,
     * since that is the only thing that knows about addresses not ours. */
    if (!addr_param) {
        rpc_wops_coin* coins = malloc(WOP_COIN_CAP * sizeof *coins);
        if (!coins) { *ec = -32603; *em = "out of memory"; return 0; }
        int n = rpc_wops_wallet_coins(w ? w->seed : NULL, coins, WOP_COIN_CAP);
        if (n < 0) {
            free(coins);
            *ec = -4;
            *em = "no wallet rescan has completed, so this node does not know "
                  "what this wallet holds. Run rescanblockchain first; "
                  "answering 0.00000000 here would be indistinguishable from "
                  "a wallet that genuinely holds nothing";
            return 0;
        }
        long tip = rpc_wops_tip_height();
        if (tip < 0) tip = rpc_chain_tip_height();
        unsigned long long sum = 0;
        for (int i = 0; i < n; i++)
            if (wallet_coin_mature(&coins[i], tip)) sum += coins[i].value;
        free(coins);
        char amt2[24]; rpc_amounts((long long)sum, amt2, sizeof amt2);
        *result = rj_numf("%s", amt2);   /* Core: amounts are JSON numbers */
        return 1;
    }
    unsigned char type_tag, hash[32];
    unsigned long long total = 0;
    if (addr_idx_resolve(addr_param, w, &type_tag, hash)) {
        addr_idx_rec* recs = malloc(ADDR_IDX_MAX_MATCHES * sizeof(addr_idx_rec));
        if (!recs) { *ec = -32603; *em = "out of memory"; return 0; }
        int n = addr_idx_lookup(type_tag, hash, recs, ADDR_IDX_MAX_MATCHES);
        for (int i = 0; i < n; i++) total += recs[i].value;
        free(recs);
    }
    char amt[24]; rpc_amounts((long long)total, amt, sizeof amt);
    *result = rj_numf("%s", amt);       /* Core: amounts are JSON numbers */
    return 1;
}

/* ---- listunspent: Core signature (minconf, maxconf, [addresses], include_unsafe,
 * query_options), plus backward-compatible single-string address lookup against
 * the address index when arg 0 is a string. ---- */
static int cmd_listunspent(const rj_val* params, const rpc_wallet* w, long* ec, const char** em, rj_val** result) {
    const char* addr_param = NULL;
    int minconf = 1, maxconf = 9999999, include_unsafe = 1;
    const rj_val* addr_arr = NULL;
    long long min_amt = 0, max_amt = 2100000000000000LL, min_sum = -1;
    long max_cnt = 0;

    if (params && params->typ == RJ_ARR && params->nitems > 0) {
        const rj_val* a0 = params->items[0];
        if (a0 && a0->typ == RJ_STR && a0->str) {
            /* Legacy single-address lookup mode against addr_idx. */
            addr_param = a0->str;
        } else {
            if (a0 && a0->typ == RJ_NUM && a0->str) {
                minconf = (int)strtol(a0->str, NULL, 10);
                if (minconf < 0) { *ec = -8; *em = "Invalid minconf"; return 0; }
            } else if (a0 && a0->typ != RJ_NULL) {
                *ec = -3; *em = "minconf must be an integer"; return 0;
            }
            if (params->nitems >= 2 && params->items[1] && params->items[1]->typ != RJ_NULL) {
                if (params->items[1]->typ != RJ_NUM || !params->items[1]->str) {
                    *ec = -3; *em = "maxconf must be an integer"; return 0;
                }
                maxconf = (int)strtol(params->items[1]->str, NULL, 10);
                if (maxconf < 0) { *ec = -8; *em = "Invalid maxconf"; return 0; }
            }
            if (params->nitems >= 3 && params->items[2] && params->items[2]->typ != RJ_NULL) {
                if (params->items[2]->typ != RJ_ARR) {
                    *ec = -3; *em = "addresses must be an array"; return 0;
                }
                addr_arr = params->items[2];
                for (size_t i = 0; i < addr_arr->nitems; i++) {
                    if (!addr_arr->items[i] || addr_arr->items[i]->typ != RJ_STR || !addr_arr->items[i]->str) {
                        *ec = -3; *em = "addresses entries must be strings"; return 0;
                    }
                    int t; unsigned char v, h[20], p32[32];
                    if (!wallet_validate_address(addr_arr->items[i]->str, &t, &v, h, p32)) {
                        *ec = -5; *em = "Invalid Bitcoin address"; return 0;
                    }
                }
            }
            if (params->nitems >= 4 && params->items[3] && params->items[3]->typ != RJ_NULL) {
                if (params->items[3]->typ != RJ_BOOL || !params->items[3]->str) {
                    *ec = -3; *em = "include_unsafe must be a boolean"; return 0;
                }
                include_unsafe = (params->items[3]->str[0] == '1');
            }
            if (params->nitems >= 5 && params->items[4] && params->items[4]->typ == RJ_OBJ) {
                rj_val* q = params->items[4];
                rj_val* v;
                if ((v = rj_obj_get(q, "minimumAmount")) && v->str) {
                    long long s = rpc_amount_to_sat(v->str);
                    if (s >= 0) min_amt = s;
                }
                if ((v = rj_obj_get(q, "maximumAmount")) && v->str) {
                    long long s = rpc_amount_to_sat(v->str);
                    if (s >= 0) max_amt = s;
                }
                if ((v = rj_obj_get(q, "maximumCount")) && v->typ == RJ_NUM && v->str)
                    max_cnt = strtol(v->str, NULL, 10);
                if ((v = rj_obj_get(q, "minimumSumAmount")) && v->str)
                    min_sum = rpc_amount_to_sat(v->str);
            }
        }
    }
    rj_val* arr = rj_arr();
    if (!addr_param) {
        rpc_wops_coin* coins = malloc(WOP_COIN_CAP * sizeof *coins);
        if (!coins) { rj_free(arr); *ec = -32603; *em = "out of memory"; return 0; }
        int n = rpc_wops_wallet_coins(w ? w->seed : NULL, coins, WOP_COIN_CAP);
        if (n < 0) {
            free(coins); rj_free(arr);
            *ec = -4;
            *em = "no wallet rescan has completed, so this node does not know "
                  "what this wallet holds. Run rescanblockchain first";
            return 0;
        }
        extern int rpc_wops_watchonly(void);
        int is_wo = rpc_wops_watchonly() || !w || !w->seed;
        long tip = rpc_wops_tip_height();
        if (tip < 0) tip = rpc_chain_tip_height();
        long long running_sum = 0;
        long emitted = 0;
        for (int i = 0; i < n; i++) {
            int confs = tip >= 0 ? (int)(tip - (long)coins[i].height + 1) : 0;
            if (confs < minconf || confs > maxconf) continue;
            int mature = wallet_coin_mature(&coins[i], tip);
            if (!include_unsafe && !mature) continue;
            if ((long long)coins[i].value < min_amt || (long long)coins[i].value > max_amt) continue;
            unsigned char spk[34]; unsigned long spkl = coins[i].spklen;
            if (spkl) memcpy(spk, coins[i].spk, spkl); else { spk[0]=0x00; spk[1]=0x14; memcpy(spk+2, coins[i].h160, 20); spkl = 22; }
            char addr[96]; addr[0] = 0;
            wallet_script_to_address(addr, sizeof addr, spk, (long)spkl);
            if (addr_arr && addr_arr->nitems > 0) {
                int match = 0;
                for (size_t a = 0; a < addr_arr->nitems; a++) {
                    if (addr[0] && !strcmp(addr, addr_arr->items[a]->str)) { match = 1; break; }
                }
                if (!match) continue;
            }
            char txidhex[65]; unsigned char disp[32];
            for (int k = 0; k < 32; k++) disp[k] = coins[i].txid[31-k];
            bin_to_hex(txidhex, disp, 32);
            char scripthex[70]; bin_to_hex(scripthex, spk, spkl);
            char amt[24]; rpc_amounts((long long)coins[i].value, amt, sizeof amt);
            rj_val* o = rj_obj();
            rj_obj_set(o, "txid", rj_str(txidhex));
            rj_obj_set(o, "vout", rj_numf("%u", coins[i].vout));
            if (addr[0]) rj_obj_set(o, "address", rj_str(addr));
            rj_obj_set(o, "label", rj_str(""));
            rj_obj_set(o, "scriptPubKey", rj_str(scripthex));
            rj_obj_set(o, "amount", rj_numf("%s", amt));
            rj_obj_set(o, "confirmations", rj_numf("%d", confs));
            /* Watch-only wallets and immature coinbases MUST report spendable:false. */
            rj_obj_set(o, "spendable", rj_bool(mature && !is_wo));
            rj_obj_set(o, "solvable", rj_bool(1));
            rj_obj_set(o, "safe", rj_bool(mature));
            rj_arr_push(arr, o);
            running_sum += (long long)coins[i].value;
            emitted++;
            if (max_cnt > 0 && emitted >= max_cnt) break;
            if (min_sum >= 0 && running_sum >= min_sum) break;
        }
        free(coins);
        *result = arr;
        return 1;
    }
    unsigned char type_tag, hash[32];
    if (addr_idx_resolve(addr_param, w, &type_tag, hash)) {
        addr_idx_rec* recs = malloc(ADDR_IDX_MAX_MATCHES * sizeof(addr_idx_rec));
        if (!recs) { rj_free(arr); *ec = -32603; *em = "out of memory"; return 0; }
        int n = addr_idx_lookup(type_tag, hash, recs, ADDR_IDX_MAX_MATCHES);
        for (int i = 0; i < n; i++) {
            char txidhex[65]; bin_to_hex(txidhex, recs[i].txid, 32);
            unsigned char script[34];
            int slen = addr_idx_build_script(type_tag, hash, script);
            char scripthex[70]; bin_to_hex(scripthex, script, (size_t)slen);
            char addr[96]; addr[0] = 0;
            wallet_script_to_address(addr, sizeof addr, script, slen);
            char amt[24]; rpc_amounts((long long)recs[i].value, amt, sizeof amt);
            rj_val* o = rj_obj();
            rj_obj_set(o, "txid", rj_str(txidhex));
            rj_obj_set(o, "vout", rj_numf("%u", recs[i].vout));
            if (addr[0]) rj_obj_set(o, "address", rj_str(addr));
            rj_obj_set(o, "label", rj_str(""));
            rj_obj_set(o, "scriptPubKey", rj_str(scripthex));
            rj_obj_set(o, "amount", rj_numf("%s", amt));
            rj_obj_set(o, "confirmations", rj_numf("%d", 0));
            rj_obj_set(o, "spendable", rj_bool(1));
            rj_obj_set(o, "solvable", rj_bool(1));
            rj_obj_set(o, "safe", rj_bool(1));
            rj_arr_push(arr, o);
        }
        free(recs);
    }
    *result = arr;
    return 1;
}

/* ---- decoderawtransaction ---- */
static int cmd_decoderaw(const rj_val* params, long* ec, const char** em, rj_val** result) {
    const char* hexstr = rpc_param_str(params, 0, ec, em);
    if (!hexstr) return 0;
    size_t hl = strlen(hexstr);
    if (hl % 2 || hl / 2 < 10 || hl / 2 > RPC_DECODE_MAX_TX) {   /* RPX-9 */
        *ec = -22; *em = "TX decode failed"; return 0; }
    unsigned char* tx = malloc(hl / 2);
    if (!tx) { *ec = -7; *em = "out of memory"; return 0; }
    if (!hex_to_bytes(tx, hexstr, hl)) { free(tx); *ec = -22; *em = "TX decode failed"; return 0; }
    /* Route to rpc_chain's full, getblock-verified tx decoder so
     * decoderawtransaction returns the complete Core shape (txid/hash/version/
     * size/vsize/weight + scriptPubKey asm/desc), not the former minimal
     * {locktime,vin,vout}. */
    int r = rpc_chain_decode_rawtx(tx, (long)(hl / 2), result, ec, em);
    free(tx);
    return r;
}

/* ---- gettxout against wallet UTXOs (Core-shaped; null when absent) ---- */
/* gettxout, real Core semantics: any confirmed outpoint via the LSM UTXO
 * store (asm/bitcoin_utxo_lsm.asm), not scoped to the wallet's own outputs
 * -- matches real Bitcoin Core, where gettxout answers for the whole UTXO
 * set. `w` is unused here (kept in the signature only so rpc_dispatch's
 * call site didn't need to change); the wallet-scoped commands (listunspent/
 * getbalance) still use it. */
static int cmd_gettxout_w(const rj_val* params, const rpc_wallet* w,
                          long* ec, const char** em, rj_val** result) {
    (void)w;
    const char* txid = rpc_param_str(params, 0, ec, em);
    if (!txid) return 0;
    long long vout; if (!rpc_param_i64(params, 1, &vout, ec, em)) return 0;
    if (strlen(txid) != 64) { *ec = -8; *em = "Invalid parameter: txid must be 64 hex chars"; return 0; }
    unsigned char txid_display[32];
    if (!hex_to_bytes(txid_display, txid, 64)) { *ec = -8; *em = "Invalid parameter: txid must be hexadecimal"; return 0; }
    if (vout < 0) { *result = rj_null(); return 1; }
    /* include_mempool (Core's third parameter, default true; 2026-09-08 --
     * the REST differential's getutxos/checkmempool found it ignored): an
     * output spent in the mempool is null, and an output CREATED in the
     * mempool is answered with 0 confirmations, both as Core's
     * CCoinsViewMemPool does. */
    int include_mempool = 1;
    if (params && params->typ == RJ_ARR && params->nitems > 2 && params->items[2] && params->items[2]->typ == RJ_BOOL) include_mempool = params->items[2]->str[0] == '1';
    if (include_mempool){
        rj_val* op = rj_obj(); rj_obj_set(op, "txid", rj_str(txid)); rj_obj_set(op, "vout", rj_numf("%lld", vout));
        rj_val* list = rj_arr(); rj_arr_push(list, op); rj_val* opt = rj_obj(); rj_obj_set(opt, "mempool_only", rj_bool(1));
        rj_val* p = rj_arr(); rj_arr_push(p, list); rj_arr_push(p, opt);
        rj_val* sp = 0; long e2 = 0; const char* m2 = 0;
        if (rpc_dispatch("gettxspendingprevout", p, w, &sp, &e2, &m2) && sp && sp->typ == RJ_ARR && sp->nitems && rj_obj_get(sp->items[0], "spendingtxid")){ rj_free(sp); rj_free(p); *result = rj_null(); return 1; }
        if (sp) rj_free(sp);
        rj_free(p);
    }
    /* RPC txid strings are byte-reversed relative to the internal/wire order
     * the LSM store's key uses (matches tx_txid's own output -- see build_
     * utxo.c's doc comment) -- reverse before the lookup. */
    unsigned char txid_wire[32];
    for (int i = 0; i < 32; i++) txid_wire[i] = txid_display[31 - i];

    /* Two ways to reach the UTXO set, and a refusal if neither is available.
     * null is NOT "I cannot say" here -- it means "that output is not
     * unspent", so a server that cannot look must never answer with it. */
    unsigned long long value = 0; unsigned long height = 0, is_coinbase = 0;
    const unsigned char* script = NULL; unsigned long slen = 0;
    unsigned char spkbuf[TXO_SPK_CAP];   /* per-call: the RPC server is threaded */
    long r;
    if (g_utxo_lst) {
        /* in-process handle (the standalone rpcd) */
        r = utxo_lsm_get(g_utxo_lst, g_utxo_u, txid_wire, (unsigned)vout,
                         &value, &height, &is_coinbase, &script, &slen);
        if (r != 1) r = 0;
    } else if (g_txo_query) {
        /* out of process: ask the download worker, which owns the live set.
         * The worker can be mid-rotation; a brief retry turns most transient
         * "did not answer" refusals into answers (2026-08-31: a diagnostic
         * read every busy refusal as "output absent"). */
        r = -1;
        for (int att = 0; att < 3 && r < 0; att++){
            if (att){ struct timespec ts = {0, 150*1000*1000}; nanosleep(&ts, NULL); }
            r = g_txo_query(txid_wire, (unsigned)vout, &value, &height, &is_coinbase,
                            spkbuf, sizeof spkbuf, &slen);
        }
        if (r == 1) script = spkbuf;
    } else {
        r = -1;
    }
    if (r < 0) {
        *ec = -1;
        *em = "gettxout cannot be answered right now: this server has no handle "
              "on the live UTXO set and the download worker that owns it did "
              "not answer. Returning null would claim the output is spent, "
              "which this node has not established";
        return 0;
    }
    if (r != 1 && include_mempool){
        /* not in the confirmed set: an output the mempool created? */
        rj_val* p = rj_arr(); rj_arr_push(p, rj_str(txid)); rj_arr_push(p, rj_numf("%d", 1));
        rj_val* t = 0; long e2 = 0; const char* m2 = 0;
        if (rpc_dispatch("getrawtransaction", p, w, &t, &e2, &m2) && t && t->typ == RJ_OBJ && !rj_obj_get(t, "blockhash")){
            rj_val* vo = rj_obj_get(t, "vout");
            if (vo && vo->typ == RJ_ARR && (size_t)vout < vo->nitems){
                rj_val* o = rj_obj();
                long tip = rpc_chain_tip_height(); unsigned char th[32];
                if (tip >= 0 && rpc_chain_hash_at(tip, th)){ char hx[65]; for (int i = 0; i < 32; i++) sprintf(hx + i*2, "%02x", th[31 - i]); hx[64] = 0; rj_obj_set(o, "bestblock", rj_str(hx)); }
                rj_obj_set(o, "confirmations", rj_num("0"));
                rj_val* v = rj_obj_get(vo->items[vout], "value"); rj_obj_set(o, "value", v ? rj_clone(v) : rj_num("0"));
                rj_val* spk = rj_obj_get(vo->items[vout], "scriptPubKey"); rj_obj_set(o, "scriptPubKey", spk ? rj_clone(spk) : rj_obj());
                rj_obj_set(o, "coinbase", rj_bool(0));
                rj_free(t); rj_free(p); *result = o; return 1;
            }
        }
        if (t) rj_free(t);
        rj_free(p);
    }
    if (r != 1) { *result = rj_null(); return 1; }

    char amt[24]; rpc_amounts((long long)value, amt, sizeof amt);

    rj_val* o = rj_obj();
    /* RPX-4 (audit 2026-09-03): bestblock was the all-zero hash and
     * confirmations was 0, both marked out-of-scope -- while the height the
     * answer needs was already returned by the UTXO query and thrown away
     * ((void)height), and rpc_chain has had the index open the whole time.
     * A caller reading either got a definite wrong value, not a missing one.
     *
     * Core's semantics: bestblock is the tip hash the answer is relative to,
     * and confirmations is tip - height + 1, with 0 for an output that is
     * still in the mempool. This node's gettxout only ever answers from the
     * confirmed set, so the mempool case cannot arise here.
     *
     * If the chain index is not open (rpc_chain_open has not run, or is still
     * loading) the tip is unavailable. Rather than reinstate a zero that reads
     * as a real answer, the two fields are OMITTED -- the same choice WAL-6
     * made for ismine when the wallet cannot answer. */
    { long tip = rpc_chain_tip_height();
      if (tip >= 0 && (long)height <= tip){
          unsigned char th[32];
          if (rpc_chain_hash_at(tip, th)){
              char hx[65]; for (int i = 0; i < 32; i++) sprintf(hx + i*2, "%02x", th[31 - i]);
              hx[64] = 0;
              rj_obj_set(o, "bestblock", rj_str(hx));
          }
          rj_obj_set(o, "confirmations", rj_numf("%ld", tip - (long)height + 1));
      } }
    /* a NUMBER, not a string: Core's ValueFromAmount emits UniValue VNUM and
     * every other amount in this file already uses rj_numf. gettxout was the
     * one holdout, which stayed invisible while it only ever returned null --
     * the first real diff against Core caught it. */
    rj_obj_set(o, "value", rj_numf("%s", amt));
    /* RPX-4: asm and desc were empty strings, though rpc_chain has rendered
     * both for every other output shape since decodepsbt. This is the SAME
     * builder those use (ScriptToUniv with include_hex/include_address and the
     * inferred descriptor), so gettxout's scriptPubKey cannot drift from
     * getrawtransaction's for the same script. */
    rj_obj_set(o, "scriptPubKey",
               slen ? rpc_chain_script_pubkey_json(script, (unsigned long)slen)
                    : rj_obj());
    rj_obj_set(o, "coinbase", rj_bool(is_coinbase != 0));
    *result = o;
    return 1;
}

/* ---- signmessagewithprivkey / verifymessage (pure, no wallet state) --------
 * Core rpc/signmessage.cpp. Both are non-wallet in Core (the scratch oracle
 * serves them), so these are cross-verified against it: a signature ours emits
 * verifies under Core, and Core's verifies under ours. Compact-sig bytes are
 * Core-compatible via msg_sign_core (see wallet_msgsign.c). */
static int cmd_signmessagewithprivkey(const rj_val* params, long* ec, const char** em, rj_val** result){
    const char* wif = rpc_param_str(params, 0, ec, em); if (!wif) return 0;
    const char* msg = rpc_param_str(params, 1, ec, em); if (!msg) return 0;
    unsigned char pay[64]; long pl = 0;
    if (!wallet_base58check_decode(pay, (long)sizeof pay, &pl, wif) || pl < 33 || pay[0] != 0x80){
        *ec = -5; *em = "Invalid private key"; return 0; }
    /* WIF payload: 0x80 | priv[32] | [0x01 if compressed]. msg_sign_core emits
     * the compressed-pubkey header (31..34); an uncompressed WIF would need the
     * 27..30 header, which this path does not produce -- reject it plainly
     * rather than emit a signature that verifies under the wrong address. */
    if (pl == 33){ *ec = -5; *em = "Uncompressed keys are not supported by signmessage"; return 0; }
    if (pl != 34 || pay[33] != 0x01){ *ec = -5; *em = "Invalid private key"; return 0; }
    char sig[96];
    if (msg_sign_core(pay + 1, msg, sig) != 0){ *ec = -5; *em = "Sign failed"; return 0; }
    *result = rj_str(sig);
    return 1;
}
static int cmd_verifymessage(const rj_val* params, long* ec, const char** em, rj_val** result){
    const char* addr = rpc_param_str(params, 0, ec, em); if (!addr) return 0;
    const char* sig  = rpc_param_str(params, 1, ec, em); if (!sig)  return 0;
    const char* msg  = rpc_param_str(params, 2, ec, em); if (!msg)  return 0;
    int r = msg_verify_core(addr, msg, sig);   /* 1 match, 0 no-match, <0 malformed */
    if (r < 0){ *ec = -5; *em = "Malformed base64 encoding"; return 0; }
    *result = rj_bool(r == 1);
    return 1;
}

/* ---- createrawtransaction (pure serialization, no wallet state) ------------
 * Core rpc/rawtransaction.cpp. Builds an unsigned tx from explicit inputs and
 * outputs (no fee/change logic -- that is a funding concern). Non-wallet in
 * Core, so oracle-verifiable byte-for-byte. Default version 2; sequence
 * defaults follow Core: replaceable -> 0xfffffffd, else locktime!=0 ->
 * 0xfffffffe, else 0xffffffff. */
enum { CRT_P2PKH=1, CRT_P2WPKH=2, CRT_P2SH=3, CRT_P2WSH=4, CRT_P2TR=5 };
static long crt_addr_to_spk(const char* addr, unsigned char* spk){
    int type=0; unsigned char ver=0, h160[20], prog[40];
    unsigned long plen=0; int wv=-1;
    if (!wallet_validate_address_ex(addr, &type, &ver, h160, prog, sizeof prog, &plen, &wv)) return 0;
    /* WAL-9: a witness v2..16 output is OP_n PUSH<program>, exactly what Core's
     * WitnessUnknown GetScriptForDestination emits. Refusing to build it is why
     * sendtoaddress answered -5 for an address Core pays. Callers pass a
     * 40-byte spk buffer; OP_n + push-len + 40 is 42, so the two long programs
     * are bounded out rather than overrunning it. */
    if (type == WAL_ADDR_WITNESS_UNKNOWN){
        if (wv < 2 || wv > 16 || plen < 2 || plen > 38) return 0;
        spk[0] = (unsigned char)(0x50 + wv);          /* OP_2 .. OP_16 */
        spk[1] = (unsigned char)plen;
        memcpy(spk + 2, prog, plen);
        return (long)plen + 2;
    }
    switch (type){
        case CRT_P2PKH:  spk[0]=0x76;spk[1]=0xa9;spk[2]=0x14;memcpy(spk+3,h160,20);spk[23]=0x88;spk[24]=0xac;return 25;
        case CRT_P2SH:   spk[0]=0xa9;spk[1]=0x14;memcpy(spk+2,h160,20);spk[22]=0x87;return 23;
        case CRT_P2WPKH: spk[0]=0x00;spk[1]=0x14;memcpy(spk+2,h160,20);return 22;
        case CRT_P2WSH:  spk[0]=0x00;spk[1]=0x20;memcpy(spk+2,prog,32);return 34;
        case CRT_P2TR:   spk[0]=0x51;spk[1]=0x20;memcpy(spk+2,prog,32);return 34;
        default: return 0;
    }
}
/* BTC decimal string -> satoshis; -1 on parse error or >8 decimals. */
/* Exposed below as rpc_amount_to_sat: the spend path in rpc_wallet_ops.c
 * parses the same BTC amount strings, and a second parser that rounded
 * differently would send a different number of satoshis than the caller
 * asked for. */
/* Core's MAX_MONEY: 21,000,000 BTC in satoshis. Nothing above this can ever
 * be a valid amount, so it is the natural place to stop parsing. */
#define CRT_MAX_MONEY 2100000000000000LL
#define CRT_MAX_WHOLE 21000000LL

/* Parse a decimal BTC amount into satoshis; -1 on anything invalid.
 *
 * SECURITY (audit 2026-08-29 finding 5a): `whole` used to accumulate without
 * a bound, so ~19 digits of unauthenticated JSON-RPC input overflowed a
 * signed long long -- undefined behaviour, and in practice a wrap to a
 * negative or arbitrary value. Callers then saw an amount that had passed
 * "parsing" and only sometimes tripped a `<= 0` check afterwards.
 *
 * The bound is applied DURING accumulation, not after: checking the result
 * cannot detect a wrap that has already happened. Core does the same thing in
 * ParseFixedPoint, and rejects rather than saturates -- an amount that is not
 * representable is a malformed request, not a request for the maximum. */
static long long crt_amount_to_sat(const char* s){
    long long whole=0, frac=0; int fdig=0, seen=0;
    const char* p=s; if (*p=='-') return -1;
    while (*p>='0'&&*p<='9'){
        if (whole > CRT_MAX_WHOLE) return -1;      /* refuse before it wraps */
        whole=whole*10+(*p-'0'); p++; seen=1;
    }
    if (*p=='.'){ p++; while (*p>='0'&&*p<='9'){ if (fdig>=8) return -1; frac=frac*10+(*p-'0'); fdig++; p++; seen=1; } }
    if (*p || !seen) return -1;
    while (fdig<8){ frac*=10; fdig++; }
    if (whole > CRT_MAX_WHOLE) return -1;
    { long long sat = whole*100000000LL + frac;
      if (sat > CRT_MAX_MONEY) return -1;          /* 21000000.00000001 etc */
      return sat; }
}

long long rpc_amount_to_sat(const char* s){ return crt_amount_to_sat(s); }
static long crt_varint(unsigned char* o, unsigned long long v){
    if (v<0xfd){ o[0]=(unsigned char)v; return 1; }
    if (v<=0xffff){ o[0]=0xfd; o[1]=(unsigned char)v; o[2]=(unsigned char)(v>>8); return 3; }
    if (v<=0xffffffffULL){ o[0]=0xfe; for(int i=0;i<4;i++) o[1+i]=(unsigned char)(v>>(8*i)); return 5; }
    o[0]=0xff; for(int i=0;i<8;i++) o[1+i]=(unsigned char)(v>>(8*i)); return 9;
}
/* Build the unsigned tx (empty scriptSigs) shared by createrawtransaction and
 * createpsbt. Fills tx (cap >= 131072), sets *out_n / *out_nin / *out_nout.
 * Returns 1, or 0 with *ec / *em. */
/* `cap` is the size of `tx`. RPX-5 (audit 2026-09-03): this function wrote into
 * a 131072-byte caller buffer with NO capacity check anywhere -- safe only
 * because every field it emitted was itself capped, which the OP_RETURN change
 * below removes. The bound is now explicit and covers the inputs too, so a
 * request with enough of them cannot run off the end either. */
#define CRT_NEED(k) do{ if ((long)(k) < 0 || n + (long)(k) > cap){ \
        *ec=-8; *em="Transaction too large for this node's builder"; return 0; } }while(0)
/* createrawtransaction and createpsbt share positions 1-5 exactly:
 *   1 inputs (array)  2 outputs (array|object)  3 locktime (number)
 *   4 replaceable (bool)  5 version (number)
 * and Core checks EVERY position's TYPE before ANY position's VALUE, lowest
 * failing position first. Measured against v31.1, 2026-09-15, for both methods
 * and every JSON type.
 *
 * Positions 3, 4 and 5 had NO type check at all: the body tested
 * `items[n]->typ == RJ_NUM` and fell through to the default when it was not.
 * So `locktime: "500000"` -- a string, an ordinary mistake -- built a
 * transaction with locktime 0 and reported success, and `replaceable: "true"`
 * built a non-replaceable one. That is not a message defect; the node returned
 * a DIFFERENT TRANSACTION from the one asked for, silently.
 *
 * Position 2 is a union (array or object), so Core emits its third message
 * shape there: the bare sentence, no wrapper and no position. A null output
 * argument is a VALUE error with its own text. */
static int crt_typecheck(const rj_val* params, const char* method, int psbt_pos,
                         long* ec, const char** em){
    static char tb[256];
    if (!params || params->typ!=RJ_ARR || params->nitems<2){
        static char ub[96];
        snprintf(ub, sizeof ub, "%s requires inputs and outputs", method);
        *ec=-1; *em=ub; return 0; }
    /* every failing position, in position order, in ONE message */
    rj_typeerrs te; rj_typeerr_init(&te);
    if (params->items[0]->typ!=RJ_ARR)
        rj_typeerr_add(&te, 1, "inputs", params->items[0], "array");
    if (params->nitems>=3 && params->items[2]->typ!=RJ_NULL && params->items[2]->typ!=RJ_NUM)
        rj_typeerr_add(&te, 3, "locktime", params->items[2], "number");
    if (params->nitems>=4 && params->items[3]->typ!=RJ_NULL && params->items[3]->typ!=RJ_BOOL)
        rj_typeerr_add(&te, 4, "replaceable", params->items[3], "bool");
    if (params->nitems>=5 && params->items[4]->typ!=RJ_NULL && params->items[4]->typ!=RJ_NUM)
        rj_typeerr_add(&te, 5, "version", params->items[4], "number");
    if (psbt_pos > 0 && params->nitems > (size_t)(psbt_pos-1) &&
        params->items[psbt_pos-1]->typ!=RJ_NULL && params->items[psbt_pos-1]->typ!=RJ_NUM)
        rj_typeerr_add(&te, psbt_pos, "psbt_version", params->items[psbt_pos-1], "number");
    if (rj_typeerr_fail(&te, ec, em)) return 0;
    /* position 2 is a UNION (array or object), so it is NOT part of the object
     * above -- Core's RPCHelpMan does not type a union, and the body reports it
     * afterwards with the bare sentence. Verified: `createrawtransaction [..] 5
     * "a"` reports Position 3 ALONE, never the bad outputs. */
    if (params->items[1]->typ==RJ_NULL){
        *ec=-8; *em="Invalid parameter, output argument must be non-null"; return 0; }
    if (params->items[1]->typ!=RJ_ARR && params->items[1]->typ!=RJ_OBJ){
        *ec=-3; *em=rj_wrong_type_msg_bare(tb, sizeof tb, params->items[1], "array"); return 0; }
    return 1;
}
static int crt_build_unsigned(const rj_val* params, unsigned char* tx, long cap, long* out_n,
                              size_t* out_nin, size_t* out_nout, long* ec, const char** em){
    if (!crt_typecheck(params, "createrawtransaction", 0, ec, em)) return 0;
    const rj_val* ins = params->items[0];
    const rj_val* outs = params->items[1];
    long long locktime=0;
    if (params->nitems>=3 && params->items[2]->typ==RJ_NUM){
        /* RPX-6 (audit 2026-09-03): this was strtol with no bounds, so a value
         * outside [0, 0xffffffff] was silently truncated to 32 bits and a
         * negative wrapped. Core errors instead. */
        errno = 0;
        char* lend = 0;
        locktime = strtoll(params->items[2]->str, &lend, 10);
        if (errno == ERANGE || (lend && *lend) || locktime < 0 || locktime > 0xffffffffLL){
            *ec=-8; *em="Invalid parameter, locktime out of range"; return 0; }
    }
    int replaceable=1;   /* modern Core defaults to opt-in RBF (replaceable=true) */
    if (params->nitems>=4 && params->items[3]->typ==RJ_BOOL) replaceable=(params->items[3]->str[0]=='1');
    unsigned long defseq = replaceable ? 0xfffffffdUL : (locktime!=0 ? 0xfffffffeUL : 0xffffffffUL);

    /* THE VERSION ARGUMENT WAS IGNORED. createrawtransaction always emitted
     * version 2 whatever position 5 said -- a caller asking for a v3 (TRUC)
     * transaction got a v2 one and no error. createpsbt did honour it, in its
     * own copy of the parse, which also accepted 4 and beyond: Core's standard
     * range is 1..3 (TX_MIN/MAX_STANDARD_VERSION), so this node could build a
     * transaction the network will not relay. Both now go through here.
     *
     * Core parses the argument as uint32 FIRST -- a negative or a value past
     * 0xffffffff is -1 "JSON integer out of range", not -8 -- and range-checks
     * it second. Boundaries measured on the oracle: -1 and 4294967296 give -1;
     * 0, 4, 2147483648 and 4294967295 give -8; 1 and 3 succeed. */
    long version = 2;
    if (params->nitems>=5 && params->items[4]->typ==RJ_NUM){
        errno = 0; char* vend = 0;
        long long v = strtoll(params->items[4]->str, &vend, 10);
        if (errno == ERANGE || (vend && *vend) || v < 0 || v > 0xffffffffLL){
            *ec=-1; *em="JSON integer out of range"; return 0; }
        if (v < 1 || v > 3){
            *ec=-8; *em="Invalid parameter, version out of range(1~3)"; return 0; }
        version = (long)v;
    }
    long n=0;
    tx[n++]=(unsigned char)version; tx[n++]=0; tx[n++]=0; tx[n++]=0;   /* version LE */
    CRT_NEED(9);
    n += crt_varint(tx+n, (unsigned long long)ins->nitems);
    for (size_t i=0;i<ins->nitems;i++){
        const rj_val* in=ins->items[i];
        /* a nested value gets Core's bare sentence: no wrapper, no position */
        if (in->typ!=RJ_OBJ){ static char nb[96];
            *ec=-3; *em=rj_wrong_type_msg_bare(nb, sizeof nb, in, "object"); return 0; }
        rj_val* tid=rj_obj_get(in,"txid"); rj_val* vout=rj_obj_get(in,"vout");
        if (!tid||tid->typ!=RJ_STR||strlen(tid->str)!=64||!vout||vout->typ!=RJ_NUM){
            *ec=-8; *em="Invalid parameter, missing/invalid txid or vout"; return 0; }
        unsigned char id[32];
        if (!hex_to_bytes(id,tid->str,64)){ *ec=-8; *em="txid must be hexadecimal string"; return 0; }
        CRT_NEED(32+4+1+4);
        for (int k=0;k<32;k++) tx[n+k]=id[31-k];               /* display -> wire */
        n+=32;
        unsigned long vo=strtoul(vout->str,0,10);
        tx[n++]=(unsigned char)vo;tx[n++]=(unsigned char)(vo>>8);tx[n++]=(unsigned char)(vo>>16);tx[n++]=(unsigned char)(vo>>24);
        tx[n++]=0;                                             /* empty scriptSig */
        rj_val* seq=rj_obj_get(in,"sequence");
        unsigned long s=(seq&&seq->typ==RJ_NUM)?strtoul(seq->str,0,10):defseq;
        tx[n++]=(unsigned char)s;tx[n++]=(unsigned char)(s>>8);tx[n++]=(unsigned char)(s>>16);tx[n++]=(unsigned char)(s>>24);
    }
    /* outputs: accept either an object {addr:amt,...} or an array of single-key
     * objects (both are valid Core forms). Flatten to (key,val) pairs. */
    const rj_member* omem=NULL; size_t onm=0; const rj_val* oarr=NULL;
    if (outs->typ==RJ_OBJ){ omem=outs->members; onm=outs->nmembers; }
    else if (outs->typ==RJ_ARR){ oarr=outs; onm=outs->nitems; }
    else { *ec=-8; *em="Invalid parameter, expected outputs object or array"; return 0; }
    CRT_NEED(9);
    n += crt_varint(tx+n, (unsigned long long)onm);
    for (size_t i=0;i<onm;i++){
        const char* key; const rj_val* val;
        if (omem){ key=omem[i].key; val=omem[i].val; }
        else { const rj_val* e=oarr->items[i];
               if (e->typ!=RJ_OBJ||e->nmembers<1){ *ec=-8; *em="Invalid output"; return 0; }
               key=e->members[0].key; val=e->members[0].val; }
        if (!strcmp(key,"data")){
            if (val->typ!=RJ_STR){ *ec=-8; *em="Data is not a valid hex-encoded value"; return 0; }
            size_t dl=strlen(val->str); if (dl&1){ *ec=-8; *em="Data hex has odd length"; return 0; }
            /* RPX-5 (audit 2026-09-03): the 80-byte cap was wrong HERE. Core's
             * createrawtransaction builds OP_RETURN <data> for any size --
             * the 80-byte limit is RELAY POLICY, enforced when a transaction
             * is accepted, not by the builder. A raw tx Core will happily
             * construct (to be signed or inspected offline) was refused.
             *
             * The bound is now the caller's buffer, which is what actually
             * constrains us, and the push opcode widens with the data:
             * direct push to 75, PUSHDATA1 to 255, PUSHDATA2 beyond. The old
             * code emitted PUSHDATA1 for anything over 75 and would have
             * written a truncated length byte past 255 -- unreachable then
             * because of the cap it is paired with, which is exactly why both
             * change together. */
            size_t db=dl/2;
            long pfx = (db<=75) ? 1 : (db<=255 ? 2 : 3);
            CRT_NEED(8 + 9 + 1 + pfx + (long)db);
            unsigned char* data = (unsigned char*)malloc(db ? db : 1);
            if (!data){ *ec=-7; *em="oom"; return 0; }
            if (db && !hex_to_bytes(data,val->str,dl)){ free(data); *ec=-8; *em="Invalid data hex"; return 0; }
            for (int k=0;k<8;k++) tx[n++]=0;                   /* value 0 */
            unsigned char* spk = (unsigned char*)malloc((size_t)pfx + 1 + db);
            if (!spk){ free(data); *ec=-7; *em="oom"; return 0; }
            long sl=0; spk[sl++]=0x6a;                          /* OP_RETURN */
            if (db<=75){ spk[sl++]=(unsigned char)db; }
            else if (db<=255){ spk[sl++]=0x4c; spk[sl++]=(unsigned char)db; }
            else { spk[sl++]=0x4d; spk[sl++]=(unsigned char)(db&0xff); spk[sl++]=(unsigned char)(db>>8); }
            memcpy(spk+sl,data,db); sl+=db;
            n+=crt_varint(tx+n,(unsigned long long)sl); memcpy(tx+n,spk,sl); n+=sl;
            free(spk); free(data);
        } else {
            long long sat=(val->typ==RJ_NUM)?crt_amount_to_sat(val->str):-1;
            if (sat<0){ *ec=-3; *em="Invalid amount"; return 0; }
            unsigned char spk[40]; long sl=crt_addr_to_spk(key,spk);
            if (sl==0){ static char e[128]; snprintf(e,sizeof e,"Invalid Bitcoin address: %s",key); *ec=-5; *em=e; return 0; }
            /* RPX-6 (audit 2026-09-03): Core rejects a repeated address. The
             * OBJECT form cannot express one (JSON keys are unique after the
             * parser), but the ARRAY-of-single-key-objects form can, and this
             * emitted the output twice. Quadratic over the outputs, which is
             * what Core does too and is nothing beside the per-output address
             * decode above. Only addresses are compared: several `data`
             * outputs are legal, in Core as here. */
            for (size_t q=0;q<i;q++){
                const char* pk;
                if (omem) pk=omem[q].key;
                else { const rj_val* pe=oarr->items[q];
                       if (pe->typ!=RJ_OBJ||pe->nmembers<1) continue;
                       pk=pe->members[0].key; }
                if (!strcmp(pk,"data")) continue;
                if (!strcmp(pk,key)){
                    static char e2[160];
                    snprintf(e2,sizeof e2,"Invalid parameter, duplicated address: %s",key);
                    *ec=-8; *em=e2; return 0; }
            }
            CRT_NEED(8 + 9 + sl);
            for (int k=0;k<8;k++) tx[n++]=(unsigned char)((unsigned long long)sat>>(8*k));
            n+=crt_varint(tx+n,(unsigned long long)sl); memcpy(tx+n,spk,sl); n+=sl;
        }
    }
    CRT_NEED(4);
    tx[n++]=(unsigned char)locktime;tx[n++]=(unsigned char)(locktime>>8);tx[n++]=(unsigned char)(locktime>>16);tx[n++]=(unsigned char)(locktime>>24);
    *out_n=n; *out_nin=ins->nitems; *out_nout=onm;
    return 1;
}

static int cmd_createrawtransaction(const rj_val* params, long* ec, const char** em, rj_val** result){
    static unsigned char tx[131072]; long n; size_t nin, nout;
    if (!crt_build_unsigned(params, tx, (long)sizeof tx, &n, &nin, &nout, ec, em)) return 0;
    char* hex=malloc((size_t)n*2+1); if (!hex){ *ec=-7; *em="oom"; return 0; }
    bin_to_hex(hex,tx,(size_t)n); *result=rj_str(hex); free(hex);
    return 1;
}

/* base64 (standard alphabet, '=' padding). out must hold ceil(n/3)*4+1. */
static void crt_b64(char* out, const unsigned char* in, long n){
    static const char* B="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    long o=0;
    for (long i=0;i<n;i+=3){
        long r=n-i; unsigned b0=in[i], b1=r>1?in[i+1]:0, b2=r>2?in[i+2]:0;
        out[o++]=B[b0>>2]; out[o++]=B[((b0&3)<<4)|(b1>>4)];
        out[o++]=r>1?B[((b1&15)<<2)|(b2>>6)]:'='; out[o++]=r>2?B[b2&63]:'=';
    }
    out[o]=0;
}

/* createpsbt (Core rpc/rawtransaction.cpp, creator role, PSBT v0 / BIP174):
 * wraps the unsigned tx in PSBT_GLOBAL_UNSIGNED_TX (key 0x00) with empty
 * per-input / per-output maps. Emits the stable BIP174 v0 format (not the
 * master oracle's v2 default). */
static unsigned long srw_varint(const unsigned char* p, unsigned long* consumed);   /* defined below */

/* Wrap an unsigned tx (empty scriptSigs, no witness) as a base64 PSBTv0 with
 * empty input/output maps. Returns malloc'd base64 (caller frees) or NULL. */
static char* psbt_wrap_unsigned(const unsigned char* tx, long n, size_t nin, size_t nout){
    static unsigned char psbt[140000]; long p=0;
    psbt[p++]=0x70; psbt[p++]=0x73; psbt[p++]=0x62; psbt[p++]=0x74; psbt[p++]=0xff;  /* "psbt\xff" */
    psbt[p++]=0x01; psbt[p++]=0x00;                     /* keylen 1, key = PSBT_GLOBAL_UNSIGNED_TX */
    p += crt_varint(psbt+p, (unsigned long long)n);     /* value length = txlen */
    memcpy(psbt+p, tx, n); p += n;                      /* the unsigned tx */
    psbt[p++]=0x00;                                     /* end of global map */
    for (size_t i=0;i<nin;i++)  psbt[p++]=0x00;         /* empty input maps */
    for (size_t i=0;i<nout;i++) psbt[p++]=0x00;         /* empty output maps */
    char* b64=malloc((size_t)((p+2)/3)*4 + 1); if (!b64) return NULL;
    crt_b64(b64, psbt, p); return b64;
}
static void psbt_wr32(unsigned char* p, unsigned v);
static int psbt_version_arg(const rj_val* params, unsigned long idx, int* ver, long* ec, const char** em);
static int psbt_version_type(const rj_val* params, unsigned long idx, long* ec, const char** em);
static char* psbt_wrap_version(const unsigned char* tx, long n, size_t nin, size_t nout, int ver);
static int cmd_createpsbt(const rj_val* params, long* ec, const char** em, rj_val** result){
    static unsigned char tx[131072]; long n; size_t nin, nout;
    /* positions 1-5 are checked before position 6: Core reports the LOWEST
     * failing position, so `createpsbt ... "x" "y"` is Position 5 (version) */
    if (!crt_typecheck(params, "createpsbt", 6, ec, em)) return 0;   /* 1-5 and 6 together */
    if (!crt_build_unsigned(params, tx, (long)sizeof tx, &n, &nin, &nout, ec, em)) return 0;
    int ver; if (!psbt_version_arg(params, 5, &ver, ec, em)) return 0;
    char* b64=psbt_wrap_version(tx,n,nin,nout,ver); if (!b64){ *ec=-7; *em="oom"; return 0; }
    *result=rj_str(b64); free(b64);
    return 1;
}

/* converttopsbt (Core rpc/rawtransaction.cpp): a network-serialized tx -> PSBTv0.
 * Strips input scriptSigs and witnesses to produce the unsigned tx the PSBT
 * wraps. Errors if the tx carries signature data and permitsigdata is false
 * (default), matching Core. */
static int cmd_converttopsbt(const rj_val* params, long* ec, const char** em, rj_val** result){
    if (!psbt_version_type(params, 3, ec, em)) return 0;        /* type before body */
    const char* hex = rpc_param_str(params,0,ec,em); if (!hex) return 0;
    size_t hl=strlen(hex);
    /* RPX-9: this cap is NOT raised to RPC_DECODE_MAX_TX with
     * decoderawtransaction's, deliberately. Everything below writes into the
     * fixed `utx` buffer -- version, per-input stubs, the copied output
     * region, locktime -- with no bounds check anywhere; the 200,000 ceiling
     * IS the bound. Raising the input limit here without first bounds-checking
     * the builder would convert a rejected-too-large into a .bss overrun,
     * which is the SCR-10 shape exactly. decoderawtransaction could be raised
     * safely because it mallocs to size and hands the bytes to rpc_chain's
     * bounds-checked decoder; this one cannot, and bounding the builder is a
     * separate change with its own test. */
    if ((hl&1)||hl/2<10||hl/2>200000){ *ec=-22; *em="TX decode failed"; return 0; }
    unsigned long txlen=(unsigned long)(hl/2);
    static unsigned char raw[200000];
    if (!hex_to_bytes(raw,hex,hl)){ *ec=-22; *em="TX decode failed"; return 0; }
    int permitsig = (params->nitems>=2 && params->items[1]->typ==RJ_BOOL && params->items[1]->str[0]=='1');
    /* parse with bmc_cur_t: version(4) [00 flag] n_in [outpoint(36) ssvarint ss seq(4)]... n_out ... [witness] locktime(4) */
    bmc_cur_t cur;
    bmc_cur_init(&cur, raw, (size_t)txlen);
    if (!bmc_cur_skip(&cur, 4)){ *ec=-22; *em="TX decode failed"; return 0; }
    int segwit = 0;
    if (bmc_cur_rem(&cur) >= 2 && cur.p[0] == 0x00 && cur.p[1] != 0x00){
        if (cur.p[1] != 0x01){ *ec=-22; *em="TX decode failed"; return 0; }
        segwit = 1;
        bmc_cur_skip(&cur, 2);
    }
    uint64_t n_in = 0;
    if (!bmc_cur_cs_relaxed(&cur, &n_in) || n_in > 10000){ *ec=-22; *em="TX decode failed"; return 0; }
    /* build stripped unsigned tx */
    static unsigned char utx[200000]; long u = 0; int had_sig = segwit;
    utx[u++]=raw[0];utx[u++]=raw[1];utx[u++]=raw[2];utx[u++]=raw[3];   /* version */
    u += crt_varint(utx + u, (unsigned long long)n_in);
    for (uint64_t i = 0; i < n_in; i++){
        if (bmc_cur_rem(&cur) < 36 || u + 41 > (long)sizeof utx){ *ec=-22; *em="TX decode failed"; return 0; }
        memcpy(utx + u, cur.p, 36); u += 36;
        bmc_cur_skip(&cur, 36);
        uint64_t ssl = 0;
        if (!bmc_cur_cs_relaxed(&cur, &ssl) || ssl > bmc_cur_rem(&cur)){ *ec=-22; *em="TX decode failed"; return 0; }
        if (ssl > 0) had_sig = 1;
        bmc_cur_skip(&cur, (size_t)ssl);                               /* skip scriptSig */
        utx[u++] = 0x00;                                               /* empty scriptSig */
        if (bmc_cur_rem(&cur) < 4){ *ec=-22; *em="TX decode failed"; return 0; }
        memcpy(utx + u, cur.p, 4); u += 4;                             /* sequence */
        bmc_cur_skip(&cur, 4);
    }
    const unsigned char* outs_start = cur.p;
    uint64_t n_out = 0;
    if (!bmc_cur_cs_relaxed(&cur, &n_out) || n_out > 100000){ *ec=-22; *em="TX decode failed"; return 0; }
    for (uint64_t i = 0; i < n_out; i++){
        uint64_t sl = 0;
        if (!bmc_cur_skip(&cur, 8) || !bmc_cur_cs_relaxed(&cur, &sl) ||
            sl > bmc_cur_rem(&cur) || !bmc_cur_skip(&cur, (size_t)sl)){
            *ec=-22; *em="TX decode failed"; return 0;
        }
    }
    size_t outs_len = (size_t)(cur.p - outs_start);
    if (segwit){
        for (uint64_t i = 0; i < n_in; i++){
            uint64_t wc = 0;
            if (!bmc_cur_cs_relaxed(&cur, &wc) || wc > 100000){ *ec=-22; *em="TX decode failed"; return 0; }
            for (uint64_t j = 0; j < wc; j++){
                uint64_t wl = 0;
                if (!bmc_cur_cs_relaxed(&cur, &wl) || wl > bmc_cur_rem(&cur)){ *ec=-22; *em="TX decode failed"; return 0; }
                bmc_cur_skip(&cur, (size_t)wl);
            }
        }
    }
    if (bmc_cur_rem(&cur) != 4){ *ec=-22; *em="TX decode failed"; return 0; }
    if ((size_t)u + outs_len + 4 > sizeof utx){ *ec=-22; *em="TX decode failed"; return 0; }
    memcpy(utx + u, outs_start, outs_len); u += (long)outs_len;
    memcpy(utx + u, cur.p, 4); u += 4;
    if (had_sig && !permitsig){ *ec=-22; *em="Inputs must not have scriptSigs and scriptWitnesses"; return 0; }
    int ver; if (!psbt_version_arg(params, 3, &ver, ec, em)) return 0;
    char* b64=psbt_wrap_version(utx,u,(size_t)n_in,(size_t)n_out,ver); if (!b64){ *ec=-7; *em="oom"; return 0; }
    *result=rj_str(b64); free(b64);
    return 1;
}

/* base64 decode; returns 1 and sets *outn, or 0 on a bad char. */
static int crt_b64dec(const char* in, unsigned char* out, long cap, long* outn){
    static signed char T[256]; static int init=0;
    if (!init){ for (int i=0;i<256;i++) T[i]=-1;
        const char* B="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for (int i=0;i<64;i++) T[(unsigned char)B[i]]=(signed char)i;
        init=1; }
    unsigned acc=0; int bits=0; long o=0;
    for (const char* q=in; *q; q++){
        if (*q=='=' || *q=='\n' || *q=='\r' || *q==' ') continue;
        signed char v=T[(unsigned char)*q]; if (v<0) return 0;
        acc=(acc<<6)|(unsigned)v; bits+=6;
        if (bits>=8){ bits-=8; if (o<cap) out[o++]=(unsigned char)((acc>>bits)&0xff); }
    }
    *outn=o; return 1;
}
static unsigned long srw_varint(const unsigned char* p, unsigned long* consumed);   /* defined below */

/* decodepsbt (Core rpc/rawtransaction.cpp), PSBT v0 shape: tx (decoded unsigned
 * tx), global_xpubs, psbt_version, proprietary, unknown, inputs[], outputs[].
 * Input/output maps are parsed to Core's field names where recognized; a
 * freshly-created PSBT yields empty per-input/output objects, matching Core. */
static int psbt_field_hex(rj_val* o, const char* name, const unsigned char* v, unsigned long n){
    char* h=malloc(n*2+1); if (!h) return 0; bin_to_hex(h,v,n); rj_obj_set(o,name,rj_str(h)); free(h); return 1;
}
typedef struct { const unsigned char* k; unsigned long kl; const unsigned char* v; unsigned long vl; } psbt_kv;
/* WAL-14 (audit 2026-09-03): the identical unbounded shape psbt_update.c's
 * parse_map had. srw_varint reads up to NINE bytes from a bare pointer, and
 * this walked `p` forward by lengths it never compared with blen, so a PSBT
 * with a 0xff-varint key length ran past the buffer and every later read came
 * from wherever it landed. Bounded the same way.
 *
 * A malformed map reports ZERO entries and consumes the rest of the buffer,
 * rather than the -1 psbt_update.c's parse_map returns. That is deliberate:
 * this function has twenty-four call sites with several different failure
 * conventions, and threading a new negative return through all of them is a
 * far larger and more error-prone change than the bounds themselves. Zero
 * entries lands every caller in its own "missing required field" path, which
 * is the correct answer for a malformed PSBT, and setting *pp to the end
 * stops a later map being parsed from a stale offset. */
static int psbt_srw_varint_b(const unsigned char* p, unsigned long avail,
                             unsigned long* out, unsigned long* cc){
    if (avail < 1) return 0;
    if (p[0] < 0xfd){ *cc=1; *out=p[0]; return 1; }
    if (p[0]==0xfd){ if (avail < 3) return 0; *cc=3;
        *out=(unsigned long)p[1]|((unsigned long)p[2]<<8); return 1; }
    if (p[0]==0xfe){ if (avail < 5) return 0; *cc=5;
        *out=(unsigned long)p[1]|((unsigned long)p[2]<<8)|
             ((unsigned long)p[3]<<16)|((unsigned long)p[4]<<24); return 1; }
    if (avail < 9) return 0;
    *cc=9;
    { unsigned long v=0; for(int i=0;i<8;i++) v|=((unsigned long)p[1+i])<<(8*i); *out=v; }
    return 1;
}
static int psbt_parse_map(const unsigned char* buf, long blen, long* pp, psbt_kv* kvs, int cap){
    int n=0; long p=*pp;
    if (p < 0 || p > blen){ *pp = blen; return 0; }
    while (p<blen){
        unsigned long cc, kl, vl;
        if (!psbt_srw_varint_b(buf+p, (unsigned long)(blen-p), &kl, &cc)) goto bad;
        p += (long)cc;
        if (kl==0){ *pp=p; return n; }
        if (kl > (unsigned long)(blen-p)) goto bad;
        const unsigned char* k=buf+p; p += (long)kl;
        if (!psbt_srw_varint_b(buf+p, (unsigned long)(blen-p), &vl, &cc)) goto bad;
        p += (long)cc;
        if (vl > (unsigned long)(blen-p)) goto bad;
        const unsigned char* v=buf+p; p += (long)vl;
        if(n<cap){ kvs[n].k=k;kvs[n].kl=kl;kvs[n].v=v;kvs[n].vl=vl;n++; }
    }
bad:
    *pp = blen; return 0;
}
static int psbt_union(psbt_kv* dst, int dn, int dcap, const psbt_kv* src, int sn){
    for(int i=0;i<sn && dn<dcap;i++){
        int dup=0; for(int j=0;j<dn;j++) if(dst[j].kl==src[i].kl && !memcmp(dst[j].k,src[i].k,src[i].kl)){ dup=1; break; }
        if(!dup) dst[dn++]=src[i];
    }
    return dn;
}
static long psbt_vilen_u64(unsigned long long v){
    return v < 0xfd ? 1 : v <= 0xffff ? 3 : v <= 0xffffffffULL ? 5 : 9;
}
static long psbt_ser_map_b(unsigned char* out, long cap, const psbt_kv* kvs, int n){
    long o = 0;
    for (int i = 0; i < n; i++){
        long klv = psbt_vilen_u64((unsigned long long)kvs[i].kl);
        long vlv = psbt_vilen_u64((unsigned long long)kvs[i].vl);
        if (o + klv > cap || (unsigned long)(cap - (o + klv)) < kvs[i].kl) return -1;
        o += crt_varint(out + o, (unsigned long long)kvs[i].kl);
        memcpy(out + o, kvs[i].k, kvs[i].kl); o += (long)kvs[i].kl;
        if (o + vlv > cap || (unsigned long)(cap - (o + vlv)) < kvs[i].vl) return -1;
        o += crt_varint(out + o, (unsigned long long)kvs[i].vl);
        if (kvs[i].vl){ memcpy(out + o, kvs[i].v, kvs[i].vl); o += (long)kvs[i].vl; }
    }
    if (o + 1 > cap) return -1;
    out[o++] = 0x00;
    return o;
}

/* BIP174 PSBT_IN_NON_WITNESS_UTXO verifier: strictly parse parent tx (including
 * SegWit framing), compute canonical non-witness txid = sha256d(ver||vin||vout||locktime),
 * assert txid == op[0..31] and vout < n_out, and extract output[vout]. */
extern void sha256_full(unsigned char out[32], const void* msg, unsigned long len);
static int psbt_verify_nwu(const unsigned char* tx, unsigned long len,
                           const unsigned char op[36],
                           unsigned long long* val_out,
                           const unsigned char** spk_out, unsigned long* spklen_out){
    if (!tx || len < 10) return 0;
    unsigned long vout = (unsigned long)op[32] | ((unsigned long)op[33] << 8) |
                         ((unsigned long)op[34] << 16) | ((unsigned long)op[35] << 24);
    bmc_cur_t cur;
    bmc_cur_init(&cur, tx, (size_t)len);
    if (!bmc_cur_skip(&cur, 4)) return 0;
    int is_sw = 0;
    if (bmc_cur_rem(&cur) >= 2 && cur.p[0] == 0x00 && cur.p[1] == 0x01){
        is_sw = 1;
        bmc_cur_skip(&cur, 2);
    }
    size_t body_start = (size_t)(cur.p - tx);
    uint64_t ni = 0;
    if (!bmc_cur_cs_relaxed(&cur, &ni) || ni == 0 || ni > 100000) return 0;
    for (uint64_t i = 0; i < ni; i++){
        uint64_t sl = 0;
        if (!bmc_cur_skip(&cur, 36) || !bmc_cur_cs_relaxed(&cur, &sl) ||
            sl > bmc_cur_rem(&cur) || !bmc_cur_skip(&cur, (size_t)sl) ||
            !bmc_cur_skip(&cur, 4)) return 0;
    }
    uint64_t no = 0;
    if (!bmc_cur_cs_relaxed(&cur, &no) || vout >= no || no > 100000) return 0;
    unsigned long long ov = 0; const unsigned char* os = NULL; unsigned long osl = 0;
    for (uint64_t i = 0; i < no; i++){
        if (bmc_cur_rem(&cur) < 9) return 0;
        unsigned long long v = 0;
        for (int b = 0; b < 8; b++) v |= ((unsigned long long)cur.p[b]) << (8*b);
        bmc_cur_skip(&cur, 8);
        uint64_t sl = 0;
        if (!bmc_cur_cs_relaxed(&cur, &sl) || sl > bmc_cur_rem(&cur)) return 0;
        if (i == vout){ ov = v; os = cur.p; osl = (unsigned long)sl; }
        bmc_cur_skip(&cur, (size_t)sl);
    }
    size_t body_end = (size_t)(cur.p - tx);
    if (is_sw){
        for (uint64_t i = 0; i < ni; i++){
            uint64_t wc = 0;
            if (!bmc_cur_cs_relaxed(&cur, &wc) || wc > 100000) return 0;
            for (uint64_t j = 0; j < wc; j++){
                uint64_t wl = 0;
                if (!bmc_cur_cs_relaxed(&cur, &wl) || wl > bmc_cur_rem(&cur)) return 0;
                bmc_cur_skip(&cur, (size_t)wl);
            }
        }
    }
    if (bmc_cur_rem(&cur) != 4) return 0;
    size_t body_len = body_end - body_start;
    size_t ser_len = 4 + body_len + 4;
    unsigned char sbuf[4096];
    unsigned char* ser = ser_len <= sizeof sbuf ? sbuf : (unsigned char*)malloc(ser_len);
    if (!ser) return 0;
    memcpy(ser, tx, 4);
    memcpy(ser + 4, tx + body_start, body_len);
    memcpy(ser + 4 + body_len, cur.p, 4);
    unsigned char h1[32], tid[32];
    sha256_full(h1, ser, (unsigned long)ser_len);
    sha256_full(tid, h1, 32);
    if (ser != sbuf) free(ser);
    if (memcmp(tid, op, 32) != 0) return 0;
    if (val_out) *val_out = ov;
    if (spk_out) *spk_out = os;
    if (spklen_out) *spklen_out = osl;
    return 1;
}

/* Resolve input UTXO from PSBT input map with full BIP174 validation:
 * - if non_witness_utxo (0x00) is present, its txid MUST equal op[0..31];
 * - if both witness_utxo (0x01) and non_witness_utxo (0x00) are present,
 *   their value and scriptPubKey MUST be byte-identical.
 * Returns 1 if a valid UTXO was resolved, 0 if absent or invalid (*invalid_out=1). */
static int psbt_resolve_utxo(const psbt_kv* kv, int n, const unsigned char op[36],
                             unsigned long long* val_out,
                             const unsigned char** spk_out, unsigned long* spklen_out,
                             int* invalid_out){
    if (invalid_out) *invalid_out = 0;
    const psbt_kv* wu = NULL;
    const psbt_kv* nw = NULL;
    for (int i = 0; i < n; i++){
        if (kv[i].kl == 1 && kv[i].k[0] == 0x01) wu = &kv[i];
        else if (kv[i].kl == 1 && kv[i].k[0] == 0x00) nw = &kv[i];
    }
    unsigned long long w_val = 0, n_val = 0;
    const unsigned char* w_spk = NULL; unsigned long w_sl = 0;
    const unsigned char* n_spk = NULL; unsigned long n_sl = 0;
    int have_wu = 0, have_nw = 0;
    if (wu){
        if (wu->vl < 9){ if (invalid_out) *invalid_out = 1; return 0; }
        bmc_cur_t cur; bmc_cur_init(&cur, wu->v, (size_t)wu->vl);
        for (int b = 0; b < 8; b++) w_val |= ((unsigned long long)cur.p[b]) << (8*b);
        uint64_t sl = 0;
        if (!bmc_cur_skip(&cur, 8) || !bmc_cur_cs_relaxed(&cur, &sl) || sl != bmc_cur_rem(&cur)){
            if (invalid_out) *invalid_out = 1;
            return 0;
        }
        w_spk = cur.p; w_sl = (unsigned long)sl; have_wu = 1;
    }
    if (nw){
        if (!psbt_verify_nwu(nw->v, nw->vl, op, &n_val, &n_spk, &n_sl)){
            if (invalid_out) *invalid_out = 1;
            return 0;
        }
        have_nw = 1;
    }
    if (have_wu && have_nw){
        if (w_val != n_val || w_sl != n_sl || memcmp(w_spk, n_spk, w_sl) != 0){
            if (invalid_out) *invalid_out = 1;
            return 0;
        }
    }
    if (have_wu){
        if (val_out) *val_out = w_val;
        if (spk_out) *spk_out = w_spk;
        if (spklen_out) *spklen_out = w_sl;
        return 1;
    }
    if (have_nw){
        if (val_out) *val_out = n_val;
        if (spk_out) *spk_out = n_spk;
        if (spklen_out) *spklen_out = n_sl;
        return 1;
    }
    return 0;
}
#define PSBT_MAXP 16
#define PSBT_MAXKV 128
#define PSBT_MAXIO 1000
typedef struct {
    const unsigned char* op;      /* 36-byte outpoint */
    const unsigned char* ss;  unsigned long sslen;   /* scriptSig */
    const unsigned char* wit; unsigned long witlen;  /* serialized witness stack */
    unsigned witems;
    unsigned seq;
} crt_in_t;
static int crt_walk(const unsigned char* tx, unsigned long len, crt_in_t* ins, int cap, int* n_in_out, unsigned long* out_start, unsigned long* out_end, int* segwit_out);

#include "rpc_cmd_psbt.h"
#include "rpc_cmd_signing.h"
/* ---- dispatch table ---- */
/* ==== wallet-state RPCs over the transaction journal ======================
 * (wallet_txlog.c: BMCTX v1, append-only, crc-guarded records of every send
 * the wallet made.) VERIFICATION BOUND, stated plainly: there is no oracle
 * wallet to diff against, so these are verified by round-trip -- a journal
 * written through the REAL txlog_append is read back through these RPCs --
 * and the field set is the honest subset the journal actually holds:
 *   - only "send" category records exist (the journal records sends);
 *   - confirmations is 0 and no blockhash/blockheight fields are emitted
 *     (the journal does not track confirmations -- absent, never invented);
 *   - amounts follow Core's sign conventions (send amount and fee negative);
 *   - the journal stores txids in INTERNAL byte order; these RPCs emit
 *     display order like every other txid in the API. */
static void wsl_add_lastprocessedblock(rj_val* o);   /* defined below */
static int wsl_hexb(const char* h, unsigned char* out, int n){
    for (int i=0;i<n;i++){ int a=0,b=0; char c=h[i*2], d=h[i*2+1];
        if(c>='0'&&c<='9')a=c-'0'; else if(c>='a'&&c<='f')a=c-'a'+10; else return 0;
        if(d>='0'&&d<='9')b=d-'0'; else if(d>='a'&&d<='f')b=d-'a'+10; else return 0;
        out[i]=(unsigned char)((a<<4)|b); }
    return 1;
}
typedef struct { unsigned long long ts; unsigned char txid[32];
                 long long amount, fee; unsigned char dest[20];
                 unsigned long inputs; long rawlen; } wsl_rec_t;
static unsigned long wsl_crc(const char* s, long n){
    unsigned long h = 2166136261UL;
    for (long i=0;i<n;i++){ h ^= (unsigned char)s[i]; h *= 16777619UL; }
    return h;
}
/* parse the journal (default path in the daemon's cwd/datadir); crc-bad or
 * torn lines are skipped exactly as the tool-side reader philosophy demands
 * -- a torn record is absent data, not data. Returns records found. */
static int wsl_read(wsl_rec_t* recs, int cap){
    extern const char* rpc_wops_walletdir(void);
    char wdl[600]; snprintf(wdl, sizeof wdl, "%s/bmcwallet.dat.txlog", rpc_wops_walletdir()[0] ? rpc_wops_walletdir() : ".");
    const char* candidates[3] = { wdl, "bmcwallet.dat.txlog", "data/bmcwallet.dat.txlog" };
    FILE* f = 0;
    for (int i=0;i<3 && !f;i++) f = fopen(candidates[i], "r");
    if (!f) return 0;
    char line[600]; int n = 0;
    while (n < cap && fgets(line, sizeof line, f)){
        if (line[0]=='#' || line[0]=='\n' || !strncmp(line,"BMCTX",5)) continue;
        char txh[80], desth[48], crch[16];
        wsl_rec_t r;
        int got = sscanf(line, "%llu sent %79s %lld %lld %47s %lu %ld %15s",
                         &r.ts, txh, &r.amount, &r.fee, desth, &r.inputs, &r.rawlen, crch);
        if (got != 8 || strlen(txh)!=64 || strlen(desth)!=40) continue;
        /* crc over the 8-field prefix exactly as the writer computed it */
        { char pre[512];
          int pl = snprintf(pre, sizeof pre, "%llu sent %s %lld %lld %s %lu %ld",
                            r.ts, txh, r.amount, r.fee, desth, r.inputs, r.rawlen);
          char want[16]; snprintf(want, sizeof want, "%08lx", wsl_crc(pre, pl));
          if (strcmp(want, crch)) continue; }
        if (!wsl_hexb(txh, r.txid, 32) || !wsl_hexb(desth, r.dest, 20)) continue;
        recs[n++] = r;
    }
    fclose(f);
    return n;
}
#define WSL_MAX 4096
static rj_val* wsl_entry(const wsl_rec_t* r, int confs, long blockheight){
    rj_val* e = rj_obj();
    /* dest h160 -> its P2PKH address via the same helper every other RPC uses */
    { unsigned char spk[25];
      spk[0]=0x76; spk[1]=0xa9; spk[2]=0x14; memcpy(spk+3, r->dest, 20); spk[23]=0x88; spk[24]=0xac;
      char addr[128]; addr[0]=0;
      if (wallet_script_to_address(addr, sizeof addr, spk, 25) > 0 && addr[0])
          rj_obj_set(e, "address", rj_str(addr)); }
    rj_obj_set(e, "category", rj_str("send"));
    rj_obj_set(e, "vout", rj_numf("%d", 0));
    { char am[32]; rpc_amounts(-r->amount, am, sizeof am); rj_obj_set(e, "amount", rj_numf("%s", am)); }
    { char fe[32]; rpc_amounts(-r->fee, fe, sizeof fe); rj_obj_set(e, "fee", rj_numf("%s", fe)); }
    rj_obj_set(e, "confirmations", rj_numf("%d", confs));
    if (blockheight >= 0) rj_obj_set(e, "blockheight", rj_numf("%ld", blockheight));
    char hx[65]; static const char* HD="0123456789abcdef";
    for (int k=0;k<32;k++){ unsigned char b=r->txid[31-k]; hx[k*2]=HD[b>>4]; hx[k*2+1]=HD[b&15]; }
    hx[64]=0;
    rj_obj_set(e, "txid", rj_str(hx));
    rj_obj_set(e, "time", rj_numf("%llu", r->ts));
    rj_obj_set(e, "timereceived", rj_numf("%llu", r->ts));
    { rj_val* wc = rj_arr(); rj_obj_set(e, "walletconflicts", wc); }
    { rj_val* mc = rj_arr(); rj_obj_set(e, "mempoolconflicts", mc); }
    rj_obj_set(e, "abandoned", rj_bool(rpc_wops_is_abandoned(hx) ? 1 : 0));
    return e;
}

static rj_val* wsl_scan_entry(const rpc_wops_hist_entry* h, const wsl_rec_t* jrec){
    rj_val* e = rj_obj();
    if (h->address[0]) rj_obj_set(e, "address", rj_str(h->address));
    rj_obj_set(e, "category", rj_str(h->is_send ? "send" : "receive"));
    rj_obj_set(e, "vout", rj_numf("%u", h->vout));
    { char am[32]; rpc_amounts(h->amount, am, sizeof am); rj_obj_set(e, "amount", rj_numf("%s", am)); }
    if (h->is_send && jrec){
        char fe[32]; rpc_amounts(-jrec->fee, fe, sizeof fe);
        rj_obj_set(e, "fee", rj_numf("%s", fe));
    }
    rj_obj_set(e, "confirmations", rj_numf("%d", h->confirmations));
    rj_obj_set(e, "blockheight", rj_numf("%u", h->height));
    char hx[65]; static const char* HD="0123456789abcdef";
    for (int k=0;k<32;k++){ unsigned char b=h->txid[31-k]; hx[k*2]=HD[b>>4]; hx[k*2+1]=HD[b&15]; }
    hx[64]=0;
    rj_obj_set(e, "txid", rj_str(hx));
    if (jrec){
        rj_obj_set(e, "time", rj_numf("%llu", jrec->ts));
        rj_obj_set(e, "timereceived", rj_numf("%llu", jrec->ts));
    }
    { rj_val* wc = rj_arr(); rj_obj_set(e, "walletconflicts", wc); }
    { rj_val* mc = rj_arr(); rj_obj_set(e, "mempoolconflicts", mc); }
    rj_obj_set(e, "abandoned", rj_bool(h->abandoned ? 1 : 0));
    return e;
}

/* listtransactions ("label" count skip): newest LAST like Core; count default
 * 10, skip from the end (Core semantics: the last `count` after skipping
 * `skip` most recent). Merges confirmed walletscan.dat receives/spends with
 * unconfirmed txlog journal sends. */
static int cmd_listtransactions(const rj_val* params, const rpc_wallet* w, long* ec, const char** em, rj_val** result){
    (void)ec; (void)em;
    long count = 10, skip = 0;
    if (params && params->typ==RJ_ARR){
        if (params->nitems>=2 && params->items[1]->typ==RJ_NUM) count = atol(params->items[1]->str);
        if (params->nitems>=3 && params->items[2]->typ==RJ_NUM) skip = atol(params->items[2]->str);
    }
    if (count < 0){ *ec=-8; *em="Negative count"; return 0; }
    if (skip < 0){ *ec=-8; *em="Negative from"; return 0; }
    static wsl_rec_t recs[WSL_MAX];
    int nj = wsl_read(recs, WSL_MAX);
    rpc_wops_hist_entry* shist = NULL;
    long ns = rpc_wops_scan_history(w, &shist);
    if (ns < 0) ns = 0;

    /* Count total merged entries: all confirmed scan entries + unconfirmed txlog entries. */
    unsigned char j_in_scan[WSL_MAX];
    long unconf_j = 0;
    for (int j = 0; j < nj; j++){
        j_in_scan[j] = 0;
        for (long s = 0; s < ns; s++){
            if (shist[s].is_send && memcmp(shist[s].txid, recs[j].txid, 32) == 0){
                j_in_scan[j] = 1;
                break;
            }
        }
        if (!j_in_scan[j]) unconf_j++;
    }
    long total = ns + unconf_j;
    long hi = total - skip;
    long lo = hi - count;
    if (lo < 0) lo = 0;
    if (hi > total) hi = total;
    rj_val* arr = rj_arr();
    long idx = 0;
    for (long s = 0; s < ns; s++, idx++){
        if (idx < lo || idx >= hi) continue;
        const wsl_rec_t* jmatch = NULL;
        if (shist[s].is_send){
            for (int j = nj - 1; j >= 0; j--){
                if (memcmp(recs[j].txid, shist[s].txid, 32) == 0){ jmatch = &recs[j]; break; }
            }
        }
        rj_arr_push(arr, wsl_scan_entry(&shist[s], jmatch));
    }
    for (int j = 0; j < nj; j++){
        if (j_in_scan[j]) continue;
        if (idx >= lo && idx < hi) rj_arr_push(arr, wsl_entry(&recs[j], 0, -1));
        idx++;
    }
    free(shist);
    *result = arr;
    return 1;
}
static int cmd_gettransaction(const rj_val* params, const rpc_wallet* w, long* ec, const char** em, rj_val** result){
    if (!params || params->typ!=RJ_ARR || params->nitems<1 || params->items[0]->typ!=RJ_STR ||
        strlen(params->items[0]->str)!=64){
        *ec=-8; *em="Invalid txid"; return 0; }
    unsigned char want[32];
    { unsigned char disp[32];
      if (!wsl_hexb(params->items[0]->str, disp, 32)){ *ec=-8; *em="Invalid txid"; return 0; }
      for (int i=0;i<32;i++) want[i] = disp[31-i]; }         /* display -> internal */
    int ab = rpc_wops_is_abandoned(params->items[0]->str) ? 1 : 0;
    rpc_wops_hist_entry* shist = NULL;
    long ns = rpc_wops_scan_history(w, &shist);
    if (ns < 0) ns = 0;
    int scan_confs = 0;
    long scan_height = -1;
    int scan_hits = 0;
    for (long s = 0; s < ns; s++){
        if (memcmp(shist[s].txid, want, 32) == 0){
            scan_hits++;
            scan_confs = shist[s].confirmations;
            scan_height = (long)shist[s].height;
        }
    }
    static wsl_rec_t recs[WSL_MAX];
    int n = wsl_read(recs, WSL_MAX);
    for (int i = n-1; i >= 0; i--){
        if (memcmp(recs[i].txid, want, 32)) continue;
        rj_val* o = rj_obj();
        { char am[32]; rpc_amounts(-recs[i].amount, am, sizeof am); rj_obj_set(o, "amount", rj_numf("%s", am)); }
        { char fe[32]; rpc_amounts(-recs[i].fee, fe, sizeof fe); rj_obj_set(o, "fee", rj_numf("%s", fe)); }
        rj_obj_set(o, "confirmations", rj_numf("%d", scan_hits ? scan_confs : 0));
        if (scan_hits && scan_height >= 0) rj_obj_set(o, "blockheight", rj_numf("%ld", scan_height));
        rj_obj_set(o, "txid", rj_str(params->items[0]->str));
        { rj_val* wc = rj_arr(); rj_obj_set(o, "walletconflicts", wc); }
        { rj_val* mc = rj_arr(); rj_obj_set(o, "mempoolconflicts", mc); }
        rj_obj_set(o, "time", rj_numf("%llu", recs[i].ts));
        rj_obj_set(o, "timereceived", rj_numf("%llu", recs[i].ts));
        { rj_val* det = rj_arr();
          rj_val* d = rj_obj();
          { unsigned char spk[25];
            spk[0]=0x76; spk[1]=0xa9; spk[2]=0x14; memcpy(spk+3, recs[i].dest, 20);
            spk[23]=0x88; spk[24]=0xac;
            char addr[128]; addr[0]=0;
            if (wallet_script_to_address(addr, sizeof addr, spk, 25) > 0 && addr[0])
                rj_obj_set(d, "address", rj_str(addr)); }
          rj_obj_set(d, "category", rj_str("send"));
          { char am[32]; rpc_amounts(-(long long)recs[i].amount, am, sizeof am);
            rj_obj_set(d, "amount", rj_numf("%s", am)); }
          rj_obj_set(d, "vout", rj_numf("%d", 0));
          { char fe[32]; rpc_amounts(-(long long)recs[i].fee, fe, sizeof fe);
            rj_obj_set(d, "fee", rj_numf("%s", fe)); }   /* Core: sends only */
          rj_obj_set(d, "abandoned", rj_bool(ab));
          rj_arr_push(det, d);
          rj_obj_set(o, "details", det); }
        { extern int rpc_wops_bump_link(const char*, char*, size_t, char*, size_t);
          char rb[80], rp[80];
          if (rpc_wops_bump_link(params->items[0]->str, rb, sizeof rb, rp, sizeof rp)){
              if (rb[0]) rj_obj_set(o, "replaced_by_txid", rj_str(rb));
              if (rp[0]) rj_obj_set(o, "replaces_txid", rj_str(rp));
          } }
        wsl_add_lastprocessedblock(o);
        free(shist);
        *result = o;
        return 1;
    }
    if (scan_hits > 0){
        long long net = 0;
        rj_val* det = rj_arr();
        for (long s = 0; s < ns; s++){
            if (memcmp(shist[s].txid, want, 32) != 0) continue;
            net += shist[s].amount;
            rj_val* d = rj_obj();
            if (shist[s].address[0]) rj_obj_set(d, "address", rj_str(shist[s].address));
            rj_obj_set(d, "category", rj_str(shist[s].is_send ? "send" : "receive"));
            { char am[32]; rpc_amounts(shist[s].amount, am, sizeof am);
              rj_obj_set(d, "amount", rj_numf("%s", am)); }
            rj_obj_set(d, "vout", rj_numf("%u", shist[s].vout));
            rj_obj_set(d, "abandoned", rj_bool(ab));
            rj_arr_push(det, d);
        }
        rj_val* o = rj_obj();
        { char am[32]; rpc_amounts(net, am, sizeof am); rj_obj_set(o, "amount", rj_numf("%s", am)); }
        rj_obj_set(o, "confirmations", rj_numf("%d", scan_confs));
        if (scan_height >= 0) rj_obj_set(o, "blockheight", rj_numf("%ld", scan_height));
        rj_obj_set(o, "txid", rj_str(params->items[0]->str));
        { rj_val* wc = rj_arr(); rj_obj_set(o, "walletconflicts", wc); }
        { rj_val* mc = rj_arr(); rj_obj_set(o, "mempoolconflicts", mc); }
        rj_obj_set(o, "details", det);
        { extern int rpc_wops_bump_link(const char*, char*, size_t, char*, size_t);
          char rb[80], rp[80];
          if (rpc_wops_bump_link(params->items[0]->str, rb, sizeof rb, rp, sizeof rp)){
              if (rb[0]) rj_obj_set(o, "replaced_by_txid", rj_str(rb));
              if (rp[0]) rj_obj_set(o, "replaces_txid", rj_str(rp));
          } }
        wsl_add_lastprocessedblock(o);
        free(shist);
        *result = o;
        return 1;
    }
    free(shist);
    *ec = -5; *em = "Invalid or non-wallet transaction id";
    return 0;
}
/* Core stamps every wallet answer with the chain state it was computed
 * against (`lastprocessedblock`: hash + height), so a caller can tell a
 * stale reply from a current one. We can supply it honestly -- the chain
 * module owns the tip -- by asking the SAME dispatch a client would, which
 * keeps this a one-way dependency (wallet -> chain) with no new coupling.
 * Omitted entirely if the chain is not open, rather than reported as zero. */
static void wsl_add_lastprocessedblock(rj_val* o){
    rj_val* h = NULL; long ec; const char* em;
    if (rpc_chain_dispatch("getbestblockhash", NULL, &h, &ec, &em) != 1 || !h) return;
    rj_val* c = NULL;
    if (rpc_chain_dispatch("getblockcount", NULL, &c, &ec, &em) != 1 || !c){ rj_free(h); return; }
    rj_val* lpb = rj_obj();
    rj_obj_set(lpb, "hash", rj_str(h->str));
    rj_obj_set(lpb, "height", rj_numf("%s", c->str));
    rj_obj_set(o, "lastprocessedblock", lpb);
    rj_free(h); rj_free(c);
}

/* getwalletinfo -- ORACLE-DIFFED 2026-08-25 against a wallet-enabled Core.
 * The scratch oracle ran with disablewallet=1 until then, which is why this
 * shipped round-trip-verified only; enabling it (one config line -- the
 * binary always had wallet support) turned the hedge into a real diff, and
 * the diff found two things:
 *   1. Core's modern getwalletinfo carries NO balance fields at all --
 *      balance / unconfirmed_balance / immature_balance / paytxfee were
 *      removed when getbalances took over. We were emitting four fields
 *      Core does not have.
 *   2. Core emits blank / birthtime / flags / lastprocessedblock (plus
 *      keypoolsize_hd_internal for wallets using internal keys); we emitted
 *      none of them.
 * Names and shape now follow Core. Values stay ours and honest:
 * walletversion 1 and format "bmc" deliberately say this is our own store,
 * not a Core wallet, and descriptors=false because there is no descriptor
 * wallet here. birthtime/lastprocessedblock are omitted rather than faked --
 * this store records neither.
 *
 * 2026-09-15: the differential reported birthtime as missing. It is NOT a gap:
 * Core emits it only when the wallet HAS one (`if (birthtime != UNKNOWN_TIME)`,
 * wallet.cpp:114), so omitting it where none is recorded is Core's own
 * behaviour. The oracle's wallet happens to have one and this store has no such
 * concept -- a state difference, not a divergence. keypoolsize_hd_internal, in
 * the same report, WAS a real gap: Core pushes that one unconditionally. */
static int cmd_getwalletinfo(const rpc_wallet* w, rj_val** result){
    static wsl_rec_t recs[WSL_MAX];
    int n = wsl_read(recs, WSL_MAX);
    rj_val* o = rj_obj();
    { extern const char* rpc_wops_active_wallet_name(void);
      const char* wn = rpc_wops_active_wallet_name();
      rj_obj_set(o, "walletname", rj_str(wn ? wn : "")); }
    rj_obj_set(o, "walletversion", rj_numf("%d", 1));
    rj_obj_set(o, "format", rj_str("bmc"));
    rj_obj_set(o, "txcount", rj_numf("%d", n));
    rj_obj_set(o, "keypoolsize", rj_numf("%d", 0));
    /* Core emits keypoolsize_hd_internal UNCONDITIONALLY, immediately after
     * keypoolsize (wallet/rpc/wallet.cpp:96) -- its RPCResult marks it optional
     * but the code always pushes it. This store pre-generates no keys at all,
     * so both figures are zero; emitting one and omitting the other made the
     * pair look like a wallet that has an external keypool and no internal one,
     * which is a different claim from "no keypool". Found 2026-09-15 by the RPC
     * shape differential, once a wallet was loaded on the oracle. */
    rj_obj_set(o, "keypoolsize_hd_internal", rj_numf("%d", 0));
    rj_obj_set(o, "private_keys_enabled", rj_bool(w && w->seed ? 1 : 0));
    { extern int rpc_wops_avoid_reuse(void);
      rj_obj_set(o, "avoid_reuse", rj_bool(rpc_wops_avoid_reuse() ? 1 : 0)); }
    { long long sdur = 0; double sprog = 0.0;
      if (rpc_wops_rescan_status(&sdur, &sprog)){
          rj_val* sc = rj_obj();
          rj_obj_set(sc, "duration", rj_numf("%lld", sdur));
          rj_obj_set(sc, "progress", rj_numf("%.6f", sprog));
          rj_obj_set(o, "scanning", sc);
      } else {
          rj_obj_set(o, "scanning", rj_bool(0));
      } }
    { extern int rpc_wops_watchonly(void);
      rj_obj_set(o, "descriptors", rj_bool(rpc_wops_watchonly() ? 1 : 0)); }
    rj_obj_set(o, "external_signer", rj_bool(0));
    rj_obj_set(o, "blank", rj_bool(w && w->seed ? 0 : 1));
    { rj_val* fl = rj_arr(); rj_obj_set(o, "flags", fl); }
    wsl_add_lastprocessedblock(o);
    *result = o;
    return 1;
}

/* getbalances -- where Core keeps balances now (the fields removed from
 * getwalletinfo above). mine.{trusted,untrusted_pending,immature,
 * nonmempool}: the injected UTXO set is by definition confirmed and
 * spendable, so it lands in `trusted`; the rest are zero because this node
 * tracks no wallet mempool -- stated, not guessed. */
static int cmd_getbalances(const rpc_wallet* w, rj_val** result){
    unsigned long long trusted = 0, immature = 0, pending = 0;
    rpc_wops_coin* coins = (rpc_wops_coin*)malloc(WOP_COIN_CAP * sizeof *coins);
    int n = coins ? rpc_wops_wallet_coins(w ? w->seed : NULL, coins, WOP_COIN_CAP) : -1;
    if (n >= 0){
        long tip = rpc_wops_tip_height();
        if (tip < 0) tip = rpc_chain_tip_height();
        for (int i = 0; i < n; i++){
            if (wallet_coin_mature(&coins[i], tip)) trusted += coins[i].value;
            else immature += coins[i].value;
        }
        pending = rpc_wops_mempool_pending(w);
    } else if (w) {
        for (unsigned long i = 0; i < w->utxo_n; i++) trusted += w->utxo_val[i];
    }
    free(coins);
    rj_val* o = rj_obj();
    rj_val* mine = rj_obj();
    { char am[32]; rpc_amounts((long long)trusted, am, sizeof am);
      rj_obj_set(mine, "trusted", rj_numf("%s", am)); }
    { char am[32]; rpc_amounts((long long)pending, am, sizeof am);
      rj_obj_set(mine, "untrusted_pending", rj_numf("%s", am)); }
    { char am[32]; rpc_amounts((long long)immature, am, sizeof am);
      rj_obj_set(mine, "immature", rj_numf("%s", am)); }
    rj_obj_set(mine, "nonmempool", rj_numf("%.8f", 0.0));
    rj_obj_set(o, "mine", mine);
    wsl_add_lastprocessedblock(o);
    *result = o;
    return 1;
}

/* ==== signrawtransactionwithwallet ========================================
 * Core: sign whatever inputs of a raw tx the WALLET holds keys for, and
 * report per-input errors for the rest. That is exactly
 * signrawtransactionwithkey with the key list sourced from the wallet
 * instead of the caller, so this builds the key list and delegates rather
 * than growing a second signer that could drift from the first. The
 * delegate already handles legacy, P2SH, BIP143 v0 and P2SH-wrapped v0, so
 * nothing is lost by the reuse.
 *
 * BOUNDED KEY WINDOW. The wallet derives keys on demand, so "the wallet's
 * keys" is not a finite set. getnewaddress/getrawchangeaddress hand out
 * index 0, and the CLI can be asked for an explicit index, so the window is
 * indexes 0..SRWW_WINDOW-1 across both the receive and change branches.
 * An input funded beyond that window is NOT silently skipped -- it lands in
 * the `errors` array with complete:false, which is Core's own shape for an
 * input it could not sign. */
/* On-demand signing helper: encode compressed WIF, deduplicate into `keys`,
 * and scrub stack key material immediately. */
static void srww_wif(char out[64], const unsigned char priv[32]){
    unsigned char pay[34];
    pay[0] = 0x80; memcpy(pay + 1, priv, 32); pay[33] = 0x01;   /* compressed */
    base58check_encode(out, pay, 34);
    secure_zero(pay, sizeof pay);
}

static void srww_push_priv(rj_val* keys, const unsigned char priv[32]){
    char wif[64];
    srww_wif(wif, priv);
    int dup = 0;
    for (size_t i = 0; i < keys->nitems; i++){
        if (keys->items[i] && keys->items[i]->typ == RJ_STR && keys->items[i]->str &&
            !strcmp(keys->items[i]->str, wif)){ dup = 1; break; }
    }
    if (!dup) rj_arr_push(keys, rj_str(wif));
    secure_zero(wif, sizeof wif);
}

/* Scan pushdata ops in a redeemScript / witnessScript for any 33-byte compressed
 * pubkey belonging to the wallet, deriving its private key on demand. */
static void srww_scan_script_keys(rj_val* keys, const rpc_wallet* w,
                                  const unsigned char* sc, size_t sclen){
    unsigned char priv[32];
    if (rpc_wops_derive_priv_for_spk(w, sc, (unsigned long)sclen, priv)){
        srww_push_priv(keys, priv);
        secure_zero(priv, sizeof priv);
    }
    size_t p = 0;
    while (p < sclen){
        unsigned char op = sc[p++];
        size_t push = 0;
        if (op >= 1 && op <= 75) push = op;
        else if (op == 0x4c && p + 1 <= sclen){ push = sc[p]; p += 1; }
        else if (op == 0x4d && p + 2 <= sclen){ push = (size_t)sc[p] | ((size_t)sc[p+1] << 8); p += 2; }
        else if (op == 0x4e && p + 4 <= sclen){
            push = (size_t)sc[p] | ((size_t)sc[p+1] << 8) | ((size_t)sc[p+2] << 16) | ((size_t)sc[p+3] << 24);
            p += 4;
        } else continue;
        if (push > sclen - p) break;
        if (push == 33 && (sc[p] == 0x02 || sc[p] == 0x03)){
            if (rpc_wops_derive_priv_for_pubkey(w, sc + p, priv)){
                srww_push_priv(keys, priv);
                secure_zero(priv, sizeof priv);
            }
        }
        p += push;
    }
}

static int cmd_signrawtransactionwithwallet(const rj_val* params, const rpc_wallet* w,
                                            long* ec, const char** em, rj_val** result){
    if (!params || params->typ != RJ_ARR || params->nitems < 1 ||
        params->items[0]->typ != RJ_STR){
        *ec = -8; *em = "Invalid parameters, expected a raw transaction hex string"; return 0; }
    if (!w || !w->seed){ *ec = RPC_NO_WALLET_CODE; *em = RPC_NO_WALLET_MSG; return 0; }

    /* Build prevtxs first (caller-provided + synthesized from wallet scan),
     * then derive ONLY the private keys actually referenced by this transaction's
     * inputs, prevtx scripts, and BIP32 origins (scales to arbitrary dynamic gap
     * limits with zero 800-WIF heap spray). */
    rj_val* keys = rj_arr();
    rj_val* pv = (params->nitems >= 2 && params->items[1]->typ == RJ_ARR)
                 ? rj_clone(params->items[1]) : rj_arr();

    {
        const char* hx = params->items[0]->str;
        size_t hl2 = strlen(hx);
        if (!(hl2 & 1) && hl2/2 >= 10 && hl2/2 <= 200000){
            static unsigned char txb[200000];
            if (hex_to_bytes(txb, hx, hl2)){
                unsigned long tl = (unsigned long)(hl2/2), q = 4, cc2;
                if (tl > 6 && txb[4] == 0x00 && txb[5] == 0x01) q = 6;
                unsigned long ni = srw_varint(txb + q, &cc2); q += cc2;
                for (unsigned long i = 0; i < ni && ni <= 10000; i++){
                    if (q + 36 > tl) break;
                    const unsigned char* op = txb + q;
                    unsigned int vo = (unsigned int)op[32] | ((unsigned int)op[33]<<8) |
                                      ((unsigned int)op[34]<<16) | ((unsigned int)op[35]<<24);
                    /* Derive exact key for any wallet-owned outpoint directly from scan metadata. */
                    unsigned char priv[32];
                    if (rpc_wops_derive_priv_for_outpoint(w, op, vo, priv)){
                        srww_push_priv(keys, priv);
                        secure_zero(priv, sizeof priv);
                    }
                    unsigned long long val; unsigned char cspk[34], crd[22]; unsigned long cspkl = 0, crdl = 0;
                    if (rpc_wops_own_coin_spk(w->seed, op, vo, &val, cspk, &cspkl, crd, &crdl)){
                        /* skip if the caller already supplied this outpoint */
                        char tid[65];
                        for (int k = 0; k < 32; k++){
                            static const char* H = "0123456789abcdef";
                            unsigned char b = op[31-k];
                            tid[k*2] = H[b>>4]; tid[k*2+1] = H[b&15];
                        }
                        tid[64] = 0;
                        int have = 0;
                        for (size_t j = 0; j < pv->nitems; j++){
                            rj_val* t = rj_obj_get(pv->items[j], "txid");
                            rj_val* v2 = rj_obj_get(pv->items[j], "vout");
                            if (t && v2 && !strcmp(t->str, tid) &&
                                (unsigned int)atol(v2->str) == vo){ have = 1; break; }
                        }
                        if (!have){
                            rj_val* e = rj_obj();
                            rj_obj_set(e, "txid", rj_str(tid));
                            rj_obj_set(e, "vout", rj_numf("%u", vo));
                            { char spkh[72]; bin_to_hex(spkh, cspk, cspkl);
                              rj_obj_set(e, "scriptPubKey", rj_str(spkh)); }
                            if (crdl){ char rdh[48]; bin_to_hex(rdh, crd, crdl); rj_obj_set(e, "redeemScript", rj_str(rdh)); }
                            { char am[32]; rpc_amounts((long long)val, am, sizeof am);
                              rj_obj_set(e, "amount", rj_numf("%s", am)); }
                            rj_arr_push(pv, e);
                        }
                    }
                    q += 36;
                    unsigned long sl2 = srw_varint(txb + q, &cc2); q += cc2 + sl2 + 4;
                    if (q > tl) break;
                }
            }
        }
    }

    /* Resolve private keys on demand for every prevtx scriptPubKey, redeemScript,
     * witnessScript, and matching BIP32/Taproot key origin. */
    {
        extern int rpc_wops_master_fp(const void* seed, char out[9]);
        extern int bip32_derive_path(unsigned char k[32], unsigned char c[32], const unsigned char* seed, long seedlen, const unsigned* indexes, long n);
        char myfp[9]; if (!rpc_wops_master_fp(w->seed, myfp)) myfp[0] = 0;
        int added_orig = 0;
        for (unsigned long i = 0; i < pv->nitems; i++){
            const rj_val* e = pv->items[i]; if (!e || e->typ != RJ_OBJ) continue;
            rj_val* spk = rj_obj_get(e, "scriptPubKey");
            if (spk && spk->typ == RJ_STR && spk->str){
                size_t hl = strlen(spk->str);
                if (!(hl & 1) && hl > 0 && hl/2 <= 128){
                    unsigned char sb[128], priv[32];
                    if (hex_to_bytes(sb, spk->str, hl) &&
                        rpc_wops_derive_priv_for_spk(w, sb, (unsigned long)(hl/2), priv)){
                        srww_push_priv(keys, priv);
                        secure_zero(priv, sizeof priv);
                    }
                }
            }
            const char* sf[2] = { "redeemScript", "witnessScript" };
            for (int f = 0; f < 2; f++){
                rj_val* rs = rj_obj_get(e, sf[f]);
                if (rs && rs->typ == RJ_STR && rs->str){
                    size_t hl = strlen(rs->str);
                    if (!(hl & 1) && hl > 0 && hl/2 <= 4096){
                        unsigned char* rb = malloc(hl/2);
                        if (rb){
                            if (hex_to_bytes(rb, rs->str, hl))
                                srww_scan_script_keys(keys, w, rb, hl/2);
                            free(rb);
                        }
                    }
                }
            }
            const char* of[2] = { "tapBip32", "bip32Deriv" };
            for (int f = 0; f < 2; f++){
                rj_val* tb = rj_obj_get(e, of[f]); if (!tb || tb->typ != RJ_ARR) continue;
                for (unsigned long q = 0; q < tb->nitems && added_orig < 64; q++){
                    rj_val* d = tb->items[q]; if (!d || d->typ != RJ_OBJ) continue;
                    rj_val* fp = rj_obj_get(d, "fingerprint"); rj_val* pa = rj_obj_get(d, "path");
                    if (!fp || fp->typ != RJ_STR || !myfp[0] || strcmp(fp->str, myfp) || !pa || pa->typ != RJ_ARR || pa->nitems > 32) continue;
                    unsigned path[32]; int n = 0;
                    for (unsigned long z = 0; z < pa->nitems; z++){ if (pa->items[z]->typ != RJ_NUM) break; path[n++] = (unsigned)strtoul(pa->items[z]->str, 0, 10); }
                    if ((unsigned long)n != pa->nitems) continue;
                    unsigned char k[32], c[32];
                    if (bip32_derive_path(k, c, w->seed, 64, path, n) == 1){
                        srww_push_priv(keys, k);
                        added_orig++;
                    }
                    secure_zero(k, sizeof k);
                    secure_zero(c, sizeof c);
                }
            }
        }
    }

    rj_val* fwd = rj_arr();
    rj_arr_push(fwd, rj_str(params->items[0]->str));
    rj_arr_push(fwd, keys);
    rj_arr_push(fwd, pv);
    if (params->nitems >= 3 && params->items[2]->typ == RJ_STR)
        rj_arr_push(fwd, rj_str(params->items[2]->str));

    int rc = cmd_signrawtransactionwithkey(fwd, ec, em, result);
    rj_free(fwd);
    return rc;
}

/* ==== simulaterawtransaction =============================================
 * Core: the net balance change these transactions would cause for THIS
 * wallet. Uses the wallet's sorted public keyset (no private key derivation). */

static int simraw_is_ours_spk(const rpc_wallet* w, const unsigned char* spk, unsigned long spklen){
    return rpc_wops_spk_is_ours(w, spk, spklen);
}

static int cmd_simulaterawtransaction(const rj_val* params, const rpc_wallet* w,
                                      long* ec, const char** em, rj_val** result){
    if (!params || params->typ != RJ_ARR || params->nitems < 1 ||
        params->items[0]->typ != RJ_ARR){
        *ec = -8; *em = "Invalid parameters, expected an array of raw transactions"; return 0; }
    if (!w || !w->seed){ *ec = RPC_NO_WALLET_CODE; *em = RPC_NO_WALLET_MSG; return 0; }
    const rj_val* list = params->items[0];
    long long delta = 0;
    for (size_t t = 0; t < list->nitems; t++){
        if (list->items[t]->typ != RJ_STR){ *ec = -22; *em = "TX decode failed"; return 0; }
        const char* hx = list->items[t]->str; size_t hl = strlen(hx);
        if ((hl & 1) || hl/2 < 10 || hl/2 > 400000){ *ec = -22; *em = "TX decode failed"; return 0; }
        unsigned long txlen = (unsigned long)(hl/2);
        unsigned char* tx = malloc(txlen);
        if (!tx){ *ec = -7; *em = "oom"; return 0; }
        if (!hex_to_bytes(tx, hx, hl)){ free(tx); *ec = -22; *em = "TX decode failed"; return 0; }

        bmc_cur_t cur;
        bmc_cur_init(&cur, tx, txlen);
        if (!bmc_cur_skip(&cur, 4)){ free(tx); *ec = -22; *em = "TX decode failed"; return 0; }
        if (bmc_cur_rem(&cur) >= 2 && cur.p[0] == 0x00 && cur.p[1] == 0x01) (void)bmc_cur_skip(&cur, 2);
        uint64_t n_in = 0;
        if (!bmc_cur_cs_relaxed(&cur, &n_in) || n_in == 0 || n_in > 100000){ free(tx); *ec = -22; *em = "TX decode failed"; return 0; }
        for (uint64_t i = 0; i < n_in; i++){
            const unsigned char* op = NULL;
            if (!bmc_cur_bytes(&cur, 36, &op)){ free(tx); *ec = -22; *em = "TX decode failed"; return 0; }
            unsigned long vo = (unsigned long)op[32] | ((unsigned long)op[33]<<8) |
                               ((unsigned long)op[34]<<16) | ((unsigned long)op[35]<<24);
            /* rpc_wallet.utxo_txid is in DISPLAY order -- rpc_commands and
             * the transport test both render it forward with bin_to_hex to
             * produce the txid a caller sees. The outpoint in the raw tx is
             * in wire order, so it has to be reversed before comparing;
             * comparing them directly would silently never match and report
             * every spend of our own coins as a zero balance change. */
            unsigned char disp[32];
            for (int b = 0; b < 32; b++) disp[b] = op[31-b];
            for (unsigned long u = 0; u < w->utxo_n; u++)
                if (w->utxo_idx[u] == vo && !memcmp(w->utxo_txid[u], disp, 32)){
                    delta -= (long long)w->utxo_val[u]; break; }
            uint64_t ssl = 0;
            if (!bmc_cur_cs_relaxed(&cur, &ssl) || ssl > bmc_cur_rem(&cur) ||
                !bmc_cur_skip(&cur, (size_t)ssl) || !bmc_cur_skip(&cur, 4)){
                free(tx); *ec = -22; *em = "TX decode failed"; return 0;
            }
        }
        uint64_t n_out = 0;
        if (!bmc_cur_cs_relaxed(&cur, &n_out) || n_out > 100000){ free(tx); *ec = -22; *em = "TX decode failed"; return 0; }
        for (uint64_t i = 0; i < n_out; i++){
            uint64_t val = 0, sl = 0;
            const unsigned char* spk = NULL;
            if (!bmc_cur_u64le(&cur, &val) || !bmc_cur_cs_relaxed(&cur, &sl) ||
                sl > bmc_cur_rem(&cur) || !bmc_cur_bytes(&cur, (size_t)sl, &spk)){
                free(tx); *ec = -22; *em = "TX decode failed"; return 0;
            }
            if (simraw_is_ours_spk(w, spk, (unsigned long)sl)) delta += (long long)val;
        }
        free(tx);
    }
    rj_val* o = rj_obj();
    char am[32]; rpc_amounts(delta, am, sizeof am);
    rj_obj_set(o, "balance_change", rj_numf("%s", am));
    *result = o;
    return 1;
}

/* ==== combinerawtransaction ==============================================
 * Core merges SIGNATURE DATA across partially signed copies of the same
 * transaction, which for a multisig input means combining individual
 * signatures out of several scriptSigs -- that is the signature-combiner in
 * Core's ProduceSignature, which this node does not have.
 *
 * So this implements the case it can do exactly, and REFUSES the case it
 * cannot rather than doing it wrongly: for each input, if at most one of the
 * supplied transactions carries signature data, that one is taken. If two
 * carry DIFFERENT non-empty data for the same input, combining them requires
 * the merger, and silently keeping one would hand back a transaction missing
 * signatures that the caller supplied -- so it errors and points at
 * combinepsbt, which merges properly at the PSBT level. */


/* Walk a raw tx into inputs + the outputs/locktime tail. 0 on malformed. */
static int crt_walk(const unsigned char* tx, unsigned long len, crt_in_t* ins, int cap,
                    int* n_in_out, unsigned long* out_start, unsigned long* out_end,
                    int* segwit_out){
    if (len < 10) return 0;
    bmc_cur_t cur;
    bmc_cur_init(&cur, tx, len);
    if (!bmc_cur_skip(&cur, 4)) return 0;
    int segwit = (bmc_cur_rem(&cur) >= 2 && cur.p[0] == 0x00 && cur.p[1] == 0x01);
    if (segwit) (void)bmc_cur_skip(&cur, 2);
    uint64_t n_in = 0;
    if (!bmc_cur_cs_relaxed(&cur, &n_in)) return 0;
    /* A zero-input transaction is not valid on the network, but it IS a valid
     * thing to wrap in a PSBT: `createpsbt [] {}` builds an empty template to
     * be funded later, and Core answers it with a well-formed PSBT. Refusing
     * n_in == 0 here made the PSBTv2 conversion fail, and createpsbt reported
     * "oom" (error -7) for a request that was never about memory. Found
     * 2026-09-14 by extending the RPC shape differential past its first 64
     * methods. Only the CAP is a real bound. */
    if (n_in > (uint64_t)cap) return 0;
    for (uint64_t i = 0; i < n_in; i++){
        const unsigned char* op = NULL;
        const unsigned char* ss = NULL;
        uint64_t sl = 0;
        uint32_t seq = 0;
        if (!bmc_cur_bytes(&cur, 36, &op) || !bmc_cur_cs_relaxed(&cur, &sl) ||
            sl > bmc_cur_rem(&cur) || !bmc_cur_bytes(&cur, (size_t)sl, &ss) ||
            !bmc_cur_u32le(&cur, &seq)) return 0;
        ins[i].op = op;
        ins[i].ss = ss; ins[i].sslen = (unsigned long)sl;
        ins[i].seq = seq;
        ins[i].wit = NULL; ins[i].witlen = 0; ins[i].witems = 0;
    }
    *out_start = (unsigned long)(cur.p - tx);
    uint64_t n_out = 0;
    if (!bmc_cur_cs_relaxed(&cur, &n_out)) return 0;
    for (uint64_t i = 0; i < n_out; i++){
        uint64_t sl = 0;
        if (!bmc_cur_skip(&cur, 8) || !bmc_cur_cs_relaxed(&cur, &sl) ||
            sl > bmc_cur_rem(&cur) || !bmc_cur_skip(&cur, (size_t)sl)) return 0;
    }
    *out_end = (unsigned long)(cur.p - tx);
    if (segwit){
        for (uint64_t i = 0; i < n_in; i++){
            const unsigned char* wstart = cur.p;
            uint64_t items = 0;
            if (!bmc_cur_cs_relaxed(&cur, &items)) return 0;
            for (uint64_t k = 0; k < items; k++){
                uint64_t il = 0;
                if (!bmc_cur_cs_relaxed(&cur, &il) || il > bmc_cur_rem(&cur) ||
                    !bmc_cur_skip(&cur, (size_t)il)) return 0;
            }
            ins[i].wit = wstart; ins[i].witlen = (unsigned long)(cur.p - wstart);
            ins[i].witems = (unsigned)items;
        }
    }
    if (bmc_cur_rem(&cur) < 4) return 0;
    *n_in_out = (int)n_in;
    *segwit_out = segwit;
    return 1;
}

#define CRT_MAXTX 16
#define CRT_MAXIN 1000

static int cmd_combinerawtransaction(const rj_val* params, long* ec, const char** em, rj_val** result){
    if (!params || params->typ != RJ_ARR || params->nitems < 1 ||
        params->items[0]->typ != RJ_ARR || params->items[0]->nitems < 1){
        *ec = -8; *em = "Invalid parameter, expected an array of hex transactions"; return 0; }
    const rj_val* arr = params->items[0];
    if (arr->nitems > CRT_MAXTX){
        *ec = -8; *em = "Too many transactions to combine"; return 0; }
    static unsigned char bufs[CRT_MAXTX][200000]; unsigned long blen[CRT_MAXTX];
    static crt_in_t ins[CRT_MAXTX][CRT_MAXIN];
    int n_in[CRT_MAXTX], segwit[CRT_MAXTX];
    unsigned long ostart[CRT_MAXTX], oend[CRT_MAXTX];
    int np = (int)arr->nitems;
    for (int i = 0; i < np; i++){
        if (arr->items[i]->typ != RJ_STR){ *ec = -22; *em = "TX decode failed"; return 0; }
        const char* h = arr->items[i]->str; size_t hl = strlen(h);
        if ((hl & 1) || hl/2 < 10 || hl/2 > sizeof bufs[0]){ *ec = -22; *em = "TX decode failed"; return 0; }
        blen[i] = (unsigned long)(hl/2);
        if (!hex_to_bytes(bufs[i], h, hl)){ *ec = -22; *em = "TX decode failed"; return 0; }
        if (!crt_walk(bufs[i], blen[i], ins[i], CRT_MAXIN, &n_in[i], &ostart[i], &oend[i], &segwit[i])){
            *ec = -22; *em = "TX decode failed"; return 0; }
        if (i > 0){
            if (n_in[i] != n_in[0]){ *ec = -8; *em = "Input txids and vouts must match across all transactions"; return 0; }
            for (int k = 0; k < n_in[0]; k++)
                if (memcmp(ins[i][k].op, ins[0][k].op, 36)){
                    *ec = -8; *em = "Input txids and vouts must match across all transactions"; return 0; }
            if (oend[i] - ostart[i] != oend[0] - ostart[0] ||
                memcmp(bufs[i] + ostart[i], bufs[0] + ostart[0], oend[0] - ostart[0])){
                *ec = -8; *em = "Outputs must match across all transactions"; return 0; }
        }
    }
    /* pick the signature data per input */
    int pick[CRT_MAXIN];
    for (int k = 0; k < n_in[0]; k++){
        int chosen = -1;
        for (int i = 0; i < np; i++){
            if (ins[i][k].sslen == 0 && ins[i][k].witlen <= 1) continue;   /* empty */
            if (chosen < 0){ chosen = i; continue; }
            /* a second non-empty candidate: identical is fine, different is
             * the merge case this node cannot perform */
            const crt_in_t* a = &ins[chosen][k]; const crt_in_t* b = &ins[i][k];
            if (a->sslen == b->sslen && !memcmp(a->ss, b->ss, a->sslen) &&
                a->witlen == b->witlen &&
                (a->witlen == 0 || !memcmp(a->wit, b->wit, a->witlen))) continue;
            *ec = -22;
            *em = "two of these transactions carry DIFFERENT signatures for the same "
                  "input. Merging them needs the signature combiner (for multisig, "
                  "assembling separate signatures into one scriptSig), which this node "
                  "does not implement -- keeping one would silently discard the other. "
                  "Use combinepsbt, which merges partial signatures properly";
            return 0;
        }
        pick[k] = chosen < 0 ? 0 : chosen;
    }
    /* serialize: base tx 0's version/outputs/locktime, chosen input data */
    int any_wit = 0;
    for (int k = 0; k < n_in[0]; k++) if (ins[pick[k]][k].witlen > 1) any_wit = 1;
    static unsigned char out[220000]; long o = 0;
    memcpy(out, bufs[0], 4); o = 4;
    if (any_wit){ out[o++] = 0x00; out[o++] = 0x01; }
    o += crt_varint(out + o, (unsigned long long)n_in[0]);
    for (int k = 0; k < n_in[0]; k++){
        const crt_in_t* c = &ins[pick[k]][k];
        memcpy(out + o, c->op, 36); o += 36;
        o += crt_varint(out + o, (unsigned long long)c->sslen);
        memcpy(out + o, c->ss, c->sslen); o += c->sslen;
        unsigned sq = c->seq;
        out[o++] = (unsigned char)sq; out[o++] = (unsigned char)(sq>>8);
        out[o++] = (unsigned char)(sq>>16); out[o++] = (unsigned char)(sq>>24);
    }
    memcpy(out + o, bufs[0] + ostart[0], oend[0] - ostart[0]); o += (long)(oend[0] - ostart[0]);
    if (any_wit){
        for (int k = 0; k < n_in[0]; k++){
            const crt_in_t* c = &ins[pick[k]][k];
            if (c->witlen){ memcpy(out + o, c->wit, c->witlen); o += (long)c->witlen; }
            else out[o++] = 0x00;                    /* empty stack for this input */
        }
    }
    memcpy(out + o, bufs[0] + blen[0] - 4, 4); o += 4;   /* locktime */
    char* hx = malloc((size_t)o * 2 + 1);
    if (!hx){ *ec = -7; *em = "oom"; return 0; }
    bin_to_hex(hx, out, (size_t)o);
    *result = rj_str(hx); free(hx);
    return 1;
}

/* ==== finalizepsbt =======================================================
 * The Finalizer and Extractor roles (BIP174). For each input that carries
 * partial signatures, build PSBT_IN_FINAL_SCRIPTSIG / _SCRIPTWITNESS from
 * the signature(s) and the input's scriptPubKey, then drop the fields BIP174
 * says a finalized input must not keep (partial sigs, sighash type, redeem
 * and witness scripts, derivations).
 *
 * The script forms handled are the ones this node can build without a
 * script solver: P2PKH, P2WPKH, and P2SH-P2WPKH. An input of any other form
 * is LEFT ALONE and `complete` comes back false -- which is precisely what
 * Core does for an input it cannot finalize, not a shortcut. Nothing is
 * emitted that was not derived from data already in the PSBT. */
#define FIN_MAXIO 1000
#define FIN_MAXKV 128

/* find a key whose first byte is `type` */
static const psbt_kv* fin_find(const psbt_kv* kv, int n, unsigned char type){
    for (int i = 0; i < n; i++) if (kv[i].kl >= 1 && kv[i].k[0] == type) return &kv[i];
    return NULL;
}
static int fin_count(const psbt_kv* kv, int n, unsigned char type){
    int c = 0; for (int i = 0; i < n; i++) if (kv[i].kl >= 1 && kv[i].k[0] == type) c++;
    return c;
}

/* The scriptPubKey this input spends: verified via psbt_resolve_utxo (BIP174
 * non_witness_utxo txid check + witness_utxo consistency check). */
static int fin_spk(const psbt_kv* kv, int n, const unsigned char op[36],
                   const unsigned char** spk, unsigned long* spklen, int* invalid_out){
    return psbt_resolve_utxo(kv, n, op, NULL, spk, spklen, invalid_out);
}

static int fin_push_data(unsigned char* dst, unsigned long cap, unsigned long* pos,
                         const unsigned char* data, unsigned long len){
    unsigned long o = *pos;
    if (len == 0){
        if (o + 1 > cap) return 0;
        dst[o++] = 0x00;
    } else if (len <= 75){
        if (o + 1 + len > cap) return 0;
        dst[o++] = (unsigned char)len;
        memcpy(dst + o, data, len); o += len;
    } else if (len <= 255){
        if (o + 2 + len > cap) return 0;
        dst[o++] = 0x4c; dst[o++] = (unsigned char)len;
        memcpy(dst + o, data, len); o += len;
    } else if (len <= 65535){
        if (o + 3 + len > cap) return 0;
        dst[o++] = 0x4d; dst[o++] = (unsigned char)len; dst[o++] = (unsigned char)(len >> 8);
        memcpy(dst + o, data, len); o += len;
    } else return 0;
    *pos = o;
    return 1;
}

static int fin_try_multisig(const psbt_kv* kv, int n,
                            const unsigned char* ms, unsigned long mslen,
                            const unsigned char* sigs[16], unsigned long siglens[16],
                            int* k_out){
    if (mslen < 37 || ms[mslen - 1] != 0xae) return 0;
    if (ms[0] < 0x51 || ms[0] > 0x60) return 0;
    int req = (int)(ms[0] - 0x50);
    if (ms[mslen - 2] < 0x51 || ms[mslen - 2] > 0x60) return 0;
    int total = (int)(ms[mslen - 2] - 0x50);
    if (req < 1 || req > total || total > 16) return 0;
    const unsigned char* pubs[16]; unsigned long publens[16];
    int np = 0;
    unsigned long p = 1;
    while (p < mslen - 2 && np < total){
        unsigned long pl = ms[p++];
        if ((pl != 33 && pl != 65) || p + pl > mslen - 2) return 0;
        pubs[np] = ms + p; publens[np] = pl; np++;
        p += pl;
    }
    if (np != total || p != mslen - 2) return 0;
    int got = 0;
    for (int j = 0; j < np && got < req; j++){
        for (int i = 0; i < n; i++){
            if (kv[i].kl == 1 + publens[j] && kv[i].k[0] == 0x02 &&
                kv[i].vl >= 9 && kv[i].vl <= 73 &&
                !memcmp(kv[i].k + 1, pubs[j], publens[j])){
                sigs[got] = kv[i].v; siglens[got] = kv[i].vl; got++;
                break;
            }
        }
    }
    if (got != req) return 0;
    *k_out = got;
    return 1;
}

static void fin_collect_ms_ctx(const psbt_kv* kv, int n,
                               unsigned char pubs[32][33], int* npubs_out,
                               ms_psig_t psigs[32], int* npsigs_out,
                               ms_preimages_t* pre){
    int np = 0, ns = 0;
    memset(pre, 0, sizeof *pre);
    for (int i = 0; i < n; i++){
        if (!kv[i].kl) continue;
        unsigned char t = kv[i].k[0];
        if (t == 0x02 && kv[i].kl == 34 && kv[i].vl >= 9 && kv[i].vl <= 73 && ns < 32){
            psigs[ns].x = kv[i].k + 1; psigs[ns].sig = kv[i].v; psigs[ns].sl = (int)kv[i].vl; ns++;
            if (np < 32){ memcpy(pubs[np], kv[i].k + 1, 33); np++; }
        } else if (t == 0x06 && kv[i].kl == 34 && np < 32){
            memcpy(pubs[np], kv[i].k + 1, 33); np++;
        } else if (t >= 0x0a && t <= 0x0d && pre->n < MS_PRE_MAX){
            unsigned long hl = kv[i].kl - 1;
            if ((hl == 20 || hl == 32) && kv[i].vl == 32){
                memcpy(pre->hash[pre->n], kv[i].k + 1, hl);
                pre->hlen[pre->n] = (int)hl;
                memcpy(pre->pre[pre->n], kv[i].v, 32);
                pre->n++;
            }
        }
    }
    *npubs_out = np; *npsigs_out = ns;
}

static int fin_build_wsh_wit(const psbt_kv* kv, int n,
                             const unsigned char* ws, unsigned long wsl,
                             unsigned seq, unsigned long locktime,
                             unsigned char* wit, unsigned long* witlen, unsigned long witcap){
    const unsigned char* sigs[16]; unsigned long siglens[16]; int k = 0;
    if (fin_try_multisig(kv, n, ws, wsl, sigs, siglens, &k)){
        unsigned long o = 0;
        if (o + 2 > witcap) return 0;
        wit[o++] = (unsigned char)(k + 2);
        wit[o++] = 0x00; /* CHECKMULTISIG dummy */
        for (int i = 0; i < k; i++){
            long vl = psbt_vilen_u64(siglens[i]);
            if (o + (unsigned long)vl + siglens[i] > witcap) return 0;
            o += (unsigned long)crt_varint(wit + o, (unsigned long long)siglens[i]);
            memcpy(wit + o, sigs[i], siglens[i]); o += siglens[i];
        }
        long wvl = psbt_vilen_u64(wsl);
        if (o + (unsigned long)wvl + wsl > witcap) return 0;
        o += (unsigned long)crt_varint(wit + o, (unsigned long long)wsl);
        memcpy(wit + o, ws, wsl); o += wsl;
        *witlen = o;
        return 1;
    }
    /* General P2WSH Miniscript finalization using only PSBT partial sigs + preimages */
    unsigned char pubs[32][33]; int npubs = 0, npsigs = 0;
    ms_psig_t psigs[32]; ms_preimages_t pre;
    fin_collect_ms_ctx(kv, n, pubs, &npubs, psigs, &npsigs, &pre);
    unsigned char items[3800]; unsigned long items_len = 0; int nitems = 0;
    const char* merr = NULL;
    unsigned char z0[32] = {0};
    int mrc = ms_sign_witness_v0(ws, (size_t)wsl, z0, 0x01, seq, locktime,
                                 NULL, NULL, NULL, 0, pubs, npubs, psigs, npsigs, &pre,
                                 NULL, 0, NULL, items, sizeof items, &items_len, &nitems, &merr);
    if (mrc == 1){
        unsigned long o = 0;
        long cvl = psbt_vilen_u64((unsigned long long)(nitems + 1));
        long wvl = psbt_vilen_u64(wsl);
        if (o + (unsigned long)cvl + items_len + (unsigned long)wvl + wsl > witcap) return 0;
        o += (unsigned long)crt_varint(wit + o, (unsigned long long)(nitems + 1));
        memcpy(wit + o, items, items_len); o += items_len;
        o += (unsigned long)crt_varint(wit + o, (unsigned long long)wsl);
        memcpy(wit + o, ws, wsl); o += wsl;
        *witlen = o;
        return 1;
    }
    return 0;
}

/* Build the final scriptSig/witness for one input. Returns 1 when it could,
 * filling ss/sslen and wit/witlen (witness = serialized stack incl. count).
 * Supports P2TR (key path, single-sig and Miniscript script path), P2PKH,
 * P2WPKH, P2SH-P2WPKH, P2SH/P2WSH/P2SH-P2WSH multisig, bare multisig, and
 * P2WSH/P2SH-P2WSH Miniscript. */
static int fin_build(const psbt_kv* kv, int n, const unsigned char* spk, unsigned long spklen,
                     unsigned seq, unsigned long locktime,
                     unsigned char* ss, unsigned long* sslen, unsigned long sscap,
                     unsigned char* wit, unsigned long* witlen, unsigned long witcap){
    *sslen = 0; *witlen = 0;
    /* P2TR key path & script path (single-sig + Miniscript) */
    if (spklen == 34 && spk[0] == 0x51 && spk[1] == 0x20){
        const psbt_kv* ks = fin_find(kv, n, 0x13);
        if (ks && (ks->vl == 64 || ks->vl == 65)){
            if (2 + ks->vl > witcap) return 0;
            wit[0] = 0x01; wit[1] = (unsigned char)ks->vl; memcpy(wit + 2, ks->v, ks->vl); *witlen = 2 + ks->vl;
            return 1;
        }
        /* Try single-sig taproot script leaf first (cheapest control block). */
        const psbt_kv* sg = 0; const psbt_kv* leaf = 0; unsigned long best_ctrl = 0;
        for (int a = 0; a < n; a++){
            if (kv[a].k[0] != 0x14 || kv[a].kl != 1 + 32 + 32) continue;
            if (kv[a].vl != 64 && kv[a].vl != 65) continue;
            const unsigned char* want_leaf = kv[a].k + 1 + 32;
            /* Check if this leaf has >1 sig (multi-key / miniscript leaf -> handle below) */
            int sigs_for_leaf = 0;
            for (int b = 0; b < n; b++)
                if (kv[b].kl == 65 && kv[b].k[0] == 0x14 && !memcmp(kv[b].k + 33, want_leaf, 32)) sigs_for_leaf++;
            if (sigs_for_leaf != 1) continue;
            for (int q = 0; q < n; q++){
                if (kv[q].kl < 1 + 33 || kv[q].k[0] != 0x15) continue;
                if (kv[q].vl < 1) continue;
                unsigned long sl2 = kv[q].vl - 1;
                unsigned char lh[32];
                srw_tapleaf_hash(lh, kv[q].v[sl2], kv[q].v, sl2);
                if (memcmp(lh, want_leaf, 32) != 0) continue;
                unsigned long cl2 = kv[q].kl - 1;
                if (cl2 < 33 || ((cl2 - 33) % 32) != 0) continue;
                /* Check simple single-key script (<32-byte xonly> OP_CHECKSIG) or non-multisig leaf */
                if (!leaf || cl2 < best_ctrl){ sg = &kv[a]; leaf = &kv[q]; best_ctrl = cl2; }
                break;
            }
        }
        if (sg && leaf){
            unsigned long clen = leaf->kl - 1, slen = leaf->vl - 1;
            /* Only use 1-sig shortcut if leaf is simple single-sig (34B: 0x20 <32> 0xac);
             * otherwise fall through to Tapscript Miniscript satisfier so multi-branch/preimage leaves work! */
            if (slen == 34 && leaf->v[0] == 0x20 && leaf->v[33] == 0xac){
                unsigned long o = 0;
                if (1 + 1 + sg->vl + 9 + slen + 9 + clen > witcap) return 0;
                wit[o++] = 0x03;
                o += (unsigned long)crt_varint(wit + o, (unsigned long long)sg->vl); memcpy(wit + o, sg->v, sg->vl); o += sg->vl;
                o += (unsigned long)crt_varint(wit + o, (unsigned long long)slen);   memcpy(wit + o, leaf->v, slen); o += slen;
                o += (unsigned long)crt_varint(wit + o, (unsigned long long)clen);   memcpy(wit + o, leaf->k + 1, clen); o += clen;
                *witlen = o;
                return 1;
            }
        }
        /* Tapscript Miniscript / multi-key leaf finalization */
        unsigned char best_wit[4200]; unsigned long best_wlen = 0;
        ms_preimages_t pre; unsigned char dummy_pubs[32][33]; ms_psig_t dummy_ps[32]; int dp = 0, ds = 0;
        fin_collect_ms_ctx(kv, n, dummy_pubs, &dp, dummy_ps, &ds, &pre);
        for (int q = 0; q < n; q++){
            if (kv[q].kl < 34 || kv[q].k[0] != 0x15 || kv[q].vl < 2) continue;
            unsigned long clen = kv[q].kl - 1, slen = kv[q].vl - 1;
            if (((clen - 33) % 32) != 0) continue;
            unsigned char lh[32];
            srw_tapleaf_hash(lh, kv[q].v[slen], kv[q].v, slen);
            ms_psig_t tps[32]; int ntps = 0;
            for (int a = 0; a < n && ntps < 32; a++){
                if (kv[a].kl == 65 && kv[a].k[0] == 0x14 &&
                    (kv[a].vl == 64 || kv[a].vl == 65) &&
                    !memcmp(kv[a].k + 33, lh, 32)){
                    tps[ntps].x = kv[a].k + 1; tps[ntps].sig = kv[a].v; tps[ntps].sl = (int)kv[a].vl; ntps++;
                }
            }
            unsigned char items[3800]; unsigned long items_len = 0; int nitems = 0;
            const char* merr = NULL; unsigned char z0[32] = {0};
            if (ms_sign_witness_tapleaf(kv[q].v, (size_t)slen, z0, 0, seq, locktime,
                                        NULL, NULL, 0, NULL, 0, tps, ntps, &pre,
                                        NULL, 0, NULL, items, sizeof items, &items_len, &nitems, &merr) == 1){
                unsigned long o = 0;
                long cvl = psbt_vilen_u64((unsigned long long)(nitems + 2));
                long svl = psbt_vilen_u64(slen), kvl = psbt_vilen_u64(clen);
                if (o + (unsigned long)cvl + items_len + (unsigned long)svl + slen + (unsigned long)kvl + clen <= sizeof best_wit){
                    o += (unsigned long)crt_varint(best_wit + o, (unsigned long long)(nitems + 2));
                    memcpy(best_wit + o, items, items_len); o += items_len;
                    o += (unsigned long)crt_varint(best_wit + o, (unsigned long long)slen); memcpy(best_wit + o, kv[q].v, slen); o += slen;
                    o += (unsigned long)crt_varint(best_wit + o, (unsigned long long)clen); memcpy(best_wit + o, kv[q].k + 1, clen); o += clen;
                    if (!best_wlen || o < best_wlen){
                        if (o <= witcap){ memcpy(wit, best_wit, o); best_wlen = o; }
                    }
                }
            }
        }
        if (best_wlen){ *witlen = best_wlen; return 1; }
        /* Fallback for non-miniscript single-sig custom tapleaf */
        if (sg && leaf){
            unsigned long clen = leaf->kl - 1, slen = leaf->vl - 1, o = 0;
            if (1 + 1 + sg->vl + 9 + slen + 9 + clen > witcap) return 0;
            wit[o++] = 0x03;
            o += (unsigned long)crt_varint(wit + o, (unsigned long long)sg->vl); memcpy(wit + o, sg->v, sg->vl); o += sg->vl;
            o += (unsigned long)crt_varint(wit + o, (unsigned long long)slen);   memcpy(wit + o, leaf->v, slen); o += slen;
            o += (unsigned long)crt_varint(wit + o, (unsigned long long)clen);   memcpy(wit + o, leaf->k + 1, clen); o += clen;
            *witlen = o;
            return 1;
        }
        return 0;
    }

    /* P2WSH: OP_0 <32-byte sha256(witnessScript)> (multisig or Miniscript) */
    if (spklen == 34 && spk[0] == 0x00 && spk[1] == 0x20){
        const psbt_kv* ws = fin_find(kv, n, 0x05);
        if (!ws || ws->vl == 0 || ws->vl > 3600) return 0;
        unsigned char sh[32]; sha256_full(sh, ws->v, ws->vl);
        if (memcmp(sh, spk + 2, 32) != 0) return 0;
        return fin_build_wsh_wit(kv, n, ws->v, ws->vl, seq, locktime, wit, witlen, witcap);
    }

    /* P2SH: OP_HASH160 <20> OP_EQUAL (P2SH-P2WPKH, P2SH-P2WSH, P2SH-multisig) */
    if (spklen == 23 && spk[0] == 0xa9 && spk[1] == 0x14 && spk[22] == 0x87){
        const psbt_kv* rs = fin_find(kv, n, 0x04);
        if (!rs || rs->vl == 0 || rs->vl > 520) return 0;
        unsigned char rh[20]; hash160(rh, rs->v, (long long)rs->vl);
        if (memcmp(rh, spk + 2, 20) != 0) return 0;
        /* P2SH-P2WPKH */
        if (rs->vl == 22 && rs->v[0] == 0x00 && rs->v[1] == 0x14){
            if (fin_count(kv, n, 0x02) != 1) return 0;
            const psbt_kv* ps = fin_find(kv, n, 0x02);
            if (!ps || ps->kl != 34 || ps->vl < 9 || ps->vl > 73) return 0;
            const unsigned char* pub = ps->k + 1;
            unsigned char h[20]; hash160(h, pub, 33);
            if (memcmp(h, rs->v + 2, 20) != 0) return 0;
            if (23 > sscap || 3 + ps->vl + 33 > witcap) return 0;
            ss[0] = 22; memcpy(ss + 1, rs->v, 22); *sslen = 23;
            unsigned long o = 0;
            wit[o++] = 0x02;
            wit[o++] = (unsigned char)ps->vl; memcpy(wit + o, ps->v, ps->vl); o += ps->vl;
            wit[o++] = 33; memcpy(wit + o, pub, 33); o += 33;
            *witlen = o;
            return 1;
        }
        /* P2SH-P2WSH (multisig or Miniscript) */
        if (rs->vl == 34 && rs->v[0] == 0x00 && rs->v[1] == 0x20){
            const psbt_kv* ws = fin_find(kv, n, 0x05);
            if (!ws || ws->vl == 0 || ws->vl > 3600) return 0;
            unsigned char sh[32]; sha256_full(sh, ws->v, ws->vl);
            if (memcmp(sh, rs->v + 2, 32) != 0) return 0;
            if (35 > sscap) return 0;
            if (!fin_build_wsh_wit(kv, n, ws->v, ws->vl, seq, locktime, wit, witlen, witcap)) return 0;
            ss[0] = 34; memcpy(ss + 1, rs->v, 34); *sslen = 35;
            return 1;
        }
        /* P2SH bare k-of-n multisig */
        const unsigned char* sigs[16]; unsigned long siglens[16]; int k = 0;
        if (fin_try_multisig(kv, n, rs->v, rs->vl, sigs, siglens, &k)){
            unsigned long o = 0;
            if (o + 1 > sscap) return 0;
            ss[o++] = 0x00; /* OP_0 CHECKMULTISIG dummy */
            for (int i = 0; i < k; i++)
                if (!fin_push_data(ss, sscap, &o, sigs[i], siglens[i])) return 0;
            if (!fin_push_data(ss, sscap, &o, rs->v, rs->vl)) return 0;
            *sslen = o;
            return 1;
        }
        return 0;
    }

    /* Bare k-of-n multisig */
    { const unsigned char* sigs[16]; unsigned long siglens[16]; int k = 0;
      if (fin_try_multisig(kv, n, spk, spklen, sigs, siglens, &k)){
          unsigned long o = 0;
          if (o + 1 > sscap) return 0;
          ss[o++] = 0x00;
          for (int i = 0; i < k; i++)
              if (!fin_push_data(ss, sscap, &o, sigs[i], siglens[i])) return 0;
          *sslen = o;
          return 1;
      } }

    if (fin_count(kv, n, 0x02) != 1) return 0;        /* single-sig P2PKH / P2WPKH */
    const psbt_kv* ps = fin_find(kv, n, 0x02);
    if (!ps || ps->kl != 34 || ps->vl < 9 || ps->vl > 73) return 0;
    const unsigned char* pub = ps->k + 1;
    const unsigned char* sig = ps->v; unsigned long siglen = ps->vl;

    /* P2PKH: OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG */
    if (spklen == 25 && spk[0] == 0x76 && spk[1] == 0xa9 && spk[2] == 0x14 &&
        spk[23] == 0x88 && spk[24] == 0xac){
        unsigned char h[20]; hash160(h, pub, 33);
        if (memcmp(h, spk + 3, 20)) return 0;
        if (1 + siglen + 1 + 33 > sscap) return 0;
        unsigned long o = 0;
        ss[o++] = (unsigned char)siglen; memcpy(ss + o, sig, siglen); o += siglen;
        ss[o++] = 33; memcpy(ss + o, pub, 33); o += 33;
        *sslen = o;
        return 1;
    }
    /* P2WPKH: OP_0 <20>. scriptSig stays empty; witness is [sig, pubkey]. */
    if (spklen == 22 && spk[0] == 0x00 && spk[1] == 0x14){
        unsigned char h[20]; hash160(h, pub, 33);
        if (memcmp(h, spk + 2, 20)) return 0;
        if (1 + 1 + siglen + 1 + 33 > witcap) return 0;
        unsigned long o = 0;
        wit[o++] = 0x02;
        wit[o++] = (unsigned char)siglen; memcpy(wit + o, sig, siglen); o += siglen;
        wit[o++] = 33; memcpy(wit + o, pub, 33); o += 33;
        *witlen = o;
        return 1;
    }
    return 0;
}

static int cmd_finalizepsbt(const rj_val* params, long* ec, const char** em, rj_val** result){
    const char* b64 = rpc_param_str(params, 0, ec, em); if (!b64) return 0;
    int extract = 1;
    if (params->nitems >= 2 && params->items[1]->typ == RJ_BOOL)
        extract = params->items[1]->str[0] == '1';
    static unsigned char buf[400000]; long blen = 0; psbt_v2meta vm;
    if (!psbt_load(b64, buf, sizeof buf, &blen, &vm, ec, em)) return 0;
    if (vm.locktime_conflict){ *ec = -22; *em = "PSBT cannot be made into a valid transaction"; return 0; }
    long p = 5;
    static psbt_kv gkv[FIN_MAXKV]; int gn = psbt_parse_map(buf, blen, &p, gkv, FIN_MAXKV);
    const psbt_kv* utxk = fin_find(gkv, gn, 0x00);
    if (!utxk){ *ec = -22; *em = "TX decode failed"; return 0; }
    const unsigned char* utx = utxk->v; unsigned long utxl = utxk->vl;

    /* walk the unsigned tx for the outpoints and the outputs/locktime tail */
    static crt_in_t uin[FIN_MAXIO];
    int n_in, sw; unsigned long ost, oen;
    if (!crt_walk(utx, utxl, uin, FIN_MAXIO, &n_in, &ost, &oen, &sw)){
        *ec = -22; *em = "TX decode failed"; return 0; }
    unsigned long tx_locktime = (unsigned long)utx[utxl-4] | ((unsigned long)utx[utxl-3]<<8) |
                                ((unsigned long)utx[utxl-2]<<16) | ((unsigned long)utx[utxl-1]<<24);

    static psbt_kv ikv[FIN_MAXIO][FIN_MAXKV]; static int in_n[FIN_MAXIO];
    static unsigned char fss[FIN_MAXIO][1650]; static unsigned long fsslen[FIN_MAXIO];
    static unsigned char fwit[FIN_MAXIO][4200]; static unsigned long fwitlen[FIN_MAXIO];   /* items + a witnessScript of up to 3600 bytes */
    for (int i = 0; i < n_in; i++) in_n[i] = psbt_parse_map(buf, blen, &p, ikv[i], FIN_MAXKV);
    unsigned long n_out;
    { unsigned long cc; n_out = srw_varint(utx + ost, &cc); }
    static psbt_kv okv[FIN_MAXIO][FIN_MAXKV]; static int out_n[FIN_MAXIO];
    for (unsigned long i = 0; i < n_out && i < FIN_MAXIO; i++)
        out_n[i] = psbt_parse_map(buf, blen, &p, okv[i], FIN_MAXKV);

    int complete = 1;
    for (int i = 0; i < n_in; i++){
        fsslen[i] = 0; fwitlen[i] = 0;
        /* already finalized? */
        const psbt_kv* f7 = fin_find(ikv[i], in_n[i], 0x07);
        const psbt_kv* f8 = fin_find(ikv[i], in_n[i], 0x08);
        if (f7 || f8){
            if (f7){ unsigned long cp = f7->vl > sizeof fss[i] ? sizeof fss[i] : f7->vl; memcpy(fss[i], f7->v, cp); fsslen[i] = cp; }
            if (f8){ unsigned long cp = f8->vl > sizeof fwit[i] ? sizeof fwit[i] : f8->vl; memcpy(fwit[i], f8->v, cp); fwitlen[i] = cp; }
            continue;
        }
        const unsigned char* spk; unsigned long spklen; int inv = 0;
        if (!fin_spk(ikv[i], in_n[i], uin[i].op, &spk, &spklen, &inv)){
            if (inv){ *ec = -22; *em = "Invalid non_witness_utxo or witness_utxo mismatch"; return 0; }
            complete = 0; continue;
        }
        if (!fin_build(ikv[i], in_n[i], spk, spklen, uin[i].seq, tx_locktime,
                       fss[i], &fsslen[i], sizeof fss[i], fwit[i], &fwitlen[i], sizeof fwit[i])){
            fsslen[i] = 0; fwitlen[i] = 0; complete = 0; continue;
        }
    }

    if (complete && extract){
        /* Extractor: the network serialization */
        int any_wit = 0;
        for (int i = 0; i < n_in; i++) if (fwitlen[i] > 1) any_wit = 1;
        static unsigned char out[220000]; long o = 0;
        memcpy(out, utx, 4); o = 4;
        if (any_wit){ out[o++] = 0x00; out[o++] = 0x01; }
        o += crt_varint(out + o, (unsigned long long)n_in);
        for (int i = 0; i < n_in; i++){
            if (o + 36 + 9 + (long)fsslen[i] + 4 > (long)sizeof out){ *ec = -22; *em = "transaction too large"; return 0; }
            memcpy(out + o, uin[i].op, 36); o += 36;
            o += crt_varint(out + o, (unsigned long long)fsslen[i]);
            memcpy(out + o, fss[i], fsslen[i]); o += (long)fsslen[i];
            unsigned sq = uin[i].seq;
            out[o++]=(unsigned char)sq; out[o++]=(unsigned char)(sq>>8);
            out[o++]=(unsigned char)(sq>>16); out[o++]=(unsigned char)(sq>>24);
        }
        if (o + (long)(oen - ost) + 4 > (long)sizeof out){ *ec = -22; *em = "transaction too large"; return 0; }
        memcpy(out + o, utx + ost, oen - ost); o += (long)(oen - ost);
        if (any_wit)
            for (int i = 0; i < n_in; i++){
                if (o + (long)fwitlen[i] + 1 > (long)sizeof out){ *ec = -22; *em = "transaction too large"; return 0; }
                if (fwitlen[i]){ memcpy(out + o, fwit[i], fwitlen[i]); o += (long)fwitlen[i]; }
                else out[o++] = 0x00;
            }
        if (o + 4 > (long)sizeof out){ *ec = -22; *em = "transaction too large"; return 0; }
        memcpy(out + o, utx + utxl - 4, 4); o += 4;
        char* hx = malloc((size_t)o*2+1); if (!hx){ *ec=-7; *em="oom"; return 0; }
        bin_to_hex(hx, out, (size_t)o);
        rj_val* r = rj_obj();
        rj_obj_set(r, "hex", rj_str(hx));
        rj_obj_set(r, "complete", rj_bool(1));
        free(hx);
        *result = r;
        return 1;
    }

    /* not extracting: re-serialize the PSBT with the final fields set and
     * the now-forbidden ones dropped (BIP174/BIP371). */
    static unsigned char out[220000]; long o = 0;
    out[o++]=0x70; out[o++]=0x73; out[o++]=0x62; out[o++]=0x74; out[o++]=0xff;
    { long m = psbt_ser_map_b(out + o, (long)sizeof out - o, gkv, gn);
      if (m < 0){ *ec=-22; *em="PSBT too large"; return 0; } o += m; }
    for (int i = 0; i < n_in; i++){
        psbt_kv keep[FIN_MAXKV]; int kn = 0;
        int finalized = fsslen[i] || fwitlen[i];
        for (int k = 0; k < in_n[i] && kn < FIN_MAXKV; k++){
            unsigned char t = ikv[i][k].kl ? ikv[i][k].k[0] : 0xff;
            if (finalized && (t==0x02||t==0x03||t==0x04||t==0x05||t==0x06||t==0x07||t==0x08||(t>=0x13&&t<=0x1c)))
                continue;
            keep[kn++] = ikv[i][k];
        }
        psbt_kv extra[2]; int en = 0;
        unsigned char k7 = 0x07, k8 = 0x08;
        if (finalized && fsslen[i]){ extra[en].k=&k7; extra[en].kl=1; extra[en].v=fss[i]; extra[en].vl=fsslen[i]; en++; }
        if (finalized && fwitlen[i]){ extra[en].k=&k8; extra[en].kl=1; extra[en].v=fwit[i]; extra[en].vl=fwitlen[i]; en++; }
        for (int k = 0; k < en && kn < FIN_MAXKV; k++) keep[kn++] = extra[k];
        long m = psbt_ser_map_b(out + o, (long)sizeof out - o, keep, kn);
        if (m < 0){ *ec=-22; *em="PSBT too large"; return 0; }
        o += m;
    }
    for (unsigned long i = 0; i < n_out && i < FIN_MAXIO; i++){
        long m = psbt_ser_map_b(out + o, (long)sizeof out - o, okv[i], out_n[i]);
        if (m < 0){ *ec=-22; *em="PSBT too large"; return 0; }
        o += m;
    }
    char* b = psbt_b64_out(out, o, &vm); if (!b){ *ec=-7; *em="oom"; return 0; }
    rj_val* r = rj_obj();
    rj_obj_set(r, "psbt", rj_str(b));
    rj_obj_set(r, "complete", rj_bool(complete));
    free(b);
    *result = r;
    return 1;
}

/* ==== utxoupdatepsbt =====================================================
 * Fills PSBT_IN_WITNESS_UTXO for every input whose outpoint the UTXO set
 * knows and whose scriptPubKey is a witness program -- which is exactly what
 * the method is documented to do ("Updates all segwit inputs ... with data
 * from ... the UTXO set"). This node has no txindex and no mempool reachable
 * from here, so a non-witness input cannot be given its full previous
 * transaction; those inputs are left as they are.
 *
 * The `descriptors` argument would add redeem/witness scripts and BIP32
 * derivations. That is not implemented, so supplying it is an ERROR rather
 * than an argument quietly ignored -- a caller who passed descriptors and
 * got a PSBT back without them would reasonably believe they were applied. */
#include "descriptor.h"
#include "psbt_update.h"
typedef struct { descr_t* d; long lo, hi; } dpp_desc_t;
static int dpp_load_descs(const rj_val* da, descr_t* descs, dpp_desc_t* dv, int cap, int* nd_out, long* ec, const char** em);
static int cmd_utxoupdatepsbt(const rj_val* params, long* ec, const char** em, rj_val** result){
    const char* b64 = rpc_param_str(params, 0, ec, em); if (!b64) return 0;
    /* descriptors (2026-09-01): after the UTXO fill below, the Updater adds the
     * scripts / origins / taproot fields those descriptors provide */
    static descr_t udescs[16]; static dpp_desc_t udv[16]; int und = 0;
    if (params->nitems >= 2 && params->items[1]->typ == RJ_ARR && params->items[1]->nitems > 0){
        if (!dpp_load_descs(params->items[1], udescs, udv, 16, &und, ec, em)) return 0;
    }
    static unsigned char buf[400000]; long blen = 0; psbt_v2meta vm;
    if (!psbt_load(b64, buf, sizeof buf, &blen, &vm, ec, em)) return 0;
    long p = 5;
    static psbt_kv gkv[FIN_MAXKV]; int gn = psbt_parse_map(buf, blen, &p, gkv, FIN_MAXKV);
    const psbt_kv* utxk = fin_find(gkv, gn, 0x00);
    if (!utxk){ *ec = -22; *em = "TX decode failed"; return 0; }
    static crt_in_t uin[FIN_MAXIO];
    int n_in, sw; unsigned long ost, oen;
    if (!crt_walk(utxk->v, utxk->vl, uin, FIN_MAXIO, &n_in, &ost, &oen, &sw)){
        *ec = -22; *em = "TX decode failed"; return 0; }
    static psbt_kv ikv[FIN_MAXIO][FIN_MAXKV]; static int in_n[FIN_MAXIO];
    for (int i = 0; i < n_in; i++) in_n[i] = psbt_parse_map(buf, blen, &p, ikv[i], FIN_MAXKV);
    unsigned long n_out; { unsigned long cc; n_out = srw_varint(utxk->v + ost, &cc); }
    static psbt_kv okv[FIN_MAXIO][FIN_MAXKV]; static int out_n[FIN_MAXIO];
    for (unsigned long i = 0; i < n_out && i < FIN_MAXIO; i++)
        out_n[i] = psbt_parse_map(buf, blen, &p, okv[i], FIN_MAXKV);

    static unsigned char wu[FIN_MAXIO][128]; static unsigned long wulen[FIN_MAXIO];
    for (int i = 0; i < n_in; i++){
        wulen[i] = 0;
        if (fin_find(ikv[i], in_n[i], 0x01) || fin_find(ikv[i], in_n[i], 0x00)) continue;
        if (!g_utxo_lst) continue;
        unsigned long vout = (unsigned long)uin[i].op[32] | ((unsigned long)uin[i].op[33]<<8) |
                             ((unsigned long)uin[i].op[34]<<16) | ((unsigned long)uin[i].op[35]<<24);
        unsigned long long value; unsigned long height, cb; const unsigned char* spk; unsigned long slen;
        if (utxo_lsm_get(g_utxo_lst, g_utxo_u, uin[i].op, (unsigned)vout,
                         &value, &height, &cb, &spk, &slen) != 1) continue;
        /* witness_utxo is only correct for a witness program; a legacy
         * prevout needs the whole previous transaction, which this node
         * cannot produce (no txindex). Leave those alone. */
        int is_wit = (slen == 22 && spk[0] == 0x00 && spk[1] == 0x14) ||
                     (slen == 34 && (spk[0] == 0x00 || spk[0] == 0x51) && spk[1] == 0x20);
        if (!is_wit || slen > 100) continue;
        unsigned long o = 0;
        for (int b = 0; b < 8; b++) wu[i][o++] = (unsigned char)(value >> (8*b));
        o += (unsigned long)crt_varint(wu[i] + o, (unsigned long long)slen);
        memcpy(wu[i] + o, spk, slen); o += slen;
        wulen[i] = o;
    }

    static unsigned char out[220000]; long o = 0;
    out[o++]=0x70; out[o++]=0x73; out[o++]=0x62; out[o++]=0x74; out[o++]=0xff;
    { long m = psbt_ser_map_b(out + o, (long)sizeof out - o, gkv, gn);
      if (m < 0){ *ec=-22; *em="PSBT too large"; return 0; } o += m; }
    static unsigned char K1 = 0x01;
    for (int i = 0; i < n_in; i++){
        psbt_kv keep[FIN_MAXKV]; int kn = 0;
        for (int k = 0; k < in_n[i] && kn < FIN_MAXKV; k++) keep[kn++] = ikv[i][k];
        if (wulen[i] && kn < FIN_MAXKV){
            keep[kn].k = &K1; keep[kn].kl = 1; keep[kn].v = wu[i]; keep[kn].vl = wulen[i]; kn++;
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
    if (und){   /* the Updater (psbt_update.c) works on the v0-shaped buffer, before the caller's version is emitted */
        static unsigned char out2[240000];
        long o2 = psbt_update_bytes_from_descs(out, o, (pu_desc_t*)udv, und, out2, sizeof out2);
        if (o2 > 0 && o2 <= (long)sizeof out){ memcpy(out, out2, (size_t)o2); o = o2; }
    }
    char* b = psbt_b64_out(out, o, &vm); if (!b){ *ec=-7; *em="oom"; return 0; }
    *result = rj_str(b); free(b);
    return 1;
}

/* ==== walletprocesspsbt ==================================================
 * The Signer role (BIP174), by DELEGATION: extract the PSBT's unsigned tx,
 * synthesize prevtxs from the PSBT's own utxo fields, and run the whole
 * thing through cmd_signrawtransactionwithwallet -- the Core-validated
 * signing path every wallet spend already uses. The signed transaction's
 * per-input scriptSig/witness then splice back into the PSBT as FINAL
 * fields (the finalize=true default, which is also Core's), with the
 * BIP174 field-drop discipline finalizepsbt established. finalize=false
 * extracts PARTIAL_SIG entries instead, for the two script forms this
 * wallet actually signs (P2WPKH witness [sig,pub]; P2PKH scriptSig
 * push-sig push-pub) and refuses others by name. bip32derivs is accepted
 * and ignored: this node adds no derivation metadata (the PSBT remains
 * valid without it; stated rather than silently half-done). */
/* The Signer is pluggable: walletprocesspsbt signs with the wallet's keys,
 * descriptorprocesspsbt with the private keys the given descriptors carry.
 * Both go through the same extract / synthesize-prevtxs / sign / splice
 * path, so the two cannot drift in what they hand back. `fwd` is the
 * signrawtransaction argument list [hex, prevtxs, sighashtype?]. */
typedef int (*psbt_signer_fn)(rj_val* fwd, void* ctx, long* ec, const char** em, rj_val** sres);
#include "rpc_cmd_musig_desc.h"
