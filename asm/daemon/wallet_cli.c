/* daemon/wallet_cli.c -- wallet CLI front-end.
 *
 * Usage:
 *   wallet_cli gen
 *   wallet_cli addr <privkey_hex>
 *   wallet_cli sign <tx_hex> <privkey_hex> <input_idx>
 *
 * Pure wallet commands: no block store needed. All crypto is the repo's
 * verified asm primitives, glued by asm/wallet_core.c.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sys/stat.h>
#include <fcntl.h>
#include "secure_zero.h"
#include "../bmc_csprng.h"

static int wcli_priv_valid(const unsigned char k[32]) {
    static const unsigned char N_BE[32] = {
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFE,
        0xBA,0xAE,0xDC,0xE6,0xAF,0x48,0xA0,0x3B,0xBF,0xD2,0x5E,0x8C,0xD0,0x36,0x41,0x41
    };
    unsigned char nz = 0;
    for (int i = 0; i < 32; i++) nz |= k[i];
    return nz != 0 && memcmp(k, N_BE, 32) < 0;
}

/* core API from asm/wallet_core.c */
extern void wallet_pubkey(unsigned char pub[33], const unsigned char priv_be[32]);
extern int  wallet_address(char out[64], const unsigned char priv_be[32]);
extern int  wallet_address_net(char out[64], const unsigned char priv_be[32],
                               unsigned pk_version);
extern long wallet_p2wpkh_address_hrp(char* out, long cap, const unsigned char h160[20],
                                      const char* hrp);
extern int  wallet_sighash(unsigned char out32[32], const unsigned char* tx,
                           unsigned long txlen, unsigned long input_index,
                           const unsigned char* script, unsigned long script_len);
extern int  wallet_ecdsa_sign(uint64_t out_r[4], uint64_t out_s[4],
                              const unsigned char z_be[32], const unsigned char priv_be[32]);
extern long wallet_sign_tx(unsigned char* out_tx, long cap,
                           const unsigned char* tx, unsigned long txlen,
                           long input_index, const unsigned char priv_be[32]);
extern long wallet_send_tx(unsigned char* out_tx, long cap,
                           const unsigned char toutid[][32], const unsigned long* tidx,
                           const unsigned long long* tval, unsigned long n,
                           const unsigned char to_h160[20],
                           unsigned long long amount, unsigned long long fee,
                           const unsigned char priv_be[32], unsigned long locktime);
extern void wallet_key_h160(unsigned char h[20], const unsigned char priv_be[32]);
extern unsigned long long wallet_get_balance(const unsigned long long* tval, unsigned long n);
extern long wallet_derive_p2wpkh_address(char* out, long cap, const unsigned char seed[64], unsigned index);
extern long wallet_derive_p2wpkh_change(char* out, long cap, const unsigned char seed[64], unsigned index);
extern int  wallet_validate_address(const char* str, int* type_, unsigned char* version, unsigned char h160[20], unsigned char prog32[32]);
extern int  wallet_gettxout(void* u, const unsigned char txid[32], unsigned long index,
                            unsigned long long* value, const unsigned char** script,
                            unsigned long* slen, char* addr, long addr_cap);
extern long wallet_listunspent_entry(char* out, long cap,
                                     const unsigned char txid[32], unsigned long index,
                                     unsigned long long value,
                                     const unsigned char* script, unsigned long slen);
extern long wallet_decoderawtx(char* out, long cap, const unsigned char* tx, unsigned long txlen);
extern long wallet_signrawtx_withkeys(unsigned char* out_tx, long cap,
    const unsigned char* tx, unsigned long txlen,
    const unsigned char keys[][32], unsigned long nkeys,
    const unsigned char prevout[][25], unsigned long n_in, unsigned char* signed_mask_out);
extern long wallet_sendtoaddress(unsigned char* out_tx, long cap,
    const unsigned char our_txid[][32], const unsigned long* our_idx,
    const unsigned long long* our_val, unsigned long n_ours,
    const unsigned char to_h160[20],
    unsigned long long amount, unsigned long long fee,
    const unsigned char priv_be[32],
    unsigned long long* out_change, unsigned long* out_picked,
    unsigned long long* out_picked_val);
extern unsigned long long wallet_get_balance(const unsigned long long* tval, unsigned long n);
extern int  wallet_script_to_address(char* out, long cap, const unsigned char* script, long slen);
/* wallet address-type enum mirrors (asm/wallet_core.c) */
#define WAL_ADDR_INVALID 0
#define WAL_ADDR_P2PKH   1
#define WAL_ADDR_P2WPKH  2
#define WAL_ADDR_P2SH    3
#define WAL_ADDR_P2WSH   4
/* BIP39 mnemonic <-> seed, paired with BIP32 (recoverable wallets). */
extern int  wallet_mnemonic_generate(char out[256]);
extern int  wallet_mnemonic_validate(const char* mn);
extern int  wallet_mnemonic_seed(unsigned char seed[64], const char* mn,
                                 const char* pass, long passlen);
extern int  wallet_seed_master_xprv(char xprv[128], const unsigned char seed[64]);
extern int  wallet_seed_bip44_address(char addr[64], const unsigned char seed[64]);

/* persistent wallet store (asm/wallet_store.c) */
extern int  wallet_store_create(const char* path, const char* mnemonic, const char* pass);
extern int  wallet_store_load(const char* path, char* mnemonic_out, int cap,
                              char* pass_out, int pcap);
/* BIP32 path derivation (asm/wallet_core.c) -> private key for signing */
extern int  bip32_derive_path(unsigned char k[32], unsigned char c[32],
                              const unsigned char seed[64], unsigned seedlen,
                              const unsigned indexes[], unsigned n);

/* address book (asm/wallet_book.c) */
extern int  book_set(const char* path, const char* label, const char* addr, int overwrite);
extern int  book_rm (const char* path, const char* label);
extern int  book_get(const char* path, const char* label, char* addr, int cap);
extern int  book_list(const char* path, char* out, int cap);
extern int  book_validate(const char* label);

/* transaction journal (asm/wallet_txlog.c) -- persistent tx history */
extern char* txlog_path_for(const char* wallet_path, char* buf, int cap);
extern int   txlog_append_sent(const char* wallet_path, const unsigned char txid[32],
                               long long amount, long long fee,
                               const unsigned char dest_h160[20],
                               unsigned long inputs_used, long rawlen);
extern int   txlog_list(const char* path, char* out, int cap);
/* double-SHA256 (asm hashing) -- used to compute a raw transaction's txid */
extern void  sha256d(unsigned char out[32], const void* msg, long len);

/* message signing (asm/wallet_msgsign.c) */
extern int msg_sign(const unsigned char priv_be[32], const char* message,
                    char rs_hex[129]);
extern int msg_verify(const unsigned char pub[33], const char* message,
                      const char* rs_hex);
extern int msg_match_address(const unsigned char pub[33], const char* address);
extern int msg_sign_core(const unsigned char priv_be[32], const char* message,
                         char sig_b64[96]);
extern int msg_verify_core(const char* address, const char* message,
                           const char* sig_b64);
extern void wallet_key_h160(unsigned char h[20], const unsigned char priv_be[32]);
extern void scalar_to_pubkey(unsigned char pub[33], const unsigned char k[32]);

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
/* parse exactly hexlen hex chars into bytes; returns 1 on ok */
static int hex_to_bytes(unsigned char* out, const char* hex, int hexlen) {
    if ((int)strlen(hex) != hexlen) return 0;
    for (int i = 0; i < hexlen / 2; i++) {
        int hi = hexval(hex[i*2]), lo = hexval(hex[i*2+1]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    return 1;
}
static void print_hex(const unsigned char* b, int n) {
    for (int i = 0; i < n; i++) printf("%02x", b[i]);
}

static int cmd_gen(void) {
    unsigned char priv[32];
    int ok = 0;
    for (int tries = 0; tries < 64; tries++) {
        if (!bmc_csprng_fill(priv, 32)) {
            fprintf(stderr, "gen: OS CSPRNG failed\n");
            secure_zero(priv, sizeof priv);
            return 1;
        }
        if (wcli_priv_valid(priv)) { ok = 1; break; }
    }
    if (!ok) {
        fprintf(stderr, "gen: failed to sample valid private key\n");
        secure_zero(priv, sizeof priv);
        return 1;
    }
    unsigned char pub[33]; wallet_pubkey(pub, priv);
    char addr[64]; wallet_address(addr, priv);
    printf("key:  "); print_hex(priv, 32); printf("\n");
    printf("pub:  "); print_hex(pub, 33); printf("\n");
    printf("addr: %s\n", addr);
    secure_zero(priv, sizeof priv);
    return 0;
}

static int cmd_addr(const char* keyhex) {
    unsigned char priv[32];
    if (!hex_to_bytes(priv, keyhex, 64)) { fprintf(stderr, "addr: bad private key hex\n"); return 1; }
    unsigned char pub[33]; wallet_pubkey(pub, priv);
    char addr[64]; wallet_address(addr, priv);
    printf("pub:  "); print_hex(pub, 33); printf("\n");
    printf("addr: %s\n", addr);
    return 0;
}

/* netaddr <privkey_hex>: print regtest/testnet-valid addresses for a key so a
 * regtest node will accept them (0x6f P2PKH, bcrt P2WPKH). Core regtest rejects
 * mainnet-version addresses, so this is required for a real send test. */
static int cmd_netaddr(const char* keyhex) {
    unsigned char priv[32], pub[33], h[20];
    extern void hash160(unsigned char o[20], const void* in, long long len);
    if (!hex_to_bytes(priv, keyhex, 64)) { fprintf(stderr, "netaddr: bad private key hex\n"); return 1; }
    wallet_pubkey(pub, priv);
    hash160(h, pub, 33);   /* declared in wallet_core.h usage; call extern below */
    char p2pkh[64], p2wpkh[96];
    wallet_address_net(p2pkh, priv, 0x6f);          /* testnet/regtest version */
    wallet_p2wpkh_address_hrp(p2wpkh, 96, h, "bcrt"); /* regtest HRP */
    printf("reg_p2pkh : %s\n", p2pkh);
    printf("reg_p2wpkh: %s\n", p2wpkh);
    return 0;
}

static int cmd_sign(const char* txhex, const char* keyhex, const char* idxhex) {
    unsigned char priv[32], tx[8192];
    long txlen;
    long input_index = strtol(idxhex, NULL, 10);

    if (!hex_to_bytes(priv, keyhex, 64)) { fprintf(stderr, "sign: bad private key hex\n"); return 1; }
    int hl = (int)strlen(txhex);
    if (hl % 2) { fprintf(stderr, "sign: bad tx hex length\n"); return 1; }
    if (hl / 2 > (int)sizeof tx) { fprintf(stderr, "sign: tx too large\n"); return 1; }
    if (!hex_to_bytes(tx, txhex, hl)) { fprintf(stderr, "sign: bad tx hex\n"); return 1; }
    txlen = hl / 2;

    /* build the P2PKH signing script for the key (same as core does) */
    unsigned char pub[33], h[20], script[25];
    extern void scalar_to_pubkey(unsigned char p[33], const unsigned char k[32]);
    extern void hash160(unsigned char o[20], const void* in, long long len);
    scalar_to_pubkey(pub, priv);
    hash160(h, pub, 33);
    script[0] = 0x76; script[1] = 0xa9; script[2] = 0x14;
    memcpy(script + 3, h, 20); script[23] = 0x88; script[24] = 0xac;

    unsigned char z[32];
    if (!wallet_sighash(z, tx, (unsigned long)txlen, (unsigned long)input_index, script, 25)) {
        fprintf(stderr, "sign: sighash failed\n");
        return 1;
    }
    printf("z:    "); print_hex(z, 32); printf("\n");

    uint64_t r[4], s[4];
    if (wallet_ecdsa_sign(r, s, z, priv) != 1) {
        fprintf(stderr, "sign: ecdsa signing failed\n");
        secure_zero(priv, sizeof priv);
        return 1;
    }

    unsigned char signedtx[8192];
    long n = wallet_sign_tx(signedtx, (long)sizeof signedtx, tx, (unsigned long)txlen,
                            input_index, priv);
    secure_zero(priv, sizeof priv);
    if (n < 0) { fprintf(stderr, "sign: failed to assemble signed tx\n"); return 1; }
    printf("signed-tx (%ld bytes):\n", n);
    print_hex(signedtx, (int)n);
    printf("\n");
    return 0;
}

static int cmd_send(int argc, char** argv) {
    /* usage: wallet_cli send <priv_hex> <dest_h160_hex> <amount> <fee> <txid:idx:value> ... */
    if (argc < 7) {
        fprintf(stderr, "usage: wallet_cli send <priv_hex> <dest_h160_hex40> "
                        "<amount_sat> <fee_sat> <txid_hex64:idx:value_sat> [...more inputs]\n");
        return 2;
    }
    unsigned char priv[32];
    if (!hex_to_bytes(priv, argv[2], 64)) { fprintf(stderr, "send: bad private key hex\n"); return 1; }
    unsigned char to_h[20];
    if (!hex_to_bytes(to_h, argv[3], 40)) { fprintf(stderr, "send: bad destination h160\n"); return 1; }
    long long amount = strtoll(argv[4], NULL, 10);
    long long fee    = strtoll(argv[5], NULL, 10);
    if (amount < 0 || fee < 0) { fprintf(stderr, "send: negative amount/fee\n"); return 1; }

    int n = argc - 6;
    unsigned char (*tid)[32] = malloc(n * 32);
    unsigned long*    tidx   = malloc(n * sizeof(unsigned long));
    unsigned long long* tval = malloc(n * sizeof(unsigned long long));
    if (!tid || !tidx || !tval) { free(tid); free(tidx); free(tval); fprintf(stderr, "send: oom\n"); return 1; }
    for (int i = 0; i < n; i++) {
        char* s = argv[6 + i];
        char* c1 = strchr(s, ':');
        if (!c1) { fprintf(stderr, "send: input %d must be <txid>:<idx>:<value>\n", i); return 1; }
        *c1 = 0;
        char* c2 = strchr(c1 + 1, ':');
        if (!c2) { fprintf(stderr, "send: input %d must be <txid>:<idx>:<value>\n", i); return 1; }
        *c2 = 0;
        if (!hex_to_bytes(tid[i], s, 64)) { fprintf(stderr, "send: input %d bad txid hex\n", i); return 1; }
        tidx[i] = (unsigned long)strtoul(c1 + 1, NULL, 10);
        tval[i] = (unsigned long long)strtoull(c2 + 1, NULL, 10);
    }

    unsigned char signedtx[16384];
    long sl = wallet_send_tx(signedtx, (long)sizeof signedtx, tid, tidx, tval,
                             (unsigned long)n, to_h, (unsigned long long)amount,
                             (unsigned long long)fee, priv, 0);
    free(tid); free(tidx); free(tval);
    if (sl < 0) { fprintf(stderr, "send: could not build/sign (underfunded or bad inputs?)\n"); return 1; }
    printf("signed-tx (%ld bytes):\n", sl);
    print_hex(signedtx, (int)sl);
    printf("\n");
    /* record this transaction in the persistent history journal */
    unsigned char txid[32];
    sha256d(txid, signedtx, sl);   /* txid = double-SHA256 of the raw tx */
    printf("txid: ");
    print_hex(txid, 32);
    printf("\n");
    if (txlog_append_sent(NULL, txid, amount, fee, to_h, (unsigned long)n, sl) != 0)
        fprintf(stderr, "warning: could not write transaction history\n");
    return 0;
}

static int cmd_getnewaddress(int argc, char** argv, int is_change) {
    /* usage: wallet_cli getnewaddress <seed_hex64> [index]   (P2WPKH receive)
     *        wallet_cli getrawchangeaddress <seed_hex64> [index]   (change) */
    if (argc < 3) {
        fprintf(stderr, "usage: wallet_cli %s <seed_hex64> [index]\n",
                is_change ? "getrawchangeaddress" : "getnewaddress");
        return 2;
    }
    unsigned char seed[64];
    if (!hex_to_bytes(seed, argv[2], 128)) { fprintf(stderr, "bad seed hex\n"); return 1; }
    unsigned index = (argc >= 4) ? (unsigned)strtoul(argv[3], NULL, 10) : 0;
    char out[96];
    long n = is_change ? wallet_derive_p2wpkh_change(out, 96, seed, index)
                       : wallet_derive_p2wpkh_address(out, 96, seed, index);
    if (n < 0) { fprintf(stderr, "derive failed\n"); return 1; }
    printf("%s\n", out);
    return 0;
}

static int cmd_validateaddress(int argc, char** argv, int info) {
    /* usage: wallet_cli validateaddress <addr>   or  getaddressinfo <addr> */
    if (argc < 3) {
        fprintf(stderr, "usage: wallet_cli %s <address>\n", info ? "getaddressinfo" : "validateaddress");
        return 2;
    }
    int type; unsigned char ver, h160[20], prog32[32];
    int ok = wallet_validate_address(argv[2], &type, &ver, h160, prog32);
    const char* tn = (type == 1) ? "p2pkh" : (type == 2) ? "p2wpkh"
                   : (type == 3) ? "p2sh" : (type == 4) ? "p2wsh"
                   : (type == 5) ? "p2tr" : "unknown";
    if (!info) { /* validateaddress: isvalid + type */
        printf("isvalid: %s\n", ok ? "true" : "false");
        if (ok) printf("scriptPubKey-type: %s\n", tn);
        return 0;
    }
    /* getaddressinfo: full detail */
    printf("isvalid: %s\n", ok ? "true" : "false");
    if (ok) {
        printf("type: %s\n", tn);
        printf("version: %d\n", ver);
        printf("hash(hex): ");
        print_hex(h160, 20); printf("\n");
    }
    return 0;
}

/* shared helper: dump value + unspendable script when no address classifies */
static int ck_script_dump(const unsigned char* script, int slen, unsigned long long value) {
    printf("value: %llu\n", value);
    printf("scriptPubKey (hex): ");
    for (int i = 0; i < slen; i++) printf("%02x", script[i]);
    printf("\n");
    printf("address: (unrecognized)\n");
    return 0;
}

static int cmd_gettxout(int argc, char** argv) {
    /* usage: wallet_cli gettxout <txid_hex64> <vout> <value_sat> <script_hex> */
    if (argc < 6) { fprintf(stderr, "usage: wallet_cli gettxout <txid_hex64> <vout> <value> <script_hex>\n"); return 2; }
    unsigned char txid[32];
    if (!hex_to_bytes(txid, argv[2], 64)) { fprintf(stderr, "bad txid hex\n"); return 1; }
    /* argv[3] (<vout>) is accepted for the Core-shaped usage line; the answer below does not depend on it */
    unsigned long long value = strtoull(argv[4], NULL, 10);
    unsigned char script[128];
    int sl = (int)strlen(argv[5]);
    if (sl % 2 || sl / 2 > 128 || !hex_to_bytes(script, argv[5], sl)) { fprintf(stderr, "bad script hex\n"); return 1; }
    char addr[96];
    int t = wallet_script_to_address(addr, 96, script, sl / 2);
    if (t == WAL_ADDR_INVALID) addr[0] = 0;
    unsigned char* u = (unsigned char*)&value; /* gettxout semantics: value+script+address */
    (void)u;
    if (t != WAL_ADDR_INVALID) {
        printf("value: %llu\n", value);
        printf("scriptPubKey: %s\n", argv[5]);
        printf("address: %s\n", addr);
    } else {
        ck_script_dump(script, sl / 2, value);
    }
    return 0;
}

static int cmd_listunspent(int argc, char** argv) {
    /* usage: wallet_cli listunspent <txid:idx:value:script_hex> [...] */
    if (argc < 3) { fprintf(stderr, "usage: wallet_cli listunspent <txid:idx:value:script_hex> [...]\n"); return 2; }
    char line[512];
    for (int i = 2; i < argc; i++) {
        char* s = argv[i];
        char* c1 = strchr(s, ':'); if (!c1) { fprintf(stderr, "bad entry\n"); return 1; } *c1 = 0;
        char* c2 = strchr(c1 + 1, ':'); if (!c2) { fprintf(stderr, "bad entry\n"); return 1; } *c2 = 0;
        char* c3 = strchr(c2 + 1, ':'); if (!c3) { fprintf(stderr, "bad entry\n"); return 1; } *c3 = 0;
        unsigned char txid[32];
        if (!hex_to_bytes(txid, s, 64)) { fprintf(stderr, "bad txid\n"); return 1; }
        unsigned long idx = strtoul(c1 + 1, NULL, 10);
        unsigned long long value = strtoull(c2 + 1, NULL, 10);
        unsigned char script[128];
        int hl = (int)strlen(c3 + 1);
        if (hl % 2 || hl / 2 > 128 || !hex_to_bytes(script, c3 + 1, hl)) { fprintf(stderr, "bad script\n"); return 1; }
        long n = wallet_listunspent_entry(line, 512, txid, idx, value, script, (unsigned long)(hl / 2));
        if (n > 0) printf("%s\n", line);
    }
    return 0;
}

static int cmd_decoderawtx(int argc, char** argv) {
    /* usage: wallet_cli decoderawtransaction <tx_hex> */
    if (argc < 3) { fprintf(stderr, "usage: wallet_cli decoderawtransaction <tx_hex>\n"); return 2; }
    int hl = (int)strlen(argv[2]);
    if (hl % 2 || hl / 2 > 16384) { fprintf(stderr, "bad tx hex\n"); return 1; }
    unsigned char* tx = malloc((size_t)(hl / 2));
    if (!tx) return 1;
    if (!hex_to_bytes(tx, argv[2], hl)) { free(tx); fprintf(stderr, "bad tx hex\n"); return 1; }
    char* dump = malloc(65536);
    if (!dump) { free(tx); return 1; }
    long n = wallet_decoderawtx(dump, 65536, tx, (unsigned long)(hl / 2));
    free(tx);
    if (n < 0) { free(dump); fprintf(stderr, "decoderaw: malformed tx\n"); return 1; }
    printf("%s", dump);
    free(dump);
    return 0;
}

static int cmd_signraw(int argc, char** argv) {
    /* usage: wallet_cli signrawtransactionwithkey <tx_hex> <in>...  where each
     * <in> = <privkey_hex64>:<prevout_p2pkh_script_hex50> (one per input). */
    if (argc < 4) { fprintf(stderr, "usage: wallet_cli signrawtransactionwithkey <tx_hex> <priv:prevout_script_hex50> [<priv:prevout_script_hex50> ...]\n"); return 2; }
    int hl = (int)strlen(argv[2]);
    if (hl % 2 || hl / 2 > 16384) { fprintf(stderr, "bad tx hex\n"); return 1; }
    unsigned char* tx = malloc((size_t)(hl / 2));
    if (!tx) return 1;
    if (!hex_to_bytes(tx, argv[2], hl)) { free(tx); fprintf(stderr, "bad tx hex\n"); return 1; }
    int nin = argc - 3;
    unsigned char (*keys)[32] = malloc(nin * 32);
    unsigned char (*prev)[25] = malloc(nin * 25);
    if (!keys || !prev) { free(tx); free(keys); free(prev); return 1; }
    for (int i = 0; i < nin; i++) {
        char* s = argv[3 + i];
        char* c = strchr(s, ':');
        if (!c) { fprintf(stderr, "entry %d must be <priv>:<prevout_script50>\n", i); return 1; }
        *c = 0;
        if (!hex_to_bytes(keys[i], s, 64)) { fprintf(stderr, "entry %d bad key hex\n", i); return 1; }
        if (!hex_to_bytes(prev[i], c + 1, 50)) { fprintf(stderr, "entry %d bad 25-byte prevout script hex\n", i); return 1; }
    }
    unsigned char* out = malloc(32768);
    if (!out) { free(tx); free(keys); free(prev); return 1; }
    unsigned char mask[32]; memset(mask, 0, sizeof mask);
    long sl = wallet_signrawtx_withkeys(out, 32768, tx, (unsigned long)(hl / 2),
                                        keys, (unsigned long)nin, prev, (unsigned long)nin, mask);
    free(tx); free(keys); free(prev);
    if (sl < 0) { free(out); fprintf(stderr, "signraw: failed\n"); return 1; }
    int n_signed = 0;
    for (int i = 0; i < nin; i++) if (mask[i]) n_signed++;
    printf("complete: %s\n", (n_signed == nin) ? "true" : "false");
    printf("signed-inputs: %d/%d\n", n_signed, nin);
    printf("signed-tx (%ld bytes):\n", sl);
    print_hex(out, (int)sl);
    printf("\n");
    free(out);
    return 0;
}

static int cmd_sendtoaddress(int argc, char** argv) {
    /* usage: wallet_cli sendtoaddress <priv_hex> <dest_h160_hex40> <amount>
     *        <fee> <our_txid:idx:value> ...   (wallet's own UTXOs for selection) */
    if (argc < 8) {
        fprintf(stderr, "usage: wallet_cli sendtoaddress <priv_hex> <dest_h160_hex40> "
                        "<amount_sat> <fee_sat> <our_txid:idx:value> [...more of your UTXOs]\n");
        return 2;
    }
    unsigned char priv[32];
    if (!hex_to_bytes(priv, argv[2], 64)) { fprintf(stderr, "sendtoaddress: bad key hex\n"); return 1; }
    unsigned char to_h[20];
    if (!hex_to_bytes(to_h, argv[3], 40)) { fprintf(stderr, "sendtoaddress: bad dest h160\n"); return 1; }
    long long amount = strtoll(argv[4], NULL, 10);
    long long fee    = strtoll(argv[5], NULL, 10);
    int n = argc - 6;
    unsigned char (*txt)[32] = malloc(n * 32);
    unsigned long* idx = malloc(n * sizeof(unsigned long));
    unsigned long long* val = malloc(n * sizeof(unsigned long long));
    if (!txt || !idx || !val) { free(txt); free(idx); free(val); return 1; }
    for (int i = 0; i < n; i++) {
        char* s = argv[6 + i];
        char* c1 = strchr(s, ':'); if (!c1) { fprintf(stderr, "input %d must be txid:idx:value\n", i); return 1; } *c1 = 0;
        char* c2 = strchr(c1 + 1, ':'); if (!c2) { fprintf(stderr, "input %d must be txid:idx:value\n", i); return 1; } *c2 = 0;
        if (!hex_to_bytes(txt[i], s, 64)) { fprintf(stderr, "input %d bad txid\n", i); return 1; }
        idx[i] = (unsigned long)strtoul(c1 + 1, NULL, 10);
        val[i] = (unsigned long long)strtoull(c2 + 1, NULL, 10);
    }
    unsigned long long bal_before = wallet_get_balance(val, (unsigned long)n);
    unsigned char signedtx[16384];
    unsigned long long change = 0, picked_val = 0; unsigned long picked = 0;
    long sl = wallet_sendtoaddress(signedtx, sizeof signedtx, txt, idx, val, (unsigned long)n,
                                   to_h, (unsigned long long)amount, (unsigned long long)fee,
                                   priv, &change, &picked, &picked_val);
    free(txt); free(idx); free(val);
    if (sl < 0) { fprintf(stderr, "sendtoaddress: insufficient funds (balance %llu, need %lld+fee)\n", bal_before, amount >= 0 ? amount : 0); return 1; }
    printf("balance: %llu\n", bal_before);
    printf("amount: %lld\n", amount);
    printf("fee: %lld\n", fee);
    printf("change: %llu\n", change);
    printf("inputs-used: %lu\n", picked);
    printf("inputs-value: %llu\n", picked_val);
    printf("new-balance: %llu\n", bal_before - (unsigned long long)amount - (unsigned long long)fee);
    printf("signed-tx (%ld bytes):\n", sl);
    print_hex(signedtx, (int)sl);
    printf("\n");
    /* record this transaction in the persistent history journal */
    unsigned char txid[32];
    sha256d(txid, signedtx, sl);
    printf("txid: ");
    print_hex(txid, 32);
    printf("\n");
    if (txlog_append_sent(NULL, txid, amount, fee, to_h, picked, sl) != 0)
        fprintf(stderr, "warning: could not write transaction history\n");
    return 0;
}

static int cmd_balance(int argc, char** argv) {
    /* usage: wallet_cli balance <value_sat> ...  -> sum of the wallet's UTXOs */
    if (argc < 3) {
        fprintf(stderr, "usage: wallet_cli balance <utxo_value_sat> [...more]  (sums your unspent prevout values)\n");
        return 2;
    }
    unsigned long long n = (unsigned long)(argc - 2);
    unsigned long long* v = malloc(n * sizeof(unsigned long long));
    if (!v) return 1;
    for (unsigned long i = 0; i < n; i++) v[i] = (unsigned long long)strtoull(argv[2 + i], NULL, 10);
    unsigned long long tot = wallet_get_balance(v, n);
    free(v);
    printf("%llu\n", tot);
    return 0;
}

static int cmd_mnemonic(void) {
    /* produce a fresh recoverable seed: random mnemonic -> seed -> BIP32. */
    char mn[256];
    if (!wallet_mnemonic_generate(mn)) {
        fprintf(stderr, "mnemonic: cannot read /dev/urandom\n");
        return 1;
    }
    unsigned char seed[64];
    wallet_mnemonic_seed(seed, mn, NULL, 0);
    char xprv[128], addr[64];
    wallet_seed_master_xprv(xprv, seed);
    wallet_seed_bip44_address(addr, seed);
    printf("mnemonic: %s\n", mn);
    printf("seed:     "); print_hex(seed, 64); printf("\n");
    printf("xprv:     %s\n", xprv);
    printf("m/44'/0'/0'/0/0: %s\n", addr);
    return 0;
}

/* Persistent wallet management: store the recoverable mnemonic to disk and
 * derive addresses deterministically. Everything derives from the mnemonic via
 * the verified wallet_core API, so `init` once + `getaddress`/`load` after is a
 * usable persistent wallet for real small-amount sends. */

static int seed_address(const char* mn, const char* pass, char* addr, int cap,
                        unsigned char* seed_out) {
    int nw = wallet_mnemonic_validate(mn);
    if (nw <= 0) return 0;
    unsigned char seed[64];
    long pl = pass ? (long)strlen(pass) : 0;
    /* CRY-4 (audit 2026-09-03): the passphrase arrives here as a command-line
     * argument with no cap. It used to be copied into the BIP39 salt buffer
     * unbounded; wallet_mnemonic_seed now refuses an over-long one, and its
     * return has to be checked or `seed` is uninitialised stack. */
    if (wallet_mnemonic_seed(seed, mn, pass, pl) != 1){
        fprintf(stderr, "wallet: passphrase too long (limit 504 bytes)\n");
        return 0;
    }
    if (seed_out) memcpy(seed_out, seed, 64);
    return wallet_seed_bip44_address(addr, seed) ? 1 : 0;
}

static const char* default_wallet_path(void) { return "data/bmcwallet.dat"; }
static const char* default_book_path(void) { return "data/addressbook.dat"; }

/* address-book subcommands:
 *   wallet_cli abook add  <label> <address> [book]
 *   wallet_cli abook set  <label> <address> [book]   (overwrite)
 *   wallet_cli abook get  <label> [book]
 *   wallet_cli abook rm   <label> [book]
 *   wallet_cli abook list [book]
 * Default book: data/addressbook.dat (0600, own format). Labels are
 * alnum/'-'/'_'/'.' (no spaces) and map name->address for sends/reference. */
static int cmd_abook(int argc, char** argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: wallet_cli abook <add|set|get|rm|list> <label> [address] [book]\n");
        return 2;
    }
    const char* sub = argv[2];
    if (!strcmp(sub, "list")) {
        const char* path = (argc >= 4) ? argv[3] : default_book_path();
        char buf[8192];
        if (book_list(path, buf, (int)sizeof buf) != 0) { printf("(empty or no book at %s)\n", path); return 0; }
        printf("%s", buf);
        return 0;
    }
    if (argc < 4) { fprintf(stderr, "usage: wallet_cli abook %s <label> [address] [book]\n", sub); return 2; }
    const char* label = argv[3];
    if (book_validate(label)) { fprintf(stderr, "abook: invalid label '%s' (alnum/_/-/., no spaces, <=48ch)\n", label); return 1; }
    if (!strcmp(sub, "get")) {
        const char* path = (argc >= 5) ? argv[4] : default_book_path();
        char addr[160];
        if (book_get(path, label, addr, (int)sizeof addr)) { fprintf(stderr, "abook: no entry '%s'\n", label); return 1; }
        printf("%s\n", addr);
        return 0;
    }
    if (!strcmp(sub, "rm")) {
        const char* path = (argc >= 5) ? argv[4] : default_book_path();
        if (book_rm(path, label)) { fprintf(stderr, "abook: no entry '%s'\n", label); return 1; }
        printf("removed %s\n", label);
        return 0;
    }
    if (!strcmp(sub, "add") || !strcmp(sub, "set")) {
        if (argc < 5) { fprintf(stderr, "usage: wallet_cli abook %s <label> <address> [book]\n", sub); return 2; }
        const char* addr = argv[4];
        const char* path = (argc >= 6) ? argv[5] : default_book_path();
        int overwrite = !strcmp(sub, "set") ? 1 : 0;
        int r = book_set(path, label, addr, overwrite);
        if (r < 0) { fprintf(stderr, "abook: write failed for %s\n", path); return 1; }
        if (r > 0) { fprintf(stderr, "abook: label '%s' already exists (use 'set' to overwrite)\n", label); return 1; }
        printf("%s -> %s\n", label, addr);
        return 0;
    }
    fprintf(stderr, "abook: unknown subcommand '%s'\n", sub);
    return 2;
}

/* ---- dev secret file: <wallet>.pass -------------------------------------
 * For in-development use on a trusted/secure box we persist the secret that
 * unlocks an encrypted wallet in a SEPARATE 0600 file next to the wallet
 * (e.g. data/bmcwallet.dat -> data/bmcwallet.dat.pass). It is
 * deliberately a different file from the ciphertext so a partial leak never
 * pairs both halves, and it is root/owner-only (0600). This is a DEV
 * convenience; later this single function is where prod would read from a
 * secrets manager/env. */
#include <termios.h>
#include <unistd.h>
/* Interactive passphrase entry (2026-09-02). When nothing supplied the
 * passphrase (argument, BMC_WALLET_PASS, <wallet>.pass) and the wallet turns
 * out to be encrypted, ASK: echo off on a terminal (via /dev/tty, so it works
 * even with stdout redirected), one line from stdin otherwise (so a pipe can
 * feed it without the passphrase ever appearing in argv, `ps`, or shell
 * history). Returns 1 with out[] filled, 0 if nothing usable was entered. */
static int secret_prompt(const char* what, char* out, int cap) {
    out[0] = 0;
    if (isatty(0)) {
        FILE* tty = fopen("/dev/tty", "r+");
        if (!tty) return 0;
        int fd = fileno(tty);
        struct termios old, raw; int have = tcgetattr(fd, &old) == 0;
        /* Echo off BEFORE the prompt, as readpassphrase(3) does. TCSAFLUSH
         * discards unread input, so doing it after the prompt threw away an
         * answer that arrived in between (a fast typist, a paste, a script
         * answering the prompt it just saw) and then waited forever for it
         * -- test_cli_prompt hung on exactly that under load (2026-09-26).
         * Flushing first only drops stale type-ahead from before the prompt. */
        if (have) { raw = old; raw.c_lflag &= ~(tcflag_t)ECHO; tcsetattr(fd, TCSAFLUSH, &raw); }
        fprintf(tty, "Passphrase for %s: ", what); fflush(tty);
        char* r = fgets(out, cap, tty);
        if (have) tcsetattr(fd, TCSAFLUSH, &old);
        fputc('\n', tty); fclose(tty);
        if (!r) { out[0] = 0; return 0; }
    } else {
        if (!fgets(out, cap, stdin)) { out[0] = 0; return 0; }
    }
    size_t l = strlen(out);
    while (l && (out[l-1] == '\n' || out[l-1] == '\r')) out[--l] = 0;
    return out[0] != 0;
}
/* Load with whatever passphrase we already have (may be none: plaintext
 * wallets need none). If that fails and nothing was supplied, ask once and
 * retry. A supplied-but-wrong passphrase is reported, not re-prompted. */
static int load_with_prompt(const char* who, const char* path, char* mn, int mcap, char* pass, int pcap) {
    if (wallet_store_load(path, mn, mcap, pass, pcap) == 0) return 0;
    if (pass[0]) { fprintf(stderr, "%s: cannot load wallet %s (wrong passphrase?)\n", who, path); return 1; }
    if (!secret_prompt(path, pass, pcap)) {
        fprintf(stderr, "%s: cannot load wallet %s (encrypted: enter the passphrase at the prompt, pipe it on stdin, set BMC_WALLET_PASS, or use <wallet>.pass)\n", who, path);
        return 1;
    }
    if (wallet_store_load(path, mn, mcap, pass, pcap) == 0) return 0;
    fprintf(stderr, "%s: cannot load wallet %s (wrong passphrase)\n", who, path);
    return 1;
}
static const char* passfile_for(const char* wallet_path) {
    static char pf[512];
    snprintf(pf, sizeof pf, "%s.pass", wallet_path);
    return pf;
}
/* Read the secret from <wallet>.pass if it exists and is non-empty. Returns 1
 * and fills out[cap] (NUL-terminated) on success; 0 if absent/empty. */
static int passfile_read(const char* wallet_path, char* out, int cap) {
    if (!out || cap <= 1) return 0;
    out[0] = 0;
    const char* pf = passfile_for(wallet_path);
    FILE* f = fopen(pf, "r");
    if (!f) return 0;
    if (!fgets(out, cap, f)) { fclose(f); out[0] = 0; return 0; }
    fclose(f);
    size_t l = strlen(out);
    while (l && (out[l-1]=='\n' || out[l-1]=='\r')) out[--l]=0;
    return out[0] ? 1 : 0;
}
/* Write the secret to <wallet>.pass with 0600 perms (only if non-empty).
 * Returns 1 on success (or nothing to write), 0 on failure.
 *
 * CRY-6 (audit 2026-10-23): this was fopen("w") + fprintf + chmod 0600. The
 * file was created 0666 & ~umask (0644 under the usual umask) and the
 * passphrase written before the chmod, so it was readable by every local
 * user for that window; an existing .pass kept whatever mode it had through
 * the write; and fopen followed a symlink planted at the name, writing the
 * passphrase wherever it pointed. Now: O_NOFOLLOW (a symlink is refused),
 * created 0600, fchmod 0600 on the fd before the first byte (an existing
 * file), fsync, as wallet_store.c's store_write_atomic does (WAL-4). */
/* v0.6.0: passfile_write removed -- never write plaintext .pass files next to wallets. */

static int cmd_init(int argc, char** argv) {
    /* create a persistent wallet:
     *   wallet_cli init [passphrase] [path]   (path defaults to data/bmcwallet.dat) */
    /* CRY-7 (audit 2026-10-23): the positional arguments were argv[2] and
     * argv[3] whatever they were, and --force was looked for separately, so
     * `init --force` encrypted the wallet under the passphrase "--force" (and
     * stored it in .pass, and used it as the BIP39 passphrase), and
     * `init <pass> --force` wrote the wallet to a file named "--force".
     * Flags are taken out first; what is left is [passphrase] [path]. */
    const char* posv[2] = { NULL, NULL }; int posc = 0, forced = 0;
    for (int i = 2; i < argc; i++){
        if (!strcmp(argv[i], "--force")){ forced = 1; continue; }
        if (posc < 2) posv[posc] = argv[i];
        posc++;
    }
    if (posc > 2){ fprintf(stderr, "init: too many arguments (usage: init [passphrase] [path] [--force])\n"); return 1; }
    const char* pass = posv[0];
    const char* path = posv[1] ? posv[1] : default_wallet_path();

    /* ---- WAL-5 (audit 2026-09-03): refuse to overwrite an existing wallet.
     *
     * init generated a fresh mnemonic and truncated the destination
     * UNCONDITIONALLY. On the encrypted branch wallet_store.c opens the file
     * "w" and then remove()s it BEFORE the sealed write, so a failure there --
     * /dev/urandom unavailable, disk full -- left no wallet at all.
     *
     * An operator re-running `wallet_cli init` out of muscle memory, from a
     * script, or to "re-encrypt" a funded wallet lost the old mnemonic with
     * no prompt and no backup. createwallet over RPC already checks for
     * existence (rpc_wallet_ops.c); the CLI did not, and the CLI is the one
     * a human runs by hand.
     *
     * Core's equivalent refuses with "Database already exists". --force is
     * the deliberate escape, so scripted re-initialisation is still possible
     * but has to say so. */
    { struct stat wsb;
      if (!forced && stat(path, &wsb) == 0) {
          fprintf(stderr,
              "init: %s already exists -- refusing to overwrite it.\n"
              "      A wallet file holds the ONLY copy of its mnemonic; init\n"
              "      would replace it with a fresh one and the old keys would\n"
              "      be unrecoverable.\n"
              "      Back it up and remove it first, or pass --force if you\n"
              "      are certain.\n", path);
          return 1;
      }
      if (forced && stat(path, &wsb) == 0)
          fprintf(stderr, "init: --force given; replacing the existing wallet at %s\n", path);
    }
    /* 2026-09-02: no passphrase argument and a terminal on stdin -> ask for
     * one, twice, echo off; a passphrase entered this way is NOT persisted
     * in a .pass file (that is the point of typing it). Enter nothing to
     * create a plaintext wallet, as before. Non-interactive callers keep
     * the old behaviour exactly. */
    char typed[256] = {0}, again[256] = {0};
    if (!pass && isatty(0)) {
        if (secret_prompt("the new wallet (empty = plaintext)", typed, (int)sizeof typed)) {
            if (!secret_prompt("the new wallet, again", again, (int)sizeof again) || strcmp(typed, again)) {
                secure_zero(typed, sizeof typed); secure_zero(again, sizeof again);
                fprintf(stderr, "init: passphrases do not match -- nothing written\n"); return 1;
            }
            pass = typed;
        }
    }
    char mn[256];
    if (!wallet_mnemonic_generate(mn)) {
        fprintf(stderr, "init: cannot read /dev/urandom\n");
        return 1;
    }
    if (wallet_store_create(path, mn, pass)) {
        fprintf(stderr, "init: cannot write %s\n", path);
        secure_zero(mn, sizeof mn); secure_zero(typed, sizeof typed); secure_zero(again, sizeof again);
        return 1;
    }
    /* v0.6.0: never write plaintext <wallet>.pass next to the wallet file */
    char addr[64];
    seed_address(mn, pass, addr, (int)sizeof addr, NULL);
    printf("wallet:   %s\n", path);
    printf("mnemonic: %s\n", mn);
    if (pass && pass[0]) printf("passphrase: (not stored on disk -- remember it or supply via walletpassfile=)\n");
    printf("m/44'/0'/0'/0/0: %s\n", addr);
    printf("(recoverable: wallet_cli load %s / getaddress <i> to re-derive)\n", path);
    secure_zero(mn, sizeof mn); secure_zero(typed, sizeof typed); secure_zero(again, sizeof again);
    return 0;
}

static int cmd_load(int argc, char** argv) {
    /* load a persistent wallet:
     *   wallet_cli load [path] [passphrase]   (passphrase required for v2-encrypted wallets) */
    const char* path = (argc >= 3) ? argv[2] : default_wallet_path();
    const char* cli_pass = (argc >= 4) ? argv[3] : getenv("BMC_WALLET_PASS");
    char mn[768], pass[256];
    if (cli_pass && cli_pass[0]) snprintf(pass, sizeof pass, "%s", cli_pass);
    else if (!passfile_read(path, pass, (int)sizeof pass)) pass[0] = 0;
    if (load_with_prompt("load", path, mn, (int)sizeof mn, pass, (int)sizeof pass)) {
        secure_zero(mn, sizeof mn); secure_zero(pass, sizeof pass); return 1;
    }
    unsigned char seed[64];
    char addr[64];
    if (!seed_address(mn, pass, addr, (int)sizeof addr, seed)) {
        fprintf(stderr, "load: stored mnemonic invalid\n");
        secure_zero(mn, sizeof mn); secure_zero(pass, sizeof pass); secure_zero(seed, sizeof seed);
        return 1;
    }
    printf("wallet:  %s\n", path);
    printf("mnemonic: %s\n", mn);
    if (pass[0]) printf("passphrase: (secret, not in file)\n");
    printf("seed:   "); print_hex(seed, 64); printf("\n");
    printf("m/44'/0'/0'/0/0: %s\n", addr);
    secure_zero(mn, sizeof mn); secure_zero(pass, sizeof pass); secure_zero(seed, sizeof seed);
    return 0;
}

static int cmd_getaddress(int argc, char** argv) {
    /* derive address index i from the persistent wallet:
     *   wallet_cli getaddress [index] [path]   (index default 0) */
    unsigned idx = 0;
    const char* path = default_wallet_path();
    if (argc >= 3) idx = (unsigned)strtoul(argv[2], NULL, 10);
    if (argc >= 4) path = argv[3];
    char mn[768], pass[256];
    {
        const char* sec = getenv("BMC_WALLET_PASS");
        if (sec && sec[0]) snprintf(pass, sizeof pass, "%s", sec);
        else if (!passfile_read(path, pass, (int)sizeof pass)) pass[0] = 0;
    }
    if (load_with_prompt("getaddress", path, mn, (int)sizeof mn, pass, (int)sizeof pass)) {
        secure_zero(mn, sizeof mn); secure_zero(pass, sizeof pass); return 1;
    }
    unsigned char seed[64];
    long pl = pass[0] ? (long)strlen(pass) : 0;
    int sok = wallet_mnemonic_seed(seed, mn, pass[0] ? pass : NULL, pl);
    secure_zero(mn, sizeof mn); secure_zero(pass, sizeof pass);
    if (sok <= 0) {
        secure_zero(seed, sizeof seed);
        fprintf(stderr, "getaddress: BIP39 seed derivation failed\n");
        return 1;
    }
    char addr[96];
    long n = wallet_derive_p2wpkh_address(addr, 96, seed, idx);
    if (n <= 0) n = wallet_seed_bip44_address(addr, seed), idx = 0;
    secure_zero(seed, sizeof seed);
    printf("%s\n", addr);
    return 0;
}

static int cmd_getprivkey(int argc, char** argv) {
    /* derive the PRIVATE KEY (hex) for address index i of the persistent wallet
     * matching getaddress's BIP84 path m/84'/0'/0'/0/idx:
     *   wallet_cli getprivkey [index] [path] */
    unsigned idx = 0;
    const char* path = default_wallet_path();
    if (argc >= 3) idx = (unsigned)strtoul(argv[2], NULL, 10);
    if (argc >= 4) path = argv[3];
    char mn[768], pass[256];
    {
        const char* sec = getenv("BMC_WALLET_PASS");
        if (sec && sec[0]) snprintf(pass, sizeof pass, "%s", sec);
        else if (!passfile_read(path, pass, (int)sizeof pass)) pass[0] = 0;
    }
    if (load_with_prompt("getprivkey", path, mn, (int)sizeof mn, pass, (int)sizeof pass)) {
        secure_zero(mn, sizeof mn); secure_zero(pass, sizeof pass); return 1;
    }
    unsigned char seed[64];
    long pl = pass[0] ? (long)strlen(pass) : 0;
    int sok = wallet_mnemonic_seed(seed, mn, pass[0] ? pass : NULL, pl);
    secure_zero(mn, sizeof mn); secure_zero(pass, sizeof pass);
    if (sok <= 0) {
        secure_zero(seed, sizeof seed);
        fprintf(stderr, "getprivkey: BIP39 seed derivation failed\n");
        return 1;
    }
    /* v0.6.0: match cmd_getaddress BIP84 m/84'/0'/0'/0/idx */
    unsigned char k[32], c[32];
    unsigned indexes[5] = { 84u | 0x80000000u, 0x80000000u, 0x80000000u, 0, idx };
    int dok = bip32_derive_path(k, c, seed, 64, indexes, 5);
    secure_zero(seed, sizeof seed);
    if (dok != 1) {
        secure_zero(k, sizeof k); secure_zero(c, sizeof c);
        fprintf(stderr, "getprivkey: derivation failed\n");
        return 1;
    }
    print_hex(k, 32); printf("\n");
    secure_zero(k, sizeof k); secure_zero(c, sizeof c);
    return 0;
}

static int cmd_seed(int argc, char** argv) {
    /* restore a recoverable seed from a mnemonic (and optional passphrase):
     *   wallet_cli seed "<w0 w1 ... wn>" [passphrase]   (sentence in quotes) */
    if (argc < 3) {
        fprintf(stderr, "usage: wallet_cli seed \"<mnemonic sentence>\" [passphrase]\n");
        return 2;
    }
    const char* mn = argv[2];
    int nw = wallet_mnemonic_validate(mn);
    if (nw <= 0) {
        fprintf(stderr, "seed: invalid mnemonic (bad wordlist entry or checksum)\n");
        return 1;
    }
    const char* pass = (argc >= 4) ? argv[3] : NULL;
    long passlen = pass ? (long)strlen(pass) : 0;
    unsigned char seed[64];
    if (wallet_mnemonic_seed(seed, mn, pass, passlen) <= 0) {
        secure_zero(seed, sizeof seed);
        fprintf(stderr, "seed: BIP39 seed derivation failed (passphrase too long?)\n");
        return 1;
    }
    char xprv[128], addr[64];
    wallet_seed_master_xprv(xprv, seed);
    wallet_seed_bip44_address(addr, seed);
    printf("words:    %d\n", nw);
    if (pass) printf("passphrase: %s\n", pass);
    printf("seed:     "); print_hex(seed, 64); printf("\n");
    printf("xprv:     %s\n", xprv);
    printf("m/44'/0'/0'/0/0: %s\n", addr);
    secure_zero(seed, sizeof seed); secure_zero(xprv, sizeof xprv);
    return 0;
}

/* history / listtransactions: print the persistent transaction journal. */
static int cmd_history(int argc, char** argv) {
    /* usage: wallet_cli history [path]      (path defaults to the journal next
     *        to the default wallet store: data/bmcwallet.dat.txlog) */
    char path[1024];
    const char* p = (argc >= 3) ? argv[2] : txlog_path_for(NULL, path, sizeof path);
    char out[8192];
    if (txlog_list(p, out, sizeof out) != 0) {
        fprintf(stderr, "history: could not read %s\n", p);
        return 1;
    }
    if (!out[0]) { printf("(empty)\n"); return 0; }
    printf("%s", out);
    return 0;
}

/* signmessage: sign an arbitrary message with a wallet private key.
 *   usage: wallet_cli signmessage <priv_hex> <message>
 *   prints the BIP137 message signature as r||s hex (128 chars), plus the
 *   Core-compatible recoverable base64 form (verifiable from an ADDRESS alone). */
static int cmd_signmessage(int argc, char** argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: wallet_cli signmessage <priv_hex> <message>\n"
                        "       (message may contain spaces; quote it)\n");
        return 2;
    }
    unsigned char priv[32];
    if (!hex_to_bytes(priv, argv[2], 64)) {
        fprintf(stderr, "signmessage: bad private key hex\n"); return 1;
    }
    char rs[129];
    if (msg_sign(priv, argv[3], rs) != 0) {
        fprintf(stderr, "signmessage: signing failed\n"); return 1;
    }
    char coreb64[96];
    int core_ok = (msg_sign_core(priv, argv[3], coreb64) == 0);
    unsigned char pub[33];
    scalar_to_pubkey(pub, priv);
    unsigned char h[20];
    wallet_key_h160(h, priv);
    char addr[64];
    wallet_address(addr, priv);   /* always fills buffer (returns 0); mainnet P2PKH */
    printf("signature:  %s\n", rs);
    printf("pubkey:     "); print_hex(pub, 33); printf("\n");
    printf("address:    %s\n", addr);
    if (core_ok) {
        printf("sig_core:   %s\n", coreb64);
        printf("check:      wallet_cli verifymessage %s \"%s\" %s\n",
               addr, argv[3], coreb64);
    }
    return 0;
}

/* verifymessage: verify a message signature against a public key or address.
 *   usage: wallet_cli verifymessage <pub_hex66|address> <message> <sig>
 *   <sig> is the 128-char r||s hex when verifying against a pubkey, OR the
 *   Core base64 compact signature when verifying against an ADDRESS alone
 *   (pubkey recovered from sig via msg_verify_core, hash160 compared to addr).
 *   Prints "true"/"false"; exit 0 if valid, 1 if invalid/malformed. */
static int cmd_verifymessage(int argc, char** argv) {
    if (argc < 5) {
        fprintf(stderr, "usage: wallet_cli verifymessage <pub_hex66|address> <message> <sig>\n"
                        "       (address mode uses the Core base64 compact sig;\n"
                        "        pubkey mode uses the 128-char r||s hex)\n");
        return 2;
    }
    const char* who = argv[2];
    const char* msg = argv[3];
    const char* sig = argv[4];
    int ok = 0;
    /* ---- pubkey given directly? (66 hex = 33 bytes) -> r||s hex sig ---- */
    unsigned char pub[33];
    if (strlen(who) == 66 && hex_to_bytes(pub, who, 66)) {
        if (strlen(sig) == 128) {
            ok = (msg_verify(pub, msg, sig) == 1);
        } else {
            fprintf(stderr, "verifymessage: pubkey mode expects a 128-char r||s hex sig\n");
            return 2;
        }
    } else {
        /* ---- address mode: recover pubkey from the Core base64 compact sig --- */
        int r = msg_verify_core(who, msg, sig);
        if (r == 0) ok = 0;         /* valid structure but address mismatch */
        else if (r == 1) ok = 1;
        else {
            fprintf(stderr, "verifymessage: malformed address or signature\n");
            return 2;
        }
    }
    printf("%s\n", ok ? "true" : "false");
    return ok ? 0 : 1;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: wallet_cli <gen|addr|netaddr|sign|send|sendtoaddress|balance|getnewaddress|getrawchangeaddress|validateaddress|getaddressinfo|gettxout|listunspent|decoderawtransaction|signrawtransactionwithkey|mnemonic|seed|init|load|getaddress|getprivkey|abook|history|listtransactions|signmessage|verifymessage> [args...]\n");
        return 2;
    }
    if (!strcmp(argv[1], "gen")) return cmd_gen();
    if (!strcmp(argv[1], "mnemonic")) return cmd_mnemonic();
    if (!strcmp(argv[1], "seed")) return cmd_seed(argc, argv);
    if (!strcmp(argv[1], "init")) return cmd_init(argc, argv);
    if (!strcmp(argv[1], "load")) return cmd_load(argc, argv);
    if (!strcmp(argv[1], "getaddress")) return cmd_getaddress(argc, argv);
    if (!strcmp(argv[1], "getprivkey")) return cmd_getprivkey(argc, argv);
    if (!strcmp(argv[1], "abook")) return cmd_abook(argc, argv);
    if (!strcmp(argv[1], "addr")) {
        if (argc < 3) { fprintf(stderr, "usage: wallet_cli addr <privkey_hex>\n"); return 2; }
        return cmd_addr(argv[2]);
    }
    if (!strcmp(argv[1], "netaddr")) {
        if (argc < 3) { fprintf(stderr, "usage: wallet_cli netaddr <privkey_hex>\n"); return 2; }
        return cmd_netaddr(argv[2]);
    }
    if (!strcmp(argv[1], "sign")) {
        if (argc < 5) { fprintf(stderr, "usage: wallet_cli sign <tx_hex> <privkey_hex> <input_idx>\n"); return 2; }
        return cmd_sign(argv[2], argv[3], argv[4]);
    }
    if (!strcmp(argv[1], "send")) return cmd_send(argc, argv);
    if (!strcmp(argv[1], "balance")) return cmd_balance(argc, argv);
    if (!strcmp(argv[1], "getnewaddress")) return cmd_getnewaddress(argc, argv, 0);
    if (!strcmp(argv[1], "getrawchangeaddress")) return cmd_getnewaddress(argc, argv, 1);
    if (!strcmp(argv[1], "validateaddress")) return cmd_validateaddress(argc, argv, 0);
    if (!strcmp(argv[1], "getaddressinfo")) return cmd_validateaddress(argc, argv, 1);
    if (!strcmp(argv[1], "gettxout")) return cmd_gettxout(argc, argv);
    if (!strcmp(argv[1], "listunspent")) return cmd_listunspent(argc, argv);
    if (!strcmp(argv[1], "decoderawtransaction")) return cmd_decoderawtx(argc, argv);
    if (!strcmp(argv[1], "signrawtransactionwithkey")) return cmd_signraw(argc, argv);
    if (!strcmp(argv[1], "sendtoaddress")) return cmd_sendtoaddress(argc, argv);
    if (!strcmp(argv[1], "history")) return cmd_history(argc, argv);
    if (!strcmp(argv[1], "listtransactions")) return cmd_history(argc, argv);
    if (!strcmp(argv[1], "signmessage")) return cmd_signmessage(argc, argv);
    if (!strcmp(argv[1], "verifymessage")) return cmd_verifymessage(argc, argv);
    fprintf(stderr, "unknown command: %s\n", argv[1]);
    return 2;
}
