/* rpc_wallet_ops.c -- Core's Wallet RPC category beyond the query subset.
 *
 * rpc_commands.c owns the wallet methods that read derived keys, the UTXO
 * list and the send journal (getnewaddress, listunspent, getbalance,
 * listtransactions, gettransaction, getwalletinfo, getbalances, the PSBT
 * family). This module adds the rest of Core's Wallet category: labels,
 * wallet inventory, output locks, message signing, descriptor reporting, the
 * encryption-state methods, and the lifecycle methods this node cannot honour.
 *
 * It follows the same rule the network methods do. Every method here is
 * either
 *   (a) backed by real wallet state, or
 *   (b) an EXACT reproduction of the answer Core gives in this node's
 *       situation (an unencrypted wallet, no rescan in flight), or
 *   (c) an explicit -1 refusal naming what is missing.
 * None of them returns a plausible-looking value it did not compute. A
 * `backupwallet` that reports success without writing a file, or a `setban`
 * that reports success without banning, leaves the caller worse off than an
 * error would -- they now believe something false.
 *
 * The shapes were taken off a running Core oracle (v31.99, 2026-08-25), not
 * from memory: getaddressesbylabel's {address:{purpose}} map and its -11,
 * signmessage's -5/-3/-4 ladder, walletlock/walletpassphrase's -15 text,
 * listwalletdir's {wallets:[{name,warnings}]}, and abortrescan's bare false.
 */

#include "daemon/wallet_pass.h"   /* wallet passphrase source (audit finding 2) */
#include "daemon/secure_zero.h"
#include "bmc_csprng.h"
#include "bmc_fsync.h"
#include "rpc_wallet_ops.h"
#include "rpc_chain.h"
/* rpc_node_mempool_rawtx (bumpfee reads the original out of the pool).
 * Included for the PROTOTYPE, not convenience: without it the call was
 * implicit, so the compiler assumed int for a long-returning function
 * and the declaration in rpc_node.h was dead -- a signature change on
 * either side would not have been caught. */
#include "rpc_node.h"
#include <fcntl.h>
#include "daemon/chainparams.h"   /* extended-key version bytes per chain */
#include "wallet_scan.h"
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>
/* WAL-8: Core rpcwallet.cpp MAX_SLEEP_TIME */
#define WOP_MAX_SLEEP_TIME 100000000LL
#include <sys/stat.h>
#include <unistd.h>

/* ---- wallet_core / wallet_labels / descriptor externs -------------------- */
extern int  wallet_validate_address(const char* str, int* type_, unsigned char* version,
                                    unsigned char h160[20], unsigned char prog32[32]);
extern int  msg_sign_core(const unsigned char priv_be[32], const char* message, char sig_b64[96]);
extern int  bip32_derive_path(unsigned char k[32], unsigned char c[32],
                              const unsigned char* seed, long seedlen,
                              const unsigned* indexes, long n);
extern int  bip32_extkey_serialize(unsigned char ser[78], int is_priv, unsigned char depth,
                                   const unsigned char parent_fp[4], unsigned child,
                                   const unsigned char c[32], const unsigned char* key, long keylen);
extern void base58check_encode(char* out, const unsigned char* payload, long long paylen);
extern void scalar_to_pubkey(unsigned char pub[33], const unsigned char priv_be[32]);
extern void hash160(unsigned char out[20], const void* in, long long len);

extern int lbl_validate(const char* label);
extern int lbl_get(const char* path, const char* addr, char* out, int cap);
extern int lbl_set(const char* path, const char* addr, const char* label);
extern int lbl_count(const char* path);
extern int lbl_get_i(const char* path, int i, char* addr, int addrcap, char* label, int labelcap);

/* wallet_validate_address's type enum, mirrored from wallet_core.c. */
enum { WOP_ADDR_INVALID = 0, WOP_ADDR_P2PKH, WOP_ADDR_P2WPKH,
       WOP_ADDR_P2SH, WOP_ADDR_P2WSH, WOP_ADDR_P2TR, WOP_ADDR_UNKNOWN };

/* ---- paths --------------------------------------------------------------
 * The daemon may run from the datadir or from its parent; every wallet
 * reader in this tree probes the same two candidates, so these do too
 * rather than inventing a third convention. */
#define WOP_LABELS_REL  "labels.dat"
#define WOP_WALLET_REL  "bmcwallet.dat"

#define WOP_WALLET_NAME "bmcwallet"   /* the default wallet's display name */

/* ==== multi-wallet state (single-ACTIVE-wallet model) ====================
 * Core can serve many loaded wallets at once, routed by /wallet/<name>
 * endpoints. This node's wallet machinery (seed slot, label store, scan
 * journal, caches) is single-instance, so exactly ONE wallet is active at a
 * time: createwallet/loadwallet switch to it, unloadwallet leaves none.
 * That divergence is stated in the loadwallet error when a second concurrent
 * load is attempted, not hidden.
 *
 * g_aw_state: 0 = boot default (the legacy store, loaded by the daemon at
 * startup when present); 1 = an explicitly loaded wallet (g_aw_name); 2 =
 * explicitly none (after unloadwallet). */
static char g_aw_name[64];
static int  g_aw_state;
static int  g_aw_watchonly;          /* active wallet has no keys, only
                                        imported descriptors */
static void (*g_aw_install_seed)(const unsigned char*);   /* daemon-registered */
void rpc_wops_set_seed_installer(void (*fn)(const unsigned char*)){ g_aw_install_seed = fn; }

const char* rpc_wops_active_wallet_name(void){
    if (g_aw_state == 2) return NULL;
    return g_aw_state == 1 ? g_aw_name : WOP_WALLET_NAME;
}
int rpc_wops_watchonly(void){ return g_aw_watchonly; }

/* Reject anything that could escape the wallets/ directory. Core's rule
 * (util/string.h + wallet.cpp): letters, digits and a safe punctuation set,
 * no path separators, no leading dot. */
static int wop_name_ok(const char* n){
    if (!n || !*n || strlen(n) >= sizeof g_aw_name) return 0;
    if (n[0] == '.' || strstr(n, "..") != NULL) return 0;
    for (const char* p = n; *p; p++)
        if (!((*p>='a'&&*p<='z')||(*p>='A'&&*p<='Z')||(*p>='0'&&*p<='9')||
              *p=='-'||*p=='_'||*p=='.')) return 0;
    return 1;
}

#define WOP_WATCH_REL  "bmcwallet.watch"     /* watch-only shell marker  */
#define WOP_DESCS_REL  "descriptors.dat"     /* imported descriptors     */
/* header of an exportwatchonlywallet file: what lets restorewallet tell an
 * exported watch-only wallet from a seed backup and install the right kind */
#define WOP_WATCH_EXPORT_MAGIC "BMCWATCHEXPORT v1"

/* forward decl: the ACTIVE wallet may scope wallet files into a subdir */
static const char* wop_wallet_prefix(void);
static void wop_idx_invalidate(void);
/* weak mempool iterator from rpc_node.c (NULL in standalone tests without rpc_node.o) */
extern long rpc_node_mempool_foreach(void (*cb)(const unsigned char txid_wire[32],
                                                const unsigned char* tx, unsigned long len,
                                                void* ctx), void* ctx) __attribute__((weak));
/* Core -walletdir (set by main.c via rpc_wops_set_walletdir; empty = legacy layout) */
static char g_walletdir[256];

static const char* wop_path(const char* rel, char* buf, size_t cap){
    const char* wp = wop_wallet_prefix();
    if (g_walletdir[0]){ snprintf(buf, cap, "%s/%s%s", g_walletdir, wp, rel); return buf; }
    snprintf(buf, cap, "data/%s%s", wp, rel);
    struct stat sb;
    if (stat(buf, &sb) == 0) return buf;
    snprintf(buf, cap, "%s%s", wp, rel);
    if (stat(buf, &sb) == 0) return buf;
    /* Neither exists yet. Writers need a path anyway: prefer data/ when that
     * directory is present, else the cwd -- the same choice the CLI makes. */
    if (stat("data", &sb) == 0 && S_ISDIR(sb.st_mode)) snprintf(buf, cap, "data/%s%s", wp, rel);
    else snprintf(buf, cap, "%s%s", wp, rel);
    return buf;
}
/* Extended-key version bytes for the ACTIVE chain, stamped over what
 * bip32_extkey_serialize emits. That routine hardcodes mainnet's pair in
 * assembly, so every xpub this node produced was a mainnet xpub -- which
 * Core's descriptor parser rejects outright on regtest or testnet4 ("key
 * ... is not valid"). Patching the four bytes here keeps the asm untouched
 * and puts the chain rule where the other chain rules already live. */
/* WEAK: several test targets link this object without chainparams.o, the
 * same reason tx_wtxid is weak in rpc_node.c. A build without it falls back
 * to mainnet's pair below, which is what those targets mean anyway. */
extern const chainparams_t* g_chainp __attribute__((weak));

static void wop_stamp_extkey_version(unsigned char ser[78], int want_priv){
    unsigned int v = 0;
    if (&g_chainp && g_chainp)
        v = want_priv ? g_chainp->xprv_version : g_chainp->xpub_version;
    if (!v) v = want_priv ? 0x0488ADE4u : 0x0488B21Eu;   /* mainnet default */
    ser[0] = (unsigned char)(v >> 24); ser[1] = (unsigned char)(v >> 16);
    ser[2] = (unsigned char)(v >> 8);  ser[3] = (unsigned char)v;
}

/* ==== added HD keys (addhdkey) ===========================================
 * Core's addhdkey adds a BIP32 extended PRIVATE key to the wallet, to be
 * used later by createwalletdescriptor. Getting this right needed three
 * things, and skipping any of them makes the feature a hazard rather than a
 * gap:
 *
 *  1. THE KEY MUST BE PROTECTED AS THE SEED IS. An xprv in plaintext beside
 *     a passphrase-encrypted mnemonic would silently become the weakest
 *     thing in the wallet directory. It goes through wallet_secret_write,
 *     which reuses the mnemonic's own KDF, cipher and tag.
 *
 *  2. RECORDS MUST SAY WHICH KEY THEY BELONG TO. The scan identified a key
 *     by (keyidx, branch) alone. Two HD keys collide on that immediately --
 *     both have an index 0 receive key -- so an output paying key B would
 *     resolve to key A's address, and the wallet would build a spend against
 *     the wrong scriptPubKey. That is why the record format gained an hdkey
 *     byte (BMCWSCN4) rather than this being a pure RPC addition.
 *
 *  3. THE SIGNER MUST HOLD THEM. signrawtransactionwithwallet offers every
 *     window key and lets the matcher pick; an added key whose private half
 *     never reached that list would produce coins the wallet reports as
 *     spendable and then cannot sign.
 *
 * PATH CONVENTION: an added key is treated as an ACCOUNT node, and addresses
 * come from <i>/<branch> beneath it -- the same tail this wallet derives
 * under m/84'/0'/0', so one convention covers both. */
#define WOP_HDKEYS_REL  "walletkeys.dat"
#define WOP_HDK_MAGIC   "BMCHDK v1"
#define WOP_MAX_HDKEYS  8            /* hdkey 0 is the seed; 1..7 added */

extern int  wallet_secret_write(const char* path, const char* magic,
                                const char* plaintext, const char* pass);
extern int  wallet_secret_read(const char* path, const char* magic,
                               char* out, int cap, const char* pass);
extern int  wallet_base58check_decode(unsigned char* out, long cap, long* outlen,
                                      const char* str);
extern int  bip32_ckd_priv(unsigned char k[32], unsigned char c[32],
                           const unsigned char kpar[32], const unsigned char cpar[32],
                           unsigned index);

static char g_hdk[WOP_MAX_HDKEYS][128];   /* xprv strings; [0] unused (the seed) */
static int  g_hdk_n = -1;                 /* count of ADDED keys, -1 = not loaded */

/* The wallet passphrase. One lookup, shared with the boot path, so the two
 * cannot disagree about which secret protects this wallet --
 * daemon/wallet_pass.c. <store>.pass is deliberately NOT consulted here any
 * more (audit 2026-08-29 finding 2). */
static int wop_wallet_pass(char* out, size_t cap){
    return wallet_pass_load(out, (int)cap, 0);
}

static int wop_hdkeys_load(void){
    if (g_hdk_n >= 0) return g_hdk_n;
    g_hdk_n = 0;
    char pass[256];
    if (!wop_wallet_pass(pass, sizeof pass)) return 0;
    char pb[512]; struct stat sb;
    const char* path = wop_path(WOP_HDKEYS_REL, pb, sizeof pb);
    if (stat(path, &sb) != 0){ memset(pass, 0, sizeof pass); return 0; }
    static char blob[WOP_MAX_HDKEYS * 128 + 64];
    int rc = wallet_secret_read(path, WOP_HDK_MAGIC, blob, (int)sizeof blob, pass);
    memset(pass, 0, sizeof pass);
    if (rc != 0) return 0;                 /* wrong passphrase or tampered */
    char* save = NULL;
    for (char* t = strtok_r(blob, "\n", &save); t && g_hdk_n < WOP_MAX_HDKEYS - 1;
         t = strtok_r(NULL, "\n", &save))
        if (t[0]) snprintf(g_hdk[++g_hdk_n], sizeof g_hdk[0], "%s", t);
    memset(blob, 0, sizeof blob);
    return g_hdk_n;
}

static int wop_hdkeys_save(void){
    char pass[256];
    if (!wop_wallet_pass(pass, sizeof pass)) return 0;
    static char blob[WOP_MAX_HDKEYS * 128 + 64];
    blob[0] = 0;
    for (int i = 1; i <= g_hdk_n; i++){
        strncat(blob, g_hdk[i], sizeof blob - strlen(blob) - 2);
        strncat(blob, "\n", sizeof blob - strlen(blob) - 1);
    }
    char pb[512];
    int rc = wallet_secret_write(wop_path(WOP_HDKEYS_REL, pb, sizeof pb),
                                 WOP_HDK_MAGIC, blob, pass);
    memset(pass, 0, sizeof pass);
    memset(blob, 0, sizeof blob);
    return rc == 0;
}

/* xprv -> (key, chaincode). Returns 1 on a well-formed mainnet xprv. */
static int wop_hdk_parse(const char* xprv, unsigned char k[32], unsigned char c[32]){
    unsigned char dec[128]; long dl = 0;
    if (!wallet_base58check_decode(dec, (long)sizeof dec, &dl, xprv)) return 0;
    if (dl != 78) return 0;
    /* A PRIVATE extended key, on either version pair -- mainnet xprv
     * (0488ADE4) or the test-chain tprv (04358394). A key that is not
     * private cannot sign, and accepting one would create exactly the
     * unspendable-but-reported-spendable coins this design is avoiding. */
    { unsigned int v = ((unsigned)dec[0]<<24)|((unsigned)dec[1]<<16)|
                       ((unsigned)dec[2]<<8)|dec[3];
      if (v != 0x0488ADE4u && v != 0x04358394u) return 0; }
    if (dec[45] != 0x00) return 0;               /* private keys are 0x00-prefixed */
    /* WAL-19 (audit 2026-09-03): the 32-byte scalar was accepted WITHOUT a
     * range check, so an xprv whose key is 0 or >= n parsed as well-formed.
     * Core rejects it -- CExtKey::Decode builds a CKey and IsValid() requires
     * 0 < k < n -- and a key outside that range cannot sign, so importing one
     * produces exactly the unspendable-but-reported-spendable coins the
     * version check above this line exists to prevent.
     *
     * Unlike the rest of WAL-19 (an unreduced z, an unchecked k == 0), this is
     * not a 2^-128 accident: the scalar comes straight from an operator- or
     * attacker-supplied string, so the invalid case is reachable by simply
     * typing it. scalar_small_nonzero (bitcoin_keys.asm) is the tree's
     * existing 0 < k < n predicate, already used by bip32_ckd_priv. */
    { extern int scalar_small_nonzero(const unsigned char k[32]);
      if (!scalar_small_nonzero(dec + 46)){ secure_zero(dec, sizeof dec); return 0; } }
    memcpy(c, dec + 13, 32);
    memcpy(k, dec + 46, 32);
    secure_zero(dec, sizeof dec);
    return 1;
}

/* the xpub string for an added key, as gethdkeys reports it */
static int wop_hdk_xpub(const char* xprv, char out[128]){
    unsigned char dec[128]; long dl = 0;
    if (!wallet_base58check_decode(dec, (long)sizeof dec, &dl, xprv) || dl != 78){
        secure_zero(dec, sizeof dec);
        return 0;
    }
    unsigned char pub[33];
    scalar_to_pubkey(pub, dec + 46);
    unsigned char ser[78];
    /* is_priv = 0: the PUBLIC form. gethdkeys reports xpubs, never xprvs --
     * this node does not serve private key material over RPC. */
    bip32_extkey_serialize(ser, 0, dec[4], dec + 5,
                           (unsigned)((dec[9]<<24)|(dec[10]<<16)|(dec[11]<<8)|dec[12]),
                           dec + 13, pub, 33);
    secure_zero(dec, sizeof dec);
    wop_stamp_extkey_version(ser, 0);
    base58check_encode(out, ser, 78);
    return out[0] != 0;
}

/* the private key at <branch>/<idx> (standard BIP44/84 order) under added key `hdk` (1-based) */
static int wop_hdk_derive(int hdk, unsigned idx, int branch, unsigned char out[32]){
    if (hdk < 1 || hdk > g_hdk_n) return 0;
    unsigned char k[32], c[32], k1[32], c1[32], c2[32];
    int ok = 0;
    if (wop_hdk_parse(g_hdk[hdk], k, c) &&
        bip32_ckd_priv(k1, c1, k, c, (unsigned)branch) == 1 &&
        bip32_ckd_priv(out, c2, k1, c1, idx) == 1)
        ok = 1;
    secure_zero(k, sizeof k); secure_zero(c, sizeof c);
    secure_zero(k1, sizeof k1); secure_zero(c1, sizeof c1);
    secure_zero(c2, sizeof c2);
    return ok;
}

int rpc_wops_hdkey_count(void){ return wop_hdkeys_load(); }

/* Every private key an ADDED hd key contributes over the signing window.
 * signrawtransactionwithwallet appends these to the seed's, because a key
 * the wallet watches but cannot sign for is worse than one it never had. */
int rpc_wops_hdkey_privkeys(unsigned char (*out)[32], int cap, unsigned window){
    int n = wop_hdkeys_load(), m = 0;
    for (int h = 1; h <= n; h++)
        for (unsigned i = 0; i < window && m < cap; i++)
            for (int b = 0; b <= 1 && m < cap; b++)
                if (wop_hdk_derive(h, i, b, out[m])) m++;
    return m;
}

/* ==== wallet flags =======================================================
 * Core has exactly one MUTABLE wallet flag, avoid_reuse, and setwalletflag
 * exists to toggle it. A flag that is stored and then ignored would be worse
 * than refusing the call: the caller would be told the wallet now avoids
 * reusing addresses when it does not. So this is wired all the way through
 * -- persisted here, honoured by coin selection in wf_coins, and reported by
 * getwalletinfo and listunspent. */
#define WOP_FLAGS_REL "walletflags.dat"
static int g_wop_avoid_reuse = -1;        /* -1 = not loaded */

static int wop_avoid_reuse_load(void){
    if (g_wop_avoid_reuse >= 0) return g_wop_avoid_reuse;
    g_wop_avoid_reuse = 0;
    char pb[512]; FILE* f = fopen(wop_path(WOP_FLAGS_REL, pb, sizeof pb), "r");
    if (!f) return 0;
    char line[128];
    while (fgets(line, sizeof line, f))
        if (!strncmp(line, "avoid_reuse=", 12)) g_wop_avoid_reuse = (line[12] == '1');
    fclose(f);
    return g_wop_avoid_reuse;
}
int rpc_wops_avoid_reuse(void){ return wop_avoid_reuse_load(); }

static void wop_fsync_dir(const char* path){
    char dir[1024]; snprintf(dir, sizeof dir, "%s", path);
    char* sl = strrchr(dir, '/');
    if (sl){ if (sl == dir) sl[1] = 0; else *sl = 0; }
    else { dir[0] = '.'; dir[1] = 0; }
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0){ (void)bmc_fsync_durable(dfd); close(dfd); }
}

/* Atomic, owner-only (0600), symlink-safe (O_NOFOLLOW), F_FULLFSYNC-durable
 * file write with parent directory sync. Returns 1 on success, 0 on error. */
static int wop_write_file_durable(const char* path, const void* data, size_t len){
    char tmp[1088];
    if (snprintf(tmp, sizeof tmp, "%s.tmp", path) >= (int)sizeof tmp) return 0;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return 0;
    if (fchmod(fd, 0600) != 0){ close(fd); unlink(tmp); return 0; }
    const unsigned char* p = (const unsigned char*)data;
    size_t off = 0;
    while (off < len){
        ssize_t w = write(fd, p + off, len - off);
        if (w < 0){ if (errno == EINTR) continue; close(fd); unlink(tmp); return 0; }
        off += (size_t)w;
    }
    if (bmc_fsync_durable(fd) != 0){ close(fd); unlink(tmp); return 0; }
    if (close(fd) != 0){ unlink(tmp); return 0; }
    if (rename(tmp, path) != 0){ unlink(tmp); return 0; }
    wop_fsync_dir(path);
    return 1;
}

static void wop_session_reset(void);

static int wop_avoid_reuse_save(int on){
    char pb[512], body[64];
    int n = snprintf(body, sizeof body, "avoid_reuse=%d\n", on ? 1 : 0);
    if (n <= 0 || (size_t)n >= sizeof body) return 0;
    if (!wop_write_file_durable(wop_path(WOP_FLAGS_REL, pb, sizeof pb), body, (size_t)n))
        return 0;
    g_wop_avoid_reuse = on ? 1 : 0;
    return 1;
}

/* Core IsSpentKey: a destination counts as USED once any output paying it
 * has been spent. Reusing such an address links the new payment to the old
 * one on chain, which is what avoid_reuse exists to prevent. */
static int wop_key_is_reused(const wscan_rec* recs, long n,
                             unsigned keyidx, unsigned char branch){
    for (long i = 0; i < n; i++){
        if (recs[i].kind != 0) continue;
        if (recs[i].keyidx != keyidx || recs[i].branch != branch) continue;
        for (long j = 0; j < n; j++)
            if (recs[j].kind == 1 && recs[j].vout == recs[i].vout &&
                !memcmp(recs[j].prev_txid, recs[i].txid, 32)) return 1;
    }
    return 0;
}

static int wop_exists(const char* rel){
    char b[512]; struct stat sb;
    const char* wp = wop_wallet_prefix();
    snprintf(b, sizeof b, "data/%s%s", wp, rel); if (stat(b, &sb) == 0) return 1;
    snprintf(b, sizeof b, "%s%s", wp, rel);      return stat(b, &sb) == 0;
}
/* "" for the default wallet; "wallets/<name>/" for a named one. A static
 * buffer is fine: single RPC thread, and the prefix changes only inside
 * load/create which run on that thread. */
/* Core -walletdir: the directory every wallet file lives under. Empty =
 * the legacy layout (the chain directory, or data/ beneath it). Set by
 * main.c from the config so this file carries no node_config dependency. */
void rpc_wops_set_walletdir(const char* d){ snprintf(g_walletdir, sizeof g_walletdir, "%s", d ? d : ""); }
static rpc_wops_defaults g_wdef = { WOT_BECH32, -1, 6, 1, 1, 1000, 0, 10000, 10000, 0, 0, 1, 10000000 };
static int g_wdef_set = 0;   /* 0 = pre-config behaviour (min-relay fallback when the estimator is empty) */
void rpc_wops_set_defaults(const rpc_wops_defaults* d){ if (d){ g_wdef = *d; g_wdef_set = 1; } }
int rpc_wops_default_type(int is_change){
    if (!is_change) return g_wdef.addresstype;
    if (g_wdef.changetype >= 0) return g_wdef.changetype;
    /* Core's rule when -changetype is unset: legacy wallets make legacy
     * change, everything else bech32 (the "implementation detail") */
    return g_wdef.addresstype == WOT_LEGACY ? WOT_LEGACY : WOT_BECH32;
}
const char* rpc_wops_walletdir(void){ return g_walletdir; }
static const char* wop_wallet_prefix(void){
    static char pfx[96];
    if (g_aw_state == 1 && g_aw_name[0]){
        snprintf(pfx, sizeof pfx, "wallets/%s/", g_aw_name);
        return pfx;
    }
    return "";
}

/* The DEFAULT wallet's name. Named wallets (multi-wallet, 2026-08-27) live
 * under wallets/<name>/ beneath the same data root; the default wallet stays
 * at the legacy root path so production is untouched. */


/* ---- small helpers ------------------------------------------------------ */
static int wop_err(long* ec, const char** em, long code, const char* msg){
    *ec = code; *em = msg; return 0;
}
static const char* wop_str_arg(const rj_val* p, size_t i){
    if (!p || p->typ != RJ_ARR || p->nitems <= i) return NULL;
    return p->items[i]->typ == RJ_STR ? p->items[i]->str : NULL;
}

/* Core renders amounts through ValueFromAmount; rpc_commands.c owns the
 * exact formatter and exports it. */
extern void rpc_amounts(long long sats, char* out, size_t outcap);

/* ==== labels =============================================================
 * Core's model: every wallet address has exactly one label (default ""),
 * and one label may name many addresses. wallet_labels.c stores that
 * inversion; see its header for why the pre-existing wallet_book.c could
 * not be reused. */

static unsigned wop_target_window(int t, int ch);
#include "rpc_wallet_mgmt.h"

/* ==== the wallet rescan ==================================================
 * asm/wallet_scan.c walks the archive and records every output paying this
 * wallet and every input spending one. Everything below reads that record
 * file; nothing here re-derives money from anywhere else, so a figure this
 * module reports is a figure the scan actually saw.
 *
 * The archive reader and the tip are INJECTED rather than linked, for the
 * same reason the mempool hooks and the address book are: rpc_wallet_ops.c
 * has no business pulling the block store into every target that links it.
 */
static long (*g_wops_read_block)(long h, unsigned char* buf, long cap);
static unsigned char* g_wops_blockbuf;
static long g_wops_bufcap;
static long (*g_wops_tip)(void);

void rpc_wops_set_scanner(long (*read_block)(long, unsigned char*, long),
                          unsigned char* blockbuf, long bufcap,
                          long (*tip)(void)){
    g_wops_read_block = read_block; g_wops_blockbuf = blockbuf;
    g_wops_bufcap = bufcap; g_wops_tip = tip;
}

#define WOP_SCAN_REL   "walletscan.dat"
/* Initial derivation window per (type, branch). Dynamic gap-limit expansion
 * grows the window in chunks of WOP_GAP_LIMIT whenever addresses are issued
 * or observed approaching the frontier, so the wallet never stalls or reuses
 * index 999. */
#define WOP_SCAN_KEYS  1000
#define WOP_GAP_LIMIT  100
#define WOP_MAX_DESC_RANGE 100000
/* An ADDED hd key is new, so its address history is short; a smaller window
 * per added key keeps the matcher from growing by an order of magnitude. */
#define WOP_HDK_WINDOW 100

static void wop_idx_load(void);
static int wop_bsearch_h160(const wscan_key* keys, int nk, const unsigned char h160[20]);
static unsigned g_wop_next_idx[4][2];
static int g_wop_idx_loaded;
static wscan_rec* g_wop_recs;
static long g_wop_nrec;

static unsigned wop_target_window(int t, int ch){
    wop_idx_load();
    unsigned want = WOP_SCAN_KEYS;
    if (t >= 0 && t < 4 && ch >= 0 && ch < 2){
        unsigned issued = g_wop_next_idx[t][ch];
        if (issued < 0x7fffffffU - WOP_GAP_LIMIT && issued + WOP_GAP_LIMIT > want)
            want = issued + WOP_GAP_LIMIT;
        if (g_wop_recs && g_wop_nrec > 0){
            unsigned char want_br = WOT_BRANCH(t, ch);
            for (long i = 0; i < g_wop_nrec; i++){
                if (g_wop_recs[i].hdkey == 0 && g_wop_recs[i].branch == want_br){
                    unsigned hi = g_wop_recs[i].keyidx + 1;
                    if (hi < 0x7fffffffU - WOP_GAP_LIMIT && hi + WOP_GAP_LIMIT > want)
                        want = hi + WOP_GAP_LIMIT;
                }
            }
        }
    }
    /* Round up to chunk multiple of WOP_GAP_LIMIT to amortize cache rebuilds. */
    unsigned rem = want % WOP_GAP_LIMIT;
    if (rem) want += (WOP_GAP_LIMIT - rem);
    return want;
}

extern int  bip32_derive_path(unsigned char k[32], unsigned char c[32],
                              const unsigned char* seed, long seedlen,
                              const unsigned* indexes, long n);

static unsigned char g_ks_seed[64];
static int g_ks_valid;
static unsigned g_ks_win[4][2];
static void wop_keyset_invalidate(void){ g_ks_valid = 0; }
static wscan_key* g_ks;
static int g_ks_cap;
static int g_ks_n;

/* ---- watch-only descriptor keyset ---------------------------------------
 * A watch-only wallet has no seed; its scan window comes from the imported
 * descriptors instead. Each wscan_key carries desc_idx inline so qsort never
 * desyncs descriptor metadata from the sorted key table. */
long rpc_desc_expand(const char* in, long start, long count,
                     unsigned char (*h160s)[20], long cap, int* script_type,
                     char* err, unsigned long errcap);
int  rpc_desc_normalize(const char* in, char* out, long cap, int* is_range,
                        char* err, unsigned long errcap);
int  rpc_desc_address_at(const char* in, long idx, char* out, long cap,
                         char* err, unsigned long errcap);

static int wop_watch_keyset(const wscan_key** out){
    if (g_wk_n >= 0){ *out = g_wk; return g_wk_n; }
    int nd = wop_descs_load();
    long total = 0;
    for (int sdx = 0; sdx < nd && sdx < 255; sdx++){
        long r = g_wd[sdx].range;
        if (r < 1) r = 1;
        if (r > WOP_MAX_DESC_RANGE) r = WOP_MAX_DESC_RANGE;
        total += r;
    }
    if (total <= 0){ g_wk_n = 0; *out = g_wk; return 0; }
    if (total > g_wk_cap){
        wscan_key* nw = realloc(g_wk, (size_t)total * sizeof *nw);
        if (!nw){ *out = NULL; return 0; }
        g_wk = nw;
        g_wk_cap = (int)total;
    }
    g_wk_n = 0;
    for (int sdx = 0; sdx < nd && sdx < 255; sdx++){
        long want = g_wd[sdx].range;
        if (want < 1) want = 1;
        if (want > WOP_MAX_DESC_RANGE) want = WOP_MAX_DESC_RANGE;
        if (g_wk_n + want > g_wk_cap) want = g_wk_cap - g_wk_n;
        if (want <= 0) break;
        unsigned char (*h)[20] = malloc((size_t)want * sizeof *h);
        if (!h) continue;
        char err[128]; int sc;
        long n = rpc_desc_expand(g_wd[sdx].desc, 0, want, h, want, &sc, err, sizeof err);
        if (n >= 0){
            g_wd[sdx].script = sc;
            for (long i = 0; i < n; i++){
                memcpy(g_wk[g_wk_n].h160, h[i], 20);
                g_wk[g_wk_n].keyidx = (unsigned)i;
                g_wk[g_wk_n].branch = 0;
                g_wk[g_wk_n].hdkey = 0;
                g_wk[g_wk_n].desc_idx = (unsigned char)sdx;
                g_wk_n++;
            }
        }
        free(h);
    }
    qsort(g_wk, (size_t)g_wk_n, sizeof g_wk[0], wscan_key_cmp);
    *out = g_wk;
    return g_wk_n;
}

static int wop_keyset_cached(const rpc_wallet* w, const wscan_key** out){
    if ((!w || !w->seed) && g_aw_watchonly) return wop_watch_keyset(out);
    if (!w || !w->seed){ *out = NULL; return 0; }
    int mask = rpc_wops_active_types();
    unsigned want_win[4][2];
    long need = 0;
    int need_rebuild = !g_ks_valid || memcmp(g_ks_seed, w->seed, 64) != 0;
    for (int t = 0; t < 4; t++){
        for (int b = 0; b <= 1; b++){
            if (mask & (1 << t)){
                want_win[t][b] = wop_target_window(t, b);
                need += (long)want_win[t][b];
                if (g_ks_win[t][b] < want_win[t][b]) need_rebuild = 1;
            } else {
                want_win[t][b] = 0;
            }
        }
    }
    int nh = wop_hdkeys_load();
    need += (long)nh * WOP_HDK_WINDOW * 2;
    if (!need_rebuild){ *out = g_ks; return g_ks_n; }
    if (need > g_ks_cap){
        wscan_key* nks = realloc(g_ks, (size_t)need * sizeof *nks);
        if (!nks){ *out = NULL; return 0; }
        g_ks = nks;
        g_ks_cap = (int)need;
    }
    extern int wop_keyset(const rpc_wallet*, wscan_key*, int);
    g_ks_n = wop_keyset(w, g_ks, g_ks_cap);
    memcpy(g_ks_seed, w->seed, 64);
    memcpy(g_ks_win, want_win, sizeof g_ks_win);
    g_ks_valid = 1;
    *out = g_ks;
    return g_ks_n;
}

int wop_keyset(const rpc_wallet* w, wscan_key* keys, int cap){
    if (!w || !w->seed) return 0;
    int n = 0;
    /* every ACTIVE output type gets its own dynamic window over its own purpose path;
     * the 20 bytes stored are what the chain scan matches: the key hash for
     * pkh/wpkh, the script hash for sh(wpkh), the first 20 of Q for tr */
    int mask = rpc_wops_active_types();
    for (int t = 0; t < 4; t++){
        if (!(mask & (1 << t))) continue;
        for (int b = 0; b <= 1; b++){
            unsigned lim = wop_target_window(t, b);
            for (unsigned i = 0; i < lim && n < cap; i++){
                unsigned path[5]; rpc_wops_type_path(t, i, b, path);
                unsigned char k[32], c[32], pub[33], spk[34]; unsigned long sl;
                int ok = (bip32_derive_path(k, c, w->seed, 64, path, 5) == 1);
                if (ok){
                    scalar_to_pubkey(pub, k);
                    ok = rpc_wops_type_spk(t, pub, spk, &sl, keys[n].h160);
                }
                secure_zero(k, sizeof k);
                secure_zero(c, sizeof c);
                if (!ok) continue;
                keys[n].keyidx = i; keys[n].branch = WOT_BRANCH(t, b);
                keys[n].hdkey = 0;                     /* 0 = the wallet's own seed */
                keys[n].desc_idx = 0;
                n++;
            }
        }
    }
    /* ...then every key ADDED by addhdkey. They join the same window, so the
     * rescan finds their outputs and getbalance counts them; without this the
     * added key would be stored and otherwise inert. */
    { int nh = wop_hdkeys_load();
      for (int h = 1; h <= nh; h++)
          for (unsigned i = 0; i < WOP_HDK_WINDOW && n + 2 <= cap; i++)
              for (int b = 0; b <= 1; b++){
                  unsigned char k[32], pub[33];
                  int ok = wop_hdk_derive(h, i, b, k);
                  if (ok) scalar_to_pubkey(pub, k);
                  secure_zero(k, sizeof k);
                  if (!ok) continue;
                  hash160(keys[n].h160, pub, 33);
                  keys[n].keyidx = i; keys[n].branch = (unsigned char)b;
                  keys[n].hdkey = (unsigned char)h;
                  keys[n].desc_idx = 0;
                  n++;
              } }
    qsort(keys, (size_t)n, sizeof keys[0], wscan_key_cmp);
    return n;
}

/* ==== importdescriptors (watch-only wallets), 2026-08-27 =================
 * Core imports descriptors into any descriptor wallet. This node's HD wallet
 * is seed-defined, so descriptor import is supported for WATCH-ONLY wallets
 * (createwallet name true) -- stated in the error for the seed case rather
 * than half-imported. Result shape matches Core: one {success[,error]} per
 * request, and a warnings entry telling the caller to rescan (Core rescans
 * from `timestamp` automatically; here the rescan is the explicit
 * rescanblockchain the rest of this file already documents). */
static int cmd_importdescriptors(const rj_val* params, const rpc_wallet* w,
                                 long* ec, const char** em, rj_val** res){
    if (!params || params->typ != RJ_ARR || params->nitems < 1 ||
        params->items[0]->typ != RJ_ARR)
        return wop_err(ec, em, -8, "importdescriptors requires an array of requests");
    if (!g_aw_watchonly)
        return wop_err(ec, em, -4,
            (w && w->seed)
              ? "importdescriptors on this node serves watch-only wallets "
                "(createwallet <name> true); the loaded wallet's keys come from "
                "its own seed and cannot adopt foreign descriptors"
              : "no wallet is loaded");
    const rj_val* reqs = params->items[0];
    wop_descs_load();
    rj_val* arr = rj_arr();
    int added = 0;
    for (unsigned long i = 0; i < reqs->nitems; i++){
        rj_val* r = rj_obj();
        const rj_val* q = reqs->items[i];
        const rj_val* dv = q->typ == RJ_OBJ ? rj_obj_get((rj_val*)q, "desc") : NULL;
        char norm[340]; char err[192]; int is_range = 0;
        /* BIP389: a multipath descriptor imports as one descriptor per expansion
         * (Core: the first path receives, the second is change) */
        static char mpx[8][340]; int nmp = 1;
        if (dv && dv->typ == RJ_STR && strchr(dv->str, '<')){
            extern int rpc_desc_multipath_expand(const char* in, char (*out)[340], int cap, char* err, unsigned long errcap);
            nmp = rpc_desc_multipath_expand(dv->str, mpx, 8, err, sizeof err);
            if (nmp <= 0){ rj_obj_set(r, "success", rj_bool(0)); rj_val* e = rj_obj(); rj_obj_set(e, "code", rj_numf("%d", -5)); rj_obj_set(e, "message", rj_str(err)); rj_obj_set(r, "error", e); rj_arr_push(arr, r); continue; }
        }
        for (int mp = 0; mp < nmp; mp++){
        const char* dtext = nmp > 1 ? mpx[mp] : dv->str;
        if (mp > 0){ r = rj_obj(); }
        if (!dv || dv->typ != RJ_STR){
            rj_obj_set(r, "success", rj_bool(0));
            rj_val* e = rj_obj();
            rj_obj_set(e, "code", rj_numf("%d", -8));
            rj_obj_set(e, "message", rj_str("Descriptor not found."));
            rj_obj_set(r, "error", e);
            rj_arr_push(arr, r); continue;
        }
        if (!rpc_desc_normalize(dtext, norm, sizeof norm, &is_range, err, sizeof err)){
            rj_obj_set(r, "success", rj_bool(0));
            rj_val* e = rj_obj();
            rj_obj_set(e, "code", rj_numf("%d", -5));
            rj_obj_set(e, "message", rj_str(err));
            rj_obj_set(r, "error", e);
            rj_arr_push(arr, r); continue;
        }
        long range = 1;
        if (is_range){
            const rj_val* rg = rj_obj_get((rj_val*)q, "range");
            range = 1000;                            /* the scan window default */
            if (rg && rg->typ == RJ_NUM) range = strtol(rg->str, NULL, 10) + 1;
            else if (rg && rg->typ == RJ_ARR && rg->nitems == 2 &&
                     rg->items[1]->typ == RJ_NUM)
                range = strtol(rg->items[1]->str, NULL, 10) + 1;
            if (range < 1) range = 1;
            if (range > WOP_MAX_DESC_RANGE) range = WOP_MAX_DESC_RANGE;
        }
        int dup = 0;
        for (int k = 0; k < g_wd_n; k++) if (!strcmp(g_wd[k].desc, norm)){ dup = 1; break; }
        if (!dup && g_wd_n >= WOP_MAX_DESCS){
            rj_obj_set(r, "success", rj_bool(0));
            rj_val* e = rj_obj();
            rj_obj_set(e, "code", rj_numf("%d", -4));
            rj_obj_set(e, "message", rj_str("descriptor limit reached"));
            rj_obj_set(r, "error", e);
            rj_arr_push(arr, r); continue;
        }
        if (!dup){
            wop_desc_t* d = &g_wd[g_wd_n++];
            snprintf(d->desc, sizeof d->desc, "%s", norm);
            d->range = range; d->next = 0; d->script = 1;
            added++;
        }
        rj_obj_set(r, "success", rj_bool(1));
        rj_val* wa = rj_arr();
        rj_arr_push(wa, rj_str("run rescanblockchain to discover this descriptor's "
                               "history (this node does not rescan on import)"));
        rj_obj_set(r, "warnings", wa);
        if (mp == 0) rj_arr_push(arr, r); else rj_free(r);   /* Core answers one result per request */
        }   /* expansions */
    }
    if (added){ wop_descs_save(); g_wk_n = -1; wop_records_invalidate(); }
    *res = arr;
    return 1;
}

/* The next unused receive address of a watch-only wallet: descriptor slot 0's
 * next index (bumped and persisted). Exported for rpc_commands.c's
 * getnewaddress, whose HD path needs a seed this wallet does not have. */
int rpc_wops_watch_newaddress(char* out, long cap, long* ec, const char** em){
    static char perr[192];
    if (!g_aw_watchonly) return 0;
    if (wop_descs_load() < 1)
        return wop_err(ec, em, -4, "watch-only wallet has no descriptors: importdescriptors first");
    wop_desc_t* d = &g_wd[0];
    if (d->next >= d->range){
        if (strstr(d->desc, "/*") && d->range < WOP_MAX_DESC_RANGE){
            d->range += WOP_SCAN_KEYS;
            if (d->range > WOP_MAX_DESC_RANGE) d->range = WOP_MAX_DESC_RANGE;
            g_wk_n = -1;
        } else {
            return wop_err(ec, em, -4, "descriptor range exhausted");
        }
    }
    char err[128];
    if (!rpc_desc_address_at(d->desc, d->next, out, cap, err, sizeof err)){
        snprintf(perr, sizeof perr, "%s", err);
        return wop_err(ec, em, -4, perr);
    }
    d->next++;
    if (d->next + 20 >= d->range && strstr(d->desc, "/*") && d->range < WOP_MAX_DESC_RANGE){
        d->range += WOP_SCAN_KEYS;
        if (d->range > WOP_MAX_DESC_RANGE) d->range = WOP_MAX_DESC_RANGE;
        g_wk_n = -1;
    }
    wop_descs_save();
    return 1;
}

int rpc_wops_watch_changeaddress(char* out, long cap, long* ec, const char** em){
    static char perr[192];
    if (!g_aw_watchonly) return 0;
    if (wop_descs_load() < 1)
        return wop_err(ec, em, -4, "watch-only wallet has no descriptors: importdescriptors first");
    /* Prefer an imported internal (branch 1) descriptor when present; fall back to slot 0. */
    wop_desc_t* d = &g_wd[0];
    for (int i = 0; i < g_wd_n; i++){
        if (strstr(g_wd[i].desc, "/1/*") || strstr(g_wd[i].desc, "/1/*)")){
            d = &g_wd[i];
            break;
        }
    }
    if (d->next >= d->range){
        if (strstr(d->desc, "/*") && d->range < WOP_MAX_DESC_RANGE){
            d->range += WOP_SCAN_KEYS;
            if (d->range > WOP_MAX_DESC_RANGE) d->range = WOP_MAX_DESC_RANGE;
            g_wk_n = -1;
        } else {
            return wop_err(ec, em, -4, "descriptor range exhausted");
        }
    }
    char err[128];
    if (!rpc_desc_address_at(d->desc, d->next, out, cap, err, sizeof err)){
        snprintf(perr, sizeof perr, "%s", err);
        return wop_err(ec, em, -4, perr);
    }
    d->next++;
    if (d->next + 20 >= d->range && strstr(d->desc, "/*") && d->range < WOP_MAX_DESC_RANGE){
        d->range += WOP_SCAN_KEYS;
        if (d->range > WOP_MAX_DESC_RANGE) d->range = WOP_MAX_DESC_RANGE;
        g_wk_n = -1;
    }
    wop_descs_save();
    return 1;
}

/* hash160 of the key a record belongs to. */
static int wop_rec_h160(const wscan_key* keys, int nk, const wscan_rec* r, unsigned char h[20]){
    /* hdkey FIRST: two HD keys both have an index-0 receive key, so matching
     * on (keyidx, branch) alone hands back the wrong address as soon as a
     * second key exists -- and the wallet would then build a spend against a
     * scriptPubKey the coin is not locked to. */
    for (int i = 0; i < nk; i++)
        if (keys[i].hdkey == r->hdkey &&
            keys[i].keyidx == r->keyidx && keys[i].branch == r->branch){
            memcpy(h, keys[i].h160, 20); return 1; }
    return 0;
}

/* The wallet's own P2WPKH address for a key, as getnewaddress renders it. */
extern long wallet_p2wpkh_address(char* out, long cap, const unsigned char h160[20]);
extern int  wallet_script_to_address(char* out, long cap, const unsigned char* script, long slen);
/* the address of a key-window entry, by its output type: the stored 20 bytes
 * are the key hash (wpkh/pkh) or script hash (sh) directly; a tr entry holds
 * only the first 20 bytes of Q, so it is re-derived from the cached seed */
static int wop_key_address(const wscan_key* k, char* out, long cap){
    int t = WOT_TYPE(k->branch); unsigned char spk[34]; unsigned long sl = 0;
    if (t == WOT_BECH32){ spk[0]=0x00; spk[1]=0x14; memcpy(spk+2, k->h160, 20); sl = 22; }
    else if (t == WOT_LEGACY){ spk[0]=0x76; spk[1]=0xa9; spk[2]=0x14; memcpy(spk+3, k->h160, 20); spk[23]=0x88; spk[24]=0xac; sl = 25; }
    else if (t == WOT_P2SH_SEGWIT){ spk[0]=0xa9; spk[1]=0x14; memcpy(spk+2, k->h160, 20); spk[22]=0x87; sl = 23; }
    else {
        if (k->hdkey != 0) return -1;
        unsigned path[5]; rpc_wops_type_path(t, k->keyidx, WOT_CHAIN(k->branch), path);
        unsigned char kk[32], cc[32], pub[33], h20[20];
        if (bip32_derive_path(kk, cc, g_ks_seed, 64, path, 5) != 1) return -1;
        scalar_to_pubkey(pub, kk);
        if (!rpc_wops_type_spk(t, pub, spk, &sl, h20)) return -1;
    }
    out[0] = 0;
    return wallet_script_to_address(out, cap, spk, (long)sl) > 0 ? (int)strlen(out) : -1;
}
static const wscan_key* wop_rec_key(const wscan_key* keys, int nk, const wscan_rec* r){
    for (int i = 0; i < nk; i++)
        if (keys[i].hdkey == r->hdkey && keys[i].keyidx == r->keyidx && keys[i].branch == r->branch) return &keys[i];
    return NULL;
}

/* getaddressinfo's wallet-context fields, real rather than hardcoded stubs
 * (audit finding, 2026-09-03: ismine/iswatchonly/ischange were always
 * false and pubkey always empty, regardless of the actual wallet).
 *
 * Reuses the SAME key window listunspent/rescan already search
 * (wop_keyset_cached), rather than re-deriving with a hand-rolled gap
 * limit that could silently disagree with the wallet's own policy. Which
 * keyset that function returns already encodes ismine vs iswatchonly:
 * a seed-holding wallet (w->seed set) gets the spendable HD window, so a
 * match there means we can sign for it; a seed-less wallet with imported
 * watch-only descriptors gets wop_watch_keyset's window instead, so a
 * match there means we track it but cannot sign.
 *
 * A key is identified by its own scriptPubKey (h20, from
 * wscan_spk_h160 -- the SAME 20-byte identity the block scanner matches
 * on: full hash160 for pkh/wpkh/sh, the first 20 bytes of Q for tr), then
 * CONFIRMED by re-deriving that candidate's own scriptPubKey and comparing
 * it byte for byte against the query -- catching the case a 160-bit prefix
 * happens to collide between two different address types, which
 * wscan_spk_h160's own comment already calls out as a real (if
 * astronomically unlikely) risk for imported descriptors. */
int rpc_wops_address_ownership(const rpc_wallet* w, const unsigned char* spk, unsigned long spklen,
                               int* is_mine_out, int* is_watchonly_out, int* is_change_out,
                               unsigned char pubkey_out[33], int* has_pubkey_out){
    *is_mine_out = 0; *is_watchonly_out = 0; *is_change_out = 0; *has_pubkey_out = 0;
    const unsigned char* h20;
    if (!wscan_spk_h160(spk, spklen, &h20)) return 1;   /* not an address shape we track ownership for at all */
    const wscan_key* keys; int nk = wop_keyset_cached(w, &keys);
    /* ---- WAL-6 (audit 2026-09-03): "no keys" is not "not mine" ----
     * An empty keyset means the seed is LOCKED and no watch-only descriptors
     * are imported -- the wallet cannot answer the question. Returning 1 with
     * every output zeroed made getaddressinfo report ismine:false, which reads
     * as a definitive "this address is not yours" when the honest answer is
     * "ask again when unlocked". A caller deciding whether an address is safe
     * to spend to gets the same reply for "not yours" and "cannot tell". */
    if (nk <= 0) return (w && w->seed) ? 1 : -1;
    int spending = (w && w->seed) ? 1 : 0;
    for (int i = 0; i < nk; i++){
        if (memcmp(keys[i].h160, h20, 20) != 0) continue;
        /* Re-derive this candidate's OWN scriptPubKey and pubkey by the same
         * single path wop_key_address uses for every type -- hash-based
         * (pkh/sh(wpkh)/wpkh) and taproot alike -- rather than hand-building
         * three encodings and treating taproot separately. That uniformity
         * is what makes the confirmation below meaningful for taproot too:
         * the fast match above is only a 20-byte PREFIX of a 32-byte
         * program (wscan_spk_h160's own doc comment says so), so without
         * re-deriving the full key here a prefix collision could report
         * ownership of the wrong key. Watch-only imported keys (hdkey != 0
         * has no meaning there; imports have no seed to derive from at all)
         * are confirmed by the fast match alone, exactly as the block
         * scanner already trusts it for finding their coins. */
        int t = WOT_TYPE(keys[i].branch);
        int confirmed = 1;
        unsigned char pub[33]; int have_pub = 0;
        if (spending && keys[i].hdkey == 0){
            unsigned path[5]; rpc_wops_type_path(t, keys[i].keyidx, WOT_CHAIN(keys[i].branch), path);
            unsigned char kk[32], cc[32], cand_spk[34], h20b[20]; unsigned long cand_sl;
            confirmed = 0;
            if (bip32_derive_path(kk, cc, w->seed, 64, path, 5) == 1){
                scalar_to_pubkey(pub, kk); have_pub = 1;
                if (rpc_wops_type_spk(t, pub, cand_spk, &cand_sl, h20b) &&
                    cand_sl == spklen && !memcmp(cand_spk, spk, spklen)) confirmed = 1;
            }
        }
        if (!confirmed) continue;
        *is_mine_out      = spending;
        *is_watchonly_out = !spending;
        *is_change_out    = WOT_CHAIN(keys[i].branch);
        if (spending && have_pub && t == WOT_LEGACY){
            memcpy(pubkey_out, pub, 33); *has_pubkey_out = 1;
        }
        return 1;
    }
    return 1;
}

static wscan_rec* g_wop_recs = NULL;
static long g_wop_nrec = -1;
static long g_wop_tipscanned = -1;
static unsigned char g_wop_tiphash[32];
static int g_wop_have_tiphash = 0;

/* Load the record file dynamically (no fixed 200k ceiling); reloaded after a
 * rescan, catch-up, or wallet switch. */
static long wop_records(wscan_rec** out){
    if (g_wop_nrec < 0){
        free(g_wop_recs);
        g_wop_recs = NULL;
        char pb[512];
        long got = wscan_read_alloc(wop_path(WOP_SCAN_REL, pb, sizeof pb),
                                    &g_wop_recs, &g_wop_tipscanned,
                                    g_wop_tiphash, &g_wop_have_tiphash);
        g_wop_nrec = got >= 0 ? got : 0;
    }
    *out = g_wop_recs;
    return g_wop_nrec;
}
static void wop_records_invalidate(void){
    free(g_wop_recs);
    g_wop_recs = NULL;
    g_wop_nrec = -1; g_wop_tipscanned = -1;
    memset(g_wop_tiphash, 0, sizeof g_wop_tiphash);
    g_wop_have_tiphash = 0;
}

/* Automatically advance walletscan.dat across newly connected blocks (and
 * rewind/replay on reorgs) whenever a block archive & scan exist. O(1) when
 * already at tip with matching block header hash. */
static void wop_auto_catchup(const rpc_wallet* w){
    if (!g_wops_read_block || !g_wops_tip || !g_wops_blockbuf || g_wops_bufcap < 81) return;
    wscan_rec* recs = NULL;
    wop_records(&recs);
    if (g_wop_tipscanned < 0) return; /* never fabricate a scan when none has completed */
    long tip = g_wops_tip();
    if (tip < 0) return;
    if (tip == g_wop_tipscanned && g_wop_have_tiphash){
        long blen = g_wops_read_block(tip, g_wops_blockbuf, g_wops_bufcap);
        if (blen >= 81){
            unsigned char cur_h[32];
            wscan_sha256d(cur_h, g_wops_blockbuf, 80);
            if (!memcmp(cur_h, g_wop_tiphash, 32)) return; /* O(1) fast path */
        }
    }
    const wscan_key* keys = NULL;
    int nk = wop_keyset_cached(w, &keys);
    if (!keys || nk <= 0) return;
    char pb[512], err[256];
    const char* path = wop_path(WOP_SCAN_REL, pb, sizeof pb);
    int changed = 0;
    if (wscan_catchup(path, tip, keys, nk, g_wops_read_block,
                      g_wops_blockbuf, g_wops_bufcap, &changed, err, sizeof err) >= 0 && changed){
        wop_records_invalidate();
    }
}

/* ---- Mempool overlay helpers (unconfirmed spends & pending receives) ---- */
static unsigned long wop_mp_varint(const unsigned char* p, const unsigned char* end, unsigned long* cc){
    *cc = 0;
    if (p >= end) return 0;
    if (p[0] < 0xfd){ *cc = 1; return p[0]; }
    if (p[0] == 0xfd){ if (p + 3 > end) return 0; *cc = 3; return (unsigned long)p[1] | ((unsigned long)p[2] << 8); }
    if (p[0] == 0xfe){ if (p + 5 > end) return 0; *cc = 5;
        return (unsigned long)p[1] | ((unsigned long)p[2]<<8) | ((unsigned long)p[3]<<16) | ((unsigned long)p[4]<<24); }
    if (p + 9 > end) return 0;
    *cc = 9;
    unsigned long v = 0;
    for (int i = 0; i < 8; i++) v |= (unsigned long)p[1+i] << (8*i);
    return v;
}

typedef struct {
    unsigned char txid[32];
    unsigned int  vout;
    int           spent;
} wop_mp_spent_ctx;

static void wop_mp_spent_cb(const unsigned char txid_wire[32],
                            const unsigned char* tx, unsigned long len, void* vctx){
    (void)txid_wire;
    wop_mp_spent_ctx* c = (wop_mp_spent_ctx*)vctx;
    if (c->spent || !tx || len < 10) return;
    const unsigned char* p = tx + 4;
    const unsigned char* end = tx + len;
    if (p + 2 <= end && p[0] == 0x00 && p[1] == 0x01) p += 2;
    unsigned long cc = 0;
    unsigned long nin = wop_mp_varint(p, end, &cc);
    if (!cc) return;
    p += cc;
    for (unsigned long i = 0; i < nin; i++){
        if (p + 36 > end) return;
        unsigned int vo = (unsigned int)p[32] | ((unsigned int)p[33]<<8) |
                          ((unsigned int)p[34]<<16) | ((unsigned int)p[35]<<24);
        if (vo == c->vout && !memcmp(p, c->txid, 32)){ c->spent = 1; return; }
        p += 36;
        unsigned long sl = wop_mp_varint(p, end, &cc);
        if (!cc) return;
        p += cc;
        if (sl > (unsigned long)(end - p) || (unsigned long)(end - p) - sl < 4) return;
        p += sl + 4;
    }
}

static int wop_mempool_outpoint_spent(const unsigned char txid_wire[32], unsigned int vout){
    if (!(&rpc_node_mempool_foreach) || !rpc_node_mempool_foreach) return 0;
    wop_mp_spent_ctx ctx;
    memcpy(ctx.txid, txid_wire, 32);
    ctx.vout = vout;
    ctx.spent = 0;
    rpc_node_mempool_foreach(wop_mp_spent_cb, &ctx);
    return ctx.spent;
}

typedef struct {
    const wscan_key* keys;
    int nk;
    unsigned long long pending_sat;
} wop_mp_pend_ctx;

static void wop_mp_pend_cb(const unsigned char txid_wire[32],
                           const unsigned char* tx, unsigned long len, void* vctx){
    (void)txid_wire;
    wop_mp_pend_ctx* c = (wop_mp_pend_ctx*)vctx;
    if (!tx || len < 10) return;
    const unsigned char* p = tx + 4;
    const unsigned char* end = tx + len;
    if (p + 2 <= end && p[0] == 0x00 && p[1] == 0x01) p += 2;
    unsigned long cc = 0;
    unsigned long nin = wop_mp_varint(p, end, &cc);
    if (!cc) return;
    p += cc;
    for (unsigned long i = 0; i < nin; i++){
        if ((size_t)(end - p) < 36) return;
        p += 36;
        unsigned long sl = wop_mp_varint(p, end, &cc);
        if (!cc) return;
        p += cc;
        if (sl > (unsigned long)(end - p) || (unsigned long)(end - p) - sl < 4) return;
        p += sl + 4;
    }
    unsigned long nout = wop_mp_varint(p, end, &cc);
    if (!cc) return;
    p += cc;
    for (unsigned long i = 0; i < nout; i++){
        if ((size_t)(end - p) < 8) return;
        unsigned long long val = 0;
        for (int k = 0; k < 8; k++) val |= (unsigned long long)p[k] << (8*k);
        p += 8;
        unsigned long sl = wop_mp_varint(p, end, &cc);
        if (!cc) return;
        p += cc;
        if (sl > (unsigned long)(end - p)) return;
        const unsigned char* h = NULL;
        if (wscan_spk_h160(p, sl, &h)){
            int lo = 0, hi = c->nk - 1;
            while (lo <= hi){
                int mid = lo + (hi - lo) / 2;
                int cmp = memcmp(c->keys[mid].h160, h, 20);
                if (cmp == 0){ c->pending_sat += val; break; }
                if (cmp < 0) lo = mid + 1; else hi = mid - 1;
            }
        }
        p += sl;
    }
}

unsigned long long rpc_wops_mempool_pending(const rpc_wallet* w){
    if (!(&rpc_node_mempool_foreach) || !rpc_node_mempool_foreach) return 0;
    const wscan_key* keys = NULL;
    int nk = wop_keyset_cached(w, &keys);
    if (!keys || nk <= 0) return 0;
    wop_mp_pend_ctx ctx;
    ctx.keys = keys;
    ctx.nk = nk;
    ctx.pending_sat = 0;
    rpc_node_mempool_foreach(wop_mp_pend_cb, &ctx);
    return ctx.pending_sat;
}

/* No scan yet is a distinct state from "scanned and found nothing", and the
 * two must not be conflated: reporting 0.00000000 for an address when no
 * scan has run tells the caller something false. */
/* Core resolves the wallet BEFORE running a method body
 * (wallet/rpc/util.cpp GetWalletForJSONRPCRequest), so "there is no wallet" is
 * the first thing a caller hears. This file checked the rescan first, and with
 * no wallet loaded there is never a completed rescan -- so every method below
 * answered -4 "no wallet rescan has completed" and the wallet-absent -18 was
 * unreachable at those sites. Changing the code without changing the order
 * would have been a fix that grep could see and a caller could not. */
/* A WATCH-ONLY wallet is a loaded wallet with no seed -- the predicate is the
 * one wop_keyset_cached already uses, and getting it wrong here refused every
 * method above for watch-only wallets. The existing suite caught that. */
static int wop_wallet_loaded(const rpc_wallet* w){
    return (w && w->seed) || rpc_wops_watchonly();
}
static int wop_need_wallet(const rpc_wallet* w, long* ec, const char** em){
    if (wop_wallet_loaded(w)) return 0;
    *ec = RPC_NO_WALLET_CODE; *em = RPC_NO_WALLET_MSG; return 1;
}
static int wop_need_scan(long* ec, const char** em){
    wscan_rec* r; wop_records(&r);
    if (g_wop_tipscanned >= 0) return 0;
    *ec = -4;
    *em = "no wallet rescan has completed, so this node does not know what "
          "this wallet has received. Run rescanblockchain first; answering "
          "0.00000000 here would be indistinguishable from an address that "
          "genuinely received nothing";
    return 1;
}

static int wop_confs(unsigned int height){
    long tip = g_wops_tip ? g_wops_tip() : -1;
    if (tip < 0 || (long)height > tip) return 0;
    return (int)(tip - (long)height + 1);
}
long rpc_wops_tip_height(void){ return g_wops_tip ? g_wops_tip() : -1; }

/* Look one of the wallet's own outputs up by outpoint, for the signer:
 * signrawtransactionwithwallet must know each input's value and
 * scriptPubKey (BIP143 commits to both), and for the wallet's own coins the
 * scan records carry exactly that. Spent-ness is deliberately not checked
 * here -- signing a transaction is not spending it, and the mempool is the
 * authority on double-spends at broadcast time. Returns 1 and fills value +
 * the P2WPKH h160, or 0 when the outpoint is not one the scan recorded. */
int rpc_wops_own_coin(const void* wseed, const unsigned char txid_wire[32], unsigned int vout,
                      unsigned long long* value_out, unsigned char h160_out[20]){
    rpc_wallet w; memset(&w, 0, sizeof w); w.seed = (const unsigned char*)wseed;
    const wscan_key* keys; int nk = wop_keyset_cached(&w, &keys);
    if (!keys) return 0;
    wscan_rec* recs; long n = wop_records(&recs);
    for (long i = 0; i < n; i++){
        if (recs[i].kind != 0) continue;
        if (recs[i].vout != vout || memcmp(recs[i].txid, txid_wire, 32)) continue;
        if (!wop_rec_h160(keys, nk, &recs[i], h160_out)) return 0;
        *value_out = recs[i].value;
        return 1;
    }
    return 0;
}

/* See rpc_wallet_ops.h. A receive is unspent when no SPEND record names its
 * outpoint -- a spend stores the outpoint it consumed as (prev_txid, vout).
 * Deliberately self-contained: the embedded RPC server has no UTXO handle
 * (only the standalone rpcd installs one) and the download worker writes
 * that store from another process, so the scan is the only source here that
 * is both available and safe.
 *
 * Returns -1 when no rescan has completed. A caller must NOT turn that into
 * 0.00000000: "I have not looked" and "you have nothing" are different
 * answers, and only one of them is true. */
/* ---- WAL-2 (audit 2026-09-03): ONE place that turns a scan record into the
 * scriptPubKey (and redeemScript) the coin is actually locked to.
 *
 * There were two derivations of this. rpc_wops_wallet_coins built the right
 * script for all four output types -- which is why `listunspent` reported
 * legacy, sh(wpkh) and tr coins as spendable -- while wf_coins, the SPEND
 * selector, carried only the 20-byte hash and wf_fund then wrote
 * `0014<h160>` for every input. So the signer was told every prevout was
 * P2WPKH.
 *
 * For a legacy coin the stored hash IS the key hash, so the signer produced a
 * BIP143 witness against a P2PKH prevout: a transaction the mempool refuses,
 * or -- with -walletbroadcast=0 -- a txid handed back for something the
 * network will never accept. For sh(wpkh) and tr the stored hash is a SCRIPT
 * hash or the first 20 bytes of Q, so the signer found no key at all and
 * reported "could not sign every input". Either way every non-bech32 coin was
 * unspendable through the wallet RPCs while listunspent said otherwise.
 *
 * Two copies of this logic is what let them drift, so there is now one. */
static void wop_coin_scripts(const void* wseed, const wscan_rec* r,
                             const unsigned char h160[20],
                             unsigned char* spk, unsigned long* spklen,
                             unsigned char* redeem, unsigned long* redeemlen){
    *spklen = 0; *redeemlen = 0;
    int t = WOT_TYPE(r->branch);
    if (t == WOT_BECH32M){
        /* the key window holds 20 of Q's 32 bytes: re-derive the full key */
        unsigned path[5]; rpc_wops_type_path(t, r->keyidx, WOT_CHAIN(r->branch), path);
        unsigned char kk[32], cc[32], pub[33], h20[20];
        if (r->hdkey == 0 && wseed && bip32_derive_path(kk, cc, (const unsigned char*)wseed, 64, path, 5) == 1){
            scalar_to_pubkey(pub, kk);
            rpc_wops_type_spk(t, pub, spk, spklen, h20);
        }
        secure_zero(kk, sizeof kk);
        secure_zero(cc, sizeof cc);
    } else if (t == WOT_LEGACY){
        spk[0]=0x76; spk[1]=0xa9; spk[2]=0x14; memcpy(spk+3, h160, 20);
        spk[23]=0x88; spk[24]=0xac; *spklen = 25;
    } else if (t == WOT_P2SH_SEGWIT){
        spk[0]=0xa9; spk[1]=0x14; memcpy(spk+2, h160, 20); spk[22]=0x87; *spklen = 23;
        /* redeemScript = 0 <hash160(pub)>; the signer needs it to sign at all */
        unsigned path[5]; rpc_wops_type_path(t, r->keyidx, WOT_CHAIN(r->branch), path);
        unsigned char kk[32], cc[32], pub[33], kh[20];
        if (r->hdkey == 0 && wseed && bip32_derive_path(kk, cc, (const unsigned char*)wseed, 64, path, 5) == 1){
            scalar_to_pubkey(pub, kk); hash160(kh, pub, 33);
            redeem[0]=0x00; redeem[1]=0x14; memcpy(redeem+2, kh, 20); *redeemlen = 22;
        }
        secure_zero(kk, sizeof kk);
        secure_zero(cc, sizeof cc);
    } else {
        spk[0]=0x00; spk[1]=0x14; memcpy(spk+2, h160, 20); *spklen = 22;
    }
}

int rpc_wops_wallet_coins(const void* wseed, rpc_wops_coin* out, int cap){
    if (!out || cap <= 0) return 0;
    rpc_wallet w; memset(&w, 0, sizeof w); w.seed = (const unsigned char*)wseed;
    wop_auto_catchup(&w);
    const wscan_key* keys; int nk = wop_keyset_cached(&w, &keys);
    wscan_rec* recs; long n = wop_records(&recs);
    if (g_wop_tipscanned < 0) return -1;          /* no scan has completed */
    int m = 0;
    for (long i = 0; i < n && m < cap; i++){
        if (recs[i].kind != 0) continue;          /* receives only */
        int spent = 0;
        for (long j = 0; j < n; j++){
            if (recs[j].kind != 1) continue;
            if (recs[j].vout == recs[i].vout &&
                !memcmp(recs[j].prev_txid, recs[i].txid, 32)){ spent = 1; break; }
        }
        if (spent) continue;
        if (wop_mempool_outpoint_spent(recs[i].txid, recs[i].vout)) continue;
        rpc_wops_coin* c = &out[m];
        memcpy(c->txid, recs[i].txid, 32);
        c->vout   = recs[i].vout;
        c->value  = recs[i].value;
        c->height = recs[i].height;
        c->is_coinbase = recs[i].is_coinbase ? 1 : 0;
        c->branch = recs[i].branch;
        memset(c->h160, 0, 20); c->spklen = 0; c->redeemlen = 0;
        if (keys && wop_rec_h160(keys, nk, &recs[i], c->h160))
            wop_coin_scripts(wseed, &recs[i], c->h160, c->spk, &c->spklen, c->redeem, &c->redeemlen);
        m++;
    }
    return m;
}

#include "rpc_wallet_history.h"
extern int rpc_dispatch(const char* method, const rj_val* params, const rpc_wallet* w,
                        rj_val** result, long* err_code, const char** err_msg);

/* ---- size model ---------------------------------------------------------
 * Weight units, so the vsize is Core's ceil(weight/4) rather than a
 * hand-rounded byte count. Every output this wallet spends is P2WPKH, which
 * is the only input form the selector will pick. */
#define WF_IN_BASE_WU   (41 * 4)     /* outpoint 36 + empty scriptSig 1 + seq 4 */
#define WF_IN_WIT_WU    108          /* count 1 + (1+72) sig + (1+33) pubkey */
/* WAL-2: an input's weight depends on its TYPE. Charging every input the
 * P2WPKH figure under-paid a legacy input by 80 vB and over-paid a taproot
 * one by 10.5 -- and the comment above used to assert P2WPKH was "the only
 * input form the selector will pick", which was the same false premise that
 * made those coins unspendable. Core's DummySignTx sizes each input by its
 * own script; these are the resulting vsizes: 148, 91, 68, 57.5. */
static long wf_in_wu(int type){
    if (type == WOT_LEGACY)      return 148 * 4;        /* scriptSig sig+pubkey, no witness */
    if (type == WOT_P2SH_SEGWIT) return 64 * 4 + 108;   /* 22-byte redeem push + witness  */
    if (type == WOT_BECH32M)     return 41 * 4 + 66;    /* 64-byte schnorr sig, no pubkey */
    return WF_IN_BASE_WU + WF_IN_WIT_WU;                /* P2WPKH */
}
#define WF_OVERHEAD_WU  (10 * 4 + 2) /* version+locktime+2 varints, + marker/flag */

static long wf_out_wu(unsigned long spklen){
    /* 8 value + varint(spklen) + spklen, all base bytes */
    unsigned long v = spklen < 0xfd ? 1 : 3;
    return (long)((8 + v + spklen) * 4);
}
static long wf_vsize(long weight){ return (weight + 3) / 4; }

/* ---- the wallet's spendable outputs -------------------------------------
 * Straight from the rescan: a receive with no later spend of the same
 * outpoint. Locked outputs (lockunspent) are excluded, which is the whole
 * point of having a lock set -- a funder that ignored it would spend coins
 * the operator explicitly reserved. */
typedef struct {
    unsigned char txid[32];      /* wire order */
    unsigned int  vout;
    unsigned long long value;
    unsigned int  keyidx;
    unsigned char branch;
    unsigned char h160[20];
    /* WAL-2: the script the coin is ACTUALLY locked to, and for sh(wpkh) the
     * redeemScript the signer cannot sign without. Previously the selector
     * carried only h160 and every input was described to the signer as
     * P2WPKH. */
    unsigned char spk[64];
    unsigned long spklen;
    unsigned char redeem[40];
    unsigned long redeemlen;
} wf_coin;

static int wf_coins(const rpc_wallet* w, wf_coin* out, int cap, int minconf){
    wop_auto_catchup(w);
    const wscan_key* keys; int nk = wop_keyset_cached(w, &keys);
    if (!keys) return 0;
    wscan_rec* recs; long n = wop_records(&recs);
    int m = 0;
    for (long i = 0; i < n && m < cap; i++){
        if (recs[i].kind != 0) continue;
        if (wop_confs(recs[i].height) < minconf) continue;
        /* Coinbase outputs require 100 confirmations before they are spendable. */
        if (recs[i].is_coinbase && wop_confs(recs[i].height) < 100) continue;
        /* -spendzeroconfchange=0: our own unconfirmed change stays put */
        if (!g_wdef.spendzeroconfchange && WOT_CHAIN(recs[i].branch) == 1 && wop_confs(recs[i].height) < 1) continue;
        int spent = 0;
        for (long j = 0; j < n; j++)
            if (recs[j].kind == 1 && recs[j].vout == recs[i].vout &&
                !memcmp(recs[j].prev_txid, recs[i].txid, 32)){ spent = 1; break; }
        if (spent) continue;
        if (wop_mempool_outpoint_spent(recs[i].txid, recs[i].vout)) continue;
        if (rpc_wops_is_locked(recs[i].txid, recs[i].vout)) continue;
        { char txh[65]; static const char* H = "0123456789abcdef";
          for (int k = 0; k < 32; k++){
              unsigned char b = recs[i].txid[31 - k];
              txh[k*2] = H[b >> 4]; txh[k*2+1] = H[b & 15];
          }
          txh[64] = 0;
          if (rpc_wops_is_abandoned(txh)) continue; }
        /* avoid_reuse: skip a coin paying a destination this wallet has
         * already spent from. Storing the flag and then selecting the coin
         * anyway would tell the caller the wallet avoids reuse when it does
         * not, which is worse than not having the flag. */
        if (wop_avoid_reuse_load() &&
            wop_key_is_reused(recs, n, recs[i].keyidx, recs[i].branch)) continue;
        memcpy(out[m].txid, recs[i].txid, 32);
        out[m].vout = recs[i].vout;
        out[m].value = recs[i].value;
        out[m].keyidx = recs[i].keyidx;
        out[m].branch = recs[i].branch;
        if (!wop_rec_h160(keys, nk, &recs[i], out[m].h160)) continue;
        wop_coin_scripts(w->seed, &recs[i], out[m].h160,
                         out[m].spk, &out[m].spklen,
                         out[m].redeem, &out[m].redeemlen);
        /* A coin whose script we cannot reconstruct must not be selected:
         * spending it would mean signing against a scriptPubKey we guessed.
         * The only way here is a taproot or sh(wpkh) key outside the
         * derivation window, which is the same condition wf_sign already
         * reports as "an input was selected whose key is outside the window". */
        if (out[m].spklen == 0) continue;
        m++;
    }
    return m;
}

/* ---- WAL-2 test hook -----------------------------------------------------
 * The SPEND selector is static, and the defect WAS that its view of a coin
 * disagreed with the one `listunspent` publishes: the same output, described
 * to the signer as P2WPKH when it is P2PKH, sh(wpkh) or P2TR. So the property
 * worth pinning is not "wf_coins produces script X" but "wf_coins and
 * rpc_wops_wallet_coins agree, for every coin, always" -- which is what a
 * caller can check once it can see both. Same convention as the test hooks in
 * daemon/tx_relay.c. */
int rpc_wops_test_spend_coin(const void* wseed, int idx,
                             unsigned char* txid_out, unsigned int* vout_out,
                             unsigned char* spk, unsigned long* spklen,
                             unsigned char* redeem, unsigned long* redeemlen){
    static wf_coin coins[4096];
    rpc_wallet w; memset(&w, 0, sizeof w); w.seed = (const unsigned char*)wseed;
    int nc = wf_coins(&w, coins, 4096, 0);
    if (idx < 0 || idx >= nc) return 0;
    if (txid_out) memcpy(txid_out, coins[idx].txid, 32);
    if (vout_out) *vout_out = coins[idx].vout;
    if (spk){ memcpy(spk, coins[idx].spk, coins[idx].spklen); *spklen = coins[idx].spklen; }
    if (redeem){ memcpy(redeem, coins[idx].redeem, coins[idx].redeemlen); *redeemlen = coins[idx].redeemlen; }
    return nc;
}

/* WAL-2: the per-type script derivation, reachable with a synthetic record so
 * a test can check all four output types without needing four kinds of coin
 * in a chain fixture. The wallet fixtures hold bech32 coins, which is exactly
 * why the defect survived -- no test spent anything else. */
int rpc_wops_test_coin_script(const void* wseed, int type, int chain, unsigned keyidx,
                              const unsigned char h160[20],
                              unsigned char* spk, unsigned long* spklen,
                              unsigned char* redeem, unsigned long* redeemlen){
    wscan_rec r; memset(&r, 0, sizeof r);
    r.branch = (unsigned char)WOT_BRANCH(type, chain);
    r.keyidx = keyidx;
    r.hdkey  = 0;
    wop_coin_scripts(wseed, &r, h160, spk, spklen, redeem, redeemlen);
    return *spklen != 0;
}

/* ---- fee rate -----------------------------------------------------------
 * Ask the node's own estimator (rpc_node's estimatesmartfee, an EMA over
 * accepted transactions). Aligned with node_config.c's Core v30 default
 * -minrelaytxfee (100 sat/kvB = 0.1 sat/vB). */
#define WF_MIN_RELAY_SAT_KVB 100

static unsigned long wf_change_spklen(void){
    int ch_t = rpc_wops_default_type(1);
    if (ch_t == WOT_LEGACY)      return 25;
    if (ch_t == WOT_P2SH_SEGWIT) return 23;
    if (ch_t == WOT_BECH32M)     return 34;
    return 22;
}
static unsigned long long wf_change_spend_vsize(int ch_t){
    if (ch_t == WOT_LEGACY)      return 148ULL;
    if (ch_t == WOT_P2SH_SEGWIT) return 91ULL;
    if (ch_t == WOT_BECH32M)     return 58ULL;
    return 68ULL;
}
/* Core GetDustThreshold at default -dustrelayfee (3000 sat/kvB). */
static unsigned long long wf_dust_threshold_spk(const unsigned char* spk, unsigned long spklen){
    if (spklen >= 2 && spk[0] == 0x6a) return 0; /* OP_RETURN is unspendable */
    int is_wit = (spklen >= 4 && spklen <= 42 &&
                  (spk[0] == 0x00 || (spk[0] >= 0x51 && spk[0] <= 0x60)) &&
                  (unsigned long)spk[1] + 2 == spklen);
    unsigned long long out_sz = 8ULL + (spklen < 0xfd ? 1ULL : 3ULL) + (unsigned long long)spklen;
    unsigned long long spend_sz = is_wit ? 67ULL : 148ULL;
    return (out_sz + spend_sz) * 3ULL; /* 3000 sat/kvB = 3 sat/vB */
}
static unsigned long long wf_change_dust(void){
    int ch_t = rpc_wops_default_type(1);
    unsigned long csl = wf_change_spklen();
    unsigned long long out_sz = 8ULL + 1ULL + (unsigned long long)csl;
    unsigned long long spend_sz = wf_change_spend_vsize(ch_t);
    unsigned long long d = (out_sz + (ch_t == WOT_BECH32 || ch_t == WOT_BECH32M ? 67ULL : 148ULL)) * 3ULL;
    if (g_wdef.discardfee_satkvb > 0){
        unsigned long long d2 = ((out_sz + spend_sz) * (unsigned long long)g_wdef.discardfee_satkvb + 999ULL) / 1000ULL;
        if (d2 > d) d = d2;
    }
    return d;
}

static unsigned long long wf_feerate_sat_kvb(int conf_target){
    rj_val* p = rj_arr();
    rj_arr_push(p, rj_numf("%d", conf_target > 0 ? conf_target : g_wdef.txconfirmtarget));
    rj_val* r = NULL; long ec; const char* em;
    rpc_wallet dummy; memset(&dummy, 0, sizeof dummy);
    unsigned long long rate = 0;
    if (rpc_dispatch("estimatesmartfee", p, &dummy, &r, &ec, &em) == 1 && r){
        rj_val* fr = rj_obj_get(r, "feerate");
        if (fr && fr->str){
            /* BTC/kvB -> sat/kvB, parsed off the fixed-8 rendering */
            const char* dot = strchr(fr->str, '.');
            unsigned long long whole = strtoull(fr->str, NULL, 10), frac = 0;
            if (dot){
                char f[9]; int k = 0;
                for (const char* q = dot + 1; *q && k < 8; q++) f[k++] = *q;
                while (k < 8) f[k++] = '0';
                f[8] = 0;
                frac = strtoull(f, NULL, 10);
            }
            rate = whole * 100000000ULL + frac;
        }
    }
    if (r) rj_free(r);
    rj_free(p);
    if (rate == 0){
        /* no estimate: Core uses -fallbackfee, and with it disabled (its
         * default) refuses to guess. Before the config reached this file the
         * wallet fell back to the minimum relay rate; that stays the
         * behaviour of a wallet nobody configured (tests, tools). */
        if (!g_wdef_set) rate = WF_MIN_RELAY_SAT_KVB;
        else if (g_wdef.fallbackfee_satkvb > 0) rate = (unsigned long long)g_wdef.fallbackfee_satkvb;
        else return 0;                                  /* caller: "Fee estimation failed..." */
    }
    if (rate < WF_MIN_RELAY_SAT_KVB) rate = WF_MIN_RELAY_SAT_KVB;
    if (g_wdef.mintxfee_satkvb > 0 && rate < (unsigned long long)g_wdef.mintxfee_satkvb) rate = (unsigned long long)g_wdef.mintxfee_satkvb;   /* -mintxfee */
    return rate;
}

/* ---- selection ----------------------------------------------------------
 * Largest-first, iterating because the fee depends on how many inputs were
 * chosen and choosing another input raises the fee again. Core's algorithm
 * is branch-and-bound with a changeless preference; this is simpler and
 * says so -- it always pays a correct fee for the transaction it builds,
 * it just does not search for the cheapest input set.
 *
 * Returns the number selected, or -1 when the wallet cannot cover
 * target + fee at all. */
#define WF_MAX_IN 64
/* Below this, change is dropped into the fee rather than created: an output
 * that costs more to spend than it is worth is not worth making. Core calls
 * this the dust threshold; for P2WPKH at the min relay rate it is 294 sat. */
#define WF_DUST_SAT 294

static int wf_select(wf_coin* coins, int ncoins, unsigned long long target,
                     long out_wu, unsigned long long feerate_kvb,
                     int* pick, unsigned long long* fee_out,
                     unsigned long long* change_out){
    /* sort largest first -- or SMALLEST first when the rate is at or below
     * -consolidatefeerate: Core lets a cheap transaction carry more inputs
     * than it strictly needs so the UTXO pool shrinks while it is cheap */
    int consolidate = g_wdef.consolidatefeerate_satkvb > 0 && feerate_kvb <= (unsigned long long)g_wdef.consolidatefeerate_satkvb;
    for (int i = 1; i < ncoins; i++){
        wf_coin k = coins[i]; int j = i - 1;
        while (j >= 0 && (consolidate ? coins[j].value > k.value : coins[j].value < k.value)){ coins[j+1] = coins[j]; j--; }
        coins[j+1] = k;
    }
    unsigned long long dust = wf_change_dust();
    unsigned long ch_spklen = wf_change_spklen();
    unsigned long long sum = 0;
    int n = 0;
    long in_wu = 0;                                   /* WAL-2: weight of the inputs picked so far */
    for (int i = 0; i < ncoins && n < WF_MAX_IN; i++){
        pick[n++] = i;
        sum += coins[i].value;
        /* fee for this input count, WITH a change output sized for actual -changetype */
        in_wu += wf_in_wu(WOT_TYPE(coins[i].branch));      /* WAL-2: per type */
        long wu = WF_OVERHEAD_WU + in_wu + out_wu + wf_out_wu(ch_spklen);
        unsigned long long fee = ((unsigned long long)wf_vsize(wu) * feerate_kvb + 999) / 1000;
        if (sum < target + fee) continue;
        unsigned long long change = sum - target - fee;
        if (change < dust){
            /* drop the change output: recompute the fee without it and give
             * the remainder to the miner rather than creating dust */
            long wu2 = WF_OVERHEAD_WU + in_wu + out_wu;
            unsigned long long fee2 = ((unsigned long long)wf_vsize(wu2) * feerate_kvb + 999) / 1000;
            if (sum < target + fee2) continue;
            *fee_out = sum - target;      /* everything left over is the fee */
            *change_out = 0;
            return n;
        }
        *fee_out = fee;
        *change_out = change;
        return n;
    }
    return -1;
}

/* ---- raw tx assembly ---------------------------------------------------- */
static long wf_vi(unsigned char* o, unsigned long long v){
    if (v < 0xfd){ o[0] = (unsigned char)v; return 1; }
    if (v <= 0xffff){ o[0]=0xfd; o[1]=(unsigned char)v; o[2]=(unsigned char)(v>>8); return 3; }
    o[0]=0xfe; for (int i=0;i<4;i++) o[1+i]=(unsigned char)(v>>(8*i)); return 5;
}
typedef struct { unsigned long long value; unsigned char spk[64]; unsigned long spklen; } wf_out;

static long wf_build_unsigned_ex(unsigned char* o, const wf_coin* coins, const int* pick, int nin,
                                 const wf_out* outs, int nout, int replaceable_opt){
    long p = 0;
    int rbf = replaceable_opt >= 0 ? (replaceable_opt != 0) : (g_wdef.walletrbf != 0);
    unsigned int seq = rbf ? 0xfffffffdu : 0xfffffffeu;
    unsigned int locktime = 0;
    if (g_wops_tip){
        long tip = g_wops_tip();
        if (tip > 0 && tip < 500000000L) locktime = (unsigned int)tip;
    }
    for (int i=0;i<4;i++) o[p++] = (unsigned char)(2 >> (8*i));      /* version 2 */
    p += wf_vi(o + p, (unsigned long long)nin);
    for (int i = 0; i < nin; i++){
        memcpy(o + p, coins[pick[i]].txid, 32); p += 32;
        unsigned int vo = coins[pick[i]].vout;
        for (int k=0;k<4;k++) o[p++] = (unsigned char)(vo >> (8*k));
        o[p++] = 0x00;                                              /* empty scriptSig */
        for (int k=0;k<4;k++) o[p++] = (unsigned char)(seq >> (8*k));
    }
    p += wf_vi(o + p, (unsigned long long)nout);
    for (int i = 0; i < nout; i++){
        for (int k=0;k<8;k++) o[p++] = (unsigned char)(outs[i].value >> (8*k));
        p += wf_vi(o + p, outs[i].spklen);
        memcpy(o + p, outs[i].spk, outs[i].spklen); p += (long)outs[i].spklen;
    }
    for (int k=0;k<4;k++) o[p++] = (unsigned char)(locktime >> (8*k));
    return p;
}

/* scriptPubKey for an address; 0 if it is not a destination we can pay. */
static int wf_addr_spk(const char* addr, unsigned char* spk, unsigned long* slen){
    int t; unsigned char v, h[20], p32[32];
    if (!wallet_validate_address(addr, &t, &v, h, p32)) return 0;
    switch (t){
        case WOP_ADDR_P2PKH:
            spk[0]=0x76;spk[1]=0xa9;spk[2]=0x14;memcpy(spk+3,h,20);spk[23]=0x88;spk[24]=0xac;
            *slen=25; return 1;
        case WOP_ADDR_P2SH:
            spk[0]=0xa9;spk[1]=0x14;memcpy(spk+2,h,20);spk[22]=0x87; *slen=23; return 1;
        case WOP_ADDR_P2WPKH:
            spk[0]=0x00;spk[1]=0x14;memcpy(spk+2,h,20); *slen=22; return 1;
        case WOP_ADDR_P2WSH:
            spk[0]=0x00;spk[1]=0x20;memcpy(spk+2,p32,32); *slen=34; return 1;
        case WOP_ADDR_P2TR:
            spk[0]=0x51;spk[1]=0x20;memcpy(spk+2,p32,32); *slen=34; return 1;
        default: return 0;
    }
}

static void wf_hex(char* out, const unsigned char* b, long n){
    static const char* H = "0123456789abcdef";
    for (long i = 0; i < n; i++){ out[i*2]=H[b[i]>>4]; out[i*2+1]=H[b[i]&15]; }
    out[n*2] = 0;
}

/* Fund a set of outputs: select coins, add change, return the unsigned hex
 * plus the prevtxs array signrawtransactionwithwallet needs for BIP143.
 * Returns 1, or 0 with *ec / *em set. */
/* WAL-17 (audit 2026-09-03): moved up from the bumpfee section -- the fee
 * ceiling now guards the ORDINARY funding path too, not just bumpfee. */
#define BF_MAXTXFEE_SAT 10000000ULL         /* Core -maxtxfee default, 0.1 BTC */
/* the ceiling in force: -maxtxfee from the config (2026-10-09; it was parsed
 * and never read, so the constant applied whatever the operator set) */
static unsigned long long wf_maxtxfee(void){ return g_wdef.maxtxfee_sat > 0 ? (unsigned long long)g_wdef.maxtxfee_sat : BF_MAXTXFEE_SAT; }
/* Core's FormatMoney: BTC with trailing zeros stripped ("0.00001"). */
static void bf_fmt_money(long long sat, char* out, size_t cap){
    snprintf(out, cap, "%lld.%08lld", sat/100000000LL, sat%100000000LL);
    size_t l = strlen(out);
    while (l && out[l-1] == '0') out[--l] = 0;
    if (l && out[l-1] == '.') out[--l] = 0;
}

static int wf_fund_opts(const rpc_wallet* w, const wf_out* outs, int nout,
                        int conf_target, unsigned long long explicit_rate_sat_kvb,
                        const rj_val* explicit_inputs,
                        unsigned long long subtract_mask, int replaceable_opt,
                        int change_pos_opt,
                        char** hex_out, rj_val** prevtxs_out,
                        unsigned long long* fee_out, int* changepos_out,
                        long* ec, const char** em){
    *hex_out = NULL; *prevtxs_out = NULL; *changepos_out = -1;
    if (wop_need_wallet(w, ec, em)) return 0;
    wop_auto_catchup(w);
    if (wop_need_scan(ec, em)) return 0;
    static wf_coin coins[4096];
    int nc = wf_coins(w, coins, 4096, 1);
    /* Coin Control: if explicit inputs [{"txid":..,"vout":..}] were supplied,
     * filter the candidate coin set to those exact outpoints. */
    if (explicit_inputs && explicit_inputs->typ == RJ_ARR && explicit_inputs->nitems > 0){
        int kept = 0;
        for (int i = 0; i < nc; i++){
            char hx[65];
            static const char* H = "0123456789abcdef";
            for (int k = 0; k < 32; k++){
                unsigned char b = coins[i].txid[31 - k];
                hx[k*2] = H[b >> 4]; hx[k*2+1] = H[b & 15];
            }
            hx[64] = 0;
            int want = 0;
            for (size_t q = 0; q < explicit_inputs->nitems; q++){
                const rj_val* it = explicit_inputs->items[q];
                if (!it || it->typ != RJ_OBJ) continue;
                rj_val* tid = rj_obj_get((rj_val*)it, "txid");
                rj_val* vo  = rj_obj_get((rj_val*)it, "vout");
                if (tid && tid->typ == RJ_STR && vo && vo->typ == RJ_NUM &&
                    !strcmp(tid->str, hx) && (unsigned int)strtoul(vo->str, NULL, 10) == coins[i].vout){
                    want = 1; break;
                }
            }
            if (want) coins[kept++] = coins[i];
        }
        nc = kept;
    }
    if (nc == 0)
        return wop_err(ec, em, -6,
            "Insufficient funds: this wallet has no confirmed unspent outputs "
            "that the last rescan knows about. If it should have coins, the "
            "rescan may not have covered their height");
    unsigned long long target = 0;
    long out_wu = 0;
    for (int i = 0; i < nout; i++){ target += outs[i].value; out_wu += wf_out_wu(outs[i].spklen); }
    unsigned long long rate = explicit_rate_sat_kvb > 0 ? explicit_rate_sat_kvb : wf_feerate_sat_kvb(conf_target);
    if (rate > 0 && rate < WF_MIN_RELAY_SAT_KVB) rate = WF_MIN_RELAY_SAT_KVB;
    if (rate == 0)
        return wop_err(ec, em, -4, "Fee estimation failed. Fallbackfee is disabled. Please either enable "
                                   "fallbackfee or specify a fee rate.");          /* Core's text */
    int pick[WF_MAX_IN];
    unsigned long long fee = 0, change = 0;
    unsigned long ch_spklen = wf_change_spklen();
    int ch_type = rpc_wops_default_type(1);
    unsigned long long ch_dust = wf_change_dust();
    int nin = -1;
    if (subtract_mask != 0){
        /* subtractfeefromamount: sum_inputs = target + change, fee comes out of subtracted recipients. */
        for (int i = 1; i < nc; i++){
            wf_coin k = coins[i]; int j = i - 1;
            while (j >= 0 && coins[j].value < k.value){ coins[j+1] = coins[j]; j--; }
            coins[j+1] = k;
        }
        unsigned long long sum = 0; long in_wu = 0; int n = 0;
        for (int i = 0; i < nc && n < WF_MAX_IN; i++){
            pick[n++] = i; sum += coins[i].value;
            in_wu += wf_in_wu(WOT_TYPE(coins[i].branch));
            if (sum < target) continue;
            unsigned long long raw_chg = sum - target;
            if (raw_chg >= ch_dust){
                long wu = WF_OVERHEAD_WU + in_wu + out_wu + wf_out_wu(ch_spklen);
                fee = ((unsigned long long)wf_vsize(wu) * rate + 999ULL) / 1000ULL;
                change = raw_chg;
            } else {
                long wu = WF_OVERHEAD_WU + in_wu + out_wu;
                fee = ((unsigned long long)wf_vsize(wu) * rate + 999ULL) / 1000ULL;
                /* Drop dust change into miner fee: recipient only pays max(0, fee - raw_chg) if raw_chg > 0 */
                if (fee > raw_chg) fee -= raw_chg;
                else fee = 0;
                change = 0;
            }
            nin = n;
            break;
        }
    } else {
        extern long wallet_bnb_select(const unsigned long long*, const long long*, int,
                                      unsigned long long, unsigned long long, int*, int);
        static int order[4096]; static unsigned long long eff[4096];
        int ne = 0;
        for (int i = 0; i < nc && ne < 4096; i++){
            unsigned long long in_fee =
                ((unsigned long long)wf_vsize(wf_in_wu(WOT_TYPE(coins[i].branch))) * rate + 999) / 1000;
            if (coins[i].value > in_fee){ order[ne] = i; eff[ne] = coins[i].value - in_fee; ne++; }
        }
        for (int i = 1; i < ne; i++){                     /* sort DESCENDING by eff */
            int oi = order[i]; unsigned long long ei = eff[i]; int j = i - 1;
            while (j >= 0 && eff[j] < ei){ order[j+1] = order[j]; eff[j+1] = eff[j]; j--; }
            order[j+1] = oi; eff[j+1] = ei;
        }
        long base_wu = WF_OVERHEAD_WU + out_wu;
        unsigned long long base_fee = ((unsigned long long)wf_vsize(base_wu) * rate + 999) / 1000;
        unsigned long long change_out_cost =
            ((unsigned long long)wf_vsize(wf_out_wu(ch_spklen)) * rate + 999) / 1000;
        unsigned long long change_spend_cost = (wf_change_spend_vsize(ch_type) * 10000ULL + 999) / 1000;
        int bpick[WF_MAX_IN];
        long bn = wallet_bnb_select(eff, NULL, ne, target + base_fee,
                                    change_out_cost + change_spend_cost,
                                    bpick, WF_MAX_IN);
        if (bn > 0){
            unsigned long long sum = 0;
            for (long k = 0; k < bn; k++){ pick[k] = order[bpick[k]]; sum += coins[order[bpick[k]]].value; }
            nin = (int)bn;
            fee = sum - target;               /* changeless: the excess is fee */
            change = 0;
        }
        if (nin < 0 && ne > 0){
            extern long wallet_knapsack_select(const unsigned long long*, int, unsigned long long, unsigned long long, int*, int, unsigned long long);
            extern long wallet_srd_select(const unsigned long long*, int, unsigned long long, unsigned long long, int*, int, unsigned long long);
            extern long long wallet_selection_waste(const unsigned long long*, const long long*, const int*, long, unsigned long long, unsigned long long);
            int kp[WF_MAX_IN], sp[WF_MAX_IN];
            unsigned long long chg_cost = change_out_cost + change_spend_cost;
            unsigned long long min_change = 50000ULL + change_out_cost;
            unsigned long long seed = (unsigned long long)time(NULL) * 0x9e3779b97f4a7c15ULL ^ (unsigned long long)target;
            long kn = wallet_knapsack_select(eff, ne, target + base_fee, min_change, kp, WF_MAX_IN, seed);
            long sn = wallet_srd_select(eff, ne, target + base_fee, chg_cost, sp, WF_MAX_IN, seed ^ 0x5555555555555555ULL);
            long long wk = kn > 0 ? wallet_selection_waste(eff, NULL, kp, kn, target + base_fee, chg_cost) : 0x7fffffffffffffffLL;
            long long ws = sn > 0 ? wallet_selection_waste(eff, NULL, sp, sn, target + base_fee, chg_cost) : 0x7fffffffffffffffLL;
            const int* best = NULL; long bestn = 0;
            if (kn > 0 && wk <= ws){ best = kp; bestn = kn; } else if (sn > 0){ best = sp; bestn = sn; }
            if (best && bestn <= WF_MAX_IN){
                unsigned long long sum = 0, in_fees = 0;
                for (long k = 0; k < bestn; k++){ int oi = order[best[k]]; pick[k] = oi; sum += coins[oi].value; in_fees += coins[oi].value - eff[best[k]]; }
                unsigned long long total_fee = base_fee + in_fees + change_out_cost;
                if (sum >= target + total_fee){
                    nin = (int)bestn; fee = total_fee; change = sum - target - total_fee;
                    if (change < ch_dust){ fee += change; change = 0; }
                }
            }
        }
        if (nin < 0)
            nin = wf_select(coins, nc, target, out_wu, rate, pick, &fee, &change);
    }
    /* -avoidpartialspends / -maxapsfee: safe checked arithmetic so uneconomic
     * UTXOs can never underflow unsigned `change`! */
    if (nin > 0 && change > 0 && subtract_mask == 0 &&
        (g_wdef.avoidpartialspends || g_wdef.maxapsfee_sat != 0) && nin < WF_MAX_IN){
        unsigned long long extra_fee = 0, extra_val = 0; int added = 0;
        for (int i = 0; i < nc && nin + added < WF_MAX_IN; i++){
            int picked = 0; for (int k = 0; k < nin + added; k++) if (pick[k] == i){ picked = 1; break; }
            if (picked) continue;
            int same = 0; for (int k = 0; k < nin; k++) if (!memcmp(coins[pick[k]].h160, coins[i].h160, 20)){ same = 1; break; }
            if (!same) continue;
            unsigned long long f1 = ((unsigned long long)wf_vsize(wf_in_wu(WOT_TYPE(coins[i].branch))) * rate + 999) / 1000;
            if (g_wdef.maxapsfee_sat >= 0 && extra_fee + f1 > (unsigned long long)g_wdef.maxapsfee_sat && !g_wdef.avoidpartialspends) break;
            if (g_wdef.maxapsfee_sat >= 0 && g_wdef.avoidpartialspends && extra_fee + f1 > (unsigned long long)g_wdef.maxapsfee_sat && g_wdef.maxapsfee_sat > 0) break;
            /* Never let adding an uneconomic UTXO underflow `change`. */
            if (change + extra_val + coins[i].value < extra_fee + f1) continue;
            pick[nin + added++] = i; extra_fee += f1; extra_val += coins[i].value;
        }
        if (added && change + extra_val >= extra_fee){
            nin += added; fee += extra_fee;
            change = change + extra_val - extra_fee;
            if (change < ch_dust){ fee += change; change = 0; }
        }
    }
    if (nin < 0){
        unsigned long long have = 0;
        for (int i = 0; i < nc; i++) have += coins[i].value;
        static char msg[256];
        snprintf(msg, sizeof msg,
                 "Insufficient funds: %llu.%08llu available, and the target plus "
                 "fee at %llu sat/kvB exceeds it",
                 have/100000000ULL, have%100000000ULL, rate);
        return wop_err(ec, em, -6, msg);
    }
    /* outputs + subtractfeefromamount + change */
    wf_out all[64];
    int n_all = 0;
    for (int i = 0; i < nout && n_all < 63; i++) all[n_all++] = outs[i];
    if (subtract_mask != 0){
        int n_sub = 0;
        for (int i = 0; i < n_all; i++) if (i < 64 && (subtract_mask & (1ULL << i))) n_sub++;
        if (n_sub > 0){
            unsigned long long per = fee / (unsigned long long)n_sub;
            unsigned long long rem = fee % (unsigned long long)n_sub;
            int first = 1;
            for (int i = 0; i < n_all; i++){
                if (i >= 64 || !(subtract_mask & (1ULL << i))) continue;
                unsigned long long cut = per + (first ? rem : 0ULL);
                first = 0;
                unsigned long long odust = wf_dust_threshold_spk(all[i].spk, all[i].spklen);
                if (all[i].value <= cut || all[i].value - cut < odust)
                    return wop_err(ec, em, -4, "The transaction amount is too small to pay the fee");
                all[i].value -= cut;
            }
            /* Recompute true total fee = sum(in) - sum(out) - change */
            unsigned long long sum_in = 0, sum_out = 0;
            for (int i = 0; i < nin; i++) sum_in += coins[pick[i]].value;
            for (int i = 0; i < n_all; i++) sum_out += all[i].value;
            fee = sum_in - sum_out - change;
        }
    }
    if (change > 0){
        unsigned char cspk[64]; unsigned long cslen = 0;
        if (g_aw_watchonly && (!w || !w->seed)){
            char caddr[128];
            if (rpc_wops_watch_changeaddress(caddr, sizeof caddr, ec, em) != 1 ||
                !wf_addr_spk(caddr, cspk, &cslen))
                return wop_err(ec, em, -4, "cannot derive a watch-only change address");
        } else {
            int ch_t = rpc_wops_default_type(1);
            unsigned ch_i = rpc_wops_next_addr_index(ch_t, 1);
            unsigned cpath[5]; rpc_wops_type_path(ch_t, ch_i, 1, cpath);
            unsigned char ck[32], cc2[32], cpub[33], ch20[20];
            int ok = (w && w->seed && bip32_derive_path(ck, cc2, w->seed, 64, cpath, 5) == 1);
            if (ok){
                scalar_to_pubkey(cpub, ck);
                ok = rpc_wops_type_spk(ch_t, cpub, cspk, &cslen, ch20);
            }
            secure_zero(ck, sizeof ck);
            secure_zero(cc2, sizeof cc2);
            if (!ok)
                return wop_err(ec, em, -4, "cannot derive a change address");
        }
        int cpos = n_all;
        if (change_pos_opt >= 0 && change_pos_opt <= n_all){
            cpos = change_pos_opt;
        } else if (n_all > 0){
            unsigned int rnd = 0;
            if (bmc_csprng_fill(&rnd, sizeof rnd) == 0)
                cpos = (int)(rnd % (unsigned int)(n_all + 1));
        }
        for (int k = n_all; k > cpos; k--) all[k] = all[k - 1];
        all[cpos].value = change;
        memcpy(all[cpos].spk, cspk, cslen);
        all[cpos].spklen = cslen;
        *changepos_out = cpos;
        n_all++;
    }
    static unsigned char raw[200000];
    long rlen = wf_build_unsigned_ex(raw, coins, pick, nin, all, n_all, replaceable_opt);
    char* hx = malloc((size_t)rlen * 2 + 1);
    if (!hx) return wop_err(ec, em, -7, "out of memory");
    wf_hex(hx, raw, rlen);
    /* prevtxs: BIP143 commits to the value and the scriptPubKey of each
     * input, so the signer must be given both. */
    rj_val* pv = rj_arr();
    for (int i = 0; i < nin; i++){
        const wf_coin* c = &coins[pick[i]];
        rj_val* e = rj_obj();
        char tx[65];
        for (int k = 0; k < 32; k++){
            static const char* H = "0123456789abcdef";
            unsigned char b = c->txid[31-k];
            tx[k*2] = H[b>>4]; tx[k*2+1] = H[b&15];
        }
        tx[64] = 0;
        rj_obj_set(e, "txid", rj_str(tx));
        rj_obj_set(e, "vout", rj_numf("%u", c->vout));
        /* WAL-2: the script the coin is ACTUALLY locked to. This used to
         * write 0014<h160> unconditionally, so the signer was told every
         * prevout was P2WPKH -- and signrawtransactionwithwallet lets a
         * caller-supplied prevtx WIN over the correct one it would otherwise
         * synthesise, so the wrong answer was the one used. */
        { char spkh[160];
          wf_hex(spkh, c->spk, c->spklen);
          rj_obj_set(e, "scriptPubKey", rj_str(spkh)); }
        /* sh(wpkh) cannot be signed without its redeemScript. */
        if (c->redeemlen){
            char rsh[96];
            wf_hex(rsh, c->redeem, c->redeemlen);
            rj_obj_set(e, "redeemScript", rj_str(rsh));
        }
        { char am[32]; rpc_amounts((long long)c->value, am, sizeof am);
          rj_obj_set(e, "amount", rj_numf("%s", am)); }
        rj_arr_push(pv, e);
    }
    /* ---- WAL-17 (audit 2026-09-03): the -maxtxfee guard ----
     * BF_MAXTXFEE_SAT (Core's -maxtxfee default, 0.1 BTC) existed but was
     * consulted ONLY by bumpfee. Every ordinary funding path -- sendtoaddress,
     * sendmany, send, fundrawtransaction -- had no ceiling at all, so a bad
     * feerate estimate or a hostile feeRate argument could burn the wallet to
     * fee with nothing to stop it. This is the one item in the batch that
     * loses money outright.
     *
     * Refuse rather than clamp: silently paying less than asked would produce
     * a transaction the caller did not request, and Core raises here too. */
    if (fee > wf_maxtxfee()){
        static char e[192]; char a[32], b[32];
        bf_fmt_money((long long)fee, a, sizeof a);
        bf_fmt_money((long long)wf_maxtxfee(), b, sizeof b);
        snprintf(e, sizeof e,
                 "Fee (%s) exceeds the maximum fee (%s) -- raise -maxtxfee or lower the feerate", a, b);
        free(hx); if (pv) rj_free(pv);
        return wop_err(ec, em, -4, e);
    }
    *hex_out = hx; *prevtxs_out = pv; *fee_out = fee;
    return 1;
}

static int wf_fund_ex(const rpc_wallet* w, const wf_out* outs, int nout,
                      int conf_target, unsigned long long explicit_rate_sat_kvb,
                      const rj_val* explicit_inputs,
                      char** hex_out, rj_val** prevtxs_out,
                      unsigned long long* fee_out, int* changepos_out,
                      long* ec, const char** em){
    return wf_fund_opts(w, outs, nout, conf_target, explicit_rate_sat_kvb,
                        explicit_inputs, 0, -1, -1,
                        hex_out, prevtxs_out, fee_out, changepos_out, ec, em);
}

static int wf_fund(const rpc_wallet* w, const wf_out* outs, int nout,
                   int conf_target, char** hex_out, rj_val** prevtxs_out,
                   unsigned long long* fee_out, int* changepos_out,
                   long* ec, const char** em){
    return wf_fund_ex(w, outs, nout, conf_target, 0, NULL,
                      hex_out, prevtxs_out, fee_out, changepos_out, ec, em);
}

/* Sign a funded transaction with the wallet, through the existing signer. */
static int wf_sign(const rpc_wallet* w, const char* hex, rj_val* prevtxs,
                   char** signed_out, long* ec, const char** em){
    *signed_out = NULL;
    rj_val* p = rj_arr();
    rj_arr_push(p, rj_str(hex));
    rj_arr_push(p, prevtxs);                 /* ownership moves into p */
    rj_val* r = NULL;
    int rc = rpc_dispatch("signrawtransactionwithwallet", p, w, &r, ec, em);
    rj_free(p);
    if (rc != 1){ if (r) rj_free(r); return 0; }
    rj_val* comp = rj_obj_get(r, "complete");
    rj_val* hx   = rj_obj_get(r, "hex");
    if (!comp || !comp->str || comp->str[0] != '1' || !hx){
        rj_free(r);
        return wop_err(ec, em, -4,
            "the wallet could not sign every input it selected. This should not "
            "happen for a wallet spending its own outputs -- it means an input "
            "was selected whose key is outside the derivation window the rescan "
            "and the signer share");
    }
    *signed_out = strdup(hx->str);
    rj_free(r);
    return *signed_out ? 1 : wop_err(ec, em, -7, "out of memory");
}

/* Broadcast through the same channel sendrawtransaction uses. */
static int wf_send(const rpc_wallet* w, const char* signed_hex, char** txid_out,
                   long* ec, const char** em){
    *txid_out = NULL;
    if (!g_wdef.walletbroadcast){
        /* -walletbroadcast=0: the transaction is built and signed but never
         * handed to the mempool; the caller gets its txid (Core keeps it as
         * an unbroadcast wallet tx) */
        extern int tx_txid(void* out, const void* tx, unsigned long txlen, void* buf, unsigned long buflen);
        size_t hl = strlen(signed_hex); unsigned char* raw = malloc(hl / 2 + 1); unsigned char* scratch = malloc(hl / 2 + 64);
        if (!raw || !scratch){ free(raw); free(scratch); return wop_err(ec, em, -7, "out of memory"); }
        for (size_t i = 0; i + 1 < hl; i += 2){ unsigned v; sscanf(signed_hex + i, "%2x", &v); raw[i/2] = (unsigned char)v; }
        unsigned char id[32]; tx_txid(id, raw, hl / 2, scratch, hl / 2 + 64);
        char* hx = malloc(65); for (int b = 0; b < 32; b++) snprintf(hx + b*2, 3, "%02x", id[31-b]); hx[64] = 0;
        free(raw); free(scratch);
        *txid_out = hx;
        return 1;
    }
    rj_val* p = rj_arr();
    rj_arr_push(p, rj_str(signed_hex));
    rj_val* r = NULL;
    int rc = rpc_dispatch("sendrawtransaction", p, w, &r, ec, em);
    rj_free(p);
    if (rc != 1){ if (r) rj_free(r); return 0; }
    *txid_out = r->str ? strdup(r->str) : NULL;
    rj_free(r);
    return *txid_out ? 1 : wop_err(ec, em, -7, "out of memory");
}

/* Collect (address -> amount) pairs from a Core-shaped amounts object. */
static int wf_outs_from_obj(const rj_val* o, wf_out* outs, int cap, int* n_out,
                            long* ec, const char** em){
    *n_out = 0;
    if (!o || o->typ != RJ_OBJ || o->nmembers == 0)
        return wop_err(ec, em, -8, "Invalid amounts object");
    for (size_t i = 0; i < o->nmembers && *n_out < cap; i++){
        const char* addr = o->members[i].key;
        rj_val* v = o->members[i].val;
        if (!v || v->typ != RJ_NUM) return wop_err(ec, em, -3, "Amount is not a number");
        long long sat = rpc_amount_to_sat(v->str);
        if (sat <= 0) return wop_err(ec, em, -3, "Invalid amount");
        wf_out* w = &outs[(*n_out)];
        if (!wf_addr_spk(addr, w->spk, &w->spklen)){
            static char msg[160];
            snprintf(msg, sizeof msg, "Invalid Bitcoin address: %s", addr);
            return wop_err(ec, em, -5, msg);
        }
        if ((unsigned long long)sat < wf_dust_threshold_spk(w->spk, w->spklen))
            return wop_err(ec, em, -4, "Transaction amount too small");
        w->value = (unsigned long long)sat;
        (*n_out)++;
    }
    return 1;
}

static int cmd_sendtoaddress(const rj_val* params, const rpc_wallet* w,
                             long* ec, const char** em, rj_val** res){
    const char* addr = wop_str_arg(params, 0);
    if (!addr) return wop_err(ec, em, -8, "sendtoaddress requires an address");
    if (!params || params->nitems < 2 || params->items[1]->typ != RJ_NUM)
        return wop_err(ec, em, -3, "Amount is not a number");
    long long sat = rpc_amount_to_sat(params->items[1]->str);
    if (sat <= 0) return wop_err(ec, em, -3, "Invalid amount");
    wf_out o;
    if (!wf_addr_spk(addr, o.spk, &o.spklen))
        return wop_err(ec, em, -5, "Invalid Bitcoin address");
    if ((unsigned long long)sat < wf_dust_threshold_spk(o.spk, o.spklen))
        return wop_err(ec, em, -4, "Transaction amount too small");
    o.value = (unsigned long long)sat;
    /* Optional Core positional args:
     *   [4] subtractfeefromamount (bool)
     *   [5] replaceable (bool)
     *   [6] conf_target (int)
     *   [9] fee_rate (sat/vB) */
    unsigned long long sub_mask = 0;
    int replaceable = -1, conf_target = 6;
    unsigned long long explicit_rate = 0;
    if (params->nitems >= 5 && params->items[4]->typ == RJ_BOOL && params->items[4]->str && params->items[4]->str[0] == '1')
        sub_mask = 1ULL;
    if (params->nitems >= 6 && params->items[5]->typ == RJ_BOOL && params->items[5]->str)
        replaceable = (params->items[5]->str[0] == '1');
    if (params->nitems >= 7 && params->items[6]->typ == RJ_NUM && params->items[6]->str){
        int ct = (int)strtol(params->items[6]->str, NULL, 10);
        if (ct > 0 && ct <= 1008) conf_target = ct;
    }
    if (params->nitems >= 10 && params->items[9]->typ == RJ_NUM && params->items[9]->str){
        double sat_vb = strtod(params->items[9]->str, NULL);
        if (sat_vb <= 0.0 || sat_vb >= 1e7) return wop_err(ec, em, -3, "Invalid fee_rate");
        explicit_rate = (unsigned long long)(sat_vb * 1000.0 + 0.5);
    }
    char* hex; rj_val* pv; unsigned long long fee; int cp;
    if (!wf_fund_opts(w, &o, 1, conf_target, explicit_rate, NULL,
                      sub_mask, replaceable, -1, &hex, &pv, &fee, &cp, ec, em)) return 0;
    char* sgn;
    if (!wf_sign(w, hex, pv, &sgn, ec, em)){ free(hex); return 0; }
    free(hex);
    char* txid;
    if (!wf_send(w, sgn, &txid, ec, em)){ free(sgn); return 0; }
    free(sgn);
    *res = rj_str(txid);
    free(txid);
    return 1;
}

static int cmd_sendmany(const rj_val* params, const rpc_wallet* w,
                        long* ec, const char** em, rj_val** res){
    /* Core's signature is sendmany "" {addr:amt,...} ( minconf comment subtractfeefrom replaceable conf_target estimate_mode fee_rate ) */
    const rj_val* amounts = NULL;
    int off = 0;
    if (params && params->typ == RJ_ARR){
        if (params->nitems >= 2 && params->items[1]->typ == RJ_OBJ){ amounts = params->items[1]; off = 1; }
        else if (params->nitems >= 1 && params->items[0]->typ == RJ_OBJ){ amounts = params->items[0]; off = 0; }
    }
    wf_out outs[32]; int nout;
    if (!wf_outs_from_obj(amounts, outs, 32, &nout, ec, em)) return 0;
    unsigned long long sub_mask = 0;
    int replaceable = -1, conf_target = 6;
    unsigned long long explicit_rate = 0;
    if (params && params->typ == RJ_ARR){
        size_t i_sub = (size_t)(off + 3);
        size_t i_rbf = (size_t)(off + 4);
        size_t i_ct  = (size_t)(off + 5);
        size_t i_fr  = (size_t)(off + 7);
        if (params->nitems > i_sub && params->items[i_sub]->typ == RJ_ARR){
            const rj_val* sa = params->items[i_sub];
            for (size_t q = 0; q < sa->nitems; q++){
                if (sa->items[q]->typ != RJ_STR) continue;
                for (int k = 0; k < nout && k < 32; k++){
                    if (!strcmp(amounts->members[k].key, sa->items[q]->str))
                        sub_mask |= (1ULL << k);
                }
            }
        }
        if (params->nitems > i_rbf && params->items[i_rbf]->typ == RJ_BOOL && params->items[i_rbf]->str)
            replaceable = (params->items[i_rbf]->str[0] == '1');
        if (params->nitems > i_ct && params->items[i_ct]->typ == RJ_NUM && params->items[i_ct]->str){
            int ct = (int)strtol(params->items[i_ct]->str, NULL, 10);
            if (ct > 0 && ct <= 1008) conf_target = ct;
        }
        if (params->nitems > i_fr && params->items[i_fr]->typ == RJ_NUM && params->items[i_fr]->str){
            double sat_vb = strtod(params->items[i_fr]->str, NULL);
            if (sat_vb <= 0.0 || sat_vb >= 1e7) return wop_err(ec, em, -3, "Invalid fee_rate");
            explicit_rate = (unsigned long long)(sat_vb * 1000.0 + 0.5);
        }
    }
    char* hex; rj_val* pv; unsigned long long fee; int cp;
    if (!wf_fund_opts(w, outs, nout, conf_target, explicit_rate, NULL,
                      sub_mask, replaceable, -1, &hex, &pv, &fee, &cp, ec, em)) return 0;
    char* sgn;
    if (!wf_sign(w, hex, pv, &sgn, ec, em)){ free(hex); return 0; }
    free(hex);
    char* txid;
    if (!wf_send(w, sgn, &txid, ec, em)){ free(sgn); return 0; }
    free(sgn);
    *res = rj_str(txid);
    free(txid);
    return 1;
}

/* send [{address:amount},...] ( conf_target ... ) -- Core's newer form,
 * returning {complete, txid}. */
static int cmd_send(const rj_val* params, const rpc_wallet* w,
                    long* ec, const char** em, rj_val** res){
    wf_out outs[32]; int nout = 0;
    if (!params || params->typ != RJ_ARR || params->nitems < 1)
        return wop_err(ec, em, -8, "send requires an outputs array");
    const rj_val* a = params->items[0];
    if (a->typ == RJ_OBJ){
        if (!wf_outs_from_obj(a, outs, 32, &nout, ec, em)) return 0;
    } else if (a->typ == RJ_ARR){
        for (size_t i = 0; i < a->nitems && nout < 32; i++){
            int k;
            if (!wf_outs_from_obj(a->items[i], outs + nout, 32 - nout, &k, ec, em)) return 0;
            nout += k;
        }
    } else return wop_err(ec, em, -8, "send requires an outputs array or object");
    int conf = 6;
    if (params->nitems >= 2 && params->items[1]->typ == RJ_NUM)
        conf = (int)atol(params->items[1]->str);
    char* hex; rj_val* pv; unsigned long long fee; int cp;
    if (!wf_fund(w, outs, nout, conf, &hex, &pv, &fee, &cp, ec, em)) return 0;
    char* sgn;
    if (!wf_sign(w, hex, pv, &sgn, ec, em)){ free(hex); return 0; }
    free(hex);
    char* txid;
    if (!wf_send(w, sgn, &txid, ec, em)){ free(sgn); return 0; }
    free(sgn);
    rj_val* o = rj_obj();
    rj_obj_set(o, "complete", rj_bool(1));
    rj_obj_set(o, "txid", rj_str(txid));
    free(txid);
    *res = o;
    return 1;
}

/* sendall ["addr",...] -- sweep every spendable output to the recipients.
 * With one recipient the whole balance minus the fee goes there and there is
 * no change output at all. */
static int cmd_sendall(const rj_val* params, const rpc_wallet* w,
                       long* ec, const char** em, rj_val** res){
    if (!params || params->typ != RJ_ARR || params->nitems < 1 ||
        params->items[0]->typ != RJ_ARR || params->items[0]->nitems != 1 ||
        params->items[0]->items[0]->typ != RJ_STR)
        return wop_err(ec, em, -8,
            "this node's sendall takes exactly one recipient address; splitting "
            "a sweep across several recipients needs Core's per-recipient "
            "proportioning, which is not implemented");
    if (wop_need_wallet(w, ec, em)) return 0;
    if (wop_need_scan(ec, em)) return 0;
    const char* addr = params->items[0]->items[0]->str;
    unsigned char spk[64]; unsigned long slen;
    if (!wf_addr_spk(addr, spk, &slen)) return wop_err(ec, em, -5, "Invalid Bitcoin address");
    static wf_coin coins[4096];
    int nc = wf_coins(w, coins, 4096, 1);
    if (nc == 0) return wop_err(ec, em, -6, "Insufficient funds: nothing spendable to sweep");
    /* ---- WAL-17 (audit 2026-09-03): "sendall" that does not send all ----
     * This silently clamped to the first WF_MAX_IN coins and then reported
     * complete:true, so a wallet with more than 64 spendable outputs was
     * partially swept while the RPC said it had swept everything. The caller
     * only discovers the remainder by looking at the balance afterwards.
     *
     * Refusing is the honest answer: Core's sendall sweeps the whole wallet,
     * and there is no partial-sweep contract to fall back on. The message
     * names the limit and the remedy so the operator can sweep in batches
     * with `inputs`. */
    int nc_all = nc;
    if (nc > WF_MAX_IN){
        static char e[192];
        snprintf(e, sizeof e,
                 "sendall would sweep %d spendable outputs but this builder is limited to %d; "
                 "sweep in batches using the `inputs` argument",
                 nc_all, WF_MAX_IN);
        return wop_err(ec, em, -4, e);
    }
    unsigned long long sum = 0;
    int pick[WF_MAX_IN];
    for (int i = 0; i < nc; i++){ pick[i] = i; sum += coins[i].value; }
    int conf_target = 6, replaceable = -1;
    unsigned long long explicit_rate = 0;
    if (params->nitems >= 2 && params->items[1]->typ == RJ_NUM && params->items[1]->str){
        int ct = (int)strtol(params->items[1]->str, NULL, 10);
        if (ct > 0 && ct <= 1008) conf_target = ct;
    }
    if (params->nitems >= 4 && params->items[3]->typ == RJ_NUM && params->items[3]->str){
        double sat_vb = strtod(params->items[3]->str, NULL);
        if (sat_vb <= 0.0 || sat_vb >= 1e7) return wop_err(ec, em, -3, "Invalid fee_rate");
        explicit_rate = (unsigned long long)(sat_vb * 1000.0 + 0.5);
    }
    if (params->nitems >= 5 && params->items[4]->typ == RJ_OBJ){
        rj_val* fr = rj_obj_get(params->items[4], "fee_rate");
        if (fr && fr->typ == RJ_NUM && fr->str){
            double sat_vb = strtod(fr->str, NULL);
            if (sat_vb <= 0.0 || sat_vb >= 1e7) return wop_err(ec, em, -3, "Invalid fee_rate");
            explicit_rate = (unsigned long long)(sat_vb * 1000.0 + 0.5);
        }
        rj_val* rb = rj_obj_get(params->items[4], "replaceable");
        if (rb && rb->typ == RJ_BOOL && rb->str) replaceable = (rb->str[0] == '1');
    }
    unsigned long long rate = explicit_rate > 0 ? explicit_rate : wf_feerate_sat_kvb(conf_target);
    if (rate == 0)
        return wop_err(ec, em, -4, "Fee estimation failed. Fallbackfee is disabled. Please either enable "
                                   "fallbackfee or specify a fee rate.");
    if (rate < WF_MIN_RELAY_SAT_KVB) rate = WF_MIN_RELAY_SAT_KVB;
    long wu = WF_OVERHEAD_WU + wf_out_wu(slen);
    for (int i = 0; i < nc; i++) wu += wf_in_wu(WOT_TYPE(coins[i].branch));   /* WAL-2 */
    unsigned long long fee = ((unsigned long long)wf_vsize(wu) * rate + 999) / 1000;
    if (fee > wf_maxtxfee()){
        static char e[192]; char a[32], b[32];
        bf_fmt_money((long long)fee, a, sizeof a);
        bf_fmt_money((long long)wf_maxtxfee(), b, sizeof b);
        snprintf(e, sizeof e,
                 "Fee (%s) exceeds the maximum fee (%s) -- raise -maxtxfee or lower the feerate", a, b);
        return wop_err(ec, em, -4, e);
    }
    if (sum <= fee)
        return wop_err(ec, em, -6, "Insufficient funds: the sweep would not cover its own fee");
    if (sum - fee < wf_dust_threshold_spk(spk, slen))
        return wop_err(ec, em, -4, "Transaction amount too small");
    wf_out o; o.value = sum - fee; memcpy(o.spk, spk, slen); o.spklen = slen;
    static unsigned char raw[200000];
    long rlen = wf_build_unsigned_ex(raw, coins, pick, nc, &o, 1, replaceable);
    char* hx = malloc((size_t)rlen*2+1);
    if (!hx) return wop_err(ec, em, -7, "out of memory");
    wf_hex(hx, raw, rlen);
    rj_val* pv = rj_arr();
    for (int i = 0; i < nc; i++){
        rj_val* e = rj_obj();
        char tx[65];
        static const char* H = "0123456789abcdef";
        for (int k = 0; k < 32; k++){ unsigned char b = coins[i].txid[31-k];
            tx[k*2]=H[b>>4]; tx[k*2+1]=H[b&15]; }
        tx[64]=0;
        rj_obj_set(e, "txid", rj_str(tx));
        rj_obj_set(e, "vout", rj_numf("%u", coins[i].vout));
        { char spkh[160];
          wf_hex(spkh, coins[i].spk, coins[i].spklen);
          rj_obj_set(e, "scriptPubKey", rj_str(spkh)); }
        if (coins[i].redeemlen){
            char rsh[96];
            wf_hex(rsh, coins[i].redeem, coins[i].redeemlen);
            rj_obj_set(e, "redeemScript", rj_str(rsh));
        }
        { char am[32]; rpc_amounts((long long)coins[i].value, am, sizeof am);
          rj_obj_set(e, "amount", rj_numf("%s", am)); }
        rj_arr_push(pv, e);
    }
    char* sgn;
    if (!wf_sign(w, hx, pv, &sgn, ec, em)){ free(hx); return 0; }
    free(hx);
    char* txid;
    if (!wf_send(w, sgn, &txid, ec, em)){ free(sgn); return 0; }
    free(sgn);
    rj_val* out = rj_obj();
    rj_obj_set(out, "complete", rj_bool(1));
    rj_obj_set(out, "txid", rj_str(txid));
    free(txid);
    *res = out;
    return 1;
}

/* fundrawtransaction "hexstring" -- add inputs and change to a transaction
 * that already carries its outputs. Core also permits existing inputs; this
 * node funds only an INPUTLESS transaction and says so rather than
 * pretending to preserve inputs it did not select and cannot value. */
static int cmd_fundrawtransaction(const rj_val* params, const rpc_wallet* w,
                                  long* ec, const char** em, rj_val** res){
    const char* hex = wop_str_arg(params, 0);
    if (!hex) return wop_err(ec, em, -8, "fundrawtransaction requires a raw transaction");
    /* Core v32.1 (#35836): reject deprecated boolean 2nd positional argument. */
    if (params && params->typ == RJ_ARR && params->nitems >= 2 &&
        params->items[1] && params->items[1]->typ == RJ_BOOL)
        return wop_err(ec, em, -3, "JSON value of type bool is not of expected type object");
    size_t hl = strlen(hex);
    static unsigned char tx[200000];
    if ((hl & 1) || hl/2 < 10 || hl/2 > sizeof tx) return wop_err(ec, em, -22, "TX decode failed");
    for (size_t i = 0; i < hl/2; i++){
        int a = hex[i*2], b = hex[i*2+1];
        a = (a<='9')?a-'0':((a|32)-'a'+10);
        b = (b<='9')?b-'0':((b|32)-'a'+10);
        if (a < 0 || a > 15 || b < 0 || b > 15) return wop_err(ec, em, -22, "TX decode failed");
        tx[i] = (unsigned char)((a<<4)|b);
    }
    unsigned long len = (unsigned long)(hl/2), p = 4;
    /* An inputless transaction's serialization -- version | 00 | n_out --
     * is byte-identical to a segwit marker+flag (00 01) followed by a real
     * input count, which is exactly why Core's fundrawtransaction carries an
     * `iswitness` heuristic parameter. This method accepts ONLY the
     * inputless form, so the inputless reading wins: tx[4] must be 0x00
     * (zero inputs) and what follows is the output count. A transaction
     * that genuinely carries inputs (segwit or not) is refused below either
     * way, so the ambiguity cannot make an inputful tx fund. */
    if (tx[p] != 0x00)
        return wop_err(ec, em, -8,
            "this node funds only an inputless transaction: it has no way to "
            "value inputs it did not select (no txindex), so it cannot compute "
            "the fee for a transaction that already carries some. Pass the "
            "outputs alone (createrawtransaction with an empty inputs array)");
    p += 1;
    unsigned long n_out = tx[p]; p += 1;
    if (n_out == 0 || n_out > 32) return wop_err(ec, em, -8, "expected 1..32 outputs");
    wf_out outs[32];
    for (unsigned long i = 0; i < n_out; i++){
        if (len - p < 9) return wop_err(ec, em, -22, "TX decode failed");
        outs[i].value = 0;
        for (int k=0;k<8;k++) outs[i].value |= (unsigned long long)tx[p+k] << (8*k);
        p += 8;
        unsigned long sl = tx[p]; p += 1;
        if (sl > 64 || sl > len - p) return wop_err(ec, em, -22, "TX decode failed");
        memcpy(outs[i].spk, tx + p, sl); outs[i].spklen = sl; p += sl;
    }
    int change_pos_opt = -1, conf_target = 6, replaceable_opt = -1;
    unsigned long long explicit_rate = 0;
    if (params && params->typ == RJ_ARR && params->nitems >= 2 && params->items[1]->typ == RJ_OBJ){
        rj_val* opt = params->items[1];
        rj_val* cpo = rj_obj_get(opt, "changePosition");
        if (cpo && cpo->typ == RJ_NUM && cpo->str){
            long v = strtol(cpo->str, NULL, 10);
            if (v < 0 || v > (long)n_out) return wop_err(ec, em, -8, "changePosition out of bounds");
            change_pos_opt = (int)v;
        }
        rj_val* fr = rj_obj_get(opt, "fee_rate");
        if (fr && fr->typ == RJ_NUM && fr->str){
            double sat_vb = strtod(fr->str, NULL);
            if (sat_vb <= 0.0 || sat_vb >= 1e7) return wop_err(ec, em, -3, "Invalid fee_rate");
            explicit_rate = (unsigned long long)(sat_vb * 1000.0 + 0.5);
        }
        rj_val* ct = rj_obj_get(opt, "conf_target");
        if (ct && ct->typ == RJ_NUM && ct->str){
            int cti = (int)strtol(ct->str, NULL, 10);
            if (cti > 0 && cti <= 1008) conf_target = cti;
        }
        rj_val* rb = rj_obj_get(opt, "replaceable");
        if (rb && rb->typ == RJ_BOOL && rb->str) replaceable_opt = (rb->str[0] == '1');
    }
    char* fhex; rj_val* pv; unsigned long long fee; int cp;
    if (!wf_fund_opts(w, outs, (int)n_out, conf_target, explicit_rate, NULL,
                      0, replaceable_opt, change_pos_opt, &fhex, &pv, &fee, &cp, ec, em)) return 0;
    rj_free(pv);                       /* funding only; the caller signs */
    rj_val* o = rj_obj();
    rj_obj_set(o, "hex", rj_str(fhex));
    { char am[32]; rpc_amounts((long long)fee, am, sizeof am);
      rj_obj_set(o, "fee", rj_numf("%s", am)); }
    rj_obj_set(o, "changepos", rj_numf("%d", cp));
    free(fhex);
    *res = o;
    return 1;
}

/* walletcreatefundedpsbt -- the same funding, emitted as a PSBT. The PSBT is
 * produced by converttopsbt on the funded transaction, so there is one
 * serializer rather than two. */
/* Helper: look up raw parent tx bytes from the block archive by scan record height
 * so walletcreatefundedpsbt can attach PSBT_IN_NON_WITNESS_UTXO for hardware signers. */
static unsigned char* wop_find_parent_tx(const unsigned char txid_wire[32], unsigned long* len_out){
    *len_out = 0;
    if (!g_wops_read_block || !g_wops_blockbuf || g_wops_bufcap < 81) return NULL;
    wscan_rec* recs = NULL; long nrec = wop_records(&recs);
    long h = -1;
    for (long i = 0; i < nrec; i++){
        if (recs[i].kind == 0 && !memcmp(recs[i].txid, txid_wire, 32)){ h = (long)recs[i].height; break; }
    }
    if (h < 0) return NULL;
    long blen = g_wops_read_block(h, g_wops_blockbuf, g_wops_bufcap);
    if (blen < 81) return NULL;
    extern int tx_txid(void* out, const void* tx, unsigned long txlen, void* buf, unsigned long buflen);
    unsigned long p = 80, cc = 0;
    unsigned long ntx = 0;
    if (p >= (unsigned long)blen) return NULL;
    if (g_wops_blockbuf[p] < 0xfd){ ntx = g_wops_blockbuf[p]; cc = 1; }
    else if (g_wops_blockbuf[p] == 0xfd && p + 3 <= (unsigned long)blen){ ntx = g_wops_blockbuf[p+1] | ((unsigned long)g_wops_blockbuf[p+2]<<8); cc = 3; }
    else return NULL;
    p += cc;
    for (unsigned long ti = 0; ti < ntx && p < (unsigned long)blen; ti++){
        unsigned long tstart = p;
        if ((unsigned long)blen - p < 4) break;
        p += 4;
        int is_sw = 0;
        if ((unsigned long)blen - p >= 2 && g_wops_blockbuf[p] == 0x00 && g_wops_blockbuf[p+1] == 0x01){ is_sw = 1; p += 2; }
        unsigned long ni = 0;
        if (p >= (unsigned long)blen) break;
        if (g_wops_blockbuf[p] < 0xfd){ ni = g_wops_blockbuf[p++]; }
        else if (g_wops_blockbuf[p] == 0xfd && (unsigned long)blen - p >= 3){ ni = g_wops_blockbuf[p+1] | ((unsigned long)g_wops_blockbuf[p+2]<<8); p += 3; }
        else break;
        int ok = 1;
        for (unsigned long i = 0; i < ni; i++){
            if ((unsigned long)blen - p <= 36){ ok = 0; break; }
            p += 36;
            unsigned long sl = 0;
            if (g_wops_blockbuf[p] < 0xfd){ sl = g_wops_blockbuf[p++]; }
            else if (g_wops_blockbuf[p] == 0xfd && (unsigned long)blen - p >= 3){ sl = g_wops_blockbuf[p+1] | ((unsigned long)g_wops_blockbuf[p+2]<<8); p += 3; }
            else { ok = 0; break; }
            if (sl > (unsigned long)blen - p || (unsigned long)blen - p - sl < 4){ ok = 0; break; }
            p += sl + 4;
        }
        if (!ok || p >= (unsigned long)blen) break;
        unsigned long no = 0;
        if (g_wops_blockbuf[p] < 0xfd){ no = g_wops_blockbuf[p++]; }
        else if (g_wops_blockbuf[p] == 0xfd && (unsigned long)blen - p >= 3){ no = g_wops_blockbuf[p+1] | ((unsigned long)g_wops_blockbuf[p+2]<<8); p += 3; }
        else break;
        for (unsigned long i = 0; i < no; i++){
            if ((unsigned long)blen - p < 9){ ok = 0; break; }
            p += 8;
            unsigned long sl = 0;
            if (g_wops_blockbuf[p] < 0xfd){ sl = g_wops_blockbuf[p++]; }
            else if (g_wops_blockbuf[p] == 0xfd && (unsigned long)blen - p >= 3){ sl = g_wops_blockbuf[p+1] | ((unsigned long)g_wops_blockbuf[p+2]<<8); p += 3; }
            else { ok = 0; break; }
            if (sl > (unsigned long)blen - p){ ok = 0; break; }
            p += sl;
        }
        if (!ok) break;
        if (is_sw){
            for (unsigned long i = 0; i < ni && ok; i++){
                unsigned long wc = 0;
                if (p >= (unsigned long)blen){ ok = 0; break; }
                if (g_wops_blockbuf[p] < 0xfd){ wc = g_wops_blockbuf[p++]; }
                else if (g_wops_blockbuf[p] == 0xfd && (unsigned long)blen - p >= 3){ wc = g_wops_blockbuf[p+1] | ((unsigned long)g_wops_blockbuf[p+2]<<8); p += 3; }
                else { ok = 0; break; }
                for (unsigned long j = 0; j < wc; j++){
                    unsigned long wl = 0;
                    if (p >= (unsigned long)blen){ ok = 0; break; }
                    if (g_wops_blockbuf[p] < 0xfd){ wl = g_wops_blockbuf[p++]; }
                    else if (g_wops_blockbuf[p] == 0xfd && (unsigned long)blen - p >= 3){ wl = g_wops_blockbuf[p+1] | ((unsigned long)g_wops_blockbuf[p+2]<<8); p += 3; }
                    else { ok = 0; break; }
                    if (wl > (unsigned long)blen - p){ ok = 0; break; }
                    p += wl;
                }
            }
        }
        if (!ok || (unsigned long)blen - p < 4) break;
        p += 4;
        unsigned long tlen = p - tstart;
        unsigned char* scr = malloc(tlen + 64);
        if (!scr) return NULL;
        unsigned char tid[32];
        int matched = (tx_txid(tid, g_wops_blockbuf + tstart, tlen, scr, tlen + 64) == 1 &&
                       memcmp(tid, txid_wire, 32) == 0);
        free(scr);
        if (matched){
            unsigned char* copy = malloc(tlen);
            if (!copy) return NULL;
            memcpy(copy, g_wops_blockbuf + tstart, tlen);
            *len_out = tlen;
            return copy;
        }
    }
    return NULL;
}

static int cmd_walletcreatefundedpsbt(const rj_val* params, const rpc_wallet* w,
                                      long* ec, const char** em, rj_val** res){
    /* Core: walletcreatefundedpsbt ( [inputs] ) [outputs] ... -- the outputs
     * are the first ARRAY or OBJECT argument that is not an inputs list. */
    const rj_val* ins_arg = NULL;
    const rj_val* outs_arg = NULL;
    if (params && params->typ == RJ_ARR)
        for (size_t i = 0; i < params->nitems; i++){
            const rj_val* a = params->items[i];
            if (a->typ == RJ_OBJ){ outs_arg = a; break; }
            if (a->typ == RJ_ARR){
                if (a->nitems && a->items[0]->typ == RJ_OBJ && rj_obj_get(a->items[0], "txid") != NULL){
                    ins_arg = a; continue;
                }
                if (a->nitems && a->items[0]->typ == RJ_OBJ && rj_obj_get(a->items[0], "txid") == NULL){
                    outs_arg = a; break;
                }
            }
        }
    wf_out outs[32]; int nout = 0;
    if (!outs_arg) return wop_err(ec, em, -8, "walletcreatefundedpsbt requires outputs");
    if (outs_arg->typ == RJ_OBJ){
        if (!wf_outs_from_obj(outs_arg, outs, 32, &nout, ec, em)) return 0;
    } else {
        for (size_t i = 0; i < outs_arg->nitems && nout < 32; i++){
            int k;
            if (!wf_outs_from_obj(outs_arg->items[i], outs + nout, 32 - nout, &k, ec, em)) return 0;
            nout += k;
        }
    }
    /* options: psbt_version (0 or 2), fee_rate (sat/vB), conf_target */
    long pver = 2;
    unsigned long long explicit_rate = 0;
    int conf_target = 6;
    if (params && params->typ == RJ_ARR){ int seen_outs = 0;
        for (size_t i = 0; i < params->nitems; i++){ const rj_val* a = params->items[i];
            if (a == outs_arg){ seen_outs = 1; continue; }
            if (seen_outs && a->typ == RJ_OBJ){
                rj_val* v = rj_obj_get((rj_val*)a, "psbt_version");
                if (v && v->typ == RJ_NUM){ pver = strtol(v->str, 0, 10);
                    if (pver != 0 && pver != 2) return wop_err(ec, em, -8, "The PSBT version can only be 2 or 0"); }
                rj_val* fr = rj_obj_get((rj_val*)a, "fee_rate");
                if (fr && fr->typ == RJ_NUM && fr->str){
                    double sat_vb = strtod(fr->str, NULL);
                    if (sat_vb > 0.0 && sat_vb < 1e7)
                        explicit_rate = (unsigned long long)(sat_vb * 1000.0 + 0.5);
                }
                rj_val* ct = rj_obj_get((rj_val*)a, "conf_target");
                if (ct && ct->typ == RJ_NUM && ct->str){
                    int cti = (int)strtol(ct->str, NULL, 10);
                    if (cti > 0 && cti <= 1008) conf_target = cti;
                }
            } } }
    char* hex; rj_val* pv; unsigned long long fee; int cp;
    if (!wf_fund_ex(w, outs, nout, conf_target, explicit_rate, ins_arg, &hex, &pv, &fee, &cp, ec, em)) return 0;
    rj_val* p = rj_arr(); rj_arr_push(p, rj_str(hex)); rj_arr_push(p, rj_bool(0)); rj_arr_push(p, rj_null()); rj_arr_push(p, rj_numf("%ld", pver));
    rj_val* r = NULL;
    int rc = rpc_dispatch("converttopsbt", p, w, &r, ec, em);
    rj_free(p);
    free(hex);
    if (rc != 1){ if (r) rj_free(r); if (pv) rj_free(pv); return 0; }
    char* psbt_str = r->str ? strdup(r->str) : strdup("");
    rj_free(r);
    if (!psbt_str){ if (pv) rj_free(pv); return wop_err(ec, em, -7, "out of memory"); }

    /* Populate PSBT input UTXOs (witness_utxo, optional non_witness_utxo from
     * archive, redeem_script) and run the descriptor updater (sign=false,
     * bip32derivs=true, finalize=false) so hardware signers can verify both
     * input amounts/fees and wallet change outputs. */
    if (pv && pv->typ == RJ_ARR && pv->nitems > 0){
        extern int rpc_psbt_attach_utxos(const char* b64, const rj_val* pv,
                                         const unsigned char* const* nwus,
                                         const unsigned long* nwulens, int n_nwu,
                                         char** out_b64, long* ec, const char** em);
        int nin_pv = (int)(pv->nitems > 64 ? 64 : pv->nitems);
        unsigned char* nwus[64]; unsigned long nwulens[64];
        memset(nwus, 0, sizeof nwus); memset(nwulens, 0, sizeof nwulens);
        for (int i = 0; i < nin_pv; i++){
            rj_val* tid_v = (pv->items[i] && pv->items[i]->typ == RJ_OBJ) ? rj_obj_get(pv->items[i], "txid") : NULL;
            unsigned char tidw[32];
            if (tid_v && tid_v->typ == RJ_STR && tid_v->str && wop_hex32_le(tid_v->str, tidw))
                nwus[i] = wop_find_parent_tx(tidw, &nwulens[i]);
        }
        char* with_utxo = NULL; long e2 = 0; const char* m2 = NULL;
        if (rpc_psbt_attach_utxos(psbt_str, pv, (const unsigned char* const*)nwus, nwulens, nin_pv, &with_utxo, &e2, &m2) && with_utxo){
            free(psbt_str);
            psbt_str = with_utxo;
        }
        for (int i = 0; i < nin_pv; i++) free(nwus[i]);
    }
    if (pv) rj_free(pv);

    /* Attach BIP32 derivations / Taproot metadata on inputs and change outputs */
    {
        rj_val* wp = rj_arr();
        rj_arr_push(wp, rj_str(psbt_str));
        rj_arr_push(wp, rj_bool(0));          /* sign = false */
        rj_arr_push(wp, rj_str("ALL"));
        rj_arr_push(wp, rj_bool(1));          /* bip32derivs = true */
        rj_arr_push(wp, rj_bool(0));          /* finalize = false */
        rj_val* wr = NULL; long e2 = 0; const char* m2 = NULL;
        if (rpc_dispatch("walletprocesspsbt", wp, w, &wr, &e2, &m2) == 1 && wr){
            rj_val* up = rj_obj_get(wr, "psbt");
            if (up && up->typ == RJ_STR && up->str){
                char* dup = strdup(up->str);
                if (dup){ free(psbt_str); psbt_str = dup; }
            }
            rj_free(wr);
        }
        rj_free(wp);
    }

    rj_val* o = rj_obj();
    rj_obj_set(o, "psbt", rj_str(psbt_str));
    free(psbt_str);
    { char am[32]; rpc_amounts((long long)fee, am, sizeof am);
      rj_obj_set(o, "fee", rj_numf("%s", am)); }
    rj_obj_set(o, "changepos", rj_numf("%d", cp));
    *res = o;
    return 1;
}

/* ==== the refusals =======================================================
 * Each names the specific missing capability. None of them pretends. */
/* Three refusal texts lived here and every one of them had become FALSE as
 * the features they described being absent shipped: WOP_ONE_WALLET said
 * there was no multi-wallet manager (createwallet/loadwallet/unloadwallet/
 * restorewallet are real), WOP_NO_ENCRYPTION said there was no encryption
 * path (encryptwallet is real), WOP_NO_RESCAN said no rescan existed
 * (rescanblockchain is real, and getbalance/listunspent answer from it).
 * A stale refusal is worse than no refusal: it is a confident, specific,
 * wrong explanation, and a reader has no way to tell it from a live one.
 * Deleted 2026-08-27 with the calls that used them.
 *
 * WOP_NO_IMPORT survives because it is still true: adopting FOREIGN key
 * material needs a key store this single-seed wallet does not have. */
#define WOP_NO_IMPORT \
    "this wallet is a single BIP32 seed with no import path: it cannot adopt " \
    "foreign descriptors, keys or watch-only scripts, so there is nothing " \
    "this call could add"

/* The spend family. This is the one gap worth stating precisely, because the
 * pieces LOOK present and are not.
 *
 * wallet_core.c does have a send path -- wallet_sendtoaddress /
 * wallet_send_tx -- but it is legacy P2PKH end to end: every prevout is
 * assumed to be the spending key's P2PKH script, the destination is a P2PKH
 * hash160, change returns to a P2PKH, and signing produces legacy
 * SIGHASH_ALL scriptSigs with no witness. Meanwhile getnewaddress and
 * getrawchangeaddress hand out P2WPKH (bech32) addresses, so the wallet's
 * actual outputs are witness outputs that this path cannot spend.
 *
 * Wiring sendtoaddress onto it would build a transaction with an empty
 * witness and a legacy scriptSig against a v0 witness prevout: the RPC would
 * return a txid and the network would reject the transaction. A refusal is
 * strictly better than a plausible txid for a transaction that can never
 * confirm. Closing this properly means segwit wallet signing plus coin
 * selection, change policy and fee estimation -- a subsystem, not an RPC
 * shim -- and it is tracked as such. */
/* ==== bumpfee / psbtbumpfee (Core wallet/feebumper.cpp semantics) ==========
 *
 * The original of a bump is an UNCONFIRMED wallet transaction. This wallet
 * journals metadata, not raw bytes, so the MEMPOOL is the only place the
 * original still exists -- rpc_node_mempool_rawtx() copies it out under the
 * pool lock. Consequences, each stated where it bites below:
 *   - a wallet tx that has dropped out of the mempool cannot be re-bumped
 *     (Core can: mapWallet stores the tx). Refused with its own message.
 *   - "is this a wallet transaction" is decided by input ownership against
 *     the scan records (Core consults mapWallet).
 * Fee arithmetic mirrors Core's EstimateFeeRate/CheckFeeRate: the default
 * bump rate is the original's feerate + 1 sat/kvB + max(incrementalrelayfee,
 * WALLET_INCREMENTAL_RELAY_FEE = 5000 sat/kvB), floored by the estimator's
 * rate for the conf target; an explicit fee_rate (sat/vB) bypasses the
 * estimate but not the checks. The increase is taken from the CHANGE output
 * (shrunk; dropped to fees when it falls under the P2WPKH dust threshold).
 * DIVERGENCE (documented): Core's CreateTransaction may add further wallet
 * inputs when change cannot cover the increase; this implementation keeps
 * the input set fixed and refuses instead. Core's `outputs` /
 * `original_change_index` options are refused, not half-implemented. */

#define BF_WALLET_INCREMENTAL_KVB 5000ULL   /* Core WALLET_INCREMENTAL_RELAY_FEE */


/* one dispatched call, result freed by caller; 0 on dispatch error (ec/em set) */
static int bf_call(const char* method, rj_val* params, const rpc_wallet* w,
                   rj_val** r, long* ec, const char** em){
    *r = NULL;
    int rc = rpc_dispatch(method, params, w, r, ec, em);
    rj_free(params);
    if (rc != 1){ if (*r){ rj_free(*r); *r = NULL; } return 0; }
    return 1;
}

/* ==== importprunedfunds / removeprunedfunds ==============================
 * Core's pair for a PRUNED node, which cannot rescan: you hand it a raw
 * transaction plus a BIP37 merkle proof, and it adds the transaction to the
 * wallet without touching the chain. Both were refused here as "no import
 * path", which conflated two different things -- this call imports no KEY
 * material, only the knowledge that an output we already own exists. Every
 * piece it needs was already built and tested:
 *
 *   - the proof is verified by verifytxoutproof, called as an RPC rather
 *     than reimplemented, so the BIP37 partial-merkle-tree walk and the
 *     "is this block in our chain" check are the same code the standalone
 *     call uses;
 *   - "is this output ours" is answered by wscan_spk_h160 against the same
 *     key window the rescan uses, exported for exactly this reason;
 *   - the record set is rewritten through wscan_write, which owns the
 *     on-disk layout, header-last, so a crash cannot leave a half file.
 *
 * What the wallet learns is a RECEIVE record per matching output, which is
 * precisely what a rescan of that block would have produced. */

static int cmd_importprunedfunds(const rj_val* params, const rpc_wallet* w,
                                 long* ec, const char** em, rj_val** res){
    const char* rawhex   = wop_str_arg(params, 0);
    const char* proofhex = wop_str_arg(params, 1);
    if (!rawhex || !proofhex)
        return wop_err(ec, em, -8, "importprunedfunds requires a raw transaction and a proof");
    /* Decoded by the RPC that already knows how to decode one, the same way
     * bumpfee reads its original -- parsing the bytes again here would be a
     * second transaction parser in a file that does not need one. */
    rj_val* dec = NULL;
    { rj_val* dp = rj_arr(); rj_arr_push(dp, rj_str(rawhex));
      if (!bf_call("decoderawtransaction", dp, w, &dec, ec, em)) return 0; }
    char txid_disp[65]; txid_disp[0] = 0;
    { rj_val* t = rj_obj_get(dec, "txid");
      if (t && t->str) snprintf(txid_disp, sizeof txid_disp, "%s", t->str); }
    unsigned char txid[32];
    if (!txid_disp[0] || !wop_hex32_le(txid_disp, txid)){
        rj_free(dec);
        return wop_err(ec, em, -22,
            "TX decode failed. Make sure the tx has at least one input."); }

    /* ---- the proof, through the RPC that already knows how to read one --- */
    rj_val* pv = rj_arr(); rj_arr_push(pv, rj_str(proofhex));
    rj_val* pr = NULL;
    if (!bf_call("verifytxoutproof", pv, w, &pr, ec, em)){ rj_free(dec); return 0; }
    int in_proof = 0;
    if (pr && pr->typ == RJ_ARR)
        for (size_t i = 0; i < pr->nitems; i++)
            if (pr->items[i]->str && !strcmp(pr->items[i]->str, txid_disp)) in_proof = 1;
    int proof_empty = !pr || pr->typ != RJ_ARR || pr->nitems == 0;
    rj_free(pr);
    if (proof_empty){
        rj_free(dec);
        /* our verifytxoutproof answers an empty array for BOTH a malformed
         * proof and a block outside our chain, so the message names both
         * rather than asserting which */
        return wop_err(ec, em, -5,
            "Something wrong with merkleblock: the proof did not verify, or its "
            "block is not in this node's chain"); }
    if (!in_proof){ rj_free(dec);
        return wop_err(ec, em, -5, "Transaction given doesn't exist in proof"); }

    /* ---- the block's height, from the header the proof carries ---------- */
    if (strlen(proofhex) < 160){ rj_free(dec);
        return wop_err(ec, em, -5, "Something wrong with merkleblock"); }
    unsigned char hdr80[80];
    for (int i = 0; i < 80; i++){
        int a = wop_hex1(proofhex[i*2]), b = wop_hex1(proofhex[i*2+1]);
        if (a < 0 || b < 0){ rj_free(dec);
            return wop_err(ec, em, -5, "Something wrong with merkleblock"); }
        hdr80[i] = (unsigned char)((a<<4)|b);
    }
    unsigned char bh[32];
    { extern void sha256d(unsigned char*, const void*, unsigned long);
      sha256d(bh, hdr80, 80); }
    char bh_disp[65]; wop_txid_hex(bh, bh_disp);
    long height = -1;
    { rj_val* bp = rj_arr(); rj_arr_push(bp, rj_str(bh_disp));
      rj_val* br = NULL;
      if (!bf_call("getblockheader", bp, w, &br, ec, em)){ rj_free(dec); return 0; }
      rj_val* hv = br ? rj_obj_get(br, "height") : NULL;
      if (hv && hv->str) height = atol(hv->str);
      rj_free(br); }
    if (height < 0){ rj_free(dec);
        return wop_err(ec, em, -5, "Block not found in chain"); }

    /* ---- which outputs are ours -- the SAME question the rescan asks ---- */
    const wscan_key* keys; int nk = wop_keyset_cached(w, &keys);
    if (nk <= 0){ rj_free(dec); return wop_err(ec, em, RPC_NO_WALLET_CODE, RPC_NO_WALLET_MSG); }
    /* a coinbase is stated by the decoded transaction itself: its single
     * input carries `coinbase` instead of a txid/vout, which is what
     * tx_to_json emits for the null outpoint */
    int is_cb = 0;
    { rj_val* vin = rj_obj_get(dec, "vin");
      if (vin && vin->typ == RJ_ARR && vin->nitems == 1 &&
          rj_obj_get(vin->items[0], "coinbase")) is_cb = 1; }

    wscan_rec* recs; long nrec = wop_records(&recs);
    if (nrec < 0) nrec = 0;
    long tip = g_wop_tipscanned;
    unsigned char tip_hash[32];
    int have_tip_hash = g_wop_have_tiphash;
    if (have_tip_hash) memcpy(tip_hash, g_wop_tiphash, 32);
    else memset(tip_hash, 0, 32);

    size_t vout_cap = 0;
    { rj_val* vo = rj_obj_get(dec, "vout");
      if (vo && vo->typ == RJ_ARR) vout_cap = vo->nitems; }
    size_t out_cap = (size_t)nrec + vout_cap + 16;
    wscan_rec* out = (wscan_rec*)malloc(out_cap * sizeof *out);
    if (!out){ rj_free(dec); return wop_err(ec, em, -7, "out of memory"); }
    long n_out = 0;
    for (long i = 0; i < nrec; i++) out[n_out++] = recs[i];

    int added = 0;
    { rj_val* vout = rj_obj_get(dec, "vout");
      for (size_t v = 0; vout && vout->typ == RJ_ARR && v < vout->nitems; v++){
          rj_val* o = vout->items[v];
          rj_val* amt = rj_obj_get(o, "value");
          rj_val* spk = rj_obj_get(o, "scriptPubKey");
          rj_val* shx = spk ? rj_obj_get(spk, "hex") : NULL;
          rj_val* nv  = rj_obj_get(o, "n");
          if (!amt || !amt->str || !shx || !shx->str) continue;
          unsigned vidx = nv && nv->str ? (unsigned)atol(nv->str) : (unsigned)v;
          long long sat = rpc_amount_to_sat(amt->str);
          if (sat < 0) continue;
          size_t sl2 = strlen(shx->str);
          if ((sl2 & 1) || sl2/2 > 128) continue;
          unsigned char spkb[128];
          int bad = 0;
          for (size_t k = 0; k < sl2/2; k++){
              int a = wop_hex1(shx->str[k*2]), b = wop_hex1(shx->str[k*2+1]);
              if (a < 0 || b < 0){ bad = 1; break; }
              spkb[k] = (unsigned char)((a<<4)|b);
          }
          if (bad) continue;
          const unsigned char* h160 = NULL;
          if (!wscan_spk_h160(spkb, (unsigned long)(sl2/2), &h160)) continue;
          for (int k = 0; k < nk; k++){
              if (memcmp(keys[k].h160, h160, 20)) continue;
              /* idempotent: an outpoint already recorded is left alone, so a
               * repeated import is a no-op rather than a double credit */
              int dup = 0;
              for (long q = 0; q < n_out; q++)
                  if (out[q].kind == 0 && out[q].vout == vidx &&
                      !memcmp(out[q].txid, txid, 32)){ dup = 1; break; }
              if (dup) break;
              if ((size_t)n_out >= out_cap) break;
              wscan_rec* r = &out[n_out++];
              memset(r, 0, sizeof *r);
              r->height = (unsigned)height;
              memcpy(r->txid, txid, 32);
              r->vout = vidx;
              r->value = (unsigned long long)sat;
              r->kind = 0;                       /* receive */
              r->keyidx = keys[k].keyidx;
              r->branch = keys[k].branch;
              r->is_coinbase = (unsigned char)is_cb;
              r->hdkey = keys[k].hdkey;
              added++;
              break;
          }
      } }
    rj_free(dec);

    if (!added){
        free(out);
        return wop_err(ec, em, -5, "No addresses in wallet correspond to included transaction");
    }

    /* the imported block may sit past what the last rescan covered; the file
     * must not claim to have scanned further than it has, so the tip only
     * ever moves FORWARD to at most this block. Preserve tip_hash (or adopt
     * the proof header's block hash when advancing tip). */
    if (tip < height){
        tip = height;
        memcpy(tip_hash, bh, 32);
        have_tip_hash = 1;
    }
    { char pb[512]; char werr[192]; werr[0] = 0;
      if (wscan_write_ex(wop_path(WOP_SCAN_REL, pb, sizeof pb), out, n_out, tip,
                         have_tip_hash ? tip_hash : NULL, werr, sizeof werr) != 0){
          free(out);
          static char msg[256];
          snprintf(msg, sizeof msg, "could not write the wallet record file: %s", werr);
          return wop_err(ec, em, -4, msg); } }
    free(out);
    wop_records_invalidate();
    *res = rj_null();
    return 1;
}

static int cmd_removeprunedfunds(const rj_val* params, const rpc_wallet* w,
                                 long* ec, const char** em, rj_val** res){
    (void)w;
    unsigned char txw[32]; char txd[65];
    if (!wop_txid_from_arg(params, txw, txd, ec, em)) return 0;
    wscan_rec* recs; long nrec = wop_records(&recs);
    if (nrec < 0) nrec = 0;
    long tip = g_wop_tipscanned;
    unsigned char tip_hash[32];
    int have_tip_hash = g_wop_have_tiphash;
    if (have_tip_hash) memcpy(tip_hash, g_wop_tiphash, 32);
    wscan_rec* out = (wscan_rec*)malloc((size_t)(nrec > 0 ? nrec : 1) * sizeof *out);
    if (!out) return wop_err(ec, em, -7, "out of memory");
    long n_out = 0; int removed = 0;
    for (long i = 0; i < nrec; i++){
        if (!memcmp(recs[i].txid, txw, 32)){ removed++; continue; }
        out[n_out++] = recs[i];
    }
    if (!removed){
        free(out);
        static char msg[128];
        snprintf(msg, sizeof msg, "Transaction %s does not belong to this wallet", txd);
        return wop_err(ec, em, -4, msg);          /* Core's wording and code */
    }
    { char pb[512]; char werr[192]; werr[0] = 0;
      if (wscan_write_ex(wop_path(WOP_SCAN_REL, pb, sizeof pb), out, n_out,
                         tip, have_tip_hash ? tip_hash : NULL, werr, sizeof werr) != 0){
          free(out);
          static char msg[256];
          snprintf(msg, sizeof msg, "could not write the wallet record file: %s", werr);
          return wop_err(ec, em, -4, msg); } }
    free(out);
    wop_records_invalidate();
    *res = rj_null();
    return 1;
}

static int cmd_bumpfee_common(const rj_val* params, const rpc_wallet* w,
                              long* ec, const char** em, rj_val** res, int want_psbt){
    if (rpc_wops_watchonly() && !want_psbt)
        return wop_err(ec, em, -4, "bumpfee is not available with wallets that "
                       "have private keys disabled. Use psbtbumpfee instead.");
    if (!wop_txid_typecheck(params, want_psbt ? "psbtbumpfee" : "bumpfee", ec, em)) return 0;
    if (wop_need_wallet(w, ec, em)) return 0;
    if (wop_need_scan(ec, em)) return 0;

    unsigned char txw[32]; char txd[65];
    if (!wop_txid_from_arg(params, txw, txd, ec, em)) return 0;

    /* ---- options ---- */
    long long opt_fee_rate_kvb = -1;   /* sat/kvB, -1 = not given */
    int conf_target = 0, replaceable = 1;
    if (params && params->nitems >= 2 && params->items[1]->typ == RJ_OBJ){
        const rj_val* o = params->items[1];
        const rj_val *v_ct = rj_obj_get((rj_val*)o, "conf_target");
        const rj_val *v_cT = rj_obj_get((rj_val*)o, "confTarget");
        const rj_val *v_fr = rj_obj_get((rj_val*)o, "fee_rate");
        if (v_ct && v_cT)
            return wop_err(ec, em, -8, "confTarget and conf_target options should "
                "not both be set. Use conf_target (confTarget is deprecated).");
        if (!v_ct) v_ct = v_cT;
        if (v_ct && v_fr)
            return wop_err(ec, em, -8, "Cannot specify both conf_target and fee_rate. "
                "Please provide either a confirmation target in blocks for automatic "
                "fee estimation, or an explicit fee rate.");
        if (v_ct){ if (v_ct->typ != RJ_NUM) return wop_err(ec, em, -8, "conf_target must be a number");
                   conf_target = (int)atol(v_ct->str); }
        if (v_fr){ if (v_fr->typ != RJ_NUM) return wop_err(ec, em, -3, "Invalid amount");
                   double fr = atof(v_fr->str);
                   if (fr <= 0) return wop_err(ec, em, -3, "Invalid amount");
                   opt_fee_rate_kvb = (long long)(fr * 1000.0 + 0.5); }
        { const rj_val* v = rj_obj_get((rj_val*)o, "replaceable");
          if (v && v->typ == RJ_BOOL && v->str) replaceable = (v->str[0] == '1'); }
        if (rj_obj_get((rj_val*)o, "outputs") || rj_obj_get((rj_val*)o, "original_change_index"))
            /* DIVERGENCE: Core rebuilds with caller-supplied outputs; this
             * wallet keeps the original outputs (change adjusted) only. */
            return wop_err(ec, em, -8, "the 'outputs' and 'original_change_index' "
                "options are not supported by this node; the bump keeps the "
                "original outputs with the fee drawn from change");
    }

    /* ---- the original: must be in the mempool (see header comment) ---- */
    static unsigned char raw[400000];
    long rlen = rpc_node_mempool_rawtx(txw, raw, sizeof raw);
    const wscan_key* keys; int nk = wop_keyset_cached(w, &keys);
    wscan_rec* recs; long nrec = wop_records(&recs);
    if (rlen < 0){
        /* mined? the scan saw this txid fund the wallet (its change output) */
        for (long i = 0; i < nrec; i++)
            if (recs[i].kind == 0 && !memcmp(recs[i].txid, txw, 32))
                return wop_err(ec, em, -4, "Transaction has been mined, or is "
                               "conflicted with a mined transaction");
        return wop_err(ec, em, -5, "Invalid or non-wallet transaction id");
    }

    /* ---- entry facts: old fee, vsize, descendants ---- */
    long long old_fee = -1, vsize = -1; int desc_count = 1;
    { rj_val* p = rj_arr(); rj_arr_push(p, rj_str(txd)); rj_val* r;
      if (!bf_call("getmempoolentry", p, w, &r, ec, em)) return 0;
      rj_val* vs = rj_obj_get(r, "vsize");
      rj_val* dc = rj_obj_get(r, "descendantcount");
      rj_val* fees = rj_obj_get(r, "fees");
      rj_val* base = fees ? rj_obj_get(fees, "base") : NULL;
      if (vs) vsize = atoll(vs->str);
      if (dc) desc_count = (int)atol(dc->str);
      if (base) old_fee = rpc_amount_to_sat(base->str);
      rj_free(r); }
    if (vsize <= 0 || old_fee < 0)
        return wop_err(ec, em, -4, "cannot read the original transaction's fee "
                       "from the mempool entry");
    if (desc_count > 1)
        return wop_err(ec, em, -8, "Transaction has descendants in the mempool");

    /* ---- decode the original ---- */
    static char rawhex[800001];
    wf_hex(rawhex, raw, rlen);
    rj_val* dec = NULL;
    { rj_val* p = rj_arr(); rj_arr_push(p, rj_str(rawhex));
      if (!bf_call("decoderawtransaction", p, w, &dec, ec, em)) return 0; }
    rj_val* vin = rj_obj_get(dec, "vin");
    rj_val* vout = rj_obj_get(dec, "vout");
    if (!vin || vin->typ != RJ_ARR || !vout || vout->typ != RJ_ARR || vin->nitems == 0){
        rj_free(dec); return wop_err(ec, em, -4, "cannot decode the original transaction"); }

    /* ---- inputs: every one must be a wallet-owned outpoint (require_mine;
     * for the scan-record ownership rule see the header comment) ---- */
    enum { BF_MAX_IN = 64, BF_MAX_OUT = 64 };
    if (vin->nitems > BF_MAX_IN || vout->nitems > BF_MAX_OUT){
        rj_free(dec); return wop_err(ec, em, -4, "transaction too large to bump"); }
    unsigned int orig_locktime = 0;
    { rj_val* lt = rj_obj_get(dec, "locktime");
      if (lt && lt->typ == RJ_NUM && lt->str)
          orig_locktime = (unsigned int)strtoul(lt->str, NULL, 10); }
    unsigned char in_txid[BF_MAX_IN][32]; unsigned int in_vout[BF_MAX_IN];
    unsigned long long in_val[BF_MAX_IN]; unsigned char in_h160[BF_MAX_IN][20];
    unsigned char in_spk[BF_MAX_IN][64]; unsigned long in_spklen[BF_MAX_IN];
    unsigned char in_redeem[BF_MAX_IN][40]; unsigned long in_redeemlen[BF_MAX_IN];
    int nin = (int)vin->nitems, owned = 0;
    for (int i = 0; i < nin; i++){
        rj_val* e = vin->items[i];
        rj_val* t = rj_obj_get(e, "txid"); rj_val* n = rj_obj_get(e, "vout");
        if (!t || !n){ rj_free(dec); return wop_err(ec, em, -4, "cannot decode the original transaction"); }
        for (int k = 0; k < 32; k++){
            unsigned b; sscanf(t->str + 2*k, "%2x", &b);
            in_txid[i][31-k] = (unsigned char)b;         /* display -> wire */
        }
        in_vout[i] = (unsigned int)atol(n->str);
        in_spklen[i] = 0; in_redeemlen[i] = 0;
        int found = 0;
        for (long j = 0; j < nrec; j++)
            if (recs[j].kind == 0 && recs[j].vout == in_vout[i] &&
                !memcmp(recs[j].txid, in_txid[i], 32)){
                in_val[i] = recs[j].value;
                if (!wop_rec_h160(keys, nk, &recs[j], in_h160[i])) break;
                wop_coin_scripts(w->seed, &recs[j], in_h160[i],
                                 in_spk[i], &in_spklen[i],
                                 in_redeem[i], &in_redeemlen[i]);
                if (in_spklen[i] == 0) break;
                found = 1; break;
            }
        if (found) owned++;
    }
    if (owned != nin){
        rj_free(dec);
        /* zero wallet inputs: not our transaction at all (Core: mapWallet
         * miss, -5); some-but-not-all: Core's require_mine refusal (-4) */
        return wop_err(ec, em, owned ? -4 : -5, owned
            ? "Transaction contains inputs that don't belong to this wallet"
            : "Invalid or non-wallet transaction id");
    }

    /* ---- outputs + change detection (all output types on chain 1) ---- */
    wf_out outs[BF_MAX_OUT]; int nout = (int)vout->nitems, change_idx = -1;
    for (int i = 0; i < nout; i++){
        rj_val* e = vout->items[i];
        rj_val* v = rj_obj_get(e, "value");
        rj_val* spk = rj_obj_get(e, "scriptPubKey");
        rj_val* hx = spk ? rj_obj_get(spk, "hex") : NULL;
        if (!v || !hx){ rj_free(dec); return wop_err(ec, em, -4, "cannot decode the original transaction"); }
        long long sat = rpc_amount_to_sat(v->str);
        size_t hl = strlen(hx->str);
        if (sat < 0 || hl/2 > sizeof outs[i].spk){ rj_free(dec); return wop_err(ec, em, -4, "cannot decode the original transaction"); }
        outs[i].value = (unsigned long long)sat;
        outs[i].spklen = hl/2;
        for (size_t k = 0; k < hl/2; k++){ unsigned b; sscanf(hx->str + 2*k, "%2x", &b); outs[i].spk[k] = (unsigned char)b; }
        int out_t = -1; const unsigned char* h20 = NULL;
        if (outs[i].spklen == 22 && outs[i].spk[0] == 0x00 && outs[i].spk[1] == 0x14){ out_t = WOT_BECH32; h20 = outs[i].spk + 2; }
        else if (outs[i].spklen == 25 && outs[i].spk[0] == 0x76 && outs[i].spk[1] == 0xa9 && outs[i].spk[2] == 0x14 && outs[i].spk[23] == 0x88 && outs[i].spk[24] == 0xac){ out_t = WOT_LEGACY; h20 = outs[i].spk + 3; }
        else if (outs[i].spklen == 23 && outs[i].spk[0] == 0xa9 && outs[i].spk[1] == 0x14 && outs[i].spk[22] == 0x87){ out_t = WOT_P2SH_SEGWIT; h20 = outs[i].spk + 2; }
        else if (outs[i].spklen == 34 && outs[i].spk[0] == 0x51 && outs[i].spk[1] == 0x20){ out_t = WOT_BECH32M; h20 = outs[i].spk + 2; }
        if (out_t >= 0 && h20){
            int pos = wop_bsearch_h160(keys, nk, h20);
            for (int j = pos; j < nk && !memcmp(keys[j].h160, h20, 20); j++){
                if (WOT_CHAIN(keys[j].branch) == 1 && (keys[j].hdkey != 0 || WOT_TYPE(keys[j].branch) == out_t)){
                    change_idx = i; break;
                }
            }
        }
    }
    rj_free(dec);

    /* ---- fee targets (Core EstimateFeeRate / CheckFeeRate) ---- */
    long long mempool_min_kvb = 1000, incr_kvb = 1000;
    { rj_val* p = rj_arr(); rj_val* r;
      if (bf_call("getmempoolinfo", p, w, &r, ec, em)){
          rj_val* mm = rj_obj_get(r, "mempoolminfee");
          rj_val* ir = rj_obj_get(r, "incrementalrelayfee");
          if (mm) mempool_min_kvb = rpc_amount_to_sat(mm->str);
          if (ir) incr_kvb = rpc_amount_to_sat(ir->str);
          rj_free(r);
      } else { *ec = 0; *em = NULL; } }
    long long rate_kvb;
    if (opt_fee_rate_kvb > 0) rate_kvb = opt_fee_rate_kvb;
    else {
        /* TRUNCATING, like Core's CFeeRate(old_fee, txSize) whose GetFeePerK
         * evaluates the rational DOWN. Core's comment says why the +1 below
         * exists: "calculated from the tx fee/vsize, so it may have been
         * rounded down. Add 1 satoshi to the result." Rounding up here AND
         * adding 1 would double-compensate and overpay by 1 sat/kvB on every
         * bump whose fee*1000 is not a multiple of its vsize. */
        long long orig_kvb = old_fee * 1000 / vsize;
        long long wallet_incr = incr_kvb > (long long)BF_WALLET_INCREMENTAL_KVB
                              ? incr_kvb : (long long)BF_WALLET_INCREMENTAL_KVB;
        rate_kvb = orig_kvb + 1 + wallet_incr;
        long long est = (long long)wf_feerate_sat_kvb(conf_target > 0 ? conf_target : 6);
        if (est > rate_kvb) rate_kvb = est;
    }
    if (rate_kvb < mempool_min_kvb){
        static char m[192]; char a[24], b[24];
        bf_fmt_money(rate_kvb, a, sizeof a); bf_fmt_money(mempool_min_kvb, b, sizeof b);
        snprintf(m, sizeof m, "New fee rate (%s) is lower than the minimum fee rate "
                 "(%s) to get into the mempool -- ", a, b);
        return wop_err(ec, em, -4, m);
    }
    long long new_fee = (rate_kvb * vsize + 999) / 1000;
    long long incr_fee = (incr_kvb * vsize + 999) / 1000;
    if (new_fee < old_fee + incr_fee){
        static char m[224]; char a[24], b[24], c[24], d[24];
        bf_fmt_money(new_fee, a, sizeof a); bf_fmt_money(old_fee + incr_fee, b, sizeof b);
        bf_fmt_money(old_fee, c, sizeof c); bf_fmt_money(incr_fee, d, sizeof d);
        snprintf(m, sizeof m, "Insufficient total fee %s, must be at least %s "
                 "(oldFee %s + incrementalFee %s)", a, b, c, d);
        return wop_err(ec, em, -8, m);
    }
    { long long required = (WF_MIN_RELAY_SAT_KVB * (long long)vsize + 999) / 1000;
      if (new_fee < required){
          static char m[160]; char a[24];
          bf_fmt_money(required, a, sizeof a);
          snprintf(m, sizeof m, "Insufficient total fee (cannot be less than "
                   "required fee %s)", a);
          return wop_err(ec, em, -8, m);
      } }
    if (new_fee > (long long)wf_maxtxfee()){
        static char m[192]; char a[24], b[24];
        bf_fmt_money(new_fee, a, sizeof a); bf_fmt_money((long long)wf_maxtxfee(), b, sizeof b);
        snprintf(m, sizeof m, "Specified or calculated fee %s is too high (cannot "
                 "be higher than -maxtxfee %s)", a, b);
        return wop_err(ec, em, -4, m);
    }

    /* ---- take the increase from change (see header for the divergence) ---- */
    if (change_idx < 0)
        return wop_err(ec, em, -4, "the original transaction has no change output "
            "this wallet can draw the fee increase from (Core would add inputs; "
            "this node keeps the input set fixed)");
    long long delta = new_fee - old_fee;
    if (delta > (long long)outs[change_idx].value)
        return wop_err(ec, em, -4, "Insufficient change output value to cover the fee increase");
    long long dust = (long long)wf_dust_threshold_spk(outs[change_idx].spk, outs[change_idx].spklen);
    long long ch = (long long)outs[change_idx].value - delta;
    int drop_change = 0;
    if (ch < dust){
        /* the whole change joins the fee, exactly Core's dust-change rule */
        drop_change = 1;
        new_fee = old_fee + (long long)outs[change_idx].value;
        if (new_fee > (long long)wf_maxtxfee()){
            static char m[192]; char a[24], b[24];
            bf_fmt_money(new_fee, a, sizeof a); bf_fmt_money((long long)wf_maxtxfee(), b, sizeof b);
            snprintf(m, sizeof m, "Specified or calculated fee %s is too high (cannot "
                     "be higher than -maxtxfee %s)", a, b);
            return wop_err(ec, em, -4, m);
        }
    } else outs[change_idx].value = (unsigned long long)ch;

    /* ---- rebuild (same inputs; sequence signals per `replaceable`; preserve locktime) ---- */
    static unsigned char nraw[400000];
    long p2 = 0;
    unsigned int seq = replaceable ? 0xfffffffdu : 0xfffffffeu;
    for (int i = 0; i < 4; i++) nraw[p2++] = (unsigned char)(2 >> (8*i));
    p2 += wf_vi(nraw + p2, (unsigned long long)nin);
    for (int i = 0; i < nin; i++){
        memcpy(nraw + p2, in_txid[i], 32); p2 += 32;
        for (int k = 0; k < 4; k++) nraw[p2++] = (unsigned char)(in_vout[i] >> (8*k));
        nraw[p2++] = 0x00;
        for (int k = 0; k < 4; k++) nraw[p2++] = (unsigned char)(seq >> (8*k));
    }
    p2 += wf_vi(nraw + p2, (unsigned long long)(nout - drop_change));
    for (int i = 0; i < nout; i++){
        if (drop_change && i == change_idx) continue;
        for (int k = 0; k < 8; k++) nraw[p2++] = (unsigned char)(outs[i].value >> (8*k));
        p2 += wf_vi(nraw + p2, outs[i].spklen);
        memcpy(nraw + p2, outs[i].spk, outs[i].spklen); p2 += (long)outs[i].spklen;
    }
    for (int k = 0; k < 4; k++) nraw[p2++] = (unsigned char)(orig_locktime >> (8*k));
    static char nhex[800001];
    wf_hex(nhex, nraw, p2);

    char oldfee_s[24], newfee_s[24];
    rpc_amounts(old_fee, oldfee_s, sizeof oldfee_s);
    rpc_amounts(new_fee, newfee_s, sizeof newfee_s);

    if (want_psbt){
        rj_val* p = rj_arr(); rj_arr_push(p, rj_str(nhex)); rj_val* r;
        if (!bf_call("converttopsbt", p, w, &r, ec, em)) return 0;
        rj_val* o = rj_obj();
        rj_obj_set(o, "psbt", rj_str(r->str ? r->str : ""));
        rj_free(r);
        rj_obj_set(o, "origfee", rj_numf("%s", oldfee_s));
        rj_obj_set(o, "fee", rj_numf("%s", newfee_s));
        rj_obj_set(o, "errors", rj_arr());
        *res = o;
        return 1;
    }

    /* ---- sign + broadcast (RBF admission enforces the replacement rules) ---- */
    rj_val* pv = rj_arr();
    for (int i = 0; i < nin; i++){
        rj_val* e = rj_obj();
        char tx[65];
        for (int k = 0; k < 32; k++){
            static const char* H = "0123456789abcdef";
            unsigned char b = in_txid[i][31-k];
            tx[k*2] = H[b>>4]; tx[k*2+1] = H[b&15];
        }
        tx[64] = 0;
        rj_obj_set(e, "txid", rj_str(tx));
        rj_obj_set(e, "vout", rj_numf("%u", in_vout[i]));
        { char spkh[160];
          wf_hex(spkh, in_spk[i], in_spklen[i]);
          rj_obj_set(e, "scriptPubKey", rj_str(spkh)); }
        if (in_redeemlen[i]){
            char rsh[96];
            wf_hex(rsh, in_redeem[i], in_redeemlen[i]);
            rj_obj_set(e, "redeemScript", rj_str(rsh));
        }
        { char am[32]; rpc_amounts((long long)in_val[i], am, sizeof am);
          rj_obj_set(e, "amount", rj_numf("%s", am)); }
        rj_arr_push(pv, e);
    }
    char* sgn;
    if (!wf_sign(w, nhex, pv, &sgn, ec, em)) return 0;
    char* newtxid;
    if (!wf_send(w, sgn, &newtxid, ec, em)){ free(sgn); return 0; }
    free(sgn);

    /* replaced-by linkage sidecar (gettransaction reports both directions) */
    { char pb[512]; FILE* f = fopen(wop_path("bumped.dat", pb, sizeof pb), "a");
      if (f){ fprintf(f, "%s %s\n", txd, newtxid); fclose(f); } }

    /* ...and BOTH transactions into the wallet's send journal, which is what
     * makes that sidecar reachable at all. gettransaction answers from the
     * journal, and until now nothing in the DAEMON ever wrote it -- only the
     * wallet_cli tool did -- so a bump performed over RPC produced a linkage
     * that no RPC could then read back. Writing only the replacement would
     * leave replaced_by_txid, the direction a caller actually asks for,
     * still unreachable on the original.
     *
     * The amount is the non-change total and the destination the first
     * non-change output, matching what the CLI records for a send. A bump
     * keeps the original outputs and takes the fee from change, so these are
     * the same on both rows -- only the fee differs, which is the point. */
    { long long sent = 0; unsigned char dest[20]; int have_dest = 0;
      for (int i = 0; i < nout; i++){
          if (i == change_idx) continue;
          sent += (long long)outs[i].value;
          if (!have_dest && outs[i].spklen >= 22 &&
              outs[i].spk[0] == 0x00 && outs[i].spk[1] == 0x14){
              memcpy(dest, outs[i].spk + 2, 20); have_dest = 1;      /* P2WPKH */
          } else if (!have_dest && outs[i].spklen == 25 && outs[i].spk[0] == 0x76){
              memcpy(dest, outs[i].spk + 3, 20); have_dest = 1;      /* P2PKH  */
          }
      }
      if (!have_dest) memset(dest, 0, 20);
      unsigned char nid[32];
      if (wop_hex32_le(newtxid, nid)){   /* display -> internal, the order the journal stores */
          extern int txlog_append_sent(const char*, const unsigned char[32],
                                       long long, long long, const unsigned char[20],
                                       unsigned long, long);
          /* The journal sits beside the WALLET, so it has to be resolved the
           * way every other wallet file is. Passing NULL takes the library's
           * "data/bmcwallet.dat" default, which is the CLI's layout, not the
           * daemon's -- on a per-chain datadir there is no data/ directory
           * and the write silently goes nowhere. */
          char wb[512]; const char* wpath = wop_path("bmcwallet.dat", wb, sizeof wb);
          txlog_append_sent(wpath, txw, sent, old_fee, dest, (unsigned long)nin, rlen);
          txlog_append_sent(wpath, nid, sent, new_fee, dest, (unsigned long)nin, p2);
      } }

    rj_val* o = rj_obj();
    rj_obj_set(o, "txid", rj_str(newtxid));
    free(newtxid);
    rj_obj_set(o, "origfee", rj_numf("%s", oldfee_s));
    rj_obj_set(o, "fee", rj_numf("%s", newfee_s));
    rj_obj_set(o, "errors", rj_arr());
    *res = o;
    return 1;
}

/* replaced_by/replaces lookup for gettransaction (rpc_commands.c). Fills
 * either direction from the bumped.dat sidecar; empty string = no link. */
int rpc_wops_bump_link(const char* txid_disp, char* replaced_by, size_t rb_cap,
                       char* replaces, size_t rp_cap){
    replaced_by[0] = 0; replaces[0] = 0;
    char pb[512]; FILE* f = fopen(wop_path("bumped.dat", pb, sizeof pb), "r");
    if (!f) return 0;
    char oldid[80], newid[80]; int hit = 0;
    while (fscanf(f, "%79s %79s", oldid, newid) == 2){
        if (!strcmp(oldid, txid_disp)){ snprintf(replaced_by, rb_cap, "%s", newid); hit = 1; }
        if (!strcmp(newid, txid_disp)){ snprintf(replaces, rp_cap, "%s", oldid); hit = 1; }
    }
    fclose(f);
    return hit;
}

#define WOP_NO_FUNDING \
    "this node cannot construct a spend: its wallet hands out P2WPKH " \
    "addresses but wallet_core's send path is legacy-P2PKH end to end " \
    "(legacy scriptSigs, no witness), so it cannot spend the wallet's own " \
    "outputs. There is also no coin selection, change policy or fee " \
    "estimation. Signing an EXISTING transaction does work: use " \
    "createrawtransaction then signrawtransactionwithwallet, which signs " \
    "the inputs the wallet holds keys for and reports the rest in errors[]"


/* ==== dispatch =========================================================== */

static const char* const WOP_METHODS[] = {
    "setlabel", "listlabels", "getaddressesbylabel", "exportlabels", "importlabels",
    "listwallets", "listwalletdir",
    "listlockunspent", "lockunspent",
    "signmessage", "backupwallet", "keypoolrefill", "abortrescan",
    "listdescriptors", "gethdkeys",
    "walletlock", "walletpassphrase", "walletpassphrasechange",
    "encryptwallet", "createwallet", "loadwallet", "unloadwallet",
    "restorewallet", "migratewallet", "setwalletflag",
    "importdescriptors", "createwalletdescriptor", "addhdkey",
    "importprunedfunds", "removeprunedfunds", "exportwatchonlywallet",
    "walletdisplayaddress", "rescanblockchain",
    "getreceivedbyaddress", "getreceivedbylabel",
    "listreceivedbyaddress", "listreceivedbylabel",
    "listaddressgroupings", "listsinceblock", "abandontransaction",
    "sendtoaddress", "sendmany", "send", "sendall", "fundrawtransaction",
    "walletcreatefundedpsbt", "walletprocesspsbt", "bumpfee", "psbtbumpfee",
    NULL
};


const char* rpc_wops_method_at(int i){
    int n = 0;
    while (WOP_METHODS[n]) n++;
    return (i >= 0 && i < n) ? WOP_METHODS[i] : NULL;
}
int rpc_wops_known_method(const char* m){
    for (int i = 0; WOP_METHODS[i]; i++) if (!strcmp(m, WOP_METHODS[i])) return 1;
    return 0;
}

int rpc_wops_dispatch(const char* m, const rj_val* params, const rpc_wallet* w,
                      rj_val** res, long* ec, const char** em){
    if (!rpc_wops_known_method(m)) return -1;

    if (!strcmp(m, "setlabel"))            return cmd_setlabel(params, ec, em, res);
    if (!strcmp(m, "listlabels"))          return cmd_listlabels(params, res);
    if (!strcmp(m, "exportlabels"))        return cmd_exportlabels(params, ec, em, res);
    if (!strcmp(m, "importlabels"))        return cmd_importlabels(params, ec, em, res);
    if (!strcmp(m, "getaddressesbylabel")) return cmd_getaddressesbylabel(params, ec, em, res);
    if (!strcmp(m, "listwallets"))         return cmd_listwallets(res);
    if (!strcmp(m, "listwalletdir"))       return cmd_listwalletdir(res);
    if (!strcmp(m, "listlockunspent"))     return cmd_listlockunspent(res);
    if (!strcmp(m, "lockunspent"))         return cmd_lockunspent(params, ec, em, res);
    if (!strcmp(m, "signmessage"))         return cmd_signmessage(params, w, ec, em, res);
    if (!strcmp(m, "backupwallet"))        return cmd_backupwallet(params, ec, em, res);
    if (!strcmp(m, "keypoolrefill"))       return cmd_keypoolrefill(res);
    if (!strcmp(m, "abortrescan"))         return cmd_abortrescan(res);
    if (!strcmp(m, "listdescriptors"))     return cmd_listdescriptors(params, w, ec, em, res);
    if (!strcmp(m, "gethdkeys"))           return cmd_gethdkeys(params, w, res);

    if (!strcmp(m, "walletlock"))              return cmd_walletlock(ec, em);
    if (!strcmp(m, "walletpassphrase"))        return cmd_walletpassphrase(params, ec, em);
    if (!strcmp(m, "walletpassphrasechange"))  return cmd_walletpassphrasechange(params, ec, em);
    if (!strcmp(m, "encryptwallet"))           return cmd_encryptwallet(params, w, ec, em, res);
    if (!strcmp(m, "createwallet"))    return cmd_createwallet(params, ec, em, res);
    if (!strcmp(m, "loadwallet"))      return cmd_loadwallet(params, ec, em, res);
    if (!strcmp(m, "unloadwallet"))    return cmd_unloadwallet(params, ec, em, res);
    if (!strcmp(m, "restorewallet"))   return cmd_restorewallet(params, ec, em, res);
    if (!strcmp(m, "migratewallet"))    return cmd_migratewallet(params, ec, em);
    if (!strcmp(m, "setwalletflag"))   return cmd_setwalletflag(params, ec, em, res);
    if (!strcmp(m, "importdescriptors")) return cmd_importdescriptors(params, w, ec, em, res);
    if (!strcmp(m, "exportwatchonlywallet"))
        return cmd_exportwatchonlywallet(params, w, ec, em, res);
    if (!strcmp(m, "createwalletdescriptor"))
        return cmd_createwalletdescriptor(params, w, ec, em, res);
    if (!strcmp(m, "importprunedfunds"))
        return cmd_importprunedfunds(params, w, ec, em, res);
    if (!strcmp(m, "removeprunedfunds"))
        return cmd_removeprunedfunds(params, w, ec, em, res);
    if (!strcmp(m, "addhdkey")) return cmd_addhdkey(params, w, ec, em, res);
    if (!strcmp(m, "walletdisplayaddress")){
        /* Core: walletdisplayaddress "address". Build a concrete key-origin
         * descriptor (wpkh([mfp/84h/0h/0h]xpub.../0/i)#csum, etc.) so HWI
         * hardware wallets can verify derivation on-device instead of receiving
         * an unverifiable addr(...) string. */
        extern int rpc_signer_display(const char*, const char*, rj_val**, long*, const char**);
        extern int rpc_signer_configured(void);
        const char* addr = wop_str_arg(params, 0);
        if (!addr) return wop_err(ec, em, -8, "walletdisplayaddress requires an address");
        if (!rpc_signer_configured())
            return wop_err(ec, em, -1, "Error: restart bitcoind with -signer=<cmd>");
        unsigned char spk[64]; unsigned long spklen = 0;
        if (!wf_addr_spk(addr, spk, &spklen))
            return wop_err(ec, em, -5, "Invalid address");
        int want_t = -1; const unsigned char* h20 = NULL;
        if (spklen == 22 && spk[0] == 0x00 && spk[1] == 0x14){ want_t = WOT_BECH32; h20 = spk + 2; }
        else if (spklen == 25 && spk[0] == 0x76 && spk[1] == 0xa9 && spk[2] == 0x14){ want_t = WOT_LEGACY; h20 = spk + 3; }
        else if (spklen == 23 && spk[0] == 0xa9 && spk[1] == 0x14){ want_t = WOT_P2SH_SEGWIT; h20 = spk + 2; }
        else if (spklen == 34 && spk[0] == 0x51 && spk[1] == 0x20){ want_t = WOT_BECH32M; h20 = spk + 2; }
        const wscan_key* keys = NULL;
        int nk = wop_keyset_cached(w, &keys);
        if (!keys || nk <= 0 || !h20)
            return wop_err(ec, em, -4, "Address does not belong to wallet");
        char desc[640]; desc[0] = 0;
        int pos = wop_bsearch_h160(keys, nk, h20);
        if (g_aw_watchonly && (!w || !w->seed)){
            for (int i = pos; i < nk && !memcmp(keys[i].h160, h20, 20); i++){
                int sdx = (int)keys[i].desc_idx;
                if (sdx < 0 || sdx >= g_wd_n) continue;
                char base[512]; snprintf(base, sizeof base, "%s", g_wd[sdx].desc);
                char* hash = strchr(base, '#'); if (hash) *hash = 0;
                char inner[576];
                char* star = strstr(base, "/*");
                if (star){
                    size_t pref = (size_t)(star - base);
                    snprintf(inner, sizeof inner, "%.*s/%u%s", (int)pref, base, keys[i].keyidx, star + 2);
                } else {
                    snprintf(inner, sizeof inner, "%s", base);
                }
                char cks[9];
                if (rpc_chain_desc_checksum(inner, cks)) snprintf(desc, sizeof desc, "%s#%s", inner, cks);
                else snprintf(desc, sizeof desc, "%s", inner);
                break;
            }
        } else if (w && w->seed){
            for (int i = pos; i < nk && !memcmp(keys[i].h160, h20, 20); i++){
                if (keys[i].hdkey != 0 || WOT_TYPE(keys[i].branch) != want_t) continue;
                char mfp[9], xpub[128];
                if (!wop_master_fp(w->seed, mfp) || !wop_account_xpub_t(w->seed, want_t, xpub)) continue;
                unsigned purpose = wop_type_purpose(want_t);
                unsigned coin = wop_coin_type();
                int ch = WOT_CHAIN(keys[i].branch);
                unsigned idx = keys[i].keyidx;
                char inner[320];
                if (want_t == WOT_LEGACY)
                    snprintf(inner, sizeof inner, "pkh([%s/%uh/%uh/0h]%s/%d/%u)", mfp, purpose, coin, xpub, ch, idx);
                else if (want_t == WOT_P2SH_SEGWIT)
                    snprintf(inner, sizeof inner, "sh(wpkh([%s/%uh/%uh/0h]%s/%d/%u))", mfp, purpose, coin, xpub, ch, idx);
                else if (want_t == WOT_BECH32M)
                    snprintf(inner, sizeof inner, "tr([%s/%uh/%uh/0h]%s/%d/%u)", mfp, purpose, coin, xpub, ch, idx);
                else
                    snprintf(inner, sizeof inner, "wpkh([%s/%uh/%uh/0h]%s/%d/%u)", mfp, purpose, coin, xpub, ch, idx);
                char cks[9];
                if (rpc_chain_desc_checksum(inner, cks)) snprintf(desc, sizeof desc, "%s#%s", inner, cks);
                else snprintf(desc, sizeof desc, "%s", inner);
                break;
            }
        }
        if (!desc[0])
            return wop_err(ec, em, -4, "Address does not belong to wallet");
        return rpc_signer_display(NULL, desc, res, ec, em);
    }

    /* Everything that needs a receive-side view of the chain. The wallet
     * journals only its own SENDS, so "how much did this address receive"
     * has no data behind it. Answering 0.00000000 would be a wrong answer
     * dressed as a real one -- the caller cannot tell it apart from an
     * address that genuinely received nothing. */
    if (!strcmp(m, "rescanblockchain"))     return cmd_rescanblockchain(params, w, ec, em, res);
    if (!strcmp(m, "getreceivedbyaddress")) return cmd_getreceivedbyaddress(params, w, ec, em, res);
    if (!strcmp(m, "getreceivedbylabel"))   return cmd_getreceivedbylabel(params, w, ec, em, res);
    if (!strcmp(m, "listreceivedbyaddress"))return cmd_listreceivedbyaddress(params, w, ec, em, res);
    if (!strcmp(m, "listreceivedbylabel"))  return cmd_listreceivedbylabel(params, w, ec, em, res);
    if (!strcmp(m, "listaddressgroupings")) return cmd_listaddressgroupings(w, ec, em, res);
    if (!strcmp(m, "listsinceblock"))       return cmd_listsinceblock(params, w, ec, em, res);
    if (!strcmp(m, "abandontransaction"))   return cmd_abandontransaction(params, w, ec, em, res);

    /* Watch-only wallets cannot sign locally (sendtoaddress/send/signmessage),
     * but CAN fund unsigned transactions/PSBTs (fundrawtransaction,
     * walletcreatefundedpsbt) and update/HWI-sign PSBTs (walletprocesspsbt). */
    if (g_aw_watchonly &&
        (!strcmp(m, "sendtoaddress") || !strcmp(m, "sendmany") || !strcmp(m, "send") ||
         !strcmp(m, "sendall") || !strcmp(m, "signmessage")))
        return wop_err(ec, em, -4, "Error: Private keys are disabled for this wallet");
    if (!strcmp(m, "sendtoaddress"))          return cmd_sendtoaddress(params, w, ec, em, res);
    if (!strcmp(m, "sendmany"))               return cmd_sendmany(params, w, ec, em, res);
    if (!strcmp(m, "send"))                   return cmd_send(params, w, ec, em, res);
    if (!strcmp(m, "sendall"))                return cmd_sendall(params, w, ec, em, res);
    if (!strcmp(m, "fundrawtransaction"))     return cmd_fundrawtransaction(params, w, ec, em, res);
    if (!strcmp(m, "walletcreatefundedpsbt")) return cmd_walletcreatefundedpsbt(params, w, ec, em, res);
    if (!strcmp(m, "walletprocesspsbt")){
        /* real since 2026-08-26: the Signer role by delegation to the
         * Core-validated signrawtransactionwithwallet path (rpc_commands.c) */
        extern int rpc_cmd_walletprocesspsbt(const rj_val*, const rpc_wallet*,
                                             long*, const char**, rj_val**);
        return rpc_cmd_walletprocesspsbt(params, w, ec, em, res);
    }
    if (!strcmp(m, "bumpfee"))     return cmd_bumpfee_common(params, w, ec, em, res, 0);
    if (!strcmp(m, "psbtbumpfee")) return cmd_bumpfee_common(params, w, ec, em, res, 1);

    return -1;   /* unreachable while WOP_METHODS and this ladder agree */
}


/* ==== output types (2026-09-01) ============================================
 * See rpc_wallet_ops.h. The active set is a line-per-type file in the wallet
 * directory (wallet.types); bech32 needs no line. */
#define WOP_TYPES_REL "wallet.types"
static int g_wot_mask = -1;
const char* rpc_wops_type_name(int t){ return t==WOT_LEGACY?"legacy" : t==WOT_P2SH_SEGWIT?"p2sh-segwit" : t==WOT_BECH32M?"bech32m" : "bech32"; }
int rpc_wops_type_from_name(const char* s){
    if (!s) return -1;
    if (!strcmp(s, "bech32")) return WOT_BECH32;
    if (!strcmp(s, "legacy")) return WOT_LEGACY;
    if (!strcmp(s, "p2sh-segwit")) return WOT_P2SH_SEGWIT;
    if (!strcmp(s, "bech32m")) return WOT_BECH32M;
    return -1;
}
int rpc_wops_active_types(void){
    if (g_wot_mask >= 0) return g_wot_mask;
    g_wot_mask = 1 << WOT_BECH32;
    char pb[512]; FILE* f = fopen(wop_path(WOP_TYPES_REL, pb, sizeof pb), "r");
    if (f){
        char line[64];
        while (fgets(line, sizeof line, f)){ line[strcspn(line, "\r\n")] = 0; int t = rpc_wops_type_from_name(line); if (t >= 0) g_wot_mask |= 1 << t; }
        fclose(f);
    }
    return g_wot_mask;
}
int rpc_wops_activate_type(int t){
    if (t < 0 || t > 3) return -1;
    int mask = rpc_wops_active_types();
    if (mask & (1 << t)) return 0;
    mask |= (1 << t);
    char body[128]; size_t o = 0;
    for (int k = 1; k < 4; k++)
        if (mask & (1 << k))
            o += (size_t)snprintf(body + o, sizeof body - o, "%s\n", rpc_wops_type_name(k));
    char pb[512];
    if (!wop_write_file_durable(wop_path(WOP_TYPES_REL, pb, sizeof pb), body, o)) return -1;
    g_wot_mask = mask;
    wop_keyset_invalidate();
    return 1;
}
void rpc_wops_set_active_types_for_test(int mask){ g_wot_mask = mask | 1; wop_keyset_invalidate(); }
/* Standard BIP44/49/84/86 derivation: m/<purpose>'/<coin>'/0'/<chain>/<i>
 * where coin = 0' on mainnet, 1' on testnet4/signet/regtest, chain = 0 receive / 1 change. */
void rpc_wops_type_path(int t, unsigned i, int chain, unsigned idx[5]){
    unsigned purpose = wop_type_purpose(t);
    unsigned coin = wop_coin_type();
    idx[0] = 0x80000000u | purpose;
    idx[1] = 0x80000000u | coin;
    idx[2] = 0x80000000u;
    idx[3] = (unsigned)(chain & 1);
    idx[4] = i;
}

/* Persisted per-(type, chain) next-address index (wallet.idx) so getnewaddress
 * and getrawchangeaddress never reuse index 0 across calls or restarts. */
#define WOP_IDX_REL "wallet.idx"

static void wop_idx_invalidate(void){
    memset(g_wop_next_idx, 0, sizeof g_wop_next_idx);
    g_wop_idx_loaded = 0;
}

static void wop_idx_load(void){
    if (g_wop_idx_loaded) return;
    memset(g_wop_next_idx, 0, sizeof g_wop_next_idx);
    char pb[512];
    FILE* f = fopen(wop_path(WOP_IDX_REL, pb, sizeof pb), "r");
    if (f){
        int t = 0, ch = 0; unsigned val = 0;
        while (fscanf(f, "%d %d %u", &t, &ch, &val) == 3)
            if (t >= 0 && t < 4 && ch >= 0 && ch < 2 && val < 0x7fffffffU)
                g_wop_next_idx[t][ch] = val;
        fclose(f);
    }
    g_wop_idx_loaded = 1;
}

static void wop_idx_save(void){
    char pb[512], body[512];
    size_t o = 0;
    for (int t = 0; t < 4; t++)
        for (int ch = 0; ch < 2; ch++)
            o += (size_t)snprintf(body + o, sizeof body - o, "%d %d %u\n", t, ch, g_wop_next_idx[t][ch]);
    (void)wop_write_file_durable(wop_path(WOP_IDX_REL, pb, sizeof pb), body, o);
}

/* Consolidate and scrub ALL per-wallet session caches on wallet switch, unload,
 * or walletlock so secrets, UTXO locks, active output types, flags, and scan
 * caches can never bleed across wallets or outlive a lock. */
static void wop_session_reset(void){
    secure_zero(g_hdk, sizeof g_hdk);
    g_hdk_n = 0;
    secure_zero(g_ks_seed, sizeof g_ks_seed);
    g_ks_valid = 0;
    memset(g_ks_win, 0, sizeof g_ks_win);
    rpc_wops_reset_locks();
    g_wot_mask = -1;
    g_wop_avoid_reuse = -1;
    wop_records_invalidate();
    wop_watch_keys_invalidate();
    wop_idx_invalidate();
}

unsigned rpc_wops_peek_addr_index(int t, int is_change){
    wop_idx_load();
    if (t < 0 || t >= 4) t = WOT_BECH32;
    int ch = is_change ? 1 : 0;
    unsigned cur = g_wop_next_idx[t][ch];
    /* Also stay ahead of any key index already observed in walletscan.dat */
    wscan_rec* recs = NULL; long n = wop_records(&recs);
    unsigned char want_br = WOT_BRANCH(t, ch);
    for (long i = 0; i < n; i++){
        if (recs[i].hdkey == 0 && recs[i].branch == want_br && recs[i].keyidx >= cur && recs[i].keyidx < 0x7ffffffeU)
            cur = recs[i].keyidx + 1;
    }
    return cur;
}

unsigned rpc_wops_next_addr_index(int t, int is_change){
    if (t < 0 || t >= 4) t = WOT_BECH32;
    int ch = is_change ? 1 : 0;
    unsigned idx = rpc_wops_peek_addr_index(t, ch);
    if (idx < 0x7ffffffeU){
        g_wop_next_idx[t][ch] = idx + 1;
        wop_idx_save();
        if (g_ks_valid && g_wop_next_idx[t][ch] + 20 >= g_ks_win[t][ch])
            wop_keyset_invalidate();
    }
    return idx;
}
int rpc_wops_type_spk(int t, const unsigned char pub[33], unsigned char spk[34], unsigned long* spklen, unsigned char h20[20]){
    unsigned char h[20]; hash160(h, pub, 33);
    switch (t){
    case WOT_LEGACY:
        spk[0]=0x76; spk[1]=0xa9; spk[2]=0x14; memcpy(spk+3, h, 20); spk[23]=0x88; spk[24]=0xac; *spklen = 25; memcpy(h20, h, 20); return 1;
    case WOT_P2SH_SEGWIT: {
        unsigned char rd[22] = {0x00, 0x14}; memcpy(rd+2, h, 20); unsigned char sh[20]; hash160(sh, rd, 22);
        spk[0]=0xa9; spk[1]=0x14; memcpy(spk+2, sh, 20); spk[22]=0x87; *spklen = 23; memcpy(h20, sh, 20); return 1; }
    case WOT_BECH32M: {
        extern void sha256_full(unsigned char out[32], const void* msg, unsigned long len);
        extern int  bip32_xonly_tweak_add(const unsigned char x[32], const unsigned char t[32], unsigned char out_x[32]);
        unsigned char th[32]; sha256_full(th, "TapTweak", 8);
        unsigned char tb[96]; memcpy(tb, th, 32); memcpy(tb+32, th, 32); memcpy(tb+64, pub+1, 32);
        unsigned char tw[32]; sha256_full(tw, tb, 96);
        unsigned char q[32]; if (!bip32_xonly_tweak_add(pub+1, tw, q)) return 0;
        spk[0]=0x51; spk[1]=0x20; memcpy(spk+2, q, 32); *spklen = 34; memcpy(h20, q, 20); return 1; }
    default:
        spk[0]=0x00; spk[1]=0x14; memcpy(spk+2, h, 20); *spklen = 22; memcpy(h20, h, 20); return 1;
    }
}
int rpc_wops_own_coin_spk(const void* wseed, const unsigned char txid_wire[32], unsigned int vout,
                          unsigned long long* value_out, unsigned char spk[34], unsigned long* spklen,
                          unsigned char redeem[22], unsigned long* redeemlen){
    rpc_wallet w; memset(&w, 0, sizeof w); w.seed = (const unsigned char*)wseed;
    const wscan_key* keys; int nk = wop_keyset_cached(&w, &keys);
    if (!keys) return 0;
    wscan_rec* recs; long n = wop_records(&recs);
    for (long i = 0; i < n; i++){
        if (recs[i].kind != 0) continue;
        if (recs[i].vout != vout || memcmp(recs[i].txid, txid_wire, 32)) continue;
        const wscan_key* k = wop_rec_key(keys, nk, &recs[i]);
        if (!k) return 0;
        *value_out = recs[i].value; *redeemlen = 0;
        int t = WOT_TYPE(k->branch);
        if (t == WOT_BECH32M || t == WOT_P2SH_SEGWIT){
            if (k->hdkey != 0) return 0;
            unsigned path[5]; rpc_wops_type_path(t, k->keyidx, WOT_CHAIN(k->branch), path);
            unsigned char kk[32], cc[32], pub[33], h20[20];
            int ok = (bip32_derive_path(kk, cc, w.seed, 64, path, 5) == 1);
            if (ok){
                scalar_to_pubkey(pub, kk);
                ok = rpc_wops_type_spk(t, pub, spk, spklen, h20);
            }
            secure_zero(kk, sizeof kk);
            secure_zero(cc, sizeof cc);
            if (!ok) return 0;
            if (t == WOT_P2SH_SEGWIT){ unsigned char kh[20]; hash160(kh, pub, 33); redeem[0]=0x00; redeem[1]=0x14; memcpy(redeem+2, kh, 20); *redeemlen = 22; }
        } else if (t == WOT_LEGACY){ spk[0]=0x76; spk[1]=0xa9; spk[2]=0x14; memcpy(spk+3, k->h160, 20); spk[23]=0x88; spk[24]=0xac; *spklen = 25; }
        else { spk[0]=0x00; spk[1]=0x14; memcpy(spk+2, k->h160, 20); *spklen = 22; }
        return 1;
    }
    return 0;
}

/* Binary search for the first key entry with h160 >= target. */
static int wop_bsearch_h160(const wscan_key* keys, int nk, const unsigned char h160[20]){
    int lo = 0, hi = nk;
    while (lo < hi){
        int mid = lo + (hi - lo) / 2;
        if (memcmp(keys[mid].h160, h160, 20) < 0) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

static int wop_derive_key_entry(const rpc_wallet* w, const wscan_key* k, unsigned char priv_out[32]){
    if (!w || !w->seed || !k) return 0;
    if (k->hdkey == 0){
        unsigned path[5];
        rpc_wops_type_path(WOT_TYPE(k->branch), k->keyidx, WOT_CHAIN(k->branch), path);
        unsigned char cc[32];
        int ok = (bip32_derive_path(priv_out, cc, w->seed, 64, path, 5) == 1);
        secure_zero(cc, sizeof cc);
        return ok;
    }
    wop_hdkeys_load();
    return wop_hdk_derive((int)k->hdkey, k->keyidx, WOT_CHAIN(k->branch), priv_out);
}

int rpc_wops_derive_priv_for_outpoint(const rpc_wallet* w, const unsigned char txid_wire[32],
                                      unsigned int vout, unsigned char priv_out[32]){
    if (!w || !w->seed || !txid_wire || !priv_out) return 0;
    wscan_rec* recs = NULL; long n = wop_records(&recs);
    for (long i = 0; i < n; i++){
        if (recs[i].kind != 0) continue;
        if (recs[i].vout != vout || memcmp(recs[i].txid, txid_wire, 32) != 0) continue;
        wscan_key tmp; memset(&tmp, 0, sizeof tmp);
        tmp.keyidx = recs[i].keyidx;
        tmp.branch = recs[i].branch;
        tmp.hdkey  = recs[i].hdkey;
        return wop_derive_key_entry(w, &tmp, priv_out);
    }
    return 0;
}

int rpc_wops_derive_priv_for_spk(const rpc_wallet* w, const unsigned char* spk,
                                 unsigned long spklen, unsigned char priv_out[32]){
    if (!w || !w->seed || !spk || !priv_out) return 0;
    int want_type = -1;
    const unsigned char* h20 = NULL;
    if (spklen == 22 && spk[0] == 0x00 && spk[1] == 0x14){ want_type = WOT_BECH32; h20 = spk + 2; }
    else if (spklen == 25 && spk[0] == 0x76 && spk[1] == 0xa9 && spk[2] == 0x14 && spk[23] == 0x88 && spk[24] == 0xac){ want_type = WOT_LEGACY; h20 = spk + 3; }
    else if (spklen == 23 && spk[0] == 0xa9 && spk[1] == 0x14 && spk[22] == 0x87){ want_type = WOT_P2SH_SEGWIT; h20 = spk + 2; }
    else if (spklen == 34 && spk[0] == 0x51 && spk[1] == 0x20){ want_type = WOT_BECH32M; h20 = spk + 2; }
    else return 0;
    const wscan_key* keys = NULL;
    int nk = wop_keyset_cached(w, &keys);
    if (!keys || nk <= 0) return 0;
    int pos = wop_bsearch_h160(keys, nk, h20);
    for (int i = pos; i < nk && !memcmp(keys[i].h160, h20, 20); i++){
        int kt = WOT_TYPE(keys[i].branch);
        /* Match exact script type (imported hdkeys store raw hash160 and can sign P2PKH/P2WPKH). */
        if (keys[i].hdkey == 0 && kt != want_type){
            /* Also allow matching a P2WPKH key for a P2PKH scriptPubKey or vice versa if hash160 collides. */
            if (!((want_type == WOT_BECH32 || want_type == WOT_LEGACY) && (kt == WOT_BECH32 || kt == WOT_LEGACY)))
                continue;
        }
        unsigned char cand[32], pub[33], chk_spk[34], chk_h20[20]; unsigned long chk_len = 0;
        if (!wop_derive_key_entry(w, &keys[i], cand)) continue;
        scalar_to_pubkey(pub, cand);
        int matched = 0;
        if (rpc_wops_type_spk(want_type, pub, chk_spk, &chk_len, chk_h20) &&
            chk_len == spklen && !memcmp(chk_spk, spk, spklen))
            matched = 1;
        if (matched){
            memcpy(priv_out, cand, 32);
            secure_zero(cand, sizeof cand);
            return 1;
        }
        secure_zero(cand, sizeof cand);
    }
    return 0;
}

int rpc_wops_derive_priv_for_pubkey(const rpc_wallet* w, const unsigned char pub33[33],
                                    unsigned char priv_out[32]){
    if (!w || !w->seed || !pub33 || !priv_out) return 0;
    const wscan_key* keys = NULL;
    int nk = wop_keyset_cached(w, &keys);
    if (!keys || nk <= 0) return 0;
    /* Probe all 3 possible h160 index forms: raw hash160(pub), sh(wpkh), and taproot Q[0..19]. */
    unsigned char probes[3][20];
    int nprobes = 0;
    hash160(probes[nprobes++], pub33, 33);
    { unsigned char rd[22] = {0x00, 0x14}; memcpy(rd + 2, probes[0], 20);
      hash160(probes[nprobes++], rd, 22); }
    { unsigned char tspk[34]; unsigned long tlen = 0;
      if (rpc_wops_type_spk(WOT_BECH32M, pub33, tspk, &tlen, probes[nprobes]))
          nprobes++; }
    for (int p = 0; p < nprobes; p++){
        int pos = wop_bsearch_h160(keys, nk, probes[p]);
        for (int i = pos; i < nk && !memcmp(keys[i].h160, probes[p], 20); i++){
            unsigned char cand[32], chk_pub[33];
            if (!wop_derive_key_entry(w, &keys[i], cand)) continue;
            scalar_to_pubkey(chk_pub, cand);
            if (!memcmp(chk_pub, pub33, 33)){
                memcpy(priv_out, cand, 32);
                secure_zero(cand, sizeof cand);
                return 1;
            }
            secure_zero(cand, sizeof cand);
        }
    }
    return 0;
}

int rpc_wops_spk_is_ours(const rpc_wallet* w, const unsigned char* spk, unsigned long spklen){
    if (!spk) return 0;
    const wscan_key* keys = NULL;
    int nk = wop_keyset_cached(w, &keys);
    if (!keys || nk <= 0) return 0;
    int want_type = -1;
    const unsigned char* h20 = NULL;
    if (spklen == 22 && spk[0] == 0x00 && spk[1] == 0x14){ want_type = WOT_BECH32; h20 = spk + 2; }
    else if (spklen == 25 && spk[0] == 0x76 && spk[1] == 0xa9 && spk[2] == 0x14 && spk[23] == 0x88 && spk[24] == 0xac){ want_type = WOT_LEGACY; h20 = spk + 3; }
    else if (spklen == 23 && spk[0] == 0xa9 && spk[1] == 0x14 && spk[22] == 0x87){ want_type = WOT_P2SH_SEGWIT; h20 = spk + 2; }
    else if (spklen == 34 && spk[0] == 0x51 && spk[1] == 0x20){ want_type = WOT_BECH32M; h20 = spk + 2; }
    else return 0;
    int pos = wop_bsearch_h160(keys, nk, h20);
    for (int i = pos; i < nk && !memcmp(keys[i].h160, h20, 20); i++){
        if (g_aw_watchonly && (!w || !w->seed)) return 1;
        if (keys[i].hdkey == 0 && WOT_TYPE(keys[i].branch) != want_type) continue;
        if (want_type == WOT_BECH32M && w && w->seed){
            /* Verify full 32-byte tweaked x-only pubkey (h160 stores prefix 20 bytes). */
            unsigned char cand[32], pub[33], chk_spk[34], chk_h20[20]; unsigned long chk_len = 0;
            int ok = wop_derive_key_entry(w, &keys[i], cand);
            if (ok){
                scalar_to_pubkey(pub, cand);
                ok = rpc_wops_type_spk(WOT_BECH32M, pub, chk_spk, &chk_len, chk_h20) &&
                     chk_len == 34 && !memcmp(chk_spk, spk, 34);
            }
            secure_zero(cand, sizeof cand);
            if (!ok) continue;
        }
        return 1;
    }
    return 0;
}

/* ---- -walletnotify support (2026-09-01) ---------------------------------
 * Does this transaction concern the wallet? An input spending one of our
 * coins (by outpoint, via the scan records) or an output paying one of our
 * keys (by scriptPubKey shape per output type). A minimal parser: version,
 * optional segwit marker, inputs, outputs; witnesses are not needed. */
static unsigned long wn_varint(const unsigned char* p, unsigned long n, unsigned long* v){
    if (n < 1) return 0;
    if (p[0] < 0xfd){ *v = p[0]; return 1; }
    if (p[0] == 0xfd){ if (n < 3) return 0; *v = p[1] | (p[2] << 8); return 3; }
    if (p[0] == 0xfe){ if (n < 5) return 0; *v = p[1] | (p[2]<<8) | ((unsigned long)p[3]<<16) | ((unsigned long)p[4]<<24); return 5; }
    return 0;
}
static int wn_spk_is_ours(const wscan_key* keys, int nk, const unsigned char* spk, unsigned long sl){
    for (int i = 0; i < nk; i++){
        int t = WOT_TYPE(keys[i].branch);
        if (t == WOT_BECH32 && sl == 22 && spk[0] == 0x00 && spk[1] == 0x14 && !memcmp(spk+2, keys[i].h160, 20)) return 1;
        if (t == WOT_LEGACY && sl == 25 && spk[0] == 0x76 && spk[1] == 0xa9 && spk[2] == 0x14 && !memcmp(spk+3, keys[i].h160, 20)) return 1;
        if (t == WOT_P2SH_SEGWIT && sl == 23 && spk[0] == 0xa9 && spk[1] == 0x14 && !memcmp(spk+2, keys[i].h160, 20)) return 1;
        if (t == WOT_BECH32M && sl == 34 && spk[0] == 0x51 && spk[1] == 0x20 && !memcmp(spk+2, keys[i].h160, 20)) return 1;
    }
    return 0;
}
int rpc_wops_tx_touches_wallet(const rpc_wallet* w, const unsigned char* tx, unsigned long len){
    if (!w || !w->seed || !tx || len < 10) return 0;
    const wscan_key* keys; int nk = wop_keyset_cached(w, &keys);
    if (!keys) return 0;
    unsigned long p = 4, v, n;
    if (p + 2 <= len && tx[p] == 0x00 && tx[p+1] == 0x01) p += 2;          /* segwit marker+flag */
    if (!(n = wn_varint(tx + p, len - p, &v))) { return 0; } p += n;
    unsigned long nin = v;
    for (unsigned long i = 0; i < nin; i++){
        if (len - p < 36) return 0;
        unsigned int vout = tx[p+32] | (tx[p+33]<<8) | ((unsigned)tx[p+34]<<16) | ((unsigned)tx[p+35]<<24);
        unsigned long long cv; unsigned char h[20];
        if (rpc_wops_own_coin(w->seed, tx + p, vout, &cv, h)) return 1;
        p += 36;
        if (!(n = wn_varint(tx + p, len - p, &v))) { return 0; } p += n;
        if (v > len - p || len - p - v < 4) { return 0; } p += v + 4;
    }
    if (!(n = wn_varint(tx + p, len - p, &v))) { return 0; } p += n;
    unsigned long nout = v;
    for (unsigned long i = 0; i < nout; i++){
        if (len - p < 8) { return 0; } p += 8;
        if (!(n = wn_varint(tx + p, len - p, &v))) { return 0; } p += n;
        if (v > len - p) return 0;
        if (wn_spk_is_ours(keys, nk, tx + p, v)) return 1;
        p += v;
    }
    return 0;
}

long rpc_wops_scan_history(const rpc_wallet* w, rpc_wops_hist_entry** out_ptr){
    if (out_ptr) *out_ptr = NULL;
    wop_auto_catchup(w);
    wscan_rec* recs = NULL;
    long n = wop_records(&recs);
    if (g_wop_tipscanned < 0) return -1;
    if (n <= 0) return 0;
    const wscan_key* keys = NULL;
    int nk = wop_keyset_cached(w, &keys);
    rpc_wops_hist_entry* arr = (rpc_wops_hist_entry*)calloc((size_t)n, sizeof *arr);
    if (!arr) return -1;
    static const char* HEX = "0123456789abcdef";
    for (long i = 0; i < n; i++){
        rpc_wops_hist_entry* e = &arr[i];
        memcpy(e->txid, recs[i].txid, 32);
        e->vout = recs[i].vout;
        e->height = recs[i].height;
        e->confirmations = wop_confs(recs[i].height);
        e->is_send = (recs[i].kind != 0) ? 1 : 0;
        e->amount = e->is_send ? -(long long)recs[i].value : (long long)recs[i].value;
        char txh[65];
        for (int k = 0; k < 32; k++){
            unsigned char b = recs[i].txid[31 - k];
            txh[k * 2] = HEX[b >> 4];
            txh[k * 2 + 1] = HEX[b & 15];
        }
        txh[64] = 0;
        e->abandoned = rpc_wops_is_abandoned(txh) ? 1 : 0;
        e->address[0] = 0;
        if (keys && nk > 0){
            const wscan_key* rk = wop_rec_key(keys, nk, &recs[i]);
            if (rk) (void)wop_key_address(rk, e->address, sizeof e->address);
        }
    }
    if (out_ptr) *out_ptr = arr; else free(arr);
    return n;
}
