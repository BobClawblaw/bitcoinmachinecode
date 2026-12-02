/* rpc_wallet_ops.h -- Core's Wallet RPC category beyond the query subset.
 *
 * Chained from rpc_dispatch() exactly like rpc_node/rpc_chain: dispatch
 * returns 1 on success, 0 with ec/em set on an RPC error, and -1 for
 * "not one of my methods, keep looking". See rpc_wallet_ops.c for what is
 * backed by real state, what reproduces Core's answer exactly, and what
 * refuses -- each is marked there.
 */
#ifndef RPC_WALLET_OPS_H
#define RPC_WALLET_OPS_H

#include "rpc_json.h"
#include "rpc_commands.h"

int rpc_wops_known_method(const char* method);

/* Enumerate the methods this module serves; NULL past the end. */
const char* rpc_wops_method_at(int i);
int rpc_wops_dispatch(const char* method, const rj_val* params, const rpc_wallet* w,
                      rj_val** result, long* err_code, const char** err_msg);

/* Output locks (lockunspent/listlockunspent). Process-lifetime, matching
 * Core, whose lock set is in memory and documented as lost on stop. Exposed
 * so a funding path can refuse to spend a locked output. */
int  rpc_wops_is_locked(const unsigned char txid[32], unsigned long vout);

/* Attach the block archive so the wallet rescan can run. BORROWED: the
 * reader, its scratch buffer and the tip function must outlive the RPC
 * server. Without this, rescanblockchain reports that no archive is
 * attached rather than silently scanning nothing. */
void rpc_wops_set_scanner(long (*read_block)(long h, unsigned char* buf, long cap),
                          unsigned char* blockbuf, long bufcap,
                          long (*tip)(void));

/* 1 if this txid was marked abandoned (gettransaction reports it). */
int  rpc_wops_is_abandoned(const char* txid_display);

/* Look one of the wallet's own outputs up by outpoint (from the rescan
 * records), for signrawtransactionwithwallet: BIP143 commits to each
 * input's value and scriptPubKey, and for the wallet's own coins the scan
 * carries both. Fills the value and the key's h160; 0 if unknown. */
int  rpc_wops_own_coin(const void* wallet_seed, const unsigned char txid_wire[32],
                       unsigned int vout, unsigned long long* value_out,
                       unsigned char h160_out[20]);
void rpc_wops_reset_locks(void);

/* ---- the wallet's own unspent outputs, from the rescan records ----------
 * getbalance/listunspent historically answered from the ADDRESS INDEX, an
 * extension that is OFF by default -- so on a default node a fully funded
 * wallet reported 0.00000000 and an empty list while walletscan.dat held
 * every receive. These enumerate the wallet's coins from the scan instead.
 *
 * Spent-ness comes from the scan's own SPEND records: a spend stores the
 * outpoint it consumed as (prev_txid, vout), so a receive is unspent when no
 * spend names it. The live UTXO set would also answer this, but the embedded
 * RPC server holds no handle on it (only the standalone rpcd does), and the
 * download worker writes that store from another process -- casual reads are
 * not safe there. The scan is self-contained and always available.
 *
 * Coinbase maturity uses the per-record flag, which only a format-3 scan
 * carries; wscan_flags_known() says whether the file could answer.
 *
 * Returns the number written (capped at cap), or -1 when no rescan has
 * completed -- which callers must report as an error, never as a zero
 * balance (they are not the same answer). */
typedef struct {
    unsigned char      txid[32];      /* WIRE order */
    unsigned int       vout;
    unsigned long long value;
    unsigned long      height;
    int                is_coinbase;
    unsigned char      h160[20];      /* the wallet key that owns it (the 20 bytes the scan matched) */
    unsigned char      branch;        /* WOT_BRANCH(type, chain): bit 0 = 0 receive / 1 change */
    unsigned char      spk[34]; unsigned long spklen;        /* the coin's scriptPubKey (type-aware) */
    unsigned char      redeem[22]; unsigned long redeemlen;  /* P2SH-P2WPKH: its redeemScript */
} rpc_wops_coin;

/* ---- output types of the seed wallet (2026-09-01) --------------------------
 * The wallet always carries bech32 (wpkh, purpose 84'); createwalletdescriptor
 * adds legacy (pkh, 44'), p2sh-segwit (sh(wpkh), 49') and bech32m (tr, 86').
 * A record's branch byte carries the TYPE in its high nibble and the chain
 * (0 receive, 1 change) in bit 0, so every record written before this reads
 * as bech32 unchanged: no journal format change. Derivation keeps this
 * wallet's ordering m/<purpose>'/0'/0'/<i>/<chain>. */
enum { WOT_BECH32 = 0, WOT_LEGACY = 1, WOT_P2SH_SEGWIT = 2, WOT_BECH32M = 3 };
#define WOT_CHAIN(b)  ((b) & 1)
#define WOT_TYPE(b)   (((b) >> 4) & 3)
#define WOT_BRANCH(t, chain) ((unsigned char)((((t) & 3) << 4) | ((chain) & 1)))
int  rpc_wops_active_types(void);            /* bitmask; bit WOT_BECH32 always set */
int  rpc_wops_activate_type(int t);          /* 1 newly active, 0 already active, -1 error */
void rpc_wops_set_active_types_for_test(int mask);
void rpc_wops_type_path(int t, unsigned i, int chain, unsigned idx[5]);
unsigned rpc_wops_next_addr_index(int t, int is_change);
unsigned rpc_wops_peek_addr_index(int t, int is_change);
int rpc_wops_watch_changeaddress(char* out, long cap, long* ec, const char** em);
int  rpc_wops_type_spk(int t, const unsigned char pub[33], unsigned char spk[34], unsigned long* spklen, unsigned char h20[20]);
const char* rpc_wops_type_name(int t);
int  rpc_wops_type_from_name(const char* s);
/* the wallet's own coin behind an outpoint: value, scriptPubKey and (P2SH-P2WPKH) redeemScript */
int  rpc_wops_own_coin_spk(const void* wseed, const unsigned char txid_wire[32], unsigned int vout,
                           unsigned long long* value_out, unsigned char spk[34], unsigned long* spklen,
                           unsigned char redeem[22], unsigned long* redeemlen);

/* On-demand private key derivation (avoids deriving hundreds of WIFs per sign call
 * and scales across dynamic gap limits without a fixed signing-window cap). */
int  rpc_wops_derive_priv_for_outpoint(const rpc_wallet* w, const unsigned char txid_wire[32],
                                       unsigned int vout, unsigned char priv_out[32]);
int  rpc_wops_derive_priv_for_spk(const rpc_wallet* w, const unsigned char* spk,
                                  unsigned long spklen, unsigned char priv_out[32]);
int  rpc_wops_derive_priv_for_pubkey(const rpc_wallet* w, const unsigned char pub33[33],
                                     unsigned char priv_out[32]);
int  rpc_wops_spk_is_ours(const rpc_wallet* w, const unsigned char* spk, unsigned long spklen);

int rpc_wops_wallet_coins(const void* wallet_seed, rpc_wops_coin* out, int cap);
/* Unconfirmed incoming balance (satoshis) currently in the shared mempool
 * paying this wallet's keys (excluding outputs already spent in mempool). */
unsigned long long rpc_wops_mempool_pending(const rpc_wallet* w);

/* getaddressinfo's ismine/iswatchonly/ischange/pubkey, checked against the
 * real wallet key window (the same one listunspent/rescan search) rather
 * than hardcoded false/empty. spk is the address's OWN scriptPubKey; on a
 * match pubkey_out/has_pubkey_out are only filled for a spendable LEGACY
 * (P2PKH) key, matching what getaddressinfo already tries to report a
 * pubkey for. Returns 1 always (the address may simply not be ours);
 * check *is_mine_out / *is_watchonly_out for the answer. */
int rpc_wops_address_ownership(const rpc_wallet* w, const unsigned char* spk, unsigned long spklen,
                               int* is_mine_out, int* is_watchonly_out, int* is_change_out,
                               unsigned char pubkey_out[33], int* has_pubkey_out);

/* master key fingerprint as 8 hex chars (2026-09-01: taproot PSBT derivation matching) */
int rpc_wops_master_fp(const void* seed, char out[9]);

/* ---- wallet policy defaults from the config (2026-09-01, Core names) ----
 * Injected by main.c; this file never includes node_config.h. Until the
 * setter runs the wallet behaves as before (bech32, target 6, RBF on,
 * broadcast on, min-relay fallback when the estimator has no data). */
typedef struct {
    int  addresstype;                 /* WOT_* for getnewaddress            */
    int  changetype;                  /* WOT_* for change, -1 = Core's rule */
    int  txconfirmtarget;             /* default conf_target                */
    int  walletrbf;                   /* default sequence: RBF or final     */
    int  walletbroadcast;             /* 0 = build+sign but never broadcast */
    long mintxfee_satkvb;             /* floor for created transactions      */
    long fallbackfee_satkvb;          /* 0 = disabled: estimation failure is an error (Core) */
    long discardfee_satkvb;           /* change below dust at this rate is given to the miner */
    long consolidatefeerate_satkvb;   /* at or below this rate: spend small coins first     */
    long maxapsfee_sat;               /* extra absolute fee tolerated for partial-spend avoidance; -1 = always */
    int  avoidpartialspends;          /* group coins by destination           */
    int  spendzeroconfchange;         /* 0 = unconfirmed change is not spendable */
    long maxtxfee_sat;                /* -maxtxfee: the most fee one transaction may pay; <= 0 = Core's 0.1 BTC */
} rpc_wops_defaults;
void rpc_wops_set_defaults(const rpc_wops_defaults* d);
int  rpc_wops_default_type(int is_change);
/* 1 if any input spends a coin this wallet holds or any output pays one of
 * its keys (the -walletnotify test); 0 otherwise. */
int  rpc_wops_tx_touches_wallet(const rpc_wallet* w, const unsigned char* tx, unsigned long len);

/* Live rescan status & cooperative abort (abortrescan / getwalletinfo.scanning). */
int  rpc_wops_rescan_status(long long* duration_out, double* progress_out);
int  rpc_wops_abort_rescan(void);
long rpc_wops_tip_height(void);

/* Unified scan history view for listtransactions / gettransaction. */
typedef struct {
    unsigned char txid[32];    /* wire order */
    unsigned int  vout;
    unsigned int  height;
    int           confirmations;
    long long     amount;      /* +sat for receive, -sat for send */
    unsigned char is_send;     /* 0 = receive, 1 = send */
    unsigned char abandoned;   /* 1 if in abandoned.dat */
    char          address[96];
} rpc_wops_hist_entry;
long rpc_wops_scan_history(const rpc_wallet* w, rpc_wops_hist_entry** out_ptr);

/* ---- Core's answer when no wallet is loaded ------------------------------
 * RPC_WALLET_NOT_FOUND (-18), with this exact text -- Core builds it in
 * wallet/rpc/util.cpp GetWalletForJSONRPCRequest, the `count == 0` branch.
 * Verified against Core v31.1 on 2026-09-15.
 *
 * This node answered -4 (RPC_WALLET_ERROR, "Unspecified problem with wallet")
 * with only the first sentence. The message was close enough to read as a
 * match, which is how the code stayed wrong: a human skims the text, a caller
 * branches on the number. -4 and -18 are different conditions -- -4 says a
 * loaded wallet failed, -18 says there is no wallet -- and the retry a caller
 * should make (loadwallet) only follows from -18. */
#define RPC_NO_WALLET_CODE (-18)
#define RPC_NO_WALLET_MSG  "No wallet is loaded. Load a wallet using loadwallet " \
                           "or create a new one with createwallet. (Note: A default " \
                           "wallet is no longer automatically created)"

#endif
