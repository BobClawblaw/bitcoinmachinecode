/* rpc_node.c -- live-node-state RPCs served from the serve daemon.
 *
 * Slice 1 (docs/RPC_LIVE_NODE.md): getconnectioncount + getnetworkinfo, read
 * off the shared node_status_t the serve parent publishes. Later slices add
 * getpeerinfo / getmempoolinfo / getrawmempool / sendrawtransaction.
 *
 * Shapes follow Core v31 (blockchain.cpp / net.cpp). The scratch oracle is
 * bleeding-edge master (31.99, protocol 70017) and cannot be byte-matched --
 * our node has its own wire identity (protocol 70016, subversion
 * /BitcoinMachineCode:0.0.1/) -- so we match the documented v31 field set with
 * values true for THIS node, not the oracle's numbers.
 */
#include <string.h>
#include "mempool_cluster.h"
#include "rpc_node.h"

/* Core's per-message byte breakdown for getpeerinfo. Defined here so exactly
 * one object carries it; the header declares it extern. */
const char* const RPC_MSG_NAMES[RPC_MSG_N] = {
    "addr","addrv2","block","blocktxn","cmpctblock","feefilter","filteradd",
    "filterclear","filterload","getaddr","getblocks","getblocktxn","getdata",
    "getheaders","headers","inv","mempool","notfound","ping","pong",
    "sendaddrv2","sendcmpct","sendheaders","tx","verack","version","other"
};
int rpc_msg_index(const char* cmd, unsigned cmdlen){
    if (!cmd) return RPC_MSG_N - 1;
    char n[13]; unsigned i = 0;
    for (; i < 12 && i < cmdlen && cmd[i]; i++) n[i] = cmd[i];
    n[i] = 0;
    for (int j = 0; j < RPC_MSG_N - 1; j++) if (!strcmp(n, RPC_MSG_NAMES[j])) return j;
    return RPC_MSG_N - 1;
}
#include "daemon/asmap.h"   /* mapped_as, when -asmap is loaded */
#include "mempool_entry.h"
#include "mempool_slot.h"    /* the structural mempool's slot layout */
#include "version_gen.h"
#include "build_gen.h"
#include <signal.h>
#include <errno.h>
#include <string.h>
#include <stdio.h>
#include "daemon/log_ts.h"
#include <stdlib.h>   /* atof/atol/atoll -- implicitly declared before 2026-08-25,
                        * which silently corrupted their return values */
#include <pthread.h>
#include "bmc_thread.h"   /* BMC_TLS_GROW */
#include <unistd.h>  /* getcwd -- implicitly declared until 2026-08-27, which on
                      * this ABI means int, truncating the returned pointer */
#include <time.h>
#include "daemon/mempool_journal.h"

/* ---- Core's argument type check -------------------------------------------
 * Measured against Core v31.1 on the oracle, 2026-09-15, for every JSON type.
 * Core distinguishes THREE answers where this file collapsed two of them:
 *
 *   missing required argument -> -1  + the method's full help text
 *   wrong JSON type           -> -3  (RPC_TYPE_ERROR), wrapped as
 *        Wrong type passed:
 *        {
 *            "Position 1 (txid)": "JSON value of type null is not of expected type string"
 *        }
 *   right type, bad value     -> -8  + a specific message ("txid must be of length 64 ...")
 *
 * getmempoolentry, getmempoolancestors, getmempooldescendants and
 * prioritisetransaction answered -8 for the first two cases alike, and named
 * the type as "null" whatever was actually passed -- so a caller that sent a
 * number was told it had sent null. The -8/-3 mismatch matters most: -8 is
 * RPC_INVALID_PARAMETER, and a caller branching on the numeric code (which is
 * what the code is for) takes the wrong branch.
 *
 * The -1 case cannot be matched exactly: this node deliberately carries no
 * per-method usage text (see cmd_help in rpc_commands.c), so it answers -1 with
 * a short usage line -- the code Core uses, with the text it can honestly
 * produce. cmd_prioritisetransaction already did this. */
static int rpc_wrong_type(long* ec, const char** em, char* buf, size_t cap,
                          int position, const char* name,
                          const rj_val* got, const char* expected){
    *ec = -3; *em = rj_wrong_type_msg(buf, cap, position, name, got, expected); return 0;
}


static const node_status_t* g_status;
static node_status_t*       g_status_rw;     /* writable handle for submission */
static pthread_mutex_t      g_submit_lock = PTHREAD_MUTEX_INITIALIZER;
/* 2026-09-30: every take of the submit channel's mutex releases the RPC
 * execution lock first and takes it back after the release (rpc_server.c
 * rpc_exec_yield_*): a handler spinning for the worker's ack must not park
 * the whole surface behind it. Weak: the standalone bitcoin_rpcd and the unit
 * tests link this file without the server, where there is no lock to yield.
 * Everything a handler reads AFTER submit_unlock() must be its own -- a
 * local, or copied out under the mutex -- because another thread's handler
 * runs during the wait. */
extern void rpc_exec_yield_begin(void) __attribute__((weak));
extern void rpc_exec_yield_end(void) __attribute__((weak));
static void submit_lock(void){ if (rpc_exec_yield_begin) rpc_exec_yield_begin(); pthread_mutex_lock(&g_submit_lock); }
static void submit_unlock(void){ pthread_mutex_unlock(&g_submit_lock); if (rpc_exec_yield_end) rpc_exec_yield_end(); }

void rpc_node_set_status(const node_status_t* st){ g_status = st; }
/* -uacomment: the runtime user agent main.c built (getnetworkinfo subversion). */
static char g_user_agent[256];
void rpc_node_set_user_agent(const char* ua){ snprintf(g_user_agent, sizeof g_user_agent, "%s", ua ? ua : ""); }
void rpc_node_set_status_rw(node_status_t* st){ g_status_rw = st; if (!g_status) g_status = st; }
/* getnetworkinfo localrelay: false under -blocksonly (Core: !ignore_incoming_txs) */
static int g_localrelay = 1;
void rpc_node_set_localrelay(int on){ g_localrelay = on ? 1 : 0; }

/* txid of a raw tx (BIP141: hash of the no-witness serialization); worker
 * recomputes independently for the mempool. */
/* RPC-20 (audit 2026-09-03): tx_txid's scratch must cover any transaction the
 * staging buffers can hold, or a large-but-valid transaction is reported as
 * "TX decode failed" instead of getting its real policy verdict. Asserted at
 * COMPILE TIME because the failure mode is silent at runtime and the two
 * constants sat in different files: this is the check that would have caught
 * the original 162,008-vs-404,000 mismatch the moment it was written. */
_Static_assert(RPC_TXID_SCRATCH >= RPC_TXSUBMIT_MAX,
               "RPC-20: tx_txid scratch is smaller than the staging cap");

extern int tx_txid(unsigned char out[32], const unsigned char* tx, unsigned long txlen,
                   unsigned char* scratch, unsigned long scratchcap);

static int srt_hex1(char c){
    if (c>='0'&&c<='9') return c-'0';
    if (c>='a'&&c<='f') return c-'a'+10;
    if (c>='A'&&c<='F') return c-'A'+10;
    return -1;
}

/* our node advertises NODE_NETWORK(1)|NODE_WITNESS(8) -- it serves witness
 * blocks (see bitcoind.asm's version msg, kept in sync with this) */
#define NODE_LOCAL_SERVICES 0x0000000000000009ULL

/* getnetworkinfo "version" (2026-11-04): the Core release whose RPC surface
 * this node is measured against (v31.1, 10000*major + 100*minor + patch), not
 * this node's own 0.0.1. Clients read the number as a capability level, not
 * as a name: Core Lightning's bcli refuses anything below 220000 and would not
 * start against this node ("Unsupported bitcoind version 1, at least 220000
 * required"). Which software answered is still told by "subversion"
 * (/BitcoinMachineCode:x.y.z/) and bmc_build_commit. Raise this only when the
 * parity oracle moves to a newer Core. */
#define NODE_RPC_COMPAT_VERSION 320100L

/* getnetworkinfo "subversion" (2026-11-04): Core's shape for the same
 * release, with this node's own user agent as the first comment:
 *   P2P user agent /BitcoinMachineCode:0.0.1/          -> /Satoshi:31.1.0(BitcoinMachineCode:0.0.1)/
 *   with -uacomment /BitcoinMachineCode:0.0.1(a; b)/   -> /Satoshi:31.1.0(BitcoinMachineCode:0.0.1; a; b)/
 * LND's RPC client (btcd rpcclient/backend_version.go) does not read
 * "version": it strips "/Satoshi:" from subversion and string-compares the
 * rest against "0.19.0", "22.0.0", "24.0.0", "25.0.0". Our own agent sorted
 * below all four, so LND classed the node as bitcoind < 0.19 and never used
 * testmempoolaccept, gettxspendingprevout or submitpackage, all served here.
 * RPC only: the P2P user agent is unchanged, and bmcgetcapabilities still
 * reports it as "subversion" for a consumer that must know the node. */
static void rpc_subversion(char* out, size_t cap){
    const char* in = g_user_agent[0] ? g_user_agent : NODE_UA_STRING;
    size_t len = strlen(in);
    if (len >= 2 && in[0] == '/' && in[len - 1] == '/'){ in++; len -= 2; }      /* "Name:ver(c1; c2)" */
    const char* lp = memchr(in, '(', len);
    long v = NODE_RPC_COMPAT_VERSION;
    if (lp && len >= 2 && in[len - 1] == ')')
        snprintf(out, cap, "/Satoshi:%ld.%ld.%ld(%.*s; %.*s)/", v / 10000, v / 100 % 100, v % 100,
                 (int)(lp - in), in, (int)(len - (size_t)(lp - in) - 2), lp + 1);
    else
        snprintf(out, cap, "/Satoshi:%ld.%ld.%ld(%.*s)/", v / 10000, v / 100 % 100, v % 100, (int)len, in);
}

/* ---- one definition of "a live connection" (2026-09-16) -------------------
 * getpeerinfo walks the shared peer table and reports every used slot;
 * getconnectioncount and getnetworkinfo used to return g_status->n_out +
 * n_inbound instead, counters that only the serve/leg path maintains. The
 * download worker fills peer slots but never touches those counters, so
 * during initial block download the three disagreed: on run 26, getpeerinfo
 * listed 13 peers, getconnectioncount said 5, and the node was pulling
 * 11 MB/s from 8 download peers the count could not see. A monitor graphing
 * getconnectioncount showed a node with no peers while it saturated the link.
 *
 * In Core these cannot disagree -- getconnectioncount is the size of the same
 * vector getpeerinfo renders -- so they are now derived from one walk with
 * one liveness test. rpc_peer_live() is that test, and getpeerinfo uses it
 * too, so a slot can never be counted and not listed (or the reverse). */
static int rpc_peer_live(const rpc_peer_t* p){
    if (!p->used) return 0;
    /* a serve child that died holding its slot: the pid is gone */
    if (p->inbound && p->pid > 0 && kill((pid_t)p->pid, 0) != 0 && errno == ESRCH) return 0;
    return 1;
}
/* live connections, split in/out. Either pointer may be NULL.
 *
 * getpeerinfo renders TWO arrays and so does this: the leg/inbound table
 * (g_status->peers) and the parallel download's peers (g_status->dlpeers,
 * one per worker holding a connection, added 2026-09-08). Walking only the
 * first is how the first version of this fix still answered 4 while
 * getpeerinfo listed 12 on run 26 -- the 8 download peers were the whole
 * point. Every download peer is outbound. */
static int rpc_conn_counts(int* out_in, int* out_out){
    int n_in = 0, n_out = 0;
    if (g_status){
        for (int i = 0; i < RPC_MAX_PEERS; i++){
            const rpc_peer_t* p = &g_status->peers[i];
            if (!rpc_peer_live(p)) continue;
            if (p->inbound) n_in++; else n_out++;
        }
        int nd = g_status->n_dlpeers; if (nd > 64) nd = 64;
        for (int i = 0; i < nd; i++){
            const rpc_peer_t* p = &g_status->dlpeers[i];
            if (!p->used || !p->addr[0]) continue;   /* getpeerinfo's own test */
            n_out++;
        }
    }
    if (out_in)  *out_in  = n_in;
    if (out_out) *out_out = n_out;
    return n_in + n_out;
}

#include "rpc_node_net.h"

/* getmempoolinfo / getrawmempool.
 *
 * COHERENT since 2026-08-25: daemon/mempool_cfg.c maps the pool MAP_SHARED
 * pre-fork and rpc_node_set_mempool hands it to this layer, so the parent's
 * RPC thread reports the ONE pool the download worker and every inbound serve
 * child write into (previously each process had a divergent copy-on-write
 * pool and these RPCs reported this process's -- always-empty -- copy). With
 * no pool injected (standalone rpcd, static fallback) they still report the
 * empty pool, exactly as before. */
#define MEMPOOL_MAXBYTES   300000000LL     /* 300 MB default (config default) */

static rpc_mempool_hooks g_mph;      /* zeroed = no pool injected */

void rpc_node_set_mempool(const rpc_mempool_hooks* h){
    if (h) g_mph = *h; else memset(&g_mph, 0, sizeof g_mph);
}
static void mpl(void){ if (g_mph.lock) g_mph.lock(); }
static void mpu(void){ if (g_mph.unlock) g_mph.unlock(); }

/* Copy one mempool transaction's raw bytes out under the pool lock.
 * For the wallet's bumpfee (rpc_wallet_ops.c): the original of a replacement
 * is an UNCONFIRMED wallet tx, and this node's wallet journal deliberately
 * stores metadata, not raw bytes -- the pool is the only place the original
 * still exists. Returns the length, or -1 when the tx is not in the pool (or
 * this process has no pool hooks -- the standalone rpcd). */
long rpc_node_mempool_rawtx(const unsigned char txid_wire[32], unsigned char* out, unsigned long cap){
    if (!g_mph.mp || !g_mph.get) return -1;
    mpl();
    unsigned long len = 0;
    const unsigned char* tx = g_mph.get(g_mph.mp, txid_wire, &len);
    long r = -1;
    if (tx && len > 0 && len <= cap){ memcpy(out, tx, len); r = (long)len; }
    mpu();
    return r;
}

/* Many mempool transactions at once (2026-10-01): raw bytes and base fee for
 * each, copied out under ONE pool-lock hold per slice of RPC_MP_MANY_SLICE.
 * The Esplora facade's POST /internal/mempool/txs looked each transaction up
 * through three or more RPCs, each taking the pool lock, so a batch of N cost
 * about N x (2 + inputs) takes; the lock's log showed the result -- 1-2 s waits
 * for the worker's tx_accept with no hold over 1 s, a convoy of short takes
 * (mempool.space re-syncing after a restart). The slice bound keeps one hold
 * short enough that the worker is not starved the other way.
 * out[i].raw is malloc'd (caller frees) when out[i].present. Returns how many
 * were present, or -1 when this process has no pool hooks. */
#define RPC_MP_MANY_SLICE 256
long rpc_node_mempool_many(const unsigned char (*txid_wire)[32], long n, rpc_mp_item* out){
    if (!g_mph.mp || !g_mph.get) return -1;
    long found = 0;
    for (long i = 0; i < n; i++){ out[i].present = 0; out[i].raw = 0; out[i].len = 0; out[i].fee = 0; }
    for (long s = 0; s < n; s += RPC_MP_MANY_SLICE){
        long e = s + RPC_MP_MANY_SLICE < n ? s + RPC_MP_MANY_SLICE : n;
        mpl();
        for (long i = s; i < e; i++){
            unsigned long len = 0;
            const unsigned char* tx = g_mph.get(g_mph.mp, txid_wire[i], &len);
            if (!tx || !len) continue;
            unsigned char* c = (unsigned char*)malloc(len);
            if (!c) continue;
            memcpy(c, tx, len);
            out[i].raw = c; out[i].len = len; out[i].present = 1; found++;
            mp_entry_info inf;
            if (g_mph.polstate && g_mph.pol_entry_info && g_mph.pol_entry_info(g_mph.polstate, txid_wire[i], &inf))
                out[i].fee = (long long)inf.fee;       /* fees.base, as getmempoolentry reports it */
            else out[i].fee = -1;
        }
        mpu();
    }
    return found;
}

/* Slot layout per mempool_slot.h / bitcoin_mempool.asm's header (same walk
 * daemon/reorg.c uses): +0 n, +8 mask, +16 blob, then MPOOL_SLOT_BYTES slots
 * at +40 -- [+0 len][+8 txid[32]][+40 blob_off][+48 wtxid[32]], len==~0
 * marking empty. */
typedef struct { const unsigned char* txid; const unsigned char* tx; unsigned long len;
                 const unsigned char* wtxid;   /* the slot's cached sha256d of tx (mpool_put) */ } mp_ent;
static long mp_slot(void* mp, unsigned long i, mp_ent* e){
    unsigned char* m = (unsigned char*)mp;
    unsigned long long mask; memcpy(&mask, m+8, 8);
    if (i > mask) return -1;
    unsigned char* s = MPOOL_SLOT_AT(m, i);
    unsigned long long len; memcpy(&len, s, 8);
    if (len == MPOOL_SLOT_EMPTY) return 0;
    unsigned char* blob; memcpy(&blob, m+16, 8);
    unsigned long long off; memcpy(&off, s+MPOOL_SLOT_OFF, 8);
    e->txid = s+8; e->tx = blob+off; e->len = (unsigned long)len;
    e->wtxid = s+MPOOL_SLOT_WTXID;
    return 1;
}
static unsigned long mp_slot_count(void* mp){
    unsigned long long mask; memcpy(&mask, (unsigned char*)mp+8, 8);
    return (unsigned long)mask + 1;
}

long rpc_node_mempool_foreach(void (*cb)(const unsigned char txid_wire[32],
                                         const unsigned char* tx, unsigned long len,
                                         void* ctx), void* ctx){
    if (!g_mph.mp || !cb) return -1;
    mpl();
    unsigned long slots = mp_slot_count(g_mph.mp);
    long visited = 0;
    for (unsigned long i = 0; i < slots; i++){
        mp_ent e;
        if (mp_slot(g_mph.mp, i, &e) == 1 && e.tx && e.len > 0){
            cb(e.txid, e.tx, e.len, ctx);
            visited++;
        }
    }
    mpu();
    return visited;
}

/* BIP141 vsize of a raw tx: weight = base*3 + total, vsize = ceil(weight/4).
 * base is computed by walking the serialization (a local parser instead of
 * linking strip_witness/bitcoin_segwit.c into every rpc_node.o consumer). On
 * any parse anomaly fall back to base=total (legacy layout: vsize == size). */
static unsigned long mp_varint(const unsigned char* p, unsigned long* c){
    if (p[0] < 0xfd){ *c=1; return p[0]; }
    if (p[0] == 0xfd){ *c=3; return (unsigned long)p[1] | ((unsigned long)p[2]<<8); }
    if (p[0] == 0xfe){ *c=5; return (unsigned long)p[1]|((unsigned long)p[2]<<8)|((unsigned long)p[3]<<16)|((unsigned long)p[4]<<24); }
    *c=9; unsigned long v=0; for(int i=0;i<8 && i<4;i++) v |= (unsigned long)p[1+i]<<(8*i); return v;
}
static unsigned long mp_tx_weight(const unsigned char* tx, unsigned long len){
    if (len < 10) return len*4;
    int segwit = (tx[4]==0x00 && tx[5]==0x01);
    if (!segwit) return len*4;                     /* base == total */
    unsigned long p = 6, c;
    unsigned long nin = mp_varint(tx+p,&c); p+=c;
    for (unsigned long i=0;i<nin;i++){ if (p+36>len) return len*4;
        p+=36; unsigned long sl=mp_varint(tx+p,&c); p+=c+sl+4; if (p>len) return len*4; }
    unsigned long nout = mp_varint(tx+p,&c); p+=c;
    for (unsigned long i=0;i<nout;i++){ if (p+8>len) return len*4;
        p+=8; unsigned long sl=mp_varint(tx+p,&c); p+=c+sl; if (p>len) return len*4; }
    unsigned long wit_start = p;
    for (unsigned long i=0;i<nin;i++){
        unsigned long items=mp_varint(tx+p,&c); p+=c;
        for (unsigned long k=0;k<items;k++){ unsigned long il=mp_varint(tx+p,&c); p+=c+il; if (p>len) return len*4; }
    }
    if (p+4 != len) return len*4;                  /* anomaly: fall back */
    unsigned long wit_bytes = p - wit_start;
    unsigned long base = len - 2 - wit_bytes;      /* minus marker+flag+witness */
    return base*3 + len;
}
/* (mp_tx_vsize, (weight+3)/4, went with the cache below: every vsize now comes from a cached weight) */
static int mp_tx_signals_rbf(const unsigned char* tx, unsigned long len);   /* below */
/* ---- 2026-09-30: a per-slot cache of what a parse of an entry gives ---------
 * getmempoolinfo summed vsize by PARSING every transaction in the pool on
 * every call, and getrawmempool rebuilt its weight/RBF table the same way: at
 * a 77,800-transaction pool that is 2-3.5 s per call with the execution lock
 * held, and production's first exec-lock lines named exactly those two
 * (getrawmempool held 3,467 ms; getmempoolinfo 2,885 ms). Core keeps the
 * totals incrementally. This node's pool is shared memory the worker owns,
 * so the RPC side keeps its own cache instead, indexed by SLOT: an entry is
 * re-parsed only when its slot's txid or length changed since the last walk,
 * and a walk of unchanged slots is a memcmp per slot. Keyed on txid AND
 * length so a same-txid different-witness replacement is not served the old
 * weight. Guarded by the mempool lane's mutex (rpc_node_dispatch).
 *
 * 2026-10-07: 16 bytes a slot, not 56. The table is indexed by slot, so it
 * is the slot table's CAPACITY long -- 1,048,576 at maxmempool=300MB -- and a
 * 68k pool's entries are spread over all of it, so every page is touched:
 * ~56 MB of RSS from the first verbose getrawmempool on, the largest single
 * piece of that call's peak. The key is now 64 bits, the txid's first eight
 * bytes XORed with the slot's cached wtxid's (which commits to every byte,
 * witness included), plus the length; weight and the BIP125 bit share a
 * word. A wrong hit needs a transaction ground to match another's 64-bit key
 * in the same slot -- ~2^64 work -- and would show a wrong vsize. */
typedef struct { unsigned long long key; unsigned int len, wr; } mpc_t;   /* wr: weight | rbf << 31; len 0 = unused */
static mpc_t* g_mpc; static unsigned long g_mpc_n;
static long g_mpc_hits, g_mpc_parses;                 /* test hooks */
void rpc_node_mpc_stats(long* hits, long* parses){ if (hits) *hits = g_mpc_hits; if (parses) *parses = g_mpc_parses; }
unsigned long rpc_node_mpc_bytes(void){ return g_mpc ? g_mpc_n * sizeof *g_mpc : 0; }   /* test hook */
static unsigned long mpc_weight(unsigned long n, unsigned long i, const mp_ent* e, unsigned char* rbf){
    if (g_mpc_n != n){ free(g_mpc); g_mpc = (mpc_t*)calloc(n ? n : 1, sizeof *g_mpc); g_mpc_n = g_mpc ? n : 0; }
    mpc_t* c = (g_mpc && i < g_mpc_n) ? &g_mpc[i] : 0;
    unsigned long long a, b; memcpy(&a, e->txid, 8); memcpy(&b, e->wtxid, 8);
    unsigned long long key = a ^ b;
    if (c && c->len && c->len == e->len && c->key == key){
        g_mpc_hits++; if (rbf) *rbf = (unsigned char)(c->wr >> 31); return c->wr & 0x7fffffffu; }
    unsigned long w = mp_tx_weight(e->tx, e->len);
    unsigned char r = (unsigned char)mp_tx_signals_rbf(e->tx, e->len);
    g_mpc_parses++;
    if (c && e->len && e->len <= 0xffffffffUL && w <= 0x7fffffffUL){
        c->key = key; c->len = (unsigned int)e->len; c->wr = (unsigned int)w | ((unsigned int)(r ? 1 : 0) << 31); }
    if (rbf) *rbf = r;
    return w;
}

/* -limitclustercount / -limitclustersize, injected by main.c from the
   config; defaults are Core's (64, 101 kvB). See getmempoolinfo. */
static long g_limit_cluster_count = 64, g_limit_cluster_size_kvb = 101;
void rpc_node_set_cluster_limits(long count, long size_kvb){
    if (count > 0) g_limit_cluster_count = count;
    if (size_kvb > 0) g_limit_cluster_size_kvb = size_kvb;
}
/* 2026-10-05: getmempoolinfo's totals keyed on the mempool SEQUENCE.
 * Core keeps m_total_fee / totalTxSize incrementally on every add and
 * remove, so its call is O(1). This node's pool is shared memory the worker
 * owns, and every mutation -- add, eviction, expiry, reorg, block removal,
 * replacement -- takes the sequence number (daemon/mempool_seq.h, Core's
 * GetAndIncrementSequence), so the totals are a pure function of it: the
 * same sequence is the same pool. The walk below (a memcmp per slot through
 * the parse cache) runs only when the sequence moved; the pollers that call
 * this every few seconds get the memo. Measured 2026-10-05 before this:
 * 177 ms per call at 32 clients on a 71,348-transaction pool (Core 5 ms).
 * rpc_node_mpi_memo_enable(0) forces the walk; the test compares the two. */
static struct { unsigned long long seq; long count; unsigned long long bytes, total_fee, blob; int valid; } g_mpi_memo;
static int g_mpi_memo_on = 1; static long g_mpi_memo_hits, g_mpi_memo_walks;
void rpc_node_mpi_memo_enable(int on){ g_mpi_memo_on = on; if (!on) g_mpi_memo.valid = 0; }
void rpc_node_mpi_memo_stats(long* hits, long* walks){ if (hits) *hits = g_mpi_memo_hits; if (walks) *walks = g_mpi_memo_walks; }
static int cmd_getmempoolinfo(rj_val** res){
    long count = 0; unsigned long long bytes = 0, total_fee = 0, blob_used = 0;
    if (g_mph.mp){
        mpl();
        unsigned long long seq = 0; int have_seq = g_mpi_memo_on && g_mph.mempool_sequence != 0;
        if (have_seq) seq = g_mph.mempool_sequence();
        if (have_seq && g_mpi_memo.valid && g_mpi_memo.seq == seq){
            count = g_mpi_memo.count; bytes = g_mpi_memo.bytes; total_fee = g_mpi_memo.total_fee; blob_used = g_mpi_memo.blob;
            g_mpi_memo_hits++;
            mpu();
            goto render;
        }
        g_mpi_memo_walks++;
        count = g_mph.count ? g_mph.count(g_mph.mp) : 0;
        /* total_fee in ONE pass over the policy nodes. It used to come from a
         * pol_entry() call per mempool slot, and pol_entry is a linear scan of
         * that same array -- an O(n^2) loop, under the mempool lock AND the
         * single RPC execution lock, on the call every monitoring tool polls
         * every few seconds. Measured with 5,914 transactions: 15 ms against
         * Core's 2 ms; the oracle's 77,736 would be ~6 billion compares. */
        int have_totals = 0;
        if (g_mph.polstate && g_mph.pol_totals){
            /* fees only. `bytes` stays an INDEPENDENT computation (mp_tx_vsize
             * over the pool's own bytes) rather than the policy's vsize sum,
             * on purpose: the two agreeing is a cross-check that caught
             * nothing today but would catch the policy registry drifting from
             * the pool. Verified equal on run 26 at 12,528 transactions --
             * 2,009,040 both ways. */
            if (g_mph.pol_totals(g_mph.polstate, &total_fee, 0) >= 0) have_totals = 1;
        }
        unsigned long n = mp_slot_count(g_mph.mp);
        for (unsigned long i=0;i<n;i++){ mp_ent e;
            if (mp_slot(g_mph.mp,i,&e) != 1) continue;
            bytes += (mpc_weight(n, i, &e, 0) + 3) / 4;   /* 2026-09-30: a parse only for a slot that changed */
            blob_used += e.len;
            if (!have_totals){                       /* no policy module linked */
                unsigned long long f,s;
                if (g_mph.polstate && g_mph.pol_entry && g_mph.pol_entry(g_mph.polstate,e.txid,&f,&s)) total_fee += f;
            }
        }
        if (have_seq){ g_mpi_memo.seq = seq; g_mpi_memo.count = count; g_mpi_memo.bytes = bytes; g_mpi_memo.total_fee = total_fee; g_mpi_memo.blob = blob_used; g_mpi_memo.valid = 1; }
        mpu();
    }
render:;
    rj_val* o = rj_obj();
    rj_obj_set(o, "loaded", rj_bool(1));
    rj_obj_set(o, "size", rj_numf("%ld", count));
    rj_obj_set(o, "bytes", rj_numf("%llu", bytes));
    /* Core-calibrated DynamicMemoryUsage: raw tx bytes + 448 B/entry covering
     * CTxMemPoolEntry metadata, cluster/graph nodes, and index overhead. */
    rj_obj_set(o, "usage", rj_numf("%llu", blob_used + (unsigned long long)count*448ULL));
    rj_obj_set(o, "total_fee", rj_numf("%llu.%08llu", total_fee/100000000ULL, total_fee%100000000ULL));
    rj_obj_set(o, "maxmempool", rj_numf("%lld", g_mph.maxbytes > 0 ? g_mph.maxbytes : MEMPOOL_MAXBYTES));
    /* mempoolminfee is the DYNAMIC effective floor: max of the static relay
     * fee and the eviction-raised ROLLING floor (mpool_policy_min_fee,
     * sat/kvB -> BTC/kvB). It rises under congestion and decays with Core's
     * half-life schedule. */
    { double dyn_btc = 0.0;
      if (g_mph.polstate && g_mph.min_fee){ unsigned long long satkvb = g_mph.min_fee(g_mph.polstate);
                           dyn_btc = (double)satkvb / 1e8; }
      double eff = dyn_btc > MEMPOOL_MINFEE_BTC ? dyn_btc : MEMPOOL_MINFEE_BTC;
      rj_obj_set(o, "mempoolminfee", rj_numf("%.8f", eff)); }
    rj_obj_set(o, "minrelaytxfee", rj_numf("%.8f", MEMPOOL_MINFEE_BTC));  /* Core's field name */
    /* Core v32.1 (#34911): deprecated fullrbf key removed by default. */
    /* The cluster limits this node enforces at acceptance (2026-10-01): Core
     * v32.1's limitclustercount / limitclustersize, the whole bound since the
     * ancestor/descendant limits stopped refusing anything. Until then this
     * reported -limitancestorcount/-size under these names. */
    rj_obj_set(o, "limitclustercount", rj_numf("%ld", g_limit_cluster_count));
    rj_obj_set(o, "limitclustersize", rj_numf("%ld", g_limit_cluster_size_kvb * 1000));
    /* every cluster is linearized optimally when it is read (2026-10-01) */
    rj_obj_set(o, "optimal", rj_bool(1));
    rj_obj_set(o, "incrementalrelayfee", rj_numf("%.8f", (double)g_incremental_satkvb / 1e8));
    /* Core GetUnbroadcastTxs().size(): own submissions no peer has fetched
     * yet. The constant 0 until 2026-11-06. */
    rj_obj_set(o, "unbroadcastcount", rj_numf("%ld", g_mph.unbroadcast_count ? g_mph.unbroadcast_count() : 0L));
    /* the real policy value, not a literal: reporting a setting the
     * operator cannot change was the honesty gap the audit called out */
    rj_obj_set(o, "permitbaremultisig", rj_bool(g_status ? g_status->permit_bare_multisig : 1));  /* standard relay policy */
    rj_obj_set(o, "maxdatacarriersize", rj_numf("%d", 100000));
    *res = o;
    return 1;
}
/* ==== the peer-control channel (parent side) =============================
 * Stage one command, bump the seq, wait for the worker's ack. Same shape as
 * cmd_sendrawtransaction's staging, and the same reason: the worker owns the
 * peer legs and is the only thing that may touch them. */
#define CTL_WAIT_MS 10000   /* 2026-09-09: was 3000, shorter than one worker rotation (a 2.5 s poll plus the
                             * per-leg TCP_INFO pass), so a healthy worker "did not answer" addnode twice in a row */
#define CTL_POLL_US 500

static int ctl_send(int op, const char* arg, long long num,
                    long* ec, const char** em, int* result_out, char* out, size_t outcap){
    char reason[128];                               /* 2026-09-30: read after the wait, so not shared */
    if (!g_status_rw){
        *ec = -4;
        *em = "peer control is unavailable: no download worker is attached, so "
              "there is nothing holding the peer legs to command";
        return 0;
    }
    node_status_t* s = g_status_rw;
    submit_lock();
    snprintf((char*)s->ctl_arg, sizeof s->ctl_arg, "%s", arg ? arg : "");
    s->ctl_num = num;
    s->ctl_op = op;
    s->ctl_result = 0;
    s->ctl_reason[0] = 0;
    unsigned long long myseq = s->ctl_seq + 1;
    __sync_synchronize();
    s->ctl_seq = myseq;
    int waited = 0, done = 0, result = 0;
    reason[0] = 0;
    while (waited < CTL_WAIT_MS * 1000){
        if (s->ctl_ack == myseq){ __atomic_thread_fence(__ATOMIC_ACQUIRE);   /* ARM64: the result/reason loads after the ack (the worker fenced before publishing it) */
            result = s->ctl_result;
            memcpy(reason, (const void*)s->ctl_reason, sizeof reason);
            reason[sizeof reason - 1] = 0;
            if (out && outcap) snprintf(out, outcap, "%s", (const char*)s->ctl_out);
            done = 1; break;
        }
        struct timespec ts = {0, CTL_POLL_US * 1000L}; nanosleep(&ts, NULL);
        waited += CTL_POLL_US;
    }
    submit_unlock();
    if (!done){ *ec = -4; *em = "the download worker did not answer the control request"; return 0; }
    if (result < 0){
        static __thread char embuf[160];            /* returned through *em: per thread (2026-09-30) */
        snprintf(embuf, sizeof embuf, "%s", reason[0] ? reason : "peer control failed");
        *ec = result; *em = embuf;
        return 0;
    }
    if (result_out) *result_out = result;
    return 1;
}

/* addnode "node" "add|remove|onetry" */
static int cmd_addnode(const rj_val* params, rj_val** res, long* ec, const char** em){
    const char* node = (params && params->typ == RJ_ARR && params->nitems >= 1 &&
                        params->items[0]->typ == RJ_STR) ? params->items[0]->str : NULL;
    const char* cmd  = (params && params->typ == RJ_ARR && params->nitems >= 2 &&
                        params->items[1]->typ == RJ_STR) ? params->items[1]->str : NULL;
    if (!node || !cmd){ *ec = -8; *em = "addnode requires a node and a command"; return 0; }
    long long mode;
    if      (!strcmp(cmd, "add"))    mode = 0;
    else if (!strcmp(cmd, "remove")) mode = 1;
    else if (!strcmp(cmd, "onetry")) mode = 2;
    else { *ec = -8; *em = "command must be \"add\", \"remove\" or \"onetry\""; return 0; }
    int r = 0;
    if (!ctl_send(RPC_CTL_ADDNODE, node, mode, ec, em, &r, NULL, 0)) return 0;
    if (mode == 1 && r == 0){
        /* Core: removing a node that was never added is an error, not a
         * silent success -- the caller's mental model is wrong either way. */
        *ec = -24; *em = "Error: Node has not been added."; return 0;
    }
    *res = rj_null();
    return 1;
}

/* addpeeraddress "address" port ( tried ) -- Core's test/ops hook that
 * inserts one address into the address manager. Goes over the control
 * channel because the download worker is the book's only writer (2026-08-28:
 * the version-2 book accepts any BIP155 network, so this is also how an
 * operator seeds an onion/i2p/cjdns peer by hand). Core's result shape:
 * {success: bool, error?: "failed-adding-to-new"}. */
static int cmd_addpeeraddress(const rj_val* params, rj_val** res, long* ec, const char** em){
    const char* addr = (params && params->typ == RJ_ARR && params->nitems >= 1 &&
                        params->items[0]->typ == RJ_STR) ? params->items[0]->str : NULL;
    long port = (params && params->typ == RJ_ARR && params->nitems >= 2 &&
                 params->items[1]->typ == RJ_NUM) ? atol(params->items[1]->str) : -1;
    int tried = (params && params->typ == RJ_ARR && params->nitems >= 3 &&
                 params->items[2]->typ == RJ_BOOL) ? (params->items[2]->str[0] == '1') : 0;
    if (!addr || port < 0){ *ec = -8; *em = "addpeeraddress requires an address and a port"; return 0; }
    if (port > 65535){ *ec = -8; *em = "Invalid port"; return 0; }
    bmc_addr_t a;
    if (!bmc_addr_from_string(&a, addr)){ *ec = -8; *em = "Invalid address"; return 0; }
    char hp[128]; a.port = (unsigned short)port; bmc_addr_to_string_port(hp, sizeof hp, &a);
    int r = 0;
    if (!ctl_send(RPC_CTL_ADDPEERADDRESS, hp, tried, ec, em, &r, NULL, 0)) return 0;
    rj_val* o = rj_obj();
    if (r != 1) rj_obj_set(o, "error", rj_str(tried ? "failed-adding-to-tried" : "failed-adding-to-new"));
    rj_obj_set(o, "success", rj_bool(r == 1));
    *res = o;
    return 1;
}
static int cmd_disconnectnode(const rj_val* params, rj_val** res, long* ec, const char** em){
    const char* addr = NULL; long long nodeid = -1;
    if (params && params->typ == RJ_ARR){
        if (params->nitems >= 1 && params->items[0]->typ == RJ_STR) addr = params->items[0]->str;
        if (params->nitems >= 2 && params->items[1]->typ == RJ_NUM) nodeid = atoll(params->items[1]->str);
        else if (params->nitems >= 1 && params->items[0]->typ == RJ_NUM)
            nodeid = atoll(params->items[0]->str);
    }
    if ((addr && addr[0] && nodeid >= 0)){
        *ec = -32602; *em = "Only one of address and nodeid should be provided."; return 0; }
    if ((!addr || !addr[0]) && nodeid < 0){
        *ec = -32602; *em = "Only one of address and nodeid should be provided."; return 0; }
    int r = 0;
    if (!ctl_send(RPC_CTL_DISCONNECT, addr ? addr : "", nodeid, ec, em, &r, NULL, 0)) return 0;
    if (r == 0){ *ec = -29; *em = "Node not found in connected nodes"; return 0; }
    *res = rj_null();
    return 1;
}

/* setban "subnet" "add|remove" ( bantime absolute ) */
static int cmd_setban(const rj_val* params, rj_val** res, long* ec, const char** em){
    const char* subnet = (params && params->typ == RJ_ARR && params->nitems >= 1 &&
                          params->items[0]->typ == RJ_STR) ? params->items[0]->str : NULL;
    const char* cmd    = (params && params->typ == RJ_ARR && params->nitems >= 2 &&
                          params->items[1]->typ == RJ_STR) ? params->items[1]->str : NULL;
    if (!subnet || !cmd){ *ec = -8; *em = "setban requires a subnet and a command"; return 0; }
    /* ---- RPC-8 (audit 2026-09-03): validate the subnet HERE ----
     * The string was never parsed before storage, so `setban "not-an-ip" add`
     * succeeded, appeared in listbanned, and never matched anything. Core's
     * setban runs LookupSubNet first and raises -30.
     *
     * WEAK, following the node_config_get_proxy_info pattern documented above:
     * bmc_cli links this whole file as a pure HTTP client and does not
     * link daemon/subnet.c. A NULL check keeps that build working rather than
     * forcing a subnet parser into a binary that only speaks HTTP -- and
     * tests/test_rpc_node is the one other target that links rpc_node.o
     * without it. Where the parser is absent the old behaviour stands, which
     * is why the worker keeps its own guard too. */
    { subnet_t probe;
      if (subnet_parse){
          if (!subnet_parse(subnet, &probe)){
              *ec = -30; *em = "Error: Invalid IP/Subnet"; return 0; }
      } }
    int add;
    if      (!strcmp(cmd, "add"))    add = 1;
    else if (!strcmp(cmd, "remove")) add = 0;
    else { *ec = -8; *em = "command must be \"add\" or \"remove\""; return 0; }
    long long until = 0;
    if (add){
        long long bantime = 0; int absolute = 0;
        if (params->nitems >= 3 && params->items[2]->typ == RJ_NUM) bantime = atoll(params->items[2]->str);
        if (params->nitems >= 4 && params->items[3]->typ == RJ_BOOL) absolute = params->items[3]->str[0] == '1';
        if (bantime <= 0) bantime = 60 * 60 * 24;          /* Core's default: 24h */
        until = absolute ? bantime : (long long)time(NULL) + bantime;
    }
    int r = 0;
    if (!ctl_send(RPC_CTL_SETBAN, subnet, until, ec, em, &r, NULL, 0)) return 0;
    if (r == 0){
        *ec = -30;
        *em = add ? "Error: IP/Subnet already banned"
                  : "Error: Unban failed. Requested address/subnet was not previouslyManually banned.";
        return 0;
    }
    *res = rj_null();
    return 1;
}

static int cmd_clearbanned(rj_val** res, long* ec, const char** em){
    if (!ctl_send(RPC_CTL_CLEARBANNED, "", 0, ec, em, NULL, NULL, 0)) return 0;
    *res = rj_null();
    return 1;
}

/* listbanned -- straight out of the shared ban list; no channel round trip,
 * because the parent can read what the worker enforces. */
static int cmd_listbanned(rj_val** res){
    rj_val* arr = rj_arr();
    if (g_status){
        long long now = (long long)time(NULL);
        for (int i = 0; i < RPC_MAX_BANS; i++){
            if (!g_status->bans[i].until) continue;
            if (g_status->bans[i].until <= now) continue;   /* expired */
            rj_val* e = rj_obj();
            rj_obj_set(e, "address", rj_str((const char*)g_status->bans[i].subnet));
            rj_obj_set(e, "banned_until", rj_numf("%lld", (long long)g_status->bans[i].until));
            rj_obj_set(e, "ban_created", rj_numf("%lld", (long long)g_status->bans[i].created));
            rj_arr_push(arr, e);
        }
    }
    *res = arr;
    return 1;
}

static int cmd_setnetworkactive(const rj_val* params, rj_val** res, long* ec, const char** em){
    if (!params || params->typ != RJ_ARR || params->nitems < 1 ||
        params->items[0]->typ != RJ_BOOL){
        *ec = -8; *em = "setnetworkactive requires a boolean"; return 0; }
    int on = params->items[0]->str[0] == '1';
    if (!ctl_send(RPC_CTL_SETNETACTIVE, "", on, ec, em, NULL, NULL, 0)) return 0;
    *res = rj_bool(on);                       /* Core echoes the new state */
    return 1;
}

static int cmd_ping(rj_val** res, long* ec, const char** em){
    if (!ctl_send(RPC_CTL_PING, "", 0, ec, em, NULL, NULL, 0)) return 0;
    *res = rj_null();                         /* Core: queued, returns null */
    return 1;
}

/* ==== gettxspendingprevout ==============================================
 * Core lists it under Blockchain, but it is a pure mempool query and the
 * pool enumeration lives here, so it lives here too. For each outpoint the
 * caller names, report the mempool transaction spending it, if any -- and
 * report the outpoint with no `spendingtxid` when nothing does, which is
 * what Core returns rather than omitting the entry. */
static int gtsp_hex32_wire(const char* h, unsigned char out[32]){
    if (!h || strlen(h) != 64) return 0;
    for (int i = 0; i < 32; i++){
        int hi, lo; char a = h[i*2], b = h[i*2+1];
        if (a>='0'&&a<='9') hi=a-'0'; else if (a>='a'&&a<='f') hi=a-'a'+10;
        else if (a>='A'&&a<='F') hi=a-'A'+10; else return 0;
        if (b>='0'&&b<='9') lo=b-'0'; else if (b>='a'&&b<='f') lo=b-'a'+10;
        else if (b>='A'&&b<='F') lo=b-'A'+10; else return 0;
        out[31-i] = (unsigned char)((hi<<4)|lo);      /* display -> wire */
    }
    return 1;
}

/* Does mempool tx `tx` spend (txid_wire, vout)? Walks the input list only. */
static int gtsp_spends(const unsigned char* tx, unsigned long len,
                       const unsigned char txid_wire[32], unsigned long vout){
    if (len < 10) return 0;
    unsigned long p = 4;
    if (len > 6 && tx[4] == 0x00 && tx[5] == 0x01) p = 6;   /* segwit marker */
    unsigned long cc;
    unsigned long n_in = mp_varint(tx + p, &cc); p += cc;
    if (n_in == 0 || n_in > 100000) return 0;
    for (unsigned long i = 0; i < n_in; i++){
        if (p + 36 > len) return 0;
        unsigned long vo = (unsigned long)tx[p+32] | ((unsigned long)tx[p+33]<<8) |
                           ((unsigned long)tx[p+34]<<16) | ((unsigned long)tx[p+35]<<24);
        if (vo == vout && !memcmp(tx + p, txid_wire, 32)) return 1;
        p += 36;
        unsigned long ssl = mp_varint(tx + p, &cc); p += cc + ssl + 4;
        if (p > len) return 0;
    }
    return 0;
}

/* the txo-spender index lives in rpc_chain.c; weak so the mempool-only test
 * binaries that do not link the chain side still build (then: unavailable) */
extern int rpc_chain_txospender_available(void) __attribute__((weak));
extern int rpc_chain_txospender_lookup(const unsigned char txid_wire[32], unsigned vout, unsigned char spender_wire[32],
                                       long* height_out, unsigned char blockhash_wire[32], unsigned char* txout, long txcap, long* txlen_out) __attribute__((weak));
static int cmd_gettxspendingprevout(const rj_val* params, rj_val** res,
                                    long* ec, const char** em){
    static __thread char tbuf[256];
    if (!params || params->typ != RJ_ARR || params->nitems < 1){
        *ec = -1; *em = "gettxspendingprevout requires outputs"; return 0; }
    /* Core type-checks EVERY argument before ANY value and reports EVERY
     * failing position in one object: `gettxspendingprevout [] "x"` is
     * Position 2 (options), not the empty-outputs -8, and `["z","q"]` names
     * both positions. Measured against v31.1, 2026-09-15. */
    { rj_typeerrs te; rj_typeerr_init(&te);
      if (params->items[0]->typ != RJ_ARR)
          rj_typeerr_add(&te, 1, "outputs", params->items[0], "array");
      if (params->nitems >= 2 && params->items[1]->typ != RJ_OBJ &&
          params->items[1]->typ != RJ_NULL)
          rj_typeerr_add(&te, 2, "options", params->items[1], "object");
      if (rj_typeerr_fail(&te, ec, em)) return 0; }
    const rj_val* list = params->items[0];
    if (list->nitems == 0){
        *ec = -8; *em = "Invalid parameter, outputs are missing"; return 0; }
    /* options (Core): mempool_only defaults to "true if txospenderindex
     * unavailable, otherwise false"; return_spending_tx defaults to false */
    int index_ok = (rpc_chain_txospender_available && rpc_chain_txospender_available()) ? 1 : 0;
    int mempool_only = !index_ok, return_tx = 0;
    if (params->nitems >= 2 && params->items[1]->typ == RJ_OBJ){
        const rj_val* o = params->items[1];
        rj_val* mo = rj_obj_get((rj_val*)o, "mempool_only"); rj_val* rt = rj_obj_get((rj_val*)o, "return_spending_tx");
        /* a field inside an options object gets Core's OTHER -3 shape: no
         * wrapper, no position, the field named inline -- and a null field
         * drops even the field name. See rj_wrong_field_type_msg. */
        if (mo){ if (mo->typ != RJ_BOOL){
            *ec = -3; *em = rj_wrong_field_type_msg(tbuf, sizeof tbuf, "mempool_only", mo, "bool"); return 0; }
            mempool_only = mo->str[0] == '1'; }
        if (rt){ if (rt->typ != RJ_BOOL){
            *ec = -3; *em = rj_wrong_field_type_msg(tbuf, sizeof tbuf, "return_spending_tx", rt, "bool"); return 0; }
            return_tx = rt->str[0] == '1'; }
    }
    /* validate the whole list before touching the pool, so a bad entry
     * cannot produce a half-answered array */
    for (size_t i = 0; i < list->nitems; i++){
        const rj_val* e = list->items[i];
        unsigned char t[32];
        rj_val* tid = (e->typ == RJ_OBJ) ? rj_obj_get(e, "txid") : NULL;
        rj_val* vo  = (e->typ == RJ_OBJ) ? rj_obj_get(e, "vout") : NULL;
        if (!tid || tid->typ != RJ_STR || !gtsp_hex32_wire(tid->str, t)){
            *ec = -8; *em = "Invalid parameter, expected hex txid"; return 0; }
        if (!vo || vo->typ != RJ_NUM || atol(vo->str) < 0){
            *ec = -8; *em = "Invalid parameter, vout must be a non-negative integer"; return 0; }
    }
    static const char* HEXD = "0123456789abcdef";
    rj_val* arr = rj_arr();
    int* pending = malloc(sizeof(int) * (list->nitems + 1)); int npending = 0;
    if (!pending){ *ec = -7; *em = "oom"; return 0; }
    if (g_mph.mp) mpl();
    for (size_t i = 0; i < list->nitems; i++){
        const rj_val* e = list->items[i];
        unsigned char want[32]; int found_mp = 0;
        gtsp_hex32_wire(rj_obj_get((rj_val*)e, "txid")->str, want);
        unsigned long vout = (unsigned long)atol(rj_obj_get((rj_val*)e, "vout")->str);
        rj_val* o = rj_obj();
        rj_obj_set(o, "txid", rj_str(rj_obj_get((rj_val*)e, "txid")->str));
        rj_obj_set(o, "vout", rj_numf("%lu", vout));
        if (g_mph.mp){
            unsigned long n = mp_slot_count(g_mph.mp);
            for (unsigned long k = 0; k < n; k++){
                mp_ent me;
                if (mp_slot(g_mph.mp, k, &me) != 1) continue;
                if (!gtsp_spends(me.tx, me.len, want, vout)) continue;
                char hx[65];
                for (int b = 0; b < 32; b++){
                    unsigned char v = me.txid[31-b];
                    hx[b*2] = HEXD[v>>4]; hx[b*2+1] = HEXD[v&15];
                }
                hx[64] = 0;
                rj_obj_set(o, "spendingtxid", rj_str(hx));
                if (return_tx){ char* th = malloc(me.len * 2 + 1); if (th){ for (unsigned long b = 0; b < me.len; b++){ th[b*2] = HEXD[me.tx[b]>>4]; th[b*2+1] = HEXD[me.tx[b]&15]; } th[me.len*2] = 0; rj_obj_set(o, "spendingtx", rj_str(th)); free(th); } }
                found_mp = 1;
                break;
            }
        }
        if (!found_mp && !mempool_only) pending[npending++] = (int)i;   /* the index answers these below */
        rj_arr_push(arr, o);
    }
    if (g_mph.mp) mpu();
    if (npending){
        /* Core v31.1 (rpc/mempool.cpp): the FIRST outpoint, in request
         * order, that the mempool does not spend names itself:
         * "No spending tx for the outpoint <txid>:<n> in mempool, and
         * txospenderindex is unavailable." -- RPC_MISC_ERROR. The text
         * here was an older wording. */
        if (!index_ok || !rpc_chain_txospender_lookup){
            static __thread char nomsg[200];
            const rj_val* e0 = list->items[pending[0]];
            char lx[65]; const char* tx0 = rj_obj_get((rj_val*)e0, "txid")->str;   /* validated: 64 hex digits */
            for (int b = 0; b < 64; b++) lx[b] = (char)((tx0[b] >= 'A' && tx0[b] <= 'F') ? tx0[b] - 'A' + 'a' : tx0[b]);
            lx[64] = 0;                                   /* Core prints uint256::GetHex, lower case */
            snprintf(nomsg, sizeof nomsg, "No spending tx for the outpoint %s:%lu in mempool, and txospenderindex is unavailable.",
                     lx, (unsigned long)atol(rj_obj_get((rj_val*)e0, "vout")->str));
            rj_free(arr); free(pending); *ec = -1; *em = nomsg; return 0; }
        static unsigned char txbuf[4u << 20];
        for (int q = 0; q < npending; q++){
            int i = pending[q]; rj_val* o = arr->items[i]; const rj_val* e = list->items[i];
            unsigned char want[32]; gtsp_hex32_wire(rj_obj_get((rj_val*)e, "txid")->str, want);
            unsigned vout = (unsigned)atol(rj_obj_get((rj_val*)e, "vout")->str);
            unsigned char sp[32], bh[32]; long h = -1, tl = 0;
            if (!rpc_chain_txospender_lookup(want, vout, sp, &h, bh, return_tx ? txbuf : NULL, (long)sizeof txbuf, &tl)) continue;
            char hx[65];
            for (int b = 0; b < 32; b++){ unsigned char v = sp[31-b]; hx[b*2] = HEXD[v>>4]; hx[b*2+1] = HEXD[v&15]; } hx[64] = 0;
            rj_obj_set(o, "spendingtxid", rj_str(hx));
            if (return_tx && tl > 0){ char* th = malloc((size_t)tl * 2 + 1); if (th){ for (long b = 0; b < tl; b++){ th[b*2] = HEXD[txbuf[b]>>4]; th[b*2+1] = HEXD[txbuf[b]&15]; } th[tl*2] = 0; rj_obj_set(o, "spendingtx", rj_str(th)); free(th); } }
            for (int b = 0; b < 32; b++){ unsigned char v = bh[31-b]; hx[b*2] = HEXD[v>>4]; hx[b*2+1] = HEXD[v&15]; }
            rj_obj_set(o, "blockhash", rj_str(hx));
        }
    }
    free(pending);
    *res = arr;
    return 1;
}

/* ---- vsize cache for the BULK path ---------------------------------------
 * mpe_entry_obj sums ancestor and descendant vsizes by looking up each set
 * member in the pool and PARSING IT. For one transaction that is nothing. For
 * the whole pool it is quadratic in the cluster size: measured 2026-09-11 on
 * 15,302 live entries, the widened getrawmempool took 8.38 s, against Core's
 * 0.38 s for 22,992 -- about 33x per entry. On a node whose RPC server handles
 * one request at a time, an 8 s call is an outage for every other consumer.
 *
 * The fix is to parse each transaction ONCE per call. The bulk path walks the
 * pool anyway, so it records (txid, vsize) as it goes, sorts by txid, and the
 * set sums become binary searches. Single-entry getmempoolentry passes no
 * cache and keeps the old direct path, which is cheaper for one lookup. */
/* vs is the ENTRY size Core reports (GetTxSize, sigops-adjusted) once the
 * graph has supplied the member's sigop cost (inf >= 0), and plain BIP141
 * until then; w is the BIP141 weight either way. rbf: the tx itself signals
 * BIP125, so bip125-replaceable over an ancestor set is lookups too. */
typedef struct { unsigned char id[32]; unsigned long vs, w; long inf; unsigned char rbf;
                 /* 2026-10-06, the snapshot path (see cmd_getrawmempool): what
                  * mpe_entry_obj used to read from the pool and its hooks,
                  * copied under the pool lock so the build can run after it */
                 unsigned char wtxid[32]; long tm; long long pri; unsigned long ord; long ht; int ub; } mpe_vs_t;
static mpe_vs_t* g_mpe_vs; static unsigned long g_mpe_vs_n;
/* 1 while verbose getrawmempool builds its entries AFTER releasing the pool
 * lock: every per-entry input then comes from g_mpe_vs / g_mpe_g, and
 * nothing may touch the pool, the registry or the arrival/priority tables.
 * Per call, under the mempool lane's mutex like the tables themselves. */
static int g_mpe_snap;
/* test knob: 0 forces the old all-under-the-lock build, for a byte-for-byte
 * comparison of the two (tests/test_rpc_chunk_scale) */
static int g_grm_snapshot = 1;
void rpc_node_set_grm_snapshot(int on){ g_grm_snapshot = on ? 1 : 0; }
/* the whole graph for this call, filled once by pol_graph_all (compact:
   mempool_entry.h); g_mpe_vs[k].inf is the node's index in it. node is null
   when the call has no graph. */
static mp_graph g_mpe_g;
/* the per-call chunk cache (2026-09-19), parallel to g_mpe_vs: st 0 = not
 * yet computed, 1 = fee/weight hold this entry's chunk, -1 = no honest answer
 * (component beyond the 64 bound, or a graph that did not build). One cluster
 * linearization fills every member's slot, which is what keeps bulk
 * getrawmempool linear in the pool rather than in pool x cluster size. */
typedef struct { unsigned long long fee, weight; signed char st; } mpe_chunk_t;
static mpe_chunk_t* g_mpe_chunk;
/* clusters linearized since start: the cost model, exported for the tests */
static unsigned long g_mpe_cluster_builds;
unsigned long rpc_node_cluster_builds(void){ return g_mpe_cluster_builds; }
static int mpe_vs_cmp(const void* a, const void* b){
    return memcmp(((const mpe_vs_t*)a)->id, ((const mpe_vs_t*)b)->id, 32);
}
/* the member's vsize, or 0 when it is no longer in the pool -- the same
 * "filtered to txs still in the pool" rule the direct path applies */
static long mpe_vs_find(const unsigned char id[32]){
    unsigned long lo = 0, hi = g_mpe_vs_n;
    while (lo < hi){
        unsigned long mid = lo + (hi - lo) / 2;
        int c = memcmp(g_mpe_vs[mid].id, id, 32);
        if (c == 0) return (long)mid;
        if (c < 0) lo = mid + 1; else hi = mid;
    }
    return -1;
}
static long mpe_inf_lookup(const unsigned char id[32]){
    long k = mpe_vs_find(id);
    return (k >= 0 && g_mpe_g.node) ? g_mpe_vs[k].inf : -1;
}
static unsigned long mpe_vs_lookup(const unsigned char id[32]){
    long k = mpe_vs_find(id);
    return k >= 0 ? g_mpe_vs[k].vs : 0;
}

/* Core's entry size, CTxMemPoolEntry::GetTxSize(): the sigops-ADJUSTED
 * vsize, ceil(max(weight, sigop_cost * bytes_per_sigop) / 4)
 * (policy.cpp GetVirtualTransactionSize). v31.1 reports it as `vsize`, and
 * sums it for ancestorsize/descendantsize. */
static unsigned long mpe_adj_vsize(unsigned long w, unsigned sigop_cost){
    unsigned long long bps = g_mph.bytespersigop ? g_mph.bytespersigop() : 20;
    unsigned long long adjw = w, sw = (unsigned long long)sigop_cost * bps;
    if (sw > adjw) adjw = sw;
    return (unsigned long)((adjw + 3) / 4);
}

/* BIP125 signalling (util/rbf.cpp SignalsOptInRBF): any input with
 * nSequence <= 0xfffffffd. A parse anomaly answers "does not signal". */
static int mp_tx_signals_rbf(const unsigned char* tx, unsigned long len){
    if (len < 10) return 0;
    unsigned long p = (tx[4]==0x00 && tx[5]==0x01) ? 6 : 4, c;
    unsigned long nin = mp_varint(tx+p,&c); p+=c;
    for (unsigned long i=0;i<nin;i++){
        if (p+37 > len) return 0;
        p+=36; unsigned long sl=mp_varint(tx+p,&c); p+=c+sl;
        if (p+4 > len) return 0;
        unsigned long seq = (unsigned long)tx[p] | ((unsigned long)tx[p+1]<<8) |
                            ((unsigned long)tx[p+2]<<16) | ((unsigned long)tx[p+3]<<24);
        if (seq <= 0xfffffffdUL) return 1;
        p+=4;
    }
    return 0;
}

/* One ancestor/descendant member's entry size for the set sums, 0 when it
 * is no longer in the pool. The bulk cache holds it once the graph has
 * given the member's sigop cost; otherwise the member's own registry node
 * does (self's is already in hand). */
static unsigned long mpe_member_vsize(const unsigned char id[32], const unsigned char* self,
                                      const mp_entry_info* selfinf){
    unsigned long w2;
    if (g_mpe_vs){
        long k = mpe_vs_find(id);
        if (k < 0) return 0;
        if (g_mpe_vs[k].inf >= 0) return g_mpe_vs[k].vs;
        w2 = g_mpe_vs[k].w;
    } else {
        unsigned long l2=0; const unsigned char* t2 = g_mph.get(g_mph.mp, id, &l2);
        if (!t2) return 0;
        w2 = mp_tx_weight(t2, l2);
    }
    unsigned sc = 0;
    if (!memcmp(id, self, 32)) sc = selfinf->sigop_cost;
    else if (!g_mpe_snap && g_mph.polstate && g_mph.pol_entry_info){
        /* (snapshot mode skips it: a member the one-pass graph lacks is not
         * in the registry -- pol_graph_all covers the whole registry
         * -- so this lookup could only have answered "not found") */
        static mp_entry_info mi;             /* ~8 KB: kept off the stack */
        if (g_mph.pol_entry_info(g_mph.polstate, id, &mi) == 1) sc = mi.sigop_cost;
    }
    return mpe_adj_vsize(w2, sc);
}
/* does this member signal BIP125 itself? (-1: not in the pool) */
static int mpe_member_rbf(const unsigned char id[32]){
    if (g_mpe_vs){ long k = mpe_vs_find(id); return k >= 0 ? g_mpe_vs[k].rbf : -1; }
    unsigned long l2=0; const unsigned char* t2 = g_mph.get(g_mph.mp, id, &l2);
    return t2 ? mp_tx_signals_rbf(t2, l2) : -1;
}

/* the per-entry object, shared by getmempoolentry and verbose getrawmempool */
static int mpc_lookup_here(void* ctx, const unsigned char txid[32], mpc_entry* out);
static rj_val* mpe_entry_obj(const unsigned char* txid, const unsigned char* tx, unsigned long len);
static long long pri_delta_of(const unsigned char txid[32]);
static void mpe_hex(char* dst, const unsigned char* internal);
static int cmd_getrawmempool(const rj_val* params, rj_val** res, long* ec, const char** em){
    /* verbose (params[0]==true) -> object keyed by txid; else -> array of
     * txids (display byte order).
     *
     * 2026-09-11: verbose entries are now the SAME object getmempoolentry
     * returns, which is what Core does. They used to carry four fields --
     * vsize, weight, time, fees.base -- because this was landed as a first
     * slice whose comment said the aggregates would come with
     * getmempoolentry. They did: the accept-path policy registry has held the
     * real ancestor/descendant graph ever since, and getmempoolentry has been
     * serving `depends`, `spentby`, ancestorcount/size and descendantcount/size
     * from it. Nobody came back to widen the bulk call.
     *
     * That gap was load-bearing for a consumer. Building CPFP clusters over
     * the whole pool needs the graph for every entry, and the only way to get
     * it was one getmempoolentry per transaction -- 19,475 calls against an
     * RPC server that handles one request at a time. So bmcmonitor could only
     * show ancestor packages for the block template, via getblocktemplate's
     * own `depends`, and said so rather than pretending otherwise.
     *
     * 2026-09-12: that list is now shorter, and the reason it was long is
     * gone. `vsize_adjusted` and `vsize_bip141` are emitted unconditionally --
     * the registry stores each entry's BIP141 sigop cost and the policy layer
     * knows -bytespersigop, so Core's adjusted weight,
     * max(weight, sigop_cost * bytes_per_sigop) (policy.cpp
     * GetSigOpsAdjustedWeight), is exactly computable here. `chunkweight` and
     * `fees.chunk` are emitted for a SINGLETON cluster only, where they are
     * determined without any linearization: a lone transaction is its own
     * chunk. For a multi-transaction cluster both depend on Core's cluster
     * linearization, which this node does not implement, and they are omitted
     * rather than guessed.
     *
     * 2026-09-19: superseded -- the cluster layer (mempool_cluster.c) does
     * linearize, and every entry now carries both keys on this path too; see
     * mpe_chunk_of and the per-call chunk cache.
     *
     * 2026-09-18: `vsize_adjusted` and `vsize_bip141` are gone again. Both
     * came off the v31.99 development oracle; v31.1 has neither, in any RPC.
     * What v31.1 does have is the adjusted size under the plain name: its
     * `vsize` is CTxMemPoolEntry::GetTxSize(), the sigops-adjusted vsize, and
     * ancestorsize/descendantsize sum the same. So the number vsize_adjusted
     * carried now travels as `vsize`, and `bip125-replaceable` -- a v31.1
     * field this entry lacked -- is emitted. */
    /* 2026-09-19: the second argument, mempool_sequence (Core rpc/mempool.cpp
     * MempoolToJSON). With verbose=false it wraps the txid list as
     * {"txids": [...], "mempool_sequence": n}, n being the sequence the ZMQ
     * `sequence` topic numbers its A/R events with, read under the SAME pool
     * lock as the txids -- that pairing is what lets a subscriber line a
     * snapshot up with the stream. With verbose=true Core refuses:
     * RPC_INVALID_PARAMETER (-8) "Verbose results cannot contain mempool
     * sequence values." Both arguments are type-checked first, lowest
     * position first, as Core's RPCHelpMan does; null means "default". */
    int verbose = 0, want_seq = 0;
    if (params && params->typ == RJ_ARR){
        rj_typeerrs te; rj_typeerr_init(&te);
        if (params->nitems >= 1 && params->items[0] && params->items[0]->typ != RJ_NULL &&
            params->items[0]->typ != RJ_BOOL)
            rj_typeerr_add(&te, 1, "verbose", params->items[0], "bool");
        if (params->nitems >= 2 && params->items[1] && params->items[1]->typ != RJ_NULL &&
            params->items[1]->typ != RJ_BOOL)
            rj_typeerr_add(&te, 2, "mempool_sequence", params->items[1], "bool");
        if (rj_typeerr_fail(&te, ec, em)) return 0;
        if (params->nitems >= 1){
            const rj_val* v = params->items[0];
            if (v && v->typ == RJ_BOOL && v->str && v->str[0] == '1') verbose = 1;
        }
        if (params->nitems >= 2){
            const rj_val* v = params->items[1];
            if (v && v->typ == RJ_BOOL && v->str && v->str[0] == '1') want_seq = 1;
        }
    }
    if (verbose && want_seq){
        *ec = -8; *em = "Verbose results cannot contain mempool sequence values.";
        return 0;
    }
    rj_val* out = verbose ? rj_obj() : rj_arr();
    unsigned long long mseq = 1;          /* Core's initial m_sequence_number */
    if (!g_mph.mp && g_mph.mempool_sequence) mseq = g_mph.mempool_sequence();
    if (g_mph.mp){
        static const char* HEXD = "0123456789abcdef";
        /* 2026-10-06: the verbose call's pool-lock hold is the COPY, not the
         * build. Until today everything below ran under mpl() -- the graph,
         * one cluster linearization per cluster, and ~75k entry objects of
         * rj_* allocations -- so every p2p accept in the download worker
         * waited for a monitor's poll to finish serializing: 1.1-1.9 s holds
         * at a ~75k pool on the Mac's mainnet node (02:57-04:09Z 10-02, the
         * caller BlockYard's getrawmempool(true) poll; note item 24 for x86).
         * Now the pass under the lock records, per entry, everything the
         * builder reads from the pool or its hooks -- weight and BIP125 from
         * the slot cache, the wtxid (one sha256d over the bytes, which exist
         * only in the pool), the arrival time, the prioritisetransaction
         * delta -- takes the one-pass graph and the sequence number, and lets
         * go. The sort, the cluster builds and the JSON then run on the
         * call's own tables (g_mpe_snap). Same answer byte for byte
         * (tests/test_rpc_chunk_scale compares it with the old path). A call
         * whose tables did not build (no one-pass graph, an allocation that
         * failed) keeps the old shape: it still needs the per-txid lookups. */
        mpl();
        unsigned long n = mp_slot_count(g_mph.mp);
        /* ONE parse per transaction for the whole call: fill the vsize cache
         * on a first pass, so the ancestor/descendant sums below are binary
         * searches instead of a pool lookup plus a full parse per set member.
         * If the allocation fails the cache stays null and every entry takes
         * the slower direct path -- correct either way, just slower. */
        /* 2026-10-06: the tables are sized by the LIVE count, not by n. n is
         * the slot table's capacity (mask + 1: 1,048,576 at maxmempool=300MB,
         * ~15x a 68k pool), and the graph table's element was then a ~8.3 KB
         * mp_entry_info, so sizing by n asked malloc for ~8.7 GB per verbose
         * call -- under the pool lock, every 20 s under BlockYard's poll.
         * The live count plus an eighth is the first try; the vsize table
         * grows to n if the walk ever outruns it. (The graph sizes itself
         * since it became compact, later the same day.) */
        unsigned long live = g_mph.count ? (unsigned long)g_mph.count(g_mph.mp) : n;
        unsigned long cap = live + live / 8 + 64;
        if (cap > n) cap = n;
        if (verbose && n){
            g_mpe_vs = (mpe_vs_t*)malloc((size_t)cap * sizeof *g_mpe_vs);
            g_mpe_vs_n = 0;
            if (g_mpe_vs){
                for (unsigned long i=0;i<n;i++){ mp_ent e2;
                    if (mp_slot(g_mph.mp,i,&e2) != 1) continue;
                    if (g_mpe_vs_n == cap){
                        mpe_vs_t* g2 = cap < n ? (mpe_vs_t*)realloc(g_mpe_vs, (size_t)n * sizeof *g_mpe_vs) : 0;
                        if (!g2){ free(g_mpe_vs); g_mpe_vs = 0; g_mpe_vs_n = 0; break; }
                        g_mpe_vs = g2; cap = n;
                    }
                    mpe_vs_t* v = &g_mpe_vs[g_mpe_vs_n];
                    memcpy(v->id, e2.txid, 32);
                    { unsigned char rbf = 0;
                      v->w = mpc_weight(n, i, &e2, &rbf);   /* 2026-09-30: the slot cache */
                      v->rbf = rbf; }
                    v->vs = (v->w+3)/4;
                    v->inf = -1;
                    /* the snapshot's per-entry inputs, in the builder's order
                     * of preference (wtxid degrades to the txid without a
                     * hash hook, as mpe_entry_obj does). 2026-10-06: the
                     * wtxid is the SLOT'S CACHED one, not a fresh sha256d:
                     * mpool_put computes it once over the bytes as stored,
                     * mpool_del's shift moves it with the record, compaction
                     * moves only blob_off, and every writer holds the lock
                     * we hold -- so it is sha256d(e2.tx) without re-hashing
                     * ~25 MB of transactions under the lock on every poll.
                     * (The hook stays the switch for the degraded case.) */
                    if (g_mph.sha256d) memcpy(v->wtxid, e2.wtxid, 32);
                    else memcpy(v->wtxid, e2.txid, 32);
                    v->tm = g_mph.time_of ? g_mph.time_of(e2.txid) : 0;
                    v->ht = g_mph.height_of ? g_mph.height_of(e2.txid) : 0;
                    v->ub = g_mph.unbroadcast_of ? g_mph.unbroadcast_of(e2.txid) : 0;
                    v->pri = pri_delta_of(e2.txid);
                    v->ord = g_mpe_vs_n;           /* the pool's order, the reply's */
                    g_mpe_vs_n++;
                }
                /* the whole graph in one pass, compact (2026-10-06: it was an
                 * ~8.3 KB mp_entry_info per registry node, ~+790 MB peak RSS
                 * per call at a 68k pool); -1 means fall back per entry */
                if (g_mpe_vs && g_mph.polstate && g_mph.pol_graph_all)
                    if (g_mph.pol_graph_all(g_mph.polstate, &g_mpe_g) < 0) mp_graph_free(&g_mpe_g);
            }
        }
        /* chunk cache: only with the one-pass graph (the lookup it drives
         * reads g_mpe_g); without it, per-entry builds. Allocated here, under
         * the lock, because the snapshot path needs it: without it
         * mpe_chunk_of would fall back to the registry lookup. */
        if (g_mpe_vs && g_mpe_g.node && g_mpe_vs_n)
            g_mpe_chunk = (mpe_chunk_t*)calloc(g_mpe_vs_n, sizeof *g_mpe_chunk);
        /* the snapshot is complete: let the pool go before any of the work */
        unsigned long* ordk = 0;
        int snap = g_grm_snapshot && g_mpe_vs && g_mpe_g.node && g_mpe_chunk;
        if (snap) ordk = (unsigned long*)malloc((g_mpe_vs_n ? g_mpe_vs_n : 1) * sizeof *ordk);
        if (!ordk) snap = 0;
        if (snap){
            if (g_mph.mempool_sequence) mseq = g_mph.mempool_sequence();
            mpu();
            g_mpe_snap = 1;
        }
        if (g_mpe_vs){
            qsort(g_mpe_vs, g_mpe_vs_n, sizeof *g_mpe_vs, mpe_vs_cmp);
            for (long q=0;q<g_mpe_g.n;q++){
                long k = mpe_vs_find(g_mpe_g.node[q].txid);
                if (k >= 0){ g_mpe_vs[k].inf = q;
                             g_mpe_vs[k].vs = mpe_adj_vsize(g_mpe_vs[k].w, g_mpe_g.node[q].sigop_cost); }
            }
        }
        if (snap){
            for (unsigned long k=0;k<g_mpe_vs_n;k++) ordk[g_mpe_vs[k].ord] = k;
            for (unsigned long j=0;j<g_mpe_vs_n;j++){
                const mpe_vs_t* v = &g_mpe_vs[ordk[j]];
                char hx[65]; mpe_hex(hx, v->id);
                /* 2026-10-06: written as soon as it is built, and only its
                 * text kept (rj_freeze): the 68k entry trees were ~200 MB of
                 * the request arena for ~39 MB of reply */
                rj_mark mk = rj_arena_mark();
                rj_val* ent = rj_freeze(mpe_entry_obj(v->id, NULL, 0), mk);
                rj_obj_set(out, hx, ent);
            }
        } else {
            for (unsigned long i=0;i<n;i++){ mp_ent e;
                if (mp_slot(g_mph.mp,i,&e) != 1) continue;
                char hx[65];
                for (int k=0;k<32;k++){ unsigned char b=e.txid[31-k]; hx[k*2]=HEXD[b>>4]; hx[k*2+1]=HEXD[b&15]; }
                hx[64]=0;
                if (!verbose){ rj_arr_push(out, rj_str(hx)); continue; }
                /* the same builder getmempoolentry uses, under the same pool
                 * lock; frozen as the snapshot path's entries are */
                rj_mark mk = rj_arena_mark();
                rj_val* ent = rj_freeze(mpe_entry_obj(e.txid, e.tx, e.len), mk);
                rj_obj_set(out, hx, ent);
            }
        }
        g_mpe_snap = 0;
        free(ordk);
        free(g_mpe_chunk); g_mpe_chunk = 0;
        free(g_mpe_vs); g_mpe_vs = 0; g_mpe_vs_n = 0;
        mp_graph_free(&g_mpe_g);
        if (!snap){
            /* still inside the lock that covered the walk above */
            if (g_mph.mempool_sequence) mseq = g_mph.mempool_sequence();
            mpu();
        }
    }
    if (want_seq){
        rj_val* o = rj_obj();
        rj_obj_set(o, "txids", out);
        char nb[24]; snprintf(nb, sizeof nb, "%llu", mseq);
        rj_obj_set(o, "mempool_sequence", rj_num(nb));
        out = o;
    }
    *res = out;
    return 1;
}

/* getmempoolentry txid (Core rpc/mempool.cpp entryToJSON, documented field
 * set minus master's cluster-mempool extras). Field sources, honestly:
 *   vsize/weight     parsed from the stored tx bytes (BIP141).
 *   wtxid            sha256d over the FULL serialization (== txid for legacy).
 *   time             the accept-path arrival stamp (0 if unknown).
 *   height           NOT tracked at accept time -- reported 0, the same
 *                    documented-gap convention getpeerinfo uses.
 *   counts/fees      the tx-accept policy registry's graph, snapshotted under
 *                    mp_lock; ancestor/descendant SIZES are true BIP141 vsize
 *                    sums (each member's bytes re-read from the pool), unlike
 *                    the registry's raw-length bookkeeping.
 *   fees.modified    == fees.base (no prioritisetransaction).
 *   depends/spentby  direct graph edges, filtered to txs still in the pool.
 * Errors are Core-exact: -8 bad txid (same message shape), -5 not in pool. */
static void mpe_hex(char* dst, const unsigned char* internal){
    static const char* HEXD = "0123456789abcdef";
    for (int k=0;k<32;k++){ unsigned char b=internal[31-k]; dst[k*2]=HEXD[b>>4]; dst[k*2+1]=HEXD[b&15]; }
    dst[64]=0;
}
static long long pri_delta_of(const unsigned char txid[32]);
static rj_val* mpe_amount(unsigned long long sat){
    return rj_numf("%llu.%08llu", sat/100000000ULL, sat%100000000ULL);
}
static int mpe_snapshot_component(const unsigned char seed[32]);
static void mpe_snapshot_index(void);
static void mpe_tables_free(void);
static int cmd_getmempoolentry(const rj_val* params, rj_val** res, long* ec, const char** em){
    static __thread char embuf[256];
    if (!params || params->typ != RJ_ARR || params->nitems < 1){
        *ec = -1; *em = "getmempoolentry requires txid"; return 0; }
    if (params->items[0]->typ != RJ_STR)
        return rpc_wrong_type(ec, em, embuf, sizeof embuf, 1, "txid", params->items[0], "string");
    const char* hx = params->items[0]->str;
    size_t hl = strlen(hx);
    if (hl != 64){
        snprintf(embuf, sizeof embuf, "txid must be of length 64 (not %zu, for '%s')", hl, hx);
        *ec = -8; *em = embuf; return 0; }
    unsigned char txid[32];
    for (int i=0;i<32;i++){
        int a=srt_hex1(hx[i*2]), b=srt_hex1(hx[i*2+1]);
        if (a<0||b<0){ snprintf(embuf,sizeof embuf,"txid must be hexadecimal string (not '%s')",hx);
                       *ec=-8; *em=embuf; return 0; }
        txid[31-i]=(unsigned char)((a<<4)|b);           /* display -> internal */
    }
    if (!g_mph.mp || !g_mph.get){ *ec=-5; *em="Transaction not in mempool"; return 0; }

    mpl();
    unsigned long len=0;
    const unsigned char* tx = g_mph.get(g_mph.mp, txid, &len);
    if (!tx){ mpu(); *ec=-5; *em="Transaction not in mempool"; return 0; }
    /* 2026-10-09: rendered from a snapshot of the component, after the lock,
     * as verbose ancestors/descendants are (mpe_snapshot_component). Built
     * under the lock, the entry asked the registry once for itself, once per
     * ancestor and descendant and once per cluster member for its chunk --
     * each an O(pool) children-index rebuild -- and linearized the cluster
     * there too. On mainnet a client polling getmempoolentry held the lock
     * 3-18 ms a call, and three calls held it ~2.4 s each. At production
     * shape (test_rpc_chunk_scale 68000 1048576) the longest hold on a
     * 25-chain goes 10.4 -> 3.5 ms; the linearization now runs unlocked. */
    if (g_grm_snapshot && mpe_snapshot_component(txid)){
        mpu();
        g_mpe_snap = 1;
        mpe_snapshot_index();
        rj_val* so = mpe_vs_find(txid) >= 0 ? mpe_entry_obj(txid, NULL, 0) : NULL;
        mpe_tables_free();
        if (!so){ *ec=-5; *em="Transaction not in mempool"; return 0; }
        *res = so;
        return 1;
    }
    rj_val* o = mpe_entry_obj(txid, tx, len);
    mpu();
    *res = o;
    return 1;
}

/* The cluster layer's view of the pool during a BULK call: the same fields
 * mpc_lookup_here reads (modified fee, sigops-adjusted weight, direct edges),
 * taken from this call's one-pass graph and weight cache instead of one
 * registry walk per member. Edges are filtered to transactions still in the
 * pool -- the rule `depends`/`spentby` already apply -- so a stale registry
 * edge cannot fail the build. */
static int mpc_lookup_bulk(void* ctx, const unsigned char txid[32], mpc_entry* out)
{
    (void)ctx;
    long k = mpe_vs_find(txid);
    if (k < 0 || g_mpe_vs[k].inf < 0) return 0;
    long q = g_mpe_vs[k].inf;
    const mp_graph_node* inf = &g_mpe_g.node[q];
    const unsigned int* dep = mp_graph_depends(&g_mpe_g, q);
    const unsigned int* sb = mp_graph_spentby(&g_mpe_g, q);
    memset(out, 0, sizeof *out);
    long long modified = (long long)inf->fee + (g_mpe_snap ? g_mpe_vs[k].pri : pri_delta_of(txid));
    out->fee = modified < 0 ? 0 : (uint64_t)modified;
    { unsigned long long bps = g_mph.bytespersigop ? g_mph.bytespersigop() : 20;
      unsigned long long w = g_mpe_vs[k].w;
      unsigned long long sw = (unsigned long long)inf->sigop_cost * bps;
      out->weight = sw > w ? sw : w; }
    for (int i = 0; i < inf->n_depends && out->n_parents < MPC_MAX_CLUSTER; i++){
        const unsigned char* id = g_mpe_g.node[dep[i]].txid;
        if (mpe_vs_find(id) >= 0) memcpy(out->parents[out->n_parents++], id, 32); }
    for (int i = 0; i < inf->n_spentby && out->n_children < MPC_MAX_CLUSTER; i++){
        const unsigned char* id = g_mpe_g.node[sb[i]].txid;
        if (mpe_vs_find(id) >= 0) memcpy(out->children[out->n_children++], id, 32); }
    return 1;
}

/* The chunk `txid` belongs to in its cluster's linearization: Core's
 * GetMainChunkFeerate (txgraph), which entryToJSON reports as chunkweight
 * (sigops-adjusted WEIGHT, not vsize) and fees.chunk (the chunk's summed
 * MODIFIED fee). 1 with *fee and *weight set, 0 when there is no honest answer.
 *
 * Linearization: OPTIMAL (mpc_linearize_optimal, 2026-10-01), then Core's
 * PostLinearize for connected chunks (see mempool_cluster.h). The optimal
 * diagram is unique, so the chunk feerates here are Core's wherever Core's
 * spanning-forest search reaches its optimum. Until 2026-10-01 this was
 * ancestor-score greedy, and BlockYard's differential found it short of Core
 * in 2 of 246 clusters (5.03 sat/vB where Core had 5.70; 6.01 against 6.20).
 *
 * Under the pool lock (the caller holds it). With the bulk chunk cache the
 * first member to ask pays for the cluster and every other member reads the
 * answer: one build per cluster per call. */
static int mpe_chunk_of(const unsigned char txid[32], unsigned long long* fee,
                        unsigned long long* weight)
{
    int bulk = (g_mpe_chunk && g_mpe_g.node && g_mpe_vs);
    long self_k = bulk ? mpe_vs_find(txid) : -1;
    if (bulk && self_k >= 0 && g_mpe_chunk[self_k].st){
        if (g_mpe_chunk[self_k].st < 0) return 0;
        *fee = g_mpe_chunk[self_k].fee; *weight = g_mpe_chunk[self_k].weight;
        return 1;
    }
    mpc_cluster cl;                   /* ~4 KB + 1.5 KB, as getmempoolcluster */
    mpc_chunking ch;
    int lin[MPC_MAX_CLUSTER];
    g_mpe_cluster_builds++;
    int ok = mpc_build_cluster(0, (bulk && self_k >= 0) ? mpc_lookup_bulk : mpc_lookup_here,
                               txid, &cl) == 0
          && !cl.truncated && cl.n >= 1
          && mpc_linearize_optimal(&cl, lin) == 0        /* 2026-10-01: was ancestor-score greedy */
          && mpc_post_linearize(&cl, lin) == 0
          && mpc_chunk_linearization(&cl, lin, &ch) == 0;
    if (!ok){
        /* mark what was collected, so a >64 component is not rebuilt by
         * each of its members in turn */
        if (bulk){
            if (self_k >= 0) g_mpe_chunk[self_k].st = -1;
            for (int m = 0; m < cl.n; m++){ long k2 = mpe_vs_find(cl.txid[m]);
                if (k2 >= 0 && !g_mpe_chunk[k2].st) g_mpe_chunk[k2].st = -1; }
        }
        return 0;
    }
    int found = 0;
    for (int c = 0; c < ch.n; c++){
        for (int m = 0; m < cl.n; m++){
            if (!(ch.c[c].members & ((uint64_t)1 << m))) continue;
            if (!found && !memcmp(cl.txid[m], txid, 32)){
                *fee = ch.c[c].fee; *weight = ch.c[c].weight; found = 1; }
            if (bulk){ long k2 = mpe_vs_find(cl.txid[m]);
                if (k2 >= 0){ g_mpe_chunk[k2].fee = ch.c[c].fee;
                              g_mpe_chunk[k2].weight = ch.c[c].weight;
                              g_mpe_chunk[k2].st = 1; } }
        }
    }
    return found;
}

/* Build one getmempoolentry-shaped object (assumes mp_lock HELD; also the
 * per-member body of the verbose getmempoolancestors/-descendants forms). */
static rj_val* mpe_entry_obj(const unsigned char* txid, const unsigned char* tx, unsigned long len){
    rj_val* o = rj_obj();
    /* snapshot mode: tx is NULL and every input below comes from the call's
     * tables (copied under the pool lock); the lock is not held here */
    long sk = g_mpe_snap ? mpe_vs_find(txid) : -1;
    if (g_mpe_snap && sk < 0) return o;              /* not reachable: the walk is over the table */
    unsigned long w = g_mpe_snap ? g_mpe_vs[sk].w : mp_tx_weight(tx, len);

    mp_entry_info inf; int have_inf = 0;
    /* Prefer the one-pass graph when this call built one; otherwise ask per
     * txid. The FALLBACK MATTERS: the bulk build is skipped when the node
     * exposes no pol_graph_all and refused when its allocation fails, and
     * the first cut of this returned no graph at all in those cases -- it made
     * the per-txid branch conditional on there being no bulk cache, so a
     * verbose call with a cache but no graph silently dropped depends,
     * spentby and both counts. The suite caught it immediately. */
    long myinf = (g_mpe_vs && g_mpe_g.node) ? mpe_inf_lookup(txid) : -1;
    if (myinf >= 0){ mp_graph_expand(&g_mpe_g, myinf, &inf); have_inf = 1; }
    else if (!g_mpe_snap && g_mph.polstate && g_mph.pol_entry_info)
        have_inf = (int)g_mph.pol_entry_info(g_mph.polstate, txid, &inf);
    if (!have_inf) inf.sigop_cost = 0;
    /* Core v32.1 (#32800): emit vsize (deprecated alias for sigops-adjusted),
     * vsize_adjusted (sigops-adjusted policy vsize), and vsize_bip141 (raw BIP141). */
    unsigned long vs = mpe_adj_vsize(w, inf.sigop_cost);
    unsigned long vs_bip141 = (w + 3UL) / 4UL;
    rj_obj_set(o, "vsize", rj_numf("%lu", vs));
    rj_obj_set(o, "vsize_adjusted", rj_numf("%lu", vs));
    rj_obj_set(o, "vsize_bip141", rj_numf("%lu", vs_bip141));
    rj_obj_set(o, "weight", rj_numf("%lu", w));
    rj_obj_set(o, "time", rj_numf("%ld", g_mpe_snap ? g_mpe_vs[sk].tm
                                          : (g_mph.time_of ? g_mph.time_of(txid) : 0)));
    /* Core: the chain height when the tx entered the pool (CTxMemPoolEntry
     * entryHeight; a mempool.dat reload enters at the height then). It was
     * the constant 0 until 2026-11-06 ("entry height untracked"). */
    rj_obj_set(o, "height", rj_numf("%ld", g_mpe_snap ? g_mpe_vs[sk].ht
                                            : (g_mph.height_of ? g_mph.height_of(txid) : 0)));

    /* ancestor/descendant sums of the same entry size, over set members
     * STILL IN THE POOL; bip125-replaceable over the same ancestor set */
    unsigned long long anc_vs=0, desc_vs=0; int anc_n=0, desc_n=0, rbf = 0;
    if (have_inf){
        for (int i=0;i<inf.n_anc;i++){
            unsigned long v = mpe_member_vsize(inf.anc[i], txid, &inf);
            if (!v) continue;
            anc_vs += v; anc_n++;
            if (!rbf && mpe_member_rbf(inf.anc[i]) == 1) rbf = 1;
        }
        for (int i=0;i<inf.n_desc;i++){
            unsigned long v = mpe_member_vsize(inf.desc[i], txid, &inf);
            if (v){ desc_vs += v; desc_n++; } }
    } else { anc_n=1; desc_n=1; anc_vs=desc_vs=vs; }
    /* Core's IsRBFOptIn: the tx signals itself, or an unconfirmed ancestor
     * does (the set above holds self as well). Full-RBF does not enter into
     * it -- v31.1 reports signalling, not replaceability under its policy. */
    if (!rbf) rbf = g_mpe_snap ? g_mpe_vs[sk].rbf : mp_tx_signals_rbf(tx, len);
    rj_obj_set(o, "descendantcount", rj_numf("%d", desc_n));
    rj_obj_set(o, "descendantsize", rj_numf("%llu", desc_vs));
    rj_obj_set(o, "ancestorcount", rj_numf("%d", anc_n));
    rj_obj_set(o, "ancestorsize", rj_numf("%llu", anc_vs));

    { unsigned char wt[32]; char whx[65];
      if (g_mpe_snap) mpe_hex(whx, g_mpe_vs[sk].wtxid);
      else if (g_mph.sha256d){ g_mph.sha256d(wt, tx, len); mpe_hex(whx, wt); }
      else mpe_hex(whx, txid);                       /* degrade: txid */
      rj_obj_set(o, "wtxid", rj_str(whx)); }

    { rj_val* fees = rj_obj();
      unsigned long long base = have_inf ? inf.fee : 0;
      long long modified = (long long)base + (g_mpe_snap ? g_mpe_vs[sk].pri : pri_delta_of(txid));   /* prioritisetransaction */
      long long am = modified < 0 ? -modified : modified;
      rj_obj_set(fees, "base", mpe_amount(base));
      rj_obj_set(fees, "modified", rj_numf("%s%lld.%08lld", modified<0?"-":"", am/100000000LL, am%100000000LL));
      rj_obj_set(fees, "ancestor", mpe_amount(have_inf ? inf.anc_fee : base));
      rj_obj_set(fees, "descendant", mpe_amount(have_inf ? inf.desc_fee : base));
      /* Core's adjusted weight: max(weight, sigop_cost * bytes_per_sigop)
       * (policy.cpp GetSigOpsAdjustedWeight) -- `vsize` above is this over
       * 4, rounded up. */
      { unsigned long long bps = g_mph.bytespersigop ? g_mph.bytespersigop() : 20;
        unsigned long long adjw = w;
        if (have_inf){ unsigned long long sw = (unsigned long long)inf.sigop_cost * bps;
                       if (sw > adjw) adjw = sw; }
        /* A SINGLETON cluster -- no unconfirmed parents, no unconfirmed
         * children -- is its own chunk, so chunkweight and fees.chunk are
         * determined with no linearization at all. Both counts include the tx
         * itself, so 1 and 1 is the lone-transaction case. */
        if (have_inf && inf.n_anc == 1 && inf.n_desc == 1){
            rj_obj_set(o, "chunkweight", rj_numf("%llu", adjw));
            rj_obj_set(fees, "chunk", rj_numf("%s%lld.%08lld",
                       modified<0?"-":"", am/100000000LL, am%100000000LL));
        } else if (have_inf){
            /* A member of a real cluster: the chunk this transaction lands in
             * when its cluster is linearized and chunked (mpe_chunk_of).
             *
             * 2026-09-19: on BOTH paths. Until today this branch ran only for
             * a single getmempoolentry, and bulk getrawmempool omitted the two
             * keys for every cluster member -- 71,710 of 79,626 production
             * entries -- because building a cluster per entry there would have
             * been quadratic. The bulk call now carries a per-call chunk cache:
             * the first member of a cluster to be rendered linearizes it and
             * records the answer for EVERY member, so the whole call costs one
             * linearization per cluster. The keys are omitted only where no
             * honest answer exists: a component beyond the 64-transaction
             * bound, or a graph that does not build. */
            unsigned long long cf = 0, cw = 0;
            if (mpe_chunk_of(txid, &cf, &cw)){
                rj_obj_set(o, "chunkweight", rj_numf("%llu", cw));
                rj_obj_set(fees, "chunk", mpe_amount(cf));
            }
        } }
      rj_obj_set(o, "fees", fees); }

    { rj_val* dep = rj_arr();
      if (have_inf) for (int i=0;i<inf.n_depends;i++){ unsigned long l2=0;
          int here = g_mpe_vs ? (mpe_vs_lookup(inf.depends[i]) != 0) : (g_mph.get(g_mph.mp, inf.depends[i], &l2) != 0);
          if (here){ char h2[65]; mpe_hex(h2, inf.depends[i]); rj_arr_push(dep, rj_str(h2)); } }
      rj_obj_set(o, "depends", dep); }
    { rj_val* sb = rj_arr();
      if (have_inf) for (int i=0;i<inf.n_spentby;i++){ unsigned long l2=0;
          int here = g_mpe_vs ? (mpe_vs_lookup(inf.spentby[i]) != 0) : (g_mph.get(g_mph.mp, inf.spentby[i], &l2) != 0);
          if (here){ char h2[65]; mpe_hex(h2, inf.spentby[i]); rj_arr_push(sb, rj_str(h2)); } }
      rj_obj_set(o, "spentby", sb); }
    /* Core v32.1 (#34911): deprecated bip125-replaceable removed by default. */
    (void)rbf;
    /* Core: "initial broadcast not yet acknowledged by any peers" -- one of
     * this node's own submissions that no peer has fetched yet (the
     * unbroadcast set, daemon/mempool_cfg.c). The constant false until
     * 2026-11-06. */
    rj_obj_set(o, "unbroadcast", rj_bool(g_mpe_snap ? g_mpe_vs[sk].ub
                                          : (g_mph.unbroadcast_of ? g_mph.unbroadcast_of(txid) : 0)));
    return o;
}

/* ---- 2026-10-06: the relatives' snapshot ------------------------------------
 * Verbose getmempoolancestors / getmempooldescendants render up to 63 entries
 * with mpe_entry_obj. Without the bulk tables every one of them asked the
 * registry per txid -- its own node, then each ancestor's and descendant's for
 * the size sums, then each cluster member's for the chunk -- and each such
 * mpool_policy_entry_info call rebuilds the registry's children index, O(pool).
 * All of it, and the JSON, ran under the pool lock: set x cluster x pool.
 *
 * Instead, under the lock: walk the transaction's connected component (the
 * only nodes any of those lookups can reach) once, one entry_info per node,
 * and copy each pool-present node's inputs into the same per-call tables the
 * bulk getrawmempool path fills (g_mpe_vs / g_mpe_g / g_mpe_chunk). Then
 * the caller releases the lock and renders in snapshot mode. A component
 * larger than MPE_REL_CAP, or an allocation that fails, returns 0 and the
 * caller keeps the old all-under-the-lock path (the answer is the same; the
 * cap only bounds the walk -- the cluster limit is 64, so it is not reached
 * on a policy-respecting pool). Caller holds the pool lock. */
#define MPE_REL_CAP 256
static int mpe_snapshot_component(const unsigned char seed[32]){
    if (!g_mph.polstate || !g_mph.pol_entry_info || !g_mph.get) return 0;
    unsigned char (*ids)[32] = (unsigned char (*)[32])malloc((size_t)MPE_REL_CAP * 32);
    mp_entry_info* e = (mp_entry_info*)malloc(sizeof *e);   /* one scratch record */
    mpe_vs_t* vs = (mpe_vs_t*)malloc((size_t)MPE_REL_CAP * sizeof *vs);
    mp_graph g; memset(&g, 0, sizeof g);
    /* each popped node's header and its members' txids, until every node is
     * known: the graph stores a member as its node's index (2026-10-07) */
    typedef struct { unsigned long long fee, size, anc_fee, anc_size, desc_fee; unsigned int sigop_cost;
                     int n_depends, n_spentby, n_anc, n_desc; unsigned long off; } pend_t;
    pend_t* pd = (pend_t*)malloc((size_t)MPE_REL_CAP * sizeof *pd);
    unsigned char (*pm)[32] = NULL; unsigned long npm = 0, cpm = 0;
    if (!ids || !e || !vs || !pd){ free(ids); free(e); free(vs); free(pd); return 0; }
    /* breadth-first over depends + spentby; ids[] is the queue and the seen
     * set, and each registry node joins the graph, in the order popped */
    int nq = 0, npd = 0;
    unsigned char (*nid)[32] = (unsigned char (*)[32])malloc((size_t)MPE_REL_CAP * 32);   /* node txids */
    if (!nid){ free(ids); free(e); free(vs); free(pd); return 0; }
#define MPE_COMP_FAIL() do { free(ids); free(e); free(vs); free(pd); free(pm); free(nid); mp_graph_free(&g); return 0; } while (0)
    memcpy(ids[nq++], seed, 32);
    for (int h = 0; h < nq; h++){
        if (g_mph.pol_entry_info(g_mph.polstate, ids[h], e) != 1) continue;
        { unsigned long k = (unsigned long)e->n_depends + e->n_spentby + e->n_anc + e->n_desc;
          if (npm + k > cpm){
              unsigned long c2 = cpm ? cpm * 2 : 1024; while (c2 < npm + k) c2 *= 2;
              unsigned char (*m2)[32] = (unsigned char (*)[32])realloc(pm, (size_t)c2 * 32);
              if (!m2) MPE_COMP_FAIL();
              pm = m2; cpm = c2;
          }
          pend_t* d = &pd[npd];
          d->fee = e->fee; d->size = e->size; d->sigop_cost = e->sigop_cost;
          d->anc_fee = e->anc_fee; d->anc_size = e->anc_size; d->desc_fee = e->desc_fee;
          d->n_depends = e->n_depends; d->n_spentby = e->n_spentby;
          d->n_anc = e->n_anc; d->n_desc = e->n_desc;
          d->off = npm;
          memcpy(pm + npm, e->depends, (size_t)e->n_depends * 32); npm += (unsigned long)e->n_depends;
          memcpy(pm + npm, e->spentby, (size_t)e->n_spentby * 32); npm += (unsigned long)e->n_spentby;
          memcpy(pm + npm, e->anc, (size_t)e->n_anc * 32);         npm += (unsigned long)e->n_anc;
          memcpy(pm + npm, e->desc, (size_t)e->n_desc * 32);       npm += (unsigned long)e->n_desc;
          memcpy(nid[npd], ids[h], 32);
          npd++; }
        for (int side = 0; side < 2; side++){
            int ne = side ? e->n_spentby : e->n_depends;
            unsigned char (*ed)[32] = side ? e->spentby : e->depends;
            for (int j = 0; j < ne; j++){
                int seen = 0;
                for (int q = 0; q < nq && !seen; q++) seen = !memcmp(ids[q], ed[j], 32);
                if (seen) continue;
                if (nq >= MPE_REL_CAP) MPE_COMP_FAIL();
                memcpy(ids[nq++], ed[j], 32);
            }
        }
    }
    /* every node is known: resolve each member to its node and build the
     * graph. A member that is not a node (outside what the walk reached)
     * cannot be stored; the caller then keeps the old path, whose answer
     * is the same -- every reader skips a member the tables lack. */
    { unsigned int idx[4 * MPE_MAX_SET];
      for (int q = 0; q < npd; q++){
          const pend_t* d = &pd[q];
          unsigned long k = (unsigned long)d->n_depends + d->n_spentby + d->n_anc + d->n_desc;
          for (unsigned long j = 0; j < k; j++){
              int f = -1;
              for (int r = 0; r < npd && f < 0; r++) if (!memcmp(nid[r], pm[d->off + j], 32)) f = r;
              if (f < 0) MPE_COMP_FAIL();
              idx[j] = (unsigned int)f;
          }
          /* e, the scratch record, carries the header (its arrays are not read) */
          e->fee = d->fee; e->size = d->size; e->sigop_cost = d->sigop_cost;
          e->anc_fee = d->anc_fee; e->anc_size = d->anc_size; e->desc_fee = d->desc_fee;
          e->n_depends = d->n_depends; e->n_spentby = d->n_spentby; e->n_anc = d->n_anc; e->n_desc = d->n_desc;
          if (mp_graph_append(&g, nid[q], e, idx) != 0) MPE_COMP_FAIL();
      } }
#undef MPE_COMP_FAIL
    free(pd); free(pm); free(nid);
    /* the registry nodes are g.node[0..g.n), in the order they were
     * popped. Now the pool's side of each. */
    free(e);
    unsigned long nv = 0;
    for (long i = 0; i < g.n; i++){
        const unsigned char* id = g.node[i].txid;
        unsigned long len = 0;
        const unsigned char* tx = g_mph.get(g_mph.mp, id, &len);
        if (!tx) continue;                               /* stale registry node: not rendered, not summed */
        mpe_vs_t* v = &vs[nv];
        memcpy(v->id, id, 32);
        v->w = mp_tx_weight(tx, len);
        v->rbf = (unsigned char)mp_tx_signals_rbf(tx, len);
        v->vs = (v->w + 3) / 4;
        v->inf = -1;
        if (g_mph.sha256d) g_mph.sha256d(v->wtxid, tx, len); else memcpy(v->wtxid, id, 32);
        v->tm = g_mph.time_of ? g_mph.time_of(id) : 0;
        v->ht = g_mph.height_of ? g_mph.height_of(id) : 0;
        v->ub = g_mph.unbroadcast_of ? g_mph.unbroadcast_of(id) : 0;
        v->pri = pri_delta_of(id);
        v->ord = nv;
        nv++;
    }
    mpe_chunk_t* ch = (mpe_chunk_t*)calloc(nv ? nv : 1, sizeof *ch);
    free(ids);
    if (!ch){ free(vs); mp_graph_free(&g); return 0; }
    g_mpe_vs = vs; g_mpe_vs_n = nv;
    g_mpe_g = g;
    g_mpe_chunk = ch;
    return 1;
}
/* after the lock: sort the snapshot and pair each pool entry with its node */
static void mpe_snapshot_index(void){
    qsort(g_mpe_vs, g_mpe_vs_n, sizeof *g_mpe_vs, mpe_vs_cmp);
    for (long q = 0; q < g_mpe_g.n; q++){
        long k = mpe_vs_find(g_mpe_g.node[q].txid);
        if (k >= 0){ g_mpe_vs[k].inf = q;
                     g_mpe_vs[k].vs = mpe_adj_vsize(g_mpe_vs[k].w, g_mpe_g.node[q].sigop_cost); }
    }
}
static void mpe_tables_free(void){
    g_mpe_snap = 0;
    free(g_mpe_chunk); g_mpe_chunk = 0;
    free(g_mpe_vs); g_mpe_vs = 0; g_mpe_vs_n = 0;
    mp_graph_free(&g_mpe_g);
}

/* getmempoolancestors / getmempooldescendants (Core rpc/mempool.cpp): the
 * tx's transitive in-mempool ancestors (txs it depends on) or descendants
 * (txs depending on it), EXCLUDING the tx itself -- verified live on the
 * oracle. Non-verbose: array of txids; verbose: object keyed by txid with
 * the same entry shape as getmempoolentry. Same -8/-5 error parity. The set
 * comes from the same mp_lock'd mpool_policy_entry_info snapshot the entry
 * uses, filtered to members still in the structural pool. */
static int cmd_mpe_relatives(const rj_val* params, rj_val** res, long* ec, const char** em,
                             int want_desc){
    static __thread char embuf[256];
    if (!params || params->typ != RJ_ARR || params->nitems < 1){
        *ec = -1; *em = want_desc ? "getmempooldescendants requires txid"
                                  : "getmempoolancestors requires txid"; return 0; }
    if (params->items[0]->typ != RJ_STR)
        return rpc_wrong_type(ec, em, embuf, sizeof embuf, 1, "txid", params->items[0], "string");
    const char* hx = params->items[0]->str;
    size_t hl = strlen(hx);
    if (hl != 64){
        snprintf(embuf, sizeof embuf, "txid must be of length 64 (not %zu, for '%s')", hl, hx);
        *ec = -8; *em = embuf; return 0; }
    unsigned char txid[32];
    for (int i=0;i<32;i++){
        int a=srt_hex1(hx[i*2]), b=srt_hex1(hx[i*2+1]);
        if (a<0||b<0){ snprintf(embuf,sizeof embuf,"txid must be hexadecimal string (not '%s')",hx);
                       *ec=-8; *em=embuf; return 0; }
        txid[31-i]=(unsigned char)((a<<4)|b);
    }
    int verbose = 0;
    if (params->nitems >= 2 && params->items[1]->typ == RJ_BOOL &&
        params->items[1]->str && params->items[1]->str[0]=='1') verbose = 1;
    if (!g_mph.mp || !g_mph.get){ *ec=-5; *em="Transaction not in mempool"; return 0; }

    mpl();
    unsigned long len=0;
    if (!g_mph.get(g_mph.mp, txid, &len)){ mpu(); *ec=-5; *em="Transaction not in mempool"; return 0; }

    mp_entry_info inf; int have_inf = 0;
    if (g_mph.polstate && g_mph.pol_entry_info)
        have_inf = (int)g_mph.pol_entry_info(g_mph.polstate, txid, &inf);
    rj_val* out = verbose ? rj_obj() : rj_arr();
    /* 2026-10-06: verbose renders from a snapshot of the component, after
     * the lock (mpe_snapshot_component); non-verbose is a list of txids and
     * stays as it was */
    if (have_inf && verbose && g_grm_snapshot && mpe_snapshot_component(txid)){
        mpu();
        g_mpe_snap = 1;
        mpe_snapshot_index();
        int n = want_desc ? inf.n_desc : inf.n_anc;
        unsigned char (*set)[32] = want_desc ? inf.desc : inf.anc;
        for (int i=0;i<n;i++){
            if (!memcmp(set[i], txid, 32)) continue;         /* EXCLUDING self */
            if (mpe_vs_find(set[i]) < 0) continue;           /* stale registry entry */
            char h2[65]; mpe_hex(h2, set[i]);
            rj_obj_set(out, h2, mpe_entry_obj(set[i], NULL, 0));
        }
        mpe_tables_free();
        *res = out;
        return 1;
    }
    if (have_inf){
        int n = want_desc ? inf.n_desc : inf.n_anc;
        unsigned char (*set)[32] = want_desc ? inf.desc : inf.anc;
        for (int i=0;i<n;i++){
            if (!memcmp(set[i], txid, 32)) continue;         /* EXCLUDING self */
            unsigned long l2=0;
            const unsigned char* t2 = g_mph.get(g_mph.mp, set[i], &l2);
            if (!t2) continue;                               /* stale registry entry */
            char h2[65]; mpe_hex(h2, set[i]);
            if (verbose) rj_obj_set(out, h2, mpe_entry_obj(set[i], t2, l2));
            else         rj_arr_push(out, rj_str(h2));
        }
    }
    mpu();
    *res = out;
    return 1;
}
static int cmd_getmempoolancestors(const rj_val* params, rj_val** res, long* ec, const char** em){
    return cmd_mpe_relatives(params, res, ec, em, 0);
}
static int cmd_getmempooldescendants(const rj_val* params, rj_val** res, long* ec, const char** em){
    return cmd_mpe_relatives(params, res, ec, em, 1);
}

/* ==== fee estimation: estimatesmartfee / estimaterawfee =================
 * Core rpc/fees.cpp over daemon/fee_estimator.c (the CBlockPolicyEstimator
 * port). The estimator lives in the mempool hooks' `feeest` region; the
 * functions are WEAK externs so rpc_node.o keeps its no-link-fanout
 * property (test binaries without fee_estimator.c see NULL and answer the
 * way a fresh estimator does: "Insufficient data", blocks 0). */
#include "daemon/fee_estimator.h"
extern unsigned long long fest_estimate_smart(const void*, int, int, int*, fest_result_t*) __attribute__((weak));
extern unsigned long long fest_estimate_raw(const void*, int, double, int, fest_result_t*) __attribute__((weak));
extern unsigned fest_highest_target(const void*, int) __attribute__((weak));

/* Core ParseConfirmTarget: "Invalid conf_target, must be between 1 and <max>" */
/* position 1's arity alone, so a caller can collect a LATER position's type
 * error alongside this one's before any value work (see cmd_estimaterawfee) */
static int fee_parse_target_arity(const rj_val* params, const char* method,
                                  long* ec, const char** em){
    if (!params || params->typ != RJ_ARR || params->nitems < 1){
        static char ubuf[96];
        snprintf(ubuf, sizeof ubuf, "%s requires conf_target", method);
        *ec = -1; *em = ubuf; return 0; }
    return 1;
}
static int fee_parse_target(const rj_val* params, const char* method, unsigned max_target,
                            long* ec, const char** em, int* out){
    static char msg[256];
    if (!fee_parse_target_arity(params, method, ec, em)) return 0;
    const rj_val* v = params->items[0];
    if (v->typ != RJ_NUM){
        rj_typeerrs te; rj_typeerr_init(&te);
        rj_typeerr_add(&te, 1, "conf_target", v, "number");
        rj_typeerr_fail(&te, ec, em); return 0; }
    long t = atol(v->str);
    if (t < 1 || (unsigned long)t > max_target){
        snprintf(msg, sizeof msg, "Invalid conf_target, must be between 1 and %u", max_target);
        *ec = -8; *em = msg; return 0; }
    *out = (int)t;
    return 1;
}
static rj_val* fee_btc_per_kvb(unsigned long long satkvb){
    return rj_numf("%llu.%08llu", satkvb / 100000000ULL, satkvb % 100000000ULL);   /* ValueFromAmount */
}
static rj_val* fee_dbl(double v){ return rj_numf("%.16g", v); }   /* UniValue: setprecision(16) */
/* C round(): half away from zero. Beyond 2^53 a double has no fraction to
 * round (the INF bucket bound is 1e99 -- a cast would overflow to 0). */
static double fee_round(double v){
    if (v >= 9007199254740992.0 || v <= -9007199254740992.0) return v;
    return v < 0 ? -(double)(unsigned long long)(-v + 0.5) : (double)(unsigned long long)(v + 0.5);
}

static int cmd_estimatesmartfee(const rj_val* params, rj_val** res, long* ec, const char** em){
    const void* fe = g_mph.feeest;
    unsigned max_target = (fe && fest_highest_target) ? fest_highest_target(fe, FEST_LONG) : 1008u;
    int target = 0;
    if (!fee_parse_target(params, "estimatesmartfee", max_target, ec, em, &target)) return 0;
    int conservative = 0;
    if (params->nitems >= 2 && params->items[1]->typ != RJ_NULL){
        const rj_val* mv = params->items[1];
        if (mv->typ != RJ_STR){ *ec = -3; *em = "JSON value is not a string as expected"; return 0; }
        /* FeeModeFromString: case-insensitive over unset/economical/conservative */
        char lo[16]; size_t i = 0;
        for (; mv->str[i] && i + 1 < sizeof lo; i++) lo[i] = (char)(mv->str[i] >= 'A' && mv->str[i] <= 'Z' ? mv->str[i] + 32 : mv->str[i]);
        lo[i] = 0;
        if (mv->str[i] || (strcmp(lo, "unset") && strcmp(lo, "economical") && strcmp(lo, "conservative"))){
            *ec = -8; *em = "Invalid estimate_mode parameter, must be one of: \"unset\", \"economical\", \"conservative\"";
            return 0; }
        conservative = !strcmp(lo, "conservative");
    }
    int returned = 0; unsigned long long feerate = 0;
    if (fe && fest_estimate_smart){
        mpl();
        feerate = fest_estimate_smart(fe, target, conservative, &returned, 0);
        mpu();
    }
    rj_val* o = rj_obj();
    if (feerate != 0){
        /* max(estimate, mempool min fee, min relay feerate) */
        unsigned long long minpool = 0;
        if (g_mph.polstate && g_mph.min_fee){ mpl(); minpool = g_mph.min_fee(g_mph.polstate); mpu(); }
        unsigned long long minrelay = g_mph.min_relay_satkvb ? g_mph.min_relay_satkvb : 100ULL;
        if (minpool > feerate) feerate = minpool;
        if (minrelay > feerate) feerate = minrelay;
        rj_obj_set(o, "feerate", fee_btc_per_kvb(feerate));
    } else {
        rj_val* errs = rj_arr();
        rj_arr_push(errs, rj_str("Insufficient data or no feerate found"));
        rj_obj_set(o, "errors", errs);
    }
    rj_obj_set(o, "blocks", rj_numf("%d", returned));
    *res = o;
    return 1;
}

static rj_val* fee_bucket_obj(const fest_bucket_t* b){
    rj_val* o = rj_obj();
    rj_obj_set(o, "startrange", fee_dbl(fee_round(b->start)));
    rj_obj_set(o, "endrange", fee_dbl(fee_round(b->end)));
    rj_obj_set(o, "withintarget", fee_dbl(fee_round(b->within_target * 100.0) / 100.0));
    rj_obj_set(o, "totalconfirmed", fee_dbl(fee_round(b->total_confirmed * 100.0) / 100.0));
    rj_obj_set(o, "inmempool", fee_dbl(fee_round(b->in_mempool * 100.0) / 100.0));
    rj_obj_set(o, "leftmempool", fee_dbl(fee_round(b->left_mempool * 100.0) / 100.0));
    return o;
}
/* estimaterawfee conf_target (threshold=0.95): one object per horizon that
 * tracks the target -- feerate/decay/scale/pass[/fail], or on no answer
 * decay/scale/fail/errors -- with Core's rounding (rpc/fees.cpp). */
static int cmd_estimaterawfee(const rj_val* params, rj_val** res, long* ec, const char** em){
    const void* fe = g_mph.feeest;
    unsigned max_target = (fe && fest_highest_target) ? fest_highest_target(fe, FEST_LONG) : 1008u;
    int target = 0;
    /* threshold's TYPE settles before conf_target's RANGE: `estimaterawfee 0
     * "x"` reports Position 2 (threshold), not the out-of-range target.
     * Measured against v31.1, 2026-09-15. fee_parse_target checks position 1's
     * type first (lower position wins) and its range second, so the threshold
     * check sits between the two -- which is why it is not simply hoisted
     * above the call. */
    double threshold = 0.95;
    const rj_val* tv = (params && params->typ == RJ_ARR && params->nitems >= 2 &&
                        params->items[1]->typ != RJ_NULL) ? params->items[1] : 0;
    if (!fee_parse_target_arity(params, "estimaterawfee", ec, em)) return 0;
    { rj_typeerrs te; rj_typeerr_init(&te);
      if (params->items[0]->typ != RJ_NUM)
          rj_typeerr_add(&te, 1, "conf_target", params->items[0], "number");
      if (tv && tv->typ != RJ_NUM)
          rj_typeerr_add(&te, 2, "threshold", tv, "number");
      if (rj_typeerr_fail(&te, ec, em)) return 0; }
    if (!fee_parse_target(params, "estimaterawfee", max_target, ec, em, &target)) return 0;
    if (tv) threshold = atof(tv->str);
    if (threshold < 0 || threshold > 1){ *ec = -8; *em = "Invalid threshold"; return 0; }
    static const char* const names[3] = { "short", "medium", "long" };
    static const unsigned defaults[3] = { 12u, 48u, 1008u };
    rj_val* o = rj_obj();
    for (int h = 0; h < 3; h++){
        unsigned hi = (fe && fest_highest_target) ? fest_highest_target(fe, h) : defaults[h];
        if ((unsigned)target > hi) continue;
        fest_result_t r; memset(&r, 0, sizeof r);
        r.pass.start = r.pass.end = r.fail.start = r.fail.end = -1;
        unsigned long long feerate = 0;
        if (fe && fest_estimate_raw){ mpl(); feerate = fest_estimate_raw(fe, target, threshold, h, &r); mpu(); }
        else { r.decay = h == 0 ? 0.962 : h == 1 ? 0.9952 : 0.99931; r.scale = h == 0 ? 1 : h == 1 ? 2 : 24; }
        rj_val* ho = rj_obj();
        if (feerate != 0){
            rj_obj_set(ho, "feerate", fee_btc_per_kvb(feerate));
            rj_obj_set(ho, "decay", fee_dbl(r.decay));
            rj_obj_set(ho, "scale", rj_numf("%u", r.scale));
            rj_obj_set(ho, "pass", fee_bucket_obj(&r.pass));
            if (r.fail.start != -1) rj_obj_set(ho, "fail", fee_bucket_obj(&r.fail));
        } else {
            rj_obj_set(ho, "decay", fee_dbl(r.decay));
            rj_obj_set(ho, "scale", rj_numf("%u", r.scale));
            rj_obj_set(ho, "fail", fee_bucket_obj(&r.fail));
            rj_val* errs = rj_arr();
            rj_arr_push(errs, rj_str("Insufficient data or no feerate found which meets threshold"));
            rj_obj_set(ho, "errors", errs);
        }
        rj_obj_set(o, names[h], ho);
    }
    *res = o;
    return 1;
}

/* submitblock (BIP22): decode the hex block and stage it into the shared
 * block channel; the download worker -- the only process that owns chain
 * state -- evaluates it (daemon/blk_submit.c) and acks. Result null on
 * accept, else a BIP22 reason string. -22 "Block decode failed" for
 * malformed hex, exactly like Core. The worker polls at its loop top, so a
 * node deep in catch-up may not answer within the window: reported as an
 * honest timeout (-4), never a fabricated verdict. */
#define SBK_WAIT_MS   90000
#define SBK_POLL_US   3000
/* Shared stager for submitblock AND getblocktemplate's proposal mode: hex ->
 * the cross-process channel, wait for the worker's ack. Returns 1 result-ok
 * (result/reason filled), -2 decode, -1 unavailable, -3 timeout. */
static long sbk_stage(const char* hex, int proposal, int* result,
                      char* reason, unsigned long rcap){
    size_t hl = strlen(hex);
    if ((hl & 1) || hl/2 < 81 || hl/2 > RPC_BLKSUBMIT_MAX) return -2;
    unsigned long n = (unsigned long)(hl/2);
    if (!g_status_rw) return -1;

    submit_lock();
    node_status_t* st = g_status_rw;
    for (unsigned long i = 0; i < n; i++){
        int hi = srt_hex1(hex[i*2]), lo = srt_hex1(hex[i*2+1]);
        if (hi < 0 || lo < 0){ submit_unlock(); return -2; }
        st->blk_submit_buf[i] = (unsigned char)((hi<<4)|lo);
    }
    st->blk_submit_len = n;
    st->blk_submit_result = 0;
    st->blk_submit_proposal = proposal;
    st->blk_submit_reason[0] = 0;
    unsigned long long myseq = st->blk_submit_seq + 1;
    __sync_synchronize();
    st->blk_submit_seq = myseq;

    int waited = 0, done = 0;
    while (waited < SBK_WAIT_MS*1000){
        if (st->blk_submit_ack == myseq){ __atomic_thread_fence(__ATOMIC_ACQUIRE);   /* ARM64: the result/reason loads after the ack (the worker fenced before publishing it) */
            *result = st->blk_submit_result;
            if (reason && rcap){
                unsigned long rl = rcap < sizeof st->blk_submit_reason ? rcap : sizeof st->blk_submit_reason;
                memcpy(reason, (const void*)st->blk_submit_reason, rl);
                reason[rl - 1] = 0;
            }
            done = 1; break;
        }
        struct timespec ts = {0, SBK_POLL_US*1000L}; nanosleep(&ts, NULL);
        waited += SBK_POLL_US;
    }
    submit_unlock();
    return done ? 1 : -3;
}

/* rpc_chain's getblocktemplate proposal hook (rpc_chain_set_proposal).
 * 1 valid / 0 reason / -2 decode / -3 timeout / -1 unavailable. */
long rpc_node_submit_proposal(const char* hex, char* reason, unsigned long rcap){
    int result = 0;
    long r = sbk_stage(hex, 1, &result, reason, rcap);
    if (r != 1) return r;
    return result == 1 ? 1 : 0;
}

#include "rpc_node_submit.h"

/* ---- bmcgetdownloadinfo (2026-09-10) ---------------------------------------
 * The parallel download's live state: which worker holds which peer, what
 * each is pulling and at what rate, and the window state that explains why
 * the tail is or is not moving.
 *
 * Core has NO counterpart, by construction. Its block download is 8 outbound
 * peers driven from one ThreadMessageHandler thread, so there is no worker to
 * report; here node_ibd_blocks_s blocks for the length of a chunk and cannot
 * multiplex, so each downloading peer is a forked process and the mapping
 * worker -> peer -> chunk -> rate is the only way to see what the sync is
 * doing. getpeerinfo shows the peers; it cannot show the window, the tail,
 * the adaptive stall timeout or the ban list, which is what an operator (and
 * bmcmonitor) needs when a sync slows down.
 *
 * NAMING (operator's rule, 2026-09-10): every command of ours is prefaced
 * bmc*. That also satisfies the reason the bmc.* config keys carry the
 * prefix -- a Core name must carry Core's exact semantics, so a call Core
 * does not have must not take a name Core might later use.
 *
 * A consumer whose RPC allowlist is default-deny over read-shaped prefixes
 * (bmcmonitor's server/rpc/allowlist.js) admits this by allowing "bmcget"
 * and "bmclist", NOT a bare "bmc": the marker plus a read verb keeps the
 * guard its own comment asks for, since a future bmcset* still fails to
 * match. Fields are plain snake_case and stable; a monitor differences the
 * counters itself.
 *
 * Answers {"active": false} outside a parallel download rather than failing,
 * so a poller can call it unconditionally. */

/* ---- bmcgetmempooljournal (2026-09-16) -------------------------------------
 * The mempool DEPARTURE journal. Core has no counterpart: when a transaction
 * leaves the pool without being mined -- evicted because the pool hit
 * -maxmempool, expired after -mempoolexpiry, or replaced -- Core forgets it,
 * so an explorer built on it cannot say what became of a transaction a user
 * broadcast. It shows a gap, or a "ghost" that was there and then was not.
 * daemon/mempool_journal.c records one bounded row per departure.
 *
 *   bmcgetmempooljournal                 -> stats + the most recent departures
 *   bmcgetmempooljournal <txid>          -> that transaction's latest departure
 *   bmcgetmempooljournal <count>         -> the most recent <count>
 *
 * Amounts are satoshis (this is an extension, not a Core-shaped reply, so it
 * uses the unit the record holds rather than Core's decimal BTC strings). */
static void mpj_hex_rev(char out[65], const unsigned char h[32]){
    static const char* D = "0123456789abcdef";
    for (int i = 0; i < 32; i++){ unsigned char b = h[31-i]; out[i*2] = D[b>>4]; out[i*2+1] = D[b&15]; }
    out[64] = 0;
}
static int mpj_all_zero(const unsigned char* p, int n){ for (int i=0;i<n;i++) if (p[i]) return 0; return 1; }

static rj_val* mpj_row(const mpj_rec* r){
    rj_val* o = rj_obj();
    char h[65];
    mpj_hex_rev(h, r->txid);   rj_obj_set(o, "txid", rj_str(h));
    /* wtxid is not recorded today (see daemon/mempool_cfg.c mempool_depart);
     * an all-zero field is "not recorded", and omitting it is more honest than
     * echoing the txid, which is right only for a non-witness transaction. */
    if (!mpj_all_zero(r->wtxid, 32)){ mpj_hex_rev(h, r->wtxid); rj_obj_set(o, "wtxid", rj_str(h)); }
    rj_obj_set(o, "reason", rj_str(mpj_reason_name(r->reason)));
    if (r->first_seen)  rj_obj_set(o, "firstseen", rj_numf("%lld", (long long)r->first_seen));
    rj_obj_set(o, "departed", rj_numf("%lld", (long long)r->departed_at));
    if (r->first_seen && r->departed_at >= r->first_seen)
        rj_obj_set(o, "waited", rj_numf("%lld", (long long)(r->departed_at - r->first_seen)));
    rj_obj_set(o, "vsize", rj_numf("%llu", (unsigned long long)r->vsize));
    rj_obj_set(o, "fee", rj_numf("%llu", (unsigned long long)r->fee_sat));
    /* sat/kvB, not sat/vB. Integer sat/vB truncates: the FIRST live block this
     * recorded had 188 of 200 rows reporting "feerate": 0, because most real
     * transactions are under 1 sat/vB once the fee is divided by vsize
     * (25 sat over 140 vB is 0.179). A field that reads zero for 94% of rows
     * is worse than no field. sat/kvB is also the unit Core's own fee
     * estimator speaks, so it needs no conversion on the way in. The name
     * carries the unit so a consumer cannot assume the other one. */
    if (r->vsize) rj_obj_set(o, "feerate_satkvb",
                             rj_numf("%llu", (unsigned long long)((r->fee_sat * 1000ULL) / r->vsize)));
    if (r->reason == MPJ_MINED && r->height) rj_obj_set(o, "height", rj_numf("%u", r->height));
    if (!mpj_all_zero(r->aux, 32)){
        mpj_hex_rev(h, r->aux);
        rj_obj_set(o, r->reason == MPJ_REPLACED ? "replaced_by" : "blockhash", rj_str(h));
    }
    return o;
}
typedef struct { rj_val* arr; long cap; } mpj_ctx;
static int mpj_push(void* c, const mpj_rec* r){
    mpj_ctx* x = c;
    if ((long)x->arr->nitems >= x->cap) return 0;
    rj_arr_push(x->arr, mpj_row(r));
    return 1;
}
static int cmd_bmcgetmempooljournal(const rj_val* params, rj_val** res, long* ec, const char** em){
    if (!mpj_is_open()){
        *ec = -1;
        *em = "the mempool departure journal is not enabled -- set bmc.mempooljournal=<records> "
              "(one record is 152 bytes) and restart";
        return 0;
    }
    /* one string argument: a txid to look up */
    if (params && params->typ == RJ_ARR && params->nitems >= 1 && params->items[0]->typ == RJ_STR){
        const char* hx = params->items[0]->str;
        if (strlen(hx) != 64){
            static char eb[160];
            snprintf(eb, sizeof eb, "txid must be of length 64 (not %zu, for '%.64s')", strlen(hx), hx);
            *ec = -8; *em = eb; return 0;
        }
        unsigned char wire[32];
        for (int i = 0; i < 32; i++){
            int hi = -1, lo = -1; char a = hx[i*2], b = hx[i*2+1];
            if (a>='0'&&a<='9') hi=a-'0'; else if ((a|32)>='a'&&(a|32)<='f') hi=(a|32)-'a'+10;
            if (b>='0'&&b<='9') lo=b-'0'; else if ((b|32)>='a'&&(b|32)<='f') lo=(b|32)-'a'+10;
            if (hi < 0 || lo < 0){
                static char eb2[96];
                snprintf(eb2, sizeof eb2, "txid must be hexadecimal string (not '%s')", hx);
                *ec = -8; *em = eb2; return 0; }
            wire[31-i] = (unsigned char)((hi<<4)|lo);
        }
        mpj_rec r;
        if (!mpj_lookup(wire, &r)){
            /* NOT an error: "the journal has no record of it" is a real and
             * useful answer -- it means the transaction never left the pool
             * here, or left longer ago than the ring holds. */
            rj_val* o = rj_obj();
            rj_obj_set(o, "found", rj_bool(0));
            *res = o; return 1;
        }
        rj_val* o = mpj_row(&r);
        rj_obj_set(o, "found", rj_bool(1));
        *res = o; return 1;
    }
    /* optional numeric argument: how many recent departures to return */
    long want = 10;
    if (params && params->typ == RJ_ARR && params->nitems >= 1 && params->items[0]->typ == RJ_NUM){
        want = atol(params->items[0]->str);
        if (want < 0) want = 0;
        if (want > 5000) want = 5000;        /* one reply, not a database dump */
    }
    mpj_stats_t st; mpj_stats(&st);
    rj_val* o = rj_obj();
    rj_obj_set(o, "capacity", rj_numf("%llu", (unsigned long long)st.capacity));
    rj_obj_set(o, "held",     rj_numf("%llu", (unsigned long long)st.held));
    rj_obj_set(o, "recorded", rj_numf("%llu", (unsigned long long)st.written));
    if (st.held){
        rj_obj_set(o, "oldest", rj_numf("%lld", (long long)st.oldest_departed));
        rj_obj_set(o, "newest", rj_numf("%lld", (long long)st.newest_departed));
    }
    { rj_val* by = rj_obj();
      for (uint32_t i = 1; i <= MPJ_REASON_MAX; i++)
          rj_obj_set(by, mpj_reason_name(i), rj_numf("%llu", (unsigned long long)st.by_reason[i]));
      rj_obj_set(o, "by_reason", by); }
    { rj_val* a = rj_arr(); mpj_ctx cx = { a, want };
      if (want > 0) mpj_recent(want, mpj_push, &cx);
      rj_obj_set(o, "recent", a); }
    *res = o;
    return 1;
}

/* ---- bmcgetcapabilities (2026-09-16) ---------------------------------------
 * ONE call that answers "what is this node, and what can it do that Core
 * cannot". Core has no counterpart; it is an extension, like the rest of the
 * bmc* family.
 *
 * WHY IT EXISTS. A consumer could not tell this node from Core over RPC.
 * blockyard, the monitoring front end, wrote the problem down in
 * server/collect/monitor.js: "both report the same non-Core subversion string.
 * So RPC cannot tell you whether RPC is complete; only the log's build banner
 * can." It therefore has to TAIL THE NODE'S LOG FILE to identify what it is
 * talking to, which is why `log.enabled` is a per-node setting there at all.
 * A monitor should not need file access to a machine it can already reach over
 * RPC.
 *
 * getnetworkinfo already carries bmc_build_commit, and that is not enough on
 * its own: a commit hash makes the consumer keep a commit -> capability map,
 * which is wrong the moment a build lands.
 *
 * EVERY FIELD IS LIVE STATE, NOT A COMPILE-TIME LIST, and that is the whole
 * point. addrindex, the departure journal and the Esplora facade are all
 * opt-in; a build that CAN serve address history is not the same as a node
 * that IS serving it, and reporting the first would mislead a consumer exactly
 * where it matters. Each entry below is read from the running configuration or
 * from the subsystem itself.
 *
 * The reply is deliberately flat and small: it is a handshake, not a status
 * page. Anything that needs numbers has its own call (bmcgetdownloadinfo,
 * bmcgetmempooljournal, getindexinfo). */
/* Weak, so rpc_node.o keeps its no-link-fanout property: the test binaries
 * that link it without the daemon's config or the address history still build,
 * and a capability simply reports as absent there -- which is the truthful
 * answer for a binary that genuinely cannot serve it. */
extern int  ah_available(void) __attribute__((weak));
extern int  node_cfg_addrindex_on(void)   __attribute__((weak));
extern int  node_cfg_esplora_port_get(void) __attribute__((weak));
static int cmd_bmcgetcapabilities(rj_val** res){
    rj_val* o = rj_obj();
    rj_obj_set(o, "node", rj_str("bitcoinmachinecode"));
    rj_obj_set(o, "subversion", rj_str(g_user_agent[0] ? g_user_agent : NODE_UA_STRING));
    { rj_val* b = rj_obj();
      rj_obj_set(b, "commit", rj_str(BMC_BUILD_COMMIT));
      rj_obj_set(b, "dirty",  rj_bool(BMC_BUILD_DIRTY));
      rj_obj_set(o, "build", b); }

    rj_val* x = rj_obj();
    /* address history: Core has NO address index at all, so this is the
     * capability a consumer most needs to know about. ah_available() is the
     * same check the Esplora address routes make before answering. */
    rj_obj_set(x, "addrindex", rj_bool(ah_available && ah_available() ? 1 :
                                       (node_cfg_addrindex_on && node_cfg_addrindex_on())));
    /* the Esplora REST facade: the port, or 0 when it is off. A port is more
     * useful than a bool -- a consumer that gets one can go straight there. */
    rj_obj_set(x, "esploraport", rj_numf("%d",
        node_cfg_esplora_port_get ? node_cfg_esplora_port_get() : 0));
    /* the mempool DEPARTURE journal: why a transaction left the pool, which
     * Core forgets entirely. Reported with its capacity so a consumer can tell
     * how far back the answers reach. */
    if (mpj_is_open()){
        rj_val* j = rj_obj();
        rj_obj_set(j, "enabled",  rj_bool(1));
        rj_obj_set(j, "capacity", rj_numf("%llu", (unsigned long long)mpj_capacity()));
        rj_obj_set(x, "mempooljournal", j);
    } else {
        rj_val* j = rj_obj(); rj_obj_set(j, "enabled", rj_bool(0));
        rj_obj_set(x, "mempooljournal", j);
    }
    /* the forked downloader's worker->peer->chunk map; no Core counterpart */
    rj_obj_set(x, "downloadinfo", rj_bool(1));
    rj_obj_set(o, "extensions", x);

    /* The completeness question blockyard actually hit: one build answered
     * getnettotals 0/0 and getpeerinfo [] while getconnectioncount said 16, so
     * "RPC only" meant no bandwidth and no peer names. Saying so here lets a
     * consumer decide whether it needs the log, instead of discovering the
     * gap from empty charts. */
    { rj_val* c = rj_obj();
      rj_obj_set(c, "peerinfo",   rj_bool(1));
      rj_obj_set(c, "nettotals",  rj_bool(1));
      rj_obj_set(o, "rpc_complete", c); }
    *res = o;
    return 1;
}
static int cmd_bmcgetdownloadinfo(rj_val** res){
    rj_val* o = rj_obj();
    const node_status_t* s = g_status;
    long long total = s ? (long long)s->dl_bytes_total : 0;
    if (!s || !s->dl_active){
        rj_obj_set(o, "active", rj_bool(0));
        rj_obj_set(o, "bytes_total", rj_numf("%lld", total));
        *res = o; return 1;
    }
    rj_obj_set(o, "active", rj_bool(1));
    rj_obj_set(o, "workers",          rj_numf("%d",   s->dl_workers));
    /* the one figure that says whether adding peers would help: see rpc_node.h */
    rj_obj_set(o, "pool_idle_pct",    rj_numf("%d",   s->dl_pool_idle_pct));
    rj_obj_set(o, "pool",             rj_numf("%d",   s->dl_pool));
    rj_obj_set(o, "banned",           rj_numf("%d",   s->dl_banned));
    rj_obj_set(o, "free_peers",       rj_numf("%d",   s->dl_free_peers));
    rj_obj_set(o, "window",           rj_numf("%lld", (long long)s->dl_window));
    rj_obj_set(o, "first_hole",       rj_numf("%lld", (long long)s->dl_first_hole));
    rj_obj_set(o, "claim",            rj_numf("%lld", (long long)s->dl_claim));
    rj_obj_set(o, "applied",          rj_numf("%lld", (long long)s->dl_applied));
    rj_obj_set(o, "end_height",       rj_numf("%lld", (long long)s->dl_end_h));
    rj_obj_set(o, "staged",           rj_numf("%lld", (long long)s->dl_staged));
    rj_obj_set(o, "stall_timeout_s",  rj_numf("%lld", (long long)s->dl_stall_timeout_s));
    rj_obj_set(o, "stall_evictions",  rj_numf("%lld", (long long)s->dl_stall_evictions));
    rj_obj_set(o, "median_bps",       rj_numf("%lld", (long long)s->dl_median_bps));
    rj_obj_set(o, "bytes_total",      rj_numf("%lld", total));
    { rj_val* pa = rj_arr();
      int nd = s->n_dlpeers; if (nd > 64) nd = 64; if (nd < 0) nd = 0;
      for (int i = 0; i < nd; i++){
          const rpc_peer_t* p = &s->dlpeers[i];
          if (!p->used) continue;
          rj_val* w = rj_obj();
          rj_obj_set(w, "worker",     rj_numf("%d", p->dl_worker));
          rj_obj_set(w, "addr",       rj_str((const char*)p->addr));
          rj_obj_set(w, "subver",     rj_str((const char*)p->subver));
          rj_obj_set(w, "services",   rj_numf("%llu", (unsigned long long)p->services));
          rj_obj_set(w, "startingheight", rj_numf("%d", p->start_height));
          rj_obj_set(w, "conntime",   rj_numf("%lld", (long long)p->conn_time));
          rj_obj_set(w, "bytes_recv", rj_numf("%lld", (long long)p->bytes_recv));
          rj_obj_set(w, "bps_recv",   rj_numf("%lld", (long long)p->bps_recv));
          rj_obj_set(w, "idle_pct",   rj_numf("%d", p->idle_pct));
          /* the chunk in flight; hi < lo means the worker holds nothing */
          rj_obj_set(w, "inflight_lo", rj_numf("%lld", (long long)p->inflight_lo));
          rj_obj_set(w, "inflight_hi", rj_numf("%lld", (long long)p->inflight_hi));
          rj_arr_push(pa, w);
      }
      rj_obj_set(o, "peers", pa); }
    *res = o; return 1;
}

static const char* const NODE_METHODS[] = {
    "getconnectioncount", "getnetworkinfo", "getpeerinfo",
    "gettxspendingprevout", "getmempoolcluster", "getblockfrompeer",
    "testmempoolaccept", "submitpackage", "savemempool", "importmempool",
    "getprivatebroadcastinfo", "abortprivatebroadcast",
    "bmcgetdownloadinfo",   /* 2026-09-10: this node's own, no Core counterpart */
    "bmcgetmempooljournal", /* 2026-09-16: the mempool departure journal */
    "bmcgetcapabilities",   /* 2026-09-16: what this node is, and what it can do */
    "getnettotals", "getnodeaddresses", "getaddrmaninfo", "getrawaddrman", "getorphantxs", "listbanned",
    "clearbanned", "getaddednodeinfo", "addnode", "addpeeraddress", "disconnectnode",
    "setban", "setnetworkactive", "ping", "getzmqnotifications",
    "getmempoolinfo", "getrawmempool", "getmempoolentry", "getmempoolancestors", "getmempooldescendants", "estimatesmartfee", "estimaterawfee", "prioritisetransaction", "getprioritisedtransactions", "submitblock", "sendrawtransaction", NULL
};

/* ---- -privatebroadcast RPCs (Core v30) -------------------------------------
 * getprivatebroadcastinfo: the worker's snapshot (pb_info: one line per queued
 * tx, "txid wtxid time_added len hex npeers (addr sent received)*") rendered in
 * Core's shape. abortprivatebroadcast: a ctl op; the worker answers with the
 * removed "txid wtxid" pairs in ctl_out. Both refuse, as Core does, when the
 * option is off. */
static const char* PB_NOT_ENABLED =
    "Private broadcast is not enabled. Ensure you're running Bitcoin Core with -privatebroadcast=1";
static int cmd_getprivatebroadcastinfo(rj_val** res, long* ec, const char** em){
    if (!g_status || !g_status->pb_enabled){ *ec = -32601; *em = PB_NOT_ENABLED; return 0; }
    static char snap[RPC_PB_INFO_CAP];
    memcpy(snap, (const void*)g_status->pb_info, sizeof snap); snap[sizeof snap - 1] = 0;
    rj_val* txs = rj_arr();
    char* save = NULL;
    for (char* line = strtok_r(snap, "\n", &save); line; line = strtok_r(NULL, "\n", &save)){
        char txid[65], wtxid[65]; long long added = 0; unsigned long len = 0; int consumed = 0;
        if (sscanf(line, "%64s %64s %lld %lu %n", txid, wtxid, &added, &len, &consumed) < 4) continue;
        char* hex = line + consumed;
        char* sp = strchr(hex, ' '); if (!sp) continue;
        *sp = 0;
        int npeers = 0; int c2 = 0;
        if (sscanf(sp + 1, "%d %n", &npeers, &c2) < 1) continue;
        rj_val* o = rj_obj();
        rj_obj_set(o, "txid", rj_str(txid));
        rj_obj_set(o, "wtxid", rj_str(wtxid));
        rj_obj_set(o, "hex", rj_str(hex));
        rj_obj_set(o, "time_added", rj_numf("%lld", added));
        rj_val* peers = rj_arr();
        char* q = sp + 1 + c2;
        for (int k = 0; k < npeers; k++){
            char addr[96]; long long sent = 0, recv = 0; int c3 = 0;
            if (sscanf(q, "%95s %lld %lld %n", addr, &sent, &recv, &c3) < 3) break;
            q += c3;
            rj_val* pe = rj_obj();
            rj_obj_set(pe, "address", rj_str(addr));
            rj_obj_set(pe, "sent", rj_numf("%lld", sent));
            if (recv) rj_obj_set(pe, "received", rj_numf("%lld", recv));
            rj_arr_push(peers, pe);
        }
        rj_obj_set(o, "peers", peers);
        /* Core v32.1 (#35680): remaining broadcast attempts (matches PB_MAX_PEERS_PER_TX=24). */
        { int rem = 24 - npeers; if (rem < 0) rem = 0;
          rj_obj_set(o, "attempts_remaining", rj_numf("%d", rem)); }
        rj_arr_push(txs, o);
    }
    rj_val* out = rj_obj();
    rj_obj_set(out, "transactions", txs);
    *res = out; return 1;
}
static int cmd_abortprivatebroadcast(const rj_val* params, rj_val** res, long* ec, const char** em){
    if (!g_status || !g_status->pb_enabled){ *ec = -32601; *em = PB_NOT_ENABLED; return 0; }
    if (!params || params->typ != RJ_ARR || params->nitems < 1 || params->items[0]->typ != RJ_STR ||
        strlen(params->items[0]->str) != 64){
        *ec = -8; *em = "id must be a 64-character hex txid or wtxid"; return 0; }
    for (const char* c = params->items[0]->str; *c; c++) if (srt_hex1(*c) < 0){ *ec = -8; *em = "id must be hex"; return 0; }
    int r = 0; char out[4096];
    if (!ctl_send(RPC_CTL_PB_ABORT, params->items[0]->str, 0, ec, em, &r, out, sizeof out)) return 0;
    rj_val* removed = rj_arr();
    char* save = NULL;
    for (char* line = strtok_r(out, "\n", &save); line; line = strtok_r(NULL, "\n", &save)){
        char txid[65], wtxid[65];
        if (sscanf(line, "%64s %64s", txid, wtxid) != 2) continue;
        rj_val* o = rj_obj(); rj_obj_set(o, "txid", rj_str(txid)); rj_obj_set(o, "wtxid", rj_str(wtxid));
        rj_arr_push(removed, o);
    }
    rj_val* o = rj_obj(); rj_obj_set(o, "removed_transactions", removed);
    *res = o; return 1;
}

const char* rpc_node_method_at(int i){
    int n = 0;
    while (NODE_METHODS[n]) n++;
    return (i >= 0 && i < n) ? NODE_METHODS[i] : NULL;
}
int rpc_node_known_method(const char* m){
    for (int i = 0; NODE_METHODS[i]; i++) if (!strcmp(m, NODE_METHODS[i])) return 1;
    return 0;
}
/* ---- the cluster layer's view of this mempool -----------------------------
 * mempool_cluster.c knows nothing about this node: it takes a lookup callback.
 * That is deliberate (link-check refused a direct policy dependency here once
 * already), and it is also what lets the cluster tests run with no mempool.
 *
 * The caller must hold the mempool lock across the whole build: the callback is
 * invoked many times and a pool that moves underneath it would produce a
 * cluster assembled from two different mempools. */
static int mpc_lookup_here(void* ctx, const unsigned char txid[32], mpc_entry* out)
{
    (void)ctx;
    if (!g_mph.mp || !g_mph.get) return 0;
    unsigned long len = 0;
    const unsigned char* tx = g_mph.get(g_mph.mp, txid, &len);
    if (!tx) return 0;
    mp_entry_info inf;
    if (!g_mph.pol_entry_info || !g_mph.polstate) return 0;
    if (!(int)g_mph.pol_entry_info(g_mph.polstate, txid, &inf)) return 0;

    memset(out, 0, sizeof *out);
    /* fee is the MODIFIED fee: prioritisetransaction moves a transaction in the
     * block-space competition, so the chunking must see the same number the
     * miner would. */
    long long modified = (long long)inf.fee + pri_delta_of(txid);
    out->fee = modified < 0 ? 0 : (uint64_t)modified;
    /* Core chunks by sigops-ADJUSTED weight (policy.cpp GetSigOpsAdjustedWeight),
     * not raw weight -- a sigop-heavy transaction costs a block more than its
     * bytes suggest, and chunking by bytes would order it wrongly. */
    { unsigned long long bps = g_mph.bytespersigop ? g_mph.bytespersigop() : 20;
      unsigned long long w = mp_tx_weight(tx, len);
      unsigned long long sw = (unsigned long long)inf.sigop_cost * bps;
      out->weight = sw > w ? sw : w; }

    /* edges filtered to transactions still in the pool, as depends/spentby
     * are: a stale registry edge would otherwise fail the whole build */
    for (int i = 0; i < inf.n_depends && out->n_parents < MPC_MAX_CLUSTER; i++){
        unsigned long l2 = 0;
        if (g_mph.get(g_mph.mp, inf.depends[i], &l2))
            memcpy(out->parents[out->n_parents++], inf.depends[i], 32);
    }
    for (int i = 0; i < inf.n_spentby && out->n_children < MPC_MAX_CLUSTER; i++){
        unsigned long l2 = 0;
        if (g_mph.get(g_mph.mp, inf.spentby[i], &l2))
            memcpy(out->children[out->n_children++], inf.spentby[i], 32);
    }
    return 1;
}

/* getmempoolcluster, for the case that needs no linearization.
 *
 * Core returns the transaction's whole cluster in LINEARIZATION order, split
 * into chunks by the cluster's chunk feerates (rpc/mempool.cpp clusterToJSON).
 * This node has no cluster mempool and so no linearization -- but a SINGLETON
 * cluster has only one possible answer. A transaction with no unconfirmed
 * parents and no unconfirmed children is alone in its cluster and is its own
 * single chunk, so clusterweight, txcount and the one chunk are all exactly
 * determined. Verified field for field against Core v31.1 on a live mempool.
 *
 * For a cluster of two or more the chunk boundaries ARE the linearization, and
 * nothing here can recover them: that case still refuses, and says why, rather
 * than inventing an ordering that would differ from Core's silently. */
static int cmd_getmempoolcluster(const rj_val* params, rj_val** res, long* ec, const char** em){
    static __thread char embuf[512];
    /* This had the right CODE for a wrong type and the wrong one for a missing
     * argument, which it folded into the same branch: Core answers -1 there.
     * It also hardcoded the type as "null" whatever was passed. The three
     * sibling sites it used to point at were fixed on 2026-09-15; this one is
     * now the same shape as all of them. */
    if (!params || params->typ != RJ_ARR || params->nitems < 1){
        *ec = -1; *em = "getmempoolcluster requires txid"; return 0; }
    if (params->items[0]->typ != RJ_STR)
        return rpc_wrong_type(ec, em, embuf, sizeof embuf, 1, "txid", params->items[0], "string");
    const char* hx = params->items[0]->str;
    if (strlen(hx) != 64){
        snprintf(embuf, sizeof embuf, "txid must be of length 64 (not %zu, for '%s')", strlen(hx), hx);
        *ec = -8; *em = embuf; return 0; }
    unsigned char txid[32];
    for (int i=0;i<32;i++){
        int a=srt_hex1(hx[i*2]), b=srt_hex1(hx[i*2+1]);
        if (a<0||b<0){ snprintf(embuf,sizeof embuf,"txid must be hexadecimal string (not '%s')",hx);
                       *ec=-8; *em=embuf; return 0; }
        txid[31-i]=(unsigned char)((a<<4)|b);
    }
    if (!g_mph.mp || !g_mph.get){ *ec=-5; *em="Transaction not in mempool"; return 0; }

    /* The whole build under ONE lock hold. mpc_build_cluster calls back many
     * times; a pool that moved underneath it would assemble a cluster from two
     * different mempools and report a competition that never existed. */
    mpl();
    mpc_cluster cl;
    int rc = mpc_build_cluster(0, mpc_lookup_here, txid, &cl);
    mpu();
    if (rc != 0 || cl.n < 1){ *ec=-5; *em="Transaction not in mempool"; return 0; }

    if (cl.truncated){
        /* Core rejects a transaction that would exceed its 64-transaction
         * cluster limit, so a Core cluster always fits. This node's limits are
         * not identical, so a component CAN exceed it -- and a truncated walk is
         * not a cluster. Reporting one would describe a block-space competition
         * with most of its competitors missing. */
        snprintf(embuf, sizeof embuf,
                 "this transaction's cluster exceeds %d transactions, the limit Core "
                 "enforces at acceptance (DEFAULT_CLUSTER_LIMIT). This node accepted a "
                 "larger component, so the cluster cannot be reported without omitting "
                 "members of it.", MPC_MAX_CLUSTER);
        *ec = -1; *em = embuf; return 0;
    }

    int lin[MPC_MAX_CLUSTER];
    if (mpc_linearize_optimal(&cl, lin) != 0){
        *ec = -1; *em = "the cluster could not be linearized (not a DAG?)"; return 0; }
    /* Post-linearization is equal-or-better by construction and makes the chunks
     * CONNECTED, which the optimal search alone does not guarantee (two
     * independent parts of equal feerate can be emitted together). A
     * disconnected chunk is not wrong arithmetic, but it is not a chunk Core
     * would report. 2026-10-01: the search is optimal; it was greedy. */
    mpc_post_linearize(&cl, lin);
    mpc_chunking ch;
    if (mpc_chunk_linearization(&cl, lin, &ch) != 0){
        *ec = -1; *em = "the cluster's linearization could not be chunked"; return 0; }

    uint64_t total_w = 0;
    for (int i = 0; i < cl.n; i++) total_w += cl.m[i].weight;

    rj_val* o = rj_obj();
    rj_obj_set(o, "clusterweight", rj_numf("%llu", (unsigned long long)total_w));
    rj_obj_set(o, "txcount", rj_numf("%d", cl.n));
    rj_val* chunks = rj_arr();
    for (int i = 0; i < ch.n; i++){
        rj_val* c = rj_obj();
        unsigned long long fee = (unsigned long long)ch.c[i].fee;
        rj_obj_set(c, "chunkfee", rj_numf("%llu.%08llu", fee/100000000ULL, fee%100000000ULL));
        rj_obj_set(c, "chunkweight", rj_numf("%llu", (unsigned long long)ch.c[i].weight));
        rj_val* txs = rj_arr();
        /* members in LINEARIZATION order, as Core emits them -- a chunk is an
         * ordered run, not a set, and a caller reconstructing the block order
         * from this must get the order. */
        for (int k = 0; k < cl.n; k++){
            int idx = lin[k];
            if (!(ch.c[i].members & ((uint64_t)1 << idx))) continue;
            char h[65];
            mpe_hex(h, cl.txid[idx]);       /* display order, as getblock prints */
            rj_arr_push(txs, rj_str(h));
        }
        rj_obj_set(c, "txs", txs);
        rj_arr_push(chunks, c);
    }
    rj_obj_set(o, "chunks", chunks);
    *res = o;
    return 1;
}

/* ---- 2026-09-30: the mempool lane ---------------------------------------------
 * The mempool readers run without the RPC execution lock (rpc_server.c
 * classes them NOLOCK through rpc_node_method_lane) and under this mutex
 * instead: they read the pool under its own lock (mpl/mpu, shared with the
 * worker) and share only what this file owns -- the per-call tables
 * (g_mpe_vs, g_mpe_g, g_mpe_chunk), the slot cache (g_mpc) and one
 * handler's static block buffer -- none of which a write-locked handler
 * touches. Recursive because the facade dispatches one of them from inside
 * another's frame. A slow getrawmempool now waits only its own kind. */
static pthread_mutex_t g_mpx_mu;
static pthread_once_t g_mpx_once = PTHREAD_ONCE_INIT;
static void mpx_init(void){ pthread_mutexattr_t a; pthread_mutexattr_init(&a); pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE); pthread_mutex_init(&g_mpx_mu, &a); pthread_mutexattr_destroy(&a); }
int rpc_node_method_lane(const char* m){
    /* gettxspendingprevout is NOT here (2026-10-03): its confirmed-spend
     * path calls rpc_chain_txospender_lookup, which runs refresh() on the
     * shared store handle and reads the txospender run set that irs_refresh
     * rewrites in place -- the state the execution lock protects. In this
     * lane it raced every chain RPC; the same race in the facade's txid-index
     * lookup segfaulted production on 2026-10-02. */
    if (!strcmp(m, "getmempoolinfo") || !strcmp(m, "getrawmempool") || !strcmp(m, "getmempoolentry")
     || !strcmp(m, "getmempoolancestors") || !strcmp(m, "getmempooldescendants")
     || !strcmp(m, "getmempoolcluster")) return 2;
    return 0;
}
static int rpc_node_dispatch_unlocked(const char* m, const rj_val* params, rj_val** res, long* ec, const char** em);
int rpc_node_dispatch(const char* m, const rj_val* params, rj_val** res, long* ec, const char** em){
    if (rpc_node_method_lane(m)){
        pthread_once(&g_mpx_once, mpx_init);
        pthread_mutex_lock(&g_mpx_mu);
        int r = rpc_node_dispatch_unlocked(m, params, res, ec, em);
        pthread_mutex_unlock(&g_mpx_mu);
        return r;
    }
    return rpc_node_dispatch_unlocked(m, params, res, ec, em);
}
static int rpc_node_dispatch_unlocked(const char* m, const rj_val* params, rj_val** res, long* ec, const char** em){
    (void)ec; (void)em;
    if (!strcmp(m, "getconnectioncount")) return cmd_getconnectioncount(res);
    if (!strcmp(m, "getnetworkinfo"))     return cmd_getnetworkinfo(res);
    if (!strcmp(m, "getpeerinfo"))        return cmd_getpeerinfo(res);
    if (!strcmp(m, "gettxspendingprevout")) return cmd_gettxspendingprevout(params, res, ec, em);
    if (!strcmp(m, "testmempoolaccept")) return cmd_testmempoolaccept(params, res, ec, em);
    if (!strcmp(m, "submitpackage")) return cmd_submitpackage(params, res, ec, em);
    if (!strcmp(m, "savemempool"))   return cmd_savemempool(res, ec, em);
    if (!strcmp(m, "importmempool")) return cmd_importmempool(params, res, ec, em);
    if (!strcmp(m, "getprivatebroadcastinfo")) return cmd_getprivatebroadcastinfo(res, ec, em);
    if (!strcmp(m, "bmcgetdownloadinfo"))  return cmd_bmcgetdownloadinfo(res);
    if (!strcmp(m, "bmcgetmempooljournal")) return cmd_bmcgetmempooljournal(params, res, ec, em);
    if (!strcmp(m, "bmcgetcapabilities"))  return cmd_bmcgetcapabilities(res);
    if (!strcmp(m, "abortprivatebroadcast"))   return cmd_abortprivatebroadcast(params, res, ec, em);
    if (!strcmp(m, "getmempoolcluster")) return cmd_getmempoolcluster(params, res, ec, em);
    if (!strcmp(m, "getblockfrompeer"))
        return cmd_net_unsupported(
            "peer connections belong to the forked download worker, which "
            "chooses what to fetch from its own headers-first schedule; there "
            "is no parent-to-worker channel for a targeted block request, so "
            "this call would change nothing", ec, em);
    if (!strcmp(m, "getnettotals"))       return cmd_getnettotals(res);
    if (!strcmp(m, "getnodeaddresses"))   return cmd_getnodeaddresses(params, res, ec, em);
    if (!strcmp(m, "getaddrmaninfo"))     return cmd_getaddrmaninfo(res);
    if (!strcmp(m, "getrawaddrman"))      return cmd_getrawaddrman(res);
    if (!strcmp(m, "getorphantxs"))       return cmd_getorphantxs(params, res, ec, em);
    if (!strcmp(m, "listbanned"))         return cmd_listbanned(res);
    if (!strcmp(m, "getaddednodeinfo")){
        int rc = cmd_getaddednodeinfo(params, res);
        if (rc == -24000){ *ec = -24; *em = "Error: Node has not been added."; return 0; }
        return rc;
    }
    if (!strcmp(m, "clearbanned"))        return cmd_clearbanned(res, ec, em);
    if (!strcmp(m, "addnode"))            return cmd_addnode(params, res, ec, em);
    if (!strcmp(m, "addpeeraddress"))     return cmd_addpeeraddress(params, res, ec, em);
    if (!strcmp(m, "disconnectnode"))     return cmd_disconnectnode(params, res, ec, em);
    if (!strcmp(m, "setban"))             return cmd_setban(params, res, ec, em);
    if (!strcmp(m, "setnetworkactive"))   return cmd_setnetworkactive(params, res, ec, em);
    if (!strcmp(m, "ping"))               return cmd_ping(res, ec, em);
    if (!strcmp(m, "getzmqnotifications")) return cmd_getzmqnotifications(res);
    if (!strcmp(m, "getmempoolinfo"))     return cmd_getmempoolinfo(res);
    if (!strcmp(m, "getrawmempool"))      return cmd_getrawmempool(params, res, ec, em);
    if (!strcmp(m, "getmempoolentry"))    return cmd_getmempoolentry(params, res, ec, em);
    if (!strcmp(m, "getmempoolancestors"))   return cmd_getmempoolancestors(params, res, ec, em);
    if (!strcmp(m, "getmempooldescendants")) return cmd_getmempooldescendants(params, res, ec, em);
    if (!strcmp(m, "estimatesmartfee"))   return cmd_estimatesmartfee(params, res, ec, em);
    if (!strcmp(m, "estimaterawfee"))     return cmd_estimaterawfee(params, res, ec, em);
    if (!strcmp(m, "prioritisetransaction"))      return cmd_prioritisetransaction(params, res, ec, em);
    if (!strcmp(m, "getprioritisedtransactions")) return cmd_getprioritisedtransactions(res);
    if (!strcmp(m, "submitblock"))        return cmd_submitblock(params, res, ec, em);
    if (!strcmp(m, "sendrawtransaction")) return cmd_sendrawtransaction(params, res, ec, em);
    return -1;
}
