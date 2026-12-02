/* daemon/node_config.c -- see node_config.h for why this exists.
 *
 * Parser is deliberately the same shape as daemon/bitcoin_rpcd.c's
 * load_config (key=value, '#' comments, whitespace-trimmed): that one already
 * reads bitcoin.conf correctly, and this codebase has twice been bitten by a
 * second implementation of something that already existed and then rotted
 * (daemon/addrgather.c's addr parser, daemon/build_utxo.c's missing rule).
 * Unknown keys are ignored, so the file stays shared with the RPC daemon.
 */
#include <stdio.h>
#include "log_ts.h"
#include <stdlib.h>
#include <limits.h>
#define NODECFG_BANTIME_MAX (100LL*365*24*3600)   /* DMN-9: 100 years */
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include "node_config.h"
#include "netperm.h"
#include <sys/mman.h>
#include <fcntl.h>
#include <time.h>
#include <arpa/inet.h>

/* STATICALLY initialised to the compiled defaults.
 *
 * g_cfg must be valid even if node_config_load() is never called. It is read
 * by daemon/utxo_live.c, addr_ingest.c and main.c, and several test harnesses
 * link those without any config step -- with a plain `node_config_t g_cfg;`
 * they got an all-zero struct, so utxo_live sized its memtable as
 * (1UL << 0) == 1 slot with a 0-byte blob and crashed (signal 11 in
 * test_reorg, 11 suite failures). Defaults belong at the definition, not
 * only in a loader the caller might skip. set_defaults() re-applies these
 * so a second load starts from a known base rather than the previous file. */
node_config_t g_cfg = {
    .max_connections       = 200,      /* Core v31 -maxconnections default   */
    .max_outbound          = 8,
    .max_block_relay_only  = 2,
    .max_feeler            = 1,
    .feeler_interval_ms    = 120000L,
    .dead_weight_bps       = 32768.0,
    .dead_weight_ticks     = 3,
    .min_usable_peers      = 8,
    .maxpool               = 2048,
    .dlc_chunk_blocks      = 16,
    .dl_shape_core         = 0,
    .dlc_roll_below        = 0,
    .addr_max_per_response = 256,
    .addr_max_per_netgroup = 16,
    .utxo_bulk_slots_log2  = 22,
    .utxo_bulk_blob_mb     = 1024,
    .utxo_bulk_gap_blocks  = 50000L,
    .utxo_compact_threshold= 12,
    .dbcache_mb            = 450,      /* Core v31.1 -dbcache default: DEFAULT_KERNEL_CACHE 450 MiB (kernel/caches.h; the dev tree agrees). It was 1024 here, which no Core release defaults to (2026-09-29) */
    .connect_timeout_ms    = 5000,     /* Core v31 -timeout default          */
    .peer_timeout_s        = 60,
    .port                  = 8333,
    .port_explicit         = 0,
    .chain                 = "main",
    .listen                = 1,
    .addrindex             = 0,      /* extension index: off unless asked    */
    .blocksonly            = 0,
    .bind_addr             = "",     /* empty == INADDR_ANY */
    .par                   = 0,      /* Core -par default: auto              */
    .dial_rate_limit       = 0,      /* bmc.dialratelimit: off unless set */
    .download_rate_limit_kbps = 0,   /* bmc.downloadratelimit: off unless set */
    .coinstatshist_repair = 1, .coinstatshist_workers = 0, .benchlog = 0, .async_flush = 1, .memtable_anon = 1, .lsm_reads_pread = 0, .drop_appends = 0, .esplora_port = 0, .esplora_bind = "127.0.0.1",
    .upload_rate_limit_kbps = 0,     /* bmc.uploadratelimit: off unless set */
    .catchup_workers       = 10,     /* bmc.catchupworkers: peers downloading at once. Core's preferred-download set:
                                      * MAX_OUTBOUND_FULL_RELAY_CONNECTIONS 8 + MAX_BLOCK_RELAY_ONLY_CONNECTIONS 2
                                      * (net_processing.cpp fPreferredDownload: every outbound peer that can serve
                                      * blocks; 2026-09-29). Derived from the classes below when the key is absent. */
    .catchup_workers_explicit = 0,
    .maxrecvbuffer_kb      = 5000,   /* Core -maxreceivebuffer default       */
    .maxmempool_mb         = 300,    /* Core -maxmempool default (MB)        */
    .mempoolexpiry_h       = 336,    /* Core -mempoolexpiry default (2 weeks)*/
    .mempooljournal        = 0,      /* EXTENSION: off unless asked for       */
    .maxuploadtarget_mb    = 0,      /* Core -maxuploadtarget default: none  */
    .minrelaytxfee_satkvb  = 100,    /* Core -minrelaytxfee 0.000001 BTC/kvB (v30: 0.1 sat/vB) */
    .maxtxfee_sat          = 10000000, /* Core DEFAULT_TRANSACTION_MAXFEE, 0.1 BTC */
    .incrementalrelayfee_satkvb = 100, /* Core -incrementalrelayfee default (v30)             */
    .limitancestorcount    = 25,     /* Core -limitancestorcount default     */
    .limitancestorsize_kvb = 101,    /* Core -limitancestorsize default (kvB)*/
    .limitdescendantcount  = 25,     /* Core -limitdescendantcount default   */
    .limitdescendantsize_kvb = 101,  /* Core -limitdescendantsize default    */
    .mempoolfullrbf        = 1,      /* Core -mempoolfullrbf default (v28+)  */
    .dustrelayfee_satkvb   = 3000,   /* Core DUST_RELAY_TX_FEE               */
    .datacarrier           = 1,      /* Core -datacarrier default            */
    .datacarriersize       = 100000, /* Core v31 -datacarriersize default    */
    .acceptnonstdtxn       = 0,      /* Core -acceptnonstdtxn default        */
    .dnsseed               = 1,      /* Core -dnsseed default: on            */
    /* Core DEFAULT_PROXYRANDOMIZE = true: random SOCKS5 credentials per
     * connection, so tor gives each its own circuit. Documented as
     * "default 1" in node_config.h and never actually defaulted until
     * 2026-08-28 -- which left stream isolation OFF for exactly the
     * operator who configured nothing but a proxy. */
    .proxyrandomize        = 1,
    .privatebroadcast      = 0,      /* Core DEFAULT_PRIVATE_BROADCAST         */
    .dns                   = 1,      /* Core -dns default: on                */
    .discover              = 1,      /* Core -discover default: on           */
    .i2pacceptincoming     = 1,      /* Core -i2pacceptincoming default: on  */
    .listenonion           = 1,      /* Core -listenonion default: on        */
    .bantime               = 86400,  /* Core -bantime default: 24h           */
    .blockfilterindex      = 0,      /* Core default (2026-09-06): both indexes */
    .txindex               = 0,
    .txospenderindex       = 0,
    .indexrunblocks        = 20000,
    .coinstatsindex        = 0,      /* are OPT-IN, as they are in Core         */
    .rpccookie             = 1,      /* Core's default auth method            */
    .permitbaremultisig    = 1,      /* Core DEFAULT_PERMIT_BAREMULTISIG      */
    .v2transport           = 1,      /* Core DEFAULT_V2_TRANSPORT             */
    .persistmempool        = 1,      /* Core DEFAULT_PERSIST_MEMPOOL          */
    .reindex_chainstate    = 0,      /* one-shot; never a standing default    */
    .networkactive         = 1,      /* Core -networkactive default: on       */
    .forcednsseed          = 0,      /* Core -forcednsseed default: off       */
    .connect_only          = 0,
    .n_seednode            = 0,
    .n_addnode             = 0,
    .n_connect             = 0,
    .prune_mib             = 0,      /* Core -prune default: disabled        */
    .checkblocks           = 6,      /* Core -checkblocks default            */
    .checklevel            = 3,      /* Core -checklevel default             */
    .stopatheight          = 0,      /* Core -stopatheight default: no stop  */
};

/* "0000..0abc" -> 32 big-endian bytes, right-aligned, exactly how Core spells
 * nMinimumChainWork. Returns 0 on any non-hex character or on more than 64
 * digits, so a typo is reported instead of silently truncated. */
int nodecfg_hex32_be(const char* str, unsigned char out[32]){
    if(!str) return 0;
    while(*str==' '||*str=='\t') str++;
    if(str[0]=='0'&&(str[1]=='x'||str[1]=='X')) str+=2;
    long n=0;
    while(str[n] && str[n]!=' ' && str[n]!='\t' && str[n]!='\r' && str[n]!='\n') n++;
    if(n==0 || n>64) return 0;
    for(long i=0;i<n;i++){
        char c=str[i];
        if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')||(c>='A'&&c<='F'))) return 0;
    }
    memset(out,0,32);
    long bi=31, i=n;
    while(i>0 && bi>=0){
        int hi=0, lo;
        char c1=str[--i];
        lo=(c1<='9')?c1-'0':((c1|32)-'a'+10);
        if(i>0){ char c0=str[--i]; hi=(c0<='9')?c0-'0':((c0|32)-'a'+10); }
        out[bi--]=(unsigned char)((hi<<4)|lo);
    }
    return 1;
}

/* Core options this node does not implement. Listed explicitly rather than
 * inferred, so adding support means deleting a line here and the warning
 * stops -- and so the list itself is a readable statement of the gap. */
/* Core options this node ACCEPTS WITHOUT EFFECT, each with the reason it is
 * inert here. Named at every start-up (Core would silently accept them; an
 * operator who sets one deserves to know it does nothing). Everything Core
 * defines that is not here and not parsed above is implemented. Kept in
 * sync with docs/FEATURE_GAPS.md's config table (2026-09-01). */
static const struct { const char* key; const char* why; } k_noeffect[] = {
    {"peerbloomfilters",   "BIP37 bloom filtering is not implemented; NODE_BLOOM is never advertised (Core's default is 0 too)"},
    {"txreconciliation",   "Erlay: BIP330 negotiation is built but reconciliation is a deliberate stop"},
    {"natpmp",             "no NAT-PMP/UPnP port mapping by design"},
    {"upnp",               "no NAT-PMP/UPnP port mapping by design"},
    {"server",             "the JSON-RPC server is always on"},
    {"daemon",             "a systemd unit (or the shell) backgrounds the process"},
    {"daemonwait",         "a systemd unit (or the shell) backgrounds the process"},
    {"loadblock",          "the block archive is this node's own format (index.dat + blk files); Core blk*.dat files are not imported"},
    {"blocksdir",          "the archive lives under <datadir>/<chain> and is not relocatable"},
    {"blocksxor",          "the archive is never XOR-obfuscated"},
    {"stopafterblockimport","no block import step"},
    {"persistmempoolv1",   "mempool.dat is written in the current format only"},
    {"dbbatchsize",        "no LevelDB"},
    {"prevoutfetchthreads","prevouts come from the in-process UTXO set"},
    {"maxsigcachesize",    "no signature cache: each block's scripts are verified once by the parallel verifier"},
    {"settings",           "no settings.json: values set over RPC are not persisted"},
    {"allowignoredconf",   "-conf is always honoured"},
    {"includeconf",        NULL},   /* implemented (see node_config_load); listed so the table is complete */
    {"fixedseeds",         "no compiled-in seed list: DNS seeds, seednode= and peers.dat only"},
    {"blockreconstructionextratxn","compact-block reconstruction draws on the mempool only"},
    {"logips",             "peer addresses are always logged"},
    {"loglevel",           "no per-category log levels"},
    {"loglevelalways",     "no per-category log levels"},
    {"logratelimit",       "no log rate limiting"},
    {"debug",              "no log categories"},
    {"debugexclude",       "no log categories"},
    {"printtoconsole",     "stderr IS the log (systemd appends it to the log file)"},
    {"checkblockindex",    "index invariants are checked at boot (archive self-heal) and in the test suite, not on a timer"},
    {"checkmempool",       "mempool invariants are checked in the test suite, not on a timer"},
    {"checkaddrman",       "address-book invariants are checked in the test suite, not on a timer"},
    {"mocktime",           "no mock clock: regtest tests drive time through block timestamps"},
    {"testactivationheight","regtest deployments are active from genesis here"},
    {"vbparams",           "regtest deployments are active from genesis here"},
    {"capturemessages",    "no P2P message capture"},
    {"keypool",            "the descriptor wallet derives keys on demand; there is no keypool"},
    {"unsafesqlitesync",   "no sqlite"},
    {"walletrejectlongchains","the mempool's cluster limits bound unconfirmed chains"},
    {"walletcrosschain",   "one chain per datadir"},
    {"txsendrate",         "no inbound tx send-rate limiter (debug-only in Core)"},
    {"deprecatedrpc",      "no deprecated-RPC toggles"},
    {"rpcdoccheck",        "debug-only"},
    {"test",               "debug-only"},
    {"fastprune",          "debug-only pruning knob; this node prunes by its own MiB budget"},
    {"version",            "command-line only"},
    {"help",               "command-line only"},
    {"conf",               "command-line only (-conf=)"},
    {"datadir",            "command-line only (-datadir=)"},
    {NULL, NULL}
};
const char* nodecfg_noeffect_reason(const char* key){
    for (int i = 0; k_noeffect[i].key; i++)
        if (!strcmp(key, k_noeffect[i].key)) return k_noeffect[i].why ? k_noeffect[i].why : "";
    return NULL;
}
int nodecfg_unimplemented(const char* key){
    const char* r = nodecfg_noeffect_reason(key);
    return r != NULL && *r != 0;
}

/* ---- DMN-4 (audit 2026-09-03) helpers ---------------------------------- */

/* Does a `[section]` header name the selected chain?
 *
 * Core's section names are the chain's own name, with one exception: [test]
 * is testnet3. This build refuses testnet3 outright (chainparams_select
 * refuses chain "test", which testnet=1 selects), so a [test] section never
 * applies on a node that runs -- the correct outcome, not an oversight.
 * Comparison is exact and case-sensitive, as Core's is. */
int nodecfg_section_is(const char* section, const char* chain){
    if (!section || !chain) return 0;
    if (!strcmp(section, chain)) return 1;
    /* Core writes the mainnet section as [main] and the chain as "main". */
    return 0;
}

/* The options Core refuses to read from the base section on a non-main chain
 * (common/args.cpp's "-only-applies-to" set): anything that names a port, an
 * address, or a peer, because such a value written without a section is
 * almost always the mainnet one and would silently move the test node onto
 * it. */
int nodecfg_is_network_specific(const char* key){
    static const char* net_keys[] = {
        "port", "rpcport", "bind", "rpcbind", "rpcallowip",
        "addnode", "connect", "seednode", "whitebind", "externalip",
        "onion", "proxy", "torcontrol", "i2psam", "zmqpubrawblock",
        "zmqpubrawtx", "zmqpubhashblock", "zmqpubhashtx", "zmqpubsequence",
        NULL };
    for (int i = 0; net_keys[i]; i++) if (!strcmp(key, net_keys[i])) return 1;
    return 0;
}

/* Is `key` a name this parser applies (as opposed to an unknown key it
 * ignores)? Used only to decide whether a leading "no" is Core's negation
 * prefix or part of a genuine option name, so a future option actually
 * called "noXYZ" cannot be silently rewritten into "XYZ". */
int nodecfg_known_key(const char* key){
    static const char* known[] = {
        "maxconnections","dbcache","maxmempool","mempoolexpiry","minrelaytxfee",
        "bmc.mempooljournal","bmc.indexrunblocks","txospenderindex",
        "bmc.lsmmaxmapmb","bmc.compactundo","bmc.consensusengine","consensusengine",
        "bmc.kernellib","bmc.kernelhalt","bmc.sandbox",
        "incrementalrelayfee","dustrelayfee","blockmintxfee","datacarrier",
        "datacarriersize","permitbaremultisig","acceptnonstdtxn","blocksonly",
        "whitelistrelay","whitelistforcerelay","listen","discover","dnsseed",
        "upnp","natpmp","peerbloomfilters","peerblockfilters","blockfilterindex",
        "txindex","coinstatsindex","addressindex","spentindex","timestampindex",
        "prune","par","checkblockindex","checkmempool","checkaddrman",
        "capturemessages","stopafterblockimport","persistmempool",
        "server","daemon","logips","logtimestamps","debuglogfile","printtoconsole",
        "reindex","reindex-chainstate","fixedseeds","forcednsseed","i2pacceptincoming",
        "v2transport","networkactive","rpccookieperms","deprecatedrpc",
        NULL };
    for (int i = 0; known[i]; i++) if (!strcmp(key, known[i])) return 1;
    return 0;
}

static void set_defaults(void){
    g_cfg.max_connections       = 200;   /* Core v31 default */
    g_cfg.max_outbound          = 8;
    g_cfg.max_block_relay_only  = 2;
    g_cfg.max_feeler            = 1;
    g_cfg.feeler_interval_ms    = 120000L;
    g_cfg.dead_weight_bps       = 32768.0;
    g_cfg.dead_weight_ticks     = 3;
    g_cfg.min_usable_peers      = 8;
    g_cfg.maxpool               = 2048;
    g_cfg.dlc_chunk_blocks      = 16;
    g_cfg.dl_shape_core         = 0;
    g_cfg.dlc_roll_below        = 0;
    g_cfg.addr_max_per_response = 256;
    g_cfg.addr_max_per_netgroup = 16;
    g_cfg.proxyrandomize        = 1;     /* Core DEFAULT_PROXYRANDOMIZE */
    g_cfg.privatebroadcast      = 0;
    g_cfg.dns                   = 1;
    g_cfg.discover              = 1;
    g_cfg.i2pacceptincoming     = 1;
    g_cfg.listenonion           = 1;
    /* 2026-09-01 surface completion -- Core v31.99 defaults */
    g_cfg.n_uacomment = 0; memset(g_cfg.uacomment, 0, sizeof g_cfg.uacomment);
    g_cfg.blockmaxweight = 4000000; g_cfg.blockreservedweight = 8000; g_cfg.blockmintxfee_satkvb = 1;
    g_cfg.blockversion = 0; g_cfg.printpriority = 0;
    g_cfg.mintxfee_satkvb = 1000; g_cfg.fallbackfee_satkvb = 0; g_cfg.discardfee_satkvb = 10000;
    g_cfg.consolidatefeerate_satkvb = 10000; g_cfg.maxapsfee_sat = 0; g_cfg.avoidpartialspends = 0;
    g_cfg.spendzeroconfchange = 1; g_cfg.walletrbf = 1; g_cfg.txconfirmtarget = 6; g_cfg.walletbroadcast = 1;
    g_cfg.keypool = 1000; g_cfg.walletnotify[0] = 0; g_cfg.n_wallet_names = 0;
    snprintf(g_cfg.addresstype, sizeof g_cfg.addresstype, "bech32"); g_cfg.changetype[0] = 0;
    g_cfg.maxtipage = 86400; g_cfg.inboundrelaypercent = 50; g_cfg.whitelistrelay = 1; g_cfg.whitelistforcerelay = 0;
    g_cfg.whitelistrelay_explicit = 0; g_cfg.maxmempool_explicit = 0; g_cfg.acceptstalefeeestimates = 0;
    g_cfg.peerbloomfilters = 0; g_cfg.peerblockfilters = 0; g_cfg.fixedseeds = 1; g_cfg.n_signetseednode = 0;
    g_cfg.txreconciliation = 0;
    g_cfg.logips = 0; g_cfg.logtimestamps = 1; g_cfg.logtimemicros = 0; g_cfg.logthreadnames = 0;
    g_cfg.logsourcelocations = 0; g_cfg.shrinkdebugfile = 1; g_cfg.printtoconsole = 0; g_cfg.loglevel[0] = 0;
    g_cfg.rest = 0; g_cfg.rpcthreads = 4; g_cfg.rpcworkqueue = 64; g_cfg.rpcservertimeout = 30;
    for (int i = 0; i < g_cfg.n_rpcwhitelist; i++) free(g_cfg.rpcwhitelist[i]);
    free(g_cfg.rpcwhitelist); g_cfg.rpcwhitelist = NULL; g_cfg.n_rpcwhitelist = 0;   /* Core: DEFAULT_HTTP_THREADS 4, DEFAULT_HTTP_WORKQUEUE 64, DEFAULT_HTTP_SERVER_TIMEOUT 30 (was 16 threads until 2026-09-08) */
    g_cfg.rpcwhitelistdefault = -1; g_cfg.rpccookieperms = 0;
    g_cfg.limitclustercount = 64; g_cfg.limitclustersize_kvb = 101;
    g_cfg.checkblockindex = 0; g_cfg.checkmempool = 0; g_cfg.checkaddrman = 0; g_cfg.capturemessages = 0;
    g_cfg.stopafterblockimport = 0; g_cfg.mocktime = 0; g_cfg.n_includeconf = 0;
    g_cfg.bantime               = 86400;
    g_cfg.blockfilterindex      = 0;
    g_cfg.txindex               = 0;
    g_cfg.txospenderindex       = 0;
    g_cfg.indexrunblocks        = 20000;
    g_cfg.coinstatsindex        = 0;
    g_cfg.rpccookie             = 1;
    g_cfg.permitbaremultisig    = 1;
    g_cfg.v2transport           = 1;
    g_cfg.lsm_max_map_mb        = 0;
    g_cfg.lsm_max_map_auto      = 1;   /* v0.5.0: auto-bound IBD PSS (25% RAM, 2-16 GiB) */
    g_cfg.compact_undo          = 2;   /* v0.5.0: Core-style txid-free v3 undo default (transparently reads v1+v2+v3) */
    g_cfg.consensus_engine      = 0;
    g_cfg.kernel_lib[0]         = 0;
    g_cfg.kernel_halt           = 1;
    g_cfg.sandbox               = 1;   /* v0.5.0: OS process sandboxing (seccomp-bpf + RLIMIT_CORE=0) */
    g_cfg.bytespersigop         = 20;    /* Core DEFAULT_BYTES_PER_SIGOP */
    g_cfg.disablewallet         = 0;
    g_cfg.reindex               = 0;
    g_cfg.walletdir[0]          = 0;
    g_cfg.debuglogfile[0]       = 0;
    g_cfg.persistmempool        = 1;
    g_cfg.reindex_chainstate    = 0;
    g_cfg.walletpassfile[0]     = 0;
    g_cfg.signetchallenge[0]    = 0;
    /* 0 since 2026-09-24 (was 1). The boot catch-up runs the parallel block download INSIDE
     * the boot phase, and serve_start_rpc() is only reached after it, so on an empty mainnet
     * datadir the node bound no RPC port and wrote no cookie until the whole sync had
     * finished: eighteen hours of a node downloading and validating correctly while being
     * indistinguishable, to anything watching it, from one that failed to start. The natural
     * debugging move -- rpcbind, rpcallowip, the cookie path -- finds nothing wrong, because
     * nothing is.
     *
     * Measured both ways on one empty mainnet datadir, 2026-09-24: with 1, no cookie after
     * four minutes and none due until the end; with 0, "[boot] boot phase complete (0.07s
     * total)" and "[rpc] block archive opened (chain RPCs live)" in the same second.
     *
     * This is also the setting every published benchmark already used: validation/
     * fresh_ibd_run.sh writes bmc.bootcatchup=0, and the captured configs of runs 27, 28 and
     * 29 all carry it. So 18 h 40 m, 18 h 24 m and 18 h 29 m -- and three UTXO sets
     * MuHash-identical to Core's -- are figures for THIS path. The old default is the one no
     * published mainnet run ever exercised.
     *
     * The download still happens: the worker's far-behind trigger runs the parallel downloader
     * when the gap warrants it. What changes is that it no longer runs before anything can
     * observe it. See issues/293. */
    g_cfg.boot_catchup          = 0;
    g_cfg.rpcbind[0]            = 0;
    g_cfg.rpcport               = 0;
    g_cfg.rpcuser[0]            = 0;
    g_cfg.rpcpassword[0]        = 0;
    g_cfg.n_rpcallowip          = 0;
    g_cfg.networkactive         = 1;
    g_cfg.forcednsseed          = 0;
    /* Core's -pid default is bitcoind.pid. This is the ONE config default
     * that deliberately diverges (decided 2026-09-07 with the daemon's
     * rename): the file follows OUR daemon's name, so nothing this node
     * writes on disk carries Core's daemon name. The key keeps Core's
     * semantics: a relative path lands in the per-chain datadir. */
    snprintf(g_cfg.pidfile, sizeof g_cfg.pidfile, "bmcbitcoind.pid");
    g_cfg.blocknotify[0]        = 0;
    g_cfg.alertnotify[0]        = 0;
    g_cfg.startupnotify[0]      = 0;
    g_cfg.shutdownnotify[0]     = 0;
    g_cfg.maxtxfee_sat          = 10000000;   /* Core DEFAULT_TRANSACTION_MAXFEE, 0.1 BTC */
    g_cfg.asmap[0]              = 0;
    g_cfg.n_rpcauth             = 0;
    g_cfg.maxsendbuffer_kb      = 1000;   /* Core -maxsendbuffer default */
    for (int i = 0; i < 5; i++) g_cfg.zmq_hwm[i] = 1000;
    g_cfg.rpccookiefile[0]      = 0;
    memset(g_cfg.minchainwork, 0, 32);
    g_cfg.have_minchainwork     = 0;
    g_cfg.utxo_bulk_slots_log2  = 22;
    g_cfg.utxo_bulk_blob_mb     = 1024;
    g_cfg.utxo_bulk_gap_blocks  = 50000L;
    g_cfg.utxo_compact_threshold= 12;
    g_cfg.assumevalid_mode      = 0;        /* the chain default (Core defaultAssumeValid) */
    memset(g_cfg.assumevalid, 0, 32);
    g_cfg.dbcache_mb            = 450;      /* Core v31.1 default (MiB), 2026-09-29 */
    g_cfg.connect_timeout_ms    = 5000;     /* Core's -timeout default */
    g_cfg.peer_timeout_s        = 60;       /* Core's -peertimeout default */
    g_cfg.port                  = 8333;
    g_cfg.coinstatshist_repair = 1; g_cfg.coinstatshist_workers = 0; g_cfg.benchlog = 0; g_cfg.async_flush = 1; g_cfg.memtable_anon = 1; g_cfg.lsm_reads_pread = 0; g_cfg.drop_appends = 0; g_cfg.esplora_port = 0; snprintf(g_cfg.esplora_bind, sizeof g_cfg.esplora_bind, "127.0.0.1");
    g_cfg.port_explicit         = 0;
    snprintf(g_cfg.chain, sizeof g_cfg.chain, "main");
    g_cfg.listen                = 1;
    g_cfg.addrindex             = 0;
    g_cfg.blocksonly            = 0;
    g_cfg.bind_addr[0]          = 0;
    g_cfg.par                   = 0;
    g_cfg.catchup_workers       = 10;    /* derived from the outbound classes unless the key appears */
    g_cfg.catchup_workers_explicit = 0;
    g_cfg.dial_rate_limit       = 0;
    g_cfg.download_rate_limit_kbps = 0;
    g_cfg.upload_rate_limit_kbps = 0;
    g_cfg.maxrecvbuffer_kb      = 5000;
    g_cfg.maxmempool_mb         = 300;
    g_cfg.mempoolexpiry_h       = 336;
    g_cfg.mempooljournal        = 0;
    g_cfg.maxuploadtarget_mb    = 0;
    g_cfg.minrelaytxfee_satkvb  = 100;
    g_cfg.incrementalrelayfee_satkvb = 100;
    g_cfg.limitancestorcount    = 25;
    g_cfg.limitancestorsize_kvb = 101;
    g_cfg.limitdescendantcount  = 25;
    g_cfg.limitdescendantsize_kvb = 101;
    g_cfg.mempoolfullrbf        = 1;
    g_cfg.dustrelayfee_satkvb   = 3000;
    g_cfg.datacarrier           = 1;
    g_cfg.datacarriersize       = 100000;
    g_cfg.acceptnonstdtxn       = 0;
    g_cfg.dnsseed               = 1;
    g_cfg.connect_only          = 0;
    g_cfg.n_seednode = g_cfg.n_addnode = g_cfg.n_connect = 0;
    g_cfg.seednode[0][0] = g_cfg.addnode[0][0] = g_cfg.connectn[0][0] = 0;
    memset(g_cfg.seednode_port, 0, sizeof g_cfg.seednode_port);
    memset(g_cfg.addnode_port,  0, sizeof g_cfg.addnode_port);
    memset(g_cfg.connectn_port, 0, sizeof g_cfg.connectn_port);
    g_cfg.prune_mib             = 0;
    g_cfg.checkblocks           = 6;
    g_cfg.checklevel            = 3;
    g_cfg.stopatheight          = 0;
}

/* Append one host to a repeatable-key list.
 *
 * Accepts "host" or "host:port". ANY port is honoured: the host is stored
 * bare (those strings flow into inet_pton()/address-book paths that must not
 * see a suffix) and the port goes in the PARALLEL <list>_port array, which
 * the dial paths consult through node_config_peer_port().
 *
 * This used to reject every port but a chain default, on the grounds that the
 * dial paths took a bare IP and one fixed port. The cost was worse than the
 * gap it papered over: pointing the node at a peer on any other port dropped
 * the entry, and the node then sat at tip=0 with peers=0/0 looking healthy.
 * Core accepts any host:port; so do we now.
 * Returns 1 if the entry was stored. */
static int cfg_addlist(char list[][64], unsigned short ports[], int* n,
                       const char* val, const char* key, int* bad){
    char host[64];
    if(!*val){ fprintf(stderr,"[config] %s= empty -- ignoring\n", key); (*bad)++; return 0; }
    if(strlen(val) >= sizeof host){
        fprintf(stderr,"[config] %s=%s too long (max %d) -- ignoring\n", key, val, (int)sizeof host - 1);
        (*bad)++; return 0;
    }
    snprintf(host, sizeof host, "%s", val);
    if(strchr(host,' ')||strchr(host,'\t')){
        fprintf(stderr,"[config] %s=%s contains whitespace -- ignoring\n", key, val);
        (*bad)++; return 0;
    }
    int port = 0;
    { char* colon = strrchr(host,':');
      if(colon){
        /* IPv6 literals would need brackets to be unambiguous here; the dial
         * paths are IPv4-only (AF_INET throughout), so a bare trailing colon
         * group can only be a port. */
        char* end = NULL;
        long p = strtol(colon+1, &end, 10);
        if(end == colon+1 || (end && *end)){
            fprintf(stderr,"[config] %s=%s has a non-numeric port -- ignoring\n", key, val);
            (*bad)++; return 0;
        }
        if(p < 1 || p > 65535){
            fprintf(stderr,"[config] %s=%s port out of range (1-65535) -- ignoring\n", key, val);
            (*bad)++; return 0;
        }
        port = (int)p;
        *colon = 0;
      } }
    if(!host[0]){ fprintf(stderr,"[config] %s=%s has no host part -- ignoring\n", key, val); (*bad)++; return 0; }
    for(int i=0;i<*n;i++) if(!strcmp(list[i],host)) return 0;   /* dedupe, silently */
    if(*n >= CFG_MAX_NODES){
        fprintf(stderr,"[config] %s=%s ignored -- at most %d entries per key\n", key, val, CFG_MAX_NODES);
        (*bad)++; return 0;
    }
    snprintf(list[*n], 64, "%s", host);
    if(ports) ports[*n] = (unsigned short)port;
    (*n)++;
    return 1;
}

/* See node_config.h. Scans all three named-peer lists; 0 means "no port was
 * configured for this host", which callers read as "dial the chain default". */
int node_config_peer_port(const char* host){
    if(!host || !*host) return 0;
    for(int i=0;i<g_cfg.n_connect;i++)
        if(!strcmp(g_cfg.connectn[i], host) && g_cfg.connectn_port[i]) return g_cfg.connectn_port[i];
    for(int i=0;i<g_cfg.n_addnode;i++)
        if(!strcmp(g_cfg.addnode[i], host) && g_cfg.addnode_port[i]) return g_cfg.addnode_port[i];
    for(int i=0;i<g_cfg.n_seednode;i++)
        if(!strcmp(g_cfg.seednode[i], host) && g_cfg.seednode_port[i]) return g_cfg.seednode_port[i];
    return 0;
}

int node_config_is_manual(const char* ip){
    if(!ip || !*ip) return 0;
    for(int i=0;i<g_cfg.n_addnode;i++) if(!strcmp(g_cfg.addnode[i], ip)) return 1;
    for(int i=0;i<g_cfg.n_connect;i++) if(!strcmp(g_cfg.connectn[i], ip)) return 1;
    return 0;
}
int node_config_manual_kind(const char* ip){
    if(!ip || !*ip) return 0;
    for(int i=0;i<g_cfg.n_connect;i++) if(!strcmp(g_cfg.connectn[i], ip)) return 2;
    for(int i=0;i<g_cfg.n_addnode;i++) if(!strcmp(g_cfg.addnode[i], ip)) return 1;
    return 0;
}

/* Clamp to values that cannot wedge the node. A config file is operator input,
 * not trusted input: a typo that sets min_usable_peers to 0 or maxpool to -1
 * should not be able to reproduce the peer-starvation stall that a bad
 * eviction threshold caused on 2026-08-18. */
static int hexval(int c){ return c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:c>='A'&&c<='F'?c-'A'+10:-1; }
/* ---------------------------------------------------------------- DMN-9
 * (audit 2026-09-03) Bounded integer parsing.
 *
 * Every numeric key went through `atoi`, which truncates strtol's long to an
 * int: `maxconnections=4294967496` wrapped to 200 and sailed straight through
 * the clamp that exists to catch exactly that, so a typo silently produced a
 * plausible-looking wrong setting. Core's LocaleIndependentAtoi returns 0 for
 * anything it cannot represent, which the clamp below then reports.
 *
 * Returns 0 (and warns) on overflow, trailing garbage or an empty value, so
 * an unusable setting is visible instead of being quietly reinterpreted. */
static long long nodecfg_strtoll(const char* s, const char* key, int* overflowed){
    if (overflowed) *overflowed = 0;
    if (!s || !*s) return 0;
    errno = 0;
    char* end = 0;
    long long v = strtoll(s, &end, 10);
    if (errno == ERANGE || end == s || (end && *end)){
        if (overflowed) *overflowed = 1;
        fprintf(stderr, "[config] %s=%s is not a usable number -- reading it as 0\n",
                key ? key : "?", s);
        return 0;
    }
    return v;
}

/* The int-width form: out-of-range is 0, as Core's LocaleIndependentAtoi. */
static int nodecfg_atoi(const char* s, const char* key){
    int ovf = 0;
    long long v = nodecfg_strtoll(s, key, &ovf);
    if (ovf) return 0;
    if (v > INT_MAX || v < INT_MIN){
        fprintf(stderr, "[config] %s=%s does not fit an int -- reading it as 0\n",
                key ? key : "?", s);
        return 0;
    }
    return (int)v;
}

static int clamp_int(int v, int lo, int hi, const char* key, int* bad){
    if(v < lo || v > hi){
        fprintf(stderr,"[config] %s=%d out of range [%d,%d] -- ignoring\n", key, v, lo, hi);
        (*bad)++; return -1;
    }
    return v;
}

/* -conf=<path>, set by main() before any load. Highest precedence: an
 * operator who names a file must get that file or a clear failure, never a
 * silent fallback to a different one. */
static char g_conf_override[512];
void node_config_set_conf_path(const char* path){
    snprintf(g_conf_override, sizeof g_conf_override, "%s", path ? path : "");
}
const char* node_config_path(const char* datadir, char* buf, unsigned long cap){
    if(g_conf_override[0]){ snprintf(buf, cap, "%s", g_conf_override); return buf; }
    const char* env = getenv("BITCOIN_CONF");
    if(env && *env){ snprintf(buf, cap, "%s", env); return buf; }
    snprintf(buf, cap, "%s/bitcoin.conf", datadir);
    if(access(buf, R_OK)==0) return buf;
    snprintf(buf, cap, "%s/../config/bitcoin.conf", datadir);
    return buf;
}

static int g_include_depth = 0;

/* ---- CFG-3 / CFG-4 (audit 2026-10-23): Core's line grammar ---------------
 * Core reads the file with std::getline (common/config.cpp GetConfigOptions):
 * a line of any length is ONE line; everything from the first '#' is a
 * comment; the rest is trimmed of " \t\r\n". What is left is empty, a
 * `[section]` (first char '[' AND last char ']'), or `key=value` -- and
 * anything else is a parse error that stops the node:
 *   - a line starting with '-' ("options ... must be specified without
 *     leading -"),
 *   - a line with no '=' -- which is what `[regtest` without its ']' is,
 *   - a '#' on an rpcpassword line ("can be ambiguous").
 * This parser used to read 1024-byte fgets chunks, so a long comment's tail
 * came back as a fresh "line" and was parsed as a key, and it merely warned
 * on `[regtest` and went on applying the following keys to whatever section
 * came before -- the base section, on mainnet, for a block an operator wrote
 * for regtest. */
static char g_cfg_err[512];
const char* node_config_error(void){ return g_cfg_err[0] ? g_cfg_err : NULL; }
/* The message is pre + detail + post: literal format strings only. */
static void cfg_fail(const char* path, long lineno, const char* pre, const char* detail, const char* post){
    if(g_cfg_err[0]) return;                      /* the first error is the one to report */
    char m[256]; snprintf(m, sizeof m, "%s%s%s", pre, detail ? detail : "", post ? post : "");
    if(lineno > 0) snprintf(g_cfg_err, sizeof g_cfg_err, "%s line %ld: %s", path, lineno, m);
    else           snprintf(g_cfg_err, sizeof g_cfg_err, "%s: %s", path, m);
    fprintf(stderr, "[config] FATAL: %s\n", g_cfg_err);
}
enum { CL_EMPTY, CL_SECTION, CL_KV, CL_ERROR };
static int cfg_trim_ws(int c){ return c==' '||c=='\t'||c=='\r'||c=='\n'; }
/* Classify one line IN PLACE (it is modified). For CL_SECTION, *key is the
 * section name; for CL_KV, key and val are the trimmed halves; for CL_ERROR,
 * *key is the reason. */
static int cfg_classify(char* line, char** key, char** val){
    int used_hash = 0;
    char* h = strchr(line, '#'); if(h){ *h = 0; used_hash = 1; }
    char* p = line; while(*p && cfg_trim_ws((unsigned char)*p)) p++;
    size_t n = strlen(p); while(n && cfg_trim_ws((unsigned char)p[n-1])) p[--n] = 0;
    if(!n) return CL_EMPTY;
    if(p[0]=='[' && p[n-1]==']'){ p[n-1] = 0; *key = p + 1; return CL_SECTION; }
    if(p[0]=='-'){ *key = (char*)"options in the configuration file must be specified without a leading -"; return CL_ERROR; }
    char* eq = strchr(p, '=');
    if(!eq){ *key = (char*)"not a key=value line or a [section] header"; return CL_ERROR; }
    *eq = 0;
    char* k = p; size_t kl = strlen(k); while(kl && cfg_trim_ws((unsigned char)k[kl-1])) k[--kl] = 0;
    char* v = eq + 1; while(*v && cfg_trim_ws((unsigned char)*v)) v++;
    if(used_hash && strstr(k, "rpcpassword")){
        *key = (char*)"using # in rpcpassword can be ambiguous and should be avoided"; return CL_ERROR; }
    *key = k; *val = v;
    return CL_KV;
}
/* Core InterpretBool: an empty value is true, otherwise the leading integer
 * is nonzero. */
static int cfg_bool(const char* v){ return !v || !*v || atoi(v) != 0; }
/* Core ToIntegral<uint16_t> then "!= 0" (init.cpp CheckHostPortOptions):
 * decimal digits only, 1..65535. -1 when it is not a port. */
static int cfg_port(const char* v){
    if(!v || !*v) return -1;
    long r = 0;
    for(const char* c = v; *c; c++){
        if(*c < '0' || *c > '9') return -1;
        r = r * 10 + (*c - '0'); if(r > 65535) return -1;
    }
    return r >= 1 ? (int)r : -1;
}
/* CFG-5: Core's SplitHostPort (util/strencodings.cpp), then the host must
 * fit `hcap`. A colon is the port separator only when it follows "[...]" or
 * is the only colon; a bracketed host loses its brackets. Returns 0 when the
 * port part is not 1..65535 or the host is empty or too long. */
static int cfg_split_host_port(const char* in, char* host, size_t hcap, int* port){
    size_t n = strlen(in);
    const char* colon = strrchr(in, ':');
    int valid = 0;
    *port = 0;
    if(colon){
        size_t ci = (size_t)(colon - in);
        int bracketed = in[0] == '[' && ci > 0 && in[ci-1] == ']';
        int multi = 0;
        for(size_t k = 0; k < ci; k++) if(in[k] == ':'){ multi = 1; break; }
        if(ci == 0 || bracketed || !multi){
            int p = cfg_port(colon + 1);
            if(p > 0){ *port = p; n = ci; valid = 1; }
        } else valid = 1;
    } else valid = 1;
    if(!valid) return 0;
    const char* h = in; size_t hl = n;
    if(hl >= 2 && h[0] == '[' && h[hl-1] == ']'){ h++; hl -= 2; }
    if(!hl || hl >= hcap) return 0;
    memcpy(host, h, hl); host[hl] = 0;
    return 1;
}
/* CFG-1: Core's precedence for the single-valued RPC keys -- a section value
 * outranks a base one, and the first value at a rank wins. */
static int g_rank_rpcport, g_rank_rpcuser, g_rank_rpcpassword;
static int cfg_rank_take(int* have, int rank){
    if(*have >= rank) return 0;
    *have = rank; return 1;
}

long node_config_load(const char* path){
    if(!g_include_depth){
        set_defaults();
        g_cfg_err[0] = 0;
        g_rank_rpcport = g_rank_rpcuser = g_rank_rpcpassword = 0;
    }
    FILE* f = fopen(path, "r");
    if(!f){
        fprintf(stderr,"[config] no config file at %s -- using compiled defaults\n", path);
        return 0;
    }
    char* gl = NULL; size_t glcap = 0;            /* CFG-4: getline, any length */
    long applied = 0; int bad = 0; int unimpl = 0;
    /* ---- DMN-4 (audit 2026-09-03): SECTIONS and NEGATION ----
     *
     * A `[section]` line has no `=`, so the loop below used to `continue`
     * past it and then apply every following key unconditionally. That is
     * not a cosmetic gap. An operator who reuses a Core bitcoin.conf holding
     * the common dev block
     *
     *     [regtest]
     *     rpcallowip=0.0.0.0/0
     *     rpcbind=0.0.0.0
     *
     * while running mainnet gets, in Core, three inert lines. Here they were
     * applied: rpc_acl_add("0.0.0.0/0") succeeded, rpcbind was honoured
     * because rpc_acl_configured() > 0, and the MAINNET RPC server bound
     * every interface and accepted every source. `[regtest] connect=...`
     * likewise pinned a mainnet node to a loopback peer.
     *
     * Core scopes keys under [main], [test], [testnet4], [signet] and
     * [regtest] to that chain. Doing the same needs the chain BEFORE the
     * keys are applied, and the chain itself comes from this file -- so the
     * file is read twice: once for the chain selectors in the base section
     * (which is the only place Core honours them), then once for real. */
    char cur_section[64] = "";
    {
        /* Core GetChainArg: -chain, -regtest, -signet, -testnet, -testnet4
         * from the base section, last value wins, and MORE THAN ONE of them
         * set is an error ("Invalid combination ... Can use at most one").
         * CFG-6: the name must be one Core knows (ChainTypeFromString: main,
         * test, testnet4, signet, regtest); "mainnet" is not one, and was
         * accepted by chainparams_select while every "is this main?" test in
         * this file said no -- so the base section's network keys, bind=
         * among them, were dropped and P2P listened on every interface. */
        int in_base = 1, have_chain = 0;
        int sel_regtest = 0, sel_signet = 0, sel_testnet = 0, sel_testnet4 = 0;
        char chain_val[64] = "";
        while(getline(&gl, &glcap, f) >= 0){
            char *k0 = 0, *v0 = 0;
            int t0 = cfg_classify(gl, &k0, &v0);
            if(t0 == CL_SECTION){ in_base = 0; continue; }
            if(t0 != CL_KV || !in_base) continue;   /* errors are reported by the main pass */
            int neg = (k0[0]=='n' && k0[1]=='o');
            const char* kk = neg ? k0 + 2 : k0;
            int b0 = neg ? !cfg_bool(v0) : cfg_bool(v0);
            if     (!neg && !strcmp(kk,"chain")){ have_chain = 1; snprintf(chain_val, sizeof chain_val, "%s", v0); }
            else if(!strcmp(kk,"regtest"))  sel_regtest  = b0;
            else if(!strcmp(kk,"signet"))   sel_signet   = b0;
            else if(!strcmp(kk,"testnet"))  sel_testnet  = b0;
            else if(!strcmp(kk,"testnet4")) sel_testnet4 = b0;
        }
        if(have_chain + sel_regtest + sel_signet + sel_testnet + sel_testnet4 > 1){
            cfg_fail(path, 0, "Invalid combination of -regtest, -signet, -testnet, -testnet4 and -chain. Can use at most one.", NULL, NULL);
            free(gl); fclose(f); return -1;
        }
        const char* pick = have_chain ? chain_val : sel_regtest ? "regtest" : sel_signet ? "signet"
                         : sel_testnet ? "test" : sel_testnet4 ? "testnet4" : NULL;
        if(pick){
            static const char* const core_chains[] = { "main", "test", "testnet4", "signet", "regtest" };
            const char* known = NULL;
            for(unsigned ci = 0; ci < sizeof core_chains / sizeof core_chains[0]; ci++)
                if(!strcmp(pick, core_chains[ci])) known = core_chains[ci];
            if(!known){
                cfg_fail(path, 0, "Unknown chain ", pick, ". (Core's names: main, test, testnet4, signet, regtest)");
                free(gl); fclose(f); return -1;
            }
            snprintf(g_cfg.chain, sizeof g_cfg.chain, "%s", known);
        }
        rewind(f);
    }

    /* -connect implies -dnsseed=0 and -listen=0 in Core, but only when those
     * were not set explicitly. The implication therefore has to run AFTER the
     * whole file is read: `listen=1` may appear on a line BELOW `connect=`,
     * and a file must not mean different things depending on key order. */
    int saw_dnsseed = 0, saw_listen = 0;
    long lineno = 0;
    while(getline(&gl, &glcap, f) >= 0){
        lineno++;
        /* 2026-09-08: Core strips everything from the first '#' on a line
         * (common/config.cpp GetConfigOptions), so `printtoconsole=1  # why`
         * is printtoconsole=1 there. Here the value "1  # why" was "not a
         * usable number" and silently became 0: the 09-08 bench resume lost
         * its console tee to exactly that line. Same rule now, same limit:
         * a '#' inside a value truncates it in Core too (and on an
         * rpcpassword line Core refuses the file, as cfg_classify does). */
        char *key = 0, *val = 0;
        int lt = cfg_classify(gl, &key, &val);
        if(lt == CL_EMPTY) continue;
        if(lt == CL_ERROR){
            cfg_fail(path, lineno, "parse error: ", key, NULL);
            free(gl); fclose(f); return -1;
        }
        /* DMN-4: a section header changes which chain the following keys
         * belong to. Previously it fell through the `no =` test and was
         * simply ignored, taking its scoping with it. A name too long to be
         * any chain's is kept as one that matches none. */
        if(lt == CL_SECTION){
            if(strlen(key) >= sizeof cur_section) snprintf(cur_section, sizeof cur_section, "?");
            else snprintf(cur_section, sizeof cur_section, "%s", key);
            continue;
        }
        size_t kl = strlen(key);

        /* DMN-4: apply a sectioned key only on its own chain. */
        if(cur_section[0] && !nodecfg_section_is(cur_section, g_cfg.chain)){
            continue;
        }
        /* DMN-4: Core IGNORES network-specific options that appear outside
         * any section when the selected chain is not main, with a warning --
         * because a bare `port=` in a file that also has a [regtest] block
         * almost always means the mainnet port and would silently move the
         * test node. Same rule, same reason, said out loud. */
        if(!cur_section[0] && strcmp(g_cfg.chain, "main") != 0 && nodecfg_is_network_specific(key)){
            fprintf(stderr,"[config] %s= is network-specific and appears outside any section "
                           "while chain=%s: ignoring it (Core does the same; put it under [%s] to apply it)\n",
                    key, g_cfg.chain, g_cfg.chain);
            continue;
        }
        /* DMN-4: Core's negation. `-noX` is `-X=0`, so `noX=1` means X=0 and
         * `noX=0` means X=1. Rewritten here into the key/value the chain
         * below already understands, so every boolean option gets it at once
         * rather than one at a time. Only applied when the remainder is a key
         * this parser knows, so a genuine option starting with "no" -- there
         * is none today, but there could be -- is not silently mangled. */
        char negbuf[128];
        if(kl > 2 && key[0]=='n' && key[1]=='o' && nodecfg_known_key(key+2)){
            snprintf(negbuf, sizeof negbuf, "%s", key+2);
            int on = nodecfg_atoi(val, key) ? 0 : 1;    /* noX=1 -> X=0 (DMN-9: bounded) */
            fprintf(stderr,"[config] %s=%s -> %s=%d (Core negation)\n", key, val, negbuf, on);
            key = negbuf; kl = strlen(negbuf);
            val = on ? (char*)"1" : (char*)"0";
        }

        /* DMN-9: bounded, not atoi -- and parsed only when a key's branch
         * actually reads it. It used to be parsed for EVERY key before the
         * dispatch, so every string-valued key logged "is not a usable
         * number -- reading it as 0" (production: bind=10.0.0.2 and all
         * four zmqpub* addresses) although its value was applied correctly;
         * a monitor parses these lines. IV parses on first use and memoises,
         * so a numeric key still warns exactly once on a bad value. */
        int iv_have = 0, iv_memo = 0; int t;
#define IV (iv_have ? iv_memo : (iv_have = 1, iv_memo = nodecfg_atoi(val, key)))

        /* ---- keys Bitcoin Core actually defines: same name, same units ----
         * A real bitcoin.conf must work here unchanged, and our file must not
         * break Core. Core ignores unknown keys and so do we, so the file
         * stays genuinely shared. */
        if     (!strcmp(key,"maxconnections")){ t=clamp_int(IV,16,4096,key,&bad); if(t>=0){g_cfg.max_connections=t;applied++;} }
        else if(!strcmp(key,"dbcache")){
            /* Core's -dbcache is the UTXO cache size in MB (default 450) --
             * exactly the knob this node needs for catch-up memtable sizing,
             * so honour it rather than inventing a parallel setting. Split it
             * ~1:3 between the slot table and the value/script blob, and
             * derive slots_log2 from the table's share at ~64B per slot. */
            t=clamp_int(IV,4,262144,key,&bad);
            if(t>=0){
                g_cfg.dbcache_mb = t;
                double table_bytes = (double)t * 1048576.0 * 0.25;
                int lg = 16; while(lg < 26 && ((double)(1UL<<(lg+1)) * 64.0) <= table_bytes) lg++;
                g_cfg.utxo_bulk_slots_log2 = lg;
                g_cfg.utxo_bulk_blob_mb    = (t*3)/4 < 16 ? 16 : (t*3)/4;
                applied++;
            }
        }
        else if(!strcmp(key,"timeout")){      /* Core: connect timeout, ms  */
            t=clamp_int(IV,1000,120000,key,&bad); if(t>=0){g_cfg.connect_timeout_ms=t;applied++;} }
        else if(!strcmp(key,"peertimeout")){  /* Core: peer inactivity, s   */
            t=clamp_int(IV,5,3600,key,&bad);  if(t>=0){g_cfg.peer_timeout_s=t;applied++;} }
        else if(!strcmp(key,"port")){         /* Core: P2P listen port      */
            t=clamp_int(IV,1,65535,key,&bad); if(t>=0){g_cfg.port=t;g_cfg.port_explicit=1;applied++;} }
        else if(!strcmp(key,"chain") || !strcmp(key,"regtest") || !strcmp(key,"testnet4")
                || !strcmp(key,"signet") || !strcmp(key,"testnet")){
            /* Core -chain / -regtest / -testnet4 / -signet / -testnet: the
             * chain was chosen by the first pass, from the base section only
             * (Core GetChainArg reads no network section). Inside a section
             * these do nothing, in Core and here. */
            if(!cur_section[0]) applied++; }
        /* CFG-1: the RPC listener's port and the legacy credential pair. */
        else if(!strcmp(key,"rpcport")){      /* Core: 1..65535, else InitError */
            int rp = cfg_port(val);
            if(rp < 0){
                cfg_fail(path, lineno, "Invalid port specified in -rpcport: '", val, "'");
                free(gl); fclose(f); return -1;
            }
            if(cfg_rank_take(&g_rank_rpcport, cur_section[0] ? 2 : 1)) g_cfg.rpcport = rp;
            applied++; }
        else if(!strcmp(key,"rpcuser") || !strcmp(key,"rpcpassword")){
            int isuser = key[3] == 'u';
            char* dst = isuser ? g_cfg.rpcuser : g_cfg.rpcpassword;
            size_t cap = isuser ? sizeof g_cfg.rpcuser : sizeof g_cfg.rpcpassword;
            if(strlen(val) >= cap){              /* never a silently truncated credential */
                cfg_fail(path, lineno, "", key, " is longer than this node accepts");
                free(gl); fclose(f); return -1;
            }
            if(cfg_rank_take(isuser ? &g_rank_rpcuser : &g_rank_rpcpassword, cur_section[0] ? 2 : 1))
                snprintf(dst, cap, "%s", val);
            applied++; }
        else if(!strcmp(key,"addrindex")){    /* EXTENSION: live addr index */
            t=clamp_int(IV,0,1,key,&bad); if(t>=0){g_cfg.addrindex=t;applied++;} }
        else if(!strcmp(key,"bytespersigop")){ /* Core: -bytespersigop=<n> */
            t=clamp_int(IV,1,100000,key,&bad);
            if(!bad){ g_cfg.bytespersigop=t; applied++; } }
        else if(!strcmp(key,"disablewallet")){ /* Core: -disablewallet */
            g_cfg.disablewallet = IV?1:0; applied++; }
        else if(!strcmp(key,"reindex")){       /* Core -reindex (one-shot, see main.c) */
            g_cfg.reindex = IV?1:0; applied++; }
        else if(!strcmp(key,"walletdir")){     /* Core -walletdir=<dir> (absolute, or relative to the chain dir) */
            snprintf(g_cfg.walletdir,sizeof g_cfg.walletdir,"%s",val); applied++; }
        else if(!strcmp(key,"debuglogfile")){ /* Core: -debuglogfile=<file>, 0 = none */
            snprintf(g_cfg.debuglogfile,sizeof g_cfg.debuglogfile,"%s",val); applied++; }
        else if(!strcmp(key,"bind")){         /* Core: -bind=<addr>[:<port>][=onion] */
            /* CFG-5 (audit 2026-10-23): this split at the LAST colon and
             * atoi'd the rest, so bind=::1 became host ":" and port 1, and a
             * bad port was quietly dropped. Core splits with SplitHostPort
             * ([v6]:port, bare v6, v4:port, host) and refuses an invalid
             * port or an address it cannot parse (CheckHostPortOptions, then
             * a numeric Lookup). =onion is refused: this node has no
             * separate onion-inbound bind, and treating "8334=onion" as a
             * port would move the main listener. */
            char host[64]; int bp = 0;
            const char* why = NULL;
            /* An empty bind= keeps meaning "not set" (every interface), as
             * the sample config documents; it names no address to widen. */
            if(!*val){ g_cfg.bind_addr[0] = 0; applied++; continue; }
            if(strchr(val, '=')) why = strstr(val, "=onion") ? "the =onion bind is not supported by this node" : "not an address[:port]";
            else if(!cfg_split_host_port(val, host, sizeof host, &bp)) why = "invalid port or address";
            else {
                unsigned char a6[16];
                if(inet_pton(AF_INET, host, a6) != 1 && inet_pton(AF_INET6, host, a6) != 1)
                    why = "not a numeric IPv4 or IPv6 address";
            }
            if(why){
                char bm[200]; snprintf(bm, sizeof bm, "bind=%.120s: %s", val, why);
                cfg_fail(path, lineno, "Invalid -", bm, NULL);
                free(gl); fclose(f); return -1;
            }
            if(bp) g_cfg.port = bp;
            snprintf(g_cfg.bind_addr,sizeof g_cfg.bind_addr,"%s",host);
            applied++; }
        else if(!strcmp(key,"bmc.dialratelimit")){
            /* outbound connection attempts per second, node-wide (2026-09-07).
             * 0 = off. Run 14 hammered one peer at 12 reconnects a second; the
             * fail-backoff ended that, and this is the operator's ceiling on
             * the node as a whole, probes and crawlers included. */
            t=clamp_int(IV,0,10000,key,&bad); if(t!=-1){ g_cfg.dial_rate_limit=t; applied++; } }
        else if(!strcmp(key,"bmc.downloadratelimit")){
            /* KB/s the sync may pull, node-wide (2026-09-07). 0 = off. Charged
             * per block in the parallel download and per page in the header
             * fetch; probes and the keep-up legs are exempt. */
            t=clamp_int(IV,0,10000000,key,&bad); if(t!=-1){ g_cfg.download_rate_limit_kbps=t; applied++; } }
        else if(!strcmp(key,"bmc.coinstatshistrepair")){   /* EXTENSION (2026-09-08): the coinstats history base repairs itself */
            g_cfg.coinstatshist_repair = IV?1:0; applied++; }
        else if(!strcmp(key,"bmc.coinstatshistworkers")){
            t=clamp_int(IV,0,64,key,&bad); if(t>=0){g_cfg.coinstatshist_workers=t;applied++;} }
        else if(!strcmp(key,"bmc.benchlog")){       /* EXTENSION (2026-10-04): [bench] stage-timing lines, see node_config.h */
            g_cfg.benchlog = IV?1:0; applied++; }
        else if(!strcmp(key,"bmc.asyncflush")){     /* EXTENSION (2026-10-06, plan B3): the memtable flush in a forked writer; 0 = inline */
            g_cfg.async_flush = IV?1:0; applied++; }
        else if(!strcmp(key,"bmc.memtableanon")){   /* EXTENSION (2026-10-07, plan B11): the live memtable in anonymous huge-page memory; 0 = file mappings */
            g_cfg.memtable_anon = IV?1:0; applied++; }
        else if(!strcmp(key,"bmc.lsmreads")){   /* EXTENSION (2026-10-11): how the UTXO run lookups read records -- mmap (the mapped fast path) or pread (the run files stay page cache, out of the PSS) */
            if(!strcmp(val,"pread"))     { g_cfg.lsm_reads_pread = 1; applied++; }
            else if(!strcmp(val,"mmap")) { g_cfg.lsm_reads_pread = 0; applied++; }
            else { fprintf(stderr,"[config] bmc.lsmreads=%s: expected mmap or pread -- ignoring\n", val); bad++; } }
        else if(!strcmp(key,"bmc.lsmmaxmapmb")){ /* EXTENSION (v0.5.0): soft PSS cap (MB) or "auto"; 0 = unbounded */
            if(!strcmp(val,"auto")){ g_cfg.lsm_max_map_auto = 1; g_cfg.lsm_max_map_mb = 0; applied++; }
            else { t=clamp_int(IV,0,1048576,key,&bad); if(t>=0){ g_cfg.lsm_max_map_auto = 0; g_cfg.lsm_max_map_mb=(unsigned long)t; applied++; } } }
        else if(!strcmp(key,"bmc.compactundo")){ /* EXTENSION (v0.5.0): 2 = txid-free v3 (default), 1 = v2, 0 = legacy v1 */
            t=clamp_int(IV,0,2,key,&bad); if(t>=0){ g_cfg.compact_undo = t; applied++; } }
        else if(!strcmp(key,"bmc.consensusengine") || !strcmp(key,"consensusengine")){ /* EXTENSION (v0.3.0): bmc|dual|kernel */
            if(!strcmp(val,"bmc"))         { g_cfg.consensus_engine = 0; applied++; }
            else if(!strcmp(val,"dual"))   { g_cfg.consensus_engine = 1; applied++; }
            else if(!strcmp(val,"kernel")) { g_cfg.consensus_engine = 2; applied++; }
            else { fprintf(stderr,"[config] %s=%s: expected bmc, dual, or kernel -- ignoring\n", key, val); bad++; } }
        else if(!strcmp(key,"bmc.kernellib")){   /* EXTENSION (v0.3.0): path to libbitcoinkernel.so/.dylib */
            snprintf(g_cfg.kernel_lib, sizeof g_cfg.kernel_lib, "%s", val); applied++; }
        else if(!strcmp(key,"bmc.kernelhalt")){  /* EXTENSION (v0.3.0): halt on dual-mode divergence (default 1) */
            g_cfg.kernel_halt = IV?1:0; applied++; }
        else if(!strcmp(key,"bmc.sandbox")){     /* EXTENSION (v0.5.0): OS process sandbox (default 1; 0 = disable) */
            g_cfg.sandbox = IV?1:0; applied++; }
        else if(!strcmp(key,"bmc.dropappends")){   /* EXTENSION (2026-10-11, plan B16): drop the blk/rev append streams from the page cache behind the applier; 0 = leave them */
            g_cfg.drop_appends = IV?1:0; applied++; }
        else if(!strcmp(key,"bmc.esploraport")){   /* EXTENSION: the Esplora facade (rpc_esplora.c), 0 = off */
            t=clamp_int(IV,0,65535,key,&bad); if(t>=0){g_cfg.esplora_port=t;applied++;} }
        else if(!strcmp(key,"bmc.esplorabind")){
            snprintf(g_cfg.esplora_bind,sizeof g_cfg.esplora_bind,"%s",val); applied++; }
        else if(!strcmp(key,"bmc.uploadratelimit")){
            /* KB/s the node may SEND, node-wide (2026-09-08). 0 = off. A
             * rate, unlike Core's -maxuploadtarget (a MiB/day budget, kept
             * separately with Core's semantics). */
            t=clamp_int(IV,0,10000000,key,&bad); if(t!=-1){ g_cfg.upload_rate_limit_kbps=t; applied++; } }
        else if(!strcmp(key,"bmc.catchupworkers")){
            /* the PARALLEL DOWNLOAD ceiling: at most this many peers download
             * at once; every live peer does, up to it (2026-09-10, Core's
             * shape). Not -par: that is Core's script-verification thread
             * count and means exactly that here (2026-09-06). */
            t=clamp_int(IV,1,64,key,&bad); if(t!=-1){ g_cfg.catchup_workers=t; g_cfg.catchup_workers_explicit=1; applied++; } }
        else if(!strcmp(key,"par")){
            /* Core -par: script-verification threads, the caller included.
             * 0 = auto, and NEGATIVE means "leave that many cores free", which
             * is why the lower bound is not 0. H-21: check `bad` unchanged rather
             * than `IV >= -64` so out-of-range positive values (e.g. par=9999)
             * are rejected while valid par=-1 is still accepted. */
            int prev_bad = bad;
            t=clamp_int(IV,-64,64,key,&bad); if(bad == prev_bad){ g_cfg.par=t; applied++; } }
        else if(!strcmp(key,"maxreceivebuffer")){
            /* Core -maxreceivebuffer is in units of 1000 bytes. Bounds how
             * much a single peer can make us buffer for one message. */
            t=clamp_int(IV,64,262144,key,&bad); if(t>=0){ g_cfg.maxrecvbuffer_kb=t; applied++; } }
        else if(!strcmp(key,"maxmempool")){    /* Core: MB */
            t=clamp_int(IV,1,65536,key,&bad); if(t>=0){ g_cfg.maxmempool_mb=t; g_cfg.maxmempool_explicit=1; applied++; } }
        else if(!strcmp(key,"mempoolexpiry")){ /* Core: hours */
            t=clamp_int(IV,0,8760,key,&bad);  if(t>=0){ g_cfg.mempoolexpiry_h=t; applied++; } }
        else if(!strcmp(key,"bmc.mempooljournal")){
            /* EXTENSION (2026-09-16): records in the mempool departure ring.
             * Core has nothing like it: when a transaction is evicted or
             * expires, Core forgets it, so "what happened to my broadcast"
             * has no answer. Bounded on purpose -- one record is 152 bytes,
             * so 1,000,000 is ~152 MB. 0 = off. */
            t=clamp_int(IV,0,8000000,key,&bad); if(t>=0){ g_cfg.mempooljournal=t; applied++; } }
        /* mempool policy limits (Core limit-count/size, relay fees, mempoolfullrbf).
         * The two fees are BTC/kvB in Core's config; keep them in sat/kvB
         * (round(BTC/kvB * 1e8)). Integer sat/vB could not represent Core's
         * v30 default of 0.1 sat/vB -- which is how this node kept refusing
         * everything between 0.1 and 1 sat/vB that its peers relay. */
        else if(!strcmp(key,"minrelaytxfee") || !strcmp(key,"incrementalrelayfee")){
            double btc = atof(val);
            long satkvb = (long)(btc * 1e8 + 0.5);
            if(satkvb < 0) satkvb = 0;
            if(!strcmp(key,"minrelaytxfee"))      g_cfg.minrelaytxfee_satkvb = satkvb;
            else                                  g_cfg.incrementalrelayfee_satkvb = satkvb;
            applied++; }
        else if(!strcmp(key,"limitancestorcount")){
            t=clamp_int(IV,1,10000,key,&bad); if(t>=0){ g_cfg.limitancestorcount=t; applied++; } }
        else if(!strcmp(key,"limitancestorsize")){   /* Core v31.1: no effect, warned */
            fprintf(stderr,"[config] Option 'limitancestorsize' is given but ancestor size limits have been replaced with cluster size limits (see limitclustersize). This option has no effect.\n");
            applied++; }
        else if(!strcmp(key,"limitdescendantcount")){
            t=clamp_int(IV,1,10000,key,&bad); if(t>=0){ g_cfg.limitdescendantcount=t; applied++; } }
        else if(!strcmp(key,"limitdescendantsize")){ /* Core v31.1: no effect, warned */
            fprintf(stderr,"[config] Option 'limitdescendantsize' is given but descendant size limits have been replaced with cluster size limits (see limitclustersize). This option has no effect.\n");
            applied++; }
        else if(!strcmp(key,"mempoolfullrbf")){
            /* Core v31.1 does not know the option (full RBF is unconditional)
             * and logs exactly this; the value is not applied. 2026-10-01. */
            fprintf(stderr,"[config] Ignoring unknown configuration value mempoolfullrbf\n"); }
        else if(!strcmp(key,"dustrelayfee")){  /* Core: BTC/kvB -> sat/kvB */
            double b = atof(val);
            if(b >= 0 && b < 1.0){ g_cfg.dustrelayfee_satkvb = (long)(b*1e8 + 0.5); applied++; }
            else { fprintf(stderr,"[config] dustrelayfee=%s out of range -- ignoring\n", val); bad++; } }
        else if(!strcmp(key,"datacarrier")){
            t=clamp_int(IV,0,1,key,&bad); if(t>=0){g_cfg.datacarrier=t;applied++;} }
        else if(!strcmp(key,"datacarriersize")){
            t=clamp_int(IV,0,1000000,key,&bad); if(t>=0){g_cfg.datacarriersize=t;applied++;} }
        else if(!strcmp(key,"acceptnonstdtxn")){
            t=clamp_int(IV,0,1,key,&bad); if(t>=0){g_cfg.acceptnonstdtxn=t;applied++;} }
        else if(!strcmp(key,"maxuploadtarget")){ /* Core: MB per 24h, 0=off */
            t=clamp_int(IV,0,1048576,key,&bad); if(t>=0){ g_cfg.maxuploadtarget_mb=t; applied++; } }
        /* ---- anonymity networks (2026-08-28) ---- */
        else if(!strcmp(key,"proxy")){        /* Core -proxy=ip:port        */
            snprintf(g_cfg.proxy,sizeof g_cfg.proxy,"%s",val); applied++; }
        else if(!strcmp(key,"onion")){        /* Core -onion=ip:port        */
            snprintf(g_cfg.onion_proxy,sizeof g_cfg.onion_proxy,"%s",val); applied++; }
        else if(!strcmp(key,"torcontrol")){   /* Core -torcontrol=ip:port   */
            snprintf(g_cfg.torcontrol,sizeof g_cfg.torcontrol,"%s",val); applied++; }
        else if(!strcmp(key,"torpassword")){
            snprintf(g_cfg.torpassword,sizeof g_cfg.torpassword,"%s",val); applied++; }
        else if(!strcmp(key,"listenonion")){
            g_cfg.listenonion = IV?1:0; applied++; }
        else if(!strcmp(key,"bantime")){      /* Core -bantime, seconds      */
            /* DMN-9: an unbounded bantime is FAIL-OPEN. main.c computes
             * time(NULL) + bantime, so bantime=9223372036854775807 wraps
             * negative and every automatic ban expires on the very next
             * check -- banning silently switches itself off. Core has no cap
             * but adds an int64 to GetTime(); a hundred years is longer than
             * any real ban and cannot overflow that sum. */
            { long long bv = nodecfg_strtoll(val, key, 0);
              if(bv > NODECFG_BANTIME_MAX){
                  fprintf(stderr,"[config] bantime=%s exceeds the %lld-second cap -- using the cap\n",
                          val, (long long)NODECFG_BANTIME_MAX);
                  bv = NODECFG_BANTIME_MAX;
              }
              if(bv > 0) g_cfg.bantime = (long)bv; } applied++; }
        else if(!strcmp(key,"blockfilterindex")){
            /* Core takes "basic"/"0"/"1"; "basic" is the only index type
             * that exists in Core either, so treat it as on. */
            g_cfg.blockfilterindex = (!strcmp(val,"basic") || IV) ? 1 : 0; applied++; }
        else if(!strcmp(key,"coinstatsindex")){
            g_cfg.coinstatsindex = IV?1:0; applied++; }
        else if(!strcmp(key,"permitbaremultisig")){
            g_cfg.permitbaremultisig = IV?1:0; applied++; }
        else if(!strcmp(key,"v2transport")){
            g_cfg.v2transport = IV?1:0; applied++; }
        else if(!strcmp(key,"persistmempool")){
            g_cfg.persistmempool = IV?1:0; applied++; }
        else if(!strcmp(key,"reindex-chainstate")){
            g_cfg.reindex_chainstate = IV?1:0; applied++; }
        else if(!strcmp(key,"whitebind")){    /* Core: permissions by listener */
            const char* wberr = 0;
            if(netperm_whitebind_add(val, &wberr)) applied++;
            else { fprintf(stderr,"[config] whitebind=%s rejected: %s\n",
                           val, wberr ? wberr : "?"); bad++; } }
        else if(!strcmp(key,"rpcallowip")){   /* Core: HTTP allow list */
            if(g_cfg.n_rpcallowip >= 16){
                fprintf(stderr,"[config] rpcallowip: at most 16 entries -- ignoring %s\n", val); bad++; }
            else { snprintf(g_cfg.rpcallowip[g_cfg.n_rpcallowip], 64, "%s", val);
                   g_cfg.n_rpcallowip++; applied++; } }
        else if(!strcmp(key,"rpcbind")){      /* Core: RPC listen address */
            snprintf(g_cfg.rpcbind, sizeof g_cfg.rpcbind, "%s", val); applied++; }
        else if(!strcmp(key,"whitelist")){    /* Core: peer permissions */
            const char* nperr = 0;
            if(netperm_add(val, &nperr)) applied++;
            else { fprintf(stderr,"[config] whitelist=%s rejected: %s\n",
                           val, nperr ? nperr : "?"); bad++; } }
        else if(!strcmp(key,"signetchallenge")){  /* Core: -signetchallenge */
            snprintf(g_cfg.signetchallenge, sizeof g_cfg.signetchallenge, "%s", val); applied++; }
        else if(!strcmp(key,"walletpassfile")){
            snprintf(g_cfg.walletpassfile, sizeof g_cfg.walletpassfile, "%s", val); applied++; }
        else if(!strcmp(key,"networkactive")){
            g_cfg.networkactive = IV?1:0; applied++; }
        else if(!strcmp(key,"forcednsseed")){
            g_cfg.forcednsseed = IV?1:0; applied++; }
        else if(!strcmp(key,"pid")){
            snprintf(g_cfg.pidfile,sizeof g_cfg.pidfile,"%s",val); applied++; }
        else if(!strcmp(key,"maxsendbuffer")){
            t=clamp_int(IV,1,1000000,key,&bad); if(t>=0){ g_cfg.maxsendbuffer_kb=t; applied++; } }
        else if(!strcmp(key,"zmqpubhashblockhwm")){ t=clamp_int(IV,0,1000000,key,&bad); if(t>=0){g_cfg.zmq_hwm[0]=t;applied++;} }
        else if(!strcmp(key,"zmqpubhashtxhwm")){    t=clamp_int(IV,0,1000000,key,&bad); if(t>=0){g_cfg.zmq_hwm[1]=t;applied++;} }
        else if(!strcmp(key,"zmqpubrawblockhwm")){  t=clamp_int(IV,0,1000000,key,&bad); if(t>=0){g_cfg.zmq_hwm[2]=t;applied++;} }
        else if(!strcmp(key,"zmqpubrawtxhwm")){     t=clamp_int(IV,0,1000000,key,&bad); if(t>=0){g_cfg.zmq_hwm[3]=t;applied++;} }
        else if(!strcmp(key,"zmqpubsequencehwm")){  t=clamp_int(IV,0,1000000,key,&bad); if(t>=0){g_cfg.zmq_hwm[4]=t;applied++;} }
        else if(!strcmp(key,"rpcauth")){    /* repeatable, like onlynet */
            if (g_cfg.n_rpcauth < 8){
                snprintf(g_cfg.rpcauth[g_cfg.n_rpcauth], 256, "%s", val);
                g_cfg.n_rpcauth++; applied++;
            } else fprintf(stderr,"[config] at most 8 rpcauth entries -- ignoring %s\n", val); }
        else if(!strcmp(key,"asmap")){
            snprintf(g_cfg.asmap,sizeof g_cfg.asmap,"%s",val); applied++; }
        else if(!strcmp(key,"blocknotify")){
            snprintf(g_cfg.blocknotify,sizeof g_cfg.blocknotify,"%s",val); applied++; }
        else if(!strcmp(key,"alertnotify")){
            snprintf(g_cfg.alertnotify,sizeof g_cfg.alertnotify,"%s",val); applied++; }
        else if(!strcmp(key,"startupnotify")){
            snprintf(g_cfg.startupnotify,sizeof g_cfg.startupnotify,"%s",val); applied++; }
        else if(!strcmp(key,"shutdownnotify")){
            snprintf(g_cfg.shutdownnotify,sizeof g_cfg.shutdownnotify,"%s",val); applied++; }
        else if(!strcmp(key,"maxtxfee")){
            /* Core takes BTC; stored in satoshis like every other fee here.
             * Until 2026-10-09 the value was stored and never read: the wallet
             * capped at a constant 0.1 BTC whatever this said, so maxtxfee=0.01
             * looked applied and was not. main.c now hands it to the wallet. */
            char* end = NULL; double b = strtod(val, &end);
            if(end == val || *end || b < 0 || b > 21e6){ fprintf(stderr,"[config] maxtxfee=%s is not an amount -- ignoring\n", val); bad++; }
            else { g_cfg.maxtxfee_sat = (long)(b * 100000000.0 + 0.5); applied++; } }
        else if(!strcmp(key,"rpccookiefile")){
            snprintf(g_cfg.rpccookiefile,sizeof g_cfg.rpccookiefile,"%s",val); applied++; }
        else if(!strcmp(key,"minimumchainwork")){
            /* 64 hex digits, big-endian, exactly Core's uint256 spelling.
             * Shorter input is right-aligned so "0" and a full hash both
             * mean what an operator expects. */
            if(nodecfg_hex32_be(val, g_cfg.minchainwork)){
                g_cfg.have_minchainwork = 1; applied++;
            } else {
                fprintf(stderr,"[config] minimumchainwork=%s is not a hex number -- ignoring\n", val);
            } }
        else if(!strcmp(key,"i2psam")){       /* Core -i2psam=ip:port       */
            snprintf(g_cfg.i2psam,sizeof g_cfg.i2psam,"%s",val); applied++; }
        else if(!strcmp(key,"i2pacceptincoming")){
            g_cfg.i2pacceptincoming = IV?1:0; applied++; }
        else if(!strcmp(key,"cjdnsreachable")){
            g_cfg.cjdnsreachable = IV?1:0; applied++; }
        else if(!strcmp(key,"dns")){          /* Core -dns                  */
            g_cfg.dns = IV?1:0; applied++; }
        else if(!strcmp(key,"discover")){     /* Core -discover             */
            g_cfg.discover = IV?1:0; applied++; }
        else if(!strcmp(key,"externalip")){   /* Core -externalip           */
            snprintf(g_cfg.externalip,sizeof g_cfg.externalip,"%s",val); applied++; }
        else if(!strcmp(key,"proxyrandomize")){
            g_cfg.proxyrandomize = IV?1:0; applied++; }
        else if(!strcmp(key,"privatebroadcast")){   /* Core -privatebroadcast */
            g_cfg.privatebroadcast = IV?1:0; applied++; }
        else if(!strcmp(key,"onlynet")){      /* Core -onlynet, repeatable  */
            if(g_cfg.n_onlynet < 6){
                snprintf(g_cfg.onlynet[g_cfg.n_onlynet],8,"%s",val);
                g_cfg.n_onlynet++; applied++;
            } else fprintf(stderr,"[config] onlynet: at most 6 networks\n"); }
        else if(!strcmp(key,"bmc.bootcatchup")){ g_cfg.boot_catchup = IV ? 1 : 0; applied++; }
        else if(!strcmp(key,"listen")){       /* Core: accept inbound       */
            g_cfg.listen = IV?1:0; saw_listen = 1; applied++; }
        else if(!strcmp(key,"rest")){         /* Core: the REST interface on the RPC listener, unauthenticated (rest.c, 2026-09-08) */
            g_cfg.rest = IV?1:0; applied++; }
        else if(!strcmp(key,"prune")){
            /* Core -prune: 0 disabled, 1 manual-only (no automatic deletion),
             * >=550 a target size in MiB for the block data. Values in 2..549
             * are refused by Core too -- a budget that small cannot hold the
             * blocks a node must keep to stay usable. */
            if(IV==0 || IV==1){ g_cfg.prune_mib=IV; applied++; }
            else { t=clamp_int(IV,550,1073741824,key,&bad); if(t>=0){ g_cfg.prune_mib=t; applied++; } } }
        else if(!strcmp(key,"checkblocks")){  /* Core: 0 = all              */
            t=clamp_int(IV,0,1000000,key,&bad); if(t>=0){ g_cfg.checkblocks=t; applied++; } }
        else if(!strcmp(key,"checklevel")){   /* Core: 0..4                 */
            t=clamp_int(IV,0,4,key,&bad); if(t>=0){ g_cfg.checklevel=t; applied++; } }
        else if(!strcmp(key,"stopatheight")){
            t=clamp_int(IV,0,100000000,key,&bad); if(t>=0){ g_cfg.stopatheight=IV; applied++; } }

        /* ---- Core keys we PARSE ONLY TO SAY WE DO NOT HONOUR THEM ----
         * Silence would be worse than a warning: this repo's own bitcoin.conf
         * carries txindex=1, which reads as "enabled" and is not. A key that
         * changes nothing must say so on every boot, not be quietly ignored
         * alongside genuinely foreign keys like rpcuser. */
        else if(!strcmp(key,"txindex")){
            /* 2026-09-16: the daemon BUILDS this index now -- as sorted runs
             * behind the applied height, during the sync and after it
             * (daemon/index_trail.h) -- so the key means what it means in
             * Core. The reader picks the files up with or without it. */
            g_cfg.txindex = IV ? 1 : 0; applied++; }
        else if(!strcmp(key,"txospenderindex")){
            g_cfg.txospenderindex = IV ? 1 : 0; applied++; }
        else if(!strcmp(key,"bmc.indexrunblocks")){
            /* EXTENSION: heights per run for the trailing index builders. The
             * unsorted tail a lookup scans linearly is never longer than
             * this; a run costs one archive walk over its range. */
            t=clamp_int(IV,1000,200000,key,&bad); if(t>=0){ g_cfg.indexrunblocks=t; applied++; } }
        else if(!strcmp(key,"assumevalid")){
            /* Core's -assumevalid: script evaluation is skipped for blocks
             * that are ancestors of this block; PoW, merkle, structure and
             * every UTXO check still run. Unset = the chain's built-in block,
             * exactly as Core ships it (v31: mainnet 938,343; mode 0, resolved
             * by utxo_live_resolve_assumevalid); a hash = that block (mode 1);
             * "0" = evaluate every script of every block (mode 2), as in Core.
             * (The 2026-09-01 text here said the unset default verified every
             * script; it never did -- the logged pair of 2026-10-05 shows
             * both nodes skipping through 938,343.) */
            const char* v = val;
            if(!v || !*v || !strcmp(v,"0")){ g_cfg.assumevalid_mode = 2; applied++;
                fprintf(stderr,"[config] assumevalid=0: every script of every block is evaluated (Core's default skips them below its built-in block)\n"); }
            else if(strlen(v)==64){
                int okh = 1;
                for(int q=0;q<32;q++){
                    int hi = hexval(v[2*q]), lo = hexval(v[2*q+1]);
                    if(hi<0||lo<0){ okh=0; break; }
                    g_cfg.assumevalid[31-q] = (unsigned char)((hi<<4)|lo);   /* display order -> wire order */
                }
                if(okh){ g_cfg.assumevalid_mode = 1; applied++;
                         fprintf(stderr,"[config] assumevalid=%s: script evaluation is skipped for blocks at or below it (Core semantics); every other consensus check still runs\n", v); }
                else { fprintf(stderr,"[config] assumevalid: not a 64-hex block hash -- ignored\n"); bad++; }
            } else { fprintf(stderr,"[config] assumevalid: not a 64-hex block hash -- ignored\n"); bad++; } }

        else if(!strcmp(key,"dnsseed")){      /* Core: query the DNS seeds  */
            g_cfg.dnsseed = IV?1:0; saw_dnsseed = 1; applied++; }
        else if(!strcmp(key,"seednode")){     /* Core: getaddr from, then drop */
            if(cfg_addlist(g_cfg.seednode,g_cfg.seednode_port,&g_cfg.n_seednode,val,key,&bad)) applied++; }
        else if(!strcmp(key,"addnode")){      /* Core: prefer + keep connected */
            if(cfg_addlist(g_cfg.addnode,g_cfg.addnode_port,&g_cfg.n_addnode,val,key,&bad)) applied++; }
        else if(!strcmp(key,"connect")){
            /* Core: connect ONLY to these; `connect=0` means no automatic
             * connections at all. Either form sets connect_only, which is
             * what the rest of the daemon keys off. */
            if(!strcmp(val,"0")){ g_cfg.n_connect = 0; g_cfg.connect_only = 1; applied++; }
            else if(cfg_addlist(g_cfg.connectn,g_cfg.connectn_port,&g_cfg.n_connect,val,key,&bad)){
                g_cfg.connect_only = 1; applied++;
            } }
        else if(!strcmp(key,"signer")){
            /* Core: the external signer command (HWI). Stored verbatim; the
             * RPC layer shells out to it for enumeratesigners /
             * walletdisplayaddress. */
            snprintf(g_cfg.signer, sizeof g_cfg.signer, "%s", val); applied++; }
        /* ---- Core -zmqpub<topic>=<address> ----
         * Validated only for shape here; the bind happens at daemon start
         * (zmqpub_add), because a bind failure must be reported once, in the
         * daemon's own startup log, rather than while parsing a file. */
        else if(!strcmp(key,"zmqpubhashblock")){ snprintf(g_cfg.zmq_hashblock,sizeof g_cfg.zmq_hashblock,"%s",val); applied++; }
        else if(!strcmp(key,"zmqpubhashtx"))   { snprintf(g_cfg.zmq_hashtx,   sizeof g_cfg.zmq_hashtx,   "%s",val); applied++; }
        else if(!strcmp(key,"zmqpubrawblock")) { snprintf(g_cfg.zmq_rawblock, sizeof g_cfg.zmq_rawblock, "%s",val); applied++; }
        else if(!strcmp(key,"zmqpubrawtx"))    { snprintf(g_cfg.zmq_rawtx,    sizeof g_cfg.zmq_rawtx,    "%s",val); applied++; }
        else if(!strcmp(key,"zmqpubsequence")){
            /* Core's `sequence` topic: A(dd)/R(emove) with the mempool
             * sequence number, C(onnect)/D(isconnect) per block, so a
             * subscriber can track mempool membership EXACTLY.
             *
             * This was REFUSED until 2026-09-19, and rightly: the node then had
             * one choke point for "accepted" but none for "removed" (reorg
             * emptied the pool with raw mpool_del), and publishing A without R
             * would have let a subscriber's model grow and never shrink. What
             * changed: every insert is mpool_policy_add's and every removal is
             * the policy layer's remove_node/mpol_remove_marked, which carry
             * one hook (bitcoin_mempool_policy.c g_seq_cb); the reorg rebuild
             * suppresses that hook and publishes its NET difference instead
             * (daemon/reorg.c). The counter and the event ring are MAP_SHARED
             * and written under the pool lock from whichever process mutated
             * the pool; the worker publishes (daemon/mempool_seq.h). */
            snprintf(g_cfg.zmq_sequence, sizeof g_cfg.zmq_sequence, "%s", val); applied++; }
        else if(!strncmp(key,"zmqpub",6)){
            fprintf(stderr,"[config] unknown ZMQ topic '%s' (have: hashblock, hashtx, rawblock, rawtx, sequence)\n", key);
            bad++; }
        else if(!strcmp(key,"blocksonly")){
            /* Core: do not participate in tx relay. We honour it by setting
             * relay=0 on ordinary outbound legs too, which is what the flag
             * means on the wire. */
            g_cfg.blocksonly = IV?1:0; applied++; }

        /* ---- extensions: Core has no equivalent option (these are
         * compile-time constants there). Prefixed so they are obviously not
         * Core keys and cannot collide with a future Core option. ---- */
        else if(!strcmp(key,"bmc.blockrelayonly"))    { t=clamp_int(IV,0,16,key,&bad);     if(t>=0){g_cfg.max_block_relay_only=t;applied++;} }
        else if(!strcmp(key,"bmc.feelers"))           { t=clamp_int(IV,0,8,key,&bad);      if(t>=0){g_cfg.max_feeler=t;applied++;} }
        else if(!strcmp(key,"bmc.feelerinterval"))    { t=clamp_int(IV,10000,3600000,key,&bad); if(t>=0){g_cfg.feeler_interval_ms=t;applied++;} }
        else if(!strcmp(key,"bmc.maxoutbound"))       { t=clamp_int(IV,1,64,key,&bad);     if(t>=0){g_cfg.max_outbound=t;applied++;} }
        else if(!strcmp(key,"bmc.peerminbps"))        { t=clamp_int(IV,1024,10485760,key,&bad); if(t>=0){g_cfg.dead_weight_bps=(double)t;applied++;} }
        else if(!strcmp(key,"bmc.peerminticks"))      { t=clamp_int(IV,1,60,key,&bad);     if(t>=0){g_cfg.dead_weight_ticks=t;applied++;} }
        else if(!strcmp(key,"bmc.peerminusable"))     { t=clamp_int(IV,1,256,key,&bad);    if(t>=0){g_cfg.min_usable_peers=t;applied++;} }
        else if(!strcmp(key,"bmc.peerpool"))          { t=clamp_int(IV,16,8192,key,&bad);  if(t>=0){g_cfg.maxpool=t;applied++;} }
        /* blocks per download request (the parallel downloader's chunk). Core
         * keeps 16 in flight per peer, refilled as each lands; ours is one
         * getdata per chunk. 4..64: the staging buffer is sized for 64. */
        else if(!strcmp(key,"bmc.dlcchunk"))          { t=clamp_int(IV,4,64,key,&bad);     if(t>=0){g_cfg.dlc_chunk_blocks=t;applied++;} }
        else if(!strcmp(key,"bmc.dlcrollbelow"))      { t=clamp_int(IV,0,100000000,key,&bad); if(t>=0){g_cfg.dlc_roll_below=t;applied++;} }   /* plan B9 (2026-10-06) */
        /* 2026-10-04: the download's SHAPE. "bmc" (the default) is this
         * node's own: whole-chunk requests, peers ranked by a header sample
         * and picked by speed, slow peers rotated, dead weight and stallers
         * banned for the run, a 120 s no-block budget. "core" copies Bitcoin
         * Core v31.1's rules (net_processing.cpp): 16 blocks in flight per
         * peer topped up as each lands, peers in random order with no speed
         * ranking, no rotation or rate floor, a staller disconnected but
         * never banned, and Core's block download timeout -- so a benchmark
         * against Core compares validation, not download policy. */
        else if(!strcmp(key,"bmc.dlshape")){
            if(!strcmp(val,"core")) { g_cfg.dl_shape_core = 1; applied++; }
            else if(!strcmp(val,"bmc")) { g_cfg.dl_shape_core = 0; applied++; }
            else { fprintf(stderr,"[config] bmc.dlshape=%s: expected core or bmc -- ignoring\n", val); bad++; } }
        else if(!strcmp(key,"bmc.addrmaxperresponse")){ t=clamp_int(IV,1,1000,key,&bad);   if(t>=0){g_cfg.addr_max_per_response=t;applied++;} }
        else if(!strcmp(key,"bmc.addrmaxpernetgroup")){ t=clamp_int(IV,1,256,key,&bad);    if(t>=0){g_cfg.addr_max_per_netgroup=t;applied++;} }
        else if(!strcmp(key,"bmc.utxobulkgapblocks")) { t=clamp_int(IV,0,1000000,key,&bad);if(t>=0){g_cfg.utxo_bulk_gap_blocks=t;applied++;} }
        else if(!strcmp(key,"bmc.utxocompactthreshold")){ t=clamp_int(IV,2,4096,key,&bad); if(t>=0){g_cfg.utxo_compact_threshold=t;applied++;} }
        /* anything else (rpcport, rpcuser, dbcache, ...) belongs to another
         * consumer of this shared file -- ignore rather than warn.
         *
         * EXCEPT a Core option this node does not implement. Silently
         * accepting one is the failure mode this whole config surface keeps
         * hitting: `whitelist=rpc` has been sitting in the live conf doing
         * nothing, and `externalip` was parsed-but-unread for weeks. An
         * operator who sets a real Core option deserves to be told it has no
         * effect here, rather than discovering it from behaviour. */
        /* ---- 2026-09-01: Core v31.99 option-surface completion ---- */
        else if(!strcmp(key,"uacomment")){
            /* Core SAFE_CHARS_UA_COMMENT: printable ASCII minus ( ) / \ ; : and control */
            int okc = *val != 0;
            for(const char* c = val; *c; c++)
                if(*c < 0x20 || *c > 0x7e || *c=='(' || *c==')' || *c=='/' || *c=='\\' || *c==';' || *c==':') okc = 0;
            if(!okc){ fprintf(stderr,"[config] uacomment=%s contains unsafe characters -- ignoring\n", val); bad++; }
            else if(g_cfg.n_uacomment >= 4){ fprintf(stderr,"[config] uacomment: at most 4 entries -- ignoring %s\n", val); bad++; }
            else if(strlen(val) > 63){ fprintf(stderr,"[config] uacomment=%s too long (max 63) -- ignoring\n", val); bad++; }
            else { snprintf(g_cfg.uacomment[g_cfg.n_uacomment++], 64, "%s", val); applied++; } }
        else if(!strcmp(key,"blockmaxweight")){
            t=clamp_int(IV,4000,4000000,key,&bad); if(t>=0){ g_cfg.blockmaxweight=t; applied++; } }
        else if(!strcmp(key,"blockreservedweight")){
            t=clamp_int(IV,2000,4000000,key,&bad); if(t>=0){ g_cfg.blockreservedweight=t; applied++; } }
        else if(!strcmp(key,"blockmintxfee") || !strcmp(key,"mintxfee") || !strcmp(key,"fallbackfee") ||
                !strcmp(key,"discardfee") || !strcmp(key,"consolidatefeerate")){
            double btc = atof(val);
            if(btc < 0 || btc >= 1.0){ fprintf(stderr,"[config] %s=%s out of range -- ignoring\n", key, val); bad++; }
            else { long satkvb = (long)(btc * 1e8 + 0.5);
                   if(!strcmp(key,"blockmintxfee"))      g_cfg.blockmintxfee_satkvb = satkvb;
                   else if(!strcmp(key,"mintxfee"))      g_cfg.mintxfee_satkvb = satkvb;
                   else if(!strcmp(key,"fallbackfee"))   g_cfg.fallbackfee_satkvb = satkvb;
                   else if(!strcmp(key,"discardfee"))    g_cfg.discardfee_satkvb = satkvb;
                   else                                  g_cfg.consolidatefeerate_satkvb = satkvb;
                   applied++; } }
        else if(!strcmp(key,"maxapsfee")){           /* Core: BTC absolute; -1 = always avoid partial spends */
            double btc = atof(val);
            if(btc < 0){ g_cfg.maxapsfee_sat = -1; applied++; }
            else if(btc >= 1.0){ fprintf(stderr,"[config] maxapsfee=%s out of range -- ignoring\n", val); bad++; }
            else { g_cfg.maxapsfee_sat = (long)(btc * 1e8 + 0.5); applied++; } }
        else if(!strcmp(key,"blockversion")){ g_cfg.blockversion = IV; applied++; }
        else if(!strcmp(key,"printpriority")){ g_cfg.printpriority = IV?1:0; applied++; }
        else if(!strcmp(key,"avoidpartialspends")){ g_cfg.avoidpartialspends = IV?1:0; applied++; }
        else if(!strcmp(key,"spendzeroconfchange")){ g_cfg.spendzeroconfchange = IV?1:0; applied++; }
        else if(!strcmp(key,"walletrbf")){ g_cfg.walletrbf = IV?1:0; applied++; }
        else if(!strcmp(key,"walletbroadcast")){ g_cfg.walletbroadcast = IV?1:0; applied++; }
        else if(!strcmp(key,"txconfirmtarget")){
            t=clamp_int(IV,1,1008,key,&bad); if(t>=0){ g_cfg.txconfirmtarget=t; applied++; } }
        else if(!strcmp(key,"keypool")){
            t=clamp_int(IV,1,1000000,key,&bad); if(t>=0){ g_cfg.keypool=t; applied++; } }
        else if(!strcmp(key,"walletnotify")){
            snprintf(g_cfg.walletnotify,sizeof g_cfg.walletnotify,"%s",val); applied++; }
        else if(!strcmp(key,"wallet")){
            if(g_cfg.n_wallet_names >= 8){ fprintf(stderr,"[config] wallet: at most 8 entries -- ignoring %s\n", val); bad++; }
            else if(strchr(val,'/') || strlen(val) > 63){ fprintf(stderr,"[config] wallet=%s: a wallet NAME (no path), max 63 chars -- ignoring\n", val); bad++; }
            else { snprintf(g_cfg.wallet_names[g_cfg.n_wallet_names++], 64, "%s", val); applied++; } }
        else if(!strcmp(key,"addresstype") || !strcmp(key,"changetype")){
            if(strcmp(val,"legacy") && strcmp(val,"p2sh-segwit") && strcmp(val,"bech32") && strcmp(val,"bech32m")){
                fprintf(stderr,"[config] %s=%s: expected legacy, p2sh-segwit, bech32 or bech32m -- ignoring\n", key, val); bad++; }
            else { snprintf(!strcmp(key,"addresstype") ? g_cfg.addresstype : g_cfg.changetype, 16, "%s", val); applied++; } }
        else if(!strcmp(key,"maxtipage")){
            long long lv = nodecfg_strtoll(val, key, 0);   /* DMN-9: bounded */
            if(lv < 0){ fprintf(stderr,"[config] maxtipage=%s out of range -- ignoring\n", val); bad++; }
            else { g_cfg.maxtipage = (long)lv; applied++; } }
        else if(!strcmp(key,"inboundrelaypercent")){
            t=clamp_int(IV,0,100,key,&bad); if(t>=0){ g_cfg.inboundrelaypercent=t; applied++; } }
        else if(!strcmp(key,"whitelistrelay")){ g_cfg.whitelistrelay = IV?1:0; g_cfg.whitelistrelay_explicit = 1; applied++; }
        else if(!strcmp(key,"acceptstalefeeestimates")){ g_cfg.acceptstalefeeestimates = IV?1:0; applied++; }
        else if(!strcmp(key,"whitelistforcerelay")){ g_cfg.whitelistforcerelay = IV?1:0; applied++; }
        else if(!strcmp(key,"peerbloomfilters")){
            g_cfg.peerbloomfilters = IV?1:0;
            if(IV) fprintf(stderr,"[config] peerbloomfilters=1: BIP37 bloom filtering is not implemented -- NODE_BLOOM is not advertised\n");
            applied++; }
        else if(!strcmp(key,"peerblockfilters")){ g_cfg.peerblockfilters = IV?1:0; applied++; }
        else if(!strcmp(key,"fixedseeds")){ g_cfg.fixedseeds = IV?1:0; applied++; }
        else if(!strcmp(key,"txreconciliation")){ g_cfg.txreconciliation = IV?1:0; applied++; }
        else if(!strcmp(key,"signetseednode")){
            if(g_cfg.n_signetseednode >= 4){ fprintf(stderr,"[config] signetseednode: at most 4 entries -- ignoring %s\n", val); bad++; }
            else if(strlen(val) > 79 || !*val){ fprintf(stderr,"[config] signetseednode=%s rejected\n", val); bad++; }
            else { snprintf(g_cfg.signetseednode[g_cfg.n_signetseednode++], 80, "%s", val); applied++; } }
        else if(!strcmp(key,"logips")){ g_cfg.logips = IV?1:0; applied++; }
        else if(!strcmp(key,"logtimestamps")){ g_cfg.logtimestamps = IV?1:0; applied++; }
        else if(!strcmp(key,"logtimemicros")){ g_cfg.logtimemicros = IV?1:0; applied++; }
        else if(!strcmp(key,"logthreadnames")){ g_cfg.logthreadnames = IV?1:0; applied++; }
        else if(!strcmp(key,"logsourcelocations")){ g_cfg.logsourcelocations = IV?1:0; applied++; }
        else if(!strcmp(key,"shrinkdebugfile")){ g_cfg.shrinkdebugfile = IV?1:0; applied++; }
        else if(!strcmp(key,"printtoconsole")){ g_cfg.printtoconsole = IV?1:0; applied++; }
        else if(!strcmp(key,"loglevel")){ snprintf(g_cfg.loglevel,sizeof g_cfg.loglevel,"%s",val); applied++; }
        else if(!strcmp(key,"rpcthreads")){
            t=clamp_int(IV,1,256,key,&bad); if(t>=0){ g_cfg.rpcthreads=t; applied++; } }
        else if(!strcmp(key,"rpcworkqueue")){
            t=clamp_int(IV,1,4096,key,&bad); if(t>=0){ g_cfg.rpcworkqueue=t; applied++; } }
        else if(!strcmp(key,"rpcservertimeout")){
            t=clamp_int(IV,1,86400,key,&bad); if(t>=0){ g_cfg.rpcservertimeout=t; applied++; } }
        else if(!strcmp(key,"rpcwhitelist")){
            /* CFG-2 (audit 2026-10-23): every entry is kept, as Core keeps
             * them. An entry without ':' was dropped here ("expected
             * <user>:..."), and over 16 entries or 511 bytes were too; Core
             * reads "user" alone as an empty list (that user may call
             * nothing) and has no limits. Dropping entries is fail-OPEN:
             * with none left, no whitelist exists and every user may call
             * every method. */
            char** nw = realloc(g_cfg.rpcwhitelist, (size_t)(g_cfg.n_rpcwhitelist + 1) * sizeof *nw);
            char* dup = nw ? strdup(val) : NULL;
            if(nw) g_cfg.rpcwhitelist = nw;
            if(!dup){
                cfg_fail(path, lineno, "out of memory reading rpcwhitelist", NULL, NULL);
                free(gl); fclose(f); return -1;
            }
            g_cfg.rpcwhitelist[g_cfg.n_rpcwhitelist++] = dup; applied++; }
        else if(!strcmp(key,"rpcwhitelistdefault")){ g_cfg.rpcwhitelistdefault = IV?1:0; applied++; }
        else if(!strcmp(key,"rpccookieperms")){
            if(!strcmp(val,"owner")) g_cfg.rpccookieperms = 0;
            else if(!strcmp(val,"group")) g_cfg.rpccookieperms = 1;
            else if(!strcmp(val,"all")) g_cfg.rpccookieperms = 2;
            else { fprintf(stderr,"[config] rpccookieperms=%s: expected owner, group or all -- ignoring\n", val); bad++; continue; }
            applied++; }
        else if(!strcmp(key,"limitclustercount")){
            /* Core v31.1: the binding acceptance limit, at most
             * MAX_CLUSTER_COUNT_LIMIT (64). It used to set the ancestor and
             * descendant limits here, which was a different rule. 2026-10-01. */
            t=clamp_int(IV,1,64,key,&bad); if(t>=0){ g_cfg.limitclustercount=t; applied++; } }
        else if(!strcmp(key,"limitclustersize")){    /* Core: kvB */
            t=clamp_int(IV,1,100000,key,&bad); if(t>=0){ g_cfg.limitclustersize_kvb=t; applied++; } }
        else if(!strcmp(key,"checkblockindex")){ g_cfg.checkblockindex = IV?1:0; applied++; }
        else if(!strcmp(key,"checkmempool")){ g_cfg.checkmempool = IV?1:0; applied++; }
        else if(!strcmp(key,"checkaddrman")){ g_cfg.checkaddrman = IV?1:0; applied++; }
        else if(!strcmp(key,"capturemessages")){ g_cfg.capturemessages = IV?1:0; applied++; }
        else if(!strcmp(key,"stopafterblockimport")){ g_cfg.stopafterblockimport = IV?1:0; applied++; }
        else if(!strcmp(key,"mocktime")){ g_cfg.mocktime = atoll(val); applied++; }
        else if(!strcmp(key,"includeconf")){
            if(g_include_depth){ fprintf(stderr,"[config] includeconf inside an included file is not allowed (Core rule) -- ignoring %s\n", val); bad++; }
            else if(g_cfg.n_includeconf >= 8){ fprintf(stderr,"[config] includeconf: at most 8 files -- ignoring %s\n", val); bad++; }
            else if(strlen(val) > 255 || !*val){ fprintf(stderr,"[config] includeconf=%s rejected\n", val); bad++; }
            else { snprintf(g_cfg.includeconf[g_cfg.n_includeconf++], 256, "%s", val); applied++; } }
        else if(nodecfg_unimplemented(key)){
            fprintf(stderr,"[config] %s= is a Bitcoin Core option that has NO EFFECT here: %s\n",
                    key, nodecfg_noeffect_reason(key));
            unimpl++;
        }
#undef IV
    }
    free(gl);
    fclose(f);
    if(unimpl)
        fprintf(stderr,"[config] %d Core option(s) in this file have no effect here "
                       "and were ignored (each named above)\n", unimpl);
    /* -includeconf: Core reads each named file after the main one, relative
     * to the main file's directory; an included file may not include. */
    if(!g_include_depth && g_cfg.n_includeconf){
        char dir[512]; snprintf(dir, sizeof dir, "%s", path);
        char* sl = strrchr(dir, '/'); if(sl) sl[1] = 0; else dir[0] = 0;
        int n = g_cfg.n_includeconf; g_include_depth = 1;
        for(int i = 0; i < n; i++){
            char ip[800];
            if(g_cfg.includeconf[i][0] == '/') snprintf(ip, sizeof ip, "%s", g_cfg.includeconf[i]);
            else snprintf(ip, sizeof ip, "%s%s", dir, g_cfg.includeconf[i]);
            /* Core: "Failed to include configuration file" is an init
             * error, not a skipped file. */
            if(access(ip, R_OK) != 0){
                cfg_fail(ip, 0, "Failed to include configuration file", NULL, NULL);
                g_include_depth = 0; return -1;
            }
            fprintf(stderr,"[config] includeconf: reading %s\n", ip);
            long a = node_config_load(ip);
            if(a < 0){ g_include_depth = 0; return -1; }
            applied += a;
        }
        g_include_depth = 0;
    }

    /* -whitelistrelay / -whitelistforcerelay: the permissions implicit
     * whitelist entries carry (recomputed now, after every line is read) */
    /* Core init.cpp parameter interactions, same log lines:
     *   -blocksonly=1 -> -whitelistrelay=0 (unless set) and -maxmempool=5 (unless set)
     *   -whitelistforcerelay=1 -> -whitelistrelay=1 */
    if(!g_include_depth){
        if(g_cfg.blocksonly){
            if(!g_cfg.whitelistrelay_explicit && g_cfg.whitelistrelay){ g_cfg.whitelistrelay = 0;
                fprintf(stderr,"[config] parameter interaction: -blocksonly=1 -> setting -whitelistrelay=0\n"); }
            if(!g_cfg.maxmempool_explicit && g_cfg.maxmempool_mb != 5){ g_cfg.maxmempool_mb = 5;
                fprintf(stderr,"[config] parameter interaction: -blocksonly=1 -> setting -maxmempool=5\n"); }
        }
        if(g_cfg.whitelistforcerelay && !g_cfg.whitelistrelay && !g_cfg.whitelistrelay_explicit){ g_cfg.whitelistrelay = 1;   /* SoftSet: an explicit 0 stands */
            fprintf(stderr,"[config] parameter interaction: -whitelistforcerelay=1 -> setting -whitelistrelay=1\n"); }
    }
    if(!g_include_depth) netperm_set_implicit_defaults(g_cfg.whitelistrelay, g_cfg.whitelistforcerelay);
    /* -signetseednode: seed nodes that apply only when the chain is signet
     * (Core keeps them separate so a shared file can carry both). */
    if(!g_include_depth && !strcmp(g_cfg.chain, "signet"))
        for(int i = 0; i < g_cfg.n_signetseednode; i++){
            if(g_cfg.n_seednode >= CFG_MAX_NODES) break;
            /* BLD-7 (2026-09-05): was snprintf(..., "%s", ...). Both operands
             * are members of g_cfg, so -Wrestrict cannot prove they do not
             * overlap and warns -- and at -Werror that is a build failure the
             * moment anything compiles this file at -O1 (the sanitizer build
             * added this commit does). They are distinct fixed arrays, so
             * there is no real overlap, but a bounded COPY is what this line
             * always meant; snprintf with a bare "%s" was the wrong tool for
             * it. Note the destination (64) is SMALLER than the source (80),
             * so the truncation is deliberate and now explicit. */
            { char* dst = g_cfg.seednode[g_cfg.n_seednode++];
              const char* src = g_cfg.signetseednode[i];
              size_t cap = sizeof g_cfg.seednode[0];
              size_t l = strnlen(src, cap - 1);
              memcpy(dst, src, l); dst[l] = 0; }
        }
    /* -connect's implications, applied once the whole file has been seen. */
    if(g_cfg.connect_only){
        if(!saw_dnsseed && g_cfg.dnsseed){
            g_cfg.dnsseed = 0;
            fprintf(stderr,"[config] connect= set -- disabling dnsseed (Core does the same; set dnsseed=1 to override)\n");
        }
        if(!saw_listen && g_cfg.listen){
            g_cfg.listen = 0;
            fprintf(stderr,"[config] connect= set -- disabling listen (Core does the same; set listen=1 to override)\n");
        }
    }

    /* Cross-field sanity: outbound classes must leave room for inbound. */
    int outbound = g_cfg.max_outbound + g_cfg.max_block_relay_only + g_cfg.max_feeler;
    if(outbound >= g_cfg.max_connections){
        fprintf(stderr,"[config] outbound classes (%d) >= maxconnections (%d) -- would leave no inbound slots; reverting connection budget to defaults\n",
                outbound, g_cfg.max_connections);
        g_cfg.max_connections=200;   /* Core v31 default -- must track the
                                      * value at the top of this file, not the
                                      * 125 this line was written against */
        g_cfg.max_outbound=8;
        g_cfg.max_block_relay_only=2; g_cfg.max_feeler=1;
        bad++;
    }
    /* Core refuses a -maxtxfee below the minimum relay fee for 1 kvB (a cap
     * that low cannot pay for a relayable transaction; wallet.cpp "must be at
     * least the minrelay fee"). This node does not refuse to start on a wallet
     * option: it says so and keeps Core's default. Over 1 BTC Core warns. */
    if(g_cfg.maxtxfee_sat < g_cfg.minrelaytxfee_satkvb){
        fprintf(stderr,"[config] maxtxfee=%ld sat is below the minrelay fee of %ld sat/kvB (Core refuses it) -- keeping the default 0.1 BTC\n",
                g_cfg.maxtxfee_sat, g_cfg.minrelaytxfee_satkvb);
        g_cfg.maxtxfee_sat = 10000000; bad++;
    } else if(g_cfg.maxtxfee_sat > 100000000)
        fprintf(stderr,"[config] maxtxfee is set very high (%ld sat)! Fees this large could be paid on a single transaction.\n", g_cfg.maxtxfee_sat);
    /* Core's download shape (2026-09-29): during IBD Core fetches blocks from
     * every outbound peer that can serve them -- its full-relay AND its
     * block-relay-only peers (fPreferredDownload) -- so the parallel download
     * ceiling follows those two classes unless bmc.catchupworkers= names a
     * number. 8 + 2 = 10 at the defaults; an operator who raises
     * bmc.maxoutbound raises the download with it, as Core would. */
    if(!g_cfg.catchup_workers_explicit){
        int d = g_cfg.max_outbound + g_cfg.max_block_relay_only;
        g_cfg.catchup_workers = d < 1 ? 1 : (d > 64 ? 64 : d);
    }
    fprintf(stderr,"[config] loaded %s: %ld setting(s) applied%s\n",
            path, applied, bad?" (some rejected -- see above)":"");
    return applied;
}

void node_config_log(void){
    int outbound = g_cfg.max_outbound + g_cfg.max_block_relay_only + g_cfg.max_feeler;
    fprintf(stderr,"[config] conns: max=%d outbound=%d (full=%d blockrelay=%d feeler=%d) inbound=%d feeler_every=%lds\n",
            g_cfg.max_connections, outbound, g_cfg.max_outbound,
            g_cfg.max_block_relay_only, g_cfg.max_feeler,
            g_cfg.max_connections-outbound, g_cfg.feeler_interval_ms/1000);
    fprintf(stderr,"[config] peers: min_bps=%.0f ticks=%d min_usable=%d pool=%d dlc_chunk=%d dlshape=%s dlcrollbelow=%ld\n",
            g_cfg.dead_weight_bps, g_cfg.dead_weight_ticks,
            g_cfg.min_usable_peers, g_cfg.maxpool, g_cfg.dlc_chunk_blocks, g_cfg.dl_shape_core ? "core" : "bmc", g_cfg.dlc_roll_below);
    fprintf(stderr,"[config] addr : max_per_response=%d max_per_netgroup=%d\n",
            g_cfg.addr_max_per_response, g_cfg.addr_max_per_netgroup);
    fprintf(stderr,"[config] utxo : dbcache=%dMB -> bulk_slots=2^%d bulk_blob=%dMB bulk_gap=%ld compact_at=%d asyncflush=%d memtableanon=%d lsmreads=%s dropappends=%d\n",
            g_cfg.dbcache_mb, g_cfg.utxo_bulk_slots_log2, g_cfg.utxo_bulk_blob_mb,
            g_cfg.utxo_bulk_gap_blocks, g_cfg.utxo_compact_threshold, g_cfg.async_flush, g_cfg.memtable_anon, g_cfg.lsm_reads_pread ? "pread" : "mmap", g_cfg.drop_appends);
    fprintf(stderr,"[config] pool : maxmempool=%ldMB mempoolexpiry=%ldh maxuploadtarget=%ldMB\n",
            g_cfg.maxmempool_mb, g_cfg.mempoolexpiry_h, g_cfg.maxuploadtarget_mb);
    fprintf(stderr,"[config] mpol : minrelay=%ld inc=%ld sat/vB, anc=%ld/%ldkvB desc=%ld/%ldkvB fullrbf=%d\n",
            g_cfg.minrelaytxfee_satkvb, g_cfg.incrementalrelayfee_satkvb,
            g_cfg.limitancestorcount, g_cfg.limitancestorsize_kvb,
            g_cfg.limitdescendantcount, g_cfg.limitdescendantsize_kvb, g_cfg.mempoolfullrbf);
    fprintf(stderr,"[config] res  : par=%d (%s) maxreceivebuffer=%d*1000B\n",
            g_cfg.par, g_cfg.par==0?"auto":(g_cfg.par<0?"leave cores free":"fixed"),
            g_cfg.maxrecvbuffer_kb);
    fprintf(stderr,"[config] net  : port=%d bind=%s listen=%d blocksonly=%d timeout=%dms peertimeout=%ds\n",
            g_cfg.port, g_cfg.bind_addr[0]?g_cfg.bind_addr:"0.0.0.0", g_cfg.listen,
            g_cfg.blocksonly, g_cfg.connect_timeout_ms, g_cfg.peer_timeout_s);
    fprintf(stderr,"[config] src  : dnsseed=%d seednode=%d addnode=%d connect=%d%s\n",
            g_cfg.dnsseed, g_cfg.n_seednode, g_cfg.n_addnode, g_cfg.n_connect,
            g_cfg.connect_only?" (connect-only: no automatic peer discovery)":"");
    for(int i=0;i<g_cfg.n_addnode;i++)  fprintf(stderr,"[config] src  :   addnode  %s\n", g_cfg.addnode[i]);
    for(int i=0;i<g_cfg.n_seednode;i++) fprintf(stderr,"[config] src  :   seednode %s\n", g_cfg.seednode[i]);
    for(int i=0;i<g_cfg.n_connect;i++)  fprintf(stderr,"[config] src  :   connect  %s\n", g_cfg.connectn[i]);
    fprintf(stderr,"[config] chain: prune=%s checkblocks=%s checklevel=%d stopatheight=%s\n",
            g_cfg.prune_mib==0?"off":(g_cfg.prune_mib==1?"manual-only":"MiB-budget"),
            g_cfg.checkblocks?"n":"all", g_cfg.checklevel,
            g_cfg.stopatheight?"set":"none");
    if(g_cfg.prune_mib>1)     fprintf(stderr,"[config] chain:   prune budget %ld MiB\n", g_cfg.prune_mib);
    if(g_cfg.checkblocks)     fprintf(stderr,"[config] chain:   checking last %ld block(s)\n", g_cfg.checkblocks);
    if(g_cfg.stopatheight)    fprintf(stderr,"[config] chain:   stopping at height %ld\n", g_cfg.stopatheight);
    fprintf(stderr,"[config] mine : blockmaxweight=%d reserved=%d blockmintxfee=%ld sat/kvB version=%s printpriority=%d\n",
            g_cfg.blockmaxweight, g_cfg.blockreservedweight, g_cfg.blockmintxfee_satkvb,
            g_cfg.blockversion ? "override" : "0x20000000", g_cfg.printpriority);
    fprintf(stderr,"[config] wallet: addresstype=%s changetype=%s txconfirmtarget=%d walletrbf=%d broadcast=%d "
                   "mintxfee=%ld fallbackfee=%ld discardfee=%ld consolidate=%ld sat/kvB aps=%d/%ld zeroconfchange=%d wallets=%d\n",
            g_cfg.addresstype, g_cfg.changetype[0] ? g_cfg.changetype : "(auto)", g_cfg.txconfirmtarget, g_cfg.walletrbf,
            g_cfg.walletbroadcast, g_cfg.mintxfee_satkvb, g_cfg.fallbackfee_satkvb, g_cfg.discardfee_satkvb,
            g_cfg.consolidatefeerate_satkvb, g_cfg.avoidpartialspends, g_cfg.maxapsfee_sat, g_cfg.spendzeroconfchange,
            g_cfg.n_wallet_names);
    fprintf(stderr,"[config] rpc  : threads=%d workqueue=%d timeout=%ds whitelists=%d(default=%s) cookieperms=%s\n",
            g_cfg.rpcthreads, g_cfg.rpcworkqueue, g_cfg.rpcservertimeout, g_cfg.n_rpcwhitelist,
            g_cfg.rpcwhitelistdefault < 0 ? "auto" : (g_cfg.rpcwhitelistdefault ? "1" : "0"),
            g_cfg.rpccookieperms == 0 ? "owner" : (g_cfg.rpccookieperms == 1 ? "group" : "all"));
    fprintf(stderr,"[config] log  : timestamps=%d micros=%d threadnames=%d sourcelocations=%d shrink=%d\n",
            g_cfg.logtimestamps, g_cfg.logtimemicros, g_cfg.logthreadnames, g_cfg.logsourcelocations, g_cfg.shrinkdebugfile);
    fprintf(stderr,"[config] peers: maxtipage=%lds inboundrelay=%d%% whitelistrelay=%d forcerelay=%d peerblockfilters=%d uacomment=%d\n",
            g_cfg.maxtipage, g_cfg.inboundrelaypercent, g_cfg.whitelistrelay, g_cfg.whitelistforcerelay,
            g_cfg.peerblockfilters, g_cfg.n_uacomment);
}

/* -acceptstalefeeestimates for daemon/mempool_cfg.c (weakly bound there). */
int node_config_accept_stale_fee(void){ return g_cfg.acceptstalefeeestimates; }

/* Small accessor for callers that link this file only weakly (rpc_node.c's
 * getnetworkinfo needs g_cfg's proxy fields, but bmc_cli -- a pure HTTP
 * client that never executes that RPC's implementation -- does not link
 * this file at all). Exporting one narrow function keeps g_cfg itself out
 * of that weak-symbol surface, which matters because g_cfg is a struct
 * object, not a pointer: an unresolved weak OBJECT has no clean "is this
 * present" check the way a weak FUNCTION POINTER does (compared against
 * NULL, the convention this file's callers already use for fest_estimate_*
 * and g_chainp). */
void node_config_get_proxy_info(const char** proxy, const char** onion_proxy,
                                const char** i2psam, int* proxyrandomize){
    *proxy = g_cfg.proxy; *onion_proxy = g_cfg.onion_proxy;
    *i2psam = g_cfg.i2psam; *proxyrandomize = g_cfg.proxyrandomize;
}

/* ---- outbound dial pacer (bmc.dialratelimit) -------------------------- */
static long g_dial_interval_ms = 0;                 /* 0 = off */
static long g_dl_bytes_per_sec = 0;                 /* 0 = off */
static long g_ul_bytes_per_sec = 0;                 /* 0 = off */
static volatile long long* g_dial_next = 0;         /* the shared clock file: [0] dial, [1] download; 0 until mapped */
static long long dial_now_ms(void){ struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts); return (long long)ts.tv_sec*1000 + ts.tv_nsec/1000000; }
void dial_gate_configure(int per_second){ g_dial_interval_ms = per_second > 0 ? (1000L + per_second - 1) / per_second : 0; }
long dial_gate_reserve(volatile long long* next_ms, long long now_ms, long interval_ms){
    for(;;){
        long long cur = *next_ms;
        long long base = cur > now_ms ? cur : now_ms;          /* an idle clock never owes the past */
        if(__sync_bool_compare_and_swap(next_ms, cur, base + interval_ms)) return (long)(base - now_ms);
    }
}
static int dial_gate_map(void){
    if(g_dial_next) return 1;
    int fd = open("dial_gate.dat", O_RDWR | O_CREAT | O_NOFOLLOW, 0600);
    if(fd < 0) return 0;                                        /* no datadir here (a tool, a test): no pacing */
    if(ftruncate(fd, 24) != 0){ close(fd); return 0; }
    void* p = mmap(0, 24, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if(p == MAP_FAILED) return 0;
    g_dial_next = (volatile long long*)p;
    return 1;
}
static void gate_sleep(long wait){ if(wait > 0){ struct timespec ts = { wait/1000, (wait%1000)*1000000L }; nanosleep(&ts, 0); } }
void dial_gate_wait(void){
    if(g_dial_interval_ms <= 0 || !dial_gate_map()) return;
    gate_sleep(dial_gate_reserve(g_dial_next, dial_now_ms(), g_dial_interval_ms));
}
void dl_gate_configure(int kbytes_per_second){ g_dl_bytes_per_sec = kbytes_per_second > 0 ? (long)kbytes_per_second * 1024L : 0; }
long dl_gate_reserve(volatile long long* next_ms, long long now_ms, long bytes, long bytes_per_sec){
    if(bytes_per_sec <= 0 || bytes <= 0) return 0;
    long long cost = ((long long)bytes * 1000LL + bytes_per_sec - 1) / bytes_per_sec;   /* ms these bytes are worth, rounded up */
    for(;;){
        long long cur = *next_ms;
        long long base = cur > now_ms ? cur : now_ms;          /* an idle clock never owes the past */
        if(__sync_bool_compare_and_swap(next_ms, cur, base + cost)) return (long)(base - now_ms);
    }
}
void dl_gate_account(long bytes){
    if(g_dl_bytes_per_sec <= 0 || !dial_gate_map()) return;
    gate_sleep(dl_gate_reserve(g_dial_next + 1, dial_now_ms(), bytes, g_dl_bytes_per_sec));
}
void ul_gate_configure(int kbytes_per_second){ g_ul_bytes_per_sec = kbytes_per_second > 0 ? (long)kbytes_per_second * 1024L : 0; }
void ul_gate_account(long bytes){
    if(g_ul_bytes_per_sec <= 0 || !dial_gate_map()) return;
    gate_sleep(dl_gate_reserve(g_dial_next + 2, dial_now_ms(), bytes, g_ul_bytes_per_sec));
}

/* ---- the log sink (bmc: Core's debuglogfile/printtoconsole semantics) ---- */
int log_sink_open(const char* path, int printtoconsole){
    if(!path || !*path) return 0;
    int quiet = !strcmp(path, "/dev/null");
    if(quiet && printtoconsole) return 1;                       /* debuglogfile=0 + printtoconsole: the console only, as now */
    int fd = open(path, O_WRONLY | O_APPEND | O_CREAT, 0600);
    if(fd < 0) return 0;
    if(!printtoconsole){                                        /* the file IS fd 2, inherited by every child */
        if(dup2(fd, 2) < 0){ close(fd); return 0; }
        close(fd); return 1;
    }
    int pfd[2]; if(pipe(pfd) != 0){ close(fd); return 0; }
    int console = dup(2);                                       /* the pump's copy of the original console */
    pid_t p = fork();
    if(p < 0){ close(pfd[0]); close(pfd[1]); close(console); close(fd); return 0; }
    if(p == 0){                                                 /* the pump: copies every byte to file and console, exits on EOF */
        close(pfd[1]); close(2);
        /* Keep only the three descriptors it pumps between. It is forked
         * after the datadir lock is taken, and it lives until the LAST
         * writer of fd 2 has gone -- the serve parent included, which now
         * waits for every holder of that lock before it exits (main.c,
         * 2026-09-19). Holding it here was a wait that could never end. */
        { long maxfd = sysconf(_SC_OPEN_MAX); if(maxfd < 0 || maxfd > 65536) maxfd = 65536;
          for(long k = 3; k < maxfd; k++) if(k != pfd[0] && k != fd && k != console) close((int)k); }
        char buf[8192]; ssize_t n;
        while((n = read(pfd[0], buf, sizeof buf)) > 0){
            ssize_t o = 0; while(o < n){ ssize_t w = write(fd, buf + o, (size_t)(n - o)); if(w <= 0) break; o += w; }
            o = 0;         while(o < n){ ssize_t w = write(console, buf + o, (size_t)(n - o)); if(w <= 0) break; o += w; }
        }
        _exit(0);
    }
    close(pfd[0]); close(console); close(fd);
    if(dup2(pfd[1], 2) < 0){ close(pfd[1]); return 0; }
    close(pfd[1]);
    return 1;
}

/* Read by rpc_node.c's bmcgetcapabilities, which must report what is ENABLED
 * rather than what is compiled in -- both of these are opt-in, and a build
 * that CAN serve them is not a node that IS serving them. */
int node_cfg_addrindex_on(void){ return g_cfg.addrindex ? 1 : 0; }
int node_cfg_esplora_port_get(void){ return (int)g_cfg.esplora_port; }
