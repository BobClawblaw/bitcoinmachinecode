/* asm/rpc_node_net.h -- P2P, network, address book, and ZMQ RPCs (modularized in v0.5.0 from asm/rpc_node.c). */
static int cmd_getconnectioncount(rj_val** res){
    *res = rj_numf("%d", rpc_conn_counts(NULL, NULL));
    return 1;
}

/* live network state (see rpc_node.h): hooks into daemon/dialer.c, set by
 * main.c so standalone links of this file carry no dialer dependency. */
static int         (*g_net_reachable_fn)(int);
static const char* (*g_i2p_b32_fn)(void);
static char g_onion_local[80]; static int g_onion_local_port;
void rpc_node_set_net_hooks(int (*reachable)(int), const char* (*i2p_b32)(void)){
    g_net_reachable_fn = reachable; g_i2p_b32_fn = i2p_b32;
}
void rpc_node_set_onion_local(const char* onion, int port){
    snprintf(g_onion_local, sizeof g_onion_local, "%s", onion ? onion : "");
    g_onion_local_port = port;
}
/* BMC_NET_* ids (daemon/netaddr.h) without the include: 1 ipv4, 2 ipv6,
 * 4 torv3, 5 i2p, 6 cjdns */
static int net_reach(int bmc_id, int dflt){
    return g_net_reachable_fn ? (g_net_reachable_fn(bmc_id) ? 1 : 0) : dflt;
}

/* one entry of getnetworkinfo.networks.
 *
 * `proxy` and `proxy_randomize_credentials` used to be hardcoded empty/false
 * for every network regardless of the actual config -- Core's own
 * GetProxy(network)->m_tor_stream_isolation reports the REAL configured
 * proxy per network, and per-connection SOCKS5 credential randomization is
 * genuinely active here (daemon/dialer.c) whenever -proxyrandomize is on, so
 * this RPC was misreporting the node's own behaviour (audit finding,
 * 2026-09-03). Matches Core's exact per-network wiring
 * (init.cpp SetProxy calls): -proxyrandomize applies to ipv4/ipv6/onion
 * (each a real SOCKS5 proxy, Tor stream isolation being the point of
 * randomizing credentials); it does NOT apply to i2p (the SAM bridge has no
 * such concept -- Core constructs its Proxy with the plain, non-isolating
 * constructor) or to cjdns (no proxy at all, a direct native network).
 *
 * node_config.c is linked weakly here: bmc_cli (a pure HTTP client)
 * links this whole file but never executes cmd_getnetworkinfo, and does not
 * link node_config.c at all -- the NULL check is what keeps that build
 * working rather than needing a config parser it has no use for. */
extern void node_config_get_proxy_info(const char**, const char**, const char**, int*) __attribute__((weak));
/* RPC-8: the REAL subnet_t, not a hand-mirrored copy -- daemon/subnet.h's own
 * header comment records that two spellings of one rule is how they drift.
 * Redeclared weak after the include for the reason above. */
#include "daemon/subnet.h"
extern int subnet_parse(const char* spec, subnet_t* out) __attribute__((weak));
static rj_val* net_entry(const char* name, int reachable, const char* proxy, int randomize){
    rj_val* o = rj_obj();
    rj_obj_set(o, "name", rj_str(name));
    rj_obj_set(o, "limited", rj_bool(0));
    rj_obj_set(o, "reachable", rj_bool(reachable));
    rj_obj_set(o, "proxy", rj_str(proxy ? proxy : ""));
    rj_obj_set(o, "proxy_randomize_credentials", rj_bool((proxy && proxy[0]) ? randomize : 0));
    return o;
}

/* RPC-9 (audit 2026-09-03): moved up from the mempool section --
 * getnetworkinfo reports these floors too, and used to hardcode them. */
/* The configured relay floors, sat/kvB; main.c sets them from bitcoin.conf
 * (rpc_node_set_relay_floors). Defaults are Core v30's: 100 = 0.1 sat/vB. */
static unsigned long long g_minrelay_satkvb = 100, g_incremental_satkvb = 100;
void rpc_node_set_relay_floors(unsigned long long minrelay_satkvb, unsigned long long incremental_satkvb){
    if (minrelay_satkvb) g_minrelay_satkvb = minrelay_satkvb;
    if (incremental_satkvb) g_incremental_satkvb = incremental_satkvb;
}
#define MEMPOOL_MINFEE_BTC ((double)g_minrelay_satkvb / 1e8)      /* min relay fee, BTC/kvB */

static int cmd_getnetworkinfo(rj_val** res){
    int n_in = 0, n_out = 0;
    rpc_conn_counts(&n_in, &n_out);

    rj_val* o = rj_obj();
    rj_obj_set(o, "version", rj_numf("%ld", NODE_RPC_COMPAT_VERSION));
    { char sv[320]; rpc_subversion(sv, sizeof sv); rj_obj_set(o, "subversion", rj_str(sv)); }
    rj_obj_set(o, "protocolversion", rj_numf("%d", NODE_PROTOCOL_VER));
    { char h[17]; snprintf(h, sizeof h, "%016llx", (unsigned long long)NODE_LOCAL_SERVICES);
      rj_obj_set(o, "localservices", rj_str(h)); }
    { rj_val* names = rj_arr(); rj_arr_push(names, rj_str("NETWORK"));
      rj_arr_push(names, rj_str("WITNESS"));
      rj_obj_set(o, "localservicesnames", names); }
    /* 2026-09-10: WHICH BUILD is answering. bmcmonitor measured two builds on
     * this box giving different answers to getnettotals and getpeerinfo while
     * both reported subversion "/BitcoinMachineCode:0.0.1/", and concluded
     * that the log banner was the only build attestation available -- so a
     * monitor could not tell a fixed node from a broken one over RPC.
     * subversion cannot carry this: it goes out on the wire in the version
     * message, and Core's semantics for it are the user agent. Extension
     * fields, bmc_ prefixed like getpeerinfo's bmc_download_worker. */
    rj_obj_set(o, "bmc_build_commit", rj_str(BMC_BUILD_COMMIT));
    rj_obj_set(o, "bmc_build_dirty",  rj_bool(BMC_BUILD_DIRTY));
    rj_obj_set(o, "localrelay", rj_bool(g_localrelay));
    rj_obj_set(o, "timeoffset", rj_numf("%d", 0));
    /* the REAL toggle state, not a constant: setnetworkactive changes it and
     * getnetworkinfo must reflect that, or the two disagree about whether
     * the node is talking to anyone. */
    rj_obj_set(o, "networkactive", rj_bool(g_status ? g_status->net_active : 1));
    rj_obj_set(o, "connections", rj_numf("%d", n_out + n_in));
    rj_obj_set(o, "connections_in", rj_numf("%d", n_in));
    rj_obj_set(o, "connections_out", rj_numf("%d", n_out));
    { rj_val* nets = rj_arr();
      const char* proxy = NULL; const char* onion_proxy_raw = NULL; const char* i2psam = NULL; int proxyrandomize = 0;
      if (node_config_get_proxy_info) node_config_get_proxy_info(&proxy, &onion_proxy_raw, &i2psam, &proxyrandomize);
      const char* onion_proxy = (onion_proxy_raw && onion_proxy_raw[0]) ? onion_proxy_raw : proxy;  /* Core: -onion falls back to -proxy */
      rj_arr_push(nets, net_entry("ipv4",  net_reach(1, 1), proxy,        proxyrandomize));
      rj_arr_push(nets, net_entry("ipv6",  net_reach(2, 1), proxy,        proxyrandomize));
      rj_arr_push(nets, net_entry("onion", net_reach(4, 0), onion_proxy,  proxyrandomize));
      rj_arr_push(nets, net_entry("i2p",   net_reach(5, 0), i2psam,       0));  /* SAM: no stream isolation */
      rj_arr_push(nets, net_entry("cjdns", net_reach(6, 0), NULL,         0));  /* direct network, no proxy */
      rj_obj_set(o, "networks", nets); }
    /* RPC-9 (audit 2026-09-03): these were the literal 0.00001000, while the
     * real floors default to 100 sat/kvB -- so getnetworkinfo.relayfee and
     * getmempoolinfo.minrelaytxfee DISAGREED BY 10x ON A STOCK NODE, not only
     * with a non-default floor as the audit states. main.c calls
     * rpc_node_set_relay_floors at boot, so the configured values were
     * available here all along. Rendered exactly as getmempoolinfo does. */
    rj_obj_set(o, "relayfee", rj_numf("%.8f", MEMPOOL_MINFEE_BTC));
    rj_obj_set(o, "incrementalfee", rj_numf("%.8f", (double)g_incremental_satkvb / 1e8));
    { rj_val* la = rj_arr();
      if (g_onion_local[0]){
          rj_val* e = rj_obj();
          rj_obj_set(e, "address", rj_str(g_onion_local));
          rj_obj_set(e, "port", rj_numf("%d", g_onion_local_port));
          rj_obj_set(e, "score", rj_numf("%d", 1));
          rj_arr_push(la, e);
      }
      { const char* b32 = g_i2p_b32_fn ? g_i2p_b32_fn() : 0;
        if (b32 && b32[0]){
            rj_val* e = rj_obj();
            rj_obj_set(e, "address", rj_str(b32));
            rj_obj_set(e, "port", rj_numf("%d", 0));   /* Core lists i2p with port 0 */
            rj_obj_set(e, "score", rj_numf("%d", 1));
            rj_arr_push(la, e);
        } }
      rj_obj_set(o, "localaddresses", la); }
    rj_obj_set(o, "warnings", rj_arr());
    *res = o;
    return 1;
}

/* service-bit names (Core protocol.h ServiceFlags) */
static void services_names(unsigned long long s, rj_val* arr){
    if (s & (1ULL<<0))  rj_arr_push(arr, rj_str("NETWORK"));
    if (s & (1ULL<<2))  rj_arr_push(arr, rj_str("BLOOM"));
    if (s & (1ULL<<3))  rj_arr_push(arr, rj_str("WITNESS"));
    if (s & (1ULL<<6))  rj_arr_push(arr, rj_str("COMPACT_FILTERS"));
    if (s & (1ULL<<10)) rj_arr_push(arr, rj_str("NETWORK_LIMITED"));
    if (s & (1ULL<<11)) rj_arr_push(arr, rj_str("P2P_V2"));
}

/* getpeerinfo: one entry per live outbound peer from the shared table. Fields
 * Core tracks per-socket but we do not (byte counters, last-send/recv, ping,
 * synced_headers/blocks) are reported as 0/-1 -- a documented gap, not a
 * fabricated value. Inbound peers are counted (getconnectioncount) but not
 * itemized here yet (they are separate forked children). */
/* The getpeerinfo fields common to a relay leg and a download worker.
 *
 * There are two builders below -- one per kind of peer -- and every field
 * added to one and not the other is a silent divergence in the same call.
 * Anything either of them can answer honestly goes here, once.
 *
 * Only fields with a REAL source are emitted. Core's getpeerinfo has 38
 * fields in v31.1 and this node does not yet track the rest: per-message byte
 * counters, ping round-trip times, the peer's feefilter, its compact-block
 * high-bandwidth state, the BIP324 session id, the bound local address, and
 * the address-relay counters. Emitting any of those as a zero or a guess
 * would be worse than omitting them -- a caller cannot tell an invented zero
 * from a measured one. They are tracked in docs/PARITY_RPC_FIELDS.md. */
int rpc_fmt_addr_v1(const unsigned char a[16], unsigned port, char* out, unsigned cap)
{
    static const unsigned char V4[12]  = {0,0,0,0,0,0,0,0,0,0,0xff,0xff};
    static const unsigned char TOR2[6] = {0xfd,0x87,0xd8,0x7e,0xeb,0x43};
    static const unsigned char INTL[6] = {0xfd,0x6b,0x88,0xc0,0x87,0x24};
    if (!out || cap == 0) return 0;
    out[0] = 0;
    if (!memcmp(a, V4, 12)){
        unsigned v = ((unsigned)a[12]<<24)|((unsigned)a[13]<<16)|((unsigned)a[14]<<8)|a[15];
        if (v == 0 || v == 0xffffffffu) return 0;             /* INADDR_ANY, INADDR_NONE */
        snprintf(out, cap, "%u.%u.%u.%u:%u", a[12], a[13], a[14], a[15], port);
        return 1;
    }
    if (!memcmp(a, TOR2, 6) || !memcmp(a, INTL, 6)) return 0;  /* read as ::, or NET_INTERNAL */
    if (a[0]==0x20 && a[1]==0x01 && a[2]==0x0d && a[3]==0xb8) return 0;   /* RFC3849 */
    unsigned g[8]; int allz = 1;
    for (int i = 0; i < 8; i++){ g[i] = ((unsigned)a[2*i]<<8) | a[2*i+1]; if (g[i]) allz = 0; }
    if (allz) return 0;                                        /* :: */
    /* Core's IPv6ToString: the FIRST longest run of zero groups, compressed
     * only when it is two or more long. glibc's inet_ntop differs (it prints
     * ::/96 as a dotted quad), so it is not used here. */
    int bs = 0, bl = 0, cs = 0, cl = 0;
    for (int i = 0; i < 8; i++){
        if (g[i]){ cs = i + 1; cl = 0; continue; }
        if (++cl > bl){ bl = cl; bs = cs; }
    }
    char h[48]; int n = 0;
    for (int i = 0; i < 8; i++){
        if (bl >= 2 && i >= bs && i < bs + bl){ if (i == bs) n += snprintf(h+n, sizeof h - n, "::"); continue; }
        n += snprintf(h+n, sizeof h - n, "%s%x", (n && h[n-1] != ':') ? ":" : "", g[i]);
    }
    snprintf(out, cap, "[%s]:%u", h, port);
    return 1;
}

static void peer_common_fields(rj_val* o, const rpc_peer_t* p)
{
    /* Core emits both UNCONDITIONALLY, as seconds since epoch, and 0 for a
     * peer that has sent neither (rpc/net.cpp pushes count_seconds of the
     * default time_point). This used to omit them at 0 on the belief that
     * Core does too; measured 2026-09-18, Core reports 0. */
    rj_obj_set(o, "last_block", rj_numf("%lld", (long long)(p->last_block_time > 0 ? p->last_block_time : 0)));
    rj_obj_set(o, "last_transaction", rj_numf("%lld", (long long)(p->last_tx_time > 0 ? p->last_tx_time : 0)));
    /* minping in SECONDS, as Core prints it. min_ping_us is 0 when unmeasured
     * -- this node does not ping inbound peers -- and an unmeasured minimum
     * printed as 0.0 would read as a perfect link. Omitted, like Core. */
    if (p->min_ping_us > 0)
        rj_obj_set(o, "minping", rj_numf("%.6f", (double)p->min_ping_us / 1e6));
    /* connection_type: inbound, or the outbound kind the worker recorded
     * (2026-10-01: block-relay-only and manual exist here and were all
     * reported as outbound-full-relay). Feeler and addr-fetch connections are
     * not held in a peer slot, so they never appear, as in Core's listing of
     * a short-lived feeler. */
    { const char* ct = p->inbound ? "inbound"
                     : p->conn_type == 1 ? "block-relay-only"
                     : p->conn_type == 2 ? "manual" : "outbound-full-relay";
      rj_obj_set(o, "connection_type", rj_str(ct)); }
    /* Core's per-message byte breakdown. A peer that has exchanged nothing
     * of a kind gets no entry for it, which is what Core does. The maps
     * themselves are ALWAYS present -- Core pushes both objects even when
     * empty; until 2026-09-18 an empty map was dropped here. */
    { rj_val* s = rj_obj(); rj_val* r = rj_obj();
      for (int i = 0; i < RPC_MSG_N; i++){
          if (p->sent_per_msg[i] > 0) rj_obj_set(s, RPC_MSG_NAMES[i], rj_numf("%lld", (long long)p->sent_per_msg[i]));
          if (p->recv_per_msg[i] > 0) rj_obj_set(r, RPC_MSG_NAMES[i], rj_numf("%lld", (long long)p->recv_per_msg[i]));
      }
      rj_obj_set(o, "bytessent_per_msg", s);
      rj_obj_set(o, "bytesrecv_per_msg", r); }
    /* the transport that carried this connection, and the session both sides
     * derived. Core names them exactly this. */
    rj_obj_set(o, "transport_protocol_type", rj_str(p->v2transport ? "v2" : "v1"));
    { int any = 0; for (int i = 0; i < 32; i++) if (p->session_id[i]) any = 1;
      static const char* HEXD = "0123456789abcdef";
      char sid[65];
      for (int i = 0; i < 32; i++){ unsigned char b = p->session_id[i]; sid[i*2]=HEXD[b>>4]; sid[i*2+1]=HEXD[b&15]; }
      sid[64] = 0;
      /* Core emits an EMPTY session_id on a v1 connection, not no field. */
      rj_obj_set(o, "session_id", rj_str(any ? sid : "")); }
    if (p->addrbind[0]) rj_obj_set(o, "addrbind", rj_str((const char*)p->addrbind));
    /* our address as the peer's version message named it; omitted when the
     * peer sent one Core calls invalid, as Core omits it */
    if (p->addrlocal[0]){
        char al[72]; for (unsigned i = 0; i < sizeof al; i++) al[i] = p->addrlocal[i];
        al[sizeof al - 1] = 0;
        rj_obj_set(o, "addrlocal", rj_str(al));
    }
    /* minfeefilter is a BTC/kvB amount in Core; we hold it in sat/kvB. -1 is
     * "the peer never sent one", which is different from a filter of zero. */
    if (p->minfeefilter >= 0)
        rj_obj_set(o, "minfeefilter", rj_numf("%lld.%08lld",
            (long long)p->minfeefilter / 100000000LL, (long long)p->minfeefilter % 100000000LL));
    if (p->hb_to   >= 0) rj_obj_set(o, "bip152_hb_to",   rj_bool(p->hb_to));
    if (p->hb_from >= 0) rj_obj_set(o, "bip152_hb_from", rj_bool(p->hb_from));
    if (p->addr_relay_enabled >= 0){
        rj_obj_set(o, "addr_relay_enabled", rj_bool(p->addr_relay_enabled));
        rj_obj_set(o, "addr_processed",     rj_numf("%lld", (long long)p->addr_processed));
        rj_obj_set(o, "addr_rate_limited",  rj_numf("%lld", (long long)p->addr_rate_limited));
    }
    if (p->ping_usec > 0) rj_obj_set(o, "pingtime", rj_numf("%.6f", (double)p->ping_usec / 1e6));
    /* Core emits all three unconditionally -- verified against a live node:
     * inv_to_send 0, last_inv_sequence 0, presynced_headers -1 are the values
     * a quiet peer gets, not omissions. Zero really is "nothing queued" here,
     * so publishing it asserts nothing we have not measured. */
    rj_obj_set(o, "inv_to_send",       rj_numf("%lld", (long long)(p->inv_to_send > 0 ? p->inv_to_send : 0)));
    rj_obj_set(o, "last_inv_sequence", rj_numf("%lld", (long long)(p->last_inv_sequence > 0 ? p->last_inv_sequence : 0)));
    /* presynced_headers is -1 in Core whenever the peer is not in the headers
     * PRESYNC phase, which is every peer on a synced node -- the three on the
     * oracle all read -1. This node's header phase holds low-work pages
     * instead of running Core's presync state machine, so it is -1 here for a
     * structural reason as well as the usual one. Emitted, not omitted,
     * because Core emits it. */
    /* > 0, not >= 0. The "unknown" default of -1 is applied where a leg slot
     * is filled, but a slot published by another path -- the download-worker
     * table, or any caller that memsets the record -- arrives as 0, and 0
     * read as a height would claim a presync at genesis that never happened.
     * A presync height of 0 is not a real state, so anything that is not
     * positive is reported as Core's -1. */
    rj_obj_set(o, "presynced_headers", rj_numf("%ld", (long)(p->presynced_headers > 0 ? p->presynced_headers : -1)));
    /* inflight: the block heights requested from this peer and not yet in.
     * A leg requests none, and an empty array is the honest answer there --
     * it is what Core returns for a peer with nothing outstanding. */
    { rj_val* fl = rj_arr();
      if (p->inflight_hi >= p->inflight_lo)
          for (long h = p->inflight_lo; h <= p->inflight_hi && h < p->inflight_lo + 256; h++)
              rj_arr_push(fl, rj_numf("%ld", h));
      rj_obj_set(o, "inflight", fl); }
}

static int cmd_getpeerinfo(rj_val** res){
    rj_val* arr = rj_arr();
    if (g_status){
        for (int i = 0; i < RPC_MAX_PEERS; i++){
            const rpc_peer_t* p = &g_status->peers[i];
            if (!rpc_peer_live(p)) continue;   /* the same test getconnectioncount counts with */
            rj_val* o = rj_obj();
            /* RPC-3 (audit 2026-09-03): report the peer's OWN monotonic
             * nodeid, not a counter over the live slots. The counter and the
             * worker's disconnect matcher (which used the raw outbound leg
             * index) agreed only while every slot below was occupied and no
             * inbound slot came first; after any leg churn an operator who
             * read `id: 5` here and ran `disconnectnode "" 5` dropped a
             * different, healthy peer and got success back. Core's NodeId is
             * unique for the process lifetime and never reused; so is this. */
            rj_obj_set(o, "id", rj_numf("%lld", (long long)p->nodeid));
            rj_obj_set(o, "addr", rj_str(p->addr));
            { char h[17]; snprintf(h, sizeof h, "%016llx", (unsigned long long)p->services);
              rj_obj_set(o, "services", rj_str(h)); }
            { rj_val* sn = rj_arr(); services_names(p->services, sn); rj_obj_set(o, "servicesnames", sn); }
            rj_obj_set(o, "relaytxes", rj_bool(p->relaytxes));
            rj_obj_set(o, "lastsend", rj_numf("%lld", (long long)p->last_send));
            rj_obj_set(o, "lastrecv", rj_numf("%lld", (long long)p->last_recv));
            rj_obj_set(o, "bytessent", rj_numf("%lld", (long long)p->bytes_sent));
            rj_obj_set(o, "bytesrecv", rj_numf("%lld", (long long)p->bytes_recv));
            rj_obj_set(o, "conntime", rj_numf("%lld", (long long)p->conn_time));
            rj_obj_set(o, "timeoffset", rj_numf("%d", 0));
            rj_obj_set(o, "version", rj_numf("%u", p->proto));
            rj_obj_set(o, "subver", rj_str(p->subver));
            rj_obj_set(o, "inbound", rj_bool(p->inbound));
            { /* Core NetPermissions::ToStrings order (net_permissions.cpp) */
              rj_val* pa = rj_arr(); unsigned f = p->perms;
              if (f & (1u<<0)) rj_arr_push(pa, rj_str("noban"));
              if (f & (1u<<2)) rj_arr_push(pa, rj_str("forcerelay"));
              if (f & (1u<<1)) rj_arr_push(pa, rj_str("relay"));
              if (f & (1u<<3)) rj_arr_push(pa, rj_str("mempool"));
              if (f & (1u<<4)) rj_arr_push(pa, rj_str("download"));
              if (f & (1u<<5)) rj_arr_push(pa, rj_str("addr"));
              rj_obj_set(o, "permissions", pa); }
            /* startingheight was REMOVED from Core's getpeerinfo; v31.1 run on
             * regtest does not emit it. Dropped 2026-09-12 for exactness at the
             * operator's call -- it was the only field we returned that Core
             * does not. The handshake height is still kept internally and is on
             * bmcgetdownloadinfo, which is ours to define. */
            /* Core: synced_headers is pindexBestKnownBlock's height,
             * synced_blocks pindexLastCommonBlock's -- the best block the
             * peer has shown us, and how much of it our active chain shares.
             * Both were a constant -1 here (2026-09-24). best_known_height
             * only counts blocks we have, so it is on our chain; the common
             * block is that, capped at the CONNECTED tip. -1 = unknown, as
             * Core (a peer that has announced nothing since connecting).
             * Only a POSITIVE height counts, the presynced_headers rule: a
             * slot published from a memset record reads 0, and 0 would claim
             * the peer's best block is genesis. */
            { long bk = p->best_known_height > 0 ? p->best_known_height : -1;
              long long ct = g_status->connected_tip;
              if (ct == NODE_TIP_UNTRACKED) ct = g_status->tip_height;
              long common = bk < 0 || ct < 0 ? -1 : (ct < bk ? (long)ct : bk);
              rj_obj_set(o, "synced_headers", rj_numf("%ld", bk < 0 ? -1L : bk));
              rj_obj_set(o, "synced_blocks", rj_numf("%ld", common)); }
            { bmc_addr_t pa; const char* nn = "ipv4";
              if (bmc_addr_from_string_port(&pa, p->addr, 0)) nn = bmc_net_name(pa.net);
              rj_obj_set(o, "network", rj_str(nn)); }
            peer_common_fields(o, p);
            rj_arr_push(arr, o);
        }
        /* the parallel download's peers (2026-09-08), one per worker holding a
         * connection; ids from 100000 so they never collide with the legs */
        int nd = g_status->n_dlpeers; if (nd > 64) nd = 64;
        for (int i = 0; i < nd; i++){
            const rpc_peer_t* p = &g_status->dlpeers[i];
            if (!p->used || !p->addr[0]) continue;
            rj_val* o = rj_obj();
            rj_obj_set(o, "id", rj_numf("%lld", 100000LL + i));
            rj_obj_set(o, "addr", rj_str(p->addr));
            { char h[17]; snprintf(h, sizeof h, "%016llx", (unsigned long long)p->services); rj_obj_set(o, "services", rj_str(h)); }
            { rj_val* sn = rj_arr(); services_names(p->services, sn); rj_obj_set(o, "servicesnames", sn); }
            rj_obj_set(o, "relaytxes", rj_bool(0));
            rj_obj_set(o, "lastsend", rj_numf("%lld", (long long)p->last_send));
            rj_obj_set(o, "lastrecv", rj_numf("%lld", (long long)p->last_recv));
            rj_obj_set(o, "bytessent", rj_numf("%lld", (long long)p->bytes_sent));
            rj_obj_set(o, "bytesrecv", rj_numf("%lld", (long long)p->bytes_recv));
            rj_obj_set(o, "conntime", rj_numf("%lld", (long long)p->conn_time));
            rj_obj_set(o, "timeoffset", rj_numf("%d", 0));
            rj_obj_set(o, "version", rj_numf("%u", p->proto));
            rj_obj_set(o, "subver", rj_str(p->subver));
            rj_obj_set(o, "inbound", rj_bool(0));
            rj_obj_set(o, "permissions", rj_arr());
            /* startingheight was REMOVED from Core's getpeerinfo; v31.1 run on
             * regtest does not emit it. Dropped 2026-09-12 for exactness at the
             * operator's call -- it was the only field we returned that Core
             * does not. The handshake height is still kept internally and is on
             * bmcgetdownloadinfo, which is ours to define. */
            rj_obj_set(o, "synced_headers", rj_numf("%d", p->start_height));
            rj_obj_set(o, "synced_blocks", rj_numf("%ld", p->inflight_hi >= p->inflight_lo ? p->inflight_lo - 1 : -1L));
            /* inflight and connection_type now come from peer_common_fields
             * below. They used to be emitted HERE and nowhere else, so the
             * same RPC returned two different field sets depending on whether
             * a peer was a relay leg or a download worker -- the exact
             * divergence the shared helper exists to prevent.
             *
             * bmc_download_worker is gone too. It was an additive key in a
             * Core call, which is the same category as the startingheight we
             * just dropped for exactness; the worker index is on
             * bmcgetdownloadinfo, which is ours to define. */
            { bmc_addr_t pa; const char* nn = "ipv4";
              if (bmc_addr_from_string_port(&pa, p->addr, 0)) nn = bmc_net_name(pa.net);
              rj_obj_set(o, "network", rj_str(nn)); }
            peer_common_fields(o, p);
            rj_arr_push(arr, o);
        }
    }
    *res = arr;
    return 1;
}

/* ==== network / ops RPCs (2026-08-25) ====================================
 * Twelve methods that report or steer the P2P layer. Every one is backed by
 * state this node ALREADY keeps -- the shared peer table (rpc_peer_t, with
 * per-socket byte counters from TCP_INFO) and the persistent address book
 * (bitcoin_addrmgr.asm, 18-byte records) -- so none of them invents data.
 *
 * Where a capability genuinely does not exist here, the method says so
 * rather than pretending.
 *
 * RPC-19 (audit 2026-09-03): this paragraph used to claim "this node has no
 * ban list, no addnode list, and no runtime network-disable switch". All
 * three arrived and the sentence did not move. cmd_listbanned (:935) walks a
 * REAL ban table in shared status (g_status->bans[]) with expiry; the addnode
 * list is g_addnode; setnetworkactive crosses the ctl_* channel like its
 * siblings. listbanned/getaddednodeinfo return empty only when there is
 * genuinely nothing to report -- which is Core's answer too, but for the
 * ordinary reason rather than the absence of the feature. What remains true:
 * setban/addnode/disconnectnode/setnetworkactive are REAL as of 2026-08-26:
 * they cross the ctl_* channel to the download worker, which owns the peer
 * legs and is the only thing that may touch them. Each reports what it
 * actually did, so a no-op (no such peer, already banned) becomes Core's
 * error rather than a success that changed nothing. */
/* ---- the address book, version 2 (2026-08-28): every BIP155 network.
 * Injected as pointers (no-link-fanout, as before), now with the v2 record
 * shape. rpc_node_set_addrbook_dir opens the real book read-only and
 * re-reads it per call (the download worker is the writer). */
#include "daemon/netaddr.h"
#include "daemon/addrbook.h"
static long (*g_ab_count)(void*);
static int  (*g_ab_get)(void*, long, ab2_rec_t*);
static void* g_ab;
static char  g_ab_dir[512];

void rpc_node_set_addrbook(void* ab, long (*count)(void*),
                           int (*get)(void*, long, ab2_rec_t*)){
    g_ab = ab; g_ab_count = count; g_ab_get = get;
}
static long real_ab_count(void* b){ ab2_refresh((ab2_t*)b); return ab2_count((ab2_t*)b); }
static int  real_ab_get(void* b, long i, ab2_rec_t* r){ return ab2_get((const ab2_t*)b, i, r); }
void rpc_node_set_addrbook_dir(const char* dir){
    snprintf(g_ab_dir, sizeof g_ab_dir, "%s", dir);
    ab2_t* b = ab2_open(dir, 0);
    if (b) rpc_node_set_addrbook(b, real_ab_count, real_ab_get);
}
/* the book may not exist yet at boot (created by the worker's first add) */
static void ab_late_open(void){
    if (!g_ab && g_ab_dir[0]){ ab2_t* b = ab2_open(g_ab_dir, 0); if (b) rpc_node_set_addrbook(b, real_ab_count, real_ab_get); }
}

static int cmd_getnettotals(rj_val** res){
    long long sent = 0, recv = 0;
    if (g_status)
        for (int i = 0; i < RPC_MAX_PEERS; i++){
            const rpc_peer_t* p = &g_status->peers[i];
            if (!p->used) continue;
            sent += p->bytes_sent; recv += p->bytes_recv;
        }
    /* the parallel download's bytes, both directions. Its receive side was
     * dl_bytes_total (2026-09-08: this read 3 KB against a 50 GB archive),
     * which is one dl_catchup call's process rchar -- file reads included,
     * restarting at every call -- and its SEND side was not counted at all
     * (run 27: ~73 GB of blocks requested, ~0 bytes sent). Both are now the
     * wire bytes the downloader's own p2p hooks counted (2026-09-19). */
    if (g_status){ sent += g_status->dl_wire_sent; recv += g_status->dl_wire_recv; }
    rj_val* o = rj_obj();
    /* Core counts bytes for the process lifetime including closed peers; we
     * sum the LIVE peer table plus everything the download received this
     * run. Documented divergence for the legs, not an approximation dressed
     * as a total. */
    rj_obj_set(o, "totalbytesrecv", rj_numf("%lld", recv));
    rj_obj_set(o, "totalbytessent", rj_numf("%lld", sent));
    { struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
      rj_obj_set(o, "timemillis",
                 rj_numf("%lld", (long long)ts.tv_sec*1000 + ts.tv_nsec/1000000)); }
    rj_val* up = rj_obj();
    rj_obj_set(up, "timeframe", rj_numf("%d", 86400));
    rj_obj_set(up, "target", rj_numf("%d", 0));
    rj_obj_set(up, "target_reached", rj_bool(0));
    rj_obj_set(up, "serve_historical_blocks", rj_bool(1));
    rj_obj_set(up, "bytes_left_in_cycle", rj_numf("%d", 0));
    rj_obj_set(up, "time_left_in_cycle", rj_numf("%d", 0));
    rj_obj_set(o, "uploadtarget", up);
    *res = o;
    return 1;
}

/* getnodeaddresses ( count "network" ) -- straight out of the persistent
 * address book. Core's default count is 1 (meaning 1% of known addresses,
 * capped at 2500); 0 means "all". */
static int cmd_getnodeaddresses(const rj_val* params, rj_val** res, long* ec, const char** em){
    long want = 1;
    const char* net = NULL;
    if (params && params->typ == RJ_ARR){
        if (params->nitems >= 1 && params->items[0]->typ == RJ_NUM)
            want = atol(params->items[0]->str);
        if (params->nitems >= 2 && params->items[1]->typ == RJ_STR)
            net = params->items[1]->str;
    }
    rj_val* arr = rj_arr();
    int want_net = -1;
    if (net){
        want_net = bmc_net_from_name(net);
        /* Core raises on a name it does not know rather than answering an
         * empty list, which would read as "we have none of those" */
        if (want_net < 0){ rj_free(arr); *ec = -8; *em = "Network not recognized: Cannot decode network"; return 0; }
    }
    if (want < 0){ rj_free(arr); *ec = -8; *em = "Address count out of range"; return 0; }
    ab_late_open();
    if (g_ab && g_ab_count && g_ab_get){
        long n = g_ab_count(g_ab);
        long cap = (want <= 0) ? n : want;
        if (cap > 2500) cap = 2500;
        for (long i = 0; i < n && (long)arr->nitems < cap; i++){
            ab2_rec_t r;
            if (g_ab_get(g_ab, i, &r) != 1) continue;
            if (want_net >= 0 && r.a.net != want_net) continue;
            rj_val* e = rj_obj();
            rj_obj_set(e, "time", rj_numf("%u", r.last_seen));
            rj_obj_set(e, "services", rj_numf("%llu", r.services));
            { char a[96]; bmc_addr_to_string(a, sizeof a, &r.a); rj_obj_set(e, "address", rj_str(a)); }
            rj_obj_set(e, "port", rj_numf("%u", r.a.port));
            rj_obj_set(e, "network", rj_str(bmc_net_name(r.a.net)));
            rj_arr_push(arr, e);
        }
    }
    *res = arr;
    return 1;
}
/* getorphantxs ( verbosity ) -- what is sitting in the orphan pool.
 *
 * The pool lives in the download worker; the parent reads the snapshot that
 * worker publishes into shared memory (see node_status_t.orphans). That
 * snapshot deliberately carries no transaction bytes, so:
 *   verbosity 0 -> array of txids            (Core-compatible)
 *   verbosity 1 -> objects with details      (a subset of Core's fields)
 *   verbosity 2 -> Core adds "hex"; REFUSED here rather than silently
 *                  returning verbosity-1 output, because a caller asking for
 *                  hex and getting none without being told is worse than an
 *                  error that says why.
 *
 * Fields Core has that this does not: wtxid, vsize, weight, expiration, and
 * `from` (the peers that sent it). `parents` -- how many inputs we are still
 * missing -- is ours, and is the thing you actually want when asking why a
 * transaction is stuck. */
static int cmd_getorphantxs(const rj_val* params, rj_val** res, long* ec, const char** em){
    long verbosity = 0;
    if (params && params->typ == RJ_ARR && params->nitems >= 1 && params->items[0]->typ == RJ_NUM)
        verbosity = atol(params->items[0]->str);
    if (verbosity < 0 || verbosity > 2){
        *ec = -8; *em = "verbosity must be 0, 1 or 2"; return 0; }
    if (verbosity == 2){
        *ec = -8;
        *em = "verbosity 2 (transaction hex) is not available: the orphan pool lives in "
              "the download worker and only a compact snapshot is shared with the RPC "
              "server. Use verbosity 1.";
        return 0;
    }
    rj_val* arr = rj_arr();
    if (g_status){
        int n = g_status->n_orphans;
        if (n > RPC_MAX_ORPHANS) n = RPC_MAX_ORPHANS;
        long long now_ms; { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);   /* the worker stamps t_ms on this clock */
                            now_ms = (long long)ts.tv_sec*1000 + ts.tv_nsec/1000000; }
        for (int i = 0; i < n; i++){
            char hx[65];
            for (int b = 0; b < 32; b++)
                snprintf(hx + b*2, 3, "%02x", g_status->orphans[i].txid[31-b]);  /* display order */
            if (verbosity == 0){ rj_arr_push(arr, rj_str(hx)); continue; }
            rj_val* o = rj_obj();
            rj_obj_set(o, "txid",    rj_str(hx));
            rj_obj_set(o, "bytes",   rj_numf("%u", g_status->orphans[i].len));
            rj_obj_set(o, "parents", rj_numf("%u", g_status->orphans[i].nparent));
            { long long age = now_ms - g_status->orphans[i].t_ms;
              rj_obj_set(o, "age_ms", rj_numf("%lld", age < 0 ? 0 : age)); }
            rj_arr_push(arr, o);
        }
    }
    *res = arr;
    return 1;
}

/* getrawaddrman -- dump the address book itself.
 *
 * Core keys each entry by "<bucket>/<position>" in its new/tried tables. This
 * node's book is ONE FLAT TABLE (see getaddrmaninfo, which reports the same
 * divergence): there are no buckets to report, so entries are keyed
 * "0/<index>" under `tried`, and `new` is an empty object. Inventing bucket
 * numbers to match Core's shape would be worse than saying so.
 *
 * `source` and `source_network` are OMITTED rather than faked: Core records
 * which peer relayed each address to it and this book does not store that, so
 * there is no honest value to put there.
 *
 * `mapped_as` appears only when -asmap is loaded, exactly as in Core -- and
 * it is the same lookup the bucketing uses, so this doubles as a way to see
 * what the AS grouping is actually doing. */
static int cmd_getrawaddrman(rj_val** res){
    ab_late_open();
    long n = (g_ab && g_ab_count) ? g_ab_count(g_ab) : 0;
    rj_val* tried = rj_obj();
    if (g_ab && g_ab_get) for (long i = 0; i < n; i++){
        ab2_rec_t r;
        if (g_ab_get(g_ab, i, &r) != 1) continue;
        rj_val* e = rj_obj();
        char addr[96]; bmc_addr_to_string(addr, sizeof addr, &r.a);
        rj_obj_set(e, "address", rj_str(addr));
        rj_obj_set(e, "port",    rj_numf("%u", (unsigned)r.a.port));
        rj_obj_set(e, "network", rj_str(bmc_net_name(r.a.net)));
        rj_obj_set(e, "services", rj_numf("%llu", (unsigned long long)r.services));
        rj_obj_set(e, "time",     rj_numf("%u", (unsigned)r.last_seen));
        if (asmap_active()){
            unsigned as = asmap_lookup_net(r.a.net, r.a.addr, r.a.len);
            if (as) rj_obj_set(e, "mapped_as", rj_numf("%u", as));
        }
        char key[32]; snprintf(key, sizeof key, "0/%ld", i);
        rj_obj_set(tried, key, e);
    }
    rj_val* o = rj_obj();
    rj_obj_set(o, "new", rj_obj());          /* no new/tried split in this book */
    rj_obj_set(o, "tried", tried);
    *res = o;
    return 1;
}

/* getaddrmaninfo -- Core reports new/tried/total per network. This node's
 * address book has no new/tried distinction (one flat table), so every
 * record counts as `tried` (they are addresses we have recorded, and the
 * book is fed by successful contact) and `new` is 0. Stated here and in the
 * parity docs rather than split arbitrarily. */
static int cmd_getaddrmaninfo(rj_val** res){
    ab_late_open();
    long n = (g_ab && g_ab_count) ? g_ab_count(g_ab) : 0;
    long per[7] = {0};
    if (g_ab && g_ab_get) for (long i = 0; i < n; i++){ ab2_rec_t r; if (g_ab_get(g_ab, i, &r) == 1 && r.a.net < 7) per[r.a.net]++; }
    rj_val* o = rj_obj();
    static const char* nets[] = { "ipv4", "ipv6", "onion", "i2p", "cjdns" };
    static const int   netid[] = { BMC_NET_IPV4, BMC_NET_IPV6, BMC_NET_TORV3, BMC_NET_I2P, BMC_NET_CJDNS };
    for (int i = 0; i < 5; i++) {
        rj_val* e = rj_obj();
        long v = per[netid[i]];
        rj_obj_set(e, "new", rj_numf("%d", 0));
        rj_obj_set(e, "tried", rj_numf("%ld", v));
        rj_obj_set(e, "total", rj_numf("%ld", v));
        rj_obj_set(o, nets[i], e);
    }
    { rj_val* e = rj_obj();
      rj_obj_set(e, "new", rj_numf("%d", 0));
      rj_obj_set(e, "tried", rj_numf("%ld", n));
      rj_obj_set(e, "total", rj_numf("%ld", n));
      rj_obj_set(o, "all_networks", e); }
    *res = o;
    return 1;
}

/* getaddednodeinfo ( "node" ) -- this node DOES have an added-node list:
 * `addnode=` in bitcoin.conf, parsed into g_cfg.addnode[] and honoured by
 * the dialer (such peers are preferred and never evicted). Injected here
 * rather than reached directly so rpc_node.c stays free of node_config. */
static const char (*g_addnode)[64];
static int g_n_addnode;

void rpc_node_set_addednodes(const char (*list)[64], int n){
    g_addnode = list; g_n_addnode = n;
}

/* getzmqnotifications -- the four configured publish endpoints, injected the
 * same way as the added-node list so this file stays free of node_config.
 * Core's answer is [{type:"pubhashtx", address, hwm}, ...], one entry per
 * CONFIGURED topic, in Core's own fixed order.
 *
 * hwm is each topic's CONFIGURED -zmqpub<topic>hwm, as Core prints it
 * (zmqrpc.cpp: n->GetOutboundMessageHighWaterMark(), the notifier's own
 * value). Since 2026-09-19 it is a real limit here, in Core's unit: the
 * publisher queues at most that many MESSAGES per subscriber and drops new
 * ones past it (zmq_pub.c). It used to be reported as 0 because there was no
 * queue. Default 1000, Core's DEFAULT_ZMQ_SNDHWM, when nothing is injected. */
static const char* g_zmq_ep[4];   /* hashblock, hashtx, rawblock, rawtx */
static const int*  g_zmq_hwm;     /* same order; BORROWED, like the endpoints */

void rpc_node_set_zmq(const char* hashblock, const char* hashtx,
                      const char* rawblock, const char* rawtx){
    g_zmq_ep[0] = hashblock; g_zmq_ep[1] = hashtx;
    g_zmq_ep[2] = rawblock;  g_zmq_ep[3] = rawtx;
}
void rpc_node_set_zmq_hwm(const int* hwm4){ g_zmq_hwm = hwm4; }

static const char* g_zmq_seq_ep;   /* -zmqpubsequence; hwm is g_zmq_hwm[4] */
void rpc_node_set_zmq_sequence(const char* sequence){ g_zmq_seq_ep = sequence; }
static int cmd_getzmqnotifications(rj_val** res){
    /* Core lists its notifiers in its factory map's order, which is sorted
     * by name: pubhashblock, pubhashtx, pubrawblock, pubrawtx, pubsequence. */
    static const char* const NAMES[5] =
        { "pubhashblock", "pubhashtx", "pubrawblock", "pubrawtx", "pubsequence" };
    rj_val* arr = rj_arr();
    for (int i = 0; i < 5; i++){
        const char* ep = i < 4 ? g_zmq_ep[i] : g_zmq_seq_ep;
        if (!ep || !ep[0]) continue;
        rj_val* o = rj_obj();
        rj_obj_set(o, "type",    rj_str(NAMES[i]));
        rj_obj_set(o, "address", rj_str(ep));
        char hb[16];
        snprintf(hb, sizeof hb, "%d", g_zmq_hwm ? g_zmq_hwm[i] : 1000);
        rj_obj_set(o, "hwm",     rj_num(hb));
        rj_arr_push(arr, o);
    }
    *res = arr;
    return 1;
}

/* An added node counts as connected when a live peer slot's "ip:port" starts
 * with the configured host. addnode= entries may carry a port or not, so the
 * comparison stops at the configured string's end and then requires a ':' or
 * end-of-string -- otherwise "10.0.0.1" would match "10.0.0.19:8333". */
static int addednode_conn_dir(const char* want, const char** dir){
    if (!g_status) return 0;
    size_t wl = strlen(want);
    for (int i = 0; i < RPC_MAX_PEERS; i++){
        const rpc_peer_t* p = &g_status->peers[i];
        if (!p->used) continue;
        if (strncmp(p->addr, want, wl)) continue;
        if (p->addr[wl] && p->addr[wl] != ':') continue;
        *dir = p->inbound ? "inbound" : "outbound";
        return 1;
    }
    return 0;
}

static int cmd_getaddednodeinfo(const rj_val* params, rj_val** res){
    const char* only = NULL;
    if (params && params->typ == RJ_ARR && params->nitems >= 1 &&
        params->items[0]->typ == RJ_STR) only = params->items[0]->str;
    rj_val* arr = rj_arr();
    int matched = 0;
    for (int i = 0; i < g_n_addnode; i++){
        const char* n = g_addnode[i];
        if (only && strcmp(only, n)) continue;
        matched = 1;
        const char* dir = NULL;
        int up = addednode_conn_dir(n, &dir);
        rj_val* e = rj_obj();
        rj_obj_set(e, "addednode", rj_str(n));
        rj_obj_set(e, "connected", rj_bool(up));
        rj_val* addrs = rj_arr();
        if (up){
            rj_val* a = rj_obj();
            rj_obj_set(a, "address", rj_str(n));
            rj_obj_set(a, "connected", rj_str(dir));
            rj_arr_push(addrs, a);
        }
        rj_obj_set(e, "addresses", addrs);
        rj_arr_push(arr, e);
    }
    if (only && !matched){
        rj_free(arr);
        return -24000;   /* caller maps: Core's RPC_CLIENT_NODE_NOT_ADDED */
    }
    *res = arr;
    return 1;
}

/* listbanned: reads the shared ban table (g_status->bans[], expiry-checked)
 * that setban populates over the ctl_* channel.
 *
 * RPC-19: this comment used to say "this node keeps no ban list ... nothing
 * can ever populate it". Both halves were false by the time it was read --
 * setban has crossed to the worker since 2026-08-26 and cmd_listbanned below
 * has always walked the table. An empty array now means nothing is banned,
 * which is exactly Core's meaning. */

/* ping -- Core queues a ping to every peer and returns null immediately;
 * the result shows up in getpeerinfo's pingtime. This node's peer legs are
 * driven by the download worker, which sends its own keepalives.
 *
 * RPC-19: "there is no RPC-triggered ping path" is stale -- cmd_ping (:964)
 * sends RPC_CTL_PING across the ctl_* channel and daemon/main.c:5155 handles
 * it. The comment survived the wiring. */
static int cmd_net_unsupported(const char* msg, long* ec, const char** em){
    *ec = -1; *em = msg; return 0;
}
