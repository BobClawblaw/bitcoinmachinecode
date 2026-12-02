/* asm/daemon/main_banlist.h -- extracted from daemon/main.c (v0.3.0 modularization)
 * Runtime peer control, Misbehaving scoring, relay policy, and banlist persistence. */
/* ---- runtime peer control (RPC ctl_* channel) ---------------------------
 * The worker owns the legs, so it owns these. The parent asks; this decides.
 * The runtime addnode list is SEPARATE from g_cfg.addnode (the operator's
 * bitcoin.conf list): `addnode ... remove` must be able to drop a runtime
 * addition without editing the config, and getaddednodeinfo reports the
 * config list, so conflating them would make `remove` appear to fail. */
#define CTL_MAX_ADDNODE 32
#include "ctl_dial.h"   /* 2026-09-09: the runtime list is a DIAL QUEUE now -- it had been stored and never dialed */
static int ctl_dial_is_leg(const char* host){ for(int k = 0; k < mux_n_out; k++) if(mux_out_fd[k] >= 0 && !strcmp(mux_out_host[k], host)) return 1; return 0; }

/* Is `ip` covered by a ban entry? Entries are either a bare address or
 * a.b.c.d/LEN; matching is on the textual prefix for a bare address and on
 * the leading octets for a /8, /16 or /24, which is what an operator
 * realistically bans. A subnet form this cannot express is REFUSED at
 * setban rather than silently stored and never enforced -- a ban that does
 * not ban is worse than an error. */
/* Was a dotted-decimal STRING comparison, which rejected every prefix that
 * was not a whole number of octets (/28, /12, /20 matched nothing) and did
 * not handle IPv6 at all -- so `setban 2001:db8::/32` was accepted, stored,
 * listed by listbanned, and never matched a peer. A ban that silently does
 * nothing is worse than a refused one: the operator believes the peer is
 * gone. daemon/subnet.c is the one implementation now, shared with the
 * -whitelist matcher that needed the same rule. */
static int ctl_ban_covers(const char* entry, const char* ip){
    return subnet_covers_str(entry, ip);
}

/* 1 if this address is currently banned. Called before every dial. */
/* -alertnotify delivery. Named and non-static so reorg can be handed it
 * without reorg.c learning about the config. */
void bmc_alert_deliver(const char* msg){
    fprintf(stderr,"[alert] %s\n", msg ? msg : "?");
    if (g_cfg.alertnotify[0]) notify_run(g_cfg.alertnotify, msg, "alertnotify");
}

/* Test seam: runs between the load of an expired `until` and its expiry
 * store (tests/test_ban_expiry_race). Nothing in the daemon defines it. */
#ifndef BAN_EXPIRY_OBSERVED
#define BAN_EXPIRY_OBSERVED(i) ((void)0)
#endif
int ctl_is_banned(const char* ip){
    if(!g_node_status) return 0;
    long long now = (long long)time(NULL);
    for(int i = 0; i < RPC_MAX_BANS; i++){
        /* `until` is published last, after a full barrier (ctl_ban_add, the
         * worker's setban); an acquire load keeps the subnet read below behind
         * it (a no-op on x86, needed on ARM -- bmc_osx 0e916bca). */
        long long until = __atomic_load_n(&g_node_status->bans[i].until, __ATOMIC_ACQUIRE);
        if(!until) continue;
        if(until <= now){
            BAN_EXPIRY_OBSERVED(i);
            /* Lazily expire by CAS from the value observed. The table is
             * shared by every process: between the load and this store another
             * checker can expire the slot and a setban claim it (a free slot is
             * until==0) and publish a new ban there. A plain `until = 0` wiped
             * that ban; the CAS leaves any value but the one we saw. */
            __sync_bool_compare_and_swap(&g_node_status->bans[i].until, until, 0);
            continue;
        }
        if(ctl_ban_covers((const char*)g_node_status->bans[i].subnet, ip)) return 1;
    }
    return 0;
}

/* ---- automatic banning (Core's Misbehaving()) -----------------------------
 * setban/listbanned/clearbanned already existed, but NOTHING drove them: a
 * peer could send malformed message after malformed message and the node
 * would keep talking to it. Core scores misbehaviour and bans at 100 points.
 *
 * The ban list lives in shared status memory and is read by every process
 * (ctl_is_banned), so an automatic ban is written the same way a manual one
 * is. Scores, by contrast, are per-process and deliberately NOT shared: a
 * score is a local heuristic about one connection, and losing it on a fork
 * is harmless, while sharing it would need locking on a hot path. */
#define MISBEHAVIOR_BAN_THRESHOLD 100
#define MISBEHAVIOR_SLOTS 64
_Static_assert(MISBEHAVIOR_SLOTS == RPC_MISBEHAVIOR_SLOTS,
              "the local and shared misbehaviour tables must be the same size");
/* Fallback table, used only when the shared region is unavailable (test
 * binaries that link main.c without mmapping a node_status_t, and the
 * degraded path if the mmap failed at boot). The real one lives in shared
 * memory -- see node_status_t.misbehavior. */
static struct { char ip[64]; int score; } g_misbehavior[MISBEHAVIOR_SLOTS];

/* Cross-process spinlock around the shared table. Held for a handful of
 * string compares, never across I/O, so spinning is cheaper than any
 * alternative and cannot deadlock a child against itself. */
/* The misbehaviour table's cross-process lock.
 *
 * It used to be an UNBOUNDED spin on a 0/1 flag with no record of who held it:
 *
 *     while (__sync_lock_test_and_set(&st->mis_lock, 1)) nanosleep(1ms);
 *
 * This daemon forks a serve child per inbound connection, and every one of
 * them scores misbehaviour into this shared table. If any holder DIES while
 * holding it -- the OOM killer, a crash, an operator's kill -9 -- the flag
 * stays 1 forever and every surviving process wedges permanently the next time
 * it scores a peer. There is no recovery short of a restart, and nothing says
 * what happened.
 *
 * That is not hypothetical: it happened on 2026-08-31, when a stale co-resident
 * daemon was SIGKILLed and the survivor stopped applying blocks on the spot,
 * silently, while still answering RPC.
 *
 * So the lock now HOLDS THE OWNER'S PID instead of 1 (0 = free), and a waiter
 * that has spun for ~2s checks whether that pid still exists. If it does not,
 * it reclaims the lock and says so. Stealing is safe here in a way it would
 * not be for a general lock: the protected data is a fixed 64-slot array of
 * {score, ip} with no pointers and no allocation, so the worst case of a
 * reclaim mid-update is one garbled misbehaviour score -- a heuristic that is
 * already approximate -- rather than a corrupted structure.
 *
 * It also serialises the ban table's writers (ban_table_add, setban remove,
 * clearbanned; 2026-09-26). A reclaim mid-claim leaves at worst a slot whose
 * subnet was written and whose `until` -- published last -- was not: still
 * free, never a half ban.
 *
 * The pid fits: mis_lock is an int and this is Linux, where pid_max is well
 * under INT_MAX. */
static void mis_lock_acquire(node_status_t* st){
    const int me = (int)getpid();
    for (int spins = 0; ; spins++) {
        if (st->mis_lock == 0 &&
            __sync_bool_compare_and_swap(&st->mis_lock, 0, me)) return;
        struct timespec ts = { 0, 1000 * 1000 };   /* 1 ms */
        nanosleep(&ts, NULL);
        if (spins >= 2000) {                        /* ~2s of contention */
            int owner = st->mis_lock;
            if (owner != 0 && owner != me &&
                kill((pid_t)owner, 0) != 0 && errno == ESRCH) {
                if (__sync_bool_compare_and_swap(&st->mis_lock, owner, me)) {
                    fprintf(stderr, "[ban] misbehaviour lock was held by dead "
                                    "pid %d -- reclaimed\n", owner);
                    return;
                }
            }
            spins = 0;                              /* live holder: keep waiting */
        }
    }
}
static void mis_lock_release(node_status_t* st){ __sync_lock_release(&st->mis_lock); }

/* ---- protocol-violation reporting from the asm serve loop ----------------
 * (audit 2026-08-29 finding 7)
 *
 * peer_misbehaving() has existed for a while with a 100-point threshold, /32
 * auto-ban and lowest-score eviction -- and, until now, ZERO call sites. The
 * comment "a peer could send malformed message after malformed message and
 * the node would keep talking to it" was literally true.
 *
 * bitcoin_serve.asm calls back here when p2p_read reports -3, an announced
 * message length above P2P_MAX_MSG. No conforming implementation produces
 * that -- Core treats an oversized header as fatal for the connection -- so
 * it is scored at the full threshold and the peer is banned rather than
 * merely dropped.
 *
 * HONEST LIMITATION: g_misbehavior is a process-local array and the serve
 * loop runs in a forked child, so scores do NOT accumulate across
 * connections. What makes this bite anyway is that crossing the threshold
 * calls ctl_ban_add(), which writes the SHARED, file-backed ban list that
 * both the dial path and the inbound accept path consult. So a single
 * violation bans the peer for real; repeat offences across reconnects are not
 * tracked, and that remains a gap worth closing separately. */
static char g_cur_peer_ip[64];
extern void (*g_serve_violation_hook)(const char*);
#include "relay_policy.h"
#include "private_broadcast.h"
#include "../bmc_thread.h"   /* 2026-09-01: the mempool-reload and i2p-accept threads ran on glibc-default stacks; with ~12 MB of static TLS that is a few KB of real stack, and the one-write logging buffer (8 KB) overflowed it the moment a reused datadir had a mempool.dat to reload (fault addr == rsp in log_vfprintf_at, reproduced by validation/relay_policy_core_diff.sh run B twice) */
extern unsigned g_conn_perms;                     /* whitebind permissions of this child (defined below) */
/* ---- relay policy per inbound connection (2026-09-01; daemon/relay_policy.c)
 * The serve child sets these once the peer's version is in hand (the asm
 * handshake calls g_accept_version_hook between capturing the peer's
 * version and building ours), and the serve loop's C gates read them. */
extern void (*g_accept_version_hook)(void);      /* bitcoind.asm node_accept_handshake */
extern unsigned char node_relay_flag;            /* bitcoind.asm: fRelay byte of OUR version */
extern unsigned node_start_height;               /* bitcoind.asm: start_height of OUR version (2026-09-09: was 0) */
extern unsigned short node_listen_port_be;       /* bitcoind.asm: the port in OUR version's address fields, big-endian (was 8333) */
static void version_tell_the_truth(void){ node_start_height = (unsigned)(*(int*)(store_buf+24) > 0 ? *(int*)(store_buf+24) : 0); node_listen_port_be = htons((unsigned short)g_cfg.port); }
/* the feeler and seednode gathering (net_policy.c, addr_ingest.c) send this
 * same version since 2026-11-06, not hand-built /Satoshi:/ ones */
extern long node_make_version(unsigned char* out);                     /* bitcoind.asm */
static long secondary_version(unsigned char* out){ version_tell_the_truth(); return node_make_version(out); }
extern unsigned char g_serve_send_feefilter;     /* bitcoin_serve.asm: send `feefilter` at connect */
static unsigned g_conn_perms_all;                /* whitelist | whitebind, this connection */
static int      g_peer_relays_txs = 1;           /* the peer's version fRelay */
static int      g_inbound_slot = -1;             /* our entry in the shared peer table */
/* inbound peers that negotiated tx relay in both directions (the share Core
 * counts: m_relays_txs on inbound peers), read from the shared table */
static long inbound_relaying_now(void){
    if(!g_node_status) return 0;
    long n = 0;
    for(int i = MUX_MAX_OUT; i < RPC_MAX_PEERS; i++){
        const rpc_peer_t* q = &g_node_status->peers[i];
        if(!q->used || !q->inbound || !q->relaytxes) continue;
        if(q->pid > 0 && kill((pid_t)q->pid, 0) != 0 && errno == ESRCH) continue;
        n++;
    }
    return n;
}
static void serve_on_peer_version(void){
    unsigned perms = netperm_for(g_cur_peer_ip) | g_conn_perms;
    g_conn_perms_all = perms;
    int fr = rp_version_frelay(g_peer_version_payload, g_peer_version_len);
    g_peer_relays_txs = fr != 0;
    int exhausted = rp_inbound_share_exhausted(inbound_relaying_now(), CFG_INBOUND_LIMIT(), g_cfg.inboundrelaypercent);
    node_relay_flag = (unsigned char)rp_our_frelay(perms, RP_CONN_INBOUND, exhausted);
    g_serve_send_feefilter = (unsigned char)rp_send_feefilter(perms);
}
/* this connection's permissions (whitelist | whitebind), for the serve
 * side's C gates outside this file (serve_invbounds.c's getheaders rule) */
unsigned serve_conn_perms(void){ return g_conn_perms_all; }
/* the serve loop's gates (bitcoin_serve.asm calls these): 0 go on, 1 drop
 * the message quietly, -1 protocol violation (the loop disconnects) */
int serve_tx_gate(void){
    if(rp_reject_incoming_txs(g_conn_perms_all, RP_CONN_INBOUND)) return -1;   /* Core: "transaction sent in violation of protocol" */
    if(!node_relay_flag) return 1;                                              /* we asked for no relay (inbound share): not relaying */
    return 0;
}
int serve_inv_gate(const unsigned char* pl, long plen){
    extern int serve_inv_bounds(const unsigned char*, long, unsigned long long*, long*);
    unsigned long long n = 0; long off = 0;
    if(serve_inv_bounds(pl, plen, &n, &off) != 1) return 0;
    for(unsigned long long i = 0; i < n; i++){
        const unsigned char* e = pl + off + i*36;
        unsigned t = (unsigned)e[0] | ((unsigned)e[1]<<8) | ((unsigned)e[2]<<16) | ((unsigned)e[3]<<24);
        if(t == 1 || t == 5 || t == 0x40000001u){                                /* MSG_TX / MSG_WTX / MSG_WITNESS_TX */
            if(rp_reject_incoming_txs(g_conn_perms_all, RP_CONN_INBOUND)) return -1;
            return 0;
        }
    }
    return 0;
}
/* `mempool` (BIP35): Core answers only with NODE_BLOOM (never advertised
 * here) or the `mempool` permission, and disconnects anyone else unless
 * noban. The reply is one inv(MSG_TX) per pool entry, MAX_INV_SZ per message. */
int serve_mempool_msg(int fd, void* mp){
    if(!(g_conn_perms_all & NP_MEMPOOL)) return (g_conn_perms_all & NP_NOBAN) ? 1 : -1;
    if(!mp) return 1;
    unsigned char* m = (unsigned char*)mp;
    unsigned long long mask; memcpy(&mask, m+8, 8);
    static unsigned char inv[3 + 50000*36]; unsigned n = 0; long sent = 0;
    for(unsigned long long i = 0; i <= mask; i++){
        unsigned char* sl = MPOOL_SLOT_AT(m, i);
        unsigned long long len; memcpy(&len, sl, 8);
        if(len == MPOOL_SLOT_EMPTY) continue;
        unsigned char* e = inv + 3 + n*36; e[0]=1; e[1]=0; e[2]=0; e[3]=0; memcpy(e+4, sl+MPOOL_SLOT_TXID, 32); n++;
        if(n == 50000){ inv[0]=0xfd; inv[1]=(unsigned char)n; inv[2]=(unsigned char)(n>>8); p2p_write(fd, "inv", 3, inv, 3 + n*36); sent += n; n = 0; }
    }
    if(n){ if(n < 0xfd){ inv[2]=(unsigned char)n; p2p_write(fd, "inv", 3, inv+2, 1 + n*36); }
           else { inv[0]=0xfd; inv[1]=(unsigned char)n; inv[2]=(unsigned char)(n>>8); p2p_write(fd, "inv", 3, inv, 3 + n*36); } sent += n; }
    fprintf(stderr,"[serve] mempool request from %s (mempool permission): %ld inv entries\n", g_cur_peer_ip, sent);
    return 1;
}
/* a relay-policy violation: Core disconnects without scoring (fDisconnect) */
void serve_policy_disconnect_log(const char* reason){
    fprintf(stderr,"[serve] %s: %s -- disconnecting\n", g_cur_peer_ip[0] ? g_cur_peer_ip : "peer", reason ? reason : "protocol violation");
}
/* claim a shared peer-table slot for this inbound child (64..127; a dead
 * child's slot is reused) and publish what getpeerinfo shows */
static void rpc_fill_peer_slot(int slot, const char* host);
static void rpc_fill_peer_slot_ex(int slot, const char* host, int already_claimed);
static unsigned netgroup_of_hostport(const char* hostport);   /* CC-3: defined with txr_source_group_fd below */
static int inbound_slot_claim(const char* peerdesc){
    if(!g_node_status) return -1;
    for(int i = RPC_MAX_PEERS - 1; i >= MUX_MAX_OUT; i--){
        rpc_peer_t* q = &g_node_status->peers[i];
        if(q->used && q->inbound && q->pid > 0 && kill((pid_t)q->pid, 0) != 0 && errno == ESRCH)
            __sync_bool_compare_and_swap(&q->used, 1, 0);
        if(q->used) continue;
        if(!__sync_bool_compare_and_swap(&q->used, 0, 1)) continue;
        /* RPC-13 (audit 2026-09-03): the slot is ALREADY CLAIMED -- the CAS
         * above took it 0 -> 1. rpc_fill_peer_slot's memset zeroes the whole
         * record including `used`, which handed the slot back to any sibling
         * child scanning for a free one; the loser's later `used = 0` would
         * then free the winner's entry and getpeerinfo would under-report.
         * The _ex form preserves the claim across the memset. */
        rpc_fill_peer_slot_ex(i, peerdesc, 1);
        q->inbound = 1; q->pid = (int)getpid(); q->perms = g_conn_perms_all;
        q->relaytxes = node_relay_flag && g_peer_relays_txs;
        q->net_group = netgroup_of_hostport(peerdesc);          /* CC-3 */
        q->last_tx_time = 0; q->last_block_time = 0; q->min_ping_us = 0; q->evict_requested = 0;
        return i;
    }
    return -1;
}
/* Declared, because it is DEFINED below this call. Without it C assumes
 * `int peer_misbehaving()` with unspecified arguments -- which happens to work
 * for these types under the SysV ABI, which is exactly why the warning had
 * been ignored. It is a warning about a real missing prototype. */
int peer_misbehaving(const char* ip, int points, const char* reason);
static void serve_violation_report(const char* reason){
    if(!g_cur_peer_ip[0]) return;
    peer_misbehaving(g_cur_peer_ip, 100, reason ? reason : "protocol violation");
}
/* audit 2026-09-02 N3: the download worker's legs report by fd (tx_relay.c
 * declares this weak; the daemon supplies it). Map the fd to its leg's
 * "host:port", strip the port, and score it like a serve-side violation. */
static void ctl_ip_only(const char* hostport, char* out, size_t cap);   /* defined below */
extern unsigned net_netgroup_v4(unsigned ip);                          /* daemon/net_policy.c */

/* NET-10: which source netgroup is the peer on this fd? Same fd -> leg
 * "host:port" map the violation hook below uses. IPv4 gets Core's /16
 * grouping (net_netgroup_v4); anything else -- onion, i2p, cjdns, or a host
 * we cannot parse -- gets a hash of the host string with the top bit set, so
 * it is stable per source and cannot collide with a /16 value. 0 means
 * "unknown", which ab2_add_from never caps. */
/* CC-3: the Core /16 grouping of a "host:port" string (NET-10's rule for
 * onion/i2p/cjdns: a stable hash with the top bit set, which cannot collide
 * with a /16). 0 = unknown. Same logic as txr_source_group_fd below. */
static unsigned netgroup_of_hostport(const char* hostport){
    char ip[128]; ctl_ip_only(hostport, ip, sizeof ip);
    if(!ip[0]) return 0;
    struct in_addr a4;
    if(inet_pton(AF_INET, ip, &a4) == 1){
        if(asmap_active()){
            unsigned asn = asmap_lookup_net(1 /* BMC_NET_IPV4 */, (const unsigned char*)&a4, 4);
            if(asn) return (asn & 0x3FFFFFFFu) | 0x40000000u;
        }
        unsigned g = net_netgroup_v4((unsigned)a4.s_addr);
        return g ? g : 1u;
    }
    struct in6_addr a6;
    if(inet_pton(AF_INET6, ip, &a6) == 1){
        if(asmap_active()){
            unsigned asn = asmap_lookup_net(2 /* BMC_NET_IPV6 */, (const unsigned char*)&a6, 16);
            if(asn) return (asn & 0x3FFFFFFFu) | 0x40000000u;
        }
        /* Core GetGroup() for IPv6 without ASMap: bucket by /32 prefix (first 4 bytes). */
        unsigned pfx = 0;
        memcpy(&pfx, &a6, 4);
        unsigned h = 2166136261u;
        for(int b = 0; b < 4; b++){ h ^= (unsigned char)(pfx >> (b * 8)); h *= 16777619u; }
        return (h & 0x1FFFFFFFu) | 0x20000000u;
    }
    unsigned h = 2166136261u;
    for(const char* p = ip; *p; p++){ h ^= (unsigned char)*p; h *= 16777619u; }
    return h | 0x80000000u;
}
unsigned txr_source_group_fd(int fd){
    for(int k = 0; k < mux_n_out; k++){
        if(mux_out_fd[k] != fd) continue;
        return netgroup_of_hostport(mux_out_host[k]);
    }
    return 0;
}

/* "host:port" / "[v6]:port" -> the bare address the misbehaviour table keys on */
static void host_strip_port(char* host){
    if(host[0] == '['){ char* e = strchr(host, ']'); if(e) *e = 0; memmove(host, host + 1, strlen(host)); }
    else { char* c = strrchr(host, ':'); if(c && c == strchr(host, ':')) *c = 0; }   /* exactly one ':' = host:port; a bare IPv6 has several and no port */
}
void txr_report_violation_fd(int fd, const char* reason){
    for(int k = 0; k < mux_n_out; k++){
        if(mux_out_fd[k] != fd) continue;
        char host[128]; snprintf(host, sizeof host, "%s", mux_out_host[k]);
        host_strip_port(host);
        if(!host[0]) return;
        peer_misbehaving(host, 100, reason ? reason : "protocol violation");
        return;
    }
}

/* ---- 3.3 (UTXO_INLINE_CONNECT_SCOPE, 2026-09-06): who delivered a block ----
 * A block is connected long after it was stored, by a different code path;
 * when it fails to connect the worker needs to know which peer handed it
 * over to score the consensus violation (Core: Misbehaving(100) from
 * MaybePunishNodeForBlock, then disconnect). The leg sync knows (it logs
 * "[block] stored height=N ... (via host)"), so it notes the host here, in
 * a ring keyed by height. Blocks from the parallel downloader's chunk
 * workers (separate processes, many peers per pass) and from an inbound
 * child's .do_block are NOT noted: their source is logged as unknown. */
#define BLK_SRC_RING 4096
static struct { long h; char host[64]; } g_blk_src[BLK_SRC_RING];
static void blk_src_note(long h, const char* host){
    if(h < 0 || !host) return;
    g_blk_src[h % BLK_SRC_RING].h = h;
    snprintf(g_blk_src[h % BLK_SRC_RING].host, sizeof g_blk_src[0].host, "%s", host);
}
static const char* blk_src_lookup(long h){
    if(h < 0) return NULL;
    return g_blk_src[h % BLK_SRC_RING].h == h && g_blk_src[h % BLK_SRC_RING].host[0] ? g_blk_src[h % BLK_SRC_RING].host : NULL;
}
/* The reject hook utxo_live_catchup calls for a block that FAILED VALIDATION
 * (never for a store error -- see utxo_live.c's classification): the same
 * invalidate path the operator's invalidateblock takes (chain_invalidate_block:
 * invalid.dat mark, archive truncated to h-1 through the reorg module's
 * disconnect, headers.dat rolled back to h), then the delivering peer, when
 * known, is scored 100 for a consensus violation. The worker's next rotation
 * fetches headers from its peers and takes the heavier chain that avoids the
 * mark: the chain moves on, no restart, no operator. */
static void dlc_stop_workers_for_reject(long h);   /* defined with dl_catchup below */
static long dl_reject_block(void* st, long h, const unsigned char hash[32], const char* reason){
    extern long chain_invalidate_block(void*, long, const unsigned char[32]);
    /* Step 1 (the interleaved connect, UTXO_INLINE_BUILD_PERF_SCOPE): when
     * the parallel downloader's helpers are running, they are stopped FIRST.
     * chain_invalidate_block truncates the archive to h-1 and rolls
     * headers.dat back to h; helpers still writing would re-create the
     * rejected chain above h in the truncated archive (every remaining chunk
     * of theirs comes from the header chain that includes h), and the next
     * connect pass would reject h again -- which the burst guard then refuses
     * to invalidate. Stopping them is also what lets the chain move on:
     * dl_catchup returns, the rotation's legs fetch headers and take the
     * heavier chain that avoids the mark, and the far-behind trigger runs the
     * parallel download again on THAT chain. A no-op when no helper is
     * running (the rotation's own drain, the boot-time parent). */
    dlc_stop_workers_for_reject(h);
    long r = chain_invalidate_block(st, h, hash);
    if(r != 1) return r;
    const char* src = blk_src_lookup(h);
    char why[160]; snprintf(why, sizeof why, "block %ld failed to connect: %s", h, reason && reason[0] ? reason : "consensus reject");
    if(src){
        char host[128]; snprintf(host, sizeof host, "%s", src); host_strip_port(host);
        fprintf(stderr,"[chain] rejected block %ld was delivered by %s -- scoring a consensus violation\n", h, src);
        if(host[0]) peer_misbehaving(host, 100, why);
    } else {
        fprintf(stderr,"[chain] rejected block %ld: delivering peer unknown (parallel downloader or inbound push) -- no peer scored\n", h);
    }
    return 1;
}
/* The mutated hook (2026-09-27; utxo_live_set_mutated_fn): the same helper
 * stop, then chain_drop_mutated_block -- the archive back to h-1 and NOTHING
 * marked, because the hash is the real chain's and only the bytes under it
 * are wrong (Core: BLOCK_MUTATED). The delivering peer, when known, is
 * scored as for a consensus violation: Core does (a mutated block is a
 * misbehaving peer, not a different chain), and it is what stops a peer that
 * keeps delivering one from holding the tip back. */
static long dl_drop_mutated_block(void* st, long h, const unsigned char hash[32], const char* reason){
    extern long chain_drop_mutated_block(void*, long);
    (void)hash;
    dlc_stop_workers_for_reject(h);
    long r = chain_drop_mutated_block(st, h);
    if(r != 1) return r;
    const char* src = blk_src_lookup(h);
    char why[160]; snprintf(why, sizeof why, "block %ld was delivered mutated: %s", h, reason && reason[0] ? reason : "witness mismatch");
    if(src){
        char host[128]; snprintf(host, sizeof host, "%s", src); host_strip_port(host);
        fprintf(stderr,"[chain] mutated block %ld was delivered by %s -- scoring it\n", h, src);
        if(host[0]) peer_misbehaving(host, 100, why);
    } else {
        fprintf(stderr,"[chain] mutated block %ld: delivering peer unknown -- no peer scored; the next fetch takes whichever leg answers\n", h);
    }
    return 1;
}

/* ---- the ban list survives a restart (2026-09-06) -------------------------
 * Core writes <datadir>/banlist.json whenever the list changes and at
 * shutdown, and loads it at startup (banman.cpp). This node banned only in
 * memory, so every restart forgave every ban -- a peer banned for a consensus
 * violation returned the moment the node did. The register carried it as
 * PARTIAL: "scored ... not persisted across restart".
 *
 * Called after every mutation of g_node_status->bans[]; cheap (64 entries)
 * and rare (a ban, an unban, a clear).
 *
 * Any process can call it (misbehaving() in a serve child, the worker's
 * setban), so the snapshot, the write and the rename run under an flock on
 * banlist.json.lock (2026-09-26). Without it two saves shared the one temp
 * file -- a failed rename, or a torn file renamed into place -- and an
 * OLDER snapshot could be renamed last, dropping the newer ban from disk.
 * Under the lock whoever renames last also snapshotted last. flock, not
 * mis_lock: this holds across an fsync, and the kernel drops it if the
 * holder dies. BANLIST_SNAPSHOT_TAKEN is a test seam between the snapshot
 * and the save (tests/test_banlist_persist_race). */
#ifndef BANLIST_SNAPSHOT_TAKEN
#define BANLIST_SNAPSHOT_TAKEN() ((void)0)
#endif
static void banlist_persist(void)
{
    if (!g_node_status) return;
    int lfd = banlist_lock();                   /* -1: save unlocked rather than not at all */
    static ban_entry_t snap[RPC_MAX_BANS];
    int n = 0;
    for (int i = 0; i < RPC_MAX_BANS; i++){
        if (!g_node_status->bans[i].until) continue;
        snprintf(snap[n].subnet, sizeof snap[n].subnet, "%s", (const char*)g_node_status->bans[i].subnet);
        snap[n].until   = g_node_status->bans[i].until;
        snap[n].created = g_node_status->bans[i].created;
        n++;
    }
    BANLIST_SNAPSHOT_TAKEN();
    if (banlist_save(snap, n) != 0)
        fprintf(stderr, "[ban] WARNING: could not write banlist.json -- bans will not survive a restart\n");
    banlist_unlock(lfd);
}
/* the loader's sink: same table, same rules, no RPC round trip */
int ctl_ban_add(const char* subnet, long long until);   /* defined just below */
static int banlist_restore_one(const char* subnet, long long until, long long created)
{
    if (!ctl_ban_add(subnet, until)) return 0;
    for (int i = 0; i < RPC_MAX_BANS; i++)
        if (g_node_status->bans[i].until == until &&
            !strcmp((const char*)g_node_status->bans[i].subnet, subnet)){
            if (created > 0) g_node_status->bans[i].created = created;   /* keep Core's ban_created */
            break;
        }
    return 1;
}
/* Add `subnet` to the shared ban list until `until`. 1 if newly banned. */
/* Claim a free slot and publish a ban: 1 added, 0 already banned, -1 full.
 *
 * Every writer of the ban table comes through here, under mis_lock: this
 * function (from misbehaving() in any process, and the banlist loader) and
 * the worker's setban. Both used to scan for a free slot (until == 0) and
 * then write it with no lock, so two processes banning at once could pick
 * the same slot -- one ban lost, or published under the other's subnet
 * (bmc_osx note-for-x86-2 item 6). The lock is held for the scan and the
 * publish only; the caller persists after it is released. ctl_is_banned's
 * lazy expiry stays lock-free: it only ever CASes an expired value to 0,
 * which a claim under the lock can at worst not see yet.
 *
 * BAN_SLOT_CHOSEN is a test seam between the choice of a slot and its
 * write (tests/test_ban_slot_claim); nothing in the daemon defines it. */
#ifndef BAN_SLOT_CHOSEN
#define BAN_SLOT_CHOSEN(slot) ((void)0)
#endif
static int ban_table_add(const char* subnet, long long until){
    node_status_t* st = g_node_status;
    mis_lock_acquire(st);
    int slot = -1;
    for(int i = 0; i < RPC_MAX_BANS; i++){
        if(st->bans[i].until && !strcmp((const char*)st->bans[i].subnet, subnet)){
            mis_lock_release(st); return 0;       /* already */
        }
        if(!st->bans[i].until && slot < 0) slot = i;
    }
    if(slot < 0){ mis_lock_release(st); return -1; }
    BAN_SLOT_CHOSEN(slot);
    snprintf((char*)st->bans[slot].subnet, 64, "%s", subnet);
    st->bans[slot].created = (long long)time(NULL);
    __sync_synchronize();
    st->bans[slot].until = until;                /* published last */
    mis_lock_release(st);
    return 1;
}

int ctl_ban_add(const char* subnet, long long until){
    if(!g_node_status || !subnet || !*subnet) return 0;
    /* NET-17 (audit 2026-09-03): refuse a key enforcement can never match.
     *
     * An onion or I2P inbound sets g_cur_peer_ip from the peer DESCRIPTOR --
     * "onion-inbound", or a base32 address -- and a protocol violation then
     * called this with that string. subnet_parse rejects it wherever bans are
     * ENFORCED, so the entry could never ban anything; but it occupied one of
     * RPC_MAX_BANS slots, and once the list is full this function returns 0
     * silently ("list full: no silent evict" below). Onion violations could
     * therefore crowd out REAL IP bans -- the list filling with entries that
     * do nothing, while the ones that would have worked are refused.
     *
     * Gated on the same parser enforcement uses, so the two cannot disagree
     * about what is bannable. */
    { subnet_t probe;
      if(!subnet_parse(subnet, &probe)){
          fprintf(stderr, "[ban] not an IP or subnet, so nothing could enforce it: %s "
                          "(onion/I2P peers are dropped on violation, not banned)\n", subnet);
          return 0;
      } }
    if(ban_table_add(subnet, until) != 1) return 0;   /* already, or list full: no silent evict */
    banlist_persist(); return 1;
}

/* setban, from the worker's control channel (RPC_CTL_SETBAN): num == 0
 * removes `arg`, otherwise bans it until `num`. Returns the channel's result
 * (1 done, 0 no-op, -1 refused with `reason`). A function of its own so
 * tests/test_banlist_persist_race can drive it. */
static int ctl_setban(const char* arg, long long num, char* reason, size_t rlen){
    int result = 0;
    if(num == 0){                                  /* remove */
        /* under mis_lock, like every claim (ban_table_add): the
         * slot matched here cannot be re-claimed for another
         * subnet before this store */
        mis_lock_acquire(g_node_status);
        for(int i = 0; i < RPC_MAX_BANS; i++)
            if(g_node_status->bans[i].until &&
               !strcmp((const char*)g_node_status->bans[i].subnet, arg)){
                g_node_status->bans[i].until = 0;
                result = 1; break;
            }
        mis_lock_release(g_node_status);
        if(result == 1) banlist_persist();
    } else {
        /* ---- RPC-8 (audit 2026-09-03) ----
         * This used to refuse any prefix that was not a multiple
         * of 8 in [8,32], claiming the matcher could not enforce
         * it. That was true of the OLD string-comparing matcher
         * and has been false since subnet.c landed:
         * subnet_parse/subnet_covers handle any prefix 0..128 for
         * both families, and ctl_ban_covers is a one-line
         * passthrough to them. tests/test_subnet.c already proves
         * /28, /12, /20 and IPv6 including ::/0.
         *
         * Worse, the rule read the prefix without looking at the
         * family, so it ACCEPTED 2001:db8::/32 while refusing
         * ::1/128 and 2001:db8::/64 -- the exact inversion the
         * comment above ctl_ban_covers says was fixed.
         *
         * Now: parse it. An unparseable spec is refused (Core
         * raises -30 at the RPC, which cmd_setban also does now);
         * anything the matcher can actually evaluate is allowed. */
        subnet_t sn_probe;
        if(!subnet_parse(arg, &sn_probe)){
            result = -1;
            snprintf(reason, rlen,
                     "not a valid IP or subnet: %s", arg);
        } else {
            int added = ban_table_add(arg, num);   /* claims under mis_lock */
            if(added == 0) result = 0;             /* already banned */
            else if(added < 0){
                result = -1;
                snprintf(reason, rlen, "the ban list is full (%d)", RPC_MAX_BANS);
            } else {
                /* drop any live leg the new ban now covers */
                for(int i = 0; i < mux_n_out; i++){
                    if(mux_out_fd[i] < 0) continue;
                    char ip[128]; ctl_ip_only(mux_out_host[i], ip, sizeof ip);
                    if(ctl_ban_covers(arg, ip)){
                        char d[96]; snprintf(d, sizeof d, "setban %s now covers this address", arg);
                        leg_close_ours(i, "banned", d);
                        g_node_status->peers[i].used = 0;
                    }
                }
                fprintf(stderr,"[ctl] banned %s until %lld\n", arg, num);
                /* Core's setban writes banlist.json (banman.cpp Ban ->
                 * DumpBanlist). This path never did: a setban survived a
                 * restart only if some later change happened to persist it. */
                banlist_persist();
                result = 1;
            }
        }
    }
    return result;
}

/* Score a peer for a protocol violation. Returns 1 if this call banned it,
 * in which case the caller should drop the connection. */
/* Permissions granted by the listener this connection arrived on (-whitebind).
 * Set in the forked child before it serves, so it is per-connection without
 * any shared table: the node forks per inbound connection, exactly as the
 * onion path already establishes "this is an onion peer" from which socket
 * accepted it. Zero in the parent and on every non-whitebind connection. */
unsigned g_conn_perms = 0;

int peer_misbehaving(const char* ip, int points, const char* reason){
    if(!ip || !*ip || points <= 0) return 0;
    /* Core: a peer with NetPermissionFlags::NoBan is never disconnected or
     * discouraged for misbehaviour. Checked BEFORE scoring, not just before
     * banning -- a score that can never reach the threshold is bookkeeping
     * that would evict a real offender from the table. */
    unsigned perms = netperm_for(ip) | g_conn_perms;
    if(perms & NP_NOBAN){
        fprintf(stderr,"[ban] %s misbehaving +%d: %s -- NOT scored (%s noban)\n",
                ip, points, reason ? reason : "?",
                (g_conn_perms & NP_NOBAN) ? "whitebind" : "whitelist");
        return 0;
    }
    /* Score into the SHARED table when we have one, so a peer that misbehaves
     * once per connection across many forked serve children still adds up.
     * The process-local array is the fallback for binaries with no shared
     * region (see its comment). */
    node_status_t* st = g_node_status;
    if (st) mis_lock_acquire(st);
    int slot = -1, free_slot = -1;
    for(int i = 0; i < MISBEHAVIOR_SLOTS; i++){
        const char* sip = st ? (const char*)st->misbehavior[i].ip : g_misbehavior[i].ip;
        if(sip[0] && !strcmp(sip, ip)){ slot = i; break; }
        if(!sip[0] && free_slot < 0) free_slot = i;
    }
    if(slot < 0){
        /* table full: forget the lowest scorer rather than ignore this one */
        if(free_slot < 0){
            int lo = 0;
            for(int i = 1; i < MISBEHAVIOR_SLOTS; i++){
                int a = st ? st->misbehavior[i].score  : g_misbehavior[i].score;
                int b = st ? st->misbehavior[lo].score : g_misbehavior[lo].score;
                if(a < b) lo = i;
            }
            free_slot = lo;
        }
        slot = free_slot;
        if (st){
            snprintf((char*)st->misbehavior[slot].ip, sizeof st->misbehavior[slot].ip, "%s", ip);
            st->misbehavior[slot].score = 0;
        } else {
            snprintf(g_misbehavior[slot].ip, sizeof g_misbehavior[slot].ip, "%s", ip);
            g_misbehavior[slot].score = 0;
        }
    }
    int total;
    if (st){ st->misbehavior[slot].score += points; total = st->misbehavior[slot].score; }
    else   { g_misbehavior[slot].score  += points; total = g_misbehavior[slot].score;  }
    if(total < MISBEHAVIOR_BAN_THRESHOLD){
        if (st) mis_lock_release(st);
        fprintf(stderr,"[ban] %s misbehaving +%d (%d/%d): %s\n",
                ip, points, total, MISBEHAVIOR_BAN_THRESHOLD, reason ? reason : "?");
        return 0;
    }
    long long until = (long long)time(NULL) + (g_cfg.bantime > 0 ? g_cfg.bantime : 86400);
    char subnet[80]; snprintf(subnet, sizeof subnet, "%s/32", ip);
    if (st){ st->misbehavior[slot].score = 0; mis_lock_release(st); }  /* banned; start clean */
    else     g_misbehavior[slot].score = 0;
    ctl_ban_add(subnet, until);
    fprintf(stderr,"[ban] %s reached %d points (%s) -- banned for %lds\n",
            ip, total, reason ? reason : "?", g_cfg.bantime > 0 ? g_cfg.bantime : 86400);
    return 1;
}

/* strip ":port" so a ban on the address matches a leg recorded as ip:port */
static void ctl_ip_only(const char* hostport, char* out, size_t cap){
    { const char* src = hostport ? hostport : ""; size_t l = strnlen(src, cap - 1); memcpy(out, src, l); out[l] = 0; }
    char* c = strrchr(out, ':');
    if(c) *c = 0;
}
