/* daemon/main.c -- thin CLI driver over the assembly Bitcoin node core.
 *
 *   daemon sync  <dir>                : init store in <dir>, connect to the
 *                                       loopback test peer, handshake, run IBD
 *                                       (node_sync), report resulting height.
 *   daemon serve <dir> <port> [nwant] [catchup_workers]
 *                                     : init store in <dir>, listen on port,
 *                                       accept a peer, handshake, then serve
 *                                       stored blocks to getdata / reply to
 *                                       ping. The node IE (connect/handshake/
 *                                       IBD/serve-block) is all assembly
 *                                       (bitcoind.asm); this is only the main
 *                                       loop over sockets. nwant (default 3)
 *                                       is the steady-state outbound leg
 *                                       count; catchup_workers (default 8)
 *                                       is the dl_catchup chunk-claiming
 *                                       worker count for the self-healing
 *                                       boot-time catch-up pass.
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <sys/un.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <signal.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <fcntl.h>
#include <dirent.h>
#include "../bmc_fsync.h"
#ifdef __APPLE__
#include <libproc.h>
#include <sys/resource.h>
#include <sys/sysctl.h>
#include <mach-o/dyld.h>
#endif
#include <sys/file.h>          /* DMN-1: flock() for the datadir lock */
#include <sys/syscall.h>       /* kcmp: which processes share our datadir lock */
#include "secure_zero.h"    /* WAL-3: a memset the optimiser may not delete */
#include "hdrrules.h"          /* VAL-5: ContextualCheckBlockHeader rules */
#include "peer_timeout.h"      /* CC-7: -peertimeout, the handshake deadline */
#include "crash_trace.h"       /* 2026-10-03: a fatal signal leaves a stack in the log */
#include "txann.h"             /* CC-1: tx announcement to and from inbound peers */
#include "inbound_evict.h"     /* CC-3: Core AttemptToEvictConnection */
#include "index_worker.h"      /* 2026-10-06 (plan B4): the index writers off the applier */
static void ixw_catchup_stop(const char* why);
static void ixw_catchup_start(void);
extern void axt_set_applied_height(long (*fn)(void));   /* daemon/addr_index_tail.c */
#include "../mempool_slot.h"    /* the structural mempool's slot layout (80-byte slots) */
#include "anchors.h"           /* CC-4: block-relay-only legs + anchors.dat */
#include "hdr_lowwork.h"
#include "archive_seed.h"
#include "ibd_pipeline.h"      /* the whole chunk in one getdata, not one block per round trip */       /* slot 0 is genesis on EVERY chain: a shifted archive reads every height one block high */       /* CC-5: hold low-work header pages until the chain proves its work */
#include "banlist.h"          /* the ban list survives a restart, as Core's does */       /* slot 0 is genesis on EVERY chain: a shifted archive reads every height one block high */       /* CC-5: hold low-work header pages until the chain proves its work */
#include "invalid_set.h"       /* CC-10: invalidateblock / reconsiderblock */
#include "cmpct_recv.h"        /* CC-2: BIP152 compact block receive */
/* VAL-5 / MEM-1: the generated per-height script-flag mask
 * (bitcoin_script_flags.asm, from validation/gen_script_flags.py). */
extern unsigned long long script_flags_for_block(unsigned long long height,
                                                 const unsigned char blockhash[32]);

/* MEM-1: defined below, called from the tip-change hook above it. */
static void mempool_refresh_seqlocks(void* store_buf, long now_tip);
#include <sys/mman.h>
#include "log_ts.h"
#include "log_phase.h"
#include "utxo_walk.h"   /* utxo_walk_read_varint, for tx-count in [block] stored logs */
#include "../version_gen.h"  /* GENERATED from version.inc: our wire identity (protocol/UA/version) */
#include "reorg.h"       /* STAGE B: fork choice / chain reorganisation */
#include "notify.h"      /* Core -*notify hooks */
#include "torcontrol.h"  /* inbound: our own onion service */
#include "asmap.h"       /* -asmap: AS-level address bucketing */
#include "node_config.h"
#include "mempool_seq.h"  /* -zmqpubsequence: the mempool sequence + its event ring */
#include "archive_reindex.h" /* durable, file-backed tuning (bitcoin.conf) */
#include "netperm.h"   /* -whitelist peer permissions */
#include "subnet.h"    /* one CIDR matcher, shared with the ban list */
#include "rpc_acl.h"   /* -rpcallowip / -rpcbind */
#include "v2transport.h"  /* BIP324 v2 encrypted transport */
#include "wallet_pass.h"   /* wallet passphrase source (audit finding 2) */
#include "chainparams.h" /* runtime chain selection (main / regtest)   */
#include "benchlog.h"    /* 2026-10-04: the [bench] index line and the [ready] finish line */
#include "dlc_benchlog.h" /* 2026-10-04: the [bench] per-chunk download line (bmc.benchlog) */
#include "bmc_sandbox.h"  /* v0.7.0: per-worker OS sandboxing (seccomp-bpf + Landlock) */
static void bmc_child_sandbox(const char* role, int allow_exec, int fs_mode){
    if (!g_cfg.sandbox) return;
    extern int bmc_sandbox_apply_worker_ex(const char*, const char*, int, int) __attribute__((weak));
    if (bmc_sandbox_apply_worker_ex)
        (void)bmc_sandbox_apply_worker_ex(role, ".", allow_exec, fs_mode);
}
#include "sd_watchdog.h"  /* 2026-11-06: systemd's watchdog, fed while the worker progresses */

/* The node log path, chain-tagged so an aggregated view can never confuse
 * chains: logs/bitcoind.log on mainnet, logs/bitcoind.<chain>.log otherwise
 * (all under the per-chain datadir's own logs/). Set at boot right after
 * chainparams_select; the static default covers every tool-mode caller. */
/* Core's -debuglogfile default, exactly: "debug.log" (logging.cpp:23,
 * DEFAULT_DEBUGLOGFILE), relative to the NET-SPECIFIC datadir. Every chain
 * here already has its own directory and the daemon chdir()s into it, so a
 * bare "debug.log" lands at <chain-datadir>/debug.log -- the same file, in
 * the same place, as Core. (This was logs/bitcoind.log until 2026-09-06.) */
static char g_logpath[256] = "debug.log";   /* debuglogfile= overrides (0 = /dev/null) */
#include "../rpc_server.h"   /* embedded JSON-RPC server (docs/RPC_LIVE_NODE.md) */
#include "../rpc_chain.h"
#include "../rpc_wallet_ops.h"
#include "../rpc_node.h"     /* node_status_t + live-node RPC dispatch */
static rpc_wallet     g_rpc_wallet;   /* zeroed: wallet RPCs report "not configured" */
static node_status_t* g_node_status;  /* MAP_SHARED live status, NULL if mmap failed */

/* Pre-mux outbound catch-up bounds (used by outbound_catchup below and the
 * serve handler). CATCHUP_MAX caps the number of blocks pulled synchronously;
 * CATCHUP_MAX_SECS caps the catch-up wall-clock. Both keep the mux loop (the
 * long-running stays-current mechanism) from being delayed indefinitely by a
 * far-from-tip store. */
#define CATCHUP_MAX 10000L
#define CATCHUP_MAX_SECS 60.0
/* Per-rotation wall-clock budget for ONE outbound do_outbound_sync leg inside
 * the mux poll loop. A far-behind store (or a slow seed building a large
 * getheaders catch-up) would otherwise let a single blocking node_sync soak the
 * loop for tens of seconds to minutes, starving inbound accepts (the kernel
 * accepts the TCP connection into the listen backlog but the loop never calls
 * accept(), so the version handshake never starts and every inbound probe
 * times out). Bounding each leg's sync time makes serve_mux return to poll() +
 * accept() promptly, so "serve stays live to inbound while downloading" holds
 * at any store scale. Kept well above the at-tip round-trip cost (~hundreds of
 * ms) so a caught-up node is never interrupted. */
#define MUX_SYNC_BUDGET_SECS 2.0

/* Per-leg sync wall-clock budget for the download WORKER (dedicated multi-peer
 * downloader, never serves inbound). Because it does not serve, each leg may
 * sync for a LONG window so far-from-tip stores close aggressively; a caught-up
 * leg returns in milliseconds and does not hold the rotation. Kept well above a
 * single leg's per-pass round-trip cost. */
#define DL_BUDGET_SECS 60.0
/* Blocks the archive may run ahead of the applied UTXO height before the
 * download worker stops syncing legs and applies instead. At the tip the
 * backlog is 0-2; a from-scratch or long-gap restart is tens of thousands.
 *
 * RECOVERY PATH since step 1 of UTXO_INLINE_BUILD_PERF_SCOPE (2026-09-06):
 * the parallel downloader now connects the UTXO set INSIDE its monitor loop
 * (dl_catchup), so on the worker's own runs the backlog only grows past this
 * line if connect is SLOWER than the download, or after a boot-time catch-up
 * (which runs in the parent, before the UTXO engine exists) hands the worker
 * a full archive. Both are exactly the cases this rule was written for:
 * stop syncing legs, apply. It stays in place, unchanged. */
#define DL_APPLY_FIRST_BACKLOG 500L
/* STAGE B: minimum gap between fork probes across all outbound legs. A probe
 * is one extra getheaders round trip on an already-idle leg, so this only has
 * to be short enough to notice a competing chain promptly (a mainnet reorg is
 * resolved in minutes, not seconds) and long enough that it is noise against
 * the per-leg sync traffic. */
#define REORG_PROBE_INTERVAL_MS 30000L
/* Backoff for a catch-up that keeps failing even after in-place recovery.
 * We retry forever (capped interval) instead of disabling UTXO tracking:
 * running blind indefinitely is worse than retrying a failing operation. */
#define UTXO_RETRY_BASE_MS 5000L
#define UTXO_RETRY_MAX_MS  300000L
#define DL_HEARTBEAT_MS 60000L   /* periodic [dl] heartbeat so the log stays
                                  * visibly alive between block/peer events */

/* --- assembly node core (bitcoind.asm / bitcoin_*.asm) --- */
extern long node_handshake(int fd);
extern unsigned char g_peer_version_payload[512]; /* bitcoind.asm: raw capture, see its header comment (NET-13: 512) */
extern long g_peer_version_len;
extern long node_accept_handshake(int fd);
extern long g_peer_wants_addrv2;   /* bitcoind.asm: peer sent sendaddrv2 before verack (per handshake) */
extern long g_peer_wtxidrelay;
extern const char* tx_accept_last_detail(void);   /* daemon/tx_accept.c: Core's debug message for the last refusal (2026-10-03) */     /* bitcoind.asm: peer sent wtxidrelay before verack -- BIP339 negotiated (2026-10-03) */
extern void txrelay_fd_set_wtxid(int fd, int on);   /* tx_relay.c: announce to / serve this leg by wtxid */

/* NODE_WITNESS (service bit 0x8) gate, checked right after every OUTBOUND
 * handshake that can lead to fetching blocks or transactions. A peer without
 * the bit serves everything witness-STRIPPED no matter what getdata type we
 * send -- the wire behaviour that silently stripped the whole segwit-era
 * archive (incident #10). The BIP141 commitment check now rejects such
 * blocks loudly, so a non-witness peer can no longer corrupt the archive --
 * but it can still waste a leg failing every fetch, so refuse at dial time.
 * A version payload too short to carry services is refused the same way:
 * unknown is not "probably fine" on the path that feeds the archive. */
#include "main_net_book.h"
/* ---- a leg's pass runs in a helper (2026-09-10, CORE_DIVERGENCES row 1) ----
 * Core serves every peer from one loop; a slow fetch never stalls the rest.
 * Here a pass (getheaders, the block, verify, store) blocked the worker for
 * its whole length -- 4-12 s per block on production -- and every other
 * leg's sweep, pongs, relay and pushes waited. The pass now runs in a
 * forked child that owns the leg's socket until it reports: the archive
 * appends are file-level and locked, the mempool is shared, and what the
 * parent needs back is small (the verdict, the tip it stored to, whether
 * the peer took sendcmpct, the reorg gate's rewind, and the BIP324 session
 * with its advanced cipher). In the child a close is RECORDED, not done:
 * the parent replays the same bookkeeping from the report, once. */
static int g_pass_in_child = 0;
static long g_pass_child_rewound = -1;
/* 2026-10-09: a closed leg's slot keeps no strikes. Neither close reset the
 * streak -- only a good pass or the next peer in the slot did -- so a leg
 * closed for any other reason after a failing pass or two left its count
 * in an empty slot, and slots no dial candidate could fill (three of ten on
 * mainnet for hours) carried it into every heartbeat: sync_failing=2-3 for
 * a whole two-hour run in which no leg reached the third strike. */
static void leg_close_ours(int i, const char* reason, const char* detail){
    if(g_pass_in_child) return;                        /* the parent decides from the report */
    g_sync_fail_streak[i] = 0;
    fprintf(stderr,"[dl:%d] %s connection closed ours/%s after %llds%s%s\n", i, mux_out_host[i][0] ? mux_out_host[i] : "?", reason, leg_age_s(i),
            detail && detail[0] ? " -- " : "", detail ? detail : "");
    if(mux_out_fd[i] >= 0){ bmc_v2_close(mux_out_fd[i]), close(mux_out_fd[i]); mux_out_fd[i] = -1; }
    if(mux_out_kind[i] == LEG_BLOCK_ONLY) bo_forget(mux_out_host[i]);   /* 2026-10-01: the slot is free for another block-only host */
}
static void leg_close_theirs(int i, const char* how, const char* unread){
    if(g_pass_in_child) return;                        /* the parent decides from the report */
    g_sync_fail_streak[i] = 0;
    long long age = leg_age_s(i);
    fprintf(stderr,"[dl:%d] %s connection closed theirs (%s) after %llds; unread: %s\n", i, mux_out_host[i][0] ? mux_out_host[i] : "?", how, age, unread ? unread : "(nothing)");
    if(g_dialmem && age >= 0 && age <= DM_EARLY_S) dialmem_note_failure(g_dialmem, mux_out_host[i], age <= DM_REFUSED_S ? DM_REFUSED : DM_EARLY_DROP, dialmem_now());
    if(mux_out_fd[i] >= 0){ bmc_v2_close(mux_out_fd[i]), close(mux_out_fd[i]); mux_out_fd[i] = -1; }
    if(mux_out_kind[i] == LEG_BLOCK_ONLY) bo_forget(mux_out_host[i]);   /* 2026-10-01 */
    mux_out_nextretry[i] = 0;   /* re-dial on the next rotation */
}
extern long p2p_ping(unsigned char* out, unsigned long long nonce);
static void leg_on_pong(int fd, const unsigned char nonce[8]){
    for(int k = 0; k < mux_n_out; k++){
        if(mux_out_fd[k] != fd) continue;
        unsigned long long n; memcpy(&n, nonce, 8);
        if(n != mux_out_ping_nonce[k]) return;
        mux_out_pong_at[k] = (long long)time(NULL);
        mux_out_ping_ms[k] = (long)(dh_now_ms() - mux_out_ping_sent_ms[k]);
        /* The round trip was measured here all along and never published, so
         * getpeerinfo had no pingtime and min_ping_us stayed 0 -- which also
         * left inbound_evict.c's lowest-ping protection with nothing to
         * protect by. Both now come from this one measurement. */
        if(g_node_status && k < RPC_MAX_PEERS){
            rpc_peer_t* pr = &g_node_status->peers[k];
            long long us = (long long)mux_out_ping_ms[k] * 1000;
            if(us >= 0){
                pr->ping_usec = us;
                if(pr->min_ping_us <= 0 || us < pr->min_ping_us) pr->min_ping_us = us;
            }
        }
        return;
    }
}
/* once per rotation per leg: close a leg 20 min without a pong, else send the next ping when due */
static void leg_ping_tick(int k, long long now){
    if(mux_out_fd[k] < 0) return;
    if(leg_ping_timed_out(now, mux_out_ping_sent[k], mux_out_pong_at[k])){
        leg_close_ours(k, "ping-timeout", "no pong in 20 min");
        if(g_dialmem) dialmem_note_failure(g_dialmem, mux_out_host[k], DM_EARLY_DROP, dialmem_now());
        mux_out_nextretry[k] = 0;
        return;
    }
    if(!leg_ping_due(now, mux_out_ping_sent[k])) return;
    unsigned char pl[8]; unsigned long long nonce = ((unsigned long long)dh_now_ms() << 20) ^ ((unsigned long long)k << 8) ^ (unsigned long long)getpid();
    p2p_ping(pl, nonce);
    if(p2p_write(mux_out_fd[k], "ping", 4, pl, 8) > 0){ mux_out_ping_nonce[k] = nonce; mux_out_ping_sent[k] = now; mux_out_ping_sent_ms[k] = dh_now_ms(); }
}
#define REDIAL_BACKOFF_MS 30000L             /* min gap between re-dial tries on a dead slot */
/* The floor on re-dialling a peer the OPERATOR named, which the dial memory's
 * backoff does not gate (see mux_next_peer). Core's own rates, v31.1 net.cpp:
 * -connect: ThreadOpenConnections walks the list every pass, sleeping up to
 * 10 x 500 ms per address and 500 ms per pass -- one try per ~5.5 s at
 * steady state; -addnode: ThreadOpenAddedConnections sleeps 60 s after a
 * pass that tried something. */
#define CONNECT_RETRY_FLOOR_MS 5500L
#define ADDNODE_RETRY_FLOOR_MS 60000L
/* the gap before a dead slot is looked at again (2026-10-01): under connect=
 * Core retries its -connect peers every <= 5.5 s (ThreadOpenConnections), so a
 * restarted peer is back within seconds; the 30 s pool rotation is for
 * addrman-picked peers. Every dead-slot stamp goes through here -- fixing the
 * rotation's alone was not enough: the liveness close stamped its own 30 s. */
static long long redial_gap_ms(void){ return g_cfg.connect_only ? CONNECT_RETRY_FLOOR_MS : REDIAL_BACKOFF_MS; }

#include "main_banlist.h"

#include "main_tip_sync.h"
#include "main_outbound_dial.h"
/* ---- continuous download worker (serve mode, option 2) -------------------
 * The PRODUCTION `serve <dir> <port>` must BOTH service our client calls AND
 * keep downloading the blockchain to tip -- CONCURRENTLY. Serving must never
 * be delayed by a long sync, and a long sync must not be chopped into 2s
 * slices (which crawls far-from-tip stores). We therefore split the two jobs
 * across processes:
 *
 *   - PARENT: `serve_mux` -- pure serving + the pre-existing mux outbound
 *     legs (best-effort). Inbound connections are forked to node_serve_loop
 *     children, so serving our clients is never blocked by any download work
 *     in the parent. We keep the SMALL per-leg budget here (never delay
 *     accepts) because the heavy lifting is the worker's.
 *
 *   - CHILD (this worker): a dedicated forked process that continuously
 *     downloads. It re-initialises ITS OWN store from disk (fork COW is NOT
 *     safe for a growable store; the child must re-store_reload so its
 *     in-memory idx_len/pos track the archive), then loops: connect to a
 *     seed, anchor the locator at the on-disk tip, node_sync (which appends
 *     blocks), and index any new heights. It repeats until the daemon is
 *     killed.
 *
 * The worker is the ONLY aggressive block writer (the parent runs serve-only
 * with no outbound appends, so plain store_append is safe -- no cross-process
 * writer race). Serving reads block bytes fresh from disk via node_serve_block
 * (store_get_at preads index.dat and seeks the blk file), so whatever the
 * worker appends becomes serve-able once index.dat holds the height; the
 * parent refreshes its in-memory idx_len (store_buf+16) from index.dat at each
 * accept so served tips advance. */

#include "main_dlc_workers.h"
static void dlc_scan_progress(long* out_tip, long* out_present){
    idxscan_progress(out_tip, out_present);
}

#include "main_leg_sweep.h"

/* Continuous -prune executor shared by boot, IBD, and steady-state tip loop.
 * Never prunes at or above `applied_floor` (when >= 0) so unapplied blocks are
 * never deleted out from under utxo_live. Also prunes rev*.dat in both
 * ARCHIVE_PRUNE_OK and ARCHIVE_PRUNE_REFUSE_LAYOUT (file-granular) modes. */
static void dl_maybe_prune(void* store_buf, long applied_floor, int quiet){
    if (g_cfg.prune_mib <= 1) return;
    static long last_prune_h = -1;
    static time_t last_prune_t = 0;
    time_t now = time(NULL);
    if (quiet && applied_floor >= 0 && last_prune_h >= 0 &&
        applied_floor - last_prune_h < 64 && now - last_prune_t < 60)
        return;

    long ph = 0, detail = -1;
    archive_prune_verdict_t v =
        archive_prune_decide((long long)g_cfg.prune_mib * 1048576LL, &ph, &detail);
    if (applied_floor >= 0 && ph > applied_floor) ph = applied_floor;
    if (ph <= 0 && (v == ARCHIVE_PRUNE_OK || v == ARCHIVE_PRUNE_REFUSE_LAYOUT)){
        last_prune_t = now;
        if (applied_floor >= 0) last_prune_h = applied_floor;
        return;
    }

    switch(v){
    case ARCHIVE_PRUNE_ERROR:
        if (!quiet) fprintf(stderr,"[prune] could not compute a prune height -- pruning skipped\n");
        break;
    case ARCHIVE_PRUNE_NOTHING:
        if (!quiet) fprintf(stderr,"[prune] budget %ld MiB covers the whole archive -- nothing to prune\n",
                            g_cfg.prune_mib);
        break;
    case ARCHIVE_PRUNE_REFUSE_LAYOUT: {
        long nfiles = archive_prune_file_granular(ph);
        if (nfiles > 0){
            fprintf(stderr,"[prune] archive not laid out monotonically (first break at %ld) -- "
                           "used whole-file-granular pruning instead: %ld file(s) below height %ld removed\n",
                    detail, nfiles, ph);
            extern long undo_prune_below(long keep_from);
            long uf = undo_prune_below(ph);
            if (uf > 0) fprintf(stderr,"[prune] undo: %ld rev file(s) wholly below height %ld removed\n", uf, ph);
        } else if (nfiles == 0 && !quiet){
            fprintf(stderr,"[prune] archive not laid out monotonically (first break at %ld) -- "
                           "whole-file-granular pruning found nothing safely prunable yet below height %ld\n",
                    detail, ph);
        } else if (nfiles < 0){
            fprintf(stderr,"[prune] archive not laid out monotonically (first break at %ld) AND "
                           "whole-file-granular pruning failed -- no data deleted\n", detail);
        }
        break;
    }
    case ARCHIVE_PRUNE_REFUSE_HOLE:
        if (!quiet){
            fprintf(stderr,"[prune] REFUSING to prune to height %ld: archive has a hole at height %ld "
                           "(sync incomplete). Gate persisted, no data deleted.\n", ph, detail);
            store_set_prune(store_buf, (int)ph);
        }
        break;
    case ARCHIVE_PRUNE_OK:
        fprintf(stderr,"[prune] budget %ld MiB -> retaining from height %ld; deleting below it\n",
                g_cfg.prune_mib, ph);
        if (store_prune(store_buf, (int)ph) == 1){
            fprintf(stderr,"[prune] done: block data below height %ld removed\n", ph);
            extern long undo_prune_below(long keep_from);
            long uf = undo_prune_below(ph);
            if (uf > 0) fprintf(stderr,"[prune] undo: %ld rev file(s) wholly below height %ld removed\n", uf, ph);
        } else {
            fprintf(stderr,"[prune] store_prune FAILED -- archive left as it was\n");
        }
        break;
    }
    last_prune_t = now;
    if (applied_floor >= 0) last_prune_h = applied_floor;
}

static long dl_catchup_run(const char* dir, int min_workers);
/* The download's scope for the wire accounting: the receive hook is this
 * scope's alone (a relay leg's receive side is counted where its command is
 * parsed), and the send hook is the node-wide one main() installs -- put in
 * place here too when nothing has, as in a test driving this directly. */
static long dl_catchup(const char* dir, int min_workers){
    extern void (*g_p2p_write_hook)(int fd, unsigned plen, const char* cmd, unsigned cmdlen);
    extern void (*g_p2p_read_hook)(int fd, const char* cmd, unsigned plen);
    void (*prev_w)(int, unsigned, const char*, unsigned) = g_p2p_write_hook;
    void (*prev_r)(int, const char*, unsigned) = g_p2p_read_hook;
    if(!g_p2p_write_hook) g_p2p_write_hook = p2p_upload_pace;
    g_p2p_read_hook = dl_read_note;
    if(!g_node_status && !g_dl_wire_boot){           /* the boot catch-up: no status table yet */
        void* m = mmap(NULL, 2 * sizeof(long long), PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
        if(m != MAP_FAILED) g_dl_wire_boot = (volatile long long*)m;
    }
    g_dl_wire_scope = 1;
    long r = dl_catchup_run(dir, min_workers);
    g_dl_wire_scope = 0;
    g_p2p_read_hook = prev_r; g_p2p_write_hook = prev_w;
    return r;
}
static long dl_catchup_run(const char* dir, int min_workers){
    (void)dir; /* CWD is already the data dir; kept for logging/API clarity */
    ab2_t* ab = addr_book();
    if(!ab){ fprintf(stderr,"[dlc] address book unavailable\n"); return 0; }
    long disc=dl_bootstrap(ab, (const char**)g_seed_hosts, g_n_seed_hosts);
    fprintf(stderr,"[dlc] discovered +%ld peers (book now %ld)\n", disc, (long)ab2_count(ab));
    ixw_catchup_start();                              /* 2026-10-06 (plan B4): the index writers run in a worker for the catch-up */

    static char pool[DLC_MAXPOOL][DL_POOL_SLOT];
    static double good_ema[DLC_MAXPOOL];
    for(int i=0;i<DLC_MAXPOOL;i++) good_ema[i]=0.0;
    int npool = 0, ngood = 0, nadd = 0;
    if(g_cfg.connect_only){
        /* Core -connect: the pool IS the configured list. Nothing from the
         * book, nothing from peers.good -- an operator who pins the node to
         * two nodes must not find it downloading from two hundred. */
        for(int i=0;i<g_cfg.n_connect && npool<DLC_MAXPOOL;i++){
            char ipd[64];
            if(!dl_resolve1(g_cfg.connectn[i], ipd)){
                fprintf(stderr,"[dlc] connect=%s did not resolve\n", g_cfg.connectn[i]); continue; }
            snprintf(pool[npool],sizeof pool[npool],"%s",ipd); npool++;
        }
        fprintf(stderr,"[dlc] connect= -- pool restricted to %d configured node(s)\n", npool);
    } else {
        /* Order is priority order. addnode entries are operator intent and
         * outrank everything; then peers that actually delivered blocks on a
         * previous run; then the book, which records only that an address was
         * SEEN. Duplicates are harmless (the probe just confirms one twice)
         * and claimed[] already stops two workers sharing a peer. */
        for(int i=0;i<g_cfg.n_addnode && npool<DLC_MAXPOOL;i++){
            char ipd[64];
            if(!dl_resolve1(g_cfg.addnode[i], ipd)) continue;
            snprintf(pool[npool],sizeof pool[npool],"%s",ipd); npool++; nadd++;
        }
        ngood = dl_load_good_peers_ema(pool+npool, good_ema+npool, DLC_MAXPOOL-npool);
        npool += ngood;
        {
            static char book[DLC_MAXPOOL][DL_POOL_SLOT];
            int nbook = dl_pool_from_book(ab, book, DLC_MAXPOOL);
            for(int i=0;i<nbook && npool<DLC_MAXPOOL;i++){
                int dup=0;
                for(int j=0;j<npool;j++) if(!strcmp(book[i],pool[j])){ dup=1; break; }
                if(dup) continue;
                { size_t l = strnlen(book[i], sizeof pool[npool] - 1); memcpy(pool[npool], book[i], l); pool[npool][l] = 0; } npool++;   /* full slot: a v3 onion host:port is 67 bytes, 63 cut it */
            }
        }
    }
    if(nadd)  fprintf(stderr,"[dlc] %d addnode peer(s) tried first\n", nadd);
    if(ngood) fprintf(stderr,"[dlc] %d known-good peer(s) from a previous run tried first\n", ngood);
    fprintf(stderr,"[dlc] %d candidate peer(s) in pool\n", npool);
    if(npool<=0){ fprintf(stderr,"[dlc] no peers discovered; skipping catch-up\n"); return 0; }

    /* liveness probe: several bounded non-blocking-dial rounds (see
     * dlc_probe_round) instead of one shot, targeting a decently deep
     * confirmed-live pool (>= min_workers*3) before we ever rely on it --
     * real Bitcoin peers often take longer than one short poll to complete
     * a handshake (serve_download_worker's own gradual background leg-fill
     * exists for the same reason), and everything downstream of this
     * (dlc_headers, dlc_worker) deliberately only dials CONFIRMED entries,
     * so under-populating `live[]` here directly costs catch-up depth. */
    static char live[DLC_MAXPOOL][DL_POOL_SLOT]; int nlive=0;
    {
        /* Target a deep live pool: workers*3 was sized before peers could be
         * banned, and left no headroom -- evicting duds then starved the
         * downloader outright. Aim for 6x so eviction has room to work. */
        int want = min_workers*2; if(want>npool) want=npool;   /* 2026-09-10: every live peer downloads, so the pool need not be six deep per worker */
        int from=0, rounds=0;
        /* no arbitrary round cap: keep probing until either `want` is hit or
         * the WHOLE discovered pool has been tried (from<npool already
         * guarantees termination -- a fixed round cap here previously cut
         * the probe off after covering only ~40% of a 481-peer pool,
         * settling for 10 live peers when the target was 48). */
        while(nlive<want && from<npool){
            int ntry=npool-from; if(ntry>MUX_MAX_OUT*3) ntry=MUX_MAX_OUT*3;
            dlc_probe_round(pool, from, ntry, live, &nlive, DLC_MAXPOOL, 8000);
            from+=ntry; rounds++;
        }
        fprintf(stderr,"[dlc] %d confirmed-live peer(s) (%d probe round(s))\n", nlive, rounds);

        /* Ask real peers for more peers. Until now the book only ever grew
         * from DNS seeds at boot, so it decayed as peers died and there was
         * no recovery from exhausting it -- three of the last four boots
         * discovered "+0 peers" against a 1,974-entry book that was only ~4%
         * reachable. A single peer can return up to 1,000 addresses, so we
         * stop as soon as we have a useful haul rather than asking everyone.
         * Best-effort: any failure just leaves the book as it was. */
        /* ONLY when we are actually short. The book is not small -- it is
         * stale: ~1,974 entries of which only ~4% still answer. Fresh
         * addresses from a live peer have a far better hit rate, but asking
         * costs real time (a peer delays its reply well past the socket
         * timeout, so a useful window is ~20s per peer). A node that already
         * probed a healthy live set should pay none of that. Below half the
         * target, top up; otherwise skip entirely. */
        if(g_cfg.connect_only && nlive>0 && nlive < want/2){
            fprintf(stderr,"[addr] only %d live peer(s) but connect= is set -- not asking for more\n", nlive);
        }
        else if(nlive>0 && nlive < want/2){
            fprintf(stderr,"[addr] only %d live peer(s) (target %d) -- asking peers for more\n", nlive, want);
            /* addr_replenish (daemon/addr_ingest.c) reads a [][64] table; live[] is
             * [][DL_POOL_SLOT], so hand it a copy with the stride it expects */
            { static char rep[DLC_MAXPOOL][64];
              for(int i=0;i<nlive;i++){ size_t l = strnlen(live[i], 63); memcpy(rep[i], live[i], l); rep[i][l] = 0; }
              addr_replenish(ab, rep, nlive, 3 /* ask at most 3 */, 20 /* seconds each */, 400); }
        }
    }
    if(nlive<=0){ fprintf(stderr,"[dlc] no live peers; skipping catch-up\n"); return 0; }
    if(g_cfg.dl_shape_core){
        /* Core mode: no speed ranking. Core's replacement for a download
         * peer is a random addrman pick (net.cpp:2797-2878); a shuffle of the
         * live pool gives the workers' rotation the same no-preference order. */
        unsigned seed = (unsigned)time(NULL) ^ (unsigned)getpid();
        for(int i = nlive - 1; i > 0; i--){
            int j = (int)(rand_r(&seed) % (unsigned)(i + 1));
            char tmp[DL_POOL_SLOT]; memcpy(tmp, live[i], DL_POOL_SLOT); memcpy(live[i], live[j], DL_POOL_SLOT); memcpy(live[j], tmp, DL_POOL_SLOT);
        }
        fprintf(stderr, "[dlc] Core's download rules (bmc.dlshape=core): %d live peer(s) in random order, no speed ranking\n", nlive);
    }
    else dlc_rank_by_throughput(live, nlive);      /* fastest first: the workers claim from the top */
    /* Core's shape (2026-09-10): every live peer downloads, up to the cap
     * (bmc.catchupworkers, default 64) -- a fixed 16 against 124 live peers
     * carried 11 MB/s on a 2.5 Gbit link, the sum of 16 peers at 250-600
     * KB/s. The window scales with what is in flight and is anchored to the
     * connected tip; the parent evicts a peer that stalls the window's
     * tail; rotation and the rate floor act only while a free peer exists. */
    long hdr_len = dlc_headers(live, nlive);
    if(hdr_len<=0){ fprintf(stderr,"[dlc] header phase failed; skipping catch-up\n"); return 0; }

    long start_h, end_h;
    if(!dlc_span(hdr_len, &start_h, &end_h)){
        fprintf(stderr,"[dlc] archive already complete through %ld\n", hdr_len-1);
        return 0;
    }
    fprintf(stderr,"[dlc] span [%ld,%ld] (%ld heights)\n", start_h, end_h, end_h-start_h+1);
    g_dlc_chunk = g_cfg.dlc_chunk_blocks;                               /* before any fork: workers and the committer inherit it */
    if(g_dlc_chunk < 1) g_dlc_chunk = 1;
    if(g_dlc_chunk > DLC_CHUNK_BLOCKS_MAX) g_dlc_chunk = DLC_CHUNK_BLOCKS_MAX;
    int nw = dlc_workers_for(nlive, min_workers, end_h - start_h + 1, g_dlc_chunk);   /* a handoff's few dozen blocks do not need 64 helpers (row 3) */
    g_dlc_window = dlc_window_blocks(nw, g_dlc_chunk);
    g_dlc_stall_timeout_s = DLC_STALL_TIMEOUT_MIN_S;
    g_dlc_core = g_cfg.dl_shape_core;
    g_dlc_roll_below = g_cfg.dlc_roll_below;
    g_dlc_budget_s = g_dlc_core ? dlc_core_block_timeout_s(nw) : DLC_CHUNK_BUDGET_SECS;
    if(g_dlc_core)
        fprintf(stderr,"[dlc] Core's download rules: %d blocks in flight per peer topped up as each lands, across chunks; stallers disconnected, never banned; no rate floor or rotation; block download timeout %ld s\n",
                DLC_CORE_INFLIGHT, g_dlc_budget_s);
    fprintf(stderr,"[dlc] Core's shape: %d of %d live peer(s) download at once (cap %d, span %ld), %ld-block requests, window %ld blocks above the connected tip, stall timeout %ld s, cursor help at %ld staged\n",
            nw, nlive, min_workers, end_h - start_h + 1, g_dlc_chunk, g_dlc_window, g_dlc_stall_timeout_s,
            dlc_cursor_help_min_staged(g_dlc_window, g_dlc_chunk));

    /* pre-size index.dat GROW-ONLY, create append.lock */
    {
        int ix=open("index.dat", O_RDWR|O_CREAT, 0644);
        if(ix<0){ fprintf(stderr,"[dlc] open index.dat failed: %s\n", strerror(errno)); return 0; }
        struct stat sb; long cur=0; if(fstat(ix,&sb)==0) cur=sb.st_size;
        long need=(end_h+1)*48; if(need<cur) need=cur;
        if(ftruncate(ix,need)){ fprintf(stderr,"[dlc] ftruncate index.dat failed: %s\n", strerror(errno)); close(ix); return 0; }
        close(ix);
        int lf=open("append.lock", O_RDWR|O_CREAT, 0644); if(lf>=0) close(lf);
    }

    volatile long* next_claim=mmap(NULL,DLC_CTL_BYTES,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);   /* the control block: see DLC_CTL_* */
    volatile long* done_count=mmap(NULL,sizeof(long),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    volatile dlc_stat_t* stats=mmap(NULL,sizeof(dlc_stat_t)*(size_t)nw,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    /* one claim flag per live[] peer -- __sync_bool_compare_and_swap makes
     * "pick an unclaimed peer" atomic across all forked workers, so no two
     * workers ever share one peer's bandwidth while a distinct live peer
     * sits unused. */
    /* the no-NODE_WITNESS set, shared with every forked helper so the bit is
     * learned ONCE for the whole download rather than once per helper
     * (2026-09-06: 16 helpers meant 16 identical log lines per address). */
    { void* nw = mmap(NULL, peer_nowit_bytes(), PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
      if (nw != MAP_FAILED){ memset(nw, 0, peer_nowit_bytes()); peer_nowit_attach(nw); }
      void* dm = mmap(NULL, dialmem_bytes(DIALMEM_CAP), PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
      if (dm != MAP_FAILED){ dialmem_init(dm, DIALMEM_CAP); g_dialmem = (dm_table_t*)dm; } }
    volatile int* claimed=mmap(NULL,sizeof(int)*(size_t)nlive,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    /* Peers evicted for sustained uselessness are banned for the REST OF THE
     * RUN. Without this the replacement draw is memoryless: a worker killed
     * for trickling at 5KB/s could immediately be handed the same IP again,
     * and with most of the pool being duds that is what kept happening. */
    volatile int* banned=mmap(NULL,sizeof(int)*(size_t)nlive,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    /* Per-peer EMA of measured bytes/s (PEER_PLAN item 4). The parent's 10s
     * status tick already samples every worker's /proc io for the live
     * display and threw the number away; this is where it accumulates
     * (alpha 0.5, half-life ~20s). dlc_worker reads it to claim the FASTEST
     * free peer instead of the next slot in rotation. MAP_SHARED so all
     * forked workers see the parent's writes; MAP_ANONYMOUS zero-init means
     * "no speed knowledge yet" == today's rotation. */
    volatile double* ema=mmap(NULL,sizeof(double)*(size_t)nlive,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    if(next_claim==MAP_FAILED || done_count==MAP_FAILED || stats==MAP_FAILED || claimed==MAP_FAILED || banned==MAP_FAILED || ema==MAP_FAILED){ fprintf(stderr,"[dlc] mmap failed: %s\n", strerror(errno)); return 0; }
    /* seed the EMA from the previous run's recorded speeds (peers.good
     * "ip\tema_kbps"): run N+1 starts with run N's knowledge. live[] keeps
     * pool[] ORDER (dlc_probe_round appends from `pool` in sequence -- a
     * dedup here would misalign the indexes), so the first `ngood` pool
     * entries after the addnode block are exactly the loaded ones; every
     * other live entry stays 0 == rotation until measured. */
    if(ngood>0 && !g_dlc_core){   /* Core mode: no speed memory */
        int seed=0;
        for(int i=0;i<nlive;i++){
            for(int j=0;j<ngood;j++){
                int k = nadd + j; if(k>=npool) continue;
                if(!strcmp(live[i],pool[k])){ ema[i]=good_ema[j]; seed++; break; }
            }
        }
        if(seed) fprintf(stderr,"[dlc] seeded EMA speed for %d of %d live peer(s) from the previous run\n", seed, nlive);
    }
    /* MAP_ANONYMOUS zero-fills, so held_idx would default to 0 -- and a
     * worker that never managed to connect would then make the parent ban
     * live[0], a peer that may be perfectly good. Mark "holding nothing"
     * explicitly. */
    for(int i=0;i<nw;i++) stats[i].held_idx = -1;
    *next_claim=start_h; *done_count=0;
    next_claim[DLC_CTL_RETRY_HEAD]=0; next_claim[DLC_CTL_RETRY_TAIL]=0; next_claim[DLC_CTL_FIRST_HOLE]=start_h; next_claim[DLC_CTL_HELPING]=-1; next_claim[DLC_CTL_WANT_ANCHOR]=0; next_claim[DLC_CTL_SPAN_START]=start_h;   /* window starts at the span start; nobody helping */
    for(long i=0;i<DLC_RETRY_MAX;i++) next_claim[DLC_CTL_RING+i]=-1;   /* -1 = empty slot (0 is a real chunk) */
    for(int i=DLC_CTL_N_ROTATE;i<=DLC_CTL_N_ABANDON;i++) next_claim[i]=0;
    next_claim[DLC_CTL_COMMIT_TIP]=start_h-1; next_claim[DLC_CTL_STAGED]=0; next_claim[DLC_CTL_N_COMMIT]=0; next_claim[DLC_CTL_STOP_COMMIT]=0;
    next_claim[DLC_CTL_CURSOR_WANT]=-1; next_claim[DLC_CTL_N_CURSOR_HELP]=0;
    next_claim[DLC_CTL_APPLIED]=-1; next_claim[DLC_CTL_FREE_PEERS]=0; next_claim[DLC_CTL_N_STALL]=0;
    { long stale=dlc_stage_wipe(); if(stale) fprintf(stderr,"[dlc] stage: discarded %ld file(s) an earlier run left; their chunks are fetched again\n", stale); }
    { pid_t cp=fork(); if(cp==0){ bmc_child_sandbox("dlc-committer", 0, BMC_SB_FS_DATADIR); _exit(dlc_committer_main(next_claim, start_h, end_h, getppid())); } g_dlc_committer=cp; }
    /* MAP_ANONYMOUS pages come zeroed, so every stats[w].peer/chunks/blocks/
     * guard and every claimed[i] starts at "" / 0 / 0 / 0 / 0 -- no explicit
     * init needed. */

    time_t catchup_start=time(NULL); /* for the elapsed-time display in the status loop below */
    pid_t kids[64]; pid_t opid[64];
    for(int w=0;w<nw;w++){
        pid_t p=fork();
        if(p==0){ bmc_child_sandbox("dlc-worker", 0, BMC_SB_FS_DATADIR); _exit(dlc_worker(w, end_h, live, nlive, w, next_claim, done_count, &stats[w], claimed, banned, ema)); }
        kids[w]=p; opid[w]=p;
    }
    /* live peer-stats table: poll every 10s instead of blocking silently on
     * waitpid, so "what are our peers doing right now" is visible in the log
     * for the whole catch-up, not just a one-line summary at the very end.
     * Bandwidth comes from each worker's OWN /proc/<pid>/io (real measured
     * bytes read), not the block/chunk counters -- a worker mid-transfer on
     * one large chunk shows 0 chunks for minutes even while actively
     * downloading at full speed, which the byte counter catches. */
    long prev_blocks[64]={0}; long prev_rchar[64]={0}; long prev_wbytes[64]={0}; int dead_ticks[64]={0};
    long long prev_winwait[64]={0};   /* stats[w].win_wait_ms at the last tick (2026-10-08) */
    enum { ETA_W = 61 };                     /* 61 ticks of 10 s: the ETA's ten-minute rate window */
    long eta_present[ETA_W]; long long eta_ms[ETA_W]; int eta_n=0, eta_i=0;
    long nbanned=0;
    double cumulative_bytes=0.0;       /* running total network-received, across the whole call */
    double cumulative_write_bytes=0.0; /* running total actually written to disk, across the whole call */
    /* ---- Step 1 of docs/audits/UTXO_INLINE_BUILD_PERF_SCOPE.md (2026-09-06):
     * connect INSIDE the download loop. This loop used to nanosleep(10 s) and
     * print for the whole download (19.5 h on the 2026-09-04 bench) while the
     * 4.5 h of UTXO connect waited for it to return. Now each pass, when this
     * process owns the UTXO set, connects the contiguous prefix the helpers
     * have delivered -- utxo_live_catchup_bounded with a DLC_CONNECT_BUDGET_MS
     * budget, stopping at the first hole -- and idles DLC_IDLE_MS only when
     * nothing was connectable. Every block goes through the same loop body
     * as the unbounded call (verify workers, LSM, checkpoint cadence, the
     * apply hook that publishes the connected tip, the shutdown flag), and
     * the new-block choke point fires after each pass, so announcements,
     * ZMQ, the index tails and the mempool follow the CONNECTED tip during
     * the download. The peer-status table, the dead-weight kills and the EMA
     * keep their 10 s cadence (DLC_STATUS_MS) whatever a connect pass took,
     * with every per-tick rate divided by the tick's REAL length.
     *
     * SINGLE WRITER, unchanged. The helpers write blocks and index records
     * (store_append_shared under append.lock) and never touch the UTXO set;
     * this process -- the download worker, the one and only utxo_lsm_put/del
     * caller -- is what connects. The read side is a pread by height of a
     * record a helper has already published under the lock, and the
     * contiguous-prefix rule means no height is read while a helper is still
     * writing it. The boot-time PARENT has no UTXO engine (utxo_live_init
     * runs in the worker; g_utxo_live_on is 0 here), so a boot catch-up
     * (bmc.bootcatchup=1) still connects afterwards through the worker's
     * drain; the far-behind trigger's run in the worker interleaves.
     * g_dlc_interleave is the test seam (test_dlc_interleave's control).
     *
     * A block REJECTED mid-download (3.3): the reject hook stops the helpers
     * BEFORE chain_invalidate_block truncates the archive under them (see
     * dl_reject_block), this loop reaps them and returns, the rotation's legs
     * take the heavier chain that avoids the mark, and the far-behind trigger
     * re-runs the parallel download on it if the node is still DL_PARALLEL_GAP
     * behind. A connect FAILURE that is not a rejection (a store error, the
     * halt) does NOT stop the download: connect backs off DLC_CONNECT_RETRY_MS
     * and the rotation's recovery path owns the failure once the download is
     * done, exactly as it did when connect only ran afterwards. */
    int interleave = g_dlc_interleave && g_utxo_live_on;
    g_dlc_kids = kids; g_dlc_nw = nw;
    long conn_total = 0;                       /* blocks connected by this call's passes */
    long cw_total = 0;                         /* chainwork records appended by this call's passes (B8) */
    long long last_status_ms = dlc_now_ms(), connect_retry_ms = 0;
    long idle_cut_tip = -2;                    /* the committer tip that last cut an idle wait short (B9 part 2) */
    int alive=nw;
    int dlc_table_this_tick = 1;
    while(alive>0){
        long done = 0;
        wd_beat();   /* the parallel downloader's status tick: the worker is alive in here for hours during IBD */
        if(next_claim[DLC_CTL_WANT_ANCHOR]) dlc_publish_anchor(next_claim, start_h);   /* before a connect call that may run for seconds */
        dlc_stall_tick(next_claim, stats, kids, opid, nw, start_h, end_h, dlc_now_ms(), live, nlive, banned);   /* Core's rule, every pass (2026-09-10) */
        legs_sweep_except(-1);                                                            /* row 3: the legs stay served through a handoff */
        dl_publish_peer_table(store_buf, 0);   /* legs only: the tip is this loop's own business */
        dlc_publish_dlpeers(stats, kids, nw);  /* the helpers' peers and their bytes, every pass (2026-09-19) */
        if(interleave && dlc_now_ms() >= connect_retry_ms){
            /* (store_reload is the bounded call's first act, so it sees the
             * helpers' appends; a second one here would be redundant.) */
            done = utxo_live_catchup_bounded(store_buf, g_dlc_connect_budget_ms, 1);
            dlc_publish_applied(next_claim);                          /* the window's anchor moves with the connected tip */
            if(done > 0){ conn_total += done; dl_new_block_choke(); dl_maybe_prune(store_buf, utxo_live_applied_height(), 1); }
            if(utxo_live_call_rejected_height() >= 0){
                fprintf(stderr,"[dlc] block at height %ld REJECTED (%s) and invalidated mid-download -- helpers stopped, connected %ld; "
                               "the rotation fetches the chain that avoids it\n",
                        utxo_live_call_rejected_height(), utxo_live_last_reject(), utxo_live_applied_height());
            } else if(utxo_live_call_mutated_height() >= 0){
                fprintf(stderr,"[dlc] block at height %ld MUTATED (%s) mid-download -- dropped, nothing marked, helpers stopped, connected %ld; "
                               "the rotation fetches it again\n",
                        utxo_live_call_mutated_height(), utxo_live_last_reject(), utxo_live_applied_height());
            } else if(done < 0){
                fprintf(stderr,"[dlc] connect FAILED at height %ld (%s) -- the download continues; connect retries in %lds, "
                               "the rotation's recovery path owns it after the download\n",
                        utxo_live_applied_height()+1, utxo_live_fail_kind_name(utxo_live_last_fail_kind()), DLC_CONNECT_RETRY_MS/1000);
                connect_retry_ms = dlc_now_ms() + DLC_CONNECT_RETRY_MS;
            }
        }
        /* B8 (2026-10-06): chainwork.dat kept in step with the archive DURING
         * the download. Nothing appended a record while the helpers stored
         * 970k blocks, so the first rotation after the download walked every
         * height with an 80-byte pread into blk files long out of the page
         * cache: run 38 sat 66 s at queue depth 1 (3.3 GB read, CPU idle)
         * between "[dl] parallel downloader wrote" and the final drain, three
         * quarters of its IBD_END-to-ready tail. Here, a pass at a time, the
         * heights are the ones the committer wrote seconds ago and the reads
         * hit the cache. Bounded so a pass never blocks on a cold file; the
         * rotation's unbounded sync still owns whatever is left. Gated on
         * g_reorg_ok: only the worker opens chainwork.dat (the boot parent's
         * dl_catchup has none to keep). */
        if(g_reorg_ok){
            store_reload(store_buf);                      /* the committer's tip, whether or not a connect pass ran */
            long cw = reorg_chainwork_sync(store_buf, DLC_CW_PER_PASS);
            if(cw < 0) fprintf(stderr,"[chainwork] sync failed mid-download -- fork choice is DEGRADED until the rotation's sync recovers\n");
            else cw_total += cw;
        }
        if(done <= 0){
            long ms = interleave ? g_dlc_idle_ms : 10000L;   /* the pre-step-1 loop: sleep 10 s, print */
            /* sleep in 200 ms steps so a worker blocked at the window gets a
             * fresh anchor without waiting for the 10 s tick.
             *
             * B9 part 2 (2026-10-07, run 40 against Core rerun #7): the wait
             * ends as soon as the committer's contiguous tip is above the
             * connected tip, i.e. there is something to connect. The window
             * is anchored to the connected tip, and on the early chain the
             * helpers fill a 1,024-block window of tiny blocks in ~0.3 s and
             * then block at its edge while this loop slept the whole
             * DLC_IDLE_MS before connecting them: every window cost one
             * tick. Run 40's chunk completions came in bursts 2.09 s apart
             * (p50) through the first 100,000 blocks, one burst per window,
             * and it reached 100,000 in 4:16 against Core #7's 2:06 (Core
             * connects on arrival, so its window never waits on a timer).
             * The tip is read from shared memory every DLC_IDLE_POLL_MS; a
             * given committer tip cuts the wait at most once, so a pass that
             * connects nothing (a hole at the front, the connect-failure
             * backoff) cannot turn this into a spin. The anchor and the stall
             * tick keep their 200 ms cadence. */
            for(long slept=0; slept<ms; ){
                if(slept % 200 == 0){
                    if(next_claim[DLC_CTL_WANT_ANCHOR]) dlc_publish_anchor(next_claim, start_h);
                    dlc_stall_tick(next_claim, stats, kids, opid, nw, start_h, end_h, dlc_now_ms(), live, nlive, banned);
                }
                if(interleave && dlc_now_ms() >= connect_retry_ms){
                    long ct = next_claim[DLC_CTL_COMMIT_TIP];
                    if(ct > utxo_live_applied_height() && ct != idle_cut_tip){ idle_cut_tip = ct; g_dlc_n_idle_cut++; break; }
                }
                long step = ms-slept < DLC_IDLE_POLL_MS ? ms-slept : DLC_IDLE_POLL_MS;
                struct timespec ts={step/1000,(step%1000)*1000000L}; nanosleep(&ts,NULL);
                slept += step;
            }
        }
        if(g_shutdown_requested){
            /* incident 2026-09-01: this loop ignored SIGTERM and the stop hung
             * until a SIGKILL. Workers inherit the flag-only handler, so they
             * are told, given a moment, then killed. */
            dlc_stop_workers(kids, nw, "shutdown requested");
            alive=0; break;
        }
        if(g_dlc_committer>0){                 /* the committer died under us: restart it (its state is the archive itself) */
            int cst; if(waitpid(g_dlc_committer,&cst,WNOHANG)>0){
                fprintf(stderr,"[dlc] committer exited unexpectedly (status %d) -- restarting it\n", cst);
                pid_t cp=fork(); if(cp==0){ bmc_child_sandbox("dlc-committer", 0, BMC_SB_FS_DATADIR); _exit(dlc_committer_main(next_claim, start_h, end_h, getppid())); } g_dlc_committer=cp;
            }
        }
        alive=0;
        for(int w=0;w<nw;w++){
            if(kids[w]==0) continue;
            int stt; pid_t r=waitpid(kids[w],&stt,WNOHANG);
            if(r==0) alive++; else kids[w]=0;
        }
        if(alive==0) dlc_drain_committer(next_claim);   /* the final tick below shows the finished archive */
        /* everything below is the 10 s status tick; a connect pass that
         * returned early (a hole, or the idle sleep) does not add a tick */
        long long now_ms = dlc_now_ms();
        if(alive > 0 && now_ms - last_status_ms < DLC_STATUS_MS) continue;
        double tick_s = (double)(now_ms - last_status_ms) / 1000.0; if(tick_s < 1.0) tick_s = 1.0;
        last_status_ms = now_ms;
        {
            long cur_tip, present;
            dlc_scan_progress(&cur_tip, &present);
            /* "holes" was the wrong word (2026-09-07): with 16 workers on
             * 40-block chunks a few hundred heights are always claimed and
             * not yet landed -- that is the download's work in progress,
             * bounded by the window, not blocks nobody will fetch. The
             * line says "in flight", and separately how long the
             * OLDEST gap has been the first hole: a gap that outlives the
             * window's help timeout many times over is the one to read
             * about, and it is printed as STRANDED. */
            long fh0 = cur_tip>=0 ? dlc_first_hole(cur_tip) : -1;          /* the window's anchor, for the workers */
            next_claim[DLC_CTL_FIRST_HOLE] = fh0>=0 ? fh0 : (cur_tip>=0 ? cur_tip+1 : start_h);
            static long gap_h = -1; static long long gap_since_ms = 0; long gap_age_s = 0;
            if(fh0 != gap_h){ gap_h = fh0; gap_since_ms = now_ms; }
            if(fh0 >= 0) gap_age_s = (long)((now_ms - gap_since_ms)/1000);
            char gapbuf[96];
            if(fh0 < 0) snprintf(gapbuf, sizeof gapbuf, "no gap");
            else if(gap_age_s >= 60) snprintf(gapbuf, sizeof gapbuf, "STRANDED: height %ld has been the oldest gap for %lds", fh0, gap_age_s);
            else snprintf(gapbuf, sizeof gapbuf, "oldest gap %lds at %ld", gap_age_s, fh0);
            double overall_pct = 100.0*(double)present/(double)(end_h+1);
            double span_pct = cur_tip>=0 ? 100.0*(double)present/(double)(cur_tip+1) : 0.0;
            char elapsed[32]; dlc_fmt_elapsed(elapsed,sizeof elapsed,(long)(time(NULL)-catchup_start));
            /* ETA (DD:HH:MM:SS) at the block rate of the last ten minutes:
             * the oldest entry in the ring is the one about to be overwritten */
            char etabuf[24];
            { long eta = -1;
              if(eta_n >= 2){ int oldest = eta_n < ETA_W ? 0 : eta_i;
                              eta = dlc_eta_secs(end_h+1-present, present-eta_present[oldest], (double)(now_ms-eta_ms[oldest])/1000.0); }
              eta_present[eta_i] = present; eta_ms[eta_i] = now_ms;
              eta_i = (eta_i+1) % ETA_W; if(eta_n < ETA_W) eta_n++;
              dlc_fmt_eta(etabuf,sizeof etabuf,eta); }
            /* applied = the connected tip; lag = blocks on disk in the
             * contiguous prefix that connect has not reached yet (the only
             * lag connect could close -- a hole is the download's, not ours) */
            char connbuf[128];
            if(g_utxo_live_on){
                long applied = utxo_live_applied_height();
                long fh = cur_tip>=0 ? dlc_first_hole(cur_tip) : -1;
                long prefix = fh>=0 ? fh-1 : cur_tip;
                long lag = prefix - applied; if(lag < 0) lag = 0;
                snprintf(connbuf,sizeof connbuf," | applied=%ld lag=%ld%s", applied, lag, interleave ? "" : " (interleave off)");
            } else snprintf(connbuf,sizeof connbuf," | connect deferred (no UTXO engine in this process)");
            /* in flight = heights the workers have CLAIMED above the stored
             * frontier, less the chunks parked in the retry ring (claimed,
             * held by nobody). It used to be the holes below the tip, which
             * the in-order committer (2026-09-08) keeps at zero by
             * construction: every run since, 33 and 34 included, printed
             * "in flight 0" for seven hours (2026-10-05). */
            long inflight = 0;
            { long claimed = next_claim[DLC_CTL_CLAIM];
              long retry = next_claim[DLC_CTL_RETRY_HEAD] - next_claim[DLC_CTL_RETRY_TAIL]; if(retry < 0) retry = 0;
              inflight = claimed - present - retry * g_dlc_chunk; if(inflight < 0) inflight = 0; }
            fprintf(stderr,"[dlc] == elapsed %s | eta %s | overall: %ld/%ld stored (%.2f%% of real tip) | in flight %ld of window %ld through %ld (%s, %.2f%% landed)%s ==\n",
                    elapsed, etabuf, present, end_h+1, overall_pct, inflight, g_dlc_window, cur_tip, gapbuf, span_pct, connbuf);
        }
        /* 2026-09-08: the tick's seven dashed lines became ONE, printed at the
         * end of the tick when every number exists (recv, write, floor,
         * median, bans, events); run 16 wrote 17,000 of those lines in
         * eight hours. The peer table prints every 30th tick (5 min). */
        long d_ro=0, d_wa=0, d_he=0, d_fa=0, d_ab=0, t_ro=0, t_wa=0, t_he=0, t_fa=0, t_ab=0;
        { static long tick_no = 0; tick_no++;
          t_ro=next_claim[DLC_CTL_N_ROTATE]; t_wa=next_claim[DLC_CTL_N_WAIT]; t_he=next_claim[DLC_CTL_N_HELP]; t_fa=next_claim[DLC_CTL_N_FAIL]; t_ab=next_claim[DLC_CTL_N_ABANDON];
          static long p_ro=0, p_wa=0, p_he=0, p_fa=0, p_ab=0;
          d_ro=t_ro-p_ro; d_wa=t_wa-p_wa; d_he=t_he-p_he; d_fa=t_fa-p_fa; d_ab=t_ab-p_ab;
          p_ro=t_ro; p_wa=t_wa; p_he=t_he; p_fa=t_fa; p_ab=t_ab;
          dlc_table_this_tick = (tick_no % 30 == 1);
        }
        if(dlc_table_this_tick) fprintf(stderr,"[dlc] -- peer status (%d/%d worker(s) active) --\n", alive, nw);
        double tick_total_bytes=0.0, tick_total_write_bytes=0.0;
        /* the pool's median rate from LAST tick, for the relative floor: one
         * tick of lag is nothing against a 10 s tick and a 3-tick streak */
        double median_bps = 0.0;
        { double v[64]; int nv = 0;
          for(int w=0;w<nw;w++) if(kids[w]!=0 && prev_rchar[w] > 0) v[nv++] = stats[w].last_bw_bps;   /* only workers with a real reading */
          /* the pool's occupancy, for the tick line: the share of all worker
           * wall-clock spent blocked in the socket read. This is the number
           * that answers "would more peers help?" -- if the pool is 5% idle
           * the peers are filling the pipe and only more of them can help; if
           * it is 30% idle the slots are held by peers that cannot. */
          { long long sw=0, sl=0;
            for(int w2=0;w2<nw;w2++){ sw += stats[w2].wait_ms; sl += stats[w2].wall_ms; }
            g_dlc_pool_idle_pct = sl > 0 ? (long)((sw*100)/sl) : -1; }
          for(int i=1;i<nv;i++){ double x=v[i]; int j=i-1; while(j>=0 && v[j]>x){ v[j+1]=v[j]; j--; } v[j+1]=x; }
          if(nv > 0) median_bps = v[nv/2]; }
        double floor_bps = dlc_effective_floor(median_bps);
        for(int w=0;w<nw;w++) stats[w].pool_median_bps = median_bps;   /* published for the workers' boundary rotation */
        /* a replacement exists? (2026-09-10: rotation and the rate floor act only then) */
        int free_peers = 0; for(int q=0;q<nlive;q++) if(!claimed[q] && !banned[q]) free_peers++;
        next_claim[DLC_CTL_FREE_PEERS] = free_peers;
        /* publish the workers' peers for getpeerinfo / getnettotals (2026-09-08) */
        if(g_node_status){
            dlc_publish_dlpeers(stats, kids, nw);
            g_node_status->dl_bytes_total = (long long)cumulative_bytes;
            /* the aggregate state bmcgetdownloadinfo serves (2026-09-10) */
            g_node_status->dl_active          = 1;
            /* -1, not 0, before the first chunk completes: the shared table is
             * zeroed at creation, and a zero here reads as "0% idle", which is
             * the most confident possible claim from a node that has measured
             * nothing. */
            g_node_status->dl_workers         = nw;
            g_node_status->dl_pool            = nlive;
            { int nb = 0; for(int q = 0; q < nlive; q++) if(banned[q]) nb++; g_node_status->dl_banned = nb; }
            g_node_status->dl_free_peers      = free_peers;
            g_node_status->dl_window          = g_dlc_window;
            g_node_status->dl_first_hole      = next_claim[DLC_CTL_FIRST_HOLE];
            g_node_status->dl_claim           = next_claim[DLC_CTL_CLAIM];
            g_node_status->dl_applied         = next_claim[DLC_CTL_APPLIED];
            g_node_status->dl_end_h           = end_h;
            g_node_status->dl_staged          = next_claim[DLC_CTL_STAGED];
            g_node_status->dl_stall_timeout_s = g_dlc_stall_timeout_s;
            g_node_status->dl_stall_evictions = next_claim[DLC_CTL_N_STALL];
            g_node_status->dl_median_bps      = (long long)median_bps;
            g_node_status->dl_pool_idle_pct   = (int)g_dlc_pool_idle_pct;
        }
        for(int w=0;w<nw;w++){
            long b=stats[w].blocks; long blkrate=(long)((double)(b-prev_blocks[w])/tick_s);
#ifdef __APPLE__
            /* the helper's published wire_recv (dl_wire_note) stands in for
             * its rchar; dlc_proc_wbytes_darwin keeps the disk side */
            long rc=kids[w]!=0 ? (long)stats[w].wire_recv : -1;
            long wc=kids[w]!=0 ? dlc_proc_wbytes_darwin(opid[w]) : -1;
#else
            long rc=kids[w]!=0 ? dlc_proc_rchar(opid[w]) : -1;
            long wc=kids[w]!=0 ? dlc_proc_wbytes(opid[w]) : -1;
#endif
            char bw[16]="--"; double byte_rate=-1.0;
            if(rc>=0){
                if(prev_rchar[w]>0){
                    double delta=(double)(rc-prev_rchar[w]);
#ifdef __APPLE__
                    if(delta<0){ prev_rchar[w]=0; delta=(double)rc; }   /* peer rotation: the counter restarted */
#endif
                    tick_total_bytes+=delta;
                    byte_rate=delta/tick_s;
                    dlc_fmt_rate(bw,sizeof bw,byte_rate);
                    stats[w].last_bw_bps=byte_rate; /* worker reads this to report why it got dropped */
                    stats[w].bytes_peer += (long long)delta;   /* the worker zeroes it when it changes peer */
                    /* EMA speed for the peer this worker HOLDS (alpha 0.5,
                     * half-life ~20s). held_idx is the same index the ban
                     * path uses; -1 means the worker never connected, and a
                     * first sample (prev_rchar==0) is skipped -- delta from 0
                     * would be the whole lifetime, not a 10s rate. */
                    long hi=stats[w].held_idx;
                    if(hi>=0 && hi<nlive && prev_rchar[w]>0)
                        ema[hi] = 0.5*ema[hi] + 0.5*byte_rate;
                }
                prev_rchar[w]=rc;
            }
            if(wc>=0){
                if(prev_wbytes[w]>0) tick_total_write_bytes+=(double)(wc-prev_wbytes[w]);
                prev_wbytes[w]=wc;
            }
            /* this tick's time at the full window: not the peer's to answer for */
            double waited_s=0.0;
            { long long ww=stats[w].win_wait_ms;
              if(ww>=prev_winwait[w]) waited_s=(double)(ww-prev_winwait[w])/1000.0;
              else waited_s=(double)ww/1000.0;                         /* a new worker in the slot: its counter restarted */
              /* (the worker adds each 200 ms sleep as it ends: at most one sleep late) */
              if(waited_s>tick_s) waited_s=tick_s;
              prev_winwait[w]=ww; }
            char flag[48]="";
            if(kids[w]!=0 && byte_rate>=0.0){
                if(!g_dlc_core && median_bps > 0.0 && dlc_replace_allowed(free_peers) && dlc_dead_weight_judged(byte_rate, b-prev_blocks[w], floor_bps, tick_s, waited_s)){   /* Core has no rate floor */
                    dead_ticks[w]++;
                    if(dead_ticks[w]>=g_cfg.dead_weight_ticks){
                        long bidx = stats[w].held_idx;
                        /* Three outcomes, and the log line has to say WHICH:
                         * this message read "peer BANNED" unconditionally,
                         * including on the min_usable floor path where no ban
                         * happens, so the log claimed bans that were never
                         * applied. */
                        const char* why = "kept";
                        if(bidx>=0 && bidx<nlive && node_config_is_manual(live[bidx])){
                            /* addnode/connect peers are MANUAL connections:
                             * Core never auto-evicts them, and banning one
                             * would drop a peer the operator pinned -- or,
                             * under connect=, empty the pool outright. Rotate
                             * the worker off it, but leave it selectable. */
                            why = "manual";
                        }
                        else if(bidx>=0 && bidx<nlive && !banned[bidx]){
                            int usable=0; for(int q=0;q<nlive;q++) if(!banned[q]) usable++;
                            if(usable > g_cfg.min_usable_peers){ banned[bidx]=1; nbanned++; why="BANNED"; }
                            /* else: at the floor -- still kill the worker so it
                             * rotates to a different peer, but keep this one
                             * selectable. A slow peer beats no peer. */
                            else why = "floor";
                        }
                        kill(opid[w],SIGUSR1);
                        /* The kill itself means this peer failed the speed
                         * test, banned or not (manual/floor keeps it
                         * selectable). Decay its EMA hard -- *0.25 -- so a
                         * re-scan (amnesty included, or next run via the
                         * persisted file) sees it degraded, not still fast. */
                        if(bidx>=0 && bidx<nlive) ema[bidx] = ema[bidx]*0.25;
                        dead_ticks[w]=0;
                        snprintf(flag,sizeof flag," [early-kill, last %s, peer %s]",bw,why);
                    }
                } else dead_ticks[w]=0;
            }
            /* live progress toward THIS worker's next early-kill -- updates
             * every 10s tick as dead_ticks climbs, so it's visible in real
             * time as a connection starts trending dead, not just after a
             * kill has already happened (a historical per-kill tally only
             * changes once a drop actually fires, which can take a while to
             * show up at all). Resets to nothing once healthy or just cut. */
            char dragbuf[48]="";
            if(dead_ticks[w]>0) snprintf(dragbuf,sizeof dragbuf," (Dragging: %d of %d)",dead_ticks[w],g_cfg.dead_weight_ticks);
            /* idle% = of this worker's chunk wall-clock, the share spent blocked
             * in the socket read. Low means the peer is filling the pipe and
             * more peers is the only lever; high means the peer cannot, and the
             * worker is holding a slot it is not using. */
            char idlebuf[32]="";
            if(stats[w].wall_ms > 0){
                long pc=(long)((stats[w].wait_ms*100)/stats[w].wall_ms);
                if(pc<0) pc=0;
                if(pc>100) pc=100;
                snprintf(idlebuf,sizeof idlebuf," idle=%d%%", (int)pc);   /* 0..100, so int: %ld made the compiler reserve 19 digits */
            }
            if(dlc_table_this_tick) fprintf(stderr,"[dlc]   w%d %-21s chunks=%-4ld blocks=%-6ld (+%ld blk/s, %s%s)%s%s%s\n",
                    w, stats[w].peer[0]?(const char*)stats[w].peer:"(connecting)",
                    stats[w].chunks, b, blkrate, bw, idlebuf, kids[w]==0?" [done]":"", flag, dragbuf);
            prev_blocks[w]=b;
        }
        {
            cumulative_bytes+=tick_total_bytes;
            cumulative_write_bytes+=tick_total_write_bytes;
            char idlepool[32]="";
            if(g_dlc_pool_idle_pct >= 0) snprintf(idlepool,sizeof idlepool," | pool idle %d%%", (int)(g_dlc_pool_idle_pct > 100 ? 100 : g_dlc_pool_idle_pct));
            char totbuf[16], aggbuf[16], cumbuf[16], wtotbuf[16], waggbuf[16], wcumbuf[16];
            dlc_fmt_bytes(totbuf,sizeof totbuf,tick_total_bytes);
            dlc_fmt_rate(aggbuf,sizeof aggbuf,tick_total_bytes/tick_s);
            dlc_fmt_bytes(cumbuf,sizeof cumbuf,cumulative_bytes);
            dlc_fmt_bytes(wtotbuf,sizeof wtotbuf,tick_total_write_bytes);
            dlc_fmt_rate(waggbuf,sizeof waggbuf,tick_total_write_bytes/tick_s);
            dlc_fmt_bytes(wcumbuf,sizeof wcumbuf,cumulative_write_bytes);
            /* two genuinely different numbers, shown separately rather than
             * conflated into one "aggregate": network-received (rchar) is
             * NOT the same as disk-written (write_bytes) -- index.dat's
             * sparse-block allocation, filesystem journaling, and local
             * header/index re-reads all add disk I/O the network figure
             * never sees, so disk growth normally runs ahead of it. */
            (void)totbuf; (void)cumbuf; (void)wtotbuf; (void)wcumbuf;   /* folded into the one dashed line below */
            /* the per-tick numbers above are a noisy 10s snapshot -- this is
             * the stable figure: total bytes / total elapsed time since
             * dl_catchup started, so it settles down over the run instead
             * of bouncing with whichever peers happen to be fast or slow
             * in any given 10s window. */
            long elapsed_secs=(long)(time(NULL)-catchup_start); if(elapsed_secs<1) elapsed_secs=1;
            char avgrbuf[16], avgwbuf[16];
            dlc_fmt_rate(avgrbuf,sizeof avgrbuf,cumulative_bytes/(double)elapsed_secs);
            dlc_fmt_rate(avgwbuf,sizeof avgwbuf,cumulative_write_bytes/(double)elapsed_secs);
            /* floor and median: on the one dashed line below */
            /* nbanned counts ban EVENTS, and the workers' amnesty path clears
             * banned[] without decrementing it -- so this used to print
             * "715 of 119", more bans than peers. Report both truthfully:
             * how many are banned RIGHT NOW (scan the shared array the workers
             * actually read) and how many ban events there have been. */
            long cur = 0; for(int q = 0; q < nlive; q++) if(banned[q]) cur++;
            { extern int peer_no_witness_count(void); extern unsigned long long peer_no_witness_skips(void);
              static int last_nowit = 0; int nw_now = peer_no_witness_count();
              if(nw_now != last_nowit){ last_nowit = nw_now;              /* only when the count changes */
                  fprintf(stderr,"[dlc] -- %d peer(s) dropped for lacking NODE_WITNESS; %llu redial(s) skipped since --\n", nw_now, peer_no_witness_skips()); } }
            fprintf(stderr,"[dlc] -- recv %s (avg %s)%s | write %s (avg %s) | floor %.1f KB/s (median %.1f) | banned %ld/%d%s | free peers %d | staged %ld commit %ld cursorhelp %ld | stall evictions %ld (timeout %ld s, %ld unanswered, %ld reassigned) | events %ld rot %ld wait %ld help %ld fail %ld abandon (run %ld/%ld/%ld/%ld/%ld) --\n",
                    aggbuf, avgrbuf, idlepool, waggbuf, avgwbuf, floor_bps/1024.0, median_bps/1024.0, cur, nlive,
                    nbanned == cur ? "" : " (amnesty active)", free_peers, next_claim[DLC_CTL_STAGED], next_claim[DLC_CTL_N_COMMIT], next_claim[DLC_CTL_N_CURSOR_HELP],
                    next_claim[DLC_CTL_N_STALL], g_dlc_stall_timeout_s, next_claim[DLC_CTL_N_UNANSWERED], next_claim[DLC_CTL_N_REASSIGNED], d_ro, d_wa, d_he, d_fa, d_ab, t_ro, t_wa, t_he, t_fa, t_ab);
        }
    }
    dlc_drain_committer(next_claim);            /* a no-op when the loop's last reap already drained it */
    g_dlc_kids = NULL; g_dlc_nw = 0;            /* the reject hook's stop is a no-op again */
    if(g_node_status){ g_node_status->n_dlpeers = 0; g_node_status->dl_active = 0; }   /* the download is over: its peers leave getpeerinfo (the byte total stays) */
    /* One more pass now that every helper has exited: the blocks that landed
     * between the last connect pass and the last reap (up to a chunk per
     * helper) are connected here, budget-bounded like any pass, so the lag
     * at the download gate is what one pass leaves, not a tick's worth of
     * download. The rotation's drain still owns whatever remains. */
    if(interleave && !g_shutdown_requested){
        long done = utxo_live_catchup_bounded(store_buf, g_dlc_connect_budget_ms, 1);
        if(done > 0){ conn_total += done; dl_new_block_choke(); }
    }
    /* B8: the last chunks' records, so the download gate leaves chainwork.dat
     * at the archive tip and the rotation's sync has nothing cold to read */
    if(g_reorg_ok && !g_shutdown_requested){
        store_reload(store_buf);
        long cw = reorg_chainwork_sync(store_buf, 0);
        if(cw < 0) fprintf(stderr,"[chainwork] sync failed at the download gate -- fork choice is DEGRADED until the rotation's sync recovers\n");
        else cw_total += cw;
        fprintf(stderr,"[dlc] chainwork in step with the archive at the download gate: %ld record(s) appended during the download\n", cw_total);
    }
    ixw_catchup_stop("the download is over: the tip's blocks are indexed inline");   /* drains the ring first; the writers re-read their state */
    if(interleave) fprintf(stderr,"[dlc] connected %ld block(s) during the download; connected tip %ld (the rotation drains the rest); idle waits cut short %ld (B9)\n",
                           conn_total, utxo_live_applied_height(), g_dlc_n_idle_cut);
    long total=*done_count;
    /* Remember who actually produced blocks. A peer that delivered is worth
     * trying first next boot; the address book alone only records that an IP
     * was once seen, which is why every restart re-probed ~2,000 aged entries
     * and rediscovered the same handful from scratch. Recorded from the live
     * stats, and only for peers with blocks>0 -- being reachable is not the
     * same as being useful.
     *
     * The worker's held_idx is live[]'s index; EMA is indexed the same way,
     * and live[i]==pool[k] via the probe's own k order (see the comment at
     * the probe loop), so the speed figure travels back out with the peer
     * into peers.good as "ip\tema_kbps" -- run N+1 seeds its EMA from it.
     *
     * BUG FIX (2026-08-19): this block used to run AFTER the munmap(stats)
     * below, reading stats[w] through an already-unmapped pointer -- a real
     * use-after-unmap. Confirmed against a real production SIGSEGV: dmesg's
     * fault timestamp landed ~1.5s after the final "[dlc]" status tick, and
     * the "[dlc] catch-up done" line below never printed -- exactly what a
     * crash reading unmapped memory right after the loop exits looks like.
     * Must run BEFORE stats (and friends) are unmapped. */
    {
        /* Persist the good list (pool[nadd..nadd+ngood), the entries loaded
         * from last run's peers.good) that survived the liveness probe, each
         * with its measured EMA.
         *
         * The deliverer criterion (some worker holds this peer and delivered
         * blocks>0, i.e. the old stats[w].peer rule) is only SOUND when there
         * is exactly one pool entry per live IP: claimed[] guarantees a worker
         * never shares a peer, but a bare-ip pool entry and the same ip:port
         * from the book are TWO live slots, and a worker could hold A while
         * the credit landed on entry B. So the EMA attached to a good peer is
         * taken from EVERY live slot with the same IP, worst case: if the
         * worker holding that IP was rotated off it (held_idx moved on), the
         * seed value from last run is re-emitted instead of a made-up number.
         * (An IP-based match is right wherever a slot matches: a banned slot
         * can never be a worker's held slot, and the same IP elsewhere in
         * live[] is either the same peer under a second port or dead.) */
        static char good[64][DL_POOL_SLOT]; static double good_e[64]; int ng=0;
        for(int j=0;j<ngood && ng<64;j++){
            const char* gi=pool[nadd+j];
            int ip4=0; unsigned gip=pool_ipv4(gi,&ip4);
            if(!gip) continue;                          /* not a dialable IPv4 -- cannot track EMA */
            long bi=-1; int held_delivered=0;
            for(int i=0;i<nlive;i++){
                int p2=0; unsigned ip=0;
                if(!dlc_parse_peer(live[i],&ip,&p2) || ip!=gip) continue;
                if(bi<0) bi=i;
                for(int w=0; w<nw; w++)
                    if(stats[w].held_idx==i && stats[w].blocks>0){ held_delivered=1; break; }
            }
            if(bi<0) continue;                          /* did not survive the probe: not live this run */
            good_e[ng] = held_delivered ? ema[bi] : good_ema[nadd+j];  /* fresh reading, else carry last run's seed */
            strncpy(good[ng],gi,63); good[ng][63]=0; ng++;
        }
        dl_save_good_peers_ema(good, good_e, ng);
    }
    munmap((void*)next_claim,DLC_CTL_BYTES); munmap((void*)done_count,sizeof(long));
    munmap((void*)stats,sizeof(dlc_stat_t)*(size_t)nw);
    munmap((void*)claimed,sizeof(int)*(size_t)nlive);
    munmap((void*)banned,sizeof(int)*(size_t)nlive);
    munmap((void*)ema,sizeof(double)*(size_t)nlive);
    fprintf(stderr,"[dlc] catch-up done: %ld new blocks written\n", total);
    return total;
}

/* UTXO catch-up health: consecutive post-recovery failures, and the earliest
 * time we may retry. Zero streak == healthy. See the catch-up block below. */
static long      utxo_fail_streak  = 0;
static long long utxo_retry_at_ms  = 0;

#include "main_tx_choke.h"

static void serve_download_worker(const char* dir, const char* peers[], int pool_len, int out_port){
    wd_beat();
    signal(SIGPIPE, SIG_IGN);
    signal(SIGCHLD, SIG_IGN);
#ifdef __APPLE__
    { struct sigaction sa; memset(&sa, 0, sizeof sa);
      sa.sa_sigaction = dlc_crash_handler; sa.sa_flags = SA_SIGINFO;
      sigaction(SIGSEGV, &sa, NULL); sigaction(SIGBUS, &sa, NULL);
      sigaction(SIGILL,  &sa, NULL); sigaction(SIGSYS, &sa, NULL);
      sigaction(SIGFPE,  &sa, NULL); sigaction(SIGABRT, &sa, NULL); }
#endif
    signal(SIGTERM, handle_shutdown_signal);
    signal(SIGINT, handle_shutdown_signal);
    /* Let the (multi-hour, during bulk replay) utxo_live_catchup loop see the
     * flag too, so SIGTERM stops it at the next block boundary instead of
     * systemd's 90s TimeoutStopSec SIGKILLing this worker mid-block --
     * which happened on every stop/restart until 2026-08-22 and once landed
     * between a block's WAL writes and its checkpoint (height 318148). */
    utxo_live_set_shutdown_flag(&g_shutdown_requested);
    { extern void utxo_live_set_apply_cap(long); utxo_live_set_apply_cap(g_cfg.stopatheight); }   /* -stopatheight: connect nothing above it */
    { extern void rpc_node_set_shutdown_flag(const volatile sig_atomic_t*);
      rpc_node_set_shutdown_flag(&g_shutdown_requested); }   /* the mempool reload must yield to SIGTERM */
    /* 2026-09-10: the dial memory was created by the parallel downloader only,
     * so this worker's legs dialled without one: every failure line read "not
     * dialled again for 0 min" and the same dead host was tried every 30 s.
     * The memory is MAP_SHARED so the helpers' notes land in it too. */
    if(!g_dialmem){
        void* dm = mmap(NULL, dialmem_bytes(DIALMEM_CAP), PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
        if(dm != MAP_FAILED){ dialmem_init(dm, DIALMEM_CAP); g_dialmem = (dm_table_t*)dm; }
    }
    /* Reload a fresh store state rather than inherit the parent's possibly-
     * stale in-memory idx_len/pos (fork COW is not safe for a growable
     * store -- see the unified_ibd comments on re-initialising per
     * process). NOTE: this process is NOT the sole block writer -- an
     * inbound serve child can also append a pushed block via .do_block; both
     * paths go through idxscan_append_locked (flock-guarded, atomic-height-
     * under-lock) so they can't collide, see that function's header comment
     * in bitcoin_idxscan.asm. */
    if(chdir(dir) != 0){ fprintf(stderr,"[dlc] FATAL: cannot chdir to the datadir %s: %s\n", dir, strerror(errno)); _exit(2); }
    /* ZMQ publisher binds HERE, in the worker, because a PUB socket's
     * subscriber fds are per-process and only this process can write to them.
     * Binding is non-fatal: a busy port must not stop the node syncing. */
    /* the per-topic high-water marks (messages per subscriber queue) before
     * the first subscriber can connect, not after the archive reload */
    { extern void zmq_pub_set_hwm(const int*); zmq_pub_set_hwm(g_cfg.zmq_hwm); }
    if (g_cfg.zmq_hashblock[0]) zmqpub_add("hashblock", g_cfg.zmq_hashblock);
    if (g_cfg.zmq_hashtx[0])    zmqpub_add("hashtx",    g_cfg.zmq_hashtx);
    if (g_cfg.zmq_rawblock[0])  zmqpub_add("rawblock",  g_cfg.zmq_rawblock);
    if (g_cfg.zmq_rawtx[0])     zmqpub_add("rawtx",     g_cfg.zmq_rawtx);
    if (g_cfg.zmq_sequence[0])  zmqpub_add("sequence",  g_cfg.zmq_sequence);
    /* Subscriber servicing runs on its own thread from here on, so no hot
     * loop in this worker ever walks the subscriber list (audit finding 8).
     * Non-fatal: if the thread cannot start, publishing still works and the
     * failure is logged -- only new subscribers would fail to connect. */
    { extern int zmqpub_start(void);
      if (zmqpub_active()) zmqpub_start(); }
    /* ...and this process's own accepts -- nearly all of them, a
     * mempool.dat reload included -- publish as they are staged, not a
     * rotation later through a ring they would lap (daemon/zmq_notify.c). */
    { extern void zmqn_set_publisher(void);
      if (zmqpub_active()) zmqn_set_publisher(); }
    fprintf(stderr,"[dl] worker: reloading chain archive...\n");
    phase_timer_t dl_load_pt; phase_start(&dl_load_pt);
    { long ni = invset_load("invalid.dat"); if(ni) fprintf(stderr, "[chain] invalid.dat: %ld operator-invalidated block(s)\n", ni);   /* CC-10 */
      reorg_set_invalid_fn(invset_has); g_txoq_store = store_buf; }
    { extern void* g_cmpct_hook_type; extern void* g_cmpct_hook_cmpct; extern void* g_cmpct_hook_blocktxn;   /* CC-2: bitcoind.asm reaches the receive side through these */
      /* 2026-09-09: bmc.cmpctrecv is gone -- a compact block that reconstructs badly falls back to a full one, as Core, so no valve is needed */
      g_cmpct_hook_type = (void*)cmpct_getdata_type; g_cmpct_hook_cmpct = (void*)cmpct_recv_cmpctblock; g_cmpct_hook_blocktxn = (void*)cmpct_recv_blocktxn; }
      { extern void* g_cmpct_hook_fallback; extern void cmpct_recv_note_fallback(void); g_cmpct_hook_fallback = (void*)cmpct_recv_note_fallback; }
      { extern void (*txrelay_on_pong)(int, const unsigned char*); txrelay_on_pong = leg_on_pong;
        /* before any pass helper forks: they inherit the mapping (daemon/inflight.h) */
        { inflight_t* sh = inflight_shared(); if(sh) g_inflight_p = sh; else { inflight_init(&g_inflight); fprintf(stderr, "[dl] the in-flight block table could not be shared (mmap failed): pass helpers will not see each other's claims\n"); } }
        g_block_fetch_hook = (void*)block_fetch_gate; }
      { extern void* g_block_ctx_hook; g_block_ctx_hook = (void*)hdr_accept_check; }   /* P2P-1: the pass's block passes Core's header rules before it is stored */
      { extern void (*txrelay_on_block_inv)(int, const unsigned char*); extern void (*txrelay_on_headers)(int, const unsigned char*, unsigned long);
        extern long (*txrelay_on_cmpctblock)(int, const unsigned char*, unsigned long); extern long (*txrelay_on_blocktxn)(int, const unsigned char*, unsigned long); extern long (*txrelay_on_block)(int, const unsigned char*, unsigned long);
        txrelay_on_block_inv = leg_on_block_inv; txrelay_on_headers = leg_on_headers; txrelay_on_cmpctblock = leg_on_cmpctblock; txrelay_on_blocktxn = leg_on_blocktxn; txrelay_on_block = leg_on_block;
        extern void (*txrelay_on_sendcmpct)(int, const unsigned char*, unsigned long); txrelay_on_sendcmpct = leg_on_sendcmpct;
        extern void (*txrelay_on_feefilter)(int, const unsigned char*, unsigned long); txrelay_on_feefilter = leg_on_feefilter;
        extern void (*txrelay_on_addr_stats)(int, long, long); txrelay_on_addr_stats = leg_on_addr_stats;
        extern void (*txrelay_on_tx_accepted)(int); txrelay_on_tx_accepted = leg_on_tx_accepted;
        extern void (*txrelay_on_inv_sent)(int, unsigned, int); txrelay_on_inv_sent = leg_on_inv_sent; }   /* 2026-09-10: Core's shape at the tip */
      { extern int txrelay_classify_missing(const unsigned char*, unsigned long); extern void cmpct_recv_set_classifier(int (*)(const unsigned char*, unsigned long));
        cmpct_recv_set_classifier(txrelay_classify_missing); }   /* row 5: where the block's missing transactions went */   /* 2026-09-09: pings and one request per block */   /* 2026-09-09: the full-block fallback is counted on the [cmpct] line */
    if(store_reload(store_buf)!=1){ fprintf(stderr,"[dl] store_reload failed\n"); _exit(1); }
    fprintf(stderr,"[dl] worker: chain archive reloaded: tip=%d (%.2fs)\n",
            *(int*)(store_buf+24), phase_elapsed(&dl_load_pt));
    /* Single-writer live UTXO instance: this worker is the sole process that
     * ever calls utxo_lsm_put/del (inbound serve children only ever get a
     * read-only utxo_lsm_reload() snapshot). Non-fatal on failure -- block
     * sync/relay must keep working even if UTXO tracking can't start. */
    /* Verify the archive BEFORE any UTXO work. An append-only store cannot
     * notice that a mid-sync locator collapse made a peer re-serve from
     * genesis onto our tail, so a corrupt archive used to flow straight into
     * the UTXO set and be reported as success. Detect it (duplicate block
     * hashes are never valid on a real chain) and self-repair by truncating
     * to the last good height, letting normal sync re-download from there. */
    /* -reindex-chainstate: drop the persisted UTXO set so it is rebuilt from
     * the archive by the normal catch-up path. Runs BEFORE the archive scan
     * because the scan's own repair path may also drop it, and doing it twice
     * would be wasted work rather than harmful.
     *
     * ONE-SHOT. Core treats -reindex-chainstate as a request, not a mode, and
     * so must this: a node left with the flag in bitcoin.conf would wipe and
     * rebuild its UTXO set on EVERY restart -- hours of work, silently, with
     * the operator seeing only a slow start. The flag is consumed by writing
     * a marker, and refused on the next boot unless the operator removes it. */
    if (CFG_REINDEX_CHAINSTATE()){
        struct stat rst;
        if (stat("reindex_chainstate.done", &rst) == 0){
            fprintf(stderr,
                "[reindex] reindex-chainstate is still set in the config but was "
                "already carried out (reindex_chainstate.done exists) -- ignoring. "
                "Remove the option, and delete that marker if you truly want another rebuild.\n");
        } else {
            long dropped = archive_drop_utxo_state();
            fprintf(stderr,"[reindex] reindex-chainstate: dropped %ld UTXO state file(s); "
                           "the set will rebuild from the archive\n", dropped);
            FILE* mk = fopen("reindex_chainstate.done", "w");
            if (mk){ fprintf(mk, "reindex-chainstate carried out\n"); fclose(mk); }
            else fprintf(stderr,"[reindex] WARNING: could not write reindex_chainstate.done -- "
                                "the rebuild would repeat on the next restart\n");
        }
    }

    int archive_ok;
    {
        /* ONE scan: it walks every index record through a ~1M-entry hash
         * table, so this is not something to run twice per boot. */
        int av = archive_verify_and_repair(store_buf, 1 /* repair */);
        archive_ok = (av >= 0);
        if(av == 0){
            /* Truncated: any persisted UTXO applied-height now refers to
             * heights that no longer exist, so the UTXO set must be rebuilt
             * from scratch rather than resumed against a shorter chain. */
            long dropped = archive_drop_utxo_state();
            fprintf(stderr,"[dl] archive was repaired -- dropped %ld UTXO state file(s) so the set rebuilds from a clean slate\n", dropped);
        } else if(av < 0){
            fprintf(stderr,"[dl] archive INTEGRITY CHECK FAILED and was not repaired -- continuing WITHOUT live UTXO tracking\n");
        }
    }

    { extern void addrself_init(unsigned short, int);
      /* -discover=0, or an -onlynet that names only anonymity networks,
       * means this node must not learn or announce its clearnet address at
       * all: that address is exactly what running behind Tor hides. */
      { extern void txrelay_set_status(void*); txrelay_set_status(g_node_status); }
      int may = g_cfg.listen && dialer_may_announce_clearnet();
      addrself_init((unsigned short)g_cfg.port, may);
      /* -externalip: the operator naming the reachable address directly */
      if (may && g_cfg.externalip[0]){
          bmc_addr_t ex;
          extern int addrself_set_external(const unsigned char*);
          if (bmc_addr_from_string(&ex, g_cfg.externalip) && ex.net == BMC_NET_IPV4 && addrself_set_external(ex.addr))
              fprintf(stderr,"[addrself] announcing the configured externalip %s:%u\n", g_cfg.externalip, (unsigned)g_cfg.port);
          else
              fprintf(stderr,"[config] externalip=%s is not a usable IPv4 address -- ignoring\n", g_cfg.externalip);
      }
      if (g_cfg.listen && !may)
          fprintf(stderr,"[addrself] not announcing our address: %s\n",
                  g_cfg.discover ? "onlynet excludes clearnet" : "discover=0"); }
    /* transports for the non-IPv4 networks (SOCKS5 to tor, SAM to i2pd).
     * Cheap and silent when nothing is configured. */
    dialer_init();
    /* -privatebroadcast (Core v30 init.cpp): refuse to run it without a way to
     * reach Tor or I2P, or alongside connect= (it must dial random peers); warn
     * when proxyrandomize=0 would let circuits be correlated. */
    if (g_cfg.privatebroadcast){
        int tor = dialer_net_reachable(BMC_NET_TORV3), i2p = dialer_net_reachable(BMC_NET_I2P);
        if (!tor && !i2p && !g_cfg.listenonion){
            fprintf(stderr, "[config] FATAL: private broadcast of own transactions requested (privatebroadcast=1), but none of Tor or I2P networks is reachable -- set onion=/proxy= or i2psam=, or drop the option\n");
            exit(1);
        }
        if (g_cfg.n_connect > 0)
            /* Core refuses this pairing because its private dials go through the
             * same connection budget connect= restricts. Ours dial the address
             * book directly, so the pairing works here; it is still worth a
             * loud note because the operator has restricted this node's peers
             * on purpose and private broadcast will talk to peers outside that
             * list. */
            fprintf(stderr, "[config] WARNING: privatebroadcast=1 with connect= (Core refuses this pairing): private broadcast connections go to randomly chosen Tor/I2P peers from the address book, outside the connect= list\n");
        if (!g_cfg.proxyrandomize)
            fprintf(stderr, "[config] WARNING: privatebroadcast=1 with proxyrandomize=0: Tor circuits for private broadcast connections may be correlated to other connections over Tor; set proxyrandomize=1 for maximum privacy\n");
        pb_queue_init();
        fprintf(stderr, "[privbcast] enabled: sendrawtransaction goes out over %s%s%sshort-lived connections, %d per transaction, and stays out of the mempool until heard back\n",
                tor ? "tor " : "", i2p ? "i2p " : "", (tor && dialer_proxy_configured()) ? "clearnet-via-proxy " : "", PB_NUM_PER_TX);
    }
    if (g_node_status){ g_node_status->pb_enabled = g_cfg.privatebroadcast ? 1 : 0; g_node_status->pb_reachable = pb_reachable_now() ? 1 : 0; g_node_status->pb_info[0] = 0; }
    { extern long undo_replay(long, bfi_undo_cb_t, void*);
      bfi_set_undo_replay(undo_replay);
      /* the address index consumes the same undo stream (spent prevout
       * scripts); registered the same way for the same link-layering reason */
      { extern void axt_set_undo_replay(long (*)(long, bfi_undo_cb_t, void*));
        axt_set_undo_replay(undo_replay); } }
    /* txid-index tail: establish coverage and close the gap between the
     * offline base build (or the previous run's tail) and the current tip.
     * After the archive verify -- a repair may have truncated heights the
     * tail would otherwise trust. No base index => logs once and disables. */
    /* 2026-09-19: each ONLY when its key asks for it, as Core builds an index
     * only under its option. Both used to boot on every node: run 27, with
     * txindex/coinstatsindex/blockfilterindex set and txospenderindex
     * absent (default 0), kept a txo-spender tail to ~600k and getindexinfo
     * listed it. A tail that is never booted appends nothing (its fd stays
     * -1: txit_on_block/tsp_on_block, the truncate and run-advance hooks all
     * return at once), creates no file, and the trailing builder is
     * configured disabled below. */
    if(archive_ok && g_cfg.txindex) txit_boot(store_buf);
    else if(archive_ok) fprintf(stderr, "[txindex] txindex=0 -- not maintaining the txid index\n");
    /* txo-spender index tail (Core -txospenderindex): same shape, same rules */
    if(archive_ok && g_cfg.txospenderindex) tsp_boot(store_buf);
    else if(archive_ok) fprintf(stderr, "[txospender] txospenderindex=0 -- not maintaining the txo-spender index\n");
    /* the live address index (EXTENSION) boots AFTER the UTXO engine below:
     * its backfill replays undo, which exists only for applied blocks */

    fprintf(stderr,"[dl] worker: loading live UTXO state...\n");
    phase_timer_t utxo_init_pt; phase_start(&utxo_init_pt);
    g_in_utxo_reload = 1;                       /* see handle_shutdown_signal */
    int utxo_live_ok = archive_ok ? utxo_live_init(dir) : 0;
    g_in_utxo_reload = 0;
    g_utxo_live_on = utxo_live_ok;             /* 3.1: node_public_tip() switches on this */
    dl_publish_connected_tip();
    /* live address index (EXTENSION -- Core has no such index): only when
     * the operator asked with addrindex=1. 2026-09-08: after the engine, and
     * capped at its applied height -- the archive is ahead of it at every
     * boot (a stop lands blocks it does not connect), and a backfill aimed at
     * the archive tip read undo the engine had not written yet and disabled
     * the index for the session, four boots in a row on production. */
    if(archive_ok && g_cfg.addrindex){
        extern void axt_set_applied_height(long (*)(void));
        if(utxo_live_ok) axt_set_applied_height(utxo_live_applied_height);
        axt_boot(store_buf);
    }
    /* Incident #48: mempool prevout resolution in THIS process must query
     * the live writer state, never a boot-latched snapshot of files the
     * writer keeps mutating (misses + garbage script lengths within
     * minutes). Injected before the first tx_accept use (the relay drain
     * and the sendrawtransaction channel both init lazily, later). Without
     * live UTXO tracking there is nothing coherent to resolve against, so
     * validation stays on its (unavailable-shaped) fallback and rejects. */
    if (utxo_live_ok){
        typedef long (*txacc_resolver_t)(const unsigned char*, unsigned long,
                                         unsigned long long*, unsigned long*,
                                         unsigned long*, const unsigned char**,
                                         unsigned long*);
        extern void tx_accept_set_resolver(txacc_resolver_t);
        extern long utxo_live_resolve(const unsigned char*, unsigned long,
                                      unsigned long long*, unsigned long*,
                                      unsigned long*, const unsigned char**,
                                      unsigned long*);
        extern void tx_accept_set_tip(long);
        tx_accept_set_resolver(utxo_live_resolve);
        tx_accept_set_tip(*(int*)(store_buf+24));
        /* Mined-tx pruning happens at the new-block choke point via
         * tx_accept_block_connect (Core removeForBlock: pool + policy graph
         * + conflict eviction + minfee decay gate). The earlier
         * utxo_live_set_mined_cb(serve_mined_prune) registration -- a plain
         * mpool_del that predated the policy-aware path by hours -- was
         * removed at the 2026-08-27 policy-parity merge as subsumed;
         * utxo_live.c keeps the (now unregistered) g_mined_cb plumbing. */

        /* Ghost-run repair BEFORE the coinstats index reads the set as truth
         * (it adopts its persisted state at the checkpoint height, or seeds
         * from a walk; either must see the repaired set). Catch-up used to do
         * this on its first call -- after the index had already looked. */
        { extern long utxo_live_recover_at_boot(void*);
          if (utxo_live_recover_at_boot(store_buf) < 0)
              fprintf(stderr, "[dl] WARNING: ghost-run repair failed at boot -- catch-up will refuse to apply\n"); }
        /* ---- coinstats index: continuous gettxoutsetinfo + a standing
         * cryptographic parity instrument. Observers feed it every coin
         * add/remove on the apply and reorg paths; it persists at the same
         * per-block durability point as the applied height. Seeding costs a
         * full walk (minutes) exactly once -- afterwards the persisted state
         * is adopted instantly on every clean boot. Seeded HERE, before the
         * catch-up loop starts writing, which is what makes the walk's
         * quiescence requirement hold by construction. */
        /* -coinstatsindex: the index has always run unconditionally. An
         * operator who does not want the write amplification had no way to
         * say so; now they do, and getindexinfo stops advertising an index
         * that is deliberately off. */
        /* the trailing index builders (2026-09-16), each enabled by its own
         * key. They were configured INSIDE the coinstatsindex branch below,
         * so coinstatsindex=0 silently left txindex, txospenderindex and the
         * address history with no builder at all (2026-09-19). */
        dl_index_trail_configure(dir);
        if (!g_cfg.coinstatsindex)
            fprintf(stderr,"[dl] coinstatsindex=0 -- not maintaining the coin statistics index\n");
        else {
            typedef void (*coin_fn)(const unsigned char*, unsigned int,
                                    unsigned long long, unsigned long long,
                                    unsigned long long, const unsigned char*,
                                    unsigned long);
            extern void utxo_live_set_coinstats(coin_fn, coin_fn,
                                                void (*)(const char*), void (*)(long));
            extern void undo_set_coin_observer(coin_fn);
            extern void csi_on_add(const unsigned char*, unsigned int,
                                   unsigned long long, unsigned long long,
                                   unsigned long long, const unsigned char*, unsigned long);
            extern void csi_on_remove(const unsigned char*, unsigned int,
                                      unsigned long long, unsigned long long,
                                      unsigned long long, const unsigned char*, unsigned long);
            extern void csi_invalidate(const char*);
            extern void csi_commit(long);
            extern int  csi_boot(long);
            extern int  csi_seed_from_walk(void*, void*, long);
            extern void* utxo_live_lst(void);
            extern void* utxo_live_table(void);
            extern long utxo_live_applied_height(void);
            { extern void csi_set_chain(long, int); csi_set_chain(g_chainp->halving_interval, !strcmp(g_chainp->name, "main")); }
            /* 2026-09-08: the history base repairs itself. The builder lives
             * beside this executable; the supervisor ticks at the heartbeat. */
            { extern void csi_hist_repair_configure(const char*, const char*, const char*, int, int);
              char exe[512], builder[600];
#ifdef __APPLE__
              /* /proc/self/exe does not exist on Darwin (osx port) */
              uint32_t xs = (uint32_t)sizeof exe;
              ssize_t n = _NSGetExecutablePath(exe, &xs) == 0 ? (ssize_t)strlen(exe) : -1;
#else
              ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
#endif
              if (n > 0){ exe[n] = 0; char* sl = strrchr(exe, '/'); if (sl) *sl = 0; snprintf(builder, sizeof builder, "%s/bmc_build_coinstats_hist", exe); }
              else snprintf(builder, sizeof builder, "bmc_build_coinstats_hist");
              csi_hist_repair_configure(builder, dir, g_chainp->name, g_cfg.coinstatshist_workers, g_cfg.coinstatshist_repair); }
            utxo_live_set_coinstats(csi_on_add, csi_on_remove, csi_invalidate, csi_commit);
            { extern void csi_on_block(long); extern void utxo_live_set_coinstats_block(void (*)(long)); utxo_live_set_coinstats_block(csi_on_block); }
            undo_set_coin_observer(csi_on_remove);
            long ah = utxo_live_applied_height();
            /* 2026-09-10: Core's shape in every mode. Core's coinstatsindex
             * folds each connected block off the validation thread; the
             * fold worker is that. The 2026-09-06 bulk-mode deferral (leave
             * the index invalid, seed it from one walk at the downshift)
             * predates the worker: it was written when the fold ran ON the
             * connect thread (~3 h of a fresh sync at 1.66 us an element).
             * Through the ring the connect thread pays a memcpy a coin and
             * the worker folds on its own core; the index and its history
             * rows exist from block 0, so a fresh sync ends with the
             * history base built, not with a walk and a rebuild. */
            extern int csi_worker_start(void);
            extern void utxo_live_flush_wait(void);
            if (!csi_boot(ah)){
                utxo_live_flush_wait();        /* plan B3: the walk reads the memtable and the runs; a frozen set must be in a run first */
                csi_seed_from_walk(utxo_live_lst(), utxo_live_table(), ah);
            }
            csi_worker_start();
        }
    }
    if(!archive_ok) fprintf(stderr,"[dl] refusing to build UTXO state on an archive that failed verification\n");
    if(!utxo_live_ok) fprintf(stderr,"[dl] utxo_live_init failed -- continuing WITHOUT live UTXO tracking\n");
    else fprintf(stderr,"[dl] worker: live UTXO state loaded (%.2fs)\n", phase_elapsed(&utxo_init_pt));

    /* ---- STAGE B: fork choice ------------------------------------------
     * Open chainwork.dat and bring it fully in step with index.dat. The
     * first run on an existing archive is the one-time backfill of every
     * already-stored height (each one costs an index read, an 80-byte header
     * read and one 16-byte record write); every later boot finds the file
     * already complete and this returns immediately. Doing the backfill here
     * rather than as a separate tool means the backfill path and the
     * steady-state path are literally the same tested function, and it is
     * resumable -- an interrupted backfill just continues next boot.
     *
     * A failure here disables reorg handling for this process but must not
     * stop the node: without chainwork we simply cannot compare chains, and
     * refusing to reorg is always the safe direction. */
    int reorg_ok = 0;
    if(reorg_chainwork_open(store_buf) != 1){
        fprintf(stderr,"[dl] chainwork open failed -- fork detection DISABLED for this process\n");
    } else {
        phase_timer_t cw_pt; phase_start(&cw_pt);
        long added = reorg_chainwork_sync(store_buf, 0);
        if(added < 0){
            fprintf(stderr,"[dl] chainwork backfill failed -- fork detection DISABLED for this process\n");
        } else {
            reorg_ok = 1; g_reorg_ok = 1;
            fprintf(stderr,"[dl] worker: chainwork in step with the archive (%ld record(s) backfilled, %.2fs)\n",
                    added, phase_elapsed(&cw_pt));
        }
    }
    /* Reorg handling additionally REQUIRES live UTXO tracking: disconnecting
     * a block means replaying its undo data against the live LSM, and the
     * undo data itself is only written by the live apply path. */
    if(reorg_ok && !utxo_live_ok){
        fprintf(stderr,"[dl] live UTXO tracking is off -- fork detection stays on but REORGS ARE DISABLED (no undo data)\n");
    }
    { extern void reorg_set_headers_truncate(void (*)(long)); reorg_set_headers_truncate(dl_headers_truncate_to);   /* 2026-09-09: the handoff rewinds the mirror too */
      extern void reorg_set_mirror_append(int (*)(const unsigned char*, long)); reorg_set_mirror_append(dl_mirror_append);
      extern void reorg_set_mirror_hash_at(int (*)(long, unsigned char*)); reorg_set_mirror_hash_at(dl_mirror_hash_at);
      extern int hdrtree_open(void); hdrtree_open(); }   /* the fork tree, from headers_forks.dat in the chain dir */
    reorg_set_index_rebuild(rebuild_hash_index_after_reorg);
    /* 3.3: a block that fails VALIDATION in catch-up is rejected through
     * dl_reject_block, not left in the archive as a fatal retry loop */
    { extern void utxo_live_set_reject_fn(long (*)(void*, long, const unsigned char[32], const char*));
      utxo_live_set_reject_fn(dl_reject_block); }
    { extern void utxo_live_set_mutated_fn(long (*)(void*, long, const unsigned char[32], const char*));
      utxo_live_set_mutated_fn(dl_drop_mutated_block); }   /* a mutated block is dropped and re-fetched, never marked */
    /* STO-7: hand reorg.c the SHARED mempool and the accept path's own policy
     * objects, so a completed reorg rebuilds the pool against the new branch
     * instead of leaving it holding transactions the new branch invalidated.
     * Deliberately after tx_policy_init has had a chance to run: if the policy
     * layer is not up (maxmempool=0, or the static per-process fallback with
     * no shared area) nothing is registered and reorg.c says so in its log
     * rather than reconciling against a half-built pool. */
    { extern void* mp_ext_area;
      extern int tx_accept_policy_view(void**, void**, unsigned*);
      static reorg_mempool_t rmp;
      void* pol = 0; void* pst = 0; unsigned pn = 0;
      if (mp_ext_area && tx_accept_policy_view(&pol, &pst, &pn)){
          rmp.mp = mp_ext_area; rmp.pol = pol; rmp.pol_state = pst; rmp.pol_n = pn;
          /* mempool_resolve_confirmed_utxo ignores this argument -- same
           * placeholder daemon/tx_accept.c passes on the accept path. */
          rmp.utxo_arg = (void*)1;
          reorg_set_mempool(&rmp);
          fprintf(stderr,"[reorg] mempool reconciliation armed (shared pool, policy capacity %u)\n", pn);
      } else {
          fprintf(stderr,"[reorg] mempool reconciliation NOT armed: no shared mempool/policy state in this process\n");
      }
    }
    /* ---- BOOTSTRAP + DISCOVER (seeds are bootstrap-only) ----
     * Real nodes use DNS seeds once to learn reachable peers, then connect to
     * those -- never downloading from the seeds themselves. We resolve each
     * seed-DNS hostname to its A-records (real, current node IPs), fold the
     * distinct v4 endpoints into the persisted amr book (peers.dat), then dial
     * up to 8 of those DISCOVERED peers for download. */
    ab2_t* ab = addr_book();
    if(ab){
        long disc = dl_bootstrap(ab, peers, pool_len);
        fprintf(stderr,"[boot] discovered +%ld peers (peers2.dat now %ld)\n", disc, (long)ab2_count(ab));
    } else {
        fprintf(stderr,"[boot] address book unavailable; falling back to seed list\n");
    }
    static char dle[64][DL_POOL_SLOT];
    int npool = dl_pool_from_book(ab, dle, 64);
    fprintf(stderr,"[boot] %d public peer candidate(s) in pool\n", npool);
    /* srcpool is the ADDRESS BOOK pool, and it is what every dial in this
     * worker must use -- the initial dial, the top-up, AND the re-dials.
     *
     * Until 2026-08-23 only the first two did. Every mux_next_peer() (then named mux_redial) was handed
     * `peers`/`pool_len`, which serve_download_worker receives from its sole
     * caller as `catchup_seeds` -- the six DNS seed HOSTNAMES. Legs die
     * routinely (peer timeouts, dropped sockets, the per-leg sync budget), and
     * each death replaced a real peer with a seed, so the node CONVERGED onto
     * the seeds the longer it ran. Observed on the first live boot: 217 seed
     * contacts, and log lines like
     *     [dl:3] seed.bitcoin.sipa.be connection dropped; re-dialing
     *     [mux:3] redialed -> dnsseed.bluematt.me
     * while 3,798 known-good peers sat unused in peers.dat.
     *
     * Wrong three ways: DNS seeds are a shared public resource that Core
     * queries only when its address manager is short; a seed hostname is a
     * name server and often not a full node at all, which is why those
     * sockets kept dropping; and a node that drifts onto six fixed hosts is
     * fragile and leaks its identity to them. This file's own header already
     * said "seeds are bootstrap-only ... never downloading from the seeds
     * themselves" -- the redial path just never honoured it. */
    const char* srcpool[64]; int nsrc=0;
    if(g_cfg.connect_only){
        /* connect= means these are the ONLY peers -- verbatim, bypassing the
         * public-IP book filter (which rightly drops loopback/RFC1918 from a
         * gossiped book, but an OPERATOR-NAMED peer may live there: a local
         * regtest Core is 127.0.0.1, and dl_pool_from_book's a==127 skip left
         * this worker permanently offline with 'no reachable connect= peers'
         * while the peer was up -- found on the first regtest live-follow). */
        for(int i=0;i<g_cfg.n_connect && nsrc<64;i++) srcpool[nsrc++]=g_cfg.connectn[i];
    } else {
        for(int i=0;i<npool && nsrc<64;i++) srcpool[nsrc++]=dle[i];
    }
    /* CC-4: Core anchors.dat -- the block-relay-only peers of the last run are
     * dialled first, as block-only again; the file is deleted on read. */
    /* not under connect= (Core reads anchors only when it picks its own
     * peers): an anchor is a host the operator did not list */
    { char anc[MAX_BLOCK_RELAY_ONLY][128]; long na = g_cfg.connect_only ? 0 : anchors_read("anchors.dat", anc, MAX_BLOCK_RELAY_ONLY, g_chainp->magic);
      if(na > 0){
          for(long i = na - 1; i >= 0; i--){
              if(nsrc >= 64) break;
              for(int k = nsrc; k > 0; k--) srcpool[k] = srcpool[k-1];
              bo_add(anc[i]); srcpool[0] = g_bo_hosts[g_bo_n - 1]; nsrc++;
          }
          fprintf(stderr, "[dial] anchors.dat: %ld block-relay-only peer(s) from the last run dialled first\n", na);
      } else if(na < 0) fprintf(stderr, "[dial] anchors.dat: unreadable -- ignored and removed\n"); }
    if(nsrc==0){
        /* Discovery found nothing: DEGRADED fallback so the node still syncs.
         * Normally the seeds are bootstrap-only; this is only an emergency.
         *
         * 2026-08-24: this fallback used to fire even under `connect=`, which
         * is Core's "these are the ONLY peers" switch -- so a node configured
         * connect-only still dialled the hard-coded DNS seeds. That is a
         * privacy leak (it contacts hosts the operator excluded), and it made
         * an OFFLINE benchmark impossible: scripts/bench_tier3.sh sets
         * connect=192.0.2.1 precisely to take the node off the network, and
         * the first real tier-3 run still reached the seeds and appended 567
         * blocks past the truncated tip, invalidating the measurement by the
         * harness's own post-condition. The harness documented the behaviour
         * and worked around it; honouring the flag is the actual fix.
         * With connect= set the correct degraded state is NO outbound peers,
         * which is exactly what the operator asked for. */
        if(g_cfg.connect_only){
            fprintf(stderr,"[dl] no reachable connect= peers; staying offline (connect= means these are the ONLY peers)\n");
        } else {
            if(pool_len > 0){
                fprintf(stderr,"[dl] no discovered peers; temporary seed fallback\n");
                for(int i=0;i<pool_len && nsrc<8;i++){ srcpool[nsrc++]=peers[i]; }
            } else {
                /* a chain with NO seeds (regtest) has no fallback to offer --
                 * say so instead of announcing a fallback that adds nothing */
                fprintf(stderr,"[dl] no peers and this chain has no DNS seeds; staying offline (use connect=/addnode=)\n");
            }
        }
    }
    /* ---- MULTI-PEER DOWNLOAD: establish up to 8 live legs by dialing the
     * discovered candidate pool IN PARALLEL. A DNS seed returns many
     * plausible-but-dead IPs, so a per-candidate sequential dial with timeouts
     * would stall for minutes. Instead we non-blocking-connect ALL candidates
     * at once, poll once for readiness, and promote only the live ones -- dead
     * peers are shed in the same single bounded wait as live ones connect.
     * (We are the sole block writer in ONE process, so rotating bounded sync
     * passes over the shared store_buf is race-free; each leg's node_sync
     * appends via store_append while the others idle. A LONG per-pass budget,
     * DL_BUDGET_SECS, applies because this process does not serve inbound.) */
    long long next_feeler_ms = 0;
    mux_n_out = 0;                                   /* isolate from any parent state */
    {
        int ntry = nsrc; if(ntry>MUX_MAX_OUT*3) ntry=MUX_MAX_OUT*3;   /* cap candidates */
        static int cfd[64];
        int nc=0;
        for(int i=0;i<ntry && nc<64;i++){
            unsigned ip;
            /* With a proxy configured this raw non-blocking connect would
             * go DIRECT, defeating the proxy for every IPv4 peer. Leave those
             * to the sequential path, which dials through the dialer.
             * (2026-08-29 pre-deploy review.) */
            if(dialer_proxy_configured()){ cfd[nc++]=-1; continue; }
            int spport = 0;
            ip = pool_ipv4(srcpool[i], &spport);
            /* connect=/addnode= keep the host bare and its port beside it
             * (node_config.c): without this a regtest connect=127.0.0.1:19310
             * was dialled on 18444 here, refused, and left to the top-up */
            if(!spport) spport = node_config_peer_port(srcpool[i]);
            if(!ip){
                struct addrinfo h,*res=0; memset(&h,0,sizeof h); h.ai_family=AF_INET; h.ai_socktype=SOCK_STREAM;
                /* never hand an anonymity-network name to the system
                 * resolver: a DNS lookup for a .onion deanonymises both ends.
                 * Those are dialled through their transport, not here. */
                if(strstr(srcpool[i],".onion") || strstr(srcpool[i],".i2p")){ cfd[nc++]=-1; continue; }
                /* behind a proxy this name must not be resolved here; the
                 * sequential path dials it through the proxy instead */
                if(dialer_dns_blocked()){ cfd[nc++]=-1; continue; }
                if(getaddrinfo(srcpool[i],NULL,&h,&res)!=0){ cfd[nc++]=-1; continue; }
                ip=((struct sockaddr_in*)res->ai_addr)->sin_addr.s_addr; freeaddrinfo(res);
            }
            int fd=socket(AF_INET,SOCK_STREAM,0);
            if(fd<0){ cfd[nc++]=-1; continue; }
            int fl=fcntl(fd,F_GETFL,0); fcntl(fd,F_SETFL,fl|O_NONBLOCK);
            struct sockaddr_in sa; memset(&sa,0,sizeof sa); sa.sin_family=AF_INET;
            sa.sin_addr.s_addr=ip;
            sa.sin_port=(unsigned short)htons((unsigned short)(spport ? spport : out_port));
            dial_gate_wait();
            int rc=connect(fd,(struct sockaddr*)&sa,sizeof sa);
            if(rc!=0 && errno!=EINPROGRESS){ close(fd); cfd[nc++]=-1; continue; }
            /* stash the original flags so we can clear O_NONBLOCK after promote */
            cfd[nc++]=fd;
        }
        /* Bounded wait for them to become writable -- in ROUNDS, not once.
         *
         * This used to be a single poll(pol,nf,2500) and then "whoever has
         * POLLOUT set right now wins". But poll() returns as soon as the FIRST
         * socket is ready, not after the full timeout: one nearby peer
         * answering in 20ms made every slower peer look un-ready, and they
         * were all closed on the spot. Measured 2026-08-23 on the first live
         * boot: 85 candidates confirmed alive by the probe round, exactly ONE
         * promoted here, and the (rot % 8) top-up loop then spent ~95 seconds
         * redoing the work the dial should have done.
         *
         * So: keep polling until the target is met or the budget expires,
         * carrying readiness forward across rounds. A satisfied entry has its
         * fd negated, which makes poll() skip it, so each round waits only on
         * the sockets still pending. Same total budget, just not surrendered
         * to the first responder. */
        struct pollfd pol[64]; int nf=0;
        int   pidx[64];                    /* pol[j] -> cfd[] index */
        char  rdy[64];                     /* accumulated readiness */
        for(int i=0;i<nc;i++){ if(cfd[i]<0) continue; pol[nf].fd=cfd[i]; pol[nf].events=POLLOUT; pol[nf].revents=0; pidx[nf]=i; rdy[nf]=0; nf++; }
        if(nf>0){
            long long dl_end;
            { struct timespec ts; clock_gettime(CLOCK_MONOTONIC,&ts);
              dl_end = ts.tv_sec*1000LL + ts.tv_nsec/1000000LL + 2500; }
            int nready = 0, want = MUX_WANT_OUT();
            for(;;){
                long long now_ms2;
                { struct timespec ts; clock_gettime(CLOCK_MONOTONIC,&ts);
                  now_ms2 = ts.tv_sec*1000LL + ts.tv_nsec/1000000LL; }
                int left = (int)(dl_end - now_ms2);
                if(left <= 0 || nready >= want) break;
                int r = poll(pol,nf,left);
                if(r <= 0) break;                    /* timeout, or error */
                for(int j=0;j<nf;j++){
                    if(pol[j].fd < 0) continue;      /* already counted */
                    if(pol[j].revents & (POLLOUT|POLLERR|POLLHUP)){
                        if(pol[j].revents & POLLOUT) { rdy[j]=1; nready++; }
                        pol[j].fd = -pol[j].fd;      /* poll() ignores negative fds */
                    }
                    pol[j].revents = 0;
                }
            }
            fprintf(stderr,"[dl] dial: %d of %d candidate(s) answered within the budget\n", nready, nf);
        }
        for(int i=0;i<nc && mux_n_out<MUX_WANT_OUT() && mux_n_out<MUX_MAX_OUT;i++){
            if(cfd[i]<0) continue;
            int ready=0;
            for(int j=0;j<nf;j++) if(pidx[j]==i){ ready=rdy[j]; break; }
            if(!ready){ close(cfd[i]); cfd[i] = -1; continue; }
            int soerr=0; socklen_t sl=sizeof soerr;
            if(getsockopt(cfd[i],SOL_SOCKET,SO_ERROR,&soerr,&sl)<0||soerr!=0){ close(cfd[i]); cfd[i] = -1; continue; }
            /* it connected: clear non-blocking, then handshake (bounded recv) */
            int fl=fcntl(cfd[i],F_GETFL,0); fcntl(cfd[i],F_SETFL,fl&~O_NONBLOCK);
            struct timeval tv; tv.tv_sec=6; tv.tv_usec=0; setsockopt(cfd[i],SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof tv);
            int hk=node_handshake(cfd[i]);
            if(hk!=1 || !peer_has_witness(srcpool[i])){ close(cfd[i]); cfd[i] = -1; continue; }
            { extern void addrself_note_peer_view(const unsigned char*, long);
              addrself_note_peer_view(g_peer_version_payload, g_peer_version_len); }
            struct timeval t2; t2.tv_sec=3; t2.tv_usec=0; setsockopt(cfd[i],SOL_SOCKET,SO_RCVTIMEO,&t2,sizeof t2);
            strncpy(mux_out_host[mux_n_out], srcpool[i], 127);
            mux_out_fd[mux_n_out]=cfd[i]; leg_note_installed(mux_n_out); mux_out_kind[mux_n_out] = host_is_block_only(srcpool[i]) ? LEG_BLOCK_ONLY : LEG_FULL;   /* CC-4 */ mux_out_cmpct[mux_n_out] = 0;
            mux_out_wants_v2[mux_n_out]=(unsigned char)g_peer_wants_addrv2;
            txrelay_fd_set_wtxid(cfd[i], (int)g_peer_wtxidrelay);   /* BIP339 (2026-10-03) */
            mux_out_peer[mux_n_out]=i;
            anchor_locator(mux_out_loc[mux_n_out]);
            mux_out_nextretry[mux_n_out]=0;
            { char pv[256]; format_peer_version_info(pv, sizeof pv);
              fprintf(stderr,"[dl] outbound %d = %s (fd %d) %s addrv2=%d wtxid=%d\n", mux_n_out, srcpool[i], cfd[i], pv, (int)mux_out_wants_v2[mux_n_out], (int)g_peer_wtxidrelay); }
            rpc_fill_peer_slot(mux_n_out, srcpool[i]);   /* publish peer to getpeerinfo */
            rpc_note_peer_socket(mux_n_out, cfd[i]);
            mux_n_out++;
        }
        /* close every candidate fd that was NOT promoted into a live leg */
        /* 2026-09-25: a candidate closed above is -1 by now, so this loop
         * closes only the ones never tried. It used to close those three
         * a SECOND time: harmless while the number stayed free, but
         * leg_note_installed (ad11ac5a) reads the store during the fill, so
         * the store's read cache could be handed a number freed by an
         * earlier candidate -- which the second close() then took from it.
         * The cache kept the dead number, the next file opened reused it,
         * and the apply read blk data from a UTXO run file (signet 323,651,
         * caught by a close() watcher; mainnet 968,554, 12 minutes stalled). */
        for(int i=0;i<nc;i++){
            if(cfd[i]<0) continue;
            int kept=0;
            for(int k=0;k<mux_n_out;k++) if(mux_out_fd[k]==cfd[i]){ kept=1; break; }
            if(!kept) close(cfd[i]);
        }
    }
    fprintf(stderr,"[dl] connected %d/%d peer(s); downloading across them...\n", mux_n_out, MUX_WANT_OUT());
    long long rot=0;
    long long boot_ms = 0;
    { struct timespec ts; clock_gettime(CLOCK_MONOTONIC,&ts); boot_ms = ts.tv_sec*1000L + ts.tv_nsec/1000000L; }
    long long next_heartbeat_ms = boot_ms + DL_HEARTBEAT_MS;
    g_dl_last_seen_tip = (int)node_public_tip(store_buf);   /* new-block choke-point baseline: the CONNECTED tip at boot (3.1), so the catch-up burst is published too */
    int last_seen_stored = *(int*)(store_buf+24);          /* archive high-water mark: keys the header mirror top-up only */
    /* STAGE B: next allowed fork probe (see the probe block in the rotation
     * below). Starts armed so a node booting onto a store that is already on
     * a losing branch notices on its first idle rotation rather than after a
     * full interval. */
    long long next_reorg_probe_ms = 0;
    int apply_first_prev = 0;
    long long dl_parallel_last_s = 0;
    for(;;){
        wd_beat();   /* one rotation: the systemd watchdog's progress stamp */
        tip_watch_tick(store_buf);
        dl_publish_peer_table(store_buf, 1);   /* the peer table the RPC reads (2026-09-16: shared with dl_catchup) */
        /* peer control: one command per ack, executed HERE because this is the
         * process that holds the legs. Every branch reports what it actually
         * did -- 1 done, 0 no-op/not-found -- so the parent can map a no-op to
         * Core's error rather than reporting a success that changed nothing. */
        if(g_node_status && g_node_status->ctl_seq != ctl_last_seq){
            ctl_last_seq = g_node_status->ctl_seq;
            __atomic_thread_fence(__ATOMIC_ACQUIRE);   /* ARM64 (2026-09-25): the command's fields after its seq -- the RPC side fenced before publishing; a stale tx_submit_private/_test or ctl_op/arg would act on the previous request */
            int op = g_node_status->ctl_op;
            long long num = g_node_status->ctl_num;
            char arg[128];
            snprintf(arg, sizeof arg, "%s", (const char*)g_node_status->ctl_arg);
            int result = 0; char reason[128]; reason[0] = 0;
            g_node_status->ctl_out[0] = 0;
            if(op == RPC_CTL_PB_ABORT){
                unsigned char id[32]; int okhex = strlen(arg) == 64;
                for(int i = 0; okhex && i < 32; i++){ unsigned v; if(sscanf(arg + i*2, "%2x", &v) != 1){ okhex = 0; break; } id[31 - i] = (unsigned char)v; }
                if(!okhex){ result = -8; snprintf(reason, sizeof reason, "id must be a 64-character hex txid or wtxid"); }
                else {
                    static unsigned char rt[PB_MAX_TX][32], rw[PB_MAX_TX][32];
                    long n = pb_queue_abort(id, rt, rw, PB_MAX_TX);
                    long o = 0; static const char* HX = "0123456789abcdef";
                    for(long k = 0; k < n && k < PB_MAX_TX && o + 132 < (long)sizeof g_node_status->ctl_out; k++){
                        char* out = (char*)g_node_status->ctl_out;
                        for(int i = 0; i < 32; i++){ out[o++] = HX[rt[k][31-i] >> 4]; out[o++] = HX[rt[k][31-i] & 15]; }
                        out[o++] = ' ';
                        for(int i = 0; i < 32; i++){ out[o++] = HX[rw[k][31-i] >> 4]; out[o++] = HX[rw[k][31-i] & 15]; }
                        out[o++] = '\n'; out[o] = 0;
                    }
                    result = (int)n; pb_publish();
                    if(n > 0) fprintf(stderr, "[privbcast] aborted %ld queued transaction(s) on request\n", n);
                }
            } else if(op == RPC_CTL_SETNETACTIVE){
                g_node_status->net_active = num ? 1 : 0;
                if(!num){
                    /* Core drops every connection when the network goes down;
                     * anything less would leave the node still talking. */
                    int dropped = 0;
                    for(int i = 0; i < mux_n_out; i++)
                        if(mux_out_fd[i] >= 0){ leg_close_ours(i, "setnetworkactive-false", "the operator took the network down"); dropped++; }
                    fprintf(stderr,"[ctl] network DISABLED: dropped all %d outbound leg(s)\n", dropped);
                } else {
                    fprintf(stderr,"[ctl] network enabled\n");
                }
                result = 1;
            } else if(op == RPC_CTL_PING){
                int sent = 0;
                for(int i = 0; i < mux_n_out; i++)
                    if(mux_out_fd[i] >= 0 && !leg_pass_busy(i) &&
                       p2p_write(mux_out_fd[i], "ping", 4, "\x11\x22\x33\x44\x55\x66\x77\x88", 8) > 0)
                        sent++;
                fprintf(stderr,"[ctl] ping queued to %d leg(s)\n", sent);
                result = 1;
            } else if(op == RPC_CTL_DISCONNECT){
                /* ---- RPC-3 (audit 2026-09-03) ----
                 *
                 * This matched `num` against the raw outbound leg index i,
                 * while getpeerinfo published a COUNTER over live slots. The
                 * two agree only while every slot below is occupied and no
                 * inbound slot precedes, so after any churn (slot 1 free,
                 * slots 0/2/3 live) the operator's chosen id named a
                 * different peer -- and the RPC still returned success.
                 * Inbound peers could not be disconnected at all: the loop
                 * ran to mux_n_out, and the address branch compared only
                 * outbound hosts.
                 *
                 * Both sides now key on rpc_peer_t.nodeid, which is unique
                 * for the life of the process, and the search covers every
                 * slot. An inbound slot is a forked serve child, so it is
                 * dropped with SIGTERM on its published pid -- the same
                 * signal the parent uses at shutdown. */
                char want[128]; ctl_ip_only(arg, want, sizeof want);
                if(g_node_status) for(int i = 0; i < RPC_MAX_PEERS; i++){
                    rpc_peer_t* q = &g_node_status->peers[i];
                    if(!q->used) continue;
                    char have[128]; ctl_ip_only(q->addr, have, sizeof have);
                    int hit = (want[0] && !strcmp(have, want)) ||
                              (!want[0] && num == (long long)q->nodeid);
                    if(!hit) continue;
                    if(q->inbound){
                        if(q->pid > 0 && kill((pid_t)q->pid, SIGTERM) == 0){
                            fprintf(stderr,"[ctl] disconnecting inbound %s (nodeid %lld, pid %d)\n",
                                    q->addr, (long long)q->nodeid, q->pid);
                            q->used = 0; result = 1;
                        } else {
                            fprintf(stderr,"[ctl] inbound %s (nodeid %lld) has no live child to signal\n",
                                    q->addr, (long long)q->nodeid);
                        }
                        break;
                    }
                    if(i >= mux_n_out || mux_out_fd[i] < 0){
                        fprintf(stderr,"[ctl] outbound nodeid %lld (slot %d) is no longer connected\n",
                                (long long)q->nodeid, i);
                        q->used = 0; break;
                    }
                    { char d[80]; snprintf(d, sizeof d, "disconnectnode, nodeid %lld", (long long)q->nodeid);
                      leg_close_ours(i, "rpc-disconnectnode", d); }
                    q->used = 0;
                    result = 1; break;
                }
            } else if(op == RPC_CTL_ADDNODE){
                /* 2026-09-09: `add` and `onetry` used to answer "done" and dial
                 * nothing (the list had no reader). They queue a manual dial
                 * now; the pass below the top-up makes it, every rotation. */
                if(num == 1){                                  /* remove */
                    result = ctl_dial_remove(arg);
                } else {
                    int q = ctl_dial_add(arg, num == 0, (long long)time(NULL));
                    if(q < 0){ result = -1; snprintf(reason, sizeof reason, "the runtime addnode list is full (%d)", CTL_DIAL_MAX); }
                    else { result = 1; fprintf(stderr,"[ctl] addnode %s: %s (queue %d)\n", num == 0 ? "add" : "onetry", arg, ctl_dial_count()); }
                }
            } else if(op == RPC_CTL_ADDPEERADDRESS){
                /* one address into the version-2 book (any BIP155 network);
                 * the worker is the book's only writer, which is why this
                 * crosses the channel instead of the RPC thread writing */
                bmc_addr_t a;
                /* port 0 is legal and is I2P's canonical form (Core's
                 * I2P_SAM31_PORT is 0), so the ctl argument carries the port
                 * separately after the last ':' and 0 is accepted */
                char host[128]; long pnum = -1;
                { const char* c = strrchr(arg, ':');
                  host[0] = 0;
                  if (c && c > arg){
                      long hl = c - arg;
                      const char* hs = arg;
                      if (arg[0] == '[' && c[-1] == ']'){ hs = arg + 1; hl -= 2; }   /* [v6]:port */
                      if (hl > 0 && (size_t)hl < sizeof host){
                          memcpy(host, hs, (size_t)hl); host[hl] = 0; pnum = atol(c + 1); }
                  } }
                if(!host[0] || pnum < 0 || pnum > 65535 || !bmc_addr_from_string(&a, host)){
                    result = -8; snprintf(reason, sizeof reason, "Invalid address");
                } else if(!bmc_addr_is_routable(&a)){
                    result = 0;                                /* Core: not added, success=false */
                } else {
                    a.port = (unsigned short)pnum;
                    ab2_t* b = addr_book();
                    int rc = b ? ab2_add(b, &a, 1, (unsigned)time(NULL)) : -1;
                    result = rc == 1 ? 1 : 0;
                    if(rc == 1) fprintf(stderr,"[ctl] addpeeraddress: %s -> book (%s)\n", arg, bmc_net_name(a.net));
                }
            } else if(op == RPC_CTL_SETBAN){
                result = ctl_setban(arg, num, reason, sizeof reason);
            } else if(op == RPC_CTL_CLEARBANNED){
                mis_lock_acquire(g_node_status);        /* no claim half-done under the clear */
                for(int i = 0; i < RPC_MAX_BANS; i++) g_node_status->bans[i].until = 0;
                mis_lock_release(g_node_status);
                fprintf(stderr,"[ctl] ban list cleared\n");
                banlist_persist();
                result = 1;
            } else {
                result = -1;
                snprintf(reason, sizeof reason, "unknown control op %d", op);
            }
            snprintf((char*)g_node_status->ctl_reason, sizeof g_node_status->ctl_reason, "%s", reason);
            g_node_status->ctl_result = result;
            __sync_synchronize();
            g_node_status->ctl_ack = ctl_last_seq;
        }
        /* sendrawtransaction: pick up a staged submission from the RPC parent,
         * validate + mempool-accept + relay to peer legs, then ack the seq. */
        /* Transaction submissions (sendrawtransaction, testmempoolaccept, and the
         * boot-time mempool.dat reload) arrive one at a time through the shared
         * region and are acked here. A submitter waits for the ack before sending
         * the next, so servicing ONE per rotation made a stream crawl at the
         * rotation period: deploy `a` on 2026-08-31 needed 13 minutes to reload
         * 353 saved transactions, with RPC dark the whole time. After an ack,
         * linger briefly for a follow-up; a reload then streams at tx_accept
         * speed, and an idle node pays at most TXSUB_FOLLOW_MS once. */
        if(g_node_status){
            int follow = 0;
            /* ...but the linger must not become residence: a mempool.dat
             * reload (thousands of entries, each acked and followed by the
             * next within the window, plus its retry passes) kept the worker
             * in this loop for MINUTES -- no heartbeat, no leg polling, no
             * block sync, and every blocking dial or write it hit inside
             * looked like a wedge (2026-08-31 21:20; 2026-09-01 00:31, 00:51,
             * 01:10, all a few minutes after boot). Bound the stay per
             * rotation by count and by time; the submitter tolerates a
             * rotation gap (it waits 90 s per entry). */
            int budget = TXSUB_ROTATION_BUDGET;
            long long t_enter = txsub_now_ms();
            for(;;){
                if(g_node_status->tx_submit_seq == txsub_last_seq){
                    if(follow <= 0 || g_shutdown_requested) break;
                    struct timespec ts = {0, 500*1000}; nanosleep(&ts, NULL); follow--;
                    continue;
                }
                if(--budget < 0 || txsub_now_ms() - t_enter > TXSUB_ROTATION_MS) break;   /* back to the main loop; next rotation continues */
                txsub_last_seq = g_node_status->tx_submit_seq;
                __atomic_thread_fence(__ATOMIC_ACQUIRE);   /* ARM64 (2026-09-25): the command's fields after its seq -- the RPC side fenced before publishing; a stale tx_submit_private/_test or ctl_op/arg would act on the previous request */
            int result; char reason[128]; reason[0]=0;
            { extern void tx_accept_clear_detail(void); tx_accept_clear_detail(); }   /* no stale detail on a path that never validates */
            /* read once and cleared before any branch, so no later submission
             * inherits it (the stagers also write it every time) */
            int sub_local = g_node_status->tx_submit_local; g_node_status->tx_submit_local = 0;
            int sub_norelay = g_node_status->tx_submit_norelay; g_node_status->tx_submit_norelay = 0;
            if(g_node_status->tx_submit_pkg_n > 0){
                result = txsub_package(reason, sizeof reason);
            }
            else if(txsub_worker_ready()){
                unsigned long tlen = g_node_status->tx_submit_len;
                if(tlen==0 || tlen>RPC_TXSUBMIT_MAX){ result=-22; snprintf(reason,sizeof reason,"TX decode failed"); }
                else if(g_node_status->tx_submit_test){
                    /* testmempoolaccept: same checks, no insertion, no relay */
                    extern long tx_accept_test_reason(void*, const unsigned char*,
                                     const unsigned char*, unsigned long, char*,
                                     unsigned long, unsigned long long*,
                                     unsigned long long*);
                    extern int tx_txid(unsigned char* out, const unsigned char* tx, unsigned long txlen, unsigned char* scratch, unsigned long scratchcap);
                    /* MED-12: 1 MiB scratch (was 162 KB, failing tx_txid on large valid txs). */
                    static unsigned char tscratch[1u << 20];
                    unsigned char tid[32];
                    unsigned long long fee = 0;
                    if(!tx_txid(tid, (const unsigned char*)g_node_status->tx_submit_buf, tlen,
                                tscratch, sizeof tscratch)){
                        result=-22; snprintf(reason,sizeof reason,"TX decode failed");
                    } else {
                        result = (int)tx_accept_test_reason(txsub_pool(), tid,
                                     (const unsigned char*)g_node_status->tx_submit_buf, tlen,
                                     reason, sizeof reason, &fee, NULL);
                    }
                    g_node_status->tx_submit_fee = fee;
                }
                else if(g_node_status->tx_submit_private){
                    g_node_status->tx_submit_private = 0;
                    if(!g_cfg.privatebroadcast){ result = -1; snprintf(reason, sizeof reason, "private broadcast is not enabled"); }
                    else if(!pb_reachable_now()){ result = -1; snprintf(reason, sizeof reason, "-privatebroadcast is enabled, but none of the Tor or I2P networks is reachable"); }
                    else {
                        /* Core BroadcastTransaction(NO_MEMPOOL_PRIVATE_BROADCAST): test-accept
                         * first (its rejection is the RPC's), then queue -- never the mempool */
                        extern long tx_accept_test_reason(void*, const unsigned char*, const unsigned char*, unsigned long, char*, unsigned long, unsigned long long*, unsigned long long*);
                        extern int tx_txid(unsigned char* out, const unsigned char* tx, unsigned long txlen, unsigned char* scratch, unsigned long scratchcap);
                        static unsigned char pscratch[1u << 20]; unsigned char tid[32]; unsigned long long fee = 0;
                        if(!tx_txid(tid, (const unsigned char*)g_node_status->tx_submit_buf, tlen, pscratch, sizeof pscratch)){ result = -22; snprintf(reason, sizeof reason, "TX decode failed"); }
                        else {
                            result = (int)tx_accept_test_reason(txsub_pool(), tid, (const unsigned char*)g_node_status->tx_submit_buf, tlen, reason, sizeof reason, &fee, NULL);
                            if(result == 1){
                                int ar = pb_queue_add((const unsigned char*)g_node_status->tx_submit_buf, tlen, pb_wall_s());
                                if(ar == 1){ g_pb_num_to_open += PB_NUM_PER_TX; pb_publish();   /* the RPC's next getprivatebroadcastinfo must already see it */
                                    fprintf(stderr, "[privbcast] queued a transaction for private broadcast (%d connections requested; not in the mempool)\n", PB_NUM_PER_TX); }
                                else if(ar == 0){ /* already queued: Core ignores the duplicate request */ }
                                else { result = -1; snprintf(reason, sizeof reason, "private broadcast queue is full (cap=%d)", PB_MAX_TX); }
                            }
                        }
                    }
                }
                else if(sub_norelay){
                    /* a mempool.dat entry (startup load or importmempool):
                     * Core's LoadMempool admits it and announces it to no
                     * peer -- not on the legs, not on the inbound ring. A
                     * txid already in the pool stays -27 "already in
                     * mempool", which the loader counts as present (Core's
                     * already_there), and is not announced again either. */
                    result = txsub_accept_quiet(txsub_pool(), (const unsigned char*)g_node_status->tx_submit_buf, tlen, reason, sizeof reason);
                }
                else { int relayed=0;
                    result = txsub_accept_and_relay(txsub_pool(),
                                 (const unsigned char*)g_node_status->tx_submit_buf, tlen,
                                 mux_out_fd, mux_n_out, reason, sizeof reason, &relayed);
                    /* Core BroadcastTransaction: a submission that NEWLY entered
                     * the pool joins the unbroadcast set until a peer fetches
                     * it. Not the already-in-mempool case below: Core only
                     * reannounces that one. */
                    if(result == 1 && sub_local){
                        extern int tx_txid(unsigned char* out, const unsigned char* tx, unsigned long txlen, unsigned char* scratch, unsigned long scratchcap);
                        extern int mempool_unbroadcast_add(const unsigned char txid[32]);
                        static unsigned char uscratch[1u << 20]; unsigned char tid[32];
                        if(tx_txid(tid, (const unsigned char*)g_node_status->tx_submit_buf, tlen, uscratch, sizeof uscratch))
                            (void)mempool_unbroadcast_add(tid);
                    }
                    /* Core BroadcastTransaction (2026-10-01): a txid already in
                     * the mempool is not an error -- Core skips the submission,
                     * reannounces the mempool's copy and returns the txid. This
                     * answered -27 "txn-already-in-mempool", so a transaction
                     * that reached us by relay a moment before the client sent
                     * it read as a failure (feeest_core_diff, once relay from
                     * Core started working). */
                    if(result == -27 && strstr(reason, "already-in-mempool")){
                        extern int tx_txid(unsigned char* out, const unsigned char* tx, unsigned long txlen, unsigned char* scratch, unsigned long scratchcap);
                        extern void txrelay_announce_own(const unsigned char txid[32]);
                        static unsigned char ascratch[1u << 20]; unsigned char tid[32]; unsigned long ml = 0;
                        if(tx_txid(tid, (const unsigned char*)g_node_status->tx_submit_buf, tlen, ascratch, sizeof ascratch) &&
                           mpool_get(txsub_pool(), tid, &ml)){
                            txrelay_announce_own(tid);
                            result = 1; reason[0] = 0;
                        }
                    }
                    /* every mempool.dat reload streams through this channel:
                     * 4,470 lines in two minutes after deploy j. One line per
                     * 5 s; the count rides along. */
                    if(result==1){
                        static long srt_last, srt_muted;
                        long now_s = (long)time(NULL);
                        if(now_s - srt_last >= 300){   /* 1/5min: reload streams made 1/5s a metronome */
                            fprintf(stderr,"[dl] sendrawtransaction accepted, queued for announcement to %d/%d legs%s\n",
                                    relayed, mux_n_out,
                                    srt_muted ? " (repeats muted; +N shows in the tx_accept summary)" : "");
                            srt_last = now_s; srt_muted = 1;
                        }
                    }
                }
            } else { result=-4; snprintf(reason,sizeof reason,"mempool init failed"); }
            snprintf((char*)g_node_status->tx_submit_reason, sizeof g_node_status->tx_submit_reason, "%s", reason);
            /* Core's debug message beside the reason (2026-10-03): the RPC
             * prints "reason, detail" where Core prints ToString() */
            { extern const char* tx_accept_last_detail(void);
              snprintf((char*)g_node_status->tx_submit_detail, sizeof g_node_status->tx_submit_detail, "%s",
                       result == 1 ? "" : tx_accept_last_detail()); }
            g_node_status->tx_submit_result = result;
            __sync_synchronize();
            g_node_status->tx_submit_ack = txsub_last_seq;
                follow = TXSUB_FOLLOW_MS * 2;           /* 0.5 ms polls */
            }
        }
        /* submitblock channel: evaluate against the chain state this worker
         * owns (daemon/blk_submit.c). This slice never connects a block --
         * consensus-clean submissions answer "inconclusive" (BIP22's honest
         * word for it) until the UTXO dry-run slice lands. */
        if(g_node_status && g_node_status->blk_submit_seq != blksub_last_seq){
            blksub_last_seq = g_node_status->blk_submit_seq;
            __atomic_thread_fence(__ATOMIC_ACQUIRE);   /* ARM64 (2026-09-25): the command's fields after its seq -- the RPC side fenced before publishing; a stale tx_submit_private/_test or ctl_op/arg would act on the previous request */
            extern long blk_submit_evaluate_ex(const unsigned char*, unsigned long,
                                               const unsigned char*, long, int, char*, unsigned long);
            char reason[64]; reason[0]=0;
            unsigned char tiph[32]; int have_tip = store_get_tip_hash(store_buf, tiph) == 1;
            long tip = *(int*)(store_buf+24);
            const unsigned char* sblk = (const unsigned char*)g_node_status->blk_submit_buf;
            unsigned long slen = g_node_status->blk_submit_len;
            int accepted = 0;
            int proposal = g_node_status->blk_submit_proposal;
            /* BIP23 proposal: prev must be OUR TIP or the answer is Core's
             * "inconclusive-not-best-prevblk"; PoW is NOT checked (the
             * template is unmined -- Core TestBlockValidity fCheckPOW=false);
             * and nothing is ever connected. */
            if (proposal && (!have_tip || slen < 81 || memcmp(sblk + 4, tiph, 32) != 0)){
                snprintf(reason, sizeof reason, "inconclusive-not-best-prevblk");
                fprintf(stderr,"[dl] proposal: %s (len=%lu tip=%ld)\n", reason, (unsigned long)slen, tip);
                snprintf((char*)g_node_status->blk_submit_reason, sizeof g_node_status->blk_submit_reason, "%s", reason);
                g_node_status->blk_submit_result = 0;
                __sync_synchronize();
                g_node_status->blk_submit_ack = blksub_last_seq;
                continue;
            }
            long ev = blk_submit_evaluate_ex(sblk, slen, have_tip ? tiph : 0, tip,
                                             proposal ? 0 : 1, reason, sizeof reason);
            if (ev == 1){
                /* consensus-clean + tip-extending. CONNECT path: contextual
                 * checks (correct next bits, timestamp window), the UTXO
                 * dry run (the SAME verification phases a real apply runs,
                 * stopped at the first mutation), then append + apply
                 * through the normal catch-up pipeline + relay. Only a
                 * fully-synced UTXO state can be dry-run against: mid
                 * catch-up the honest answer stays "inconclusive". */
                extern long utxo_live_dryrun_block(const unsigned char*, unsigned long long, long);
                extern const char* utxo_live_last_reject(void);
                long applied = utxo_live_ok ? utxo_live_applied_height() : -1;
                static unsigned char hb[4u<<20];   /* store_read_at scratch */
                if (applied != tip){
                    snprintf(reason, sizeof reason, "inconclusive");
                } else {
                    /* VAL-14 (audit 2026-09-03): there used to be a next-work
                     * pre-check here -- rpc_chain_retarget(tip_bits, span) with
                     * a bare `(tip+1) % 2016` -- i.e. MAINNET'S schedule only:
                     * no testnet4 20-minute min-difficulty walk-back, no BIP94
                     * first-block base. On testnet4 a valid min-difficulty block
                     * submitted here was answered "bad-diffbits"; on a BIP94
                     * boundary the expected bits were simply wrong. The dry run
                     * below already runs pow_check_bits with THIS chain's rules
                     * (utxo_live_set_pow_rules, armed after chainparams_select)
                     * and answers the same "bad-diffbits", so the pre-check was
                     * a second, less correct opinion. Removed; the timestamp
                     * rules that follow are chain-agnostic and stay. */
                    /* median time past of the last 11 headers */
                    unsigned int mtp = 0;
                    { unsigned int tt[11]; int nn = 0;
                      for (long h2 = tip; h2 >= 0 && nn < 11; h2--){
                          if (store_read_at(store_buf, (u64)h2, hb, sizeof hb) < 80) break;
                          tt[nn++] = (unsigned)hb[68]|((unsigned)hb[69]<<8)|((unsigned)hb[70]<<16)|((unsigned)hb[71]<<24);
                      }
                      for (int a2=0; a2<nn; a2++) for (int b2=a2+1; b2<nn; b2++)
                          if (tt[b2] < tt[a2]){ unsigned int sw=tt[a2]; tt[a2]=tt[b2]; tt[b2]=sw; }
                      if (nn) mtp = tt[nn/2]; }
                    unsigned int blk_time = (unsigned)sblk[68]|((unsigned)sblk[69]<<8)|((unsigned)sblk[70]<<16)|((unsigned)sblk[71]<<24);
                    if (blk_time <= mtp){
                        snprintf(reason, sizeof reason, "time-too-old");
                    } else if ((long long)blk_time > (long long)time(NULL) + 7200){
                        snprintf(reason, sizeof reason, "time-too-new");
                    } else if (utxo_live_dryrun_block(sblk, slen, tip + 1) != 1){
                        const char* rr = utxo_live_last_reject();
                        snprintf(reason, sizeof reason, "%s", (rr && rr[0]) ? rr : "rejected");
                    } else if (proposal){
                        /* valid proposal: report success, NEVER connect */
                        accepted = 1;
                    } else {
                        /* CONNECT: append, then apply through the normal
                         * catch-up pipeline (full re-verify -- deterministic
                         * pass after the dry run; same undo/checkpoint
                         * crash-safety as any network block). */
                        unsigned char bh[32]; sha256d(bh, sblk, 80);
                        /* STO-5 (audit 2026-09-03): the miner's block goes in
                         * through the SAME locked appender the worker legs and
                         * the inbound serve children use. store_append writes
                         * at a cached cur_file_pos without taking append.lock,
                         * so a serve child that appended network block T+1 a
                         * moment earlier -- while this worker still believed
                         * the tip was T -- had its frame overwritten, and a
                         * larger submitted block overran the frame after it.
                         *
                         * -2 is its own answer, not a generic failure: the
                         * block no longer links to the tip, meaning the chain
                         * moved under us between the dry run and here. That is
                         * exactly the race, and saying so beats "rejected". */
                        long ar_sb = idxscan_append_locked(store_buf, bh, sblk, (long)slen);
                        if (ar_sb == -2){
                            snprintf(reason, sizeof reason, "inconclusive");
                            fprintf(stderr,"[dl] submitblock: the tip moved between the dry run and the append "
                                           "(another writer stored a block first) -- not connecting\n");
                        } else if (ar_sb < 0){
                            snprintf(reason, sizeof reason, "rejected");
                            fprintf(stderr,"[dl] submitblock: locked append FAILED\n");
                        } else {
                            long ar = utxo_live_catchup(store_buf);
                            if (ar < 0){
                                /* should be unreachable after a dry-run pass;
                                 * scream, and let the existing recovery paths
                                 * own the state (same as a bad network block). */
                                fprintf(stderr,"[dl] submitblock: APPLY FAILED AFTER CLEAN DRY-RUN -- investigate\n");
                                snprintf(reason, sizeof reason, "rejected");
                            } else {
                                /* headers.dat: keep the header mirror current
                                 * (readers self-heal via header sync anyway) */
                                { static unsigned char hstate[128];
                                  if (hst_init(hstate) == 1 && hst_reload(hstate) >= 0)
                                      hst_append(hstate, sblk, bh);
                                  hst_close(hstate); }
                                /* announce to the outbound legs (inv MSG_BLOCK) */
                                { unsigned char inv[37]; inv[0]=1;
                                  inv[1]=2; inv[2]=0; inv[3]=0; inv[4]=0;   /* MSG_BLOCK */
                                  memcpy(inv+5, bh, 32);
                                  int announced = 0;
                                  for (int i2=0; i2<mux_n_out; i2++)
                                      if (mux_out_fd[i2] >= 0 && !leg_pass_busy(i2) &&
                                          p2p_write(mux_out_fd[i2], "inv", 3, inv, 37) > 0) announced++;
                                  fprintf(stderr,"[dl] submitblock: CONNECTED h=%ld, announced to %d/%d legs\n",
                                          tip + 1, announced, mux_n_out); }
                                accepted = 1;
                            }
                        }
                    }
                }
            }
            fprintf(stderr,"[dl] %s: %s (len=%lu tip=%ld)\n",
                    proposal ? "proposal" : "submitblock",
                    accepted ? (proposal ? "valid" : "accepted") : reason, (unsigned long)slen, tip);
            snprintf((char*)g_node_status->blk_submit_reason, sizeof g_node_status->blk_submit_reason, "%s", reason);
            g_node_status->blk_submit_result = accepted;
            __sync_synchronize();
            g_node_status->blk_submit_ack = blksub_last_seq;
        }
        if(g_shutdown_requested){
            int live_peers=0; for(int i=0;i<mux_n_out;i++) if(mux_out_fd[i]>=0) live_peers++;
            long long stop_ms; { struct timespec ts; clock_gettime(CLOCK_MONOTONIC,&ts); stop_ms = ts.tv_sec*1000L + ts.tv_nsec/1000000L; }
            char upbuf[UPTIME_BUF];
            char why[64];
            if(g_worker_fatal) snprintf(why, sizeof why, "%s", g_worker_fatal_why);
            else snprintf(why, sizeof why, "signal %d", (int)g_shutdown_requested);
            fprintf(stderr,"[dl] shutting down (%s): tip=%d peers=%d txouts=%ld uptime=%s\n",
                    why, *(int*)(store_buf+24), live_peers,
                    utxo_live_ok?live_utxo_disp():-1L,
                    fmt_uptime(upbuf, (stop_ms-boot_ms)/1000));
            /* fee_estimates.dat (Core Flush()) -- weak: the dial/sync test
             * harnesses that link this file do not carry daemon/fee_hooks.c */
            leg_pass_stop_all();                               /* row 1: the pass helpers */
            { extern void fest_shutdown_flush(void); fest_shutdown_flush(); }
            /* ---- DMN-5 (audit 2026-09-03): close the UTXO layer -----------
             * utxo_live_close() checkpoints a pending batch, shuts the
             * background compaction child down, and closes the LSM. It had no
             * caller here at all, so the ONLY shutdown-aware code in the UTXO
             * path was utxo_live_catchup's own block-boundary checkpoint. A
             * SIGTERM anywhere else in the worker's rotation -- leg sync,
             * relay drain, txsub linger, heartbeat -- exited with blocks
             * applied but un-checkpointed and a compaction child still
             * merging and writing run files behind the exiting parent.
             *
             * The un-checkpointed tail is safe (the WAL is the truth) but the
             * next boot replays it, which main.c's own note measures in
             * MINUTES on a large tail. The orphaned child is the worse half:
             * it keeps writing into a datadir whose owner has gone.
             *
             * Weak-linked like fest_shutdown_flush above, and for the same
             * reason: several dial/sync harnesses link this file without
             * daemon/utxo_live.c. */
            { extern void utxo_live_close(void) __attribute__((weak));
              if (utxo_live_close) utxo_live_close(); }
            /* utxo_live_close's checkpoint pushed the last commit marker;
             * now a STOP marker behind it and wait for the fold worker to
             * persist coinstats.dat (bounded; a kill only costs a re-seed). */
            { extern void csi_worker_stop(void) __attribute__((weak));
              if (csi_worker_stop) csi_worker_stop(); }
            /* H-21: shut down the ZMQ publisher thread/sockets cleanly on worker exit. */
            { extern void zmqpub_close(void) __attribute__((weak));
              if (zmqpub_close && zmqpub_active()) zmqpub_close(); }
            /* same rule as the serve parent's exit: no thread of this
             * process may be inside the mempool lock when _exit kills it */
            { extern int mp_quiesce(long) __attribute__((weak)); if (mp_quiesce) mp_quiesce(5000); }
            _exit(g_worker_fatal);              /* non-zero: the serve parent exits and systemd restarts the unit */
        }
        long long now_ms = 0;
        { struct timespec ts; clock_gettime(CLOCK_MONOTONIC,&ts); now_ms = ts.tv_sec*1000L + ts.tv_nsec/1000000L; }
        int did=0;
        int stored_break = 0; g_stored_now = 0;       /* 2026-09-10: a store ends the rotation early so the apply runs at once */
        { int sl = -1; long ps = leg_pass_poll(&sl, srcpool, nsrc, out_port);   /* row 1: the pass helpers' reports */
          if(ps > 0){ stored_break = 1; did = 1; if(sl >= 0) leg_hb_note_block(sl); } }
        static int leg_start = 0;
        /* APPLY FIRST WHEN FAR BEHIND. The rotation below syncs every leg for
         * up to DL_BUDGET_SECS each before the UTXO catch-up step gets a turn
         * -- ~10 minutes with 7 legs and re-dials. That is the right order at
         * the tip, where every rotation fetches a block or two and applies
         * them. It is exactly wrong when the ARCHIVE is already far ahead of
         * the applied height: the blocks are on disk, downloading more helps
         * nothing, and the only useful work is apply -- which sat waiting for
         * a rotation to finish (2026-08-31, signet: 106k blocks on disk,
         * applied height frozen for the whole rotation).
         *
         * So when the backlog exceeds DL_APPLY_FIRST_BACKLOG the legs are NOT
         * synced this rotation: they keep their cheap liveness poll and the
         * tx-relay drain (which answers the peer's pings, so idle legs stay
         * connected), and the loop goes straight to catch-up. Normal
         * behaviour resumes the moment the backlog is under the threshold,
         * which at the tip is always. */
        long apply_backlog = 0; int hole_blocks = 0; long hole_at = -1;
        if(utxo_live_ok){
            long ah = utxo_live_applied_height();
            long atip0 = (long)(*(int*)(store_buf+24));
            long fh0 = atip0 >= 0 ? dlc_first_hole(atip0) : -1;
            if(ah >= 0) apply_backlog = dl_apply_backlog(atip0, fh0, ah);
            if(dl_hole_blocks_apply(atip0, fh0, ah)){ hole_blocks = 1; hole_at = fh0; }
        }
        int apply_first = apply_backlog > DL_APPLY_FIRST_BACKLOG;
        {
            /* 2026-09-08: the trigger height is the SECOND-highest announce
             * (dl_trigger_height), so one peer claiming 969,817 on a 966,063
             * chain cannot start the parallel downloader -- production ran
             * its two-minute header phase every ten minutes on exactly that
             * peer, wrote nothing, and paused this loop each time. An
             * announce that produced no blocks is not retried while the
             * archive stands still. */
            long hs[RPC_MAX_PEERS]; int nh = 0;
            long long nows = (long long)time(NULL);
            if(g_node_status)
                for(int i=0;i<mux_n_out && i<RPC_MAX_PEERS;i++)
                    if(mux_out_fd[i]>=0 && g_node_status->peers[i].start_height > 0 && dl_claim_believed(i, nows))   /* #304: failing and remembered legs do not vote */
                        hs[nh++] = g_node_status->peers[i].start_height;
            long best = dl_trigger_height(hs, nh);
            { long b2 = dl_plausible_claim(best, hs, nh, g_dl_pool_claim, g_dl_pool_claim_s, nows);   /* B10 (2026-10-07): a claim the chain could not have reached */
              if(b2 != best){ static long said = -1;
                  if(best != said){ said = best;
                      fprintf(stderr,"[dl] peers announce %ld but the pool's median claim was %ld %llds ago -- not believed (the chain grows a block every ten minutes); using %ld\n",
                              best, g_dl_pool_claim, (long long)(nows - g_dl_pool_claim_s), b2); }
                  best = b2; } }
            long atip = (long)(*(int*)(store_buf+24));
            static long noop_best = -1, noop_tip = -1;
            if(g_dl_parallel_now){ g_dl_parallel_now = 0; noop_best = -1; noop_tip = -1; dl_parallel_last_s = 0; }   /* a reorg handoff: fetch now */
            if(best == noop_best && atip == noop_tip) best = atip;        /* the same claim already came to nothing at this tip */
            if(hole_blocks && best < atip + DL_PARALLEL_GAP){                 /* 2026-09-24: a hole below the tip holds the apply */
                static long said_hole = -1;
                if(hole_at != said_hole && dl_should_parallel_fetch(atip, atip + DL_PARALLEL_GAP, apply_backlog, nows, dl_parallel_last_s)){
                    said_hole = hole_at;
                    fprintf(stderr,"[dl] the apply is stopped at a hole at height %ld below the archive tip %ld -- running the parallel downloader to re-fetch it\n",
                            hole_at, atip);
                }
                best = atip + DL_PARALLEL_GAP;
            }
            if(dl_should_parallel_fetch(atip, best, apply_backlog, nows, dl_parallel_last_s)){
                fprintf(stderr,"[dl] archive at %ld, peers announce %ld: %ld blocks behind -- running the parallel downloader (%d workers)\n",
                        atip, best, best-atip, g_catchup_workers);
                dl_parallel_last_s = nows;
                /* 2026-09-17: hand the loop over with NO pass outstanding.
                 * A pass helper's report is read only by leg_pass_poll, which
                 * runs in THIS loop -- and dl_catchup does not return for
                 * hours. A slot left busy is skipped by legs_sweep_except for
                 * the whole download: nothing reads its socket, no ping tick
                 * runs on it, and the peer eventually resets a connection we
                 * stopped reading. Measured on run 26, 2026-09-17: leg 0 held
                 * 100 KB unread and growing in its receive queue with lastrecv
                 * climbing past 140 s while the download peers sat at 3-5 s,
                 * and the three legs whose passes were queued when the
                 * download started were the three whose sockets were gone --
                 * with no logged close. The legs that stayed idle survived.
                 * Drain the reports first; a helper still running when the
                 * bound expires is retired by leg_pass_poll's own budget rule,
                 * which names the close. */
                { long long dead = dh_now_ms() + (long long)leg_budget_secs(1) * 1000 + 20000;
                  int outstanding = pass_running(), waited = outstanding;
                  while(outstanding > 0 && dh_now_ms() < dead){
                      (void)leg_pass_poll(NULL, srcpool, nsrc, out_port);
                      legs_sweep_except(-1);
                      usleep(50000);
                      outstanding = pass_running();
                  }
                  if(waited > 0)
                      fprintf(stderr,"[dl] waited for %d pass helper(s) before the parallel download; %d still running\n", waited, outstanding); }
                /* 2026-09-29: Core's IBD shape -- the peers it downloads from
                 * ARE its outbound set: the 8 full-relay + 2 block-relay-only
                 * preferred-download peers and nothing beside them. Ours were
                 * the idle legs PLUS the workers: run 30 held "connected 4/8"
                 * legs and 8 workers, 12 outbound for a five-hour sync, and the
                 * legs did nothing for it (announcements are off in IBD) while
                 * sitting on strangers' inbound slots and taking their tx
                 * relay. While the archive tip is older than maxtipage (Core's
                 * IsInitialBlockDownload clause) every idle leg is closed here,
                 * named, before the download; the top-up re-dials after it
                 * returns. A hole re-fetch or a handoff on a fresh tip keeps
                 * its legs: that is a few chunks, not a sync. */
                if(!hole_blocks && dl_tip_is_ibd()){
                    int closed = 0;
                    for(int i=0;i<mux_n_out;i++){
                        if(mux_out_fd[i] < 0 || leg_pass_busy(i)) continue;
                        leg_close_ours(i, "ibd-download", "Core's IBD shape: the download peers are the outbound set");
                        mux_out_nextretry[i] = 0; closed++;
                    }
                    if(closed) fprintf(stderr,"[dl] closed %d idle leg(s) for the parallel download (IBD: the tip is older than maxtipage); the top-up re-dials them after\n", closed);
                }
                long got = dl_catchup(dir, g_catchup_workers);
                store_reload(store_buf);
                if(got <= 0){
                    noop_best = best; noop_tip = atip;
                    /* #304: the legs that backed the claim are not believed
                     * again for a while, whatever they claim next */
                    if(g_node_status && !hole_blocks)
                        for(int i=0;i<mux_n_out && i<RPC_MAX_PEERS;i++)
                            if(mux_out_fd[i]>=0 && g_node_status->peers[i].start_height >= best){
                                dl_claim_memo_note(mux_out_host[i], g_node_status->peers[i].start_height, nows);
                                fprintf(stderr,"[dl] %s announced %d and the download found nothing above %ld: its announces are not believed for %ld h\n",
                                        mux_out_host[i], g_node_status->peers[i].start_height, atip, DL_CLAIM_MEMO_S/3600);
                            }
                }
                fprintf(stderr,"[dl] parallel downloader wrote %ld block(s); archive now %d\n", got, *(int*)(store_buf+24));
                continue;                  /* re-evaluate: apply-first will take over */
            }
        }
        if(apply_first != apply_first_prev){
            fprintf(stderr, apply_first
                ? "[dl] %ld blocks on disk ahead of the UTXO set -- applying before syncing legs\n"
                : "[dl] UTXO backlog %ld -- resuming normal leg rotation\n", apply_backlog);
            apply_first_prev = apply_first;
        }
        memset(g_pick_tried, 0, sizeof g_pick_tried);    /* each announced leg is offered once per rotation */
        for(int n_=0;n_<mux_n_out;n_++){
            int i = (leg_start + n_) % mux_n_out;
            txoq_service_mode(0);   /* gettxout between legs, not once a rotation (see txoq_service_mode) */
            /* 2026-09-10: a leg whose peer announced a block we do not have
             * goes first (its pass fetches it); this slot is revisited */
            int announced_now = 0;
            { int a = leg_announced_pick(-1); if(a >= 0){ announced_now = 1; if(a != i){ i = a; n_--; } } }
            if(g_shutdown_requested){
                /* 2026-09-17: a restart is a DEPARTURE for every live leg, and
                 * it was the one path that named nobody -- run 26's log showed
                 * 42 handshakes across nine boots and 3 logged closes, which
                 * reads as churn until the boots are counted. Each leg says
                 * goodbye with its age, so a re-dial after a restart is never
                 * mistaken for a leg that dropped. */
                for(int k = 0; k < mux_n_out; k++)
                    if(mux_out_fd[k] >= 0)
                        fprintf(stderr,"[dl:%d] %s connection closed ours/shutdown after %llds -- the worker is stopping\n",
                                k, mux_out_host[k][0] ? mux_out_host[k] : "?", leg_age_s(k));
                /* CC-4: remember the live block-relay-only legs for the next start */
                const char* bo[MAX_BLOCK_RELAY_ONLY]; int nb = 0;
                for(int k = 0; k < mux_n_out && nb < MAX_BLOCK_RELAY_ONLY; k++) if(mux_out_fd[k] >= 0 && mux_out_kind[k] == LEG_BLOCK_ONLY) bo[nb++] = mux_out_host[k];
                if(nb > 0){ long w = anchors_write("anchors.dat", bo, nb, g_chainp->magic, 0x409ULL, (unsigned)time(NULL)); fprintf(stderr, "[dial] anchors.dat: %ld block-relay-only peer(s) saved\n", w); }
                break;   /* don't wait for a full rotation through every leg */
            }
            if(mux_out_fd[i]<0){
                /* dead slot: re-dial (rate-limited), same logic as serve_mux */
                /* 2026-10-01: under connect= the slot comes back on Core's
                 * schedule -- ThreadOpenConnections retries each -connect peer
                 * every <= 5.5 s -- not the 30 s pool rotation: a Core peer
                 * that restarted was redialled once while it was still down,
                 * then left for 30 s (the regtest bumpfee run missed a block
                 * by it). The dial gate's CONNECT_RETRY_FLOOR_MS holds the
                 * same floor; this stamp no longer sits on top of it. */
                if(now_ms>=mux_out_nextretry[i]){ mux_next_peer(i, srcpool, nsrc, out_port); mux_out_nextretry[i]=now_ms+redial_gap_ms(); }
                continue;
            }
            /* Cheap liveness check BEFORE syncing: a peer that cleanly closed
             * or reset the connection shows up here as POLLHUP/POLLERR/POLLNVAL
             * with a zero timeout (non-blocking -- never delays the rotation).
             * Without this, do_outbound_sync's node_sync would just keep
             * returning ok!=1 on the dead fd forever with no log and no
             * re-dial (only a genuinely HUNG peer trips the SIGALRM budget
             * below) -- this is the serve_mux parent's own POLLHUP/POLLERR/
             * POLLNVAL pattern (see the accept loop above), mirrored here so
             * the download worker's peer drops are equally visible/handled. */
            if(leg_pass_busy(i)) continue;                     /* row 1: the helper owns the socket until it reports */
            /* 2026-09-09: the peer's doing (every close of ours is labelled
             * before it reaches here). leg_check_gone reads what it left in
             * the socket -- its last words, if any -- and remembers the
             * address: an inbound-full node evicting its newest peer, or a
             * listener that hangs up after a minute, is not worth the next
             * dial. 2026-09-17: one implementation, shared with the sweep. */
            if(leg_check_gone(i)){
                mux_next_peer(i, srcpool, nsrc, out_port);
                mux_out_nextretry[i]=now_ms+redial_gap_ms();
                continue;
            }
            /* ---- transaction relay (receive side) -------------------------
             * Peers announce txs on these full-relay legs (we advertise
             * relay=1) and node_sync_multi's drains discard every inv
             * unexamined -- so until 2026-08-26 the production mempool had
             * never held a single P2P transaction. Drain the leg's buffered
             * messages here, BEFORE this rotation's sync pass: everything
             * the peer sent since the last rotation is sitting in the
             * socket buffer, and running the sync first would feed it all
             * into .hdr_drain's discard (the first deploy ran the drain
             * after the sync and accepted ~1 tx per 10 minutes; the invs
             * were being eaten a rotation later). Announced txs are
             * requested as MSG_WITNESS_TX -- type 1 would hand back
             * witness-stripped serializations, incident #10's exact bug
             * shape -- and replies run through the same tx_accept_validate
             * the inbound path uses, into the SHARED pool so the parent's
             * mempool RPCs see them. Cost when nothing is buffered: one
             * empty poll(2). */
            if(mux_out_fd[i]>=0 && mux_out_kind[i] != LEG_BLOCK_ONLY && txsub_worker_ready()){   /* CC-4: block-only legs neither relay nor take addr */
                extern long txrelay_poll_leg(int fd, void* mp, int max_ms);
                long acc = txrelay_poll_leg(mux_out_fd[i], txsub_pool(), 250);
                if(acc == -2){
                    /* Core: "transaction sent in violation of protocol" -- we told
                     * this peer fRelay=0 (-blocksonly) and it relayed anyway */
                    leg_close_ours(i, "blocksonly-violation", "the peer relayed transactions after we sent fRelay=0");
                    mux_next_peer(i, peers, pool_len, out_port);
                    /* DMN-7 (audit 2026-09-03): clock() is process CPU time,
                     * not wall time. Compared against now_ms (CLOCK_MONOTONIC,
                     * a much larger number) this retry stamp was already in
                     * the past the moment it was written, so there was NO
                     * backoff: on a -blocksonly node a peer that relayed a tx
                     * was disconnected and the slot re-dialled immediately,
                     * over and over. dh_now_ms() is the monotonic clock every
                     * other timestamp here uses. */
                    mux_out_nextretry[i] = dh_now_ms() + redial_gap_ms();
                    continue;
                }
                { extern void txrelay_publish_orphans(void); txrelay_publish_orphans(); }
                if(acc>0){
                    /* per-leg attribution, ONE line a minute for all legs:
                     * the per-poll line was ~35 lines/min of the log with
                     * nothing the 30s tx_accept summary did not already
                     * total (2026-08-31 quiet rounds). */
                    static long leg_acc[MUX_MAX_OUT]; static long leg_last; static long leg_total;
                    if(i >= 0 && i < MUX_MAX_OUT) leg_acc[i] += acc;
                    leg_total += acc;
                    long now_s = (long)time(NULL);
                    if(leg_last == 0) leg_last = now_s;
                    if(now_s - leg_last >= 60){
                        extern long mpool_count(void*);
                        char parts[MUX_MAX_OUT*40]; int pn = 0; parts[0] = 0;
                        for(int k = 0; k < MUX_MAX_OUT && k < mux_n_out; k++){
                            if(leg_acc[k] <= 0) continue;
                            pn += snprintf(parts + pn, sizeof parts - (size_t)pn, "%s%d:%s +%ld",
                                           pn ? ", " : "", k, mux_out_host[k], leg_acc[k]);
                            if((size_t)pn >= sizeof parts - 1) break;
                        }
                        fprintf(stderr,"[txrelay] last %lds: +%ld tx accepted via legs [%s] (mempool %ld)\n",
                                now_s - leg_last, leg_total, parts, mpool_count(txsub_pool()));
                        memset(leg_acc, 0, sizeof leg_acc); leg_total = 0; leg_last = now_s;
                    }
                }
            }
            if(mux_out_fd[i]>=0 && mux_out_kind[i] == LEG_BLOCK_ONLY){ extern long txrelay_poll_block_only_leg(int); (void)txrelay_poll_block_only_leg(mux_out_fd[i]); }   /* 2026-09-10: block announcements from block-relay-only legs too */
            if(g_stored_now) stored_break = 1;
            if(apply_first) continue;        /* see APPLY FIRST above */
            /* -stopatheight (2026-10-01): dlc_span clamps the catch-up, but a
             * leg pass fetches whatever the peer announces -- the node stored
             * 9 blocks past the height while the parent noticed. Core stops
             * fetching too: it shuts down from the tip notification. */
            if(g_cfg.stopatheight > 0 && *(int*)(store_buf+24) >= g_cfg.stopatheight) continue;
            if(!leg_pass_gate(i, announced_now, now_ms)) continue;   /* 30 s spacing; the relay deferral (never for an announced leg) */
            /* 2026-09-10 (row 1): the pass runs in a helper under its budget;
             * the report comes back through leg_pass_poll on a later rotation.
             * A leg whose pass is running is skipped by the sweep and the
             * announced pick. If no helper can start (fork failed, four already
             * out), the pass runs here as before. */
            if(leg_pass_busy(i)) continue;
            /* ---- STAGE B: periodic fork probe -----------------------------
             * Runs only on a leg that just returned NOTHING, which is exactly
             * the situation a fork hides in: if the peer is on a competing
             * branch, node_sync stores nothing and looks indistinguishable
             * from "we are caught up". The probe re-asks with the same real
             * multi-hash locator and evaluates the answer with the full
             * validate -> locate fork -> compare work -> download -> verify
             * pipeline; every step before the destructive one can bail out
             * with the node completely unchanged.
             *
             * Rate-limited to ONE leg per REORG_PROBE_INTERVAL_MS so the
             * extra getheaders round trip is negligible against the per-leg
             * sync traffic, and bounded by the same SIGALRM budget the sync
             * pass uses so a stalled peer cannot hold the rotation.
             * Gated on BOTH chainwork (needed to compare) and live UTXO
             * tracking (needed for undo data). */
            /* 2026-09-10 (snapshot aa): this ran AFTER the pass had been handed to a
             * helper -- n was 0 every time, so the parent probed the very socket
             * a child was reading (strace: the probe's 60 s alarm armed within a
             * millisecond of the fork), two readers interleaved the frames, the
             * probe tore the leg down and Core saw a reset ("EOF on the first
             * read", every leg, every 30-70 s). Now it runs BEFORE the pass, on an
             * idle leg whose last REPORT was empty.
             * 2026-09-26: and not while the host hears nothing on any leg --
             * a probe then can only time out, and its timeout costs the leg
             * (reorg_probe_host_silent). It runs as soon as a leg hears again. */
            static int probe_deferred_logged = 0;
            int probe_due = reorg_ok && utxo_live_ok && g_pass_last_empty[i] && mux_out_fd[i]>=0 && now_ms>=next_reorg_probe_ms
                            && !probe_memo_active(mux_out_host[i], now_ms / 1000);   /* its last probe rejected a candidate: not again for an hour */
            if(probe_due && reorg_probe_host_silent()){
                if(!probe_deferred_logged){
                    fprintf(stderr,"[reorg] probe of %s deferred: no leg has received anything for %ds -- the host's network, not a peer\n",
                            mux_out_host[i], PROBE_SILENCE_MS / 1000);
                    probe_deferred_logged = 1;
                }
                probe_due = 0;
            } else if(probe_due) probe_deferred_logged = 0;
            if(probe_due){
                next_reorg_probe_ms = now_ms + REORG_PROBE_INTERVAL_MS;
                struct sigaction psa, pold; memset(&psa,0,sizeof psa);
                psa.sa_handler=mux_budget_alarm; sigemptyset(&psa.sa_mask);
                sigaction(SIGALRM,&psa,&pold);
                mux_sync_budget_fired=0;
                mux_budget_fd = mux_out_fd[i];
                alarm((unsigned)DL_BUDGET_SECS);
                long pr = reorg_probe_peer(mux_out_fd[i], store_buf, mux_out_host[i]);
                alarm(0); mux_budget_fd = -1; sigaction(SIGALRM,&pold,NULL);
                if(mux_sync_budget_fired){
                    leg_close_ours(i, "probe-budget", "the reorg probe exceeded its budget");
                    fprintf(stderr,"[reorg] probe of %s exceeded %gs budget; re-dialing\n", mux_out_host[i], DL_BUDGET_SECS);
                    mux_next_peer(i, srcpool, nsrc, out_port);
                } else if(pr == 1){
                    /* The chain moved under us: re-anchor this leg and force
                     * a UTXO catch-up pass this rotation. */
                    anchor_locator(mux_out_loc[i]);
                    did = 1;
                    /* STO-7: rewind the new-block choke-point baseline to the
                     * fork. The replacement blocks can sit at or below the old
                     * tip -- and a same-height replacement leaves now_tip ==
                     * last_seen_tip, firing nothing at all -- so without this
                     * the pool never sees the connects that should evict the
                     * transactions the new branch just confirmed. */
                    { long fh = reorg_last_fork_height();
                      if(fh >= 0 && fh < (long)g_dl_last_seen_tip){
                          fprintf(stderr,"[dl] reorg to fork height %ld: replaying the new-block choke point from %ld (was %d)\n",
                                  fh, fh + 1, g_dl_last_seen_tip);
                          g_dl_last_seen_tip = (int)fh;
                          inflight_forget_stored(&g_inflight);
                      } }
                } else if(pr == 3){
                    /* handed off: the archive is at the fork point; the far-behind
                     * check runs the parallel downloader on the next rotation */
                    for(int k=0;k<mux_n_out;k++) if(mux_out_fd[k]>=0) anchor_locator(mux_out_loc[k]);
                    did = 1; dl_parallel_last_s = 0;
                    { extern long reorg_last_handoff_fork(void); long fh = reorg_last_handoff_fork();
                      if(fh >= 0 && fh < (long)g_dl_last_seen_tip){ g_dl_last_seen_tip = (int)fh; inflight_forget_stored(&g_inflight); } }
                } else if(pr < 0){
                    probe_memo_note(mux_out_host[i], now_ms / 1000);
                    fprintf(stderr,"[reorg] probe of %s rejected a candidate chain (no action taken); not probed again for %ld min\n",
                            mux_out_host[i], PROBE_REJECT_MEMO_S / 60);
                }
            }
            if(mux_out_fd[i] < 0) continue;                    /* the probe closed it */
            unsigned budget_s = leg_budget_secs(legs_live());
            if(leg_pass_launch(i, announced_now, budget_s)){ did = 1; }   /* the announced block's claim is taken here, with the pass */
            else continue;
            /* 2026-09-09: service every OTHER leg's buffered messages now --
             * a ping used to wait for its leg's turn in the rotation (75 s
             * measured; Core's eviction protects its lowest-ping peers, and a
             * peer that never got a pong ranks last at an inbound-full node).
             * Nothing outstanding means only what is already buffered is read. */
            legs_sweep_except(i);
            /* brief yield so we don't spin a CPU core when all legs are idle */
            if(g_stored_now) stored_break = 1;
            if(stored_break){ leg_start = (i + 1) % mux_n_out; break; }   /* 2026-09-10: to the apply; the rotation resumes after this leg */
            if((i&1)==1){ usleep(20000); }
        }
        /* propagate this rotation's relay accepts: one inv per leg covering
         * everything accepted since the last rotation (never back to a tx's
         * own source); peers fetch with getdata, which the drain answers
         * from the pool */
        if(txsub_worker_ready()){
            extern long txrelay_announce(const int* fds, int nfds);
            /* CC-1: transactions accepted by inbound serve children are on the
             * shared ring; hand them to the outbound announcer so they reach
             * the outbound legs too (the worker's own accepts are already
             * queued by tx_relay.c and are skipped by the drain). */
            /* transactions inbound peers sent: the serve children queued them
             * for validation here, against the live set (daemon/tx_handoff.c).
             * Before the ann-ring drain, so this rotation announces them. */
            { extern long txrelay_drain_handoff(void*, long); (void)txrelay_drain_handoff(txsub_pool(), 256); }
            { extern void txrelay_announce_own(const unsigned char txid[32]);
              txann_worker_drain(txrelay_announce_own); }
            /* Core ReattemptInitialBroadcast: every 10-15 minutes (a fresh
             * random delay each time, against fingerprinting), announce the
             * node's own transactions no peer has fetched yet once more, to
             * every leg -- outbound here, inbound through the ring. */
            { static long long ub_next_ms = 0;
              long long now = txsub_now_ms();
              if(!ub_next_ms) ub_next_ms = now + 600000LL + (long long)(dl_pool_rng() % 300000ULL);
              else if(now >= ub_next_ms){
                  extern long mempool_unbroadcast_reattempt(void (*)(const unsigned char*));
                  ub_next_ms = now + 600000LL + (long long)(dl_pool_rng() % 300000ULL);
                  long k = mempool_unbroadcast_reattempt(ub_announce_again);
                  if(k) fprintf(stderr,"[mempool] reattempting the initial broadcast of %ld transaction(s) no peer has fetched yet\n", k);
              } }
            { int rfds[MUX_MAX_OUT]; int free_fds[MUX_MAX_OUT];                                 /* 2026-09-10: never a busy leg */
              for(int k = 0; k < mux_n_out; k++) free_fds[k] = leg_pass_busy(k) ? -1 : mux_out_fd[k];
              legs_relay_fds(free_fds, mux_out_kind, mux_n_out, rfds);   /* CC-4 */
              txrelay_announce(rfds, mux_n_out); }
        }
        { extern long addrself_maybe_announce_nets(const int*, const unsigned char*, const unsigned char*, int);
          for(int k=0;k<mux_n_out && k<MUX_MAX_OUT;k++){
              bmc_addr_t la;
              mux_out_net[k] = bmc_addr_from_string(&la, mux_out_host[k]) ? la.net : BMC_NET_IPV4;
          }
          { int free_fds[MUX_MAX_OUT]; for(int k = 0; k < mux_n_out; k++) free_fds[k] = leg_pass_busy(k) ? -1 : mux_out_fd[k];
            addrself_maybe_announce_nets(free_fds, mux_out_wants_v2, mux_out_net, mux_n_out); } }
        rot++;
        /* Real-time UTXO catch-up: its OWN step, decoupled from any single
         * leg's do_outbound_sync return value. A per-leg local diff would
         * only ever see blocks THIS worker just synced; comparing the
         * store's true on-disk tip against the persisted applied-height
         * (utxo_live_catchup's own job) also picks up a sibling inbound
         * child's .do_block writes, which land in the shared archive
         * independently of any leg here. */
        /* STAGE B: same argument as the UTXO catch-up directly below --
         * chainwork must track the store's TRUE on-disk tip, not just what
         * this worker's own legs happened to store, because an inbound serve
         * child's .do_block writes land in the shared archive independently.
         * A no-op (one lseek) when already in step. */
        /* (2026-11-06) A second block-relay-only dialer stood here: net_handshake_relay
         * into bro_fd[], with nothing reading those fds once connected. It never
         * connected (it handed "a.b.c.d:port" to inet_pton; production logged 0 such
         * legs from 2026-09-27) and was superseded by CC-4's block-relay-only legs
         * through the dial helpers (bo_want(), below), which are the ones that run.
         * Removed. */

        /* ---- feeler: one short-lived probe every ~2 minutes ---------------
         * Validates a book entry and drops it. This is what keeps the address
         * book from rotting -- without it we only discover the rot at boot,
         * as happened on 2026-08-18 (1,974 entries, ~4% still answering). */
        if(g_cfg.max_feeler > 0 && !g_cfg.connect_only && now_ms >= next_feeler_ms && nsrc > 0){   /* Core: no feelers under -connect */
            next_feeler_ms = now_ms + g_cfg.feeler_interval_ms;
            int pick = (int)((unsigned)rot * 2654435761u % (unsigned)nsrc);
            int alive = net_feeler_probe(srcpool[pick]);      /* fRelay=0, as Core's feelers (set in net_policy.c) */
            fprintf(stderr,"[net] feeler %s -> %s\n", srcpool[pick], alive?"alive":"dead");
            /* Core: a feeler that completes the handshake is addrman.Good() -- the
             * address moves to `tried`, as an outbound leg does (rpc_fill_peer_slot,
             * NET-10). Until 2026-11-06 the result was only logged, and no feeler
             * ever succeeded (see net_parse_v4). */
            if(alive){ ab2_t* fb = addr_book();
                if(fb){ bmc_addr_t a;
                    if(bmc_addr_from_string_port(&a, srcpool[pick], 0) && bmc_addr_is_routable(&a)) ab2_mark_tried(fb, &a); } }
        }
        pb_rotation();

        if(reorg_ok) reorg_chainwork_sync(store_buf, 0);
        /* A catch-up failure is RECOVERABLE, not terminal. It used to set
         * utxo_live_ok=0, which left the node serving blocks with no UTXO
         * tracking at all -- silently, until a human noticed and restarted
         * it. That happened twice on 2026-08-18. The usual cause (a full
         * manifest) is cleared by a compaction, so: try recovery, retry
         * once, and on repeated failure back off and RETRY LATER rather
         * than giving up for the life of the process. */
        if(utxo_live_ok && now_ms >= utxo_retry_at_ms){
            phase_timer_t utxo_ct_pt; phase_start(&utxo_ct_pt);
            long ar = utxo_live_catchup(store_buf);
            { extern long utxo_live_call_rejected_height(void);
              long rj = utxo_live_call_rejected_height();
              if(rj >= 0)
                  fprintf(stderr,"[dl] block at height %ld REJECTED (%s) and invalidated -- archive at %d, connected %ld; the next rotation fetches the chain that avoids it\n",
                          rj, utxo_live_last_reject(), *(int*)(store_buf+24), utxo_live_applied_height());
              else if(utxo_live_call_mutated_height() >= 0)
                  fprintf(stderr,"[dl] block at height %ld MUTATED (%s) -- dropped, nothing marked, archive at %d, connected %ld; the next rotation fetches it again\n",
                          utxo_live_call_mutated_height(), utxo_live_last_reject(), *(int*)(store_buf+24), utxo_live_applied_height()); }
            if(ar < 0){
                /* Incident 2026-09-01: recovery is no longer blind. Compaction
                 * runs ONLY when utxo_live says the failure is a store error
                 * with a full manifest; a consensus reject or any other
                 * failure backs off and retries WITHOUT touching the runs
                 * (the block is re-applied from the checkpoint; if the
                 * archive is repaired meanwhile it will pass, otherwise it
                 * fails the same way and stays DEGRADED -- visibly). After a
                 * compaction the whole set is walked and must equal the
                 * pre-recovery count, or UTXO tracking halts for good. */
                long rounds = -1;
                if(utxo_live_halted()){
                    /* a spend found its coin absent right after verification resolved
                     * it: the store is lying and nothing downstream can be trusted */
                    utxo_live_ok = 0; g_utxo_live_on = 0; dl_publish_connected_tip();
                    fprintf(stderr,"[dl] UTXO TRACKING HALTED at height %ld: store lookup inconsistency during apply (incident 2026-09-01 class). "
                                   "Blocks keep flowing without UTXO tracking; operator must drop and rebuild the UTXO state.\n",
                            utxo_live_applied_height());
                } else if(utxo_live_recovery_applicable()){
                    long count_before = utxo_live_count();
                    fprintf(stderr,"[dl] utxo_live_catchup FAILED at height %ld with a full manifest -- compacting in place (pre-recovery count %ld)\n",
                            utxo_live_applied_height(), count_before);
                    rounds = utxo_live_recover();
                    if(!utxo_live_verify_after_recovery(count_before)){
                        utxo_live_ok = 0; g_utxo_live_on = 0; dl_publish_connected_tip();
                        fprintf(stderr,"[dl] UTXO TRACKING HALTED at height %ld: the set is inconsistent after recovery. "
                                       "Blocks keep flowing without UTXO tracking; operator must drop and rebuild the UTXO state.\n",
                                utxo_live_applied_height());
                        ar = -1;
                    } else {
                        ar = utxo_live_catchup(store_buf);
                    }
                } else {
                    fprintf(stderr,"[dl] utxo_live_catchup FAILED at height %ld: %s%s%s -- recovery refused (not a full manifest); will retry from the checkpoint\n",
                            utxo_live_applied_height() + 1,
                            utxo_live_fail_kind_name(utxo_live_last_fail_kind()),
                            utxo_live_last_fail_kind() == 1 ? ": " : "",
                            utxo_live_last_fail_kind() == 1 ? utxo_live_last_reject() : "");
                }
                if(ar >= 0){
                    utxo_fail_streak = 0;
                    fprintf(stderr,"[dl] utxo recovery SUCCEEDED (%ld compaction round(s), post-recovery walk verified) -- tracking continues at height %ld\n",
                            rounds, utxo_live_applied_height());
                } else if(!utxo_live_ok){
                    /* halted: no backoff, no retry -- the heartbeat carries the marker */
                } else {
                    if(utxo_fail_streak < 30) utxo_fail_streak++;
                    long shift = utxo_fail_streak - 1; if(shift > 6) shift = 6;
                    long backoff = UTXO_RETRY_BASE_MS << shift;
                    if(backoff > UTXO_RETRY_MAX_MS) backoff = UTXO_RETRY_MAX_MS;
                    utxo_retry_at_ms = now_ms + backoff;
                    fprintf(stderr,"[dl] utxo STILL failing after recovery (streak=%ld) -- DEGRADED (no UTXO tracking), retrying in %lds\n",
                            utxo_fail_streak, backoff/1000);
                }
            } else if(utxo_fail_streak){
                fprintf(stderr,"[dl] utxo tracking healthy again after %ld failed attempt(s)\n", utxo_fail_streak);
                utxo_fail_streak = 0;
            }
            if(ar > 0 && utxo_live_ok) dl_maybe_prune(store_buf, utxo_live_applied_height(), 1);
            if(ar > 0){
                fprintf(stderr,"[dl] updating utxo: applied %ld block(s), now at height %ld, live=%ld (%.2fs)\n",
                        ar, utxo_live_applied_height(), live_utxo_disp(), phase_elapsed(&utxo_ct_pt));
            }
        }
        /* QUIESCENT POINT: catch-up has returned, so no put/del/flush is in
         * flight and a point query cannot race the writer. This is the only
         * place the worker answers gettxout. */
        txoq_service();
        /* The header mirror follows the ARCHIVE (it is derived from stored
         * blocks and feeds the downloader's own header fetch), so it keeps
         * its own watcher on the stored tip -- whichever path appended. */
        {
            int now_stored = *(int*)(store_buf+24);
            if(now_stored != last_seen_stored){
                if(now_stored > last_seen_stored) dl_header_mirror_topup(store_buf);
                last_seen_stored = now_stored;
            }
        }
        dl_new_block_choke();   /* the 3.1 choke point; shared with the parallel downloader (step 1) */
        /* Drain transactions staged by other processes (this worker's own
         * accepts publish as they are staged -- zmqn_set_publisher above)
         * and service subscriber handshakes. Both are cheap no-ops when ZMQ
         * is unconfigured. */
        /* audit finding 8: subscriber servicing has its own thread now
         * (daemon/zmq_pub.c), so this loop -- whose job is block download --
         * no longer walks the subscriber list at all. Only the staged-tx
         * drain remains, which is a cheap no-op when ZMQ is unconfigured.
         * This is the shape Core has for free: libzmq services subscribers on
         * its own I/O thread and Core's hot paths never touch them. */
        if (zmqpub_active()) zmqn_drain();
        dl_ready_check(utxo_live_ok);   /* the [ready] finish line, once (2026-10-04) */
        if(now_ms >= next_heartbeat_ms){
            int live_peers=0; for(int i=0;i<mux_n_out;i++) if(mux_out_fd[i]>=0) live_peers++;
            char upbuf[UPTIME_BUF];
            int failing=legs_sync_failing();
            char failbuf[32]; failbuf[0]=0;
            if(failing) snprintf(failbuf, sizeof failbuf, " sync_failing=%d", failing);
            char storedbuf[40]; storedbuf[0]=0;
            { long pt = node_public_tip(store_buf), stt = *(int*)(store_buf+24);
              if(stt != pt) snprintf(storedbuf, sizeof storedbuf, " stored=%ld", stt); }
            /* 2026-09-30: the tx relay's IBD gate (g_dl_in_ibd, #344) was
             * rewritten only by the new-block choke point, so its boot value
             * stood until the first block connected after a restart -- the
             * Mac nodes took no announcements for the whole first inter-block
             * gap after the #343-#355 deploy (mempool frozen at the loaded
             * count, every leg's invs dropped whole). Refresh it here, once a
             * heartbeat, from the tip itself; say when it flips; and while it
             * is closed, or the tx-accept path never came up, say so in the
             * heartbeat line, with the count of announcements dropped. */
            char relaybuf[64]; relaybuf[0]=0;
            { int ib = dl_ibd_latch(dl_tip_is_ibd());
              if(ib != g_dl_in_ibd){
                  fprintf(stderr, ib ? "[dl] tx announcements are dropped from here: the tip is older than maxtipage (initial block download)\n"
                                     : "[dl] tx announcements are taken again: the tip is within maxtipage (the flag had stood at 'in IBD' since boot or the last stale tip)\n");
                  g_dl_in_ibd = ib; }
              extern long txrelay_ibd_dropped_count(void);
              if(g_dl_in_ibd) snprintf(relaybuf, sizeof relaybuf, " relay=off(ibd, %ld dropped)", txrelay_ibd_dropped_count());
              else if(!txsub_worker_ready()) snprintf(relaybuf, sizeof relaybuf, " txsub=not-ready"); }
            if(g_dialmem) fprintf(stderr,"[dial] memory: %d address(es) remembered, %llu candidate(s) skipped under backoff; blocks: %lu claimed, %lu duplicate fetch(es) avoided (%lu of them already stored)\n", dialmem_count(g_dialmem), (unsigned long long)g_dialmem->skips, g_inflight.claims, g_inflight.refused, g_inflight.refused_stored);
            fprintf(stderr,"[dl] heartbeat: tip=%ld%s peers=%d/%d txouts=%ld uptime=%s%s%s%s\n",
                    node_public_tip(store_buf), storedbuf, live_peers, mux_n_out,
                    utxo_live_ok?live_utxo_disp():-1L,
                    fmt_uptime(upbuf, (now_ms-boot_ms)/1000), failbuf, relaybuf,
                    utxo_live_halted() ? "  [UTXO HALTED -- inconsistent after recovery; drop and rebuild]"
                    : utxo_fail_streak ? "  [UTXO DEGRADED -- retrying]" : "");
            if(g_cfg.maxuploadtarget_mb > 0)
                fprintf(stderr,"[dl] upload: %lldMB of %ldMB this 24h window\n",
                        upload_bytes_this_window()>>20, g_cfg.maxuploadtarget_mb);
            { extern long hdrtree_prune_below(long); long ptip = (long)*(int*)(store_buf+24); if(ptip > 20000) hdrtree_prune_below(ptip - 20000); }   /* the fork tree keeps the recent past */
            /* the coinstats history's health and repair, once a heartbeat (2026-09-08) */
            if(g_cfg.coinstatsindex){
                extern int csi_hist_repair_tick(long, int, long long);
                long target = utxo_live_ok ? utxo_live_applied_height() : (long)*(int*)(store_buf+24);
                csi_hist_repair_tick(target, dl_tip_is_ibd(), (long long)time(NULL));
            }
            /* 2026-09-16: the block filter index builds itself at the block
             * choke point from genesis (bfilter_index.c) and the trailing
             * index builders tick there too, so this heartbeat only has to
             * cover the caught-up phase, where the choke point is quiet. */
            dl_index_trail_tick(utxo_live_ok ? utxo_live_applied_height() : -1);
            heap_trim_tick("worker");
            /* Relay-pool health. Silent when nothing has been parked, so a
             * node with no orphan traffic prints nothing extra. */
            { extern long txrelay_stats(long*,long*,long*,long*,long*,long*);
              long pk=0, rs=0, dr=0, ok=0, fl=0, held=0;
              if(txrelay_stats(&pk,&rs,&dr,&ok,&fl,&held))
                  fprintf(stderr,"[txrelay] orphans: %ld held, %ld parked, %ld resolved, "
                                 "%ld dropped; 1p1c: %ld accepted, %ld failed\n",
                          held, pk, rs, dr, ok, fl);
              { extern void txrelay_stats2(long*,long*,long*,long*,long*,long*);
                long t_ttl, t_ev, t_rj, t_pr, t_nf, t_rf; txrelay_stats2(&t_ttl,&t_ev,&t_rj,&t_pr,&t_nf,&t_rf);
                extern long txrelay_sync_deferred_count(void); extern long txrelay_drained_count(void);
                extern void txrelay_stats3(long*,long*,long*);
                long t_ro, t_gu, t_wa; txrelay_stats3(&t_ro, &t_gu, &t_wa);
                if (dr || t_pr)
                    fprintf(stderr,"[txrelay] orphan drops: %ld ttl, %ld evicted, %ld rejected | parents requested %ld, notfound %ld, re-requested after timeout %ld, retried on another peer %ld, drained %ld (gave up %ld, in flight %ld), sync deferred %ld\n",
                            t_ttl, t_ev, t_rj, t_pr, t_nf, t_rf, txrelay_drained_count(), t_ro, t_gu, t_wa, txrelay_sync_deferred_count()); } }
            /* the inbound handoff ring: silent unless it dropped something */
            { extern void txho_stats(unsigned long long*, unsigned long long*, unsigned long long*, unsigned long long*);
              static unsigned long long prev_drop;
              unsigned long long hp = 0, hq = 0, hf = 0, hb = 0; txho_stats(&hp, &hq, &hf, &hb);
              if(hf + hb != prev_drop){
                  fprintf(stderr, "[txhandoff] inbound transactions: %llu queued, %llu validated, dropped %llu (ring full) %llu (over %lu bytes)\n",
                          hp, hq, hf, hb, 400000UL);
                  prev_drop = hf + hb; } }
            next_heartbeat_ms = now_ms + DL_HEARTBEAT_MS;
        }
        if(!did){
            if(g_utxo_live_on){ extern void utxo_live_bg_poll(void); utxo_live_bg_poll(); }   /* B3 at the tip (2026-10-07): adopt a finished flush writer / compaction within a rotation */
            txoq_idle_rest(200);      /* all idle: rest before next rotation -- awake for gettxout */
        }
        /* background leg-fill: gradually acquire live legs toward MUX_MAX_OUT
         * from the discovered candidate pool. Boot rarely lands all 8 at once
         * on a variable network, so keep trying to add a leg occasionally
         * (rate-limited) instead of giving up at the initial dial. Uses the
         * proven outbound_connect path (works for reachable peers). */
        /* background dials: install whatever completed since the last rotation */
        { dh_result_t dr; int dfd; char dhost[128];
          while(dh_poll(&dr, &dfd, dhost, sizeof dhost)){
              if(dr.ok && dfd >= 0){ if(!dh_install_leg(dhost, dfd, &dr)) fprintf(stderr, "[dial] %s: background dial landed but the leg was not installed\n", dhost); }
              else { if(host_is_block_only(dhost) && !bo_host_is_leg(dhost)) bo_forget(dhost);   /* 2026-10-01: a failed block-only dial frees its registry slot */
                     long bo = g_dialmem ? dialmem_note_failure(g_dialmem, dhost, strstr(dr.why, "handshake") ? DM_REFUSED : DM_CONNECT_FAIL, dialmem_now()) : 0;
                     char dip[128]; ctl_ip_only(dhost, dip, sizeof dip);
                     int mk = node_config_manual_kind(dip);   /* manual peers are exempt from the dial memory (the dial gate) */
                     if(mk) fprintf(stderr, "[dial] %s: background dial failed: %s (a %s peer: redialled within %.1f s, as Core does)\n", dhost, dr.why[0] ? dr.why : "?",
                                    mk == 2 ? "connect=" : "addnode=", (mk == 2 ? CONNECT_RETRY_FLOOR_MS : ADDNODE_RETRY_FLOOR_MS) / 1000.0);
                     else fprintf(stderr, "[dial] %s: background dial failed: %s (not dialled again for %ld min)\n", dhost, dr.why[0] ? dr.why : "?", bo / 60); }
          } }
        /* reserved slots: at least ONE leg per reachable anonymity network,
         * dialled in the background, on top of the clearnet legs (Core keeps
         * an extra network-specific outbound for the same reason) */
        /* CC-4: keep bo_want() block-relay-only legs on clearnet, dialled in the
         * background like the anonymity-network reserved legs below. The host is
         * registered as block-only BEFORE the dial so the version carries fRelay=0. */
        /* 2026-10-01: count the REGISTRY (live block-only legs + dials in
         * flight), not the live legs: four dials went out in 50 s at boot while
         * none had landed, and the three that landed made 3 block-only legs */
        if((rot % 8)==0) bo_prune();
        if((rot % 8)==0 && g_bo_n < bo_want() && mux_n_out < MUX_MAX_OUT && dh_extra_allowed()){
            static int bo_cursor = 0;                       /* 2026-09-10: rotate through the pool; a refused host is not first again */
            for(int step = 0; step < nsrc; step++){
                int ci = (bo_cursor + step) % (nsrc > 0 ? nsrc : 1);
                int net = leg_net_of(srcpool[ci]);
                if(net != BMC_NET_IPV4 && net != BMC_NET_IPV6) continue;
                int already = 0; for(int k = 0; k < mux_n_out; k++) if(mux_out_fd[k] >= 0 && !strcmp(mux_out_host[k], srcpool[ci])){ already = 1; break; }
                if(already || host_is_block_only(srcpool[ci])) continue;
                { char ip[128]; ctl_ip_only(srcpool[ci], ip, sizeof ip); if(ctl_is_banned(ip)) continue; }
                if(g_dialmem && !dialmem_allowed(g_dialmem, srcpool[ci], dialmem_now())) continue;   /* under backoff */
                bo_add(srcpool[ci]);
                if(!host_is_block_only(srcpool[ci])) continue;   /* the registry is full: an unregistered dial would come up fRelay=1 */
                bo_cursor = (ci + 1) % (nsrc > 0 ? nsrc : 1);
                fprintf(stderr, "[dial] %s: dialing as block-relay-only (%d of %d, %d live)\n", srcpool[ci], g_bo_n, bo_want(), legs_block_only());
                dh_start_slot(srcpool[ci], out_port, DH_SLOT_EXTRA);
                break;
            }
        }
        if((rot % 8)==0 && g_node_status && g_node_status->net_active && mux_n_out < MUX_WANT_OUT() + 2 && mux_n_out < MUX_MAX_OUT){
            static const int anon_nets[2] = { BMC_NET_TORV3, BMC_NET_I2P };
            for(int an = 0; an < 2 && dh_inflight_count() < DH_MAX; an++){
                int net = anon_nets[an];
                if(!dialer_net_reachable(net) || legs_on_net(net) > 0 || dh_inflight_net(net)) continue;
                int ci = dh_reserved_pick(an, net, srcpool, nsrc);
                if(ci >= 0 && dh_extra_allowed()) dh_start_slot(srcpool[ci], out_port, DH_SLOT_EXTRA);
            }
        }
        /* CC-6: Core CheckForStaleTipAndEvictPeers -- when no block has arrived
         * for 30 minutes and we are not catching up, want ONE extra full-relay
         * leg so a partition is noticed (Core's m_try_another_outbound_peer).
         * The extra leg is not torn down when the tip is fresh again: the
         * want simply drops back and normal leg churn absorbs it. */
        extern int tx_accept_stale_tip_extra(long now);
        int stale_extra = tx_accept_stale_tip_extra((long)time(NULL));
        { static int prev_stale = 0;
          if(stale_extra != prev_stale){ fprintf(stderr, "[dial] tip %s: wanting %d outbound\n", stale_extra ? "stale for 30 min (no block seen)" : "fresh again", MUX_WANT_OUT() + stale_extra); prev_stale = stale_extra; } }
        if(mux_n_out - legs_anon() - legs_block_only() < MUX_WANT_OUT() + stale_extra && (rot % 8)==0){
            /* ONE summary line per pass, not one per candidate: this loop walks
             * the whole live pool (up to nsrc) when nothing connects, so a
             * per-candidate log would flood exactly when the node is sickest. */
            int topup_fail = 0; char topup_why[160] = "";
            /* ONE leg per pass, and at most a few failed dials: this loop runs
             * inline in the worker, and an anonymity-network dial costs tens of
             * seconds (circuit + handshake). Filling three empty slots with
             * onion peers in one pass starved the heartbeat for three minutes
             * (2026-09-01 01:34) and tripped the deploy guard; the next pass
             * (8 rotations later) fills the next slot. */
            int topup_filled = 0;
            for(int ci=0; ci<nsrc && mux_n_out - legs_anon() - legs_block_only() < MUX_WANT_OUT() + stale_extra && mux_n_out<MUX_MAX_OUT; ci++){
                if(topup_filled >= 1 || topup_fail >= 4) break;
                if(leg_is_anon_net(leg_net_of(srcpool[ci]))) continue;   /* the helper owns those */
                if(host_is_block_only(srcpool[ci])) continue;   /* 2026-10-01: a block-only host (leg or dial in flight) is not a full-relay candidate */
                int already=0;
                for(int k=0;k<mux_n_out;k++) if(!strcmp(mux_out_host[k],srcpool[ci])){ already=1; break; }
                if(already) continue;
                if(g_dialmem && !dialmem_allowed(g_dialmem, srcpool[ci], dialmem_now())) continue;   /* 2026-09-09: under backoff */
                /* 2026-09-10: one background dial per top-up tick; the result
                 * appends a leg through dh_install_leg when it lands. Never an
                 * inline connect in the loop that reads the legs. */
                if(dh_inflight_for(-1)) break;                       /* a top-up dial is already out */
                if(dh_start_slot(srcpool[ci], out_port, -1)) topup_filled++;
                else { if(!topup_fail++) snprintf(topup_why,sizeof topup_why,"%s: no dial helper free", srcpool[ci]); }
            }
            if(topup_fail)
                fprintf(stderr,"[dl] outbound top-up: %d dial(s) not started, first %s\n",
                        topup_fail, topup_why);
        }

        /* manual connections (addnode add / onetry): one dial per rotation,
         * inline like the top-up (an IP dial is milliseconds), whether or not
         * the node "wants" more outbound -- Core's manual peers are extra to
         * the target. A persistent entry that drops is re-queued at the drop
         * site with backoff; a onetry entry is consumed here. */
        if(mux_n_out < MUX_MAX_OUT){
            long long nowsec = (long long)time(NULL);
            const char* mh = ctl_dial_next(nowsec, ctl_dial_is_leg);
            if(mh && !leg_is_anon_net(leg_net_of(mh))){
                char host[64]; snprintf(host, sizeof host, "%s", mh);
                int nfd = outbound_connect(host, 300, out_port);
                if(nfd >= 0){
                    strncpy(mux_out_host[mux_n_out], host, 127);
                    mux_out_fd[mux_n_out] = nfd; txrelay_leg_reset(nfd); leg_note_installed(mux_n_out); mux_out_kind[mux_n_out] = host_is_block_only(host) ? LEG_BLOCK_ONLY : LEG_FULL;
                    mux_out_wants_v2[mux_n_out] = (unsigned char)g_peer_wants_addrv2;
                    txrelay_fd_set_wtxid(nfd, (int)g_peer_wtxidrelay);   /* BIP339 (2026-10-03) */
                    mux_out_peer[mux_n_out] = 0;
                    anchor_locator(mux_out_loc[mux_n_out]);
                    mux_out_nextretry[mux_n_out] = 0;
                    { char pv[256]; format_peer_version_info(pv, sizeof pv);
                      fprintf(stderr,"[dl] filled outbound %d = %s (fd %d) %s addrv2=%d wtxid=%d [manual: addnode]\n", mux_n_out, host, nfd, pv, (int)mux_out_wants_v2[mux_n_out], (int)g_peer_wtxidrelay); }
                    rpc_fill_peer_slot(mux_n_out, host);
                    rpc_note_peer_socket(mux_n_out, nfd);
                    mux_n_out++;
                    ctl_dial_report(host, 1, nowsec);
                } else {
                    fprintf(stderr,"[dl] addnode %s: dial failed (%s)%s\n", host, dial_fail_reason(), ctl_dial_listed(host) ? "; retrying with backoff" : "");
                    ctl_dial_report(host, 0, nowsec);
                }
            }
        }
    }
}

/* The outbound multiplexer: ONE poll() loop over the listen socket + all N
 * outbound seed fds. Inbound accepts are forked to node_serve_loop children
 * (preserved behavior); outbound legs run inline (node_sync + announce).
 * `peers` = host names (pool of `pool_len`); `nwant` of them are connected on
 * entry at `out_port` (best effort), and dead legs are re-dialed by rotating
 * through the pool (D2 fix).
 *
 * IMPORTANT: the listener socket is created FIRST, before any outbound
 * connect. The outbound legs are best-effort; if they all fail the mux still
 * serves inbound from the listener. Creating the listener up front also
 * means `serve` is live to inbound peers immediately (the listener exists
 * even while the outbound legs are still connecting), which the old order
 * (connect-all-outbound-then-listen) did not guarantee. */
/* ---- embedded JSON-RPC server (docs/RPC_LIVE_NODE.md) --------------------
 * The serve daemon hosts the same rpc_server as bitcoin_rpcd so it can answer
 * LIVE-node RPCs (getconnectioncount/getnetworkinfo, later peers/mempool) that
 * a read-only process cannot. The live counts cross the fork boundary via a
 * MAP_SHARED node_status_t (g_node_status) allocated before the worker fork:
 * the download worker publishes n_out/tip_height, the parent publishes
 * n_inbound, and the parent's RPC thread reads it. (Includes + g_node_status /
 * g_rpc_wallet are declared near the top of the file so serve_download_worker,
 * defined earlier, can publish into the shared status.) */

/* rpcport/rpcuser/rpcpassword, as node_config_load resolved them.
 *
 * CFG-1 (audit 2026-10-23): this used to re-read the config file with a flat
 * parser of its own -- no [sections], no includeconf, no inline '#' comments,
 * the LAST value winning wherever it appeared, and rpcport through atoi. So a
 * `[regtest] rpcpassword=` block was a working mainnet credential, and
 * rpcport=70000 wrapped through htons to 4464. node_config.c now reads these
 * three keys with everything else, with Core's scoping and precedence, and
 * refuses a bad rpcport at load time as Core's CheckHostPortOptions does. */
static void serve_rpc_read_creds(int* port, char* user, size_t ucap, char* pass, size_t pcap){
    *port = g_cfg.rpcport > 0 ? g_cfg.rpcport : g_chainp->default_rpc_port;   /* 8332 main / 18443 regtest */
    snprintf(user, ucap, "%s", g_cfg.rpcuser);
    snprintf(pass, pcap, "%s", g_cfg.rpcpassword);
}

/* Start the embedded RPC server in the serve parent (non-blocking: rpc_server
 * runs its own accept thread). No-op with a log line if creds are absent. */
/* getblocktemplate per-tx "sigops" (sigop COST units): the legacy count x4
 * (WITNESS_SCALE_FACTOR). Core additionally counts P2SH-redeem and witness
 * sigops, which need the prevout scripts -- a UTXO view this path does not
 * resolve. A LOWER BOUND, documented in PARITY_PLAN; never fabricated. */
static long gbt_sigops_legacy4(const unsigned char* tx, unsigned long len){
    extern long tx_legacy_sigops(const unsigned char*, unsigned long);
    long n = tx_legacy_sigops(tx, len);
    /* SCR-10: -1 means the transaction did not parse. Every transaction in a
     * template came from the mempool and was parsed to get there, so this is
     * unreachable; it is clamped rather than propagated because "sigops" is a
     * COUNT in the template JSON and a negative one would be a worse lie than
     * a zero. The clamp is about the field's type, not a judgment that the
     * transaction is fine. */
    return n < 0 ? 0 : n * 4;
}

/* wallet-encryption glue: the live seed the RPC wallet points at, and the
 * loaded mnemonic encryptwallet seals. Installed/read via the extern hooks
 * wallet_enc_state.c and rpc_wallet_ops.c call. */
static unsigned char g_wallet_seed[64];
static char g_wallet_mnemonic[768];
static char g_wallet_bip39pass[256];
static void wenc_install_seed(const unsigned char* s){
    if (s){ memcpy(g_wallet_seed, s, 64); g_rpc_wallet.seed = g_wallet_seed; }
    else  { memset(g_wallet_seed, 0, 64); g_rpc_wallet.seed = 0; }
}
/* Registered with wallet_enc_state.c as its mnemonic provider (see
 * wenc_set_mnemonic_provider). wenc_current_mnemonic() lives there so the RPC
 * layer and unit tests link against the state module, not this file. */
static int provide_wallet_mnemonic(char* out, long cap, char* pass_out, long pcap){
    if (!g_wallet_mnemonic[0]) return 0;
    snprintf(out, (size_t)cap, "%s", g_wallet_mnemonic);
    snprintf(pass_out, (size_t)pcap, "%s", g_wallet_bip39pass);
    return 1;
}
/* WAL-3 (audit 2026-09-03): registered with wallet_enc_state.c and called once
 * encryptwallet has sealed the mnemonic AND verified the container opens. From
 * that moment the container is the source of truth -- wenc_unlock re-derives
 * the seed from it -- so these two must not outlive it. They used to sit here
 * for the life of the process: `walletlock` zeroed the seed and reported a
 * locked wallet while the provider went on serving the mnemonic and its BIP39
 * passphrase, both readable from /proc/<pid>/mem, a swap partition or a
 * hibernation image. secure_zero, because a plain memset on a buffer that is
 * dead afterwards is exactly the store -O2 may delete. */
static void forget_wallet_mnemonic(void){
    secure_zero(g_wallet_mnemonic, sizeof g_wallet_mnemonic);
    secure_zero(g_wallet_bip39pass, sizeof g_wallet_bip39pass);
    fprintf(stderr, "[wallet] mnemonic sealed and verified: plaintext copy cleared from memory\n");
}

/* -persistmempool reload on its own thread (see serve_start_rpc). */
static pthread_t g_mempool_reload_thread;
static volatile int g_mempool_reload_started;
static void* mempool_reload_thread(void* arg){
    (void)arg;
    extern long rpc_node_mempool_load(const char* path);
    long acc = rpc_node_mempool_load("mempool.dat");
    if(acc < 0) fprintf(stderr,"[mempool] mempool.dat present but could not be read -- starting empty\n");
    return NULL;
}
/* Called from the shutdown path before the dump: a reload still running
 * aborts on the flag within milliseconds (mpd_import_one polls it every
 * 3 ms and then drains the file without waiting), and the dump must not
 * race its last submission. */
static void mempool_reload_join(void){
    if(g_mempool_reload_started){ pthread_join(g_mempool_reload_thread, NULL); g_mempool_reload_started = 0; }
}

static void serve_start_rpc(const char* dir, const char* cfgpath){
    static char user[sizeof g_cfg.rpcuser], pass[sizeof g_cfg.rpcpassword]; int port;
    (void)cfgpath;
    serve_rpc_read_creds(&port, user, sizeof user, pass, sizeof pass);
    /* Start on ANY usable credential, not just rpcuser/rpcpassword.
     *
     * This used to bail out whenever those two were absent, which meant
     * deleting a plaintext password from the config -- the thing the security
     * audit asked for -- silently turned the whole RPC server off. Cookie
     * authentication was already implemented, enabled by default and
     * verified working; it just never got the chance to run, because the
     * server never started.
     *
     * Core's behaviour is the right one: the cookie IS the default
     * credential, and rpcuser/rpcpassword are the legacy alternative. So the
     * server starts if a cookie will be emitted, or an rpcauth entry exists,
     * or a user/password pair is configured -- and only refuses when there
     * is genuinely no way to authenticate, which would otherwise be an open
     * RPC port. */
    if (!user[0] || !pass[0]){
        if (!g_cfg.rpccookie && g_cfg.n_rpcauth == 0){
            fprintf(stderr, "[rpc] no rpcuser/rpcpassword, no rpcauth and rpccookie=0 "
                            "-- nothing could authenticate, so the embedded RPC server "
                            "is disabled\n");
            return;
        }
        fprintf(stderr, "[rpc] no rpcuser/rpcpassword -- using %s%s%s\n",
                g_cfg.rpccookie ? "cookie authentication" : "",
                (g_cfg.rpccookie && g_cfg.n_rpcauth) ? " and " : "",
                g_cfg.n_rpcauth ? "rpcauth credentials" : "");
    }
    (void)dir;   /* the daemon has already chdir'd into the datadir */
    if (rpc_chain_open(NULL))
        fprintf(stderr, "[rpc] block archive opened (chain RPCs live)\n");
    else
        fprintf(stderr, "[rpc] no archive index -- chain RPCs will report -28 until built\n");
    /* chain identity + rules for the RPC layer (regtest: halving 150,
     * fPowNoRetargeting; mainnet values are rpc_chain's own defaults) */
    rpc_chain_set_chainparams(g_chainp->name, g_chainp->halving_interval,
                              g_chainp->pow_no_retargeting,
                              g_chainp->allow_min_difficulty,
                              g_chainp->pow_limit_bits,
                              g_chainp->enforce_bip94);
    /* getblocktemplate proposal mode evaluates through the worker's
     * submit channel (rpc_node.c owns the staging) */
    { extern long rpc_node_submit_proposal(const char*, char*, unsigned long);
      rpc_chain_set_proposal(rpc_node_submit_proposal); }
    rpc_node_set_status_rw(g_node_status);   /* writable: enables sendrawtransaction staging */
    rpc_chain_set_public_tip_fn(rpc_public_tip);   /* 3.1: every chain RPC's tip is the CONNECTED tip */
    /* 2026-09-19: an index is consulted and listed only when its key is on */
    { extern void rpc_chain_set_index_config(int, int, int, int, int) __attribute__((weak));   /* rules that build this file without rpc_chain.o */
      if (rpc_chain_set_index_config)
          rpc_chain_set_index_config(g_cfg.txindex, g_cfg.txospenderindex, g_cfg.blockfilterindex, g_cfg.coinstatsindex, g_cfg.addrindex); }
    /* getnetworkinfo tells the truth about the transports: reachability from
     * the dialer, our i2p destination, and (once the tor listener is up,
     * below in tor_onion_listener) the onion hostname. */
    { extern int dialer_net_reachable(int);
      extern const char* dialer_i2p_b32(void);
      extern void rpc_node_set_net_hooks(int (*)(int), const char* (*)(void));
      rpc_node_set_net_hooks(dialer_net_reachable, dialer_i2p_b32); }
    /* Core -walletdir: every wallet file lives there (absolute, or relative
     * to the chain directory we are in). Created 0700 if absent; the RPC
     * wallet layer learns it through its setter, never from node_config. */
    /* wallet policy defaults from the config (2026-09-01) -- independent of walletdir */
    { rpc_wops_defaults wd;
      wd.addresstype = rpc_wops_type_from_name(g_cfg.addresstype); if(wd.addresstype < 0) wd.addresstype = WOT_BECH32;
      wd.changetype  = g_cfg.changetype[0] ? rpc_wops_type_from_name(g_cfg.changetype) : -1;
      wd.txconfirmtarget = g_cfg.txconfirmtarget; wd.walletrbf = g_cfg.walletrbf; wd.walletbroadcast = g_cfg.walletbroadcast;
      wd.mintxfee_satkvb = g_cfg.mintxfee_satkvb; wd.fallbackfee_satkvb = g_cfg.fallbackfee_satkvb;
      wd.discardfee_satkvb = g_cfg.discardfee_satkvb; wd.consolidatefeerate_satkvb = g_cfg.consolidatefeerate_satkvb;
      wd.maxapsfee_sat = g_cfg.maxapsfee_sat; wd.avoidpartialspends = g_cfg.avoidpartialspends;
      wd.spendzeroconfchange = g_cfg.spendzeroconfchange;
      wd.maxtxfee_sat = g_cfg.maxtxfee_sat;
      rpc_wops_set_defaults(&wd); }
    if(g_cfg.walletdir[0]){
        struct stat wsb;
        if(stat(g_cfg.walletdir, &wsb) != 0){
            if(mkdir(g_cfg.walletdir, 0700) == 0) fprintf(stderr, "[wallet] created walletdir %s\n", g_cfg.walletdir);
            else fprintf(stderr, "[wallet] walletdir %s: cannot create (%s) -- wallet files will fail to open\n", g_cfg.walletdir, strerror(errno));
        } else if(!S_ISDIR(wsb.st_mode)) fprintf(stderr, "[wallet] walletdir %s is not a directory\n", g_cfg.walletdir);
        extern void rpc_wops_set_walletdir(const char*);
        rpc_wops_set_walletdir(g_cfg.walletdir);
        fprintf(stderr, "[wallet] walletdir=%s\n", g_cfg.walletdir);
    }
    /* Wallet bootstrap: if the CLI's own wallet store is present in the
     * datadir, load it (BMC_WALLET_PASS env or <store>.pass file, exactly the
     * CLI's own resolution order) and hand the RPC layer the seed --
     * getnewaddress/getwalletinfo etc. then serve the REAL wallet. Absent
     * store = wallet RPCs stay unconfigured, exactly as before. */
    /* wallet encryption (daemon/wallet_enc_state.c): the seed installer lets
     * walletpassphrase/walletlock flip the live RPC seed at runtime, and the
     * mnemonic provider lets encryptwallet seal the loaded wallet. If an
     * ENCRYPTED store exists, adopt it locked and skip the plaintext load. */
    if(g_cfg.disablewallet){
        fprintf(stderr, "[rpc] wallet disabled (disablewallet=1) -- wallet RPCs report no wallet\n");
    } else
    { extern void wenc_set_seed_installer(void (*)(const unsigned char*));
      extern void wenc_set_mnemonic_provider(int (*)(char*, long, char*, long));
      extern void rpc_wops_set_seed_installer(void (*)(const unsigned char*));
      extern int  wenc_boot(const char*);
      wenc_set_seed_installer(wenc_install_seed);
      wenc_set_mnemonic_provider(provide_wallet_mnemonic);
      { extern void wenc_set_mnemonic_forget(void (*)(void));
        wenc_set_mnemonic_forget(forget_wallet_mnemonic); }
    /* WAL-3 (rest): the wallet secrets are statics that live for the life of
     * the process, so lock them out of swap and out of any core file before
     * anything is written into them. Said out loud either way: an operator
     * whose RLIMIT_MEMLOCK is too low should know the seed can reach swap,
     * and a line saying it succeeded is the only evidence that it did. */
    { int a = secure_lock(g_wallet_seed, sizeof g_wallet_seed);
      int b = secure_lock(g_wallet_mnemonic, sizeof g_wallet_mnemonic);
      int c = secure_lock(g_wallet_bip39pass, sizeof g_wallet_bip39pass);
      extern int wenc_lock_secrets(void);
      int d = wenc_lock_secrets();
      if (a && b && c && d)
          fprintf(stderr,"[wallet] seed, mnemonic and passphrase locked into RAM "
                         "(mlock) and excluded from core dumps\n");
      else
          fprintf(stderr,"[wallet] WARNING: could not lock wallet secrets into RAM "
                         "(seed=%d mnemonic=%d passphrase=%d container=%d) -- they may "
                         "reach swap or a hibernation image. Raise RLIMIT_MEMLOCK "
                         "(LimitMEMLOCK= in the unit file) to fix.\n", a, b, c, d);
    }

      /* multi-wallet (rpc_wallet_ops.c): loadwallet/createwallet install the
       * switched-to wallet's seed through the SAME installer the encryption
       * unlock path uses -- one seed slot, one way to write it. */
      rpc_wops_set_seed_installer(wenc_install_seed);
      char wd[4200]; snprintf(wd, sizeof wd, "%s", dir ? dir : ".");   /* the datadir path: PATH_MAX-sized like g_cfg's */
      int wb_rc = 0;
      if (g_cfg.walletdir[0]) {
          wb_rc = wenc_boot(g_cfg.walletdir);
      } else {
          wb_rc = wenc_boot(".");
          if (wb_rc == 0) wb_rc = wenc_boot(wd);
      }
      if (wb_rc < 0){
          fprintf(stderr, "[rpc] FATAL: corrupted encrypted wallet store detected -- wallet disabled until repaired or restored from backup\n");
      } else if (wb_rc > 0){
          extern int wenc_unlock(const char*, long, long);
          char boot_pass[256];
          if (wallet_pass_load(boot_pass, (int)sizeof boot_pass, 0)
              && wenc_unlock(boot_pass, (long)strlen(boot_pass), 0) == 1){
              fprintf(stderr, "[rpc] encrypted wallet adopted and unlocked from the configured passphrase source\n");
          } else {
              fprintf(stderr, "[rpc] encrypted wallet adopted (locked -- use walletpassphrase)\n");
          }
          secure_zero(boot_pass, sizeof boot_pass);   /* CRY-3: a memset of a dead local is deleted at -O2 */
      } else {
    { extern int wallet_store_load(const char*, char*, int, char*, int);
      extern long wallet_mnemonic_seed(unsigned char seed[64], const char* mn,
                                       const char* pass, long passlen);
      static char mn[768], wpass[256];
      char wdc[512]; snprintf(wdc, sizeof wdc, "%s/bmcwallet.dat", g_cfg.walletdir[0] ? g_cfg.walletdir : ".");
      const char* cand[3] = { g_cfg.walletdir[0] ? wdc : "bmcwallet.dat", "bmcwallet.dat", "data/bmcwallet.dat" };
      for (int wi = (g_cfg.walletdir[0] ? 0 : 1); wi < 3; wi++){
          struct stat wsb;
          if (stat(cand[wi], &wsb) != 0) continue;
          wpass[0] = 0;
          wallet_pass_load(wpass, (int)sizeof wpass, 0);
          wallet_pass_warn_legacy(cand[wi]);
          if (wallet_store_load(cand[wi], mn, (int)sizeof mn, wpass, (int)sizeof wpass) == 0){
              if (wallet_mnemonic_seed(g_wallet_seed, mn, wpass[0] ? wpass : NULL,
                                       wpass[0] ? (long)strlen(wpass) : 0) <= 0){
                  secure_zero(g_wallet_seed, sizeof g_wallet_seed);
                  fprintf(stderr, "[rpc] ERROR: wallet store %s BIP39 seed derivation failed\n", cand[wi]);
              } else {
                  g_rpc_wallet.seed = g_wallet_seed;
                  /* keep the mnemonic available so encryptwallet can seal it */
                  snprintf(g_wallet_mnemonic, sizeof g_wallet_mnemonic, "%s", mn);
                  snprintf(g_wallet_bip39pass, sizeof g_wallet_bip39pass, "%s", wpass);
                  fprintf(stderr, "[rpc] wallet store %s loaded (wallet RPCs live)\n", cand[wi]);
              }
              secure_zero(mn, sizeof mn);      /* WAL-3 */
          } else {
              fprintf(stderr, "[rpc] wallet store %s present but not loadable "
                              "(encrypted? set BMC_WALLET_PASS or walletpassfile=)\n", cand[wi]);
          }
          break;
      }
      /* CRY-3 (audit 2026-10-23): the passphrase stayed in this static for
       * the life of the process; the copy the provider needs is
       * g_wallet_bip39pass, which encryptwallet wipes. */
      secure_zero(wpass, sizeof wpass);
      secure_zero(mn, sizeof mn); } } }
    /* Hand the RPC layer the SHARED mempool (allocated pre-fork by
     * mempool_configure, written by the worker + inbound children) so
     * getrawmempool/getmempoolinfo report the real pool. All-null when the
     * static per-process fallback is in play (maxmempool=0). */
    { extern void* mp_ext_area; extern void* mp_ext_polstate; extern void* mp_ext_feeest;
      extern unsigned long mp_ext_blobcap;
      extern void mp_lock(void); extern void mp_unlock(void);
      extern long mempool_time_of(const unsigned char*);
      extern long mempool_height_of(const unsigned char*);
      extern int  mempool_unbroadcast_of(const unsigned char[32]);
      extern long mempool_unbroadcast_count(void);
      extern long mempool_unbroadcast_list(unsigned char (*)[32], long);
      extern int  mempool_unbroadcast_add(const unsigned char[32]);
      extern long mpool_policy_entry(void*, const unsigned char*,
                                     unsigned long long*, unsigned long long*);
      extern long mpool_policy_graph_all(void*, struct mp_graph*);
      extern long mpool_policy_totals(void*, unsigned long long*, unsigned long long*);
      extern long mpool_policy_entry_pkg_many(void*, const unsigned char (*)[32], unsigned, struct mp_entry_info*, unsigned char*);
extern long mpool_policy_entry_info(void*, const unsigned char*, struct mp_entry_info*);
      extern long mpool_policy_estimate(void*, unsigned long long*, unsigned long long*);
      extern unsigned long long mpool_policy_min_fee(void*);
      extern long mpool_count(void*);
      extern const unsigned char* mpool_get(void* mp, const unsigned char txid[32], unsigned long* out_len);
    extern unsigned long long mpool_policy_bytespersigop(void);
      rpc_mempool_hooks h = {
          .mp = mp_ext_area, .polstate = mp_ext_polstate,
          .maxbytes = (long long)mp_ext_blobcap,
          .count = mpool_count, .get = mpool_get,
          .lock = mp_lock, .unlock = mp_unlock,
          .time_of = mempool_time_of,
          .height_of = mempool_height_of,
          .unbroadcast_of = mempool_unbroadcast_of,
          .unbroadcast_count = mempool_unbroadcast_count,
          .unbroadcast_list = mempool_unbroadcast_list,
          .unbroadcast_add = mempool_unbroadcast_add,
          .pol_entry = mpool_policy_entry,
          .pol_entry_info = mpool_policy_entry_info,
          .pol_graph_all = mpool_policy_graph_all,
          .pol_totals = mpool_policy_totals,
          .pol_pkg_many = mpool_policy_entry_pkg_many,
          .estimate = mpool_policy_estimate,
          /* main.c's existing extern types the length as long; the hooks
           * member says unsigned long -- ABI-identical on x86-64 SysV. */
          .sha256d = (void(*)(unsigned char*, const void*, unsigned long))sha256d,
          .min_fee = mpool_policy_min_fee,
          .bytespersigop = mpool_policy_bytespersigop,
          .mempool_sequence = mempool_sequence,     /* getrawmempool mempool_sequence (mempool_seq.h) */
          .feeest = mp_ext_feeest,
          .min_relay_satkvb = g_cfg.minrelaytxfee_satkvb > 0 ? (unsigned long long)g_cfg.minrelaytxfee_satkvb : 100ULL };
      rpc_node_set_mempool(&h);
      /* getblocktemplate reads the same pool through rpc_chain */
      rpc_node_set_cluster_limits(g_cfg.limitclustercount, g_cfg.limitclustersize_kvb);
      rpc_chain_set_mempool(&h, gbt_sigops_legacy4); }
    /* gettxoutsetinfo: the tool-derived reader (daemon/utxo_setinfo_rpc.c) */
    { extern long utxo_setinfo_rpc_run(int, void*, char*, unsigned long);
      rpc_chain_set_utxosetinfo((long (*)(int, void*, char*, unsigned long))utxo_setinfo_rpc_run);
      { extern long csi_rpc_run(int, void*, char*, unsigned long);
        extern long csi_file_height(void);
        extern void rpc_chain_set_coinstats(long (*)(int, void*, char*, unsigned long));
        extern void rpc_chain_set_coinstats_height(long (*)(void));
        rpc_chain_set_coinstats(csi_rpc_run);
        { extern int csi_hist_query(long, int, void*); extern long csi_hist_first(void), csi_hist_last(void);
          extern void rpc_chain_set_coinstats_hist(int (*)(long, int, void*), long (*)(void), long (*)(void)) __attribute__((weak));   /* the test rules that compile this file without rpc_chain.o (link-check) */
          if (rpc_chain_set_coinstats_hist) rpc_chain_set_coinstats_hist(csi_hist_query, csi_hist_first, csi_hist_last);
          { extern const char* csi_hist_status(void);
            extern void rpc_chain_set_coinstats_hist_status(const char* (*)(void)) __attribute__((weak));
            if (rpc_chain_set_coinstats_hist_status) rpc_chain_set_coinstats_hist_status(csi_hist_status); } }
        rpc_chain_set_coinstats_height(csi_file_height); } }
    { extern long utxo_dump_rpc_run(const char*, int (*)(long, unsigned char*),
                                    long*, unsigned long long*, char*, unsigned long);
      rpc_chain_set_utxodump(utxo_dump_rpc_run); }
    { extern long utxo_scan_rpc_run(const unsigned char*, const unsigned int*, int, void*,
                                    long, long*, long*, unsigned long long*, unsigned long long*,
                                    int*, char*, unsigned long);
      rpc_chain_set_utxoscan(utxo_scan_rpc_run); }
    /* getnodeaddresses / getaddrmaninfo read the persistent address book.
     * Its own handle, opened here: the download worker runs in the FORKED
     * child and its handle is not reachable from the parent's RPC thread.
     * amr_* re-reads peers.dat per call, so two handles see the same file. */
    { extern void rpc_node_set_addrbook_dir(const char*);
      /* always: even with connect= the book is real (addpeeraddress writes
       * it, getnodeaddresses reads it); the old gate hid it behind
       * connect_only for no reason that survives the v2 book */
      rpc_node_set_addrbook_dir(".");
      if (0)
          fprintf(stderr, "[rpc] address book unavailable; "
                          "getnodeaddresses/getaddrmaninfo will report empty\n"); }
    /* the external signer command, when the operator configured one */
    { extern void rpc_signer_set_cmd(const char*);
      rpc_signer_set_cmd(g_cfg.signer[0] ? g_cfg.signer : NULL); }
    { extern void rpc_chain_set_gbt_policy(long, long, long, int, int);
      extern void rpc_chain_set_maxtipage(long);
      rpc_chain_set_gbt_policy(g_cfg.blockmaxweight, g_cfg.blockreservedweight, g_cfg.blockmintxfee_satkvb,
                               g_cfg.blockversion, g_cfg.printpriority);
      { extern void rpc_chain_set_mine_on_demand(int);
        /* Core: MineBlocksOnDemand() == consensus.fPowNoRetargeting -- so
         * -blockversion is honoured on regtest and nowhere else. */
        rpc_chain_set_mine_on_demand(g_chainp->pow_no_retargeting); }
      rpc_chain_set_maxtipage(g_cfg.maxtipage); }
    { extern void (*txr_on_accept)(const unsigned char*, const unsigned char*, unsigned long);
      txr_on_accept = g_cfg.walletnotify[0] ? txr_walletnotify_hook : 0; }
    /* -wallet=<name>: Core loads every named wallet at start-up. This node
     * serves ONE active wallet, so the first name is loaded and the rest are
     * named as skipped (loadwallet switches between them at run time). */
    for(int wi = 0; wi < g_cfg.n_wallet_names; wi++){
        if(wi > 0){ fprintf(stderr,"[wallet] wallet=%s: not loaded -- this node serves one active wallet at a time (loadwallet switches)\n", g_cfg.wallet_names[wi]); continue; }
        rj_val* p = rj_arr(); rj_arr_push(p, rj_str(g_cfg.wallet_names[wi]));
        rj_val* r = NULL; long ec = 0; const char* em = NULL;
        int ok = rpc_dispatch("loadwallet", p, &g_rpc_wallet, &r, &ec, &em);
        fprintf(stderr,"[wallet] wallet=%s: %s%s\n", g_cfg.wallet_names[wi], ok == 1 ? "loaded" : "NOT loaded: ", ok == 1 ? "" : (em ? em : "?"));
        if(r) rj_free(r);
        rj_free(p);
    }
    /* getaddednodeinfo reports the operator's addnode= list verbatim. */
    rpc_node_set_addednodes(g_cfg.n_addnode ? (const char (*)[64])g_cfg.addnode : NULL,
                            g_cfg.n_addnode);
    rpc_node_set_zmq(g_cfg.zmq_hashblock, g_cfg.zmq_hashtx,
                     g_cfg.zmq_rawblock, g_cfg.zmq_rawtx);
    rpc_node_set_zmq_hwm(g_cfg.zmq_hwm);
    rpc_node_set_zmq_sequence(g_cfg.zmq_sequence);
    /* getblockfilter reads spent-prevout scripts from undo_<h>.dat */
    { extern long undo_replay(long, int (*)(void*, const unsigned char*, unsigned int,
                                            unsigned long long, unsigned int, unsigned char,
                                            const unsigned char*, unsigned short), void*);
      rpc_chain_set_undo((long (*)(long, int (*)(void*, const unsigned char*, unsigned int,
                                                 unsigned long long, unsigned int, unsigned char,
                                                 const unsigned char*, unsigned short), void*))undo_replay); }
    /* the wallet rescan reads the archive through rpc_chain's store handle */
    { static unsigned char rescan_buf[4*1024*1024];   /* one max-size block */
      rpc_wops_set_scanner(rpc_chain_read_block_at, rescan_buf, (long)sizeof rescan_buf,
                           rpc_chain_tip_height); }
    /* Core InitHTTPAllowList: 127.0.0.0/8 and ::1 are always allowed, then
     * each -rpcallowip. A malformed subnet is fatal there and here -- an ACL
     * typo that silently allows LESS is a support call; one that silently
     * allows MORE is an incident, and refusing avoids having to work out
     * which happened. */
    { extern void mpool_policy_set_bytespersigop(unsigned long long);
      mpool_policy_set_bytespersigop((unsigned long long)g_cfg.bytespersigop); }
    { extern void rpc_node_set_relay_floors(unsigned long long, unsigned long long);
      rpc_node_set_relay_floors((unsigned long long)g_cfg.minrelaytxfee_satkvb,
                                (unsigned long long)g_cfg.incrementalrelayfee_satkvb); }
    rpc_acl_reset();
    for(int i = 0; i < g_cfg.n_rpcallowip; i++){
        if(!rpc_acl_add(g_cfg.rpcallowip[i])){
            fprintf(stderr, "[rpc] FATAL: rpcallowip=%s is not a valid address "
                            "or subnet -- refusing to start\n", g_cfg.rpcallowip[i]);
            exit(1);
        }
    }
    const char* bindaddr = g_cfg.rpcbind;
    if(bindaddr[0] && rpc_acl_configured() == 0){
        /* Core httpserver.cpp:225, verbatim in intent. */
        fprintf(stderr, "[rpc] Option -rpcbind was ignored because -rpcallowip "
                        "was not specified, refusing to allow everyone to connect\n");
        bindaddr = "";
    }
    if(rpc_acl_configured() > 0)
        fprintf(stderr, "[rpc] allow list: loopback + %d configured subnet(s); "
                        "binding %s\n", rpc_acl_configured(),
                        bindaddr[0] ? bindaddr : "127.0.0.1 (loopback)");

    rpc_server_cfg cfg = {0}; cfg.port = port; cfg.user = user; cfg.pass = pass; cfg.wallet = &g_rpc_wallet;
    cfg.bind_addr = bindaddr; cfg.allows = rpc_acl_allows;
    cfg.threads = g_cfg.rpcthreads; cfg.workqueue = g_cfg.rpcworkqueue; cfg.timeout_s = g_cfg.rpcservertimeout;
    rpc_cookie_set_perms(g_cfg.rpccookieperms);
    rpc_whitelist_clear();
    /* CFG-2 (audit 2026-10-23): a refused entry is FATAL, like a bad
     * rpcallowip above. It used to be logged and skipped, and with every
     * entry skipped no whitelist existed at all -- every user could call
     * every method, the opposite of what the operator configured. */
    for(int wi = 0; wi < g_cfg.n_rpcwhitelist; wi++)
        if(!rpc_whitelist_add(g_cfg.rpcwhitelist[wi])){
            fprintf(stderr,"[rpc] FATAL: rpcwhitelist=%s could not be applied -- refusing to start\n", g_cfg.rpcwhitelist[wi]);
            exit(1);
        }
    rpc_whitelist_set_default(g_cfg.rpcwhitelistdefault);
    if(g_cfg.n_rpcwhitelist)
        fprintf(stderr,"[rpc] %d rpcwhitelist entr%s; users without one may call %s\n", g_cfg.n_rpcwhitelist,
                g_cfg.n_rpcwhitelist == 1 ? "y" : "ies", g_cfg.rpcwhitelistdefault == 0 ? "anything" : "nothing (rpcwhitelistdefault)");
    /* RPC-15 (audit 2026-09-03): CREDENTIALS BEFORE THE LISTENER.
     * These two blocks used to run AFTER rpc_server_start, leaving a window in
     * which the port was accepting but no rpcauth entry was registered and no
     * cookie had been written -- so a client with valid rpcauth credentials
     * got 401, and only rpcuser/rpcpassword worked. Fail-closed, but wrong.
     *
     * It also removes a data race for free: g_rpcauth[] was being written
     * while worker threads could already be reading it, unsynchronised. With
     * the writes before the server starts, no worker exists yet.
     *
     * This is Core's own order -- InitRPCAuthentication() (cookie generation
     * and rpcauth loading) runs at the top of StartHTTPRPC(), before
     * RegisterHTTPHandler. The pidfile and startupnotify stay AFTER the bind,
     * deliberately: their whole point is to signal that the node is up. */
    /* -rpcauth: hashed credentials, so a fixed password need not sit in the
     * config in plaintext. A malformed entry is REPORTED, never dropped. */
    for (int i = 0; i < g_cfg.n_rpcauth; i++){
        if (!rpc_auth_add(g_cfg.rpcauth[i]))
            fprintf(stderr,"[rpc] rpcauth entry %d is malformed (want user:salt$hash) -- ignored\n", i + 1);
    }
    if (rpc_auth_count())
        fprintf(stderr,"[rpc] %d rpcauth credential(s) loaded\n", rpc_auth_count());
    if (g_cfg.rpccookie){
        const char* cpath = g_cfg.rpccookiefile[0] ? g_cfg.rpccookiefile : ".cookie";
        if (rpc_cookie_write(cpath))
            fprintf(stderr, "[rpc] cookie authentication enabled (%s, mode 0600)\n", cpath);
        else
            fprintf(stderr, "[rpc] could not write the cookie file %s: %s -- "
                            "rpcuser/rpcpassword remains the only way in\n", cpath, strerror(errno));
    }

    int actual = 0; char err[256];
    if (rpc_server_start(&cfg, &actual, err, sizeof err) != 0){
        fprintf(stderr, "[rpc] server start failed: %s\n", err);
        return;
    }
    if (g_cfg.rest){
        /* weak: the test rules that compile this file without rpc_server.o (link-check) */
        extern void rpc_rest_enable(int) __attribute__((weak));
        if (rpc_rest_enable){ rpc_rest_enable(1); fprintf(stderr, "[rpc] REST interface on the RPC listener (rest=1; unauthenticated, like Core's)\n"); }
    }
    /* 2026-09-08: the Esplora facade (mempool.space's BACKEND esplora) */
    if (g_cfg.esplora_port > 0){
        extern int rpc_esplora_start(const char*, int, char*, size_t);
        char eerr[256] = "";
        if (rpc_esplora_start(g_cfg.esplora_bind, g_cfg.esplora_port, eerr, sizeof eerr) == 0)
            fprintf(stderr, "[rpc] Esplora facade on %s:%d (bmc.esploraport; no auth: keep it on loopback or behind a proxy)\n", g_cfg.esplora_bind, g_cfg.esplora_port);
        else fprintf(stderr, "[rpc] Esplora facade NOT started: %s\n", eerr);
    }
    fprintf(stderr, "[rpc] JSON-RPC server on %s:%d (live-node + chain, user=%s)\n",
            bindaddr[0] ? bindaddr : "127.0.0.1", actual, user);
    /* -rpccookiefile, else <datadir>/.cookie -- Core's default auth method.
     * The daemon has already chdir'd into the (per-chain) datadir, so the
     * bare relative name lands in the right place on every chain. */
    /* -pid: Core writes bitcoind.pid so an init script can find the process;
     * ours defaults to bmcbitcoind.pid (the discussed divergence, node_config.c).
     * Written after the RPC port is bound, i.e. once the node is actually
     * up, so the file's existence means something. */
    if (g_cfg.pidfile[0]){
        FILE* pf = fopen(g_cfg.pidfile, "w");
        if (pf){ fprintf(pf, "%d\n", (int)getpid()); fclose(pf);
                 fprintf(stderr,"[boot] pid %d written to %s\n", (int)getpid(), g_cfg.pidfile); }
        else     fprintf(stderr,"[boot] could not write -pid=%s: %s\n", g_cfg.pidfile, strerror(errno));
    }
    if (g_cfg.startupnotify[0]) notify_run(g_cfg.startupnotify, "", "startupnotify");
    if (g_cfg.sandbox){
        extern int bmc_sandbox_apply_worker(const char*, const char*, int) __attribute__((weak));
        extern int bmc_sandbox_is_active(void) __attribute__((weak));
        extern const char* bmc_sandbox_status_str(void) __attribute__((weak));
        if (bmc_sandbox_apply_worker && bmc_sandbox_apply_worker("daemon-main", ".", 1) == 0){
            int active = bmc_sandbox_is_active ? bmc_sandbox_is_active() : 0;
            fprintf(stderr, "[sandbox] %s: %s\n",
                    active ? "ACTIVE" : "PARTIAL (core-dumps disabled)",
                    bmc_sandbox_status_str ? bmc_sandbox_status_str() : "enabled");
        }
    }
    /* -persistmempool: reload the dump the previous run left behind. Same
     * code the importmempool RPC uses, so the two cannot drift apart on the
     * format. A missing file is the ordinary case -- a fresh datadir, or a
     * node that has never saved one -- and is not an error. Runs AFTER the RPC
     * server is listening (2026-08-31): it used to gate it, and a reload of a
     * few hundred transactions kept RPC dark for 13 minutes. The RPC thread
     * answers meanwhile; getrawmempool is briefly partial, as in Core. */
    if(CFG_PERSISTMEMPOOL()){
        struct stat mst;
        if(stat("mempool.dat", &mst) == 0){
            /* The reload must yield to SIGTERM in THIS process, not only in
             * the worker: the hook was installed in the worker alone, so the
             * serve parent ignored systemd's SIGTERM until two 90 s
             * validation timeouts aborted the import (184 s on 2026-09-01
             * 08:22; SIGKILLed by the deploy escalation at 08:38, with no
             * mempool.dat saved). And it runs on a thread: inline, it kept
             * the serve loop -- inbound accept, the legs, the shutdown
             * check -- from starting for the 10-20 minutes a ten-thousand-
             * entry dump takes at the worker's rotation budget. */
            { extern void rpc_node_set_shutdown_flag(const volatile sig_atomic_t*);
              rpc_node_set_shutdown_flag(&g_shutdown_requested); }
            if(bmc_pthread_create(&g_mempool_reload_thread, mempool_reload_thread, NULL) == 0)
                g_mempool_reload_started = 1;
            else mempool_reload_thread(NULL);
        } else {
            fprintf(stderr,"[mempool] no mempool.dat to reload (persistmempool=1)\n");
        }
    }
}


/* ---- inbound over Tor ----------------------------------------------------
 * Three things have to line up: a loopback socket for tor to forward to, an
 * onion service pointing at it, and a control connection held open for the
 * lifetime of the process.
 *
 * That last one is not optional. ADD_ONION without the Detach flag ties the
 * service to the control connection, so closing it destroys the service. That
 * is the behaviour we want -- a dead node should not leave a reachable
 * address behind -- but it means the torctl_t is deliberately never closed.
 *
 * The virtual port is the CHAIN DEFAULT, not our local port: Core notes that
 * using anything else fingerprints the node, since a peer dialling the onion
 * sees the port. The local target may be any free loopback port; Core uses
 * default+1 and so do we. */
static torctl_t g_torctl = { .fd = -1 };

static int tor_onion_listener(int port){
    if(!g_cfg.listen){ fprintf(stderr,"[tor] listen=0 -- no onion service\n"); return -1; }
    if(!g_cfg.listenonion) { fprintf(stderr,"[tor] listenonion=0 -- no onion service\n"); return -1; }

    /* Core's default is the CHAIN default port + 1 (mainnet 8334), not our
     * configured port + 1 -- those differ whenever port= is set, and using
     * ours collided with rpcport in testing. */
    int target_port = g_chainp->default_port + 1;
    int lo = lsock_onion(target_port, &target_port);
    if(lo < 0) return -1;

    char ctrl_ip[64] = "127.0.0.1"; int ctrl_port = 9051;
    if(g_cfg.torcontrol[0]){
        const char* c = strrchr(g_cfg.torcontrol, ':');
        if(c){ long n = (long)(c - g_cfg.torcontrol);
               if(n > 0 && n < (long)sizeof ctrl_ip){ memcpy(ctrl_ip, g_cfg.torcontrol, (size_t)n); ctrl_ip[n]=0; }
               ctrl_port = atoi(c+1); }
        else snprintf(ctrl_ip, sizeof ctrl_ip, "%s", g_cfg.torcontrol);
    }
    char target[64]; snprintf(target, sizeof target, "127.0.0.1:%d", target_port);
    if(!torctl_add_onion(&g_torctl, ctrl_ip, ctrl_port,
                         g_cfg.torpassword[0] ? g_cfg.torpassword : NULL, NULL,
                         g_chainp->default_port, target, "onion_v3_private_key", 20000)){
        fprintf(stderr,"[tor] no onion service: %s\n", g_torctl.err[0] ? g_torctl.err : "unknown");
        fprintf(stderr,"[tor] (outbound onion is unaffected; only INBOUND needs the control port)\n");
        close(lo);
        return -1;
    }
    fprintf(stderr,"[tor] onion service %s:%d -> %s (key onion_v3_private_key)\n",
            g_torctl.onion, g_chainp->default_port, target);
    { extern int addrself_set_onion(const char*, unsigned short);
      if(addrself_set_onion(g_torctl.onion, (unsigned short)g_chainp->default_port))
          fprintf(stderr,"[tor] announcing %s:%d to onion peers\n",
                  g_torctl.onion, g_chainp->default_port); }
    { extern void rpc_node_set_onion_local(const char*, int);
      rpc_node_set_onion_local(g_torctl.onion, g_chainp->default_port); }
    return lo;
}

/* ---- inbound over I2P ----------------------------------------------------
 * Core's i2p.cpp: an inbound I2P connection is a SAM "STREAM ACCEPT" on our
 * session -- a blocking request that completes when a peer connects, at
 * which point THAT SAM socket carries the peer's bytes. There is no
 * listening socket to poll, so an acceptor thread sits in STREAM ACCEPT and
 * hands each completed stream (fd + the caller's .b32.i2p) to the serve loop
 * over a pipe, which the loop polls beside its listeners. The stream then
 * takes the same inbound path as a TCP or onion accept: capacity check,
 * fork, handshake. Its network is i2p by construction (the socket came from
 * SAM), exactly as an onion inbound is onion by which listener accepted it.
 * The session itself belongs to the dialer (dialer_init, before the worker
 * fork), and SAM lets any number of stream sockets reference it. */
typedef struct { int fd; char b32[80]; } i2p_inbound_t;
static int g_i2p_pipe[2] = {-1, -1};
static void* i2p_accept_thread(void* arg){
    (void)arg;
    extern int dialer_i2p_accept(char* peer_b32, long cap, int timeout_ms);
    for(;;){
        if(g_shutdown_requested) break;
        char b32[80]; b32[0] = 0;
        int fd = dialer_i2p_accept(b32, sizeof b32, 600000);   /* no caller in 10 min: re-arm */
        if(fd < 0){ if(g_shutdown_requested) break; sleep(5); continue; }   /* a SAM hiccup: back off, re-arm */
        i2p_inbound_t m; m.fd = fd; snprintf(m.b32, sizeof m.b32, "%s", b32);
        if(write(g_i2p_pipe[1], &m, sizeof m) != (ssize_t)sizeof m) close(fd);
    }
    return NULL;
}
/* returns the pipe's read end for the serve loop to poll, or -1 when
 * inbound I2P is off (listen=0, i2pacceptincoming=0, or no SAM session) */
static int i2p_inbound_start(void){
    extern int dialer_i2p_ready(void);
    extern const char* dialer_i2p_b32(void);
    if(!g_cfg.listen || !g_cfg.i2pacceptincoming || !dialer_i2p_ready()) return -1;
    if(pipe(g_i2p_pipe) != 0) return -1;
    pthread_t th;
    if(bmc_pthread_create(&th, i2p_accept_thread, NULL) != 0){
        close(g_i2p_pipe[0]); close(g_i2p_pipe[1]); g_i2p_pipe[0] = g_i2p_pipe[1] = -1; return -1; }
    pthread_detach(th);
    fprintf(stderr,"[i2p] accepting inbound streams on %s (SAM STREAM ACCEPT)\n", dialer_i2p_b32());
    return g_i2p_pipe[0];
}

/* ---- inbound connection rate, per source address --------------------------
 * 2026-09-14. One LAN host opened ~3,780 connections in 23 minutes -- about
 * nine a second, sustained -- and this node forked a child for every one of
 * them. Nothing throttled it. The chain stayed healthy and the children exited
 * promptly, so it was churn rather than a leak, but load went from 3.9 to 6.4
 * and the box was forking at ~160/s.
 *
 * THIS IS NOT A CORE DIVERGENCE ABOUT THE PROTOCOL. Core does not rate-limit
 * inbound connections per address either -- it does not need to, because it
 * serves peers with threads. This node forks a process per connection, so the
 * same flood costs it far more than it costs Core. The limit protects an
 * implementation difference, not a policy one, which is why it is deliberately
 * generous: an honest peer opens ONE connection and reconnects rarely.
 *
 * A token bucket per address: INRATE_BURST connections, refilled at
 * INRATE_PER_SEC. The table is small and fixed -- an attacker with many source
 * addresses is a different problem (that is what maxconnections and eviction
 * are for), and an unbounded table would itself be the memory exhaustion this
 * is meant to prevent. Eviction is least-recently-seen.
 *
 * noban peers are exempt: Core's -whitelist promise is that such a peer is not
 * disconnected for misbehaviour, and refusing its connection would break it.
 */
#define INRATE_SLOTS    64
#define INRATE_BURST    12          /* connections available immediately */
#define INRATE_PER_SEC   1          /* sustained rate once the burst is spent */
static struct { char ip[64]; double tokens; time_t seen, last_log; } g_inrate[INRATE_SLOTS];

/* 1 = allow, 0 = refuse. `logged` is set when the caller should print (once
 * per address per 10s, so a flood does not become a log flood of its own). */
static int inbound_rate_ok(const char* ip, int* logged)
{
    if (logged) *logged = 0;
    if (!ip || !*ip) return 1;
    if (netperm_for(ip) & NP_NOBAN) return 1;          /* whitelisted: never refused */

    time_t now = time(NULL);
    int slot = -1, oldest = 0;
    for (int i = 0; i < INRATE_SLOTS; i++){
        if (!strcmp(g_inrate[i].ip, ip)){ slot = i; break; }
        if (g_inrate[i].seen < g_inrate[oldest].seen) oldest = i;
    }
    if (slot < 0){                                      /* first sight, or evicted */
        slot = oldest;
        snprintf(g_inrate[slot].ip, sizeof g_inrate[slot].ip, "%s", ip);
        g_inrate[slot].tokens = INRATE_BURST;
        g_inrate[slot].last_log = 0;
    } else {
        double dt = (double)(now - g_inrate[slot].seen);
        if (dt > 0){
            g_inrate[slot].tokens += dt * INRATE_PER_SEC;
            if (g_inrate[slot].tokens > INRATE_BURST) g_inrate[slot].tokens = INRATE_BURST;
        }
    }
    g_inrate[slot].seen = now;
    if (g_inrate[slot].tokens >= 1.0){ g_inrate[slot].tokens -= 1.0; return 1; }
    if (now - g_inrate[slot].last_log >= 10){ g_inrate[slot].last_log = now; if (logged) *logged = 1; }
    return 0;
}

static int serve_mux(int port, const char* peers[], int nwant, int pool_len, int out_port, int l, int l6, int lo, int li2p){
    /* Prefer the persisted ADDRESS BOOK over whatever pool the caller passed.
     *
     * The sole non-`-connect` caller passes `catchup_seeds` -- the six DNS
     * seed HOSTNAMES -- so before 2026-08-23 every dial and every re-dial in
     * this loop went to a seed, forever, while peers.dat held thousands of
     * real peers. See the long note in serve_download_worker for what that
     * looked like in production and why it is wrong. Seeds stay as the
     * emergency fallback they are documented to be: used only when the book
     * yields nothing, which is a genuinely fresh node. */
    static char mux_dle[64][DL_POOL_SLOT];
    const char* bookpool[64]; int nbook = 0;
    if(!g_cfg.connect_only && addr_book()){
        int np = dl_pool_from_book(NULL, mux_dle, 64);
        for(int i=0;i<np && nbook<64;i++) bookpool[nbook++] = mux_dle[i];
    }
    if(nbook > 0){
        fprintf(stderr,"[mux] using %d peer(s) from the address book (seeds are bootstrap-only)\n", nbook);
        peers = bookpool; pool_len = nbook;
    } else if(!g_cfg.connect_only){
        fprintf(stderr,"[mux] address book empty -- falling back to the seed list\n");
    }
    /* connect up to nwant outbound peers up front (the listener `l` is already
     * live and passed in, so inbound serving is available even while the
     * outbound legs are still connecting). Clamped to pool_len so we never
     * read past the pool (it may be smaller than nwant). */
    for(int i=0;i<nwant && i<pool_len && i<MUX_MAX_OUT;i++){
        int fd=outbound_connect(peers[i], 300, out_port);
        if(fd<0){ fprintf(stderr,"[mux] outbound %s failed: %s\n", peers[i], dial_fail_reason()); continue; }
        strncpy(mux_out_host[mux_n_out], peers[i], 127);
        /* 2026-09-17: this was the one install path that did not call
         * leg_note_installed, so serve_mux's boot legs had mux_out_since == 0
         * -- every departure they ever logged said "after -1s", and their
         * sync-fail streak and ping clock were whatever the slot held before. */
        mux_out_fd[mux_n_out]=fd; txrelay_leg_reset(fd); leg_note_installed(mux_n_out); mux_out_kind[mux_n_out] = host_is_block_only(peers[i]) ? LEG_BLOCK_ONLY : LEG_FULL;   /* CC-4 */ mux_out_cmpct[mux_n_out] = 0;
        mux_out_wants_v2[mux_n_out]=(unsigned char)g_peer_wants_addrv2;
        txrelay_fd_set_wtxid(fd, (int)g_peer_wtxidrelay);   /* BIP339 (2026-10-03) */
        mux_out_peer[mux_n_out]=i;
        anchor_locator(mux_out_loc[mux_n_out]);
        fprintf(stderr,"[mux] outbound %d = %s (fd %d) addrv2=%d wtxid=%d\n", mux_n_out, peers[i], fd, (int)mux_out_wants_v2[mux_n_out], (int)g_peer_wtxidrelay);
        mux_n_out++;
    }
    fprintf(stderr, "serving on port %d (%d outbound peer(s))...\n", port, mux_n_out);
    long long rot=0;
    /* pfds[0] is the listener, and is -1 when listen=0. poll() ignores a
     * negative fd and returns revents==0 for it, so the accept branch below
     * is naturally dead in outbound-only mode -- no separate code path. */
    /* +NETPERM_MAX_BIND for the -whitebind listeners, which sit after the
     * onion slot and before the legs. The leg offset is DERIVED below, so
     * adding these cannot reintroduce the off-by-one that once made every leg
     * read the previous leg's revents. */
    struct pollfd pfds[MUX_MAX_OUT+4+NETPERM_MAX_BIND];   /* +1: the I2P acceptor pipe */
    for(;;){
        if(g_node_status) g_node_status->n_inbound = inb_count();   /* for the RPC thread */
        int nfds=0;
        pfds[nfds].fd=l;     pfds[nfds].events=POLLIN; pfds[nfds].revents=0; nfds++;
        /* the IPv6 listener sits beside it; -1 when the host has no IPv6,
         * and poll() ignores a negative fd, so this is dead weight then */
        int v6slot = nfds;
        pfds[nfds].fd=l6;    pfds[nfds].events=POLLIN; pfds[nfds].revents=0; nfds++;
        /* the onion service's loopback target; -1 when listenonion is off or
         * tor is unreachable, and poll() ignores a negative fd */
        int onionslot = nfds;
        pfds[nfds].fd=lo;    pfds[nfds].events=POLLIN; pfds[nfds].revents=0; nfds++;
        /* the I2P acceptor thread's pipe; -1 when inbound I2P is off */
        int i2pslot = nfds;
        pfds[nfds].fd=li2p;  pfds[nfds].events=POLLIN; pfds[nfds].revents=0; nfds++;
        /* -whitebind listeners: peers arriving here carry that entry's
         * permissions, decided by WHICH socket accepted them. */
        int wbslot = nfds;
        for(int wi = 0; wi < g_wb_n; wi++){
            pfds[nfds].fd=g_wb_fd[wi]; pfds[nfds].events=POLLIN; pfds[nfds].revents=0; nfds++;
        }
        /* WHERE THE LEGS BEGIN, derived rather than written down. This used to
         * be a hardcoded 2, and when the IPv6 listener took pfds[1] the leg
         * loop kept starting at 1 -- every leg then read the PREVIOUS leg's
         * revents. Deriving it means adding a listener cannot reintroduce
         * that, which is the only reason this variable exists. */
        const int legs_start = nfds;
        for(int i=0;i<mux_n_out;i++){ if(mux_out_fd[i]<0) continue; pfds[nfds].fd=mux_out_fd[i]; pfds[nfds].events=POLLIN; pfds[nfds].revents=0; nfds++; }
        if(g_dl_worker_exited && !g_shutdown_requested){
            int st = (int)g_dl_worker_status;
            if (WIFSIGNALED(st)) fprintf(stderr,"[serve] FATAL: download worker pid %d died on signal %d -- exiting so systemd restarts the unit\n", (int)g_dl_worker_pid, WTERMSIG(st));
            else fprintf(stderr,"[serve] FATAL: download worker pid %d exited with status %d -- exiting so systemd restarts the unit\n", (int)g_dl_worker_pid, WEXITSTATUS(st));
            /* the restart must find the datadir free: the worker's orphans
             * and the serve children still hold the lock */
            { extern int mp_quiesce(long) __attribute__((weak)); if (mp_quiesce) mp_quiesce(5000); }
            parent_stop_and_wait(60);
            _exit(1);
        }
        /* Core -stopatheight (2026-10-01): once the connected tip reaches the
         * height, shut down cleanly -- KernelNotifications::blockTip requests
         * the shutdown at index.nHeight >= m_stop_at_height. We only clamped
         * the download span, so the node reached the height and then sat
         * there serving; a benchmark or a test waiting for the exit waited
         * forever. raise(SIGTERM) is the path `stop` takes. */
        if(g_cfg.stopatheight > 0 && !g_shutdown_requested && g_node_status &&
           stopatheight_reached(g_node_status->tip_height, g_cfg.stopatheight)){
            fprintf(stderr,"[serve] stopatheight=%ld reached (connected tip %lld): shutting down, as Core does\n",
                    g_cfg.stopatheight, (long long)g_node_status->tip_height);
            raise(SIGTERM);
        }
        if(g_shutdown_requested){
            fprintf(stderr,"[serve] shutting down (signal %d): tip=%d outbound_legs=%d\n",
                    (int)g_shutdown_requested, *(int*)(store_buf+24), mux_n_out);
            /* -persistmempool: dump BEFORE the worker is signalled, while the
             * shared pool is still quiescent and nothing is evicting under
             * the writer. */
            mempool_reload_join();
            if(CFG_PERSISTMEMPOOL()){
                long w = rpc_node_mempool_save("mempool.dat");
                if(w >= 0) fprintf(stderr,"[mempool] saved %ld transaction(s) to mempool.dat\n", w);
                else       fprintf(stderr,"[mempool] could not save mempool.dat\n");
            }
            /* This process's RPC and Esplora threads take the mempool lock;
             * the _exit below kills them wherever they are, so none may be
             * inside it then (mempool_cfg.c, 2026-09-19). From here on they
             * park at the lock instead of entering. Bounded: a thread still
             * inside after 5 s is named by count and left to EOWNERDEAD, the
             * recovery path that exists for exactly this. */
            { extern int mp_quiesce(long) __attribute__((weak));
              int in = mp_quiesce ? mp_quiesce(5000) : 0;
              if(in > 0) fprintf(stderr,"[serve] WARNING: %d thread(s) still inside the mempool lock after 5s -- exiting anyway (the next locker recovers it)\n", in); }
            if(g_dl_worker_pid>0){
                kill(g_dl_worker_pid, SIGTERM);
                fprintf(stderr,"[serve] forwarded SIGTERM to download worker pid %d\n", (int)g_dl_worker_pid);
            }
            /* run BEFORE the credential and pidfile go, so a hook that
             * wants to read either still can */
            if(g_cfg.shutdownnotify[0]) notify_run(g_cfg.shutdownnotify, "", "shutdownnotify");
            /* a dead node must not leave a usable credential on disk */
            rpc_cookie_remove();
            /* The main pid's exit must MEAN the datadir is free (see
             * shutdown_wait_lock_released): wait for the worker and every
             * other process sharing the lock. */
            parent_stop_and_wait(SHUTDOWN_LOCK_WAIT_S);
            /* ...nor a pidfile pointing at a pid that is about to be reused */
            if(g_cfg.pidfile[0]) unlink(g_cfg.pidfile);
            _exit(0);
        }
        /* systemd's watchdog: ping only while the worker's stamp moves (no-op
         * without WatchdogSec=; daemon/sd_watchdog.c) */
        if(g_node_status) sdw_tick(mono_now_ms(), g_node_status->wd_worker_ms);
        heap_trim_tick("serve");
        int pr=poll(pfds, nfds, 300);
        if(pr<0){ if(errno==EINTR) continue; break; }
        /* -mempoolexpiry sweep. Bounded scan of a fixed table, so running it
         * once a minute costs nothing measurable and keeps the pool from
         * accumulating transactions no one will ever mine. */
        /* -maxuploadtarget: meter what we have actually served, and refuse new
         * inbound once over budget. Existing connections are left alone --
         * cutting a peer mid-block would just make it retry. */
        { static long long next_upl_ms = 0;
          long long ums; { struct timespec ts; clock_gettime(CLOCK_MONOTONIC,&ts);
                           ums = ts.tv_sec*1000L + ts.tv_nsec/1000000L; }
          if(ums >= next_upl_ms){ next_upl_ms = ums + 5000L; upl_sample(); } }

        { static long long next_expiry_ms = 0;
          long long nms; { struct timespec ts; clock_gettime(CLOCK_MONOTONIC,&ts);
                           nms = ts.tv_sec*1000L + ts.tv_nsec/1000000L; }
          if(nms >= next_expiry_ms){ next_expiry_ms = nms + 60000L; mempool_expire_now(); } }
        /* inbound accept -> fork a serve child (unchanged semantics).
         * Either listener can be ready; the v6 one carries cjdns peers. */
        int ready_v4 = (pfds[0].revents & (POLLIN|POLLHUP|POLLERR)) != 0;
        int ready_v6 = (l6 >= 0 && (pfds[v6slot].revents & (POLLIN|POLLHUP|POLLERR)) != 0);
        int ready_on = (lo >= 0 && (pfds[onionslot].revents & (POLLIN|POLLHUP|POLLERR)) != 0);
        int ready_i2p = (li2p >= 0 && (pfds[i2pslot].revents & POLLIN) != 0);
        int wb_ready = -1;                       /* index into g_wb_fd, or -1 */
        for(int wi = 0; wi < g_wb_n; wi++)
            if(pfds[wbslot+wi].revents & (POLLIN|POLLHUP|POLLERR)){ wb_ready = wi; break; }
        if(ready_v4 || ready_v6 || ready_on || ready_i2p || wb_ready >= 0){
            struct sockaddr_in6 ca6; socklen_t cal6 = sizeof ca6;
            struct sockaddr_in ca; socklen_t cal=sizeof ca;
            int c;
            char peerdesc[80];
            unsigned accepted_perms = 0;
            if(wb_ready >= 0){
                /* Same rule as the onion listener above: the property comes
                 * from the socket, not the source address. That is what makes
                 * whitebind usable for a peer whose address you cannot
                 * predict. */
                int wfd = g_wb_fd[wb_ready];
                c = accept(wfd,(struct sockaddr*)&ca,&cal);
                accepted_perms = netperm_for_fd(wfd);
                snprintf(peerdesc, sizeof peerdesc, "%s:%d", inet_ntoa(ca.sin_addr), ntohs(ca.sin_port));
                if(c >= 0)
                    fprintf(stderr,"[serve] inbound on whitebind listener from %s (noban)\n", peerdesc);
            } else if(ready_i2p){
                /* Handed over by the SAM acceptor thread: the socket is the
                 * SAM stream itself, past STREAM STATUS RESULT=OK, carrying
                 * the peer's raw bytes from here on. */
                i2p_inbound_t m;
                if(read(li2p, &m, sizeof m) == (ssize_t)sizeof m){
                    c = m.fd;
                    snprintf(peerdesc, sizeof peerdesc, "%.60s:0", m.b32);   /* a b32 name is 60 chars */
                    fprintf(stderr,"[serve] inbound over i2p from %s\n", m.b32);
                } else c = -1;
            } else if(ready_on){
                /* Arrived on the onion service's loopback target, so it IS an
                 * onion peer -- established by WHICH SOCKET accepted it, not
                 * by looking at the source address, which is always
                 * 127.0.0.1 here and would be indistinguishable from a local
                 * connection. This is Core's rule (net.cpp: inbound_onion is
                 * a membership test on the onion bind list).
                 *
                 * The peer's real address is unknowable by construction --
                 * that is what the onion service provides -- so it is neither
                 * ban-checked by address nor eligible for address-based
                 * whitelisting. Core makes the same exemption explicitly. */
                c = accept(lo,(struct sockaddr*)&ca,&cal);
                snprintf(peerdesc, sizeof peerdesc, "onion-inbound");
                if(c >= 0) fprintf(stderr,"[serve] inbound over onion (via the local tor service)\n");
            } else if(ready_v4){
                c = accept(l,(struct sockaddr*)&ca,&cal);
                snprintf(peerdesc, sizeof peerdesc, "%s:%d", inet_ntoa(ca.sin_addr), ntohs(ca.sin_port));
                /* A ban has to cover INBOUND too. ctl_is_banned guarded only
                 * the dial path, so a banned peer could simply connect to us
                 * and be served -- which makes setban look enforced while it
                 * is half enforced. */
                if(c >= 0 && !ready_on){
                    char bip[64]; snprintf(bip, sizeof bip, "%s", inet_ntoa(ca.sin_addr));
                    if(ctl_is_banned(bip)){
                        fprintf(stderr,"[serve] refused inbound from banned %s\n", peerdesc);
                        close(c); c = -1;
                    }
                    /* BEFORE THE FORK. Refusing after it would have paid the
                     * cost the limit exists to avoid. */
                    else { int say = 0;
                        if(!inbound_rate_ok(bip, &say)){
                            if(say) fprintf(stderr,"[serve] inbound rate limit: refusing %s "
                                            "(more than %d connections, then %d/s; noban peers exempt)\n",
                                            peerdesc, INRATE_BURST, INRATE_PER_SEC);
                            close(c); c = -1;
                        }
                    }
                }
            } else {
                c = accept(l6,(struct sockaddr*)&ca6,&cal6);
                bmc_addr_t pa; memset(&pa, 0, sizeof pa);
                pa.len = 16; memcpy(pa.addr, &ca6.sin6_addr, 16);
                pa.net = (pa.addr[0] == 0xfc) ? BMC_NET_CJDNS : BMC_NET_IPV6;
                pa.port = ntohs(ca6.sin6_port);
                bmc_addr_to_string_port(peerdesc, sizeof peerdesc, &pa);
                if(c >= 0) fprintf(stderr,"[serve] inbound %s (%s)\n", peerdesc, bmc_net_name(pa.net));
            }
            /* Fold new heights into the PARENT's index before forking, so
             * the child inherits a current one and its own top-up is a
             * no-op. Without this each child re-scans everything appended
             * since boot, and says so in the log once per connection. */
            if(c>=0) peer_sock_buffers(c);
            if(c>=0) peer_handshake_deadline(c, g_cfg.peer_timeout_s);   /* CC-7: -peertimeout until verack; the NET-3 idle bound is armed after the handshake */
            if(c>=0 && g_shutdown_requested){
                /* SC1 (2026-09-05, /mnt/2tbssd bmc-vs-Core benchmark): the
                 * stop sequence was observed forking a child into a parent
                 * that was already tearing down -- the accept fired in the
                 * window between SIGTERM and the listener closing, and the
                 * child inherited a half-torn-down address space. Core
                 * closes its listeners first, then drains; we now refuse at
                 * the accept the same way: one clean close, no fork, the
                 * peer reconnects to whatever comes up next. Rate-limited:
                 * a shutdown racing a connect flood must not flood the log. */
                static long long last_stop_log_ms = 0;
                long long nms; { struct timespec ts; clock_gettime(CLOCK_MONOTONIC,&ts);
                                 nms = ts.tv_sec*1000L + ts.tv_nsec/1000000L; }
                if(nms - last_stop_log_ms > 1000){
                    fprintf(stderr,"[serve] shutting down -- refusing inbound %s\n", peerdesc);
                    last_stop_log_ms = nms;
                }
                close(c); c = -1;
            }
            if(c>=0){ serve_reorg_check(); serve_idx_topup(); }   /* a reorg first: children fork with a fresh index */
            if(c>=0 && upload_note_and_check(0)){
                /* over -maxuploadtarget for this 24h window -- unless the
                 * peer has the `download` permission (Core: served regardless) */
                char ipb[64]; const char* q = strrchr(peerdesc, ':'); size_t n = q ? (size_t)(q - peerdesc) : strlen(peerdesc);
                if(n >= sizeof ipb) n = sizeof ipb - 1;
                memcpy(ipb, peerdesc, n); ipb[n] = 0;
                if(!(netperm_for(ipb) & NP_DOWNLOAD)){ close(c); c = -1; }
            }
            if(c>=0 && inb_count() >= CFG_INBOUND_LIMIT()){
                /* At capacity: accept and close immediately so the connection
                 * is refused cleanly rather than sitting in the backlog, and
                 * do NOT fork. Rate-limited log -- under a flood this would
                 * otherwise be the loudest line in the file. */
                static long long last_full_log_ms = 0;
                long long nms; { struct timespec ts; clock_gettime(CLOCK_MONOTONIC,&ts);
                                 nms = ts.tv_sec*1000L + ts.tv_nsec/1000000L; }
                if(nms - last_full_log_ms > 10000){
                    fprintf(stderr,"[serve] inbound at capacity (%d/%d) -- refusing new connections\n",
                            inb_count(), CFG_INBOUND_LIMIT());
                    last_full_log_ms = nms;
                }
                close(c);
                c = -1;
            }
            if(c>=0){
                /* Initialize secret per-daemon eviction key in parent BEFORE
                 * fork() so every inbound child shares the exact same key. */
                (void)inbound_evict_keyed_group(0);
                /* Refresh our in-memory store extent from the on-disk archive
                 * so this (and each forked child) serves blocks the download
                 * WORKER appended since boot -- serving reads block bytes fresh
                 * from disk, but the tip bound comes from store_buf+16, which
                 * only advances if we re-read index.dat's real size here. */
                struct stat st;
                if(stat("index.dat",&st)==0 && st.st_size>0 && st.st_size>=48){
                    long real = st.st_size;
                    long mine = *(long*)(store_buf+16);
                    if(real>mine) *(long*)(store_buf+16)=real;
                }
                pid_t w=fork();
                if(w==0){
                    close(l);
                    bmc_child_sandbox("p2p-inbound", 0, BMC_SB_FS_DATADIR);
                    /* DMN-6 (audit 2026-09-03): drop the RPC listener too.
                     * A serve child inherited it across fork and kept the
                     * port bound after the parent exited, so the NEXT
                     * instance's rpc_server_start failed with "bind() failed"
                     * -- and that failure is non-fatal, so the new node ran
                     * with no RPC and no cookie until the last old child
                     * died. Weak-linked: several harnesses link main.c
                     * without rpc_server.c. */
                    { extern void rpc_server_close_listener_in_child(void) __attribute__((weak));
                      if (rpc_server_close_listener_in_child)
                          rpc_server_close_listener_in_child(); }
                    /* ...and take the default SIGTERM disposition back. The
                     * parent installed a flag-setting handler that nothing in
                     * bitcoin_serve.asm ever reads, so a child ignored
                     * shutdown entirely and was stopped only by its peer
                     * hanging up or by SIGKILL -- which is why a stop with N
                     * inbound peers waited for all N (systemd: up to 900 s). */
                    signal(SIGTERM, SIG_DFL);
                    signal(SIGINT,  SIG_DFL);
                    /* the mempool lock's per-process gate: a parent RPC thread
                     * inside it at the fork left a count no thread here owns */
                    { extern void mp_fork_child_reset(void) __attribute__((weak));
                      if (mp_fork_child_reset) mp_fork_child_reset(); }
                    /* This child serves exactly one peer, so the permissions
                     * its listener granted are simply this process's. No
                     * shared table, no fd keying, nothing to clean up when the
                     * connection ends. */
                    g_conn_perms = accepted_perms;
                    /* -inboundrelaypercent: past that share of the inbound
                     * budget we answer with fRelay=0, as Core does, so the
                     * peer sends us no transactions (blocks and addrs still
                     * flow). Counted over all inbound connections, which is
                     * Core's count of relaying inbound peers when every
                     * earlier peer relays. */
                    /* decided per peer once its version is in hand (relay policy, share) */
                    g_accept_version_hook = serve_on_peer_version;
                    for(int wi = 0; wi < g_wb_n; wi++) close(g_wb_fd[wi]);
                    /* BIP324 first, if enabled. A v1 peer is detected in-band
                     * -- it opens with magic + "version" + five NULs, and any
                     * mismatch in those 16 bytes proves v2 -- and detection
                     * PEEKS, so a v1 peer's version message is left on the
                     * socket for the v1 path below. Once a session is up,
                     * node_accept_handshake and the whole serve loop run
                     * UNCHANGED: p2p_read/p2p_write route by file descriptor.
                     * This runs in the child, so a failure cannot affect the
                     * parent or any other peer. */
                    const char* v2res = "v1";
                    if(CFG_V2TRANSPORT()){
                        int v2 = bmc_v2_handshake(c, 0, 8000);
                        if(v2 < 0){
                            fprintf(stderr,"[serve] inbound %s v2 handshake failed -- dropping\n", peerdesc);
                            close(c); _exit(0);
                        }
                        v2res = v2 == 1 ? "v2" : "v1";
                    }
                    /* record who this is and arm the violation callback
                     * before any peer bytes are dispatched */
                    { const char* q = strrchr(peerdesc, ':');
                      size_t n = q ? (size_t)(q - peerdesc) : strlen(peerdesc);
                      if(n >= sizeof g_cur_peer_ip) n = sizeof g_cur_peer_ip - 1;
                      memcpy(g_cur_peer_ip, peerdesc, n); g_cur_peer_ip[n] = 0; }
                    g_serve_violation_hook = serve_violation_report;
                    { extern long serve_public_tip(const void*); (void)serve_public_tip(store_buf); }   /* follow the archive first: our version must not say the boot height (2026-10-04) */
                    version_tell_the_truth();
                    int hok = node_accept_handshake(c);
                    if(hok==1) peer_inbound_deadline(c);      /* NET-3: handshake done -> the 20-minute idle bound */
                    if(hok==1) g_inbound_slot = inbound_slot_claim(peerdesc);
                    /* CC-1: this child's accepts are tagged with its slot (so it never
                     * announces a tx back to the peer that sent it) and it starts
                     * announcing to the peer if the peer negotiated relay. */
                    /* CC-3 (Core AttemptToEvictConnection): every inbound slot is taken.
                     * Before this, the child SERVED ANYWAY, unrecorded -- the node neither
                     * evicted nor refused, and getpeerinfo under-reported. Now: pick a
                     * victim by Core's protection rounds, ask it to leave (its txann_wait
                     * sees the flag within a second and exits cleanly, freeing the slot),
                     * claim the slot, and if every peer is protected, refuse as Core does. */
                    if(hok==1 && g_inbound_slot < 0 && g_node_status){
                        int v = inbound_select_victim(g_node_status, (long long)time(NULL), MUX_MAX_OUT, RPC_MAX_PEERS - 1);
                        if(v >= 0){
                            __atomic_store_n(&g_node_status->peers[v].evict_requested, 1, __ATOMIC_RELEASE);
                            fprintf(stderr, "[serve] inbound slots full: evicting slot %d (%s) to admit %s\n", v, g_node_status->peers[v].addr, peerdesc);
                            for(int w = 0; w < 25 && g_inbound_slot < 0; w++){ usleep(100000); g_inbound_slot = inbound_slot_claim(peerdesc); }
                        }
                        if(g_inbound_slot < 0){
                            fprintf(stderr, "[serve] inbound slots full and every peer protected: refusing %s\n", peerdesc);
                            close(c); _exit(0);
                        }
                    }
                    if(hok==1){ txann_set_my_slot(g_inbound_slot); txann_child_init(g_inbound_slot, node_relay_flag && g_peer_relays_txs); }
                    /* the connection's own facts, from the process holding the socket */
                    if(hok==1 && g_inbound_slot >= 0) rpc_note_peer_socket(g_inbound_slot, c);
                    char pv[256]; pv[0]=0; if(hok==1) format_peer_version_info(pv, sizeof pv);
                    close(l6 >= 0 ? l6 : l);
                    fprintf(stderr,"[serve] inbound %s %s [%s] (pid %d) %s\n", peerdesc,
                            hok==1?"connected":"handshake failed", v2res, getpid(), pv);
                    if(hok==1)
                        node_serve_loop(c, (mkdir("logs", 0755), node_log_open(g_logpath)), store_buf, ht_idx, out_buf, (long)sizeof out_buf);
                    if(g_inbound_slot >= 0 && g_node_status) g_node_status->peers[g_inbound_slot].used = 0;
                    close(c); _exit(0);
                }
                close(c);
                if(w > 0){ inb_register(w); upl_track(w); }
                fprintf(stderr,"[serve] inbound %s accepted -> child pid %d (%d/%d inbound)\n",
                        peerdesc, w, inb_count(), CFG_INBOUND_LIMIT());
            }
        }
        /* outbound: on rotation, pull from each peer (periodic getheaders-from-
         * tip keeps us current); also pull immediately if a peer fd is readable
         * (it sent data we should react to). Round-robin spreads the load so
         * idle peers each get polled roughly once per mux_n_out iterations. */
        rot++;
        /* pfds[0] = IPv4 listener, pfds[1] = IPv6 listener, legs from 2.
         * This started at 1 and was NOT shifted when the v6 slot was
         * inserted, so every leg read the PREVIOUS leg's revents and the
         * last leg's was never examined (2026-08-28 pre-deploy review). */
        int poll_idx=legs_start;
        /* DMN-7: clock() is CPU time, which in the mux parent advances at a
         * small fraction of wall time -- REDIAL_BACKOFF_MS (30 s) became a
         * 30-CPU-second gap, i.e. minutes of wall clock. Monotonic, like
         * every other timestamp in this file. */
        long long now_ms = dh_now_ms();
        for(int i=0;i<mux_n_out;i++){
            if(mux_out_fd[i]<0){                          /* dead slot: re-dial (rate-limited) */
                if(now_ms >= mux_out_nextretry[i]){ mux_next_peer(i, peers, pool_len, out_port); mux_out_nextretry[i]=now_ms+redial_gap_ms(); }
                continue;
            }
            short ev = pfds[poll_idx].revents;
            /* A permanent peer-side error/hangup/INVAL means the leg is dead:
             * close and re-dial a rotated seed (D2 fix) instead of syncing on a
             * broken socket forever. */
            if(ev & (POLLHUP|POLLERR|POLLNVAL)){
                char how[40]; snprintf(how, sizeof how, "revents 0x%x", (unsigned)ev);
                char unread[200]; leg_drain_unread(mux_out_fd[i], unread, sizeof unread);
                leg_close_theirs(i, how, unread);
                mux_next_peer(i, peers, pool_len, out_port);
                mux_out_nextretry[i]=now_ms+redial_gap_ms();
                poll_idx++;
                continue;
            }
            bool due=(rot % mux_n_out)==(long long)i;     /* periodic */
            if(ev & POLLIN) due=true;                     /* data */
            /* data poll cannot see: a v2 message already decrypted (2026-10-04) */
            { extern int bmc_v2_has_message(int) __attribute__((weak));
              if(bmc_v2_has_message && bmc_v2_has_message(mux_out_fd[i])) due=true; }
            /* Bounded: each leg's node_sync must not starve inbound accepts.
             * do_outbound_sync_bounded caps the wall-clock and re-dials the
             * leg if it exceeds the budget, so the loop always returns to
             * poll()+accept() promptly even at large store scale. */
            if(due) do_outbound_sync_bounded(i, peers, pool_len, out_port);
            poll_idx++;
        }
    }
    return 0;
}


/* ---------------------------------------------------------------- DMN-1
 * Single-instance guard on the per-chain datadir (audit 2026-09-03).
 *
 * Core takes an exclusive lock on <datadir>/.lock in LockDataDirectory()
 * before touching anything, and aborts with "Cannot obtain a lock on data
 * directory". This daemon had no equivalent. append.lock is flock'ed only
 * around individual appends, never held for the process lifetime, and the
 * only thing that could fail on a co-resident instance was the P2P bind --
 * and only with listen=1 on the same port. The RPC bind failure is
 * deliberately non-fatal, so the second instance simply carried on.
 *
 * The audit reproduced two full boots on one datadir. That is not a
 * theoretical race: boot runs archive_trim_derived_tails, which truncate()s
 * the index.dat / headers.dat / chainwork.dat tails computed from a snapshot
 * of the index, then zeroes duplicate records, then forks a worker that owns
 * the single-writer LSM UTXO set. Instance B doing that under instance A's
 * writer is how 2026-08-31's "a stale co-resident daemon was SIGKILLed and
 * the survivor stopped applying blocks" (main.c's own note) happens.
 *
 * The fd is deliberately LEAKED for the process lifetime -- that is what
 * holds the lock. It is not FD_CLOEXEC and it is not closed on any path:
 *   - forked children (the download worker, inbound serve children, the
 *     compaction child) share the same open file description, so they hold
 *     the same lock rather than contending for it. An ORPHANED worker
 *     therefore keeps the datadir locked, which is correct: it is still
 *     writing to it, and that orphan is one of the ways the audit's failure
 *     arises.
 *   - the kernel releases it when the last holder exits, so a SIGKILLed
 *     daemon leaves no stale lock to clean up.
 * Called after the per-chain chdir, so ".lock" lands in <datadir>/<chain>,
 * which is the directory that actually gets written. */
static int datadir_lock_fd = -1;
/* ---------------------------------------------------------------- MEM-1
 * Chain context for the mempool's finality rules, refreshed on every tip
 * change beside tx_accept_set_tip.
 *
 * Core's PreChecks evaluates CheckFinalTxAtTip and CheckSequenceLocks against
 * the NEXT block's height and the tip's median time past (BIP113). The policy
 * layer cannot read headers or the UTXO set, so both are pushed in from here:
 * the MTP through the same 11-header window pow_check_bits already relies on,
 * and the prevout heights through a resolver that reads the live LSM.
 *
 * A transaction whose parent is still in the MEMPOOL has no confirmation
 * height; mpol_add_core substitutes the next block's height for those, which
 * is where such a parent would confirm. */
extern int  utxo_live_median_time_past(long height, unsigned long* out);
extern long utxo_live_lsm_get(const unsigned char txid_wire[32], unsigned int vout,
                              unsigned long long* value, unsigned long* height,
                              unsigned long* is_coinbase, const unsigned char** script,
                              unsigned long* slen);
static void* g_seq_store;
static long mempool_seq_height(const unsigned char txid[32], unsigned long index,
                               unsigned long long* out_height){
    unsigned long long value = 0; unsigned long h = 0, cb = 0, sl = 0;
    const unsigned char* spk = 0;
    if (utxo_live_lsm_get(txid, (unsigned)index, &value, &h, &cb, &spk, &sl) != 1)
        return 0;
    *out_height = (unsigned long long)h;
    return 1;
}
static void mempool_refresh_seqlocks(void* store_buf, long now_tip){
    extern void mpool_policy_set_seqlocks(long, unsigned long, int,
                                          long (*)(const unsigned char*, unsigned long,
                                                   unsigned long long*));
    g_seq_store = store_buf;
    unsigned long mtp = 0;
    if (!utxo_live_median_time_past(now_tip, &mtp)){
        /* No readable header window: leave the rules UNCONFIGURED rather than
         * enforce against a zero time, which would reject every transaction
         * carrying a time-based nLockTime. */
        mpool_policy_set_seqlocks(-1, 0, 0, 0);
        return;
    }
    unsigned char bh[32]; int csv = 0;
    { memset(bh, 0, 32);
      csv = (int)((script_flags_for_block((unsigned long long)(now_tip + 1), bh) >> 10) & 1ULL); }
    mpool_policy_set_seqlocks(now_tip + 1, mtp, csv, mempool_seq_height);
}

static int datadir_lock_acquire(const char* effdir){
    datadir_lock_fd = open(".lock", O_RDWR|O_CREAT, 0600);
    if(datadir_lock_fd < 0){
        fprintf(stderr,"[boot] FATAL: cannot open %s/.lock: %s\n", effdir, strerror(errno));
        return 0;
    }
    if(flock(datadir_lock_fd, LOCK_EX|LOCK_NB) == 0) return 1;
    if(errno != EWOULDBLOCK){
        fprintf(stderr,"[boot] FATAL: cannot lock %s/.lock: %s\n", effdir, strerror(errno));
        close(datadir_lock_fd); datadir_lock_fd = -1;
        return 0;
    }
    /* 2026-09-19: held. Refuse at once, as Core does, when another instance
     * is RUNNING. Wait, bounded, in the two cases where the holder is on its
     * way out:
     *   - the previous instance is finishing its stop: its parent now stays
     *     until the lock is free and says so in .stopping (its pid). A
     *     relaunch that does not wait for that pid lands here.
     *   - no process we can see holds it. Three production restarts
     *     (2026-09-15 10:10:06 and 15:25:38, 2026-09-18 21:16:19) failed here
     *     ~50 ms after systemd had reported the whole old unit gone -- its
     *     control-group stop waits for every process, and flock is released
     *     before a process leaves its cgroup, so which process held it then
     *     is NOT established. Retrying for a few seconds costs nothing when
     *     the holder is truly gone, and the holder list below is logged
     *     either way so the next occurrence names it. */
    lock_holder_t h[LOCK_HOLDERS_MAX]; char desc[2048];
    int n = lock_holders_scan(datadir_lock_fd, 0, h, LOCK_HOLDERS_MAX);
    lock_holders_fmt(h, n, desc, sizeof desc);
    int stopper = 0; char own_comm[20], their_comm[20];
    { FILE* f = fopen(STOPPING_MARKER, "r");
      if (f){ if (fscanf(f, "%d", &stopper) != 1) stopper = 0; fclose(f); }
      proc_comm((int)getpid(), own_comm, sizeof own_comm);
      if (stopper > 0){ proc_comm(stopper, their_comm, sizeof their_comm);
                        if (kill(stopper, 0) != 0 || strcmp(own_comm, their_comm) != 0) stopper = 0; } }
    int wait_s = stopper > 0 ? 120 : n == 0 ? 5 : 0;
    if (wait_s > 0){
        if (stopper > 0) fprintf(stderr,"[boot] data directory %s is locked by the previous instance (pid %d), which is stopping; "
                                        "waiting up to %ds (holders: %s)\n", effdir, stopper, wait_s, n ? desc : "none visible");
        else fprintf(stderr,"[boot] data directory %s is locked but no process visible to us holds it; retrying for %ds\n", effdir, wait_s);
        long long t0 = mono_now_ms();
        while (mono_now_ms() - t0 < (long long)wait_s * 1000){
            usleep(50000);
            if (flock(datadir_lock_fd, LOCK_EX|LOCK_NB) == 0){
                fprintf(stderr,"[boot] data directory lock obtained after %.2fs\n", (mono_now_ms() - t0) / 1000.0);
                return 1;
            }
        }
        n = lock_holders_scan(datadir_lock_fd, 0, h, LOCK_HOLDERS_MAX);
        lock_holders_fmt(h, n, desc, sizeof desc);
    }
    fprintf(stderr,"[boot] FATAL: cannot obtain a lock on data directory %s. "
                   "bmcbitcoind is probably already running.\n", effdir);
    fprintf(stderr,"[boot]        held by: %s\n", n ? desc : "no process visible to this user");
    close(datadir_lock_fd); datadir_lock_fd = -1;
    return 0;
}

int main(int argc, char** argv){
    { struct timespec t0; clock_gettime(CLOCK_MONOTONIC, &t0); g_proc_start_ms = t0.tv_sec * 1000LL + t0.tv_nsec / 1000000; }   /* the [ready] line's clock */
    /* a fatal signal writes the crashing thread's stack to the log (text-
     * segment addresses only -- no core file, LimitCORE=0 stays: the seed);
     * forked workers inherit it (2026-10-03, after a crash loop left only
     * the kernel's one line) */
    crash_trace_install();
    signal(SIGPIPE, SIG_IGN);   /* broken peer connections must not kill the node */
    /* counting reaper instead of SIG_IGN: we must know how many inbound
     * children are live to enforce MAX_INBOUND (see the budget above). */
    { struct sigaction sc; memset(&sc,0,sizeof sc); sc.sa_handler=reap_children;
      sigemptyset(&sc.sa_mask); sc.sa_flags=SA_RESTART|SA_NOCLDSTOP;
      sigaction(SIGCHLD,&sc,NULL); }
    signal(SIGTERM, handle_shutdown_signal);
    signal(SIGINT, handle_shutdown_signal);
    /* Launch banner -- an unmistakable marker so a restart is obvious when
     * scrolling one continuously-appended production log (the unit uses
     * StandardOutput=append:). Built with snprintf + fputs, not the
     * timestamp-wrapped fprintf, so the ===== rules stay clean; the banner
     * carries its own explicit UTC clock. First output of the process. */
    {
        time_t _bt = time(0); struct tm _g; gmtime_r(&_bt, &_g);
        char _ts[32]; strftime(_ts, sizeof _ts, "%Y-%m-%d %H:%M:%S UTC", &_g);
        char _b[512];
#ifndef BMC_BUILD_DATE
#define BMC_BUILD_DATE __DATE__
#endif
#ifndef BMC_BUILD_TIME
#define BMC_BUILD_TIME __TIME__
#endif
        snprintf(_b, sizeof _b,
            "\n"
            "======================================================================\n"
            "===== bmcbitcoind  LOG START: %s\n"
            "=====   pid %d  v%d.%d.%d  built %s %s  mode=%s\n"
            "======================================================================\n",
            _ts, (int)getpid(), NODE_VERSION_MAJOR, NODE_VERSION_MINOR, NODE_VERSION_PATCH,
            BMC_BUILD_DATE, BMC_BUILD_TIME, argc>=2?argv[1]:"?");
        fputs(_b, stderr); fflush(stderr);
    }
    /* ---- -datadir= / -conf= (Core's spelling) -----------------------------
     * The datadir was positional and the config file was found by searching
     * relative to it, so every other node tool's habit -- `-datadir=`,
     * `-conf=` -- simply did not work here. Both are accepted now, anywhere
     * on the command line, and the positional form still works so nothing
     * that already runs this binary changes.
     *
     * Flags are stripped out first; what remains keeps the old positional
     * meaning, so `bmcbitcoind -datadir=/x serve` and `bmcbitcoind serve /x` are
     * the same invocation. */
    const char* flag_datadir = NULL; const char* flag_conf = NULL;
    const char* flag_cengine = NULL;
    { static char* pos[16]; int np = 0;
      for(int i = 0; i < argc; i++){
          if(i > 0 && !strncmp(argv[i], "-datadir=", 9)){ flag_datadir = argv[i] + 9; continue; }
          if(i > 0 && !strncmp(argv[i], "-conf=", 6)){    flag_conf    = argv[i] + 6; continue; }
          if(i > 0 && !strncmp(argv[i], "--consensus-engine=", 19)){ flag_cengine = argv[i] + 19; continue; }
          if(i > 0 && !strncmp(argv[i], "-consensusengine=", 17)){   flag_cengine = argv[i] + 17; continue; }
          if(np < 16) pos[np++] = argv[i];
      }
      argv = pos; argc = np; }
    if(flag_conf){
        node_config_set_conf_path(flag_conf);
        if(access(flag_conf, R_OK) != 0){
            fprintf(stderr,"[boot] -conf=%s is not readable: %s\n", flag_conf, strerror(errno));
            return 2;
        }
    }
    if(argc < 2 || (argc < 3 && !flag_datadir)){
        fprintf(stderr,"usage: %s [-datadir=<dir>] [-conf=<file>] sync <dir> | ibd <dir> | follow <dir> | serve <dir> <port> | server-test <dir>\n", argv[0]);
        return 2; }
    const char* mode = argv[1];
    /* ---- DMN-10 (audit 2026-09-03): validate the MODE before doing work ----
     * `bmcbitcoind -datadir=/x serve` is documented as equivalent to the
     * positional form, and it is not: stripping the flag leaves argc == 2, the
     * usage check below passes on flag_datadir, and the serve branch far below
     * is gated on argc >= 3 -- so the process resolved the datadir, chdir'd,
     * loaded the config, trimmed derived tails, opened the store and
     * self-seeded genesis, and only THEN fell off the end and returned 2 with
     * no message. An unknown mode did the same.
     *
     * Checking the mode here costs nothing and turns both into an immediate,
     * explained exit. The serve branch's own argc gate is widened to accept
     * the flag form separately; everything it reads past argv[2] is already
     * guarded by its own argc checks. */
    { static const char* const MODES[] = {
          "sync", "ibd", "follow", "serve", "server-test", "serve-test" };
      int known = 0;
      for (unsigned mi = 0; mi < sizeof MODES / sizeof MODES[0]; mi++)
          if (!strcmp(mode, MODES[mi])){ known = 1; break; }
      if (!known){
          fprintf(stderr, "%s: unknown mode \"%s\"\n", argv[0], mode);
          fprintf(stderr,"usage: %s [-datadir=<dir>] [-conf=<file>] sync <dir> | ibd <dir> | follow <dir> | serve <dir> <port> | server-test <dir>\n", argv[0]);
          return 2;
      } }
    const char* dir = flag_datadir ? flag_datadir : argv[2];
    /* Resolve <dir> to an ABSOLUTE path before chdir so the store opens in the
     * right directory regardless of the caller's cwd (soak analysis found a
     * caller-relative chdir silently opened the wrong store when the node was
     * launched from another directory). realpath fails only if <dir> does not
     * exist, which chdir would reject anyway. */
    char absp[4096];
    if(!realpath(dir, absp)){ fprintf(stderr,"[boot] realpath(%s) failed: %s\n", dir, strerror(errno)); return 1; }
    if(chdir(absp)!=0){ fprintf(stderr,"[boot] chdir(%s) failed: %s\n", absp, strerror(errno)); return 1; }
    /* Load durable tuning BEFORE anything reads it -- and before the fork, so
     * the download worker inherits the same resolved values. */
    { char cfgpath[512];
      node_config_load(node_config_path(absp, cfgpath, sizeof cfgpath));
      /* CFG-1/3/4/5/6: a file Core would refuse to start on stops this node
       * too, before anything acts on half of it. */
      if(node_config_error()){
          fprintf(stderr,"[boot] FATAL: configuration error: %s -- refusing to start\n", node_config_error());
          return 1;
      }
      if(flag_cengine){
          if(!strcmp(flag_cengine, "bmc"))         g_cfg.consensus_engine = 0;
          else if(!strcmp(flag_cengine, "dual"))   g_cfg.consensus_engine = 1;
          else if(!strcmp(flag_cengine, "kernel")) g_cfg.consensus_engine = 2;
          else {
              fprintf(stderr,"[boot] FATAL: --consensus-engine=%s: expected bmc, dual, or kernel\n", flag_cengine);
              return 2;
          }
      }
      { extern int (*g_serve_tx_gate)(void); extern int (*g_serve_inv_gate)(const unsigned char*, long);
        extern int (*g_serve_mempool_hook)(int, void*); extern void (*g_serve_policy_log)(const char*);
        g_serve_tx_gate = serve_tx_gate; g_serve_inv_gate = serve_inv_gate;
        g_serve_mempool_hook = serve_mempool_msg; g_serve_policy_log = serve_policy_disconnect_log; }
      { extern void rp_set_blocksonly(int); extern void rpc_node_set_localrelay(int);
        rp_set_blocksonly(g_cfg.blocksonly);
        node_relay_flag = g_cfg.blocksonly ? 0 : 1;          /* fRelay of every version we send (per-peer overrides in the serve child) */
        rpc_node_set_localrelay(!g_cfg.blocksonly);
        if(g_cfg.blocksonly) fprintf(stderr,"[config] -blocksonly: no tx relay from peers (relay permission excepted); RPC submissions still relay\n"); }
      /* -logtimestamps/-logtimemicros/-logthreadnames/-logsourcelocations take
       * effect from the config echo onward (weak globals in log_ts.h) */
      g_log_timestamps = g_cfg.logtimestamps; g_log_timemicros = g_cfg.logtimemicros;
      g_log_threadnames = g_cfg.logthreadnames; g_log_sourcelocations = g_cfg.logsourcelocations;
      if(g_cfg.debuglogfile[0])
          snprintf(g_logpath, sizeof g_logpath, "%s",
                   !strcmp(g_cfg.debuglogfile, "0") ? "/dev/null" : g_cfg.debuglogfile);
      /* getrpcinfo reports this path; rpc_commands.o has no way to know it
       * (and links into targets with no daemon), so push it across here --
       * the same seam as wallet_pass_set_file() below. */
      rpc_set_logpath(g_logpath);
      node_config_log();
      /* Join the config to the passphrase module HERE. Neither side may
       * reference the other: node_config.o is linked into targets with no
       * wallet, and wallet_pass.o is linked (via RPCLIBS) into 31 targets
       * with no config. main.c is the only place that has both -- pushing the
       * value across here is what keeps both link sets independent. */
      wallet_pass_set_file(g_cfg.walletpassfile); }
    /* ---- 2026-09-01 option-surface completion: push the config into the
     * subsystems that own each behaviour (none of them include node_config.h) */
    /* shrinkdebugfile moved after the chdir into the chain directory (2026-09-08): with the default relative
     * "debug.log" it used to shrink whatever debug.log sat in the directory the daemon was started from */
    { /* -uacomment: Core renders "/Name:ver(c1; c2)/" */
      extern unsigned char node_ua_buf[256]; extern unsigned long long node_ua_len;
      char ua[256]; int n = snprintf(ua, sizeof ua, "%s", NODE_UA_STRING);
      if(g_cfg.n_uacomment && n > 1 && ua[n-1] == '/'){
          n--; ua[n] = 0;                                   /* drop the closing slash */
          n += snprintf(ua + n, sizeof ua - n, "(");
          for(int i = 0; i < g_cfg.n_uacomment && n < (int)sizeof ua - 4; i++)
              n += snprintf(ua + n, sizeof ua - n, "%s%s", i ? "; " : "", g_cfg.uacomment[i]);
          if(n > (int)sizeof ua - 3) n = (int)sizeof ua - 3;
          n += snprintf(ua + n, sizeof ua - n, ")/");
      }
      if(n > 255) n = 255;
      memcpy(node_ua_buf, ua, (size_t)n); node_ua_len = (unsigned long long)n;
      rpc_node_set_user_agent(ua);
      if(g_cfg.n_uacomment) fprintf(stderr,"[boot] user agent: %s\n", ua); }
    { extern void serve_cfilters_set_enabled(int); serve_cfilters_set_enabled(g_cfg.peerblockfilters); }
    /* Advertise NODE_P2P_V2 once the config is known, as Core does in
     * init.cpp. A peer has no other way to learn that we will accept a
     * BIP324 handshake, and nothing on the wire reveals it. */
    { extern unsigned long long node_services;
      if(g_cfg.peerblockfilters) node_services |= (1ULL << 6);   /* NODE_COMPACT_FILTERS: -peerblockfilters */
      if(CFG_V2TRANSPORT()){
          node_services |= BMC_NODE_P2P_V2;
          /* Report how many known peers we could actually dial over v2. This
           * is not decoration: outbound v2 is gated on the address book, the
           * book is opened by RELATIVE path, and if that ever failed the
           * feature would go silently inert with every test still passing --
           * which is exactly how a relative `asmap` path once disabled itself
           * on regtest. A zero here, with a non-empty book, is the symptom. */
          long known = 0, cap = 0;
          { ab2_t* b = ab2_open(".", 0);
            if(b){
                long n = ab2_count(b);
                for(long i = 0; i < n; i++){
                    ab2_rec_t r;
                    if(!ab2_get(b, i, &r)) continue;
                    known++;
                    if(r.services & BMC_NODE_P2P_V2) cap++;
                }
                ab2_close(b);
            } }
          fprintf(stderr,"[net] BIP324 v2 transport enabled (services=0x%llx); "
                         "%ld of %ld known peers advertise v2\n",
                  node_services, cap, known);
      } else {
          fprintf(stderr,"[net] BIP324 v2 transport disabled by config -- v1 only\n");
      } }
    /* Chain selection (daemon/chainparams.c). bitcoin.conf lives at -- and
     * was just read from -- the BASE datadir; each non-main chain gets its
     * own SUBDIRECTORY of it (Core's layout: <datadir>/regtest), so chains
     * can never share block/UTXO/wallet state. Everything below this point
     * operates on the cwd, so the chdir into the per-chain dir isolates all
     * of it at once. Must run before mempool_configure/store_init (their
     * files land in the per-chain dir) and before any socket (net_magic). */
    /* A custom signet challenge must be set BEFORE selection: it determines
     * the network magic, so selecting first would briefly install the public
     * signet's magic and then change it under whatever had already read it. */
    if(g_cfg.signetchallenge[0]){
        if(!chainparams_set_signet_challenge(g_cfg.signetchallenge)){
            fprintf(stderr, "[chain] FATAL: signetchallenge is not valid hex "
                            "(or is empty/too long); refusing to start\n");
            return 1;
        }
        if(strcmp(g_cfg.chain, "signet") != 0)
            fprintf(stderr, "[chain] warning: signetchallenge is set but "
                            "chain=%s -- it will be ignored\n", g_cfg.chain);
    }
    if(netperm_count() > 0){
        fprintf(stderr, "[config] whitelist: %d entr%s, granting noban\n",
                netperm_count(), netperm_count() == 1 ? "y" : "ies");
        if(netperm_has_implicit())
            fprintf(stderr, "[config] whitelist: an entry gave no explicit "
                            "permissions -- Core would grant its implicit set; "
                            "this node enforces ONLY noban\n");
    }
    if(!chainparams_select(g_cfg.chain)) return 1;
    { extern void net_policy_set_version(long (*)(unsigned char*), unsigned short);
      net_policy_set_version(secondary_version, g_chainp->default_port); }
    { extern void archive_set_chain_magic(unsigned);   /* the frame check accepts this chain's magic too (NET-15 frames) */
      archive_set_chain_magic(g_chainp->magic); }
    { extern void wallet_set_chain(const char*, unsigned char, unsigned char);
      wallet_set_chain(g_chainp->bech32_hrp, g_chainp->p2pkh_version, g_chainp->p2sh_version); }
    if(g_chainp->dns_seed_hosts && g_chainp->n_dns_seed_hosts > 0){
        g_seed_hosts = g_chainp->dns_seed_hosts; g_n_seed_hosts = g_chainp->n_dns_seed_hosts;
    } else { g_n_seed_hosts = 0; }   /* regtest: no seeds, ever */
    /* nBits schedule enforcement (bad-diffbits): arm the shared rule engine
     * (bitcoin_pow_rules.c) in the apply path with the selected chain's
     * knobs. Only the daemon arms it -- hermetic suites build synthetic
     * chains with arbitrary bits and never call this. Proven against every
     * real mainnet + testnet4 header before wiring (validation/pow_replay). */
    { extern void utxo_live_set_pow_rules(int, int, int, unsigned int);
      extern void reorg_set_pow_rules(int, int, int, unsigned int);
      utxo_live_set_pow_rules(g_chainp->pow_no_retargeting,
                              g_chainp->allow_min_difficulty,
                              g_chainp->enforce_bip94,
                              g_chainp->pow_limit_bits);
      reorg_set_pow_rules(g_chainp->pow_no_retargeting,
                          g_chainp->allow_min_difficulty,
                          g_chainp->enforce_bip94,
                          g_chainp->pow_limit_bits);
      /* VAL-5 (rest): the same arming for ContextualCheckBlockHeader's trio
       * on the reorg path. The boot header fetch and block connect already
       * enforce them; reorg_analyze checked PoW, linkage and the nBits
       * schedule but not time-too-old / time-too-new / bad-version, so a
       * candidate chain carrying such a header was judged on work alone and,
       * if it won, every one of its blocks was connected. */
      { extern void reorg_set_header_rules(long);
        reorg_set_header_rules(dlc_bip34_height()); }
      /* NET-5: the same rules on the INBOUND-BLOCK path. bitcoin_serve.asm's
       * .do_block appended a peer-pushed block after cons_verify (context-
       * free) and a prev-hash check only, so a header Core rejects at
       * ContextualCheckBlockHeader became the durable archive tip at a
       * height it can never connect at. One call arms all four rules there;
       * see serve_block_ctx_ok in daemon/tx_accept.c. */
      { extern void serve_set_header_rules(int, int, int, unsigned int, long);
        serve_set_header_rules(g_chainp->pow_no_retargeting,
                               g_chainp->allow_min_difficulty,
                               g_chainp->enforce_bip94,
                               g_chainp->pow_limit_bits,
                               dlc_bip34_height()); }
      /* SAY SO. The check is injected and default-off, so an inert one is
       * indistinguishable from a working one by observing accepted blocks --
       * every block is accepted either way. test_reorg proves the wiring in
       * the suite; this line is the same evidence for a running node, and it
       * prints the knobs so a wrong-chain arming is visible too. */
      fprintf(stderr,"[config] pow  : nBits schedule enforcement ON"
                     " (no_retarget=%d min_diff=%d bip94=%d powlimit=%08x)\n",
              g_chainp->pow_no_retargeting, g_chainp->allow_min_difficulty,
              g_chainp->enforce_bip94, g_chainp->pow_limit_bits);
      /* -minimumchainwork: config wins, else the chain's own Core value.
       * Announce it for the same reason as the nBits line above -- an inert
       * floor and an enforced one look identical from accepted blocks. */
      { unsigned char mw[32]; const char* src;
        if (g_cfg.have_minchainwork){ memcpy(mw, g_cfg.minchainwork, 32); src = "config"; }
        else { memset(mw, 0, 32);
               if (g_chainp->min_chain_work_hex && g_chainp->min_chain_work_hex[0])
                   nodecfg_hex32_be(g_chainp->min_chain_work_hex, mw);
               src = "chain default"; }
        reorg_set_min_chain_work(mw);
        { extern void bmc_alert_deliver(const char*);
          reorg_set_alert_fn(bmc_alert_deliver); }
        if (reorg_min_chain_work_unrepresentable())
            fprintf(stderr,"[config] work : minimumchainwork EXCEEDS this node's 128-bit "
                           "work accumulator -- every chain will be refused. Lower it.\n");
        else if (reorg_min_chain_work_set()){
            char hx[65]; for(int i=0;i<32;i++) snprintf(hx+i*2,3,"%02x",mw[i]);
            fprintf(stderr,"[config] work : minimumchainwork=%s (%s)\n", hx, src);
        } else
            fprintf(stderr,"[config] work : minimumchainwork not set -- no low-work floor\n");
      } }
    static char effdir[4200];                    /* the PER-CHAIN datadir */
    chainparams_datadir(absp, effdir, sizeof effdir);   /* <datadir>/<chain>, main included (2026-08-31) */
    /* EVERY chain chdirs into its own directory now. The old != CHAIN_MAIN
     * guard left main's PARENT at the datadir root after the layout change:
     * the worker used effdir and found data/main/, but the parent wrote the
     * RPC cookie to data/.cookie and looked for mempool.dat one level up --
     * caught on the first migrated boot (cookie "enabled" yet unreadable to
     * the CLI, and the 10k-entry mempool.dat silently not reloaded). */
    if(chdir(effdir)!=0){ fprintf(stderr,"[boot] chdir(%s) failed: %s\n", effdir, strerror(errno)); return 1; }
    /* DMN-1: before ANYTHING touches the datadir -- archive_trim_derived_tails
     * truncates, genesis seeding writes, the worker fork owns the LSM. */
    if(!datadir_lock_acquire(effdir)) return 1;
    /* 2026-09-08: from here on the log goes where Core's goes. The lines
     * above this point (config echo, chain selection, lock failures) reach
     * whatever launched us, as Core's early lines do. */
    if(g_cfg.shrinkdebugfile) log_shrink(g_logpath);
    if(log_sink_open(g_logpath, g_cfg.printtoconsole))
        fprintf(stderr,"[boot] logging to %s/%s (debuglogfile)%s\n", effdir, g_logpath, g_cfg.printtoconsole ? " and to the console (printtoconsole=1)" : "");
    else
        fprintf(stderr,"[boot] WARNING: could not open %s/%s for logging (%s) -- logging to stderr as launched\n", effdir, g_logpath, strerror(errno));
    /* DMN-1: before ANYTHING touches the datadir -- archive_trim_derived_tails
     * truncates, genesis seeding writes, the worker fork owns the LSM. */
    if(g_chainp->id != CHAIN_MAIN){
        if(!g_cfg.port_explicit) g_cfg.port = g_chainp->default_port;
        if(!g_chainp->dns_seeds) g_cfg.dnsseed = 0;
    }
    /* -asmap AFTER the per-chain chdir. A relative path must resolve against
     * the directory the node actually runs in; loading it earlier looked for
     * regtest's map in the BASE datadir and silently fell back to /16, which
     * is exactly the "configured but not in effect" failure this config
     * surface keeps producing. Still before anything buckets an address --
     * the group key changes meaning once a map is loaded. */
    if (g_cfg.asmap[0]){
        if (asmap_load(g_cfg.asmap))
            fprintf(stderr,"[config] asmap: %s (%lu bytes) -- bucketing peers by AS, not /16\n",
                    g_cfg.asmap, asmap_size());
        else
            fprintf(stderr,"[config] asmap: %s could not be loaded -- falling back to /16 bucketing\n",
                    g_cfg.asmap);
    }
    {
        fprintf(stderr, "[boot] chain=%s datadir=%s port=%d dnsseed=%d\n",
                g_chainp->name, effdir, g_cfg.port, g_cfg.dnsseed);
    }
    /* Size the relay mempool from -maxmempool BEFORE any serve loop runs, and
     * before the fork, so every child inherits the same region rather than
     * each falling back to the 2 MiB static. */
    mempool_configure();
    { extern void mempool_set_height_fn(long (*)(void)); mempool_set_height_fn(mempool_entry_tip); }
    /* Open the read-only UTXO snapshot the tx-validation path needs ONCE,
     * here, PRE-FORK -- for exactly the reason the mempool above is done
     * pre-fork. bitcoin_serve.asm used to do it lazily per CONNECTION, and
     * utxo_lsm_reload costs 60-83 s on the real set: every inbound peer waited
     * that long before we sent so much as a feefilter, so in practice we
     * served nobody. Bitcoin Core opens its coins view once in LoadChainstate
     * and shares it across peer threads; children here inherit this one
     * copy-on-write, which also stops each peer mapping its own copy.
     * Non-fatal: on failure the serve path drops inbound tx rather than
     * accepting unvalidated ones, exactly as before. */
    /* inbound serve children hand received transactions to the worker,
     * which validates them against the live set (daemon/tx_handoff.c); the
     * ring must exist before either fork so every process maps the same one */
    { extern int txho_create(void);
      if(!txho_create()) fprintf(stderr, "[boot] tx handoff ring unavailable -- inbound peers' transactions are validated against the boot snapshot\n"); }
    { extern int serve_txdv_preinit(void);
      phase_timer_t txdv_pt; phase_start(&txdv_pt);
      int ok = serve_txdv_preinit();
      fprintf(stderr, "[boot] tx-validation snapshot %s (%.2fs) -- inbound peers inherit it\n",
              ok ? "ready" : "UNAVAILABLE (inbound tx will be dropped, not accepted)",
              phase_elapsed(&txdv_pt)); }
    /* Each chain logs into its OWN directory -- the asm logger
     * (node_log_open) writes via the cwd, which is the chain datadir, so a
     * regtest run can never interleave with the mainnet log. The file is
     * debug.log, as Core's is, and Core separates chains the same way: by
     * directory, not by filename. logs/ is still created because the
     * benchmark and soak harnesses put their own files there. */
    mkdir("logs", 0755);
    /* `dir` is the EFFECTIVE (per-chain) datadir from here on: the forked
     * download worker re-chdir()s into it and utxo_live opens its files
     * there -- on the first regtest boot the worker's chdir(absp) put the
     * UTXO store and chainwork in the BASE dir while the archive lived in
     * regtest/, splitting one chain's state across two dirs. absp keeps the
     * BASE for the config path (bitcoin.conf stays shared at the root). */
    /* Core -reindex: rebuild index.dat, headers.dat and chainwork.dat from the
     * blk files (daemon/archive_reindex.c), then drop the chain state and the
     * height-positional indexes so they rebuild against the new heights.
     * ONE-SHOT, exactly like -reindex-chainstate: a request, not a mode. Runs
     * BEFORE store_init so the store opens the rebuilt index, and after the
     * chdir into the per-chain directory, where the files live. */
    if(g_cfg.reindex){
        struct stat rst;
        if(stat("reindex.done", &rst) == 0){
            fprintf(stderr,"[reindex] reindex=1 is still set in the config but was already carried out "
                           "(reindex.done exists) -- ignoring. Remove the option, and delete that marker "
                           "if you truly want another rebuild.\n");
        } else {
            archive_reindex_stats rs; char rerr[256] = {0};
            fprintf(stderr,"[reindex] rebuilding the block index from the blk files...\n");
            if(archive_reindex(".", g_chainp->genesis_hash, BMC_FRAME_MAGIC, &rs, rerr, sizeof rerr) != 0){
                fprintf(stderr,"[reindex] FAILED: %s -- nothing was replaced; not starting\n", rerr);
                return 1;
            }
            fprintf(stderr,"[reindex] rebuilt: tip=%ld from %ld frame(s) in %ld file(s); %ld duplicate(s), "
                           "%ld orphan(s), %ld stale fork block(s), %ld bad-PoW frame(s), %ld junk byte(s)%s\n",
                    rs.tip, rs.frames, rs.files, rs.duplicates, rs.orphans, rs.stale, rs.bad_pow, rs.junk_bytes,
                    rs.tip_reappended ? "; tip frame re-appended for append safety" : "");
            { long dropped = archive_drop_utxo_state();
              fprintf(stderr,"[reindex] dropped %ld UTXO state file(s); the set will rebuild from the archive\n", dropped); }
            { const char* dz[] = {"txindex.dat","txindex.tail","addr_index.dat","bfilters.dat","bfilters.idx","coinstats.dat",0};
              int nd = 0; for(int i = 0; dz[i]; i++) if(unlink(dz[i]) == 0) nd++;
              if(nd) fprintf(stderr,"[reindex] removed %d height-positional index file(s); filters and coinstats rebuild "
                                    "on their own, txindex needs build_tx_index\n", nd); }
            FILE* mk = fopen("reindex.done", "w");
            if(mk){ fprintf(mk, "reindex carried out\n"); fclose(mk); }
            else fprintf(stderr,"[reindex] WARNING: could not write reindex.done -- the rebuild would repeat on the next restart\n");
        }
    }
    dir = effdir;
    /* derived files must not outrun the archive (incident 2026-09-01): trim
     * an empty index tail and over-long headers/chainwork before the store
     * reads its tip from index.dat's length */
    { long tr = archive_trim_derived_tails();
      if(tr < 0) fprintf(stderr,"[boot] WARNING: could not trim the derived files past the tip: %s\n", strerror(errno)); }
    { extern void par_set(int); par_set(g_cfg.par); }   /* -par: script-verification threads (Core semantics) */
    { extern int par_script_threads(void);              /* 2026-09-29: said at boot, as Core says "Script verification uses N additional threads" */
      fprintf(stderr,"[boot] script verification: %d thread(s) including the caller (par=%d; Core's cap is 15 workers + the caller)\n", par_script_threads(), g_cfg.par); }
    if(store_init(store_buf)!=1){ fprintf(stderr,"store_init failed\n"); return 1; }
    { extern int (*txrelay_in_ibd_hook)(void); txrelay_in_ibd_hook = dl_in_ibd_cached; g_dl_in_ibd = dl_ibd_latch(dl_tip_is_ibd()); }   /* 2026-09-29: Core takes no tx announcements in IBD */
    /* Before ANY append can happen, in the parent -- so the serve loop's
     * tip appends and the boot catch-up are covered as well as the download.
     * Children inherit it across fork. */
    ibd_pipeline_set_frontier(archive_store_frontier);
    /* NOT archive_store_frontier(store_buf) here. That was tried on 2026-09-17
     * and it CORRUPTED A BLOCK: the guard advances cur_file_no but leaves
     * cur_file_pos alone, which is harmless for store_append_shared (it lseeks
     * to the true end of the file) and WRONG for store_append, which trusts
     * cur_file_pos. The genesis seed uses store_append, so it wrote 293 bytes
     * at offset 0 of the newest blk file, over the start of the block already
     * living there (height 967422 on run 26). The frontier belongs INSIDE
     * store_append_shared, where the position is re-derived -- see
     * bitcoin_store.asm's .frontier. */
    /* A fresh non-main datadir self-seeds its own genesis at index 0 (the
     * mainnet archive got genesis by a one-time injection, 5f36dee -- a
     * regtest dir is created empty every time, so the daemon must do it).
     * Everything downstream (locator build, catch-up, script-flag heights,
     * the UTXO walk's skip-genesis-coinbase rule) already assumes index ==
     * height with genesis at 0.
     *
     * 2026-09-06: this used to skip CHAIN_MAIN, because THIS box's mainnet
     * archive had genesis from a one-time injection. Every OTHER fresh
     * mainnet datadir then built an archive shifted by one -- the serial leg
     * appends the first block a peer sends, and no peer relays genesis. See
     * archive_seed.h. */
    /* the ban list, before anything dials or accepts: a restart must not
     * forgive a ban (Core loads banlist.json at startup and sweeps expiries). */
    { int nb = banlist_load((long long)time(NULL), banlist_restore_one);
      if (nb < 0) fprintf(stderr, "[ban] banlist.json could not be read -- starting with no bans\n"); }
    { int sd = archive_seed_genesis_if_empty(store_buf, g_chainp->genesis, (unsigned long)g_chainp->genesis_len);
      if(sd < 0){ fprintf(stderr,"[boot] failed to seed the %s genesis block\n", g_chainp->name); return 1; }
      if(sd == 1) fprintf(stderr,"[boot] %s genesis seeded at height 0 (empty archive)\n", g_chainp->name); }

    if(strcmp(mode,"sync")==0){
        /* Connect to a built-in loopback fake peer (forked in-process), exactly
         * like the verified tests/test_bitcoind_sync harness, so the IBD
         * exchange matches node_sync cadence. */
        int lfd = (mkdir("logs", 0755), node_log_open(g_logpath));   /* all-asm leveled logger */
        node_log_str(lfd, 0, "node start (sync mode)", 22);
        int ls=socket(AF_INET,SOCK_STREAM,0);
        struct sockaddr_in a; memset(&a,0,sizeof a); a.sin_family=AF_INET; a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
        bind(ls,(struct sockaddr*)&a,sizeof a); socklen_t al=sizeof a; getsockname(ls,(struct sockaddr*)&a,&al);
        listen(ls,2);
        pid_t pid=fork();
        if(pid==0){ int c=accept(ls,0,0); fake_serve(c); _exit(0); }
        int fd=tcp_connect_ip(htonl(INADDR_LOOPBACK), a.sin_port);
        if(fd<0){ fprintf(stderr,"connect failed\n"); return 1; }
        if(node_handshake(fd)!=1){ fprintf(stderr,"handshake failed\n"); return 1; }
        node_log_event(lfd, 1, NODE_PROTOCOL_VER, 1, 0);        /* HSHK protocol services */
        static unsigned char gen[32]; memset(gen,0,32);
        static unsigned char buf[65536]; long cnt=0;
        long ok = node_sync(fd, store_buf, gen, buf, sizeof buf, &cnt);
        int tip = *(int*)(store_buf+24);
        node_log_event(lfd, L_BLOCK, (unsigned)(ok?cnt:0), 0, 0);   /* BLOCK n downloaded */
        node_log_event(lfd, L_STORE, (unsigned)(tip+1), (unsigned)tip, 0); /* STORE count height */
        if(!ok) node_log_str(lfd, L_ERROR, "node_sync failed", 16);
        close(fd); waitpid(pid,0,0); close(ls);
        printf("sync: ok=%ld blocks=%ld height=%d (store in %s, log bitcoind.log)\n", ok, cnt, tip, dir);
        return (ok==1 && cnt>=1)?0:1;
    }

    if(strcmp(mode,"ibd")==0){
        /* FULL Initial-Block-Download as ONE assembly pass (node_ibd =
         * node_ibd_headers + node_ibd_blocks) over a single connection to a
         * peer that serves the WHOLE chain. This is the runnable daemon wired
         * to the same 100%-asm IBD machine proven by tests/test_ibd_full.c: it
         * persists the whole header chain (header store), then walks every
         * stored header, getdata's its block body, validates with cons_verify +
         * a re-derived-hash guard, and store_appends into the block store. */
        static unsigned char hstb[256];
        if(hst_init(hstb)!=1){ fprintf(stderr,"hst_init failed\n"); return 1; }
        int lfd = (mkdir("logs", 0755), node_log_open(g_logpath));
        node_log_str(lfd, 0, "node start (ibd mode)", 21);
        int ls=socket(AF_INET,SOCK_STREAM,0);
        struct sockaddr_in a; memset(&a,0,sizeof a); a.sin_family=AF_INET; a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
        bind(ls,(struct sockaddr*)&a,sizeof a); socklen_t al=sizeof a; getsockname(ls,(struct sockaddr*)&a,&al);
        listen(ls,2);
        pid_t pid=fork();
        if(pid==0){ int c=accept(ls,0,0); full_serve(c); _exit(0); }
        int fd=tcp_connect_ip(htonl(INADDR_LOOPBACK), a.sin_port);
        if(fd<0){ fprintf(stderr,"connect failed\n"); return 1; }
        if(node_handshake(fd)!=1){ fprintf(stderr,"handshake failed\n"); return 1; }
        static unsigned char ibuf[1<<22];            /* >= 2MB shared scratch */
        long nblk = node_ibd(fd, store_buf, hstb, ibuf, sizeof ibuf);
        close(fd); waitpid(pid,0,0); close(ls);
        long nhdr = hst_count(hstb);
        int tip = *(int*)(store_buf+24);
        node_log_event(lfd, L_BLOCK, (unsigned)(nblk>0?nblk:0), 0, 0);
        node_log_event(lfd, L_STORE, (unsigned)(tip+1), (unsigned)tip, 0);
        printf("ibd: blocks=%ld headers=%ld height=%d (store in %s; all-asm node_ibd pass)\n", nblk, nhdr, tip, dir);
        return (nblk>=1 && nhdr>=1 && tip==(int)nhdr-1 && (long)nhdr==8)?0:1;
    }

    if(strcmp(mode,"follow")==0){
        /* REALTIME keep-up: stay on one connection and re-run node_sync
         * (getheaders from our advancing tip) so we pick up blocks the peer
         * mines after we synchronized. Logs tip growth each pass. This is the
         * live synchronization loop over the verified asm IB D core. */
        store_reload(store_buf);            /* continue from persisted tip */
        int lfd = (mkdir("logs", 0755), node_log_open(g_logpath));
        node_log_str(lfd, 0, "node start (follow mode)", (int)strlen("node start (follow mode)"));
        int ls=socket(AF_INET,SOCK_STREAM,0);
        struct sockaddr_in a; memset(&a,0,sizeof a); a.sin_family=AF_INET; a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
        bind(ls,(struct sockaddr*)&a,sizeof a); socklen_t al=sizeof a; getsockname(ls,(struct sockaddr*)&a,&al);
        listen(ls,2);
        pid_t pid=fork();
        if(pid==0){ int c=accept(ls,0,0); fake_serve(c); _exit(0); }
        int fd=tcp_connect_ip(htonl(INADDR_LOOPBACK), a.sin_port);
        if(fd<0){ fprintf(stderr,"connect failed\n"); return 1; }
        if(node_handshake(fd)!=1){ fprintf(stderr,"handshake failed\n"); return 1; }
        static unsigned char gen[32]; memset(gen,0,32);
        static unsigned char buf[65536];
        int last=-1, same=0;
        for(int pass=1; pass<=8; pass++){
            long cnt=0;
            long ok = node_sync(fd, store_buf, gen, buf, sizeof buf, &cnt);
            int tip = *(int*)(store_buf+24);
            /* announce new tip to the peer via inv (proactive relay keep-up):
             * if we synced new blocks, send inv for the new tip block hash
             * (wire/LE order) so the peer knows our chain advanced. */
            if(cnt>0){
                static unsigned char hd[80], th[32], le[32], invm[37];
                long L = node_serve_block(store_buf, tip, hd, sizeof hd);
                if(L>=80){
                    block_hash(th, hd);
                    for(int k=0;k<32;k++) le[k]=th[31-k];   /* display->LE wire */
                    invm[0]=1; invm[1]=2; invm[2]=0; invm[3]=0; invm[4]=0;
                    memcpy(invm+5, le, 32);
                    p2p_write(fd, "inv", 3, invm, sizeof invm);
                }
            }
            node_log_event(lfd, L_BLOCK, (unsigned)(ok?cnt:0), (unsigned)tip, (unsigned)pass);
            printf("follow pass %d: ok=%ld new=%ld height=%d\n", pass, ok, cnt, tip); fflush(stdout);
            if(tip==last) same++; else same=0;
            if(same>=2 && cnt==0){ node_log_str(lfd, 0, "caught up to chain tip", 22); break; }
            last=tip;
            if(ok==0) break;
        }
        close(fd); waitpid(pid,0,0); close(ls);
        printf("follow done (store in %s)\n", dir);
        return 0;
    }

    if(strcmp(mode,"server-test")==0){
        /* End-to-end server test: sync a chain into store, then run serve_loop
         * against a socketpair CLIENT that issues getdata/getheaders/inv and
         * checks the server answers correctly (boundary getheaders-serving +
         * event-driven inv->block keep-up). */
        int failures=0;
        /* 1) download an 8-block chain from the growing fake peer */
        int ls=socket(AF_INET,SOCK_STREAM,0);
        struct sockaddr_in aa; memset(&aa,0,sizeof aa); aa.sin_family=AF_INET; aa.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
        bind(ls,(struct sockaddr*)&aa,sizeof aa); socklen_t al=sizeof aa; getsockname(ls,(struct sockaddr*)&aa,&al);
        listen(ls,2);
        pid_t pid=fork();
        if(pid==0){ int c=accept(ls,0,0); fake_serve(c); _exit(0); }
        int fd=tcp_connect_ip(htonl(INADDR_LOOPBACK), aa.sin_port);
        if(fd<0){ printf("FAIL connect\n"); return 1; }
        if(node_handshake(fd)!=1){ printf("FAIL handshake\n"); return 1; }
        static unsigned char gen[32]; memset(gen,0,32); static unsigned char bigbuf[65536]; long cnt=0;
        long ok=node_sync(fd, store_buf, gen, bigbuf, sizeof bigbuf, &cnt);
        close(fd); waitpid(pid,0,0); close(ls);
        int tip=*(int*)(store_buf+24);
        printf("[server_test] synced ok=%ld blocks=%ld tip=%d\n", ok, cnt, tip);
        if(ok!=1||tip<6){ printf("TESTS FAILED (no chain)\n"); return 1; }
        /* the chain lives in-memory only (not yet on disk), so build the O(1)
         * hash->height index directly from store_buf rather than from disk */
        if(build_inmem_hash_index()!=0){ printf("TESTS FAILED (hash index)\n"); return 1; }

        /* 2) socketpair: parent = server(serve_loop), child = test client */
        int sv[2]; if(socketpair(AF_UNIX,SOCK_STREAM,0,sv)!=0){ fprintf(stderr,"socketpair failed: %s\n", strerror(errno)); return 1; }
        pid=fork();
        if(pid==0){
            close(sv[0]);
            int cfd=sv[1]; char cmd[12]; unsigned char pl[100]; unsigned plen=0;
            /* serve_loop does NOT handshake (assumes already done), so go
             * straight to issuing requests. */
            /* getdata for block0's hash -> server must return EXACT block0 */
            static unsigned char bh0[2048]; long gl=node_serve_block(store_buf,0,bh0,2048);
            unsigned char h0[32]; block_hash(h0,bh0);
            unsigned char gd[37]; gd[0]=1; gd[1]=2; gd[2]=0; gd[3]=0; gd[4]=0; memcpy(gd+5,h0,32);
            p2p_write(cfd,"getdata",7,gd,37);
            unsigned char blk[65536]; unsigned bl=0;
            if(p2p_read(cfd,cmd,blk,sizeof blk,&bl)<=0 || strncmp(cmd,"block",5)!=0){ printf("FAIL getdata->block\n"); exit(2); }
            int ok0=(bl==(unsigned)gl && memcmp(blk,bh0,gl)==0);
            /* getheaders locator=block0 -> server should return headers for 1..tip
             * (payload: version[4] count[1] hash[32] stop[32] = 69 bytes) */
            unsigned char gh[69]; gh[0]=0x00; gh[1]=0x11; gh[2]=0x01; gh[3]=0x00; gh[4]=1;
            memcpy(gh+5,h0,32); memset(gh+37,0,32);
            p2p_write(cfd,"getheaders",10,gh,69);
            unsigned char hp[5000]; unsigned hp_len=0;
            if(p2p_read(cfd,cmd,hp,sizeof hp,&hp_len)<=0 || strncmp(cmd,"headers",7)!=0){ printf("FAIL getheaders->headers\n"); exit(2); }
            int okh=(hp_len>81 && (int)hp[0]>=1);
            /* inv announce block0 -> server fetches+stores (already have) -> must NOT error */
            unsigned char invm[37]; invm[0]=1; invm[1]=2; invm[2]=0; invm[3]=0; invm[4]=0; memcpy(invm+5,h0,32);
            p2p_write(cfd,"inv",3,invm,37);
            p2p_write(cfd,"ping",4,"\x11\x22\x33\x44\x55\x66\x77\x88",8);
            if(p2p_read(cfd,cmd,pl,sizeof pl,&plen)<=0 || strncmp(cmd,"pong",4)!=0){ printf("FAIL ping->pong\n"); exit(2); }
            printf("[server_test] getdata-exact=%d getheaders-n=%d (%d blocked)\n", ok0, okh, (int)hp_len);
            exit((ok0&&okh)?0:2);
        }else{
            int lfd=(mkdir("logs", 0755), node_log_open(g_logpath));
            close(sv[1]);
            int svo=serve_loop(sv[0], lfd);
            int st; waitpid(pid,&st,0); close(sv[0]);
            printf("server served %d msg(s); client rc=%d\n", svo, WEXITSTATUS(st));
            failures = (WEXITSTATUS(st)!=0)?1:0;
        }
        printf("\n%s\n", failures?"TESTS FAILED":"ALL TESTS PASSED");
        return failures?1:0;
    }

    /* DMN-10: `-datadir=<dir> serve` leaves argc == 2, so the flag form has to
     * be accepted here too. The port and worker counts below already default
     * from g_cfg / argc, and every argv[3..] read is guarded by its own argc
     * check, so nothing downstream needs argc >= 3. */
    if(strcmp(mode,"serve")==0 && (argc>=3 || flag_datadir)){
        /* Port precedence: CLI arg > bitcoin.conf `port` > Core default 8333.
         * The CLI arg is now OPTIONAL so the config file can genuinely own
         * the node's network identity -- previously it was required, so the
         * file's `port` was parsed and then always overridden. */
        int port = (argc>=4) ? atoi(argv[3]) : g_cfg.port;
        if(port<1 || port>65535){
            fprintf(stderr,"[boot] invalid port %d -- refusing to start\n", port);
            return 2;
        }
        /* # outbound peers is optional 4th arg (default 3). */
        int nwant = (argc>=5)? atoi(argv[4]) : 3;
        if(nwant<0) nwant=0;
        if(nwant>MUX_MAX_OUT) nwant=MUX_MAX_OUT;
        /* # dl_catchup chunk-claiming workers is optional 5th arg (default
         * 16 -- tried both 8 and 16 against the real archive; 16 gave a
         * modest throughput bump once the liveness probe was fixed to
         * actually find enough live peers to support it). dl_catchup itself
         * clamps this down to however many confirmed-live peers it finds
         * (and up to 64 max), so an over-large request here just becomes a
         * ceiling, not a guarantee. */
        /* The DOWNLOAD chunk-worker count is bmc.catchupworkers, NOT -par.
         * Core's -par is the script-verification thread count and now means
         * exactly that here too (tx_verify.c txv_script_threads); it used to
         * be wired to this number instead, so par=8 halved the download and
         * left verification using every core -- the opposite of the ask.
         * dl_catchup clamps this down to however many confirmed-live peers it
         * finds, so it is a ceiling, not a promise. */
        int catchup_workers;
        if(argc>=6) catchup_workers = atoi(argv[5]);
        else        catchup_workers = g_cfg.catchup_workers;   /* bmc.catchupworkers, or (2026-09-29) max_outbound + max_block_relay_only: Core's preferred-download set */
        if(catchup_workers<1) catchup_workers=1;
        if(catchup_workers>64) catchup_workers=64;
        dial_gate_configure(g_cfg.dial_rate_limit); dl_gate_configure(g_cfg.download_rate_limit_kbps);
        ul_gate_configure(g_cfg.upload_rate_limit_kbps);
        /* always installed now: the hook carries per-message byte accounting as
         * well as the pacer, and a node with no rate limit still owes
         * getpeerinfo its bytessent_per_msg. */
        g_p2p_write_hook = p2p_upload_pace;   /* inherited by every forked serve child and worker */
        fprintf(stderr,"[boot] config: datadir=%s port=%d (%s) listen=%d nwant=%d catchup_workers=%d (%s) dialratelimit=%d/s%s downloadratelimit=%dKB/s%s uploadratelimit=%dKB/s%s\n",
                dir, port, (argc>=4)?"cli":"bitcoin.conf", g_cfg.listen, nwant,
                catchup_workers, (argc>=6)?"cli":"bmc.catchupworkers", g_cfg.dial_rate_limit, g_cfg.dial_rate_limit ? "" : " (off)",
                g_cfg.download_rate_limit_kbps, g_cfg.download_rate_limit_kbps ? "" : " (off)",
                g_cfg.upload_rate_limit_kbps, g_cfg.upload_rate_limit_kbps ? "" : " (off)");
        phase_timer_t boot_pt; phase_start(&boot_pt);
        fprintf(stderr,"[boot] loading chain archive from disk...\n");
        phase_timer_t load_pt; phase_start(&load_pt);
        store_reload(store_buf);            /* load the persisted chain from disk */
        fprintf(stderr,"[boot] chain archive loaded: tip=%d (%.2fs)\n",
                *(int*)(store_buf+24), phase_elapsed(&load_pt));
        /* Does this archive belong to the chain we were told to run? Checked
         * HERE and not right after store_init: store_init opens index.dat but
         * does not populate idx_len, so a check there sees length 0 and
         * concludes "empty archive, nothing to contradict" every single time.
         * The first cut of this guard did exactly that and silently passed a
         * regtest archive to a mainnet node. */
        if(!chain_archive_matches(store_buf)) return 1;
        /* Core -checkblocks/-checklevel. Read-only, and deliberately BEFORE
         * anything opens the archive for writing. It reports problems and does
         * not act on them: archive_verify_and_repair is the only thing allowed
         * to change the archive, and it runs on its own much narrower and
         * better-understood trigger. */
        if(g_cfg.checklevel > 0){
            phase_timer_t chk_pt; phase_start(&chk_pt);
            long probs = archive_check(g_cfg.checkblocks, g_cfg.checklevel);
            if(probs > 0){
                fprintf(stderr,"[boot] archive check found %ld problem(s) in %.2fs -- see [check] lines above\n",
                        probs, phase_elapsed(&chk_pt));
                /* STO-11: the check used to stop here. A record pointing at
                 * bytes that never reached disk (the crash window store_append
                 * now closes with fdatasync) was detected on every boot and
                 * repaired on none, so catch-up stalled at that height
                 * forever.
                 *
                 * archive_repair_bad_bodies ZEROES those index records, which
                 * turns each into an ordinary never-fetched hole for the
                 * catch-up path to refill. It does NOT truncate -- see its own
                 * comment, and archive_layout_monotonic's, for why that
                 * distinction is load-bearing here. This is the same mechanism
                 * archive_repair_duplicates already uses, on the same file,
                 * under the same fsync.
                 *
                 * The comment above about archive_check not acting still
                 * holds for the DESTRUCTIVE repair: archive_verify_and_repair
                 * keeps its own narrower trigger and is untouched. */
                if(g_cfg.checklevel >= 3){
                    long healed = archive_repair_bad_bodies(g_cfg.checkblocks, g_cfg.checklevel);
                    if(healed > 0) g_boot_repaired_holes += healed;
                    if(healed > 0)
                        fprintf(stderr,"[boot] archive self-heal: %ld height(s) marked for re-download\n",
                                healed);
                    else if(healed < 0)
                        fprintf(stderr,"[boot] archive self-heal FAILED -- the bad height(s) remain; "
                                       "catch-up will stall there\n");
                } else {
                    fprintf(stderr,"[boot] checklevel=%d is below 3, so the frame/body check that "
                                   "drives self-heal did not run -- problems are reported only\n",
                            g_cfg.checklevel);
                }
            }
            else if(probs == 0)
                fprintf(stderr,"[boot] archive check clean (%.2fs)\n", phase_elapsed(&chk_pt));
        } else {
            fprintf(stderr,"[boot] checklevel=0 -- skipping archive verification\n");
        }
        /* shared-append flock fd: open append.lock once so any concurrent-safe
         * store_append_shared writes (and the boot catch-up) serialize.
         * O_CLOEXEC: forked writers inherit it as before, but an exec'd
         * helper (the index builders) has no use for it, and holding a
         * reference would keep a flock taken by a writer that then died
         * mid-append alive for as long as the helper runs. */
        int apfd=open("append.lock", O_RDWR|O_CREAT|O_CLOEXEC, 0644);
        if(apfd>=0) *(int*)((char*)store_buf+40)=apfd;
        /* LISTENER FIRST: bind+listen the inbound socket before the (possibly
         * long) catch-up so the node is live to inbound peers immediately.
         * The mux loop will poll it once the catch-up returns. */
        /* Core -listen=0: outbound-only. Skip binding entirely rather than
         * binding and refusing every connection, which is what the flag
         * actually means. */
        int l = g_cfg.listen ? lsock(port) : -1;
        wb_listen_open();
        if(!g_cfg.listen) fprintf(stderr,"[boot] listen=0 -- not accepting inbound connections\n");
        /* Only a listener we ASKED for and failed to get is fatal. Under
         * listen=0 the -1 is the intended result, and this check used to
         * abort on it ("lsock: Invalid argument") -- so listen=0 killed the
         * node instead of running it outbound-only, and by implication so did
         * connect=, which sets listen=0. serve_mux polls `l` and nothing
         * else, and poll() ignores a negative fd (POSIX: revents is set to 0),
         * so the accept branch simply never fires. */
        if(g_cfg.listen && l<0){ fprintf(stderr,"[boot] lsock failed: %s\n", strerror(errno)); return 1; }
        /* Core -prune. The primitive (store_prune) has existed and been
         * tested since the store was written but nothing ever called it, so
         * pruning was configurable in theory only.
         *
         * The decision of WHETHER and HOW FAR to prune lives in
         * archive_prune_decide (daemon/archive_verify.c) so it can be tested
         * against synthetic archives; this code only acts on the verdict.
         * Every refusal still persists the GATE, which touches no block data,
         * so a later run can complete the sync and prune then. A node that
         * keeps too many blocks is merely over budget; one that deletes blocks
         * it still needed is unrecoverable. */
        if(g_cfg.prune_mib > 1){
            dl_maybe_prune(store_buf, -1, 0);
        } else if(g_cfg.prune_mib == 1){
            fprintf(stderr,"[prune] prune=1 (manual-only) -- no automatic pruning\n");
        }

        /* DUPLICATE-HASH REPAIR BEFORE THE CATCH-UP, and unconditional (runs
         * every boot, not behind -checklevel): a duplicate-hash height is
         * never a false positive (see archive_repair_duplicates' own header
         * comment) and left alone it silently feeds a wrong block into
         * script/UTXO validation forever, since nothing else in the boot
         * path re-checks a height that's already "present". Zeroing it marks
         * it as an ordinary hole, and the catch-up call right below -- which
         * already, unconditionally, re-fills any hole plus whatever's
         * missing up to the real tip -- does the actual re-fetch with zero
         * new fetch logic. This is the "on boot, before serving other
         * clients" health check + fix (2026-08-19): previously this
         * corruption could only be found by hand (a one-off scan) and only
         * repaired via archive_verify_and_repair's truncate-based path,
         * which refuses outright on a non-monotonic archive -- exactly the
         * state this archive was already in. */
        {
            long rep = archive_repair_duplicates();
            if(rep > 0){ store_reload(store_buf); g_boot_repaired_holes += rep; }   /* our copy predates the zeroed records */
            else if(rep < 0)
                fprintf(stderr,"[boot] duplicate-hash repair scan failed -- continuing without it\n");
        }

        /* PRUNE BEFORE THE CATCH-UP, not after.
         *
         * This block originally sat after the catch-up completed, which made
         * it unreachable in practice: every boot re-syncs the header chain and
         * then fills the archive, so a disk budget was only applied once that
         * finished -- exactly backwards, since the point of a budget is to
         * bound the space the download is about to consume. It also never
         * printed anything in a bounded test run, which is how the placement
         * was noticed at all. */
        fprintf(stderr,"[boot] checking for archive gaps / missing blocks...\n");
        phase_timer_t catchup_pt; phase_start(&catchup_pt);
        /* BUILT-IN MULTI-PEER CATCH-UP (SYNCHRONOUS, self-healing): detect
         * any archive holes plus whatever's missing up to the real chain
         * tip, and fill the whole span with a pool of chunk-claiming
         * workers before this node ever opens for service -- replaces the
         * old single-peer, 60s-capped outbound_catchup() with the same
         * multi-peer engine already proven in the standalone unified_ibd.c
         * tool. On a large gap this can take a long time; the node will not
         * respond to any peer until it returns (deliberate: simplest
         * correct behavior, no writer-coordination needed with the
         * steady-state download worker below since they never run at the
         * same time). Self-throttling: a caught-up node returns almost
         * instantly (pure disk reads, no network) so it's safe to run on
         * every boot. */
        g_catchup_workers = catchup_workers;   /* the running worker re-uses it */
        /* Step 1 of UTXO_INLINE_BUILD_PERF_SCOPE: dl_catchup connects the UTXO
         * set while it downloads -- but only in the download WORKER, the one
         * process that owns the set (utxo_live_init runs there, below). This
         * boot-time call runs in the parent before that engine exists, so its
         * blocks are connected afterwards, by the worker's drain. Say so: an
         * operator who wants the interleaved path on a fresh node sets
         * bmc.bootcatchup=0 and lets the worker's far-behind trigger run it. */
        if(g_cfg.boot_catchup)
            fprintf(stderr,"[boot] boot catch-up runs BEFORE the UTXO engine starts: its blocks are connected by the worker afterwards "
                           "(bmc.bootcatchup=0 leaves the download to the worker, which connects while it downloads)\n");
        int run_catchup = g_cfg.boot_catchup || g_boot_repaired_holes > 0;
        if(!g_cfg.boot_catchup && run_catchup)
            fprintf(stderr,"[boot] bmc.bootcatchup=0, but this boot's archive repair blanked %ld height(s) -- running the boot catch-up to re-fetch them\n",
                    g_boot_repaired_holes);
        long caught = run_catchup ? dl_catchup(dir, catchup_workers) : 0;
        if(!run_catchup) fprintf(stderr,"[boot] bmc.bootcatchup=0 -- skipping the boot catch-up; the worker's far-behind trigger will run it if needed\n");
        fprintf(stderr,"[boot] catch-up check done: %ld block(s) written (%.2fs)\n",
                caught, phase_elapsed(&catchup_pt));
        if(g_shutdown_requested){
            /* 2026-09-01 12:29: a stop during the boot catch-up returned here
             * and the boot went ON -- hash index, worker, UTXO engine sized
             * against an index the catch-up had just polluted -- and the
             * worker's start under the pending SIGTERM left utxo.idx empty
             * (a full UTXO rebuild followed). A stop is a stop. */
            fprintf(stderr,"[boot] shutdown requested during the catch-up -- exiting before the worker starts\n");
            parent_stop_and_wait(60);
            _exit(0);
        }
        if(caught>0){
            store_reload(store_buf);        /* our copy predates dl_catchup's writes */
            fprintf(stderr,"[catchup] store now tips at height %d\n", *(int*)(store_buf+24));
        }
        fprintf(stderr,"[boot] building hash index...\n");
        phase_timer_t hidx_pt; phase_start(&hidx_pt);
        build_hash_index();                 /* hash->height for O(1) getdata serving */
        fprintf(stderr,"[boot] hash index build done (%.2fs)\n", phase_elapsed(&hidx_pt));

        int lfd = (mkdir("logs", 0755), node_log_open(g_logpath));   /* all-asm leveled logger */
        /* strlen, not a hand count: this passed 42 for 41 characters and wrote the
         * terminating NUL into debug.log, which makes grep treat the whole log as
         * binary (2026-09-19). scripts/log_literal_len_check.py guards the rest. */
        node_log_str(lfd, 0, "node start (serve mode / download worker)", (int)strlen("node start (serve mode / download worker)"));
        /* Serve-as-full-node (option 2): SERVICE our client calls instantly
         * (fork-based inbound serving in the parent) AND continuously download
         * the chain to tip (a dedicated forked DOWNLOAD-WORKER child; see
         * serve_download_worker). The parent runs serve_mux as a PURE inbound
         * server (nwant=0 -> no outbound appends), so:
         *   - serving our clients is NEVER blocked by (or chopped by) a long
         *     sync -- there is no sync in the parent;
         *   - the worker grinds continuously from the on-disk tip to mainnet.
         * NOTE: the worker is NOT the sole block writer -- an inbound serve
         * child can also append a block pushed to it (bitcoin_serve.asm
         * .do_block, reachable via an unsolicited inv or our own
         * .do_inv-triggered getdata, regardless of nwant=0 here). Both the
         * worker's node_sync and .do_block now go through
         * idxscan_append_locked (flock-guarded, atomic-height-under-lock),
         * so concurrent writers from either path can't collide on or
         * clobber each other's height slot; see idxscan_append_locked's
         * header comment in bitcoin_idxscan.asm for the full rationale.
         * Each forked serve child re-syncs its index length from index.dat so
         * blocks the worker appends become serve-able (fresh disk reads). */
        /* Shared live-node status: MAP_SHARED so the download worker (peer
         * counts, tip) and the parent (inbound count) can both publish and the
         * parent's RPC thread can read across the fork. Allocated BEFORE the
         * fork so the child inherits the same mapping. */
        g_node_status = mmap(NULL, sizeof(node_status_t), PROT_READ|PROT_WRITE,
                             MAP_SHARED|MAP_ANONYMOUS, -1, 0);
        if (g_node_status == MAP_FAILED){ g_node_status = NULL; }
        else { g_node_status->n_out = 0; g_node_status->n_inbound = 0;
               /* the boot catch-up's wire bytes, counted before this table
                * existed (dl_wire_note): getnettotals covers them too */
               if (g_dl_wire_boot){ g_node_status->dl_wire_sent = g_dl_wire_boot[0]; g_node_status->dl_wire_recv = g_dl_wire_boot[1]; }
               /* 3.1: seed the connected tip from the persisted applied height
                * so the RPCs and the serve children cap by it from the first
                * request, before the worker has loaded the set and started
                * publishing (utxo_applied_height.dat absent -> -1: nothing
                * connected yet, which is the truth on a fresh datadir). The
                * worker overwrites it with NODE_TIP_UNTRACKED if live
                * tracking fails to come up. */
               { long ph = utxo_live_persisted_height(), stt = *(int*)(store_buf+24);
                 g_node_status->connected_tip = ph;
                 g_node_status->tip_height = ph < stt ? ph : stt; }
               { extern void serve_set_connected_tip_ptr(const volatile long long*);
                 serve_set_connected_tip_ptr(&g_node_status->connected_tip); }
               { extern void rpc_chain_set_ibd_left_ptr(const volatile int*);
                 rpc_chain_set_ibd_left_ptr(&g_node_status->ibd_left); }   /* Core's latched IBD state */
               g_node_status->start_time = (long long)time(NULL);
               /* MUST be set explicitly: the status block is zeroed shared
                * memory, and net_active == 0 means "networking disabled" --
                * leaving it at the zero default would gate every dial and
                * silently produce a node that never connects. */
               /* -networkactive=0 starts the node with networking OFF, the
                * same state setnetworkactive false produces at runtime. */
               g_node_status->net_active = g_cfg.networkactive ? 1 : 0;
               g_node_status->permit_bare_multisig = g_cfg.permitbaremultisig ? 1 : 0;
               if(!g_cfg.networkactive)
                   fprintf(stderr,"[config] net  : networkactive=0 -- starting with networking DISABLED\n"); }

        /* Hand the ZMQ notification ring the shared block BEFORE the fork, so
         * the download worker AND every inbound serve child inherit the same
         * pointer -- a child that staged into its own private copy would
         * publish nothing and report no error. */
        zmqn_set_status(g_node_status);
        txann_set_status(g_node_status);          /* CC-1: the announce ring lives in the same block */
        /* the coinstats fold ring + watermark (2026-09-06): the worker
         * pushes, its forked fold worker drains, THIS parent's
         * gettxoutsetinfo gates on the watermark. Weak: the dial/sync
         * harnesses that link this file omit daemon/coinstats_index.c. */
        { extern void csi_set_status(void*) __attribute__((weak));
          if (csi_set_status) csi_set_status(g_node_status); }

        /* gettxout IPC channel, created BEFORE the fork so both sides inherit
         * it: the RPC in this parent asks the worker, which owns the live
         * UTXO set. If the socketpair cannot be made we simply do not install
         * the query hook and gettxout keeps refusing -- degraded, never
         * wrong. */
        { int sv[2];
          if(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0){
              g_txoq_parent = sv[0]; g_txoq_worker = sv[1];
              /* 2026-09-24: Darwin gives an AF_UNIX stream 8 KB each way
               * (net.local.stream.sendspace/recvspace), Linux ~208 KB. The
               * worker answers up to 64 queued queries per pass, and
               * replies to queries the RPC side already timed out on sit
               * unread; 8 KB is about 64 replies. Linux's headroom, set
               * explicitly -- and the worker takes a request only when its
               * whole reply fits (SO_SNDLOWAT, see txoq_service), so a
               * parent that stops reading can never hold it in send(). */
              txoq_channel_tune(sv);
          }
          else fprintf(stderr,"[serve] gettxout IPC unavailable (socketpair: %s) -- gettxout will refuse\n", strerror(errno)); }

        /* systemd's watchdog (WatchdogSec= on the unit): read and cleared
         * here, in the main PID, before any child inherits it */
        { long long wdms = sdw_init();
          if(wdms > 0){
              if(g_node_status) g_node_status->wd_worker_ms = mono_now_ms();
              fprintf(stderr,"[watchdog] systemd watchdog %llds: this process pings while the download worker's progress stamp moves\n", wdms/1000);
          } }
        pid_t dl = fork();
        if(dl==0){
            { extern void mp_fork_child_reset(void) __attribute__((weak));
              if (mp_fork_child_reset) mp_fork_child_reset(); }
            if(g_txoq_parent >= 0){ close(g_txoq_parent); g_txoq_parent = -1; }
            /* 2026-09-26: the relay poll's getdata wait wakes on a gettxout
             * query, so the rotation answers it at the next leg boundary */
            { extern int txrelay_wake_fd, txrelay_wake_pid; txrelay_wake_fd = g_txoq_worker; txrelay_wake_pid = (int)getpid(); }
            /* TXOQ-1 (2026-09-05 benchmark): register the between-block
             * service hook before the worker's first utxo_live_catchup, so a
             * long catch-up pass answers gettxout queries at its block
             * boundaries instead of refusing them all until it returns. */
            { extern void utxo_live_set_apply_hook(void (*)(void));
              utxo_live_set_apply_hook(dl_apply_hook); }   /* 3.1: publishes the connected tip, then txoq_service */
            serve_download_worker(dir, (const char**)g_seed_hosts, g_n_seed_hosts, g_chainp->default_port);
            _exit(0);
        }
        if(g_txoq_worker >= 0){ close(g_txoq_worker); g_txoq_worker = -1; }
        g_dl_worker_pid = dl;   /* so serve_mux's shutdown handling can forward SIGTERM to it */
        fprintf(stderr,"[serve] download worker pid %d\n", (int)dl);
        fprintf(stderr,"[boot] boot phase complete (%.2fs total)\n", phase_elapsed(&boot_pt));
        /* Embedded JSON-RPC server (parent), non-blocking own accept thread. */
        if(g_txoq_parent >= 0){
            extern void rpc_commands_set_txo_query(long (*)(const unsigned char[32], unsigned int,
                                                            unsigned long long*, unsigned long*,
                                                            unsigned long*, unsigned char*,
                                                            unsigned long, unsigned long*));
            rpc_commands_set_txo_query(txoq_query);
            { extern void rpc_commands_set_block_mark(long (*)(const unsigned char[32], int, long*, char*, unsigned long)); rpc_commands_set_block_mark(txoq_block_mark); }   /* CC-10 */
            fprintf(stderr,"[rpc] gettxout answers via the download worker (IPC)\n");
        }
        { char rpccfg[512]; serve_start_rpc(dir, node_config_path(absp, rpccfg, sizeof rpccfg)); }
        /* PURE-INBOUND serving: nwant=0 -> serve_mux adds no outbound legs, so
         * it only accepts+forks serve children (never blocks on sync). */
        return serve_mux(port, (const char**)g_seed_hosts, 0, g_n_seed_hosts, g_chainp->default_port, l, g_cfg.listen ? lsock_v6(port) : -1, tor_onion_listener(port), i2p_inbound_start());
    }

    if(strcmp(mode,"serve-test")==0 && argc>=6){
        /* LOOPBACK variant of the outbound multiplexer used by test_outbound_mux:
         * the outbound legs connect to a LOCAL peer (host@out_port) instead of
         * real seeds, so the whole accept+outbound-pull loop is exercised in
         * isolation (no network dependency). Same ONE poll() loop, same
         * node_sync-from-tip + node_announce_tip outbound legs, same forked
         * inbound serving. */
        int port = atoi(argv[3]);
        const char* peer[] = { argv[4] };
        int out_port = atoi(argv[5]);
        int nwant = (argc>=7)? atoi(argv[6]) : 1;
        if(nwant<1) nwant=1;
        if(nwant>1) nwant=1;   /* one loopback peer */
        store_reload(store_buf);
        int apfd=open("append.lock", O_RDWR|O_CREAT|O_CLOEXEC, 0644);
        if(apfd>=0) *(int*)((char*)store_buf+40)=apfd;
        build_hash_index();
        int lfd = (mkdir("logs", 0755), node_log_open(g_logpath));
        node_log_str(lfd, 0, "serve-test outbound mux", (int)strlen("serve-test outbound mux"));
        int l = lsock(port);
        wb_listen_open();
        if(l<0){ fprintf(stderr,"lsock failed: %s\n", strerror(errno)); return 1; }
        return serve_mux(port, peer, nwant, 1, out_port, l, g_cfg.listen ? lsock_v6(port) : -1, tor_onion_listener(port), i2p_inbound_start());
    }
    return 2;
}
