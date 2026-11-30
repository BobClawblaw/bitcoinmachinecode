/* daemon/main_tip_sync.h - extracted from daemon/main.c (v0.4.0):
 * graceful shutdown hooks, dial failure diagnostics, chain mismatch guard,
 * STAGE B block locator, and tip sync helpers. */
/* ---- graceful shutdown --------------------------------------------------
 * Previously SIGTERM/SIGINT had no handler at all (only SIGPIPE/SIGCHLD,
 * both ignored) -- every stop was a bare kill with zero shutdown log line,
 * ever, regardless of how the process actually died. The handler itself
 * only sets a flag (async-signal-safe, matches this file's own existing
 * mux_budget_alarm/SIGALRM pattern) -- the actual logging/cleanup happens
 * in each main loop's own next iteration, never inside the handler. */
static volatile sig_atomic_t g_shutdown_requested = 0;
/* Live inbound serve children. SIGCHLD was SIG_IGN (kernel auto-reap), which
 * is tidy but gives no way to know when a child exits -- so we reap manually
 * and keep the count. If this ever drifts it drifts LOW (the download worker
 * exiting also fires SIGCHLD), which fails open by allowing an extra
 * connection rather than locking inbound out entirely. */
/* Serve children we are metering for -maxuploadtarget. The parent samples
 * each child's /proc/<pid>/io rather than counting inside the asm serve loop
 * -- same technique dl_catchup uses on download workers, and it measures what
 * the kernel actually sent. */
#define UPL_MAX_TRACK 256
static int       upl_pid[UPL_MAX_TRACK];
static long long upl_last[UPL_MAX_TRACK];
static int       upl_n = 0;

static void upl_track(int pid){
    if(upl_n >= UPL_MAX_TRACK) return;
    upl_pid[upl_n]=pid; upl_last[upl_n]=0; upl_n++;
}
/* Sample every tracked child, add the delta, and drop the dead ones. */
static void upl_sample(void){
    long added=0;
    for(int i=0;i<upl_n;i++){
        long long w = upload_proc_wchar(upl_pid[i]);
        if(w < 0){ upl_pid[i]=upl_pid[upl_n-1]; upl_last[i]=upl_last[upl_n-1]; upl_n--; i--; continue; }
        if(w > upl_last[i]){ added += (long)(w - upl_last[i]); upl_last[i]=w; }
    }
    if(added>0) upload_note_and_check(added);
}

/* ==== gettxout IPC: the RPC asks the download worker =======================
 * The RPC server runs in the SERVE PARENT, which holds no handle on the live
 * UTXO set -- the download worker owns it in another process. gettxout used
 * to answer null there, which does not mean "I cannot say", it means "that
 * output is spent": the node was asserting that about every coin in
 * existence.
 *
 * Building a read-only view in the parent was measured and rejected:
 * utxo_lsm_reload_ro costs 60-83 s on the real 165M-entry set and every new
 * block invalidates it (FEATURE_GAPS.md). So the parent ASKS the worker,
 * which already has the set open and answers utxo_lsm_get in microseconds.
 *
 * WHY A POLLED SERVICE POINT AND NOT A THREAD IN THE WORKER: utxo_lsm_get is
 * thread-safe on its own (lsm_get_scratch is TLS), but this module's
 * architecture guarantees get() and flush() never overlap "by construction" --
 * a query thread racing the worker's own writes would break exactly that
 * guarantee. So the worker answers only at a quiescent point in its loop,
 * after the catch-up call, where no put/del/flush is in flight.
 *
 * Failure is always a REFUSAL, never a guess: no worker, a timeout, a short
 * read, a dead socket -- every one of them returns -1 and gettxout says it
 * cannot answer. The one thing this must never do is fall back to null. */
#define TXOQ_MAGIC   0x51584f54u          /* "TOXQ" */
#define TXOQ_SPK_CAP 16384u
#define TXOQ_TIMEOUT_MS 2000              /* a tip-height block apply is ~0.1s */
typedef struct { unsigned int magic, vout; unsigned char txid[32]; } txoq_req;
#define TXOQ_MAGIC_MARK 0x4b52414du   /* CC-10: same framing, a different magic: vout = op, txid = block hash */
static void dlc_headers_rollback(unsigned char* hst, long have);   /* defined with the boot header fetch below */
/* The response ECHOES the outpoint it answers. Without that, a query that
 * timed out would leave its response sitting in the socket and the NEXT query
 * would read it -- a perfectly well-formed reply about the WRONG coin. Magic
 * alone cannot catch that. With the echo, a stale reply is recognised, drained
 * and skipped. */
typedef struct { unsigned int magic; int found; unsigned long long value;
                 unsigned long height; unsigned int is_coinbase, spklen;
                 unsigned char txid[32]; unsigned int vout; } txoq_resp;
static int g_txoq_parent = -1;            /* parent end (RPC side) */
static int g_txoq_worker = -1;            /* worker end */
static pthread_mutex_t g_txoq_lock = PTHREAD_MUTEX_INITIALIZER;

/* read exactly n bytes unless the deadline passes; 1 ok, 0 timeout/short */
static int txoq_read_all(int fd, void* buf, size_t n, int timeout_ms){
    unsigned char* p = (unsigned char*)buf; size_t got = 0;
    while(got < n){
        struct pollfd pf = { fd, POLLIN, 0 };
        int pr = poll(&pf, 1, timeout_ms);
        if(pr <= 0) return 0;                          /* timeout or error */
        ssize_t r = read(fd, p + got, n - got);
        if(r <= 0){ if(r < 0 && errno == EINTR) continue; return 0; }
        got += (size_t)r;
    }
    return 1;
}

/* The RPC-side query. Returns 1 found / 0 absent / -1 cannot answer.
 * Serialised: there is one channel and the RPC server is threaded. */
/* CC-10: RPC side of invalidateblock (op 1) / reconsiderblock (op 2). */
static long txoq_block_mark(const unsigned char hash_wire[32], int op, long* height, char* err, unsigned long errcap){
    if(g_txoq_parent < 0){ snprintf(err, errcap, "no download worker channel"); return -1; }
    pthread_mutex_lock(&g_txoq_lock);
    txoq_req q; q.magic = TXOQ_MAGIC_MARK; q.vout = (unsigned int)op; memcpy(q.txid, hash_wire, 32);
    long r = -1;
    if(send(g_txoq_parent, &q, sizeof q, MSG_NOSIGNAL) == (ssize_t)sizeof q){
        txoq_resp rp;
        for(int guard = 0; guard < 8; guard++){
            if(!txoq_read_all(g_txoq_parent, &rp, sizeof rp, 30000)){ snprintf(err, errcap, "worker did not answer in 30 s"); break; }
            if(rp.magic == TXOQ_MAGIC_MARK && !memcmp(rp.txid, hash_wire, 32)){ r = rp.found; *height = (long)rp.height; if(r < 0) snprintf(err, errcap, "the worker could not disconnect the block; see its log"); break; }
            if(rp.spklen){ unsigned char skip[4096]; unsigned long left = rp.spklen; while(left){ unsigned long n = left > sizeof skip ? sizeof skip : left; if(!txoq_read_all(g_txoq_parent, skip, n, 1000)) break; left -= n; } }   /* a stale gettxout reply: drain */
        }
    } else snprintf(err, errcap, "worker channel write failed");
    pthread_mutex_unlock(&g_txoq_lock);
    return r;
}
static long txoq_query(const unsigned char txid_wire[32], unsigned int vout,
                       unsigned long long* value, unsigned long* height,
                       unsigned long* is_coinbase,
                       unsigned char* spk, unsigned long spk_cap, unsigned long* spk_len){
    if(g_txoq_parent < 0) return -1;
    long rc = -1;
    pthread_mutex_lock(&g_txoq_lock);
    txoq_req q; q.magic = TXOQ_MAGIC; q.vout = vout; memcpy(q.txid, txid_wire, 32);
    if(send(g_txoq_parent, &q, sizeof q, MSG_NOSIGNAL) != (ssize_t)sizeof q) goto out;
    txoq_resp rp;
    unsigned char body[TXOQ_SPK_CAP];
    /* Skip any replies left over from an earlier timed-out query. Bounded so a
     * pathologically backed-up channel cannot spin here. */
    for(int skip = 0; ; skip++){
        if(skip > 8) goto out;                         /* still desynced: refuse */
        if(!txoq_read_all(g_txoq_parent, &rp, sizeof rp, TXOQ_TIMEOUT_MS)) goto out;
        if(rp.magic != TXOQ_MAGIC) goto out;           /* framing lost: refuse, never guess */
        if(rp.spklen > TXOQ_SPK_CAP) goto out;
        if(rp.spklen && !txoq_read_all(g_txoq_parent, body, rp.spklen, TXOQ_TIMEOUT_MS)) goto out;
        if(rp.vout == vout && memcmp(rp.txid, txid_wire, 32) == 0) break;   /* ours */
        /* else: a stale reply about a different outpoint -- drained, try again */
    }
    if(rp.spklen > spk_cap) goto out;                  /* cannot deliver: refuse */
    if(rp.found != 1){ rc = 0; goto out; }             /* genuinely not unspent */
    if(rp.spklen) memcpy(spk, body, rp.spklen);
    *value = rp.value; *height = rp.height;
    *is_coinbase = rp.is_coinbase; *spk_len = rp.spklen;
    rc = 1;
out:
    pthread_mutex_unlock(&g_txoq_lock);
    return rc;
}

/* Worker side: answer every pending query, then return. Called ONLY from the
 * quiescent point in the worker loop. Never blocks -- a parent that went away
 * or a partial request just ends the round, and (2026-09-24) so does a
 * channel without room for a whole reply.
 *
 * The replies go out with a blocking send(). Replies to queries the RPC side
 * timed out on are never read, and on the Mac Studio the channel was Darwin's
 * 8 KB: a burst of gettxout queries could fill it and leave the worker in
 * send() until the parent read again -- or, at a stop, until the parent
 * EXITED, since a shutdown() of the parent's end does not wake a Darwin
 * sender (tests/test_txoq_shutdown). A request is now read only when POLLOUT
 * says the largest possible reply fits (SO_SNDLOWAT below; Linux reports
 * POLLOUT at <= 1/4 of a 256 KB buffer used, 192 KB free). A parent that
 * stops reading gets no answers -- its query times out and gettxout
 * refuses -- and the worker keeps connecting blocks. */
#define TXOQ_REPLY_MAX ((int)sizeof(txoq_resp) + (int)TXOQ_SPK_CAP)
static void txoq_channel_tune(int sv[2]){              /* sv[0] the parent's end, sv[1] the worker's */
    int bsz = 256 * 1024;
    for(int e = 0; e < 2; e++){ setsockopt(sv[e], SOL_SOCKET, SO_SNDBUF, &bsz, sizeof bsz); setsockopt(sv[e], SOL_SOCKET, SO_RCVBUF, &bsz, sizeof bsz); }
    int lw = TXOQ_REPLY_MAX;
    (void)setsockopt(sv[1], SOL_SOCKET, SO_SNDLOWAT, &lw, sizeof lw);   /* Linux: fixed at 1, ENOPROTOOPT -- its POLLOUT rule suffices */
}
extern long utxo_live_lsm_get(const unsigned char txid_wire[32], unsigned int vout,
                              unsigned long long* value, unsigned long* height,
                              unsigned long* is_coinbase,
                              const unsigned char** script, unsigned long* slen);
/* CC-10: the worker side of invalidateblock / reconsiderblock. The block is
 * located by scanning headers.dat from the top (an operator command; a tenth
 * of a second at 965k headers); if it is at or below the store's tip the
 * chain is DISCONNECTED down to its parent through the reorg module's own
 * unapply path, then headers.dat is rolled back so the header fetch does
 * not re-offer the branch; the hash goes into invalid.dat, which the fetch
 * and the reorg analyzer consult from then on. reconsiderblock removes the
 * mark; the next header fetch takes the branch again. */
static long txoq_mark_block(void* store_buf, const unsigned char hash[32], int op, long* out_h){
    *out_h = -1;
    if(op == 2){ int r = invset_remove(hash); invset_save("invalid.dat"); fprintf(stderr, "[chain] reconsiderblock: %s\n", r ? "mark removed" : "not marked"); return 1; }
    /* hst_init only OPENS the file and sets the count to 0; hst_reload is
     * what reads the count from its size. Without it n was always 0, the
     * scan never ran, and every invalidateblock answered -5 "Block not
     * found" -- found by the ZMQ sequence regtest differential
     * (2026-09-19), the first thing to call it over RPC on a live node. The
     * fd hst_init opens is closed again: this ran once per call and kept
     * every one. */
    static unsigned char hb[4096];
    if(hst_init(hb) != 1) return -1;
    hst_reload(hb);
    long n = hst_count(hb), h = -1; unsigned char rec[112];
    for(long k = n - 1; k >= 0; k--){ if(hst_get_at(hb, (unsigned long long)k, rec) != 1) break; if(!memcmp(rec + 80, hash, 32)){ h = k; break; } }
    close((int)*(long*)hb);
    if(h < 0) return 0;
    /* 3.3: the mark + disconnect + headers rollback is chain_invalidate_block
     * (daemon/reorg.c) -- the same path the node takes on its own when a
     * block fails to connect, so invalidateblock is that path invoked by the
     * operator rather than a second implementation of it. */
    extern long chain_invalidate_block(void*, long, const unsigned char[32]);
    long r = chain_invalidate_block(store_buf, h, hash);
    if(r != 1) return -1;
    fprintf(stderr, "[chain] invalidateblock: marked height %ld; headers rolled back to %ld; the chain stays below it until a heavier chain avoids it\n", h, h);
    *out_h = h; return 1;
}
static void* g_txoq_store = NULL;                 /* CC-10: set by the worker before its rotation */
static void txoq_service(void);
static void txoq_service_mode(int allow_marks);
/* the worker's progress stamp for the systemd watchdog (daemon/sd_watchdog.c):
 * the serve parent pings systemd only while this moves */
static void wd_beat(void){
    if(!g_node_status) return;
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    g_node_status->wd_worker_ms = t.tv_sec*1000LL + t.tv_nsec/1000000;
}
/* The catch-up loop's between-block hook: stamp the worker's progress (the
 * watchdog), publish the connected tip (3.1) so the parent's RPCs and the
 * serve children follow a long catch-up call block by block, then answer
 * pending gettxout queries (a no-op without the IPC). */
static void dl_apply_hook(void){ wd_beat(); dl_publish_connected_tip(); txoq_service(); }
static void txoq_service(void){ txoq_service_mode(1); }
/* 2026-09-26: the worker's idle rest (all legs quiet: 200 ms before the next
 * rotation) was a blind usleep, and on a quiet node it was where gettxout
 * waited -- signet measured 88-97 ms median, ~208 ms max, AFTER the leg-level
 * service points went in, because the worker is mostly resting there. Rest on
 * the query channel instead: a query ends the wait and is answered at once
 * (queries only, as between legs) and the rest ends -- a MARK too, left
 * unconsumed for the full service point, so a readable channel can never
 * make this spin. Without a channel it is the plain sleep it was. */
static void txoq_idle_rest(int ms){
    if(g_txoq_worker < 0){ usleep((useconds_t)ms * 1000); return; }
    struct pollfd pf = { g_txoq_worker, POLLIN, 0 };
    if(poll(&pf, 1, ms) > 0 && (pf.revents & POLLIN))
        txoq_service_mode(0);          /* answer the queries; a MARK is left for the full point */
}                                      /* either way the rest ends: the next rotation starts now */
/* 2026-09-26: the rotation's legs call this with allow_marks = 0. gettxout
 * waited for the worker's next pass over its one service point -- a whole
 * leg rotation, each relay leg polling up to 250 ms for its getdata replies:
 * 23-1166 ms (median 268) on the Mac mainnet node with 9 peers, for a lookup
 * that takes microseconds. The worker applies nothing inside the rotation
 * (the apply runs after it), so a point query is as safe between two legs as
 * after the catch-up. A block MARK (invalidateblock / reconsiderblock, CC-10)
 * changes chain state, so it is left in the socket for the full service
 * point: the request is peeked first and not consumed. */
static void txoq_service_mode(int allow_marks){
    if(g_txoq_worker < 0) return;
    for(int guard = 0; guard < 64; guard++){
        struct pollfd pf = { g_txoq_worker, POLLIN | POLLOUT, 0 };
        if(poll(&pf, 1, 0) <= 0) return;
        if(!(pf.revents & POLLIN)) return;             /* nothing pending */
        if(!(pf.revents & POLLOUT)) return;            /* no room for a whole reply: the parent is not reading */
        if(!allow_marks){
            unsigned int magic = 0;
            if(recv(g_txoq_worker, &magic, sizeof magic, MSG_PEEK | MSG_DONTWAIT) != (ssize_t)sizeof magic) return;
            if(magic == TXOQ_MAGIC_MARK) return;       /* the full service point takes it */
        }
        txoq_req q;
        if(!txoq_read_all(g_txoq_worker, &q, sizeof q, 50)) return;
        if(q.magic == TXOQ_MAGIC_MARK){                /* CC-10: invalidateblock / reconsiderblock */
            txoq_resp mr; memset(&mr, 0, sizeof mr); mr.magic = TXOQ_MAGIC_MARK; memcpy(mr.txid, q.txid, 32); mr.vout = q.vout;
            long hh = -1; long r = txoq_mark_block(g_txoq_store, q.txid, (int)q.vout, &hh);
            mr.found = (int)r; mr.height = hh < 0 ? 0 : (unsigned long)hh;
            if(send(g_txoq_worker, &mr, sizeof mr, MSG_NOSIGNAL) != (ssize_t)sizeof mr) return;
            continue;
        }
        if(q.magic != TXOQ_MAGIC) return;              /* desynced: stop, do not guess */
        txoq_resp rp; memset(&rp, 0, sizeof rp);
        rp.magic = TXOQ_MAGIC; rp.found = 0;
        memcpy(rp.txid, q.txid, 32); rp.vout = q.vout;   /* echo: see txoq_resp */
        const unsigned char* script = NULL; unsigned long slen = 0;
        unsigned long long value = 0; unsigned long h = 0, cb = 0;
        if(utxo_live_lsm_get(q.txid, q.vout, &value, &h, &cb, &script, &slen) == 1
           && slen <= TXOQ_SPK_CAP){
            rp.found = 1; rp.value = value; rp.height = h;
            rp.is_coinbase = (unsigned int)cb; rp.spklen = (unsigned int)slen;
        }
        if(send(g_txoq_worker, &rp, sizeof rp, MSG_NOSIGNAL) != (ssize_t)sizeof rp) return;
        if(rp.spklen && send(g_txoq_worker, script, rp.spklen, MSG_NOSIGNAL) != (ssize_t)rp.spklen) return;
    }
}

#include "inbound_children.h"   /* HST-1/HST-2: the inbound child count */
static pid_t g_dl_worker_pid = -1;       /* set by main() right after fork(); parent forwards SIGTERM here */
static volatile sig_atomic_t g_dl_worker_exited = 0, g_dl_worker_status = 0;
static void reap_children(int sig){
    (void)sig; int st; pid_t p;
    int saved_errno = errno;             /* a handler must not clobber the interrupted code's errno */
    while((p = waitpid(-1,&st,WNOHANG)) > 0){
        /* The download worker is a child too. Before 2026-08-22 its death was
         * silently reaped here and the serve parent lived on with no worker
         * (block 481827: worker segfaulted, unit stayed "active" for 13 min).
         * Remember it; serve_mux exits non-zero so systemd restarts the unit. */
        if (g_dl_worker_pid > 0 && p == g_dl_worker_pid){ g_dl_worker_exited = 1; g_dl_worker_status = st; }
        else inb_reaped(p);              /* counts only if it was an inbound child */
    }
    errno = saved_errno;
}
/* Reap one child without ever blocking on it; 1 = gone, 0 = still alive
 * after timeout_ms. The download worker runs with SIGCHLD = SIG_IGN, and
 * there a blocking waitpid(pid, .., 0) on a child that is still ALIVE does
 * not return when that child exits: the kernel auto-reaps it and the call
 * sleeps until EVERY child has exited, then fails ECHILD (verified on
 * Darwin; Linux documents the same) -- and with the committer, the index
 * helpers and the other download helpers alive, that is never. A child
 * already gone fails ECHILD at once, which is why the wait-after-result
 * paths mostly worked; every kill-then-waitpid, though, is a wait on a live
 * child, since kill is asynchronous. It hung the 2026-09-24
 * mainnet worker in dlc_stop_workers for 2.5 h after the h=274443 reject:
 * waiting on the first SIGKILLed helper, the other seven -- SIGTERMed only,
 * which is advisory for them -- never got their SIGKILL, and the worker
 * never saw the serve parent's SIGTERM, so shutdown gave up on it with the
 * datadir lock still held. WNOHANG is exact under either disposition: 0
 * alive, pid reaped, -1/ECHILD already auto-reaped. */
static int dl_reap_bounded(pid_t pid, int* st, long timeout_ms){
    for(long waited = 0;; waited += 10){
        pid_t r = waitpid(pid, st, WNOHANG);
        if(r == pid || (r < 0 && errno != EINTR)) return 1;
        if(waited >= timeout_ms) return 0;
        struct timespec ts = {0, 10000000L}; nanosleep(&ts, NULL);
    }
}
/* SIGKILL a child that did not stop in time, and reap it -- bounded, so a
 * child stuck in an uninterruptible kernel wait is logged, not waited on. */
static void dl_kill_reap(pid_t pid, int* st, const char* what){
    kill(pid, SIGKILL);
    if(!dl_reap_bounded(pid, st, 5000))
        fprintf(stderr, "[reap] %s pid %d survived SIGKILL for 5 s -- not waiting on it\n", what, (int)pid);
}
/* Set only while the worker is inside utxo_live_init()'s UTXO reload. That
 * reload is a tight assembly loop (utxo_lsm_reload -> the WAL-tail replay)
 * which never consults a shutdown flag, and on a large tail it runs for
 * minutes -- long enough that systemd sits in final-sigterm until
 * TimeoutStopSec (15 min here) and then SIGKILLs. Observed 2026-08-23.
 *
 * Exiting straight from the handler is safe in this window specifically:
 * the reload replays the WAL into MEMORY and commits nothing. The only file
 * it opens for write is utxo.idx, which is a rebuildable index. Every
 * durable object -- the WAL itself, the manifest, the runs,
 * utxo_applied_height.dat -- is untouched until the first block is applied,
 * which cannot happen until the reload returns. So an immediate _exit here
 * leaves exactly the on-disk state the previous clean shutdown left, and is
 * strictly better than being SIGKILLed at the same point 15 minutes later. */
static volatile sig_atomic_t g_in_utxo_reload = 0;
static void handle_shutdown_signal(int sig){
    g_shutdown_requested = sig;
    if (g_in_utxo_reload) _exit(0);
}

/* ==== the datadir lock outlives the parent ================================
 * (2026-09-19) The lock is a flock on <datadir>/<chain>/.lock (DMN-1, see
 * datadir_lock_acquire). flock belongs to the OPEN FILE DESCRIPTION, and
 * every fork shares it: the download worker, the inbound serve children, and
 * everything THEY fork (the coinstats fold worker, the compaction child, the
 * pass helpers, the exec'd index builders) all hold the same lock. It is
 * released when the LAST of them closes it.
 *
 * The serve parent used to forward SIGTERM to the worker and _exit(0) on the
 * spot, so "the main pid exited" never meant "the datadir is free": the
 * worker was typically still flushing (fee estimates, the UTXO checkpoint,
 * the fold worker's last commit). Anything that restarts on the main pid --
 * `kill <pid>; relaunch`, a supervisor, KillMode=mixed/process, the bench
 * and gate harnesses -- then met "cannot obtain a lock" (tests/
 * test_stop_waits_for_worker reproduces it: lock held at the parent's exit
 * every time). Now the parent is the last to leave: it signals its own
 * children, and exits only when no other process holds its lock.
 *
 * "Holds its lock" is decided per process from /proc/<pid>/fd: an fd on the
 * .lock inode that is the SAME open file description as ours (kcmp
 * KCMP_FILE). The kcmp matters: a NEW instance that has opened .lock and is
 * waiting for it (datadir_lock_acquire) holds a different description, and
 * must not be mistaken for one of ours. Where kcmp is unavailable the inode
 * alone decides (conservative: we wait for it too, bounded). */
#include "main_lock.h"

/* Connect + handshake one outbound seed, returning a long-lived fd (or -1).
 * The handshake reads the seed's version/verack plus its post-verack chatter
 * (sendheaders/sendaddrv2/feefilter/addr), which can take longer than the
 * tight per-pass recv bound -- so give the handshake a generous 6s timeout,
 * then clamp the socket to the short per-pass timeout for node_sync. */
/* Shared wall-clock-budget signal state. Defined here (rather than just above
 * do_outbound_sync_bounded, where it used to live) because outbound_connect
 * below now arms the same budget around its dial, and needs it in scope. */
static volatile sig_atomic_t mux_sync_budget_fired = 0;
/* The socket the budgeted pass is reading. The handler SHUTS IT DOWN.
 *
 * Setting a flag was not enough, and this is a live-node bug found on
 * 2026-08-31: a far-behind signet worker sat in ONE leg's node_sync for 47
 * minutes, downloading at 500 KB/s, while UTXO catch-up, the heartbeat and
 * every other leg starved. mux_sync_budget_fired was 1 in the live process --
 * the alarm HAD fired, once, at 60s. Its only effect was EINTR on the blocked
 * read, which fd_read_full reports as -1, and node_sync_multi (since incident
 * #33) RETRIES on -1 because -1 also means a 3s SO_RCVTIMEO tick from a peer
 * with sparse chatter. alarm() is one-shot, so after that single swallowed
 * EINTR nothing ever interrupts the pass again. Two fixes that were each
 * right alone and incompatible together.
 *
 * shutdown(2) is async-signal-safe and makes the pending read return 0 --
 * EOF -- which every layer already treats as "connection genuinely done"
 * (fd_read_full short-returns, p2p_read reports .eof_or_err, node_sync_multi
 * returns). The caller then sees the flag and re-dials the leg, which it
 * already did on budget expiry; the peer loses nothing but a half-read frame
 * we were going to discard anyway. */
static volatile int mux_budget_fd = -1;
static volatile sig_atomic_t mux_sync_budget_sig = 0;   /* WHICH signal: SIGALRM (stall) or SIGUSR1 (parent early-kill) */
/* 2026-10-06: a download worker's phase (dlc_phase_t) at the moment the
 * signal arrived, copied by the handler -- the late-ack line used to print
 * the phase at the time of the CHECK, which was always "in the handshake"
 * (the last phase set before it); -1 in the serve process and before the
 * first phase. Written by DLC_PHASE. */
static volatile sig_atomic_t g_dlc_phase_now = -1;
static volatile sig_atomic_t mux_budget_phase = -1;
static void mux_budget_alarm(int sig){
    mux_sync_budget_sig = sig;
    mux_budget_phase = g_dlc_phase_now;
    mux_sync_budget_fired = 1;
    int fd = mux_budget_fd;
    if (fd >= 0) shutdown(fd, SHUT_RDWR);
}
/* 2026-09-09: the pass budget for a leg. Recycling the ONLY path to the
 * network every 60 s was a starvation loop (bmcmonitor: connections median
 * 1, sub-minute flicker); a sole leg gets four times the budget before it is
 * replaced. The alarm still ends the pass either way (a trickling peer resets
 * SO_RCVTIMEO on every partial read and the pass would never return). */
#define DL_BUDGET_ONLY_LEG_MULT 4
static unsigned leg_budget_secs(int live_legs){ return (unsigned)(live_legs <= 1 ? DL_BUDGET_SECS * DL_BUDGET_ONLY_LEG_MULT : DL_BUDGET_SECS); }

/* Wall-clock budget for ONE dial (blocking connect + handshake). SO_RCVTIMEO
 * alone is NOT sufficient here and this is a real production hang, not a
 * hypothetical: it bounds each INDIVIDUAL read(), so a peer that trickles the
 * version/verack bytes a few at a time resets the timer on every partial read
 * and node_handshake never returns -- the download worker's whole rotation
 * loop then sits in that one read() forever (no heartbeat, no other leg
 * serviced, SIGTERM not even checked). Observed twice on 2026-08-18: the
 * worker wedged in tcp_recvmsg for 60+ minutes right after a leg-fill round,
 * and had to be SIGKILLed. tcp_connect_ip's connect() has no connect-phase
 * timeout either, which this same budget also covers.
 *
 * The rest of this file already solves exactly this problem the same way --
 * see do_outbound_sync_bounded and the dlc chunk worker, whose comment spells
 * out the trickle-resets-SO_RCVTIMEO mechanism. outbound_connect was simply
 * never given the same treatment, even though every one of its callers (the
 * steady-state leg fill and mux_next_peer) runs OUTSIDE any enclosing alarm. */
#define OUTBOUND_DIAL_BUDGET_SECS 20

/* ---- why the last dial failed -------------------------------------------
 * tcp_connect_ip (bitcoin_net.asm) deliberately returns the raw -errno "for
 * diagnosis", and outbound_connect used to throw it away with `return -1`, so
 * every caller could say no more than "unreachable". On 2026-08-27 a host
 * freeze took all 8 legs down and then EVERY redial failed for 8 minutes
 * straight; the log could not distinguish a dead network (ENETUNREACH) from
 * fd exhaustion (EMFILE) from a peer refusing us (ECONNREFUSED) -- the
 * difference between "the box is sick" and "the node is leaking descriptors".
 * The information already existed, it was just discarded. Set on every
 * failure path here, read by dial_fail_reason() at the call sites. */
static char g_dial_fail[96] = "";
static const char* dial_fail_reason(void){
    return g_dial_fail[0] ? g_dial_fail : "unknown";
}
/* -rc is the raw -errno from tcp_connect_ip; render it, falling back to the
 * number when it is not a value strerror knows. */
static void dial_fail_errno(const char* what, int rc){
    int e = -rc;
    /* 2026-09-09: tcp_connect_ip's connect() is BLOCKING under a 10 s
     * SO_SNDTIMEO; when that expires the kernel reports EINPROGRESS, and
     * "Operation now in progress" was read as an attempt abandoned in flight
     * (1,575 lines in a day). It is a connect that timed out: say so. */
    if(e == EINPROGRESS || e == ETIMEDOUT){ snprintf(g_dial_fail, sizeof g_dial_fail, "%s timed out (10s)", what); return; }
    const char* m = (e > 0 && e < 200) ? strerror(e) : NULL;
    if(m) snprintf(g_dial_fail, sizeof g_dial_fail, "%s: %s", what, m);
    else  snprintf(g_dial_fail, sizeof g_dial_fail, "%s: rc=%d", what, rc);
}

/* Does this peer advertise NODE_P2P_V2?
 *
 * Core only dials v2 when it does -- net.cpp:
 * `addrConnect.nServices & GetLocalServices() & NODE_P2P_V2` -- and that is
 * not merely an optimisation. An initiator cannot fall back in place (it has
 * already sent 64 random bytes a v1 peer rejects as a bad magic), so a blind
 * attempt costs an extra TCP connection against EVERY v1-only peer. Worse,
 * plenty of peers accept exactly one connection and simply are not there for
 * the redial -- which is precisely how tests/test_outbound_mux caught this.
 *
 * The address book already carries each peer's service bits, so the question
 * is answerable before we dial. An unknown peer answers "no" and gets a
 * single v1 connection, exactly as before this feature existed. */
static int peer_advertises_v2(const char* host, int out_port){
    if(!CFG_V2TRANSPORT()) return 0;
    bmc_addr_t a;
    if(!bmc_addr_from_string_port(&a, host, (unsigned short)out_port)) return 0;
    ab2_t* b = ab2_open(".", 0);
    if(!b) return 0;
    long i = ab2_find(b, &a);
    int yes = 0;
    if(i >= 0){
        ab2_rec_t r;
        if(ab2_get(b, i, &r)) yes = (r.services & BMC_NODE_P2P_V2) != 0;
    }
    ab2_close(b);
    return yes;
}

static int outbound_connect_raw(const char* host, int rcv_ms, int out_port){
    g_dial_fail[0] = 0;
    /* ---- any BIP155 network (2026-08-28) ----------------------------------
     * A host that parses as a Tor/I2P/CJDNS/IPv6 address goes to its
     * transport (daemon/dialer.c); anything else is the IPv4 path below,
     * unchanged, including DNS names (seeds, addnode=, connect=), which only
     * the resolver can turn into an address. */
    { bmc_addr_t da;
      /* accepts "1.2.3.4", "1.2.3.4:8333", "[fc00::1]:8333", "<56>.onion:8333"
       * and the bare forms; a DNS name falls through to the resolver below */
      if (bmc_addr_from_string_port(&da, host, (unsigned short)out_port)){
          { int cp = node_config_peer_port(host); if(cp) da.port = (unsigned short)cp; }
          if (da.net != BMC_NET_IPV4){
              const char* why = "";
              if (!dialer_net_reachable(da.net)){
                  snprintf(g_dial_fail, sizeof g_dial_fail, "%s unreachable: no transport configured", bmc_net_name(da.net));
                  return -1;
              }
              int dfd = dialer_connect(&da, g_cfg.connect_timeout_ms > 0 ? g_cfg.connect_timeout_ms : 15000, &why);
              if (dfd < 0){ snprintf(g_dial_fail, sizeof g_dial_fail, "%s dial: %.60s", bmc_net_name(da.net), why); return -1; }
              struct timeval tv; tv.tv_sec = (time_t)peer_handshake_secs(g_cfg.peer_timeout_s); tv.tv_usec = 0;   /* CC-7: -peertimeout bounds the handshake (60 s default; onion/i2p round trips are slow) */
              setsockopt(dfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
              if (node_handshake(dfd) != 1 || !peer_has_witness(host)){
                  snprintf(g_dial_fail, sizeof g_dial_fail, "%s handshake failed", bmc_net_name(da.net));
                  close(dfd); return -1;
              }
              { extern void addrself_note_peer_view(const unsigned char*, long);
                addrself_note_peer_view(g_peer_version_payload, g_peer_version_len); }
              struct timeval t2; t2.tv_sec = rcv_ms/1000; t2.tv_usec = (rcv_ms%1000)*1000;
              setsockopt(dfd, SOL_SOCKET, SO_RCVTIMEO, &t2, sizeof t2);
              fprintf(stderr, "[dial] %s connected via %s transport\n", host, bmc_net_name(da.net));
              return dfd;
          }
      } }
    /* a named peer configured as "host:port" is dialled on ITS port, not the
     * chain default (node_config.c keeps the host bare and the port beside
     * it). 0 = nothing configured for this host. */
    { int cp = node_config_peer_port(host); if(cp) out_port = cp; }
    /* A literal IPv4 (with or without ":port") needs no resolver at all, so
     * the DNS gate below must not refuse it. Parse it HERE but DIAL IT IN THE
     * BUDGETED PATH below: the first cut of this fix (2026-08-29) dialled it
     * right here, which stepped outside the SIGALRM dial budget -- a
     * trickling peer held the dial 46s against a 20s budget -- and flattened
     * the connect errno to a bare "connect failed". test_dial_budget caught
     * both; a shortcut around a bound is not a shortcut. */
    unsigned lit_ip = 0; int have_lit = 0;
    { bmc_addr_t lit;
      if(bmc_addr_from_string_port(&lit, host, (unsigned short)out_port) && lit.net == BMC_NET_IPV4){
          if(lit.port) out_port = lit.port;
          memcpy(&lit_ip, lit.addr, 4);       /* network order, like sin_addr.s_addr */
          have_lit = 1;
      } }
    /* By here the address was not a literal of any network, so it is a name
     * -- and an anonymity-network name must reach its transport, never DNS. */
    if(strstr(host,".onion") || strstr(host,".i2p")){
        snprintf(g_dial_fail,sizeof g_dial_fail,"%s peer needs its transport configured",
                 strstr(host,".onion") ? "onion" : "i2p");
        return -1;
    }
    /* With a proxy configured, hand the NAME to the proxy (SOCKS5 ATYP
     * DOMAINNAME) instead of resolving it here: a local lookup would tell
     * the resolver exactly which peers this node is about to contact, which
     * is precisely the correlation a proxy exists to prevent. Core does the
     * same with its name_proxy. */
    /* Only a NAME needs this: an IPv4 literal was already handled above and
     * needs no resolver, so blocking DNS must not block it. And dns=0 with
     * NO proxy has nowhere to send a name -- refuse it with that reason
     * rather than a confusing proxy error. (2026-08-29 pre-deploy review.) */
    if(!have_lit && dialer_dns_blocked()){
        const char* why = "";
        int nfd = dialer_connect_name(host, out_port, g_cfg.connect_timeout_ms > 0 ? g_cfg.connect_timeout_ms : 15000, &why);
        if(nfd < 0){ snprintf(g_dial_fail,sizeof g_dial_fail,"cannot dial the name \"%.30s\": %.40s", host, why); return -1; }
        struct timeval tv; tv.tv_sec=30; tv.tv_usec=0; setsockopt(nfd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof tv);
        if(node_handshake(nfd)!=1 || !peer_has_witness(host)){ close(nfd); snprintf(g_dial_fail,sizeof g_dial_fail,"handshake failed (via proxy)"); return -1; }
        { extern void addrself_note_peer_view(const unsigned char*, long);
          addrself_note_peer_view(g_peer_version_payload, g_peer_version_len); }
        struct timeval t2; t2.tv_sec=rcv_ms/1000; t2.tv_usec=(rcv_ms%1000)*1000;
        setsockopt(nfd,SOL_SOCKET,SO_RCVTIMEO,&t2,sizeof t2);
        return nfd;
    }
    unsigned ip;
    if(have_lit) ip = lit_ip;                 /* already parsed; the resolver never sees it */
    else {
        struct addrinfo h,*res=0; memset(&h,0,sizeof h); h.ai_family=AF_INET; h.ai_socktype=SOCK_STREAM;
        if(getaddrinfo(host,NULL,&h,&res)!=0){
            snprintf(g_dial_fail,sizeof g_dial_fail,"getaddrinfo failed");
            return -1;
        }
        ip=((struct sockaddr_in*)res->ai_addr)->sin_addr.s_addr;
        freeaddrinfo(res);
    }

    /* Arm the dial budget around BOTH the blocking connect and the handshake.
     * SA_RESTART is deliberately left clear (memset) so the signal makes the
     * in-flight syscall fail with EINTR instead of silently resuming. */
    struct sigaction sa, old; memset(&sa,0,sizeof sa);
    sa.sa_handler=mux_budget_alarm; sigemptyset(&sa.sa_mask);
    sigaction(SIGALRM,&sa,&old);
    sig_atomic_t saved_fired = mux_sync_budget_fired;   /* don't clobber an outer pass's flag */
    mux_sync_budget_fired = 0;
    alarm(OUTBOUND_DIAL_BUDGET_SECS);

    /* Through the proxy when one is configured -- a raw connect here would go
     * direct and defeat it. Inside the alarm either way, so the budget bounds
     * the proxied dial too. */
    const char* pwhy = "";
    int proxied = dialer_proxy_configured();
    int fd = -1;
    int hk = 0;
    const char* v2res = "v1";
    /* Only peers that advertise NODE_P2P_V2 get a v2 dial; everyone else is
     * one plain v1 connection, as before. See peer_advertises_v2 above. */
    /* 2026-09-10: a dial helper's socket crosses a fork, and the BIP324 v2
     * cipher state lives in the process that ran the handshake -- the
     * parent's first bytes on a helper-dialed v2 leg were garbage to the
     * peer and every such leg died within a second on snapshot u. Helpers
     * dial v1 until the transport state can be handed over with the fd
     * (CORE_DIVERGENCES: v2 on helper-dialed legs). */
    const int want_v2 = peer_advertises_v2(host, out_port);   /* 2026-09-10: a helper's session travels with its socket (bmc_v2_export) */
    for(int attempt = 0; attempt < 2; attempt++){
        if(proxied){
            bmc_addr_t pa; memset(&pa,0,sizeof pa);
            pa.net = BMC_NET_IPV4; pa.len = 4; memcpy(pa.addr, &ip, 4);
            pa.port = (unsigned short)out_port;
            fd = dialer_connect(&pa, g_cfg.connect_timeout_ms > 0 ? g_cfg.connect_timeout_ms : 15000, &pwhy);
        } else { dial_gate_wait(); fd = tcp_connect_ip(ip,(unsigned short)htons((unsigned short)out_port)); }
        if(fd < 0) break;
        { struct timeval tv; tv.tv_sec=6; tv.tv_usec=0; setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof tv); }
        if(attempt == 0 && want_v2){
            int v2 = bmc_v2_handshake(fd, 1, 5000);
            if(v2 == 1){ v2res = "v2"; break; }
            /* It advertised v2 and did not deliver -- a stale book entry, or
             * a peer that changed its mind. Redial and speak v1. */
            fprintf(stderr,"[dial] %s advertised v2 but the handshake failed -- retrying as v1\n", host);
            close(fd); fd = -1;
            continue;
        }
        break;
    }
    if(fd>=0){ version_tell_the_truth(); hk = node_handshake(fd); }

    alarm(0);
    int fired = mux_sync_budget_fired;
    mux_sync_budget_fired = saved_fired;
    sigaction(SIGALRM,&old,NULL);

    if(fd<0){
        if(proxied) snprintf(g_dial_fail,sizeof g_dial_fail,"ipv4 dial via proxy: %.60s", pwhy);
        /* the budget alarm interrupting connect() surfaces as EINTR: that is
         * the dial budget expiring, not a signal from somewhere else */
        else if(fired && fd == -EINTR) snprintf(g_dial_fail,sizeof g_dial_fail,"connect timed out (dial budget %ds)", OUTBOUND_DIAL_BUDGET_SECS);
        else dial_fail_errno("connect", fd);
        return -1;
    }
    peer_sock_buffers(fd);
    if(fired || hk!=1 || !peer_has_witness(host)){
        if(fired){
            snprintf(g_dial_fail,sizeof g_dial_fail,"dial budget %ds exceeded",
                     OUTBOUND_DIAL_BUDGET_SECS);
            fprintf(stderr,"[dial] %s exceeded %ds dial budget; dropping\n",
                    host, OUTBOUND_DIAL_BUDGET_SECS);
        } else if(hk!=1){
            snprintf(g_dial_fail,sizeof g_dial_fail,"handshake failed (rc=%d)", hk);
        } else {
            snprintf(g_dial_fail,sizeof g_dial_fail,"peer lacks NODE_WITNESS");
        }
        bmc_v2_close(fd); close(fd);
        return -1;
    }
    leg_settle_socket(fd);
    fprintf(stderr,"[dial] %s connected over %s\n", host, v2res);
    /* Record what this peer ACTUALLY offers.
     *
     * Until now every address this node added itself was stored with a
     * hardcoded services=1 (NODE_NETWORK), and only gossiped addresses
     * carried real bits. That made outbound v2 inert in practice: the peers
     * we dial are the ones we have connected to before, so they all read as
     * services=1, peer_advertises_v2 said no every time, and the node
     * happily reported "8341 of 14825 known peers advertise v2" while
     * dialling v1 to every single one of them.
     *
     * The version message has just told us the truth, so store it. From the
     * next dial onwards the v2 gate has something real to read. */
    { unsigned long long svc = 0;
      if (g_peer_version_len >= 12) memcpy(&svc, g_peer_version_payload + 4, 8);
      if (svc && !g_in_dial_helper){       /* a helper child never writes the book */
          bmc_addr_t pa;
          if (bmc_addr_from_string_port(&pa, host, (unsigned short)out_port)){
              ab2_t* b = addr_book();
              if (b) ab2_add(b, &pa, svc, (unsigned)time(NULL));
          }
      } }
    /* the peer's version told us how it sees US -- feed the self-address
     * tally (daemon/addr_self.c) */
    { extern void addrself_note_peer_view(const unsigned char*, long);
      addrself_note_peer_view(g_peer_version_payload, g_peer_version_len); }
    /* 2026-09-09: this used to re-apply the dial's 300 ms read bound AFTER the
     * handshake ("so each node_sync pass returns promptly at the tip"), which
     * undid leg_settle_socket above and gave the drains 2.4 s where their tick
     * counts were written for 24 s / 60 s -- production on snapshot k still
     * showed "where=3 in 2.4s". A peer at the tip answers getheaders at once,
     * so the tick only matters for a silent peer, and a silent peer now costs
     * 24 s a pass and three passes, then the dial memory holds it off. Core
     * waits minutes for headers. The socket stays at LEG_READ_TICK_S. */
    (void)rcv_ms;
    return fd;
}

/* ---- refuse to run one chain's node against another chain's archive ------
 * Until 2026-08-29 the ONLY thing separating chains was directory layout:
 * mainnet uses the datadir itself, every other chain a subdirectory of it
 * (chainparams_datadir). Nothing verified that an archive already on disk
 * belonged to the chain being started.
 *
 * That is thinner than it looks. Every frame is written [len][magic] with the
 * chain's network magic, but nothing ever compares that magic on the way back
 * in -- it is written and never read. So pointing -datadir at another chain's
 * directory (say <base>/regtest while running mainnet) appended mainnet
 * blocks to a regtest archive without a word of complaint, and -datadir,
 * added the same day, makes that easier to do by accident.
 *
 * Block 0's hash is the cheapest possible check and it is unambiguous: it is
 * already sitting in index.dat record 0, so this costs one 32-byte read and
 * no parsing. An EMPTY archive is fine -- that is a fresh datadir, which is
 * exactly how a new chain legitimately starts.
 *
 * Refusing to start is the right failure. Continuing would interleave two
 * chains' blocks in one file, which no later check could untangle. */
/* CC-4: the hosts we hold (or intend) as block-relay-only legs. Core keeps 2
 * such connections: fRelay=0 in our version, no transaction announcements,
 * addr gossip ignored -- an attacker who owns every full-relay peer still
 * cannot hide a block from us. On shutdown they are written to anchors.dat
 * (Core's format) and dialled first on the next start. */
static char g_bo_hosts[MAX_BLOCK_RELAY_ONLY][128];
static long long g_bo_since[MAX_BLOCK_RELAY_ONLY];   /* when registered (2026-10-01) */
static int  g_bo_n = 0;
static int host_is_block_only(const char* host){
    for(int i = 0; i < g_bo_n; i++) if(!strcmp(g_bo_hosts[i], host)) return 1;
    return 0;
}
/* 2026-09-19: none under connect=. Core makes only MANUAL (full-relay)
 * connections to the -connect list -- no block-relay-only, no feelers, no
 * anchors. This filler used to run under connect= too, and it runs BEFORE
 * the full-relay top-up: with one connect= host (a node behind its own Core,
 * or any regtest pair) that host became the block-relay-only leg, the
 * top-up then skipped it as already connected, and the node sent fRelay=0
 * on its only leg -- Core's getpeerinfo relaytxes=false, not one
 * transaction relayed to us, ever. */
static int bo_want(void){ if(g_cfg.connect_only) return 0; return g_cfg.max_block_relay_only < MAX_BLOCK_RELAY_ONLY ? g_cfg.max_block_relay_only : MAX_BLOCK_RELAY_ONLY; }
static void bo_add(const char* host){
    if(g_bo_n < MAX_BLOCK_RELAY_ONLY && !host_is_block_only(host)){
        g_bo_since[g_bo_n] = (long long)time(NULL);
        snprintf(g_bo_hosts[g_bo_n++], sizeof g_bo_hosts[0], "%s", host); } }
/* The registry holds exactly the hosts that ARE block-relay-only legs or have
 * a block-relay-only dial in flight (2026-10-01). It used to keep every host
 * ever tried, up to MAX_BLOCK_RELAY_ONLY (8): a timed-out dial stayed
 * "block-only" for the life of the process, so when the full-relay top-up
 * later reached that host it came up block-relay-only, did not count toward
 * the full-relay target, and the top-up dialled another -- production held 12
 * legs against 8 + 2. A failed dial or a closed leg forgets the host; a prune
 * drops anything neither live nor recently dialled. */
static void bo_forget(const char* host){
    for(int i = 0; i < g_bo_n; i++){
        if(strcmp(g_bo_hosts[i], host)) continue;
        for(int k = i; k + 1 < g_bo_n; k++){ memcpy(g_bo_hosts[k], g_bo_hosts[k+1], sizeof g_bo_hosts[0]); g_bo_since[k] = g_bo_since[k+1]; }
        g_bo_n--; return; }
}
#define BO_PENDING_S 60      /* a dial helper's connect times out at 10 s; a minute is ample */
static int bo_host_is_leg(const char* host);
static void bo_prune(void){
    long long now = (long long)time(NULL);
    for(int i = 0; i < g_bo_n; ){
        if(bo_host_is_leg(g_bo_hosts[i]) || now - g_bo_since[i] < BO_PENDING_S){ i++; continue; }
        bo_forget(g_bo_hosts[i]);
    }
}
static int legs_block_only(void){ int n = 0; for(int k = 0; k < mux_n_out; k++) if(mux_out_fd[k] >= 0 && mux_out_kind[k] == LEG_BLOCK_ONLY) n++; return n; }
static int bo_host_is_leg(const char* host){ for(int k = 0; k < mux_n_out; k++) if(mux_out_fd[k] >= 0 && !strcmp(mux_out_host[k], host)) return 1; return 0; }
/* every outbound dial funnels through here: a block-only host gets fRelay=0
 * in the version we send (the byte is per-connection already; see feelers) */
static int outbound_connect(const char* host, int rcv_ms, int out_port){
    unsigned char saved = node_relay_flag;
    if(host_is_block_only(host)) node_relay_flag = 0;
    int fd = outbound_connect_raw(host, rcv_ms, out_port);
    node_relay_flag = saved;
    return fd;
}
static int chain_archive_matches(void* store_buf){
    int  fd  = *(int*)((char*)store_buf + 8);    /* idx_fd  */
    long len = *(long*)((char*)store_buf + 16);  /* idx_len */
    if (fd < 0 || len < 48) return 1;            /* empty archive: nothing to contradict */
    unsigned char have[32];
    if (lseek(fd, 0, SEEK_SET) < 0 || read(fd, have, 32) != 32){
        fprintf(stderr, "[boot] cannot read block 0 from index.dat -- refusing to start "
                        "rather than guess which chain this archive belongs to\n");
        return 0;
    }
    const unsigned char* want = g_chainp->genesis_hash;
    if (!want) return 1;
    if (!memcmp(have, want, 32)) return 1;
    char hh[65], wh[65];
    for (int i = 0; i < 32; i++){                /* display order */
        snprintf(hh + i*2, 3, "%02x", have[31-i]);
        snprintf(wh + i*2, 3, "%02x", want[31-i]);
    }
    fprintf(stderr,
        "[boot] WRONG CHAIN FOR THIS DATADIR -- refusing to start.\n"
        "[boot]   chain=%s expects genesis %s\n"
        "[boot]   this archive's block 0 is  %s\n"
        "[boot] Running on would append %s blocks to another chain's archive, which\n"
        "[boot] nothing could untangle afterwards. Point -datadir at the right\n"
        "[boot] directory, or use an empty one.\n",
        g_chainp->name, wh, hh, g_chainp->name);
    return 0;
}

/* Anchor a peer's locator to our CURRENT stored tip hash (zero if empty). */
static void anchor_locator(unsigned char loc[32]){
    /* Anchor the locator to the stored tip's HASH read straight from the index
     * record (idx_len-48 .. idx_len-16), NOT via node_serve_block. A live
     * sustained-ingest finding: node_serve_block on a just-appended tip can
     * transiently return <80 (bd: block body not yet at a readable position),
     * which used to make this helper collapse loc to all-zero (genesis) --
     * the next node_sync then re-downloaded from genesis and store_append
     * appended a duplicate, non-contiguous tail. Reading the tip hash directly
     * from index.dat is always available and cannot misfire. */
    int fd = *(int*)(store_buf+8);          /* idx_fd */
    long len = *(long*)(store_buf+16);      /* idx_len */
    if(fd>=0 && len>=48){
        if(lseek(fd, len-48, SEEK_SET)>=0 && read(fd, loc, 32)==32) return;
    }
    memset(loc,0,32);
}

/* mux_locator/mux_locator_zero (the old per-peer single-hash locator
 * accessors) are gone: do_outbound_sync now derives a real multi-hash
 * locator from the store on every pass -- see build_locator_for_sync. */

/* ---- STAGE B: the REAL block locator ------------------------------------
 * Builds the doubling-gap ancestor list (tip, tip-1, tip-2, tip-4, ...) via
 * daemon/locator_build.c, which reads each ancestor's hash straight out of
 * index.dat by position -- the same "read the index record, not the block
 * body" technique anchor_locator above already uses, and for the same
 * reason (a just-appended tip's body can transiently read short).
 *
 * WHY THIS REPLACES anchor_locator ON THE SYNC PATH: a one-hash locator only
 * ever says "I have exactly this block". A peer on a chain that diverged
 * below our tip recognises nothing in it and answers from its own genesis,
 * so a fork is literally undiscoverable -- which is why every sync pass
 * until now silently assumed the peer was on our chain. With the full list
 * the peer finds the newest block we actually share and answers from there,
 * which is what makes the fork point visible. A peer that IS on our chain is
 * unaffected: it matches the first entry (our tip) immediately, exactly as
 * before.
 *
 * Falls back to the old single-hash anchor if locator_build cannot read the
 * index (returns the hash count, always >= 1). */
static long build_locator_for_sync(unsigned char loc[REORG_LOCATOR_MAX*32]){
    long n = locator_build(store_buf, loc);
    if(n >= 1) return n;
    anchor_locator(loc);
    return 1;
}

/* One bounded download+announce pass on outbound peer i.
 *   - anchor locator at our stored tip (so we only pull the missing tail)
 *   - run node_sync (getheaders -> validate -> store_append) with the fd's
 *     short recv timeout so an idle peer returns fast
 *   - index any newly-stored blocks (node_sync appends but does not idx_put)
 *   - announce the new tip back to the peer via node_announce_tip
 *   - update the per-peer locator to our new tip
 * Returns # blocks stored this pass. */
/* hash32[32] is wire-order (as stored/compared internally); block explorers
 * and RPC display it byte-reversed -- print that convention here so a
 * logged hash can be pasted straight into a lookup. Short form (first 8
 * display bytes = last 8 wire bytes) is enough to eyeball/grep-correlate
 * without bloating every block-stored line to a full 64 hex chars. */
/* format_peer_version_info(out, cap) -> writes a compact human-readable
 * summary of whatever bitcoind.asm's node_handshake/node_accept_handshake
 * last captured into g_peer_version_payload (the OTHER side's `version`
 * message, raw wire bytes -- see that global's header comment). Parses the
 * Bitcoin version-message layout by hand (version u32, services u64,
 * timestamp u64, addr_recv[26], addr_from[26], nonce u64, then a
 * CompactSize-prefixed user-agent string, then start_height u32) since
 * nothing in this codebase already exposes these fields. Empty string if
 * no version was captured (payload too short to be a real version msg) --
 * callers should treat that as "no data," not an error. */
static void format_peer_version_info(char* out, size_t cap){
    out[0] = 0;
    long len = g_peer_version_len;
    const unsigned char* p = g_peer_version_payload;
    if (len < 80) return;               /* fixed prefix alone is 80 bytes */
    unsigned proto = (unsigned)p[0] | ((unsigned)p[1]<<8) | ((unsigned)p[2]<<16) | ((unsigned)p[3]<<24);
    unsigned long long services;
    memcpy(&services, p+4, 8);
    long off = 80;
    unsigned long long ualen;
    if (p[off] < 0xfd) { ualen = p[off]; off += 1; }
    else if (p[off] == 0xfd) { if (off+3 > len) return; ualen = (unsigned)p[off+1] | ((unsigned)p[off+2]<<8); off += 3; }
    else if (p[off] == 0xfe) { if (off+5 > len) return; memcpy(&ualen, p+off+1, 4); off += 5; }
    else { if (off+9 > len) return; memcpy(&ualen, p+off+1, 8); off += 9; }
    if (off + (long)ualen + 4 > len || ualen > 200) return; /* malformed/hostile -- bail, don't overread */
    char ua[201]; memcpy(ua, p+off, (size_t)ualen); ua[ualen] = 0;
    for (unsigned long long k=0;k<ualen;k++) if (ua[k] < 0x20 || ua[k] > 0x7e) ua[k] = '.'; /* printable only */
    off += (long)ualen;
    unsigned height;
    memcpy(&height, p+off, 4);
    snprintf(out, cap, "proto=%u services=0x%llx ua=\"%s\" height=%u", proto, services, ua, height);
}

/* Fill one shared outbound-peer slot from the last-captured version payload
 * (g_peer_version_payload, set by the just-completed handshake) + the host
 * string. Mirrors format_peer_version_info's parse but into structured fields.
 * Safe to call with g_node_status==NULL (no-op). */
/* RPC-13: `already_claimed` says the caller has ALREADY won this slot with a
 * CAS on `used` (the inbound path). The two callers genuinely want different
 * behaviour here, which is why this is a parameter and not a blanket change:
 *
 *   inbound  -- the slot was claimed 0 -> 1 before the fill. Zeroing `used`
 *               mid-fill advertises it as free again, so a sibling child can
 *               claim the same slot; the loser's later `used = 0` then frees
 *               the WINNER's entry. Keeping the claim closes that window, at
 *               the cost of a reader briefly seeing a partly-filled record --
 *               display-only, where the race corrupts ownership.
 *   outbound -- the slot at mux_n_out is not claimed by CAS at all; the fill
 *               IS the claim. Zeroing `used` first is what keeps a reader
 *               from seeing a half-filled record, and must stay.
 *
 * Either way `pr->used = 1` at the end remains the publication point. */
static void rpc_fill_peer_slot(int slot, const char* host){
    /* NET-10: an OUTBOUND leg we established is a peer we have actually
     * connected to -- Core's `tried`. Marking it here is what makes rule 2
     * mean anything on a node with no legacy book to migrate: without it
     * nothing would ever be tried, and eviction would have nothing to
     * protect. Every caller of THIS wrapper is an outbound fill (the
     * background dial, the initial pool fill, and the top-up).
     *
     * Deliberately NOT in rpc_fill_peer_slot_ex: the inbound path claims its
     * slot through _ex directly, and marking an inbound peer tried would let
     * anyone who dials US immunise their own address against eviction --
     * exactly the capability NET-10 exists to remove. */
    { ab2_t* b = addr_book();
      if(b){
          bmc_addr_t a;
          if(bmc_addr_from_string_port(&a, host, 0) && bmc_addr_is_routable(&a))
              ab2_mark_tried(b, &a);
      } }
    rpc_fill_peer_slot_ex(slot, host, 0);
}
/* parse the captured `version` message into a peer record's proto, services,
 * subver and start_height -- shared by the legs and, since 2026-09-08, the
 * download workers (getpeerinfo) */
static void rpc_peer_from_version(rpc_peer_t* pr, const unsigned char* p, long len){
    if (len < 80) return;
    /* addr_recv: the peer's view of US -- services at 20, the 16-byte address
     * at 28, the port big-endian at 44. Core's addrlocal (2026-09-18). */
    { char al[72]; rpc_fmt_addr_v1(p + 28, ((unsigned)p[44] << 8) | p[45], al, sizeof al);
      for (unsigned i = 0; i < sizeof al; i++) pr->addrlocal[i] = al[i]; }
    pr->proto = (unsigned)p[0] | ((unsigned)p[1]<<8) | ((unsigned)p[2]<<16) | ((unsigned)p[3]<<24);
    unsigned long long services; memcpy(&services, p+4, 8); pr->services = services;
    long off = 80; unsigned long long ualen = 0; int ok = 1;
    if (p[off] < 0xfd) { ualen = p[off]; off += 1; }
    else if (p[off]==0xfd){ if(off+3<=len){ ualen=(unsigned)p[off+1]|((unsigned)p[off+2]<<8); off+=3; } else ok=0; }
    else if (p[off]==0xfe){ if(off+5<=len){ memcpy(&ualen,p+off+1,4); off+=5; } else ok=0; }
    else { if(off+9<=len){ memcpy(&ualen,p+off+1,8); off+=9; } else ok=0; }
    if (ok && ualen <= 90 && off+(long)ualen+4 <= len){
        memcpy(pr->subver, p+off, (size_t)ualen); pr->subver[ualen] = 0;
        for (unsigned long long k=0;k<ualen;k++) if(pr->subver[k]<0x20||pr->subver[k]>0x7e) pr->subver[k]='.';
        off += (long)ualen;
        unsigned height; memcpy(&height, p+off, 4); pr->start_height = (int)height;
    }
}
/* What only the socket's owner knows: which transport carried it, the BIP324
 * session id both sides derived, and our own bound address. Called once, by
 * the child that holds the fd, after the handshake settles. */
void rpc_note_peer_socket(int slot, int fd){
    if (!g_node_status || slot < 0 || slot >= RPC_MAX_PEERS || fd < 0) return;
    rpc_peer_t* pr = &g_node_status->peers[slot];
    pr->v2transport = bmc_v2_is_active(fd) ? 1 : 0;
    /* bip152_hb_to is "we selected this peer as a high-bandwidth compact-block
     * peer", i.e. we sent it sendcmpct with the HB flag set. We never do:
     * bitcoind.asm's _sendcmpct_pl is `db 0, 2,0,0,0,0,0,0,0` -- high_bandwidth
     * 0, version 2, a compile-time constant. So this is false for every peer,
     * and it is false as a FACT about our own behaviour rather than as an
     * unmeasured default. bip152_hb_from is the peer's own flag and is
     * recorded when its sendcmpct arrives. */
    pr->hb_to = 0;
    /* addr_relay_enabled: we DO relay addresses -- serve_addr.c answers
     * getaddr and addr_self.c gossips our own address on these legs. Core
     * reports false for block-relay-only connections, which this node does
     * not make. True as a fact about our behaviour, not a default. */
    pr->addr_relay_enabled = 1;
    if (pr->v2transport){
        unsigned char sid[32];
        if (bmc_v2_session_id(fd, sid)) memcpy((void*)pr->session_id, sid, 32);
    }
    { struct sockaddr_storage ss; socklen_t sl = sizeof ss;
      if (getsockname(fd, (struct sockaddr*)&ss, &sl) == 0){
          char h[64] = "";
          if (ss.ss_family == AF_INET){
              const struct sockaddr_in* a = (const struct sockaddr_in*)&ss;
              if (inet_ntop(AF_INET, &a->sin_addr, h, sizeof h))
                  snprintf((char*)pr->addrbind, sizeof pr->addrbind, "%s:%u", h, (unsigned)ntohs(a->sin_port));
          } else if (ss.ss_family == AF_INET6){
              const struct sockaddr_in6* a = (const struct sockaddr_in6*)&ss;
              if (inet_ntop(AF_INET6, &a->sin6_addr, h, sizeof h))
                  snprintf((char*)pr->addrbind, sizeof pr->addrbind, "[%s]:%u", h, (unsigned)ntohs(a->sin6_port));
          }
      } }
}

static void rpc_fill_peer_slot_ex(int slot, const char* host, int already_claimed){
    if (!g_node_status || slot < 0 || slot >= RPC_MAX_PEERS) return;
    rpc_peer_t* pr = &g_node_status->peers[slot];
    int keep_used = already_claimed ? pr->used : 0;   /* RPC-13: `used` is a volatile int */
    memset(pr, 0, sizeof *pr);
    pr->used = keep_used;
    strncpy(pr->addr, host ? host : "", sizeof pr->addr - 1);
    pr->inbound = 0;
    pr->conn_time = (long long)time(NULL);
    long len = g_peer_version_len;
    const unsigned char* p = g_peer_version_payload;
    pr->dl_worker = -1; pr->inflight_lo = 1; pr->inflight_hi = 0;
    /* UNKNOWN, not zero. The memset above made every one of these 0, and 0 is
     * a legitimate measured value for several of them. */
    pr->minfeefilter = -1; pr->hb_to = -1; pr->hb_from = -1;
    pr->addr_relay_enabled = -1; pr->presynced_headers = -1; pr->best_known_height = -1;
    rpc_peer_from_version(pr, p, len);
    { extern int rp_version_frelay(const unsigned char*, long);
      pr->relaytxes = rp_version_frelay(p, len) != 0; }   /* Core relaytxes: the peer's fRelay */
    /* connection_type (2026-10-01): a host registered block-relay-only (CC-4)
     * gets fRelay=0 from us and relays no transactions -- Core reports such a
     * peer relaytxes false; addnode and -connect peers are Core's "manual" */
    if (host && host_is_block_only(host)){ pr->conn_type = 1; pr->relaytxes = 0; }
    else if (host && (g_cfg.connect_only || ctl_dial_listed(host))) pr->conn_type = 2;
    else pr->conn_type = 0;
    /* RPC-3: a fresh, never-reused id for this connection. Assigned before
     * `used` so a reader that sees the slot live always sees a real id. */
    pr->nodeid = __sync_fetch_and_add(&g_node_status->next_nodeid, 1);
    pr->used = 1;   /* publish last: readers see a fully-formed slot */
}

/* THE WHOLE HASH, not a prefix. This printed the first EIGHT display bytes,
 * and a mainnet block hash begins with about ten ZERO bytes -- so every line
 * using it read "hash=0000000000000000", identically, for every block ever
 * mined. 78 such lines were in one log before anyone looked. A prefix that has
 * to be re-guessed as the difficulty rises is not an identifier; the full hash
 * costs 48 more characters in a line that is already long.
 *
 * daemon/reorg.c's hash_short mirrors this one ON PURPOSE so reorg lines can
 * be grep-correlated against [block] lines -- it is widened in lockstep, or
 * the correlation this comment promises quietly stops working. */
static void log_hash_short(char out[65], const unsigned char hash32[32]){
    static const char hexd[]="0123456789abcdef";
    for(int k=0;k<32;k++){
        unsigned char b=hash32[31-k];
        out[k*2]=hexd[b>>4]; out[k*2+1]=hexd[b&0xf];
    }
    out[64]=0;
}

/* ---- Core's shape at the tip (2026-09-10) ----------------------------------
 * Measured on production against the Core oracle on the same box: our tip
 * moved 5-20 s after Core's. Three costs, each a divergence: a block was
 * learned of only when its leg's rotation turn sent getheaders (the sweep
 * discarded the peer's inv); every block cost a round trip before the
 * reconstruction could start (low-bandwidth compact blocks only); and a
 * stored block waited for the rest of the rotation before the apply ran.
 * Now: the sweep's hooks (tx_relay.c) mark a leg ANNOUNCED on a block inv or
 * a pushed header for a block we do not have, and the rotation runs that
 * leg's pass next; the three legs that most recently delivered a block get
 * sendcmpct high-bandwidth (Core's MaybeSetPeerAsAnnouncingHeaderAndIDs) and
 * their pushed cmpctblock is reconstructed and stored from the sweep, on
 * our tip, through the same evaluator submitblock uses; and a store breaks
 * the rotation so the apply runs at once. */
static int g_stored_now = 0;                            /* a pushed block was stored during this rotation's sweeps */
#include "index_repair.h"                                /* 2026-09-10, row 2: the filter index and the address history repair themselves */
/* 2026-09-16: the txid and txo-spender indexes build THEMSELVES during the
 * sync as sorted runs trailing the applied height (daemon/index_trail.h,
 * index_runs.h). Nothing waits for initial block download to finish. */
#include "index_trail.h"
#include "index_runs.h"
static itrail_t g_it_txi, g_it_tsp, g_it_ah;
static irunset_t g_rs_txi, g_rs_tsp;
extern long ah_to_height(void) __attribute__((weak));   /* daemon/addr_hist.c: the history runs' reach */
extern int  ah_run_count(void) __attribute__((weak));
extern void axt_runs_advanced(long to);                  /* daemon/addr_index_tail.c: drop what a run now covers */
static void on_ah_run(long to, void* ctx){ (void)ctx; if (!(ixw_on() && ixw_push(IXW_K_ADV_AH, to))) axt_runs_advanced(to); }   /* the worker holds the tail's fd: it rotates (2026-10-06) */
extern void txit_runs_advanced(long to);   /* daemon/tx_index_tail.c: drop what a run now covers */
extern void tsp_runs_advanced(long to);    /* daemon/txosp_tail.c */
static void on_txi_run(long to, void* ctx){ (void)ctx; if (!(ixw_on() && ixw_push(IXW_K_ADV_TXI, to))) txit_runs_advanced(to); irs_dirty(&g_rs_txi); }
static void on_tsp_run(long to, void* ctx){ (void)ctx; if (!(ixw_on() && ixw_push(IXW_K_ADV_TSP, to))) tsp_runs_advanced(to); irs_dirty(&g_rs_tsp); }
/* One tick of every trailing index builder, at most once a second.
 *
 * 2026-09-16, found on run 26: this used to live ONLY in the caught-up loop's
 * heartbeat, which initial block download never reaches -- the node runs the
 * parallel catch-up loop instead -- so during the one phase these builders
 * exist for, nothing ever ticked and no run was ever built. The block choke
 * point below runs in every phase (it is where the filter index, the txid
 * tail and the address journal are fed), so the tick belongs there, with the
 * heartbeat calling the same function once the node is at the tip. */
/* Configure the trailing builders from the keys: the builders live beside
 * this executable (bmc_build_tx_index, bmc_build_txospender_index,
 * bmc_build_addr_hist, and bmc_merge_index_runs to merge their runs). */
static void dl_index_trail_configure(const char* dir){
    char exe[512];
#ifdef __APPLE__
    /* /proc/self/exe does not exist on Darwin (osx port) */
    uint32_t xs = (uint32_t)sizeof exe;
    ssize_t n = _NSGetExecutablePath(exe, &xs) == 0 ? (ssize_t)strlen(exe) : -1;
#else
    ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
#endif
    if (n > 0){ exe[n] = 0; char* sl = strrchr(exe, '/'); if (sl) *sl = 0; }
    char bb[600], mm[600];
    snprintf(mm, sizeof mm, "%s/bmc_merge_index_runs", n > 0 ? exe : ".");
    /* 2026-09-16: the address history builds itself DURING the sync as runs
     * (build_addr_hist's run mode reads blocks + undo), like the txid index;
     * the post-IBD repair supervisor is gone */
    snprintf(bb, sizeof bb, "%s/bmc_build_addr_hist", n > 0 ? exe : ".");
    it_configure(&g_it_ah, "addr_hist", bb, mm, dir, g_chainp->name, g_cfg.indexrunblocks, 144, 6, g_cfg.addrindex);
    /* runs of indexrunblocks heights, kept 144 below the applied height (the
     * undo window: a reorg deeper than that is already the node's general
     * limit), merged at 6 runs */
    snprintf(bb, sizeof bb, "%s/bmc_build_tx_index", n > 0 ? exe : ".");
    it_configure(&g_it_txi, "txindex", bb, mm, dir, g_chainp->name, g_cfg.indexrunblocks, 144, 6, g_cfg.txindex);
    snprintf(bb, sizeof bb, "%s/bmc_build_txospender_index", n > 0 ? exe : ".");
    it_configure(&g_it_tsp, "txospender", bb, mm, dir, g_chainp->name, g_cfg.indexrunblocks, 144, 6, g_cfg.txospenderindex);
    irs_init(&g_rs_txi, "txindex", "BMCTXIDX", 20, 16);
    irs_init(&g_rs_tsp, "txospender", "BMCTXOSP", 28, 24);
}
static void dl_index_trail_tick(long applied){
    static long long last;
    long long now = (long long)time(NULL);
    if (now == last) return;
    last = now;
    if (g_cfg.txindex){ irs_refresh(&g_rs_txi); it_tick(&g_it_txi, irs_covered_to(&g_rs_txi), g_rs_txi.n, applied, now, on_txi_run, 0); }
    if (g_cfg.txospenderindex){ irs_refresh(&g_rs_tsp); it_tick(&g_it_tsp, irs_covered_to(&g_rs_tsp), g_rs_tsp.n, applied, now, on_tsp_run, 0); }
    if (g_cfg.addrindex && ah_to_height && ah_run_count) it_tick(&g_it_ah, ah_to_height(), ah_run_count(), applied, now, on_ah_run, 0);
    /* a supervisor idle for a reason is otherwise silent, and silence reads
     * exactly like "working" in a log */
    { static long long next_log;
      if (now >= next_log){
          next_log = now + 300;
          fprintf(stderr, "[trail] txindex: %s | txospender: %s | addr_hist: %s\n",
                  g_it_txi.configured ? it_status(&g_it_txi) : "not configured",
                  g_it_tsp.configured ? it_status(&g_it_tsp) : "not configured",
                  g_it_ah.configured  ? it_status(&g_it_ah)  : "not configured");
      } }
}
/* row 5's measurement, one line per block that went through the compact
 * receiver: what the mempool supplied and where the rest had gone */
extern void cmpct_recv_last_block(unsigned long*, unsigned long*, unsigned long*, unsigned long*, unsigned long*, unsigned long cls[5]);
/* THE HEIGHT HERE WAS A GUESS, and it made the line lie. The pushed-compact
 * caller passed `tip + 1` -- the height we EXPECT next, not the reconstructed
 * block's own, which a block header does not carry. When several peers push
 * the same block at once the tip differs between calls, so one block was
 * logged under two heights: a 4,469-transaction block appeared as both 967,238
 * and 967,239 on 2026-09-16, and an analysis keyed on height therefore counted
 * one block as two.
 *
 * The hash is unambiguous and is what identifies a repeat, so it is printed
 * when the caller knows it. The height stays, because it is right at the sync
 * caller (which reads it from the stored block) and is still a useful
 * approximation at the other -- but it is no longer the only identifier. */
static void cmpct_overlap_line(long height, const unsigned char* hash32, const char* host){
    unsigned long ntx, pool, pre, miss, mb, cls[5]; cmpct_recv_last_block(&ntx, &pool, &pre, &miss, &mb, cls);
    if(!ntx) return;
    /* THE WHOLE HASH. Eight bytes was useless and measurably so: a mainnet
     * block hash begins with about ten ZERO bytes, so the first eight of the
     * display form are "0000000000000000" for every block ever mined. 78 log
     * lines carried that identical string before this was noticed -- an
     * identifier that cannot tell any two blocks apart, in a line whose whole
     * purpose here is telling repeats apart. The pre-existing "[block] stored"
     * line has the same defect and is fixed with it. 64 characters in a log
     * line is cheap; a fixed-width prefix that has to be re-guessed as the
     * difficulty rises is not. */
    char hs[68]; hs[0] = 0;
    if(hash32){ for(int j = 0; j < 32; j++) sprintf(hs + 2*j, "%02x", hash32[31 - j]); hs[64] = 0; }
    fprintf(stderr,"[cmpct] block %ld%s%s (%s): %lu tx: %lu from the mempool (%.1f%%), %lu prefilled, %lu fetched by getblocktxn (%lu KB): %lu never announced, %lu announced not requested, %lu requested no reply, %lu orphans, %lu rejected by policy\n",
            height, hs[0] ? " hash=" : "", hs[0] ? hs : "", host,
            ntx, pool, ntx ? 100.0 * (double)pool / (double)ntx : 0.0, pre, miss, mb / 1024,
            cls[0], cls[1], cls[2], cls[3], cls[4]);
}
static long g_announce_inv_n, g_announce_hdr_n, g_push_n, g_push_stored_n, g_push_skipped_n;
static int leg_of_fd(int fd){ for(int k = 0; k < mux_n_out; k++) if(mux_out_fd[k] >= 0 && mux_out_fd[k] == fd) return k; return -1; }
/* getpeerinfo's synced_headers/synced_blocks (rpc_node.h best_known_height):
 * the peer has shown us block height h -- raise its best-known height. Every
 * source is one Core's UpdateBlockAvailability counts: an announcement of a
 * block we have, a block it sent us, headers a pass on its connection stored. */
static void leg_note_best_known(int k, long h){
    if(!g_node_status || g_in_dial_helper || k < 0 || k >= MUX_MAX_OUT || h < 0) return;
    rpc_peer_t* pr = &g_node_status->peers[k];
    if(h > pr->best_known_height) pr->best_known_height = h;
}
static void leg_on_block_announce(int fd, const unsigned char hash[32], const char* how){
    int k = leg_of_fd(fd); if(k < 0) return;
    long h; if(ht_idx && idx_get(ht_idx, hash, &h)){ leg_note_best_known(k, h); return; }   /* already stored: the peer has it too */
    if(mux_out_announced[k] && !memcmp(mux_out_announced_hash[k], hash, 32)) return;   /* the same block, again */
    mux_out_announced[k] = 1; memcpy(mux_out_announced_hash[k], hash, 32);
    /* getpeerinfo's last_block. It was written only by txann, whose slot is
     * set for INBOUND children alone, so on a node that is nearly all
     * outbound the field never appeared at all. A novel block announced on a
     * leg is exactly what Core records here. */
    if(g_node_status && k < RPC_MAX_PEERS) g_node_status->peers[k].last_block_time = (long long)time(NULL);
    if(!g_in_dial_helper && !invset_has(hash)) tipw_announce(&g_tipw, hash, k, mono_now_ms());
    /* the whole hash (2026-11-07): the first four bytes printed before are
     * zero for every block, so no line could be matched to its block */
    char hs[65]; for(int j = 0; j < 32; j++) sprintf(hs + 2*j, "%02x", hash[31 - j]);
    fprintf(stderr,"[tip] %s announced block %s by %s: its pass runs next\n", mux_out_host[k], hs, how);
}
static void leg_on_block_inv(int fd, const unsigned char hash[32]){ g_announce_inv_n++; leg_on_block_announce(fd, hash, "inv"); }
/* the peer's sendcmpct (BIP152: high_bandwidth u8, version u64): version 2 is
 * what we request with; recorded here because the sweep reads it before any
 * pass could (2026-09-10) */
static void leg_on_sendcmpct(int fd, const unsigned char* pl, unsigned long plen){
    int k = leg_of_fd(fd); if(k < 0 || plen < 9) return;
    unsigned long long ver = 0; for(int i = 0; i < 8; i++) ver |= (unsigned long long)pl[1 + i] << (8 * i);
    /* BIP152 high bandwidth: pl[0] is the peer's HB flag on the sendcmpct it
     * sent US, which is Core's bip152_hb_from -- "this peer wants to push
     * compact blocks to us". bip152_hb_to is the mirror, set where we send
     * our own sendcmpct below. Recorded before the version gate, because a
     * peer asking for HB at version 1 has still asked. */
    if(g_node_status && k < RPC_MAX_PEERS) g_node_status->peers[k].hb_from = pl[0] ? 1 : 0;
    if(ver != 2 || mux_out_cmpct[k]) return;
    mux_out_cmpct[k] = 1;
    fprintf(stderr, "[cmpct] %s accepts compact blocks: requesting MSG_CMPCT_BLOCK on this leg from now on\n", mux_out_host[k]);
}
/* BIP133 feefilter: the peer's minimum relay feerate, in sat/kvB, little
 * endian int64. Core reports it as getpeerinfo's minfeefilter. A peer that
 * never sends one leaves the slot at -1 and the field is omitted -- which is
 * not the same as a peer advertising a floor of zero. */
static void leg_on_feefilter(int fd, const unsigned char* pl, unsigned long plen){
    int k = leg_of_fd(fd); if(k < 0 || k >= RPC_MAX_PEERS || plen < 8 || !g_node_status) return;
    long long v = 0; for(int i = 7; i >= 0; i--) v = (v << 8) | pl[i];
    if(v < 0) return;                      /* a negative floor is not a floor */
    g_node_status->peers[k].minfeefilter = v;
}
/* Core's addr_processed / addr_rate_limited, per connection. */
/* getpeerinfo's last_transaction, for an OUTBOUND leg. Same gap as
 * last_block: txann only ever set it for inbound children. */
static void leg_on_tx_accepted(int fd){
    int k = leg_of_fd(fd); if(k < 0 || k >= RPC_MAX_PEERS || !g_node_status) return;
    g_node_status->peers[k].last_tx_time = (long long)time(NULL);
}
/* getpeerinfo's inv_to_send and last_inv_sequence. Core's last_inv_sequence
 * is a monotonically rising count of announcements made to this peer; ours
 * accumulates the invs actually written to it. */
static void leg_on_inv_sent(int fd, unsigned sent, int still_queued){
    int k = leg_of_fd(fd); if(k < 0 || k >= RPC_MAX_PEERS || !g_node_status) return;
    rpc_peer_t* pr = &g_node_status->peers[k];
    if (sent) pr->last_inv_sequence += sent;
    pr->inv_to_send = still_queued > 0 ? still_queued : 0;
}
static void leg_on_addr_stats(int fd, long processed, long rate_limited){
    int k = leg_of_fd(fd); if(k < 0 || k >= RPC_MAX_PEERS || !g_node_status) return;
    rpc_peer_t* pr = &g_node_status->peers[k];
    if (processed > 0)    pr->addr_processed    += processed;
    if (rate_limited > 0) pr->addr_rate_limited += rate_limited;
}
static void leg_on_headers(int fd, const unsigned char* hdrs, unsigned long n){
    unsigned char bh[32]; sha256d(bh, hdrs + (n - 1) * 81, 80); g_announce_hdr_n++;
    leg_on_block_announce(fd, bh, "headers");
}
static int leg_pass_busy(int i);   /* defined with the pass helper below */
/* the rotation asks: which leg announced a block we do not have? -1 if none.
 *
 * 2026-09-26: this used to clear the leg's mark AND claim the block (inflight)
 * the moment it picked the leg. Every later check in the rotation that skipped
 * the leg -- the relay deferral, apply-first, a gone socket -- then left the
 * claim held with no pass behind it and the announcement lost, and the claim
 * refused the block to every other leg until INFLIGHT_STALE_S (600 s).
 * 968,681 was stored 605 s after Core had it, 968,680 552 s. Now the pick only
 * looks: the claim is taken when the pass starts (leg_pass_launch), the mark
 * stays until then, and a leg is offered at most once per rotation
 * (g_pick_tried, cleared at the top of each rotation) so a skipped leg waits
 * for the next rotation instead of being picked again at once. The mark IS
 * cleared when the leg is gone or another leg's pass already holds the
 * block. */
static unsigned char g_pick_tried[MUX_MAX_OUT];
static int leg_announced_pick(int except){
    long long now = (long long)time(NULL);
    for(int a = 0; a < mux_n_out; a++){
        if(a == except || !mux_out_announced[a] || g_pick_tried[a] || leg_pass_busy(a)) continue;
        if(mux_out_fd[a] < 0){ mux_out_announced[a] = 0; continue; }
        /* 2026-09-10 (snapshot y): with passes in helpers, every leg that announced
         * the same block fetched it -- six reconstructions of block 966,312. One
         * pass per announced block: the claim is released when its pass reports. */
        if(!inflight_would_allow(&g_inflight, mux_out_announced_hash[a], a, now)){
            mux_out_announced[a] = 0; g_inflight.refused++; continue;
        }
        g_pick_tried[a] = 1;
        return a;
    }
    return -1;
}
#define LEG_HB_MAX 3
static void leg_send_sendcmpct(int k, int hb){
    unsigned char pl[9] = {0}; pl[0] = (unsigned char)hb; pl[1] = 2;    /* high_bandwidth, version 2 (u64 LE) */
    if(leg_pass_busy(k)) return;                                          /* a pass helper owns the socket: the set is re-evaluated on the next block */
    if(mux_out_fd[k] >= 0) p2p_write(mux_out_fd[k], "sendcmpct", 9, pl, 9);
    mux_out_hb[k] = (unsigned char)hb; mux_out_hb_since[k] = hb ? dh_now_ms() : 0;
}
/* Core: the peer that just gave us a block joins the high-bandwidth set; the
 * set holds three, and the one that delivered longest ago goes back to low */
static void leg_hb_note_block(int k){
    if(!g_cmpct_hook_cmpct || k < 0 || mux_out_fd[k] < 0) return;
    if(mux_out_hb[k]){ mux_out_hb_since[k] = dh_now_ms(); return; }
    int n = 0, oldest = -1;
    for(int j = 0; j < mux_n_out; j++) if(mux_out_fd[j] >= 0 && mux_out_hb[j]){ n++; if(oldest < 0 || mux_out_hb_since[j] < mux_out_hb_since[oldest]) oldest = j; }
    if(n >= LEG_HB_MAX && oldest >= 0){
        leg_send_sendcmpct(oldest, 0);
        fprintf(stderr,"[cmpct] %s back to low-bandwidth compact blocks (the high-bandwidth set holds %d)\n", mux_out_host[oldest], LEG_HB_MAX);
    }
    leg_send_sendcmpct(k, 1);
    fprintf(stderr,"[cmpct] %s delivered a block: high-bandwidth compact blocks from this leg from now on (Core: the last %d block sources)\n", mux_out_host[k], LEG_HB_MAX);
}
extern long blk_submit_evaluate_ex(const unsigned char*, unsigned long, const unsigned char*, long, int, char*, unsigned long);
extern long cmpct_recv_cmpctblock(int fd, void* mp, const unsigned char* pl, unsigned long plen, unsigned char* out, unsigned long cap, const unsigned char want[32]);
extern long cmpct_recv_blocktxn(int fd, const unsigned char* pl, unsigned long plen, unsigned char* out, unsigned long cap, const unsigned char want[32]);
extern int  hdr_accept_check(void* st, const unsigned char* hdr80);   /* serve_hdrctx.c: 1 accept, 12 punish, 13 refuse unscored */
extern int  pow_check(const unsigned char hdr[80]);
static unsigned char g_push_blk[4u << 20];
static unsigned char g_push_hash[32]; static int g_push_pending = 0, g_push_leg = -1;
/* a block that arrived through the sweep: on our tip, PoW and consensus
 * through the evaluator submitblock uses (the same cons_verify the pass runs),
 * then the locked append; the apply follows at once (the rotation breaks) */
static long dl_store_pushed_block(int k, const unsigned char* blk, unsigned long len, const unsigned char bh[32], const char* how){
    unsigned char tiph[32]; long tip = *(int*)(store_buf + 24);
    if(store_get_tip_hash(store_buf, tiph) != 1 || memcmp(blk + 4, tiph, 32) != 0){ g_push_skipped_n++; leg_on_block_announce(mux_out_fd[k], bh, "a push off our tip"); return 0; }   /* not on our tip: the pass sorts it out */
    char reason[64]; reason[0] = 0;
    if(blk_submit_evaluate_ex(blk, len, tiph, tip, 1, reason, sizeof reason) != 1){
        fprintf(stderr,"[cmpct] %s from %s refused: %s -- the leg's pass fetches it in full\n", how, mux_out_host[k], reason);
        leg_on_block_announce(mux_out_fd[k], bh, "a refused push"); return -1;
    }
    long r = idxscan_append_locked(store_buf, bh, blk, (long)len);
    if(r == -2){ g_push_skipped_n++; return 0; }                        /* the tip moved under us: a sibling stored it first */
    if(r < 0){ fprintf(stderr,"[cmpct] %s from %s: locked append FAILED\n", how, mux_out_host[k]); return -1; }
    g_push_stored_n++; g_stored_now = 1;
    inflight_mark_stored(&g_inflight, bh, (long long)time(NULL));   /* a pass that forked before this append must not fetch it too */
    /* the height logged is the one the append chose (r), not the tip + 1 we
     * expected: on 2026-11-06 the line said 974810 while the record had gone
     * to slot 0 */
    { char hs[68]; for(int j = 0; j < 32; j++) sprintf(hs + 2*j, "%02x", bh[31 - j]);   /* the whole hash: eight bytes of a mainnet hash are all zeros */
      fprintf(stderr,"[block] stored height=%ld hash=%s bytes=%lu (%s from %s)\n", r, hs, len, how, mux_out_host[k]);
      if(r != tip + 1)
          fprintf(stderr,"[block] WARNING: the append stored it at height %ld, not at %ld after our tip -- the index needs checking\n", r, tip + 1); }
    /* tip + 1 below is the EXPECTED height -- the hash is what identifies the
     * block, and what tells two concurrent pushes of the same block apart
     * from two different blocks */
    if(how[0] == 'p' && how[7] == 'c') cmpct_overlap_line(tip + 1, bh, mux_out_host[k]);
    leg_hb_note_block(k);
    return 1;
}
/* P2P-2 (audit 2026-10-23): an unsolicited cmpctblock from any outbound leg
 * went straight to the reconstruction -- a walk of every mempool slot and a
 * SipHash per entry -- with nothing but "extends our tip" checked first, so
 * a header with no real work behind it bought a full pool scan. Core
 * accepts a cmpctblock from any peer too, but only after the header passes
 * ProcessNewBlockHeaders: PoW (CheckBlockHeader) and the contextual rules
 * (ContextualCheckBlockHeader: the nBits schedule above all), and a header
 * that fails them is BLOCK_INVALID_HEADER and the peer is Misbehaving. With
 * the schedule enforced, a header that reaches the scan costs a real block's
 * work. Core also calls READ_STATUS_INVALID indexes Misbehaving (P2P-3). A
 * reconstruction that then fails consensus is NOT scored: Core passes
 * via_compact_block and exempts it. */
static long leg_on_cmpctblock(int fd, const unsigned char* pl, unsigned long plen){
    int k = leg_of_fd(fd); if(k < 0 || plen < 88) return -1;
    unsigned char bh[32]; sha256d(bh, pl, 80); g_push_n++;
    if(!pow_check(pl)){ txr_report_violation_fd(fd, "cmpctblock header: high-hash"); return -1; }
    long h; if(ht_idx && idx_get(ht_idx, bh, &h)){ g_push_skipped_n++; return 0; }
    unsigned char tiph[32];
    if(store_get_tip_hash(store_buf, tiph) != 1 || memcmp(pl + 4, tiph, 32) != 0){ leg_on_block_announce(fd, bh, "a compact block off our tip"); return 0; }   /* behind, or a fork: the pass sorts it out */
    { int hc = hdr_accept_check(store_buf, pl);
      if(hc == 12){ txr_report_violation_fd(fd, "cmpctblock header: invalid for its height"); return -1; }
      if(hc != 1) return 0; }                                           /* time-too-new: refused, not scored (Core BLOCK_TIME_FUTURE) */
    if(!inflight_claim(&g_inflight, bh, k, (long long)time(NULL))) return 0;   /* another leg is fetching it */
    if(g_push_pending){ inflight_release_leg(&g_inflight, g_push_leg); g_push_pending = 0; }   /* an older push never completed */
    long n = cmpct_recv_cmpctblock(fd, txsub_worker_ready() ? txsub_pool() : NULL, pl, plen, g_push_blk, sizeof g_push_blk, bh);
    if(n > 0){ long r = dl_store_pushed_block(k, g_push_blk, (unsigned long)n, bh, "pushed compact block"); inflight_release_leg(&g_inflight, k); return r; }
    if(n == 0){ g_push_pending = 1; g_push_leg = k; memcpy(g_push_hash, bh, 32); return 0; }   /* getblocktxn (or a full-block getdata) is out; the reply comes through the sweep */
    if(n == CMPCT_INVALID) txr_report_violation_fd(fd, "invalid compact block");
    inflight_release_leg(&g_inflight, k); return -1;
}
static long leg_on_blocktxn(int fd, const unsigned char* pl, unsigned long plen){
    int k = leg_of_fd(fd); if(k < 0 || !g_push_pending || k != g_push_leg) return -1;
    long n = cmpct_recv_blocktxn(fd, pl, plen, g_push_blk, sizeof g_push_blk, g_push_hash);
    if(n > 0){ g_push_pending = 0; long r = dl_store_pushed_block(k, g_push_blk, (unsigned long)n, g_push_hash, "pushed compact block + blocktxn"); inflight_release_leg(&g_inflight, k); return r; }
    if(n == 0) return 0;                                                /* the receiver fell back to a full-block getdata: the `block` comes through the sweep */
    g_push_pending = 0; inflight_release_leg(&g_inflight, k); return -1;
}
static long leg_on_block(int fd, const unsigned char* pl, unsigned long plen){
    int k = leg_of_fd(fd); if(k < 0 || plen < 81) return -1;
    unsigned char bh[32]; sha256d(bh, pl, 80);
    if(g_push_pending && !memcmp(bh, g_push_hash, 32)){ g_push_pending = 0; }
    long h; if(ht_idx && idx_get(ht_idx, bh, &h)){ leg_note_best_known(k, h); inflight_release_leg(&g_inflight, k); g_push_skipped_n++; return 0; }
    long r = dl_store_pushed_block(k, pl, plen, bh, "pushed full block");
    inflight_release_leg(&g_inflight, k);
    if(ht_idx && idx_get(ht_idx, bh, &h)) leg_note_best_known(k, h);
    return r;
}
static long g_last_sync_ok = 0;   /* node_sync_multi's verdict of the last pass, for the helper's report */
/* the fail bookkeeping of a pass, as one function: the synchronous pass runs
 * it in place, the helper's parent runs it from the report (the comments
 * that used to sit here -- incident #33, the health-signal rule, the
 * three-strike replacement -- are in the git history of 2026-08/09) */
/* Did the host receive anything on ANY leg -- leg `i` included -- in the last
 * `window_ms`? 1 yes; 0 no, and at least one other live leg was there to hear
 * it; -1 no, but leg `i` is the only leg, so silence proves nothing. The
 * kernel's per-socket tcpi_last_data_recv counts every byte that arrived,
 * whichever process (the worker, a pass helper) read it or not, and
 * getsockopt consumes nothing, so a leg whose pass is running in a helper is
 * measured too. */
#if defined(__APPLE__) && defined(TCP_CONNECTION_INFO)
/* Darwin (2026-09-27): no tcpi_last_data_recv. tcp_connection_info's
 * tcpi_rxbytes counts every byte that arrived on the socket, whoever read
 * it, so a leg's last-heard time is the last time that count was SEEN to
 * change -- remembered per leg here, at the granularity of the calls (every
 * pass's bookkeeping, every probe gate). A socket observed for the first
 * time in its slot (a new fd, a new local port, or a count that went DOWN --
 * the fd number can be reused by the next dial) has been heard only if its
 * count is already non-zero, and then at some time <= now, taken as now;
 * with nothing received yet it has never been heard, however long ago it
 * was opened. Same contract as the Linux branch below. */
#define LEGS_NEVER_HEARD (-(1LL << 62))
static unsigned long long legs_rx_seen[MUX_MAX_OUT]; static long long legs_rx_when[MUX_MAX_OUT];
static int legs_rx_fd[MUX_MAX_OUT]; static unsigned legs_rx_lport[MUX_MAX_OUT];
static int legs_heard_within(int i, long long window_ms){
    int others = 0;
    long long now; { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); now = ts.tv_sec*1000LL + ts.tv_nsec/1000000; }
    for(int k = 0; k < mux_n_out; k++){
        int fd = mux_out_fd[k];
        if(fd < 0) continue;
        struct tcp_connection_info ci; socklen_t l = sizeof ci;
        if(getsockopt(fd, IPPROTO_TCP, TCP_CONNECTION_INFO, &ci, &l) != 0) continue;   /* not a live socket */
        unsigned long long rx = (unsigned long long)ci.tcpi_rxbytes;
        unsigned lport = 0;
        { struct sockaddr_storage ss; socklen_t sl = sizeof ss;
          if(getsockname(fd, (struct sockaddr*)&ss, &sl) == 0)
              lport = ss.ss_family == AF_INET6 ? ntohs(((struct sockaddr_in6*)&ss)->sin6_port)
                                                : ntohs(((struct sockaddr_in*)&ss)->sin_port); }
        if(legs_rx_fd[k] != fd || legs_rx_lport[k] != lport || rx < legs_rx_seen[k]){   /* a socket new to the slot */
            legs_rx_fd[k] = fd; legs_rx_lport[k] = lport; legs_rx_seen[k] = rx;
            legs_rx_when[k] = rx ? now : LEGS_NEVER_HEARD;
        } else if(rx != legs_rx_seen[k]){ legs_rx_seen[k] = rx; legs_rx_when[k] = now; }
        if(k != i) others++;
        if(now - legs_rx_when[k] <= window_ms) return 1;
    }
    return others ? 0 : -1;
}
#else
static int legs_heard_within(int i, long long window_ms){
    int others = 0;
    for(int k = 0; k < mux_n_out; k++){
        if(mux_out_fd[k] < 0) continue;
        struct tcp_info ti; socklen_t tl = sizeof ti;
        if(getsockopt(mux_out_fd[k], IPPROTO_TCP, TCP_INFO, &ti, &tl) != 0) continue;   /* not a live socket */
        if(k != i) others++;
        if((long long)ti.tcpi_last_data_recv <= window_ms) return 1;
    }
    return others ? 0 : -1;
}
#endif
/* Has the host heard nothing on any leg for PROBE_SILENCE_MS? Then a reorg
 * probe must not start (see its call site): 1 silent, 0 not (or no legs).
 *
 * 2026-09-26: the probe runs inline under a DL_BUDGET_SECS alarm whose
 * handler shuts the socket down -- the only way to end a read the retry
 * loops would otherwise resume -- so a probe that times out always costs
 * its leg. In the 06:24 outage three long-lived legs were closed that way
 * (probe-budget, 06:25:45 / 06:26:47 / 06:27:48). The second and third began
 * 75 s and 135 s into the silence and could only time out. The first began
 * seconds before it and is not saved: once the outage ended, TCP's
 * retransmit backoff held our getheaders until ~06:28:52, and holding the
 * worker inside a probe that long is worse than one re-dial.
 *
 * 2026-10-25: the window outlasts REORG_PROBE_INTERVAL_MS. At 20 s, under
 * the 30 s between probes, the announcement that made a probe due (a fork
 * peer's headers, then a pass that stored nothing) was often over 20 s old
 * when the probe came round, and with one quiet peer the probe then waited
 * for the next ping: on regtest the reorg took two minutes
 * (validation/serve_rules_regtest_e2e.sh). 35 s still defers every probe of
 * the 06:24 outage after the first (75 s and 135 s into it). */
#ifndef PROBE_SILENCE_MS
#define PROBE_SILENCE_MS 35000
_Static_assert(PROBE_SILENCE_MS > REORG_PROBE_INTERVAL_MS,
               "the probe's silence window outlasts the interval between probes");
#endif
static int reorg_probe_host_silent(void){ return legs_heard_within(-1, PROBE_SILENCE_MS) == 0; }
/* Test seam: the extra window over the pass's own duration that still counts
 * as "during the pass" -- the report is read a rotation after the pass ends. */
#ifndef PASS_SILENCE_SLACK_MS
#define PASS_SILENCE_SLACK_MS 5000
#endif
/* Test seam: how long after the host was last seen silent a failing pass is
 * still not a strike, on top of the pass's own window. One pass's length
 * (24.1 s on mainnet) rounded up: a pass that began during the silence or
 * just after it ended fails on the silence, not on its peer. */
#ifndef PASS_SILENCE_GRACE_MS
#define PASS_SILENCE_GRACE_MS 25000
#endif
/* When a failing pass last found the whole host silent (CLOCK_MONOTONIC ms;
 * 0 never). Only the "no leg heard anything, and another leg was there to
 * hear it" verdict below sets it, so a lone leg's silence never does. In a
 * pass helper it is set in the child and lost, and the parent's replay of
 * the report sets it again from the same sockets. */
static long long g_host_silent_seen_ms = 0;
static void pass_fail_bookkeeping(int i, long ok, int fail_code, double sync_s){
    anchor_locator(mux_out_loc[i]);
    if(ok == 1){ g_sync_fail_streak[i] = 0; return; }   /* peer had nothing: normal at tip */
    /* P2P-1/P2P-3 (audit 2026-10-23): the peer sent what Core calls
     * misbehaviour -- the block it named in its own headers carried a header
     * Core refuses (where=12: high-hash, bad-diffbits, time-too-old,
     * bad-version; BLOCK_INVALID_HEADER), or a compact block with bogus
     * indexes (where=14: READ_STATUS_INVALID). Core's Misbehaving discourages
     * and disconnects at once; not a strike out of three. In a pass helper
     * the parent replays this from the report, so the score is taken once. */
    if((fail_code == 12 || fail_code == 14) && !g_pass_in_child){
        const char* why = fail_code == 12 ? "invalid block header" : "invalid compact block";
        if(mux_out_fd[i] >= 0) txr_report_violation_fd(mux_out_fd[i], why);
        char d[96]; snprintf(d, sizeof d, "%s (where=%d)", why, fail_code);
        leg_close_ours(i, "misbehaving", d);
        g_sync_fail_streak[i] = 0;
        return;
    }
    if(fail_code == 4 && sync_s < 0.5){   /* EOF before the peer said anything: it hung up */
        leg_close_theirs(i, "EOF on the first read", "(nothing)");
        g_sync_fail_streak[i] = 0;
        return;
    }
    /* 2026-09-26: a failing pass is not a strike against the peer when NO
     * leg -- this one included -- received anything during it: the silence
     * is the host's network, not this peer. (A peer that sent chatter but
     * no headers, like the Bitcore node of 09-25, still takes the strike.) A 3-minute outage at 06:24 UTC (no
     * packet of any kind in or out, LAN included; the capture in
     * /storage/forensics/2026-09-26-sync-failed-where3) made every leg's
     * pass fail "where=3 in 24.1s", and five legs up for over an hour were
     * closed as sync-failed-3x and entered in the dial memory as early
     * drops. 21% of the sync-failed-3x closes since 09-11 came in such
     * clusters. Core keeps a peer through that (its ping timeout is 20 min).
     * With no other leg to compare against, the strike counts as before. */
    long long window_ms = (long long)(sync_s * 1000.0) + PASS_SILENCE_SLACK_MS;
    int heard = legs_heard_within(i, window_ms);
    if(heard == 0){
        g_host_silent_seen_ms = mono_now_ms();
        fprintf(stderr,"[mux:%d] %s: the pass failed (where=%d in %.1fs) while no leg received anything -- "
                       "the host's network, not this peer: not a strike (%d of 3)\n",
                i, mux_out_host[i], fail_code, sync_s, g_sync_fail_streak[i]);
        return;
    }
    /* 2026-11-20: ... nor when the host was silent during the pass, or ended
     * a silence just before it. The rule above sees only the end of the pass:
     * on 09-27 a 3-minute silence at 12:44Z ended inside passes that had been
     * waiting through it, other legs had data again by the time they failed,
     * and five legs took their third strike within 33 s of the silence's end.
     * A lone leg still counts (heard == -1, and it never sets the mark). */
    if(heard == 1 && g_host_silent_seen_ms){
        long long ago = mono_now_ms() - g_host_silent_seen_ms;
        if(ago <= window_ms + PASS_SILENCE_GRACE_MS){
            fprintf(stderr,"[mux:%d] %s: the pass failed (where=%d in %.1fs) %.1fs after the host was last seen silent -- "
                           "the host's network, not this peer: not a strike (%d of 3)\n",
                    i, mux_out_host[i], fail_code, sync_s, ago / 1000.0, g_sync_fail_streak[i]);
            return;
        }
    }
    g_sync_fail_streak[i]++;
    if(g_sync_fail_streak[i] >= 3){
        char d[96]; snprintf(d, sizeof d, "3 failing sync passes, last where=%d in %.1fs", fail_code, sync_s);
        leg_close_ours(i, "sync-failed-3x", d);
        if(g_dialmem) dialmem_note_failure(g_dialmem, mux_out_host[i], DM_EARLY_DROP, dialmem_now());
        g_sync_fail_streak[i] = 0;
        mux_out_nextretry[i] = 0;   /* re-dial on the next rotation, not after the dead-slot backoff */
    }
}
/* the heartbeat's sync_failing: CONNECTED legs with a failing streak */
static int legs_sync_failing(void){
    int failing = 0;
    for(int k = 0; k < mux_n_out; k++) if(mux_out_fd[k] >= 0 && g_sync_fail_streak[k]) failing++;
    return failing;
}
static long do_outbound_sync(int i){
    /* STAGE B: a REAL multi-hash locator built fresh from our stored chain on
     * every pass, replacing the single-hash anchor. mux_out_loc[i] is still
     * maintained below for the other call sites that read it, but the sync
     * itself no longer depends on it -- the locator is derived from the store,
     * which is the authoritative thing anyway. */
    unsigned char loc[REORG_LOCATOR_MAX*32];
    long nloc = build_locator_for_sync(loc);
    static unsigned char cbuf[6<<20]; long cnt=0;
    int st_tip_before=*(int*)(store_buf+24);
    phase_timer_t sync_pt; phase_start(&sync_pt);
    /* CC-2: this leg's compact-block state rides in two asm globals around the
     * call -- whether the peer sent sendcmpct (the drains set it) and the pool
     * the reconstruction draws on. Read back after: the peer may have sent
     * sendcmpct during this very sync. */
    g_peer_sendcmpct = mux_out_cmpct[i]; g_sync_mp = txsub_worker_ready() ? txsub_pool() : NULL;
    g_sync_leg = i;
    unsigned long p_r, p_n, p_f; cmpct_recv_stats(&p_r, &p_n, &p_f);   /* at entry, not a static: a pass child's static was the parent's snapshot at fork, so every child reprinted the previous block's overlap line (2026-09-10) */
    long ok=node_sync_multi(mux_out_fd[i], store_buf, loc, nloc, cbuf, (long)sizeof cbuf, &cnt);
    /* 2026-11-07: every block this pass stored is marked before its claims
     * go, so a sibling pass -- which forked before the store and whose
     * ht_idx is a stale copy -- is refused it instead of fetching it again
     * (production 2026-11-06: six late passes refetched one 2,900-tx block
     * whole, 1,692 KB each, its transactions already gone from the pool) */
    { int t1 = *(int*)(store_buf+24); long long now_s = (long long)time(NULL);
      for(int h = st_tip_before + 1; h <= t1; h++){
          unsigned char bh[32];   /* index.dat's 48-byte record at h starts with the block hash (store_get_tip_hash, reorg.c's our_hash_at) */
          if(pread(*(int*)((char*)store_buf + 8), bh, 32, (off_t)h * 48) != 32) continue;
          inflight_mark_stored(&g_inflight, bh, now_s);
      } }
    inflight_release_leg(&g_inflight, i); g_sync_leg = -1;   /* the claims live with the pass */
    g_last_sync_ok = ok;
    if(g_peer_sendcmpct && !mux_out_cmpct[i]){ mux_out_cmpct[i] = 1; fprintf(stderr, "[cmpct] %s accepts compact blocks: requesting MSG_CMPCT_BLOCK on this leg from now on\n", mux_out_host[i]); }
    { unsigned long r, n, f; cmpct_recv_stats(&r, &n, &f);
      if(r != p_r || n != p_n || f != p_f){ fprintf(stderr, "[cmpct] reconstructed %lu block(s) from the mempool (%lu needed a getblocktxn round trip, %lu fell back to a full block)\n", r, n, f);
                                              /* this height comes from the STORED block, so it is the block's own */
                                              cmpct_overlap_line((long)*(int*)(store_buf+24), 0, mux_out_host[i]); } }
    double sync_s = phase_elapsed(&sync_pt);
    int st_tip=*(int*)(store_buf+24);
    /* 2026-09-09: blocks this leg stored off the best header chain came from a
     * peer on a lighter branch; retain them, rewind, and let the reorg probe
     * and the parallel downloader follow the best chain instead */
    if(ok == 1 && cnt > 0 && st_tip > st_tip_before && g_reorg_ok && g_utxo_live_on){
        extern long reorg_gate_best_header(void*, long);
        long back = reorg_gate_best_header(store_buf, st_tip_before);
        if(back >= 0){
            fprintf(stderr,"[dl] leg %s extended onto a branch lighter than the best header chain -- rewound to %ld; not taking its blocks\n", mux_out_host[i], back);
            store_reload(store_buf); st_tip = *(int*)(store_buf+24); anchor_locator(mux_out_loc[i]);
            if(g_pass_in_child) g_pass_child_rewound = back; else dl_after_gate_rewind(back);
            return 0;
        }
    }
    if(ok!=1 || cnt<=0){
        pass_fail_bookkeeping(i, ok, sync_fail_code, sync_s);   /* 2026-09-10: one function, shared with the helper's parent */
        return 0;
    }
    /* index every newly stored height (st_tip_before+1 .. st_tip) into ht_idx,
     * logging each disk-written block individually -- node_sync itself does
     * getheaders+download+validate+store as one opaque pass (no network-vs-
     * disk breakdown available without touching that ASM), so this loop's
     * own re-read of each freshly-stored block is the cheapest place to
     * report per-block write events for troubleshooting. */
    static unsigned char sb[8<<20];
    for(int h=st_tip_before+1; h<=st_tip; h++){
        long L=node_serve_block(store_buf, h, sb, sizeof sb);
        if(L<80) continue;
        unsigned char bhash[32]; block_hash(bhash, sb);
        idx_put(ht_idx, bhash, h);
        char hs[65]; log_hash_short(hs, bhash);
        u64 consumed=0; u64 ntx = L>80 ? utxo_walk_read_varint(sb+80, sb+L, &consumed) : 0;
        if(!consumed) ntx = 0;
        fprintf(stderr,"[block] stored height=%d hash=%s bytes=%ld tx=%llu (via %s)\n", h, hs, L, (unsigned long long)ntx, mux_out_host[i]);
        blk_src_note(h, mux_out_host[i]);   /* 3.3: remembered for the reject hook */
    }
    /* STAGE B: keep chainwork.dat in lockstep with index.dat for every block
     * that just landed. This is a CATCH-UP call, not a per-block hook: it
     * appends one cumulative-work record for every height index.dat has and
     * chainwork.dat does not, so it covers blocks this leg just stored AND
     * blocks a sibling inbound serve child appended via .do_block, with one
     * call site instead of two edited assembly write paths. Without this,
     * fork choice has nothing to weigh our own chain with. */
    if(reorg_chainwork_sync(store_buf, 0) < 0)
        fprintf(stderr,"[chainwork] sync failed after storing heights %d..%d -- fork choice is DEGRADED until this recovers\n",
                st_tip_before+1, st_tip);
    /* 3.1: NOT announced here. The block is stored, not connected; the
     * announcement (inv to every outbound leg) fires from the worker's
     * new-block choke point once utxo_live_catchup has connected it -- the
     * same rotation in steady state, never ahead of validation. */
    fprintf(stderr,"[mux:%d] stored tip height=%d from %s (announced on connect)\n", i, st_tip, mux_out_host[i]);
    /* advance this peer's persistent locator to our new stored tip */
    anchor_locator(mux_out_loc[i]);
    leg_note_best_known(i, st_tip);   /* the blocks just stored came over this peer's connection */
    fprintf(stderr,"[mux:%d] %-22s sync ok=%ld new=%ld tip=%d (%.2fs)\n", i, mux_out_host[i], ok, cnt, st_tip, sync_s);
    return cnt;
}

/* Re-dial one dead outbound leg: close the socket (if any) and attempt a fresh
 * connect+handshake to a DIFFERENT seed in the pool, rotating so keep-up is not
 * single-seed-limited. This is the peer-pool rotation / retry the soak analysis
 * flagged as missing (D2): the old mux connected N legs once up front and never
 * recovered a leg that died or failed to handshake, leaving keep-up silently
 * single-seed-limited. On success the slot is re-anchored at our stored tip and
 * reused in the poll loop; on failure the slot stays dead (fd -1) and is retried
 * on a later rotation. */ 
