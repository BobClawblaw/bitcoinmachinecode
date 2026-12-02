/* asm/daemon/main_leg_sweep.h -- extracted from daemon/main.c (v0.3.0 modularization)
 * Interleaved connect knobs, peer ranking, pass helper, leg sweep, and stall eviction. */
/* ---- Step 1 of docs/audits/UTXO_INLINE_BUILD_PERF_SCOPE.md (2026-09-06):
 * the knobs of the interleaved connect, and the helper-stop used by both the
 * shutdown path and a mid-download rejection. Plain statics rather than
 * config: the budget/idle pair is a scheduling detail of one loop, and the
 * tests (tests/test_dlc_interleave, which includes this TU) set them. */
#define DLC_CONNECT_BUDGET_MS 8000L   /* one connect pass: the scope's ~8 s */
#define DLC_IDLE_MS           2000L   /* nothing connectable: the scope's ~2 s */
#define DLC_CW_PER_PASS      65536L   /* chainwork records appended per pass (B8, 2026-10-06): the committer's last few seconds, still in the page cache */
#define DLC_STATUS_MS        10000L   /* the peer-status table's cadence (was the loop's nanosleep) */
#define DLC_CONNECT_RETRY_MS 30000L   /* after a connect FAILURE (not a hole): keep downloading, retry later */
#define DLC_IDLE_POLL_MS        20L   /* B9 part 2 (2026-10-07): while idling, how often the committer's tip is read */
static int  g_dlc_interleave        = 1;                     /* test seam: 0 = the pre-step-1 loop */
static long g_dlc_connect_budget_ms = DLC_CONNECT_BUDGET_MS;
static long g_dlc_idle_ms           = DLC_IDLE_MS;
static long g_dlc_n_idle_cut        = 0;                     /* idle waits ended early because the committer's tip moved (B9 part 2); the gate line prints it, tests read it */
static pid_t* g_dlc_kids = NULL;   /* dl_catchup's helper pids while it runs; NULL otherwise */
static int    g_dlc_nw   = 0;
static void dl_new_block_choke(void);   /* the 3.1 choke point, defined with the worker below */
static long long dlc_now_ms(void){ struct timespec ts; clock_gettime(CLOCK_MONOTONIC,&ts); return ts.tv_sec*1000LL + ts.tv_nsec/1000000LL; }
/* Tell every live helper to stop, give it a moment, then kill and reap it.
 * Workers inherit the flag-only SIGTERM handler, so SIGTERM is advisory and
 * the SIGKILL a second later is what actually ends a helper blocked in a
 * socket read. kids[w] is zeroed for every stopped helper. Every survivor
 * is SIGKILLed before any is waited on, and every wait is bounded (see
 * dl_reap_bounded: a blocking waitpid here is what wedged the worker). */
static void dlc_stop_workers(pid_t* kids, int nw, const char* why){
    int n = 0; for(int w=0;w<nw;w++) if(kids[w]) n++;
    if(!n) return;
    fprintf(stderr,"[dlc] %s -- stopping %d worker(s)\n", why, n);
    for(int w=0;w<nw;w++) if(kids[w]) kill(kids[w], SIGTERM);
    for(long waited = 0; waited < 1000; waited += 10){          /* the SIGTERM grace, early out */
        int left = 0;
        for(int w=0;w<nw;w++) if(kids[w]){ int stt; if(dl_reap_bounded(kids[w],&stt,0)) kids[w]=0; else left++; }
        if(!left) break;
        struct timespec g={0,10000000L}; nanosleep(&g,NULL);
    }
    for(int w=0;w<nw;w++) if(kids[w]) kill(kids[w], SIGKILL);
    for(int w=0;w<nw;w++) if(kids[w]){ int stt;
        if(!dl_reap_bounded(kids[w],&stt,5000))
            fprintf(stderr,"[dlc] worker pid %d survived SIGKILL for 5 s -- not waiting on it\n", (int)kids[w]);
        kids[w]=0;                              /* gone or abandoned: either way no longer ours */
    }
    dlc_stop_committer();                       /* before anything truncates the archive under it */
}
/* The reject hook's half (see dl_reject_block): a no-op unless dl_catchup is
 * running in this process right now. */
static void dlc_stop_workers_for_reject(long h){
    if(!g_dlc_kids || g_dlc_nw <= 0) return;
    char why[96]; snprintf(why, sizeof why, "block %ld rejected mid-download", h);
    dlc_stop_workers(g_dlc_kids, g_dlc_nw, why);
}

/* ---- rank the live pool by a measured throughput sample (2026-09-06) --------
 * dlc_probe_round measures ONE thing: whether a TCP connect succeeds. Every
 * "confirmed-live" peer is then equal, and the 16 workers claim them in
 * whatever order the DNS seeds happened to return. Measured on a fresh sync:
 * 119 live peers, the first eviction at 249 s, hundreds of evictions after --
 * four minutes of the phase that decides the wall clock, spent discovering
 * by trial that most of the pool trickles at 2 KB/s. Being impatient about
 * evicting was tried first and made it WORSE (4x fewer blocks in the same
 * time): churn costs a handshake and abandons partial chunk work every time.
 *
 * So measure once, up front. Each live peer gets one getheaders for the
 * 2,000 headers after genesis -- ~162 KB from any synced peer -- timed from
 * request to reply; the pool is then sorted fastest-first, so the worker
 * slots start on the best peers instead of finding them by elimination.
 * Forked probes, each under its own alarm(), writing into a shared page:
 * the same shape dlc_worker uses, and nothing the parent does can hang on
 * a silent peer. A peer that does not answer ranks last, which is where a
 * peer that does not answer belongs.
 *
 * 2026-10-06 (plan B9): the probes ran 32 to a batch and every batch
 * waited for its slowest member -- with 49 of 141 peers silent, nearly
 * every batch sat out the 10 s alarm, and run 38 spent 48.8 s ranking
 * before the first header page was asked for (Core's first block arrived
 * at 1:15; ours at 1:39, with 37 s of header download still to come after
 * the ranking). Now up to RANK_CONC probes are in flight at once, each
 * reaped as it finishes, so the ranking takes about one silent peer's
 * timeout however many there are. A synced peer answers the 162 KB page
 * in under 3 s at the slowest rate seen (53 KB/s), so the alarm is 6 s. */
#define RANK_CONC 128
#define RANK_TIMEOUT_S 6
static void dlc_rank_by_throughput(char live[][DL_POOL_SLOT], int nlive){
    if (nlive < 2) return;
    double* rate = mmap(NULL, sizeof(double) * (size_t)nlive, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    if (rate == MAP_FAILED) return;
    long* ann = mmap(NULL, sizeof(long) * (size_t)nlive, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);   /* announced heights, from the same handshakes (2026-09-09) */
    if (ann == MAP_FAILED){ munmap(rate, sizeof(double) * (size_t)nlive); return; }
    for (int i = 0; i < nlive; i++){ rate[i] = -1.0; ann[i] = 0; }
    unsigned char stop[32]; memset(stop, 0, 32);
    struct timespec t_all0; clock_gettime(CLOCK_MONOTONIC, &t_all0);
    static pid_t     kids[DLC_MAXPOOL];
    static long long kid_t0[DLC_MAXPOOL];
    int launched = 0, inflight = 0, done = 0;
    while (done < nlive){
        while (launched < nlive && inflight < RANK_CONC){
            int i = launched++;
            pid_t pid = fork();
            if (pid < 0){ kids[i] = 0; done++; continue; }
            if (pid == 0){
                bmc_child_sandbox("p2p-rank", 0, BMC_SB_FS_NON_WALLET);
                alarm(RANK_TIMEOUT_S);                          /* nothing below may outlive this */
                int pport = 0; unsigned ip = pool_ipv4(live[i], &pport);
                if (!ip) _exit(0);
                int cp = pport ? pport : node_config_peer_port(live[i]); if (!cp) cp = g_chainp->default_port;
                dial_gate_wait();
                int fd = tcp_connect_ip(ip, (unsigned short)htons((unsigned short)cp));
                if (fd < 0) _exit(0);
                struct timeval tv; tv.tv_sec = 5; tv.tv_usec = 0; setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
                if (node_handshake(fd) != 1) _exit(0);
                { rpc_peer_t v; memset(&v, 0, sizeof v); rpc_peer_from_version(&v, g_peer_version_payload, g_peer_version_len); if (v.start_height > 0) ann[i] = v.start_height; }   /* the announced height, parsed as getpeerinfo does (the relay byte follows it) */
                static unsigned char page[4096]; static unsigned char msg[2 << 20]; char cmd[12]; unsigned mlen = 0;
                long plen = p2p_getheaders(page, g_chainp->genesis_hash, 1, stop);
                struct timespec t0, t1; clock_gettime(CLOCK_MONOTONIC, &t0);
                if (plen <= 0 || p2p_write(fd, "getheaders", 10, page, (unsigned)plen) < 0) _exit(0);
                long bytes = 0;
                for (int q = 0; q < 40; q++){
                    int r = p2p_read(fd, cmd, msg, sizeof msg, &mlen);
                    if (r <= 0) break;
                    if (!strncmp(cmd, "headers", 12)){ bytes = (long)mlen; break; }
                    if (!strncmp(cmd, "ping", 12) && mlen == 8) p2p_write(fd, "pong", 4, msg, 8);
                }
                clock_gettime(CLOCK_MONOTONIC, &t1);
                double secs = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
                if (bytes > 0 && secs > 0.0) rate[i] = (double)bytes / secs;
                close(fd); _exit(0);
            }
            kids[i] = pid; kid_t0[i] = dlc_now_ms(); inflight++;
        }
        /* reap whatever has finished (WNOHANG: in the worker, SIGCHLD is
         * SIG_IGN and a blocking waitpid would also wait out every long-lived
         * child -- see dl_reap_bounded); a probe its alarm somehow did not
         * end is killed two seconds past it */
        int any = 0;
        for (int i = 0; i < launched; i++) if (kids[i] > 0){
            int st; pid_t r = waitpid(kids[i], &st, WNOHANG);
            if (r == kids[i] || (r < 0 && errno != EINTR)){ kids[i] = 0; inflight--; done++; any = 1; continue; }
            if (dlc_now_ms() - kid_t0[i] > (RANK_TIMEOUT_S + 2) * 1000L){ dl_kill_reap(kids[i], &st, "rank probe"); kids[i] = 0; inflight--; done++; any = 1; }
        }
        if (!any && done < nlive){ struct timespec ts = {0, 10000000L}; nanosleep(&ts, NULL); }
    }
    /* sort fastest first; a peer with no sample ranks last, ties keep order */
    static int idx[DLC_MAXPOOL]; for (int i = 0; i < nlive; i++) idx[i] = i;
    for (int i = 1; i < nlive; i++){
        int v = idx[i]; int j = i - 1;
        while (j >= 0 && rate[idx[j]] < rate[v]){ idx[j + 1] = idx[j]; j--; }
        idx[j + 1] = v;
    }
    static char sorted[DLC_MAXPOOL][DL_POOL_SLOT];
    for (int i = 0; i < nlive; i++) memcpy(sorted[i], live[idx[i]], DL_POOL_SLOT);
    for (int i = 0; i < nlive; i++) memcpy(live[i], sorted[i], DL_POOL_SLOT);
    { static long sorted_ann[DLC_MAXPOOL]; for (int i = 0; i < nlive; i++) sorted_ann[i] = ann[idx[i]]; for (int i = 0; i < nlive; i++) g_live_announced[i] = sorted_ann[i]; for (int i = nlive; i < DLC_MAXPOOL; i++) g_live_announced[i] = 0;
      long announced = dlc_announced_height(g_live_announced, nlive); int claimed = 0; for (int i = 0; i < nlive; i++) if (g_live_announced[i] > 0) claimed++;
      fprintf(stderr, "[dlc] the pool announces height %ld (%d of %d peers claimed one; the median claim counts)\n", announced, claimed, nlive);
      if (announced > 0){ g_dl_pool_claim = announced; g_dl_pool_claim_s = (long long)time(NULL); }   /* B10: what the far-behind trigger measures later claims against */
      munmap(ann, sizeof(long) * (size_t)nlive); }
    int answered = 0; double best = 0.0, worst_answered = 0.0;
    for (int i = 0; i < nlive; i++) if (rate[idx[i]] >= 0.0){ answered++; if (best == 0.0) best = rate[idx[i]]; worst_answered = rate[idx[i]]; }
    double median = answered ? rate[idx[answered / 2]] : 0.0;
    struct timespec t_all1; clock_gettime(CLOCK_MONOTONIC, &t_all1);
    fprintf(stderr, "[dlc] ranked %d live peer(s) by a 2000-header sample in %.1fs: %d answered, best %.0f KB/s, median %.0f KB/s, slowest answering %.0f KB/s; the %d silent rank last\n",
            nlive, (double)(t_all1.tv_sec - t_all0.tv_sec) + (double)(t_all1.tv_nsec - t_all0.tv_nsec) / 1e9,
            answered, best / 1024.0, median / 1024.0, worst_answered / 1024.0, nlive - answered);
    for (int i = 0; i < nlive && i < 3; i++)
        fprintf(stderr, "[dlc]   #%d %-22s %.0f KB/s\n", i + 1, live[i], rate[idx[i]] > 0 ? rate[idx[i]] / 1024.0 : 0.0);
    munmap(rate, sizeof(double) * (size_t)nlive);
}
/* ---- the pass helper: start, poll, finish (2026-09-10, row 1) ------------ */
typedef struct {
    long ok, cnt; int fail_code; double sync_s; int tip_before, tip_after;
    int cmpct, budget_fired; long rewound_to; unsigned long v2_len;   /* the session bytes follow the struct */
    unsigned long v2_need;                                             /* when the export was refused: the bytes it needed */
} pass_result_t;
static struct { pid_t pid; int fd; long long t0; unsigned budget_s; } g_pass[MUX_MAX_OUT];
/* 2026-09-10 (snapshot aa): four was too few -- with nine legs the fifth
 * pass fell back to running INLINE and blocked the loop for its length; a
 * helper-dialed socket waited 21 s to be installed and its peer had given
 * up. One helper per leg, and no inline pass: a pass that cannot start
 * waits for the next rotation. */
#define PASS_MAX_CONCURRENT MUX_MAX_OUT
static int leg_pass_busy(int i){ return i >= 0 && i < MUX_MAX_OUT && g_pass[i].pid > 0; }
static int pass_running(void){ int n = 0; for(int k = 0; k < MUX_MAX_OUT; k++) if(g_pass[k].pid > 0) n++; return n; }
static long g_pass_started, g_pass_fallback, g_pass_crashed;
/* why the last leg_pass_start returned 0: the errno of the pipe() or fork()
 * that failed, or 0 when it only declined (the leg's helper is busy, or the
 * cap) -- see pass_start_note */
static int g_pass_start_errno;
/* the child: the synchronous pass under its own budget alarm, then the report */
static int leg_pass_start(int i, unsigned budget_s){
    g_pass_start_errno = 0;
    if(leg_pass_busy(i) || pass_running() >= PASS_MAX_CONCURRENT) return 0;
    int pp[2]; if(pipe(pp) != 0){ g_pass_start_errno = errno ? errno : EIO; return 0; }
    pid_t pid = fork();
    if(pid < 0){ g_pass_start_errno = errno ? errno : EIO; close(pp[0]); close(pp[1]); return 0; }
    if(pid == 0){
        close(pp[0]); g_pass_in_child = 1; g_pass_child_rewound = -1;
        bmc_child_sandbox("p2p-leg-pass", 0, BMC_SB_FS_DATADIR);
        signal(SIGCHLD, SIG_DFL); signal(SIGPIPE, SIG_IGN);   /* a peer that hung up must not kill the report */
        struct sigaction sa; memset(&sa, 0, sizeof sa); sa.sa_handler = mux_budget_alarm; sigemptyset(&sa.sa_mask); sigaction(SIGALRM, &sa, NULL);
        mux_sync_budget_fired = 0; mux_budget_fd = mux_out_fd[i];
        pass_result_t r; memset(&r, 0, sizeof r);
        r.tip_before = *(int*)(store_buf + 24);
        phase_timer_t pt; phase_start(&pt);
        alarm(budget_s);
        long n = do_outbound_sync(i);
        alarm(0);
        r.ok = g_last_sync_ok; r.cnt = n; r.fail_code = sync_fail_code; r.sync_s = phase_elapsed(&pt);
        r.tip_after = *(int*)(store_buf + 24); r.cmpct = mux_out_cmpct[i]; r.budget_fired = mux_sync_budget_fired;
        r.rewound_to = g_pass_child_rewound;
        static unsigned char blob[DH_V2_BLOB_CAP];
        if(mux_out_fd[i] >= 0 && bmc_v2_is_active(mux_out_fd[i])){ long b = bmc_v2_export(mux_out_fd[i], blob, sizeof blob); r.v2_len = b > 0 ? (unsigned long)b : 0; if(b <= 0){ r.fail_code = 99; long nd = bmc_v2_export_need(mux_out_fd[i]); r.v2_need = nd > 0 ? (unsigned long)nd : 0; } }
        unsigned long off = 0; const unsigned char* q = (const unsigned char*)&r;
        while(off < sizeof r){ ssize_t w = write(pp[1], q + off, sizeof r - off); if(w <= 0) _exit(1); off += (unsigned long)w; }
        off = 0; while(off < r.v2_len){ ssize_t w = write(pp[1], blob + off, r.v2_len - off); if(w <= 0){ secure_zero(blob, r.v2_len); _exit(1); } off += (unsigned long)w; }
        secure_zero(blob, r.v2_len);   /* CRY-4 */
        _exit(0);
    }
    close(pp[1]);
    g_pass[i].pid = pid; g_pass[i].fd = pp[0]; g_pass[i].t0 = dh_now_ms(); g_pass[i].budget_s = budget_s;
    g_pass_started++;
    return 1;
}
/* ---- the last two steps before a leg's pass (2026-09-26) -------------------
 * leg_pass_gate: may leg i's pass go ahead this rotation? The 30 s spacing
 * between passes, and the relay deferral -- a pass would feed replies still
 * owed to the relay layer into the drain's discard. Two changes from the inline
 * version: a leg that announced a block we do not have is never deferred
 * (a block outranks a few tx replies, which are re-requested), and the 30 s
 * stamp is taken only when the pass goes ahead -- it was taken BEFORE the
 * deferral, so a leg that was mid-relay at each of its turns got no pass for
 * minutes (leg 5, 12:33-12:39, holding 968,680's claim).
 * leg_pass_launch: take the announced block's claim and start the helper;
 * with no helper the claim is released at once, never left held. */
#ifndef TXRELAY_REPLIES_PENDING
#define TXRELAY_REPLIES_PENDING(fd) txrelay_replies_pending(fd)
#endif
#ifndef LEG_PASS_START
#define LEG_PASS_START(i, budget_s) leg_pass_start(i, budget_s)
#endif
extern int txrelay_replies_pending(int); extern void txrelay_note_sync_deferred(void);
/* ---- a pass helper that cannot start (2026-11-06) ---------------------------
 * The Mac mainnet node stored block 974,810 at 13:12Z and fetched nothing
 * after it for ten hours. A headers.dat descriptor leak (fixed in 53a3b4c9)
 * had filled the worker's table (256 on macOS), so every leg_pass_start
 * failed at its pipe() with EMFILE. leg_pass_launch read that as "no helper,
 * the next rotation tries again": it released the claim and counted
 * g_pass_fallback, which nothing reads, and the rotation retried every leg on
 * every turn for ten hours. Every announcement still logged "its pass runs
 * next", the heartbeat and the tx relay ran on, and the rotation kept feeding
 * the watchdog -- nothing said the node could no longer fetch a block.
 * Reproduced on regtest: the pre-fix binary under ulimit -n 128 followed its
 * peer to height 114, then logged eleven announcements and no pass.
 *
 * Now a failed start is named once per errno, its recovery is named, and a
 * failure that lasts PASS_START_FAIL_EXIT_MS ends the worker: the serve parent
 * sees it exit non-zero and exits so that systemd restarts the unit (a fresh
 * process starts with a fresh descriptor table). A start that only declined
 * (busy leg, cap) is not a failure. pass_start_note is the rule, apart from
 * the clock and the fork, so tests/test_announce_claim.c drives it directly. */
#define PASS_START_FAIL_EXIT_MS (5LL * 60 * 1000)
static long long g_pass_fail_since_ms;    /* 0 = the last start did not fail */
static long g_pass_fail_n;                /* failed starts since then */
static int g_pass_fail_logged_errno;      /* the errno last named (0 = none) */
static int g_worker_fatal;                /* the exit status the worker's shutdown uses */
static const char* g_worker_fatal_why = "pass helpers cannot start";   /* its reason, for the shutdown line */
/* -> 1 when the failures have lasted long enough that the worker must end */
static int pass_start_note(int started, int err, long long now_ms){
    if(started){
        if(g_pass_fail_since_ms)
            fprintf(stderr,"[dl] pass helpers start again after %.0fs and %ld failed start(s)\n",
                    (double)(now_ms - g_pass_fail_since_ms) / 1000.0, g_pass_fail_n);
        g_pass_fail_since_ms = 0; g_pass_fail_n = 0; g_pass_fail_logged_errno = 0;
        return 0;
    }
    if(!err) return 0;                                    /* declined, not failed */
    if(!g_pass_fail_since_ms) g_pass_fail_since_ms = now_ms > 0 ? now_ms : 1;
    g_pass_fail_n++;
    if(err != g_pass_fail_logged_errno){
        g_pass_fail_logged_errno = err;
        fprintf(stderr,"[dl] a pass helper could not start: %s -- no announced block can be fetched until this clears; the worker exits after %llds of it\n",
                strerror(err), PASS_START_FAIL_EXIT_MS / 1000);
    }
    if(now_ms - g_pass_fail_since_ms < PASS_START_FAIL_EXIT_MS) return 0;
    fprintf(stderr,"[dl] FATAL: no pass helper has started for %.0fs (%ld failed start(s), last: %s) -- the worker exits so the node restarts\n",
            (double)(now_ms - g_pass_fail_since_ms) / 1000.0, g_pass_fail_n, strerror(err));
    return 1;
}
/* The tip-progress watch (daemon/tip_watch.h has the rule and the numbers):
 * once per rotation. A halted UTXO set does not move by design, so it is
 * not watched. Ends the worker the way pass_start_note does. */
static void tip_watch_tick(void* store_buf){
    if(utxo_live_halted()){ g_tipw.have_tip = 0; return; }
    long long now = mono_now_ms(), age = 0; int legs = 0;
    long tip = node_public_tip(store_buf);
    switch(tipw_check(&g_tipw, tip, now, invset_count(), invset_has, &age, &legs)){
    case TIPW_WARN:
        fprintf(stderr,"[tip] %d legs announced a block %.0f min ago and the tip is still %ld -- the worker exits if it has not moved %lld min after the announcement\n",
                legs, (double)age / 60000.0, tip, TIPW_FATAL_MS / 60000);
        break;
    case TIPW_RECOVERED:
        fprintf(stderr,"[tip] the tip moved to %ld, %.0f min after %d legs announced a block\n", tip, (double)age / 60000.0, legs);
        break;
    case TIPW_REFUSED:
        fprintf(stderr,"[tip] a block was refused since the tip last moved (%ld): a stalled tip is not a reason to restart until it moves\n", tip);
        break;
    case TIPW_FATAL:
        if(g_shutdown_requested) break;
        fprintf(stderr,"[tip] FATAL: %d legs announced a block %.0f min ago and the tip is still %ld -- the worker exits so the node restarts\n",
                legs, (double)age / 60000.0, tip);
        g_worker_fatal = 1; g_worker_fatal_why = "the tip stopped while legs announce";
        g_shutdown_requested = SIGTERM;
        break;
    default: break;
    }
}
static int leg_pass_gate(int i, int announced_now, long long now_ms){
    if(!announced_now && mux_out_lastpass_ms[i] && now_ms - mux_out_lastpass_ms[i] < LEG_PASS_EVERY_MS) return 0;   /* no polling for headers between announcements */
    if(!announced_now && mux_out_fd[i] >= 0 && TXRELAY_REPLIES_PENDING(mux_out_fd[i])){ txrelay_note_sync_deferred(); return 0; }   /* retried next rotation */
    mux_out_lastpass_ms[i] = now_ms;
    return 1;
}
static int leg_pass_launch(int i, int announced_now, unsigned budget_s){
    if(announced_now && !inflight_claim(&g_inflight, mux_out_announced_hash[i], i, (long long)time(NULL))){
        mux_out_announced[i] = 0; return 0;    /* another leg's pass took it since the pick */
    }
    if(!LEG_PASS_START(i, budget_s)){
        if(announced_now) inflight_release(&g_inflight, mux_out_announced_hash[i]);   /* no pass: no claim */
        g_pass_fallback++; mux_out_lastpass_ms[i] = 0;    /* no helper: never inline -- the next rotation tries again */
        if(pass_start_note(0, g_pass_start_errno, dh_now_ms()) && !g_shutdown_requested){
            g_worker_fatal = 1; g_shutdown_requested = SIGTERM;   /* the rotation's own shutdown path, with status 1 */
        }
        return 0;
    }
    pass_start_note(1, 0, dh_now_ms());
    mux_out_announced[i] = 0;                             /* the pass consumed whatever was announced on this leg */
    return 1;
}
/* the parent, on a report: what the synchronous path did in memory */
static long leg_pass_finish(int i, const pass_result_t* r, const unsigned char* v2, unsigned long v2_len){
    store_reload(store_buf);
    if(mux_out_fd[i] >= 0){
        if(r->v2_len){
            if(v2_len != r->v2_len || !bmc_v2_import(mux_out_fd[i], v2, v2_len)){ leg_close_ours(i, "pass-session", "the helper's v2 session could not be imported"); return 0; }
        } else if(bmc_v2_is_active(mux_out_fd[i])) bmc_v2_close(mux_out_fd[i]);   /* the child spoke v1 on it */
    }
    if(r->fail_code == 99){ char d[120]; snprintf(d, sizeof d, "the pass could not export its v2 session (%lu bytes needed, cap %u%s)", r->v2_need, DH_V2_BLOB_CAP, r->v2_need <= DH_V2_BLOB_CAP ? "; the send flush failed: the peer is gone" : ""); leg_close_ours(i, "pass-session", d); return 0; }
    if(r->cmpct && !mux_out_cmpct[i]){ mux_out_cmpct[i] = 1; }
    if(r->rewound_to >= 0){ anchor_locator(mux_out_loc[i]); dl_after_gate_rewind(r->rewound_to); return 0; }
    g_pass_last_empty[i] = (r->ok == 1 && r->cnt <= 0);
    if(r->ok != 1 || r->cnt <= 0){ pass_fail_bookkeeping(i, r->ok, r->fail_code, r->sync_s); return 0; }
    static unsigned char sb[8<<20];
    for(int h = r->tip_before + 1; h <= r->tip_after; h++){
        long L = node_serve_block(store_buf, h, sb, sizeof sb);
        if(L < 80) continue;
        unsigned char bhash[32]; block_hash(bhash, sb);
        idx_put(ht_idx, bhash, h);
        blk_src_note(h, mux_out_host[i]);
    }
    if(reorg_chainwork_sync(store_buf, 0) < 0)
        fprintf(stderr,"[chainwork] sync failed after the helper stored heights %d..%d -- fork choice is DEGRADED until this recovers\n", r->tip_before + 1, r->tip_after);
    anchor_locator(mux_out_loc[i]);
    g_sync_fail_streak[i] = 0;
    return r->cnt;
}
/* the parent, each rotation: reports that arrived, children that overran */
static long leg_pass_poll(int* stored_leg, const char* srcpool[], int nsrc, int out_port){
    long stored = 0; if(stored_leg) *stored_leg = -1;
    for(int i = 0; i < MUX_MAX_OUT; i++){
        if(g_pass[i].pid <= 0) continue;
        struct pollfd pf = { g_pass[i].fd, POLLIN, 0 };
        int pr = poll(&pf, 1, 0);
        long long age = dh_now_ms() - g_pass[i].t0;
        if(pr <= 0){
            if(age > (long long)g_pass[i].budget_s * 1000 + 15000){          /* the alarm did not end it: kill, treat as budget */
                { int st; dl_kill_reap(g_pass[i].pid, &st, "pass helper"); } close(g_pass[i].fd); g_pass[i].pid = 0;
                inflight_release_leg(&g_inflight, i);   /* the helper's claims are in the shared table: they do not die with it */
                g_pass_crashed++;
                leg_close_ours(i, "sync-budget", "the pass helper overran its budget and was killed");
                mux_next_peer(i, srcpool, nsrc, out_port); mux_out_nextretry[i] = dh_now_ms() + redial_gap_ms();
            }
            continue;
        }
        pass_result_t r; memset(&r, 0, sizeof r); unsigned long off = 0; unsigned char* q = (unsigned char*)&r; int good = 1;
        while(off < sizeof r){ ssize_t n = read(g_pass[i].fd, q + off, sizeof r - off); if(n <= 0){ good = 0; break; } off += (unsigned long)n; }
        static unsigned char blob[DH_V2_BLOB_CAP]; unsigned long got = 0;
        if(good && r.v2_len){ if(r.v2_len > DH_V2_BLOB_CAP) good = 0; else while(got < r.v2_len){ ssize_t n = read(g_pass[i].fd, blob + got, r.v2_len - got); if(n <= 0) break; got += (unsigned long)n; } }
        int st = 0; if(!dl_reap_bounded(g_pass[i].pid, &st, 5000)) dl_kill_reap(g_pass[i].pid, &st, "pass helper"); close(g_pass[i].fd); g_pass[i].pid = 0;
        if(!good || (r.v2_len && got != r.v2_len) || r.budget_fired) inflight_release_leg(&g_inflight, i);   /* ended without a report the bookkeeping below trusts: its claims go now */
        if(!good || (r.v2_len && got != r.v2_len)){
            secure_zero(blob, got);        /* CRY-4: a partial session is still key material */
            g_pass_crashed++;
            char d[96];
            if(WIFSIGNALED(st)) snprintf(d, sizeof d, "the pass helper died on signal %d without a report", WTERMSIG(st));
            else snprintf(d, sizeof d, "the pass helper ended (exit %d) without a report", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
            leg_close_ours(i, "pass-crashed", d);
            mux_next_peer(i, srcpool, nsrc, out_port); mux_out_nextretry[i] = dh_now_ms() + redial_gap_ms();
            continue;
        }
        if(r.budget_fired){
            secure_zero(blob, got);        /* CRY-4 */
            char d[80]; snprintf(d, sizeof d, "the pass exceeded %us%s (where=%d)", g_pass[i].budget_s, g_pass[i].budget_s > (unsigned)DL_BUDGET_SECS ? ", the only-leg budget" : "", r.fail_code);
            leg_close_ours(i, "sync-budget", d);
            mux_next_peer(i, srcpool, nsrc, out_port); mux_out_nextretry[i] = dh_now_ms() + redial_gap_ms();
            continue;
        }
        inflight_release_leg(&g_inflight, i);            /* the announced block's claim, if this pass carried one */
        long n = leg_pass_finish(i, &r, blob, got);
        secure_zero(blob, got);            /* CRY-4: imported (or refused); the parent's copy of the session keys goes */
        if(n > 0){ stored += n; if(stored_leg) *stored_leg = i; }
        else if(mux_out_fd[i] < 0){ mux_next_peer(i, srcpool, nsrc, out_port); mux_out_nextretry[i] = dh_now_ms() + redial_gap_ms(); }   /* the bookkeeping closed it */
    }
    return stored;
}
static void leg_pass_stop_all(void){
    for(int i = 0; i < MUX_MAX_OUT; i++) if(g_pass[i].pid > 0){ int st; kill(g_pass[i].pid, SIGTERM); if(!dl_reap_bounded(g_pass[i].pid, &st, 5000)) dl_kill_reap(g_pass[i].pid, &st, "pass helper"); close(g_pass[i].fd); g_pass[i].pid = 0; inflight_release_leg(&g_inflight, i); }
}
/* ---- the legs' sweep (2026-09-09; factored 2026-09-10) ---------------------
 * Every OTHER leg's buffered messages now -- a ping used to wait for its
 * leg's turn in the rotation (75 s measured; Core's eviction protects its
 * lowest-ping peers, and a peer that never got a pong ranks last at an
 * inbound-full node). Nothing outstanding means only what is already
 * buffered is read; pongs, the good mark and the ping schedule ride along.
 * Since 2026-09-10 this also runs inside the PARALLEL DOWNLOAD's loop
 * (CORE_DIVERGENCES row 3): a reorg handoff used to leave every leg
 * unserved for the whole download -- no pongs, no relay, no announcements
 * -- and the rotation came back to legs that had given up on us. Core keeps
 * serving its peers while it fetches a branch. except = -1 sweeps all. */
/* Publish the leg peer table the RPC thread reads: live slots with their
 * kernel byte/last-activity meters, dead slots retired.
 *
 * 2026-09-16: this was inline in serve_download_worker's for(;;) loop and
 * nowhere else, so it did not run during initial block download -- the node
 * is in dl_catchup's loop then. Everything getpeerinfo says about a RELAY LEG
 * therefore froze at the moment catch-up began, for the whole sync. Measured
 * on run 26: getpeerinfo reported 1,412 bytes and 54 minutes of silence for a
 * socket the kernel showed at 391,956 bytes received and 9.6 SECONDS since the
 * last send. Closed legs were worse: their slots were never retired, so three
 * peers that had gone away minutes after boot were still listed an hour later,
 * which is what a monitor correctly drew as dead peers.
 *
 * (The download workers' own peers never had this problem: dl_catchup
 * publishes those into g_status->dlpeers itself. Only the legs were orphaned.)
 *
 * Now one function, called from both loops. The TCP_INFO read is one getsockopt
 * per live leg -- there are at most a handful -- so it is cheap enough for the
 * catch-up loop, which already sweeps the same legs for pings. */
static void dl_publish_peer_table(void* store_buf, int with_tip){
        if(g_node_status){ int lp=0; for(int i=0;i<mux_n_out;i++) if(mux_out_fd[i]>=0) lp++;
            g_node_status->n_out = lp;
            /* The TIP is deliberately NOT published here. This function is
             * shared with dl_catchup's loop, and the connected tip during a
             * catch-up is that loop's own business -- publishing it from here
             * changed what test_dlc_interleave measures (it caught this: "the
             * connected tip at the gate is within a chunk of the archive tip"
             * failed with lag 62). The peer table is the only thing both loops
             * need in common. */
            if(with_tip){ g_node_status->tip_height = node_public_tip(store_buf); dl_publish_connected_tip(); }
            long long nows = (long long)time(NULL);
            for(int i=0;i<RPC_MAX_PEERS;i++){
                if(i >= MUX_MAX_OUT) continue;                      /* inbound children own 64..127 */
                if(!(i < mux_n_out && mux_out_fd[i] >= 0)){ g_node_status->peers[i].used = 0; continue; }
                /* per-socket byte + last-activity meters from the kernel: no
                 * asm changes, no double counting -- TCP_INFO is authoritative
                 * (getpeerinfo bytessent/bytesrecv/lastsend/lastrecv). The
                 * kernel struct is read by offset into a local mirror of its
                 * stable uapi layout, so this does not depend on the glibc
                 * header's tcp_info version (older ones lack the byte fields). */
                struct bmc_tcp_info {
                    unsigned char  _s[7];                 /* state..wscale/flags */
                    unsigned int   rto, ato, snd_mss, rcv_mss;
                    unsigned int   unacked, sacked, lost, retrans, fackets;
                    unsigned int   last_data_sent, last_ack_sent, last_data_recv, last_ack_recv;
                    unsigned int   pmtu, rcv_ssthresh, rtt, rttvar, snd_ssthresh, snd_cwnd, advmss, reordering;
                    unsigned int   rcv_rtt, rcv_space, total_retrans;
                    unsigned long long pacing_rate, max_pacing_rate, bytes_acked, bytes_received;
                } ti;
                socklen_t tl = sizeof ti;
                /* TCP_INFO is also the liveness test. mux_out_fd[i] >= 0 only
                 * means the slot holds a descriptor NUMBER: a leg whose socket
                 * went away by a path that did not reset the slot leaves a
                 * stale number behind, and trusting it is how run 26 listed
                 * five peers that had no socket in any state (2026-09-16).
                 * getsockopt on a closed or non-socket fd fails; that is the
                 * signal to retire the slot rather than publish a ghost. */
#if defined(__APPLE__) && defined(TCP_CONNECTION_INFO)
                /* bmc_osx 2026-09-24: Darwin has no Linux TCP_INFO -- the compat
                 * header maps it to an unassigned option so getsockopt FAILS --
                 * and since this failure became the liveness test (run 26) every
                 * live leg was retired on every sweep: getpeerinfo,
                 * getconnectioncount and getnetworkinfo all answered 0 on the
                 * Mac Studio while the worker held 11 legs and followed the tip.
                 * TCP_CONNECTION_INFO is Darwin's equivalent (dh_tcp_state uses it
                 * too): the liveness test and the byte meters. */
                struct tcp_connection_info ci; socklen_t cil = sizeof ci;
                (void)ti; (void)tl;
                if(getsockopt(mux_out_fd[i], IPPROTO_TCP, TCP_CONNECTION_INFO, &ci, &cil) != 0){
                    g_node_status->peers[i].used = 0;
                    continue;
                }
#else
                if(getsockopt(mux_out_fd[i], IPPROTO_TCP, TCP_INFO, &ti, &tl) != 0){
                    g_node_status->peers[i].used = 0;
                    continue;
                }
#endif
                /* ...and the descriptor must still be THIS peer's socket. A
                 * closed leg leaves its number behind, and the kernel hands
                 * that number to the next socket opened -- a download worker's
                 * connection, a pipe. TCP_INFO then succeeds on an unrelated
                 * socket and the slot publishes a stale ADDRESS with somebody
                 * else's live byte counts. Caught on run 26 (2026-09-17): one
                 * entry that no socket in any state matched, surviving every
                 * republish because its fd was perfectly valid. getpeername is
                 * the only thing that ties the number back to the address. */
                { struct sockaddr_storage sa; socklen_t sl = sizeof sa;
                  char host[64] = {0};
                  if(getpeername(mux_out_fd[i], (struct sockaddr*)&sa, &sl) != 0){
                      g_node_status->peers[i].used = 0; continue; }
                  if(sa.ss_family == AF_INET)
                      inet_ntop(AF_INET, &((struct sockaddr_in*)&sa)->sin_addr, host, sizeof host);
                  else if(sa.ss_family == AF_INET6)
                      inet_ntop(AF_INET6, &((struct sockaddr_in6*)&sa)->sin6_addr, host, sizeof host);
                  /* mux_out_host[i] is the dialled host; compare on the address
                   * part only (onion/i2p legs have no numeric peer name and are
                   * left alone rather than wrongly retired). */
                  if(host[0] && strchr(mux_out_host[i], '.') != NULL
                     && strncmp(host, mux_out_host[i], strlen(host)) != 0){
                      g_node_status->peers[i].used = 0; continue;
                  } }
                /* a block this peer announced before we had it, stored since
                 * (by any leg or the downloader): Core's hashLastUnknownBlock,
                 * resolved */
                { static const unsigned char z32[32]; long bh;
                  if(ht_idx && memcmp(mux_out_announced_hash[i], z32, 32) && idx_get(ht_idx, mux_out_announced_hash[i], &bh))
                      leg_note_best_known(i, bh); }
                {
                    rpc_peer_t* pr = &g_node_status->peers[i];
#if defined(__APPLE__) && defined(TCP_CONNECTION_INFO)
                    /* the connection's payload bytes; Darwin keeps no
                     * last-data timestamps here, so lastsend/lastrecv keep
                     * what the fill set */
                    pr->bytes_sent = (long long)ci.tcpi_txbytes;
                    pr->bytes_recv = (long long)ci.tcpi_rxbytes;
                    (void)nows;
#else
                    /* byte fields only if the kernel returned a struct large
                     * enough to include them */
                    if(tl >= (socklen_t)((char*)(&ti.bytes_received + 1) - (char*)&ti)){
                        /* bytes_acked advances with snd_una, and the peer's
                         * ACK of our SYN moves it by one sequence number that
                         * carried no data: measured against Core on regtest
                         * (2026-09-19) a leg read 679 where Core had received
                         * 678. bytes_received has no such step (the peer's
                         * SYN sets rcv_nxt directly) and matched exactly. */
                        pr->bytes_sent = ti.bytes_acked > 0 ? (long long)ti.bytes_acked - 1 : 0;
                        pr->bytes_recv = (long long)ti.bytes_received;
                    }
                    if(tl >= (socklen_t)((char*)(&ti.last_data_recv + 1) - (char*)&ti)){
                        pr->last_send = nows - (long long)(ti.last_data_sent / 1000);
                        pr->last_recv = nows - (long long)(ti.last_data_recv / 1000);
                    }
#endif
                }
            } }
}
/* 2026-09-17: the liveness check the ROTATION has always done, moved into the
 * sweep as well. The rotation is the only place that noticed a peer's hangup,
 * and the rotation does not run while the parallel downloader owns the loop
 * (hours on a mid-sync node): measured on run 26, three of six legs had dead
 * sockets the worker still held as live, one for 24 minutes, with nothing in
 * the log. The sweep runs throughout the download, so the same POLLRDHUP/
 * POLLHUP test here names the departure within seconds of the FIN.
 *
 * This is a LIVENESS rule and nothing else: it fires only on a socket the
 * kernel says is gone. It is deliberately NOT a throughput rule -- an
 * absolute 32 KB/s eviction floor killed healthy early-chain peers for four
 * benchmark runs (docs/FEATURE_GAPS.md, the thresholds entry), and a relay
 * leg legitimately carries ~0 B/s next to a download peer. */
static int leg_check_gone(int k){
    short revents = 0;
    if(!leg_peer_hung_up(mux_out_fd[k], &revents)) return 0;
    char how[40]; snprintf(how, sizeof how, "revents 0x%x", (unsigned)revents);
    char unread[200]; leg_drain_unread(mux_out_fd[k], unread, sizeof unread);
    leg_close_theirs(k, how, unread);                    /* closes the fd and arms the re-dial */
    if(ctl_dial_listed(mux_out_host[k])) ctl_dial_report(mux_out_host[k], 0, (long long)time(NULL));
    return 1;
}
static void legs_sweep_except(int except){
    long long nowsec = (long long)time(NULL);
    for(int k = 0; k < mux_n_out; k++){
        if(k == except || mux_out_fd[k] < 0 || leg_pass_busy(k)) continue;   /* a pass helper owns that socket */
        if(leg_check_gone(k)) continue;
        if(mux_out_kind[k] != LEG_BLOCK_ONLY && txsub_worker_ready()){ extern long txrelay_poll_leg(int, void*, int); (void)txrelay_poll_leg(mux_out_fd[k], txsub_pool(), 0); }
        else if(mux_out_kind[k] == LEG_BLOCK_ONLY){ extern long txrelay_poll_block_only_leg(int); (void)txrelay_poll_block_only_leg(mux_out_fd[k]); }
        if(!mux_out_good[k] && mux_out_since[k] && nowsec - mux_out_since[k] >= DM_GOOD_S){ mux_out_good[k] = 1; if(g_dialmem) dialmem_note_success(g_dialmem, mux_out_host[k]); }
        leg_ping_tick(k, nowsec);
    }
    /* 2026-09-10 (snapshot y): the current leg's ping tick ran AFTER its pass
     * helper had taken the socket; with a v2 session the parent's stale cipher
     * made that ping garbage and the peer hung up ("EOF on the first read" on
     * four legs in a minute). Nothing touches a busy leg. */
    if(except >= 0 && except < mux_n_out && mux_out_fd[except] >= 0 && !leg_pass_busy(except) && !leg_check_gone(except)) leg_ping_tick(except, nowsec);
}
/* ---- Core's stall rule (2026-09-10) ----------------------------------------
 * The one judge of slowness in Core's downloader: when the window is full
 * (nothing more can be requested above the connected tip) and one peer
 * holds the OLDEST missing block, that peer has the stall timeout -- 2 s,
 * doubling to 64 s when evictions come fast, easing back as the tail moves
 * -- before it is disconnected and its block re-requested elsewhere. Here
 * the tail is the committer's cursor chunk (the archive's first hole, on
 * the claim grid); it is stalled only while the window is full, the chunk
 * is not staged, and a live worker holds it. The eviction is the same
 * SIGUSR1 the rate floor used, labelled; the abandoned chunk goes to the
 * retry ring, which the workers idle at the window are already polling.
 * Every 200 ms from the parent's idle steps and once per connect pass. */
static long g_dlc_stall_timeout_s = DLC_STALL_TIMEOUT_MIN_S;
/* ---- B13 (2026-10-07): a peer is banned on its SECOND stall ----------------
 * Run 41 banned 34 of 132 peers in 12 minutes (blocks 391k-431k, where blocks
 * pass 1 MB): 26 of its 29 stall lines were a holder that had completed
 * nothing on its peer -- a fresh draw took the tail chunk (16 blocks, ~16 MB)
 * and had not finished within the 2 s timeout, which never backed off because
 * the tail moved between stalls. Core's rule is the same 2 s, and Core only
 * DISCONNECTS the staller. So the first stall of an address disconnects it
 * (the chunk is ringed at once, as before) and is remembered; the second
 * stall of the same address bans it for the run -- run 20's address, handed
 * the same chunk 14 times, is still banned on its second. Keyed by address,
 * not pool index, so a re-ranked pool keeps the memory. Parent-only state. */
#define DLC_STALL_STRIKES_MAX 1024
static char g_dlc_stall_struck[DLC_STALL_STRIKES_MAX][DL_POOL_SLOT];
static int  g_dlc_stall_nstruck = 0;
/* 1 if `addr` had stalled before (now its second), else records it and returns 0 */
static int dlc_stall_strike(const char* addr){
    for(int i = 0; i < g_dlc_stall_nstruck; i++) if(!strcmp(g_dlc_stall_struck[i], addr)) return 1;
    if(g_dlc_stall_nstruck < DLC_STALL_STRIKES_MAX){ snprintf(g_dlc_stall_struck[g_dlc_stall_nstruck], DL_POOL_SLOT, "%s", addr); g_dlc_stall_nstruck++; }
    return 0;
}
static void dlc_stall_tick(volatile long* ctl, volatile dlc_stat_t* stats, pid_t* kids, pid_t* opid, int nw,
                           long start_h, long end_h, long long now_ms,
                           char live[][DL_POOL_SLOT], int nlive, volatile int* banned){
    static long tail = -1; static long long since = 0; static int holder = -1;
    static int last_w = -1; static long last_lo = -1, ringed_lo = -1;   /* the previous eviction (holder, chunk) and the chunk already ringed */
    static long last_acks = 0;   /* the holder's evict_acks BEFORE the previous signal: moved since = it answered */
    long fh = ctl[DLC_CTL_FIRST_HOLE];
    if(fh > end_h){ tail = -1; holder = -1; last_w = -1; last_lo = -1; return; }
    long lo = dlc_help_chunk_lo(fh, start_h);
    long anchor = dlc_window_anchor(ctl[DLC_CTL_APPLIED], fh);
    long claim = ctl[DLC_CTL_CLAIM];
    int full = claim <= end_h && !dlc_window_allows(claim, anchor, g_dlc_window);
    if(lo != tail){                                            /* the tail moved: the timeout eases (Core: on a block received) */
        if(tail >= 0) g_dlc_stall_timeout_s = dlc_stall_timeout_after(g_dlc_stall_timeout_s, 0);
        tail = lo; holder = -1; since = now_ms; last_w = -1; last_lo = -1;
    }
    if(!full || dlc_stage_exists(lo)){ holder = -1; since = now_ms; return; }   /* not a stall: room to request, or the chunk is already here */
    int w = -1; for(int i = 0; i < nw; i++) if(kids[i] && stats[i].cur_lo == lo){ w = i; break; }
    if(w < 0){ holder = -1; since = now_ms; return; }        /* nobody holds it: it is in the retry ring or the cursor help's */
    if(w != holder){ holder = w; since = now_ms; return; }   /* a new holder gets a fresh clock */
    since = dlc_stall_clock(since, stats[w].last_block_ms);  /* ...and every block it delivers restarts it (Core) */
    if(!dlc_tail_stalled(full, (long)(now_ms - since), g_dlc_stall_timeout_s)) return;
    stats[w].kill_reason = 1;
    long acks_before = stats[w].evict_acks;   /* read BEFORE the signal: the worker answers within a millisecond */
    kill(opid[w], SIGUSR1);
    __sync_fetch_and_add(&ctl[DLC_CTL_N_STALL], 1L);
    /* 2026-09-10 (run 20): this eviction was MEMORYLESS. dlc_pick_peer could
     * hand the evicted address the very chunk it had just been dropped for,
     * and did: one AWS listener took chunk [18561,18600] fourteen times in
     * twelve minutes while the timeout backed off to its 64 s ceiling, so the
     * run stored 18,561 blocks and stopped. The dead-weight eviction has
     * banned its peer for the rest of the run since 2026-09-06 ("without this
     * the replacement draw is memoryless"); the stall rule now does the same,
     * under the SAME two guards -- a manual peer (addnode/connect) is never
     * banned, and the pool is never drawn below the usable floor. */
    const char* verdict = "kept (no pool)";
    long bidx = stats[w].held_idx;
    if(banned && live && bidx >= 0 && bidx < nlive){
        if(g_dlc_core)                             verdict = "disconnected, not banned (Core)";   /* Core: fDisconnect only, no Misbehaving */
        else if(node_config_is_manual(live[bidx])) verdict = "manual, kept selectable";
        else if(banned[bidx])                      verdict = "already banned";
        else if(!dlc_stall_strike(live[bidx]))     verdict = "disconnected, a first stall (banned on a second)";   /* B13: Core's disconnect */
        else {
            int usable = 0; for(int q = 0; q < nlive; q++) if(!banned[q]) usable++;
            if(usable > g_cfg.min_usable_peers){ banned[bidx] = 1; verdict = "BANNED for the run (its second stall)"; }
            else                                   verdict = "at the usable floor, kept selectable";
        }
    }
    char pb[160]; dlc_proc_brief(opid[w], pb, sizeof pb);
    fprintf(stderr,"[dlc] w%d %s is stalling the window: chunk [%ld,%ld] is the oldest missing and the window (%ld above %ld) is full -- dropped after %ld s (next timeout %ld s; peer %s) | holder %s for %ld s, %s\n",
            w, stats[w].peer[0] ? (const char*)stats[w].peer : "(connecting)", lo, lo + g_dlc_chunk - 1, g_dlc_window, anchor,
            (long)((now_ms - since) / 1000), dlc_stall_timeout_after(g_dlc_stall_timeout_s, 1), verdict,
            dlc_phase_name(stats[w].phase), (long)((now_ms - stats[w].phase_ms) / 1000), pb);
    g_dlc_stall_timeout_s = dlc_stall_timeout_after(g_dlc_stall_timeout_s, 1);
    holder = -1; since = now_ms;
    /* 2026-10-05: THE EVICTION IS A SIGNAL, AND A SIGNAL CAN GO UNANSWERED.
     * Run 34 (Core's rules) lost 4 x ~20 min and run 35 lost 7 min to one
     * shape: the holder of the tail chunk was "dropped" every timeout --
     * 2, 4, 8, ... 64, 64, 64 s -- and never printed its drop line, never
     * released the chunk, never moved; the nine other workers sat at the
     * full window polling an empty retry ring, 64 chunks staged above the
     * hole, the applier idle. Core's rule has no such gap: the staller is
     * disconnected and its blocks are re-requested from another peer at
     * once. So the SECOND eviction of the same holder for the same chunk --
     * the proof the first was not acted on -- puts the chunk on the retry
     * ring itself, once; the next idle worker fetches it within 200 ms.
     * If the stuck worker later delivers too, the committer's "already
     * committed" and "already staged" paths discard the duplicate.
     *
     * 2026-10-06 (run 36): the second eviction has two causes and the
     * line must name the right one. The holder ANSWERED the first (its
     * evict_acks moved) and its fresh peer stalled too -- the chunk is
     * reassigned to the ring as well (Core re-requests at once), counted
     * as such; or the holder did not answer -- the run-35 shape, counted
     * as unanswered. Run 36 had one of the first and none of the second,
     * and the log called it "did not answer" with the ack a line above.
     *
     * 2026-10-06 (run 36, 2 h): every one of 20 evictions was answered
     * within a millisecond, and the window still sat 15-30 s on each --
     * the evicted worker redials, shakes hands and fetches the chunk
     * itself while nine workers wait at the full window with the applier
     * at zero lag; the one chunk the ring did get was fetched by an idle
     * worker in 680 ms. So the FIRST eviction rings the chunk, as Core
     * re-requests a disconnected staller's blocks at once; the evicted
     * worker releases the chunk when it finds it delivered on its redial
     * (dlc_worker), and the second eviction keeps only its diagnosis:
     * answered (reassigned) or not (the run-35 shape, unanswered). */
    if(ringed_lo != lo && dlc_retry_push(ctl, lo)){
        ringed_lo = lo;
        __sync_fetch_and_add(&ctl[DLC_CTL_N_REASSIGNED], 1L);
        fprintf(stderr,"[dlc] chunk [%ld,%ld] goes to the retry ring for an idle worker as well (Core: a staller's blocks are re-requested at once)\n",
                lo, lo + g_dlc_chunk - 1);
    }
    if(last_w == w && last_lo == lo){
        if(stats[w].evict_acks <= last_acks){
            __sync_fetch_and_add(&ctl[DLC_CTL_N_UNANSWERED], 1L);
            fprintf(stderr,"[dlc] w%d did not answer the eviction (still holds chunk [%ld,%ld]; it is on the retry ring since the first)\n",
                    w, lo, lo + g_dlc_chunk - 1);
        }
    } else { last_w = w; last_lo = lo; last_acks = acks_before; }
}
/* the window's anchor: the connected tip + 1 when the engine is in this process */
static void dlc_publish_applied(volatile long* ctl){
    ctl[DLC_CTL_APPLIED] = g_utxo_live_on ? utxo_live_applied_height() + 1 : -1;
}
/* publish the workers' peers for getpeerinfo (2026-09-08). Every PASS of the
 * parent's loop since 2026-09-19, not only the 10 s status tick: the byte
 * counters move continuously, and a download shorter than one tick (a
 * handoff, a regtest sync) never appeared at all. */
static void dlc_publish_dlpeers(volatile dlc_stat_t* stats, const pid_t* kids, int nw){
    if(!g_node_status) return;
    int nd = nw > 64 ? 64 : nw;
    for(int w=0; w<nd; w++){
        rpc_peer_t* d = &g_node_status->dlpeers[w];
        if(kids[w]==0 || !stats[w].peer[0]){ d->used = 0; continue; }
        strncpy(d->addr, (const char*)stats[w].peer, sizeof d->addr - 1); d->addr[sizeof d->addr - 1] = 0;
        d->proto = stats[w].proto; d->services = stats[w].services; d->start_height = stats[w].start_height;
        memcpy(d->subver, (const char*)stats[w].subver, sizeof d->subver); d->subver[sizeof d->subver - 1] = 0;
        memcpy((char*)d->addrlocal, (const char*)stats[w].addrlocal, sizeof d->addrlocal); d->addrlocal[sizeof d->addrlocal - 1] = 0;
        /* the connection's wire bytes, counted by the worker's own p2p hooks
         * (dl_wire_note); bytes_sent was a hard-coded 0 until 2026-09-19 */
        d->conn_time = stats[w].conn_time; d->bytes_recv = stats[w].wire_recv; d->bytes_sent = stats[w].wire_sent;
        for(int i = 0; i < RPC_MSG_N; i++){ d->sent_per_msg[i] = stats[w].sent_pm[i]; d->recv_per_msg[i] = stats[w].recv_pm[i]; }
        d->last_recv = d->last_send = (long long)time(NULL);
        d->inflight_lo = stats[w].cur_lo; d->inflight_hi = stats[w].cur_hi; d->dl_worker = w; d->inbound = 0;
        d->idle_pct = stats[w].wall_ms > 0
            ? (int)((stats[w].wait_ms * 100) / stats[w].wall_ms) : -1;
        d->bps_recv = (long long)stats[w].last_bw_bps;   /* 2026-09-10: for bmcgetdownloadinfo */
        d->used = 1;
    }
    g_node_status->n_dlpeers = nd;
}
