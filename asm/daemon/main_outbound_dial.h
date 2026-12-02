/* daemon/main_outbound_dial.h - extracted from daemon/main.c (v0.4.0):
 * async dial helper, -privatebroadcast worker path, outbound leg rotation,
 * and per-leg sync budget helpers. */
/* ---- async dial helper ----------------------------------------------------
 * An anonymity-network dial (Tor rendezvous, I2P tunnel, then the version
 * handshake) takes tens of seconds, and every dial path in this worker runs
 * INLINE in the rotation: three consecutive onion dials starved the
 * heartbeat for three minutes and tripped the deploy guard (2026-09-01).
 * So those dials happen in a forked child that runs the same
 * outbound_connect and hands the CONNECTED socket back over a socketpair
 * with SCM_RIGHTS, together with the handshake facts the leg needs (the
 * peer's version payload, its addrv2 preference). Onion and I2P legs are v1
 * transport, so no cipher state has to cross the process boundary. The
 * worker polls the channel without blocking every rotation and installs the
 * leg exactly as the inline fill would have. Core does the same job with a
 * thread; a child keeps this worker's single-threaded invariants. */
/* 2026-09-10: every outbound dial runs in a helper now -- the clearnet
 * re-dial and the top-up used outbound_connect inline, and a candidate that
 * black-holes costs the 10 s connect timeout, four of them 40 s, during
 * which the worker reads no leg: the first block on snapshot t was stored
 * 27 s after the oracle because the loop sat in a top-up. Core's message
 * loop never blocks on a connect. want_slot: the leg slot a re-dial fills
 * when it lands (-1: append, the top-up's case). */
#define DH_MAX 8                 /* 2026-09-10 (aa): nine churning legs saturated four dial helpers ("no dial helper free" every rotation) */
typedef struct { int sp; pid_t pid; char host[128]; int net; long long t0; int want_slot; } dh_slot_t;
static dh_slot_t g_dh[DH_MAX];
static long long g_dh_timeout_ms = 120000;
/* g_in_dial_helper is declared with the leg tables above */
/* NET-13: vpayload MUST match g_peer_version_payload -- a smaller field here
 * silently truncates the capture across the dial-helper socketpair. */
typedef struct { int ok; unsigned char wants_addrv2; unsigned char wtxidrelay; long vlen; unsigned char vpayload[512]; char why[128];
                 unsigned long v2_len;      /* 2026-09-10: bytes of exported v2 session that follow the struct on the socketpair (0: v1) */
               } dh_result_t;
#define DH_V2_BLOB_CAP (8u << 20)    /* 2026-09-10 (ab): 64 KB refused a headers reply in flight and closed the leg; a block in flight fits now */
static unsigned char g_dh_v2_blob[DH_V2_BLOB_CAP]; static unsigned long g_dh_v2_len = 0;   /* the parent's copy of the last result's session */
void dial_helper_test_set_timeout_ms(long long ms){ g_dh_timeout_ms = ms; }
static int leg_net_of(const char* hostport){
    bmc_addr_t a; return bmc_addr_from_string_port(&a, hostport, 0) ? (int)a.net : BMC_NET_IPV4;
}
static int leg_is_anon_net(int net){ return net == BMC_NET_TORV3 || net == BMC_NET_I2P; }
static int dh_inflight_net(int net){ for(int i = 0; i < DH_MAX; i++) if(g_dh[i].pid > 0 && g_dh[i].net == net) return 1; return 0; }
static int dh_inflight_count(void){ int n = 0; for(int i = 0; i < DH_MAX; i++) if(g_dh[i].pid > 0) n++; return n; }
static long long dh_now_ms(void){ struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return ts.tv_sec*1000LL + ts.tv_nsec/1000000; }
/* [dial-handoff] probe (2026-09-24). The Mac Studio serve-mode storm installed
 * helper-dialed legs that were ALREADY dead -- "closed theirs (revents 0x11)
 * after 0s; unread: (nothing)" in the same millisecond as the install -- so
 * the socket died somewhere between the helper's handshake and the worker's
 * recvmsg. One line on each side of the SCM_RIGHTS handoff says where: bytes
 * pending, the first pending v1 command, peer EOF / HUP / socket error, and
 * the kernel's TCP state. Read-only: MSG_PEEK, FIONREAD, poll(.., 0). */
static const char* dh_tcp_state(int fd){
#if defined(__APPLE__) && defined(TCP_CONNECTION_INFO)
    struct tcp_connection_info ci; socklen_t l = sizeof ci;
    if(getsockopt(fd, IPPROTO_TCP, TCP_CONNECTION_INFO, &ci, &l) != 0) return "?";
    static const char* n[] = { "CLOSED","LISTEN","SYN_SENT","SYN_RCVD","ESTABLISHED","CLOSE_WAIT",
                               "FIN_WAIT_1","CLOSING","LAST_ACK","FIN_WAIT_2","TIME_WAIT" };
    return ci.tcpi_state < sizeof n / sizeof n[0] ? n[ci.tcpi_state] : "?";
#elif defined(TCP_INFO)
    struct tcp_info ti; socklen_t l = sizeof ti;
    if(getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &l) != 0) return "?";
    static const char* n[] = { "?","ESTABLISHED","SYN_SENT","SYN_RECV","FIN_WAIT1","FIN_WAIT2",
                               "TIME_WAIT","CLOSE","CLOSE_WAIT","LAST_ACK","LISTEN","CLOSING" };
    return ti.tcpi_state < sizeof n / sizeof n[0] ? n[ti.tcpi_state] : "?";
#else
    (void)fd; return "?";
#endif
}
static void dh_sock_probe(int fd, char* out, size_t cap){
    int pend = -1; ioctl(fd, FIONREAD, &pend);
    struct pollfd pf = { fd, POLLIN, 0 }; poll(&pf, 1, 0);
    int serr = 0; socklen_t el = sizeof serr; getsockopt(fd, SOL_SOCKET, SO_ERROR, &serr, &el);
    unsigned char hdr[24]; ssize_t pk = recv(fd, hdr, sizeof hdr, MSG_PEEK | MSG_DONTWAIT);
    char first[16] = "-";
    if(pk >= 16){ memcpy(first, hdr + 4, 12); first[12] = 0; for(int k = 0; k < 12; k++) if(first[k] && (first[k] < 32 || first[k] > 126)) first[k] = '.'; }
    snprintf(out, cap, "pend=%d first=%s eof=%d hup=%d err=%d so_error=%d tcp=%s",
             pend, first[0] ? first : "-", pk == 0, !!(pf.revents & POLLHUP), !!(pf.revents & POLLERR), serr, dh_tcp_state(fd));
}
/* The next candidate of `net` for a reserved-slot dial: a rotating cursor
 * per network, so a failed background dial is followed by the NEXT address
 * rather than the same one every pass (deploy l on 2026-09-01 re-dialled
 * one dead onion every 5 s for the whole watch). Hosts a live leg already
 * holds and banned IPs are skipped. Returns the pool index, or -1. */
static int g_dh_cursor[2];
static int dh_reserved_pick(int an, int net, const char* srcpool[], int nsrc){
    if(nsrc <= 0 || an < 0 || an > 1) return -1;
    for(int step = 0; step < nsrc; step++){
        int ci = (g_dh_cursor[an] + step) % nsrc;
        if(leg_net_of(srcpool[ci]) != net) continue;
        int already = 0; for(int k = 0; k < mux_n_out; k++) if(mux_out_fd[k] >= 0 && !strcmp(mux_out_host[k], srcpool[ci])){ already = 1; break; }
        if(already) continue;
        { char ip[128]; ctl_ip_only(srcpool[ci], ip, sizeof ip); if(ctl_is_banned(ip)) continue; }
        if(g_dialmem && !dialmem_allowed(g_dialmem, srcpool[ci], dialmem_now())) continue;   /* 2026-09-09: under backoff */
        g_dh_cursor[an] = (ci + 1) % nsrc;
        return ci;
    }
    return -1;
}
static int dh_inflight_for(int want_slot){ for(int i = 0; i < DH_MAX; i++) if(g_dh[i].pid > 0 && g_dh[i].want_slot == want_slot) return 1; return 0; }
/* 2026-09-10 (snapshot x, 06:35Z): the block-relay-only picker and the top-up
 * ran in one rotation and each dialled the same first candidate -- two
 * helpers, two connections, one closed as a duplicate on arrival. A host
 * with a dial in flight is not a candidate for another. */
static int dh_inflight_host(const char* host){ for(int i = 0; i < DH_MAX; i++) if(g_dh[i].pid > 0 && !strcmp(g_dh[i].host, host)) return 1; return 0; }
/* 2026-09-10 (snapshot v, 03:54Z): the block-relay-only picker dialled the
 * same refused host every rotation, three helpers deep, and the legs' own
 * re-dials found "no dial helper free" for ten minutes. Extra legs (block-
 * relay-only, the anonymity networks) may use helpers only while two stay
 * free for the legs; want_slot DH_SLOT_EXTRA marks their dials. */
#define DH_SLOT_EXTRA (-2)
#define DH_RESERVE_FOR_LEGS 2
static int dh_extra_allowed(void){ return dh_inflight_count() < DH_MAX - DH_RESERVE_FOR_LEGS && !dh_inflight_for(DH_SLOT_EXTRA); }
static int g_dh_last_slot = -1;   /* the want_slot of the result dh_poll just returned */
static int dh_start_slot(const char* host, int out_port, int want_slot);
static int __attribute__((unused)) dh_start(const char* host, int out_port){ return dh_start_slot(host, out_port, -1); }   /* the tests' entry; the daemon names a slot */
/* In a freshly forked dial helper ONLY: drop what it inherited and has no use
 * for (2026-09-24). A helper forked while another was in flight held the
 * worker's end of THAT helper's socketpair: dh_poll's close() of it then woke
 * nobody, the other helper sat out its wait, and dl_reap_bounded blocked the
 * worker's rotation for its full 5 s -- once per overlapping dial (mainnet: a
 * socket handed over at 461 ms reached the worker at 10,820 ms, two reaps
 * late). The live legs are the same shape: a copy held here keeps a leg the
 * worker has closed open to its peer, no FIN, until this helper exits.
 *
 * Closing a leg fd here is NOT a departure, so it is not leg_close_ours() or
 * leg_close_theirs(): the worker still holds its own descriptor and the leg
 * stays up; this process only drops its duplicate. tests/test_leg_close_labels
 * admits this one function for that reason, and checks it is called from the
 * helper child alone. Pinned by tests/test_dialhelper.c 1c, 1d. */
static void dh_drop_inherited_fds(int keep_slot){
    for(int i = 0; i < DH_MAX; i++) if(i != keep_slot && g_dh[i].pid > 0 && g_dh[i].sp >= 0) close(g_dh[i].sp);
    for(int k = 0; k < mux_n_out; k++) if(mux_out_fd[k] >= 0) close(mux_out_fd[k]);
}
static int dh_start_slot(const char* host, int out_port, int want_slot){
    if(dh_inflight_host(host)) return 0;                  /* one dial per host at a time */
    int slot = -1; for(int i = 0; i < DH_MAX; i++) if(g_dh[i].pid <= 0){ slot = i; break; }
    if(slot < 0) return 0;
    int sp[2]; if(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0) return 0;
    pid_t pid = fork();
    if(pid < 0){ close(sp[0]); close(sp[1]); return 0; }
    if(pid == 0){
        close(sp[0]); g_in_dial_helper = 1;
        dh_drop_inherited_fds(slot);
        bmc_child_sandbox("p2p-outbound", 0, BMC_SB_FS_NON_WALLET);
        long long t_dial0 = dh_now_ms();
        dh_result_t r; memset(&r, 0, sizeof r);
        snprintf(g_dial_fail, sizeof g_dial_fail, "refused before dialing");   /* not the parent's last reason (2026-09-10: "timed out (10s)" after 1.4 s) */
        int fd = outbound_connect(host, 300, out_port);
        static unsigned char blob[DH_V2_BLOB_CAP];
        if(fd >= 0){
            r.ok = 1; r.wants_addrv2 = (unsigned char)g_peer_wants_addrv2; r.wtxidrelay = (unsigned char)g_peer_wtxidrelay;
            r.vlen = g_peer_version_len > 0 && g_peer_version_len <= 256 ? g_peer_version_len : 0;
            if(r.vlen) memcpy(r.vpayload, g_peer_version_payload, (size_t)r.vlen);
            /* the v2 session, if any, follows the struct: the parent imports it
             * against the same fd (2026-09-10; snapshot u lost every v2 helper leg) */
            if(bmc_v2_is_active(fd)){
                long n = bmc_v2_export(fd, blob, sizeof blob);
                if(n <= 0){ r.ok = 0; snprintf(r.why, sizeof r.why, "v2 session not exportable"); bmc_v2_close(fd); close(fd); fd = -1; }
                else r.v2_len = (unsigned long)n;
            }
        } else snprintf(r.why, sizeof r.why, "%s", dial_fail_reason());
        if(fd >= 0){ char pb[192]; dh_sock_probe(fd, pb, sizeof pb);
                     fprintf(stderr, "[dial-handoff] %s: helper hands fd over %lldms after the dial began (%s) %s\n",
                             host, dh_now_ms() - t_dial0, r.v2_len ? "v2" : "v1", pb); }
        struct iovec iov = { &r, sizeof r };
        char cbuf[CMSG_SPACE(sizeof(int))]; memset(cbuf, 0, sizeof cbuf);
        struct msghdr mh; memset(&mh, 0, sizeof mh); mh.msg_iov = &iov; mh.msg_iovlen = 1;
        if(fd >= 0){
            mh.msg_control = cbuf; mh.msg_controllen = sizeof cbuf;
            struct cmsghdr* cm = CMSG_FIRSTHDR(&mh); cm->cmsg_level = SOL_SOCKET; cm->cmsg_type = SCM_RIGHTS; cm->cmsg_len = CMSG_LEN(sizeof(int));
            memcpy(CMSG_DATA(cm), &fd, sizeof fd);
        }
        (void)!sendmsg(sp[1], &mh, 0);
        if(r.v2_len){ unsigned long off = 0; while(off < r.v2_len){ ssize_t w = write(sp[1], blob + off, r.v2_len - off); if(w <= 0) break; off += (unsigned long)w; } }
        secure_zero(blob, r.v2_len);   /* CRY-4: the session keys, handed over; this child lingers until the worker has the fd */
        /* Hold on until the worker has the fd: dh_poll writes one byte and
         * closes its end after the recvmsg, and the byte wakes this poll even
         * when another process still holds that end (2026-09-25; the close
         * alone did not, see dh_poll). On Darwin a socket passed with
         * SCM_RIGHTS arrives DEAD (EOF + HUP, its buffered bytes discarded)
         * when the sender exits before the receiver's recvmsg; the worker
         * collects results once per rotation, so exiting right after the
         * sendmsg delivered nearly every v1 leg dead -- the Mac Studio serve
         * storm (2026-09-24): "closed theirs (revents 0x11) after 0s" in the
         * install's own millisecond, each dead leg a dial-memory backoff,
         * the pool drained ("no dial candidate is free" x5866). v2 legs
         * survived only because the blob write above kept the helper alive
         * until the worker read it. Bounded by the worker's own give-up. */
        { struct pollfd hp = { sp[1], POLLIN, 0 }; poll(&hp, 1, (int)g_dh_timeout_ms); }
        _exit(0);
    }
    close(sp[1]);
    g_dh[slot].sp = sp[0]; g_dh[slot].pid = pid; g_dh[slot].net = leg_net_of(host); g_dh[slot].t0 = dh_now_ms(); g_dh[slot].want_slot = want_slot;
    snprintf(g_dh[slot].host, sizeof g_dh[slot].host, "%s", host);
    if(want_slot >= 0) fprintf(stderr, "[dial] %s: dialing in the background for leg %d (%s)\n", host, want_slot, bmc_net_name(g_dh[slot].net));
    else fprintf(stderr, "[dial] %s: dialing in the background (%s)\n", host, bmc_net_name(g_dh[slot].net));
    return 1;
}
/* ---- -privatebroadcast (Core v30): the worker's side -----------------------
 * The queue and the wire exchange are daemon/private_broadcast.c. Here: which
 * network and which address, one forked helper child per connection (the same
 * shape as the background dials above -- the child dials, runs the whole
 * inv/getdata/tx/ping/pong conversation and reports over a socketpair, so
 * the rotation loop never blocks on Tor), the reattempt clock, the "received
 * back from the network" check, the RPC snapshot and the abort op. */
static unsigned long long dl_pool_rng(void);
static void* txsub_pool(void);
static int   txsub_worker_ready(void);
extern const unsigned char* mpool_get(void* mp, const unsigned char txid[32], unsigned long* out_len);
typedef struct { int rc; char why[128]; } pbh_result_t;
typedef struct { pid_t pid; int sp; int tx_index; int peer_slot; long long t0; char host[128]; } pbh_slot_t;   /* 128: a "host:port" as mux_out_host holds it */
static pbh_slot_t g_pbh[PB_MAX_CONNECTIONS];
static long      g_pb_num_to_open = 0;          /* Core CConnman::PrivateBroadcast::m_num_to_open */
static long long g_pb_next_reattempt_s = 0;
static int       g_pb_dirty = 1;
static long      g_pb_sent = 0, g_pb_confirmed = 0, g_pb_received_back = 0, g_pb_given_up = 0;
static long long pb_wall_s(void){ return (long long)time(NULL); }
static int pbh_inflight(void){ int n = 0; for(int i = 0; i < PB_MAX_CONNECTIONS; i++) if(g_pbh[i].pid > 0) n++; return n; }
static int pb_reachable_now(void){ return dialer_net_reachable(BMC_NET_TORV3) || dialer_net_reachable(BMC_NET_I2P); }
/* a random routable address of `net` from the book, not a live leg, not banned */
static int pb_pick_addr(int net, bmc_addr_t* out){
    ab2_t* b = addr_book(); if(!b) return 0;
    long cnt = ab2_count(b), n = 0, chosen = -1;
    for(long i = 0; i < cnt; i++){
        ab2_rec_t r; if(!ab2_get(b, i, &r)) continue;
        if((int)r.a.net != net || !bmc_addr_is_routable(&r.a)) continue;
        n++;
        if((long)(dl_pool_rng() % (unsigned long long)n) == 0) chosen = i;   /* reservoir of one */
    }
    if(chosen < 0) return 0;
    ab2_rec_t r; if(!ab2_get(b, chosen, &r)) return 0;
    char hp[128]; if(!bmc_addr_to_string_port(hp, sizeof hp, &r.a)) return 0;
    for(int k = 0; k < mux_n_out; k++) if(mux_out_fd[k] >= 0 && !strcmp(mux_out_host[k], hp)) return 0;
    { char ip[128]; ctl_ip_only(hp, ip, sizeof ip); if(ctl_is_banned(ip)) return 0; }
    *out = r.a; return 1;
}
static int pbh_start(int tx_index, int peer_slot, const bmc_addr_t* a, const char* hp){
    const pb_tx_t* t = pb_queue_at(tx_index); if(!t) return 0;
    int slot = -1; for(int i = 0; i < PB_MAX_CONNECTIONS; i++) if(g_pbh[i].pid <= 0){ slot = i; break; }
    if(slot < 0) return 0;
    int sp[2]; if(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0) return 0;
    pid_t pid = fork();
    if(pid < 0){ close(sp[0]); close(sp[1]); return 0; }
    if(pid == 0){
        close(sp[0]); g_in_dial_helper = 1;
        bmc_child_sandbox("p2p-privbcast", 0, BMC_SB_FS_NON_WALLET);
        pbh_result_t r; memset(&r, 0, sizeof r);
        const char* why = "";
        int fd = dialer_connect_private(a, 60000, &why);
        if(fd < 0){ r.rc = -1; snprintf(r.why, sizeof r.why, "dial: %s", why); }
        else { r.rc = pb_exchange(fd, t->tx, t->len, t->txid, PB_CONN_LIFETIME_S, r.why, sizeof r.why); close(fd); }
        (void)!write(sp[1], &r, sizeof r);
        _exit(0);
    }
    close(sp[1]);
    g_pbh[slot].pid = pid; g_pbh[slot].sp = sp[0]; g_pbh[slot].tx_index = tx_index; g_pbh[slot].peer_slot = peer_slot; g_pbh[slot].t0 = pb_wall_s();
    snprintf(g_pbh[slot].host, sizeof g_pbh[slot].host, "%s", hp);
    fprintf(stderr, "[privbcast] connecting to %s (%s) to deliver one transaction\n", hp, bmc_net_name(a->net));
    return 1;
}
static void pbh_poll(void){
    for(int i = 0; i < PB_MAX_CONNECTIONS; i++){
        if(g_pbh[i].pid <= 0) continue;
        pbh_result_t r; memset(&r, 0, sizeof r);
        ssize_t n = recv(g_pbh[i].sp, &r, sizeof r, MSG_DONTWAIT);
        if(n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)){
            if(pb_wall_s() - g_pbh[i].t0 > PB_CONN_LIFETIME_S + 90){
                kill(g_pbh[i].pid, SIGKILL); r.rc = 0; snprintf(r.why, sizeof r.why, "helper gave up");
            } else continue;
        } else if(n != (ssize_t)sizeof r){ r.rc = 0; snprintf(r.why, sizeof r.why, "helper exited without a result"); }
        { int st; if(!dl_reap_bounded(g_pbh[i].pid, &st, 5000)) dl_kill_reap(g_pbh[i].pid, &st, "broadcast helper"); }
        close(g_pbh[i].sp); g_pbh[i].pid = 0; g_pbh[i].sp = -1;
        if(r.rc == 2){ pb_queue_mark_received(g_pbh[i].tx_index, g_pbh[i].peer_slot, pb_wall_s()); g_pb_sent++; g_pb_confirmed++;
            fprintf(stderr, "[privbcast] %s acknowledged the transaction (pong)\n", g_pbh[i].host); }
        else if(r.rc == 1){ g_pb_sent++; fprintf(stderr, "[privbcast] %s took the transaction but sent no pong (%s)\n", g_pbh[i].host, r.why[0] ? r.why : "timeout"); }
        else {
            /* Core: a private connection that closes without confirming asks for one more */
            pb_queue_unpick(g_pbh[i].tx_index, g_pbh[i].peer_slot);
            if(pb_queue_at(g_pbh[i].tx_index)) g_pb_num_to_open++;
            fprintf(stderr, "[privbcast] %s: %s -- will try another peer\n", g_pbh[i].host, r.why[0] ? r.why : "failed");
        }
        g_pb_dirty = 1;
    }
}
static void pb_publish(void){
    if(!g_node_status) return;
    pb_queue_snapshot((char*)g_node_status->pb_info, RPC_PB_INFO_CAP);
    __sync_synchronize(); g_node_status->pb_info_seq++;
    g_pb_dirty = 0;
}
/* one rotation of the driver: open what is owed, poll what is running,
 * notice what came back, reattempt what went stale, publish the snapshot */
static void pb_rotation(void){
    if(!g_cfg.privatebroadcast || !g_node_status) return;
    pbh_poll();
    /* received back from the network? our own submission never entered the
     * mempool, so a queued txid that is now in the pool arrived via a peer */
    if(txsub_worker_ready()){
        for(int i = 0; i < PB_MAX_TX; i++){
            const pb_tx_t* t = pb_queue_at(i); if(!t) continue;
            unsigned long l = 0;
            if(mpool_get(txsub_pool(), t->txid, &l)){
                long acks = pb_queue_remove(t->txid); g_pb_received_back++; g_pb_dirty = 1;
                if(acks >= 0 && acks < PB_NUM_PER_TX){ g_pb_num_to_open -= PB_NUM_PER_TX - acks; if(g_pb_num_to_open < 0) g_pb_num_to_open = 0; }
                fprintf(stderr, "[privbcast] received our privately broadcast transaction back from the network (%ld peer(s) had acknowledged it) -- stopping\n", acks);
            }
        }
    }
    if(!pb_queue_has_pending()) g_pb_num_to_open = 0;
    /* Core ReattemptPrivateBroadcast: every 2-3 min, stale entries are re-tested
     * against the mempool and re-broadcast, or dropped with the reason */
    long long now = pb_wall_s();
    if(g_pb_next_reattempt_s == 0) g_pb_next_reattempt_s = now + PB_REATTEMPT_MIN_S + (long long)(dl_pool_rng() % PB_REATTEMPT_JITTER_S);
    if(now >= g_pb_next_reattempt_s && txsub_worker_ready()){
        int st[PB_MAX_TX]; int ns = pb_queue_stale(now, st, PB_MAX_TX);
        for(int k = 0; k < ns; k++){
            const pb_tx_t* t = pb_queue_at(st[k]); if(!t) continue;
            extern long tx_accept_test_reason(void*, const unsigned char*, const unsigned char*, unsigned long, char*, unsigned long, unsigned long long*, unsigned long long*);
            char reason[128]; reason[0] = 0; unsigned long long fee = 0;
            long ok = tx_accept_test_reason(txsub_pool(), t->txid, t->tx, t->len, reason, sizeof reason, &fee, NULL);
            if(ok == 1){ g_pb_num_to_open++; fprintf(stderr, "[privbcast] reattempting broadcast of a stale transaction (%d peer(s) so far)\n", t->npeers); }
            else { fprintf(stderr, "[privbcast] giving up broadcast attempts: %s\n", reason[0] ? reason : "no longer acceptable"); pb_queue_remove(t->txid); g_pb_given_up++; }
            g_pb_dirty = 1;
        }
        g_pb_next_reattempt_s = now + PB_REATTEMPT_MIN_S + (long long)(dl_pool_rng() % PB_REATTEMPT_JITTER_S);
    }
    /* open what is owed */
    int bad = 0;
    while(g_pb_num_to_open > 0 && pbh_inflight() < PB_MAX_CONNECTIONS && pb_queue_has_pending() && bad < 8){
        int net = dialer_pb_pick_network();
        if(!net){ static long said; if(now - said > 300){ said = now; fprintf(stderr, "[privbcast] cannot open connections: neither Tor nor I2P is reachable\n"); } break; }
        bmc_addr_t a; if(!pb_pick_addr(net, &a)){ bad++; continue; }
        char hp[128]; bmc_addr_to_string_port(hp, sizeof hp, &a);
        int slot = -1; int ti = pb_queue_pick(hp, now, &slot);
        if(ti < 0) break;
        if(!pbh_start(ti, slot, &a, hp)){ pb_queue_unpick(ti, slot); break; }
        g_pb_num_to_open--; g_pb_dirty = 1;
    }
    if(g_pb_dirty) pb_publish();
}
/* one completed (or timed-out) helper per call: 1 = result in *out (fd_out >= 0 iff ok), 0 = nothing */
static int dh_poll(dh_result_t* out, int* fd_out, char* host_out, size_t hcap){
    for(int i = 0; i < DH_MAX; i++){
        if(g_dh[i].pid <= 0) continue;
        struct iovec iov = { out, sizeof *out };
        char cbuf[CMSG_SPACE(sizeof(int))]; memset(cbuf, 0, sizeof cbuf);
        struct msghdr mh; memset(&mh, 0, sizeof mh); mh.msg_iov = &iov; mh.msg_iovlen = 1; mh.msg_control = cbuf; mh.msg_controllen = sizeof cbuf;
        memset(out, 0, sizeof *out);
        ssize_t n = recvmsg(g_dh[i].sp, &mh, MSG_DONTWAIT);
        if(n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)){
            if(dh_now_ms() - g_dh[i].t0 > g_dh_timeout_ms){
                fprintf(stderr, "[dial] %s: background dial gave up after %llds\n", g_dh[i].host, g_dh_timeout_ms / 1000);
                { int st; dl_kill_reap(g_dh[i].pid, &st, "dial helper"); }
                close(g_dh[i].sp); g_dh[i].pid = 0; g_dh[i].sp = -1; g_dh_last_slot = g_dh[i].want_slot;
                out->ok = 0; snprintf(out->why, sizeof out->why, "timeout"); *fd_out = -1;
                snprintf(host_out, hcap, "%s", g_dh[i].host);
                return 1;
            }
            continue;
        }
        *fd_out = -1;
        g_dh_v2_len = 0;
        if(n == (ssize_t)sizeof *out && out->ok){
            for(struct cmsghdr* cm = CMSG_FIRSTHDR(&mh); cm; cm = CMSG_NXTHDR(&mh, cm))
                if(cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS){ memcpy(fd_out, CMSG_DATA(cm), sizeof(int)); break; }
            if(*fd_out < 0) out->ok = 0;
            else { char pb[192]; dh_sock_probe(*fd_out, pb, sizeof pb);
                   fprintf(stderr, "[dial-handoff] %s: worker received fd %d %lldms after the dial began %s\n",
                           g_dh[i].host, *fd_out, dh_now_ms() - g_dh[i].t0, pb); }
            if(out->ok && out->v2_len){                     /* the session bytes follow; the child wrote them right after the struct */
                if(out->v2_len > DH_V2_BLOB_CAP){ out->ok = 0; snprintf(out->why, sizeof out->why, "v2 session too large"); }
                else { unsigned long off = 0; struct pollfd pf = { g_dh[i].sp, POLLIN, 0 };
                       while(off < out->v2_len){ if(poll(&pf, 1, 2000) <= 0) break; ssize_t r = read(g_dh[i].sp, g_dh_v2_blob + off, out->v2_len - off); if(r <= 0) break; off += (unsigned long)r; }
                       if(off == out->v2_len) g_dh_v2_len = off; else { secure_zero(g_dh_v2_blob, off); out->ok = 0; snprintf(out->why, sizeof out->why, "v2 session truncated on the socketpair"); } }
                if(!out->ok && *fd_out >= 0){ close(*fd_out); *fd_out = -1; }
            }
        } else if(n != (ssize_t)sizeof *out){ out->ok = 0; snprintf(out->why, sizeof out->why, "helper exited without a result"); }
        /* Tell the helper it may go: one byte, THEN the close (2026-09-25). The close alone
         * wakes it only if no other process holds this end, and any child the worker forks
         * while the dial is in flight -- a pass helper for a block announced mid-dial, on
         * mainnet -- inherits it. The helper then slept on, and the reap below sat out its
         * full 5 s in the worker's rotation ("worker received" 13:56:00.233, "leg replaced"
         * 13:56:05.283). A byte is POLLIN whoever else holds the socket. NOSIGNAL: a helper
         * already gone must not SIGPIPE the worker. Pinned by tests/test_dialhelper.c 1e. */
        (void)!send(g_dh[i].sp, "k", 1, MSG_NOSIGNAL | MSG_DONTWAIT);
        close(g_dh[i].sp);
        { int st; if(!dl_reap_bounded(g_dh[i].pid, &st, 5000)) dl_kill_reap(g_dh[i].pid, &st, "dial helper"); }
        g_dh[i].pid = 0; g_dh[i].sp = -1; g_dh_last_slot = g_dh[i].want_slot;
        snprintf(host_out, hcap, "%s", g_dh[i].host);
        return 1;
    }
    return 0;
}
/* install a helper-dialled leg exactly as the inline fill does */
static int dh_install_leg(const char* host, int fd, const dh_result_t* r){
    for(int k = 0; k < mux_n_out; k++) if(mux_out_fd[k] >= 0 && !strcmp(mux_out_host[k], host)){ secure_zero(g_dh_v2_blob, g_dh_v2_len); g_dh_v2_len = 0; close(fd); return 0; }   /* already a leg (CRY-4: its session copy goes too) */
    if(r->v2_len){                                     /* the helper's v2 session: ours now, before the first write (2026-09-10) */
        if(g_dh_v2_len != r->v2_len || !bmc_v2_import(fd, g_dh_v2_blob, g_dh_v2_len)){
            fprintf(stderr, "[dial] %s: the helper's v2 session could not be imported -- leg not installed\n", host);
            secure_zero(g_dh_v2_blob, g_dh_v2_len);
            g_dh_v2_len = 0; close(fd); return 0;
        }
        secure_zero(g_dh_v2_blob, g_dh_v2_len);   /* CRY-4: imported; the copy goes */
        g_dh_v2_len = 0;
    }
    g_peer_version_len = r->vlen; if(r->vlen) memcpy(g_peer_version_payload, r->vpayload, (size_t)r->vlen);
    /* The two things outbound_connect_raw does with the peer's version that a
     * helper child cannot keep (2026-10-04): the helper never writes the
     * address book (a fork's copy would vanish), and its self-address vote
     * died with it -- so every helper-dialed peer (every re-dial and top-up
     * since 2026-09-10) kept services=1, which reads as "no v2" at the next
     * dial, and only the boot fill could ever teach us our own address. */
    { unsigned long long svc = 0;
      if (r->vlen >= 12) memcpy(&svc, r->vpayload + 4, 8);
      if (svc){
          bmc_addr_t pa;
          if (bmc_addr_from_string_port(&pa, host, (unsigned short)g_chainp->default_port)){
              ab2_t* b = addr_book();
              if (b) ab2_add(b, &pa, svc, (unsigned)time(NULL));
          }
      }
      extern void addrself_note_peer_view(const unsigned char*, long);
      addrself_note_peer_view(r->vpayload, r->vlen); }
    g_peer_wants_addrv2 = r->wants_addrv2;
    g_peer_wtxidrelay = r->wtxidrelay;
    txrelay_fd_set_wtxid(fd, r->wtxidrelay);   /* BIP339, negotiated in the helper's handshake */
    int s = g_dh_last_slot; g_dh_last_slot = -1;
    if(s >= 0 && s < mux_n_out && mux_out_fd[s] < 0){                       /* a re-dial: the leg it was for is still down */
        snprintf(mux_out_host[s], sizeof mux_out_host[s], "%s", host);
        mux_out_fd[s] = fd; txrelay_leg_reset(fd); leg_note_installed(s);
        mux_out_kind[s] = host_is_block_only(host) ? LEG_BLOCK_ONLY : LEG_FULL; mux_out_cmpct[s] = 0;
        mux_out_wants_v2[s] = r->wants_addrv2;
        anchor_locator(mux_out_loc[s]); mux_out_nextretry[s] = 0;
        fprintf(stderr,"[mux:%d] leg replaced: connected next pool peer %s (fd %d) addrv2=%d wtxid=%d [background dial]\n", s, host, fd, (int)r->wants_addrv2, (int)r->wtxidrelay);
        rpc_fill_peer_slot(s, host);
        rpc_note_peer_socket(s, fd);
        return 1;
    }
    /* H-11: tear down imported BIP324 v2 state before closing fd so a future
     * socket reusing this fd never inherits a dead peer's cipher state. */
    if(mux_n_out >= MUX_MAX_OUT){ bmc_v2_close(fd); close(fd); return 0; }
    snprintf(mux_out_host[mux_n_out], sizeof mux_out_host[mux_n_out], "%s", host);
    mux_out_fd[mux_n_out] = fd; leg_note_installed(mux_n_out);
    mux_out_kind[mux_n_out] = host_is_block_only(host) ? LEG_BLOCK_ONLY : LEG_FULL;   /* CC-4 */ mux_out_cmpct[mux_n_out] = 0;
    mux_out_wants_v2[mux_n_out] = r->wants_addrv2;
    mux_out_peer[mux_n_out] = 0;
    anchor_locator(mux_out_loc[mux_n_out]);
    mux_out_nextretry[mux_n_out] = 0;
    { char pv[256]; format_peer_version_info(pv, sizeof pv);
      fprintf(stderr, "[dl] filled outbound %d = %s (fd %d) %s addrv2=%d wtxid=%d [background dial]\n", mux_n_out, host, fd, pv, (int)r->wants_addrv2, (int)r->wtxidrelay); }
    rpc_fill_peer_slot(mux_n_out, host);
    rpc_note_peer_socket(mux_n_out, fd);
    mux_n_out++;
    return 1;
}
static int legs_on_net(int net){ int n = 0; for(int k = 0; k < mux_n_out; k++) if(mux_out_fd[k] >= 0 && leg_net_of(mux_out_host[k]) == net) n++; return n; }
static int legs_anon(void){ int n = 0; for(int k = 0; k < mux_n_out; k++) if(mux_out_fd[k] >= 0 && leg_is_anon_net(leg_net_of(mux_out_host[k]))) n++; return n; }

/* The dial gate (2026-09-24, from bmc_osx 5e71979a). The candidate loop in
 * mux_next_peer marked a host `held` -- under dial-memory backoff, already
 * carried by another live leg, or an anonymity net whose dials belong to the
 * helper -- and then, with no free candidate found, dialled peers[p] ANYWAY:
 * nothing sat between the loop and the dial. With a one-host pool that is
 * every pass. The osx mainnet deploy (2026-09-14) named a peer's RPC port in
 * connect=; TCP completed, the peer hung up at once, and the node re-dialled
 * it 8,986 times in 33 minutes (4.5/s) while the dial memory answered NO.
 *
 * Two rules, both Core's:
 *   - no free candidate, no dial this pass: the slot stays down and the
 *     caller's retry stamp drives the next look (addrman does not offer an
 *     address under backoff because the pool is small);
 *   - a connect=/addnode= peer is exempt from the dial memory -- Core does
 *     not gate manual connections on addrman's try times -- but re-dialled
 *     no faster than Core re-dials it (CONNECT_/ADDNODE_RETRY_FLOOR_MS),
 *     stamped here because several callers zero their own stamp on the way
 *     in ("re-dial on the next rotation"), a crashed pass helper among them. */
static long long g_leg_manual_next_dial[MUX_MAX_OUT];
/* a refusal is logged once per slot per minute: in exactly the storm this
 * gate stops, callers ask several times a second (osx: "no dial candidate
 * is free" x5,866) */
static long long g_mux_refuse_logged[MUX_MAX_OUT];
static int mux_refuse_log_due(int i){
    long long now = dh_now_ms();
    if(now - g_mux_refuse_logged[i] < 60000) return 0;
    g_mux_refuse_logged[i] = now; return 1;
}

/* Is peers[p] free for slot i to dial? Not on an anonymity net (the helper
 * dials those), not under dial-memory backoff unless it is a manual peer,
 * and not a host another live leg already holds. */
static int mux_candidate_free(int i, const char* host){
    char me[128]; ctl_ip_only(host, me, sizeof me);
    if(leg_is_anon_net(leg_net_of(host))) return 0;
    int is_manual = node_config_is_manual(me);
    if(g_dialmem && !is_manual && !dialmem_allowed(g_dialmem, host, dialmem_now())) return 0;
    unsigned my_grp = is_manual ? 0u : netgroup_of_hostport(host);
    for(int k = 0; k < mux_n_out; k++){
        if(k == i || mux_out_fd[k] < 0) continue;
        char other[128]; ctl_ip_only(mux_out_host[k], other, sizeof other);
        if(me[0] && !strcmp(me, other)) return 0;
        /* Anti-eclipse: enforce netgroup / ASMap diversity across automatic
         * outbound legs (Core never opens two automatic outbound connections
         * to the same /16, IPv6 /32, or ASN). */
        if(!is_manual && my_grp != 0u && !node_config_is_manual(other)){
            unsigned ogrp = netgroup_of_hostport(mux_out_host[k]);
            if(ogrp != 0u && ogrp == my_grp) return 0;
        }
    }
    return 1;
}
/* 2026-10-10: the redial pool is refreshed from the book when it runs dry.
 * Every pool a slot redials from was sampled ONCE, when the worker started
 * -- 64 addresses of the book's 3,401 dialable on mainnet. As they went into
 * dial backoff or were held by other legs, slots found no free candidate
 * ("no dial candidate is free", 15,517 lines) and the node ran on 6-8 of
 * its 10-11 outbound legs for hours. Core picks every outbound from its
 * whole table. So when the caller's pool has nothing free, a second pool,
 * sampled fresh from the book, is tried with the same gates. It is re-drawn
 * at most every MUX_RESAMPLE_MS, and never under connect= (those are the
 * only peers). The callers' pools are left alone: some are connect= lists
 * and anchors, and mux_out_peer[] indexes them. */
#ifndef MUX_RESAMPLE_MS
#define MUX_RESAMPLE_MS (5 * 60 * 1000LL)
#endif
#define DL_POOL_SLOT 80   /* a pool entry, "host:port": why 80, with dl_pool_from_book below */
static char g_mux_fresh[64][DL_POOL_SLOT]; static int g_mux_fresh_n = 0, g_mux_fresh_cur = 0;
static long long g_mux_fresh_at = 0;   /* when it was drawn (0 = never) */
long g_mux_resamples = 0;              /* test seam: draws taken */
static int dl_pool_from_book(void* ab, char out[][DL_POOL_SLOT], int nitems);
static const char* mux_fresh_pick(int i){
    if(g_cfg.connect_only) return NULL;
    long long now = dh_now_ms();
    for(int pass = 0; pass < 2; pass++){
        for(int t = 0; t < g_mux_fresh_n; t++){
            int q = (g_mux_fresh_cur + t) % g_mux_fresh_n;
            if(mux_candidate_free(i, g_mux_fresh[q])){ g_mux_fresh_cur = (q + 1) % g_mux_fresh_n; return g_mux_fresh[q]; }
        }
        if(pass || (g_mux_fresh_at && now - g_mux_fresh_at < MUX_RESAMPLE_MS) || !addr_book()) return NULL;
        g_mux_fresh_n = dl_pool_from_book(NULL, g_mux_fresh, 64); g_mux_fresh_cur = 0;
        g_mux_fresh_at = now; g_mux_resamples++;
        fprintf(stderr, "[mux] the dial pool has no free candidate: %d address(es) sampled fresh from the book\n", g_mux_fresh_n);
    }
    return NULL;
}
/* The host slot i dials next: the caller's pool, rotating from the slot's
 * pointer, else the fresh pool. NULL when neither has a free candidate. */
static const char* mux_pick_host(int i, const char* peers[], int pool_len){
    int p = (mux_out_peer[i]+1) % (pool_len>0?pool_len:1);
    for(int tries = 0; tries < pool_len; tries++){
        if(mux_candidate_free(i, peers[p])){ mux_out_peer[i] = p; return peers[p]; }
        p = (p + 1) % (pool_len > 0 ? pool_len : 1);
    }
    mux_out_peer[i] = p;
    return mux_fresh_pick(i);
}
static void mux_next_peer(int i, const char* peers[], int pool_len, int out_port){
    /* 2026-09-17: this used to drop a LIVE leg silently -- the slot changed
     * hands and the log said nothing, so the departure had no owner. Every
     * caller that already named its reason has closed the leg before it gets
     * here (mux_out_fd < 0), so this line only ever fires for a path that
     * forgot to: it names itself rather than vanishing. */
    if(mux_out_fd[i]>=0) leg_close_ours(i, "redial-unlabelled", "the slot was rotated to the next pool peer without a named reason");
    /* leg_close_ours closed it. (It declines only inside a pass child, and a
     * pass child never rotates a slot -- the parent replays from the report.) */
    /* setnetworkactive false: leave the slot dead rather than re-dialing.
     * This is the ONE place outbound legs are established, so gating here
     * gates every reconnect -- a toggle that only dropped the current legs
     * would be undone by the next rotation. */
    if(g_node_status && !g_node_status->net_active) return;
    /* rotate to the next seed in the pool (wrap); avoids hammering the same
     * dead host -- and never onto a host another live leg already holds:
     * each leg rotates its own pointer, so two legs could land on one peer
     * (deploy g, 2026-09-01: legs 1 and 2 both on 108.245.166.132). Compared
     * by HOST, so a book carrying one peer under two ports still yields one
     * leg. The gates: mux_candidate_free. */
    const char* host = mux_pick_host(i, peers, pool_len);
    if(!host){
        if(mux_refuse_log_due(i)) fprintf(stderr,"[mux:%d] no dial candidate is free (backoff / already held / anonymity net) -- the leg stays down\n", i);
        return;
    }
    /* a banned peer is not dialed. Checked HERE for the same reason: this is
     * the only path to a new outbound leg. */
    { char ip[128]; ctl_ip_only(host, ip, sizeof ip);
      if(ctl_is_banned(ip)){
          fprintf(stderr,"[mux:%d] %s is banned -- not dialing\n", i, host);
          return;
      } }
    /* the manual-peer retry floor: at most one dial per slot per floor */
    { char ip[128]; ctl_ip_only(host, ip, sizeof ip);
      int kind = node_config_manual_kind(ip);
      if(kind){
          long long now = dh_now_ms(), floor_ms = kind == 2 ? CONNECT_RETRY_FLOOR_MS : ADDNODE_RETRY_FLOOR_MS;
          if(now < g_leg_manual_next_dial[i]){
              if(mux_refuse_log_due(i))
                  fprintf(stderr,"[mux:%d] %s (%s) was dialled less than %.1fs ago -- the next dial waits %.1fs\n",
                          i, ip, kind == 2 ? "connect=" : "addnode=", floor_ms/1000.0, (g_leg_manual_next_dial[i] - now)/1000.0);
              return;
          }
          g_leg_manual_next_dial[i] = now + floor_ms;
      } }
    /* 2026-09-10: in a helper, never inline (Core's loop never blocks on a
     * connect). The leg stays down until the helper lands; dh_install_leg
     * fills THIS slot. One helper per slot; the caller's backoff stamp keeps
     * the slot from asking again before the helper has answered. */
    if(dh_inflight_for(i)) return;
    if(!dh_start_slot(host, out_port, i)) fprintf(stderr,"[mux:%d] no dial helper free for %s -- the leg stays down until the next retry\n", i, host);
}

/* ---- per-leg sync wall-clock budget (accept-starve fix, t_7ea57703) ----
 * serve_mux runs ONE poll() loop that services inbound accepts AND the
 * outbound legs INLINE. If a single outbound node_sync pass blocks for a long
 * time (far-behind store / slow seed building a large getheaders catch-up),
 * the loop never returns to poll(), so inbound connections sit in the kernel
 * accept backlog un-accepted and the version handshake never starts -- every
 * inbound probe times out. We bound each leg's sync wall-clock: arm a short
 * SIGALRM around node_sync; if it fires we know the pass was interrupted (the
 * socket may hold a partially-read frame), so we DROP and re-dial a rotated
 * seed (re-using mux_next_peer) and let the next rotation continue the catch-up
 * from the freshly-anchored stored tip. A caught-up node completes node_sync
 * in well under the budget, so it is never interrupted and small-store
 * behavior (test_outbound_mux) is unchanged. */

/* Execute ONE bounded outbound sync pass on leg i. Returns the # blocks stored
 * this pass (as do_outbound_sync) -- but keeps the loop responsive by capping
 * the wall-clock. On budget expiry the leg is dropped and re-dialed (its fd may
 * be mid-frame after the EINTR). Caller still enforces its own re-dial
 * back-off; here we always allow the interrupt-driven redial so catch-up is
 * never blocked behind a stuck leg. */
static long do_outbound_sync_bounded(int i, const char* peers[], int pool_len, int out_port){
    struct sigaction sa, old;
    memset(&sa,0,sizeof sa); sa.sa_handler=mux_budget_alarm; sigemptyset(&sa.sa_mask);
    sigaction(SIGALRM,&sa,&old);
    mux_sync_budget_fired = 0;
    mux_budget_fd = mux_out_fd[i];
    alarm((unsigned)MUX_SYNC_BUDGET_SECS < 1 ? 1 : (unsigned)MUX_SYNC_BUDGET_SECS);
    long n = do_outbound_sync(i);
    alarm(0);                                   /* disarm; return 0 leftover already fired */
    mux_budget_fd = -1;
    sigaction(SIGALRM,&old,NULL);
    if(mux_sync_budget_fired){
        /* The budget alarm interrupted node_sync. The leg's socket may hold a
         * partially-read frame after the EINTR, so it is NOT safe to keep
         * syncing on it -- drop and re-dial a rotated seed. do_outbound_sync
         * already re-anchored the locator at the (possibly advanced) stored
         * tip, so the next pass continues exactly where this one stopped. */
        { char d[96]; snprintf(d, sizeof d, "the inline pass exceeded the %gs serve budget; the socket may hold a partial frame", MUX_SYNC_BUDGET_SECS);
          leg_close_ours(i, "sync-budget", d); }
        mux_next_peer(i, peers, pool_len, out_port);
    }
    return n;
}

