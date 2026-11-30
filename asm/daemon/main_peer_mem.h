/* asm/daemon/main_peer_mem.h -- extracted from daemon/main.c (v0.3.0 modularization)
 * Known-good peer memory (peers.good) with EMA speed ranking and book sampling. */
/* ---- known-good peer memory (peers.good) ---------------------------------
 * The address book records that an IP was SEEN, never that it was any use.
 * So every boot re-probed ~2,000 aged entries, kept whichever ~4% happened to
 * answer, and threw away the hard-won knowledge of which peers actually
 * delivered blocks -- the ones that worked last run got no preference at all
 * over long-dead entries. Persist the peers that really produced blocks and
 * try them FIRST next time.
 *
 * Deliberately a plain newline-separated IP text file: it is tiny, trivially
 * inspectable, and a corrupt/missing one degrades to exactly the old
 * behaviour (probe the book) rather than breaking startup. */
/* A pool slot must hold the LONGEST entry. The pool carries "host:port"
 * since the port had to survive the trip from the book, and an onion name is
 * 62 chars -- "<onion>:65535" is 68, so the old 64 truncated every Tor peer
 * to "<onion>:", undialable and still burning a slot. */
/* DL_POOL_SLOT is 80 (defined with the dial pool, above) */
/* The pool's entries are "host:port" ("[v6]:port" for IPv6/CJDNS). Every
 * consumer that used to inet_pton() a bare host MUST split first -- three of
 * them did not, and the node came up with zero outbound legs and skipped its
 * boot catch-up on every restart (2026-08-28 pre-deploy review, caught
 * before this reached the live node). */
/* the IPv4 of a pool entry (0 if it is not a dialable v4), and its port */
static unsigned pool_ipv4(const char* entry, int* port){
    bmc_addr_t a;
    if(!bmc_addr_from_string_port(&a, entry, 0) || a.net != BMC_NET_IPV4) return 0;
    if(port && a.port) *port = a.port;
    unsigned ip; memcpy(&ip, a.addr, 4); return ip;
}
#define DL_GOODPEERS_FILE "peers.good"
#define DL_GOODPEERS_MAX  256

/* EMA speed file format (PEER_PLAN item 4): "ip\t<ema_kbps>" -- int kilobits
 * per second, rounded (0 allowed, meaning "we knew this peer but never saw
 * it pull weight"). ema_kbps/1000.0 == bytes/s exactly. dl_load_good_peers
 * ALSO accepts the legacy bare-ip form (old files stay valid, no header
 * change); ema_out[i] is then 0 for those entries, which downstream means
 * "no speed knowledge -- plain rotation", i.e. exactly today's behaviour. */
static int dl_load_good_peers_ema(char (*out)[DL_POOL_SLOT], double* ema_out, int cap){
    FILE* f = fopen(DL_GOODPEERS_FILE, "r");
    if(!f) return 0;
    int n=0; char line[256];
    while(n<cap && fgets(line,sizeof line,f)){
        size_t L=strlen(line);
        while(L && (line[L-1]=='\n'||line[L-1]=='\r')) line[--L]=0;
        if(!L) continue;
        char* tab = strchr(line,'\t');
        double ema = 0.0;
        if(tab){
            *tab = 0;
            char* end = NULL;
            double v = strtod(tab+1, &end);        /* kilobits/s on this line */
            if(!end || end==tab+1 || v<0.0) v = 0.0;
            ema = v/1000.0;                        /* -> bytes/s */
        }
        struct in_addr t;
        if(inet_pton(AF_INET,line,&t)!=1) continue;   /* ignore junk lines (ip:port is not a bare IPv4 -- same rule as the pre-EMA loader: the pool keeps the entry string, the dial paths parse the port themselves via dlc_parse_peer) */
        snprintf(out[n],sizeof out[n],"%s",line);
        if(ema_out) ema_out[n]=ema;
        n++;
    }
    fclose(f);
    return n;
}
/* Written atomically (tmp+rename) so a crash mid-write cannot leave a
 * truncated list that silently shrinks the next boot's head start.
 *
 * IMPORTANT: log_ts.h (included at the top of this file) #defines `fprintf`
 * into its stderr-timestamping wrapper for the whole TU, and that wrapper is
 * stream-agnostic -- `fprintf(f,...)` on a DATA file gets a wall-clock
 * prefix stamped onto every line. peers.good is data, not a log: a prefixed
 * line fails inet_pton on load, so the entire list silently stops loading
 * (this is why the write path below builds each line with snprintf into a
 * buffer and uses fputs -- plain fprintf(f,...) here wrote
 * "2026-09-04 14:47:38.341 6.6.6.6\\t..." and every boot lost its memory). */
static void dl_save_good_peers_ema(char (*peers)[DL_POOL_SLOT], const double* ema_bps, int n){   /* stride must match the caller's good[][] (was [][64]: read the wrong entries -- 2026-09-02) */
    if(n<=0) return;
    FILE* f = fopen(DL_GOODPEERS_FILE ".tmp","w");
    if(!f) return;
/* NOTE: log_ts.h (included above) #defines fprintf -> its stderr-timestamping
 * wrapper for the rest of this TU. A data file is not a log: use fputs with
 * an explicit buffer so peers.good lines never grow a timestamp prefix (a
 * prefixed line silently fails inet_pton and the whole file loads as empty).
 * It is also -Werror=format-nonliteral safe, unlike an fprintf(f,fmt) pass-
 * through. */
#define DL_GOOD_LINE 256
    for(int i=0;i<n && i<DL_GOODPEERS_MAX;i++){
        char ln[DL_GOOD_LINE];
        /* Load side divides by 1000 to recover bytes/s (dl_load_good_peers_ema),
         * so the stored integer is bytes/s * 1000 -- the label "kbps" in
         * PEER_PLAN means the value at that scale, not bits. Rounding, 0
         * allowed (written as a bare ip). Built via snprintf+fputs because
         * log_ts.h redefines fprintf TU-wide as a stderr timestamping
         * wrapper: a formatted write to this FILE* would prefix every line
         * with a timestamp and silently poison next boot's parse. */
        double bps = (ema_bps && ema_bps[i] > 0.0) ? ema_bps[i] : 0.0;
        long kbits = (bps > 0.0) ? (long)(bps*1000.0 + 0.5) : 0;
        if(kbits>0) snprintf(ln,sizeof ln,"%.*s\t%ld\n",DL_POOL_SLOT-32,peers[i],kbits);
        else       snprintf(ln,sizeof ln,"%.*s\n",DL_POOL_SLOT-1,peers[i]);
        fputs(ln,f);
    }
    fflush(f); fsync(fileno(f)); fclose(f);
    rename(DL_GOODPEERS_FILE ".tmp", DL_GOODPEERS_FILE);
    fprintf(stderr,"[dlc] recorded %d known-good peer(s) for next boot\n", n<DL_GOODPEERS_MAX?n:DL_GOODPEERS_MAX);
}

/* Claim-order chooser (PEER_PLAN item 4): "the fastest peer nobody holds".
 * One linear scan over live[] (nlive<=2048) picks the HIGHEST-EMA
 * unclaimed/unbanned peer; ties broken by lowest index so the choice is
 * deterministic. When no ema is given -- or every candidate's ema is 0, the
 * fresh-sync case where the parent's 10s tick has never populated anything
 * -- this falls back to EXACTLY the old (slot+a)%nlive rotation, so a run
 * with no speed knowledge behaves as today. The caller's loop runs this per
 * attempt and keeps doing CAS claims, so a lost race simply re-asks and the
 * now-claimed top peer drops out of the scan.
 *
 * `bar` (2026-09-07): the boundary-rotation bar, half the pool median, or 0
 * when unknown. Without it, a worker that had just dropped a slow peer at a
 * chunk boundary got the SAME peer back: every never-tried peer has ema 0,
 * so the highest-ema rule ranked the known-slow one above all of them, and
 * a scratch node rotated 269 times among the same 16 addresses in five
 * minutes with its mean slot rate never moving. With a bar, the order is:
 * the fastest measured peer AT OR ABOVE the bar; else someone never tried;
 * else the fastest measured peer even below the bar (never stall); else the
 * plain rotation. bar 0 is exactly the old rule. */
#define DLC_EMA_DEAD_MARK 1.0   /* dlc_ema_after_failure's mark for "tried, delivered nothing" (bytes/s) */
static int dlc_pick_peer(int nlive, int slot, const volatile double* ema,
                         const volatile int* claimed, const volatile int* banned, double bar){
    if(ema){
        int best=-1; double bv=0.0;
        for(int a=0;a<nlive;a++){
            int idx=(slot+a)%nlive;
            if(banned[idx]||claimed[idx]) continue;
            double v=ema[idx];
            if(v>bv){ bv=v; best=idx; }
        }
        /* 2026-09-09 (run 19, stalled at block 560): a peer whose only
         * history is failure carries the dead mark (1.0, or less after more
         * failures) and must never clear a bar -- not even the unknown bar
         * (0) of a fresh sync, where it outranked every untried peer and two
         * workers went back 200 times to the two peers that closed on them. */
        if(best>=0 && bv > DLC_EMA_DEAD_MARK && (bar<=0.0 || bv>=bar)) return best;   /* someone has MEASURED speed, and it clears the bar */
        if(best>=0){                                          /* the best known is under the bar: prefer someone untried */
            for(int a=0;a<nlive;a++){
                int idx=(slot+a)%nlive;
                if(banned[idx]||claimed[idx]) continue;
                if(ema[idx]<=0.0) return idx;
            }
            return best;                                      /* nobody untried: the best there is, rather than no peer */
        }
    }
    for(int a=0;a<nlive;a++){                       /* rotation, identical to the pre-EMA loop:
                                                     * banned and claimed both skip */
        int idx=(slot+a)%nlive;
        if(banned[idx]) continue;                   /* already proved itself useless this run */
        if(claimed[idx]) continue;
        return idx;
    }
    return -1;                                      /* exhausted */
}

/* The dial pool, sampled ACROSS NETWORKS. The book is appended in the order
 * addresses were learned, so "the first 64 dialable entries" was 64 IPv4
 * peers every time: with 2,580 onion and 409 I2P entries in the book the
 * node never dialled either (2026-08-31). Core's addrman picks at random
 * and diversifies by network; this does the same in two passes: a reservoir
 * sample per reachable network, then a layout that gives every reachable
 * network a quota and interleaves them so the rotation (mux_next_peer,
 * feelers, top-ups all walk this pool in order) reaches an onion or I2P
 * peer within a few dials -- while the FIRST slots stay mostly clearnet,
 * because the boot dials are sequential and an anonymity-network circuit
 * takes seconds to build. */
static unsigned long long dl_pool_rng_state;
void dl_pool_test_seed(unsigned long long s){ dl_pool_rng_state = s ? s : 1; }
static unsigned long long dl_pool_rng(void){
    if(!dl_pool_rng_state){
        struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
        dl_pool_rng_state = ((unsigned long long)ts.tv_sec << 32) ^ (unsigned long long)ts.tv_nsec ^ ((unsigned long long)getpid() << 17) ^ 0x9E3779B97F4A7C15ULL;
    }
    unsigned long long x = dl_pool_rng_state; x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    return dl_pool_rng_state = x;
}
#define DL_POOL_NNET 5
#define DL_POOL_V4_WINDOW  4096   /* clearnet candidates: the first entries of the book (see dl_pool_from_book) */
#define DL_POOL_RESERVOIR 8192   /* per-network sample: clearnet must be able to fill the largest catch-up pool (bmc.peerpool <= 8192) */
static int dl_pool_net_slot(int net){
    switch(net){ case BMC_NET_IPV4: return 0; case BMC_NET_IPV6: return 1; case BMC_NET_TORV3: return 2;
                 case BMC_NET_I2P: return 3; case BMC_NET_CJDNS: return 4; default: return -1; }
}
static int dl_pool_from_book(void* ab, char out[][DL_POOL_SLOT], int nitems){
    (void)ab;
    ab2_t* b = addr_book(); if(!b) return 0;
    long cnt = ab2_count(b);
    /* pass 1: a uniform random sample (reservoir) of dialable entries per network */
    static long res[DL_POOL_NNET][DL_POOL_RESERVOIR]; long seen[DL_POOL_NNET] = {0}, have[DL_POOL_NNET] = {0};
    for(long i = 0; i < cnt; i++){
        ab2_rec_t r; if(!ab2_get(b, i, &r)) continue;
        int k = dl_pool_net_slot(r.a.net); if(k < 0) continue;
        /* Clearnet comes from the HEAD of the book only. The book carries no
         * tried/new distinction and gossip refreshes last_seen, so recency
         * cannot tell a once-connected peer from an address a stranger
         * claimed; but the head is the migrated, once-connected set and
         * gossip appends behind it. A uniform sample over all 17k IPv4
         * entries drew mostly dead addresses and odd ports -- one live leg in
         * five minutes (2026-09-01 02:20). */
        if(k == 0 && i >= DL_POOL_V4_WINDOW) continue;
        if(!dialer_net_reachable(r.a.net)) continue;      /* stays in the book, never in the pool */
        if(!bmc_addr_is_routable(&r.a)) continue;
        long n = seen[k]++;
        if(have[k] < DL_POOL_RESERVOIR){ res[k][have[k]++] = i; }
        else { long j = (long)(dl_pool_rng() % (unsigned long long)(n + 1)); if(j < DL_POOL_RESERVOIR) res[k][j] = i; }
    }
    /* shuffle each sample: a reservoir smaller than the network's population
     * holds its elements in book order, and a small deployment would then
     * dial the head of the file forever -- the very thing this replaces */
    for(int k = 0; k < DL_POOL_NNET; k++)
        for(long i = have[k] - 1; i > 0; i--){ long j = (long)(dl_pool_rng() % (unsigned long long)(i + 1)); long t = res[k][i]; res[k][i] = res[k][j]; res[k][j] = t; }
    /* pass 2: quotas -- a floor for every reachable network with anything in
     * the book, the rest clearnet. Onion gets the biggest share: it is the
     * network with the most peers and the one that costs nothing to run. */
    long quota[DL_POOL_NNET] = {0};
    /* The anonymity-network shares are FLOORS sized for the 64-slot leg
     * pool (ipv6 8, onion 12, i2p 6, cjdns 3), not proportions: the 512-slot
     * catch-up pool feeds a throughput-critical parallel downloader, and
     * scaling the floors with it made a quarter of that pool Tor circuits. */
    long want[DL_POOL_NNET] = { 0, 8, 12, 6, 3 };
    if(nitems < 64) for(int k = 1; k < DL_POOL_NNET; k++) want[k] = want[k] * nitems / 64;
    long taken = 0;
    for(int k = 1; k < DL_POOL_NNET; k++){ quota[k] = want[k] < have[k] ? want[k] : have[k]; taken += quota[k]; }
    quota[0] = have[0] < nitems - taken ? have[0] : nitems - taken;
    /* if clearnet cannot fill its share, let the others grow into the room */
    for(int k = 1; k < DL_POOL_NNET && quota[0] + taken < nitems; k++){
        long room = nitems - quota[0] - taken; long extra = have[k] - quota[k];
        if(extra > room) extra = room;
        if(extra > 0){ quota[k] += extra; taken += extra; }
    }
    /* pass 3: layout. Slots 0..7 (the boot dials) are clearnet except one
     * onion (slot 3) and one ipv6 (slot 6) when available; after that the
     * networks are interleaved so every 4th entry is an anonymity peer. */
    long used[DL_POOL_NNET] = {0}; int got = 0;
    #define POOL_TAKE(k) do{ if(used[k] < quota[k]){ ab2_rec_t r; if(ab2_get(b, res[k][used[k]++], &r) && \
        bmc_addr_to_string_port(out[got], DL_POOL_SLOT, &r.a) > 0) got++; } }while(0)
    static const int early[8] = { 0, 0, 0, 2, 0, 0, 1, 0 };
    static const int cycle[8] = { 0, 2, 0, 1, 0, 3, 0, 4 };
    for(int s = 0; got < nitems && s < 8; s++){
        int k = early[s]; if(used[k] >= quota[k]) k = 0;
        if(used[k] >= quota[k]) break;
        POOL_TAKE(k);
    }
    for(int guard = 0; got < nitems && guard < nitems * 8; guard++){
        int k = cycle[guard % 8];
        if(used[k] >= quota[k]){ int any = 0; for(int t = 0; t < DL_POOL_NNET; t++) if(used[t] < quota[t]){ k = t; any = 1; break; } if(!any) break; }
        POOL_TAKE(k);
    }
    #undef POOL_TAKE
    fprintf(stderr,"[pool] %d peer(s) sampled from the book: ipv4 %ld, ipv6 %ld, onion %ld, i2p %ld, cjdns %ld (book has %ld/%ld/%ld/%ld/%ld dialable)\n",
            got, used[0], used[1], used[2], used[3], used[4], seen[0], seen[1], seen[2], seen[3], seen[4]);
    return got;
}
