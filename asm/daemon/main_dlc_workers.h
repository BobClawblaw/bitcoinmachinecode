/* daemon/main_dlc_workers.h - extracted from daemon/main.c (v0.4.0):
 * boot peer discovery and multi-peer IBD catch-up window, in-order committer,
 * boundary rotation, VAL-5, wire accounting, and chunk workers. */
/* ---- peer discovery at boot (seeds are BOOTSTRAPS only) ------------------
 * Real Bitcoin nodes do NOT download from DNS seeds; they use them once to
 * learn reachable peers, then connect to those -- never downloading from the
 * seeds themselves. We resolve each seed-DNS hostname to its A-records (real,
 * current Bitcoin node IPs), fold them into the persisted amr "peers.dat"
 * book, then dial up to 8 of those DISCOVERED peers for download. Fast and
 * reliable: DNS resolution returns dozens of live peer IPs in milliseconds, so
 * we do NOT depend on the flaky getaddr/addrv2 round-trip. */

/* bootstrap: resolve each seed-DNS hostname to its A-records (REAL reachable
 * Bitcoin node IPs) and fold them into the amr book. This is fast (milliseconds)
 * and reliable -- no flaky getaddr round-trip that can block for seconds per
 * seed. We dial these discovered IPs (never the seed hostname itself as a
 * long-lived download source); they are bootstrap peers only. */
/* Resolve a hostname or dotted-quad to ONE dotted-quad IPv4 string. Every
 * peer list downstream (the candidate pool, the workers, addr_gather_from)
 * speaks dotted-quad, so config entries are resolved at the boundary rather
 * than each consumer having to cope with hostnames. Returns 1 on success. */
static int dl_resolve1(const char* host, char out[64]){
    /* A literal needs no resolver, so it leaks nothing and must not be
     * refused: dropping it here removed the operator's own addnode=/connect=
     * from BOTH the book and the catch-up pool, and with the DNS seeds also
     * skipped behind a proxy that left a node with no bootstrap source at
     * all. Parse it before the gate. (2026-08-29 pre-deploy review.) */
    { bmc_addr_t lit;
      if(bmc_addr_from_string(&lit, host) && lit.net == BMC_NET_IPV4){
          bmc_addr_to_string(out, 64, &lit); return 1; } }
    /* a NAME behind a proxy is resolved BY the proxy at dial time, not here */
    if(dialer_dns_blocked()) return 0;
    struct addrinfo h,*res=0; memset(&h,0,sizeof h);
    h.ai_family=AF_INET; h.ai_socktype=SOCK_STREAM;
    if(getaddrinfo(host,NULL,&h,&res)!=0 || !res) return 0;
    struct sockaddr_in* sa=(struct sockaddr_in*)res->ai_addr;
    const char* p = inet_ntop(AF_INET,&sa->sin_addr,out,64);
    freeaddrinfo(res);
    return p?1:0;
}

static long dl_bootstrap(void* ab, const char* peers[], int pool_len){
    long total=0;

    /* Core -connect: these are the ONLY peers. No DNS, no seednode getaddr,
     * no book growth -- discovery of any kind would defeat the point of the
     * option (it exists to pin the node to a known set). */
    if(g_cfg.connect_only){
        fprintf(stderr,"[boot] connect= set -- skipping all peer discovery\n");
        return 0;
    }

    /* Core -addnode: peers the operator named. Folded into the book so every
     * existing consumer sees them, and put at the head of the candidate pool
     * by dl_catchup so they are actually tried first. */
    for(int i=0;i<g_cfg.n_addnode;i++){
        char ipd[64]; unsigned ip;
        if(!dl_resolve1(g_cfg.addnode[i], ipd)){
            fprintf(stderr,"[boot] addnode=%s did not resolve\n", g_cfg.addnode[i]); continue; }
        if(inet_pton(AF_INET,ipd,&ip)!=1) continue;
        { unsigned short ap = g_cfg.addnode_port[i] ? g_cfg.addnode_port[i] : g_chainp->default_port;   /* Core: addnode=host:port keeps its port */
          if(book_add_ipv4(ip, ap)>0) total++;
          fprintf(stderr,"[boot] addnode %s -> %s:%u\n", g_cfg.addnode[i], ipd, (unsigned)ap); }
    }

    /* Core -seednode: ask for addresses, then drop the connection. Distinct
     * from addnode -- a seednode is a source of peers, not a peer we keep. */
    for(int i=0;i<g_cfg.n_seednode;i++){
        char ipd[64];
        if(!dl_resolve1(g_cfg.seednode[i], ipd)){
            fprintf(stderr,"[boot] seednode=%s did not resolve\n", g_cfg.seednode[i]); continue; }
        /* Core: seednode=host:port keeps its port; a bare host takes the chain's
         * (2026-11-06: the gatherer dialed 8333 on every chain) */
        char tgt[80];
        if(g_cfg.seednode_port[i]) snprintf(tgt, sizeof tgt, "%s:%u", ipd, (unsigned)g_cfg.seednode_port[i]);
        else snprintf(tgt, sizeof tgt, "%s", ipd);
        long got = addr_gather_from(ab, tgt, 20);
        fprintf(stderr,"[boot] seednode %s (%s) -> +%ld peers (getaddr)\n",
                g_cfg.seednode[i], tgt, got);
        total += got;
    }

    if(!g_cfg.dnsseed && !g_cfg.forcednsseed){
        fprintf(stderr,"[boot] dnsseed=0 -- not querying the DNS seeds\n");
        return total;
    }
    if(g_cfg.forcednsseed && !g_cfg.dnsseed)
        fprintf(stderr,"[boot] forcednsseed=1 overrides dnsseed=0 -- querying the seeds anyway\n");
    if(dialer_dns_blocked()){
        /* DNS seeds are blocked behind a proxy / dns=0. Fall back to compiled-in
         * fixed seeds (Bitcoin Core chainparamsseeds.h style) when the address
         * book is empty so fresh Tor/proxy-only nodes can bootstrap cleanly. */
        if (g_chainp && g_chainp->id == CHAIN_MAIN && ab && ab2_count((ab2_t*)ab) == 0){
            static const char* const FIXED_SEEDS_MAIN[] = {
                "178.128.221.177:8333", "95.217.198.121:8333",
                "138.201.147.81:8333",  "88.198.241.196:8333",
                "45.76.197.25:8333",    "65.108.132.228:8333",
                "104.199.118.195:8333", "23.137.57.100:8333"
            };
            long fgot = 0;
            for (size_t fi = 0; fi < sizeof(FIXED_SEEDS_MAIN)/sizeof(FIXED_SEEDS_MAIN[0]); fi++){
                bmc_addr_t fa;
                if (bmc_addr_from_string_port(&fa, FIXED_SEEDS_MAIN[fi], g_chainp->default_port) &&
                    ab2_add((ab2_t*)ab, &fa, 1 | 8, (unsigned)time(NULL)) > 0)
                    fgot++;
            }
            if (fgot > 0) fprintf(stderr,"[boot] proxy/dns=0 active with empty address book: loaded %ld fixed mainnet seed(s)\n", fgot);
            total += fgot;
        } else {
            fprintf(stderr,"[boot] not querying the DNS seeds: a proxy is configured (or dns=0) -- "
                           "using persisted peers2.dat / addnode=\n");
        }
        return total;
    }
    for(int i=0;i<pool_len && i<12;i++){
        struct addrinfo h,*res=0; memset(&h,0,sizeof h); h.ai_family=AF_UNSPEC; h.ai_socktype=SOCK_STREAM;
        long got=0;
        if(getaddrinfo(peers[i],NULL,&h,&res)==0){
            for(struct addrinfo* ai=res; ai && got<64; ai=ai->ai_next){
                if(ai->ai_family == AF_INET){
                    struct sockaddr_in* sa=(struct sockaddr_in*)ai->ai_addr;
                    unsigned ip=sa->sin_addr.s_addr;
                    if(ip && book_add_ipv4(ip, g_chainp->default_port)>0) got++;
                } else if(ai->ai_family == AF_INET6 && ab){
                    struct sockaddr_in6* s6=(struct sockaddr_in6*)ai->ai_addr;
                    bmc_addr_t a6; memset(&a6, 0, sizeof a6);
                    a6.net = BMC_NET_IPV6; a6.len = 16;
                    memcpy(a6.addr, &s6->sin6_addr, 16);
                    a6.port = g_chainp->default_port;
                    if(bmc_addr_is_routable(&a6) && ab2_add((ab2_t*)ab, &a6, 1 | 8, (unsigned)time(NULL)) > 0) got++;
                }
            }
            freeaddrinfo(res);
        }
        if(got>0) fprintf(stderr,"[boot] %s -> +%ld peers (dns A/AAAA)\n", peers[i], got);
        total+=got;
    }
    return total;
}

#include "main_peer_mem.h"

/* ---- built-in multi-peer catch-up (replaces the external unified_ibd.c /
 * hole_ranges.py / backfill_holes.sh / sync_chain.sh pipeline) ------------
 * Runs SYNCHRONOUSLY before serve mode opens for business (see the caller
 * below): detects any archive hole (a zero-record run below the current
 * on-disk tip) plus whatever's missing up to the real chain tip (tracked in
 * headers.dat), then fills the WHOLE span with a pool of chunk-claiming
 * workers -- same design as the standalone unified_ibd.c tool: a shared
 * mmap'd atomic cursor so an idle worker keeps pulling new 200-block chunks
 * instead of sitting on a static pre-split shard, and a present-check so
 * the SAME invocation can span real holes and already-filled heights
 * without redundant re-download. main() already chdir()s into the resolved
 * data dir before mode dispatch, so paths below are bare relative
 * filenames, matching the rest of this file's convention (e.g. the
 * "append.lock" open just above the serve-mode block). */
/* Optimizing for speed, not just "give every peer a fair shot": on a chunk
 * cut, ALL progress on that chunk is thrown away (the retry path
 * redownloads the whole thing from scratch, no partial resume) -- so the
 * real lever is chunk size, not timeout length. A smaller chunk means a bad
 * peer gets detected and replaced faster in wall-clock terms AND costs less
 * to lose when it does happen; a good peer loses nothing either way since a
 * successful connection is reused back-to-back across many chunks. 200
 * blocks (~250-300MB near the tip) meant a bad-peer cut wasted a lot of
 * work and took minutes to even trigger; 40 blocks (~50-60MB near the tip)
 * with a proportionally shorter budget gives a ~4x faster detect-and-replace
 * cycle at ~4x lower cost per miss. */
/* 2026-09-30: the chunk is a runtime value, bmc.dlcchunk (default 16, 4..64; 40 until 2026-10-01),
 * set once per pass before any worker or the committer forks. Run 31 found
 * that inside Core's 1,024-block window ten workers holding 40-block chunks
 * leave two or three chunks of headroom each, so one late chunk starves the
 * apply; finer requests are the lever (Core: 16 in flight per peer). The
 * staging buffer is sized for the largest allowed chunk. */
#define DLC_CHUNK_BLOCKS_MAX 64
/* default 16 since 2026-10-01: two A/Bs to 300,000 (validation/ab_dlcchunk.sh),
 * one in each order, reached it 19.5% and 14.1% sooner than at 40, the gain
 * concentrated at 200k-300k (-23%, -25%) */
static long g_dlc_chunk = 16;
/* bmc.dlshape=core (2026-10-04): download exactly as Core v31.1 does -- see
 * node_config.c and ibd_fetch_chunk_rolling. Set once per pass before any
 * worker forks, like g_dlc_chunk. */
static int  g_dlc_core = 0;
/* bmc.dlcrollbelow (plan B9, 2026-10-06): below this height a ranked worker
 * fetches with Core's rolling 16-in-flight pipeline across its chunk and
 * its lookahead claim -- tiny early blocks are round-trip bound and the
 * one-request-per-chunk shape pays an idle round trip per 16 blocks. The
 * ranking, rotation, floor and eviction rules stay bmc's. 0 = never. */
static long g_dlc_roll_below = 0;
#define DLC_CORE_INFLIGHT 16      /* Core: MAX_BLOCKS_IN_TRANSIT_PER_PEER (net_processing.cpp:130) */
static long g_dlc_pool_idle_pct = -1;   /* pool-wide share of worker wall-clock blocked in the socket read (2026-09-11); -1 until a chunk completes */
/* Draw from the WHOLE address book, not a 512 slice of it. Measured
 * 2026-08-18: the book held 1,974 peers, the pool was capped at 512, the
 * probe tried all 512 and only 22 were reachable (~4% -- normal for an aged
 * book full of long-dead nodes). That left ~1,460 candidates untried and the
 * downloader running on 22 peers, which is also what made peer-banning
 * exhaust the pool. Probing is nearly free -- dead peers refuse instantly,
 * so all 512 were covered in 0.49s -- so there is no reason to sample. */
#define DLC_MAXPOOL 2048
#include "dlc_rules.h"
static long g_live_announced[DLC_MAXPOOL];   /* each ranked live peer's start_height (aligned with live[] after the sort; 0 = unknown) */
static long g_dl_pool_claim = 0; static long long g_dl_pool_claim_s = 0;   /* B10 (2026-10-07): the pool's median claim from the last ranking and when; see dl_plausible_claim */
#define DLC_HDR_TRY_PEERS 8
/* STALL budget: the longest a worker waits for the NEXT block of a chunk
 * before dropping the peer. Re-armed from the pipeline's progress hook on
 * every wanted block that arrives.
 *
 * Until 2026-09-07 this was the wall-clock budget for the WHOLE chunk, and
 * the comment here said so plainly: "at 40 blocks (~50-60MB near the tip),
 * 120s requires ~467KB/s sustained to survive". That is an absolute rate
 * bar in disguise (docs/ENGINEERING_RULES.md rule 11), and it does not even
 * hold still -- it rises with block size. Seven hours into the 2026-09-07
 * fresh-sync benchmark it had dropped 429 peers whose measured rate was
 * ABOVE the pool-relative floor (one had served 1,560 blocks; a 424 KB/s
 * peer at height 600k simply cannot finish 60 MB in 120 s), discarding
 * ~10.7 GB of half-received chunks, while the real dead-weight rule found
 * 3. Per-block, 120 s is ~12 KB/s for a 1.5 MB block: a stall detector,
 * below the 32 KB/s absolute floor, so the pool-relative rule -- not this
 * constant -- is what decides who is slow. Core's own per-block download
 * timeout is 10 minutes (BLOCK_DOWNLOAD_TIMEOUT_BASE); this is stricter,
 * as before. */
#define DLC_CHUNK_BUDGET_SECS 120
/* the no-block budget in force: DLC_CHUNK_BUDGET_SECS, or under
 * bmc.dlshape=core Core's block download timeout, 600 s x (1 + 0.5 x (the
 * other peers downloading)) (net_processing.cpp:148-150, 6113-6122) */
static long g_dlc_budget_s = DLC_CHUNK_BUDGET_SECS;
/* early-kill thresholds: the parent's status loop already samples each
 * worker's real /proc/<pid>/io bandwidth every 10s for the live display --
 * a connection sustaining under DLC_DEAD_WEIGHT_BPS for
 * DLC_DEAD_WEIGHT_TICKS consecutive ticks (10 ticks = ~100s: deliberately
 * long, to be confident this is a truly dead connection and not a peer
 * that's just momentarily slow before recovering) is treated as dead, so
 * the parent signals that worker to abandon rather than making it sit out
 * the full DLC_CHUNK_BUDGET_SECS on a peer that was never going anywhere. */
/* Retuned 2026-08-18 after watching a real re-sync crawl at ~119KB/s
 * aggregate. The old floor (10KB/s sustained for 10 consecutive 10s ticks)
 * meant a peer trickling 3-9KB/s -- bad, but not bad enough to trip a 10KB/s
 * bar -- burned a FULL 100 SECONDS of a worker slot before being replaced,
 * and most of the pool was doing exactly that. Patience is only a virtue when
 * the peer might recover; when other peers are managing 15KB/s+ on the same
 * link, a slot held by a 5KB/s peer is pure loss. React in ~30s instead, and
 * judge against a floor that reflects what a useful peer actually delivers. */
#define DLC_DEAD_WEIGHT_BPS 32768.0
#define DLC_DEAD_WEIGHT_TICKS 3
/* Never ban the pool down to nothing. Banning is only an optimisation -- a
 * banned peer is worth less than an unbanned one, but ANY peer beats none.
 * The first cut of this had no floor and, against a 22-peer live pool,
 * banned 28 slots: every worker hit "peers exhausted" (logged 20,495 times),
 * the chunked downloader gave up after 24,720 blocks, and the sync fell back
 * to the slow sequential path. Keep a working set alive, and grant amnesty
 * rather than deadlock if we somehow still run dry. */
#define DLC_MIN_USABLE_PEERS 8

/* true iff every height in [lo,hi] already has a non-zero index.dat record.
 * asm/bitcoin_idxscan.asm:idxscan_all_present -- buffered pread64 port,
 * ~44x faster than this stdio version on the real archive (see
 * tests/bench_idxscan.c). */
static int dlc_chunk_all_present(long lo, long hi){
    return idxscan_all_present(lo, hi) != 0;
}

/* highest height h with index.dat[h] non-zero, or -1 if none/empty.
 * asm/bitcoin_idxscan.asm:idxscan_tip -- ~48x faster (see tests/bench_idxscan.c). */
static long dlc_index_tip(void){
    return idxscan_tip();
}

/* first zero-record height in [0,tip], or -1 if none (contiguous).
 * asm/bitcoin_idxscan.asm:idxscan_first_hole -- ~4.5x faster. */
static long dlc_first_hole(long tip){
    return idxscan_first_hole(tip);
}

/* combined hole+extend span: 1 with *start_h / *end_h set, or 0 if the
 * archive is already contiguous through hdr_len-1. chunk_all_present makes
 * it safe for this ONE span to also re-cover already-filled heights between
 * a hole and the current tip, so no separate hole-then-extend passes are
 * needed the way the external CLI tool required (and no tip-1 sentinel
 * juggling -- this is a single internal computation, not a value that gets
 * reinterpreted by a second process's own resume logic). */
static int dlc_span(long hdr_len, long* start_h, long* end_h){
    long true_end = hdr_len-1; if(true_end<0) return 0;
    /* Core -stopatheight: every download path funnels through here, so this is
     * the one place that has to honour it. Clamping the SPAN (rather than
     * checking per block) also means the progress figures and the
     * "already complete" test below speak in terms of the requested stopping
     * point instead of the real chain tip. */
    if(g_cfg.stopatheight > 0 && true_end > g_cfg.stopatheight){
        true_end = g_cfg.stopatheight;
    }
    /* Pruned heights are DELIBERATELY absent, so they must not be treated as
     * holes to refill. Without this floor, enabling prune produces a loop:
     * store_prune deletes the blocks below the gate, the next span sees them
     * missing, downloads them again, and the following boot prunes them
     * again -- forever, at full bandwidth. Nothing exercised this before
     * because nothing ever called store_prune. */
    long prune_h = *(int*)((char*)store_buf + 48);
    if(prune_h < 0) prune_h = 0;

    long tip = dlc_index_tip();
    if(tip<0){ *start_h=prune_h; *end_h=true_end; return prune_h<=true_end; }
    long fh = dlc_first_hole(tip);
    if(fh>=0){
        if(fh < prune_h) fh = prune_h;          /* below the gate: not a hole */
        if(fh <= true_end){ *start_h=fh; *end_h=true_end; return 1; }
        /* every remaining hole is below the prune gate -- nothing to fetch */
    }
    if(tip>=true_end) return 0;
    *start_h = (tip+1 < prune_h) ? prune_h : tip+1;
    *end_h   = true_end;
    return *start_h <= true_end;
}

/* Does the header at position `have` (the first one a peer just appended)
 * extend the header we asked from (`loc`, our previous tip)? A getheaders
 * answer that starts anywhere else is not a continuation of our chain. */
/* DLC_HDR_SANE_MAX: how far BELOW our header tip a peer's answer may attach.
 * The 2026-09-01 incident was a reply that attached at genesis while we held
 * 965k headers -- a wholesale replacement dressed as a continuation. What
 * makes that implausible is the DEPTH of the fork (a year is ~52k blocks),
 * not the number of headers that follow: a fresh node, or one restarted in
 * the middle of its first sync, legitimately takes hundreds of thousands
 * of headers in one session. The first version of this guard capped the
 * count instead and rolled the whole session back at 100,001 -- so a node
 * starting from genesis could never get past 100k (found by the
 * fresh-install acceptance test, 2026-09-02). */
#define DLC_HDR_SANE_MAX 100000L
static int dlc_headers_sane(long have0, long pos){ return have0 - pos <= DLC_HDR_SANE_MAX; }

/* Is a download worker dead weight this tick? Two rules, either one binds.
 *
 * 1. The block floor: a worker must hand over at least
 *    DLC_DEAD_WEIGHT_MIN_BLOCKS blocks per 10-second tick. Ten blocks a
 *    second is the minimum a useful peer delivers at ANY chain depth --
 *    early-chain blocks are a few hundred bytes, so a bytes-only rule
 *    cannot see a peer that is slow in blocks; a peer serving 5 blocks/s
 *    of tiny early blocks looks exactly like one serving 5 MB/s near the
 *    tip on the byte counter.
 * 2. The byte floor (dead_weight_bps, 32 KB/s): calibrated for megabyte
 *    blocks, so near the tip it is the binding rule -- and it must stay
 *    live at every depth. 2026-09-02's fix (93fab72) joined the two with
 *    AND to stop the false bans that rule caused early in the chain
 *    (85 of 121 peers banned in eight minutes). That cured the false
 *    positive and created the far worse false negative: in the first
 *    ~150k blocks a peer delivering 6-9 blocks/s clears the block check
 *    while trickling under 32 KB/s, so NOTHING could evict it. The
 *    fresh-install run of 2026-09-04 sat at 77 KB/s aggregate with 22/22
 *    workers under the byte floor and zero kills in 20 minutes -- 3 days
 *    projected for a sync the byte-only rule finished in 4 hours.
 *
 * The correct shape of the 2026-09-02 lesson is an OR with a floor that is
 * honest about depth: low bytes AND low blocks is clearly useless (early
 * or late); low blocks ALONE is useless whatever the bytes; low bytes ALONE
 * is useless once blocks are big -- and the byte floor alone never hurt a
 * healthy early-chain peer that keeps its block rate, which is exactly the
 * peer 93fab72 was protecting. Measured against a real 30k-block hole on
 * the same datadir and peer pool: byte floor only 1.4 MB/s, current AND
 * rule 77 KB/s dead, OR rule 1.3+ MB/s with the early-chain false-positive
 * still avoided (a healthy tiny-block peer passes the block check and
 * never trips the byte check -- the AND was never needed to protect it). */
#define DLC_DEAD_WEIGHT_MIN_BLOCKS 10L
/* ---- the floor is RELATIVE to what the pool is achieving (2026-09-06) --------
 * The absolute byte floor (32 KB/s) was calibrated for megabyte blocks. At
 * height 50,000 a block is ~200 bytes and a serial fetch is bounded by the
 * round trip, so a perfectly healthy worker moves ~9 KB/s -- and the floor
 * declared every one of them dead. Measured on a fresh sync: 655 evictions
 * in 30 minutes, 478 of them under 5 KB/s, 195 of them after ZERO chunks,
 * with the whole 16-worker pool receiving 143 KB per tick. That is not
 * finding bad peers, it is killing the pool for being early in the chain.
 *
 * So the floor is the smaller of the configured absolute floor and a quarter
 * of the pool's median rate last tick. Early, when everyone is round-trip
 * bound, only a worker far below its peers dies; later, when the median is
 * hundreds of KB/s, the absolute floor takes over and the rule is what it
 * was. A worker with no reading, or a pool with no median yet, is never
 * killed on bytes -- the chunk budget still bounds a genuinely dead socket. */
static double dlc_effective_floor(double median_bps){
    double f = (double)g_cfg.dead_weight_bps;
    if (median_bps > 0.0 && 0.25 * median_bps < f) f = 0.25 * median_bps;
    if (f < 512.0) f = 512.0;                                        /* a truly dead socket still dies */
    return f;
}
/* ---- monotonic download window + retry ring (2026-09-07) -----------------
 * "Write out monotonically, like Core does." Core's downloader keeps a
 * BLOCK_DOWNLOAD_WINDOW of 1024 blocks above the last connected block and
 * never requests past it, so a missing block is always re-requested before
 * the download runs ahead of it, and a peer that blocks the window is the
 * one that gets kicked. Ours had 16 workers claiming 40-block chunks from
 * a counter that only ever went up: a chunk a worker gave up on became a
 * hole that nothing revisited until the next catch-up pass, and on run 10
 * a per-worker "stalled" counter that was never reset per chunk made a
 * worker abandon every chunk it claimed after 40 connect failures --
 * 21,676 abandoned chunks in eleven minutes, the connect stuck at 45,160.
 *
 * The control block next_claim points at is now [claim counter, retry
 * head, retry tail, first hole (published by the parent each tick), ring].
 * A worker (1) pops the retry ring before claiming anything new; (2) does
 * not claim a chunk more than DLC_DOWNLOAD_WINDOW blocks above the first
 * hole -- it waits, re-checking the ring, and after DLC_WINDOW_HELP_SECS
 * takes the first hole's own chunk itself (a duplicate fetch; the store's
 * appends are idempotent, test_shared_stress) so a dead worker can never
 * deadlock the window; (3) pushes any chunk it abandons onto the ring. */
/* Core's BLOCK_DOWNLOAD_WINDOW is 1024 blocks against ~8 outbound peers x
 * 16 blocks in flight (MAX_BLOCKS_IN_TRANSIT_PER_PEER): six to eight times
 * its in-flight count. Ours is 16 workers x 40-block chunks = 640 in
 * flight, so 1024 was only 1.6x -- run 11 and the scratch node after it
 * spent most of their time at the window (523 waits in six minutes, 45k
 * blocks against run 9's 86k). 4096 is the same slack Core gives itself;
 * the archive is still consolidated behind it (holes bounded, the connect
 * never more than the window behind the download). */
/* 2026-09-10: the window is dlc_window_blocks(nw, g_dlc_chunk), anchored
 * to the CONNECTED tip (dlc_window_anchor), Core's shape; 2026-09-29: and
 * Core's SIZE, 1,024 -- it had been six times the claimed chunks, never under
 * 4,096, and run 30 sat at that edge for the whole sync. */
static long g_dlc_window = DLC_BLOCK_DOWNLOAD_WINDOW;
/* Core's BLOCK_STALLING_TIMEOUT_DEFAULT: when the window is full and one
 * peer blocks it, Core re-requests from another peer after 2 s. Same here:
 * a worker idle at a full window for 2 s fetches the blocking chunk itself
 * (one helper at a time, claimed through DLC_CTL_HELPING). */
/* (2026-09-10: the worker-side help -- an idle worker fetching the
 * blocking chunk itself, a duplicate -- is gone. The parent now evicts the
 * peer holding the window's tail, Core's rule, and the chunk goes to the
 * retry ring for the next claim; the committer's cursor help remains the
 * safety net for a chunk nobody holds.) */
#define DLC_RETRY_MAX 4096L
enum { DLC_CTL_CLAIM = 0, DLC_CTL_RETRY_HEAD = 1, DLC_CTL_RETRY_TAIL = 2, DLC_CTL_FIRST_HOLE = 3, DLC_CTL_HELPING = 4,
       DLC_CTL_WANT_ANCHOR = 5,           /* a worker blocked at the window asks the PARENT for a fresh first hole */
       /* per-event counters the workers bump and the parent prints ONCE per
        * tick, in place of a line per event (2026-09-07: the rotation and
        * window lines alone were 540 lines in six minutes of run 13) */
       DLC_CTL_N_ROTATE = 6, DLC_CTL_N_WAIT = 7, DLC_CTL_N_HELP = 8, DLC_CTL_N_FAIL = 9, DLC_CTL_N_ABANDON = 10,
       DLC_CTL_SPAN_START = 11,           /* the pass's first height: the claim grid is start + k*g_dlc_chunk */
       /* the in-order committer (2026-09-08): the committed contiguous tip it
        * publishes, the staged-not-yet-committed chunk gauge, the chunks it
        * has appended, and the parent's "workers are gone: drain and exit" */
       DLC_CTL_COMMIT_TIP = 12, DLC_CTL_STAGED = 13, DLC_CTL_N_COMMIT = 14, DLC_CTL_STOP_COMMIT = 15,
       /* the chunk the committer has been waiting on for DLC_CURSOR_HELP_SECS
        * (or -1): a worker picks it up at its next claim without waiting for
        * the window to fill. Run 18 (2026-09-08) sat six minutes at 484,201
        * behind one trickling peer while 85 chunks above it were staged. */
       DLC_CTL_CURSOR_WANT = 16, DLC_CTL_N_CURSOR_HELP = 17,
       /* Core's shape (2026-09-10): the connected tip + 1 (-1: no engine in
        * this process), the count of unclaimed usable peers (a replacement
        * exists), the stall evictions */
       DLC_CTL_APPLIED = 18, DLC_CTL_FREE_PEERS = 19, DLC_CTL_N_STALL = 20,
       /* 2026-10-05 (runs 34 and 35): evictions the holder never answered --
        * its chunk went to the retry ring from the parent's side */
       DLC_CTL_N_UNANSWERED = 21,
       /* 2026-10-06 (run 36): chunks the stall rule put on the retry ring
        * at the holder's FIRST eviction (Core: a disconnected staller's
        * blocks are re-requested elsewhere at once); unanswered above is
        * now a diagnosis only -- run 36 counted an answered second
        * eviction as unanswered because the parent could not see the ack */
       DLC_CTL_N_REASSIGNED = 22,
       DLC_CTL_RING = 23 };
#define DLC_CURSOR_HELP_SECS 30
/* ...and only when the pool has moved on without it: at least this many
 * chunks staged above the cursor. A 40-block chunk is 40 MB at height
 * 490,000 and takes a worker a minute; a bare clock fires duplicate
 * downloads of chunks whose owner is still delivering them. */
/* (the staged-chunk bar is dlc_cursor_help_min_staged(window, chunk) since
 * 2026-09-30: this was a fixed 32, above the 25 chunks a 1,024 window can
 * stage at 40 blocks, so from 09-29 the help could never fire) */
/* (2026-09-08, later the same day: 10 s and 8 chunks fired 39 helps in 21
 * minutes of run 18 at height 500,000 -- most of them on chunks whose owner
 * was still delivering. A third of the window staged above the cursor and
 * half a minute is a stall; anything less is a slow chunk.) */
static long g_dlc_cursor_help_ms = DLC_CURSOR_HELP_SECS * 1000L;   /* test seam */
/* Run 14 (2026-09-07) stalled for two minutes at 82,565: every worker
 * reconnected to the SAME peer -- one that accepted the handshake and
 * dropped us ~100 ms later -- because a failed fetch never lowered the
 * peer's standing and the picker handed it straight back; 12 reconnects a
 * second across the pool, 4,274 failed attempts in nine minutes. Three
 * rules, all pure so the test can pin them:
 *  - a failed fetch HALVES the peer's shared rate (three failures put it
 *    under any bar; the parent's next tick restores it if it delivers);
 *  - a growing pause after each failure on one chunk: 200 ms x attempts,
 *    capped at 2 s, so 400 attempts take 13 minutes, not 45 seconds;
 *  - the help chunk lies on the CLAIM grid (start + k*40), not on
 *    multiples of 40 from zero -- the pass starts at 1 when genesis is
 *    seeded, and a misaligned help straddled two owners' chunks. */
static double dlc_ema_after_failure(double ema){ return ema > 0.0 ? ema * 0.5 : DLC_EMA_DEAD_MARK; }
static long dlc_fail_backoff_ms(int attempt){ long ms = 200L * (attempt < 1 ? 1 : attempt); return ms > 2000 ? 2000 : ms; }
static long dlc_help_chunk_lo(long first_hole, long span_start){
    if(first_hole < span_start) return span_start;
    return span_start + ((first_hole - span_start) / g_dlc_chunk) * g_dlc_chunk;
}
/* The anchor is scanned by the parent only. The first cut had a blocked
 * worker rescan index.dat itself, and those reads landed in the worker's
 * /proc io rchar -- the counter the parent's per-worker rate, the pool
 * median, the dead-weight floor and the rotation bar are all built from.
 * Run 12 printed an "average since start" of 263 MB/s on an 11 MB/s link
 * and rotated on nearly every chunk. Workers now only raise a flag. */
static void dlc_publish_anchor(volatile long* ctl, long start_h){
    long tip = dlc_index_tip(); long fh = tip>=0 ? dlc_first_hole(tip) : -1;
    if(fh<0) fh = tip>=0 ? tip+1 : start_h;
    if(fh > ctl[DLC_CTL_FIRST_HOLE]) ctl[DLC_CTL_FIRST_HOLE] = fh;      /* monotonic: a stale reader never moves it back */
    ctl[DLC_CTL_WANT_ANCHOR] = 0;
}
#define DLC_CTL_BYTES ((size_t)(DLC_CTL_RING + DLC_RETRY_MAX) * sizeof(long))
/* single-producer-per-push, multi-consumer ring: push reserves a slot with a
 * CAS on head, pop reserves with a CAS on tail; entries are chunk `lo`s. */
static int dlc_retry_push(volatile long* ctl, long lo){
    for(;;){
        long h = ctl[DLC_CTL_RETRY_HEAD], t = ctl[DLC_CTL_RETRY_TAIL];
        if(h - t >= DLC_RETRY_MAX) return 0;                                   /* full: the next pass will find the hole */
        if(__sync_bool_compare_and_swap(&ctl[DLC_CTL_RETRY_HEAD], h, h + 1)){ __atomic_store_n(&ctl[DLC_CTL_RING + (h % DLC_RETRY_MAX)], lo, __ATOMIC_RELEASE); return 1; }   /* ARM64: release/acquire on the slot (2026-09-25) */
    }
}
static long dlc_retry_pop(volatile long* ctl){
    for(;;){
        long t = ctl[DLC_CTL_RETRY_TAIL], h = ctl[DLC_CTL_RETRY_HEAD];
        if(t >= h) return -1;
        long lo = __atomic_load_n(&ctl[DLC_CTL_RING + (t % DLC_RETRY_MAX)], __ATOMIC_ACQUIRE);
        if(lo < 0) continue;                                                    /* the push reserved the slot but has not written it yet */
        if(__sync_bool_compare_and_swap(&ctl[DLC_CTL_RETRY_TAIL], t, t + 1)){ __atomic_store_n(&ctl[DLC_CTL_RING + (t % DLC_RETRY_MAX)], -1L, __ATOMIC_RELEASE); return lo; }
    }
}

/* ---- the in-order committer (2026-09-08) ----------------------------------
 * "WHY IS THE BLOCK DATA STILL NOT MONOTONIC FOR US?!" Sixteen workers
 * appended chunks to the archive in ARRIVAL order, so the index's
 * (file, offset) did not increase with height -- the boot check said so at
 * height 41 of every node this download built, and in-place pruning and the
 * physical truncation refused to run on it. The monotonic-download work
 * (#77) made the WINDOW monotonic, not the layout.
 *
 * Now a worker never touches the archive. It writes the chunk it has
 * fetched and verified (cons_verify, header hash, prev link -- unchanged)
 * to a staging file, records in ascending height order, and renames it
 * complete. ONE committer process appends staged chunks to the archive
 * strictly from the first hole upward, deletes each as it goes, and
 * publishes the first hole itself. The archive therefore never has a hole
 * and grows in height order from a single writer; a staging file that
 * lives a few seconds never reaches the disk. A chunk missing at the
 * cursor is what the workers' help path (2 s at the window) already
 * fetches; the committer just waits for it. Stale staging files from an
 * earlier run are discarded at start (they are re-fetched; the archive is
 * the durable state). Everything below is pure enough for
 * tests/test_dialhelper to run it on a scratch directory. */
#define DLC_STAGE_DIR "stage"
#define DLC_STAGE_REC_HDR 44u                 /* [u64 height][u32 len][hash 32] then the raw block */
#define DLC_STAGE_MAX_BYTES ((size_t)DLC_CHUNK_BLOCKS_MAX * ((4u << 20) + DLC_STAGE_REC_HDR) + 4096)
extern long store_append_shared(void* st, long height, const unsigned char hash[32], const unsigned char* raw, unsigned len);   /* bitcoin_store.asm */
static int g_stage_fd = -1;                   /* the worker's open staging file, per process */
static pid_t g_dlc_committer = 0;             /* the committer's pid while dl_catchup runs */
static int dlc_write_all(int fd, const void* p, size_t n){
    const unsigned char* q = (const unsigned char*)p;
    while(n){ ssize_t w = write(fd, q, n); if(w < 0){ if(errno == EINTR) continue; return -1; } q += w; n -= (size_t)w; }
    return 0;
}
static long dlc_stage_sink(void* st, long height, const unsigned char hash[32], const unsigned char* raw, unsigned len){
    (void)st; unsigned char h[DLC_STAGE_REC_HDR];
    memcpy(h, &height, 8); memcpy(h + 8, &len, 4); memcpy(h + 12, hash, 32);
    if(g_stage_fd < 0 || dlc_write_all(g_stage_fd, h, sizeof h) < 0 || dlc_write_all(g_stage_fd, raw, len) < 0) return -1;
    return height;
}
static void dlc_stage_path(char* buf, size_t cap, long lo){ snprintf(buf, cap, DLC_STAGE_DIR "/c%ld.chunk", lo); }
static int  dlc_stage_exists(long lo){ char p[64]; dlc_stage_path(p, sizeof p, lo); return access(p, F_OK) == 0; }
/* The committer's cursor help, taken by ONE worker: the chunk it has waited
 * on for DLC_CURSOR_HELP_SECS with a third of the window staged above it
 * (DLC_CTL_CURSOR_WANT), claimed through the CAS on DLC_CTL_HELPING, and
 * not a chunk already staged (its owner finished in the meantime). Core
 * mode has no cursor help: Core never asks a second peer for a block in
 * flight; its staller rule is what moves the tail. Returns the chunk's lo
 * and sets *helping, or -1. Since 2026-10-05 this is asked from BOTH the
 * claim and the full-window wait (see the wait loop's note). */
static long dlc_take_cursor_want(volatile long* ctl, int* helping){
    long want = ctl[DLC_CTL_CURSOR_WANT];
    if(want < 0 || g_dlc_core || dlc_stage_exists(want)) return -1;
    long cur = ctl[DLC_CTL_HELPING];
    if(cur == want || !__sync_bool_compare_and_swap(&ctl[DLC_CTL_HELPING], cur, want)) return -1;
    *helping = 1;
    __sync_fetch_and_add(&ctl[DLC_CTL_N_CURSOR_HELP], 1L);
    return want;
}
static int  dlc_stage_open_tmp(char* tmp, size_t cap, long lo){
    snprintf(tmp, cap, DLC_STAGE_DIR "/c%ld.w%d.tmp", lo, (int)getpid()); unlink(tmp);
    return open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
}
/* mkdir + discard whatever an earlier run left; returns how many were discarded */
static long dlc_stage_wipe(void){
    mkdir(DLC_STAGE_DIR, 0700);
    DIR* d = opendir(DLC_STAGE_DIR); if(!d) return 0;
    struct dirent* e; long n = 0;
    while((e = readdir(d))){
        if(e->d_name[0] != 'c') continue;
        char p[320]; snprintf(p, sizeof p, DLC_STAGE_DIR "/%s", e->d_name);
        if(unlink(p) == 0) n++;
    }
    closedir(d);
    return n;
}
/* Staged files wholly below the cursor are stale: a chunk's owner finished
 * after a helper had already delivered it (run 18 held six of them, and they
 * inflated the staged gauge that gates the cursor help). Sweep them, then
 * make the gauge the directory's truth: the count of published chunks. */
static long dlc_stage_sweep(long cursor, volatile long* ctl){
    DIR* d = opendir(DLC_STAGE_DIR); if (!d) return 0;
    struct dirent* e; long removed = 0, kept = 0;
    while ((e = readdir(d))){
        long lo; if (sscanf(e->d_name, "c%ld.chunk", &lo) != 1 || strstr(e->d_name, ".tmp")) continue;
        char p[320]; snprintf(p, sizeof p, DLC_STAGE_DIR "/%s", e->d_name);
        if (lo + g_dlc_chunk - 1 < cursor){ if (unlink(p) == 0) removed++; }
        else kept++;
    }
    closedir(d);
    if (ctl) ctl[DLC_CTL_STAGED] = kept;
    return removed;
}
typedef long (*dlc_append_fn)(void* st, long height, const unsigned char hash[32], const unsigned char* raw, unsigned len);
typedef int  (*dlc_present_fn)(long height);
static int dlc_index_present(long h){ return idxscan_all_present(h, h) != 0; }
/* Commit ONE staged chunk file. Its records must start at or below *cursor
 * and run contiguously upward from there; heights already present are
 * skipped. Two passes -- validate the whole file, then append -- so a torn
 * or misordered file commits nothing and is discarded (-2). -3: no such
 * file yet. -1: the archive append failed (the file is kept for a retry).
 * >= 0: blocks appended; *cursor is past the file's last height and the
 * file is gone. */
static long dlc_commit_chunk(void* st, const char* path, long* cursor,
                             dlc_append_fn append, dlc_present_fn present,
                             unsigned char* buf, size_t cap){
    int fd = open(path, O_RDONLY | O_NOFOLLOW); if(fd < 0) return -3;
    struct stat sb; if(fstat(fd, &sb) < 0){ close(fd); return -3; }
    size_t sz = (size_t)sb.st_size;
    if(sz == 0 || sz > cap){ close(fd); unlink(path); return -2; }
    size_t got = 0;
    while(got < sz){ ssize_t r = pread(fd, buf + got, sz - got, (off_t)got); if(r < 0 && errno == EINTR) continue; if(r <= 0) break; got += (size_t)r; }
    close(fd);
    if(got != sz){ unlink(path); return -2; }
    /* pass 1: every record whole, heights contiguous from the first, the first at or below the cursor */
    size_t off = 0; long nrec = 0, expect = 0;
    while(off < sz){
        if(sz - off < DLC_STAGE_REC_HDR){ unlink(path); return -2; }
        long h; unsigned len; memcpy(&h, buf + off, 8); memcpy(&len, buf + off + 8, 4);
        if(len < 81 || sz - off - DLC_STAGE_REC_HDR < len){ unlink(path); return -2; }
        if(nrec == 0){ if(h > *cursor || h < 0){ unlink(path); return -2; } }
        else if(h != expect){ unlink(path); return -2; }
        expect = h + 1; off += DLC_STAGE_REC_HDR + len; nrec++;
    }
    if(nrec == 0){ unlink(path); return -2; }
    /* pass 2: append in order */
    off = 0; long n = 0;
    while(off < sz){
        long h; unsigned len; memcpy(&h, buf + off, 8); memcpy(&len, buf + off + 8, 4);
        const unsigned char* hash = buf + off + 12; const unsigned char* raw = buf + off + DLC_STAGE_REC_HDR;
        if(h >= *cursor){
            if(!(present && present(h))){ if(append(st, h, hash, raw, len) < 0) return -1; n++; }
            *cursor = h + 1;
        }
        off += DLC_STAGE_REC_HDR + len;
    }
    unlink(path);
    return n;
}
/* The committer's loop: from the first hole, commit the staged chunk at the
 * cursor whenever it exists, skip heights that are already present, publish
 * the first hole after each. Exits when the cursor passes end_h, when the
 * parent has set STOP and the chunk at the cursor is not staged (the workers
 * are gone: what is not here is not coming), on shutdown, or when orphaned.
 * poll_ms is the wait between looks when nothing is staged. */
static int dlc_committer_run(volatile long* ctl, long start_h, long end_h, void* st,
                             dlc_append_fn append, dlc_present_fn present, long poll_ms, pid_t parent,
                             void (*synced)(void* st)){
    unsigned char* buf = mmap(0, DLC_STAGE_MAX_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if(buf == MAP_FAILED){ fprintf(stderr, "[dlc committer] cannot map the chunk buffer\n"); return 1; }
    benchlog_mem_name_region(buf, DLC_STAGE_MAX_BYTES, "dlc-stage");   /* M1: 256 MiB virtual, a chunk touched */
    long fh = ctl[DLC_CTL_FIRST_HOLE]; if(fh < start_h) fh = start_h;
    while(fh <= end_h && present && present(fh)) fh++;
    if(fh > ctl[DLC_CTL_FIRST_HOLE]) ctl[DLC_CTL_FIRST_HOLE] = fh;
    ctl[DLC_CTL_COMMIT_TIP] = fh - 1;
    int rc = 0; long wait_lo = -1, wait_ms = 0;
    for(;;){
        if(g_shutdown_requested) break;
        if(parent > 0 && getppid() != parent) break;          /* orphaned: the download is over */
        if(fh > end_h) break;
        long lo = dlc_help_chunk_lo(fh, start_h);
        char path[64]; dlc_stage_path(path, sizeof path, lo);
        long r = dlc_commit_chunk(st, path, &fh, append, present, buf, DLC_STAGE_MAX_BYTES);
        if(r >= 0){
            if(ctl[DLC_CTL_CURSOR_WANT] == lo) ctl[DLC_CTL_CURSOR_WANT] = -1;
            if(synced && r > 0) synced(st);                       /* one journal commit per chunk, not per block */
            while(fh <= end_h && present && present(fh)) fh++;
            if(fh > ctl[DLC_CTL_FIRST_HOLE]) ctl[DLC_CTL_FIRST_HOLE] = fh;
            ctl[DLC_CTL_COMMIT_TIP] = fh - 1;
            __sync_fetch_and_add(&ctl[DLC_CTL_N_COMMIT], 1L);
            dlc_stage_sweep(fh, ctl);                              /* stale files below the cursor go; the gauge is the directory */
            continue;
        }
        if(r == -2){
            fprintf(stderr, "[dlc committer] staged chunk %s is malformed -- discarded; the window's help fetches it again\n", path);
            dlc_stage_sweep(fh, ctl);
            continue;
        }
        if(r == -1){
            fprintf(stderr, "[dlc committer] archive append FAILED at height %ld -- retrying in 1 s\n", fh);
            rc = 2; sleep(1); continue;
        }
        if(ctl[DLC_CTL_STOP_COMMIT]) break;                    /* -3 and the workers are gone */
        /* not staged yet: after DLC_CURSOR_HELP_SECS on the same chunk, ask
         * for a helper; a fresh chunk resets the clock */
        if(lo != wait_lo){ wait_lo = lo; wait_ms = 0; ctl[DLC_CTL_CURSOR_WANT] = -1; }
        else if(wait_ms >= g_dlc_cursor_help_ms && ctl[DLC_CTL_STAGED] >= dlc_cursor_help_min_staged(g_dlc_window, g_dlc_chunk) && ctl[DLC_CTL_CURSOR_WANT] != lo) ctl[DLC_CTL_CURSOR_WANT] = lo;
        wait_ms += poll_ms;
        { struct timespec ts = { poll_ms / 1000, (poll_ms % 1000) * 1000000L }; nanosleep(&ts, NULL); }
    }
    ctl[DLC_CTL_CURSOR_WANT] = -1;
    munmap(buf, DLC_STAGE_MAX_BYTES);
    return rc;
}
/* the process: the worker's store setup, then store_reload so the first
 * append goes to the NEWEST blk file (store_init says file 0, and an append
 * there would fill the end of blk00000.dat -- one more way to a
 * non-monotonic layout) */
/* Run 18 (2026-09-08), first minutes: 103 chunks staged, the committer at
 * 96 blocks/s in jbd2_log_wait_commit -- store_append_shared does an
 * fdatasync per block (STO-11: bytes durable before the record), and with
 * one sequential writer that is one journal commit per block. The workers
 * had the same limit under the lock; the committer is the one place that
 * can batch it: the per-block sync is off in THIS process only (a fork:
 * the switch is a per-process global) and the chunk's blk and index fds
 * are fdatasync'd once after its appends. ext4 data=ordered keeps the
 * STO-11 order at the commit boundary (extending writes are flushed before
 * the commit that names them), a crash loses at most the last chunk's
 * appends, and the boot check cuts the index at the first record whose
 * body is missing. */
extern void store_set_sync(int on);
static void dlc_store_sync_chunk(void* st){
    int bfd = *(int*)((char*)st + 0), ifd = *(int*)((char*)st + 8);
    if(bfd >= 0) (void)bmc_fsync_durable(bfd);
    if(ifd >= 0) (void)bmc_fsync_durable(ifd);
}
/* Every append, not just the first: the cursor is only known good until
 * something else moves it, and the probe is one stat when it is already right. */
static long dlc_append_frontier(void* st, long height, const unsigned char hash[32],
                                const unsigned char* raw, unsigned len){
    archive_store_frontier(st);
    return store_append_shared(st, height, hash, raw, len);
}
static int dlc_committer_main(volatile long* ctl, long start_h, long end_h, pid_t parent){
    int lfd = open("append.lock", O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    if(lfd < 0){ fprintf(stderr, "[dlc committer] no lock\n"); return 1; }
    static unsigned char st[4096]; store_init(st);
    *(int*)((char*)st + 40) = lfd;
    { extern unsigned int net_magic; *(int*)((char*)st + 36) = (int)net_magic; }
    *(int*)((char*)st + 28) = 0; *(int*)((char*)st + 0) = -1;
    store_reload(st);
    /* store_reload is SUPPOSED to move the cursor off file 0 to the tip's
     * file. When it does not -- a short or unreadable index, an empty one --
     * the cursor stays at 0 and store_append_shared walks up from
     * blk00000.dat filling the tail gap of every full file, which is a layout
     * break per block. Six of those on run 26, one per restart. Belt and
     * braces: the frontier is the newest file that exists, whatever reload
     * decided. */
    archive_store_frontier(st);
    store_set_sync(0);                                       /* this process only; synced per chunk below */
    int r = dlc_committer_run(ctl, start_h, end_h, st, dlc_append_frontier, dlc_index_present, 20, parent, dlc_store_sync_chunk);
    close(lfd);
    return r;
}
/* every worker has exited, so every chunk that will ever be staged is
 * staged: tell the committer to drain and stop at the first chunk it does
 * not find (the next pass's hole scan owns that one). Called at the loop's
 * last reap, BEFORE the final status tick, so that tick shows the archive
 * the committer finished, not the one it was still writing. */
static void dlc_drain_committer(volatile long* ctl){
    if(g_dlc_committer<=0) return;
    ctl[DLC_CTL_STOP_COMMIT]=1;
    int cst; long waited_ms=0;
    while(waitpid(g_dlc_committer,&cst,WNOHANG)==0){
        if(g_shutdown_requested){
            kill(g_dlc_committer,SIGTERM);
            if(!dl_reap_bounded(g_dlc_committer,&cst,5000)) dl_kill_reap(g_dlc_committer,&cst,"committer");
            break;
        }
        struct timespec ts={0,50000000L}; nanosleep(&ts,NULL); waited_ms+=50;
        if(waited_ms%10000==0) fprintf(stderr,"[dlc] waiting for the committer: %ld staged chunk(s) left\n", ctl[DLC_CTL_STAGED]);
    }
    g_dlc_committer=0;
    fprintf(stderr,"[dlc] committer: %ld chunk(s) appended in height order; committed tip %ld\n",
            ctl[DLC_CTL_N_COMMIT], ctl[DLC_CTL_COMMIT_TIP]);
}
static void dlc_stop_committer(void){
    if(g_dlc_committer <= 0) return;
    int stt; kill(g_dlc_committer, SIGTERM);
    if(!dl_reap_bounded(g_dlc_committer, &stt, 1000)) dl_kill_reap(g_dlc_committer, &stt, "committer");
    g_dlc_committer = 0;
}
/* ---- boundary rotation (2026-09-07) --------------------------------------
 * A worker KEEPS its peer after a clean chunk. Once the flat chunk budget
 * became a stall clock (PR #68), nothing removed a delivering-but-slow peer:
 * the dead-weight floor is min(32 KB/s, median/4) = 32 KB/s at the tail, so
 * a 250 KB/s peer against an 800 KB/s median held its slot for the rest of
 * the run, and slots drifted toward the slow end of the pool as fast peers
 * disconnected and slow ones never left. Run 9's flat budget had purged
 * those by accident -- at the cost of the partial chunk every time.
 *
 * So: judge at the CHUNK BOUNDARY, when nothing is in flight. A worker whose
 * rate over the chunk it just completed was under half the pool median
 * closes the socket and takes a fresh peer (dlc_pick_peer: the fastest
 * unclaimed one). Nothing is discarded; the log prints the rate and the bar.
 * The bar is relative at every depth (ENGINEERING_RULES rule 11). */
#define DLC_ROTATE_FRACTION 0.5
static int dlc_rotate_after_chunk(double chunk_bps, double median_bps){
    if (chunk_bps < 0.0 || median_bps <= 0.0) return 0;      /* nothing measured, or no pool view yet */
    return chunk_bps < DLC_ROTATE_FRACTION * median_bps;
}
/* ETA to the tip from the block rate over the status loop's recent window.
 * Blocks grow toward the tip, so on the tail this is optimistic; it says
 * "at the last ten minutes' rate", nothing more. -1 = no rate yet. */
static long dlc_eta_secs(long remaining, long delta_blocks, double delta_secs){
    if (remaining <= 0) return 0;
    if (delta_blocks <= 0 || delta_secs <= 0.0) return -1;
    double s = (double)remaining / ((double)delta_blocks / delta_secs);
    if (s > 99.0 * 86400.0) s = 99.0 * 86400.0;
    return (long)(s + 0.5);
}
static void dlc_fmt_eta(char* buf, size_t cap, long secs){               /* DD:HH:MM:SS */
    if (secs < 0){ snprintf(buf, cap, "--:--:--:--"); return; }
    int d = (int)(secs / 86400), h = (int)((secs % 86400) / 3600), m = (int)((secs % 3600) / 60), s = (int)(secs % 60);
    char tmp[48];                                        /* four ints cannot exceed 47 chars: no truncation possible */
    snprintf(tmp, sizeof tmp, "%02d:%02d:%02d:%02d", d, h, m, s);
    size_t n = strlen(tmp); if (n >= cap) n = cap ? cap - 1 : 0;
    memcpy(buf, tmp, n); if (cap) buf[n] = 0;
}
/* the pipeline's progress hook: every wanted block that arrives restarts the
 * stall clock, so a peer that keeps delivering is never dropped by it --
 * this worker's own alarm, and (2026-09-24) the parent's window-tail rule,
 * which reads last_block_ms from the shared stats slot. */
static void dlc_chunk_progress(void* arg);   /* defined beside g_dlc_me, which it writes */
static void dlc_chunk_bytes(long n){ dl_gate_account(n); }   /* bmc.downloadratelimit */
/* bitcoin_net.asm calls this before every p2p_write. It gained the command
 * and its length on 2026-09-12, for getpeerinfo's bytessent_per_msg; the
 * upload pacer ignores the extra arguments, which SysV allows. */
extern void (*g_p2p_write_hook)(int fd, unsigned plen, const char* cmd, unsigned cmdlen);
/* Which peer slot owns this fd in THIS process: a leg in the worker, or the
 * one connection a serve child holds. -1 when neither, which is every helper
 * process that writes to a socket getpeerinfo does not report. */
static int peer_slot_of_fd(int fd){
    int k = leg_of_fd(fd);
    if (k >= 0 && k < RPC_MAX_PEERS) return k;
    if (g_inbound_slot >= 0 && g_inbound_slot < RPC_MAX_PEERS) return g_inbound_slot;
    return -1;
}
/* Installed as g_p2p_write_hook for EVERY process, not only when the upload
 * pacer is on: it now carries getpeerinfo's bytessent_per_msg as well, and a
 * node without a rate limit still has to answer that. The pacing half stays
 * conditional on ul_gate_configure having been given a rate. Counted WITH
 * the 24-byte header, as Core counts them. */
static int dl_wire_note(int fd, int recv, const char* cmd, unsigned cmdlen, unsigned plen);
static void p2p_upload_pace(int fd, unsigned plen, const char* cmd, unsigned cmdlen){
    ul_gate_account((long)plen);
    if (dl_wire_note(fd, 0, cmd, cmdlen, plen)) return;   /* the downloader's own sockets (2026-09-19) */
    if (g_node_status){
        int s = peer_slot_of_fd(fd);
        if (s >= 0) g_node_status->peers[s].sent_per_msg[rpc_msg_index(cmd, cmdlen)] += (long long)plen + 24;
    }
}
/* the receive side, called from the drain loops where the command is in hand */
void rpc_note_msg_recv(int fd, const char* cmd, unsigned plen){
    if (!g_node_status) return;
    int s = peer_slot_of_fd(fd);
    if (s >= 0) g_node_status->peers[s].recv_per_msg[rpc_msg_index(cmd, 12)] += (long long)plen + 24;
}
static int dlc_dead_weight(double byte_rate, long blocks_this_tick, double floor_bps){
    if (byte_rate < 0.0) return 0;                                   /* no reading yet */
    if (byte_rate < floor_bps) return 1;                             /* under the pool-relative floor */
    if (blocks_this_tick < DLC_DEAD_WEIGHT_MIN_BLOCKS
        && byte_rate < 2.0 * floor_bps) return 1;                    /* marginal bytes AND stalled blocks */
    return 0;
}
/* The rule above, judged on the time the worker was allowed to fetch
 * (2026-10-08, run 42). A worker waiting at the full window has nothing to
 * fetch: the parent's tick measured its bytes over the whole 10 s, so a
 * peer that had delivered 9,600 blocks read "2.8 KB/s" while the applier
 * held the window and was dropped as dead weight -- 57 drops in run 42's
 * merge stall (20 logged at the drop, 37 acknowledged late by a worker
 * waiting at the window), and the run's bans rose with them. Rates are scaled
 * to the fetching share of the tick; a tick that was mostly waiting is not
 * judged at all (the caller resets the consecutive count). */
#define DLC_DEAD_WEIGHT_MIN_ACTIVE 0.5   /* the share of a tick a worker must have been free to fetch */
static int dlc_dead_weight_judged(double byte_rate, long blocks_this_tick, double floor_bps,
                                  double tick_s, double waited_s){
    if (byte_rate < 0.0) return 0;
    if (tick_s <= 0.0) return dlc_dead_weight(byte_rate, blocks_this_tick, floor_bps);
    if (waited_s < 0.0) waited_s = 0.0;
    double active = tick_s - waited_s;
    if (active < DLC_DEAD_WEIGHT_MIN_ACTIVE * tick_s) return 0;     /* mostly at the window: no evidence */
    double k = tick_s / active;
    return dlc_dead_weight(byte_rate * k, (long)((double)blocks_this_tick * k), floor_bps);
}
/* ---------------------------------------------------------------- VAL-5
 * The parent's median time past, read from the header store.
 *
 * Core's GetMedianTimePast is the median nTime of the up-to-11 blocks ending
 * at `height`. The store keeps 112-byte records whose first 80 bytes are the
 * raw header, so nTime is at record offset 68.
 *
 * Returns 0 when any record in the window is unreadable. The caller then
 * SKIPS the timestamp floor for that header rather than evaluating it against
 * a partial window -- an incomplete median is not a weaker rule, it is a
 * different one, and at the start of a fetch it would reject honest headers. */
static int hst_median_time_past(void* hst, long height, unsigned long* out){
    unsigned int ts[11];
    int n = 0;
    for (long k = height; k > height - 11 && k >= 0; k--){
        unsigned char rec[112];
        if (hst_get_at(hst, (unsigned long long)k, rec) != 1) return 0;
        memcpy(&ts[n++], rec + 68, 4);
    }
    if (n == 0) return 0;
    for (int i = 1; i < n; i++){
        unsigned int v = ts[i]; int j = i - 1;
        while (j >= 0 && ts[j] > v){ ts[j+1] = ts[j]; j--; }
        ts[j+1] = v;
    }
    *out = (unsigned long)ts[n / 2];
    return 1;
}

/* BIP34's activation height for the running chain. Core keys one of the
 * legacy-version rules on it, and unlike BIP66/BIP65 it has no script flag to
 * read it from -- BIP34 is not a script rule. Mainnet's is 227,931; every
 * other chain in this tree activates it at or before genesis, which the
 * comparison `height >= h` then satisfies for every block. */
static long dlc_bip34_height(void){
    extern const chainparams_t* g_chainp;
    if (g_chainp && g_chainp->id == CHAIN_MAIN) return 227931L;
    return 0L;
}

static int __attribute__((unused)) dlc_headers_connect_ok(unsigned char* hst, long have, const unsigned char loc[32]){
    unsigned char rec[112];
    if(have <= 0) return 1;                                   /* fresh store: nothing to connect to */
    if(hst_get_at(hst, (unsigned long long)have, rec) != 1) return 0;
    return memcmp(rec + 4, loc, 32) == 0;                     /* header[4..36) = hashPrevBlock */
}
/* drop everything appended past `have`: headers.dat is the store's backing
 * file (112-byte records), so truncate it and reload */
/* the reorg handoff (daemon/reorg.c): the archive was rewound to the fork
 * point; headers.dat must follow, or the next header sync reads the stale
 * mirror as "already current" and the downloader never asks for the
 * replacement (2026-09-09). The next dlc run re-reads the file. */
static int g_dl_parallel_now = 0;
/* the mirror as the best header chain, for the reorg module: one loaded copy,
 * refreshed when the file's size changes (an append here, a fetch elsewhere) */
static unsigned char g_mirror_hst[4096]; static off_t g_mirror_size = -1;
static int dl_mirror_load(void){
    struct stat s; if(stat("headers.dat", &s) != 0) return 0;
    if(s.st_size != g_mirror_size){ hst_close(g_mirror_hst); hst_init(g_mirror_hst); hst_reload(g_mirror_hst); g_mirror_size = s.st_size; }
    return 1;
}
static int dl_mirror_hash_at(long height, unsigned char out[32]){
    if(height < 0 || !dl_mirror_load() || height >= hst_count(g_mirror_hst)) return 0;
    unsigned char rec[112]; if(hst_get_at(g_mirror_hst, (unsigned long long)height, rec) != 1) return 0;
    memcpy(out, rec + 80, 32); return 1;
}
static int dl_mirror_append(const unsigned char hdr80[80], long height){
    if(!dl_mirror_load() || hst_count(g_mirror_hst) != height) return 0;   /* only a continuation of the mirror's tip */
    unsigned char bh[32]; block_hash(bh, hdr80);
    if(hst_append(g_mirror_hst, hdr80, bh) < 0) return 0;
    struct stat s; if(stat("headers.dat", &s) == 0) g_mirror_size = s.st_size;
    return 1;
}
/* a header page the fetch refused because it forks below our tip: retained
 * in the fork tree with its work from the fork base (Core keeps every valid
 * header; a probe decides whether it is heavier) */
static long dl_retain_page(const unsigned char* first, unsigned long cnt, long pos){
    extern int hdrtree_add(const unsigned char*, long, const unsigned char*);
    extern int store_chainwork_get_at(void*, long, unsigned char*);
    extern void block_work(unsigned char*, unsigned); extern void chainwork_add(unsigned char*, const unsigned char*, const unsigned char*);
    unsigned char cum[16]; memset(cum, 0, 16);
    if(pos > 0 && store_chainwork_get_at(store_buf, pos - 1, cum) != 1) return 0;
    long n = 0;
    for(unsigned long j = 0; j < cnt; j++){
        const unsigned char* h = first + j * 81; unsigned bits; memcpy(&bits, h + 72, 4);
        unsigned char w[16]; block_work(w, bits); chainwork_add(cum, cum, w);
        if(hdrtree_add(h, pos + (long)j, cum) == 1) n++;
    }
    return n;
}
static void dl_headers_truncate_to(long keep){
    struct stat s;
    if(stat("headers.dat", &s) != 0 || s.st_size <= (off_t)keep * 112) return;
    if(truncate("headers.dat", (off_t)keep * 112) == 0)
        fprintf(stderr,"[dl] header mirror rolled back to %ld record(s) for the reorg handoff\n", keep);
    else fprintf(stderr,"[dl] could not roll headers.dat back to %ld record(s): %s\n", keep, strerror(errno));
    g_dl_parallel_now = 1;
}
static void dlc_headers_rollback(unsigned char* hst, long have){
    if(truncate("headers.dat", (off_t)have * 112) != 0)
        fprintf(stderr,"[dlc] could not roll headers.dat back to %ld record(s): %s\n", have, strerror(errno));
    hst_close(hst);
    hst_init(hst);
    hst_reload(hst);
}

#include "main_header_sync.h"
/* ---- the downloader's wire accounting (2026-09-19) ------------------------
 * getnettotals.totalbytessent and every download worker's getpeerinfo
 * bytessent were 0 for the whole of an IBD: the relay legs are counted from
 * TCP_INFO in the process that holds them, and nothing counted the sockets
 * the downloader opens -- the header phase, the helpers' getdata for every
 * block. Run 27 pulled ~73 GB and reported ~0 sent.
 *
 * Counted where the bytes cross: p2p_write's hook (the upload pacer's) and
 * p2p_read's (installed for the downloader's scope), both in every process
 * the download runs in. Core's accounting: each message counts its full wire
 * size, the 24-byte header included, into the peer's total and its
 * per-message map (net.cpp AccountForSentBytes / mapRecvBytesPerMsgType).
 * The downloader dials v1 only (node_handshake), so plen + 24 IS the wire.
 *
 * Totals go to node_status_t.dl_wire_sent / dl_wire_recv, atomically --
 * several helpers add at once -- and never reset, as Core's never do. The
 * per-connection figures go to the worker's own stats slot. A connection
 * still handshaking counts into a private pending set first: the parent
 * keeps publishing the previous peer until the handshake succeeds, and those
 * bytes are the NEW peer's. */
static int g_dl_wire_scope = 0;                    /* 1 inside dl_catchup; forked helpers inherit it */
static volatile dlc_stat_t* g_dlc_me = NULL;       /* a helper's own stats slot; NULL in the parent */
static long long dlc_now_ms(void);
static void dlc_chunk_progress(void* arg){ (void)arg; alarm((unsigned)g_dlc_budget_s); if(g_dlc_me) g_dlc_me->last_block_ms = dlc_now_ms(); }
static int g_dlc_conn_fd = -1;                     /* the connection g_dlc_me publishes */
static long long g_dlc_pend_sent, g_dlc_pend_recv, g_dlc_pend_spm[RPC_MSG_N], g_dlc_pend_rpm[RPC_MSG_N];
/* The BOOT catch-up (bmc.bootcatchup=1, the default) runs before main()
 * creates the shared status table, so its bytes go to this pair instead --
 * MAP_SHARED, for the helpers it forks -- and main() folds them into the
 * table when it creates it. [0] sent, [1] received. */
static volatile long long* g_dl_wire_boot = NULL;
static int peer_slot_of_fd(int fd);
static int dl_wire_note(int fd, int recv, const char* cmd, unsigned cmdlen, unsigned plen){
    if(!g_dl_wire_scope) return 0;
    volatile long long* tot = g_node_status ? (recv ? &g_node_status->dl_wire_recv : &g_node_status->dl_wire_sent)
                            : g_dl_wire_boot ? &g_dl_wire_boot[recv ? 1 : 0] : NULL;
    if(!tot) return 0;
    if(!g_dlc_me && peer_slot_of_fd(fd) >= 0) return 0;     /* a relay leg in the parent: TCP_INFO counts those */
    long long n = (long long)plen + 24;
    int mi = rpc_msg_index(cmd, cmdlen);
    __sync_fetch_and_add((long long*)tot, n);
    if(g_dlc_me){
        if(fd == g_dlc_conn_fd){
            if(recv){ g_dlc_me->wire_recv += n; g_dlc_me->recv_pm[mi] += n; }
            else    { g_dlc_me->wire_sent += n; g_dlc_me->sent_pm[mi] += n; }
        } else {
            if(recv){ g_dlc_pend_recv += n; g_dlc_pend_rpm[mi] += n; }
            else    { g_dlc_pend_sent += n; g_dlc_pend_spm[mi] += n; }
        }
    }
    return 1;
}
/* p2p_read's hook for the download's scope (installed by dl_catchup) */
static void dl_read_note(int fd, const char* cmd, unsigned plen){ (void)dl_wire_note(fd, 1, cmd, 12, plen); }
/* a helper dialled a new peer: nothing is published for it until it hands */
static void dlc_wire_dial(void){
    g_dlc_conn_fd = -1;
    g_dlc_pend_sent = g_dlc_pend_recv = 0;
    memset(g_dlc_pend_spm, 0, sizeof g_dlc_pend_spm); memset(g_dlc_pend_rpm, 0, sizeof g_dlc_pend_rpm);
}
/* ...and the handshake succeeded: the slot now describes THIS connection */
static void dlc_wire_adopt(int fd){
    if(!g_dlc_me) return;
    g_dlc_me->wire_sent = g_dlc_pend_sent; g_dlc_me->wire_recv = g_dlc_pend_recv;
    for(int i = 0; i < RPC_MSG_N; i++){ g_dlc_me->sent_pm[i] = g_dlc_pend_spm[i]; g_dlc_me->recv_pm[i] = g_dlc_pend_rpm[i]; }
    g_dlc_conn_fd = fd;
}
/* fwd decls: the worker judges its own chunk before these are defined */
static long long dlc_now_ms(void);
#ifndef __APPLE__
static long dlc_proc_rchar(pid_t pid);
#endif
static void dlc_fmt_rate(char* buf, size_t cap, double bytes_per_sec); /* fwd decls, defined below */
static void dlc_fmt_bytes(char* buf, size_t cap, double bytes);

/* the worker's phase, for the parent's eviction line (2026-10-05) */
typedef enum { DLC_PH_START = 0, DLC_PH_WAIT_WINDOW, DLC_PH_HEADERS, DLC_PH_CONNECT, DLC_PH_HANDSHAKE,
               DLC_PH_STAGE_OPEN, DLC_PH_FETCH, DLC_PH_PUBLISH, DLC_PH_BACKOFF, DLC_PH_DONE } dlc_phase_t;
static const char* dlc_phase_name(int p){
    static const char* n[] = { "starting", "waiting at the full window", "reading the chunk's headers", "connecting",
                               "in the handshake", "opening the staging file", "fetching", "publishing the chunk",
                               "backing off after a failed fetch", "done" };
    return (p >= 0 && p < (int)(sizeof n / sizeof *n)) ? n[p] : "?";
}
#define DLC_PHASE(p) do{ mystat->phase=(p); mystat->phase_ms=dlc_now_ms(); g_dlc_phase_now=(p); }while(0)
/* one line on a child's kernel state: /proc/<pid>/stat's state letter,
 * wchan and the syscall number it is blocked in (readable by the parent:
 * ptrace scope admits an ancestor). Best effort; "?" where unreadable. */
static void dlc_proc_brief(pid_t pid, char* out, size_t cap){
    char p[64], st = '?', wchan[64] = "?", sc[32] = "?";
    snprintf(p, sizeof p, "/proc/%d/stat", (int)pid);
    FILE* f = fopen(p, "r");
    if(f){ char line[512]; if(fgets(line, sizeof line, f)){ char* rp = strrchr(line, ')'); if(rp && rp[1] == ' ' && rp[2]) st = rp[2]; } fclose(f); }
    snprintf(p, sizeof p, "/proc/%d/wchan", (int)pid);
    f = fopen(p, "r"); if(f){ if(fgets(wchan, sizeof wchan, f)){ wchan[strcspn(wchan, "\n")] = 0; if(!wchan[0]) strcpy(wchan, "0"); } fclose(f); }
    snprintf(p, sizeof p, "/proc/%d/syscall", (int)pid);
    f = fopen(p, "r"); if(f){ if(fgets(sc, sizeof sc, f)) sc[strcspn(sc, " \n")] = 0; fclose(f); }
    snprintf(out, cap, "state=%c wchan=%s syscall=%s", st, wchan, sc);
}
static int dlc_worker(int w, long end_h, char live[][DL_POOL_SLOT], int nlive,
                      int slot0, volatile long* next_claim, volatile long* done_count,
                      volatile dlc_stat_t* mystat, volatile int* claimed,
                      volatile int* banned, volatile double* ema){
    /* SIGUSR1 registered for this worker's WHOLE lifetime, not just around
     * the node_ibd_blocks_s call below -- the parent can send it any time
     * it spots sustained near-zero bandwidth, which won't always land while
     * the per-chunk alarm guard (further down) has it re-armed. Left
     * unregistered here, a stray signal landing between chunks would hit
     * the default SIGUSR1 disposition (terminate) and kill this whole
     * worker instead of just its dead connection. The handler only sets a
     * flag either way, so an early/idle delivery is harmless -- the next
     * guarded call resets the flag before it matters. */
    { struct sigaction sa0; memset(&sa0,0,sizeof sa0); sa0.sa_handler=mux_budget_alarm; sigemptyset(&sa0.sa_mask); sigaction(SIGUSR1,&sa0,NULL); }
    g_dlc_me = mystat; dlc_wire_dial();   /* this process's p2p bytes are its peer's (dl_wire_note) */
    int lfd=open("append.lock", O_RDWR|O_CREAT|O_CLOEXEC, 0644);
    if(lfd<0){ fprintf(stderr,"[dlc w%d] no lock\n",w); return 1; }
    static unsigned char st[4096]; store_init(st);
    *(int*)((char*)st+40)=lfd;
    /* NET-15 (audit 2026-09-03): this hardcoded MAINNET's magic into every
     * frame the catch-up worker wrote, on every chain, while every other
     * writer uses net_magic -- so a testnet4/signet/regtest archive carried
     * mainnet frames. The frame magic is never read back today (see the note
     * at the store's own frame writer), so it was an inconsistency rather
     * than a fault, but it is exactly what a future frame-magic check or an
     * external reindex tool would trip over. */
    { extern unsigned int net_magic; *(int*)((char*)st+36) = (int)net_magic; }
    *(int*)((char*)st+28)=0;            /* cur_file_no=0 */
    *(int*)((char*)st+0)=-1;            /* no blk fd yet */
    static unsigned char buf[24<<20]; static unsigned char scratch[8<<20];
    unsigned cap=(unsigned)(sizeof scratch/32);
    /* ---- DMN-8 (audit 2026-09-03): the per-chunk header scratch ----
     * This was "/tmp/dlc_hdr_<pid>.dat", opened O_RDWR|O_CREAT|O_TRUNC with
     * no O_EXCL and no O_NOFOLLOW, and never unlinked: a classic symlink race
     * in a world-writable directory, plus a file left behind on every boot.
     * PrivateTmp=yes hides it on the live host, but not for the runbook's
     * manual invocation or any other host.
     *
     * It now lives in the DATADIR -- main() has already chdir'd there, which
     * is why headers.dat below opens relatively -- so no other user can
     * pre-create the path. It is created exclusively, never followed through
     * a symlink, and unlinked IMMEDIATELY after the open: the fd is all this
     * code ever uses, so from that point the file is anonymous, cannot be
     * opened by anyone else, and cannot survive the process. The unlink
     * before the open clears a stale file from a crashed run that happened to
     * hold this pid. */
    char hp_[64]; snprintf(hp_,sizeof hp_,"dlc_hdr_%d.dat",getpid());
    static unsigned char hst[64]; static unsigned char rec[112];
    int slot=slot0; long total=0; long stalled=0;
    int fd=-1; int held=-1;   /* index into live[]/claimed[] currently held, or -1 */
    /* bmc.dlshape=core (2026-10-04): the lookahead. While chunk A is being
     * fetched this worker also holds its NEXT claim, B, so the rolling fetch
     * can keep 16 blocks in flight across the boundary (Core tops a peer up
     * as each block lands). B becomes the next iteration's A. */
    long la_lo=-1;
    char hp2_[64]; snprintf(hp2_,sizeof hp2_,"dlc_hdr2_%d.dat",getpid());
    static unsigned char hst2[64];
#define DLC_RELEASE() do{ if(held>=0){ claimed[held]=0; held=-1; } }while(0)
    for(;;){
        stalled=0;                          /* per CHUNK: run 10's cascade was this counter surviving into the next chunk */
        /* the claim, in Core's order: a chunk that needs retrying first;
         * else the next new chunk, but only inside the download window
         * above the first hole; while the window is blocked, keep checking
         * the ring, and after DLC_WINDOW_HELP_SECS fetch the blocking chunk
         * ourselves rather than wait on a worker that may be gone. */
        int helping=0;
        long lo=-1;
        if(la_lo>=0){ lo=la_lo; la_lo=-1; }      /* Core mode: the lookahead claimed last time */
        else lo=dlc_retry_pop(next_claim);
        if(lo<0){
            /* the committer's stalled cursor chunk, before anything new: one
             * helper (the CAS on HELPING), and not a chunk that is already
             * staged (the owner finished in the meantime) */
            lo=dlc_take_cursor_want(next_claim, &helping);
        }
        if(lo<0){
            int waited_ticks=0;                 /* 200 ms each */
            for(;;){
                long peek=next_claim[DLC_CTL_CLAIM], fh=next_claim[DLC_CTL_FIRST_HOLE];
                long anchor=dlc_window_anchor(next_claim[DLC_CTL_APPLIED], fh);   /* the CONNECTED tip when the engine is here (2026-09-10) */
                if(peek>end_h || dlc_window_allows(peek, anchor, g_dlc_window)) break;
                /* The published anchor is up to one 10 s tick old. On the
                 * early chain the window drains in a couple of seconds, so
                 * run 11 (2026-09-07) sat idle between ticks: 32,241 blocks
                 * at five minutes against run 9's 86,000, 512 waits. Blocked
                 * on a stale anchor, ask the parent for a fresh one; wait
                 * only when the frontier really is where the anchor says.
                 * A worker waiting here never fetches the blocking chunk
                 * itself any more: the parent evicts its holder when it
                 * stalls the window (dlc_stall_tick) and the chunk comes
                 * through the retry ring, which this loop keeps checking. */
                next_claim[DLC_CTL_WANT_ANCHOR]=1;   /* the parent rescans within 200 ms; our own reads must not touch our io counters */
                lo=dlc_retry_pop(next_claim); if(lo>=0) break;
                /* 2026-10-05: the committer's cursor help was published to
                 * DLC_CTL_CURSOR_WANT after 30 s with a third of the window
                 * staged -- and nobody read it. The only reader was the claim
                 * above, which a worker passes once per chunk; every worker
                 * waiting HERE, at the full window, was exactly the one that
                 * should have taken it. Runs 34 and 35: "cursorhelp 0" for the
                 * whole run while 64 chunks sat staged above a 7-minute hole. */
                lo=dlc_take_cursor_want(next_claim, &helping); if(lo>=0) break;
                if(waited_ticks==0){ __sync_fetch_and_add(&next_claim[DLC_CTL_N_WAIT], 1L); DLC_PHASE(DLC_PH_WAIT_WINDOW); }
                { long long t0=dlc_now_ms(); usleep(200000); mystat->win_wait_ms += dlc_now_ms()-t0; }
                waited_ticks++;
            }
            if(lo<0) lo=__sync_fetch_and_add(next_claim,g_dlc_chunk);
        }
        if(lo>end_h){ if(fd>=0) close(fd); DLC_RELEASE(); break; }
        long hi=lo+g_dlc_chunk-1; if(hi>end_h) hi=end_h;
        if(dlc_chunk_all_present(lo,hi)) continue;
        mystat->cur_lo=lo; mystat->cur_hi=hi;                          /* getpeerinfo's inflight */
        DLC_PHASE(DLC_PH_HEADERS);

        unlink(hp_);                       /* DMN-8: stale file from a crashed run */
        int hfd=open(hp_,O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
        if(hfd<0){ if(fd>=0) close(fd); DLC_RELEASE(); break; }
        unlink(hp_);                       /* DMN-8: anonymous from here on */
        *(int*)((char*)hst+0)=hfd; *(long*)((char*)hst+8)=0;
        long n=0; FILE* mf=fopen("headers.dat","rb");
        for(long k=lo;k<=hi;k++){
            if(mf && fseek(mf,k*112,SEEK_SET)==0 && fread(rec,1,112,mf)==112){ if(hst_append(hst,rec,rec+80)<0) break; n++; }
            else break;
        }
        if(mf) fclose(mf);
        if(n<=0){ close(hfd); if(fd>=0) close(fd); DLC_RELEASE(); break; }
        /* Core mode: claim the lookahead B -- a NEW chunk, only if the window
         * allows it now (never wait for it: Core requests nothing past its
         * window either), and its headers into hst2. A retried chunk is never
         * a lookahead, so B is always above A and the stall rule, which keys
         * on the chunk a worker is completing, still sees the oldest one. */
        long bl=-1, bn=0; int hfd2=-1;
        int rolling = g_dlc_core || lo < g_dlc_roll_below;   /* plan B9: the early chain rolls under bmc's rules too */
        if(rolling){
            long peek=next_claim[DLC_CTL_CLAIM], fh=next_claim[DLC_CTL_FIRST_HOLE];
            long anchor=dlc_window_anchor(next_claim[DLC_CTL_APPLIED], fh);
            if(peek<=end_h && dlc_window_allows(peek, anchor, g_dlc_window)){
                bl=__sync_fetch_and_add(next_claim,g_dlc_chunk);
                if(bl>end_h) bl=-1;
            }
            if(bl>=0){
                long bh=bl+g_dlc_chunk-1; if(bh>end_h) bh=end_h;
                unlink(hp2_);
                hfd2=open(hp2_,O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
                if(hfd2>=0){
                    unlink(hp2_);
                    *(int*)((char*)hst2+0)=hfd2; *(long*)((char*)hst2+8)=0;
                    FILE* mf2=fopen("headers.dat","rb");
                    for(long k=bl;k<=bh;k++){
                        if(mf2 && fseek(mf2,k*112,SEEK_SET)==0 && fread(rec,1,112,mf2)==112){ if(hst_append(hst2,rec,rec+80)<0) break; bn++; }
                        else break;
                    }
                    if(mf2) fclose(mf2);
                }
                if(bn<=0){ if(hfd2>=0) close(hfd2); hfd2=-1; dlc_retry_push(next_claim, bl); bl=-1; bn=0; }   /* cannot stage it: give it back */
            }
        }

        int guard=0, chunk_ok=0, delivered_elsewhere=0;
        for(;;){
            if(fd<0){
                /* 2026-10-06: the stall rule rings this chunk at the first
                 * eviction, so on a redial an idle worker may already have
                 * delivered it (run 36: 680 ms, against this worker's 15-30 s
                 * of dial + handshake + fetch on a fresh peer). Staged, or
                 * committed: release it and claim the next. One access()
                 * per dial. */
                if(dlc_stage_exists(lo) || hi <= next_claim[DLC_CTL_COMMIT_TIP]){ delivered_elsewhere=1; break; }
                int ok=0;
                /* ONE linear scan per attempt (dlc_pick_peer): the
                 * highest-EMA unclaimed/unbanned peer when the parent has
                 * speed knowledge, else exactly the old (slot+a)%nlive
                 * rotation. Losing a CAS race simply re-asks -- the peer the
                 * other worker won is now claimed and drops out of the scan. */
                for(int q=0;q<nlive && !ok;q++){
                    int idx=dlc_pick_peer(nlive, slot, g_dlc_core ? NULL : ema, claimed, banned, mystat->pool_median_bps*DLC_ROTATE_FRACTION);   /* Core mode: no speed ranking, the (shuffled) rotation */
                    if(idx<0) break;
                    const char* cand=live[idx];
                    int cp2=0; unsigned ip=0; if(!dlc_parse_peer(cand, &ip, &cp2)) continue;
                    /* claim this peer for exclusive use FIRST -- a real peer
                     * IP is only worth as much as its own bandwidth, so two
                     * workers sharing one starves both instead of using a
                     * second distinct peer that's sitting idle. */
                    if(!__sync_bool_compare_and_swap(&claimed[idx],0,1)) continue;
                    /* the entry's own port when it has one; the chain default is only a
                     * fallback for bare addresses (same rule as the header tries) */
                    { int cpc = cp2 ? cp2 : node_config_peer_port(cand); if(!cpc) cpc = g_chainp->default_port;   /* addnode=host:port keeps its port here too */
                      cp2 = cpc; }
                    if(peer_known_no_witness(cand)){ if(ema[idx]<=0.0) ema[idx]=1.0; claimed[idx]=0; slot=(idx+1)%nlive; continue; }   /* no witness bit: skip before the socket; and no longer "untried" to the picker */
                    dial_gate_wait();
                    DLC_PHASE(DLC_PH_CONNECT);
                    int fdc=tcp_connect_ip(ip,(unsigned short)htons((unsigned short)cp2));
                    if(fdc<0){ if(ema[idx]<=0.0) ema[idx]=1.0; claimed[idx]=0; continue; }   /* tried, unreachable: the picker must not offer it as untried again */
                    dlc_wire_dial();                  /* the handshake's bytes belong to this connection, published once it succeeds */
                    /* Core mode: Core has no per-read timeout on a download
                     * peer; its inactivity bound is 20 minutes (TIMEOUT_INTERVAL) */
                    struct timeval tv; tv.tv_sec=g_dlc_core ? 1200 : 20; tv.tv_usec=0; setsockopt(fdc,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof tv);
                    /* 2026-09-06: a getdata is small and is the ONLY thing
                     * standing between this worker and the peer's reply, so
                     * Nagle can only delay it -- and p2p_write sends a message
                     * as more than one segment, which is exactly the shape
                     * that waits for the peer's delayed ACK. Measured on a
                     * loopback fixture: ~45 ms per getdata without, ~5 ms
                     * with the peer ACKing immediately. */
                    { int one=1; setsockopt(fdc,IPPROTO_TCP,TCP_NODELAY,&one,sizeof one); }
                    /* 2026-10-05: the parent's eviction (SIGUSR1) must END a
                     * socket wait, not just set a flag: with no fd armed the
                     * handler did nothing to a handshake read, and a peer
                     * trickling its version bytes reset SO_RCVTIMEO on every
                     * byte. Same arming as the relay legs (mux_budget_alarm
                     * shuts the socket down; the read returns EOF). */
                    DLC_PHASE(DLC_PH_HANDSHAKE);
                    mux_budget_fd=fdc;
                    int hs=node_handshake(fdc);
                    mux_budget_fd=-1;
                    if(hs==1 && peer_has_witness(cand)){
                        fd=fdc; ok=1; held=idx; slot=(idx+1)%nlive;
                        ibd_pipeline_drop_carry();   /* a new socket may reuse an old fd number: nothing carried applies to it */
                        dlc_wire_adopt(fdc);    /* getpeerinfo's bytes are this connection's, handshake included */
                        mystat->held_idx=idx;   /* so the parent can ban THIS peer on early-kill */
                        strncpy((char*)mystat->peer,cand,63);
                        { rpc_peer_t v; memset(&v,0,sizeof v); rpc_peer_from_version(&v, g_peer_version_payload, g_peer_version_len);   /* for getpeerinfo */
                          mystat->proto=v.proto; mystat->services=v.services; mystat->start_height=v.start_height;
                          memcpy((char*)mystat->subver, v.subver, sizeof mystat->subver); mystat->conn_time=(long long)time(NULL); mystat->bytes_peer=0;
                          memcpy((char*)mystat->addrlocal, (const char*)v.addrlocal, sizeof mystat->addrlocal); }
                        /* fresh peer -- the displayed chunks/blocks/guard
                         * must reflect THIS connection, not accumulate
                         * across every peer this worker slot has ever
                         * cycled through (that read as "the new peer has
                         * already done N chunks" when really the old, now-
                         * dropped peer did them). */
                        mystat->chunks=0; mystat->blocks=0; mystat->guard=0;
                    }
                    else { if(ema[idx]<=0.0) ema[idx]=1.0; claimed[idx]=0; close(fdc); }   /* handshake or witness failed: same */
                }
                if(!ok){
                    stalled++;
                    /* Could not connect to ANY unbanned peer. Bans are an
                     * optimisation, not a correctness property, so lift them
                     * rather than stall the download: a slow peer beats no
                     * peer, and a permanently-empty pool is how this used to
                     * spin, printing "peers exhausted" 20,495 times while the
                     * sync went nowhere. Amnesty is idempotent and cheap. */
                    if(stalled==10 || stalled==25){
                        int lifted=0;
                        for(int q=0;q<nlive;q++) if(banned[q]){ banned[q]=0; lifted++; }
                        if(lifted) fprintf(stderr,"[dlc w%d] no reachable peer -- amnesty, un-banned %d peer(s)\n", w, lifted);
                    }
                    if(stalled>40){ fprintf(stderr,"[dlc w%d] peers exhausted\n",w); break; }
                    sleep(3); slot=(slot+7)%(nlive>0?nlive:1); continue;
                }
                stalled=0;
            }
            /* budget the WHOLE transfer's wall-clock, not just the socket
             * read timeout -- a peer trickling a few KB/s keeps resetting
             * SO_RCVTIMEO on every partial read and would never trip that,
             * but is still worth dropping in favor of a fresh peer from the
             * pool. Same bounded-call pattern as do_outbound_sync_bounded
             * above: on budget expiry the socket may hold a partial frame,
             * so it is NOT safe to keep using it -- drop unconditionally.
             * SIGUSR1 gets the SAME handler as SIGALRM: the parent's status
             * loop already samples this worker's real /proc/<pid>/io
             * bandwidth every 10s for the live display, so it can spot an
             * OBVIOUSLY dead connection (sustained near-zero, not just slow)
             * well before the flat wall-clock budget would fire, and signal
             * this worker to abandon early instead of sitting out the full
             * DLC_CHUNK_BUDGET_SECS on a peer that was never going anywhere. */
            struct sigaction sa, old; memset(&sa,0,sizeof sa);
            sa.sa_handler=mux_budget_alarm; sigemptyset(&sa.sa_mask);
            sigaction(SIGALRM,&sa,&old);   /* SIGUSR1 already registered for this worker's whole life, above */
            /* 2026-10-05: a drop that arrived while this worker was NOT
             * fetching (dialing, in a handshake, reading headers) used to be
             * reset here without a word -- the parent saw an eviction nobody
             * answered. Say so, and count it as the worker's timeout: the
             * peer it was meant for is already gone. */
            if(mux_sync_budget_fired){
                /* the phase is the one the handler saw, not this one: the
                 * check sits after the handshake, so "the phase now" was
                 * always "in the handshake" (run 36, 20 of 20 lines) */
                fprintf(stderr,"[dlc w%d] the parent's %s arrived while this worker was %s, not fetching -- acknowledged late; continuing on %s for chunk [%ld,%ld]\n",
                        w, mux_sync_budget_sig==SIGUSR1 ? "drop" : "alarm", dlc_phase_name((int)mux_budget_phase), mystat->peer, lo, hi);
                mystat->timeouts++; mystat->kill_reason=0;
                if(mux_sync_budget_sig==SIGUSR1) mystat->evict_acks++;
            }
            mux_sync_budget_fired=0; mux_sync_budget_sig=0;
            ibd_pipeline_set_progress(dlc_chunk_progress, 0);   /* each arriving block re-arms this */
            ibd_pipeline_set_bytes(dlc_chunk_bytes);
            alarm((unsigned)g_dlc_budget_s);
            /* 2026-09-06: the whole chunk in ONE getdata, blocks placed by
             * hash as they arrive (daemon/ibd_pipeline.c). node_ibd_blocks_s
             * asked for one block and waited for it before asking for the
             * next, so every block cost a full round trip: 16 helpers against
             * 16 real peers moved 0.23-1.2 MB/s each on the fresh-sync
             * benchmark. Core keeps 16 blocks in flight per peer for the same
             * reason. Same validation per block, block for block. */
            long long chunk_t0 = dlc_now_ms();
#ifdef __APPLE__
            /* the wire total of THIS connection is the self-sample (see the
             * dlc_proc_wbytes_darwin note); rchar has no Darwin equivalent */
            long chunk_r0 = (long)mystat->wire_recv;
#else
            long chunk_r0 = dlc_proc_rchar(getpid());   /* for the boundary-rotation verdict */
#endif
            /* 2026-09-08: the chunk goes to a staging file, not the archive;
             * the committer appends it in height order (see dlc_commit_chunk) */
            DLC_PHASE(DLC_PH_STAGE_OPEN);
            char stmp[96]; int sfd=dlc_stage_open_tmp(stmp,sizeof stmp,lo);
            if(sfd<0){ fprintf(stderr,"[dlc w%d] stage: cannot create %s (%s)\n", w, stmp, strerror(errno)); close(fd); fd=-1; DLC_RELEASE(); break; }
            g_stage_fd=sfd; ibd_pipeline_set_sink(dlc_stage_sink);
            DLC_PHASE(DLC_PH_FETCH);
            mux_budget_fd=fd;   /* 2026-10-05: the eviction and the stall alarm shut THIS socket down (see the handshake note above) */
            long r = rolling
                   ? ibd_fetch_chunk_rolling(fd, st, hst, lo, n, bl>=0 ? (void*)hst2 : NULL, bl, bn, DLC_CORE_INFLIGHT,
                                             buf, (unsigned)sizeof buf, scratch, cap)
                   : ibd_fetch_chunk_pipelined(fd, st, hst, lo, n, buf, (unsigned)sizeof buf, scratch, cap);
            mux_budget_fd=-1;
            if(r<0 || mux_sync_budget_fired) ibd_pipeline_drop_carry();   /* the socket is about to close */
            mystat->wait_ms += ibd_pipeline_last_wait_ms();
            mystat->wall_ms += ibd_pipeline_last_wall_ms();
            alarm(0); sigaction(SIGALRM,&old,NULL);
            close(sfd); g_stage_fd=-1;
            DLC_PHASE(DLC_PH_PUBLISH);
            if(r>=0 && !mux_sync_budget_fired){
                char sfin[64]; dlc_stage_path(sfin,sizeof sfin,lo);
                if(hi <= next_claim[DLC_CTL_COMMIT_TIP]) unlink(stmp);          /* a helper delivered it first: already committed, nothing to publish */
                else if(rename(stmp,sfin)!=0){ fprintf(stderr,"[dlc w%d] stage: cannot publish %s (%s)\n", w, sfin, strerror(errno)); unlink(stmp); r=IBD_FAIL_STORE; }
                else __sync_fetch_and_add(&next_claim[DLC_CTL_STAGED],1L);
            } else unlink(stmp);
            store_reload(st);
            guard++;
            if(mux_sync_budget_fired){
                mystat->timeouts++;   /* covers both the flat budget AND an early-kill signal -- same code path */
                char lastbw[16]; dlc_fmt_rate(lastbw,sizeof lastbw,mystat->last_bw_bps);
                /* the line says WHICH rule fired: the parent's pool-relative
                 * dead-weight verdict (SIGUSR1), or this worker's own stall
                 * clock (SIGALRM: no block for DLC_CHUNK_BUDGET_SECS). Before
                 * 2026-09-07 both printed "dead weight", and 429 of 432 such
                 * lines in one run were the alarm, not the verdict. */
                fprintf(stderr,"[dlc w%d] %s %s%s (last measured %s, completed %ld chunk(s)/%ld block(s) on this peer); dropping for a fresh peer\n",
                        w, mystat->peer,
                        mux_sync_budget_sig==SIGUSR1 ? (mystat->kill_reason==1 ? "stalling the window (held its oldest missing chunk while it was full)" : "dead weight")
                                                     : "stalled: no block for ",
                        mux_sync_budget_sig==SIGUSR1 ? "" : (g_dlc_budget_s==DLC_CHUNK_BUDGET_SECS ? "120s" : "Core's block download timeout"),
                        lastbw, mystat->chunks, mystat->blocks);
                if(mux_sync_budget_sig==SIGUSR1) mystat->evict_acks++;
                mystat->kill_reason=0;
                /* 2026-10-06: the signal is consumed HERE. Left set, the
                 * next pass's pre-fetch check read it as a drop that had
                 * arrived during the new handshake and printed a false
                 * "acknowledged late" after every drop line in run 36 (20
                 * of 20), counting each eviction twice. A signal landing in
                 * the microseconds between the fetch's return and this
                 * clear is lost, and loses nothing: the socket is closing
                 * and the parent's second eviction rings the chunk. */
                mux_sync_budget_fired=0; mux_sync_budget_sig=0;
                close(fd); fd=-1; DLC_RELEASE();
                slot=(slot+1)%(nlive>0?nlive:1);
                if(guard>400){ fprintf(stderr,"[dlc w%d] reconnect budget [%ld,%ld]\n",w,lo,hi); break; }
                continue;   /* r is unreliable after an EINTR'd read; don't trust it */
            }
            if(r>=0){
                chunk_ok=1;
                /* clean completion. KEEP fd (and claim) for the next chunk --
                 * unless this peer ran under half the pool median over the
                 * chunk, in which case rotate NOW, with nothing in flight and
                 * nothing to discard (see dlc_rotate_after_chunk). Chunks
                 * under 2 s (the early chain) are not judged: round-trip
                 * bound, and the rate would be noise. */
                double secs = (double)(dlc_now_ms() - chunk_t0) / 1000.0;
#ifdef __APPLE__
                long chunk_r1 = (long)mystat->wire_recv;
#else
                long chunk_r1 = dlc_proc_rchar(getpid());
#endif
                double chunk_bps = (secs >= 2.0 && chunk_r0 >= 0 && chunk_r1 >= chunk_r0) ? (double)(chunk_r1 - chunk_r0) / secs : -1.0;
                /* bmc.benchlog (2026-10-04): one line per completed chunk --
                 * wall, the wait before first bytes, bytes, and the most
                 * blocks in flight (16 under bmc.dlshape=core; the whole
                 * chunk under bmc's own shape) */
                dlc_benchlog_chunk(w, (const char*)mystat->peer, lo, n, ibd_pipeline_last_wall_ms(), ibd_pipeline_last_wait_ms(),
                                   (chunk_r0 >= 0 && chunk_r1 >= chunk_r0) ? chunk_r1 - chunk_r0 : 0,
                                   rolling ? (int)ibd_pipeline_max_inflight() : (int)n);
                double med = mystat->pool_median_bps;
                if(!g_dlc_core && dlc_rotate_after_chunk(chunk_bps, med) && dlc_replace_allowed((int)next_claim[DLC_CTL_FREE_PEERS])){   /* Core rotates nobody for speed */   /* 2026-09-10: no free peer, no rotation -- the window's tail judges */
                    __sync_fetch_and_add(&next_claim[DLC_CTL_N_ROTATE], 1L);   /* counted on the tick line; nothing is discarded, so no line per event */
                    /* hand the verdict's number to the picker: the parent's
                     * tick-EMA lags (alpha 0.5 over 10 s ticks), and a peer
                     * whose EMA still read above the bar was re-picked 17
                     * times in five minutes on the 2026-09-07 scratch node. */
                    { long hi = mystat->held_idx; if(hi>=0 && hi<nlive) ema[hi] = chunk_bps; }
                    close(fd); fd=-1; DLC_RELEASE();
                    slot=(slot+1)%(nlive>0?nlive:1);
                }
                break;
            }
            /* the chunk failed on this peer. Say WHY -- the first three times
             * and every hundredth after: run 10 (2026-09-07) had a worker
             * fail 400 chunks in 45 s and abandon the chunk with no line
             * between the rotation before it and "reconnect budget". */
            __sync_fetch_and_add(&next_claim[DLC_CTL_N_FAIL], 1L);
            { long hi_=mystat->held_idx; if(hi_>=0 && hi_<nlive) ema[hi_]=dlc_ema_after_failure(ema[hi_]); }   /* the picker must move on */
            if(guard==3 || guard%100==0)      /* one peer failing once is normal; three in a row on one chunk is worth a line */
                fprintf(stderr,"[dlc w%d] %s: chunk [%ld,%ld] attempt %d failed after %ld ms: %s (code %ld)\n",
                        w, mystat->peer, lo, hi, guard, (long)(dlc_now_ms()-chunk_t0), ibd_pipeline_fail_name((int)r), r);
            close(fd); fd=-1; DLC_RELEASE();
            slot=(slot+1)%(nlive>0?nlive:1);
            if(guard>400){ fprintf(stderr,"[dlc w%d] reconnect budget [%ld,%ld]\n",w,lo,hi); break; }
            DLC_PHASE(DLC_PH_BACKOFF);
            usleep((useconds_t)(dlc_fail_backoff_ms(guard)*1000));   /* do not hammer the pool: 12 reconnects/s was run 14's stall */
        }
        close(hfd);
        if(hfd2>=0) close(hfd2);
        if(bl>=0) la_lo=bl;                     /* Core mode: B is ours; it is the next A, whatever happened to this one */
        if(helping) __sync_bool_compare_and_swap(&next_claim[DLC_CTL_HELPING], lo, -1L);   /* the help is over, whichever way */
        if(chunk_ok){
            total+=n; __sync_fetch_and_add(done_count,n);
            mystat->chunks++; mystat->blocks+=n; mystat->guard+=guard;
        } else if(delivered_elsewhere){
            fprintf(stderr,"[dlc w%d] chunk [%ld,%ld] was delivered by another worker while this one redialed (attempt %d): released\n", w, lo, hi, guard);
        } else {
            int q=dlc_retry_push(next_claim, lo);
            __sync_fetch_and_add(&next_claim[DLC_CTL_N_ABANDON], 1L);
            fprintf(stderr,"[dlc w%d] chunk [%ld,%ld] ABANDONED -> %s\n",w,lo,hi, q ? "retry ring (another worker will take it)" : "retry ring FULL; left for the next pass");
        }
    }
    fprintf(stderr,"[dlc w%d] done: blocks=%ld\n", w, total);
    close(lfd);
    return 0;
}
#undef DLC_RELEASE

/* orchestrator: bootstrap peers -> header phase -> compute the combined
 * hole+extend span -> a fast non-blocking-connect liveness probe (same
 * technique already used above in serve_download_worker) -> fork
 * >=min_workers chunk-claiming children -> wait -> return blocks written.
 * Self-throttling: if the archive is already caught up, the span/probe/
 * fork overhead is cheap (all local disk reads, no network), so it's safe
 * to call unconditionally on every boot -- this is what makes the node
 * self-healing without any external tooling. */
/* one non-blocking dial+poll round over pool[from..from+ntry), appending any
 * live+handshaked candidates into live[] / *nlive (capped at cap). Never
 * blocks longer than wait_ms regardless of how many candidates in this
 * batch are dead or black-holed -- poll() naturally times out, unlike a
 * blocking connect() to an unreachable host. Same technique as the parallel
 * dial in serve_download_worker above; caps the batch at MUX_MAX_OUT*3 (24)
 * per round to match its proven behavior (trying the WHOLE pool at once in
 * one round measurably tanks the success rate -- observed 1/140 live).
 * Returns how many were promoted this round. */
static int dlc_probe_round(char pool[][DL_POOL_SLOT], int from, int ntry,
                           char live[][DL_POOL_SLOT], int* nlive, int cap, int wait_ms){
    if(ntry>MUX_MAX_OUT*3) ntry=MUX_MAX_OUT*3;
    static int cfd[MUX_MAX_OUT*3];
    int nc=0;
    for(int k=0;k<ntry;k++){
        int i=from+k;
        if(dialer_proxy_configured()){ cfd[nc++]=-1; continue; }   /* would bypass the proxy */
        int pport = 0; unsigned ip = pool_ipv4(pool[i], &pport);
        if(!ip){ cfd[nc++]=-1; continue; }        /* not a dialable IPv4 candidate */
        int fd=socket(AF_INET,SOCK_STREAM,0);
        if(fd<0){ cfd[nc++]=-1; continue; }
        int fl=fcntl(fd,F_GETFL,0); fcntl(fd,F_SETFL,fl|O_NONBLOCK);
        struct sockaddr_in sa; memset(&sa,0,sizeof sa); sa.sin_family=AF_INET;
        { int cp = pport ? pport : node_config_peer_port(pool[i]);   /* addnode=host:port / connect=host:port keep their port */
          sa.sin_addr.s_addr=ip; sa.sin_port=(unsigned short)htons((unsigned short)(cp ? cp : g_chainp->default_port)); }
        dial_gate_wait();
        int rc=connect(fd,(struct sockaddr*)&sa,sizeof sa);
        if(rc!=0 && errno!=EINPROGRESS){ close(fd); cfd[nc++]=-1; continue; }
        cfd[nc++]=fd;
    }
    struct pollfd pol[MUX_MAX_OUT*3]; int nf=0;
    static char prdy[MUX_MAX_OUT*3]; static int pmap[MUX_MAX_OUT*3];
    for(int k=0;k<nc;k++){ if(cfd[k]<0) continue; pol[nf].fd=cfd[k]; pol[nf].events=POLLOUT; pol[nf].revents=0; prdy[nf]=0; pmap[nf]=k; nf++; }
    /* Poll in ROUNDS, not once. poll() returns as soon as the FIRST socket is
     * ready, so a single fast peer made every other candidate in the batch
     * look un-ready and it was closed as dead.
     *
     * The tell is in the historical logs: "84 confirmed-live (86 probe
     * rounds)" and "11 confirmed-live (11 probe rounds)" -- almost exactly ONE
     * peer per round, both times, regardless of batch width. This probe has
     * never measured liveness; it has measured how many times it was called.
     *
     * That matters beyond the peer count: the "book is stale, only ~4% still
     * answer" belief recorded in the addr_replenish comment below, and the
     * gossip that compensates for it, are both conclusions drawn from THIS
     * number. Widening the batch (MUX_MAX_OUT 8 -> 64, so ntry 24 -> 192) did
     * not cause the bug, it made it obvious: losing 23 per round is quiet,
     * losing 191 is not. */
    if(nf>0){
        long long pr_end, last_ready;
        { struct timespec ts; clock_gettime(CLOCK_MONOTONIC,&ts);
          pr_end = ts.tv_sec*1000LL + ts.tv_nsec/1000000LL + wait_ms; last_ready = pr_end - wait_ms; }
        int nready = 0;
        for(;;){
            long long pr_now;
            { struct timespec ts; clock_gettime(CLOCK_MONOTONIC,&ts);
              pr_now = ts.tv_sec*1000LL + ts.tv_nsec/1000000LL; }
            int left = (int)(pr_end - pr_now);
            if(left <= 0) break;
            /* 2026-10-06 (plan B9): a connect that has not completed within
             * DLC_PROBE_QUIET_MS of the last one that did is a dropped SYN
             * waiting on the kernel's retransmit clock, not a slow peer;
             * run 38's single round sat out its whole 8 s for 20 of 161.
             * Once DLC_PROBE_QUIET_MIN have answered, the round ends after
             * that much quiet. */
            if(nready >= DLC_PROBE_QUIET_MIN){ int q = (int)(last_ready + DLC_PROBE_QUIET_MS - pr_now); if(q <= 0) break; if(q < left) left = q; }
            int r = poll(pol,nf,left);
            if(r < 0) break;
            if(r == 0){ if(nready >= DLC_PROBE_QUIET_MIN) break; continue; }
            int pending = 0;
            for(int j=0;j<nf;j++){
                if(pol[j].fd < 0) continue;
                if(pol[j].revents & (POLLOUT|POLLERR|POLLHUP)){
                    if(pol[j].revents & POLLOUT){ prdy[j] = 1; nready++; last_ready = pr_now; }
                    pol[j].fd = -pol[j].fd;      /* poll() skips negative fds */
                } else pending++;
                pol[j].revents = 0;
            }
            if(!pending) break;
        }
        for(int j=0;j<nf;j++) if(pol[j].fd < 0) pol[j].fd = -pol[j].fd;   /* restore */
    }
    int got=0;
    for(int k=0;k<nc && *nlive<cap;k++){
        if(cfd[k]<0) continue;
        int ready=0;
        for(int j=0;j<nf;j++) if(pmap[j]==k){ ready=prdy[j]; break; }
        if(!ready){ close(cfd[k]); continue; }
        int soerr=0; socklen_t sl=sizeof soerr;
        if(getsockopt(cfd[k],SOL_SOCKET,SO_ERROR,&soerr,&sl)<0||soerr!=0){ close(cfd[k]); continue; }
        snprintf(live[*nlive],sizeof live[*nlive],"%s",pool[from+k]); (*nlive)++; got++;
        close(cfd[k]);
    }
    return got;
}

#ifndef __APPLE__   /* /proc/<pid>/io is Linux's; Darwin's counterparts follow */
/* read one named field out of /proc/<pid>/io ("rchar:", "write_bytes:", ...).
 * Returns -1 if unavailable (process already gone, field not found, or a
 * non-Linux host without /proc). */
static long dlc_proc_iofield(pid_t pid, const char* field){
    char path[64]; snprintf(path,sizeof path,"/proc/%d/io",(int)pid);
    FILE* f=fopen(path,"r"); if(!f) return -1;
    char line[128]; long v=-1; size_t flen=strlen(field);
    while(fgets(line,sizeof line,f)){
        if(!strncmp(line,field,flen)){ v=atol(line+flen); break; }
    }
    fclose(f);
    return v;
}
/* total bytes a process has read (network + disk + everything -- for a
 * dlc_worker child this is dominated by socket reads), from the kernel's own
 * per-process I/O accounting. Real measured throughput, not an estimate:
 * block-level chunk counters miss a worker that's mid-transfer on a large
 * chunk, but this doesn't. NOTE: this is network-received bytes, NOT the
 * same as disk bytes written -- index.dat's sparse-file block allocation,
 * filesystem journaling, and local header/index re-reads all add disk I/O
 * that never shows up here, which is why "aggregate" read-rate has run
 * measurably behind actual `du` growth on this archive. See dlc_proc_wbytes
 * for the disk-write-side counterpart. */
static long dlc_proc_rchar(pid_t pid){ return dlc_proc_iofield(pid,"rchar:"); }
/* actual bytes written to storage (kernel block-I/O accounting, not just
 * buffered writes) -- the disk-side counterpart to dlc_proc_rchar, so the
 * status log can show network-received and disk-written rates separately
 * instead of one figure trying to represent both. */
static long dlc_proc_wbytes(pid_t pid){ return dlc_proc_iofield(pid,"write_bytes:"); }
#endif
#ifdef __APPLE__
/* Darwin (osx port, 2026-09-23): no /proc/<pid>/io. The DISK side has a
 * kernel equivalent -- proc_pid_rusage's ri_diskio_byteswritten, the same
 * block-level accounting write_bytes reports. The NETWORK side has no
 * per-pid kernel counter at all, so the rchar role is filled by the
 * download's own wire accounting: each helper publishes its connection's
 * wire_recv into its MAP_SHARED stats slot (dl_wire_note counts plen+24
 * per message, Core's rule), and the status tick reads that instead.
 * P2P-only by construction -- closer to what this line always claimed to
 * show ("network-received") than Linux's rchar, whose file reads made the
 * aggregate run behind du. Unlike rchar the published counter RESETS when
 * a helper adopts a new peer; every consumer below treats a smaller
 * reading as a rotation, never a negative rate. */
static long dlc_proc_wbytes_darwin(pid_t pid){
    struct rusage_info_v4 ru;
    if (proc_pid_rusage(pid, RUSAGE_INFO_V4, (rusage_info_t*)&ru) != 0) return -1;
    return (long)ru.ri_diskio_byteswritten;
}
#endif

/* human-scaled "N.NUNIT/s" into buf (>=16 bytes). */
static void dlc_fmt_rate(char* buf, size_t cap, double bytes_per_sec){
    const char* unit="B"; double v=bytes_per_sec;
    if(v>=1024.0*1024.0*1024.0){ v/=1024.0*1024.0*1024.0; unit="GB"; }
    else if(v>=1024.0*1024.0){ v/=1024.0*1024.0; unit="MB"; }
    else if(v>=1024.0){ v/=1024.0; unit="KB"; }
    snprintf(buf,cap,"%.1f%s/s",v,unit);
}
/* same unit scaling as dlc_fmt_rate but for a plain total, no "/s" suffix --
 * GB tier matters here especially: a multi-hour catch-up at a few MB/s
 * aggregate crosses 1GB cumulative within the first hour or two. */
static void dlc_fmt_bytes(char* buf, size_t cap, double bytes){
    const char* unit="B"; double v=bytes;
    if(v>=1024.0*1024.0*1024.0){ v/=1024.0*1024.0*1024.0; unit="GB"; }
    else if(v>=1024.0*1024.0){ v/=1024.0*1024.0; unit="MB"; }
    else if(v>=1024.0){ v/=1024.0; unit="KB"; }
    snprintf(buf,cap,"%.1f%s",v,unit);
}
/* HH:MM:SS (HH unbounded, not clamped to 24) since catchup_start -- so "how
 * long has this dl_catchup run been going" is readable straight from the
 * log instead of needing `ps -o etime` on the process from outside. */
static void dlc_fmt_elapsed(char* buf, size_t cap, long secs){
    if(secs<0) secs=0;
    long h=secs/3600, m=(secs%3600)/60, s=secs%60;
    snprintf(buf,cap,"%ld:%02ld:%02ld",h,m,s);
}

/* full sequential scan of index.dat: highest non-zero height (tip, -1 if
 * none) and count of non-zero records in [0,tip]. Two genuinely different
 * numbers matter here and are easy to conflate (this bit me in conversation
 * earlier): "% of the range reached so far that's actually filled" (gap-
 * completeness) vs "% of the WHOLE real chain that's done" (overall
 * progress) -- the former can read 99%+ while the latter is still under
 * 60%. A fresh scan every status tick (rather than tracking incrementally)
 * is simplest and correct even though workers claim scattered, non-
 * sequential chunks -- cheap on local NVMe even at 900k+ records. */
/* asm/bitcoin_idxscan.asm:idxscan_progress -- ~4x faster (see
 * tests/bench_idxscan.c). */
