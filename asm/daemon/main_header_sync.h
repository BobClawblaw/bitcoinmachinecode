/* asm/daemon/main_header_sync.h -- extracted from daemon/main.c (v0.3.0 modularization)
 * Boot header fetch, B12 disjoint-ranges header sync, and header probe. */
/* ---- boot header fetch, in C (incident 2026-09-01) --------------------------
 * The asm node_ibd_headers took a single-hash locator, appended every page
 * a peer sent without checking that the first one continued the block it
 * asked from, and its return value did not report what it appended (5033
 * for a 961,640-header reply; 0 for the next). Two peers in a row answered
 * from GENESIS on the 12:23 boot -- a peer a block behind does not know our
 * newest hash, and a one-hash locator gives it nothing else to match. This
 * fetch does what Core does: an exponential locator (the last 10 headers,
 * then doubling steps back to genesis), one page at a time, and every page
 * is checked before it is stored:
 *   - the page's first header must extend a header WE HOLD (our tip, or an
 *     earlier locator point -- a peer behind us answers from the last block
 *     it knows);
 *   - headers that overlap what we hold must be IDENTICAL (a peer on a fork
 *     is refused, not merged);
 *   - every header links to the previous one and carries no transactions;
 *   - the page may not attach more than DLC_HDR_SANE_MAX headers below our
 *     tip (a node a year offline is ~52k behind; the incident's reply
 *     attached at genesis). How many headers FOLLOW is not limited: from
 *     genesis, or restarted mid-sync, the honest answer is the whole chain.
 * Appends go through hst_append; on any refusal the store is rolled back to
 * where this fetch started. Returns headers appended, or -1. */
#define DLC_HDR_PAGE 2000
#define DLC_HDR_LOCATOR_MAX 40
static int dlc_locator_build(unsigned char* hst, unsigned char* loc_out /* MAX*32 */, long* heights /* MAX */){
    long have = hst_count(hst); int n = 0;
    if(have <= 0) return 0;
    long h = have - 1, step = 1;
    while(h >= 0 && n < DLC_HDR_LOCATOR_MAX){
        unsigned char rec[112];
        if(hst_get_at(hst, (unsigned long long)h, rec) != 1) break;
        memcpy(loc_out + n * 32, rec + 80, 32); heights[n] = h; n++;
        if(n >= 10) step *= 2;
        if(h == 0) break;
        h -= step; if(h < 0) h = 0;
    }
    return n;
}
static unsigned long dlc_varint(const unsigned char* p, unsigned long avail, unsigned long* used){
    if(avail < 1){ *used = 0; return 0; }
    if(p[0] < 0xfd){ *used = 1; return p[0]; }
    if(p[0] == 0xfd){ if(avail < 3){ *used = 0; return 0; } *used = 3; return (unsigned long)p[1] | ((unsigned long)p[2] << 8); }
    *used = 0; return 0;                       /* a headers count never needs more */
}
/* CC-5: one page of headers, validated and appended exactly as before --
 * linkage, overlap-must-match, PoW, the VAL-5 contextual rules -- factored
 * out so a page HELD below -minimumchainwork can be taken later, in order.
 * Returns the number of headers consumed (< cnt stops the peer's pages), or
 * -1 after rolling the store back to have0. */
static long dlc_take_page(void* hst, const unsigned char* first, unsigned long cnt, long pos,
                          unsigned char prev[32], const char* cand, long have0, long* added){
long have = hst_count(hst);
unsigned long i = 0;
for(; i < cnt; i++){
        const unsigned char* h = first + i * 81;
        if(h[80] != 0) break;                 /* txn_count must be 0 in a headers message */
        if(memcmp(h + 4, prev, 32) != 0){
            fprintf(stderr,"[dlc] headers from %s break their own chain at %lu -- discarding\n", cand, i);
            dlc_headers_rollback(hst, have0); return -1;
        }
        unsigned char bh[32]; block_hash(bh, h);
        if(pos + (long)i < have){
            /* overlap with what we hold: must be the same block */
            unsigned char rec[112];
            if(hst_get_at(hst, (unsigned long long)(pos + (long)i), rec) != 1 || memcmp(rec + 80, bh, 32) != 0){
                long kept = dl_retain_page(first + i * 81, cnt - i, pos + (long)i);   /* 2026-09-09: Core keeps every header; a probe weighs it */
                fprintf(stderr,"[dlc] headers from %s fork from our chain at height %ld -- not taken (%ld retained in the fork tree)\n", cand, pos + (long)i, kept);
                dlc_headers_rollback(hst, have0); return -1;
            }
        } else {
            /* VAL-5 (audit 2026-09-03): this used to append whatever a
             * peer sent after only checking linkage -- no pow_check at
             * all, so up to 2,000 x 1,000 headers of garbage from the
             * first live peer landed in headers.dat by height, and the
             * block downloader then requested blocks for hashes nothing
             * ever revalidates. Core validates CheckProofOfWork on every
             * header before storing. The nBits range/PoW check runs
             * BEFORE hst_append (pow_check carries the VAL-11 nBits
             * range gates + the armed chain powLimit), and VAL-5's
             * remaining rules -- ContextualCheckBlockHeader's timestamp
             * floor, its 2-hour ceiling and the legacy-version rules --
             * run right after it, from daemon/hdrrules.h. */
            if(!pow_check(h)){
                fprintf(stderr,"[dlc] header at height %ld from %s fails its own PoW -- discarding the page\n",
                        pos + (long)i, cand);
                dlc_headers_rollback(hst, have0); return -1;
            }
            /* ---- VAL-5: the non-PoW header rules -------------------
             * The timestamp FLOOR needs the parent's median-time-past.
             * At the very start of a fetch the parent is whatever the
             * store already holds; within a page it is the window this
             * loop has just appended. hst_median_time_past reads the
             * store, the window shortened to the ancestors that exist
             * below height 11 exactly as Core's GetMedianTimePast is.
             * CON-13 (audit 2026-10-23): the floor used to be skipped
             * below height 11 and whenever the window could not be read;
             * Core evaluates it for every header but genesis, and an
             * unreadable parent window now refuses the page instead of
             * accepting the header unevaluated. The ceiling and the
             * version rules need no ancestors and always run; BIP94's
             * timewarp rule (CON-8) reads the parent header. */
            { long hh = pos + (long)i;
              const char* why = "?";
              unsigned long pmtp = 0;
              unsigned char prec[112];
              if (hh >= 1 && (!hst_median_time_past(hst, hh - 1, &pmtp)
                              || hst_get_at(hst, (unsigned long long)(hh - 1), prec) != 1)){
                  fprintf(stderr,"[dlc] header at height %ld from %s: the parent's median-time-past window is unreadable -- discarding the page\n",
                          hh, cand);
                  dlc_headers_rollback(hst, have0); return -1;
              }
              unsigned long long hflags =
                  script_flags_for_block((unsigned long long)hh, bh);
              extern const chainparams_t* g_chainp;
              if(!hdr_contextual_ok(hh, h, pmtp, (long)time(NULL),
                                    hflags, dlc_bip34_height(), &why)
                 || (hh >= 1 && !hdr_timewarp_ok(hh, h, prec, g_chainp && g_chainp->enforce_bip94, &why))){
                  fprintf(stderr,"[dlc] header at height %ld from %s rejected: %s -- discarding the page\n",
                          hh, cand, why);
                  dlc_headers_rollback(hst, have0); return -1;
              } }
            if(invset_has(bh)){                       /* CC-10: the operator invalidated this block */
                fprintf(stderr,"[dlc] headers from %s reach a block the operator invalidated at height %ld -- refusing this chain\n", cand, pos + (long)i);
                dlc_headers_rollback(hst, have0); return -1;
            }
            if(hst_append(hst, h, bh) < 0){ dlc_headers_rollback(hst, have0); return -1; }
            (*added)++;
        }
        memcpy(prev, bh, 32);
    }
    return (long)i;
}
static lowwork_t g_lw;                                   /* CC-5 hold: 48 KB of bookkeeping; the page scratch is mmap'd per fetch */
static int dlc_lw_get_at(void* hst, unsigned long long h, void* out){ return hst_get_at(hst, h, out); }
extern int reorg_min_chain_work_set(void);
static long long dlc_now_ms(void); static void dlc_fmt_rate(char* buf, size_t cap, double bytes_per_sec);   /* defined below; the progress line needs them here */
static int g_dlc_hdr_stalled = 0;   /* the last fetch ended on a read timeout AFTER pages had landed (2026-10-05): the try loop moves on */
/* ---- B12 (2026-10-07): a leader that slows is switched, its pages kept ------
 * The probe ranks the first page only, and the leader then served all 970k
 * headers (78 MB): the B9 fix arm drew one that answered its first page
 * fast and streamed at 0.5 MB/s after, 165 s for the phase against run 40's
 * 33 s. dlc_headers sets g_dlc_hdr_switch_bps to half the NEXT candidate's
 * probed rate (the same measure: one page's bytes over getheaders-to-headers);
 * the fetch keeps the rate of its last g_dlc_hdr_switch_pages pages and, once
 * that falls under the bar, stops with g_dlc_hdr_slow set. Nothing is rolled
 * back: the stored headers stay, and the low-work hold (on mainnet every page
 * below ~880k is held, not stored) is carried into the next candidate's fetch
 * (g_dlc_hdr_carry), whose locator starts at the held tail. A next candidate
 * that does not answer from that tail drops the hold and is weighed from the
 * stored tip, as a fresh fetch is. Only forward in the order, never back, so
 * there is no ping-pong; the last probed candidate has no bar. */
#define DLC_HDR_SWITCH_PAGES 4
#define DLC_HDR_SWITCH_MAXW  32
static int    g_dlc_hdr_switch_pages = DLC_HDR_SWITCH_PAGES;   /* the window, in pages (test seam) */
static double g_dlc_hdr_switch_bps = 0;   /* the bar for the fetch in progress, bytes/s; 0 = never switch */
static int    g_dlc_hdr_slow = 0;         /* the last fetch stopped because its window fell under the bar */
static double g_dlc_hdr_slow_bps = 0;     /* the window's rate when it did */
static int    g_dlc_hdr_carry = 0;        /* the next fetch continues the previous one's low-work hold */
/* ---- B12, the disjoint-ranges arm (2026-10-08): the replay source ---------
 * dlc_headers_ranges (below) fetches the chain in parallel ranges into
 * g_hr_buf; the pages are then taken by THIS fetch, with fd ==
 * DLC_HDR_REPLAY_FD: each "reply" is the next full page after the
 * locator's first entry (the held tail or the stored tip), read from the
 * buffer instead of a socket. Everything after the reply is unchanged --
 * the link to our locator, the low-work hold, dlc_take_page's linkage, PoW
 * and contextual rules -- so a range is stored exactly as a peer's pages
 * would be, or not at all. Full pages only: a short page below the floor
 * would end the hold (LOWWORK_APPEND), so a remainder under DLC_HDR_PAGE is
 * left to the sequential fetch, as is everything past the last range. */
#define DLC_HDR_REPLAY_FD (-7)
static unsigned char* g_hr_buf = 0;          /* 80-byte headers, index height - g_hr_base */
static long g_hr_base = -1, g_hr_hi = -1;    /* the buffer holds heights [base, hi], fetched and contiguous */
static size_t g_hr_blen = 0;
static int dlc_replay_page(long from_h, unsigned char* msg, unsigned long cap, unsigned* mlen){
    long a = from_h + 1, n = 0;
    if(g_hr_buf && a >= g_hr_base && a + DLC_HDR_PAGE - 1 <= g_hr_hi) n = DLC_HDR_PAGE;
    if(3 + (unsigned long)n * 81 > cap) n = 0;
    unsigned o;
    if(n >= 253){ msg[0] = 0xfd; msg[1] = (unsigned char)(n & 0xff); msg[2] = (unsigned char)((n >> 8) & 0xff); o = 3; }
    else { msg[0] = (unsigned char)n; o = 1; }
    for(long i = 0; i < n; i++){ memcpy(msg + o, g_hr_buf + (size_t)(a - g_hr_base + i) * 80, 80); msg[o + 80] = 0; o += 81; }
    *mlen = o;
    return 1;
}
static long dlc_fetch_headers(int fd, unsigned char* hst, const char* cand){
    long have0 = hst_count(hst), added = 0; int lw_started = 0; g_dlc_hdr_stalled = 0; g_dlc_hdr_slow = 0;
    int carried = g_dlc_hdr_carry && g_lw.held > 0; g_dlc_hdr_carry = 0;   /* B12: a switch hands over the hold */
    if(carried) lw_started = 1; else lowwork_clear(&g_lw);
    int sw_n = g_dlc_hdr_switch_pages; if(sw_n < 1) sw_n = 1; if(sw_n > DLC_HDR_SWITCH_MAXW) sw_n = DLC_HDR_SWITCH_MAXW;
    long long sw_b[DLC_HDR_SWITCH_MAXW], sw_ms[DLC_HDR_SWITCH_MAXW]; int sw_k = 0;   /* the last sw_n pages, a ring */
    long long fetch_t0 = dlc_now_ms(); unsigned long held_bytes = 0;   /* for the held-region progress line */
    static unsigned char page[DLC_HDR_PAGE * 81 + 16];
    static unsigned char msg[2 << 20];
    unsigned char stop[32]; memset(stop, 0, 32);
    for(int round = 0; round < 1000; round++){
        if(g_dlc_hdr_switch_bps > 0 && sw_k >= sw_n){             /* B12: the window under the bar ends this peer's turn */
            long long b = 0, ms = 0; for(int q = 0; q < sw_n; q++){ b += sw_b[q]; ms += sw_ms[q]; }
            double bps = (double)b * 1000.0 / (double)(ms > 0 ? ms : 1);
            if(bps < g_dlc_hdr_switch_bps){ g_dlc_hdr_slow = 1; g_dlc_hdr_slow_bps = bps; break; }
        }
        unsigned char loc[DLC_HDR_LOCATOR_MAX * 32]; long lh[DLC_HDR_LOCATOR_MAX];
        int nl = dlc_locator_build(hst, loc, lh);
        if(nl <= 0) return -1;
        { unsigned char th[32]; long tht;                        /* CC-5: ask onward from the held tail */
          if(lowwork_tail(&g_lw, th, &tht)){
              if(nl >= DLC_HDR_LOCATOR_MAX) nl = DLC_HDR_LOCATOR_MAX - 1;
              memmove(loc + 32, loc, (size_t)nl * 32); memmove(lh + 1, lh, (size_t)nl * sizeof lh[0]);
              memcpy(loc, th, 32); lh[0] = tht; nl++;
          } }
        long long pg_t0 = dlc_now_ms();
        unsigned mlen = 0; char cmd[12]; int got = 0;
        if(fd == DLC_HDR_REPLAY_FD) got = dlc_replay_page(lh[0], msg, sizeof msg, &mlen);   /* B12: the ranges' pages */
        else {
        long plen = p2p_getheaders(page, loc, nl, stop);
        if(plen <= 0 || p2p_write(fd, "getheaders", 10, page, (unsigned)plen) < 0) return -1;
        /* the reply: skip anything else the peer says first (inv, ping, ...) */
        for(int k = 0; k < 40 && !got; k++){
            int r = p2p_read(fd, cmd, msg, sizeof msg, &mlen);
            if(r <= 0) break;
            if(!strncmp(cmd, "headers", 12)) got = 1;
            else if(!strncmp(cmd, "ping", 12) && mlen == 8) p2p_write(fd, "pong", 4, msg, 8);
        }
        }
        if(!got){ if(added){ g_dlc_hdr_stalled = 1; break; } return -1; }
        { long long pg_ms = dlc_now_ms() - pg_t0; sw_b[sw_k % sw_n] = (long long)mlen; sw_ms[sw_k % sw_n] = pg_ms > 0 ? pg_ms : 1; sw_k++; }
        dl_gate_account((long)mlen);                                  /* bmc.downloadratelimit: a header page is bytes too */
        unsigned long used; unsigned long cnt = dlc_varint(msg, mlen, &used);
        if(!used || cnt > DLC_HDR_PAGE || used + cnt * 81 > mlen) break;   /* malformed: stop here */
        if(cnt == 0) break;
        /* where does this page attach? the first header's prev must be one of
         * the hashes we asked with */
        const unsigned char* first = msg + used;
        int at = -1; for(int q = 0; q < nl; q++) if(!memcmp(first + 4, loc + q * 32, 32)){ at = q; break; }
        if(at < 0){
            fprintf(stderr,"[dlc] headers from %s do not connect to any header we hold (%lu offered) -- discarding\n", cand, cnt);
            dlc_headers_rollback(hst, have0); return -1;
        }
        if(carried && at != 0){
            /* B12: the hold came from the previous candidate and this one did
             * not answer from its tail -- it does not know that chain (or not
             * yet). Drop the hold; this page is weighed from our stored tip. */
            fprintf(stderr,"[dlc] headers from %s do not continue the %d held page(s) of the previous candidate -- the hold is dropped, this chain is weighed from the stored tip\n", cand, g_lw.held);
            lowwork_clear(&g_lw); lw_started = 0; carried = 0;
        }
        long pos = lh[at] + 1;                    /* the height this page's first header would have */
        if(!dlc_headers_sane(have0, pos)){
            fprintf(stderr,"[dlc] headers from %s attach at height %ld while we hold %ld -- a fork deeper than %ld is not a continuation; discarding\n", cand, pos, have0, DLC_HDR_SANE_MAX);
            dlc_headers_rollback(hst, have0); return -1;
        }
        unsigned char prev[32]; memcpy(prev, loc + at * 32, 32);
        /* ---- a peer BEHIND us (2026-09-08) ------------------------------------
         * A peer answers from the deepest locator hash it knows. One that is
         * behind our tip knows only a deep entry and sends the 2,000 headers
         * after it -- every one a header we hold. dlc_take_page verified the
         * overlap and appended nothing, the full page counted as progress,
         * the locator (rebuilt from our unchanged tip) asked the same question
         * and the peer gave the same page: production walked 415 identical
         * pages (67 MB, 25 minutes) from a node ~100k blocks behind, the tip
         * loop waiting the whole time. A page that ends below what we hold
         * offers nothing; the peer is behind us, and the next candidate is
         * tried. */
        { long have_now = hst_count(hst);
          if(pos + (long)cnt <= have_now){
              fprintf(stderr,"[dlc] headers from %s attach at height %ld and end at %ld, below the %ld we hold -- the peer is behind us; trying another\n",
                      cand, pos, pos + (long)cnt - 1, have_now);
              lowwork_clear(&g_lw);
              return added > 0 ? added : -1;
          } }
        /* ---- CC-5: is this chain worth storing yet? ------------------------
         * Core (24.0 presync) stores nothing from a peer until the chain's
         * total work clears -minimumchainwork; this node appended every
         * PoW-valid header regardless, so a peer could fill headers.dat with
         * an arbitrarily long valid-PoW low-work chain. Full pages below the
         * floor are HELD (linkage + PoW checked, nothing stored) and released
         * in order once the chain crosses it; a chain that stays below for
         * LOWWORK_HOLD_PAGES full pages is abandoned. */
        if(!lw_started){ unsigned char cum[16]; lowwork_cum_from_store(cum, hst, pos - 1, dlc_lw_get_at); lowwork_begin(&g_lw, cum, reorg_min_chain_work_set()); lw_started = 1; }
        { unsigned char lasth[32]; block_hash(lasth, first + (cnt - 1) * 81);
          int lwv = lowwork_page(&g_lw, first, cnt, pos, prev, lasth);
          if(lwv == LOWWORK_ABANDON){
              fprintf(stderr,"[dlc] headers from %s: %d full pages (%lu headers, the hold's memory bound) and still below -minimumchainwork -- abandoning this chain (nothing was stored)\n", cand, LOWWORK_HOLD_PAGES, (unsigned long)LOWWORK_HOLD_PAGES * LOWWORK_PAGE_MAX);
              lowwork_clear(&g_lw); dlc_headers_rollback(hst, have0); return -1;
          }
          if(lwv == LOWWORK_HOLD){
              for(unsigned long j = 0; j < cnt; j++){
                  const unsigned char* h = first + j * 81;
                  if(h[80] != 0 || memcmp(h + 4, prev, 32) != 0 || !pow_check(h)){
                      fprintf(stderr,"[dlc] held page from %s fails linkage or PoW at %lu -- discarding\n", cand, j);
                      lowwork_clear(&g_lw); dlc_headers_rollback(hst, have0); return -1;
                  }
                  block_hash(prev, h);
              }
              held_bytes += cnt * 81;
              if(g_lw.held == 1) fprintf(stderr,"[dlc] headers from %s are below -minimumchainwork so far -- holding %lu, storing none until the chain proves its work\n", cand, cnt);
              /* 2026-09-07: an honest mainnet chain is below the floor for
               * its first ~880,000 headers (~71 MB of pages), and this loop
               * said nothing for all of it. A scratch node sharing its link
               * with a benchmark held for 35 minutes at 133 KB/s and was
               * mistaken for a hang. Say how far, how fast, every 50 pages. */
              else if(g_lw.held % 50 == 0){
                  double secs = (double)(dlc_now_ms() - fetch_t0) / 1000.0; if(secs < 1.0) secs = 1.0;
                  char rate[16]; dlc_fmt_rate(rate, sizeof rate, (double)held_bytes / secs);
                  fprintf(stderr,"[dlc] headers from %s: still below -minimumchainwork after %d held page(s) (%lu headers, %.1f MB) in %.0fs -- %s\n",
                          cand, g_lw.held, (unsigned long)g_lw.held * cnt, (double)held_bytes / 1048576.0, secs, rate);
              }
              continue;
          }
          if(lwv == LOWWORK_RELEASE){
              fprintf(stderr,"[dlc] chain from %s crossed -minimumchainwork -- storing %d held page(s)\n", cand, g_lw.held);
              for(int j = 0; j < g_lw.held; j++){
                  const unsigned char* hp; unsigned long hc; long hpos; const unsigned char* hprev; unsigned char pv[32];
                  lowwork_held(&g_lw, j, &hp, &hc, &hpos, &hprev); memcpy(pv, hprev, 32);
                  if(dlc_take_page(hst, hp, hc, hpos, pv, cand, have0, &added) < 0){ lowwork_clear(&g_lw); return -1; }
              }
              lowwork_clear(&g_lw);
          } }
        unsigned long i;
        { long took = dlc_take_page(hst, first, cnt, pos, prev, cand, have0, &added);
          if(took < 0) return -1;
          i = (unsigned long)took; }
        if(i < cnt) break;                        /* a non-empty txn_count: stop taking this peer's pages */
        if(cnt < DLC_HDR_PAGE) break;             /* a short page is the peer's tip */
    }
    return added;
}

/* extend headers.dat as far as a discovered peer will serve, resuming from
 * whatever's already on disk (a real locator from the last stored hash) so
 * repeat boots only pull the delta instead of refetching from genesis every
 * time. Returns the new header count, or -1 if nothing served AND nothing
 * was already on disk. */
/* try ONE candidate for the header phase: connect+handshake+node_ibd_headers.
 * Returns added-header-count (>=0) on a completed exchange, -1 if the
 * candidate couldn't even be reached/handshaked. */
/* Why a header try failed, so the loop below can SAY so. Every step used to
 * return a bare -1, and dlc_headers then fell back to whatever headers.dat
 * already held -- silently. The consequence was invisible for days: on
 * 2026-08-31 production's boot log read "[dlc] archive already complete
 * through 964471" while the chain was at 964,8xx, and a fresh signet node
 * read "complete through 0" with 190k blocks to fetch. The parallel boot
 * downloader had been dead since the address book started carrying ports. */
/* The ONE parser for a pool/live entry: "ip[:port]" (what dlc_probe_round
 * and the address book produce). Both dlc sites used inet_pton() on the raw
 * string, which rejects the ":port" suffix -- tests/test_dlc_peer_parse pins
 * this so it cannot quietly regress to that again. 1 ok / 0 unparseable. */
static int dlc_parse_peer(const char* cand, unsigned* ip, int* port){
    int p = 0; unsigned a = pool_ipv4(cand, &p);
    if(!a) return 0;
    *ip = a; *port = p;
    return 1;
}
enum { DLC_HT_PARSE = 1, DLC_HT_CONNECT, DLC_HT_HANDSHAKE, DLC_HT_WITNESS, DLC_HT_FETCH };
static const char* const dlc_ht_name[] = { "?", "unparseable address", "connect", "handshake", "no NODE_WITNESS", "headers fetch" };
static long dlc_headers_try(const char* cand, void* hst, unsigned char loc[32],
                            unsigned char* hdrbuf, size_t hdrbuf_sz, int* why){
    /* Pool entries are "ip[:port]" -- the same form dlc_probe_round parses
     * with pool_ipv4. This used to be inet_pton(cand), which rejects the
     * ":port" suffix outright, so once the book carried ports EVERY candidate
     * failed here before a single connect. */
    int pport = 0; unsigned ip = 0;
    if(!dlc_parse_peer(cand, &ip, &pport)){ *why = DLC_HT_PARSE; return -1; }
    int cport = pport ? pport : node_config_peer_port(cand);
    /* already known to lack NODE_WITNESS this run: do not spend a socket and a
     * handshake to be told again (2026-09-06). */
    if(peer_known_no_witness(cand)){ *why = DLC_HT_WITNESS; return -1; }
    dial_gate_wait();
    int fd=tcp_connect_ip(ip,(unsigned short)htons((unsigned short)(cport ? cport : g_chainp->default_port)));
    if(fd<0){ *why = DLC_HT_CONNECT; return -1; }
    struct timeval tv; tv.tv_sec=15; tv.tv_usec=0; setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof tv);
    bmc_v2_close(fd);      /* v1-only path; see the note at the other one */
    if(node_handshake(fd)!=1){ close(fd); *why = DLC_HT_HANDSHAKE; return -1; }
    if(!peer_has_witness(cand)){ close(fd); *why = DLC_HT_WITNESS; return -1; }
    (void)loc; (void)hdrbuf; (void)hdrbuf_sz;
    long added = dlc_fetch_headers(fd, hst, cand);
    close(fd);
    if(added<0){ *why = DLC_HT_FETCH; return -1; }
    return added;
}

/* live[] must already be confirmed-reachable (via dlc_probe_round below) --
 * dlc_headers_try's tcp_connect_ip() is a plain blocking connect with no
 * connect-phase timeout, so trying an UNCONFIRMED candidate here would carry
 * the same hang risk documented on dlc_worker; deliberately no fallback to
 * raw pool entries. */
/* headers.dat is DERIVED from the archive: append the header of every stored
 * block the mirror lacks, from the blocks themselves. The worker's leg sync
 * stored blocks without touching the mirror, so every boot used to ask peers
 * from a stale point (12 blocks stale on 2026-09-01), and a peer that did not
 * know that block answered from genesis. Stops at the first hole; the peer
 * sync takes over from there. Returns headers appended.
 *
 * An EMPTY mirror is seeded from the archive too, from height 0, when the
 * archive's block 0 is this chain's genesis (2026-11-05). This used to
 * return at once and leave the seed to dlc_headers -- the boot catch-up's
 * header phase -- which a node following its peers by announcements never
 * runs: a fresh regtest node kept a 0-byte headers.dat through 200 blocks,
 * and invalidateblock, which finds the block in this file, answered -5
 * "Block not found" for every block (validation/zmq_sequence_core_diff.py's
 * invalidate phase). */
static long dl_header_mirror_topup(unsigned char* store){
    static unsigned char hst[4096]; hst_close(hst); hst_init(hst);
    struct stat hs;
    if(stat("headers.dat",&hs)==0 && hs.st_size>=112) hst_reload(hst);
    long have = hst_count(hst); long tip = *(int*)(store + 24); long n = 0;   /* store tip lives at +24 (store_get_tip takes (st, out_meta[3]), not one arg) */
    static unsigned char hb[4u<<20];   /* store_read_at returns the WHOLE block (a 128-byte stack buffer SEGV-looped the q boot) */
    if(have < 0 || tip < 0){ hst_close(hst); return 0; }
    if(have == 0){
        unsigned char gh[32], ah[32]; block_hash(gh, g_chainp->genesis);
        if(store_read_at(store, 0, hb, sizeof hb) < 80){ hst_close(hst); return 0; }
        block_hash(ah, hb);
        if(memcmp(ah, gh, 32) != 0){
            fprintf(stderr,"[dl] header mirror is empty and the archive's block 0 is not this chain's genesis: not seeding it\n");
            hst_close(hst); return 0;
        }
    }
    for(long h = have; h <= tip; h++){
        if(store_read_at(store, (unsigned long)h, hb, sizeof hb) < 80) break;
        unsigned char bh[32]; block_hash(bh, hb);
        if(hst_append(hst, hb, bh) < 0) break;
        n++;
    }
    if(n) fprintf(stderr,"[dl] header mirror +%ld from the archive (now %ld, archive tip %ld)\n", n, hst_count(hst), tip);
    hst_close(hst);
    return n;
}

/* ---- the header probe (2026-10-05, plan B5) ---------------------------------
 * The header phase took ONE candidate, the first of live[] in rank order, and
 * every page of the chain came from it. Run 34 drew a 200 KB/s peer and spent
 * 5 m 06 s holding pages until the chain passed -minimumchainwork, before the
 * first block request; Core rerun #6 drew a fast peer and took 1 m 15 s. Ask
 * DLC_HDR_PROBE_N candidates for the first page at once (one child each,
 * DLC_HDR_PROBE_S cap, the ranking probe's shape), rank them by that page's
 * rate, and let the try loop walk them in that order: the fastest leads and
 * the rest are the fallbacks the loop already has. A page that does not link
 * to our locator, breaks its own chain or fails PoW ranks last. Core syncs
 * headers from ONE peer (net_processing: nSyncStarted), so bmc.dlshape=core
 * keeps the single pick -- see dlc_rules.h. */
#define DLC_HDR_PROBE_N 4
#define DLC_HDR_PROBE_S 10
typedef struct { int ok, why; long cnt, ms, bytes; } dlc_hprobe_t;   /* why: 1 no answer, 2 the page does not link, 3 the page breaks its chain or PoW */
static const char* const dlc_hprobe_why[] = { "", "no answer", "page does not link", "page fails linkage or PoW" };
static int dlc_headers_probe(char live[][DL_POOL_SLOT], int nlive, unsigned char* hst, int* order, double* order_bps){
    for(int i=0;i<nlive;i++){ order[i]=i; order_bps[i] = -1.0; }   /* order_bps: the probed rate at each order position, -1 = none (B12's bar) */
    if(nlive < 2 || g_cfg.dl_shape_core) return 0;
    int cand[DLC_HDR_PROBE_N]; int n=0;
    for(int i=0;i<nlive && n<DLC_HDR_PROBE_N;i++){ unsigned ip; int pp; if(!dlc_parse_peer(live[i],&ip,&pp) || peer_known_no_witness(live[i])) continue; cand[n++]=i; }
    if(n < 2) return 0;
    unsigned char loc[DLC_HDR_LOCATOR_MAX * 32]; long lh[DLC_HDR_LOCATOR_MAX];
    int nl = dlc_locator_build(hst, loc, lh); if(nl<=0) return 0;
    dlc_hprobe_t* res = mmap(NULL, sizeof(dlc_hprobe_t) * DLC_HDR_PROBE_N, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    if(res == MAP_FAILED) return 0;
    for(int k=0;k<n;k++){ res[k].ok=0; res[k].why=1; res[k].cnt=0; res[k].ms=0; res[k].bytes=0; }
    long long t_all0 = dlc_now_ms();
    pid_t kids[DLC_HDR_PROBE_N];
    for(int k=0;k<n;k++){
        pid_t pid=fork(); if(pid<0){ kids[k]=0; continue; }
        if(pid==0){
            bmc_child_sandbox("p2p-hdr-probe", 0, BMC_SB_FS_NON_WALLET);
            alarm(DLC_HDR_PROBE_S);                                   /* nothing below may outlive this */
            const char* c = live[cand[k]];
            unsigned ip=0; int pport=0; if(!dlc_parse_peer(c,&ip,&pport)) _exit(0);
            int cport = pport ? pport : node_config_peer_port(c);
            dial_gate_wait();
            int fd=tcp_connect_ip(ip,(unsigned short)htons((unsigned short)(cport ? cport : g_chainp->default_port)));
            if(fd<0) _exit(0);
            struct timeval tv; tv.tv_sec=DLC_HDR_PROBE_S; tv.tv_usec=0; setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof tv);
            bmc_v2_close(fd);
            if(node_handshake(fd)!=1 || !peer_has_witness(c)){ close(fd); _exit(0); }
            static unsigned char page[DLC_HDR_PAGE * 81 + 16]; static unsigned char msg[2 << 20]; unsigned char stop[32]; memset(stop,0,32);
            long plen = p2p_getheaders(page, loc, nl, stop);
            long long t0 = dlc_now_ms();
            if(plen<=0 || p2p_write(fd,"getheaders",10,page,(unsigned)plen)<0){ close(fd); _exit(0); }
            unsigned mlen=0; char cmd[12]; int got=0;
            for(int q=0;q<40 && !got;q++){ int r=p2p_read(fd,cmd,msg,sizeof msg,&mlen); if(r<=0) break;
                if(!strncmp(cmd,"headers",12)) got=1; else if(!strncmp(cmd,"ping",12) && mlen==8) p2p_write(fd,"pong",4,msg,8); }
            long long ms = dlc_now_ms()-t0; close(fd);
            if(!got) _exit(0);
            unsigned long used; unsigned long cnt = dlc_varint(msg, mlen, &used);
            if(!used || cnt==0 || cnt>DLC_HDR_PAGE || used+cnt*81>mlen){ res[k].why=2; _exit(0); }
            const unsigned char* first = msg+used; int at=-1;
            for(int q=0;q<nl;q++) if(!memcmp(first+4, loc+q*32, 32)){ at=q; break; }
            if(at<0){ res[k].why=2; _exit(0); }
            unsigned char prev[32]; memcpy(prev, loc+at*32, 32);
            for(unsigned long j=0;j<cnt;j++){ const unsigned char* h=first+j*81;
                if(h[80]!=0 || memcmp(h+4,prev,32)!=0 || !pow_check(h)){ res[k].why=3; _exit(0); }
                block_hash(prev,h); }
            res[k].cnt=(long)cnt; res[k].ms = ms>0 ? ms : 1; res[k].bytes=(long)mlen; res[k].why=0; res[k].ok=1;
            _exit(0);
        }
        kids[k]=pid;
    }
    /* every child is capped at DLC_HDR_PROBE_S by its own alarm, so the sequential reap ends about then */
    for(int k=0;k<n;k++) if(kids[k]>0){ int st; if(!dl_reap_bounded(kids[k],&st,(DLC_HDR_PROBE_S+2)*1000L)) dl_kill_reap(kids[k],&st,"header probe"); }
    double rate[DLC_HDR_PROBE_N]; int pk[DLC_HDR_PROBE_N]; int answered=0;
    for(int k=0;k<n;k++){ rate[k] = res[k].ok ? (double)res[k].bytes * 1000.0 / (double)res[k].ms : -1.0; pk[k]=k; if(res[k].ok) answered++; }
    for(int i=1;i<n;i++){ int v=pk[i]; int j=i-1; while(j>=0 && rate[pk[j]]<rate[v]){ pk[j+1]=pk[j]; j--; } pk[j+1]=v; }
    /* the order: the answering candidates fastest first, then the unprobed in their rank order, then the probed that failed */
    static unsigned char probed[DLC_MAXPOOL]; memset(probed, 0, (size_t)nlive);
    for(int k=0;k<n;k++) probed[cand[k]] = 1;
    int o=0;
    for(int k=0;k<n;k++) if(res[pk[k]].ok){ order_bps[o] = rate[pk[k]]; order[o++] = cand[pk[k]]; }
    for(int i=0;i<nlive;i++) if(!probed[i]) order[o++] = i;
    for(int k=0;k<n;k++) if(!res[pk[k]].ok) order[o++] = cand[pk[k]];
    char line[DLC_HDR_PROBE_N * 96 + 64]; int w=0;
    for(int k=0;k<n;k++){ int q=pk[k];
        if(res[q].ok) w += snprintf(line+w, sizeof line-(size_t)w, "%s%s %.0f KB/s (%ld in %ld ms)", k?", ":"", live[cand[q]], rate[q]/1024.0, res[q].cnt, res[q].ms);
        else          w += snprintf(line+w, sizeof line-(size_t)w, "%s%s %s", k?", ":"", live[cand[q]], dlc_hprobe_why[res[q].why > 3 ? 1 : res[q].why]); }
    if(answered) fprintf(stderr,"[dlc] header probe: the first page from %d candidate(s) in %.1fs: %s -- %s leads, the rest are fallbacks\n",
                         n, (double)(dlc_now_ms()-t_all0)/1000.0, line, live[order[0]]);
    else fprintf(stderr,"[dlc] header probe: none of %d candidate(s) answered in %.1fs (%s) -- the rank order stands\n", n, (double)(dlc_now_ms()-t_all0)/1000.0, line);
    munmap(res, sizeof(dlc_hprobe_t) * DLC_HDR_PROBE_N);
    return answered;
}
/* ---- B12, the disjoint-ranges arm (2026-10-08) ------------------------------
 * The probe and the switch pick ONE peer for the chain, and the header phase
 * is that peer's speed: run 42's leader held 1.3 MB/s for 61 s (970k headers,
 * 78 MB) and the first block was asked for 66 s after boot, against a target
 * of 50 (Core #7: 45 s at ~2 MB/s). A peer can only be asked for headers that
 * follow a hash we hold, so the ranges start at the chain's anchors
 * (chainparams hdr_anchors, every 50,000 blocks on mainnet): range 0 runs
 * from our stored tip to the first anchor, range j from anchor j-1 to anchor
 * j, and the peers that answered the probe (up to DLC_HDR_PROBE_N) each take
 * the next pending range until none is left. A range is linkage- and
 * PoW-checked as it arrives and must end on its anchor's hash; a peer whose
 * range fails gives it back (DLC_HDR_RANGES_TRIES in all) and stops. The
 * contiguous prefix of finished ranges is then stored through
 * dlc_fetch_headers' replay (above) -- every rule a peer's page meets -- and
 * the sequential fetch continues from where it ended, the low-work hold
 * carried, to the real tip. A wrong anchor or a failed range only shortens
 * the prefix. Off under bmc.dlshape=core (Core syncs headers from one peer),
 * with fewer than two answering peers, and for anchors at or past the pool's
 * announced height. */
#define DLC_HDR_RANGES_MAXSEG 64
#define DLC_HDR_RANGES_S 180          /* every range child's cap */
#define DLC_HDR_RANGES_TRIES 3        /* a range given back this often is given up */
typedef struct {
    volatile int status[DLC_HDR_RANGES_MAXSEG];   /* 0 pending, 1 taken, 2 done, 3 given up */
    volatile int tries[DLC_HDR_RANGES_MAXSEG];
    volatile int by[DLC_HDR_RANGES_MAXSEG];       /* the peer (0..) that finished it */
    volatile long pages[DLC_HDR_PROBE_N];         /* pages each peer served */
    volatile long long bytes;
    volatile int owner[DLC_HDR_RANGES_MAXSEG];    /* the peer holding a taken range */
    volatile long long t0[DLC_HDR_RANGES_MAXSEG], dur[DLC_HDR_RANGES_MAXSEG];   /* when it was taken; how long a finished one took */
} dlc_hranges_t;
/* a range still held when nothing is left to hand out, for longer than
 * DLC_HDR_STRAGGLE_X times the finished ranges' median (and at least
 * g_dlc_hr_straggle_min_ms), is taken back from its peer and handed to one
 * that is waiting: one slow peer does not hold the phase to its cap */
#define DLC_HDR_STRAGGLE_X 3
static long g_dlc_hr_straggle_min_ms = 5000;   /* test seam */
static const struct hdr_anchor* g_dlc_hr_anchors_test = NULL; static int g_dlc_hr_n_test = -1;   /* test seam: -1 = the chain's */
static void dlc_hr_hash(const char* hx, unsigned char out[32]){
    for(int q = 0; q < 32; q++){
        int hi = hx[2*q], lo = hx[2*q+1];
        hi = hi>='0'&&hi<='9'?hi-'0':hi>='a'&&hi<='f'?hi-'a'+10:hi-'A'+10;
        lo = lo>='0'&&lo<='9'?lo-'0':lo>='a'&&lo<='f'?lo-'a'+10:lo-'A'+10;
        out[31-q] = (unsigned char)((hi<<4)|lo);
    }
}
/* one range on an open connection: heights (lo, hi], starting after
 * `from` (the hash at lo), into g_hr_buf. 1 = it ended on `to`; 0 = the
 * range is wrong (no link, a broken chain, failed PoW, the wrong end): the
 * peer may still serve another; -1 = the connection failed */
static int dlc_hr_fetch_range(int fd, const unsigned char from[32], long lo, long hi, const unsigned char to[32],
                              dlc_hranges_t* st, int who){
    static unsigned char page[DLC_HDR_PAGE * 81 + 16]; static unsigned char msg[2 << 20];
    unsigned char last[32]; memcpy(last, from, 32); long h = lo;
    while(h < hi){
        long plen = p2p_getheaders(page, last, 1, to);
        if(plen <= 0 || p2p_write(fd, "getheaders", 10, page, (unsigned)plen) < 0) return -1;
        unsigned mlen = 0; char cmd[12]; int got = 0;
        for(int k = 0; k < 40 && !got; k++){
            int r = p2p_read(fd, cmd, msg, sizeof msg, &mlen); if(r <= 0) break;
            if(!strncmp(cmd, "headers", 12)) got = 1;
            else if(!strncmp(cmd, "ping", 12) && mlen == 8) p2p_write(fd, "pong", 4, msg, 8);
        }
        if(!got) return -1;
        unsigned long used; unsigned long cnt = dlc_varint(msg, mlen, &used);
        if(!used || cnt == 0 || cnt > DLC_HDR_PAGE || used + cnt * 81 > mlen) return 0;
        __sync_fetch_and_add(&st->pages[who], 1L); __sync_fetch_and_add(&st->bytes, (long long)mlen);
        for(unsigned long j = 0; j < cnt && h < hi; j++){
            const unsigned char* hd = msg + used + j * 81;
            if(hd[80] != 0 || memcmp(hd + 4, last, 32) != 0 || !pow_check(hd)) return 0;
            memcpy(g_hr_buf + (size_t)(h + 1 - g_hr_base) * 80, hd, 80);
            block_hash(last, hd); h++;
        }
    }
    return memcmp(last, to, 32) == 0;
}
/* the ranges, fetched and left in g_hr_buf: returns the last height covered
 * contiguously from our stored tip (>= the tip's height), or -1 when the arm
 * does not run */
static long dlc_headers_ranges(char live[][DL_POOL_SLOT], int nlive, unsigned char* hst,
                               const int* order, const double* order_bps, long announced){
    if(g_cfg.dl_shape_core) return -1;
    const struct hdr_anchor* A = g_dlc_hr_n_test >= 0 ? g_dlc_hr_anchors_test : (g_chainp ? g_chainp->hdr_anchors : NULL);
    int nA = g_dlc_hr_n_test >= 0 ? g_dlc_hr_n_test : (g_chainp ? g_chainp->n_hdr_anchors : 0);
    long have = hst_count(hst);
    if(!A || nA <= 0 || have <= 0 || announced <= 0) return -1;
    /* the ranges: anchors a page or more past our tip and below the pool's claim */
    static long seg_lo[DLC_HDR_RANGES_MAXSEG], seg_hi[DLC_HDR_RANGES_MAXSEG];
    static unsigned char seg_from[DLC_HDR_RANGES_MAXSEG][32], seg_to[DLC_HDR_RANGES_MAXSEG][32];
    int nseg = 0; long lo = have - 1;
    { unsigned char rec[112]; if(hst_get_at(hst, (unsigned long long)(have - 1), rec) != 1) return -1; memcpy(seg_from[0], rec + 80, 32); }
    for(int i = 0; i < nA && nseg < DLC_HDR_RANGES_MAXSEG; i++){
        if(A[i].height < lo + DLC_HDR_PAGE || A[i].height >= announced) continue;
        seg_lo[nseg] = lo; seg_hi[nseg] = A[i].height; dlc_hr_hash(A[i].hash, seg_to[nseg]);
        if(nseg > 0) memcpy(seg_from[nseg], seg_to[nseg - 1], 32);
        lo = A[i].height; nseg++;
    }
    int peer[DLC_HDR_PROBE_N]; int np = 0;
    for(int oi = 0; oi < nlive && np < DLC_HDR_PROBE_N; oi++) if(order_bps[oi] > 0) peer[np++] = order[oi];
    if(nseg < 2 || np < 2) return -1;
    long top = seg_hi[nseg - 1];
    size_t blen = (size_t)(top - have + 1) * 80;
    unsigned char* buf = mmap(NULL, blen, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS|MAP_NORESERVE, -1, 0);
    dlc_hranges_t* st = mmap(NULL, sizeof *st, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    if(buf == MAP_FAILED || st == MAP_FAILED){ if(buf != MAP_FAILED) munmap(buf, blen); if(st != MAP_FAILED) munmap(st, sizeof *st); return -1; }
    memset(st, 0, sizeof *st);
    g_hr_buf = buf; g_hr_blen = blen; g_hr_base = have; g_hr_hi = have - 1;
    fprintf(stderr,"[dlc] header ranges: %d range(s) from height %ld to %ld (anchors every %ld) across %d peer(s), the probe's fastest\n",
            nseg, have - 1, top, nseg > 1 ? seg_hi[1] - seg_hi[0] : 0L, np);
    long long t0 = dlc_now_ms();
    pid_t kids[DLC_HDR_PROBE_N];
    for(int k = 0; k < np; k++){
        pid_t pid = fork(); if(pid < 0){ kids[k] = 0; continue; }
        if(pid == 0){
            alarm(DLC_HDR_RANGES_S);                                  /* nothing below may outlive this */
            const char* c = live[peer[k]];
            unsigned ip = 0; int pport = 0; if(!dlc_parse_peer(c, &ip, &pport)) _exit(0);
            int cport = pport ? pport : node_config_peer_port(c);
            dial_gate_wait();
            int fd = tcp_connect_ip(ip, (unsigned short)htons((unsigned short)(cport ? cport : g_chainp->default_port)));
            if(fd < 0) _exit(0);
            struct timeval tv; tv.tv_sec = DLC_HDR_PROBE_S; tv.tv_usec = 0; setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
            bmc_v2_close(fd);
            if(node_handshake(fd) != 1 || !peer_has_witness(c)){ close(fd); _exit(0); }
            unsigned char mine[DLC_HDR_RANGES_MAXSEG]; memset(mine, 0, sizeof mine);   /* ranges this peer has failed */
            for(;;){
                int j = -1, busy = 0;
                for(int q = 0; q < nseg && j < 0; q++){
                    if(mine[q]) continue;
                    if(__sync_bool_compare_and_swap(&st->status[q], 0, 1)) j = q;
                    else if(st->status[q] == 1) busy = 1;               /* in another peer's hands: it may come back */
                }
                if(j < 0){ if(!busy) break; usleep(20000); continue; }
                st->owner[j] = k; st->t0[j] = dlc_now_ms();
                int r = dlc_hr_fetch_range(fd, seg_from[j], seg_lo[j], seg_hi[j], seg_to[j], st, k);
                if(r > 0){ st->by[j] = k; st->dur[j] = dlc_now_ms() - st->t0[j]; __sync_synchronize(); st->status[j] = 2; continue; }
                int t = __sync_add_and_fetch(&st->tries[j], 1);
                st->status[j] = t >= DLC_HDR_RANGES_TRIES ? 3 : 0;    /* given back (or up) */
                if(r < 0) break;                                       /* the connection failed: this peer stops */
                mine[j] = 1;                                           /* a wrong range: never again from this peer, the others still */
            }
            close(fd); _exit(0);
        }
        kids[k] = pid;
    }
    /* wait for the peers; take a straggler's range back (see DLC_HDR_STRAGGLE_X).
     * The download worker runs with SIGCHLD = SIG_IGN: a child that exited is
     * auto-reaped and waitpid fails ECHILD, it never returns the pid (see
     * dl_reap_bounded). Comparing against the pid alone never saw a peer leave:
     * run 45 stopped all four as "holding none", three of which had fetched */
    { int alive = 0; for(int k = 0; k < np; k++) if(kids[k] > 0) alive++;
      while(alive > 0 && dlc_now_ms() - t0 < (DLC_HDR_RANGES_S + 2) * 1000L){
          for(int k = 0; k < np; k++) if(kids[k] > 0 && dl_reap_bounded(kids[k], &(int){0}, 0)){ kids[k] = 0; alive--; }
          int pending = 0, held = 0, ndone = 0; long long d[DLC_HDR_RANGES_MAXSEG];
          for(int j = 0; j < nseg; j++){ if(st->status[j] == 0) pending++; if(st->status[j] == 1) held++; if(st->status[j] == 2) d[ndone++] = st->dur[j]; }
          /* every range done or given up: the phase is over. Run 44 waited 180 s after
           * all 19 had come in: one peer never took a range, and since no exit was
           * ever seen (SIG_IGN, above) the loop could only end at this cap */
          if(!pending && !held){
              /* a peer finds nothing left within its 20 ms poll and leaves: give them
               * 0.5 s, then stop and count the ones still connected (stuck in a
               * connect or a handshake, or between pages) */
              long long tw = dlc_now_ms();
              while(alive > 0 && dlc_now_ms() - tw < 500){
                  for(int k = 0; k < np; k++) if(kids[k] > 0 && dl_reap_bounded(kids[k], &(int){0}, 0)){ kids[k] = 0; alive--; }
                  if(alive > 0) usleep(5000);
              }
              if(alive > 0){
                  int idle = 0; for(int k = 0; k < np; k++) if(kids[k] > 0 && st->pages[k] == 0) idle++;
                  fprintf(stderr,"[dlc] header ranges: every range settled in %.1fs; %d peer(s) still connected stopped (%d never served a page)\n",
                          (double)(tw - t0) / 1000.0, alive, idle);
              }
              break;
          }
          if(!pending && ndone > 0 && alive > 1){
              for(int a = 1; a < ndone; a++){ long long v = d[a]; int b = a - 1; while(b >= 0 && d[b] > v){ d[b+1] = d[b]; b--; } d[b+1] = v; }
              long long bar = d[ndone / 2] * DLC_HDR_STRAGGLE_X; if(bar < g_dlc_hr_straggle_min_ms) bar = g_dlc_hr_straggle_min_ms;
              for(int j = 0; j < nseg; j++){
                  if(st->status[j] != 1) continue;
                  long long held = dlc_now_ms() - st->t0[j]; int o = st->owner[j];
                  if(held <= bar || o < 0 || o >= np || kids[o] <= 0) continue;
                  int sv; dl_kill_reap(kids[o], &sv, "header range"); kids[o] = 0; alive--;   /* bounded: a blocking waitpid under SIG_IGN waits for every child */
                  int t = __sync_add_and_fetch(&st->tries[j], 1);
                  st->status[j] = t >= DLC_HDR_RANGES_TRIES ? 3 : 0;
                  fprintf(stderr,"[dlc] header ranges: range %d held by %s for %.1fs against a median of %.1fs -- taken back%s\n",
                          j, live[peer[o]], (double)held / 1000.0, (double)d[ndone / 2] / 1000.0, st->status[j] == 0 ? " for a waiting peer" : " and given up");
              }
          }
          usleep(20000);
      }
      for(int k = 0; k < np; k++) if(kids[k] > 0){ int sv; dl_kill_reap(kids[k], &sv, "header range"); } }
    double secs = (double)(dlc_now_ms() - t0) / 1000.0; if(secs < 0.001) secs = 0.001;
    int done = 0, first_gap = -1;
    for(int j = 0; j < nseg; j++){ if(st->status[j] == 2){ done++; if(first_gap < 0) g_hr_hi = seg_hi[j]; } else if(first_gap < 0) first_gap = j; }
    char per[DLC_HDR_PROBE_N * 96]; int w = 0;
    for(int k = 0; k < np; k++){ int r = 0; for(int j = 0; j < nseg; j++) if(st->status[j] == 2 && st->by[j] == k) r++;
        w += snprintf(per + w, sizeof per - (size_t)w, "%s%s %d range(s)/%ld page(s)", k ? ", " : "", live[peer[k]], r, st->pages[k]); }
    char rate[16]; dlc_fmt_rate(rate, sizeof rate, (double)st->bytes / secs);
    fprintf(stderr,"[dlc] header ranges: %d of %d range(s) in %.1fs (%.1f MB, %s): %s; heights %ld..%ld are contiguous%s\n",
            done, nseg, secs, (double)st->bytes / 1048576.0, rate, per, have, g_hr_hi,
            first_gap >= 0 ? " -- the sequential fetch continues from there" : "");
    if(first_gap >= 0)
        fprintf(stderr,"[dlc] header ranges: range %d (heights %ld..%ld) %s after %d attempt(s)\n",
                first_gap, seg_lo[first_gap] + 1, seg_hi[first_gap],
                st->status[first_gap] == 3 ? "was given up" : "was not finished", st->tries[first_gap]);
    munmap(st, sizeof *st);
    return g_hr_hi;
}
static void dlc_hr_release(void){                /* after the replay: the hold keeps its own copies */
    if(g_hr_buf) munmap(g_hr_buf, g_hr_blen);
    g_hr_buf = 0; g_hr_blen = 0; g_hr_base = g_hr_hi = -1;
}
static long dlc_headers(char live[][DL_POOL_SLOT], int nlive){
    static unsigned char hst[4096]; hst_close(hst); hst_init(hst);
    struct stat hs;
    dl_header_mirror_topup(store_buf);
    if(stat("headers.dat",&hs)==0 && hs.st_size>=112) hst_reload(hst);
    long have = hst_count(hst);
    if(have==0){
        /* Fresh mirror: seed the chain's own genesis header at position 0.
         * dlc_span and the chunk workers treat headers.dat POSITION as
         * HEIGHT, and a getheaders response never includes the locator
         * point itself -- without this seed a fresh datadir stored every
         * block one height low (found on the first regtest boot: bmc's
         * h=1 held Core's block 2; the production mainnet mirror predates
         * the genesis-at-index-0 fix and was built with genesis present). */
        unsigned char gh[32]; block_hash(gh, g_chainp->genesis);
        if(hst_append(hst, g_chainp->genesis, gh)>=0) have = hst_count(hst);
    }
    unsigned char loc[32]; memset(loc,0,32);
    if(have>0){
        static unsigned char rec[112];
        if(hst_get_at(hst,(unsigned long long)(have-1),rec)==1) memcpy(loc, rec+80, 32);
    }
    static unsigned char hdrbuf[2<<20];
    int tried=0, failed=0, whys[8]={0};
    long announced = dlc_announced_height(g_live_announced, nlive);   /* 2026-09-09: the pool's claim, from the ranking handshakes */
    int short_i = -1; long short_tip = -1;                             /* the longest chain that still fell short, in case every candidate does */
    static int order[DLC_MAXPOOL]; static double order_bps[DLC_MAXPOOL];
    dlc_headers_probe(live, nlive, hst, order, order_bps);   /* 2026-10-05: the fastest first page leads */
    g_dlc_hdr_carry = 0; int slow_i = -1;
    /* B12: the ranges in parallel, then stored through the checks in order */
    { long rh = dlc_headers_ranges(live, nlive, hst, order, order_bps, announced);
      if(rh >= 0){
          long radded = dlc_fetch_headers(DLC_HDR_REPLAY_FD, hst, "the header ranges");
          dlc_hr_release();
          if(radded < 0)
              fprintf(stderr,"[dlc] header ranges: the replay refused them -- nothing from them stored; the sequential fetch starts at height %ld\n", hst_count(hst) - 1);
          else {
              unsigned char th[32]; long held_tip = -1; int held = lowwork_tail(&g_lw, th, &held_tip) ? g_lw.held : 0;
              if(held) fprintf(stderr,"[dlc] header ranges: +%ld stored through the checks (total %ld), the rest held below -minimumchainwork through height %ld\n", radded, hst_count(hst), held_tip);
              else     fprintf(stderr,"[dlc] header ranges: +%ld stored through the checks (total %ld)\n", radded, hst_count(hst));
              if(held) g_dlc_hdr_carry = 1;             /* the sequential fetch continues the hold, as after a switch */
              have = hst_count(hst);                    /* a later rollback keeps what the ranges stored */
          }
      } }
    for(int oi=0;oi<nlive && tried<DLC_HDR_TRY_PEERS; oi++){
        int i = order[oi];
        int why=0;
        /* B12: the bar is half the next candidate's probed rate; none without one */
        g_dlc_hdr_switch_bps = (oi+1 < nlive && order_bps[oi+1] > 0) ? order_bps[oi+1] * 0.5 : 0;
        long added=dlc_headers_try(live[i], hst, loc, hdrbuf, sizeof hdrbuf, &why);
        g_dlc_hdr_switch_bps = 0;
        if(added<0){ failed++; if(why>=0 && why<8) whys[why]++; continue; }
        tried++;
        if(g_dlc_hdr_slow){
            /* B12: slower than half the runner-up: the runner-up continues
             * from here, nothing rolled back, the hold carried */
            unsigned char th[32]; long held_tip = -1; int held = lowwork_tail(&g_lw, th, &held_tip) ? g_lw.held : 0;
            long tip_now = held ? held_tip : hst_count(hst) - 1;
            fprintf(stderr,"[dlc] headers from %s fell to %.0f KB/s over its last %d page(s), under half of %s's probed %.0f KB/s -- switching at height %ld (+%ld stored, %d page(s) held and carried); %s continues from there\n",
                    live[i], g_dlc_hdr_slow_bps/1024.0, g_dlc_hdr_switch_pages, live[order[oi+1]], order_bps[oi+1]/1024.0, tip_now, added, held, live[order[oi+1]]);
            g_dlc_hdr_carry = 1; slow_i = i;
            continue;
        }
        if(added>0 && g_dlc_hdr_stalled){
            /* the peer served pages and then stopped answering (2026-10-05):
             * before, that ended the phase on whatever had landed, and the
             * block download ran to that height. Treat it as a chain that
             * fell short: roll back, remember it as the longest, try the
             * next candidate; if no one does better it is taken below. */
            long tip_now = hst_count(hst) - 1;
            fprintf(stderr,"[dlc] headers from %s stopped answering after +%ld (chain at %ld) -- the next candidate takes over\n", live[i], added, tip_now);
            if(tip_now > short_tip){ short_tip = tip_now; short_i = i; }
            dlc_headers_rollback(hst, have);
            continue;
        }
        { long tip_now = hst_count(hst) - 1;
          if((added>0 || have>0) && dlc_chain_falls_short(tip_now, announced)){
            /* the bench took a stuck peer's stale branch, 4,500 blocks short of
             * what every other peer announced, and synced to its end (2026-09-09) */
            fprintf(stderr,"[dlc] headers from %s end at %ld while the pool announces %ld -- the peer is behind or on a stale branch; trying another\n", live[i], tip_now, announced);
            if(tip_now > short_tip){ short_tip = tip_now; short_i = i; }
            if(added>0) dlc_headers_rollback(hst, have);
            continue;
          } }
        /* a genuine peer failure/hiccup can return exactly 0 added headers
         * with nothing wrong at the protocol level (unified_ibd.c's own
         * fork-based header phase treats this the same way: h>0 is the only
         * success signal, not h>=0) -- so 0 added on an EMPTY store means
         * try the next candidate, not "done". 0 added when we already HAD
         * headers is a real, different signal: the peer confirms we're
         * already at its tip, which is legitimate success. */
        if(added>0){ fprintf(stderr,"[dlc] headers +%ld from %s (total %ld)\n", added, live[i], hst_count(hst)); return hst_count(hst); }
        if(added==0 && have>0){ fprintf(stderr,"[dlc] headers: already current per %s (total %ld)\n", live[i], hst_count(hst)); return hst_count(hst); }
    }
    if(slow_i >= 0){
        /* B12: switched away from, and no one after it finished: the slow
         * peer is still the best we have -- let it complete, no bar */
        int why=0; long added=dlc_headers_try(live[slow_i], hst, loc, hdrbuf, sizeof hdrbuf, &why);
        if(added>=0 && !g_dlc_hdr_stalled){
            fprintf(stderr,"[dlc] headers +%ld from %s (total %ld) -- no candidate after it finished, so the slow one completed the chain\n", added, live[slow_i], hst_count(hst));
            g_dlc_hdr_carry = 0; return hst_count(hst);
        }
    }
    g_dlc_hdr_carry = 0;
    if(short_i >= 0){
        /* every candidate fell short of the announcement: take the longest of
         * them rather than nothing (the announcement may be the liar, or every
         * reachable peer may be behind) -- and say so */
        int why=0; long added=dlc_headers_try(live[short_i], hst, loc, hdrbuf, sizeof hdrbuf, &why);
        fprintf(stderr,"[dlc] no candidate reached the announced %ld; taking the longest, %s at %ld (total %ld)\n", announced, live[short_i], short_tip, hst_count(hst));
        if(added>=0 && hst_count(hst)>0) return hst_count(hst);
    }
    /* Nothing added and nothing confirmed current: the boot downloader is
     * about to be told the archive is "complete" through whatever headers.dat
     * held. That is only true if the header chain is actually current, and we
     * have just failed to check. Say so, with the reasons, every time. */
    if(failed){
        char buf[256]; int n=0;
        for(int k=1;k<6;k++) if(whys[k]) n+=snprintf(buf+n, sizeof buf-(size_t)n, "%s%d x %s", n?", ":"", whys[k], dlc_ht_name[k]);
        fprintf(stderr,"[dlc] headers: %d candidate(s) tried, %d succeeded, %d FAILED (%s) -- header chain held at %ld; boot catch-up cannot see past it\n",
                failed+tried, tried, failed, buf, have);
    }
    return have>0 ? have : -1;
}

/* chunk-claiming worker: pulls g_dlc_chunk-sized pieces from a SHARED
 * atomic cursor (mmap'd MAP_SHARED across all forked workers) until the
 * whole [.,end_h] span is claimed -- a worker that lands fast peers just
 * keeps claiming more chunks instead of idling once some static "share" is
 * done (same design as unified_ibd.c's worker()). Persistent connection
 * reused across chunks. Peer search is scoped to `live[]` ONLY (candidates
 * the caller already confirmed reachable via a bounded non-blocking probe --
 * see dlc_probe_round below) -- deliberately NOT a fallback to raw
 * unconfirmed pool entries: tcp_connect_ip() is a plain blocking connect()
 * with no connect-phase timeout (SO_RCVTIMEO only bounds reads afterward),
 * so dialing an unconfirmed, possibly-black-holed host can hang for a long
 * time (observed firsthand: a header-phase version of this fallback stalled
 * for 3+ minutes on one bad candidate). `live[]` needs to be reasonably
 * populated by the caller for this to have enough depth. Each worker
 * independently opens append.lock itself -- flock() locks belong to the
 * open file description, so an INHERITED fd would not actually exclude
 * sibling workers from each other. */
/* per-worker live stats, in a MAP_SHARED region so the parent can read them
 * while the workers run -- "what peer is worker N talking to and how much
 * has it pulled" without waiting for the final one-line summary. last_bw_bps
 * is written by the PARENT (it's the one sampling /proc/<pid>/io for the
 * live display) and read by the WORKER itself when it prints a drop message,
 * so "why did we drop this peer" shows the actual measured rate instead of
 * just "budget expired" with no numbers -- the worker has no way to sample
 * its own throughput while blocked inside node_ibd_blocks_s. MAP_ANONYMOUS
 * zero-inits it to 0.0, read as "no reading yet" if a drop somehow happens
 * before the parent's first 10s tick. */
typedef struct { char peer[64]; long chunks; long blocks; long guard; double last_bw_bps; long timeouts; long held_idx;
                 double pool_median_bps;   /* written by the parent each tick: the pool's median rate, read by the worker for boundary rotation */
                 /* 2026-09-08, for getpeerinfo: the handshake's facts (worker), the chunk in flight (worker), bytes on this peer (parent) */
                 unsigned proto; unsigned long long services; char subver[96]; int start_height; long long conn_time;
                 long cur_lo, cur_hi; long long bytes_peer;
                 /* 2026-10-05: WHERE the worker is (dlc_phase_t) and since
                  * when, written by the worker at every transition and read
                  * by the parent for the eviction line -- run 35's holder
                  * answered none of twelve evictions and the log could not
                  * say whether it was dialing, shaking hands or fetching. */
                 volatile int phase; volatile long long phase_ms;
                 /* 2026-10-06: evictions (SIGUSR1) this worker has ACTED on --
                  * the drop line, or the late acknowledgement. The parent
                  * reads it before and after its signal: a second eviction
                  * of the same holder for the same chunk is "unanswered" only
                  * when this did not move (run 36: all 20 were answered and
                  * the log said one was not). */
                 volatile long evict_acks;
                 int kill_reason;          /* set by the parent before SIGUSR1: 0 dead weight, 1 stalling the window (2026-09-10) */
                 /* 2026-09-11: OCCUPANCY. The worker adds each chunk's blocked-in-read
                  * time and wall clock here; the parent prints the ratio. Measured from
                  * outside on run 22, the eight workers were idle 11-20% of wall time
                  * waiting on peer bytes while the status line said "8/8 active" --
                  * true, and useless, because a worker holding a peer that cannot fill
                  * the pipe is active and idle at the same time. */
                 long long wait_ms, wall_ms;
                 char addrlocal[72];       /* 2026-09-18, for getpeerinfo: our address as this peer saw it */
                 /* 2026-09-19, for getpeerinfo bytessent/bytesrecv and their
                  * per-message maps: the WIRE bytes of the connection this
                  * worker holds now, written by the worker's own p2p hooks
                  * (dl_wire_note) and copied out by the parent every pass. The
                  * published bytes_sent was a hard-coded 0, and bytes_peer is
                  * the process's rchar, which also counts its file reads. */
                 long long wire_sent, wire_recv;
                 long long sent_pm[RPC_MSG_N], recv_pm[RPC_MSG_N];
                 /* 2026-09-24: when this worker's chunk last received a wanted
                  * block (dlc_now_ms, CLOCK_MONOTONIC, one clock across the
                  * fork); the stall rule restarts the tail's clock from it */
                 long long last_block_ms;
                 /* 2026-10-08: milliseconds this worker has spent waiting at
                  * the full window (DLC_PH_WAIT_WINDOW), cumulative; the
                  * parent takes each tick's share out of the dead-weight
                  * judgement (dlc_dead_weight_judged) */
                 volatile long long win_wait_ms;
               } dlc_stat_t;
