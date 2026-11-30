/* daemon/main_tx_choke.h - extracted from daemon/main.c (v0.4.0):
 * sendrawtransaction worker channel, far-behind trigger, new-block choke
 * point, finish-line helpers, and index worker lifecycle hooks. */
/* ---- sendrawtransaction submission channel (worker side) ------------------
 * The RPC parent stages a raw tx into g_node_status->tx_submit_* and bumps
 * tx_submit_seq; the worker picks it up at the top of its loop (see below),
 * validates + mempool-accepts + relays it to its peer legs, and acks. The
 * mempool + UTXO snapshot are lazy-initialized on the first submission so the
 * one-time utxo_lsm_reload cost is never paid during normal sync. */
extern int  tx_dispatch_init(void);
extern int  tx_policy_init(void);
extern void mpool_init(void* mp, unsigned long slots, void* blob, unsigned long blob_cap);
extern int  txsub_accept_and_relay(void* mp_area, const unsigned char* tx, unsigned long len,
                                   const int* peer_fds, int n_fds,
                                   char* reason, unsigned long rcap, int* relayed_out);
extern int  txsub_accept_quiet(void* mp_area, const unsigned char* tx, unsigned long len,
                               char* reason, unsigned long rcap);
#define TXSUB_MP_SLOTS 1024
static unsigned char txsub_mp_area[MPOOL_AREA_BYTES(TXSUB_MP_SLOTS)];
static unsigned char txsub_mp_blob[2u<<20];
static int           txsub_ready = 0;   /* 0 uninit, 1 ready, -1 init failed */
static unsigned long long txsub_last_seq = 0;
static unsigned long long ctl_last_seq = 0;
static unsigned long long blksub_last_seq = 0;

/* The pool the worker's accepts land in: the cross-process SHARED pool
 * (mempool_configure, pre-fork) when it exists, else the private fallback.
 * Until 2026-08-26 this was unconditionally the private txsub_mp_area --
 * which meant a sendrawtransaction accepted here was INVISIBLE to the
 * parent's getrawmempool/getmempoolinfo (they read mp_ext_area via
 * rpc_mempool_hooks below): the submission path predates the shared pool
 * and was never re-pointed at it. The asm serve children already prefer
 * mp_ext_area (bitcoin_serve.asm's .mp_external); this makes the worker
 * consistent with them. */
static void* txsub_pool(void){
    extern void* mp_ext_area;
    return mp_ext_area ? mp_ext_area : (void*)txsub_mp_area;
}

/* Lazy one-time init of the worker's tx-accept path. Returns 1 ready, 0 not. */
static int txsub_worker_ready(void){
    extern void* mp_ext_area;
    if (txsub_ready) return txsub_ready == 1;
    if (!tx_dispatch_init() || !tx_policy_init()){ txsub_ready = -1; return 0; }
    /* the shared pool was mpool_init'ed pre-fork (mp_ext_inited=1); only
     * the private fallback still needs its init here */
    if (!mp_ext_area)
        mpool_init(txsub_mp_area, TXSUB_MP_SLOTS, txsub_mp_blob, sizeof txsub_mp_blob);
    txsub_ready = 1;
    return 1;
}

static int txsub_package_accept(const unsigned char* const* txs, const unsigned long* lens,
                                const unsigned char* txids, const unsigned long long* vsz, int n,
                                char* msg, unsigned long mcap);   /* Core AcceptPackage, below */
/* ==== submitpackage: validate a package, then commit it =====================
 * Core's shape, reduced to what this node can honestly do.
 *
 * TWO PASSES, and the order matters. Pass 1 is a DRY RUN over the package
 * with the in-package overlay installed, so a child can resolve a parent that
 * is not in the mempool yet and every member's real fee and vsize become
 * known WITHOUT inserting anything. Only then is the package feerate known,
 * and only then can pass 2 commit.
 *
 * Doing it the other way round -- insert optimistically, then check the
 * aggregate -- would mean removing transactions that should never have been
 * accepted, and a failure partway through that removal leaves the mempool
 * holding a transaction below the floor. The dry run costs a second
 * validation pass and buys the property that nothing enters the pool until
 * the whole package is known to be acceptable.
 *
 * A member may only be rescued by the package for the TWO fee reasons Core
 * treats as reconsiderable ("min relay fee not met", "mempool min fee not
 * met"). Anything else -- invalid, non-standard, conflicting -- is final: no
 * amount of fee from a child makes an invalid parent valid.
 *
 * Returns 1 if the whole package was accepted, 0 otherwise (per-transaction
 * results are published in the shared block either way).
 *
 * With tx_submit_test set this stops after pass 1 and commits nothing --
 * which is precisely what testmempoolaccept on an array means. Core applies
 * package policy to a multi-transaction testmempoolaccept, and running the
 * SAME dry run the real submission runs is the only way the answer can be
 * trusted: a separate "test" implementation is a second set of rules that
 * will drift from the first. Until this existed, testmempoolaccept checked
 * each member against the mempool as it stood, so a child spending an
 * in-array parent was reported as missing-inputs. */
static int txsub_package(char* msg, unsigned long mcap){
    extern int mpol_package_well_formed(const unsigned char* const*, const unsigned long*,
                                        int, unsigned char*, unsigned long long*, const char**);
    extern void mpol_package_fee_context(unsigned long long, unsigned long long);
    extern void mpol_package_context(const unsigned char* const*, const unsigned long*,
                                     const unsigned char*, int);
    extern void txacc_package_overlay(const unsigned char* const*, const unsigned long*,
                                      const unsigned char*, int);
    extern long tx_accept_test_reason(void*, const unsigned char*, const unsigned char*,
                                      unsigned long, char*, unsigned long, unsigned long long*,
                                      unsigned long long*);
    extern int  tx_parse(void* info, const unsigned char* tx, unsigned long txlen);
    extern int  txacc_fee_reconsiderable(const char* reason);
    node_status_t* st = g_node_status;
    int n = st->tx_submit_pkg_n;
    if (n <= 0 || n > RPC_PKG_MAX){ snprintf(msg, mcap, "package-too-many-transactions"); return 0; }
    if (!txsub_worker_ready()){ snprintf(msg, mcap, "mempool init failed"); return 0; }

    /* walk the concatenated buffer; each transaction is self-delimiting */
    static const unsigned char* txs[RPC_PKG_MAX];
    static unsigned long lens[RPC_PKG_MAX];
    static unsigned char txids[RPC_PKG_MAX*32];
    { const unsigned char* p = (const unsigned char*)st->tx_submit_buf;
      const unsigned char* end = p + st->tx_submit_len;
      for (int i = 0; i < n; i++){
          unsigned char info[64];
          if (tx_parse(info, p, (unsigned long)(end - p)) != 1){
              snprintf(msg, mcap, "package-contains-unparseable-transaction"); return 0; }
          unsigned long long tl; memcpy(&tl, info, 8);
          if (tl == 0 || p + tl > end){
              snprintf(msg, mcap, "package-contains-unparseable-transaction"); return 0; }
          txs[i] = p; lens[i] = (unsigned long)tl; p += tl;
      }
      if (p != end){ snprintf(msg, mcap, "package-contains-unparseable-transaction"); return 0; } }

    st->pkg_replaced_n = 0;
    st->pkg_msg_full[0] = 0;
    const int test_only = st->tx_submit_test ? 1 : 0;
    const char* why = "";
    static unsigned long long vsz[RPC_PKG_MAX];
    if (!mpol_package_well_formed(txs, lens, n, txids, vsz, &why)){
        snprintf(msg, mcap, "%s", why);
        /* Core's word for a member that never got its own verdict because the
         * package was rejected as a whole. */
        for (int i = 0; i < n; i++){
            st->pkg_result[i] = 0;
            snprintf((char*)st->pkg_reason[i], sizeof st->pkg_reason[i], "package-not-validated"); st->pkg_detail[i][0] = 0;
        }
        return 0;
    }

    /* 2026-10-01: a real submission follows Core's AcceptPackage
     * (txsub_package_accept); what follows is testmempoolaccept's dry run */
    if (!test_only) return txsub_package_accept(txs, lens, txids, vsz, n, msg, mcap);

    /* ---- pass 1: dry run with the overlay, to learn the real fees -------- */
    unsigned long long tot_fee = 0, tot_vsize = 0;
    int all_ok = 1;
    int truc_violation = 0;
    /* membership as well as prevouts: the overlay lets a child RESOLVE its
     * parent, but TRUC has to know the parent is in the package at all. */
    mpol_package_context(txs, lens, txids, n);
    txacc_package_overlay(txs, lens, txids, n);
    for (int i = 0; i < n; i++){
        char r[128]; r[0] = 0; unsigned long long fee = 0, avs = 0;
        long rc = tx_accept_test_reason(txsub_pool(), txids + i*32, txs[i], lens[i],
                                        r, sizeof r, &fee, &avs);
        st->pkg_fee[i] = fee;
        /* The SIGOP-ADJUSTED vsize, which is what Core's package feerate is
         * computed over: its members are mempool entries and an entry's size
         * IS the adjusted figure. vsz[] comes from the structural walker,
         * which cannot count sigops -- those need the UTXO view -- so it is
         * only the fallback for a member rejected before the policy layer
         * ran, and such a member never joins the total below. */
        st->pkg_vsize[i] = avs ? avs : vsz[i];
        if (rc == 1){
            st->pkg_result[i] = 1; st->pkg_reason[i][0] = 0; st->pkg_detail[i][0] = 0;
            tot_fee += fee; tot_vsize += st->pkg_vsize[i];
        } else {
            int fee_only = txacc_fee_reconsiderable(r);
            st->pkg_result[i] = 0;
            snprintf((char*)st->pkg_reason[i], sizeof st->pkg_reason[i], "%s", r); snprintf((char*)st->pkg_detail[i], sizeof st->pkg_detail[i], "%s", tx_accept_last_detail());
            if (fee_only){ tot_fee += fee; tot_vsize += st->pkg_vsize[i]; }
            else {
                all_ok = 0;      /* not something a package can rescue */
                /* A TRUC violation is a statement about the package's SHAPE,
                 * so Core rejects the package as a whole and gives no member
                 * an individual verdict. Reporting it against one member
                 * would say the others were fine, which is not what was
                 * decided. */
                if (!strcmp(r, "TRUC-violation")) truc_violation = 1;
            }
        }
    }
    txacc_package_overlay(NULL, NULL, NULL, 0);
    mpol_package_context(NULL, NULL, NULL, 0);

    /* testmempoolaccept on an array (2026-10-01): Core v31.1 validates it with
     * PackageTestAccept -- package_feerates=false, allow_replacement=false --
     * through AcceptMultipleTransactions: each member on its OWN feerate, in
     * order, and the first failure ends the evaluation, later members getting
     * no verdict at all (the RPC prints only their txid and wtxid). This ran a
     * second pass under the package fee context, so a parent below the relay
     * floor that a child paid for read allowed:true where Core says false. A
     * TRUC violation stays a package-level answer, below. */
    if (test_only && !truc_violation){
        mpol_package_fee_context(0, 0);
        st->pkg_eff_fee = 0; st->pkg_eff_vsize = 0;       /* per-member effective feerates (the RPC) */
        int first_fail = -1;
        for (int i = 0; i < n; i++) if (st->pkg_result[i] != 1){ first_fail = i; break; }
        if (first_fail < 0){ snprintf(msg, mcap, "success"); return 1; }
        for (int k = first_fail + 1; k < n; k++){ st->pkg_result[k] = -1; st->pkg_reason[k][0] = 0; st->pkg_detail[k][0] = 0; }   /* not evaluated */
        snprintf(msg, mcap, "transaction failed");
        return 0;
    }

    if (!all_ok){
        mpol_package_fee_context(0, 0);
        st->pkg_eff_fee = tot_fee; st->pkg_eff_vsize = tot_vsize;
        if (truc_violation){
            snprintf(msg, mcap, "TRUC-violation");
            for (int i = 0; i < n; i++){
                st->pkg_result[i] = 0;
                snprintf((char*)st->pkg_reason[i], sizeof st->pkg_reason[i], "package-not-validated"); st->pkg_detail[i][0] = 0;
            }
            return 0;
        }
        snprintf(msg, mcap, "transaction failed");
        return 0;
    }

    /* testmempoolaccept: the answer is a dry run, but it needs BOTH passes.
     * Pass 1 runs without the package fee context -- it has to, since that
     * is where the aggregate is computed -- so a member that only clears the
     * floor because of the package is still marked rejected there. The real
     * submission overwrites that verdict in pass 2, under the context; a
     * test that stopped after pass 1 reported allowed:false for exactly the
     * transaction package validation exists to admit. So pass 2 runs here
     * too, as a test rather than a commit: same overlay, same fee context,
     * nothing inserted and nothing relayed. */
    if (test_only){
        st->pkg_eff_fee = tot_fee; st->pkg_eff_vsize = tot_vsize;
        int all_pass = 1;
        mpol_package_fee_context(tot_fee, tot_vsize);
        mpol_package_context(txs, lens, txids, n);
        txacc_package_overlay(txs, lens, txids, n);
        for (int i = 0; i < n; i++){
            char r[128]; r[0] = 0; unsigned long long fee = 0;
            long rc = tx_accept_test_reason(txsub_pool(), txids + i*32, txs[i], lens[i],
                                            r, sizeof r, &fee, NULL);
            if (rc == 1){
                st->pkg_result[i] = 1; st->pkg_reason[i][0] = 0; st->pkg_detail[i][0] = 0; st->pkg_fee[i] = fee;
            } else {
                st->pkg_result[i] = 0;
                snprintf((char*)st->pkg_reason[i], sizeof st->pkg_reason[i], "%s", r); snprintf((char*)st->pkg_detail[i], sizeof st->pkg_detail[i], "%s", tx_accept_last_detail());
                all_pass = 0;
            }
        }
        txacc_package_overlay(NULL, NULL, NULL, 0);
        mpol_package_context(NULL, NULL, NULL, 0);
        mpol_package_fee_context(0, 0);
        snprintf(msg, mcap, "success");   /* package-level verdict; per-member above */
        return all_pass;
    }

    /* not reached: a real submission returned through txsub_package_accept */
    return 0;
}

/* submitpackage, the real submission (2026-10-01): Core v31.1
 * MemPoolAccept::AcceptPackage. Until now every member was committed under
 * the PACKAGE's feerate, so a parent that pays its own way also paid for its
 * child (Core: its fees "should only be used once"), and a parent that had to
 * REPLACE something could never do it with its child's help -- there was no
 * package RBF. Core's algorithm, step for step:
 *   1. each member alone, in order: already in the mempool -> valid as it
 *      is; valid alone -> committed now, its fee used once; refused for a
 *      fee reason or a missing input (its parent is a fee-refused member) ->
 *      kept for step 2; refused for anything else -> the package has failed
 *      ("transaction failed"), and the remaining members are still tried
 *      alone, as Core does;
 *   2. the kept members, two or more, as a package (AcceptMultipleTransactions):
 *      prechecks with the package in view, the aggregate fee floor, package
 *      RBF when a member conflicts, then the commit -- with the package
 *      feerate and, for a replacement, the package's fee and vsize in force.
 *      One kept member is the step-1 verdict again (Core re-runs it alone).
 * Per-member results: 1 valid alone (own feerate), 2 valid in the package
 * evaluation (package feerate over those members), 3 already in the mempool
 * (no effective feerate, as Core reports MEMPOOL_ENTRY). */
static int txsub_package_accept(const unsigned char* const* txs, const unsigned long* lens,
                                const unsigned char* txids, const unsigned long long* vsz, int n,
                                char* msg, unsigned long mcap){
    extern void mpol_package_fee_context(unsigned long long, unsigned long long);
    extern void mpol_package_context(const unsigned char* const*, const unsigned long*, const unsigned char*, int);
    extern void mpol_package_rbf_context(int);
    extern void txacc_package_overlay(const unsigned char* const*, const unsigned long*, const unsigned char*, int);
    extern long tx_accept_test_reason(void*, const unsigned char*, const unsigned char*, unsigned long, char*,
                                      unsigned long, unsigned long long*, unsigned long long*);
    extern int  txacc_fee_reconsiderable(const char* reason);
    extern int  txacc_entry_fee_vsize(const unsigned char txid[32], unsigned long long*, unsigned long long*);
    extern int  txacc_package_floor_check(unsigned long long, unsigned long long, char*, unsigned long);
    extern int  txacc_package_rbf_check(const unsigned char* const*, const unsigned long*, const unsigned char*, int,
                                        unsigned long long, unsigned long long, unsigned long long, unsigned long long,
                                        char*, unsigned long);
    extern int  mpol_last_replaced(unsigned char* out, int cap);
    node_status_t* st = g_node_status;
    st->pkg_eff_fee = 0; st->pkg_eff_vsize = 0;
    /* a package-level message: in full in pkg_msg_full (the RPC prefers it), and
     * as much as fits in the caller's buffer */
    #define TXSUB_PKG_MSG(text) do{ snprintf((char*)st->pkg_msg_full, sizeof st->pkg_msg_full, "%s", (text)); \
        size_t l_ = strlen((const char*)st->pkg_msg_full); if (l_ >= mcap) l_ = mcap - 1; \
        memcpy(msg, (const char*)st->pkg_msg_full, l_); msg[l_] = 0; }while(0)
    /* fold whatever the member just committed displaced into the union */
    #define TXSUB_NOTE_REPLACED() do{ \
        unsigned char rep_[RPC_PKG_REPLACED_MAX][32]; \
        int nrep_ = mpol_last_replaced((unsigned char*)rep_, RPC_PKG_REPLACED_MAX); \
        for (int k_ = 0; k_ < nrep_; k_++){ int dup_ = 0; \
            for (int q_ = 0; q_ < st->pkg_replaced_n; q_++) \
                if (!memcmp((const void*)st->pkg_replaced[q_], rep_[k_], 32)){ dup_ = 1; break; } \
            if (dup_) continue; \
            if (st->pkg_replaced_n >= RPC_PKG_REPLACED_MAX) break; \
            memcpy((void*)st->pkg_replaced[st->pkg_replaced_n++], rep_[k_], 32); } }while(0)

    /* ---- 1. each member alone ------------------------------------------- */
    int eval[RPC_PKG_MAX]; int n_eval = 0, quit_early = 0;
    for (int i = 0; i < n; i++){
        unsigned long ml = 0; unsigned long long fee = 0, avs = 0;
        st->pkg_fee[i] = 0; st->pkg_vsize[i] = vsz[i]; st->pkg_reason[i][0] = 0; st->pkg_detail[i][0] = 0;
        if (mpool_get(txsub_pool(), txids + i*32, &ml)){
            txacc_entry_fee_vsize(txids + i*32, &fee, &avs);
            st->pkg_result[i] = 3; st->pkg_fee[i] = fee; if (avs) st->pkg_vsize[i] = avs;
            continue;
        }
        char r[128]; r[0] = 0; int relayed = 0;
        long rc = tx_accept_test_reason(txsub_pool(), txids + i*32, txs[i], lens[i], r, sizeof r, &fee, &avs);
        st->pkg_fee[i] = fee; if (avs) st->pkg_vsize[i] = avs;
        if (rc == 1) rc = txsub_accept_and_relay(txsub_pool(), txs[i], lens[i], mux_out_fd, mux_n_out, r, sizeof r, &relayed);
        if (rc == 1){
            st->pkg_result[i] = 1;
            walletnotify_tx(txs[i], (long)lens[i]);
            TXSUB_NOTE_REPLACED();
            continue;
        }
        st->pkg_result[i] = 0;
        snprintf((char*)st->pkg_reason[i], sizeof st->pkg_reason[i], "%s", r); snprintf((char*)st->pkg_detail[i], sizeof st->pkg_detail[i], "%s", tx_accept_last_detail());
        if (n == 1 || !(txacc_fee_reconsiderable(r) || rc == -25)) quit_early = 1;   /* not something a package can change */
        else eval[n_eval++] = i;
    }
    if (quit_early || n_eval == 1){ snprintf(msg, mcap, "transaction failed"); return 0; }
    if (n_eval == 0){ snprintf(msg, mcap, "success"); return 1; }

    /* ---- 2. the kept members as a package -------------------------------- */
    static const unsigned char* etx[RPC_PKG_MAX];
    static unsigned long elen[RPC_PKG_MAX];
    static unsigned char eid[RPC_PKG_MAX*32];
    unsigned long long efee[RPC_PKG_MAX], evs[RPC_PKG_MAX];
    for (int k = 0; k < n_eval; k++){ etx[k] = txs[eval[k]]; elen[k] = lens[eval[k]]; memcpy(eid + k*32, txids + eval[k]*32, 32); }
    /* prechecks with the package in view: the overlay lets a member resolve
     * an earlier member; a fee-only verdict is what the package may change */
    unsigned long long tot_fee = 0, tot_vsize = 0;
    int bad = -1, truc = 0; char badr[128]; badr[0] = 0; char badd[512]; badd[0] = 0;
    mpol_package_context(etx, elen, eid, n_eval);
    txacc_package_overlay(etx, elen, eid, n_eval);
    for (int k = 0; k < n_eval; k++){
        char r[128]; r[0] = 0; unsigned long long fee = 0, avs = 0;
        long rc = tx_accept_test_reason(txsub_pool(), eid + k*32, etx[k], elen[k], r, sizeof r, &fee, &avs);
        efee[k] = fee; evs[k] = avs ? avs : vsz[eval[k]];
        if (rc == 1 || txacc_fee_reconsiderable(r)){ tot_fee += fee; tot_vsize += evs[k]; continue; }
        if (!strcmp(r, "TRUC-violation")) truc = 1;
        bad = k; snprintf(badr, sizeof badr, "%s", r); snprintf(badd, sizeof badd, "%s", tx_accept_last_detail()); break;
    }
    txacc_package_overlay(NULL, NULL, NULL, 0);
    mpol_package_context(NULL, NULL, NULL, 0);
    if (truc){ snprintf(msg, mcap, "TRUC-violation"); return 0; }      /* package-level; members keep their step-1 verdicts */
    if (bad >= 0){
        snprintf((char*)st->pkg_reason[eval[bad]], sizeof st->pkg_reason[0], "%s", badr);
        snprintf((char*)st->pkg_detail[eval[bad]], sizeof st->pkg_detail[0], "%s", badd);
        snprintf(msg, mcap, "transaction failed"); return 0; }
    /* the aggregate fee floor (CheckFeeRate over the package) -- attributed
     * to the last member, as Core's FeeFailure result is */
    { char why[160];
      if (!txacc_package_floor_check(tot_fee, tot_vsize, why, sizeof why)){
          /* why is Core's ToString ("min relay fee not met, 14 < 15"): the
           * reason is the part before ", ", the debug message the rest */
          char* sep = strstr(why, ", ");
          if (sep){ *sep = 0;
                    snprintf((char*)st->pkg_detail[eval[n_eval-1]], sizeof st->pkg_detail[0], "%s", sep + 2); }
          else st->pkg_detail[eval[n_eval-1]][0] = 0;
          size_t l_ = strlen(why); if (l_ >= sizeof st->pkg_reason[0]) l_ = sizeof st->pkg_reason[0] - 1;
          memcpy((char*)st->pkg_reason[eval[n_eval-1]], why, l_); st->pkg_reason[eval[n_eval-1]][l_] = 0;
          snprintf(msg, mcap, "transaction failed"); return 0; } }
    /* package RBF (PackageRBFChecks) when a member conflicts */
    int rbf = -1;
    { char why[320];
      rbf = txacc_package_rbf_check(etx, elen, eid, n_eval, tot_fee, tot_vsize, efee[0], evs[0], why, sizeof why);
      if (rbf == 0){ TXSUB_PKG_MSG(why); return 0; } }
    /* commit (SubmitPackage) under the package feerate and, for a
     * replacement, the package's fee and vsize. CRIT-10: track newly committed
     * members and roll them back in reverse order if any subsequent member fails. */
    extern void tx_accept_rollback_tx(void* mp_area, const unsigned char txid[32]) __attribute__((weak));
    int committed = 1;
    unsigned char accepted[RPC_PKG_MAX];
    memset(accepted, 0, sizeof accepted);
    mpol_package_fee_context(tot_fee, tot_vsize);
    mpol_package_context(etx, elen, eid, n_eval);
    txacc_package_overlay(etx, elen, eid, n_eval);
    if (rbf == 1) mpol_package_rbf_context(1);
    for (int k = 0; k < n_eval; k++){
        int i = eval[k]; char r[128]; r[0] = 0; int relayed = 0;
        int rc = txsub_accept_and_relay(txsub_pool(), etx[k], elen[k], mux_out_fd, mux_n_out, r, sizeof r, &relayed);
        if (rc == 1){
            accepted[k] = 1;
            st->pkg_result[i] = 2; st->pkg_reason[i][0] = 0; st->pkg_detail[i][0] = 0; st->pkg_fee[i] = efee[k]; st->pkg_vsize[i] = evs[k];
            walletnotify_tx(etx[k], (long)elen[k]);
            TXSUB_NOTE_REPLACED();
        } else {
            st->pkg_result[i] = 0;
            snprintf((char*)st->pkg_reason[i], sizeof st->pkg_reason[i], "%s", r); snprintf((char*)st->pkg_detail[i], sizeof st->pkg_detail[i], "%s", tx_accept_last_detail());
            committed = 0;
            break;
        }
    }
    /* ALWAYS cleared: a context left set would relax the floors (or the RBF
     * rules) for ordinary single-transaction traffic */
    mpol_package_rbf_context(0);
    txacc_package_overlay(NULL, NULL, NULL, 0);
    mpol_package_context(NULL, NULL, NULL, 0);
    mpol_package_fee_context(0, 0);
    if (!committed && tx_accept_rollback_tx){
        for (int k = n_eval - 1; k >= 0; k--){
            if (!accepted[k]) continue;
            tx_accept_rollback_tx(txsub_pool(), eid + k*32);
            int i = eval[k];
            st->pkg_result[i] = 0;
            snprintf((char*)st->pkg_reason[i], sizeof st->pkg_reason[i], "package-commit-failed");
            st->pkg_detail[i][0] = 0;
        }
    }
    #undef TXSUB_NOTE_REPLACED
    #undef TXSUB_PKG_MSG
    st->pkg_eff_fee = tot_fee; st->pkg_eff_vsize = tot_vsize;
    snprintf(msg, mcap, "%s", committed ? "success" : "transaction failed");
    if (committed)
        fprintf(stderr, "[dl] submitpackage: %d tx accepted as a package%s, package fee %llu sat over %llu vB\n",
                n_eval, rbf == 1 ? " (package RBF)" : "", tot_fee, tot_vsize);
    return committed;
}

/* ---- far-behind trigger for the RUNNING node ---------------------------------
 * dl_catchup (headers-first + a pool of chunk workers) used to run only at
 * boot. A node that falls far behind while running -- a long outage, a slow
 * link, a boot that skipped it -- was left to the worker's legs, which fetch
 * one block per round trip on one peer at a time (~6 blocks/s measured on
 * signet, against ~50 for the parallel path on the same segment).
 *
 * The decision is a pure function so it can be tested without a network:
 *   - the best height any live outbound peer announced is at least
 *     DL_PARALLEL_GAP blocks past the archive tip (peers' start_height is
 *     what they claimed at handshake; a lying peer costs one wasted run of a
 *     downloader that verifies every block anyway);
 *   - the node is not apply-bound (backlog under DL_APPLY_FIRST_BACKLOG --
 *     otherwise downloading more is pointless, see APPLY FIRST);
 *   - at least DL_PARALLEL_REARM_S since the last run, so a peer set that
 *     keeps announcing heights it cannot serve does not spin us.
 * dl_catchup is synchronous and holds the worker for its duration; the legs
 * idle meanwhile and re-dial afterwards through the normal dead-slot path. */
#define TXSUB_FOLLOW_MS      30       /* worker lingers this long for the next tx submission after acking one */
#define TXSUB_ROTATION_BUDGET 2048   /* submissions serviced per rotation before the main loop runs again */
#define TXSUB_ROTATION_MS     1000   /* ...or this much wall time, whichever comes first */
/* the unbroadcast reattempt's announcement: what an accept in this worker
 * does -- its own outbound announce queue, and the shared ring the inbound
 * children read (the worker's drain skips ring entries it pushed itself) */
static void ub_announce_again(const unsigned char* txid){
    extern void txrelay_announce_own(const unsigned char txid[32]);
    extern void tx_accept_ring_push(const unsigned char* txid);
    txrelay_announce_own(txid);
    tx_accept_ring_push(txid);
}
static long long txsub_now_ms(void){ struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return ts.tv_sec*1000LL + ts.tv_nsec/1000000; }
#define DL_PARALLEL_GAP      2000L
#define DL_PARALLEL_REARM_S  600L
static int g_catchup_workers = 10;   /* replaced at boot by the config's (derived) value */
/* The backlog the apply-first rule looks at is what the connect can ACTUALLY
 * apply: the contiguous prefix above the applied height, i.e. up to the
 * first hole. Until 2026-09-08 it was archive tip minus applied height, and
 * on a restart mid-sync that counted the in-flight chunks the stopped run
 * left as holes: 523 on the first continuity test, over the 500 line, so
 * the trigger said "apply first" while the connect sat on the hole at
 * 135,639 that only the downloader could fill. A deadlock, once a second,
 * forever. first_hole < 0 means no hole. */
static long dl_apply_backlog(long archive_tip, long first_hole, long applied){
    if(applied < 0) return 0;
    long top = (first_hole >= 0 && first_hole - 1 < archive_tip) ? first_hole - 1 : archive_tip;
    return top > applied ? top - applied : 0;
}
/* The height the far-behind trigger believes: the second-highest of the
 * connected peers' announced start heights (the highest with one peer). A
 * single peer's claim, honest or not, never starts the parallel downloader
 * on its own; two agreeing peers do. */
static long dl_trigger_height(const long* hs, int n){
    if(n <= 0) return 0;
    long top = 0, second = 0;
    for(int i=0;i<n;i++){ if(hs[i] > top){ second = top; top = hs[i]; } else if(hs[i] > second) second = hs[i]; }
    return n >= 2 ? second : top;
}
/* 2026-10-07 (run 40, plan B10): the pool's own claim from the last parallel
 * download's ranking (the median over the handshakes: 135 of 161 peers in
 * run 40) and when it was taken. Right after a download the legs are fresh
 * and a cluster's claim passes the second-highest rule unopposed: run 40's
 * worker saw two legs claim 975,945 on a 970,229 archive four seconds after
 * a ranking had put the pool's median at 970,265, and ran the full parallel
 * downloader -- seeds, liveness probe, a 2,000-header ranking of 161 peers,
 * 62 s -- for the 37 blocks that were really there. The chain grows a block
 * every ten minutes; a claim more than DL_CLAIM_GROWTH_BLOCKS plus a block
 * a minute (six times the real rate) above the last median is not believed.
 * The highest claim within that bound is used instead, else the median. A
 * fresh node with no ranking behind it keeps the second-highest rule. */
#define DL_CLAIM_GROWTH_BLOCKS 50L
static long dl_plausible_claim(long best, const long* hs, int n, long pool_claim, long long pool_s, long long now_s){
    if(pool_claim <= 0 || best <= 0) return best;
    long bound = pool_claim + DL_CLAIM_GROWTH_BLOCKS + (long)((now_s - pool_s) / 60);
    if(best <= bound) return best;
    long within = 0; for(int i=0;i<n;i++) if(hs[i] <= bound && hs[i] > within) within = hs[i];
    return within > 0 ? within : pool_claim;
}
/* issue #304 (2026-09-28): two agreeing peers were a CLUSTER. Every claim
 * above 973,900 on a 968,5xx chain came from /Satoshi:29.4.x/Knots/ peers
 * following a fork bmc's own reorg probe rejects (6,922 deep at 961,631);
 * two of them passed the gate, so a synced node ran the full parallel
 * downloader -- seeds, pool sample, liveness probe, a 2,000-header ranking,
 * 60-130 s with the worker's loop stopped, 0 blocks -- after every start and
 * again on a later tip once the re-arm passed. The (claim, tip) memo below
 * did not survive a new tip, and the cluster's claim grows anyway.
 * Two rules, both about WHO is believed rather than how large the number is:
 *   - a leg whose sync pass is failing (g_sync_fail_streak) does not vote:
 *     those peers' passes end in sync-budget closes, since their headers do
 *     not connect to our chain;
 *   - a peer whose claim ran the downloader for nothing is remembered BY
 *     HOST for DL_CLAIM_MEMO_S, across tips, and does not vote meanwhile --
 *     whatever it claims next (the false chain keeps growing).
 * The memo is in-memory (a restart runs once at most, and then remembers). */
/* A host memo: "do not do X with this peer again until T". Two users: the
 * claim memo below and the reorg probe's rejection memo (2026-09-28, the
 * same evening: the same Knots cluster fed the probe its 7,400-deep fork
 * every 30 s -- the probe interval rotates over legs whose last pass was
 * empty, and that leg was the only such leg). */
#define HOST_MEMO_N 32
typedef struct { char host[128]; long long until; } host_memo_t;
static int host_memo_active(const host_memo_t* m, const char* host, long long now_s){
    for(int i=0;i<HOST_MEMO_N;i++)
        if(m[i].until > now_s && !strcmp(m[i].host, host)) return 1;
    return 0;
}
static void host_memo_note(host_memo_t* m, const char* host, long long until){
    int slot = 0;                                   /* the host's own entry, else the one expiring soonest */
    for(int i=0;i<HOST_MEMO_N;i++){
        if(!strcmp(m[i].host, host)){ slot = i; break; }
        if(m[i].until < m[slot].until) slot = i;
    }
    snprintf(m[slot].host, sizeof m[slot].host, "%s", host);
    m[slot].until = until;
}
#define DL_CLAIM_MEMO    HOST_MEMO_N
#define DL_CLAIM_MEMO_S  (6L*3600L)
static host_memo_t g_dl_claims[HOST_MEMO_N];
static int dl_claim_memo_active(const char* host, long long now_s){ return host_memo_active(g_dl_claims, host, now_s); }
static void dl_claim_memo_note(const char* host, long claim, long long now_s){ (void)claim; host_memo_note(g_dl_claims, host, now_s + DL_CLAIM_MEMO_S); }
/* The reorg probe's rejection memo: a leg whose probe just rejected a
 * candidate chain (too deep, no more work, does not connect) is not probed
 * again for PROBE_REJECT_MEMO_S. Its branch is still there next hour; a
 * probe every rotation re-fetched 7,409 headers of it each time on
 * 2026-09-28 (108.233.254.177, fork at 961,631) and said so twice a minute. */
#define PROBE_REJECT_MEMO_S (3600L)
static host_memo_t g_probe_rejects[HOST_MEMO_N];
static int probe_memo_active(const char* host, long long now_s){ return host_memo_active(g_probe_rejects, host, now_s); }
static void probe_memo_note(const char* host, long long now_s){ host_memo_note(g_probe_rejects, host, now_s + PROBE_REJECT_MEMO_S); }
/* does this leg's announce count toward the trigger? */
static int dl_claim_believed(int i, long long now_s){
    return g_sync_fail_streak[i] == 0 && !dl_claim_memo_active(mux_out_host[i], now_s);
}
/* 2026-09-24: the apply is stopped AT a hole below the archive tip -- the
 * next height it needs is missing while blocks above it are stored. Peers
 * announce nothing past the tip, so the far-behind rule above never fires,
 * and the legs only fetch past the tip: nothing re-fetched it. Holes like
 * this come from a boot repair (STO-11 bad bodies, duplicate hashes) whose
 * re-fetch was the boot catch-up that bmc.bootcatchup=0 skips, or from a
 * repair on an earlier boot. testnet4 node B (Mac Studio) sat at 153,876 for an
 * hour below two blanked heights with 11 peers connected. */
static int dl_hole_blocks_apply(long archive_tip, long first_hole, long applied){
    return applied >= 0 && first_hole >= 0 && first_hole <= archive_tip && applied == first_hole - 1;
}
static int dl_should_parallel_fetch(long archive_tip, long best_peer_height,
                                    long apply_backlog, long long now_s, long long last_run_s){
    if(best_peer_height <= 0 || archive_tip < 0) return 0;
    if(best_peer_height - archive_tip < DL_PARALLEL_GAP) return 0;
    if(apply_backlog > DL_APPLY_FIRST_BACKLOG) return 0;
    if(last_run_s && now_s - last_run_s < DL_PARALLEL_REARM_S) return 0;
    return 1;
}

/* ---- the new-block choke point (3.1), as ONE function ---------------------
 * Fires from two places now: the worker's rotation, once per pass, and the
 * parallel downloader's monitor loop after every bounded connect (step 1 of
 * UTXO_INLINE_BUILD_PERF_SCOPE, 2026-09-06) -- so a block connected while the
 * helpers are still downloading is announced, published to ZMQ, folded into
 * the index tails and reconciled against the mempool the moment it connects,
 * not hours later when dl_catchup returns. The baseline (g_dl_last_seen_tip)
 * is the worker's: set to the connected tip at the rotation top, rewound to
 * the fork height by a reorg (STO-7), -1 in the boot-time parent, where the
 * downloader runs before any UTXO engine exists and this is never called. */
static int g_dl_last_seen_tip = -1;
static void dl_after_gate_rewind(long back){
    g_dl_parallel_now = 1;
    inflight_forget_stored(&g_inflight);   /* the store may no longer hold a block marked stored */
    if(back < (long)g_dl_last_seen_tip) g_dl_last_seen_tip = (int)back;
}
/* new-block choke point (3.1: watching the CONNECTED tip, not the
 * store's). Everything the node says or does about a "new block"
 * -- the log line, the outbound-leg announce, ZMQ hashblock/rawblock,
 * the index tails, -blocknotify, the mempool's removeForBlock and
 * its tip anchor -- fires here, once per block that utxo_live has
 * connected. Before 3.1 this watched *(int*)(store+24) and every one
 * of those consumers saw blocks this node had stored but never
 * validated. Hash printed big-endian like Core logs it, so a line
 * here greps against a Core debug.log. The tip can also go DOWN here
 * (a reorg, a rejected block truncating the archive): nothing is
 * announced for that, the baseline just follows. */
/* Core relays no blocks while it is in initial block download
 * (PeerManagerImpl gates block announcement on !IsInitialBlockDownload(),
 * whose main clause is "the tip is older than -maxtipage"). This node
 * announced every connected tip to its outbound legs regardless, and on
 * the 2026-09-07 benchmark those legs were dead twenty minutes in -- the
 * peers' inactivity timeout, because the serve worker is inside the
 * parallel catch-up and never services them -- so the log carried one
 * "announced tip ... to 0/4 legs" per block for the rest of the run.
 * Same rule as Core now, and the same rule the RPC's
 * "initialblockdownload" field already uses. */
static int dl_announce_allowed(unsigned long tip_time, long long now, long maxtipage){
    return now - (long long)tip_time <= maxtipage;      /* a tip in the future is fine: not IBD */
}
/* 2026-09-29: the IBD flag as a cached value for the tx relay (tx_relay.c's
 * txrelay_in_ibd_hook): 1 at boot until the store has a tip, then whatever
 * dl_new_block_choke last computed from the connected tip's time. Reading the
 * tip block per inv would be an 8 MB read per message; this is a load. */
static int g_dl_in_ibd = 1;
static int dl_in_ibd_cached(void){ return g_dl_in_ibd; }
/* Core's IBD latch (2026-10-01): UpdateIBDStatus sets m_cached_is_ibd false
 * the first time the tip is recent and never back. Every writer of
 * g_dl_in_ibd passes its tip-age answer through here; the latch is published
 * for getblockchaininfo (node_status ibd_left). */
static int g_dl_ibd_left = 0;
static int dl_ibd_latch(int tip_is_old){
    if(!tip_is_old && !g_dl_ibd_left){
        g_dl_ibd_left = 1;
        if(g_node_status) g_node_status->ibd_left = 1;
        fprintf(stderr,"[dl] leaving initial block download (latching to false, as Core does)\n");
        /* M1 (2026-10-06): this process's memory by mapping at the MEM mark
         * the sampler beside a benchmark run also takes (bmc.benchlog) */
        if(g_cfg.benchlog){ static char m[2048]; benchlog_mem_line(m, sizeof m, "at IBD end"); fprintf(stderr, "%s\n", m); }
    }
    if(g_dl_ibd_left && g_node_status) g_node_status->ibd_left = 1;   /* republished: no boot-order dependence on the zeroed block */
    return g_dl_ibd_left ? 0 : tip_is_old;
}
/* the Core rule again, for the history repair: the tip is older than maxtipage */
static int dl_tip_is_ibd(void){
    static unsigned char hb[8u<<20]; long tip = *(int*)(store_buf+24); if (tip < 0) return 1;
    if (store_read_at(store_buf, (unsigned long)tip, hb, (long)sizeof hb) < 80) return 1;
    unsigned long tip_time = (unsigned long)hb[68] | ((unsigned long)hb[69]<<8) | ((unsigned long)hb[70]<<16) | ((unsigned long)hb[71]<<24);
    return !dl_announce_allowed(tip_time, (long long)time(NULL), g_cfg.maxtipage > 0 ? g_cfg.maxtipage : 86400);
}
/* bmc.benchlog's clock (2026-10-04): CLOCK_MONOTONIC in ns with the key on,
 * 0 with it off -- so the index timing in the choke point below reads no
 * clock on a node that does not print it. */
static unsigned long long bl_ns(void){
    if (!g_cfg.benchlog) return 0;
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    return (unsigned long long)t.tv_sec * 1000000000ULL + (unsigned long long)t.tv_nsec;
}
/* ---- the finish line (2026-10-04, worklog/2026-10-04-logged-ibd-runs-plan.md
 * part 3) ------------------------------------------------------------------
 * ONE line, once per process, the first time the node is ready to serve RPC
 * with every enabled index at the tip: IBD over (the latch), the UTXO set at
 * the archive tip, the txid index covering it (runs + tail), the filter index
 * holding its filter, and the coinstats history complete -- which on a fresh
 * sync means the post-IBD history-base rebuild (38 m 47 s in run 31) has
 * finished and verified, so the line marks the END of that, not the end of
 * the download. Disabled indexes are named as skipped. Not gated by
 * bmc.benchlog: a benchmark's finish must not depend on a debug switch, and
 * it is one line per run. Evaluated every rotation of the worker loop (a few
 * loads and compares) until it prints; the coinstats repair is only
 * re-examined once a heartbeat (csi_hist_repair_tick), so that one condition
 * is seen up to DL_HEARTBEAT_MS late -- the same latency its own
 * "[coinstats] repair: history base rebuilt" line has. */
static long long g_proc_start_ms = 0;   /* main()'s first statement; forks inherit it */
static void dl_ready_check(int utxo_ok){
    static int said = 0;
    if (said) return;
    extern int csi_hist_repair_state(void); extern long csi_height(void); extern int csi_worker_pid(void);
    extern long bfi_count(void);
    benchlog_ready_t r; memset(&r, 0, sizeof r);
    r.ibd_over = g_dl_ibd_left;
    r.tip = (long)*(int*)(store_buf+24);
    r.utxo_on = utxo_ok;              r.utxo_applied = utxo_ok ? utxo_live_applied_height() : -1;
    /* 2026-10-06: while the index worker runs, its published watermarks (this
     * process's writer state is stale since the fork) */
    r.txindex_on = g_cfg.txindex;     r.txindex_covered = g_cfg.txindex ? (ixw_on() ? (long)g_node_status->ixw_covered : txit_covered()) : -1;
    r.bfilter_on = g_cfg.blockfilterindex; r.bfilter_count = g_cfg.blockfilterindex ? (ixw_on() ? (long)g_node_status->ixw_bfi_count : bfi_count()) : -1;
    r.coinstats_on = g_cfg.coinstatsindex;
    if (g_cfg.coinstatsindex){
        r.coinstats_hist_ok = csi_hist_repair_state() == 1;   /* CSI_REPAIR_OK (coinstats_index.c) */
        /* the fold's watermark: the worker's published height when it folds
         * (this process's own copy is stale after the fork), else in-process */
        r.coinstats_height = (csi_worker_pid() > 0 && g_node_status) ? (long)g_node_status->csi_folded_height : csi_height();
    }
    { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
      r.secs = (double)(t.tv_sec * 1000LL + t.tv_nsec / 1000000 - g_proc_start_ms) / 1000.0; }
    char line[320];
    if (!benchlog_ready_eval(&r, line, sizeof line)) return;
    said = 1;
    fprintf(stderr, "%s\n", line);
    if(g_cfg.benchlog){ static char m[2048]; benchlog_mem_line(m, sizeof m, "at ready"); fprintf(stderr, "%s\n", m); }   /* M1: the second MEM mark */
}
/* ---- the index worker's hooks and lifetime (2026-10-06, plan B4) ---------
 * The four index writers ran here, in the applying process, serial with
 * the apply: 693 thread-seconds over the chain in run 37. For the catch-up
 * they run in a forked worker (daemon/index_worker.c) fed from the choke
 * point below; at the tip (one block at a time) they run inline as before.
 * The worker reads the block from the archive itself; this process keeps
 * reading it too, for ZMQ, the mempool and the notify hooks. */
_Static_assert(IXW_NS_N >= BL_IX_N, "the worker's timing slots hold every index column");
extern long bfi_count(void);
static long ixw_h_read(long h, unsigned char* buf, long cap){ return store_read_at(store_buf, (unsigned long)h, buf, cap); }
static void ixw_h_reload(void){ store_reload(store_buf); }
static void ixw_h_on_block(long h, const unsigned char* blk, long blen, unsigned long long ns[IXW_NS_N]){
    unsigned long long t0 = bl_ns(), t1;
    txit_on_block(store_buf, h, blk, blen);
    t1 = bl_ns(); ns[BL_IX_TXINDEX] = t1 - t0; t0 = t1;
    tsp_on_block(store_buf, h, blk, blen);
    t1 = bl_ns(); ns[BL_IX_TXOSPENDER] = t1 - t0; t0 = t1;
    if (g_cfg.blockfilterindex) bfi_on_block(store_buf, h, blk, (unsigned long)blen);
    t1 = bl_ns(); ns[BL_IX_BFILTER] = t1 - t0; t0 = t1;
    axt_on_block(store_buf, h, blk, blen);
    t1 = bl_ns(); ns[BL_IX_ADDR] = t1 - t0;
}
static void ixw_h_adv(int kind, long to){
    if (kind == IXW_K_ADV_TXI) txit_runs_advanced(to);
    else if (kind == IXW_K_ADV_TSP) tsp_runs_advanced(to);
    else if (kind == IXW_K_ADV_AH) axt_runs_advanced(to);
}
static long ixw_h_covered(void){ return txit_covered(); }
static long ixw_h_bfi(void){ return bfi_count(); }
static void ixw_h_log(long h, const unsigned long long ns[IXW_NS_N]){
    if (!g_cfg.benchlog) return;
    char bline[256]; benchlog_fmt_index(bline, sizeof bline, h, ns);
    fprintf(stderr, "%s\n", bline);
}
static long ixw_applied_for_axt(void){ return ixw_current_height(); }   /* the address tail's applied-height seam: the height being indexed IS applied */
static void ixw_h_in_child(void){ axt_set_applied_height(ixw_applied_for_axt); }
static void ixw_catchup_start(void){
    if (!g_node_status) return;                      /* the boot catch-up has no status block: inline, as before */
    if (!(g_cfg.txindex || g_cfg.blockfilterindex || g_cfg.txospenderindex || g_cfg.addrindex)) return;
    ixw_hooks_t hk; memset(&hk, 0, sizeof hk);
    hk.read_block = ixw_h_read; hk.reload = ixw_h_reload; hk.on_block = ixw_h_on_block; hk.runs_advanced = ixw_h_adv;
    hk.covered = ixw_h_covered; hk.bfi_count = ixw_h_bfi; hk.log_index = ixw_h_log; hk.in_child = ixw_h_in_child;
    hk.block_cap = RPC_BLKSUBMIT_MAX;
    ixw_start(g_node_status, &hk);
}
/* the worker is gone (stopped or dead): this process's writer state has
 * been stale since the fork (watermarks, and the tail fds the worker may
 * have rotated) -- re-read it from the files */
static void ixw_reboot_writers(void){
    extern void txit_close(void); extern void tsp_close(void); extern void axt_close(void); extern void bfi_close(void);
    if (g_cfg.txindex){ txit_close(); txit_boot(store_buf); }
    if (g_cfg.txospenderindex){ tsp_close(); tsp_boot(store_buf); }
    if (g_cfg.addrindex){ axt_close(); axt_boot(store_buf); }
    if (g_cfg.blockfilterindex) bfi_close();     /* its next on_block reopens from the files */
}
static void ixw_catchup_stop(const char* why){
    if (ixw_pid() <= 0) return;
    fprintf(stderr, "[ixw] stopping the index worker: %s\n", why);
    ixw_stop();
    ixw_reboot_writers();
}
static void dl_new_block_choke(void){
    int now_tip = (int)node_public_tip(store_buf);
    if(g_dl_last_seen_tip >= 0 && now_tip < g_dl_last_seen_tip) inflight_forget_stored(&g_inflight);   /* the tip went down: a stored mark may name a block the store dropped */
    if(g_dl_last_seen_tip >= 0 && now_tip > g_dl_last_seen_tip){
        static unsigned char thb[8u<<20]; unsigned char th[32]; char hex[65];
        /* 2026-09-08: during initial block download (Core's rule: the tip is
         * older than maxtipage) neither this line nor the announcement below
         * is printed -- the catch-up's status line already carries the
         * applied height every ten seconds, and run 16 wrote 5,161 of these.
         * At the tip, one line per block, as before. */
        int in_ibd = 0; static int ibd_said = 0;
        if(store_read_at(store_buf, (unsigned long)now_tip, thb, (long)sizeof thb) >= 80){
            unsigned long tip_time = (unsigned long)thb[68] | ((unsigned long)thb[69]<<8) | ((unsigned long)thb[70]<<16) | ((unsigned long)thb[71]<<24);
            in_ibd = !dl_announce_allowed(tip_time, (long long)time(NULL), g_cfg.maxtipage > 0 ? g_cfg.maxtipage : 86400);
            in_ibd = dl_ibd_latch(in_ibd);                          /* latched, as Core's m_cached_is_ibd */
            g_dl_in_ibd = in_ibd;                                   /* 2026-09-29: the tx relay reads this */
            if(in_ibd){ if(!ibd_said){ ibd_said = 1; fprintf(stderr,"[dl] per-block lines and tip announcements are off while the tip is older than maxtipage (initial block download; Core relays no blocks in IBD) -- they resume at the tip\n"); } }
            else {
                ibd_said = 0;
                block_hash(th, thb);
                for(int b=0;b<32;b++) sprintf(hex+b*2, "%02x", th[31-b]);
                fprintf(stderr,"[dl] new block: height=%d hash=%s (+%d)%s\n",
                        now_tip, hex, now_tip-g_dl_last_seen_tip,
                        now_tip < *(int*)(store_buf+24) ? " [connected; archive is ahead]" : "");
            }
        } else {
            fprintf(stderr,"[dl] new block: height=%d (+%d)\n",
                    now_tip, now_tip-g_dl_last_seen_tip);
        }
        /* announce the CONNECTED tip to every outbound leg (inv
         * MSG_BLOCK; node_announce_tip reads the public tip itself).
         * This replaces the per-leg announce that used to fire at
         * store time in the leg sync. */
        if(!in_ibd){
            int announced = 0, legs = 0;
            for(int i2=0; i2<mux_n_out; i2++){
                if(mux_out_fd[i2] < 0 || leg_pass_busy(i2)) continue;   /* 2026-09-10: a pass helper owns that socket (its cipher, on v2) */
                legs++;
                if(node_announce_tip(mux_out_fd[i2], store_buf, ht_idx, 0) == 1) announced++;
            }
            if(legs) fprintf(stderr,"[dl] announced tip height=%d to %d/%d legs\n", now_tip, announced, legs);
        }
        /* ZMQ hashblock/rawblock + the txid-index tail, from this
         * same choke point for the same reason the log line is: it
         * fires no matter which path appended the block.
         *
         * EVERY new block is handled, not just the tip. A catch-up
         * burst advances the tip by many blocks at once, and a
         * subscriber that received only the last one would silently
         * miss the rest -- Core notifies per connected block, so this
         * must too. The loop is bounded by the burst size and reads
         * each block ONCE from the archive it was just written to,
         * feeding both consumers. */
        if (zmqpub_active() || txit_active() || 1 /* bfi probes cheaply */){
            static unsigned char zb[RPC_BLKSUBMIT_MAX];
            for (int zh = g_dl_last_seen_tip + 1; zh <= now_tip; zh++){
                long bl = store_read_at(store_buf, (unsigned long)zh, zb, (long)sizeof zb);
                if (bl <= 0){
                    fprintf(stderr,"[zmq] block %d unreadable; not published\n", zh);
                    continue;
                }
                /* txindex tail: append this block's txid records so
                 * getrawtransaction-by-txid keeps up with the tip
                 * (idempotent by height -- a replayed height is a
                 * no-op) */
                /* bmc.benchlog (2026-10-04, plan part 2): each index's share
                 * of this block, outside the UTXO apply timer. bl_ns() reads
                 * no clock with the key off, so the default costs a branch. */
                unsigned long long bix[BL_IX_N] = {0}, bt0, bt1;
                /* 2026-10-06 (plan B4): the four writers run in the index
                 * worker during the catch-up -- this pushes the height and
                 * moves on; the worker prints the [bench] index line. A
                 * worker found dead here is stopped (the writers re-read
                 * their state from the files) and the block is indexed
                 * inline, as every block is at the tip. */
                int via_worker = 0;
                if (ixw_on()){
                    if (ixw_push(IXW_K_BLOCK, zh)) via_worker = 1;
                    else ixw_catchup_stop("the index worker died -- indexing inline from here");
                }
                dl_index_trail_tick(g_utxo_live_on ? utxo_live_applied_height() : -1);   /* the trailing builders' tick is in no column */
                if (!via_worker){
                bt0 = bl_ns();
                txit_on_block(store_buf, zh, zb, bl);
                bt1 = bl_ns(); bix[BL_IX_TXINDEX] = bt1 - bt0; bt0 = bt1;
                tsp_on_block(store_buf, zh, zb, bl);
                bt1 = bl_ns(); bix[BL_IX_TXOSPENDER] = bt1 - bt0; bt0 = bt1;
                /* filter index tail: adopt/append (cheap probe when
                 * the backfill has not closed in yet) */
                if (g_cfg.blockfilterindex)
                    bfi_on_block(store_buf, zh, zb, (unsigned long)bl);
                bt1 = bl_ns(); bix[BL_IX_BFILTER] = bt1 - bt0; bt0 = bt1;
                /* address index (extension): ADDs from the block,
                 * DELs/TOUCHes from its undo records */
                axt_on_block(store_buf, zh, zb, bl);
                bt1 = bl_ns(); bix[BL_IX_ADDR] = bt1 - bt0;
                }
                /* -blocknotify: after the indexes have taken the
                 * block, so a hook that queries us sees it. */
                if (g_cfg.blocknotify[0]){
                    unsigned char bh[32]; char hx[65];
                    block_hash(bh, zb);
                    for (int _i = 0; _i < 32; _i++)
                        snprintf(hx + _i*2, 3, "%02x", bh[31-_i]);  /* display order */
                    notify_run(g_cfg.blocknotify, hx, "blocknotify");
                }
                /* -walletnotify: one run per transaction in this block
                 * that spends or pays this wallet (Core fires it on
                 * confirmation as well as on mempool arrival) */
                if (g_cfg.walletnotify[0] && g_rpc_wallet.seed) walletnotify_block(zb, (long)bl);
                /* mempool reconciliation (Core removeForBlock):
                 * confirmed txs leave pool+policy graph, txs
                 * CONFLICTING with this block's spends leave with
                 * their descendants, and the rolling minfee floor
                 * may decay again. Before this call nothing removed
                 * mined txs at all -- they lingered until
                 * -mempoolexpiry (LOG.md 2026-08-27 survey #1).
                 * This SUBSUMES mining-polish's plain mined-tx
                 * mpool_del callback (it also cleans the policy
                 * graph and counts conflicts) -- that callback path
                 * was removed at the 2026-08-27 policy-parity merge. */
                { extern long tx_accept_block_connect_h(void*, const unsigned char*, unsigned long, long);
                  extern void tx_accept_set_tip_time(long, long);
                  extern void* mp_ext_area;
                  /* fee estimation's "chainstate is current": this block's time */
                  { unsigned int bt; memcpy(&bt, zb + 68, 4); tx_accept_set_tip_time((long)bt, -1); }
                  if (txsub_worker_ready() && mp_ext_area){
                      /* stages the ZMQ sequence topic's 'C' under the pool
                       * lock, after the block's own removals */
                      long mr = tx_accept_block_connect_h(mp_ext_area, zb, (unsigned long)bl, (long)zh);
                      if (mr > 0)
                          fprintf(stderr,"[mempool] block %d: removed %ld pool tx (confirmed/conflicted)\n", zh, mr);
                  } else {
                      /* no pool to reconcile, but the block WAS connected:
                       * Core's BlockConnected fires regardless */
                      unsigned char cbh[32]; sha256d(cbh, zb, 80);
                      mempool_seq_block(cbh, 'C');
                  } }
                if (zmqpub_active()){   /* was `continue` when inactive; a block so the [bench] line below still prints (2026-10-04) */
                    bt0 = bl_ns();
                    /* Publish what this block staged (the sequence topic's 'R's
                     * and 'C') now, not at the end of a catch-up burst: a burst
                     * of thousands of blocks would otherwise lap the ring. */
                    zmqn_drain();
                    /* The block HASH is sha256d over the 80-byte
                     * header, REVERSED: Core's notifier flips the bytes
                     * (data[31-i] = hash.begin()[i]) so the hashblock
                     * topic carries the DISPLAY-order hash getblockhash
                     * prints. Verified against real archived blocks by
                     * tests/zmq_realblock_check. */
                    unsigned char bh[32], bhr[32];
                    sha256d(bh, zb, 80);
                    for (int zi = 0; zi < 32; zi++) bhr[zi] = bh[31 - zi];
                    zmqpub_notify("hashblock", bhr, 32);
                    zmqpub_notify("rawblock", zb, (unsigned long)bl);
                    zmqn_publish_block_txs(zb, (unsigned long)bl);
                    bix[BL_IX_ZMQ] = bl_ns() - bt0;
                }
                if (g_cfg.benchlog && !via_worker){
                    char bline[256]; benchlog_fmt_index(bline, sizeof bline, zh, bix);
                    fprintf(stderr, "%s\n", bline);
                }
            }
        }
    }
    /* keep mempool admission's maturity/flag anchor on the tip --
     * unconditionally, not only when a publisher is active */
    { extern void tx_accept_set_tip(long); tx_accept_set_tip(now_tip); }
    mempool_refresh_seqlocks(store_buf, now_tip);   /* MEM-1 */
    g_dl_last_seen_tip = now_tip;
}

#ifdef __APPLE__
/* bmc_osx: the download worker was dying on SIGSYS/SIGSEGV during regtest
 * submitblock with no way to see where -- lldb attach AND batch launch are
 * permission-gated on this macOS (26.6).  Dump a native backtrace + siginfo
 * to stderr from the handler; the parent's "died on signal" line then has a
 * stack behind it.  Not async-signal-safe by the book (snprintf/backtrace),
 * but on a fatal path beyond saving that is the right trade. */
#include <execinfo.h>
static void dlc_crash_handler(int sig, siginfo_t* si, void* uctx){
    (void)uctx;
    char msg[160];
    int n = snprintf(msg, sizeof msg,
        "\n[dlc] FATAL-CRASH: signal %d si_code=%d si_addr=%p errno=%d\n",
        sig, si ? si->si_code : 0, si ? si->si_addr : NULL,
        si ? si->si_errno : 0);
    write(2, msg, (size_t)n);
    void* bt[64];
    int nbt = backtrace(bt, 64);
    backtrace_symbols_fd(bt, nbt, 2);
    _exit(128 + sig);
}
#endif
