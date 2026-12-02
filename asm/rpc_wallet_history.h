/* asm/rpc_wallet_history.h -- rescanblockchain, received-by, groupings, listsinceblock, and abandon RPCs (modularized in v0.5.0 from asm/rpc_wallet_ops.c). */
/* Live rescan progress & cooperative abort state. */
static volatile int       g_rescan_active   = 0;
static volatile int       g_rescan_abort    = 0;
static volatile long long g_rescan_start_ts = 0;
static volatile double    g_rescan_progress = 0.0;

typedef struct { long from; long to; } wop_rescan_ctx;
static void wop_rescan_progress_cb(long h, long to, void* ctx){
    const wop_rescan_ctx* c = (const wop_rescan_ctx*)ctx;
    long span = c ? (to - c->from) : to;
    long done = c ? (h - c->from) : h;
    double p = span > 0 ? (double)done / (double)span : 1.0;
    if (p < 0.0) p = 0.0;
    if (p > 1.0) p = 1.0;
    g_rescan_progress = p;
}

int rpc_wops_rescan_status(long long* duration_out, double* progress_out){
    if (!g_rescan_active) return 0;
    long long now = (long long)time(NULL);
    long long dur = now >= g_rescan_start_ts ? (now - g_rescan_start_ts) : 0;
    if (duration_out) *duration_out = dur;
    if (progress_out) *progress_out = g_rescan_progress;
    return 1;
}

int rpc_wops_abort_rescan(void){
    if (!g_rescan_active) return 0;
    g_rescan_abort = 1;
    return 1;
}

/* rescanblockchain ( start_height stop_height ) */
static int cmd_rescanblockchain(const rj_val* params, const rpc_wallet* w,
                                long* ec, const char** em, rj_val** res){
    if ((!w || !w->seed) && !g_aw_watchonly)   /* watch-only rescans by descriptor keyset */
        return wop_err(ec, em, RPC_NO_WALLET_CODE, RPC_NO_WALLET_MSG);
    if (!g_wops_read_block || !g_wops_tip)
        return wop_err(ec, em, -4,
            "no block archive is attached to the RPC layer, so there is "
            "nothing to rescan");
    long tip = g_wops_tip();
    if (tip < 0) return wop_err(ec, em, -28, "Loading block index...");
    long from = 0, to = tip;
    if (params && params->typ == RJ_ARR){
        if (params->nitems >= 1 && params->items[0]->typ == RJ_NUM) from = atol(params->items[0]->str);
        if (params->nitems >= 2 && params->items[1]->typ == RJ_NUM) to   = atol(params->items[1]->str);
    }
    if (from < 0) return wop_err(ec, em, -8, "Invalid start_height");
    if (to > tip) to = tip;
    if (to < from) return wop_err(ec, em, -8, "Invalid stop_height: must be >= start_height");

    const wscan_key* keys; int nk = wop_keyset_cached(w, &keys);
    if (!keys) return !wop_wallet_loaded(w) ? wop_err(ec, em, RPC_NO_WALLET_CODE, RPC_NO_WALLET_MSG)
                                       : wop_err(ec, em, -7, "out of memory");
    char pb[512]; const char* path = wop_path(WOP_SCAN_REL, pb, sizeof pb);
    static char err[256];
    wop_rescan_ctx pctx; pctx.from = from; pctx.to = to;
    g_rescan_abort = 0;
    g_rescan_start_ts = (long long)time(NULL);
    g_rescan_progress = 0.0;
    g_rescan_active = 1;
    long n = wscan_run_ex(from, to, keys, nk, g_wops_read_block,
                          g_wops_blockbuf, g_wops_bufcap, path,
                          0, wop_rescan_progress_cb, &pctx,
                          &g_rescan_abort, from > 0 ? 1 : 0, err, sizeof err);
    g_rescan_active = 0;
    g_rescan_abort = 0;
    if (n == -2) return wop_err(ec, em, -4, "Rescan aborted");
    if (n < 0){ *ec = -1; *em = err[0] ? err : "rescan failed"; return 0; }
    wop_records_invalidate();
    rj_val* o = rj_obj();
    rj_obj_set(o, "start_height", rj_numf("%ld", from));
    rj_obj_set(o, "stop_height",  rj_numf("%ld", to));
    *res = o;
    return 1;
}

/* Sum of receives to one hash160, at or above minconf. */
static unsigned long long wop_received_h160(const unsigned char h160[20], int minconf,
                                            const wscan_key* keys, int nk,
                                            rj_val* txids_out){
    wscan_rec* recs; long n = wop_records(&recs);
    unsigned long long total = 0;
    for (long i = 0; i < n; i++){
        if (recs[i].kind != 0) continue;
        unsigned char h[20];
        if (!wop_rec_h160(keys, nk, &recs[i], h)) continue;
        if (memcmp(h, h160, 20)) continue;
        if (wop_confs(recs[i].height) < minconf) continue;
        total += recs[i].value;
        if (txids_out){
            char hx[65];
            static const char* H = "0123456789abcdef";
            for (int k = 0; k < 32; k++){
                unsigned char b = recs[i].txid[31-k];
                hx[k*2] = H[b>>4]; hx[k*2+1] = H[b&15];
            }
            hx[64] = 0;
            int dup = 0;
            for (size_t j = 0; j < txids_out->nitems; j++)
                if (!strcmp(txids_out->items[j]->str, hx)){ dup = 1; break; }
            if (!dup) rj_arr_push(txids_out, rj_str(hx));
        }
    }
    return total;
}

static int wop_minconf_arg(const rj_val* params, size_t i, int dflt){
    if (params && params->typ == RJ_ARR && params->nitems > i &&
        params->items[i]->typ == RJ_NUM) return (int)atol(params->items[i]->str);
    return dflt;
}

/* Decode an address argument into the 20-byte key/script/program prefix this
 * wallet's scan table indexes (P2PKH, P2WPKH, P2SH-SegWit, P2WSH, P2TR). */
static int wop_addr_h160(const char* addr, unsigned char h160[20], long* ec, const char** em){
    int t; unsigned char v, h[20], p32[32];
    if (!wallet_validate_address(addr, &t, &v, h, p32))
        return wop_err(ec, em, -5, "Invalid Bitcoin address");
    if (t == WOP_ADDR_P2PKH || t == WOP_ADDR_P2WPKH || t == WOP_ADDR_P2SH){
        memcpy(h160, h, 20);
        return 1;
    }
    if (t == WOP_ADDR_P2TR || t == WOP_ADDR_P2WSH){
        memcpy(h160, p32, 20);
        return 1;
    }
    return wop_err(ec, em, -5, "Invalid Bitcoin address");
}

static int cmd_getreceivedbyaddress(const rj_val* params, const rpc_wallet* w,
                                    long* ec, const char** em, rj_val** res){
    const char* addr = wop_str_arg(params, 0);
    if (!addr) return wop_err(ec, em, -8, "getreceivedbyaddress requires an address");
    if (wop_need_wallet(w, ec, em)) return 0;
    if (wop_need_scan(ec, em)) return 0;
    unsigned char want[20];
    if (!wop_addr_h160(addr, want, ec, em)) return 0;
    const wscan_key* keys; int nk = wop_keyset_cached(w, &keys);
    /* wop_keyset_cached returns NULL for TWO different reasons: no wallet is
     * loaded, and a genuine allocation failure. Reporting both as "out of
     * memory" told an operator with no wallet that the node was out of RAM.
     * Three other sites in this file already reported the wallet as absent;
     * these seven did not. Found 2026-09-15 by the RPC shape differential,
     * once a wallet was loaded on the oracle so these calls could be diffed
     * at all. The absent case is Core's RPC_NO_WALLET_CODE/_MSG (-18), which
     * every site in this file now returns. */
    if (!keys) return !wop_wallet_loaded(w) ? wop_err(ec, em, RPC_NO_WALLET_CODE, RPC_NO_WALLET_MSG)
                                       : wop_err(ec, em, -7, "out of memory");
    /* Core: an address the wallet does not own is an error, not a zero --
     * a zero would look like an owned address that received nothing. */
    int mine = 0;
    for (int i = 0; i < nk; i++) if (!memcmp(keys[i].h160, want, 20)){ mine = 1; break; }
    if (!mine) return wop_err(ec, em, -4, "Address not found in wallet");
    unsigned long long total = wop_received_h160(want, wop_minconf_arg(params, 1, 1), keys, nk, NULL);
    char am[32]; rpc_amounts((long long)total, am, sizeof am);
    *res = rj_numf("%s", am);
    return 1;
}

static int cmd_getreceivedbylabel(const rj_val* params, const rpc_wallet* w,
                                  long* ec, const char** em, rj_val** res){
    const char* label = wop_str_arg(params, 0);
    if (!label) return wop_err(ec, em, -8, "getreceivedbylabel requires a label");
    if (wop_need_wallet(w, ec, em)) return 0;
    if (wop_need_scan(ec, em)) return 0;
    const wscan_key* keys; int nk = wop_keyset_cached(w, &keys);
    /* wop_keyset_cached returns NULL for TWO different reasons: no wallet is
     * loaded, and a genuine allocation failure. Reporting both as "out of
     * memory" told an operator with no wallet that the node was out of RAM.
     * Three other sites in this file already reported the wallet as absent;
     * these seven did not. Found 2026-09-15 by the RPC shape differential,
     * once a wallet was loaded on the oracle so these calls could be diffed
     * at all. The absent case is Core's RPC_NO_WALLET_CODE/_MSG (-18), which
     * every site in this file now returns. */
    if (!keys) return !wop_wallet_loaded(w) ? wop_err(ec, em, RPC_NO_WALLET_CODE, RPC_NO_WALLET_MSG)
                                       : wop_err(ec, em, -7, "out of memory");
    int minconf = wop_minconf_arg(params, 1, 1);
    char pb[512]; const char* lp = wop_path(WOP_LABELS_REL, pb, sizeof pb);
    int ln = lbl_count(lp), hits = 0;
    unsigned long long total = 0;
    for (int i = 0; i < ln; i++){
        char a[128], l[256];
        if (!lbl_get_i(lp, i, a, sizeof a, l, sizeof l)) continue;
        if (strcmp(l, label)) continue;
        unsigned char h[20];
        long e2; const char* m2;
        if (!wop_addr_h160(a, h, &e2, &m2)) continue;
        hits++;
        total += wop_received_h160(h, minconf, keys, nk, NULL);
    }
    if (!hits){
        static char msg[320];
        snprintf(msg, sizeof msg, "No addresses with label %s", label);
        return wop_err(ec, em, -11, msg);
    }
    char am[32]; rpc_amounts((long long)total, am, sizeof am);
    *res = rj_numf("%s", am);
    return 1;
}

/* The label of an address, "" when unlabelled. */
static void wop_label_of(const char* addr, char* out, int cap){
    char pb[512];
    lbl_get(wop_path(WOP_LABELS_REL, pb, sizeof pb), addr, out, cap);
}

static int cmd_listreceivedbyaddress(const rj_val* params, const rpc_wallet* w,
                                     long* ec, const char** em, rj_val** res){
    if (wop_need_wallet(w, ec, em)) return 0;
    if (wop_need_scan(ec, em)) return 0;
    int minconf = wop_minconf_arg(params, 0, 1);
    int include_empty = 0;
    if (params && params->typ == RJ_ARR && params->nitems >= 2 &&
        params->items[1]->typ == RJ_BOOL) include_empty = params->items[1]->str[0] == '1';
    const wscan_key* keys; int nk = wop_keyset_cached(w, &keys);
    /* wop_keyset_cached returns NULL for TWO different reasons: no wallet is
     * loaded, and a genuine allocation failure. Reporting both as "out of
     * memory" told an operator with no wallet that the node was out of RAM.
     * Three other sites in this file already reported the wallet as absent;
     * these seven did not. Found 2026-09-15 by the RPC shape differential,
     * once a wallet was loaded on the oracle so these calls could be diffed
     * at all. The absent case is Core's RPC_NO_WALLET_CODE/_MSG (-18), which
     * every site in this file now returns. */
    if (!keys) return !wop_wallet_loaded(w) ? wop_err(ec, em, RPC_NO_WALLET_CODE, RPC_NO_WALLET_MSG)
                                       : wop_err(ec, em, -7, "out of memory");
    /* Only keys that actually appear in the scan are candidates, unless the
     * caller asked for empties -- otherwise this would list 2000 addresses. */
    wscan_rec* recs; long n = wop_records(&recs);
    rj_val* arr = rj_arr();
    for (int i = 0; i < nk; i++){
        int seen = 0;
        for (long r = 0; r < n && !seen; r++)
            if (recs[r].kind == 0 && recs[r].keyidx == keys[i].keyidx &&
                recs[r].branch == keys[i].branch) seen = 1;
        if (!seen && !include_empty) continue;
        char addr[96];
        if (wop_key_address(&keys[i], addr, sizeof addr) < 0) continue;
        rj_val* txids = rj_arr();
        unsigned long long total = wop_received_h160(keys[i].h160, minconf, keys, nk, txids);
        if (!total && !include_empty){ rj_free(txids); continue; }
        /* confirmations: Core reports the deepest (oldest) contributing tx */
        int confs = 0;
        for (long r = 0; r < n; r++)
            if (recs[r].kind == 0 && recs[r].keyidx == keys[i].keyidx &&
                recs[r].branch == keys[i].branch){
                int c = wop_confs(recs[r].height);
                if (c > confs) confs = c;
            }
        rj_val* e = rj_obj();
        rj_obj_set(e, "address", rj_str(addr));
        { char am[32]; rpc_amounts((long long)total, am, sizeof am);
          rj_obj_set(e, "amount", rj_numf("%s", am)); }
        rj_obj_set(e, "confirmations", rj_numf("%d", confs));
        { char lab[256]; wop_label_of(addr, lab, sizeof lab);
          rj_obj_set(e, "label", rj_str(lab)); }
        rj_obj_set(e, "txids", txids);
        rj_arr_push(arr, e);
    }
    *res = arr;
    return 1;
}

static int cmd_listreceivedbylabel(const rj_val* params, const rpc_wallet* w,
                                   long* ec, const char** em, rj_val** res){
    if (wop_need_wallet(w, ec, em)) return 0;
    if (wop_need_scan(ec, em)) return 0;
    int minconf = wop_minconf_arg(params, 0, 1);
    const wscan_key* keys; int nk = wop_keyset_cached(w, &keys);
    /* wop_keyset_cached returns NULL for TWO different reasons: no wallet is
     * loaded, and a genuine allocation failure. Reporting both as "out of
     * memory" told an operator with no wallet that the node was out of RAM.
     * Three other sites in this file already reported the wallet as absent;
     * these seven did not. Found 2026-09-15 by the RPC shape differential,
     * once a wallet was loaded on the oracle so these calls could be diffed
     * at all. The absent case is Core's RPC_NO_WALLET_CODE/_MSG (-18), which
     * every site in this file now returns. */
    if (!keys) return !wop_wallet_loaded(w) ? wop_err(ec, em, RPC_NO_WALLET_CODE, RPC_NO_WALLET_MSG)
                                       : wop_err(ec, em, -7, "out of memory");
    char pb[512]; const char* lp = wop_path(WOP_LABELS_REL, pb, sizeof pb);
    int ln = lbl_count(lp);
    rj_val* arr = rj_arr();
    /* one entry per DISTINCT label that received something */
    char seen[64][256]; int ns = 0;
    for (int i = 0; i < ln && ns < 64; i++){
        char a[128], l[256];
        if (!lbl_get_i(lp, i, a, sizeof a, l, sizeof l)) continue;
        int dup = 0;
        for (int j = 0; j < ns; j++) if (!strcmp(seen[j], l)){ dup = 1; break; }
        if (dup) continue;
        snprintf(seen[ns++], 256, "%s", l);
        unsigned long long total = 0; int confs = 0;
        for (int k = 0; k < ln; k++){
            char a2[128], l2[256];
            if (!lbl_get_i(lp, k, a2, sizeof a2, l2, sizeof l2)) continue;
            if (strcmp(l2, l)) continue;
            unsigned char h[20]; long e2; const char* m2;
            if (!wop_addr_h160(a2, h, &e2, &m2)) continue;
            total += wop_received_h160(h, minconf, keys, nk, NULL);
            wscan_rec* recs; long n = wop_records(&recs);
            for (long r = 0; r < n; r++){
                if (recs[r].kind != 0) continue;
                unsigned char rh[20];
                if (!wop_rec_h160(keys, nk, &recs[r], rh) || memcmp(rh, h, 20)) continue;
                int c = wop_confs(recs[r].height);
                if (c > confs) confs = c;
            }
        }
        if (!total) continue;
        rj_val* e = rj_obj();
        { char am[32]; rpc_amounts((long long)total, am, sizeof am);
          rj_obj_set(e, "amount", rj_numf("%s", am)); }
        rj_obj_set(e, "confirmations", rj_numf("%d", confs));
        rj_obj_set(e, "label", rj_str(l));
        rj_arr_push(arr, e);
    }
    *res = arr;
    return 1;
}

/* listaddressgroupings -- Core groups addresses proven to share ownership by
 * having been spent together. This wallet is a single seed, so every address
 * it owns is provably one owner: one group. That is the honest grouping, and
 * it is also the maximally-correct one -- there is no partition of a
 * single-seed wallet into distinct owners. */
static int cmd_listaddressgroupings(const rpc_wallet* w, long* ec, const char** em, rj_val** res){
    if (wop_need_wallet(w, ec, em)) return 0;
    if (wop_need_scan(ec, em)) return 0;
    const wscan_key* keys; int nk = wop_keyset_cached(w, &keys);
    /* wop_keyset_cached returns NULL for TWO different reasons: no wallet is
     * loaded, and a genuine allocation failure. Reporting both as "out of
     * memory" told an operator with no wallet that the node was out of RAM.
     * Three other sites in this file already reported the wallet as absent;
     * these seven did not. Found 2026-09-15 by the RPC shape differential,
     * once a wallet was loaded on the oracle so these calls could be diffed
     * at all. The absent case is Core's RPC_NO_WALLET_CODE/_MSG (-18), which
     * every site in this file now returns. */
    if (!keys) return !wop_wallet_loaded(w) ? wop_err(ec, em, RPC_NO_WALLET_CODE, RPC_NO_WALLET_MSG)
                                       : wop_err(ec, em, -7, "out of memory");
    wscan_rec* recs; long n = wop_records(&recs);
    rj_val* group = rj_arr();
    for (int i = 0; i < nk; i++){
        unsigned long long bal = 0; int seen = 0;
        for (long r = 0; r < n; r++){
            if (recs[r].keyidx != keys[i].keyidx || recs[r].branch != keys[i].branch) continue;
            seen = 1;
            if (recs[r].kind == 0) bal += recs[r].value; else bal -= recs[r].value;
        }
        if (!seen) continue;
        char addr[96];
        if (wop_key_address(&keys[i], addr, sizeof addr) < 0) continue;
        rj_val* e = rj_arr();
        rj_arr_push(e, rj_str(addr));
        { char am[32]; rpc_amounts((long long)bal, am, sizeof am);
          rj_arr_push(e, rj_numf("%s", am)); }
        { char lab[256]; wop_label_of(addr, lab, sizeof lab);
          if (lab[0]) rj_arr_push(e, rj_str(lab)); }
        rj_arr_push(group, e);
    }
    rj_val* arr = rj_arr();
    if (group->nitems) rj_arr_push(arr, group); else rj_free(group);
    *res = arr;
    return 1;
}

/* listsinceblock ( "blockhash" target_confirmations ... ) */
static int cmd_listsinceblock(const rj_val* params, const rpc_wallet* w,
                              long* ec, const char** em, rj_val** res){
    if (wop_need_wallet(w, ec, em)) return 0;
    if (wop_need_scan(ec, em)) return 0;
    long since = -1;
    if (params && params->typ == RJ_ARR && params->nitems >= 1 &&
        params->items[0]->typ == RJ_STR && params->items[0]->str[0]){
        /* resolve the block hash to a height through the chain module */
        rj_val* hv = NULL; long e2; const char* m2;
        rj_val* p1 = rj_arr(); rj_arr_push(p1, rj_str(params->items[0]->str));
        int rc = rpc_chain_dispatch("getblockheader", p1, &hv, &e2, &m2);
        rj_free(p1);
        if (rc != 1 || !hv){ if (hv) rj_free(hv);
            return wop_err(ec, em, -5, "Block not found"); }
        rj_val* hh = rj_obj_get(hv, "height");
        since = hh ? atol(hh->str) : -1;
        rj_free(hv);
        if (since < 0) return wop_err(ec, em, -5, "Block not found");
    }
    const wscan_key* keys; int nk = wop_keyset_cached(w, &keys);
    /* wop_keyset_cached returns NULL for TWO different reasons: no wallet is
     * loaded, and a genuine allocation failure. Reporting both as "out of
     * memory" told an operator with no wallet that the node was out of RAM.
     * Three other sites in this file already reported the wallet as absent;
     * these seven did not. Found 2026-09-15 by the RPC shape differential,
     * once a wallet was loaded on the oracle so these calls could be diffed
     * at all. The absent case is Core's RPC_NO_WALLET_CODE/_MSG (-18), which
     * every site in this file now returns. */
    if (!keys) return !wop_wallet_loaded(w) ? wop_err(ec, em, RPC_NO_WALLET_CODE, RPC_NO_WALLET_MSG)
                                       : wop_err(ec, em, -7, "out of memory");
    wscan_rec* recs; long n = wop_records(&recs);
    rj_val* txs = rj_arr();
    static const char* HEX = "0123456789abcdef";
    for (long r = 0; r < n; r++){
        if ((long)recs[r].height <= since) continue;
        const wscan_key* rk = wop_rec_key(keys, nk, &recs[r]);
        if (!rk) continue;
        char addr[96];
        if (wop_key_address(rk, addr, sizeof addr) < 0) continue;
        rj_val* e = rj_obj();
        rj_obj_set(e, "address", rj_str(addr));
        rj_obj_set(e, "category", rj_str(recs[r].kind == 0 ? "receive" : "send"));
        { char am[32];
          rpc_amounts(recs[r].kind == 0 ? (long long)recs[r].value
                                        : -(long long)recs[r].value, am, sizeof am);
          rj_obj_set(e, "amount", rj_numf("%s", am)); }
        rj_obj_set(e, "vout", rj_numf("%u", recs[r].vout));
        rj_obj_set(e, "confirmations", rj_numf("%d", wop_confs(recs[r].height)));
        rj_obj_set(e, "blockheight", rj_numf("%u", recs[r].height));
        { char hx[65];
          for (int k = 0; k < 32; k++){
              unsigned char b = recs[r].txid[31-k];
              hx[k*2] = HEX[b>>4]; hx[k*2+1] = HEX[b&15];
          }
          hx[64] = 0;
          rj_obj_set(e, "txid", rj_str(hx)); }
        { char lab[256]; wop_label_of(addr, lab, sizeof lab);
          if (lab[0]) rj_obj_set(e, "label", rj_str(lab)); }
        rj_obj_set(e, "abandoned", rj_bool(0));
        /* blockhash/blocktime/blockindex/time are NOT emitted: the scan
         * records the height, and the rest would have to be invented. */
        rj_arr_push(txs, e);
    }
    rj_val* o = rj_obj();
    rj_obj_set(o, "transactions", txs);
    rj_obj_set(o, "removed", rj_arr());
    { long tip = g_wops_tip ? g_wops_tip() : -1;
      if (tip >= 0){
          rj_val* hv = NULL; long e2; const char* m2;
          rj_val* p1 = rj_arr(); rj_arr_push(p1, rj_numf("%ld", tip));
          if (rpc_chain_dispatch("getblockhash", p1, &hv, &e2, &m2) == 1 && hv)
              rj_obj_set(o, "lastblock", rj_str(hv->str));
          if (hv) rj_free(hv);
          rj_free(p1);
      } }
    *res = o;
    return 1;
}

/* abandontransaction "txid"
 * Core abandons an UNCONFIRMED wallet transaction so its inputs can be
 * respent. A transaction the scan has seen is confirmed, and Core refuses
 * that with -5. A transaction this node journalled but never saw confirmed
 * is the abandonable case, and the marker is recorded in labels-style
 * sidecar so gettransaction can report abandoned:true. */
#define WOP_ABANDON_REL "abandoned.dat"

/* Core checks a txid argument in three stages and answers differently at each
 * (measured on the oracle against v31.1, 2026-09-15, for abandontransaction and
 * bumpfee): a MISSING argument is -1 with the method's help text, a WRONG TYPE
 * is -3, and only then -- after the wallet has been resolved, so an absent
 * wallet's -18 wins -- is the VALUE checked, at -8.
 *
 * This file collapsed all three into one -8 "Invalid or missing txid", so a
 * caller with no wallet loaded was told its txid was bad. Split so the wallet
 * check can sit between the type stage and the value stage where Core puts it. */
static int wop_txid_typecheck(const rj_val* params, const char* method,
                              long* ec, const char** em){
    static char tbuf[256];
    if (!params || params->typ != RJ_ARR || params->nitems < 1){
        static char ubuf[96];
        snprintf(ubuf, sizeof ubuf, "%s requires txid", method);
        *ec = -1; *em = ubuf; return 0; }
    if (params->items[0]->typ != RJ_STR){
        *ec = -3; *em = rj_wrong_type_msg(tbuf, sizeof tbuf, 1, "txid",
                                          params->items[0], "string"); return 0; }
    return 1;
}
static int wop_txid_from_arg(const rj_val* params, unsigned char out_wire[32],
                             char disp[65], long* ec, const char** em){
    const char* t = wop_str_arg(params, 0);
    if (!t || strlen(t) != 64) return wop_err(ec, em, -8, "Invalid or missing txid");
    for (int i = 0; i < 32; i++){
        int hi, lo; char a = t[i*2], b = t[i*2+1];
        if (a>='0'&&a<='9') hi=a-'0'; else if ((a|32)>='a'&&(a|32)<='f') hi=(a|32)-'a'+10;
        else return wop_err(ec, em, -8, "Invalid txid");
        if (b>='0'&&b<='9') lo=b-'0'; else if ((b|32)>='a'&&(b|32)<='f') lo=(b|32)-'a'+10;
        else return wop_err(ec, em, -8, "Invalid txid");
        out_wire[31-i] = (unsigned char)((hi<<4)|lo);
    }
    snprintf(disp, 65, "%s", t);
    return 1;
}

int rpc_wops_is_abandoned(const char* txid_display){
    char pb[512]; const char* p = wop_path(WOP_ABANDON_REL, pb, sizeof pb);
    FILE* f = fopen(p, "r");
    if (!f) return 0;
    char line[128]; int hit = 0;
    while (fgets(line, sizeof line, f)){
        size_t l = strlen(line);
        while (l && (line[l-1]=='\n' || line[l-1]=='\r')) line[--l] = 0;
        if (!strcmp(line, txid_display)){ hit = 1; break; }
    }
    fclose(f);
    return hit;
}

static int cmd_abandontransaction(const rj_val* params, const rpc_wallet* w,
                                  long* ec, const char** em, rj_val** res){
    unsigned char wire[32]; char disp[65];
    if (!wop_txid_typecheck(params, "abandontransaction", ec, em)) return 0;
    if (wop_need_wallet(w, ec, em)) return 0;
    if (!wop_txid_from_arg(params, wire, disp, ec, em)) return 0;
    if (wop_need_scan(ec, em)) return 0;
    wscan_rec* recs; long n = wop_records(&recs);
    for (long i = 0; i < n; i++)
        if (!memcmp(recs[i].txid, wire, 32))
            /* Core's exact refusal for a confirmed transaction */
            return wop_err(ec, em, -5, "Transaction not eligible for abandonment");
    /* Core also refuses to abandon a transaction still in the mempool. */
    { static unsigned char mp_probe[200000];
      if (rpc_node_mempool_rawtx(wire, mp_probe, sizeof mp_probe) > 0)
          return wop_err(ec, em, -5, "Transaction not eligible for abandonment"); }
    if (rpc_wops_is_abandoned(disp)){ *res = rj_null(); return 1; }   /* idempotent */
    char pb[512]; const char* p = wop_path(WOP_ABANDON_REL, pb, sizeof pb);
    int fd = open(p, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return wop_err(ec, em, -4, "Could not write the abandoned-transaction store");
    if (fchmod(fd, 0600) != 0){ close(fd); return wop_err(ec, em, -4, "Could not write the abandoned-transaction store"); }
    FILE* f = fdopen(fd, "a");
    if (!f){ close(fd); return wop_err(ec, em, -4, "Could not write the abandoned-transaction store"); }
    int bad = fprintf(f, "%s\n", disp) < 0;
    if (fflush(f) != 0 || bmc_fsync_durable(fileno(f)) != 0) bad = 1;
    if (fclose(f) != 0) bad = 1;
    if (bad) return wop_err(ec, em, -4, "Could not write the abandoned-transaction store");
    wop_fsync_dir(p);
    *res = rj_null();
    return 1;
}

/* ==== coin selection, change, fee estimation, and the spend family =======
 * The four pieces Core has and this node did not: which of our outputs are
 * still unspent, which to select, what change to make, and what fee to pay.
 *
 * SIGNING IS DELEGATED. rpc_commands.c's signrawtransactionwithkey already
 * implements legacy, P2SH, BIP143 v0 and P2SH-wrapped v0 signing, and its
 * P2WPKH output is Core-validated in tests/test_rpc_signraw.c. The spend
 * path builds the transaction, then calls signrawtransactionwithwallet
 * through rpc_dispatch. A second signer here would be a second thing to keep
 * correct, and this is the one place in the node where getting signing
 * subtly wrong loses money rather than returning a wrong number.
 *
 * That also closes the gap recorded in the previous slice: wallet_core.c's
 * wallet_send_tx is legacy-P2PKH end to end and cannot spend this wallet's
 * P2WPKH outputs. Nothing below calls it. */

