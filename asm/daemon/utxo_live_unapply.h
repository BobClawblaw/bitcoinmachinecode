/* asm/daemon/utxo_live_unapply.h -- reorg pre-flight integrity gate and block disconnect/unapply (modularized in v0.5.0 from asm/daemon/utxo_live.c). */
/* ---- pre-flight integrity gate ----------------------------------------
 * Counts the block's non-coinbase inputs and the undo file's record count
 * and requires them to be EQUAL before any mutation happens. This is the
 * single most important safety check in the disconnect path: undo data that
 * is missing, truncated, pruned away, or left over from a different block at
 * the same height would otherwise produce a silently WRONG UTXO set -- the
 * one failure mode of a reorg that no later check would catch and that
 * corrupts real money state. Refusing to disconnect leaves the node on its
 * current chain, which is always a safe outcome.
 * Returns 1 = safe to unapply, 0 = refuse. */
typedef struct { long n_inputs; } count_ctx_t;

static void count_on_input(void* ctxv, const u8 txid[32], u32 index){
    if (index == 0xFFFFFFFFu && memcmp(txid, ZERO32, 32)==0) return; /* coinbase */
    ((count_ctx_t*)ctxv)->n_inputs++;
}

/* Walk a block's transactions, invoking the given input/output callbacks.
 * Shared by the counting pre-flight, the created-output deletion below, and
 * the partial-apply rollback further down, so all three can never drift on
 * how a block is sliced. max_tx bounds how many leading transactions get
 * walked -- pass (u64)-1 for "the whole block" (the two disconnect-path
 * callers below want that; partial-apply rollback wants only the
 * transactions it knows were actually touched). Returns 1 well-formed. */
static int walk_block_txs(const u8* blockbuf, u64 blocklen, void* ctx,
                          utxo_walk_input_cb icb, utxo_walk_output_cb ocb,
                          const u8** cur_txid_slot, u64 max_tx){
    if (blocklen < 81) return 0;
    const u8* p = blockbuf + 80;
    const u8* blkend = blockbuf + blocklen;
    u64 consumed;
    u64 ntx = utxo_walk_read_varint(p, blkend, &consumed);
    if (!consumed) return 0;
    p += consumed;

    static u8 txid_scratch2[4<<20];
    for (u64 t=0; t<ntx && t<max_tx; t++){
        u8 info[64];
        if (!tx_parse(info, p, (unsigned long)(blkend - p))) return 0;
        u64 txlen; memcpy(&txlen, info, 8);
        u32 pn_in, pn_out; memcpy(&pn_in, info+12, 4); memcpy(&pn_out, info+16, 4);
        u8 txid[32];
        tx_txid(txid, p, txlen, txid_scratch2, sizeof txid_scratch2);
        if (cur_txid_slot) *cur_txid_slot = txid;
        u64 wnin=0, wnout=0;
        if (!utxo_walk_tx_io(p, p+txlen, ctx, icb, ocb, &wnin, &wnout)) return 0;
        if (wnin != pn_in || wnout != pn_out) return 0;
        p += txlen;
    }
    return 1;
}

static int undo_count_cb(void* ctx, const u8 txid[32], u32 index, u64 value,
                         u32 height, u8 is_coinbase, const u8* script, u16 slen){
    (void)txid; (void)index; (void)value; (void)height; (void)is_coinbase; (void)script; (void)slen;
    (*(long*)ctx)++;
    return 1;
}

int utxo_live_can_unapply(const void* blockbuf, u64 blocklen, long height){
    count_ctx_t cc = { 0 };
    if (!walk_block_txs((const u8*)blockbuf, blocklen, &cc, count_on_input, 0, 0, (u64)-1)){
        fprintf(stderr, "[utxo_live] unapply pre-flight: height %ld block does not parse\n", height);
        return 0;
    }
    long nrec = 0;
    long r = undo_replay(height, undo_count_cb, &nrec);
    if (r < 0){
        fprintf(stderr, "[utxo_live] unapply pre-flight: height %ld undo file malformed\n", height);
        return 0;
    }
    if (nrec != cc.n_inputs){
        fprintf(stderr, "[utxo_live] unapply pre-flight REFUSED at height %ld: undo records=%ld but block spends %ld inputs (undo data missing, pruned, or stale)\n",
                height, nrec, cc.n_inputs);
        return 0;
    }
    return 1;
}

/* ---- the actual unapply ----
 * height/is_coinbase (2026-08-19, Stage D): restored straight from the undo
 * record -- the spent UTXO's OWN original creation height/coinbase-ness,
 * captured by undo_capture_and_del at spend time (see daemon/undo_log.c's
 * header comment). Getting this wrong would mean a reorg-restored coinbase
 * output silently loses correct maturity data. */
static long g_restore_present = 0;   /* restores skipped because the coin was still there (the spend never became durable) */
static int undo_restore_cb(void* ctx, const u8 txid[32], u32 index, u64 value,
                           u32 height, u8 is_coinbase, const u8* script, u16 slen){
    int* fatal = (int*)ctx;
    /* 2026-09-10 (CORE_DIVERGENCES row 4): restore only what is actually
     * gone. The undo record proves the spend was CAPTURED, not that its
     * delete reached the disk: a process that dies with the WAL buffer
     * unwritten leaves the coin in place, and utxo_lsm_put of a key that
     * lives in an older run counts it as new (the memtable cannot see the
     * run without a lookup; the set stays right, the tally goes one high per
     * such coin -- +2 in test_utxo_crash_recovery's mid-block scenario under
     * the bulk memtable, where the base sits in a run rather than the
     * memtable). The mirror of del_created_on_output's gate: one get per
     * restored prevout, on rollback paths only. */
    if (!g_store_inconsistent){
        u64 v=0; unsigned long hh=0, cb=0, sl=0; const u8* sc=0;
        if (utxo_lsm_get(&g_utxo_lst, g_utxo_table, txid, index, &v, &hh, &cb, &sc, &sl) == 1){ g_restore_present++; return 1; }
    }
    long r = utxo_lsm_put(&g_utxo_lst, g_utxo_table, txid, index, value,
                          (u64)height, (u64)is_coinbase, script, (u32)slen);
    if (r < 0 || r == 2) { *fatal = 1; return 0; }   /* UTX-3: sign, not one value */
    if (r == 1 && g_csi_add)
        g_csi_add(txid, index, value, (u64)height, (u64)is_coinbase, script, (unsigned long)slen);
    return 1;
}

/* UTX-10 (audit 2026-09-03): `skipped` counts created outputs the lookup
 * below said were absent, so a rollback that silently removed nothing leaves
 * a signal. See del_created_on_output. */
typedef struct { const u8* txid; int fatal; long skipped; long seen; } del_created_ctx_t;

extern long utxo_lsm_get(void* lst, void* u, const u8 txid[32], u32 index, u64* value,
                         unsigned long* height, unsigned long* is_coinbase,
                         const u8** script, unsigned long* slen);

static void del_created_on_output(void* ctxv, u32 out_index, u64 value,
                                  const u8* script, u32 slen){
    del_created_ctx_t* c = (del_created_ctx_t*)ctxv;
    (void)value;
    /* The apply never puts an unspendable output (live_on_output's
     * utxo_script_unspendable, Core's IsUnspendable), so there is nothing to
     * delete. Counting it as created made every disconnect of a block with
     * an OP_RETURN output -- every segwit coinbase's witness commitment --
     * report it ALREADY ABSENT, "the lookup is lying" (2026-10-24, the
     * regtest reorg e2e): a false alarm on the warning meant for a real
     * lookup failure. Skipped before the inconsistency path too, whose
     * unconditional delete would tombstone a key that never existed and
     * decrement the live counter for it. */
    if (utxo_script_unspendable(script, slen)) return;
    /* Only delete what is actually there. utxo_lsm_del records a tombstone
     * and decrements the LSM's live counter UNCONDITIONALLY (it cannot know
     * whether the key exists in an older run without a lookup -- see the
     * CONTRACT CHANGE note in bitcoin_utxo_lsm.asm), so deleting an output
     * that was never created (a partial apply that died before that tx's
     * outputs landed) or already spent (same-block chain, or a descendant
     * already unapplied) left the count one too low each time. The set
     * itself was never wrong -- a tombstone over an absent key is a no-op
     * for lookups -- only the tally, which the heartbeat/logs report. Found
     * by tests/test_utxo_crash_recovery.c's count check (149 vs 151, 0 vs
     * 151) after its key-by-key comparison had already passed. One get per
     * created output, on rollback/unapply paths only. */
    u64 v=0; unsigned long hh=0, cb=0, sl=0; const u8* sc=0;
    if (g_store_inconsistent) {
        /* Incident 2026-09-01: the get above is the same lookup that just lied.
         * Gating the delete on it left 122 of a rolled-back block's outputs in
         * the set in the repro. Delete unconditionally: the tally may drift by
         * the absent keys, but the node is halting and the operator rebuilds. */
        static int said = 0;
        if (!said++) fprintf(stderr, "[utxo_live] rollback under a store inconsistency: deleting created outputs without a lookup (live counter may drift; rebuild pending)\n");
        if (utxo_lsm_del(&g_utxo_lst, g_utxo_table, c->txid, out_index) < 0) c->fatal = 1;
        return;
    }
    c->seen++;
    if (utxo_lsm_get(&g_utxo_lst, g_utxo_table, c->txid, out_index, &v, &hh, &cb, &sc, &sl) != 1){
        /* ---- UTX-10 (audit 2026-09-03) ----
         * The get-gate above is deliberate and stays: utxo_lsm_del tombstones
         * and decrements the live counter unconditionally, so deleting an
         * output that was never created (a partial apply that died before
         * that tx's outputs landed) or already spent left the tally one low
         * each time. Deleting unconditionally would reintroduce exactly the
         * drift the comment above records fixing.
         *
         * But the gate also TRUSTS the lookup, and the 2026-09-01 incident
         * was a lookup that lied. On that path a miss means "never created"
         * and the delete is skipped in silence, which would leave a
         * disconnected block's outputs live -- phantom coins -- with no
         * signal at all unless g_store_inconsistent happened to be set
         * already. Counting the skips does not change the tally and gives
         * the callers something to report.
         *
         * The three callers word it differently ON PURPOSE. Ghost rollback
         * exists precisely because an apply died partway through, so some
         * created outputs never landed and absence is the NORMAL case --
         * tests/test_utxo_crash_recovery hits it every run (4 of 4, 3 of 6).
         * Crying "the lookup is lying" there would be noise on a healthy
         * crash recovery. The reorg rollback and unapply paths take a block
         * that was FULLY applied, so every created output should still be
         * present and a skip there is the incident's shape. */
        c->skipped++;
        return;
    }
    /* copy the script BEFORE the del: get()'s pointer is only valid until
     * the next LSM call, and the remove-event needs the exact bytes */
    static u8 scbuf[10000];
    unsigned long scn = sl <= sizeof scbuf ? sl : 0;
    if (scn) memcpy(scbuf, sc, scn);
    long r = utxo_lsm_del(&g_utxo_lst, g_utxo_table, c->txid, out_index);
    if (r == -1) c->fatal = 1;
    else if (r == 1 && g_csi_rm && scn == sl)
        g_csi_rm(c->txid, out_index, v, (u64)hh, (u64)cb, scbuf, sl);
}

/* rollback_partial_apply(blockbuf, blocklen, upto_t_inclusive): reverse
 * whatever apply_block_inner already committed for transactions
 * 0..upto_t_inclusive of the block CURRENTLY being applied at g_apply_height,
 * after it failed partway through. Deliberately NOT utxo_live_unapply_block:
 * that function's pre-flight gate (utxo_live_can_unapply) REQUIRES the undo
 * file's record count to equal the WHOLE block's declared input count --
 * exactly the mismatch a partial apply always produces, so it would refuse
 * every single time. This is the same restore-then-delete two-step (see the
 * STAGE B header comment above for why the order matters -- a same-block
 * spend chain needs the earlier tx's output back before its own declared
 * output gets deleted), just over a prefix of the block's transactions
 * instead of the whole thing, and reusing the disconnect path's own
 * undo_restore_cb / del_created_on_output callbacks unchanged.
 *
 * Both steps tolerate "never actually got that far": undo_replay only
 * restores whatever records this partial attempt genuinely wrote (a
 * verify-failure never reaches live_on_input, so no record exists for the
 * failing tx), and deleting a never-created output returns "already
 * absent" (0), not an error -- the same tolerance del_created_on_output
 * already relies on for the real disconnect path. */
/* rollback_unapplied_block(blockbuf, blocklen, h): reverse a GHOST
 * application of block h -- one that ran (partially or fully) in a previous
 * process without its checkpoint landing, leaving undo_<h>.dat behind. The
 * same restore-then-delete two-step as the disconnect path, with the
 * torn-tail-tolerant reader (a kill mid-undo-append leaves a torn record
 * whose delete never ran -- see utxo_live_recover_partial_block's header).
 * Discards the undo file on success so a fresh apply starts clean.
 * Returns 1 rolled back / 0 failed (undo file left in place). */
static int rollback_unapplied_block(const u8* blockbuf, u64 blocklen, long h){
    /* STO-A: the undo this reversal reads may be a dead process's page cache
     * only; the restores it queues must not reach the disk before it does */
    undo_mark_dirty_heights(h, h); pfx_note(h, h);
    if (live_durable_prefix() != 0) return 0;
    long saved_apply = g_apply_height;
    g_apply_height = h;
    int saved = g_undo_enabled;
    g_undo_enabled = 0;

    int fatal = 0, torn = 0;
    long r = undo_replay_tolerant(h, undo_restore_cb, &fatal, &torn);
    del_created_ctx_t dc = { 0, 0, 0, 0 };
    int ok = walk_block_txs(blockbuf, blocklen, &dc, 0, del_created_on_output, &dc.txid, (u64)-1);

    g_undo_enabled = saved;
    g_apply_height = saved_apply;

    if (dc.skipped)   /* UTX-10 */
        fprintf(stderr, "[utxo_live] ghost-rollback h=%ld: %ld of %ld created outputs were already absent (expected -- the apply died partway through)\n",
                h, dc.skipped, dc.seen);
    if (r < 0 || fatal || !ok || dc.fatal) {
        fprintf(stderr, "[utxo_live] ghost-rollback FAILED at height %ld: restore r=%ld fatal=%d walk ok=%d del_fatal=%d -- state may be inconsistent\n",
                h, r, fatal, ok, dc.fatal);
        return 0;
    }
    if (undo_discard(h) < 0){
        fprintf(stderr, "[utxo_live] ghost-rollback FAILED at height %ld: undo_discard failed -- refusing to proceed\n", h);
        return 0;
    }
    fprintf(stderr, "[utxo_live] rolled back ghost application of block %ld (%ld prevout(s) restored%s) -- re-applying fresh\n",
            h, r, torn ? ", torn trailing undo record ignored" : "");
    return 1;
}

static void rollback_partial_apply(const u8* blockbuf, u64 blocklen, u64 upto_t_inclusive){
    long height = g_apply_height;
    int saved = g_undo_enabled;
    g_undo_enabled = 0;

    int fatal = 0;
    long r = undo_replay(height, undo_restore_cb, &fatal);
    if (r < 0 || fatal)
        fprintf(stderr, "[utxo_live] rollback h=%ld: undo replay failed (r=%ld fatal=%d) -- state may be inconsistent\n",
                height, r, fatal);

    del_created_ctx_t dc = { 0, 0, 0, 0 };
    int ok = walk_block_txs(blockbuf, blocklen, &dc, 0, del_created_on_output,
                            &dc.txid, upto_t_inclusive + 1);
    g_undo_enabled = saved;
    if (dc.skipped)   /* UTX-10 */
        fprintf(stderr, "[utxo_live] rollback h=%ld: %ld of %ld created outputs were ALREADY ABSENT and were not deleted -- if this is not a partial apply, the lookup is lying and the set may hold phantom coins\n",
                height, dc.skipped, dc.seen);
    if (!ok || dc.fatal)
        fprintf(stderr, "[utxo_live] rollback h=%ld: created-output removal failed (ok=%d fatal=%d) -- state may be inconsistent\n",
                height, ok, dc.fatal);

    if (undo_discard(height) < 0){
        fprintf(stderr, "[utxo_live] FATAL: rollback partial apply at h=%ld failed undo_discard -- halting\n", height);
        g_halted = 1;
    }
    fprintf(stderr, "[utxo_live] rolled back partial apply at h=%ld (tx 0..%lu)\n", height, (unsigned long)upto_t_inclusive);
}

/* utxo_live_recover_partial_block(store_buf) -> 1 rolled back a partial
 * block / 0 nothing to do / -1 could not (block unreadable; undo file left in
 * place so the next call tries again).
 *
 * Boot-time repair for a process that died between "block N's puts/dels hit
 * the WAL" and "checkpoint N persisted". Per-block WAL durability plus a
 * per-block checkpoint (2fd4a14) closed the OLD unbounded window, but the
 * two writes are still sequential, and a SIGKILL/OOM/power-loss between them
 * leaves the reloaded set one block ahead of utxo_applied_height.dat. The
 * 2fd4a14 comment's "re-applying is safe, duplicate puts/dels are non-error"
 * was true of the storage layer and is false now that Stage D verifies a
 * block BEFORE applying it: tx_verify resolves every prevout first, finds
 * N's already spent, and rejects N as "missing/already-spent UTXO". That is
 * exactly what production did at height 318148 on 2026-08-22 after systemd
 * SIGKILLed a worker that was ignoring SIGTERM (now also fixed -- see
 * shutdown_requested -- but kill -9 and power loss remain).
 *
 * Detection: live_on_input appends to undo_<N>.dat BEFORE each delete
 * (undo_capture_and_del), and that file is only ever discarded by a
 * completed rollback/unapply. So "undo_<applied+1>.dat exists" means block
 * applied+1 started applying and its checkpoint never landed -- regardless
 * of whether it got all the way through. Repair is the same restore-then-
 * delete two-step rollback_partial_apply uses in-process, over the WHOLE
 * block (a never-created output deletes as "already absent", which is fine),
 * then catch-up re-applies N from a clean pre-block state.
 *
 * Flush in the middle of N: mac_flush can fire inside any utxo_lsm_put, so
 * some of N's ops may already be in an immutable run while the rest are in
 * the WAL. The rollback still works because the LSM is newest-wins: the
 * restoring put (memtable) shadows the run's tombstone, and the deleting
 * tombstone (memtable) shadows the run's put. tests/test_utxo_crash_recovery.c
 * forces exactly that layout and checks the result key-by-key against a
 * never-crashed reference.
 *
 * Torn tail: a kill between undo_append_record's two write()s (or a power
 * loss mid-write) can leave a header with a short/missing script. That
 * record's delete never happened (append precedes delete), so treating the
 * torn tail as end-of-file is exactly right -- undo_replay_tolerant does
 * that; the strict undo_replay used by the reorg pre-flight is untouched.
 *
 * Same-machine SIGKILL needs no fsync here: write() data that returned is
 * visible to the next process via the page cache. */
long utxo_live_recover_partial_block(void* store_buf){
    g_bip30_store = store_buf;   /* for BIP30's BIP34-ancestor test; see bip30_enforced */

    /* MULTI-BLOCK (2026-08-25): the drift is one block only when every
     * checkpoint persisted -- but the persist can fail (disk full, ENOSPC)
     * and the reorg reconnect's checkpoint failure also used to continue, so
     * the ghost run can be several blocks deep. Production hit exactly this
     * at height 963915 on 2026-08-24: boot recovery healed applied+1, then
     * catch-up rejected the NEXT ghost. Find the whole contiguous ghost run
     * and roll it back DESCENDING (disconnect is LIFO: a later block's undo
     * restores prevouts an earlier ghost created; deleting the earlier
     * ghost's outputs must come after). */
    long lo = g_applied_height + 1;
    long hi = lo - 1;
    for (long h = lo; ; h++){
        if (!undo_exists(h)) break;          /* 2026-09-08: an index entry, not a file (undo_store.h) */
        hi = h;
    }
    if (hi < lo) return 0;
    /* STO-A: every ghost's undo durable before the first restore can reach
     * the WAL. A restore of block h re-creates a coin an earlier ghost made;
     * if that ghost's slot were lost after the restore landed, nothing would
     * delete the coin again. */
    undo_mark_dirty_heights(lo, hi); pfx_note(lo, hi);
    if (live_durable_prefix() != 0) return -1;

    static u8 blockbuf[8<<20];
    long rolled = 0;
    for (long h = hi; h >= lo; h--){
        long len = store_read_at(store_buf, (u64)h, blockbuf, sizeof blockbuf);
        if (len < 81) {
            fprintf(stderr, "[utxo_live] RECOVERY: undo data for %ld exists (block %ld began applying before the last checkpoint) but block %ld is unreadable (len=%ld) -- cannot roll back, leaving it for retry\n",
                    h, h, h, len);
            return -1;
        }
        if (!rollback_unapplied_block(blockbuf, (u64)len, h)) {
            fprintf(stderr, "[utxo_live] RECOVERY FAILED at height %ld -- state may be inconsistent\n", h);
            return -1;
        }
        rolled++;
    }
    fprintf(stderr, "[utxo_live] RECOVERY: rolled back %ld ghost block(s) [%ld..%ld] (previous process died after their spends were durable but before their checkpoints); catch-up will re-apply them\n",
            rolled, lo, hi);
    return 1;
}
/* Boot hook (daemon/main.c): run the ghost-run repair BEFORE anything reads
 * the set as truth. The coinstats index adopts its persisted state at the
 * checkpoint height, or seeds itself from a walk -- both must see the
 * repaired set, and the rollback's own restore/delete callbacks notify the
 * index, which is right only if the index has not yet loaded. Catch-up used
 * to do this on its first call, after the index had already looked; with
 * batched checkpoints (below) a ghost run after a crash is the common case,
 * not a rarity. Idempotent; catch-up keeps its own check as the fallback. */
static long ks_store_reader_cb(void* ctx, long h, unsigned char* buf, size_t cap){
    return store_read_at(ctx, (u64)h, buf, (u64)cap);
}

static int archive_hash_at(long h, unsigned char out[32]);

long utxo_live_recover_at_boot(void* store_buf){
    if (g_recovery_checked) return g_recovery_result;
    g_recovery_checked = 1;

    /* ---------------------------------------------------------------- STO-1
     * The applied height must never be AHEAD of the archive tip.
     *
     * reorg_execute unapplies heights tip..fork+1 one at a time -- each
     * utxo_live_unapply_block is durable immediately through the WAL -- but
     * rewrites the persisted applied height only AFTER the whole loop, in
     * utxo_live_rewind_to. Nothing marks "disconnect in progress". A crash
     * between archive_truncate_safe and utxo_live_rewind_to therefore leaves
     * index tip = fork while applied = the old tip T.
     *
     * utxo_live_catchup's guard is `tip <= g_applied_height`, which conflates
     * "caught up" with "applied is ahead of the archive" and returns 0 for
     * both. The node then appends the new branch's blocks and NEVER APPLIES
     * ANY OF THEM: permanent divergence, and the audit's own note is that it
     * happens "with no log line".
     *
     * Detecting it HERE rather than in catchup is deliberate. Mid-reorg,
     * tip < applied is a legitimate transient -- archive_truncate_safe lowers
     * the tip before utxo_live_rewind_to lowers applied -- so a check in
     * catchup could fire spuriously and invent a new way to stop a healthy
     * node. At boot no reorg can be in flight, so the condition is
     * unambiguous.
     *
     * This guard is not the STO-1 fix; it turns the silent half into a loud,
     * fail-closed halt. The fix is the per-block ordering the audit asked
     * for, in reorg_execute (reorg.c, "CLAIM h-1 BEFORE doing the work",
     * 355c37e): persist_applied_height(h-1) -> unapply(h) -> undo_discard(h),
     * with an idempotent replay over the retained undo file, and the WAL on
     * disk before each discard (the STO-B hook). tests/test_reorg_crash_ordering
     * builds the crash states by hand; tests/test_sto1_crash reaches them
     * with a real SIGKILL and a power loss at each step (2026-10-24). This
     * stays as the boot-time check for any other way to get here. */
    {
        long tip = *(int*)((char*)store_buf + 24);
        if (tip >= 0 && g_applied_height > tip){
            fprintf(stderr,
                "[utxo_live] FATAL: applied height %ld is AHEAD of the archive tip %ld.\n"
                "[utxo_live]   This is the signature of a crash during a reorg, between the\n"
                "[utxo_live]   archive truncation and the applied-height rewind (audit STO-1).\n"
                "[utxo_live]   Continuing would append the new branch and apply none of it,\n"
                "[utxo_live]   diverging permanently and silently. Refusing to start.\n"
                "[utxo_live]   Recover with: reindex-chainstate (rebuilds the set from the\n"
                "[utxo_live]   archive), or restore the datadir from a snapshot.\n",
                g_applied_height, tip);
            g_halted = 1;
            g_recovery_result = -1;
            return -1;
        }
    }

    g_recovery_result = utxo_live_recover_partial_block(store_buf);
    if (g_recovery_result < 0) return g_recovery_result;

    if (g_cfg.consensus_engine != 0 && g_applied_height >= 0){
        extern int ks_verify_or_catchup(long, const unsigned char*,
                                        long (*)(void*, long, unsigned char*, size_t),
                                        void*) __attribute__((weak));
        if (ks_verify_or_catchup){
            unsigned char tip_hash[32];
            const unsigned char* hp = archive_hash_at(g_applied_height, tip_hash) ? tip_hash : NULL;
            if (!ks_verify_or_catchup(g_applied_height, hp, ks_store_reader_cb, store_buf)){
                fprintf(stderr, "[utxo_live] FATAL: libbitcoinkernel chainstate catchup/tip verification failed at height %ld -- halting\n",
                        g_applied_height);
                g_halted = 1;
                g_recovery_result = -1;
                return -1;
            }
        }
    }
    return g_recovery_result;
}

/* utxo_live_unapply_block(buf, len, height) -> 1 clean / 0 failed.
 * Caller MUST have run utxo_live_can_unapply over the whole range first --
 * see the reorg driver, which pre-flights every height it intends to
 * disconnect BEFORE it mutates anything. */
int utxo_live_unapply_block(const void* blockbuf, u64 blocklen, long height){
    /* Undo capture must be OFF for the duration: the puts/dels below are the
     * reversal of a block's effects, not the application of one, and letting
     * them write undo records would corrupt the file for the height being
     * unapplied. */
    int saved = g_undo_enabled;
    g_undo_enabled = 0;

    int fatal = 0;
    long r = undo_replay(height, undo_restore_cb, &fatal);
    if (r < 0 || fatal){
        fprintf(stderr, "[utxo_live] unapply height %ld: undo replay failed (r=%ld fatal=%d)\n", height, r, fatal);
        g_undo_enabled = saved;
        return 0;
    }

    del_created_ctx_t dc = { 0, 0, 0, 0 };
    int ok = walk_block_txs((const u8*)blockbuf, blocklen, &dc, 0,
                            del_created_on_output, &dc.txid, (u64)-1);
    g_undo_enabled = saved;
    if (dc.skipped)   /* UTX-10 */
        fprintf(stderr, "[utxo_live] unapply h=%ld: %ld of %ld created outputs were ALREADY ABSENT and were not deleted -- if this is not a partial apply, the lookup is lying and the set may hold phantom coins\n",
                height, dc.skipped, dc.seen);
    if (!ok || dc.fatal){
        fprintf(stderr, "[utxo_live] unapply height %ld: created-output removal failed (ok=%d fatal=%d)\n", height, ok, dc.fatal);
        return 0;
    }
    /* This height is no longer on our chain -- drop its undo file so a block
     * later reconnected at the same height starts clean (undo_append_record
     * opens O_APPEND). */
    if (undo_discard(height) < 0){
        fprintf(stderr, "[utxo_live] unapply height %ld: undo_discard failed -- refusing to continue\n", height);
        return 0;
    }
    return 1;
}

/* Unified consensus-engine block application used by BOTH catch-up and reorg
 * reconnect. Returns 1 if block is accepted and applied cleanly, 0 otherwise.
 * Sets *out_ks_halted = 1 if libbitcoinkernel caused a fail-closed halt (caller
 * must return -1 immediately without invoking g_reject_fn). */
static int apply_block_with_kernel(const u8* blockbuf, u64 blocklen, long height, int* out_ks_halted){
    if (out_ks_halted) *out_ks_halted = 0;
    if (g_halted){
        g_last_reject = "node halted";
        g_last_fail_kind = UTXO_FAIL_OTHER;
        g_last_fail_height = height;
        if (out_ks_halted) *out_ks_halted = 1;
        return 0;
    }

    if (g_cfg.consensus_engine == 0){
        return apply_block_at(blockbuf, blocklen, height);
    }

    extern int ks_check_block(long, const unsigned char*, size_t, int) __attribute__((weak));
    if (!ks_check_block){
        fprintf(stderr, "[utxo_live] FATAL: consensus_engine=%d active but ks_check_block not linked -- halting\n",
                g_cfg.consensus_engine);
        g_halted = 1;
        g_last_fail_kind = UTXO_FAIL_OTHER;
        g_last_fail_height = height;
        if (out_ks_halted) *out_ks_halted = 1;
        return 0;
    }

    /* KS_MODE_KERNEL (2): libbitcoinkernel is authoritative. Validate BEFORE
     * mutating UTXO state so rejected blocks never touch the UTXO set. */
    if (g_cfg.consensus_engine == 2){
        int ks_rc = ks_check_block(height, blockbuf, (size_t)blocklen, 1);
        if (ks_rc < 0){
            fprintf(stderr, "[utxo_live] FATAL: libbitcoinkernel internal error at height %ld (rc=%d) -- halting\n",
                    height, ks_rc);
            g_last_reject = "libbitcoinkernel internal error";
            g_last_fail_kind = UTXO_FAIL_OTHER;
            g_last_fail_height = height;
            g_halted = 1;
            if (out_ks_halted) *out_ks_halted = 1;
            return 0;
        }
        if (ks_rc == 0){
            fprintf(stderr, "[utxo_live] REJECT h=%ld: libbitcoinkernel rejected block (no UTXO mutation)\n", height);
            g_last_reject = "libbitcoinkernel rejected block";
            g_last_fail_kind = UTXO_FAIL_REJECT;
            g_last_fail_height = height;
            return 0;
        }
        /* Kernel accepted: apply UTXO transitions (native script checks deferred
         * to libbitcoinkernel so a native script discrepancy cannot wrongly
         * invalidate a kernel-accepted block). */
        g_ks_verified_scripts = 1;
        int ok_apply = apply_block_at(blockbuf, blocklen, height);
        g_ks_verified_scripts = 0;
        if (!ok_apply){
            fprintf(stderr, "[utxo_live] FATAL: libbitcoinkernel accepted height %ld but native UTXO apply failed (%s) -- halting\n",
                    height, g_last_reject[0] ? g_last_reject : "store error");
            g_last_fail_kind = UTXO_FAIL_OTHER;
            g_last_fail_height = height;
            g_halted = 1;
            if (out_ks_halted) *out_ks_halted = 1;
            return 0;
        }
        return 1;
    }

    /* KS_MODE_DUAL (1): run native bmc AND libbitcoinkernel; on divergence or
     * kernel error, roll back any mutated UTXO state immediately and halt
     * (including when bmc false-rejects a kernel-accepted block!). */
    int ok_bmc = apply_block_at(blockbuf, blocklen, height);
    int ks_rc = ks_check_block(height, blockbuf, (size_t)blocklen, ok_bmc ? 1 : 0);
    if (ks_rc <= 0){
        if (ok_bmc){
            if (!utxo_live_unapply_block(blockbuf, blocklen, height)){
                fprintf(stderr, "[utxo_live] CRITICAL: rollback after libbitcoinkernel rejection/divergence failed at height %ld\n",
                        height);
            }
        }
        fprintf(stderr, "[utxo_live] FATAL: libbitcoinkernel %s at height %ld (bmc=%s rc=%d) -- halting\n",
                ks_rc < 0 ? "internal error" : "rejected/diverged",
                height, ok_bmc ? "ACCEPT" : "REJECT", ks_rc);
        g_last_reject = "libbitcoinkernel divergence";
        g_last_fail_kind = UTXO_FAIL_REJECT;
        g_last_fail_height = height;
        g_halted = 1;
        if (out_ks_halted) *out_ks_halted = 1;
        return 0;
    }
    return ok_bmc;
}

/* Public apply entry for the reorg RECONNECT path: identical to what
 * catch-up does per block, including undo capture and libbitcoinkernel
 * validation, so a reconnected block is itself disconnectable afterwards. */
int utxo_live_apply_block(const void* blockbuf, u64 blocklen, long height){
    int ks_halted = 0;
    return apply_block_with_kernel((const u8*)blockbuf, blocklen, height, &ks_halted);
}

/* Rewind the persisted applied-height counter after a disconnect, so a
 * subsequent utxo_live_catchup re-applies from the new fork tip rather than
 * believing heights that no longer exist are already applied. */
int utxo_live_rewind_to(long height){
    g_applied_height = height;
    return persist_applied_height(height);
}

