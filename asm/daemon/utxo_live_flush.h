/* asm/daemon/utxo_live_flush.h -- background compaction and forked async B3 UTXO memtable flush (modularized in v0.5.0 from asm/daemon/utxo_live.c). */
/* ---- compaction in the background ------------------------------------------
 * Compaction used to rewrite the whole live set -- 13 GB on production -- and
 * ran inline in the apply path: a 3-5 minute stall every ~90 blocks, measured
 * 2026-08-31, invisible only because tip-following resumed afterwards. (The
 * merge is leveled since 79d4c9c and a tail merge is a few MB, but a base
 * rewrite is still the whole set, so it still belongs in the background.) It
 * touches nothing the applier mutates (immutable runs in, one run out, then
 * the manifest), so it runs in a forked child now while apply continues.
 *
 * The one shared thing is the MANIFEST, and the protocol is:
 *   - the child merges with unlink AND publish deferred
 *     (utxo_lsm_set_defer_unlink/_publish): it writes its result manifest to
 *     utxo_manifest.child and leaves its input runs on disk. The parent still
 *     holds the old manifest and may open those runs by name; unlinking under
 *     it would turn a lookup into a false miss;
 *   - the parent keeps applying AND flushing meanwhile (a flush publishes the
 *     manifest itself; the run numbers/gens the child uses were reserved
 *     before it forked, so they cannot collide);
 *   - on exit the parent adopts (lsm_manifest_adopt_child): [child's entries]
 *     + [runs flushed since fork], live counter healed by the persisted
 *     base's movement (the file's count is RUNS-ONLY, the running one also
 *     has the WAL tail -- the inline compaction's own rule), publishes,
 *     bumps the reader-cache epoch, THEN unlinks the inputs;
 *   - mac_flush calls a hook first (utxo_lsm_set_flush_hook); the hook
 *     adopts a finished child promptly so a flush never has to wait.
 * Crash safety: a parent that dies mid-child leaves the manifest untouched
 * (inputs present, the child's output an orphan); a child that dies leaves
 * one orphan run. Orphans are swept at boot (lsm_manifest_sweep_orphans),
 * before any writer exists. Shutdown kills the child; the merge is redone.
 * that dies leaves the manifest untouched and one orphan output run. */
extern void utxo_lsm_set_defer_unlink(long on);
extern void utxo_lsm_set_defer_publish(long on);
extern void utxo_lsm_set_flush_hook(void (*fn)(void));
extern void lsm_mm_invalidate_all(void);
static pid_t   g_cmp_pid = 0;
static struct timespec g_cmp_t0;
static char g_cmp_desc[160];   /* what the running compaction is, for its completion line (2026-09-08) */
static uint64_t g_cmp_inputs[64]; static int g_cmp_nin = 0;   /* uint64_t: lsm_manifest.h's type (u64 is unsigned long, uint64_t is unsigned long long on Darwin) */
static u64     g_cmp_n_before = 0;
static long    g_cmp_height = 0;
static int     g_cmp_fallbacks = 0;
/* SIGCHLD is SIG_IGN in the download worker (children auto-reap), which would
 * make waitpid lose a child's exit status. Whoever forks first takes the
 * handler back to SIG_DFL; the last child's reaper restores it (2026-10-06:
 * the flush writer joined the compaction child, so this is counted). */
static int g_child_users = 0;
static void (*g_child_prev_sigchld)(int) = 0;
static void child_sig_acquire(void){ if (g_child_users++ == 0) g_child_prev_sigchld = signal(SIGCHLD, SIG_DFL); }
static void child_sig_release(void){ if (g_child_users > 0 && --g_child_users == 0) signal(SIGCHLD, g_child_prev_sigchld); }
static void fz_poll(void);
static void fz_shutdown(void);

/* ---- what a forked child is not given (plan M2, 2026-10-08) ----------------
 * Run 41's heap peaked at 32.2 GB against a steady 15.2: at 15:23:03Z a
 * merge child (forked 15:20:32) was running when a freeze rewrote the frozen
 * copy and the applier kept writing the live memtable. Both were still
 * shared with the child, so every 2 MB page the parent wrote was copied for
 * it -- ~17 GB in two samples -- and the child reads none of them. A merge
 * reads run files through its own mmap'd scratch (bitcoin_utxo_lsm.asm,
 * utxo_lsm_compact: "NOT lst->scratch_buf") and touches no memtable,
 * tombstone list or hash set; the flush writer (utxo_lsm_build_run) reads
 * the frozen copy, the frozen tombstone list and the sort arena and nothing
 * else of ours. So, around those two forks only, every big buffer the
 * child does not read is MADV_DONTFORK -- absent from the child, so the
 * parent's writes copy nothing -- and MADV_DOFORK again in the parent the
 * moment fork() returns, so every other fork in this process (probes,
 * passes, helpers) inherits exactly what it did before. A malloc'd buffer
 * is trimmed to its whole pages (never a neighbour's page). */
#define FORK_FOR_MERGE  1
#define FORK_FOR_WRITER 2
static void* g_fz_table;                 /* the frozen copy (defined with the async flush below) */
static u64   g_mt_table_bytes = 0;       /* the live table's mapping, header page included */
static u64   g_fz_table_bytes = 0;       /* the frozen copy's table mapping */
#ifdef __APPLE__
/* bmc_osx: no MADV_DONTFORK. Darwin's minherit(VM_INHERIT_NONE) could take a
 * buffer out of the child, but nothing restores a range's own inheritance
 * afterwards (the live table's header page is MAP_SHARED, so VM_INHERIT_COPY
 * would quietly unshare it in every later fork), and its pages are 16 KB.
 * The two forks take everything, as before M2. */
static int   g_fork_trim = 0;
#define MADV_DONTFORK 0
#define MADV_DOFORK   0
#else
static int   g_fork_trim = 1;            /* TEST-ONLY 0: fork with everything, as before M2 */
#endif
static void (*g_test_child_probe)(int who) = 0;   /* TEST-ONLY: runs first in the child */
struct fork_rgn { unsigned long a, len; };
#define FORK_RGN_MAX 12
static int fork_rgn_add(struct fork_rgn* r, int n, const void* p, u64 len){
    const unsigned long pg = 4096;
    if (!p || !len || n >= FORK_RGN_MAX) return n;
    unsigned long a = ((unsigned long)p + pg - 1) & ~(pg - 1), e = ((unsigned long)p + len) & ~(pg - 1);
    if (e > a){ r[n].a = a; r[n].len = e - a; n++; }
    return n;
}
/* a memtable-shaped buffer: its table, then the blob its header names (+16, cap +24) */
static int fork_rgn_add_table(struct fork_rgn* r, int n, void* t, u64 bytes){
    if (!t || !bytes) return n;
    n = fork_rgn_add(r, n, t, bytes);
    return fork_rgn_add(r, n, (void*)(uintptr_t)((u64*)t)[2], ((u64*)t)[3]);
}
static int fork_rgns(struct fork_rgn* r, int who){
    int n = 0;
    if (!g_fork_trim) return 0;
    n = fork_rgn_add_table(r, n, g_utxo_table, g_mt_table_bytes);
    n = fork_rgn_add(r, n, g_utxo_lst.tomb_buf, g_utxo_lst.tomb_cap * 36);
    if (g_utxo_lst.tomb_hash_buf)    n = fork_rgn_add(r, n, g_utxo_lst.tomb_hash_buf, (g_utxo_lst.tomb_hash_mask + 1) * 8);
    if (g_utxo_lst.fz_tomb_hash_buf) n = fork_rgn_add(r, n, g_utxo_lst.fz_tomb_hash_buf, (g_utxo_lst.fz_tomb_hash_mask + 1) * 8);
    if (who == FORK_FOR_MERGE){
        n = fork_rgn_add_table(r, n, g_fz_table, g_fz_table_bytes);
        n = fork_rgn_add(r, n, g_utxo_lst.fz_tomb_buf, g_utxo_lst.tomb_cap * 36);
        n = fork_rgn_add(r, n, g_utxo_lst.scratch_buf, g_utxo_lst.scratch_cap);
    }
    return n;
}
static void fork_rgns_advise(const struct fork_rgn* r, int n, int advice){
    static int warned = 0;
    for (int i = 0; i < n; i++)
        if (madvise((void*)r[i].a, r[i].len, advice) != 0 && !warned){
            warned = 1;
            fprintf(stderr, "[utxo_live] WARNING: madvise(%s) on a %.1f MB buffer failed (%s) -- a forked child may share (and copy) it\n",
                    advice == MADV_DONTFORK ? "DONTFORK" : "DOFORK", (double)r[i].len / 1e6, strerror(errno));
        }
}
/* said once per kind, for the benchmark log: what the child went without */
static void fork_rgns_note(const struct fork_rgn* r, int n, int who){
    static int said = 0;
    if (said & who) return;
    said |= who;
    u64 sum = 0; for (int i = 0; i < n; i++) sum += r[i].len;
    fprintf(stderr, "[utxo_live] the %s is forked without %d buffer(s), %.1f GB of address space it never reads (%s; plan M2)\n",
            who == FORK_FOR_MERGE ? "merge child" : "flush writer", n, (double)sum / 1e9,
            who == FORK_FOR_MERGE ? "the memtable, the frozen copy, both tombstone lists and hash sets, the sort arena"
                                  : "the live memtable, its tombstone list, both hash sets");
}
static int  g_fz_enabled = 0;          /* plan B3: the async flush is installed (see the flush writer below) */
static u64     g_cmp_old_base = ~0ULL;   /* persisted runs-only live count at fork time */
static int     g_cmp_is_full = 0;        /* the k inputs were the whole manifest at fork */
static u64     g_cmp_child_run = 0;      /* run_no reserved for the child's output */

static void unlink_run(u64 run_no){
    char n[64]; snprintf(n, sizeof n, "utxo_run_%06u.dat", (unsigned)run_no); unlink(n);
}
static int manifest_names(u64 run_no){
    const unsigned char* e = (const unsigned char*)g_utxo_lst.manifest_buf;
    for (u64 i = 0; i < g_utxo_lst.manifest_n; i++){ u64 r; memcpy(&r, e + i*16 + 8, 8); if (r == run_no) return 1; }
    return 0;
}
/* the first run the reloaded manifest names that is not a regular file in
 * the store directory, or -1 if every one is there */
static long manifest_missing_run(void){
    const unsigned char* e = (const unsigned char*)g_utxo_lst.manifest_buf;
    for (u64 i = 0; i < g_utxo_lst.manifest_n; i++){
        u64 r; memcpy(&r, e + i*16 + 8, 8);
        char n[64]; snprintf(n, sizeof n, "utxo_run_%06u.dat", (unsigned)r);
        struct stat sb;
        if (stat(n, &sb) != 0 || !S_ISREG(sb.st_mode)) return (long)r;
    }
    return -1;
}
static unsigned long g_cmp_deferred = 0;   /* merges deferred because the apply was behind (2026-09-09) */
static void compact_adopt(int st){
    struct timespec t1; clock_gettime(CLOCK_MONOTONIC, &t1);
    double secs = (t1.tv_sec - g_cmp_t0.tv_sec) + (t1.tv_nsec - g_cmp_t0.tv_nsec) / 1e9;
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0){
        uint64_t nbase = ~0ULL;
        int ar = lsm_manifest_adopt_child(&g_utxo_lst, g_cmp_inputs, g_cmp_nin, g_cmp_is_full, g_cmp_old_base, &nbase);
        if (ar < 0){
            /* keep the old manifest: its runs are all still on disk (unlink
             * was deferred), so this process stays consistent. The child's
             * output is an orphan; drop it now rather than at next boot.
             *
             * UTX-5: this unlink is only safe because lsm_manifest_adopt_child
             * publishes BEFORE committing the union to memory. On any non-zero
             * return -- reconciliation mismatch or a failed publish alike --
             * g_utxo_lst still names the input runs and has never named
             * g_cmp_child_run, so removing it cannot strand a manifest entry.
             * When the order was the other way round this line deleted a run
             * the in-memory manifest was actively pointing at. */
            unlink_run(g_cmp_child_run); unlink(LSM_MANIFEST_CHILD);
            fprintf(stderr, "[utxo_live] background compaction finished in %.1fs but its manifest did not reconcile with ours -- discarded (run %lu), old run set kept\n",
                    secs, (unsigned long)g_cmp_child_run);
        } else {
            lsm_mm_invalidate_all();
            int gone = 0;
            /* STO-D (formal/storage, 2026-10-23): the inputs go only once the
             * manifest that drops them is durable. ar = 1: its directory
             * fsync failed, a power loss may bring back the manifest that
             * names them, so they stay -- orphans to the boot sweep, which
             * makes the manifest durable before it unlinks anything. */
            if (ar == 0){
                for (int i = 0; i < g_cmp_nin; i++) if (!manifest_names(g_cmp_inputs[i])){ unlink_run(g_cmp_inputs[i]); gone++; }
            } else
                fprintf(stderr, "[utxo_live] WARNING: fsync of the chain directory after the merge's manifest failed (%s): its %d input run(s) stay on disk until the next boot's sweep\n",
                        strerror(errno), g_cmp_nin);
            long interim = (long)g_utxo_lst.manifest_n - ((long)g_cmp_n_before - g_cmp_nin + 1);   /* runs flushed since fork */
            fprintf(stderr, "[utxo_live] compaction done in %.1fs (%s; started at height %ld): manifest_n %lu -> %lu, merged into run %lu, %ld flushed meanwhile, %d input run(s) unlinked; apply never waited; %lu merge(s) deferred so far\n",
                    secs, g_cmp_desc, g_cmp_height, (unsigned long)g_cmp_n_before, (unsigned long)g_utxo_lst.manifest_n, (unsigned long)g_cmp_child_run, interim, gone, g_cmp_deferred);
        }
    } else {
        unlink_run(g_cmp_child_run); unlink(LSM_MANIFEST_CHILD);
        fprintf(stderr, "[utxo_live] background compaction FAILED after %.1fs (%s %d) -- manifest unchanged, partial run %lu removed\n",
                secs, WIFSIGNALED(st) ? "signal" : "status", WIFSIGNALED(st) ? WTERMSIG(st) : WEXITSTATUS(st), (unsigned long)g_cmp_child_run);
    }
    g_cmp_pid = 0;
    child_sig_release();
}
static void compact_poll(void){
    if (!g_cmp_pid) return;
    int st; pid_t r = waitpid(g_cmp_pid, &st, WNOHANG);
    if (r == g_cmp_pid) compact_adopt(st);
}
/* mac_flush's gate: a flush is about to rewrite the manifest. It no longer
 * waits for anything -- run numbers are reserved, adoption reconciles -- it
 * just adopts a finished child first so the flush builds on the merged set. */
static u64 g_bench_flush_ops = 0;   /* bmc.benchlog: puts+dels the flushing memtable held (op_count before the flush resets it) */
static u64 clock_ns(void);
static u64 g_gate_ns;                  /* the last compaction gate's time (the freeze's [bench] line splits it out) */
static void compact_flush_hook(void){
    u64 t0 = clock_ns();
    if (g_tm_on){ g_tm_flush_t0 = tm_now(); g_tm_flush_armed = 1; }   /* step-0 timing: the flush starts here */
    g_bench_flush_ops = g_utxo_lst.op_count;
    compact_poll();
    fz_poll();
    g_gate_ns = clock_ns() - t0;
}
/* Leveled: which runs to merge, by size ratio (lsm_compact_pick). Sizes come
 * from the run files themselves. Returns k, sets *lo. */
/* Byte budget for the mapped run files: 45% of MemTotal by default (the
 * memtable mapping, the flush scratch and the rest of the box need the
 * other half), overridable for tests. 0 = off. */
static u64 g_run_budget = ~0ULL;
u64 utxo_live_run_budget(void){
    if (g_run_budget != ~0ULL) return g_run_budget;
    u64 kb = 0;
#ifdef __APPLE__
    /* bmc_osx: /proc/meminfo is Linux-only. With kb=0 the budget came out 0
     * and lsm_compact_pick_budget treated EVERY run as over budget -- a
     * near-full background compaction forked on practically every flush,
     * which is how the first testnet4 IBD walked into the 2026-09-01
     * incident class (store answered two different things right after a
     * flush). hw.memsize is the same number in bytes. */
    size_t sz = sizeof kb;
    if (sysctlbyname("hw.memsize", &kb, &sz, NULL, 0) != 0) kb = 0;
    kb /= 1024;
#else
    FILE* f = fopen("/proc/meminfo", "r");
    if (f){ char line[128]; while (fgets(line, sizeof line, f)) if (!strncmp(line, "MemTotal:", 9)){ kb = strtoull(line + 9, NULL, 10); break; } fclose(f); }
#endif
    /* 35%, not 45%: on the 63 GB box the worker itself holds ~16 GB of anonymous
     * flush scratch plus the file-backed memtable, and at 25.7 GB of runs (4 runs)
     * lookups were already faulting from disk (2026-09-01 18:09, 3-12 blk/s). */
    g_run_budget = kb ? kb * 1024 / 100 * 35 : 0;
    return g_run_budget;
}
void utxo_live_set_run_budget(unsigned long long bytes){ g_run_budget = bytes; }
/* *over_budget = the run files' total is past the run budget (the bytes, not
 * the count: the deferral below must see it at any run count -- see there) */
static long compact_pick_now(long* lo, int* over_budget){
    *over_budget = 0;
    long n = (long)g_utxo_lst.manifest_n;
    if (n < 2) return 0;
    static uint64_t sizes[256];
    if (n > 256) n = 256;
    const unsigned char* e = (const unsigned char*)g_utxo_lst.manifest_buf;
    for (long i = 0; i < n; i++){
        u64 r; memcpy(&r, e + i*16 + 8, 8);
        char nm[64]; snprintf(nm, sizeof nm, "utxo_run_%06u.dat", (unsigned)r);
        struct stat sb; sizes[i] = stat(nm, &sb) == 0 ? (u64)sb.st_size : 0;
    }
    u64 budget = utxo_live_run_budget();
    long k = lsm_compact_pick_budget(sizes, n, utxo_live_compact_threshold(), 64, budget, lo);
    u64 total = 0; for (long i = 0; i < n; i++) total += sizes[i];
    *over_budget = budget && total > budget;
    if (k && n < utxo_live_compact_threshold()){
        static long announced = -1;
        if (announced != n){ announced = n;
            fprintf(stderr, "[utxo_live] run files total %.1f GB > budget %.1f GB (35%% of RAM) -- compacting %ld of %ld runs below the count threshold\n",
                    (double)total / 1e9, (double)budget / 1e9, k, n); }
    }
    return k;
}
static long g_cmp_lo = 0;
static long g_apply_lag = 0;            /* archive tip minus the applied height, set by the catch-up loop (2026-09-09) */
static int g_cmp_defer_logged = 0;
unsigned long utxo_live_compactions_deferred(void){ return g_cmp_deferred; }
static int compact_start_async(long height, const char* why){
    if (g_cmp_pid) return 0;
    long lo = 0; int over_budget = 0;
    long k = compact_pick_now(&lo, &over_budget);
    if (k == 0) return 0;
    /* 2026-09-09: while the apply is behind the download the disk is the
     * apply's; a merge waits, up to a ceiling on the run count and never
     * when the run files are over the memory budget.
     *
     * 2026-10-08: "over the budget" was (n < thr) -- true only when the
     * count threshold had not picked, so past the count threshold the
     * budget never overrode the wait. Harmless while the bulk runs were big
     * enough to cross the budget before the count (run 41: 27 runs at
     * 46 GB); M2 halved the memtable and so each run, the count (48) came
     * first, and run 42 waited to the ceiling of 96 runs with 72.7 GB of
     * run files against a 46.3 GB budget: lookups probed up to 96 runs and
     * faulted from disk, and blocks 600k-700k took 2 h against run 41's
     * 30 min. The bytes decide now, at any run count. */
    { long n = (long)g_utxo_lst.manifest_n, thr = utxo_live_compact_threshold();
      if (compact_should_defer(g_apply_lag, n, thr, over_budget)){
          g_cmp_deferred++;
          if (!g_cmp_defer_logged){ g_cmp_defer_logged = 1;
              fprintf(stderr, "[utxo_live] merge of %ld run(s) deferred: the apply is %ld blocks behind the archive (waits under %ld runs)\n", k, g_apply_lag, thr * COMPACT_DEFER_CEILING_MULT); }
          return 0;
      }
      g_cmp_defer_logged = 0; }
    g_cmp_nin = (int)k; g_cmp_lo = lo;
    const unsigned char* e = (const unsigned char*)g_utxo_lst.manifest_buf;
    for (int i = 0; i < g_cmp_nin; i++) memcpy(&g_cmp_inputs[i], e + (lo + i)*16 + 8, 8);
    g_cmp_n_before = g_utxo_lst.manifest_n; g_cmp_height = height;
    g_cmp_old_base = lsm_manifest_persisted_live();
    child_sig_acquire();
    struct fork_rgn rg[FORK_RGN_MAX]; int nrg = fork_rgns(rg, FORK_FOR_MERGE);
    fork_rgns_advise(rg, nrg, MADV_DONTFORK);
    pid_t p = fork();
    if (p != 0){ fork_rgns_advise(rg, nrg, MADV_DOFORK); if (p > 0) fork_rgns_note(rg, nrg, FORK_FOR_MERGE); }
    if (p < 0){
        child_sig_release();
        g_cmp_fallbacks++;
        fprintf(stderr, "[utxo_live] fork for background compaction failed (%s) -- compacting inline\n", strerror(errno));
        long cr = utxo_lsm_compact_range(&g_utxo_lst, (unsigned long)lo, (unsigned long)k);
        lsm_mm_invalidate_all();                 /* ST2-9: its unlinked inputs leave every thread's mapping cache */
        fprintf(stderr, "[utxo_live] %s compact at height %ld: manifest_n=%lu -> result=%ld\n", why, height, (unsigned long)g_utxo_lst.manifest_n, cr);
        return 1;
    }
    if (p == 0){
        /* child: no stdio (a parent thread may hold its lock at fork), no
         * atexit, nothing but the merge. 2026-09-09: and it yields to the
         * apply -- nice 10 and best-effort I/O at the lowest priority (not
         * the idle class: an idle-class writer starves outright under a
         * busy apply and the merge never lands, see the 09-08 note). */
        if (g_test_child_probe) g_test_child_probe(FORK_FOR_MERGE);
        { extern int bmc_sandbox_apply_worker_ex(const char*, const char*, int, int) __attribute__((weak));
          if (bmc_sandbox_apply_worker_ex) (void)bmc_sandbox_apply_worker_ex("utxo-compact", ".", 0, 2); }
        setpriority(PRIO_PROCESS, 0, 10);
#ifndef __APPLE__
        /* macOS has no ioprio(2) and deprecated syscall(); the nice above
         * is the whole concession there (osx port, merge 2026-09-12). */
        syscall(SYS_ioprio_set, 1 /* IOPRIO_WHO_PROCESS */, 0, (2 << 13) | 7 /* best-effort, prio 7 */);
#endif
        utxo_lsm_set_flush_hook(0);
        utxo_store_set_predrain_hook(0); undo_set_discard_hook(0);
        utxo_lsm_set_defer_unlink(1);
        utxo_lsm_set_defer_publish(1);
        long cr = utxo_lsm_compact_range(&g_utxo_lst, (unsigned long)lo, (unsigned long)k);
        _exit(cr > 0 ? 0 : 2);
    }
    /* reserve the child's output number and generation: it uses the values
     * it inherited; our next flush must skip them. */
    g_cmp_child_run = g_utxo_lst.next_run_no; g_utxo_lst.next_run_no++; g_utxo_lst.next_gen++;
    g_cmp_is_full = (lo == 0 && (u64)g_cmp_nin == g_utxo_lst.manifest_n);
    g_cmp_pid = p; clock_gettime(CLOCK_MONOTONIC, &g_cmp_t0);
    /* 2026-09-08: the start is described on the completion line instead of
     * its own line (run 16: 2,720 compactions, two lines each) */
    snprintf(g_cmp_desc, sizeof g_cmp_desc, "%d run(s) [%ld..%ld) of %lu, %s, %s",
             g_cmp_nin, lo, lo + k, (unsigned long)g_utxo_lst.manifest_n, why,
             g_cmp_is_full ? "full merge" : lo == 0 ? "oldest runs" : "newest runs, tombstones kept");
    return 1;
}
/* For the daemon's shutdown path: a child mid-merge is killed, not awaited --
 * shutdown has a 90 s budget and the merge is redone next boot for free. */
void utxo_live_compact_shutdown(void){
    fz_shutdown();
    if (!g_cmp_pid) return;
    kill(g_cmp_pid, SIGKILL);
    int st; while (waitpid(g_cmp_pid, &st, 0) < 0 && errno == EINTR) {}
    fprintf(stderr, "[utxo_live] shutdown: killed background compaction pid %d (its partial run is an orphan)\n", (int)g_cmp_pid);
    g_cmp_pid = 0;
}
/* How many compactions have run in this process (for tests/status). */
int utxo_live_compaction_running(void){ return g_cmp_pid != 0; }
static long  g_applied_height = -1;
/* Height whose block is currently being applied -- the key undo records are
 * filed under. Set by apply_block_at before any walk begins. */
static long  g_apply_height = -1;
/* ---- bmc.benchlog (2026-10-04; worklog/2026-10-04-logged-ibd-runs-plan.md
 * part 2) ----------------------------------------------------------------
 * Stage timing in the log, for the logged IBD runs set against Core's
 * debug=bench. The step-0 accumulators above already time every phase of
 * every block; these lines only PRINT them, per block and per flush, so a
 * run's log carries the same split Core's "- Connect N transactions" /
 * "- Verify" / "- Flush" lines carry. Off (the default): one load and one
 * branch per block and per flush, no clock read, no format.
 *
 * Per block: tx and txin counts from apply_block_inner's Phase 0 parse
 * (txin counts the coinbase's one input, as Core's nInputs does), the
 * phases as the DIFFERENCE of the process totals across the block (a memcpy
 * of nine u64 at the block's start, the totals at its end), and the block's
 * wall from the read lap's own t0 to the compaction lap's own t1 -- no clock
 * read of its own on the normal path. Phases that land outside a block
 * (nothing between two blocks is timed) are not in any line. */
static u64 g_blk_ntx = 0, g_blk_nin = 0;
static void bench_flush_line(u64 ns){
    if (g_fz_enabled) return;              /* plan B3: the freeze and the writer's adopt print their own lines */
    /* the run just published is the manifest's last entry (a flush appends) */
    u64 bytes = 0, run_no = 0;
    if (g_utxo_lst.manifest_n > 0 && g_utxo_lst.manifest_buf){
        memcpy(&run_no, (const unsigned char*)g_utxo_lst.manifest_buf + (g_utxo_lst.manifest_n - 1) * 16 + 8, 8);
        char nm[64]; snprintf(nm, sizeof nm, "utxo_run_%06u.dat", (unsigned)run_no);
        struct stat sb; if (stat(nm, &sb) == 0) bytes = (u64)sb.st_size;
    }
    fprintf(stderr, "[bench] flush at block %ld: %.2f ms, %llu ops, run %06u %.3f MB, runs %llu, live %llu\n",
            g_apply_height, (double)ns / 1e6, (unsigned long long)g_bench_flush_ops, (unsigned)run_no,
            (double)bytes / 1e6, (unsigned long long)g_utxo_lst.manifest_n, (unsigned long long)g_utxo_lst.total_live);
}
/* ---- the flush off the applier (plan B3, 2026-10-06) -----------------------
 * A memtable flush was the applier's: sort ~30M descriptors, write a 1-2 GB
 * run with its Bloom filter and sparse index, fsync -- ~12 s inline, 109
 * times a sync (1,360 s of run 38's 13,363 applier-seconds). Now the asm's
 * threshold crossing (utxo_lsm_put/del) calls fz_hook instead of mac_flush:
 *   - utxo_lsm_freeze copies the live table and its blob prefix into a
 *     private copy (g_fz_table, sized like the live one), swaps the tombstone
 *     list with a spare, reserves the generation's gen/run numbers, records
 *     where the generation's WAL bytes end (fz_wal_end) and clears the live
 *     table -- sub-second, the applier's whole cost;
 *   - a forked writer builds the run from the copy (utxo_lsm_build_run) and
 *     exits; the parent reads through the copy meanwhile (utxo_lsm_get
 *     consults it after the live generation and before the runs);
 *   - on exit the parent adopts: the manifest entry, a publish with the
 *     persisted runs-only count moved by the frozen generation's net, then
 *     the generation's WAL bytes are RETIRED rather than truncated -- a
 *     utxo.idx checkpoint whose log_off is fz_wal_end (utxo_store_reload
 *     replays from there; the WAL keeps growing logically) and a punched
 *     hole over the dead bytes gives the space back. The WAL is never cut
 *     under a reader this way, and the live generation's bytes above
 *     fz_wal_end stay where they are.
 * One writer at a time: a threshold crossing while one runs waits for it
 * (the old inline cost, only under sustained pressure). A writer that dies
 * is replaced by an inline build from the same copy -- nothing is lost, the
 * copy is still here. Crash: before the adopt, the generation is in the WAL
 * from log_off and its run is an orphan the boot sweep removes; between the
 * manifest publish and the idx write, the generation replays over its run
 * (duplicate puts, a count the reload's recount corrects -- not a loss).
 * mac_flush's inline path (bmc.asyncflush=0, build_utxo, the tools) is
 * unchanged except that its reset also empties utxo.idx. */
extern long utxo_lsm_freeze(void* lst, void* u, void* fz);
extern long utxo_lsm_build_run(void* lst, void* u, void* tomb_buf, unsigned long long tomb_n, unsigned long long gen, unsigned long long run_no);
extern void utxo_lsm_set_freeze_hook(long (*fn)(void*, void*));
extern void utxo_lsm_fz_enable(long on);
static void*  g_fz_table = 0;          /* the copy (+168); 0 = async flush off */
static pid_t  g_fz_pid = 0;
static struct timespec g_fz_t0;
static u64    g_fz_freeze_ns = 0;      /* the applier's cost of the last freeze */
static u64    g_fz_ops = 0;            /* the ops the frozen generation held */
static long   g_fz_height = 0;
static u64    g_fz_delta = 0;          /* the frozen generation's net over the persisted runs-only count */
static int    g_fz_delta_known = 0;
static u64    g_wal_live_start = 0;    /* utxo.idx's log_off: the first byte of the unretired generations */
static int    g_fz_punch_ok = -1;      /* -1 untested, 1 the WAL's filesystem punches holes, 0 it does not */
static int    g_fz_fatal = 0;          /* an adopt failed: halts immediately */
static u64    g_min_free_bytes = 50ULL * 1024ULL * 1024ULL; /* Core 50 MiB ENOSPC guard */
void utxo_live_set_min_free_bytes(u64 bytes){ g_min_free_bytes = bytes; }
static int utxo_live_disk_space_ok(void){
    if (g_min_free_bytes == 0) return 1;
    struct statfs sf;
    if (statfs(".", &sf) != 0){
        if (errno == ENOSYS) return 1;
        return 1;
    }
    u64 bsz = (u64)sf.f_bsize;
    u64 bavail = (u64)sf.f_bavail;
    if (bsz == 0) return 1;
    u64 avail = (bavail > (~0ULL) / bsz) ? (~0ULL) : (bavail * bsz);
    if (avail < g_min_free_bytes){
        fprintf(stderr, "[utxo_live] FATAL: insufficient disk space (%llu bytes free < %llu MiB safety floor) -- halting cleanly\n",
                (unsigned long long)avail, (unsigned long long)(g_min_free_bytes >> 20));
        g_halted = 1;
        return 0;
    }
    return 1;
}
static int    g_fz_dir_unsynced = 0;   /* STO-D: a manifest was renamed, its directory fsync failed (see fz_retire_wal) */
static unsigned long g_fz_count = 0, g_fz_waits = 0, g_fz_inline = 0, g_fz_bytes_retired = 0;
#define FZ_FALLOC_KEEP_SIZE  0x01      /* linux/falloc.h: FALLOC_FL_KEEP_SIZE */
#define FZ_FALLOC_PUNCH_HOLE 0x02      /* FALLOC_FL_PUNCH_HOLE (needs KEEP_SIZE) -- by raw syscall, as the ioprio call above, so no feature macro is needed */
#ifdef __APPLE__
/* bmc_osx: F_PUNCHHOLE wants whole filesystem blocks, so the range shrinks
 * inward to them: only retired bytes are ever zeroed, and a partial block at
 * either end keeps its space until a later retire covers it. */
static int fz_punch(int fd, u64 off, u64 len){
    struct statfs sf; u64 bs = 4096;
    if (fstatfs(fd, &sf) == 0 && sf.f_bsize >= 512) bs = (u64)sf.f_bsize;
    u64 a = (off + bs - 1) / bs * bs, e = (off + len) / bs * bs;
    if (e <= a) return 0;
    struct fpunchhole ph; memset(&ph, 0, sizeof ph);
    ph.fp_offset = (off_t)a; ph.fp_length = (off_t)(e - a);
    return fcntl(fd, F_PUNCHHOLE, &ph);
}
#else
static int fz_punch(int fd, u64 off, u64 len){
    return (int)syscall(SYS_fallocate, fd, FZ_FALLOC_PUNCH_HOLE | FZ_FALLOC_KEEP_SIZE, (off_t)off, (off_t)len);
}
#endif
static u64 clock_ns(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (u64)t.tv_sec * 1000000000ULL + (u64)t.tv_nsec; }

/* retire the frozen generation's WAL bytes: utxo.idx {log_off = fz_wal_end,
 * n = 0} (tmp + fsync + rename + dir fsync), the asm's idx fd repointed at
 * the file now on disk (mac_flush's reset truncates THAT fd), the dead
 * range punched out. Every failure here is a warning: the worst outcome is
 * a replay of bytes the run also holds. */
static void fz_retire_wal(void){
    u64 off = g_utxo_lst.fz_wal_end;
    /* STO-D (formal/storage, 2026-10-23): the generations retired here must
     * be in a run a durable manifest names. When the directory fsync after
     * the manifest's rename failed, it is retried here, and while it fails
     * nothing is retired: the next call (the next adopt, or one with nothing
     * to publish) retires these generations with its own. */
    if (g_fz_dir_unsynced){
        if (lsm_dir_sync() != 0){
            fprintf(stderr, "[utxo_live] WARNING: fsync of the chain directory failed again (%s): utxo.idx keeps its log_off, the unretired generations replay on the next boot (duplicates, not a loss)\n", strerror(errno));
            return;
        }
        g_fz_dir_unsynced = 0;
    }
    /* STO-E (formal/storage, 2026-10-23): utxo.idx below names a log_off,
     * and a reload writes at the WAL's physical end. Without this fsync the
     * WAL's durable length could be below log_off after a power loss, and
     * every record appended after that boot landed below log_off, where no
     * later reload reads it -- a silently wrong set. Durable WAL first, then
     * the offset into it (Core never lets a coins-DB marker run ahead of its
     * data). One fsync per adopted flush, of bytes written since the last
     * checkpoint. A failure keeps the old log_off: the generation replays
     * over its own run on the next boot (duplicates, not a loss). */
    if (g_utxo_lst.log_fd >= 0 && bmc_fsync_durable((int)g_utxo_lst.log_fd) != 0){
        fprintf(stderr, "[utxo_live] WARNING: fsync of the WAL before retiring its generation failed (%s): utxo.idx keeps its log_off, the retired generation replays on the next boot (duplicates, not a loss)\n", strerror(errno));
        return;
    }
    unsigned char h[20]; u32 magic = 0x55545849u; u64 n = 0;      /* "UTXI", bitcoin_utxo_store.asm's MAGIC_IDX */
    memcpy(h, &magic, 4); memcpy(h + 4, &off, 8); memcpy(h + 12, &n, 8);
    int fd = open("utxo.idx.tmp", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0 || write(fd, h, 20) != 20 || bmc_fsync_durable(fd) != 0){
        int e = errno; if (fd >= 0) close(fd); unlink("utxo.idx.tmp");
        fprintf(stderr, "[utxo_live] WARNING: could not write utxo.idx (%s): the retired generation replays on the next boot (duplicates, not a loss)\n", strerror(e));
        return;
    }
    close(fd);
    if (rename("utxo.idx.tmp", "utxo.idx") != 0){
        fprintf(stderr, "[utxo_live] WARNING: rename utxo.idx.tmp -> utxo.idx failed (%s)\n", strerror(errno)); unlink("utxo.idx.tmp"); return;
    }
    /* STO-D (formal/storage, 2026-10-23): this result was ignored, and the
     * punch below frees the bytes the OLD log_off points at. The punch is the
     * WAL's own metadata, durable at its next fsync; the rename is durable
     * only at a directory fsync. With the fsync failed, a power loss could
     * keep the hole and the old utxo.idx: the reload would start at zeros,
     * stop there and truncate the live generation behind them. So no punch
     * until a rename is known durable: the next retire punches the whole
     * range (g_wal_live_start stays). */
    int dir_ok = lsm_dir_sync() == 0;
    if (!dir_ok)
        fprintf(stderr, "[utxo_live] WARNING: fsync of the chain directory after the utxo.idx rename failed (%s): the retired WAL bytes keep their disk space until the next retire\n", strerror(errno));
    { int nfd = open("utxo.idx", O_RDWR); if (nfd >= 0){ if (g_utxo_lst.idx_fd >= 0) close((int)g_utxo_lst.idx_fd); g_utxo_lst.idx_fd = nfd; } }
    g_utxo_lst.ckpt_log_off = off; g_utxo_lst.ckpt_n = 0;
    if (!dir_ok) return;
    if (off > g_wal_live_start && g_fz_punch_ok != 0){
        if (fz_punch((int)g_utxo_lst.log_fd, g_wal_live_start, off - g_wal_live_start) == 0){
            g_fz_punch_ok = 1; g_fz_bytes_retired += (unsigned long)(off - g_wal_live_start);
        } else {
            fprintf(stderr, "[utxo_live] WARNING: fallocate(PUNCH_HOLE) on utxo.dat failed (%s): retired WAL generations keep their disk space until an inline flush truncates the log\n", strerror(errno));
            g_fz_punch_ok = 0;
        }
    }
    g_wal_live_start = off;
}
/* The frozen copy keeps its pages between flushes (2026-10-09). Plan M2
 * gave them back at every adopt (MADV_DONTNEED), so each freeze faulted
 * ~3 GB of fresh huge pages under its copy, and on a box whose memory is
 * page cache those faults compact memory first: a freeze took 2.4 s
 * (run 45: 231 of them, 554 s on the applier) where the copy itself is
 * ~0.2 s. Measured on the 10-09 diagnostic sync: two freezes, 1,531
 * huge-page faults, 1,742 direct-compaction stalls. Holding the pages
 * costs no peak -- live + frozen are both counted in the dbcache budget
 * (half each) and both are resident at every freeze anyway -- only the
 * mean between flushes. */
/* the parent's half, once the writer is gone. how: 1 = it wrote the run,
 * 2 = it had nothing to write, 0 = it failed or was lost (build inline). */
static void fz_adopt(int how){
    double secs; { struct timespec t1; clock_gettime(CLOCK_MONOTONIC, &t1); secs = (t1.tv_sec - g_fz_t0.tv_sec) + (t1.tv_nsec - g_fz_t0.tv_nsec) / 1e9; }
    if (g_fz_pid){ g_fz_pid = 0; child_sig_release(); }
    if (how == 0){
        g_fz_inline++;
        fprintf(stderr, "[utxo_live] WARNING: the flush writer for run %lu failed after %.1fs -- writing it inline from the frozen copy\n",
                (unsigned long)g_utxo_lst.fz_run_no, secs);
        unlink_run(g_utxo_lst.fz_run_no);
        long r = utxo_lsm_build_run(&g_utxo_lst, g_utxo_lst.fz_u, g_utxo_lst.fz_tomb_buf, g_utxo_lst.fz_tomb_n, g_utxo_lst.fz_gen, g_utxo_lst.fz_run_no);
        if (r < 0){ g_fz_fatal = 1; g_halted = 1; fprintf(stderr, "[utxo_live] FATAL: the inline build of run %lu failed too -- halting immediately\n", (unsigned long)g_utxo_lst.fz_run_no); return; }
        how = r == 1 ? 1 : 2;
    }
    if (how == 1){
        if (g_utxo_lst.manifest_n >= g_utxo_lst.manifest_cap){ g_fz_fatal = 1; fprintf(stderr, "[utxo_live] FATAL: manifest full at the adopt of run %lu\n", (unsigned long)g_utxo_lst.fz_run_no); return; }
        if (lsm_run_seal_crc32c(g_utxo_lst.fz_run_no) != 0){
            g_fz_fatal = 1; g_halted = 1;
            fprintf(stderr, "[utxo_live] FATAL: could not seal CRC32C trailer for run %lu (%s) -- halting\n",
                    (unsigned long)g_utxo_lst.fz_run_no, strerror(errno));
            return;
        }
        unsigned char* e = (unsigned char*)g_utxo_lst.manifest_buf + g_utxo_lst.manifest_n * 16;
        memcpy(e, &g_utxo_lst.fz_gen, 8); memcpy(e + 8, &g_utxo_lst.fz_run_no, 8);
        g_utxo_lst.manifest_n++;
        u64 base = lsm_manifest_persisted_live();
        u64 persist = (base != ~0ULL && g_fz_delta_known) ? base + g_fz_delta : ~0ULL;
        int pr = lsm_manifest_publish(&g_utxo_lst, persist);
        if (pr < 0){
            g_utxo_lst.manifest_n--; g_fz_fatal = 1; g_halted = 1;
            fprintf(stderr, "[utxo_live] FATAL: could not publish the manifest with run %lu (%s) -- halting immediately\n", (unsigned long)g_utxo_lst.fz_run_no, strerror(errno));
            return;
        }
        /* STO-D (formal/storage, 2026-10-23): the manifest is renamed but its
         * directory fsync failed (this result was ignored). Retiring the WAL
         * on top of it would let a power loss keep the utxo.idx rename and
         * lose this one: the generation in no named run and past log_off.
         * fz_retire_wal retries the directory fsync first and keeps the old
         * log_off if that fails too (a replay over the run, not a loss). */
        if (pr == 1){
            g_fz_dir_unsynced = 1;
            fprintf(stderr, "[utxo_live] WARNING: fsync of the chain directory after the manifest with run %lu failed (%s): retrying it before the WAL generation is retired\n",
                    (unsigned long)g_utxo_lst.fz_run_no, strerror(errno));
        } else g_fz_dir_unsynced = 0;
    }
    fz_retire_wal();
    g_utxo_lst.fz_active = 0; g_utxo_lst.fz_tomb_n = 0;
    g_fz_count++;
    if (g_cfg.benchlog){
        u64 bytes = 0; char nm[64]; snprintf(nm, sizeof nm, "utxo_run_%06u.dat", (unsigned)g_utxo_lst.fz_run_no);
        struct stat sb; if (how == 1 && stat(nm, &sb) == 0) bytes = (u64)sb.st_size;
        fprintf(stderr, "[bench] flush at block %ld: %.2f ms, %llu ops, run %06u %.3f MB, runs %llu, live %llu (async: writer %.1f s, frozen at block %ld, waits %lu, inline %lu)\n",
                g_apply_height, (double)g_fz_freeze_ns / 1e6, (unsigned long long)g_fz_ops, (unsigned)g_utxo_lst.fz_run_no,
                (double)bytes / 1e6, (unsigned long long)g_utxo_lst.manifest_n, (unsigned long long)g_utxo_lst.total_live,
                secs, g_fz_height, g_fz_waits, g_fz_inline);
    }
}
static int fz_status_how(int st){ return WIFEXITED(st) ? (WEXITSTATUS(st) == 0 ? 1 : WEXITSTATUS(st) == 3 ? 2 : 0) : 0; }
static void fz_poll(void){
    if (!g_fz_pid) return;
    int st; pid_t r = waitpid(g_fz_pid, &st, WNOHANG);
    if (r == g_fz_pid) fz_adopt(fz_status_how(st));
    else if (r < 0 && errno != EINTR) fz_adopt(0);          /* lost (ECHILD): the run is rebuilt inline */
}
/* The worker's idle rotation calls this between catch-up passes (main.c),
 * so a writer or compaction child that has exited is adopted within a
 * rotation (~200 ms) whatever the catch-up's retry backoff is doing. Both
 * polls are WNOHANG on their own pid and return at once with no child. */
void utxo_live_bg_poll(void){ compact_poll(); fz_poll(); }
static void fz_wait(void){
    if (!g_fz_pid) return;
    int st; pid_t r;
    while ((r = waitpid(g_fz_pid, &st, 0)) < 0 && errno == EINTR) {}
    fz_adopt(r == g_fz_pid ? fz_status_how(st) : 0);
}
void utxo_live_flush_wait(void){ fz_wait(); }
/* utxo_lsm_put/del's threshold crossing (bitcoin_utxo_lsm.asm's mac_freeze_hook): -1 is a flush error to the caller */
static u64 g_fz_part_ns[4];            /* the last freeze in parts: the asm freeze (gate, WAL drain, copy, clear), DONTFORK, fork, DOFORK */
static long fz_hook(void* lst, void* u){
    if (g_fz_fatal) return -1;
    if (g_fz_pid){ g_fz_waits++; fz_wait(); if (g_fz_fatal) return -1; }
    u64 t0 = clock_ns();
    g_fz_ops = g_utxo_lst.op_count; g_fz_height = g_apply_height;
    { u64 base = lsm_manifest_persisted_live(); g_fz_delta_known = (base != ~0ULL); g_fz_delta = g_fz_delta_known ? g_utxo_lst.total_live - base : 0; }
    long r = utxo_lsm_freeze(lst, u, g_fz_table);      /* the compaction gate runs inside it first, as in mac_flush */
    if (r < 0) return -1;
    if (r == 0) return 1;                               /* nothing to flush: the ops netted to an empty generation */
    u64 t1 = clock_ns();
    child_sig_acquire();
    struct fork_rgn rg[FORK_RGN_MAX]; int nrg = fork_rgns(rg, FORK_FOR_WRITER);
    fork_rgns_advise(rg, nrg, MADV_DONTFORK);
    u64 t2 = clock_ns();
    pid_t p = fork();
    u64 t3 = clock_ns();
    if (p != 0){ fork_rgns_advise(rg, nrg, MADV_DOFORK); if (p > 0) fork_rgns_note(rg, nrg, FORK_FOR_WRITER); }
    g_fz_part_ns[0] = t1 - t0; g_fz_part_ns[1] = t2 - t1; g_fz_part_ns[2] = t3 - t2; g_fz_part_ns[3] = clock_ns() - t3;
    if (p < 0){
        child_sig_release(); g_fz_inline++;
        fprintf(stderr, "[utxo_live] fork for the flush writer failed (%s) -- writing run %lu inline\n", strerror(errno), (unsigned long)g_utxo_lst.fz_run_no);
        clock_gettime(CLOCK_MONOTONIC, &g_fz_t0);
        fz_adopt(0);
        g_fz_freeze_ns = clock_ns() - t0;
        return g_fz_fatal ? -1 : 1;
    }
    if (p == 0){
        /* the writer: no stdio, no hooks, the run from the copy, then gone */
        if (g_test_child_probe) g_test_child_probe(FORK_FOR_WRITER);
        { extern int bmc_sandbox_apply_worker_ex(const char*, const char*, int, int) __attribute__((weak));
          if (bmc_sandbox_apply_worker_ex) (void)bmc_sandbox_apply_worker_ex("utxo-flush", ".", 0, 2); }
        utxo_lsm_set_flush_hook(0); utxo_lsm_set_freeze_hook(0);
        utxo_store_set_predrain_hook(0); undo_set_discard_hook(0);
        long cr = utxo_lsm_build_run(lst, g_utxo_lst.fz_u, g_utxo_lst.fz_tomb_buf, g_utxo_lst.fz_tomb_n, g_utxo_lst.fz_gen, g_utxo_lst.fz_run_no);
        _exit(cr == 1 ? 0 : cr == 0 ? 3 : 2);
    }
    g_fz_pid = p; clock_gettime(CLOCK_MONOTONIC, &g_fz_t0);
    g_fz_freeze_ns = clock_ns() - t0;
    if (g_cfg.benchlog)
        fprintf(stderr, "[bench] freeze at block %ld: %.2f ms, %llu ops, gen %llu run %06u -> writer pid %d (drain+copy %.0f ms, gate %.0f, fork %.0f)\n",
                g_apply_height, (double)g_fz_freeze_ns / 1e6, (unsigned long long)g_fz_ops,
                (unsigned long long)g_utxo_lst.fz_gen, (unsigned)g_utxo_lst.fz_run_no, (int)p,
                (g_fz_part_ns[0] - g_gate_ns) / 1e6, g_gate_ns / 1e6, (g_fz_part_ns[1] + g_fz_part_ns[2] + g_fz_part_ns[3]) / 1e6);
    return 1;
}
/* a flush that is complete when it returns: the freeze + the writer awaited (the caught-up downshift, tests, ops) */
long utxo_live_flush_now(void){
    if (g_halted || g_fz_fatal || !utxo_live_disk_space_ok()) return -1;
    if (!g_fz_enabled) return utxo_lsm_flush(&g_utxo_lst, g_utxo_table);
    if (fz_hook(&g_utxo_lst, g_utxo_table) < 0) return -1;
    fz_wait();
    return g_fz_fatal ? -1 : 1;
}
/* TEST-ONLY (B3 at the tip, tests/test_utxo_reap_at_tip): a freeze that
 * forks the writer and returns without waiting, as a threshold crossing
 * does; the outstanding writer's pid (0 = none); the adopt count. */
long utxo_live_test_freeze_nowait(void){ return g_fz_enabled ? fz_hook(&g_utxo_lst, g_utxo_table) : -1; }
int  utxo_live_test_writer_pid(void){ return (int)g_fz_pid; }
unsigned long utxo_live_test_fz_adopted(void){ return g_fz_count; }
/* TEST-ONLY (plan M2, tests/test_utxo_fork_trim): a hook the merge child and
 * the flush writer run first; the pre-M2 fork (everything inherited); a
 * background merge started without waiting and its pid; the copy itself. */
void utxo_live_test_set_child_probe(void (*fn)(int who)){ g_test_child_probe = fn; }
#ifdef __APPLE__
void utxo_live_test_set_fork_trim(int on){ (void)on; }   /* stays 0: see g_fork_trim */
#else
void utxo_live_test_set_fork_trim(int on){ g_fork_trim = on ? 1 : 0; }
#endif
int  utxo_live_test_compact_nowait(void){ return compact_start_async(g_apply_height, "test"); }
int  utxo_live_test_compact_pid(void){ return (int)g_cmp_pid; }
void utxo_live_test_set_apply_lag(long lag){ g_apply_lag = lag; }
void* utxo_live_test_fz_table(void){ return g_fz_table; }
/* the shutdown path: the writer gets its seconds (its run is adopted, so the
 * next boot replays one generation less); past 30 s it is killed and the
 * generation replays from the WAL. */
static void fz_shutdown(void){
    if (!g_fz_pid) return;
    int st; pid_t r; int waited_ms = 0;
    while ((r = waitpid(g_fz_pid, &st, WNOHANG)) == 0 && waited_ms < 30000){ usleep(100000); waited_ms += 100; }
    if (r == g_fz_pid && fz_status_how(st) != 0){ fz_adopt(fz_status_how(st)); return; }
    if (r == 0){ kill(g_fz_pid, SIGKILL); while (waitpid(g_fz_pid, &st, 0) < 0 && errno == EINTR) {} }
    fprintf(stderr, "[utxo_live] shutdown: the flush writer pid %d %s (its run is an orphan; the generation replays from the WAL)\n",
            (int)g_fz_pid, r == 0 ? "killed after 30 s" : "had failed");
    g_fz_pid = 0; child_sig_release();
}

/* the per-block line: v0 = g_tm_total at the block's start, t0/t1 its wall */
static void bench_block_line(long h, const u64* v0, const u64* p0, u64 t0, u64 t1){
    double d[TM_WALL], e[TMP_N];
    for (int k = 0; k < TM_WALL; k++) d[k] = (double)(g_tm_total[k] - v0[k]) / 1e6;
    for (int k = 0; k < TMP_N; k++) e[k] = (double)(g_tmp_total[k] - p0[k]) / 1e6;
    fprintf(stderr, "[bench] block %ld: %llu tx, %llu txin | read %.2f | idx %.2f | verify %.2f | get %.2f | put %.2f | ckpt %.2f | flush %.2f | csi %.2f | total %.2f ms | put.ins %.2f | put.get %.2f | put.undo %.2f | put.del %.2f | put.wal %.2f\n",
            h, (unsigned long long)g_blk_ntx, (unsigned long long)g_blk_nin,
            d[TM_READ], d[TM_IDX], d[TM_VERIFY], d[TM_GET], d[TM_PUT], d[TM_CKPT], d[TM_FLUSH], d[TM_CSI],
            t1 > t0 ? (double)(t1 - t0) / 1e6 : 0.0,
            e[TMP_INS], e[TMP_GET], e[TMP_UNDO], e[TMP_DEL], e[TMP_WAL]);
}
/* -assumevalid (2026-09-01): the height of the operator's assumed-valid block,
 * resolved from the HEADER chain (2026-09-07; the archive index before that,
 * see utxo_live_resolve_assumevalid) at init and, while unresolved, every
 * 1,000 blocks (-1 = none). While applying a block
 * at or below it, tx_verify's script EVALUATION is switched off -- everything
 * else (PoW, merkle, structure, every UTXO check) runs unchanged, exactly
 * Core's semantics. A submitblock dry run always evaluates scripts. */
extern void tx_verify_set_script_checks(int on);
static long g_assumevalid_height = -1;
static int  g_av_announced_end = 0;
static unsigned char g_av_hash[32];     /* the assumed-valid block's hash (wire order) */
static int  g_av_src = 0;               /* where it was found: 1 headers.dat, 2 index.dat */
extern const chainparams_t* g_chainp;
static void utxo_live_resolve_assumevalid(void){
    g_assumevalid_height = -1; g_av_src = 0;
    unsigned char want[32];
    if (g_cfg.assumevalid_mode == 2) return;                       /* assumevalid=0 */
    if (g_cfg.assumevalid_mode == 1) memcpy(want, g_cfg.assumevalid, 32);
    else {                                                          /* the chain default, as Core ships it */
        if (!g_chainp || !g_chainp->assumevalid) return;
        const char* hx = g_chainp->assumevalid;
        for (int q = 0; q < 32; q++){
            int hi = hx[2*q], lo = hx[2*q+1];
            hi = hi>='0'&&hi<='9'?hi-'0':hi>='a'&&hi<='f'?hi-'a'+10:hi-'A'+10;
            lo = lo>='0'&&lo<='9'?lo-'0':lo>='a'&&lo<='f'?lo-'a'+10:lo-'A'+10;
            want[31-q] = (unsigned char)((hi<<4)|lo);
        }
    }
    /* Core's rule: a block is assumed valid when the assumed-valid block is
     * its DESCENDANT on the header chain (and that chain's work clears
     * -minimumchainwork -- which the header phase's low-work hold already
     * guarantees for anything in headers.dat). Until 2026-09-07 this looked
     * the block up in index.dat, i.e. among STORED blocks, and in a
     * headers-first sync the assumed-valid block is one of the last stored:
     * run 16 verified every signature at height 565,000, ~70% of the
     * connect's CPU in ECDSA, for nothing. headers.dat carries the hash at
     * +80 of each 112-byte record; index.dat stays as the fallback for a
     * datadir that has blocks but no header mirror. */
    const char* src = "the header chain";
    FILE* f = fopen("headers.dat", "rb");
    if (f){
        unsigned char rec[112]; long h = 0;
        while (fread(rec, 1, 112, f) == 112){ if (!memcmp(rec + 80, want, 32)){ g_assumevalid_height = h; break; } h++; }
        fclose(f);
    }
    if (g_assumevalid_height < 0 && (f = fopen("index.dat", "rb"))){
        src = "the archive index";
        unsigned char rec[48]; long h = 0;
        while (fread(rec, 1, 48, f) == 48){ if (!memcmp(rec, want, 32)){ g_assumevalid_height = h; break; } h++; }
        fclose(f);
    }
    if (g_assumevalid_height >= 0){
        memcpy(g_av_hash, want, 32);
        g_av_src = !strcmp(src, "the header chain") ? 1 : 2;
    }
    if (g_assumevalid_height >= 0)
        fprintf(stderr, "[utxo_live] assumevalid: block found at height %ld on %s -- script evaluation skipped through its ancestors, resumed above\n", g_assumevalid_height, src);
    else
        fprintf(stderr, "[utxo_live] assumevalid: block not on the header chain yet -- every script is evaluated; re-checked every 1,000 blocks\n");
}
long utxo_live_assumevalid_resolve_now(void){ utxo_live_resolve_assumevalid(); return g_assumevalid_height; }

/* 1 = the hash recorded at `h` in `file` (records of `rec` bytes, hash at
 * `off`) is `hash`. Read per call, never cached: headers.dat is truncated
 * and re-appended on a header reorg. */
static int av_hash_at(const char* file, long rec, long off, long h, const unsigned char hash[32]){
    int fd = open(file, O_RDONLY);
    if (fd < 0) return 0;
    unsigned char got[32];
    int ok = pread(fd, got, 32, (off_t)h * rec + off) == 32 && !memcmp(got, hash, 32);
    close(fd);
    return ok;
}
/* CON-7 (audit 2026-10-23): may block (h, hash) skip script evaluation?
 *
 * Core's ConnectBlock skips scripts only for a block that is an ANCESTOR of
 * the assumed-valid block on the best header chain (pindexBestHeader->
 * GetAncestor(h) == pindex, and the assumed-valid block's own ancestor at h
 * is the block). This decided by height alone (h <= the resolved height),
 * so a block on a side branch below that height -- reconnected through a
 * reorg -- or a block applied after the header chain moved, had its
 * scripts skipped too. Now: the assumed-valid block must still sit at its
 * height on the chain it was found on, and this block's hash must be that
 * chain's hash at h, i.e. the block is its ancestor. The header chain is
 * headers.dat (112-byte records, hash at +80); the fallback for a datadir
 * with no header mirror is the archive index (48-byte records, hash at +0).
 * Core's -minimumchainwork condition holds for anything in headers.dat (the
 * header phase's low-work hold); its two-weeks-of-work-on-top condition is
 * not modelled (see the CON-7 commit). A dry run never comes here. */
/* Core's two-weeks-of-work-on-top check for assumevalid:
 * On headers.dat (112-byte records, 80-byte header at +0 with nTime at +68),
 * verify best_header_time - block_time >= 14*86400 (1,209,600s).
 * On index.dat fallback (48-byte records, no timestamps), require at least
 * 2016 blocks built on top of h (approx. 2 weeks). */
static int av_two_weeks_on_top(const char* file, long rec, long h){
    int fd = open(file, O_RDONLY);
    if (fd < 0) return 0;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < (off_t)rec){ close(fd); return 0; }
    long nrec = (long)(st.st_size / rec);
    if (nrec <= 0 || h < 0 || h >= nrec){ close(fd); return 0; }
    if (rec == 112){
        unsigned char b_t[4], tip_t[4];
        long best_h = nrec - 1;
        if (pread(fd, b_t, 4, (off_t)h * 112 + 68) != 4 ||
            pread(fd, tip_t, 4, (off_t)best_h * 112 + 68) != 4){
            close(fd);
            return 0;
        }
        close(fd);
        uint32_t blk_time  = (uint32_t)b_t[0] | ((uint32_t)b_t[1] << 8) | ((uint32_t)b_t[2] << 16) | ((uint32_t)b_t[3] << 24);
        uint32_t best_time = (uint32_t)tip_t[0] | ((uint32_t)tip_t[1] << 8) | ((uint32_t)tip_t[2] << 16) | ((uint32_t)tip_t[3] << 24);
        return ((int64_t)best_time - (int64_t)blk_time) >= (14LL * 86400LL);
    }
    close(fd);
    return (nrec - 1 - h) >= 2016;
}

int utxo_live_assumevalid_skips(long h, const unsigned char hash[32]){
    if (g_assumevalid_height < 0 || h < 0 || h > g_assumevalid_height) return 0;
    const char* file = g_av_src == 1 ? "headers.dat" : g_av_src == 2 ? "index.dat" : 0;
    if (!file) return 0;
    long rec = g_av_src == 1 ? 112 : 48, off = g_av_src == 1 ? 80 : 0;
    return av_hash_at(file, rec, off, g_assumevalid_height, g_av_hash)
        && av_hash_at(file, rec, off, h, hash)
        && av_two_weeks_on_top(file, rec, h);
}



/* Mined-transaction callback: the serve worker registers a hook that removes
 * each just-CONFIRMED txid from the shared mempool, so getblocktemplate can
 * never offer an already-mined (now double-spending) transaction. Only the
 * reorg reconnect path did this before -- the normal apply path left mined
 * txs in the pool forever (found by the mining-polish template differential:
 * bmc's pool held 11 confirmed txs Core's had dropped). NULL (tools, tests,
 * catch-up-only processes) = no-op. */
static void (*g_mined_cb)(const unsigned char txid[32]) = 0;
void utxo_live_set_mined_cb(void (*cb)(const unsigned char[32])){ g_mined_cb = cb; }
/* Undo capture master switch. ON by default: the whole point of Stage B is
 * that undo data accumulates during NORMAL operation so a reorg that shows
 * up later has something to disconnect with. Turned off only while
 * REconnecting is not a thing we do -- reconnect captures undo data too, so
 * this stays on there as well; the switch exists for one-shot batch tools
 * (daemon/build_utxo.c-style archive replays) that would otherwise write a
 * million undo files they will never read. */
static int   g_undo_enabled = 1;
/* Resumable prune cursor -- see undo_prune_from's own header comment for why
 * a plain undo_prune(tip,window) per block is not viable at mainnet depth. */
/* (the 2026-09-08 change removed the undo prune cursor: retention follows the block store) */

/* TXOQ-1 (2026-09-05 benchmark): between-block quiescent hook -- set once by
 * the download worker in main.c (txoq_service). Fires in utxo_live_catchup's
 * per-block loop right after a block is applied AND its checkpoint persisted:
 * the same kill-safe moment the TEST crash hook uses, and exactly the
 * quiescence the get()/flush() invariant requires. NULL outside the worker
 * (tests, tools) -- one pointer load per block, effectively free. */
static void (*g_utxo_apply_hook)(void) = 0;
void utxo_live_set_apply_hook(void (*fn)(void)){ g_utxo_apply_hook = fn; }

/* Re-entrancy guard (TXOQ-1): txoq_service -> utxo_live_lsm_get -> (on a run
 * miss) utxo_lsm_reload, and utxo_live_catchup itself may call reload from
 * other points. A hook reentry while a reload is already on this stack would
 * reenter the writer with a query mid-reload -- never serve a query in that
 * window; the next block boundary is ~0.1s away. One flag set/cleared around
 * the reload call below; checked by the catchup loop's hook site. */
static int g_utxo_in_reload = 0;
int  utxo_live_in_reload(void){ return g_utxo_in_reload; }

/* TEST-ONLY crash injection (default disabled, -1). When armed (>=0),
 * utxo_live_catchup's per-block loop calls _exit(1) the instant `applied`
 * (this call's own count of newly-applied blocks) reaches the armed value --
 * immediately after that block's checkpoint persist, before anything else in
 * the loop or the function's own end-of-call bookkeeping. Simulates an
 * unclean process kill partway through a batch, for
 * tests/test_utxo_catchup_crash_resume.c to prove a restart never needs to
 * re-verify an already-durably-applied block. Production code never calls
 * the setter, so this is always a no-op (one integer compare) outside tests. */
static long g_test_crash_after_applied = -1;
void utxo_live_test_set_crash_after(long n){ g_test_crash_after_applied = n; }
#define UTXO_LIVE_TEST_CRASH_HOOK(applied_count) \
    do { if (g_test_crash_after_applied >= 0 && (applied_count) == g_test_crash_after_applied) _exit(1); } while (0)

/* TEST-ONLY crash injection, second generation (2026-08-22): the hook above
 * fires AFTER a block's checkpoint persist, i.e. at the one point in the
 * per-block cycle where a kill is harmless. The production failure that
 * motivated this file's crash-recovery path (see utxo_live_recover_partial_
 * block below) was a SIGKILL landing BEFORE the persist -- after the block's
 * spends were already durable in the WAL -- so the tests need to be able to
 * die there too, and mid-block. Two more arming points:
 *   UTXO_LIVE_CRASH_BEFORE_PERSIST n : _exit(1) right after the n-th block of
 *                                      this catch-up call has fully applied
 *                                      (all puts/dels in the WAL), before its
 *                                      checkpoint is written.
 *   UTXO_LIVE_CRASH_AFTER_INPUTS   n : _exit(1) right after the n-th
 *                                      non-coinbase input seen since init
 *                                      has been captured-and-deleted --
 *                                      i.e. partway through a block.
 * Always a no-op in production (one integer compare each). */
#define UTXO_LIVE_CRASH_BEFORE_PERSIST 1
#define UTXO_LIVE_CRASH_AFTER_INPUTS   2
static int  g_test_crash_mode = 0;
static long g_test_crash_n = -1;
static long g_test_input_count = 0;
void utxo_live_test_set_crash(int mode, long n){ g_test_crash_mode = mode; g_test_crash_n = n; }
#define UTXO_LIVE_TEST_CRASH_AT(mode_, count_) \
    do { if (g_test_crash_mode == (mode_) && (count_) == g_test_crash_n) _exit(1); } while (0)

/* Shutdown flag, registered by the process that owns the signal handler
 * (daemon/main.c's download worker: utxo_live_set_shutdown_flag(&g_shutdown_
 * requested)). utxo_live_catchup polls it after every block. Until
 * 2026-08-22 nothing in this file ever looked at the flag: a from-scratch
 * replay is one multi-hour utxo_live_catchup call, so SIGTERM just set a
 * bit nobody read, systemd's TimeoutStopSec (90s) expired on every single
 * stop/restart during bulk catch-up, and the worker was SIGKILLed mid-block
 * -- which is what created the checkpoint-lag window that the recovery path
 * below now also closes from the other side. A pointer rather than an
 * extern keeps this file free of main.c internals (tests register their own
 * flag). */
static const volatile sig_atomic_t* g_shutdown_flag = 0;
void utxo_live_set_shutdown_flag(const volatile sig_atomic_t* flag){ g_shutdown_flag = flag; }
static inline int shutdown_requested(void){ return g_shutdown_flag && *g_shutdown_flag; }

/* One-shot per process lifetime (reset by init/close): has the
 * partially-applied-block check run yet? */
static int g_recovery_checked = 0;
static long g_recovery_result = 0;   /* utxo_live_recover_partial_block's verdict, once */

/* The WAL bytes a reload would replay: daemon/utxo_wal_tail.h (shared with
 * tx_accept.c's snapshot sizing since 2026-11-07). */
#include "utxo_wal_tail.h"
static void* mmap_file(const char* path, u64 size){
    int fd = open(path, O_RDWR | O_CREAT, 0644);
    if (fd < 0) { fprintf(stderr, "[utxo_live] open(%s) failed: %s\n", path, strerror(errno)); return 0; }
    if (ftruncate(fd, (off_t)size) != 0) { fprintf(stderr, "[utxo_live] ftruncate(%s,%lu) failed: %s\n", path, size, strerror(errno)); close(fd); return 0; }
    void* p = mmap(0, size, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd); /* mapping stays valid after close */
    if (p == MAP_FAILED) { fprintf(stderr, "[utxo_live] mmap(%s,%lu) failed: %s\n", path, size, strerror(errno)); return 0; }
    return p;
}
/* B11 (2026-10-07): the live memtable in ANONYMOUS memory, the file kept.
 * Three runs of the same put code read 4,994 / 5,661 / 7,135 s of put
 * (runs 38 / 39 / 40), the extra time waited for, not computed, and the
 * table and blob were MAP_SHARED file mappings: every insert dirtied a
 * file page the kernel wrote back and could reclaim (utxo_init's marking
 * of 2^25 slots and each freeze's clear dirtied the whole 1.6 GB table
 * again), and a file-backed mapping gets no transparent huge pages, so a
 * random-access table of 1.6 GB paid a TLB miss per probe
 * (tests/bench_utxo_probe measures that share). Nothing reads the table
 * or blob file back: the boot and every tool rebuild their view by
 * utxo_lsm_reload (a WAL replay) into their own anonymous tables -- with
 * two exceptions the file is kept for. The tools derive the slot count
 * and the blob cap from the FILE SIZES (utxo_probe_one, utxo_dump_keys,
 * utxo_repair_del, utxo_setinfo), so the file is still created and sized.
 * And the tx-validation snapshot (tx_accept.c) cross-checks its replay
 * against the writer's live count, the first qword of the table: so the
 * table's first page IS the file's first page, mapped MAP_SHARED|MAP_FIXED
 * over the anonymous region -- the 40-byte header (count, mask, blob
 * pointer, blob cap, fill) and the first 84 slots stay visible to other
 * processes, everything else is private, huge-page eligible, never
 * written back. bmc.memtableanon=0 restores the file mappings. */
static void* mmap_anon_kept_file(const char* path, u64 size, int header_page){
    int fd = open(path, O_RDWR | O_CREAT, 0644);
    if (fd < 0) { fprintf(stderr, "[utxo_live] open(%s) failed: %s\n", path, strerror(errno)); return 0; }
    if (ftruncate(fd, (off_t)size) != 0) { fprintf(stderr, "[utxo_live] ftruncate(%s,%lu) failed: %s\n", path, size, strerror(errno)); close(fd); return 0; }
    void* p = mmap(0, size, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE, -1, 0);
    if (p == MAP_FAILED) { fprintf(stderr, "[utxo_live] mmap(anon %s,%lu) failed: %s\n", path, size, strerror(errno)); close(fd); return 0; }
#ifdef MADV_HUGEPAGE
    madvise(p, size, MADV_HUGEPAGE);
#endif
    if (header_page && size >= 4096){
        void* h = mmap(p, 4096, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_FIXED, fd, 0);
        if (h == MAP_FAILED) { fprintf(stderr, "[utxo_live] mmap(header page of %s) failed: %s\n", path, strerror(errno)); munmap(p, size); close(fd); return 0; }
    }
    close(fd);
    return p;
}
