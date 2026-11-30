/* asm/daemon/main_lock.h -- extracted from daemon/main.c (v0.3.0 modularization)
 * Datadir lock holder scanning (Darwin libproc / Linux /proc+kcmp) and shutdown wait. */
#ifndef KCMP_FILE
#define KCMP_FILE 0
#endif
static int datadir_lock_fd;              /* defined (= -1) with datadir_lock_acquire below */
#define LOCK_HOLDERS_MAX 64
typedef struct { int pid; int tid; unsigned long long start; char comm[20]; } lock_holder_t;
#ifdef __APPLE__
/* ---- Darwin (osx port, 2026-09 merge): no /proc, no kcmp. The fd tables
 * are read through libproc; where Linux compares open file descriptions
 * (kcmp KCMP_FILE) the inode alone decides -- the conservative fallback
 * this code already documents. The /proc-only exit-pending window
 * (exit_files before the flock release) has no equivalent here -- a
 * Darwin close releases the lock at the close -- so proc_exit_pending is
 * 0, and our own download worker is tracked portably (waitpid + kill(0))
 * in shutdown_wait_lock_released. ---- */
static void proc_comm(int pid, char* out, size_t cap){
    char p[PROC_PIDPATHINFO_SIZE];
    if (proc_pidpath((pid_t)pid, p, sizeof p) <= 0){ snprintf(out, cap, "?"); return; }
    char* sl = strrchr(p, '/');
    snprintf(out, cap, "%s", sl ? sl + 1 : p);
}
static unsigned long long darwin_pid_start(int pid){
    struct proc_bsdinfo b;
    if (proc_pidinfo((pid_t)pid, PROC_PIDTBSDINFO, 0, &b, sizeof b) != (int)sizeof b) return 0;
    return (unsigned long long)b.pbi_start_tvsec;
}
static int proc_exit_pending(int pid, unsigned long long start){
    (void)pid; (void)start;
    return 0;                            /* see block comment above */
}
/* Every process other than this one with an fd on the file `lockfd` is
 * open on: libproc PROC_PIDLISTFDS + PROC_PIDFDVNODEPATHINFO, matched by
 * dev+ino. match_ofd is not implementable without kcmp, so a NEW instance
 * waiting on .lock is reported too -- conservative, bounded. */
static int lock_holders_scan(int lockfd, int match_ofd, lock_holder_t* out, int cap){
    (void)match_ofd;
    struct stat ls;
    if (fstat(lockfd, &ls) != 0) return 0;
    int self = (int)getpid(), n = 0;
    int mib[3] = { CTL_KERN, KERN_PROC, KERN_PROC_ALL };
    size_t sz = 0;
    if (sysctl(mib, 3, NULL, &sz, NULL, 0) != 0 || sz == 0) return 0;
    sz += 16 * sizeof(struct kinfo_proc);          /* processes born since the sizing call */
    struct kinfo_proc* kp = malloc(sz);
    if (!kp) return 0;
    if (sysctl(mib, 3, kp, &sz, NULL, 0) != 0){ free(kp); return 0; }
    int np = (int)(sz / sizeof(struct kinfo_proc));
    for (int i = 0; i < np && n < cap; i++){
        int pid = (int)kp[i].kp_proc.p_pid;
        if (pid <= 0 || pid == self) continue;
        int nf = proc_pidinfo((pid_t)pid, PROC_PIDLISTFDS, 0, 0, 0);
        if (nf <= 0 || nf % (int)sizeof(struct proc_fdinfo) != 0) continue;
        struct proc_fdinfo* fds = malloc((size_t)nf);
        if (!fds) continue;
        if (proc_pidinfo((pid_t)pid, PROC_PIDLISTFDS, 0, fds, (size_t)nf) != nf){ free(fds); continue; }
        int hit = 0;
        for (int k = 0; k < nf / (int)sizeof(struct proc_fdinfo) && !hit; k++){
            if (fds[k].proc_fdtype != PROX_FDTYPE_VNODE) continue;
            struct vnode_fdinfowithpath vi;
            if (proc_pidfdinfo((pid_t)pid, fds[k].proc_fd, PROC_PIDFDVNODEPATHINFO, &vi, sizeof vi) != (int)sizeof vi) continue;
            if (vi.pvip.vip_vi.vi_stat.vst_dev == ls.st_dev && vi.pvip.vip_vi.vi_stat.vst_ino == ls.st_ino) hit = 1;
        }
        free(fds);
        if (!hit) continue;
        out[n].pid = out[n].tid = pid;
        out[n].start = darwin_pid_start(pid);
        proc_comm(pid, out[n].comm, sizeof out[n].comm);
        n++;
    }
    free(kp);
    return n;
}
#else
static void proc_comm(int pid, char* out, size_t cap){
    char p[64]; snprintf(p, sizeof p, "/proc/%d/comm", pid);
    int fd = open(p, O_RDONLY); ssize_t n = fd >= 0 ? read(fd, out, cap - 1) : -1;
    if (fd >= 0) close(fd);
    if (n <= 0){ snprintf(out, cap, "?"); return; }
    out[n] = 0; if (n > 0 && out[n-1] == '\n') out[n-1] = 0;
}
/* A /proc .../stat file's state, flags and start time (fields 3, 9, 22).
 * comm may contain spaces and ')': parse after the LAST ')'. 1 = read. */
static int proc_stat_fields(const char* path, char* state, unsigned* flags, unsigned long long* start){
    char b[1024]; int fd = open(path, O_RDONLY); if (fd < 0) return 0;
    ssize_t n = read(fd, b, sizeof b - 1); close(fd); if (n <= 0) return 0;
    b[n] = 0; char* rp = strrchr(b, ')'); if (!rp) return 0;
    return sscanf(rp + 1, " %c %*d %*d %*d %*d %*d %u %*u %*u %*u %*u %*u %*u %*d %*d %*d %*d %*d %*d %llu",
                  state, flags, start) == 3;
}
#define PF_EXITING_BIT 0x4u    /* PF_EXITING (include/linux/sched.h), as /proc/<pid>/stat field 9 shows it */
/* 1 = the process that was `pid` (started at `start`) is still ON ITS WAY
 * OUT: it exists, and one of its threads has begun do_exit (PF_EXITING) and
 * has not reached exit_notify (state Z/X) -- the stretch in which it can
 * still hold the lock with no fd left to show for it (see
 * shutdown_wait_lock_released). 0 = gone, reused, running, or finished. */
static int proc_exit_pending(int pid, unsigned long long start){
    char p[96], st; unsigned fl; unsigned long long s0;
    snprintf(p, sizeof p, "/proc/%d/stat", pid);
    if (!proc_stat_fields(p, &st, &fl, &s0) || s0 != start) return 0;
    snprintf(p, sizeof p, "/proc/%d/task", pid);
    DIR* td = opendir(p); if (!td) return 0;
    struct dirent* t; int pending = 0;
    while (!pending && (t = readdir(td))){
        if (t->d_name[0] < '1' || t->d_name[0] > '9') continue;
        snprintf(p, sizeof p, "/proc/%d/task/%.24s/stat", pid, t->d_name);
        unsigned long long s1;
        if (proc_stat_fields(p, &st, &fl, &s1) && (fl & PF_EXITING_BIT) && st != 'Z' && st != 'X') pending = 1;
    }
    closedir(td);
    return pending;
}
/* 1 = the fd directory `fdp` has an fd on our lock (with match_ofd: the SAME
 * open file description, by kcmp against task `tid`); 0 = not; -1 = not
 * readable. *nfd counts the fds listed, so "none of them is the lock" can be
 * told from "there are none". */
static int fd_dir_holds(const char* fdp, int self, int tid, int lockfd, int match_ofd,
                        const char* want, ssize_t wl, const struct stat* ls, int* nfd){
    DIR* fdd = opendir(fdp); if (!fdd) return -1;          /* not ours to read, or gone */
    struct dirent* f; int hit = 0;
    while (!hit && (f = readdir(fdd))){
        if (f->d_name[0] < '0' || f->d_name[0] > '9') continue;
        (*nfd)++;
        char link[4096]; ssize_t ll = readlinkat(dirfd(fdd), f->d_name, link, sizeof link - 1);
        if (ll != wl || memcmp(link, want, (size_t)wl) != 0) continue;
        struct stat s;
        if (fstatat(dirfd(fdd), f->d_name, &s, 0) != 0) continue;
        if (s.st_dev != ls->st_dev || s.st_ino != ls->st_ino) continue;
        if (match_ofd){
            long r = syscall(SYS_kcmp, (pid_t)self, (pid_t)tid, KCMP_FILE, (unsigned long)lockfd, strtoul(f->d_name, 0, 10));
            if (r > 0) continue;                             /* another description of the same file */
        }
        hit = 1;
    }
    closedir(fdd);
    return hit;
}
/* Processes other than this one with an fd on the file `lockfd` is open on;
 * with match_ofd, only those whose fd is the SAME open file description as
 * lockfd. Returns the count (the first `cap` are described in out[]).
 *
 * Candidates are picked by the fd's link TEXT (readlink never touches the
 * file system, so a process with an fd on a hung mount cannot stall a
 * shutdown here) and only then confirmed by stat and kcmp.
 *
 * /proc/<pid>/fd is the MAIN THREAD's fd table. A main thread past its
 * exit_files() lists none while the process's other threads still share the
 * table -- and the lock with it -- so a process whose main thread lists no fd
 * at all is looked at thread by thread (out[].tid names the one). */
static int lock_holders_scan(int lockfd, int match_ofd, lock_holder_t* out, int cap){
    int n = 0, self = (int)getpid();
    char want[4096], lp[64]; struct stat ls;
    snprintf(lp, sizeof lp, "/proc/self/fd/%d", lockfd);
    ssize_t wl = readlink(lp, want, sizeof want - 1);
    if (wl <= 0 || fstat(lockfd, &ls) != 0) return 0;
    want[wl] = 0;
    DIR* pd = opendir("/proc"); if (!pd) return 0;
    struct dirent* e;
    while ((e = readdir(pd))){
        if (e->d_name[0] < '1' || e->d_name[0] > '9') continue;
        int pid = atoi(e->d_name); if (pid == self) continue;
        char fdp[96]; snprintf(fdp, sizeof fdp, "/proc/%d/fd", pid);
        int nfd = 0, tid = pid;
        int hit = fd_dir_holds(fdp, self, pid, lockfd, match_ofd, want, wl, &ls, &nfd);
        if (hit == 0 && nfd == 0){
            char tdp[64]; snprintf(tdp, sizeof tdp, "/proc/%d/task", pid);
            DIR* td = opendir(tdp);
            if (td){
                struct dirent* t;
                while (hit <= 0 && (t = readdir(td))){
                    if (t->d_name[0] < '1' || t->d_name[0] > '9') continue;
                    int t_id = atoi(t->d_name), tn = 0; if (t_id == pid) continue;
                    snprintf(fdp, sizeof fdp, "/proc/%d/task/%d/fd", pid, t_id);
                    if (fd_dir_holds(fdp, self, t_id, lockfd, match_ofd, want, wl, &ls, &tn) > 0){ hit = 1; tid = t_id; }
                }
                closedir(td);
            }
        }
        if (hit <= 0) continue;
        if (n < cap){
            char sp[64], st; unsigned fl; snprintf(sp, sizeof sp, "/proc/%d/stat", pid);
            out[n].pid = pid; out[n].tid = tid;
            if (!proc_stat_fields(sp, &st, &fl, &out[n].start)) out[n].start = 0;
            proc_comm(pid, out[n].comm, sizeof out[n].comm);
        }
        n++;
    }
    closedir(pd);
    return n;
}
#endif   /* __APPLE__ */
static void lock_holders_fmt(const lock_holder_t* h, int n, char* buf, size_t cap){
    size_t o = 0; buf[0] = 0;
    for (int i = 0; i < n && i < LOCK_HOLDERS_MAX && o + 48 < cap; i++)
        o += (size_t)(h[i].tid && h[i].tid != h[i].pid
             ? snprintf(buf + o, cap - o, "%s%d (%s, through thread %d)", i ? ", " : "", h[i].pid, h[i].comm, h[i].tid)
             : snprintf(buf + o, cap - o, "%s%d (%s)", i ? ", " : "", h[i].pid, h[i].comm));
    if (n > LOCK_HOLDERS_MAX && o + 16 < cap) snprintf(buf + o, cap - o, ", +%d more", n - LOCK_HOLDERS_MAX);
}
static long long mono_now_ms(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec*1000LL + t.tv_nsec/1000000; }

/* Hand malloc's free space back to the kernel, once every HEAP_TRIM_EVERY_MS
 * (2026-11-07). glibc returns memory only from the top of an arena, so the
 * free blocks a burst leaves inside one stay resident: production's serve
 * parent held 921 MB of arena memory of which 491 MB was free blocks, 4 h 45 m
 * after a start. malloc_trim(0) releases the free pages inside the arenas as
 * well. It holds each arena's lock while it walks it, so it runs rarely, from
 * the serve parent's poll loop and the worker's heartbeat, and says so when
 * it gave back 16 MB or more or took 100 ms or more. A no-op outside glibc. */
#ifdef __GLIBC__
#include <malloc.h>
#endif
#define HEAP_TRIM_EVERY_MS (10LL*60*1000)
static void heap_trim_tick(const char* who){
#ifdef __GLIBC__
    static long long last = -1;
    long long now = mono_now_ms();
    if (last < 0){ last = now; return; }
    if (now - last < HEAP_TRIM_EVERY_MS) return;
    last = now;
    long pg = sysconf(_SC_PAGESIZE);
    long long before = -1, after = -1; long sz, res;
    FILE* f = fopen("/proc/self/statm", "r");
    if (f){ if (fscanf(f, "%ld %ld", &sz, &res) == 2) before = (long long)res * pg; fclose(f); }
    malloc_trim(0);
    long long took = mono_now_ms() - now;
    f = fopen("/proc/self/statm", "r");
    if (f){ if (fscanf(f, "%ld %ld", &sz, &res) == 2) after = (long long)res * pg; fclose(f); }
    long long freed = (before >= 0 && after >= 0) ? before - after : 0;
    if (freed >= (16LL << 20) || took >= 100)
        fprintf(stderr, "[mem] %s: malloc_trim gave %lld MB back to the kernel in %lld ms\n", who, freed >> 20, took);
#else
    (void)who;
#endif
}

/* Wait until no other process holds this process's datadir lock, so that
 * our exit releases it. The children were signalled by the caller; each is
 * expected to stop its own children. What is left holding the lock after the
 * download WORKER has exited has lost its owner, and gets SIGTERM from here.
 *
 * Bounded, deliberately with escalation: after max_s seconds every remaining
 * holder is named by pid and name and SIGKILLed. Leaving it would not be
 * safer -- it keeps the lock, so the next instance cannot start, and under
 * systemd TimeoutStopSec would SIGKILL the whole unit a little later
 * anyway, without saying who was stuck. Everything the worker writes is
 * crash-safe by design (the WAL is the truth; an unlanded checkpoint rolls
 * back at boot), so a kill costs a replay, never a corrupt datadir. max_s is
 * kept below the production unit's TimeoutStopSec (900 s) for that reason:
 * the log line naming the stuck process has to be written before systemd's
 * own kill. Returns the number of holders left at the end (0 = released). */
#define SHUTDOWN_LOCK_WAIT_S 600
#define LOCK_SEEN_MAX 256
static int shutdown_wait_lock_released(int max_s, const char* who){
    if (datadir_lock_fd < 0) return 0;
    long long t0 = mono_now_ms(), next_log = t0 + 10000, killed_at = 0;
    int orphans_termed = 0, worker_logged = 0, exit_logged = 0;
    lock_holder_t h[LOCK_HOLDERS_MAX]; char desc[2048];
    lock_holder_t seen[LOCK_SEEN_MAX]; int nseen = 0;       /* every holder seen, for the exit check */
    for (int last = 0;; ){
        int st; pid_t p;
        while ((p = waitpid(-1, &st, WNOHANG)) > 0)
            if (g_dl_worker_pid > 0 && p == g_dl_worker_pid){ g_dl_worker_exited = 1; g_dl_worker_status = st; }
        if (g_dl_worker_pid > 0 && g_dl_worker_exited && !worker_logged){
            int ws = (int)g_dl_worker_status; worker_logged = 1;
            if (WIFSIGNALED(ws)) fprintf(stderr, "[%s] download worker pid %d ended on signal %d (%.1fs)\n", who, (int)g_dl_worker_pid, WTERMSIG(ws), (mono_now_ms() - t0) / 1000.0);
            else fprintf(stderr, "[%s] download worker pid %d exited with status %d (%.1fs)\n", who, (int)g_dl_worker_pid, WEXITSTATUS(ws), (mono_now_ms() - t0) / 1000.0);
        }
        if (last){
            fprintf(stderr, "[%s] datadir lock held by no other process (waited %.1fs) -- exiting releases it\n", who, (mono_now_ms() - t0) / 1000.0);
            return 0;
        }
        /* "The worker is gone" is read BEFORE the scan: SIGCHLD can reap it
         * while the scan runs (the handler sets g_dl_worker_exited), and the
         * scan's list -- taken while the worker lived, so naming it and its
         * children -- must not then be treated as orphans left behind it.
         * The next pass rescans with the worker gone. (Seen on Windows, where
         * the /proc walk takes ~70 ms: the stopping parent SIGTERMed its own
         * exiting fold worker, test_stop_waits_for_worker ~1 run in 12.) */
        int worker_gone = g_dl_worker_pid <= 0 || g_dl_worker_exited;
        int n = lock_holders_scan(datadir_lock_fd, 1, h, LOCK_HOLDERS_MAX);
        long long now = mono_now_ms();
        for (int i = 0; i < n && i < LOCK_HOLDERS_MAX; i++){
            int k = 0; while (k < nseen && !(seen[k].pid == h[i].pid && seen[k].start == h[i].start)) k++;
            if (k == nseen && nseen < LOCK_SEEN_MAX) seen[nseen++] = h[i];
        }
        if (n == 0){
            /* No fd on the lock is LISTED -- which is not yet "no process
             * holds it". An exiting process drops its fd table in
             * exit_files() and releases its flock only later, when the
             * deferred final close runs (exit_task_work); in between,
             * /proc/<pid>/fd lists nothing or cannot be read at all, while
             * the lock is still held. Caught 2026-09-19 (tests/
             * test_stop_waits_for_worker, ~1 run in 5 on main): the download
             * worker, single-threaded, PF_EXITING, state R, address space
             * already torn down, fd dir unreadable -- and the lock free a
             * moment after this parent had exited. So a holder is done only
             * when its exit is COMPLETE: the worker when it is reaped (a
             * child is reported only after its exit has run through), any
             * other process seen holding the lock when no thread of it is
             * still between PF_EXITING and exit_notify. */
            lock_holder_t pend[LOCK_HOLDERS_MAX]; int np = 0;
            if (g_dl_worker_pid > 0 && !g_dl_worker_exited && kill(g_dl_worker_pid, 0) == 0){
                memset(&pend[np], 0, sizeof pend[np]);
                pend[np].pid = pend[np].tid = (int)g_dl_worker_pid; snprintf(pend[np].comm, sizeof pend[np].comm, "download worker");
                np++;
            }
            for (int k = 0; k < nseen && np < LOCK_HOLDERS_MAX; k++)
                if (seen[k].pid != (int)g_dl_worker_pid && proc_exit_pending(seen[k].pid, seen[k].start)) pend[np++] = seen[k];
            if (np == 0){ last = 1; continue; }        /* one more pass reaps (and reports) a worker that just left */
            lock_holders_fmt(pend, np, desc, sizeof desc);
            if (!exit_logged || now >= next_log){
                fprintf(stderr, "[%s] no process lists the datadir lock, but %d still hold(s) it on the way out: %s -- "
                                "waiting for the exit to complete (%.1fs)\n", who, np, desc, (now - t0) / 1000.0);
                exit_logged = 1; next_log = now + 10000;
            }
            if (now - t0 >= (long long)max_s * 1000 + 10000){
                fprintf(stderr, "[%s] ERROR: %s still exiting after %ds -- exiting anyway; "
                                "the next start waits for the lock\n", who, desc, max_s + 10);
                return np;
            }
            usleep(2000);                               /* the stretch is milliseconds */
            continue;
        }
        lock_holders_fmt(h, n, desc, sizeof desc);
        if (worker_gone && !orphans_termed){
            orphans_termed = 1;
            fprintf(stderr, "[%s] %d process(es) still hold the datadir lock with the download worker gone: %s -- SIGTERM\n", who, n, desc);
            for (int i = 0; i < n && i < LOCK_HOLDERS_MAX; i++) kill(h[i].pid, SIGTERM);
        }
        if (!killed_at && now - t0 >= (long long)max_s * 1000){
            fprintf(stderr, "[%s] WARNING: %d process(es) still hold the datadir lock after %ds: %s -- SIGKILL "
                            "(each would keep the next start from locking the datadir)\n", who, n, max_s, desc);
            for (int i = 0; i < n && i < LOCK_HOLDERS_MAX; i++) kill(h[i].pid, SIGKILL);
            killed_at = now;
        } else if (killed_at && now - killed_at >= 10000){
            fprintf(stderr, "[%s] ERROR: the datadir lock is STILL held 10s after SIGKILL: %s -- exiting anyway; "
                            "the next start is refused until they are gone\n", who, desc);
            return n;
        } else if (now >= next_log){
            fprintf(stderr, "[%s] waiting for %d process(es) holding the datadir lock (%.0fs): %s\n", who, n, (now - t0) / 1000.0, desc);
            next_log = now + 10000;
        }
        usleep(now - t0 < 2000 ? 20000 : 200000);
    }
}
/* <datadir>/<chain>/.stopping: this instance's pid while it waits above, so
 * a start that finds the lock held can tell "the previous instance is
 * finishing its stop" (wait, bounded) from "another instance is running"
 * (refuse at once, as Core does). Removed just before the exit. */
#define STOPPING_MARKER ".stopping"
static void stopping_marker_write(void){
    int fd = open(STOPPING_MARKER ".tmp", O_WRONLY|O_CREAT|O_TRUNC, 0600); if (fd < 0) return;
    char b[32]; int n = snprintf(b, sizeof b, "%d\n", (int)getpid());
    ssize_t w = write(fd, b, (size_t)n); close(fd);
    if (w == n) rename(STOPPING_MARKER ".tmp", STOPPING_MARKER); else unlink(STOPPING_MARKER ".tmp");
}
/* The parent's last act, on every exit path that runs after the worker fork:
 * signal the inbound serve children (the worker was signalled by the caller;
 * a SIGTERM to a serve child is deferred past any mempool critical section
 * by mp_lock), wait for the lock, then leave. */
static int is_my_child(int pid){            /* a tracked pid may have been reused since */
#ifdef __APPLE__
    struct proc_bsdinfo b;
    if (proc_pidinfo((pid_t)pid, PROC_PIDTBSDINFO, 0, &b, sizeof b) != (int)sizeof b) return 0;
    return (int)b.pbi_ppid == (int)getpid();
#else
    char p[64], b[512]; snprintf(p, sizeof p, "/proc/%d/stat", pid);
    int fd = open(p, O_RDONLY); if (fd < 0) return 0;
    ssize_t n = read(fd, b, sizeof b - 1); close(fd); if (n <= 0) return 0;
    b[n] = 0; char* rp = strrchr(b, ')'); int ppid = -1;   /* comm may contain spaces: parse after the last ')' */
    if (!rp || sscanf(rp + 1, " %*c %d", &ppid) != 1) return 0;
    return ppid == (int)getpid();
#endif
}
static void parent_stop_and_wait(int max_s){
    for (int i = 0; i < upl_n; i++) if (upl_pid[i] > 0 && is_my_child(upl_pid[i])) kill(upl_pid[i], SIGTERM);
    stopping_marker_write();
    shutdown_wait_lock_released(max_s, "serve");
    unlink(STOPPING_MARKER);
}
