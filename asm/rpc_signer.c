/* rpc_signer.c -- the external signer interface (Core's -signer / HWI).
 *
 * Core's model: the operator names a signing program with -signer=<cmd>
 * (in practice HWI), and the node runs it directly -- `<cmd> enumerate` to
 * list hardware signers, `<cmd> --fingerprint <fp> displayaddress --desc
 * <descriptor>` to show an address on the device, and `<cmd> signtx <psbt>`
 * to sign a PSBT. The program's stdout is JSON.
 *
 * ZERO-SHELL EXECUTION (v0.8.0):
 * Previously this module formatted arguments with POSIX single-quotes and
 * invoked `/bin/sh -c` (which mapped to `cmd.exe /d /s /c` on Windows where
 * single quotes are not quote delimiters). We now split the operator's
 * `-signer=<cmd>` into an explicit `argv[]` array, resolve the executable in
 * the parent via PATH, and invoke `execve(exe, argv, environ)` directly with
 * every runtime argument (fingerprint, descriptor, PSBT) passed as a raw argv
 * element. No shell or cmd.exe ever parses untrusted or descriptor bytes. */

#define _GNU_SOURCE 1   /* pipe2, __WCLONE */
#include "rpc_signer.h"
#include <stdio.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/syscall.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <poll.h>
#include <pthread.h>
#include <time.h>

extern void rpc_exec_yield_begin(void) __attribute__((weak));
extern void rpc_exec_yield_end(void)   __attribute__((weak));
static pthread_mutex_t g_signer_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_signer_timeout_ms = 30000; /* H-17: bound external signer execution (30s default) */
void rpc_signer_set_timeout_ms(int ms){ g_signer_timeout_ms = ms > 0 ? ms : 30000; }

extern char** environ;

/* ---- the signer child (HST-1, HST-3; audit 2026-10-23) ------------------
 * This used popen/pclose, and two things went wrong with that inside the
 * daemon:
 *   - HST-1: the serve parent reaps with waitpid(-1) in its SIGCHLD handler
 *     (main.c reap_children). That handler could reap popen's child before
 *     pclose did, pclose then failed with ECHILD, and a signer that ran
 *     fine was reported as "could not run the signer" -- while the handler
 *     also counted the reap as an inbound peer leaving.
 *   - HST-3: popen's child inherited every descriptor the daemon had open:
 *     the RPC listener, client sockets, peer sockets, the datadir .lock.
 *     The signer is an operator-chosen program (HWI); it has no business
 *     holding any of them, and holding .lock delayed the next start.
 * The child is now made with clone() and NO exit signal: a child that
 * delivers no SIGCHLD is a "clone child", which waitpid(-1, ..) without
 * __WCLONE never reaps, so only this file's waitpid(pid, .., __WCLONE) can.
 * An exec resets the exit signal to SIGCHLD, so that child does not exec:
 * it is a small keeper that forks the shell, waits for it, and leaves with
 * the shell's own wait status (exit code, or the same signal re-raised).
 * The shell keeps fds 0-2 (stdout = the pipe) and closes everything else,
 * as notify.c's hooks do. Everything both children touch is prepared before
 * the clone, and they make raw system calls only: the daemon is threaded,
 * and a lock another thread held at the clone (malloc's, glibc's fork
 * handlers) stays held in the copy. */
#if defined(__APPLE__) || defined(BMC_WIN)
/* bmc_osx: Darwin has no clone(), no exit-signal-free child and no
 * __WCLONE, so the keeper is an ordinary fork() child and the daemon's
 * waitpid(-1) reaper may take it. Its result therefore does not travel
 * through its own wait status: the keeper writes the shell's wait status
 * down a second pipe, and signer_wait reads that, then reaps the keeper if
 * the handler has not (ECHILD is expected, not an error). The fds are closed
 * with the loop (no close_range). The keeper, a fork of a threaded process,
 * calls only async-signal-safe functions. */
static __thread int t_signer_stfd = -1;
static void signer_close_from3(long maxfd, int keep){
    for (long fd = 3; fd < maxfd; fd++) if ((int)fd != keep) close((int)fd);
}
static int signer_pipe(int p[2]){
    if (pipe(p) != 0) return -1;
    if (fcntl(p[0], F_SETFD, FD_CLOEXEC) != 0 || fcntl(p[1], F_SETFD, FD_CLOEXEC) != 0){
        close(p[0]); close(p[1]); return -1; }
    return 0;
}
static pid_t signer_spawn(const char* exe, char* const argv[], int* rfd){
    int pfd[2], sfd[2];
    if (signer_pipe(pfd) != 0) return -1;
    if (signer_pipe(sfd) != 0){ close(pfd[0]); close(pfd[1]); return -1; }
    sigset_t none; sigemptyset(&none);
    struct sigaction dfl; memset(&dfl, 0, sizeof dfl); dfl.sa_handler = SIG_DFL; sigemptyset(&dfl.sa_mask);
    long maxfd = sysconf(_SC_OPEN_MAX); if (maxfd < 0 || maxfd > 65536) maxfd = 65536;
    pid_t r = fork();
    if (r < 0){ close(pfd[0]); close(pfd[1]); close(sfd[0]); close(sfd[1]); return -1; }
    if (r == 0){
        setpgid(0, 0);                       /* H-17: own process group for clean timeout kill */
        sigaction(SIGCHLD, &dfl, NULL);
        sigaction(SIGPIPE, &dfl, NULL);
        sigprocmask(SIG_SETMASK, &none, NULL);
        pid_t g = fork();
        if (g == 0){
            if (dup2(pfd[1], 1) < 0) _exit(127);
            signer_close_from3(maxfd, -1);
            execve(exe, argv, environ);
            _exit(127);
        }
        signer_close_from3(maxfd, sfd[1]);   /* the output pipe too: EOF is the shell's to give */
        int st = 127 << 8;                   /* a failed fork reads as exit 127 */
        if (g > 0)
            for (;;){
                pid_t w = waitpid(g, &st, 0);
                if (w == g) break;
                if (w < 0 && errno == EINTR) continue;
                st = 127 << 8; break;
            }
        while (write(sfd[1], &st, sizeof st) < 0 && errno == EINTR) {}
        _exit(0);
    }
    close(pfd[1]); close(sfd[1]);
    *rfd = pfd[0];
    t_signer_stfd = sfd[0];
    return r;
}
static int signer_wait(pid_t pid){
    int st = 0, fd = t_signer_stfd; t_signer_stfd = -1;
    size_t got = 0;
    while (fd >= 0 && got < sizeof st){
        ssize_t k = read(fd, (char*)&st + got, sizeof st - got);
        if (k > 0){ got += (size_t)k; continue; }
        if (k < 0 && errno == EINTR) continue;
        break;
    }
    if (fd >= 0) close(fd);
    for (;;){                                /* the keeper: ours or the handler's to reap */
        int kst; pid_t w = waitpid(pid, &kst, 0);
        if (w == pid || (w < 0 && errno != EINTR)) break;
    }
    if (got != sizeof st){ errno = EPIPE; return -1; }
    return st;
}
#else
static void signer_close_from3(long maxfd){
    if (syscall(SYS_close_range, 3U, ~0U, 0U) != 0)
        for (long fd = 3; fd < maxfd; fd++) close((int)fd);
}
static pid_t signer_spawn(const char* exe, char* const argv[], int* rfd){
    int pfd[2];
    if (pipe2(pfd, O_CLOEXEC) != 0) return -1;
    sigset_t none; sigemptyset(&none);
    struct sigaction dfl; memset(&dfl, 0, sizeof dfl); dfl.sa_handler = SIG_DFL; sigemptyset(&dfl.sa_mask);
    struct rlimit nocore = { 0, 0 };
    long maxfd = sysconf(_SC_OPEN_MAX); if (maxfd < 0 || maxfd > 65536) maxfd = 65536;
    long r = syscall(SYS_clone, 0UL /* no CLONE_* flags, exit signal 0 */, NULL, NULL, NULL, NULL);
    if (r < 0){ close(pfd[0]); close(pfd[1]); return -1; }
    if (r == 0){
        /* the keeper: the daemon's SIGCHLD handler must not run here */
        setpgid(0, 0);                       /* H-17: own process group for clean timeout kill */
        sigaction(SIGCHLD, &dfl, NULL);
        sigaction(SIGPIPE, &dfl, NULL);
        sigprocmask(SIG_SETMASK, &none, NULL);
        long g = syscall(SYS_fork);
        if (g == 0){
            if (dup2(pfd[1], 1) < 0) _exit(127);
            signer_close_from3(maxfd);
            execve(exe, argv, environ);
            _exit(127);
        }
        signer_close_from3(maxfd);           /* the pipe too: EOF is the shell's to give */
        if (g < 0) _exit(127);
        int st = 0;
        for (;;){
            long w = syscall(SYS_wait4, g, &st, 0, NULL);
            if (w == g) break;
            if (w < 0 && errno == EINTR) continue;
            _exit(127);
        }
        if (WIFSIGNALED(st)){
            int sig = WTERMSIG(st);
            setrlimit(RLIMIT_CORE, &nocore);  /* the shell's death, not a dump of this copy */
            sigaction(sig, &dfl, NULL);
            syscall(SYS_kill, syscall(SYS_getpid), sig);
            _exit(128 + sig);
        }
        _exit(WIFEXITED(st) ? WEXITSTATUS(st) : 127);
    }
    close(pfd[1]);
    *rfd = pfd[0];
    return (pid_t)r;
}
static int signer_wait(pid_t pid){
    int st = 0;
    for (;;){
        pid_t w = waitpid(pid, &st, __WCLONE);
        if (w == pid) return st;
        if (w < 0 && errno == EINTR) continue;
        return -1;
    }
}

#endif

static char g_signer_cmd[512];

void rpc_signer_set_cmd(const char* cmd){
    if (!cmd || !cmd[0]){ g_signer_cmd[0] = 0; return; }
    snprintf(g_signer_cmd, sizeof g_signer_cmd, "%s", cmd);
}
int rpc_signer_configured(void){ return g_signer_cmd[0] != 0; }

/* Split operator's `-signer=<cmd>` into argv tokens (supports spaces, single
 * quotes, double quotes, and backslash escapes; NO shell execution).
 * Returns token count (>0), or -1 on unterminated quote / overflow. */
#define SIGNER_MAX_BASE_ARGV 32
static int signer_split_cmd(const char* cmd, char* buf, size_t bufcap,
                            char* argv[], int max_argv){
    if (!cmd || !cmd[0] || bufcap < 2 || max_argv < 2) return -1;
    size_t bi = 0;
    int argc = 0;
    const char* p = cmd;
    while (*p){
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (!*p) break;
        if (argc >= max_argv) return -1;
        argv[argc++] = buf + bi;
        int in_sq = 0, in_dq = 0;
        while (*p){
            char c = *p;
            if (!in_sq && !in_dq && (c == ' ' || c == '\t' || c == '\r' || c == '\n')) break;
            if (!in_dq && c == '\''){ in_sq = !in_sq; p++; continue; }
            if (!in_sq && c == '"'){ in_dq = !in_dq; p++; continue; }
            if (!in_sq && c == '\\' && p[1]){
                p++;
                c = *p;
            }
            if (bi + 2 >= bufcap) return -1;
            buf[bi++] = c;
            p++;
        }
        if (in_sq || in_dq) return -1;
        if (bi + 1 >= bufcap) return -1;
        buf[bi++] = 0;
    }
    return argc > 0 ? argc : -1;
}

/* Resolve `prog` to an executable path in the parent BEFORE fork/clone so the
 * child only needs async-signal-safe execve(). If `prog` contains '/' or '\',
 * use it directly; otherwise search PATH. */
static int signer_resolve_exe(const char* prog, char* out, size_t cap){
    if (!prog || !prog[0] || cap < 2) return 0;
    if (strchr(prog, '/') || strchr(prog, '\\')){
        size_t n = strlen(prog);
        if (n >= cap) return 0;
        memcpy(out, prog, n + 1);
        return 1;
    }
    const char* path = getenv("PATH");
    if (!path || !path[0]) path = "/usr/local/bin:/usr/bin:/bin";
#ifdef BMC_WIN
    const char path_sep = ';';
#else
    const char path_sep = ':';
#endif
    const char* p = path;
    while (*p){
        const char* sep = strchr(p, path_sep);
        size_t dlen = sep ? (size_t)(sep - p) : strlen(p);
        if (dlen == 0){
            int n = snprintf(out, cap, "./%s", prog);
            if (n > 0 && (size_t)n < cap && access(out, X_OK) == 0) return 1;
        } else if (dlen + 1 + strlen(prog) + 5 <= cap){
            memcpy(out, p, dlen);
            out[dlen] = '/';
            strcpy(out + dlen + 1, prog);
            if (access(out, X_OK) == 0) return 1;
#ifdef BMC_WIN
            strcat(out, ".exe");
            if (access(out, F_OK) == 0) return 1;
#endif
        }
        if (!sep) break;
        p = sep + 1;
    }
    /* Fall back to raw prog name (on Windows ws_exec handles .exe / BMC_WIN_BINDIR) */
    size_t n = strlen(prog);
    if (n >= cap) return 0;
    memcpy(out, prog, n + 1);
    return 1;
}

/* Run the signer with explicit `extra_argv[0..extra_argc-1]` appended, capture
 * stdout (bounded), parse as JSON. Returns the parsed value (caller rj_free),
 * or NULL with *em set. No shell is ever invoked. */
static long long signer_now_ms(void){
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}

#define SIGNER_MAX_OUT (512u * 1024u)

static rj_val* signer_run_argv(const char* const extra_argv[], int extra_argc,
                               long* ec, const char** em){
    static __thread char errbuf[256];
    if (!g_signer_cmd[0]){
        *ec = -1; *em = "Error: restart bitcoind with -signer=<cmd>";
        return NULL;
    }
    char cmdbuf[1024];
    char* argv[SIGNER_MAX_BASE_ARGV + 16];
    int base_argc = signer_split_cmd(g_signer_cmd, cmdbuf, sizeof cmdbuf, argv, SIGNER_MAX_BASE_ARGV);
    if (base_argc <= 0 || extra_argc < 0 || extra_argc > 14){
        *ec = -1; *em = "invalid -signer command configuration"; return NULL;
    }
    for (int i = 0; i < extra_argc; i++)
        argv[base_argc + i] = (char*)extra_argv[i];
    argv[base_argc + extra_argc] = NULL;

    char exe_path[1024];
    if (!signer_resolve_exe(argv[0], exe_path, sizeof exe_path)){
        *ec = -1; *em = "signer executable path too long"; return NULL;
    }

    char* out = (char*)malloc(SIGNER_MAX_OUT);
    if (!out){ *ec = -1; *em = "out of memory"; return NULL; }
    /* H-17: release g_exec_lock while waiting for the external signer process
     * so a slow/hung hardware signer never freezes the entire RPC server, and
     * enforce a bounded deadline via poll() + SIGTERM/SIGKILL cleanup. */
    if (rpc_exec_yield_begin) rpc_exec_yield_begin();
    pthread_mutex_lock(&g_signer_mu);
    int rfd = -1;
    pid_t pid = signer_spawn(exe_path, argv, &rfd);
    if (pid < 0){
        pthread_mutex_unlock(&g_signer_mu);
        if (rpc_exec_yield_end) rpc_exec_yield_end();
        free(out);
        *ec = -1; *em = "could not run the configured signer"; return NULL;
    }
    size_t n = 0;
    int timed_out = 0;
    long long deadline = signer_now_ms() + (long long)g_signer_timeout_ms;
    while (n < SIGNER_MAX_OUT - 1){
        long long rem = deadline - signer_now_ms();
        if (rem <= 0){ timed_out = 1; break; }
        struct pollfd pfd; pfd.fd = rfd; pfd.events = POLLIN; pfd.revents = 0;
        int pr = poll(&pfd, 1, rem > 60000 ? 60000 : (int)rem);
        if (pr == 0){ timed_out = 1; break; }
        if (pr < 0){
            if (errno == EINTR) continue;
            break;
        }
        ssize_t k = read(rfd, out + n, (SIGNER_MAX_OUT - 1) - n);
        if (k > 0){ n += (size_t)k; continue; }
        if (k < 0 && errno == EINTR) continue;
        break;
    }
    out[n] = 0;
    close(rfd);                     /* a signer still writing past the cap gets SIGPIPE */
    if (timed_out){
        /* Terminate the entire signer process group (keeper + shell + tool) so
         * signer_wait cannot hang waiting on a stuck grandchild. */
        if (kill(-pid, SIGTERM) != 0) kill(pid, SIGTERM);
        struct timespec ts = { 0, 50 * 1000 * 1000 }; nanosleep(&ts, NULL);
        if (kill(-pid, SIGKILL) != 0) kill(pid, SIGKILL);
    }
    int rc = signer_wait(pid);
    pthread_mutex_unlock(&g_signer_mu);
    if (rpc_exec_yield_end) rpc_exec_yield_end();
    if (timed_out){
        snprintf(errbuf, sizeof errbuf, "external signer timed out after %d ms", g_signer_timeout_ms);
        free(out);
        *ec = -1; *em = errbuf;
        return NULL;
    }
    if (rc != 0){
        /* RPC-17 (audit 2026-09-03): pclose (waitpid since HST-1) returns a WAIT STATUS, not an
         * exit code. Printing it raw told the operator "the signer exited
         * with status 256" when HWI had exited 1, and said nothing at all
         * about a signal -- so a signer killed by SIGPIPE or SIGSEGV was
         * reported as a mystery number. Decoded here into what actually
         * happened, because this string is the ONLY thing the operator sees:
         * the child's stderr goes to the daemon's, not into the RPC reply. */
        if (rc < 0){
            snprintf(errbuf, sizeof errbuf,
                     "could not wait for the signer: %s%s%.120s", strerror(errno),
                     n ? "; output: " : "", n ? out : "");
        } else if (WIFSIGNALED(rc)){
            snprintf(errbuf, sizeof errbuf,
                     "the signer was killed by signal %d (%s)%s%.120s",
                     WTERMSIG(rc), strsignal(WTERMSIG(rc)),
                     n ? "; output: " : "", n ? out : "");
        } else if (WIFEXITED(rc)){
            snprintf(errbuf, sizeof errbuf,
                     "the signer exited %d%s%.120s", WEXITSTATUS(rc),
                     n ? "; output: " : "", n ? out : "");
        } else {
            snprintf(errbuf, sizeof errbuf,
                     "the signer ended abnormally (wait status 0x%x)%s%.120s", rc,
                     n ? "; output: " : "", n ? out : "");
        }
        free(out);
        *ec = -1; *em = errbuf;
        return NULL;
    }
    rj_val* v = rj_parse(out, n);
    if (!v){
        snprintf(errbuf, sizeof errbuf,
                 "the signer's output is not JSON: %.180s", out);
        free(out);
        *ec = -1; *em = errbuf;
        return NULL;
    }
    free(out);
    return v;
}

/* enumeratesigners -> {"signers":[{"fingerprint","name"}]}
 * HWI's enumerate emits [{"fingerprint": "...", "model": "...", ...}]. */
int rpc_signer_enumerate(rj_val** res, long* ec, const char** em){
    const char* extra[] = { "enumerate" };
    rj_val* v = signer_run_argv(extra, 1, ec, em);
    if (!v) return 0;
    if (v->typ != RJ_ARR){
        rj_free(v);
        *ec = -1; *em = "the signer's enumerate output is not a JSON array";
        return 0;
    }
    rj_val* arr = rj_arr();
    for (size_t i = 0; i < v->nitems; i++){
        rj_val* e = v->items[i];
        if (e->typ != RJ_OBJ) continue;
        rj_val* fp = rj_obj_get(e, "fingerprint");
        if (!fp || fp->typ != RJ_STR) continue;    /* Core requires it too */
        rj_val* o = rj_obj();
        rj_obj_set(o, "fingerprint", rj_str(fp->str));
        rj_val* model = rj_obj_get(e, "model");
        rj_obj_set(o, "name", rj_str(model && model->typ == RJ_STR ? model->str : ""));
        rj_arr_push(arr, o);
    }
    rj_free(v);
    rj_val* o = rj_obj();
    rj_obj_set(o, "signers", arr);
    *res = o;
    return 1;
}

/* walletdisplayaddress: ask the signer to display `desc`; echo the address
 * the SIGNER confirmed, not the one we asked about -- if the device shows a
 * different address than expected the caller must see that. */
int rpc_signer_display(const char* fingerprint, const char* desc,
                       rj_val** res, long* ec, const char** em){
    if (!desc || strlen(desc) > 1024){ *ec = -8; *em = "descriptor too long"; return 0; }
    if (fingerprint && strlen(fingerprint) > 128){ *ec = -8; *em = "fingerprint too long"; return 0; }
    const char* extra[6];
    int n = 0;
    if (fingerprint && fingerprint[0]){
        extra[n++] = "--fingerprint";
        extra[n++] = fingerprint;
    }
    extra[n++] = "displayaddress";
    extra[n++] = "--desc";
    extra[n++] = desc;
    rj_val* v = signer_run_argv(extra, n, ec, em);
    if (!v) return 0;
    rj_val* addr = (v->typ == RJ_OBJ) ? rj_obj_get(v, "address") : NULL;
    if (!addr || addr->typ != RJ_STR){
        rj_free(v);
        *ec = -1; *em = "the signer did not return an address";
        return 0;
    }
    rj_val* o = rj_obj();
    rj_obj_set(o, "address", rj_str(addr->str));
    rj_free(v);
    *res = o;
    return 1;
}

/* signtx: hand a base64 PSBT to the configured external hardware signer
 * (`<cmd> [--fingerprint <fp>] signtx '<psbt>'`) and extract `{"psbt": "..."}`. */
int rpc_signer_signtx(const char* fingerprint, const char* psbt_b64,
                      char** signed_psbt_out, long* ec, const char** em){
    static __thread char sigerr[256];
    if (signed_psbt_out) *signed_psbt_out = NULL;
    if (!psbt_b64 || !psbt_b64[0]){
        *ec = -8; *em = "signtx requires a non-empty PSBT"; return 0;
    }
    size_t plen = strlen(psbt_b64);
    if (plen > 384u * 1024u){
        *ec = -8; *em = "PSBT too large for external signer"; return 0;
    }
    if (fingerprint && strlen(fingerprint) > 128){
        *ec = -8; *em = "fingerprint too long"; return 0;
    }
    const char* extra[5];
    int n = 0;
    if (fingerprint && fingerprint[0]){
        extra[n++] = "--fingerprint";
        extra[n++] = fingerprint;
    }
    extra[n++] = "signtx";
    extra[n++] = psbt_b64;

    rj_val* v = signer_run_argv(extra, n, ec, em);
    if (!v) return 0;

    rj_val* psbt = (v->typ == RJ_OBJ) ? rj_obj_get(v, "psbt") : NULL;
    if (!psbt || psbt->typ != RJ_STR || !psbt->str || !psbt->str[0]){
        rj_val* er = (v->typ == RJ_OBJ) ? rj_obj_get(v, "error") : NULL;
        if (er && er->typ == RJ_STR && er->str && er->str[0]){
            snprintf(sigerr, sizeof sigerr, "external signer error: %.220s", er->str);
            *em = sigerr;
        } else {
            *em = "the external signer did not return a signed PSBT";
        }
        *ec = -1;
        rj_free(v);
        return 0;
    }
    char* dup = strdup(psbt->str);
    rj_free(v);
    if (!dup){ *ec = -7; *em = "out of memory"; return 0; }
    if (signed_psbt_out) *signed_psbt_out = dup;
    else free(dup);
    return 1;
}
