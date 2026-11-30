/* daemon/notify.c -- Core's -*notify hooks: run an operator-supplied shell
 * command when something happens (a block connects, the node starts or stops,
 * a wallet transaction appears, an alert fires).
 *
 * WHY THE SUBSTITUTION IS SANITISED. Core's contract is that "%s" in the
 * command is replaced by a value -- a block hash, a txid, an alert message.
 * The result is handed to a shell. For a hash that is harmless because a hash
 * is hex; for an ALERT MESSAGE it is not, and Core has carried warnings about
 * exactly this shape for years (an attacker who can influence the substituted
 * text can influence the command line). This node refuses the risk rather
 * than documenting it: the substituted value is filtered to
 * [A-Za-z0-9._:/-] and truncated, so no quote, backtick, dollar, semicolon,
 * newline or pipe can reach the shell no matter what produced the value.
 * A hash or txid passes through unchanged; a hostile message loses its teeth.
 *
 * WHY POSIX_SPAWN + BACKGROUND SUBSHELL. The hook must not block the caller
 * (a block connect is on the hot path), must not call fork() from a
 * multi-threaded daemon (where fork() duplicates only the calling thread and
 * can inherit locked allocator/stdio mutexes), must not leak open daemon FDs
 * (such as datadir .lock flock descriptors) to the hook, and must not leave a
 * zombie. posix_spawn() spawns /bin/sh -c "( <cmd> ) &" with FDs >= 3 closed
 * atomically via POSIX_SPAWN_CLOEXEC_DEFAULT (macOS) or
 * posix_spawn_file_actions_addclosefrom_np (glibc >= 2.34) or explicit
 * addclose actions for open FDs (fallback). The shell backgrounds the user
 * command and exits immediately so the daemon never waits on the hook.
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <signal.h>
#ifndef BMC_WIN
#include <spawn.h>
extern char** environ;
#endif
#include "notify.h"
#include "log_ts.h"

#define NOTIFY_MAX_SUBST 256
#define NOTIFY_MAX_CMD   2048

/* keep only characters that cannot change a shell's parse */
static void notify_sanitise(const char* in, char* out, unsigned long cap){
    unsigned long o = 0;
    if (!in){ if (cap) out[0] = 0; return; }
    for (unsigned long i = 0; in[i] && o + 1 < cap && o < NOTIFY_MAX_SUBST; i++){
        char c = in[i];
        int ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                 (c >= '0' && c <= '9') ||
                 c == '.' || c == '_' || c == ':' || c == '/' || c == '-';
        if (ok) out[o++] = c;
    }
    out[o] = 0;
}

/* Expand every "%s" in `tmpl` with `safe`. Returns 0 if it would not fit --
 * a truncated shell command is worse than none, because the truncation point
 * is arbitrary and could leave a different, still-valid command. */
static int notify_expand(const char* tmpl, const char* safe, char* out, unsigned long cap){
    unsigned long o = 0, sl = strlen(safe);
    for (unsigned long i = 0; tmpl[i]; i++){
        if (tmpl[i] == '%' && tmpl[i+1] == 's'){
            if (o + sl + 1 > cap) return 0;
            memcpy(out + o, safe, sl); o += sl; i++;
        } else {
            if (o + 2 > cap) return 0;
            out[o++] = tmpl[i];
        }
    }
    out[o] = 0;
    return 1;
}

void notify_run(const char* cmd_template, const char* value, const char* what){
    if (!cmd_template || !cmd_template[0]) return;
    char safe[NOTIFY_MAX_SUBST + 1];
    notify_sanitise(value, safe, sizeof safe);
    char cmd[NOTIFY_MAX_CMD];
    if (!notify_expand(cmd_template, safe, cmd, sizeof cmd)){
        fprintf(stderr, "[notify] %s command too long after substitution -- not run\n",
                what ? what : "hook");
        return;
    }
#ifdef BMC_WIN
    (void)cmd;
    fprintf(stderr, "[notify] %s hooks not supported on this platform\n",
            what ? what : "hook");
    return;
#else
    char bg_cmd[NOTIFY_MAX_CMD + 16];
    int bl = snprintf(bg_cmd, sizeof bg_cmd, "( %s ) &", cmd);
    if (bl < 0 || (unsigned long)bl >= sizeof bg_cmd){
        fprintf(stderr, "[notify] %s command too long after wrapping -- not run\n",
                what ? what : "hook");
        return;
    }

    posix_spawn_file_actions_t fa;
    posix_spawnattr_t attr;
    if (posix_spawn_file_actions_init(&fa) != 0){
        fprintf(stderr, "[notify] %s spawn file_actions init failed\n",
                what ? what : "hook");
        return;
    }
    if (posix_spawnattr_init(&attr) != 0){
        posix_spawn_file_actions_destroy(&fa);
        fprintf(stderr, "[notify] %s spawn attr init failed\n",
                what ? what : "hook");
        return;
    }

    sigset_t sigdef;
    sigemptyset(&sigdef);
    sigaddset(&sigdef, SIGPIPE);
    sigaddset(&sigdef, SIGCHLD);
    posix_spawnattr_setsigdefault(&attr, &sigdef);

    short flags = POSIX_SPAWN_SETSIGDEF;
#if defined(__APPLE__) && defined(POSIX_SPAWN_CLOEXEC_DEFAULT)
    flags |= POSIX_SPAWN_CLOEXEC_DEFAULT;
    posix_spawn_file_actions_addinherit_np(&fa, 0);
    posix_spawn_file_actions_addinherit_np(&fa, 1);
    posix_spawn_file_actions_addinherit_np(&fa, 2);
#elif (defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 34))) || defined(__FreeBSD__) || defined(__OpenBSD__)
    posix_spawn_file_actions_addclosefrom_np(&fa, 3);
#else
    /* Fallback for libc without closefrom/CLOEXEC_DEFAULT: close every
     * currently open descriptor >= 3 that is not already FD_CLOEXEC. */
    {
        long maxfd = sysconf(_SC_OPEN_MAX);
        if (maxfd < 0 || maxfd > 4096) maxfd = 4096;
        for (int fd = 3; fd < (int)maxfd; fd++){
            int fl = fcntl(fd, F_GETFD);
            if (fl >= 0 && !(fl & FD_CLOEXEC))
                posix_spawn_file_actions_addclose(&fa, fd);
        }
    }
#endif
    posix_spawnattr_setflags(&attr, flags);

    char* const argv[] = { (char*)"sh", (char*)"-c", bg_cmd, NULL };
    pid_t p = -1;
    int rc = posix_spawn(&p, "/bin/sh", &fa, &attr, argv, environ);
    posix_spawnattr_destroy(&attr);
    posix_spawn_file_actions_destroy(&fa);

    if (rc != 0){
        fprintf(stderr, "[notify] %s posix_spawn failed (%d)\n",
                what ? what : "hook", rc);
        return;
    }

    /* CRIT-15: never call blocking waitpid() when SIGCHLD == SIG_IGN (POSIX
     * would wait for ALL unrelated children of the process). Only wait for the
     * immediate backgrounding /bin/sh launcher when SIGCHLD is SIG_DFL; if a
     * SIGCHLD handler is installed or SIGCHLD == SIG_IGN, do a non-blocking
     * WNOHANG reap at most. */
    struct sigaction sa;
    int st = 0;
    if (sigaction(SIGCHLD, NULL, &sa) == 0 && sa.sa_handler == SIG_DFL){
        while (waitpid(p, &st, 0) < 0 && errno == EINTR){}
    } else {
        (void)waitpid(p, &st, WNOHANG);
    }
#endif
}
