/* asm/tests/test_sandbox.c -- Verify OS process sandbox & core-dump hardening (v0.7.0). */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include "bmc_sandbox.h"

#ifndef BMC_WIN
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/ptrace.h>
#include <sched.h>
#endif
#endif

static int g_pass = 0, g_fail = 0;
static void ck(const char* name, int ok){
    if (ok){ g_pass++; printf("  PASS: %s\n", name); }
    else   { g_fail++; printf("  FAIL: %s\n", name); }
}

int main(void){
    printf("=== test_sandbox (v0.7.0 OS process sandboxing) ===\n");
    ck("sandbox initially inactive", bmc_sandbox_is_active() == 0);

#ifndef BMC_WIN
    char tmpdir[] = "/tmp/bmc_sb_test_XXXXXX";
    char* td = mkdtemp(tmpdir);
    ck("created temp datadir for sandbox test", td != NULL);
    if (td){
        char p_wal[256], p_wdir[256], p_wsub[256], p_hdr[256];
        snprintf(p_wal, sizeof p_wal, "%s/bmcwallet.enc", td);
        snprintf(p_wdir, sizeof p_wdir, "%s/wallets", td);
        snprintf(p_wsub, sizeof p_wsub, "%s/wallets/hot.enc", td);
        snprintf(p_hdr, sizeof p_hdr, "%s/headers.dat", td);
        (void)mkdir(p_wdir, 0700);
        int fd;
        if ((fd = open(p_wal, O_CREAT | O_WRONLY | O_TRUNC, 0600)) >= 0){ (void)!write(fd, "SECRET", 6); close(fd); }
        if ((fd = open(p_wsub, O_CREAT | O_WRONLY | O_TRUNC, 0600)) >= 0){ (void)!write(fd, "SECRET2", 7); close(fd); }
        if ((fd = open(p_hdr, O_CREAT | O_WRONLY | O_TRUNC, 0600)) >= 0){ (void)!write(fd, "HDRDATA", 7); close(fd); }

        /* Run sandbox assertions inside a child so execve/ptrace/landlock blocks are isolated. */
        pid_t pid = fork();
        if (pid == 0){
            int rc = bmc_sandbox_apply_worker_ex("test-worker", td, 0, BMC_SB_FS_NON_WALLET);
            if (rc != 0) _exit(10);

            struct rlimit rl;
            if (getrlimit(RLIMIT_CORE, &rl) != 0 || rl.rlim_cur != 0 || rl.rlim_max != 0) _exit(12);

#ifdef __linux__
            /* Verify seccomp-bpf rejects ptrace, unshare, and execve with EPERM */
            if (strstr(bmc_sandbox_status_str(), "linux-seccomp-bpf")){
                if (!bmc_sandbox_is_active()) _exit(11);
                errno = 0;
                long pr = ptrace(PTRACE_TRACEME, 0, NULL, NULL);
                if (pr != -1 || errno != EPERM) _exit(20);

                errno = 0;
                int ur = unshare(CLONE_NEWUSER);
                if (ur != -1 || errno != EPERM) _exit(21);

                errno = 0;
                char* const argv[] = { "/bin/true", NULL };
                char* const envp[] = { NULL };
                execve("/bin/true", argv, envp);
                if (errno != EPERM) _exit(22);
            } else if (!strstr(bmc_sandbox_status_str(), "landlock")) {
                if (bmc_sandbox_is_active() != 0) _exit(13);
            }
            /* Verify Landlock blocks wallet files while allowing non-wallet headers.dat */
            if (strstr(bmc_sandbox_status_str(), "landlock")){
                errno = 0;
                int wfd = open(p_wal, O_RDONLY);
                if (wfd >= 0 || errno != EACCES) _exit(23);
                errno = 0;
                int wfd2 = open(p_wsub, O_RDONLY);
                if (wfd2 >= 0 || errno != EACCES) _exit(24);
                int hfd = open(p_hdr, O_RDONLY);
                if (hfd < 0) _exit(25);
                close(hfd);
            }
#else
            /* Non-Linux POSIX: honest reporting (RLIMIT_CORE=0 only -> inactive) */
            if (bmc_sandbox_is_active() != 0) _exit(14);
#endif
            _exit(0);
        }
        int st = 0;
        ck("forked sandbox child succeeded", pid > 0 && waitpid(pid, &st, 0) == pid);
        ck("sandbox child verified RLIMIT_CORE=0 + seccomp/Landlock/honest status",
           WIFEXITED(st) && WEXITSTATUS(st) == 0);

        unlink(p_wal); unlink(p_wsub); rmdir(p_wdir); unlink(p_hdr); rmdir(td);
    }

    /* Verify allow_exec=1 permits basic sandbox activation without blocking parent */
    int rc_main = bmc_sandbox_apply_worker("daemon-main", "/tmp", 1);
#ifdef __linux__
    ck("bmc_sandbox_apply_worker(allow_exec=1) succeeds",
       rc_main == 0 && (strstr(bmc_sandbox_status_str(), "seccomp") ? bmc_sandbox_is_active() == 1 : bmc_sandbox_is_active() == 0));
#else
    ck("bmc_sandbox_apply_worker(allow_exec=1) reports inactive honestly on non-Linux",
       rc_main == 0 && bmc_sandbox_is_active() == 0);
#endif
    printf("  status: %s\n", bmc_sandbox_status_str());
#else
    ck("win32 sandbox no-op returns 0 and inactive",
       bmc_sandbox_apply_worker("win", NULL, 1) == 0 && bmc_sandbox_is_active() == 0);
#endif

    printf("test_sandbox: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
