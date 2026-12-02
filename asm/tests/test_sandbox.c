/* asm/tests/test_sandbox.c -- Verify OS process sandbox & core-dump hardening (v0.5.0). */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include "bmc_sandbox.h"

#ifndef BMC_WIN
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
    printf("=== test_sandbox (v0.5.0 OS process sandboxing) ===\n");
    ck("sandbox initially inactive", bmc_sandbox_is_active() == 0);

#ifndef BMC_WIN
    /* Run sandbox assertions inside a child so execve/ptrace blocks are isolated. */
    pid_t pid = fork();
    if (pid == 0){
        int rc = bmc_sandbox_apply_worker("test-worker", "/tmp", 0);
        if (rc != 0) _exit(10);
        if (!bmc_sandbox_is_active()) _exit(11);

        struct rlimit rl;
        if (getrlimit(RLIMIT_CORE, &rl) != 0 || rl.rlim_cur != 0 || rl.rlim_max != 0) _exit(12);

#ifdef __linux__
        /* Verify seccomp-bpf rejects ptrace, unshare, and execve with EPERM */
        if (strstr(bmc_sandbox_status_str(), "linux-seccomp-bpf")){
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
        }
#endif
        _exit(0);
    }
    int st = 0;
    ck("forked sandbox child succeeded", pid > 0 && waitpid(pid, &st, 0) == pid);
    ck("sandbox child verified RLIMIT_CORE=0 + seccomp EPERM blocks",
       WIFEXITED(st) && WEXITSTATUS(st) == 0);

    /* Verify allow_exec=1 permits basic sandbox activation without blocking parent */
    ck("bmc_sandbox_apply_worker(allow_exec=1) succeeds",
       bmc_sandbox_apply_worker("daemon-main", "/tmp", 1) == 0 && bmc_sandbox_is_active() == 1);
    printf("  status: %s\n", bmc_sandbox_status_str());
#else
    ck("win32 sandbox no-op returns 0", bmc_sandbox_apply_worker("win", NULL, 1) == 0);
#endif

    printf("test_sandbox: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
