/* asm/daemon/bmc_sandbox.c -- OS process sandboxing (v0.5.0). */
#define _GNU_SOURCE
#include "bmc_sandbox.h"
#include <stdio.h>
#include <string.h>
#include <errno.h>

static int  g_sandbox_active = 0;
static char g_sandbox_status[128] = "disabled";

#if defined(BMC_WIN)

int bmc_sandbox_disable_coredumps(void){
    return 0;
}

int bmc_sandbox_apply_worker(const char* role, const char* datadir, int allow_exec){
    (void)role; (void)datadir; (void)allow_exec;
    g_sandbox_active = 0;
    snprintf(g_sandbox_status, sizeof g_sandbox_status, "win32-noop");
    return 0;
}

#else

#include <sys/resource.h>
#include <unistd.h>

#ifdef __linux__
#include <stddef.h>
#include <stdint.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#endif

int bmc_sandbox_disable_coredumps(void){
    struct rlimit rl;
    rl.rlim_cur = 0;
    rl.rlim_max = 0;
    int rc = setrlimit(RLIMIT_CORE, &rl);
#ifdef __linux__
    (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
    return rc;
}

#ifdef __linux__
#if defined(__x86_64__)
#define BMC_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define BMC_AUDIT_ARCH AUDIT_ARCH_AARCH64
#endif

#ifdef BMC_AUDIT_ARCH
static int bmc_install_seccomp_denylist(int allow_exec){
    struct sock_filter prog[96];
    size_t n = 0;

    /* Validate architecture */
    prog[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                                             (unsigned int)offsetof(struct seccomp_data, arch));
    prog[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                                             BMC_AUDIT_ARCH, 1, 0);
    prog[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);

    /* Load syscall number */
    prog[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                                             (unsigned int)offsetof(struct seccomp_data, nr));

    /* Helper macro: reject dangerous syscall with EPERM */
#define DENY_SYS(nr_sym) do { \
    prog[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (unsigned int)(nr_sym), 0, 1); \
    prog[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)); \
} while (0)

#ifdef __NR_ptrace
    DENY_SYS(__NR_ptrace);
#endif
#ifdef __NR_kexec_load
    DENY_SYS(__NR_kexec_load);
#endif
#ifdef __NR_kexec_file_load
    DENY_SYS(__NR_kexec_file_load);
#endif
#ifdef __NR_mount
    DENY_SYS(__NR_mount);
#endif
#ifdef __NR_umount2
    DENY_SYS(__NR_umount2);
#endif
#ifdef __NR_pivot_root
    DENY_SYS(__NR_pivot_root);
#endif
#ifdef __NR_swapon
    DENY_SYS(__NR_swapon);
#endif
#ifdef __NR_swapoff
    DENY_SYS(__NR_swapoff);
#endif
#ifdef __NR_reboot
    DENY_SYS(__NR_reboot);
#endif
#ifdef __NR_init_module
    DENY_SYS(__NR_init_module);
#endif
#ifdef __NR_finit_module
    DENY_SYS(__NR_finit_module);
#endif
#ifdef __NR_delete_module
    DENY_SYS(__NR_delete_module);
#endif
#ifdef __NR_bpf
    DENY_SYS(__NR_bpf);
#endif
#ifdef __NR_userfaultfd
    DENY_SYS(__NR_userfaultfd);
#endif
#ifdef __NR_io_uring_setup
    DENY_SYS(__NR_io_uring_setup);
#endif
#ifdef __NR_io_uring_enter
    DENY_SYS(__NR_io_uring_enter);
#endif
#ifdef __NR_io_uring_register
    DENY_SYS(__NR_io_uring_register);
#endif
#ifdef __NR_unshare
    DENY_SYS(__NR_unshare);
#endif
#ifdef __NR_setns
    DENY_SYS(__NR_setns);
#endif
#ifdef __NR_keyctl
    DENY_SYS(__NR_keyctl);
#endif
#ifdef __NR_add_key
    DENY_SYS(__NR_add_key);
#endif
#ifdef __NR_request_key
    DENY_SYS(__NR_request_key);
#endif
#ifdef __NR_process_vm_readv
    DENY_SYS(__NR_process_vm_readv);
#endif
#ifdef __NR_process_vm_writev
    DENY_SYS(__NR_process_vm_writev);
#endif
#ifdef __NR_perf_event_open
    DENY_SYS(__NR_perf_event_open);
#endif
#ifdef __NR_acct
    DENY_SYS(__NR_acct);
#endif
#ifdef __NR_chroot
    DENY_SYS(__NR_chroot);
#endif
    if (!allow_exec){
#ifdef __NR_execve
        DENY_SYS(__NR_execve);
#endif
#ifdef __NR_execveat
        DENY_SYS(__NR_execveat);
#endif
    }
#undef DENY_SYS

    /* Default allow */
    prog[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;

    struct sock_fprog fprog;
    fprog.len = (unsigned short)n;
    fprog.filter = prog;
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fprog) != 0) return -1;
    return 0;
}
#endif /* BMC_AUDIT_ARCH */
#endif /* __linux__ */

int bmc_sandbox_apply_worker(const char* role, const char* datadir, int allow_exec){
    (void)datadir;
    (void)bmc_sandbox_disable_coredumps();
#if defined(__linux__) && defined(BMC_AUDIT_ARCH)
    if (bmc_install_seccomp_denylist(allow_exec) == 0){
        g_sandbox_active = 1;
        snprintf(g_sandbox_status, sizeof g_sandbox_status,
                 "linux-seccomp-bpf(role=%s,no_new_privs=1,dumpable=0,exec=%s)",
                 role ? role : "worker", allow_exec ? "allowed" : "blocked");
        return 0;
    }
    /* Kernel without seccomp or restricted container: keep RLIMIT_CORE=0 active */
    g_sandbox_active = 1;
    snprintf(g_sandbox_status, sizeof g_sandbox_status,
             "linux-rlimit-only(seccomp-errno=%d)", errno);
    return 0;
#else
    (void)allow_exec;
    g_sandbox_active = 1;
    snprintf(g_sandbox_status, sizeof g_sandbox_status,
             "posix-rlimit-core(role=%s,core=0)", role ? role : "worker");
    return 0;
#endif
}

#endif /* BMC_WIN */

int bmc_sandbox_is_active(void){
    return g_sandbox_active;
}

const char* bmc_sandbox_status_str(void){
    return g_sandbox_status;
}
