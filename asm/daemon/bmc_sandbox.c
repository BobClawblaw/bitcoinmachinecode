/* asm/daemon/bmc_sandbox.c -- OS process sandboxing (v0.7.0). */
#define _GNU_SOURCE
#include "bmc_sandbox.h"
#include <stdio.h>
#include <string.h>
#include <errno.h>

static int  g_sandbox_active = 0;
static char g_sandbox_status[160] = "disabled";

#if defined(BMC_WIN)

extern __attribute__((ms_abi)) int __bmc_win_apply_mitigations(int allow_exec);

int bmc_sandbox_disable_coredumps(void){
    return 0;
}

int bmc_sandbox_apply_worker_ex(const char* role, const char* datadir, int allow_exec, int fs_mode){
    (void)datadir; (void)fs_mode;
    int m = __bmc_win_apply_mitigations(allow_exec);
    /* Honest reporting: Win32 process mitigations + Job Object harden worker
     * execution, but no OS filesystem sandbox (like Linux Landlock) is active yet. */
    g_sandbox_active = 0;
    snprintf(g_sandbox_status, sizeof g_sandbox_status,
             "win32-mitigations(role=%s,ext_pt=%s,img_load=%s,job=%s)",
             role ? role : "worker",
             (m & 1) ? "off" : "default",
             (m & 2) ? "hardened" : "default",
             (m & 4) ? "active-proc-1" : "none");
    return 0;
}

int bmc_sandbox_apply_worker(const char* role, const char* datadir, int allow_exec){
    return bmc_sandbox_apply_worker_ex(role, datadir, allow_exec, BMC_SB_FS_NONE);
}

#else

#include <stdlib.h>
#include <sys/resource.h>
#include <unistd.h>

#ifdef __APPLE__
#include <sys/types.h>
#include <sys/ptrace.h>
#endif

#ifdef __linux__
#include <stddef.h>
#include <stdint.h>
#include <fcntl.h>
#include <dirent.h>
#include <sys/stat.h>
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

/* ---- Linux Landlock LSM (ABI v1+, raw syscalls for universal header compat) ---- */
#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#endif
#ifndef __NR_landlock_add_rule
#define __NR_landlock_add_rule       445
#endif
#ifndef __NR_landlock_restrict_self
#define __NR_landlock_restrict_self  446
#endif

#define BMC_LL_CREATE_RULESET_VERSION (1U << 0)
#define BMC_LL_RULE_PATH_BENEATH      1U

#define BMC_LL_FS_EXECUTE     (1ULL << 0)
#define BMC_LL_FS_WRITE_FILE  (1ULL << 1)
#define BMC_LL_FS_READ_FILE   (1ULL << 2)
#define BMC_LL_FS_READ_DIR    (1ULL << 3)
#define BMC_LL_FS_REMOVE_DIR  (1ULL << 4)
#define BMC_LL_FS_REMOVE_FILE (1ULL << 5)
#define BMC_LL_FS_MAKE_CHAR   (1ULL << 6)
#define BMC_LL_FS_MAKE_DIR    (1ULL << 7)
#define BMC_LL_FS_MAKE_REG    (1ULL << 8)
#define BMC_LL_FS_MAKE_SOCK   (1ULL << 9)
#define BMC_LL_FS_MAKE_FIFO   (1ULL << 10)
#define BMC_LL_FS_MAKE_BLOCK  (1ULL << 11)
#define BMC_LL_FS_MAKE_SYM    (1ULL << 12)

#define BMC_LL_FS_ALL_V1 ( \
    BMC_LL_FS_EXECUTE | BMC_LL_FS_WRITE_FILE | BMC_LL_FS_READ_FILE | \
    BMC_LL_FS_READ_DIR | BMC_LL_FS_REMOVE_DIR | BMC_LL_FS_REMOVE_FILE | \
    BMC_LL_FS_MAKE_CHAR | BMC_LL_FS_MAKE_DIR | BMC_LL_FS_MAKE_REG | \
    BMC_LL_FS_MAKE_SOCK | BMC_LL_FS_MAKE_FIFO | BMC_LL_FS_MAKE_BLOCK | \
    BMC_LL_FS_MAKE_SYM )

#define BMC_LL_FS_RO_DIR   (BMC_LL_FS_READ_FILE | BMC_LL_FS_READ_DIR | BMC_LL_FS_EXECUTE)
#define BMC_LL_FS_RO_FILE  (BMC_LL_FS_READ_FILE | BMC_LL_FS_EXECUTE)
#define BMC_LL_FS_RW_DIR   (BMC_LL_FS_READ_FILE | BMC_LL_FS_WRITE_FILE | BMC_LL_FS_READ_DIR | \
                            BMC_LL_FS_REMOVE_DIR | BMC_LL_FS_REMOVE_FILE | BMC_LL_FS_MAKE_DIR | \
                            BMC_LL_FS_MAKE_REG | BMC_LL_FS_MAKE_SOCK | BMC_LL_FS_MAKE_FIFO | \
                            BMC_LL_FS_MAKE_SYM)
#define BMC_LL_FS_RW_FILE  (BMC_LL_FS_READ_FILE | BMC_LL_FS_WRITE_FILE)

struct bmc_ll_ruleset_attr {
    uint64_t handled_access_fs;
};

struct bmc_ll_path_beneath_attr {
    uint64_t allowed_access;
    int32_t  parent_fd;
} __attribute__((packed));

static int bmc_ll_is_sensitive_entry(const char* name){
    if (!name || !name[0]) return 1;
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) return 1;
    if (strncmp(name, "bmcwallet.enc", 13) == 0) return 1;
    if (strcmp(name, "wallets") == 0) return 1;
    if (strcmp(name, "wallet.dat") == 0) return 1;
    if (strcmp(name, ".cookie") == 0 || strcmp(name, "rpc.cookie") == 0) return 1;
    if (strcmp(name, "bitcoin.conf") == 0) return 1;
    if (strcmp(name, "tor_onion.key") == 0 || strcmp(name, "i2p_priv.key") == 0) return 1;
    size_t n = strlen(name);
    if (n >= 4 && strcmp(name + n - 4, ".key") == 0) return 1;
    if (n >= 5 && strcmp(name + n - 5, ".seed") == 0) return 1;
    if (n >= 7 && strcmp(name + n - 7, ".wallet") == 0) return 1;
    if (n >= 9 && strcmp(name + n - 9, ".mnemonic") == 0) return 1;
    return 0;
}

static void bmc_ll_add_path(int ruleset_fd, const char* path, int rw){
    if (!path || !path[0]) return;
    int fd = open(path, O_PATH | O_CLOEXEC);
    if (fd < 0) return;
    struct stat st;
    if (fstat(fd, &st) == 0){
        struct bmc_ll_path_beneath_attr rule;
        if (S_ISDIR(st.st_mode))
            rule.allowed_access = rw ? BMC_LL_FS_RW_DIR : BMC_LL_FS_RO_DIR;
        else
            rule.allowed_access = rw ? BMC_LL_FS_RW_FILE : BMC_LL_FS_RO_FILE;
        rule.parent_fd = fd;
        (void)syscall(__NR_landlock_add_rule, ruleset_fd, BMC_LL_RULE_PATH_BENEATH, &rule, 0);
    }
    close(fd);
}

/* Install Landlock LSM filesystem confinement.
 * Returns 1 if enforced, 0 if unsupported/skipped. */
static int bmc_install_landlock(const char* datadir, int fs_mode){
    if (fs_mode == BMC_SB_FS_NONE || !datadir || !datadir[0]) return 0;
    long abi = syscall(__NR_landlock_create_ruleset, NULL, 0, BMC_LL_CREATE_RULESET_VERSION);
    if (abi < 1) return 0;

    struct bmc_ll_ruleset_attr attr;
    attr.handled_access_fs = BMC_LL_FS_ALL_V1;
    int rfd = (int)syscall(__NR_landlock_create_ruleset, &attr, sizeof attr, 0);
    if (rfd < 0) return 0;

    /* Minimal system read-only paths needed by libc/DNS/TLS/CSPRNG */
    static const char* const ro_paths[] = {
        "/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf",
        "/etc/localtime", "/etc/ld.so.cache", "/etc/ssl",
        "/usr", "/lib", "/lib64", "/proc/self"
    };
    for (size_t i = 0; i < sizeof(ro_paths) / sizeof(ro_paths[0]); i++)
        bmc_ll_add_path(rfd, ro_paths[i], 0);

    /* Device nodes needed by CSPRNG and stdio redirection */
    bmc_ll_add_path(rfd, "/dev/null", 1);
    bmc_ll_add_path(rfd, "/dev/urandom", 0);
    bmc_ll_add_path(rfd, "/dev/random", 0);

    if (fs_mode == BMC_SB_FS_DATADIR){
        bmc_ll_add_path(rfd, datadir, 1);
    } else if (fs_mode == BMC_SB_FS_NON_WALLET){
        /* Allow non-wallet entries currently in datadir; explicitly exclude
         * wallet files, wallets/, cookies, keys, and bitcoin.conf. */
        DIR* d = opendir(datadir);
        if (d){
            struct dirent* de;
            char full[1024];
            while ((de = readdir(d)) != NULL){
                if (bmc_ll_is_sensitive_entry(de->d_name)) continue;
                int n = snprintf(full, sizeof full, "%s/%s", datadir, de->d_name);
                if (n > 0 && (size_t)n < sizeof full)
                    bmc_ll_add_path(rfd, full, 1);
            }
            closedir(d);
        }
    }

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0){ close(rfd); return 0; }
    long rc = syscall(__NR_landlock_restrict_self, rfd, 0);
    close(rfd);
    return (rc == 0) ? 1 : 0;
}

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

int bmc_sandbox_apply_worker_ex(const char* role, const char* datadir, int allow_exec, int fs_mode){
    (void)bmc_sandbox_disable_coredumps();
#if defined(__linux__) && defined(BMC_AUDIT_ARCH)
    int ll_on = bmc_install_landlock(datadir, fs_mode);
    int sc_ok = (bmc_install_seccomp_denylist(allow_exec) == 0);
    if (sc_ok || ll_on){
        g_sandbox_active = 1;
        snprintf(g_sandbox_status, sizeof g_sandbox_status,
                 "linux-%s%s%s(role=%s,no_new_privs=1,dumpable=0,exec=%s,fs=%s)",
                 sc_ok ? "seccomp-bpf" : "",
                 (sc_ok && ll_on) ? "+" : "",
                 ll_on ? "landlock" : "",
                 role ? role : "worker",
                 allow_exec ? "allowed" : "blocked",
                 fs_mode == BMC_SB_FS_NON_WALLET ? "non-wallet" :
                 fs_mode == BMC_SB_FS_DATADIR ? "datadir" : "unrestricted");
        return 0;
    }
    /* Kernel without seccomp/landlock: RLIMIT_CORE=0 only; report inactive honestly. */
    g_sandbox_active = 0;
    snprintf(g_sandbox_status, sizeof g_sandbox_status,
             "linux-rlimit-only(seccomp-errno=%d)", errno);
    return 0;
#else
    (void)datadir; (void)allow_exec; (void)fs_mode;
    /* Honest reporting: RLIMIT_CORE=0 disables core dumps, but no OS kernel
     * syscall/filesystem sandbox is active on this platform yet. */
    g_sandbox_active = 0;
#ifdef __APPLE__
    /* Deny debugger attach (PT_DENY_ATTACH) unless developer explicitly opts in
     * via BMC_ALLOW_PTRACE=1. Still report g_sandbox_active = 0 because Darwin
     * lacks Linux seccomp-bpf + Landlock syscall/filesystem confinement here. */
    int pt_denied = 0;
    const char* allow_pt = getenv("BMC_ALLOW_PTRACE");
    if (!allow_pt || strcmp(allow_pt, "1") != 0){
        if (ptrace(PT_DENY_ATTACH, 0, 0, 0) == 0) pt_denied = 1;
    }
    snprintf(g_sandbox_status, sizeof g_sandbox_status,
             "darwin-rlimit-core%s(role=%s,core=0,ptrace=%s)",
             pt_denied ? "+pt-deny-attach" : "-only",
             role ? role : "worker",
             pt_denied ? "denied" : "allowed");
#else
    snprintf(g_sandbox_status, sizeof g_sandbox_status,
             "posix-rlimit-core-only(role=%s,core=0)", role ? role : "worker");
#endif
    return 0;
#endif
}

int bmc_sandbox_apply_worker(const char* role, const char* datadir, int allow_exec){
    int fs_mode = (allow_exec == 0 && datadir && datadir[0]) ? BMC_SB_FS_DATADIR : BMC_SB_FS_NONE;
    return bmc_sandbox_apply_worker_ex(role, datadir, allow_exec, fs_mode);
}

#endif /* BMC_WIN */

int bmc_sandbox_is_active(void){
    return g_sandbox_active;
}

const char* bmc_sandbox_status_str(void){
    return g_sandbox_status;
}
