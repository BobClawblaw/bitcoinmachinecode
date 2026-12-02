/* asm/daemon/bmc_sandbox.h -- OS process sandboxing & crash-dump hardening (v0.7.0).
 *
 * Applies defense-in-depth syscall, filesystem, and core-dump restrictions to
 * bmcbitcoind worker processes (P2P network I/O, DLC download/commit, UTXO
 * flush/compaction, RPC):
 *   - All POSIX: RLIMIT_CORE = 0 (no core dumps leaking wallet keys or memory).
 *   - Linux:     PR_SET_NO_NEW_PRIVS + PR_SET_DUMPABLE(0) + seccomp-bpf filter
 *                blocking privilege escalation, kernel attack surfaces (ptrace,
 *                bpf, io_uring, userfaultfd, mount, unshare, kexec, modules,
 *                keyctl, process_vm_*, perf_event_open), and optionally
 *                execve/execveat on non-spawning worker processes; plus
 *                optional Landlock LSM filesystem confinement isolating wallet
 *                files and user home directories from non-wallet workers.
 *   - macOS:     RLIMIT_CORE = 0 (reports bmc_sandbox_is_active() == 0 honestly
 *                until kernel confinement is active).
 *   - Windows:   No-op (compiled cleanly under BMC_WIN; reports active == 0).
 */
#ifndef BMC_SANDBOX_H
#define BMC_SANDBOX_H

/* Filesystem confinement mode for Linux Landlock LSM: */
#define BMC_SB_FS_NONE       0  /* No Landlock FS restriction (e.g. daemon-main) */
#define BMC_SB_FS_NON_WALLET 1  /* Allow system RO + non-wallet entries in datadir (blocks wallets, .cookie, ~/.ssh) */
#define BMC_SB_FS_DATADIR    2  /* Allow system RO + full datadir RW (blocks ~/.ssh, /home, system writes) */

/* Disable core dumps (RLIMIT_CORE = 0, plus PR_SET_DUMPABLE = 0 on Linux).
 * Returns 0 on success, -1 on error. */
int bmc_sandbox_disable_coredumps(void);

/* Apply process sandbox to the current process with explicit FS mode.
 *   role:       human-readable tag for logs (e.g. "p2p-inbound", "utxo-flush")
 *   datadir:    optional datadir path for Landlock confinement
 *   allow_exec: 1 if this process must posix_spawn/execve helpers; 0 to block execve/execveat
 *   fs_mode:    one of BMC_SB_FS_NONE, BMC_SB_FS_NON_WALLET, BMC_SB_FS_DATADIR
 * Returns 0 on success (or graceful fallback on unsupported platform), -1 on hard failure. */
int bmc_sandbox_apply_worker_ex(const char* role, const char* datadir, int allow_exec, int fs_mode);

/* Convenience wrapper: allow_exec=1 uses BMC_SB_FS_NONE; allow_exec=0 uses BMC_SB_FS_DATADIR. */
int bmc_sandbox_apply_worker(const char* role, const char* datadir, int allow_exec);

/* Query active sandbox state for RPC/logging/tests.
 * Returns 1 ONLY when real OS kernel confinement (seccomp-bpf / Landlock) is active;
 * returns 0 when only RLIMIT_CORE=0 fallback or no-op ran. */
int bmc_sandbox_is_active(void);
const char* bmc_sandbox_status_str(void);

#endif /* BMC_SANDBOX_H */
