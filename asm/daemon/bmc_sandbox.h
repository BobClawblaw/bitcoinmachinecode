/* asm/daemon/bmc_sandbox.h -- OS process sandboxing & crash-dump hardening (v0.5.0).
 *
 * Applies defense-in-depth syscall and core-dump restrictions to bmcbitcoind
 * worker processes (P2P network I/O, RPC, Esplora):
 *   - All POSIX: RLIMIT_CORE = 0 (no core dumps leaking wallet keys or memory).
 *   - Linux:     PR_SET_NO_NEW_PRIVS + PR_SET_DUMPABLE(0) + seccomp-bpf filter
 *                blocking privilege escalation, kernel attack surfaces (ptrace,
 *                bpf, io_uring, userfaultfd, mount, unshare, kexec, modules,
 *                keyctl, process_vm_*, perf_event_open), and optionally
 *                execve/execveat on non-spawning worker processes.
 *   - macOS:     RLIMIT_CORE = 0.
 *   - Windows:   No-op (compiled cleanly under BMC_WIN).
 */
#ifndef BMC_SANDBOX_H
#define BMC_SANDBOX_H

/* Disable core dumps (RLIMIT_CORE = 0, plus PR_SET_DUMPABLE = 0 on Linux).
 * Returns 0 on success, -1 on error. */
int bmc_sandbox_disable_coredumps(void);

/* Apply process sandbox to the current process.
 *   role:       human-readable tag for logs (e.g. "p2p-worker", "daemon-main")
 *   datadir:    optional datadir path (reserved for Landlock / audit logging)
 *   allow_exec: 1 if this process must posix_spawn/execve helpers (index builders,
 *               notify hooks, HWI signer); 0 to also block execve/execveat.
 * Returns 0 on success (or graceful no-op on unsupported platform), -1 on hard failure. */
int bmc_sandbox_apply_worker(const char* role, const char* datadir, int allow_exec);

/* Query active sandbox state for RPC/logging/tests. */
int bmc_sandbox_is_active(void);
const char* bmc_sandbox_status_str(void);

#endif /* BMC_SANDBOX_H */
