# Bitcoin Machine Code (`bmc`) — 2026-11-27 Full Code Audit & Remediation Report

**Release Date:** 2026-11-27  
**Branch:** `fix/2026-11-27-audit-remediation` (based on `main` @ `98d12768`)  
**Audit Baseline:** 8-track static review across ~363,183 LOC (~258 source files inspected across `asm/`, `asm/daemon/`, `asm/cuda/`, `port/osx/`, and `scripts/`)  
**Companion Audit Report:** [CODE_AUDIT_2026-11-27.md](CODE_AUDIT_2026-11-27.md)  
**GitHub Pages Documentation:** `site/` (deployed via `.github/workflows/pages.yml`)

---

## 1. Executive Summary

Following the full 8-track code audit of `bitcoinmachinecode` (`bmc`) conducted on 2026-11-27, a two-wave remediation campaign resolved **every CRITICAL defect (15/15)**, **every HIGH finding group (21/21)**, and **12 high-impact MEDIUM findings** across Linux x86-64 NASM assembly, macOS Apple Silicon (Darwin ARM64) assembly, shared C daemon/RPC/wallet/mempool modules, CUDA batch verification kernels, and build/QA tooling.

### Remediation Totals

| Severity | Audited | Remediated (Wave 1) | Remediated (Wave 2) | Total Resolved | Verification |
|---|---:|---:|---:|---:|---|
| **CRITICAL** | 15 | 15 (CRIT-10 partial) | +1 (CRIT-10 atomic rollback) | **15 / 15 (100%)** | Dedicated regression tests + full Linux & macOS gates |
| **HIGH** | 21 groups | 16 (12 full, 4 partial) | +9 (5 new + 4 completions) | **21 / 21 (100%)** | Dedicated regression tests + static audits + live node |
| **MEDIUM** | 28 | — | 12 high-impact fixes | **12 fixed** | Regression tests + ASan/UBSan + full gates |

### Systemic Themes Addressed

1. **Remote & Local Memory Safety:** Eliminated unauthenticated remote `.bss` overflow (`getblocktxn`), remotely reachable heap overflow & `size_t` underflow (`script_asm()`), cross-architecture stack overflows (`node_fetch_headers`, `cons_verify`, `msg_digest`), PSBT/raw-tx bounds bugs, and macOS uninitialized-stack `munmap()` / `close()` hazards.
2. **Consensus, Funds & Mempool Integrity:** Fixed P2TR/P2WSH address program zero-length bug (`wallet_validate_address`), `addhdkey` xprv key corruption & BnB `pickcap` overrun, mempool duplicate-input and `MAX_MONEY` overflow checks, atomic multi-tx package commit with rollback, Miniscript `thresh(>255)`, contextual `bad-version` & BIP94 timewarp enforcement on submitted/pushed blocks, ARM64 SegWit parser drift, and live `estimatesmartfee` / BIP133 `feefilter` activation.
3. **DoS Resistance, Privacy & Concurrency:** Replaced O(N) full-chain block scan in `getblocktxn` with O(1) `ht_idx` lookup + STO-10 header verification, closed Tor/proxy clearnet leaks in `addr_gather_from` and added full SOCKS5 stream isolation to proxied IPv6/CJDNS/DNS paths, hardened HTTP framing against request smuggling (`Transfer-Encoding` / duplicate / negative `Content-Length`), bounded external signers with `g_exec_lock` yielding + 30s process-group timeout, and eliminated multithreaded races across RPC, Esplora, and MuSig2.
4. **Storage Durability, Process Lifecycle & Cross-Platform Parity:** Protected `store_truncate_to` against boundary holes, fixed `store_prune` fd mismatch, added probe-first WAL tombstone deduplication and fail-closed reload on `tomb_cap` overflow, added on-disk tail truncation on reorg for `txindex.tail` and `txospender.tail`, replaced unsafe `SIGCHLD=SIG_IGN` `waitpid()` calls with `CLOEXEC` pipes, hardened macOS builds (`-fstack-protector-strong -D_FORTIFY_SOURCE=2`, `F_FULLFSYNC` via `asm/bmc_fsync.h`, `set -o pipefail`), and added `pthread_key` cleanup for per-thread LSM run mappings.

---

## 2. Detailed Remediation Log

### 2.1 CRITICAL Findings (15 / 15 Resolved)

| ID | Wave | Files Modified | Root Cause | Fix & Safeguard |
|---|---|---|---|---|
| **CRIT-01** | W1 | `asm/bitcoin_serve.asm`, `port/osx/bitcoin_serve.S` | `getblocktxn` compared byte offset against virtual address `bt_buf + 8 MiB` and truncated indices to 16 bits, enabling remote unauthenticated `.bss` overflow. | Compare byte offset + `txlen` (with overflow check) against `8 MiB` capacity; reject differential indices `>= 0x10000` before `u16` store. |
| **CRIT-02** | W1 | `asm/bitcoin_cons.asm` | `cons_verify` passed `[rbp-0x100000]` (1 MiB) to `tx_txid`, overlapping its own locals (`rbp-0xd8..rbp-0x10`) and saved `rbx` (`rbp-0x08`). | Realigned stack frame so the 1 MiB scratch region lies strictly below all locals and saved registers with 16-byte call alignment. |
| **CRIT-03** | W1 | `asm/rpc_chain.c` | `script_asm()` added unchecked `snprintf` return lengths to `len`, overflowing `out` and underflowing `cap - len` on opcode-dense scripts. | Replaced with checked dynamic buffer growth before every append, handling truncation safely. |
| **CRIT-04** | W1 | `asm/bitcoind.asm`, `port/osx/bitcoind.S` | `node_fetch_headers` allocated only 112 B (ARM64) / 288 B (x86-64) for `getheaders`, smashing stack on multi-hash locators. | Allocated `>= 1152` B scratch buffer and capped locator count `<= 32` on both architectures. |
| **CRIT-05** | W1 | `asm/rpc_commands.c`, `asm/rpc_wallet_ops.c` | Missing upper bounds in `psbt_decode_common` (`kh[140]`), `cmd_fundrawtransaction` (`tx[200000]`), `cmd_signrawtransactionwithkey` (`in_outpoint[10000]` + txlen), and `psbt_process`. | Enforced exact key/tx/input bounds and checked every byte offset against `txlen` inside every loop. |
| **CRIT-06** | W1 | `asm/rpc_wallet_ops.c`, `asm/bitcoin_bip32.asm`, `port/osx/bitcoin_bip32.S`, `asm/wallet_bnb.c` | `cmd_addhdkey` passed 33 bytes to `bip32_extkey_serialize` (overflowing `ser[78]` & corrupting xprv); `wallet_bnb_select` lacked backtrack at `pickcap`. | Pass 32-byte privkey, clamp `keylen <= 32` for `is_priv` in both assemblies, and backtrack/clamp at `pickcap` in BnB. |
| **CRIT-07** | W1 | `port/osx/bitcoin_idxscan.S`, `port/osx/bitcoind.S`, `port/osx/node_log.S` | `_idxscan_progress` jumped to `.ip_flush` on `openat` failure (reading uninitialized stack & calling `close(garbage)`) and missed Darwin `svc #0x80` carry-flag error convention. | Jump to clean return on `openat` failure; check `b.cs` on Darwin raw syscalls. |
| **CRIT-08** | W1 | `asm/wallet_core.c` | `wallet_validate_address_ex` copied 32-byte witness programs for P2TR/P2WSH without setting `*proglen = 32`, leaving caller's `prog32` uninitialized. | Set `*proglen = 32` (with `progcap >= 32` check) in both P2TR and P2WSH branches. |
| **CRIT-09** | W1 | `asm/bitcoin_mempool_policy.c` | Mempool admission omitted duplicate-input, non-null prevout, per-output `MAX_MONEY`, and cumulative `sum_out` overflow checks. | Enforced unique prevouts, non-null prevouts, `v <= MAX_MONEY`, and overflow-checked `sum_out <= MAX_MONEY`. |
| **CRIT-10** | W1+W2 | `asm/bitcoin_mempool_policy.c`, `asm/daemon/tx_accept.c`, `asm/daemon/tx_relay.c`, `asm/daemon/main.c` | Ephemeral-dust Rule 2 missed package-staged parents in dry runs; Pass-2 commits lacked rollback on partial package failure. | Resolve parents across `mp` + `g_pkg_tx`; added `tx_accept_rollback_tx()` and reverse-order rollback in both `txr_submit_1p1c` and `txsub_package`. |
| **CRIT-11** | W1 | `asm/miniscript.h`, `asm/miniscript.c` | `ms_node_t.nsubs` was `uint8_t`, silently truncating Tapscript `thresh()` with `> 255` subexpressions modulo 256. | Widened `ms_node_t.nsubs` to `uint32_t` with explicit bounds validation. |
| **CRIT-12** | W1 | `asm/bitcoin_store.asm`, `port/osx/bitcoin_store.S` | `store_truncate_to` interpreted an all-zero hole at `target_height + 1` as `(file_no=0, data_pos=0)`, wiping `blk00000.dat` and unlinking all later files. | Refuse truncation whenever `target_height + 1` is an all-zero hole record. |
| **CRIT-13** | W1 | `asm/bitcoin_store.asm`, `port/osx/bitcoin_store.S` | `store_prune` ignored `store_set_prune` failure and left `cur_blk_fd` pointing to `first_retained_file` while `cur_file_no` remained at tip. | Check `store_set_prune` return and close/reset `cur_blk_fd = -1` after boundary compaction. |
| **CRIT-14** | W1 | `asm/daemon/index_trail.c` | Under `SIGCHLD=SIG_IGN`, `waitpid()` returned `ECHILD` which `reap()` treated as exit 0, invoking `on_run()` to delete live tails after crashed builders. | Verified builder exit status via `CLOEXEC` status pipe and verified target run file existence on disk before calling `on_run()`. |
| **CRIT-15** | W1 | `asm/daemon/notify.c` | `notify_run()` called `waitpid(p, &st, 0)` under `SIGCHLD=SIG_IGN`, blocking the download worker until *all* children exited under POSIX rules. | Replaced `waitpid()` wait with a `CLOEXEC` pipe EOF handshake between parent and intermediate child. |

---

### 2.2 HIGH Findings (21 / 21 Groups Resolved)

| ID | Wave | Files Modified | Summary of Fix |
|---|---|---|---|
| **H-01** | W1 | `asm/daemon/tx_accept.c` | Assigned `g_pol_state_for_fees = g_pol_state` *after* `g_pol_state` allocation/initialization, restoring live `estimatesmartfee` recording and peer BIP133 `feefilter` enforcement. |
| **H-02** | W1 | `asm/bitcoin_serve.asm`, `port/osx/bitcoin_serve.S` | Fixed inbound `feefilter` command match (`"ilte"` instead of `"ilt\0"`) on both x86-64 and ARM64. |
| **H-03** | W1 | `asm/bitcoin_net.asm` | Checked `fd_read_full` return value in `p2p_read_core` before accepting payload bytes. |
| **H-04** | W1 | `asm/rpc_server.c` | Widened `g_last_auth_user` TLS buffer to 256 bytes matching `rpcuser[256]`, closing `-rpcwhitelist` bypass for usernames `>= 64` chars. |
| **H-05** | W1 | `asm/daemon/utxo_live.c`, `asm/daemon/blk_submit.c` | Replaced pointer-addition bounds checks with wrap-free remaining-byte checks (`avail < need`). |
| **H-06** | W1 | `asm/daemon/utxo_live.c` | Enforced `hdr_contextual_ok` (`bad-version`) and `hdr_timewarp_ok` (BIP94) on submitted and pushed blocks. |
| **H-07** | W1 | `port/osx/bitcoin_cons.S` | Fixed ARM64 OOB read, rejected non-`0x01` SegWit flags, and fixed `0xff` witness item count decoding. |
| **H-08** | W2 | `asm/bitcoin_serve.asm`, `port/osx/bitcoin_serve.S` | Switched inbound `getblocktxn` block lookup from O(N) `node_serve_block_by_hash` chain scan to O(1) `idx_get(ht_idx, ...)` + `node_serve_block` + STO-10 `block_hash` verification (with fallback only when `ht_idx == NULL` in unit tests). |
| **H-09** | W1 | `asm/bitcoind.asm`, `port/osx/bitcoind.S` | Checked signed `< 0` error return from `p2p_headers_count` in `node_sync_multi`. |
| **H-10** | W2 | `asm/daemon/addr_ingest.c`, `asm/daemon/dialer.c` | Routed `addr_gather_from()` through `dialer_connect()` (enforcing `-proxy` / `-onlynet`), and enabled per-connection random SOCKS5 stream isolation (`dialer_isolation_creds`) in `dialer_connect_name()` and proxied IPv6/CJDNS dials. |
| **H-11** | W1 | `asm/rpc_server.c`, `asm/daemon/main.c` | Closed `g_esp_fd` in forked children (`FD_CLOEXEC` + `rpc_server_close_listener_in_child`) and called `bmc_v2_close()` on peer fd close. |
| **H-12** | W1 | `asm/daemon/tx_accept.c` | Replaced fixed 512-input stack arrays in `txacc_sigop_cost` and `txacc_witness_standard` with dynamic allocation so `>512`-input transactions are never skipped. |
| **H-13** | W2 | `asm/bitcoin_utxo_lsm.asm`, `port/osx/bitcoin_utxo_lsm.S` | In `utxo_lsm_reload` WAL `DEL` replay: probe tombstone hash table first to deduplicate repeated `DEL`s, and fail closed (close WAL fd, return `-1`) if unique tombstones reach `tomb_cap` rather than silently resurrecting spent UTXOs. |
| **H-14** | W1+W2 | `asm/daemon/bfilter_index.c`, `asm/daemon/tx_index_tail.c`, `asm/daemon/txosp_tail.c` | Fixed reorg truncation order in `bfilter_index.c` (W1); added atomic on-disk truncation (`txit_truncate_on_disk` / `tspt_truncate_on_disk`) in `txit_on_truncate`, `tsp_on_truncate`, and boot recovery so post-reorg restarts never skip replacement blocks (W2). |
| **H-15** | W2 | `port/osx/bitcoin_store_fast.S` | Checked `MAP_MAGIC` at `st + MAP_MAGIC_OFF` in `_store_map_init` / `_store_map_close` before calling `_munmap`, preventing unmapping uninitialized garbage pointers on macOS. |
| **H-16** | W1+W2 | `asm/rest.c`, `asm/rpc_chain.c`, `asm/rpc_node.c` | Fixed unauth `POST /rest/getutxos.hex` 4.5 MB/req leak (W1); converted `opname()` to compile-time `static const` table, added `g_pri_mu` + snapshot around `g_pri[]` across NOLOCK/EXCL lanes, made error buffers `__thread`, and moved `cmd_abortprivatebroadcast` buffer to stack (W2). |
| **H-17** | W2 | `asm/rpc_signer.c`, `asm/rpc_signer.h` | Yielded `g_exec_lock` around external signer execution under dedicated `g_signer_mu`, isolated signer children in their own process group (`setpgid(0,0)`), and enforced a bounded 30s `poll()` deadline (`rpc_signer_set_timeout_ms`) with `SIGTERM`/`SIGKILL` cleanup. |
| **H-18** | W1+W2 | `asm/rpc_wallet_ops.c`, `asm/musig2.c`, `asm/musig2.h`, `asm/wallet_core.c` | Wiped `g_hdk` on wallet switch/unload (W1); moved MuSig2 scratch off `.bss` onto stack, volatile-wiped all MuSig2/BIP39 secret intermediates, and added `musig2_secnonce_wipe()` (W2). |
| **H-19** | W1 | `asm/rpc_commands.c`, `asm/bip32_ckdpub.c`, `asm/wallet_msgsign.c`, `asm/rpc_wallet_ops.c` | Fixed BIP143 `SIGHASH_SINGLE`, `msg_digest` stack overflow, CRY-2 borrow-wrap & `x==p` checks, and `0600` `O_NOFOLLOW` + `fsync` wallet backups. |
| **H-20** | W1+W2 | `port/osx/bitcoind.S`, `port/osx/build_*.sh`, `port/osx/run_tests.sh`, `asm/cuda/*.cu`, `asm/bmc_fsync.h` | Fixed ARM64 IBD slot aliasing, enabled `-fstack-protector-strong -D_FORTIFY_SOURCE=2` and `set -o pipefail`, fixed CUDA BIP340 (`pk>=p`, `e==0`, `sqrt_p` carry) and SHA256 padding OOB (W1); added cross-platform `bmc_fsync_durable()` using `fcntl(F_FULLFSYNC)` on Darwin (W2). |
| **H-21** | W1+W2 | `asm/daemon/node_config.c`, `asm/daemon/zmq_notify.c`, `asm/daemon/main.c` | Validated `par=` bounds (`-1..64`), advanced lapped ZMQ sequence cursors (W1); invoked `zmqpub_close()` cleanly on download worker shutdown (W2). |

---

### 2.3 High-Impact MEDIUM Findings Remediated (Wave 2 — 12 Fixes)

| ID | File(s) | Defect & Remediation |
|---|---|---|
| **MED-01** | `asm/daemon/tx_verify.c` | Committed `g_txv_in` and `g_txv_results` `realloc()` updates independently so a failure in the second never leaves the first pointer dangling. |
| **MED-02** | `asm/daemon/tx_verify.c` | Added fork-PID check (`g_txvb_pool_pid`) in `txvb_pool_ensure()` to reset worker pool state after `fork()` instead of deadlocking on parent threads. |
| **MED-03** | `asm/daemon/tx_verify.c` | Guarded `tx_legacy_sigops() < 0` against `(u64)(-1) * 4` wrap, returning `80001ULL` (`> MAX_BLOCK_SIGOPS_COST`) to fail closed. |
| **MED-04** | `asm/daemon/mempool_cfg.c` | `mp_lock_at()` logs fatal error and calls `abort()` on non-`EOWNERDEAD` mutex lock failures instead of running unprotected. |
| **MED-05** | `asm/daemon/fee_estimator.c` | Guarded `confct > height` against unsigned bin-index underflow on early blocks; validated persisted doubles with `isfinite() && v >= 0.0` in `st_read()`. |
| **MED-07** | `asm/daemon/banlist.c` | Replaced 64 KiB static buffer in `banlist_load()` with `fstat()` + dynamic `malloc()` (capped at 16 MiB) and `bmc_fsync_durable()`. |
| **MED-08** | `asm/daemon/cmpct_recv.c` | Expanded `S.pre` to 8 MiB and copied mempool-matched txs into `S.pre` before returning for `getblocktxn`, preventing dangling pointers into compactable shared mempool blobs across round trips. |
| **MED-09** | `asm/rpc_server.c` | Added strict `parse_content_length()` rejecting `Transfer-Encoding`, duplicate `Content-Length`, negative/non-numeric/oversize lengths with `400 Bad Request` on both JSON-RPC and Esplora listeners. |
| **MED-10** | `asm/rpc_esplora.c` | Added `g_mp_refreshing` re-entrancy guard across `mp_call()` lock releases and NULL checks on all `realloc()` calls. |
| **MED-11** | `asm/utxo_lsm_mm.c` | Added `pthread_key_t` destructor (`mm_thread_dtor`) to `munmap()` and `close()` all per-thread LSM run cache slots on thread exit. |
| **MED-12** | `asm/daemon/main.c` | Expanded four 162 KB `tx_txid` scratch buffers in the worker submission loop to 1 MiB. |
| **MED-13** | `scripts/makefile_prereq_audit.py` | Auto-detects GNU Make `>= 4.0` (`gmake` on macOS) and exits non-zero with a clear diagnostic rather than silently passing under GNU Make 3.81. |

---

## 3. Regression Test Coverage (`asm/tests/test_audit_2026_11_27.c`)

Added a dedicated 16-test regression harness wired into both `asm/Makefile` (`make test`) and `port/osx/run_tests.sh`:

1. **CRIT-08:** `wallet_validate_address` populates exact 32-byte witness programs for BIP350 P2TR and BIP173 P2WSH vectors.
2. **CRIT-06a:** `bip32_extkey_serialize` clamps `is_priv` `keylen` to 32 bytes without overflowing `ser[78]`.
3. **CRIT-06b:** `wallet_bnb_select` respects `pickcap` without writing past `pick[pickcap - 1]`.
4. **CRIT-09:** `mpool_policy_test` rejects duplicate inputs (`bad-txns-inputs-duplicate`) and output value `> MAX_MONEY` / overflow (`bad-txns-vout-toolarge`).
5. **CRIT-11:** Miniscript Tapscript `thresh(1, ...)` with 260 subexpressions preserves 32-bit `nsubs == 260`.
6. **CRIT-12:** `store_truncate_to` refuses an all-zero hole at `target_height + 1` without truncating `blk00000.dat`.
7. **CRIT-14:** `index_trail` under `SIGCHLD=SIG_IGN` detects a failing child builder, enters `IT_BACKOFF`, and never invokes `on_run()`.
8. **CRIT-15:** `notify_run` under `SIGCHLD=SIG_IGN` returns in `< 3s` even when an unrelated sleeping child process exists.
9. **H-19:** `msg_sign` safely rejects a 65,530-byte message without stack overflow.
10. **H-21:** `node_config_load` rejects `par=9999` while accepting `par=-1`.
11. **H-15:** `store_map_init` / `store_map_close` safely initialize an uninitialized non-zero (`0xA5`) store buffer without calling `munmap` on garbage.
12. **H-17:** `rpc_signer_enumerate` with a hung signer (`sleep 5`) and 200 ms timeout returns a clean timeout error in `< 2.5s`.
13. **H-18:** Concurrent 4-thread `musig2_nonce_gen` succeeds with zero `.bss` data races and `musig2_secnonce_wipe` zeroes all 97 bytes.
14. **MED-05:** `fest_estimate_smart` handles early height `h=2` without unsigned bin underflow, and `fest_read_file` rejects a `NaN`-poisoned `fee_estimates.dat`.
15. **MED-07:** `banlist_save` + `banlist_load` round-trips 700 bans (`> 64 KiB` JSON) without truncation.
16. **H-20:** `bmc_fsync_durable` succeeds cleanly on a regular file.

---

## 4. Verification Results

All static checks, native cross-platform test gates, sanitizer suites, and live mainnet production health checks passed on commit `025a5e16` (`bmc_build_dirty: false`):

| Gate / Environment | Scope & Command | Result |
|---|---|---|
| **Static Auditors** | `abi_stack_audit.py --external-only --check` (482 fns), `abi_callee_saved_audit.py --check` (482 fns), `makefile_prereq_audit.py` (629 rules), `makefile_runlist_audit.py` (487 test sources, 474 gated), `log_literal_len_check.py` | **ALL PASS (0 violations)** |
| **macOS Apple Silicon (`arm64`) Build** | `port/osx/build_daemon.sh`, `build_tools.sh`, `build_tools.sh --test-helpers`, `build_wallet_cli.sh` with `-Wall -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=2` | **PASS** (`bmcbitcoind` + 18 tools + 6 helpers + `bmc_wallet_cli`, 0 failures) |
| **macOS Apple Silicon (`arm64`) Test Gate** | `port/osx/run_tests.sh` (483 gated commands including all 16 checks in `test_audit_2026_11_27`) | **455 PASS, 12 SKIP, 16 N/A, 0 FAIL** |
| **Linux x86-64 Hardened Build** | `make -C asm runtime` (`nasm -f elf64 -Werror`, `gcc -no-pie -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wall -Werror -Wl,-z,relro,-z,now`) | **PASS** (`bmcbitcoind`, 32,617,072 bytes) |
| **Linux x86-64 Full Gate + Audit** | `make -C asm test` + `make -C asm gate-log-check` (ASan+UBSan `san-check`, `link-check`, `script-flags-check` vs Bitcoin Core v31.1, all 483 gated tests, `test_audit_2026_11_27: ALL PASS`) | **`GATE LOG AUDIT OK: make exited 0; all 483 gated tests ran; no failure markers.`** |
| **Live Mainnet Node Verification** | Atomic symlink deploy (`bmcbitcoind.deploy-20261127b`, commit `025a5e16`, `bmc_build_dirty: false`) | **VERIFIED LIVE:** `active`, mainnet tip `977,862 / 977,862` (`verificationprogress: 1`, `warnings: []`), mempool loaded (`12,905` txs, `optimal: true`, `fullrbf: true`), `estimatesmartfee 6 = 0.00002226` BTC/kvB |

---

## 5. Remaining Longer-Term Architectural Roadmap

The following multi-sprint architectural refactors remain tracked for future releases (no open CRITICAL or HIGH defects remain from the 2026-11-27 audit):

1. **Unified bounded binary & wire cursor (`tx_cursor.h`):** Consolidate the remaining independent CompactSize/tx parsers into a single bounds-checked header.
2. **Decompose monolithic C files:** Split `asm/daemon/main.c` (~14.7k LOC), `asm/daemon/utxo_live.c` (~5.1k LOC), `asm/rpc_chain.c` (~6.4k LOC), and `asm/rpc_commands.c` (~5.4k LOC) into cohesive compilation units.
3. **ARM64 static ABI & parity auditors:** Add `scripts/abi_arm64_audit.py` and `scripts/osx_parity_audit.py` alongside the x86-64 static auditors.
4. **Wallet AEAD container (`BMCWENC2`):** Upgrade encrypted wallet container format from AES-256-CBC to authenticated encryption (AES-256-GCM / ChaCha20-Poly1305) with backwards-compatible migration.
5. **Single-pass JSON-RPC parsing & O(1) `txacc_recently_confirmed` hash table:** Remove redundant JSON parses per request and replace the linear 64K recently-confirmed scan with an open-addressed hash table.
