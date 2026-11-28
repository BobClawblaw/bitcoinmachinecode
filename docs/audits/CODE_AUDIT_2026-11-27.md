# Bitcoin Machine Code (`bmc`) — Full Code Audit & Improvement Roadmap (2026-11-27)

**Audited ref:** `bmc_osx` @ `4af83bd6` (with baseline checked against `main` @ `98d12768`)  
**Date:** 2026-11-27  
**Scope:** Full 8-track static review across ~363,183 LOC (~258 source files inspected across `asm/`, `asm/daemon/`, `asm/cuda/`, `port/osx/`, and `scripts/`).  

**Remediation status (2026-11-27, branch `fix/2026-11-27-audit-remediation` — full details in [REMEDIATION_REPORT_2026-11-27.md](REMEDIATION_REPORT_2026-11-27.md)):**
- **CRITICALs fixed (15/15):** CRIT-01 (`bitcoin_serve.{asm,S}`), CRIT-02 (`bitcoin_cons.asm`), CRIT-03 (`rpc_chain.c`), CRIT-04 (`bitcoind.{asm,S}`), CRIT-05 (`rpc_commands.c`, `rpc_wallet_ops.c`), CRIT-06 (`rpc_wallet_ops.c`, `bitcoin_bip32.{asm,S}`, `wallet_bnb.c`), CRIT-07 (`port/osx/bitcoin_idxscan.S`), CRIT-08 (`wallet_core.c`), CRIT-09 (`bitcoin_mempool_policy.c`), CRIT-10 (`bitcoin_mempool_policy.c` package ephemeral-dust dry-run lookup + atomic Pass-2 rollback in `daemon/{tx_accept,tx_relay,main}.c`), CRIT-11 (`miniscript.{h,c}`), CRIT-12 (`bitcoin_store.{asm,S}`), CRIT-13 (`bitcoin_store.{asm,S}`), CRIT-14 (`daemon/index_trail.c`), CRIT-15 (`daemon/notify.c`).
- **HIGHs fixed (21/21 groups):** H-01 (`daemon/tx_accept.c` `g_pol_state_for_fees`), H-02 (`bitcoin_serve.{asm,S}` `feefilter`), H-03 (`bitcoin_net.asm` `fd_read_full` check), H-04 (`rpc_server.c` 256-byte `g_last_auth_user`), H-05 (`daemon/utxo_live.c` & `daemon/blk_submit.c` pointer-wrap bounds), H-06 (`daemon/utxo_live.c` `hdr_contextual_ok` + `hdr_timewarp_ok`), H-07 (`port/osx/bitcoin_cons.S` bounds + BIP144 flag + 0xff witness count), H-08 (`bitcoin_serve.{asm,S}` O(1) `ht_idx` lookup + STO-10 hash verify in `getblocktxn`), H-09 (`bitcoind.{asm,S}` `p2p_headers_count` `< 0`), H-10 (`daemon/addr_ingest.c` `dialer_connect` routing + `daemon/dialer.c` SOCKS5 stream isolation for IPv6/CJDNS/DNS), H-11 (`rpc_server.c` `g_esp_fd` child close + `FD_CLOEXEC`, `daemon/main.c` `bmc_v2_close`), H-12 (`daemon/tx_accept.c` dynamic >512-input sigop/witness check), H-13 (`bitcoin_utxo_lsm.{asm,S}` WAL DEL dedup + fail-closed on `tomb_cap`), H-14 (`daemon/bfilter_index.c` closed-fd reorg truncate + on-disk tail truncation in `daemon/{tx_index_tail,txosp_tail}.c`), H-15 (`port/osx/bitcoin_store_fast.S` `MAP_MAGIC` check before `_munmap`), H-16 (`rest.c` `raw` leak, `rpc_chain.c` const `opname()`, `rpc_node.c` `g_pri_mu` + stack buffer in `abortprivatebroadcast`), H-17 (`rpc_signer.{c,h}` `g_exec_lock` yield + process-group 30s timeout), H-18 (`rpc_wallet_ops.c` `g_hdk` wipe, `musig2.{c,h}` stack buffers + secret wipe + `musig2_secnonce_wipe`, `wallet_core.c` BIP39 entropy wipe), H-19 (`rpc_commands.c` BIP143 `SIGHASH_SINGLE`, `bip32_ckdpub.c` & `wallet_msgsign.c` CRY-2 borrow-wrap / `x==p` / `msg_digest` stack buffer, `rpc_wallet_ops.c` `0600` `O_NOFOLLOW` + `fsync` backups), H-20 (`port/osx/bitcoind.S` slot aliasing, `port/osx/build_*.sh` hardening, `port/osx/run_tests.sh` `set -o pipefail`, `asm/cuda/*.cu`, `asm/bmc_fsync.h` Darwin `F_FULLFSYNC`), H-21 (`daemon/node_config.c` `par=` validation, `daemon/zmq_notify.c` lapped cursor advance, `daemon/main.c` `zmqpub_close()` on worker shutdown).
- **High-impact MEDIUMs fixed (12):** MED-01/02/03 (`daemon/tx_verify.c` realloc safety, fork-PID worker pool guard, `tx_legacy_sigops` `< 0` wrap), MED-04 (`daemon/mempool_cfg.c` fail-loud mutex error), MED-05 (`daemon/fee_estimator.c` bin underflow + `isfinite` NaN check), MED-07 (`daemon/banlist.c` dynamic >64 KiB load), MED-08 (`daemon/cmpct_recv.c` copy matched mempool txs into `S.pre`), MED-09 (`rpc_server.c` strict `Content-Length`/`Transfer-Encoding` framing), MED-10 (`rpc_esplora.c` `g_mp_refreshing` re-entrancy guard + `realloc` checks), MED-11 (`utxo_lsm_mm.c` `pthread_key` FD/mmap cleanup), MED-12 (`daemon/main.c` 1 MiB `tx_txid` scratch), MED-13 (`scripts/makefile_prereq_audit.py` GNU Make >= 4.0 check).
- **Regression Suite & Documentation:** 16-test regression harness `asm/tests/test_audit_2026_11_27.c` wired into `asm/Makefile` and `port/osx/run_tests.sh`; comprehensive GitHub Pages documentation site in `site/` (`.github/workflows/pages.yml`); detailed release report in [REMEDIATION_REPORT_2026-11-27.md](REMEDIATION_REPORT_2026-11-27.md).

**Verification legend:**
- **`V` (Lead-Verified):** Re-read line by line directly in the source tree. All 16 CRITICAL findings and key HIGH findings are `V`.
- **`A` (Area-Auditor Verified):** Read and traced directly against source code by the dedicated subsystem reviewer.

---

## Executive Summary

`bmc` has strong engineering fundamentals — constant-time complete-formula secp256k1 point arithmetic, an iterative (stack-safe) full Miniscript engine, crash-consistent LSM manifest and undo-log ordering, a per-request JSON bump arena, and thorough follow-through on the 2026-10-23 security audit.

This full-tree audit identified **16 lead-verified CRITICAL defects** and **40 HIGH defects** across all layers, concentrated in four recurring systemic patterns:

1. **Hand-rolled binary & wire parsers (C and assembly):** 7+ independent transaction/CompactSize parsers and hand-written assembly wire parsers account for multiple remote/local buffer overflows (`bitcoin_cons.asm`, `bitcoin_serve.asm`, `bitcoind.S`/`bitcoind.asm`, `rpc_commands.c`, `rpc_wallet_ops.c`, `rpc_chain.c`).
2. **Incomplete `CheckTransaction` / `CheckBlock` unification:** Mempool admission omits duplicate-input and `MAX_MONEY`/overflow checks, `submitblock`/pushed blocks bypass `bad-version` and BIP94 timewarp rules, and a single misplaced line (`g_pol_state_for_fees = g_pol_state;` before initialization) silently disables live fee estimation and inbound BIP133 `feefilter`.
3. **Multi-process `fork()` + `SIGCHLD=SIG_IGN` + FD inheritance hazards:** Setting `signal(SIGCHLD, SIG_IGN)` in the download worker simultaneously causes `index_trail.c` to misclassify crashed index builders as successful (deleting live tail records) and causes `notify.c`'s `waitpid()` to block until *all* worker children exit under POSIX semantics. Unclosed listener/peer FDs leak across `fork()`.
4. **Cross-architecture (`port/osx/`) & monolithic-file drift:** `port/osx/*.S` lacks static ABI/stack-frame audits (allowing an uninitialized-stack arbitrary `close()` and Darwin `svc #0x80` carry-flag bug in `bitcoin_idxscan.S`, a 3-hash stack smash in `bitcoind.S`, and SegWit parsing drift in `bitcoin_cons.S`), macOS builds omit `-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2`, and `F_FULLFSYNC`, and monoliths like `asm/daemon/main.c` (14,619 LOC) impede safe reasoning.

### Scorecard by Audit Track

| Track | Files Inspected | CRITICAL | HIGH | MEDIUM | LOW | Top Urgent Issue |
|---|---:|---:|---:|---:|---:|---|
| 1. Consensus & Script VM | 30 | 1 | 3 | 5 | 1 | `cons_verify` 1 MiB stack buffer overlaps its own locals & saved `rbx` |
| 2. Mempool, Policy & Relay | 29 | 2 | 3 | 5 | 1 | Missing duplicate-input & `MAX_MONEY` checks; `g_pol_state_for_fees` always NULL |
| 3. P2P, Transport & Sync | 36 | 1 | 6 | 4 | 1 | Remote unauthenticated `.bss` overflow in inbound `getblocktxn` |
| 4. Daemon Lifecycle, IPC & Config | 20 | 1 | 4 | 4 | 2 | `notify_run()` blocks download worker under `SIGCHLD=SIG_IGN` |
| 5. Storage, LSM UTXO & Indexes | 32 | 3 | 8 | 1 | 0 | `store_truncate_to` wipes archive on boundary hole; `index_trail` deletes live tails |
| 6. RPC, REST, Esplora & JSON | 19 | 2 | 5 | 3 | 1 | Heap buffer overflow in `script_asm()` (reachable via unauth Esplora/REST) |
| 7. Crypto, Wallet, PSBT & Miniscript | 42 | 4 | 6 | 2 | 0 | `wallet_validate_address` burns P2TR/P2WSH funds to uninitialized stack memory |
| 8. macOS Port, CUDA, Build & QA | 50 | 2 | 5 | 4 | 1 | Stack smash in `_node_fetch_headers`; arbitrary `close()` in `_idxscan_progress` |
| **Total** | **258** | **16** | **40** | **28** | **7** | |

---

## 1. CRITICAL Findings (All Lead-Verified `V`)

### 1.1 Remote & Local Memory Safety

#### CRIT-01 (`V`) — Remote unauthenticated `.bss`/`.data` buffer overflow in inbound `getblocktxn`
- **Location:** `asm/bitcoin_serve.asm:328-330, 1986-1998, 2046-2056`; `port/osx/bitcoin_serve.S:2049-2061`
- **Root Cause:** The NET-1 bounds check compares a byte **offset** against an **absolute virtual address**:
  - `s_btend` is initialized to the pointer `bt_buf + (8<<20)` (`asm/bitcoin_serve.asm:328-330`).
  - `.do_getblocktxn` loads the byte offset `rax = [s_p]`, adds `rdx = [s_txlen]`, and runs `cmp rax, [s_btend]; ja .gbkt_done`. Because an offset is orders of magnitude smaller than the virtual address `bt_buf + 8 MiB`, the guard never triggers.
  - Combined with 16-bit truncation of the decoded index (`mov word [s_idxbuf + rdx*2], ax`), an attacker can wrap the differential index (`0x10000`) to request the largest transaction in a block up to 512 times, overflowing `bt_buf` (8 MiB) across `.bss`/`.data`.
- **Fix:** Store `(8<<20)` (capacity, not virtual address) in `s_btend` (or compare `bt_buf + offset + txlen` against `s_btend` with overflow checking), and reject differential indices `>= 0x10000` without 16-bit truncation.

#### CRIT-02 (`V`) — `cons_verify` 1 MiB stack buffer overlaps its own locals and saved `rbx`
- **Location:** `asm/bitcoin_cons.asm:34-43, 156-158`
- **Root Cause:** `cons_verify` reserves `sub rsp, 0x1000f8` (frame down to `rbp - 0x100100`), placing locals at `[rbp-0xd8 .. rbp-0x10]` and saved `rbx` at `[rbp-0x08]`. At lines 156–158 it passes `lea rcx, [rbp-0x100000]` with `r8d = 0x100000` to `tx_txid`. The buffer `[rbp-0x100000, rbp)` overlaps all locals and saved `rbx`.
- **Impact:** `cons_verify` runs on untrusted blocks *before* the 1,000,000-byte stripped-size weight check. A transaction with stripped size in `[1,048,361, 1,048,576]` bytes overwrites `cons_verify`'s locals and saved `rbx`.
- **Fix:** Allocate enough frame space below `-0xd8` so the 1 MiB scratch buffer ends at or below `rbp - 0xe0` (e.g., `sub rsp, 0x1000f8` with buffer at `[rbp-0x1000e0]` or `sub rsp, 0x100118` with buffer at `[rbp-0x100100]`), keeping RSP 16-byte aligned at every `call`.

#### CRIT-03 (`V`) — Heap buffer overflow via unchecked `snprintf` truncation and `size_t` underflow in `script_asm()`
- **Location:** `asm/rpc_chain.c:837-861`
- **Root Cause:** `script_asm()` allocates `cap = n * 3 + 64` bytes, but single-byte opcodes expand to up to 23 bytes (`OP_CHECKLOCKTIMEVERIFY` + space). A `realloc` check exists *only* inside the `dl > 4` pushdata branch (`:852`). Lines 846, 848, 854, and 857 do `len += (size_t)snprintf(out+len, cap-len, ...)`. Because `snprintf` returns the *would-be* length on truncation, `len` grows past `cap`, causing `out[len++] = ' '; out[len] = 0;` (`:844`) to write past the heap buffer and `cap - len` to underflow `size_t` to `~2^64`.
- **Impact:** Remotely triggerable via unauthenticated Esplora/REST routes or RPC calls (`getrawtransaction`, `getblock`, `decodescript`) on any script with ~6+ opcodes.
- **Fix:** Grow `out` before every append via a shared `buf_append` / `buf_appendf` helper that ensures capacity before writing and handles `snprintf` errors/truncation safely.

#### CRIT-04 (`V`) — Stack buffer overflow in `_node_fetch_headers` / `node_fetch_headers` for multi-hash locators
- **Location:** `port/osx/bitcoind.S:1345-1366`; `asm/bitcoind.asm:1504-1524`
- **Root Cause:**
  - On macOS/ARM64 (`port/osx/bitcoind.S:1345`), `_node_fetch_headers` allocates only `sub sp, sp, #192`, while `getheaders` starts at `sp + 80` — leaving only 112 bytes before saved callee-saved registers and link register `x30`. `_p2p_getheaders` writes `37 + 32*count` bytes, smashing the stack whenever `count >= 3`.
  - On Linux/x86-64 (`asm/bitcoind.asm:1504-1524`), `getheaders` starts at `rbp - 0x180` while `stop32` sits at `rbp - 0x60` (288 bytes), overflowing for `count >= 8`.
- **Fix:** Allocate `>= 1152` bytes for the `getheaders` buffer (enough for up to 32 locator hashes) on both architectures, and cap `count <= 32` before calling `p2p_getheaders`.

#### CRIT-05 (`V`) — Stack & `.bss` buffer overflows and unbounded OOB reads in PSBT and raw-tx RPC handlers
- **Location:** `asm/rpc_commands.c:1654-1655, 2643-2665, 4254-4256, 4339-4345`; `asm/rpc_wallet_ops.c:3501-3510`
- **Root Cause:**
  1. `psbt_decode_common` (`rpc_commands.c:1654-1655`): `if (t == 0x02 && kl >= 34) { char kh[140]; bin_to_hex(kh, key+1, kl-1); }` has no upper bound on `kl` — any `kl >= 71` smashes `kh[140]`.
  2. `cmd_fundrawtransaction` (`rpc_wallet_ops.c:3501-3510`): checks `(hl & 1) || hl/2 < 10`, never checks `hl/2 <= sizeof tx`, then decodes into `static unsigned char tx[200000]`.
  3. `cmd_signrawtransactionwithkey` (`rpc_commands.c:2643-2665`): input/output loops advance `p` with zero bounds checks against `txlen` (and no `n_in <= 10000` check before writing `in_outpoint[10000]`).
  4. `psbt_process` (`rpc_commands.c:4254-4256, 4339-4345`): taproot control-block key length `kl` lacks upper bounds against fixed buffers.
- **Fix:** Enforce exact upper bounds (`kl == 34 || kl == 66`, `hl/2 <= sizeof tx`, `n_in <= 10000`) and bounds-check every byte offset against `txlen` inside every loop.

#### CRIT-06 (`V`) — Stack buffer overflow & xprv key corruption in `cmd_addhdkey`; `pickcap` overrun in `wallet_bnb_select`
- **Location:** `asm/rpc_wallet_ops.c:1197-1209`; `asm/bitcoin_bip32.asm:508-519`; `port/osx/bitcoin_bip32.S`; `asm/wallet_bnb.c:104-115`
- **Root Cause:**
  1. `cmd_addhdkey` builds `kd[33] = {0x00, k[0..31]}` and passes `(kd, 33)` with `is_priv=1` to `bip32_extkey_serialize(ser, ...)` on `ser[78]`. `bip32_extkey_serialize` already writes `ser[45] = 0x00` and copies `keylen` (33) bytes to `ser[46..78]` — overflowing `ser[78]` by 1 byte AND inserting a double `0x00 0x00` prefix that drops `k[31]`, corrupting every generated `xprv`.
  2. `wallet_bnb_select` (`wallet_bnb.c:108-115`): when `depth >= min(pickcap, WBNB_MAX_COINS)`, the branch body is only a comment with no backtrack, allowing `best_n > pickcap` to be returned to callers indexing `pick[0..ret-1]`.
- **Fix:** Pass `(k, 32)` to `bip32_extkey_serialize` (and clamp `keylen <= 32` for `is_priv != 0` in both asm and `.S`). In `wallet_bnb_select`, backtrack at the depth limit and clamp `best_n <= pickcap`.

#### CRIT-07 (`V`) — Uninitialized stack read, arbitrary FD `close()`, and Darwin `svc #0x80` carry-flag bug in `_idxscan_progress`
- **Location:** `port/osx/bitcoin_idxscan.S:302-375` (plus raw `svc #0x80` sites in `port/osx/bitcoind.S:1117-1124` and `port/osx/node_log.S:43`)
- **Root Cause:**
  1. When `openat` fails (`:308`, `b.cs .ip_flush`), it jumps to `.ip_flush` before `[sp]`, `[sp, #8]`, or `x21` are initialized — storing stack garbage into `*tip_out`/`*present_out` and calling `close(uninitialized x21)`.
  2. At `:337-340` (`pread`), Darwin `svc #0x80` reports errors via Carry (`b.cs`) with positive `errno` in `x0`. Checking `cmp x0, #0; b.le .ip_flush` misinterprets positive `errno` as bytes read.
- **Fix:** Jump to `.ip_ret` on `openat` failure, check `b.cs` after every `svc #0x80` (or use libc wrappers).

---

### 1.2 Consensus & Funds Safety

#### CRIT-08 (`V`) — `wallet_validate_address` leaves `prog32` uninitialized for P2WSH and P2TR, burning funds to stack garbage
- **Location:** `asm/wallet_core.c:529, 561-581, 614-624`
- **Root Cause:** `wallet_validate_address_ex` initializes `*proglen = 0` (`:529`), then copies 32 bytes for P2TR (`:561-564`) and P2WSH (`:577-580`) and returns `1` without setting `*proglen = 32`. `wallet_validate_address` (`:622`) copies `prog` into `prog32` only `if (ok && prog32 && plen && plen <= 32)`, leaving `prog32` uninitialized.
- **Fix:** Set `if (proglen) *proglen = 32;` (with `progcap >= 32` check) in both P2TR and P2WSH branches.

#### CRIT-09 (`V`) — Mempool admission omits duplicate-input and `MAX_MONEY`/output-overflow checks
- **Location:** `asm/bitcoin_mempool_policy.c:804-853, 2773-2786`; `asm/daemon/tx_accept.c:1184-1358`
- **Root Cause:** `parse_tx` never checks for duplicate `(prev[i], idx[i])` outpoints within a transaction, individual output value `v <= MAX_MONEY`, or `uint64_t` overflow when accumulating `m->sum_out += v`. `mpol_add_core` double-counts duplicate inputs in `sum_in += v`.
- **Impact:** A crafted tx with duplicate inputs or overflowing outputs passes mempool admission with a fake huge fee — enabling free RBF eviction and invalid `getblocktemplate` blocks.
- **Fix:** Enforce unique prevouts, non-null prevouts, `v <= MAX_MONEY`, and running `sum_out <= MAX_MONEY` in `parse_tx` and mempool admission.

#### CRIT-10 (`V`) — Ephemeral dust bypassed in package dry runs + non-atomic package commit
- **Location:** `asm/bitcoin_mempool_policy.c:2815-2838`; `asm/daemon/tx_relay.c:913-958`; `asm/daemon/main.c:9477-9509, 9677-9737`
- **Root Cause:** Ephemeral dust Rule 2 looks up parents only in `mpool_get`, missing parents staged only in `g_pkg_tx` during package dry-run validation. Pass-2 commits package members individually without rollback, allowing a failed child to leave a 0-fee dust parent stranded in the mempool.
- **Fix:** Resolve parents from both `mp` and `g_pkg_tx` during ephemeral-dust checks, and commit packages atomically with rollback on failure.

#### CRIT-11 (`V`) — Miniscript `thresh()` silently truncates `nsubs` to `uint8_t`
- **Location:** `asm/miniscript.h:63`; `asm/miniscript.c:263, 621-630, 860-868`
- **Root Cause:** `ms_node_t.nsubs` is `uint8_t`, and `mk_node` stores `n->nsubs = (u8)nsubs;` without bounding `nsubs <= 255`. Tapscript allows valid `thresh` expressions with `> 255` subexpressions, silently wrapping `nsubs` modulo 256.
- **Fix:** Widen `ms_node_t.nsubs` to `uint32_t` (and validate bounds in `mk_node`/`ms_parse`/`ms_decode`).

---

### 1.3 Storage Durability & Process Lifecycle

#### CRIT-12 (`V`) — `store_truncate_to` destroys the entire block archive if `target_height + 1` is a hole
- **Location:** `asm/bitcoin_store.asm:1727-1729, 1788-1853`; `port/osx/bitcoin_store.S:1032-1067`; `asm/daemon/archive_verify.c:298-319`
- **Root Cause:** `store_layout_monotonic` skips all-zero hole records and returns `1`. `store_truncate_to` then reads the record at `target_height + 1`; if it is a hole (`file_no = 0, data_pos = 0`), it calls `ftruncate(blk00000.dat, 0)` and unlinks every subsequent `blk*.dat`.
- **Fix:** Reject truncation whenever the boundary record at `target_height + 1` is an all-zero hole (or when any hole exists in `[0 .. target_height + 1]`).

#### CRIT-13 (`V`) — `store_prune` leaves `cur_blk_fd` mismatched with `cur_file_no` and compacts in place
- **Location:** `asm/bitcoin_store.asm:707-710, 739-744, 846-855`; `port/osx/bitcoin_store.S:495-586`
- **Root Cause:** `store_prune` ignores `store_set_prune`'s return value, calls `open_file(st, first_retained_file)` overwriting `st->cur_blk_fd` while `st->cur_file_no` remains at tip, and returns without closing/resetting `cur_blk_fd = -1` (causing subsequent appends to write into `first_retained_file`).
- **Fix:** Check `store_set_prune` return, reset `cur_blk_fd = -1` (closing the boundary fd) after compaction, and make boundary compaction crash-safe (temp file + `fsync` + atomic `rename`).

#### CRIT-14 (`V`) — `index_trail.c` misclassifies crashed/failed builders as success under `SIGCHLD=SIG_IGN` and deletes live tail records
- **Location:** `asm/daemon/index_trail.c:32-37, 74-90`; `asm/daemon/main.c:10280`
- **Root Cause:** The download worker sets `signal(SIGCHLD, SIG_IGN)` (`main.c:10280`), causing auto-reaping so `waitpid` always returns `ECHILD`. `index_trail.c:reap()` sets `*status = 0` on `ECHILD`, making `ok == 1` even when the builder crashed or exited non-zero, and invoking `on_run()` to delete live tail records.
- **Fix:** Verify exit status reliably via a status pipe (or stop setting `SIGCHLD=SIG_IGN` in the download worker) and confirm the target run file exists on disk before calling `on_run()`.

#### CRIT-15 (`V`) — `notify_run()` blocks the download worker until *all* children exit under `SIGCHLD=SIG_IGN`
- **Location:** `asm/daemon/notify.c:78-112`; `asm/daemon/main.c:10187-10192, 10280`
- **Root Cause:** Under POSIX, calling `waitpid(p, &st, 0)` when `SIGCHLD` is `SIG_IGN` blocks until *all* children of the calling process terminate (not just `p`), wedging the download worker whenever long-lived helper children exist. In the parent process, `waitpid(p)` also races with the `SIGCHLD` reaper.
- **Fix:** Synchronize the intermediate child via a `CLOEXEC` pipe instead of `waitpid()` (or remove `SIGCHLD=SIG_IGN` and use a tracked reaper).

---

## 2. HIGH Findings Summary

| ID | Ver | Track | Finding & Location | Impact |
|---|---|---|---|---|
| **H-01** | `V` | Mempool | `g_pol_state_for_fees` assigned before `g_pol_state` is initialized (`asm/daemon/tx_accept.c:879-915`) | Permanently disables live `estimatesmartfee` recording and bypasses peer BIP133 `feefilter` (`fee=0, vsize=0`) |
| **H-02** | `V` | P2P | Inbound `feefilter` handler is dead code (`"ilt\0"` vs `"ilte"`) (`asm/bitcoin_serve.asm:1898`; `port/osx/bitcoin_serve.S:1964`) | Peer `feefilter` messages are silently ignored on both x86-64 and ARM64 |
| **H-03** | `V` | P2P | `p2p_read_core` clobbers `fd_read_full` return value (`asm/bitcoin_net.asm:679-688`) | Payload short-reads/errors ignored; stale buffer replay possible |
| **H-04** | `V` | RPC | Incomplete CFG-2 fix: 63-byte username truncation in `auth_ok()` bypasses `-rpcwhitelist` (`asm/rpc_server.c:416,457-458`) | Whitelisted usernames `>= 64` chars fall back to `rpcwhitelistdefault` |
| **H-05** | `V` | Consensus | Pointer-wrap OOB read in `val_read_tx` (`asm/daemon/utxo_live.c:2452-2458`) & `blk_submit.c:48-96` | Up to 32 MiB OOB read on malformed tx |
| **H-06** | `A` | Consensus | `submitblock`, pushed blocks, and `apply_block_inner` bypass `bad-version` and BIP94 timewarp rules (`utxo_live.c:2620-2626`, `blk_submit.c:119-182`, `main.c:3921-3929`) | Consensus divergence vs Core v31.1 on direct/submitted blocks |
| **H-07** | `A` | Consensus/Port | `port/osx/bitcoin_cons.S:18-21,196-250` OOB read, non-0x01 SegWit flag acceptance, `0xff` witness count bug | macOS consensus divergence vs x86-64 and Core |
| **H-08** | `A` | P2P | Unauth remote disk/CPU DoS: `getblocktxn` calls `node_serve_block_by_hash` full-chain scan (`bitcoind.asm:1274-1301`) & `O(N^2)` `cmpctblock_build` (`bitcoin_cmpct.asm:772-801`) | Remote ~1 TB disk scan per unknown-hash `getblocktxn` |
| **H-09** | `A` | P2P | Unchecked `-1` from `p2p_headers_count` in `node_sync_multi` (`bitcoind.asm:760-785`; `bitcoind.S:695-710`) | OOB read/crash on malformed peer `headers` |
| **H-10** | `A` | P2P | Clearnet IP leak bypassing `-proxy`/`-onlynet` in `addr_gather_from()` (`addr_ingest.c:233`) & missing stream isolation on proxied IPv6/DNS (`dialer.c:128-145`) | Deanonymizes Tor/proxy-only nodes on `-seednode` |
| **H-11** | `A` | P2P/Daemon | Stale BIP324 v2 cipher state on closed fd (`main.c:4638-4679`) & leaked listeners (`l`, `g_wb_fd[]`, `g_esp_fd` in `rpc_server.c:60-62,1720`) across `fork()` | Cipher corruption on fd reuse; port-bind/double-close bugs |
| **H-12** | `A` | Mempool | Hard-coded 512-input cap fails open in `txacc_sigop_cost` & `txacc_witness_standard` (`tx_accept.c:540-606,647-716`) | >512-input txs bypass sigop & witness standardness |
| **H-13** | `A` | Storage | `utxo_lsm_reload` silently drops WAL tombstones past `tomb_cap` without deduplication (`bitcoin_utxo_lsm.asm:3719-3746`; `bitcoin_utxo_lsm.S:2961-2986`) | Resurrects spent UTXOs on restart if WAL DELs hit `tomb_cap` |
| **H-14** | `A` | Storage | Reorg calls `bfi_close()` before `bfi_on_truncate()` (`main.c:670-675`); `tx_index_tail.c`/`txosp_tail.c` don't truncate on-disk tails | Permanent BIP157 filter-header corruption & skipped post-reorg blocks |
| **H-15** | `A` | Storage/Port | `port/osx/bitcoin_store_fast.S:284-303` unmaps uninitialized memory without `MAP_MAGIC` check and overflows 256-byte store struct | Memory corruption / live page unmap on macOS |
| **H-16** | `A` | RPC | RPC lane data races (`g_pri[]`, `opname()`, `abortprivatebroadcast`) & unauth `POST /rest/getutxos.hex` 4.5 MB/req leak (`rest.c:329-346`) | Concurrency races & unauth memory exhaustion |
| **H-17** | `A` | RPC | External signer (`rpc_signer.c:223-283`) blocks indefinitely while holding exclusive `g_exec_lock` | Hung signer freezes entire RPC server |
| **H-18** | `A` | Crypto/Wallet | MuSig2 skips secnonce zeroing & races on `.bss`; BIP39 entropy & multi-wallet `g_hdk` xprvs leak across lock/switch | Key recovery on nonce reuse; secrets persist across lock/wallet switch |
| **H-19** | `V` | Crypto/Wallet | Broken BIP143 `SIGHASH_SINGLE` (`rpc_commands.c:2678`); stack overflow in `msg_digest`; unfixed CRY-2 borrow-wrap (`bip32_ckdpub.c:78`, `wallet_msgsign.c:257`); `0644` wallet backups (`rpc_wallet_ops.c:807,1608`) | Invalid sigs, stack smash, arithmetic corruption, world-readable backups |
| **H-20** | `V` | macOS/CUDA/Build | macOS omits `-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2`, `F_FULLFSYNC`; `_node_ibd_blocks_s` slot aliasing (`bitcoind.S:1732-1940`); CUDA BIP340 (`pk>=p`, `e==0`, `sqrt_p` carry) & SHA256 padding OOB (`cuda_schnorr_verify.cu`, `cuda_sha256.cu`) | Unhardened macOS binaries, weaker power-loss durability, GPU consensus/OOB bugs |
| **H-21** | `A` | Daemon/Config | `node_config.c:984` applies out-of-range `par=9999`; `zmq_notify.c:123-140` stalls on lapped sequence slot; worker shutdown skips `zmqpub_close()` | Config bypass, wedged ZMQ stream, orphaned helpers |

---

## 3. Notable MEDIUM & LOW Findings

- **Consensus/Script:** Dangling `g_txv_in` on partial `realloc` failure (`tx_verify.c:551-556`); missing fork-PID guard in `txvb_pool_ensure` (`tx_verify.c:1706-1716`); `tx_legacy_sigops` `-1` unsigned wrap (`utxo_live.c:3155`); `reorg_execute` appends replacement blocks before UTXO validation (`reorg.c:1150-1186`).
- **Mempool:** `mp_lock_at` ignores non-`EOWNERDEAD` lock errors (`mempool_cfg.c:386-423`); `O(65,536)` linear scan in `txacc_recently_confirmed` (`tx_accept.c:980-991`); `fee_estimator.c` bin underflow & missing NaN validation; hardcoded `1000` sat/kvB incremental fee in `mpool_policy_min_fee`; `g_next_height == 0` fails open on coinbase maturity (`tx_accept.c:1276`).
- **P2P:** `banlist_load()` 64 KiB fixed cap truncates bans (`banlist.c:86-123`); `cmpct_recv` retains raw pointers into compactable shared mempool blob across round-trips (`cmpct_recv.c:138-152,254-263`).
- **RPC/HTTP:** Missing negative/duplicate `Content-Length` and `Transfer-Encoding` checks (`rpc_server.c:255-290`); up to 4x redundant JSON parsing per request; Esplora mempool cache re-entrancy race (`rpc_esplora.c:601-734`).
- **Storage/macOS/QA:** `utxo_lsm_mm.c` per-thread FD/`mmap` leak on thread exit (missing `pthread_key` destructor); `port/osx/run_tests.sh` omits `set -o pipefail` (swallowing build failures); `scripts/makefile_prereq_audit.py` silently passes on macOS GNU Make 3.81; `4fe3f262` (9 MiB/thread TLS reduction) not ported to `port/osx/`; 4 unfixed RPC-20 162 KB `tx_txid` scratch sites in `main.c:11151-11221`.

---

## 4. High-Leverage Architectural Improvements

1. **Unified bounded binary & wire parsing (`tx_cursor.h` + shared C wire helpers):** Eliminate 7+ independent hand-rolled tx/CompactSize parsers and assembly wire parsers.
2. **Single authoritative `CheckTransaction` & `CheckBlock` gates:** Shared context-free + contextual validation across IBD, P2P push, compact blocks, `submitblock`, and mempool admission.
3. **Process lifecycle & FD hygiene:** Replace `SIGCHLD=SIG_IGN` in the download worker with tracked reaping / pipe status sync; enforce `O_CLOEXEC`/`SOCK_CLOEXEC` and one `bmc_sock_close()` wrapper everywhere.
4. **Cross-architecture parity & static verification:** Add `-fstack-protector-strong -D_FORTIFY_SOURCE=2` and `F_FULLFSYNC` on macOS, `set -o pipefail` in `run_tests.sh`, `scripts/abi_arm64_audit.py`, `scripts/osx_parity_audit.py`, and shared C source manifest between `asm/Makefile` and `port/osx/build_daemon.sh`.
5. **Decompose monolithic god files:** Split `asm/daemon/main.c` (14.6k LOC), `asm/daemon/utxo_live.c` (5.1k LOC), `asm/rpc_chain.c` (6.4k LOC), and `asm/rpc_commands.c` (5.4k LOC) into cohesive compilation units.
6. **Eliminate hot-path DoS bottlenecks:** Use `ht_idx` in `getblocktxn`, linearize `cmpctblock_build`, hash-index `txacc_recently_confirmed` and wallet UTXO scans, parse JSON-RPC once per request.
7. **Wallet secret isolation & AEAD container:** Consolidate per-wallet secrets into one `wallet_session_t` wiped on lock/switch/unload, enforce `0600` `O_NOFOLLOW|O_EXCL` on all wallet files, and upgrade `BMCWENC1` -> `BMCWENC2` (AEAD).
