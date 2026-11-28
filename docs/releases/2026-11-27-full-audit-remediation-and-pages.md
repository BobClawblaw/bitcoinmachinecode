# 2026-11-27 — Full 8-Track Code Audit Remediation & GitHub Pages Documentation (PR #511)

**Merged to `main`:** `b53221a9` (PR #511)  
**Full Report:** [`docs/audits/REMEDIATION_REPORT_2026-11-27.md`](../audits/REMEDIATION_REPORT_2026-11-27.md)  
**Web Documentation:** https://bobclawblaw.github.io/bitcoinmachinecode/

## What Landed

Following a full 8-track static audit across ~363,183 LOC (~258 source files across `asm/`, `asm/daemon/`, `asm/cuda/`, `port/osx/`, and `scripts/`), PR #511 delivered Wave 1 and Wave 2 remediation closing **15/15 CRITICAL**, **21/21 HIGH**, and **12 high-impact MEDIUM** findings:

- **Memory safety (remote & local):** Fixed inbound `getblocktxn` `.bss` overflow (`CRIT-01`), `cons_verify` 1 MiB stack overlap (`CRIT-02`), `script_asm()` heap overflow (`CRIT-03`), `node_fetch_headers` stack smash on x86-64/ARM64 (`CRIT-04`), PSBT/raw-tx bounds overflows (`CRIT-05`), `addhdkey` xprv overflow & BnB `pickcap` overrun (`CRIT-06`), macOS `_idxscan_progress` uninitialized-stack `close()` & Darwin `svc #0x80` carry-flag bugs (`CRIT-07`), and macOS `_store_map_init` uninitialized `munmap()` (`H-15`).
- **Consensus, funds & mempool:** Fixed `wallet_validate_address` P2TR/P2WSH zero-length `prog32` bug (`CRIT-08`), mempool duplicate-input & `MAX_MONEY` checks (`CRIT-09`), package ephemeral-dust overlay lookup + atomic Pass-2 rollback (`CRIT-10`), Miniscript 32-bit `thresh()` `nsubs` (`CRIT-11`), live `estimatesmartfee` / BIP133 `feefilter` initialization & handler wiring (`H-01`, `H-02`), contextual `bad-version` / BIP94 checks on submitted/pushed blocks (`H-06`), ARM64 SegWit parser parity (`H-07`), and >512-input sigop/witness standardness (`H-12`).
- **DoS, privacy, concurrency & HTTP:** Switched inbound `getblocktxn` from O(N) chain scan to O(1) `ht_idx` lookup + header-hash verification (`H-08`), routed `addr_gather_from` through `dialer_connect` and added SOCKS5 stream isolation for proxied IPv6/CJDNS/DNS (`H-10`), eliminated RPC/Esplora/MuSig2 data races (`H-16`, `H-18`, `MED-10`), yielded `g_exec_lock` + enforced 30s process-group timeout on external signers (`H-17`), and rejected `Transfer-Encoding` / duplicate / negative `Content-Length` (`MED-09`).
- **Durability, process lifecycle & ports:** Protected `store_truncate_to` against boundary holes (`CRIT-12`), fixed `store_prune` fd mismatch (`CRIT-13`), replaced unsafe `SIGCHLD=SIG_IGN` `waitpid()` calls with `CLOEXEC` pipes (`CRIT-14`, `CRIT-15`), deduplicated & fail-closed WAL tombstone reload (`H-13`), added on-disk tail truncation on reorg (`H-14`), hardened macOS builds (`-fstack-protector-strong -D_FORTIFY_SOURCE=2`, `set -o pipefail`, `asm/bmc_fsync.h` `F_FULLFSYNC`, `H-20`), fixed CUDA BIP340/SHA256 edge cases (`H-20`), and added `pthread_key` cleanup for per-thread LSM run mappings (`MED-11`).
- **Regression suite & documentation:** Added 16-check regression harness `asm/tests/test_audit_2026_11_27.c` wired into both `asm/Makefile` and `port/osx/run_tests.sh`, published [`docs/audits/REMEDIATION_REPORT_2026-11-27.md`](../audits/REMEDIATION_REPORT_2026-11-27.md), and launched the 6-page GitHub Pages documentation site (`site/` + `.github/workflows/pages.yml`).

## Verification

- **Linux x86-64 (`025a5e16`):** `make -C asm test` exited `0`; `make -C asm gate-log-check` -> `GATE LOG AUDIT OK: make exited 0; all 483 gated tests ran; no failure markers.` (including ASan+UBSan, `abi-check`, `callee-saved-check`, `prereq-check`, `runlist-check`, `link-check`, `script-flags-check`, `test_audit_2026_11_27: ALL PASS`).
- **macOS Apple Silicon (`arm64`):** Hardened daemon + 18 tools + 6 helpers + `bmc_wallet_cli` built cleanly; `port/osx/run_tests.sh` -> **455 PASS, 12 SKIP, 16 N/A, 0 FAIL** (483 commands).
- **Production mainnet deploy (`deploy-20261127b`):** Verified `active` (`bmc_build_commit: "025a5e16"`, `bmc_build_dirty: false`), synced at mainnet tip `977,862`, mempool loaded (`12,905` txs, `optimal: true`), live `estimatesmartfee 6 = 0.00002226` BTC/kvB.
