# Continuous Adversarial Fuzzing Attestation

Dated, evidence-backed ledger of continuous assembly-native and C adversarial fuzzing
for Bitcoin Machine Code (`bmc`), complementing [`docs/PARITY_ATTESTATION.md`](../PARITY_ATTESTATION.md).

## Latest Cumulative Snapshot

- **Updated (UTC):** `2026-11-28T21:01:47Z`
- **Campaign Start (UTC):** `2026-11-28T06:43:09Z`
- **Commit Verified:** `94122363` (`v0.2.0`)
- **Runner Platform:** `Linux x86_64` (`bmc-fuzz.service`, `6 workers`, `Nice=19`, `IOSchedulingClass=idle`)
- **Fuzzing Engine:** `Clang libFuzzer (coverage-guided) + Core qa-assets + PROT_NONE + ABI Poison`
- **Differential Oracle:** `Bitcoin Core v31.1 (in-process libbitcoin_consensus.a)`
- **Total Mutated Executions:** **120.50B (120,496,535,204)** across **434** completed slices (**14.26 fuzz-hours**)
- **In-Process Core v31.1 Script Differential Executions:** **15.09B (15,091,377,641)** (0 mismatches)
- **Active Coverage-Guided Corpus:** **24,859** unique inputs (**3,860** libFuzzer edges)
- **Unresolved Crashes / Mismatches:** **0**
- **LLVM C-Boundary Coverage (`llvm-cov`):** **48.9%** lines (1342/2745), **55.6%** branches (2142/3850), **50.2%** functions

### Per-Target Cumulative Breakdown

| Target | Surface Under Test | Slices | Total Executions | Avg Rate | Corpus | Edges | Crashes |
|---|---|---:|---:|---:|---:|---:|---:|
| `fuzz_tx_asm` | x86-64 NASM (`bitcoin_tx.asm`) | 63 | 45,273,167,383 | 6.07M/s | 1,217 | 15 | 0 |
| `fuzz_script_asm` | x86-64 NASM (`bitcoin_interp.asm`) | 63 | 12,822,816,858 | 1.72M/s | 8,497 | 34 | 0 |
| `fuzz_cons_asm` | x86-64 NASM (`bitcoin_cons.asm`) | 63 | 37,840,893,142 | 5.08M/s | 814 | 9 | 0 |
| `fuzz_miniscript` | C (`miniscript.c`) + ASan/UBSan | 62 | 4,070,957,916 | 554.9k/s | 3,256 | 2,743 | 0 |
| `fuzz_wallet_addr` | C + asm (`wallet_core.c`, `bech32`) + ASan/UBSan | 62 | 4,641,248,058 | 632.7k/s | 190 | 103 | 0 |
| `fuzz_rpc_json` | C (`rpc_json.c`) + ASan/UBSan | 61 | 756,074,206 | 104.8k/s | 2,145 | 836 | 0 |
| `fuzz_script_diff_inproc` | x86-64 NASM vs Bitcoin Core v31.1 (`EvalScript`) | 60 | 15,091,377,641 | 2.13M/s | 8,740 | 120 | 0 |

## Defects Caught & Resolved by Fuzzing / Static Auditors

Every crash or static-audit defect discovered by the hardening suite is pinned with a permanent regression seed in `fuzz/gen_seeds.py`:

| Date | Target / Tool | Platform | Defect Found | Resolution |
|---|---|---|---|---|
| 2026-11-28 | `fuzz_tx_asm` (guard-paged) | macOS Apple Silicon (ARM64) | `_tx_txid` in `port/osx/bitcoin_tx.S` clobbered cursor `x9` with `#0x02000000` on non-canonical 9-byte `0xff` CompactSize script lengths, causing remote `SIGSEGV` read at `0x02000000 + len`. | Fixed both input & output loops to compare against scratch `x13` (`dbaff5b3`); pinned seed `05_ff_scriptlen_arm64_clobber.bin`. |
| 2026-11-28 | `scripts/arm64_abi_audit.py` | macOS Apple Silicon (ARM64) | Transient 8-byte SP misalignment in `port/osx/bitcoin_tx.S` (`ldr x27, [sp], #8; add sp, sp, #8`). | Replaced with atomic 16-byte aligned `ldr x27, [sp], #16` (`dbaff5b3`); 0 violations across all 50 `.S` files. |

## Methodology & Honest Scope Limits

- **Assembly guard pages & ABI poison (`fuzz/guard_buf.h`, `fuzz/abi_poison.S`):** Every input to `tx_parse`/`tx_txid`, `script_eval`, and `cons_verify` is wrapped in a hand-authored ABI register-poison trampoline (verifying every callee-saved GPR/SIMD register + x86-64 `DF==0` on every call) and tested flush against both upper and lower `PROT_NONE` guard pages.
- **Coverage-guided engine & Core `qa-assets` corpus:** Continuous fuzzing runs 6 concurrent Clang `libFuzzer` workers seeded from Bitcoin Core's public `qa-assets` fuzz corpora (25,000+ OSS-Fuzz inputs) plus `bmc`'s pinned regression seeds, with ASan + UBSan on C boundaries and periodic `llvm-cov` source-based line/branch coverage measurement.
- **Remaining expansion (`BMC-GAUNTLET` Phases 2–4):** Expanding differential oracles to full-transaction verification, `secp256k1`, BIP324, P2P wire framing, cluster mempool invariants, LSM crash-fault injection, Valgrind `ctgrind` constant-time proofs, and nightly ARM64 cross-ISA corpus replay.

## Reproducing & Updating This Ledger

```sh
# Replay deterministic seed corpus + short smoke campaign (Linux x86-64 or macOS ARM64)
make -C fuzz replay && make -C fuzz smoke

# Refresh this attestation from a running continuous fuzzing host's fuzz_stats.json
python3 fuzz/record_fuzz_stats.py --stats fuzz/fuzz_stats.json --render-md docs/audits/FUZZING_ATTESTATION.md
```
