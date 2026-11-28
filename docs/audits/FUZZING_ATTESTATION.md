# Continuous Adversarial Fuzzing Attestation

Dated, evidence-backed ledger of continuous assembly-native and C adversarial fuzzing
for Bitcoin Machine Code (`bmc`), complementing [`docs/PARITY_ATTESTATION.md`](../PARITY_ATTESTATION.md).

## Latest Cumulative Snapshot

- **Updated (UTC):** `2026-11-28T14:59:49Z`
- **Campaign Start (UTC):** `2026-11-28T06:43:09Z`
- **Commit Verified:** `b923b7fa` (`v0.2.0`)
- **Runner Platform:** `Linux x86_64` (`bmc-fuzz.service`, `Nice=19`, `IOSchedulingClass=idle`)
- **Differential Oracle:** `Bitcoin Core v31.1 (in-process libbitcoin_consensus.a)`
- **Total Mutated Executions:** **69.68B (69,675,348,224)** across **247** completed slices (**8.23 fuzz-hours**)
- **In-Process Core v31.1 Script Differential Executions:** **8.42B (8,424,522,752)** (0 mismatches)
- **Unresolved Crashes / Mismatches:** **0**

### Per-Target Cumulative Breakdown

| Target | Surface Under Test | Slices | Total Executions | Avg Rate | Fuzz Time | Crashes |
|---|---|---:|---:|---:|---:|---:|
| `fuzz_tx_asm` | x86-64 NASM (`bitcoin_tx.asm`) | 36 | 26,273,153,024 | 6.08M/s | 72.0 min | 0 |
| `fuzz_script_asm` | x86-64 NASM (`bitcoin_interp.asm`) | 36 | 7,444,492,032 | 1.72M/s | 72.0 min | 0 |
| `fuzz_cons_asm` | x86-64 NASM (`bitcoin_cons.asm`) | 36 | 21,948,739,840 | 5.08M/s | 72.0 min | 0 |
| `fuzz_miniscript` | C (`miniscript.c`) + ASan/UBSan | 36 | 2,417,606,400 | 559.6k/s | 72.0 min | 0 |
| `fuzz_wallet_addr` | C + asm (`wallet_core.c`, `bech32`) + ASan/UBSan | 36 | 2,738,105,600 | 633.8k/s | 72.0 min | 0 |
| `fuzz_rpc_json` | C (`rpc_json.c`) + ASan/UBSan | 34 | 428,728,576 | 105.1k/s | 68.0 min | 0 |
| `fuzz_script_diff_inproc` | x86-64 NASM vs Bitcoin Core v31.1 (`EvalScript`) | 33 | 8,424,522,752 | 2.13M/s | 66.0 min | 0 |

## Defects Caught & Resolved by Fuzzing / Static Auditors

Every crash or static-audit defect discovered by the hardening suite is pinned with a permanent regression seed in `fuzz/gen_seeds.py`:

| Date | Target / Tool | Platform | Defect Found | Resolution |
|---|---|---|---|---|
| 2026-11-28 | `fuzz_tx_asm` (guard-paged) | macOS Apple Silicon (ARM64) | `_tx_txid` in `port/osx/bitcoin_tx.S` clobbered cursor `x9` with `#0x02000000` on non-canonical 9-byte `0xff` CompactSize script lengths, causing remote `SIGSEGV` read at `0x02000000 + len`. | Fixed both input & output loops to compare against scratch `x13` (`dbaff5b3`); pinned seed `05_ff_scriptlen_arm64_clobber.bin`. |
| 2026-11-28 | `scripts/arm64_abi_audit.py` | macOS Apple Silicon (ARM64) | Transient 8-byte SP misalignment in `port/osx/bitcoin_tx.S` (`ldr x27, [sp], #8; add sp, sp, #8`). | Replaced with atomic 16-byte aligned `ldr x27, [sp], #16` (`dbaff5b3`); 0 violations across all 50 `.S` files. |

## Methodology & Honest Scope Limits

- **Assembly guard pages (`fuzz/guard_buf.h`):** Every input to `tx_parse`/`tx_txid`, `script_eval`, and `cons_verify` is tested twice per execution — flush against an upper `PROT_NONE` page (1-byte over-read trap) and flush against a lower `PROT_NONE` page (negative CompactSize pointer-wrap trap).
- **C boundaries:** `fuzz_miniscript`, `fuzz_wallet_addr`, and `fuzz_rpc_json` execute under AddressSanitizer + UndefinedBehaviorSanitizer.
- **Current mutator scope:** The continuous standalone runner uses a high-throughput Bitcoin-aware havoc mutator (CompactSize poisons, script opcodes, splicing, boundary integers) rather than coverage-guided instrumentation (AFL++/Honggfuzz/libFuzzer + Core `qa-assets`). Adding hardware branch-coverage guidance and expanding differential targets to BIP324, compact blocks, and mempool policy remains on the roadmap.

## Reproducing & Updating This Ledger

```sh
# Replay deterministic seed corpus + short smoke campaign (Linux x86-64 or macOS ARM64)
make -C fuzz replay && make -C fuzz smoke

# Refresh this attestation from a running continuous fuzzing host's fuzz_stats.json
python3 fuzz/record_fuzz_stats.py --stats fuzz/fuzz_stats.json --render-md docs/audits/FUZZING_ATTESTATION.md
```
