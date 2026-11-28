# Continuous Adversarial Fuzzing Attestation

Dated, evidence-backed ledger of continuous assembly-native and C adversarial fuzzing
for Bitcoin Machine Code (`bmc`), complementing [`docs/PARITY_ATTESTATION.md`](../PARITY_ATTESTATION.md).

## Latest Cumulative Snapshot

- **Updated (UTC):** `2026-11-28T11:13:45Z`
- **Campaign Start (UTC):** `2026-11-28T06:43:09Z`
- **Commit Verified:** `579e9b61` (`v0.1.0`+)
- **Runner Platform:** `Linux x86_64` (`bmc-fuzz.service`, `Nice=19`, `IOSchedulingClass=idle`)
- **Differential Oracle:** `Bitcoin Core v31.1 (in-process libbitcoin_consensus.a)`
- **Total Mutated Executions:** **38.26B (38,264,066,048)** across **134** completed slices (**4.47 fuzz-hours**)
- **In-Process Core v31.1 Script Differential Executions:** **4.34B (4,340,433,920)** (0 mismatches)
- **Unresolved Crashes / Mismatches:** **0**

### Per-Target Cumulative Breakdown

| Target | Surface Under Test | Slices | Total Executions | Avg Rate | Fuzz Time | Crashes |
|---|---|---:|---:|---:|---:|---:|
| `fuzz_tx_asm` | x86-64 NASM (`bitcoin_tx.asm`) | 20 | 14,592,725,248 | 6.08M/s | 40.0 min | 0 |
| `fuzz_script_asm` | x86-64 NASM (`bitcoin_interp.asm`) | 20 | 4,135,732,480 | 1.72M/s | 40.0 min | 0 |
| `fuzz_cons_asm` | x86-64 NASM (`bitcoin_cons.asm`) | 20 | 12,180,444,928 | 5.08M/s | 40.0 min | 0 |
| `fuzz_miniscript` | C (`miniscript.c`) + ASan/UBSan | 20 | 1,342,811,136 | 559.5k/s | 40.0 min | 0 |
| `fuzz_wallet_addr` | C + asm (`wallet_core.c`, `bech32`) + ASan/UBSan | 19 | 1,445,180,160 | 633.9k/s | 38.0 min | 0 |
| `fuzz_rpc_json` | C (`rpc_json.c`) + ASan/UBSan | 18 | 226,738,176 | 105.0k/s | 36.0 min | 0 |
| `fuzz_script_diff_inproc` | x86-64 NASM vs Bitcoin Core v31.1 (`EvalScript`) | 17 | 4,340,433,920 | 2.13M/s | 34.0 min | 0 |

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
