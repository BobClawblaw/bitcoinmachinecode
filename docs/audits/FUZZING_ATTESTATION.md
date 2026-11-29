# Continuous Adversarial Fuzzing Attestation

Dated, evidence-backed ledger of continuous assembly-native and C adversarial fuzzing
for Bitcoin Machine Code (`bmc`), complementing [`docs/PARITY_ATTESTATION.md`](../PARITY_ATTESTATION.md).

## Latest Cumulative Snapshot

- **Updated (UTC):** `2026-11-29T06:00:55Z`
- **Campaign Start (UTC):** `2026-11-28T06:43:09Z`
- **Commit Verified:** `6e3c9839` (`v0.2.1`)
- **Runner Platform:** `Linux x86_64` (`bmc-fuzz.service`, `6 workers`, `Nice=19`, `IOSchedulingClass=idle`)
- **Fuzzing Engine:** `Clang libFuzzer (coverage-guided) + Core qa-assets + PROT_NONE + ABI Poison`
- **Differential Oracle:** `Bitcoin Core v32.1 (in-process static oracle libs)`
- **Total Mutated Executions:** **248.70B (248,702,148,162)** across **1516** completed slices (**65.93 fuzz-hours**)
- **In-Process Core v32.1 Script Differential Executions:** **21.53B (21,531,265,505)** (0 mismatches)
- **Active Coverage-Guided Corpus:** **100,344** unique inputs (**10,565** libFuzzer edges)
- **Unresolved Crashes / Mismatches:** **0**
- **LLVM C-Boundary Coverage (`llvm-cov`):** **61.2%** lines (2674/4368), **61.3%** branches (3747/6110), **59.3%** functions
- **Constant-Time Secret-Taint Proof (`valgrind ctgrind` on `secp256k1_point_ct.asm`):** **PASS** (verified `2026-11-29T05:39:47Z` — 0 secret-dependent branches/loads)

### Per-Target Cumulative Breakdown

| Target | Surface Under Test | Slices | Total Executions | Avg Rate | Corpus | Edges | Crashes |
|---|---|---:|---:|---:|---:|---:|---:|
| `fuzz_tx_asm` | x86-64 NASM (`bitcoin_tx.asm`) | 125 | 77,597,296,994 | 4.27M/s | 1,217 | 15 | 0 |
| `fuzz_script_asm` | x86-64 NASM (`bitcoin_interp.asm`) | 125 | 22,680,586,246 | 1.25M/s | 8,684 | 34 | 0 |
| `fuzz_cons_asm` | x86-64 NASM (`bitcoin_cons.asm`) | 125 | 75,799,636,122 | 4.17M/s | 814 | 9 | 0 |
| `fuzz_miniscript` | C (`miniscript.c`) + ASan/UBSan | 124 | 4,176,150,610 | 231.4k/s | 20,608 | 3,172 | 0 |
| `fuzz_wallet_addr` | C + asm (`wallet_core.c`, `bech32`) + ASan/UBSan | 124 | 8,351,095,566 | 462.8k/s | 213 | 103 | 0 |
| `fuzz_rpc_json` | C (`rpc_json.c`) + ASan/UBSan | 122 | 1,158,692,574 | 65.3k/s | 17,713 | 840 | 0 |
| `fuzz_script_diff_inproc` | x86-64 NASM vs Bitcoin Core v32.1 (`EvalScript`) | 122 | 21,531,265,505 | 1.21M/s | 9,090 | 120 | 0 |
| `fuzz_tx_diff_core` | x86-64 NASM vs Core v32.1 (`CTransaction`) | 59 | 1,916,414,869 | 188.5k/s | 3,685 | 165 | 0 |
| `fuzz_muhash_diff` | x86-64 NASM vs Core v32.1 (`MuHash3072`) | 59 | 222,320,427 | 21.9k/s | 732 | 32 | 0 |
| `fuzz_secp256k1_diff` | x86-64 NASM vs `libsecp256k1.a` | 59 | 100,310,013 | 9.9k/s | 3,100 | 55 | 0 |
| `fuzz_bip324_diff` | C + asm vs Core v32.1 (`BIP324Cipher`) | 59 | 89,051,797 | 8.8k/s | 1,866 | 206 | 0 |
| `fuzz_bech32_diff` | x86-64 NASM vs Core v32.1 (`bech32`, `CSHA256`) | 59 | 10,969,176,096 | 1.08M/s | 54 | 41 | 0 |
| `fuzz_blockfilter_diff` | C (`block_filter.c`) vs Core v32.1 (`GCSFilter`) | 59 | 1,611,329,580 | 158.5k/s | 10,713 | 120 | 0 |
| `fuzz_p2p_cmpct_asm` | x86-64 NASM (`bitcoin_p2p/cmpct.asm`) | 59 | 22,128,452,817 | 2.18M/s | 1,217 | 26 | 0 |
| `fuzz_cluster_mempool` | C (`mempool_cluster.c`) + ASan/UBSan | 59 | 109,312,683 | 10.8k/s | 1,785 | 573 | 0 |
| `fuzz_psbt_descriptor` | C (`descriptor.c`, `psbt_update.c`) + ASan/UBSan | 59 | 212,580,529 | 22.1k/s | 17,535 | 4,811 | 0 |
| `fuzz_wallet_coinsel` | C (`wallet_bnb.c`, `wallet_coinsel.c`) + ASan/UBSan | 59 | 11,188,370 | 1.1k/s | 697 | 237 | 0 |
| `fuzz_utxo_lsm_chaos` | C + asm (`bitcoin_utxo_lsm.asm`, `utxo_lsm_mm.c`) | 59 | 37,287,364 | 3.7k/s | 621 | 6 | 0 |

## Defects Caught & Resolved by Fuzzing / Static Auditors

Every crash or static-audit defect discovered by the hardening suite is pinned with a permanent regression seed in `fuzz/gen_seeds.py`:

| Date | Target / Tool | Platform | Defect Found | Resolution |
|---|---|---|---|---|
| 2026-11-28 | `lf_psbt_descriptor` (ASan) | Linux x86-64 (`asm/psbt_update.c`) | Heap-buffer-overflow read (+ `uint64` length wraparound) in `input_spk()` calling legacy unbounded `rd_varint()` on a malformed `witness_utxo` (`0x01`) with a `0xff` CompactSize at the buffer tail (caught within 45 min of live 24/7 fuzzing). | Deleted unbounded `rd_varint()`, switched `input_spk()` to bounded `rd_varint_b()` + overflow-free `sl <= wu->vl - 8 - cc`; pinned exact 74-byte crashing PSBT seed. |
| 2026-11-28 | `valgrind ctgrind` (`ctgrind_secp256k1`) | Linux x86-64 &amp; macOS ARM64 | Secret-dependent branches in `sc_split_lambda` (`cmp/jne` in `asm/secp256k1_scalar.asm`, `cmp/b.ne` in `port/osx/secp256k1_scalar.S`) and `jz .fallback` / `cbz w0, 9f` in `point_scalar_mul_glv_ct` &amp; `point_scalar_mul_glvj_ct` (`secp256k1_point_ct.{asm,S}`) leaked scalar taint into control flow. | Replaced identity comparison with branchless XOR/OR + `(x | -x) >> 63`, added constant-time canonical reduction `sc_add(k, 0)` before GLV split, and removed unreachable fallback branches. Verified `valgrind --error-exitcode=42 fuzz/ctgrind_secp256k1` exits `0` across all 5 CT routines. |
| 2026-11-28 | `fuzz_tx_asm` (guard-paged) | macOS Apple Silicon (ARM64) | `_tx_txid` in `port/osx/bitcoin_tx.S` clobbered cursor `x9` with `#0x02000000` on non-canonical 9-byte `0xff` CompactSize script lengths, causing remote `SIGSEGV` read at `0x02000000 + len`. | Fixed both input &amp; output loops to compare against scratch `x13` (`dbaff5b3`); pinned seed `05_ff_scriptlen_arm64_clobber.bin`. |
| 2026-11-28 | `scripts/arm64_abi_audit.py` | macOS Apple Silicon (ARM64) | Transient 8-byte SP misalignment in `port/osx/bitcoin_tx.S` (`ldr x27, [sp], #8; add sp, sp, #8`). | Replaced with atomic 16-byte aligned `ldr x27, [sp], #16` (`dbaff5b3`); 0 violations across all 50 `.S` files. |

## Methodology & Honest Scope Limits

- **Assembly guard pages & ABI poison (`fuzz/guard_buf.h`, `fuzz/abi_poison.S`):** Every input to `tx_parse`/`tx_txid`, `script_eval`, `cons_verify`, `bech32_*`, `sha256_full`, `ecdsa_verify`, `muhash`, and `p2p`/`cmpct` is wrapped in a hand-authored ABI register-poison trampoline (verifying every callee-saved GPR/SIMD register + x86-64 `DF==0` on every call) and tested flush against both upper and lower `PROT_NONE` guard pages.
- **18-Target `BMC-GAUNTLET` Coverage-Guided Engine & Core `qa-assets`:** Continuous fuzzing runs 6 idle-priority Clang `libFuzzer` workers seeded from Bitcoin Core's public `qa-assets` fuzz corpora (48,000+ inputs across all 18 targets), including **7 in-process Bitcoin Core v31.1 / `libsecp256k1` differential oracles** (`EvalScript`, `CTransaction`, `MuHash3072`, `libsecp256k1`, `BIP324Cipher`, `bech32`/`CSHA256`, `GCSFilter`), stateful cluster-mempool &amp; LSM storage chaos, ASan+UBSan on C boundaries, `llvm-cov` coverage telemetry, Valgrind `ctgrind` constant-time proof, and ARM64 cross-ISA corpus replay.
- **Honest Scope Limits:** Sustained multi-month soak duration is still accruing, live multi-node adversarial P2P network fuzzing over sockets is separate from in-process framing fuzzing, and upstream `bitcoinfuzz` ecosystem registration remains a follow-on milestone.

## Reproducing & Updating This Ledger

```sh
# Replay deterministic seed corpus + short smoke campaign (Linux x86-64 or macOS ARM64)
make -C fuzz replay && make -C fuzz smoke

# Refresh this attestation from a running continuous fuzzing host's fuzz_stats.json
python3 fuzz/record_fuzz_stats.py --stats fuzz/fuzz_stats.json --render-md docs/audits/FUZZING_ATTESTATION.md
```
