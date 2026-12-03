# Continuous Adversarial Fuzzing Attestation

Dated, evidence-backed ledger of continuous assembly-native and C adversarial fuzzing
for Bitcoin Machine Code (`bmc`), complementing [`docs/PARITY_ATTESTATION.md`](../PARITY_ATTESTATION.md).

## Latest Cumulative Snapshot

- **Updated (UTC):** `2026-12-03T03:17:17Z`
- **Campaign Start (UTC):** `2026-11-28T06:43:09Z`
- **Commit Verified:** `b644310a` (`v0.9.0`)
- **Primary Runner (Linux x86-64):** `Linux x86_64` (`bmc-fuzz.service`, `6 workers`, `Nice=19`, `IOSchedulingClass=idle`)
- **Secondary Runner (macOS ARM64):** `Darwin arm64` (`com.bmc.fuzz` LaunchAgent, `6 workers`, `Nice=19`, native Apple Silicon AArch64 + ASan/UBSan, updated `2026-12-03T03:16:11Z` at commit `b644310a`)
- **Fuzzing Engine:** `Clang libFuzzer (coverage-guided) + Core qa-assets + PROT_NONE + ABI Poison`
- **Differential Oracle:** `Bitcoin Core v32.1 (in-process static oracle libs)`
- **Combined Cross-ISA Executions:** **2221.68B (2,221,676,715,630)** across **18123** completed slices (**883.96 fuzz-hours**)
- **Linux x86-64 Executions:** **1385.68B (1,385,683,451,246)** (11115 slices, 533.56 fuzz-hours)
- **macOS Apple Silicon (AArch64) Executions:** **835.99B (835,993,264,384)** (7008 slices, 350.40 fuzz-hours, 0 crashes)
- **In-Process Core v32.1 Script Differential Executions:** **81.10B (81,101,965,893)** (0 mismatches)
- **Active Coverage-Guided Corpus:** **157,682** unique inputs (**10,734** libFuzzer edges)
- **Unresolved Crashes / Mismatches (All Platforms):** **0**
- **LLVM C-Boundary Coverage (`llvm-cov`):** **59.9%** lines (2779/4640), **59.0%** branches (3858/6542), **58.3%** functions
- **Constant-Time Secret-Taint Proof (`valgrind ctgrind` on `secp256k1_point_ct.asm`):** **PASS** (verified `2026-12-03T03:11:15Z`, 0 secret-dependent branches/loads)

### Linux x86-64 Per-Target Cumulative Breakdown

| Target | Surface Under Test | Slices | Total Executions | Avg Rate | Corpus | Edges | Crashes |
|---|---|---:|---:|---:|---:|---:|---:|
| `fuzz_tx_asm` | x86-64 NASM (`bitcoin_tx.asm`) | 693 | 359,658,065,113 | 3.21M/s | 1,217 | 15 | 0 |
| `fuzz_script_asm` | x86-64 NASM (`bitcoin_interp.asm`) | 693 | 108,511,879,047 | 969.5k/s | 9,213 | 63 | 0 |
| `fuzz_cons_asm` | x86-64 NASM (`bitcoin_cons.asm`) | 693 | 407,495,462,747 | 3.64M/s | 814 | 9 | 0 |
| `fuzz_miniscript` | C (`miniscript.c`) + ASan/UBSan | 691 | 5,335,275,408 | 47.7k/s | 40,260 | 3,190 | 0 |
| `fuzz_wallet_addr` | C + asm (`wallet_core.c`, `bech32`) + ASan/UBSan | 692 | 40,530,894,667 | 362.5k/s | 214 | 105 | 0 |
| `fuzz_rpc_json` | C (`rpc_json.c`) + ASan/UBSan | 689 | 3,765,573,260 | 33.8k/s | 26,553 | 865 | 0 |
| `fuzz_script_diff_inproc` | x86-64 NASM vs Bitcoin Core v32.1 (`EvalScript`) | 640 | 81,101,965,893 | 726.9k/s | 9,133 | 120 | 0 |
| `fuzz_tx_diff_core` | x86-64 NASM vs Core v32.1 (`CTransaction`) | 576 | 19,743,188,972 | 190.3k/s | 4,084 | 165 | 0 |
| `fuzz_muhash_diff` | x86-64 NASM vs Core v32.1 (`MuHash3072`) | 576 | 2,259,478,693 | 21.8k/s | 732 | 32 | 0 |
| `fuzz_secp256k1_diff` | x86-64 NASM vs `libsecp256k1.a` | 576 | 1,026,185,459 | 9.9k/s | 3,101 | 56 | 0 |
| `fuzz_bip324_diff` | C + asm vs Core v32.1 (`BIP324Cipher`) | 576 | 905,845,362 | 8.7k/s | 1,908 | 208 | 0 |
| `fuzz_bech32_diff` | x86-64 NASM vs Core v32.1 (`bech32`, `CSHA256`) | 576 | 109,424,075,951 | 1.05M/s | 54 | 41 | 0 |
| `fuzz_blockfilter_diff` | C (`block_filter.c`) vs Core v32.1 (`GCSFilter`) | 574 | 17,596,562,237 | 170.2k/s | 26,425 | 120 | 0 |
| `fuzz_p2p_cmpct_asm` | x86-64 NASM (`bitcoin_p2p/cmpct.asm`) | 574 | 224,330,175,212 | 2.17M/s | 1,217 | 26 | 0 |
| `fuzz_cluster_mempool` | C (`mempool_cluster.c`) + ASan/UBSan | 574 | 1,156,896,385 | 11.2k/s | 2,210 | 573 | 0 |
| `fuzz_psbt_descriptor` | C (`descriptor.c`, `psbt_update.c`) + ASan/UBSan | 574 | 2,347,276,434 | 22.8k/s | 29,088 | 4,892 | 0 |
| `fuzz_wallet_coinsel` | C (`wallet_bnb.c`, `wallet_coinsel.c`) + ASan/UBSan | 574 | 121,995,487 | 1.2k/s | 838 | 248 | 0 |
| `fuzz_utxo_lsm_chaos` | C + asm (`bitcoin_utxo_lsm.asm`, `utxo_lsm_mm.c`) | 574 | 372,654,919 | 3.6k/s | 621 | 6 | 0 |

### macOS Apple Silicon (AArch64) Per-Target Cumulative Breakdown

Native Apple Silicon `Darwin arm64` runner (`com.bmc.fuzz`, updated `2026-12-03T03:16:11Z`, commit `b644310a`):

| Target | Surface Under Test (AArch64) | Slices | Total Executions | Avg Rate | Crashes |
|---|---|---:|---:|---:|---:|
| `fuzz_tx_asm` | AArch64 Mach-O (`port/osx/bitcoin_tx.S`) | 1168 | 325,868,851,456 | 1.55M/s | 0 |
| `fuzz_cons_asm` | AArch64 Mach-O (`port/osx/bitcoin_cons.S`) | 1168 | 319,570,894,592 | 1.52M/s | 0 |
| `fuzz_script_asm` | AArch64 Mach-O (`port/osx/bitcoin_interp.S`) | 1168 | 66,042,145,024 | 314.1k/s | 0 |
| `fuzz_wallet_addr` | C + AArch64 (`wallet_core.c`, `bech32.S`) + ASan/UBSan | 1168 | 69,952,236,544 | 332.7k/s | 0 |
| `fuzz_miniscript` | C (`miniscript.c`) + ASan/UBSan (arm64) | 1168 | 46,275,106,304 | 220.1k/s | 0 |
| `fuzz_rpc_json` | C (`rpc_json.c`) + ASan/UBSan (arm64) | 1168 | 8,284,030,464 | 39.4k/s | 0 |
| **Total (macOS ARM64)** | **6 Native Apple Silicon Targets** | **7008** | **835,993,264,384** | **662.7k/s** | **0** |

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
