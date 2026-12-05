# `fuzz/` - Assembly-Native & In-Process Core v32.1 Differential Fuzzing Suite

This directory provides continuous adversarial fuzzing specifically engineered for
`bmc`'s **assembly-first architecture** (`BMC-GAUNTLET`: 21 Linux x86-64 `libFuzzer`
targets + 9 native macOS Apple Silicon AArch64 targets, plus `fuzz/bitcoinfuzz/`,
`fuzz/oss-fuzz/` scaffolding, and Valgrind `ctgrind_secp256k1` + `ctgrind_custody`
constant-time verification):

- **Double-sided `PROT_NONE` guard pages (`guard_buf.h`):** Places every fuzzed input
  flush against *both* an upper `PROT_NONE` page (catches 1-byte over-reads) and a
  lower `PROT_NONE` page (catches CompactSize negative-wrap pointer under-reads)
  when calling hand-written x86-64 NASM (`asm/*.asm`) or AArch64 (`port/osx/*.S`).
- **In-process Bitcoin Core v32.1 differential fuzzing (7 oracles):**
  Links `bmc`'s assembly directly against Bitcoin Core v32.1 and `libsecp256k1` in
  the same address space (zero pipe IPC overhead, up to 2.13M exec/sec per core),
  asserting exact verdict and output parity on every mutated input (`EvalScript`,
  `CTransaction`, `MuHash3072`, ECDSA/ElligatorSwift, `BIP324Cipher`, `bech32`/`CSHA256`,
  and BIP158 `GCSFilter`).
- **ASan + UBSan C boundary & custody fuzzing:** Targets Miniscript (`fuzz_miniscript`),
  wallet address validation + `CRIT-08` invariants (`fuzz_wallet_addr`),
  JSON-RPC parsing/rendering (`fuzz_rpc_json`), cluster mempool, PSBT/descriptors,
  coin selection, stateful LSM UTXO chaos, `BMCWENC3` AEAD wallet encryption (`fuzz_wallet_crypter`),
  `UNDO_TAG_V3` CRC32C decoding (`fuzz_undo_v3`), and RPC HTTP/ACL parsing (`fuzz_rpc_http`).
  `fuzz_script_asm` and `fuzz/bitcoinfuzz/bmc_module.cpp` also exercise real DER/ECDSA and BIP340 Schnorr script verification.

## Quick Commands

```sh
# 1. Build & replay deterministic seed corpus (fast CI gate, Linux x86-64 & macOS ARM64)
make -C fuzz replay

# 2. Run a bounded adversarial mutation smoke campaign (25k inputs/target)
make -C fuzz smoke

# 3. Build & run the in-process Bitcoin Core v32.1 differential script fuzzer
make -C fuzz diff-inproc CORE_SRC=/path/to/bitcoin-core/source CORE_BUILD=/path/to/bitcoin-core/source/build
./fuzz/fuzz_script_diff_inproc --seconds=300 fuzz/corpus/script

# 4. Run with Clang libFuzzer (when compiler-rt fuzzer is installed)
make -C fuzz libfuzzer
./fuzz/lf_script_asm fuzz/corpus/script

# 5. Run 24/7 continuous low-priority fuzzing (see bmc-fuzz.service for systemd)
./fuzz/run_continuous_fuzz.sh
```

## Continuous Campaign Status

The 24/7 Linux x86-64 and macOS ARM64 continuous fuzzing runners are **temporarily paused as of `2026-12-05`** (at **2.98T** combined executions, **289.39B** Core v32.1 differential checks, **0 crashes**) while host compute resources are allocated to other projects. All evolved corpora are preserved on disk for clean resumption, and GitHub Actions CI fuzz replay, smoke, and Valgrind `ctgrind` checks remain active. See [`docs/audits/FUZZING_ATTESTATION.md`](../docs/audits/FUZZING_ATTESTATION.md).
