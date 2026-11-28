# `fuzz/` — Assembly-Native & In-Process Core Differential Fuzzing Suite

This directory provides continuous adversarial fuzzing specifically engineered for
`bmc`'s **assembly-first architecture**:

- **Double-sided `PROT_NONE` guard pages (`guard_buf.h`):** Places every fuzzed input
  flush against *both* an upper `PROT_NONE` page (catches 1-byte over-reads) and a
  lower `PROT_NONE` page (catches CompactSize negative-wrap pointer under-reads)
  when calling hand-written x86-64 NASM (`asm/*.asm`) or AArch64 (`port/osx/*.S`).
- **In-process Bitcoin Core v31.1 differential fuzzing (`fuzz_script_diff_inproc.cpp`):**
  Links `bmc`'s assembly `script_eval` directly against Core's `EvalScript` in the
  same address space (zero pipe IPC overhead, 10k–50k+ exec/sec per core), asserting
  exact verdict and final-stack parity on every mutated input.
- **ASan + UBSan C boundary fuzzing:** Targets Miniscript (`fuzz_miniscript`),
  wallet address validation + `CRIT-08` invariants (`fuzz_wallet_addr`), and
  JSON-RPC parsing/rendering (`fuzz_rpc_json`).

## Quick Commands

```sh
# 1. Build & replay deterministic seed corpus (fast CI gate, Linux x86-64 & macOS ARM64)
make -C fuzz replay

# 2. Run a bounded adversarial mutation smoke campaign (25k inputs/target)
make -C fuzz smoke

# 3. Build & run the in-process Bitcoin Core v31.1 differential script fuzzer
make -C fuzz diff-inproc CORE_SRC=/path/to/bitcoin-core/source CORE_BUILD=/path/to/bitcoin-core/source/build
./fuzz/fuzz_script_diff_inproc --seconds=300 fuzz/corpus/script

# 4. Run with Clang libFuzzer (when compiler-rt fuzzer is installed)
make -C fuzz libfuzzer
./fuzz/lf_script_asm fuzz/corpus/script

# 5. Run 24/7 continuous low-priority fuzzing (see bmc-fuzz.service for systemd)
./fuzz/run_continuous_fuzz.sh
```
