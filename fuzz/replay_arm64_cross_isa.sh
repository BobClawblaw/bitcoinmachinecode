#!/usr/bin/env bash
# fuzz/replay_arm64_cross_isa.sh -- Cross-ISA Apple Silicon ARM64 replay harness.
# Replays bmc's deterministic & live corpora through port/osx/*.S AArch64 assembly
# wrapped in double-sided PROT_NONE guard pages AND the ARM64 ABI register-poison
# trampoline (`abi_poison.S`: x19..x28 + d8..d15).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"

if [ "$(uname -s)" != "Darwin" ] || [ "$(uname -m)" != "arm64" ]; then
  echo "[arm64-cross-isa] must run on macOS Apple Silicon (Darwin arm64)" >&2
  exit 1
fi

make all seeds
export ASAN_OPTIONS="detect_leaks=0"
export UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1"

CORPUS_ROOT="${1:-$HERE/corpus}"
echo "[arm64-cross-isa] replaying ARM64 guard-paged + ABI-poisoned targets from $CORPUS_ROOT"
./fuzz_tx_asm "$CORPUS_ROOT/tx"
./fuzz_script_asm "$CORPUS_ROOT/script"
./fuzz_cons_asm "$CORPUS_ROOT/cons"
./fuzz_miniscript "$CORPUS_ROOT/miniscript"
./fuzz_wallet_addr "$CORPUS_ROOT/wallet_addr"
./fuzz_rpc_json "$CORPUS_ROOT/rpc_json"
echo "[arm64-cross-isa] PASS: 6/6 ARM64 targets clean under PROT_NONE + x19..x28/d8..d15 ABI poison!"
