#!/usr/bin/env bash
# fuzz/run_continuous_fuzz.sh -- 24/7 low-priority continuous adversarial fuzzing
# supervisor for Bitcoin Machine Code (bmc).
#
# Rotates across every built assembly guard-page target, C ASan/UBSan target,
# and (when built against Bitcoin Core v31.1) the in-process Core differential
# script fuzzer `fuzz_script_diff_inproc`.
#
# Usage:
#   ./fuzz/run_continuous_fuzz.sh                # infinite 24/7 loop (60s/target)
#   SLICE_SEC=10 MAX_ROUNDS=1 ./fuzz/run_continuous_fuzz.sh
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"

SLICE_SEC="${SLICE_SEC:-60}"
MAX_ROUNDS="${MAX_ROUNDS:-0}"
CRASH_DIR="${CRASH_DIR:-$HERE/crashes}"
LOG_FILE="${LOG_FILE:-$HERE/fuzz_continuous.log}"

mkdir -p "$CRASH_DIR"
python3 gen_seeds.py >/dev/null

export ASAN_OPTIONS="detect_leaks=0:abort_on_error=1"
export UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1"

TARGETS=(
  "fuzz_tx_asm:corpus/tx"
  "fuzz_script_asm:corpus/script"
  "fuzz_cons_asm:corpus/cons"
  "fuzz_miniscript:corpus/miniscript"
  "fuzz_wallet_addr:corpus/wallet_addr"
  "fuzz_rpc_json:corpus/rpc_json"
)
if [ -x "./fuzz_script_diff_inproc" ]; then
  TARGETS+=("fuzz_script_diff_inproc:corpus/script")
fi

round=0
while true; do
  round=$((round + 1))
  ts="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  echo "[$ts] === fuzz round $round (${#TARGETS[@]} targets, ${SLICE_SEC}s/target) ===" | tee -a "$LOG_FILE"
  for entry in "${TARGETS[@]}"; do
    bin="${entry%%:*}"
    corp="${entry#*:}"
    if [ ! -x "./$bin" ]; then
      continue
    fi
    if ! "./$bin" --seconds="$SLICE_SEC" --crash-dir="$CRASH_DIR" "$corp" 2>&1 | tee -a "$LOG_FILE"; then
      echo "[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] ALERT: CRASH OR DIFFERENTIAL MISMATCH IN $bin! See $CRASH_DIR" | tee -a "$LOG_FILE"
      # Continue fuzzing remaining targets while preserving crash artifacts
    fi
  done
  if [ "$MAX_ROUNDS" -gt 0 ] && [ "$round" -ge "$MAX_ROUNDS" ]; then
    break
  fi
done
