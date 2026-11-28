#!/usr/bin/env bash
# fuzz/run_continuous_fuzz.sh -- 24/7 low-priority continuous adversarial fuzzing
# supervisor for Bitcoin Machine Code (bmc).
#
# Rotates across every built assembly guard-page target, C ASan/UBSan target,
# and (when built against Bitcoin Core v31.1) the in-process Core differential
# script fuzzer `fuzz_script_diff_inproc`.
#
# Records cumulative stats atomically in `fuzz_stats.json` after every slice
# and rotates `fuzz_continuous.log` once it exceeds MAX_LOG_BYTES (20 MiB).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"

SLICE_SEC="${SLICE_SEC:-120}"
MAX_ROUNDS="${MAX_ROUNDS:-0}"
CRASH_DIR="${CRASH_DIR:-$HERE/crashes}"
LOG_FILE="${LOG_FILE:-$HERE/fuzz_continuous.log}"
STATS_FILE="${STATS_FILE:-$HERE/fuzz_stats.json}"
MAX_LOG_BYTES="${MAX_LOG_BYTES:-20971520}" # 20 MiB cap per log file (keeps .1 backup)

mkdir -p "$CRASH_DIR"
python3 gen_seeds.py >/dev/null

# One-time backfill if fuzz_stats.json does not yet exist but a log does
if [ ! -f "$STATS_FILE" ] && [ -f "$LOG_FILE" ]; then
  python3 record_fuzz_stats.py --stats "$STATS_FILE" --import-log "$LOG_FILE" >/dev/null 2>&1 || true
fi

rotate_log_if_needed() {
  if [ -f "$LOG_FILE" ]; then
    sz=$(wc -c < "$LOG_FILE" 2>/dev/null || echo 0)
    if [ "$sz" -ge "$MAX_LOG_BYTES" ]; then
      mv -f "$LOG_FILE" "${LOG_FILE}.1"
      : > "$LOG_FILE"
    fi
  fi
}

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
  rotate_log_if_needed
  ts="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  echo "[$ts] === fuzz round $round (${#TARGETS[@]} targets, ${SLICE_SEC}s/target) ===" | tee -a "$LOG_FILE"
  for entry in "${TARGETS[@]}"; do
    bin="${entry%%:*}"
    corp="${entry#*:}"
    if [ ! -x "./$bin" ]; then
      continue
    fi
    tmp_out="$(mktemp)"
    if "./$bin" --seconds="$SLICE_SEC" --crash-dir="$CRASH_DIR" "$corp" 2>&1 | tee -a "$LOG_FILE" > "$tmp_out"; then
      pass_line="$(grep -m1 "PASS " "$tmp_out" || true)"
      execs="$(echo "$pass_line" | sed -n 's/.*mutated=\([0-9]*\).*/\1/p')"
      elap="$(echo "$pass_line" | sed -n 's/.*elapsed=\([0-9.]*\)s.*/\1/p')"
      python3 record_fuzz_stats.py --stats "$STATS_FILE" \
        --record-slice "$bin" --execs "${execs:-0}" --elapsed "${elap:-0}" --crash 0 >/dev/null 2>&1 || true
    else
      echo "[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] ALERT: CRASH OR DIFFERENTIAL MISMATCH IN $bin! See $CRASH_DIR" | tee -a "$LOG_FILE"
      python3 record_fuzz_stats.py --stats "$STATS_FILE" \
        --record-slice "$bin" --execs 0 --elapsed 0 --crash 1 >/dev/null 2>&1 || true
    fi
    rm -f "$tmp_out"
  done
  if [ "$MAX_ROUNDS" -gt 0 ] && [ "$round" -ge "$MAX_ROUNDS" ]; then
    break
  fi
done
