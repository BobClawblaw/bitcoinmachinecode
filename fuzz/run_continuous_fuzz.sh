#!/usr/bin/env bash
# fuzz/run_continuous_fuzz.sh -- BMC-GAUNTLET Phase 1 continuous coverage-guided
# 6-worker adversarial fuzzing supervisor for Bitcoin Machine Code (bmc).
#
# When Clang libFuzzer binaries (`lf_*`) are present, runs up to FUZZ_WORKERS
# (default 6) targets concurrently with coverage guidance, Bitcoin Core
# `qa-assets` corpora, double-sided PROT_NONE guard pages, and the assembly
# ABI register-poison trampoline (`abi_poison.S`), plus periodic `llvm-cov`
# line/branch coverage measurement.
#
# Falls back cleanly to standalone havoc binaries if `lf_*` are not built.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"

SLICE_SEC="${SLICE_SEC:-180}"
FUZZ_WORKERS="${FUZZ_WORKERS:-6}"
MAX_ROUNDS="${MAX_ROUNDS:-0}"
CRASH_DIR="${CRASH_DIR:-$HERE/crashes}"
LOG_FILE="${LOG_FILE:-$HERE/fuzz_continuous.log}"
STATS_FILE="${STATS_FILE:-$HERE/fuzz_stats.json}"
LOCK_FILE="${STATS_FILE}.lock"
QA_ASSETS_DIR="${QA_ASSETS_DIR:-/storage/bmc-qa-assets/fuzz_corpora}"
MAX_LOG_BYTES="${MAX_LOG_BYTES:-20971520}" # 20 MiB cap per log file

mkdir -p "$CRASH_DIR" "$HERE/corpus_live"
python3 gen_seeds.py >/dev/null
python3 seed_qa_assets.py --qa-assets "$QA_ASSETS_DIR" >/dev/null 2>&1 || true

rotate_log_if_needed() {
  if [ -f "$LOG_FILE" ]; then
    sz=$(wc -c < "$LOG_FILE" 2>/dev/null || echo 0)
    if [ "$sz" -ge "$MAX_LOG_BYTES" ]; then
      mv -f "$LOG_FILE" "${LOG_FILE}.1"
      : > "$LOG_FILE"
    fi
  fi
}

with_lock() {
  if command -v flock >/dev/null 2>&1; then
    flock "$LOCK_FILE" "$@"
  else
    python3 -c 'import fcntl, subprocess, sys
with open(sys.argv[1], "a+") as lf:
    fcntl.flock(lf, fcntl.LOCK_EX)
    sys.exit(subprocess.call(sys.argv[2:]))' "$LOCK_FILE" "$@"
  fi
}

export ASAN_OPTIONS="detect_leaks=0:abort_on_error=1:allocator_may_return_null=1"
export UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1"

# Target tuples: logical_name:libfuzzer_bin:standalone_bin:live_corpus
TARGET_SPECS=(
  # Phase 1: Core assembly + C boundary + EvalScript Core v31.1 diff
  "fuzz_script_diff_inproc:lf_script_diff_inproc:fuzz_script_diff_inproc:corpus_live/script_diff"
  "fuzz_tx_asm:lf_tx_asm:fuzz_tx_asm:corpus_live/tx"
  "fuzz_script_asm:lf_script_asm:fuzz_script_asm:corpus_live/script"
  "fuzz_cons_asm:lf_cons_asm:fuzz_cons_asm:corpus_live/cons"
  "fuzz_miniscript:lf_miniscript:fuzz_miniscript:corpus_live/miniscript"
  "fuzz_wallet_addr:lf_wallet_addr:fuzz_wallet_addr:corpus_live/wallet_addr"
  "fuzz_rpc_json:lf_rpc_json:fuzz_rpc_json:corpus_live/rpc_json"
  # Phase 2: In-process Bitcoin Core v31.1 differential oracles
  "fuzz_tx_diff_core:lf_tx_diff_core:NONE:corpus_live/tx_diff"
  "fuzz_muhash_diff:lf_muhash_diff:NONE:corpus_live/muhash_diff"
  "fuzz_secp256k1_diff:lf_secp256k1_diff:NONE:corpus_live/secp256k1_diff"
  "fuzz_bip324_diff:lf_bip324_diff:NONE:corpus_live/bip324_diff"
  "fuzz_bech32_diff:lf_bech32_diff:NONE:corpus_live/bech32_diff"
  "fuzz_blockfilter_diff:lf_blockfilter_diff:NONE:corpus_live/blockfilter_diff"
  # Phase 3: P2P/CompactBlock, Cluster Mempool, PSBT/Descriptor, Coin Selection & LSM Storage Chaos
  "fuzz_p2p_cmpct_asm:lf_p2p_cmpct_asm:NONE:corpus_live/p2p_cmpct"
  "fuzz_cluster_mempool:lf_cluster_mempool:NONE:corpus_live/cluster_mempool"
  "fuzz_psbt_descriptor:lf_psbt_descriptor:NONE:corpus_live/psbt_descriptor"
  "fuzz_wallet_coinsel:lf_wallet_coinsel:NONE:corpus_live/wallet_coinsel"
  "fuzz_utxo_lsm_chaos:lf_utxo_lsm_chaos:NONE:corpus_live/utxo_lsm_chaos"
  # Phase 4 (v0.8.0+): Custody AEAD wallet crypter, UNDO_TAG_V3 decoder & RPC HTTP/ACL parser
  "fuzz_wallet_crypter:lf_wallet_crypter:fuzz_wallet_crypter:corpus_live/wallet_crypter"
  "fuzz_undo_v3:lf_undo_v3:fuzz_undo_v3:corpus_live/undo_v3"
  "fuzz_rpc_http:lf_rpc_http:fuzz_rpc_http:corpus_live/rpc_http"
)

run_one_target() {
  local spec="$1"
  IFS=':' read -r name lf_bin sa_bin corp <<< "$spec"
  mkdir -p "$corp"
  local seed_sub="$HERE/corpus/${corp#corpus_live/}"
  if [ -d "$seed_sub" ] && [ -z "$(ls -A "$corp" 2>/dev/null)" ]; then
    cp -n "$seed_sub"/* "$corp/" 2>/dev/null || true
  fi
  local tmp_out
  tmp_out="$(mktemp)"

  if [ -x "./$lf_bin" ]; then
    local t0 t1 elap execs cov ft csz rc=0
    t0="$(date +%s)"
    "./$lf_bin" \
      -max_total_time="$SLICE_SEC" \
      -rss_limit_mb=2048 \
      -max_len=65536 \
      -print_final_stats=1 \
      -artifact_prefix="$CRASH_DIR/${name}_" \
      "$corp" >"$tmp_out" 2>&1 || rc=$?
    t1="$(date +%s)"
    elap=$((t1 - t0))
    [ "$elap" -lt 1 ] && elap=1

    execs="$(grep -E '^stat::number_of_executed_units:' "$tmp_out" | tail -n1 | awk '{print $2}' || true)"
    local done_line
    done_line="$(grep -E 'DONE|pulse|NEW|REDUCE' "$tmp_out" | tail -n1 || true)"
    cov="$(echo "$done_line" | sed -n 's/.*cov: \([0-9]*\).*/\1/p')"
    ft="$(echo "$done_line" | sed -n 's/.*ft: \([0-9]*\).*/\1/p')"
    csz="$(find "$corp" -maxdepth 1 -type f | wc -l | tr -d ' ')"

    if [ "$rc" -eq 0 ]; then
      local rate=$(( ${execs:-0} / elap ))
      with_lock bash -c "
        echo \"[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] [libFuzzer] $name: PASS execs=${execs:-0} (${rate}/s) elapsed=${elap}s cov=${cov:-0} ft=${ft:-0} corp=${csz}\" >> \"$LOG_FILE\"
        python3 \"$HERE/record_fuzz_stats.py\" --stats \"$STATS_FILE\" \
          --engine \"Clang libFuzzer (coverage-guided) + Core qa-assets + PROT_NONE + ABI Poison\" \
          --record-slice \"$name\" --execs \"${execs:-0}\" --elapsed \"$elap\" --crash 0 \
          --corpus-size \"${csz:-0}\" --cov-edges \"${cov:--1}\" --cov-features \"${ft:--1}\" >/dev/null 2>&1 || true
      "
    else
      with_lock bash -c "
        echo \"[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] ALERT: CRASH OR DIFFERENTIAL MISMATCH IN $name (rc=$rc)! See $CRASH_DIR\" >> \"$LOG_FILE\"
        tail -n 25 \"$tmp_out\" >> \"$LOG_FILE\"
        python3 \"$HERE/record_fuzz_stats.py\" --stats \"$STATS_FILE\" \
          --record-slice \"$name\" --execs \"${execs:-0}\" --elapsed \"$elap\" --crash 1 \
          --corpus-size \"${csz:-0}\" >/dev/null 2>&1 || true
      "
    fi
  elif [ "$sa_bin" != "NONE" ] && [ -x "./$sa_bin" ]; then
    if "./$sa_bin" --seconds="$SLICE_SEC" --crash-dir="$CRASH_DIR" "$corp" >"$tmp_out" 2>&1; then
      local pass_line execs elap csz
      pass_line="$(grep -m1 'PASS ' "$tmp_out" || true)"
      execs="$(echo "$pass_line" | sed -n 's/.*mutated=\([0-9]*\).*/\1/p')"
      elap="$(echo "$pass_line" | sed -n 's/.*elapsed=\([0-9.]*\)s.*/\1/p')"
      csz="$(find "$corp" -maxdepth 1 -type f | wc -l | tr -d ' ')"
      with_lock bash -c "
        echo \"[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] $(cat "$tmp_out")\" >> \"$LOG_FILE\"
        python3 \"$HERE/record_fuzz_stats.py\" --stats \"$STATS_FILE\" \
          --engine \"Guard-Paged Assembly + ASan/UBSan Standalone ($(uname -m))\" \
          --record-slice \"$name\" --execs \"${execs:-0}\" --elapsed \"${elap:-0}\" --crash 0 \
          --corpus-size \"${csz:-0}\" >/dev/null 2>&1 || true
      "
    else
      with_lock bash -c "
        echo \"[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] ALERT: CRASH OR DIFFERENTIAL MISMATCH IN $name! See $CRASH_DIR\" >> \"$LOG_FILE\"
        tail -n 25 \"$tmp_out\" >> \"$LOG_FILE\"
        python3 \"$HERE/record_fuzz_stats.py\" --stats \"$STATS_FILE\" \
          --record-slice \"$name\" --execs 0 --elapsed 0 --crash 1 >/dev/null 2>&1 || true
      "
    fi
  fi
  rm -f "$tmp_out"
}

round=0
while true; do
  round=$((round + 1))
  rotate_log_if_needed
  active_specs=()
  for spec in "${TARGET_SPECS[@]}"; do
    IFS=':' read -r _name _lf _sa _corp <<< "$spec"
    if [ -x "./$_lf" ] || { [ "$_sa" != "NONE" ] && [ -x "./$_sa" ]; }; then
      active_specs+=("$spec")
    fi
  done
  ts="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  echo "[$ts] === BMC-GAUNTLET round $round (${#active_specs[@]} active targets, max ${FUZZ_WORKERS} concurrent workers, ${SLICE_SEC}s/slice) ===" | tee -a "$LOG_FILE"

  # Launch targets with bounded concurrency (max FUZZ_WORKERS running at once)
  pids=()
  for spec in "${active_specs[@]}"; do
    while [ "${#pids[@]}" -ge "$FUZZ_WORKERS" ]; do
      if [ "${BASH_VERSINFO[0]:-3}" -ge 4 ]; then
        wait -n || true
      else
        sleep 1
      fi
      alive=()
      for p in "${pids[@]}"; do
        if kill -0 "$p" 2>/dev/null; then
          alive+=("$p")
        fi
      done
      pids=(${alive[@]+"${alive[@]}"})
    done
    run_one_target "$spec" &
    pids+=("$!")
  done
  wait || true

  # Measure true LLVM C-boundary line/branch coverage & run Valgrind ctgrind constant-time proof
  if [ "$round" -eq 1 ] || [ $((round % 5)) -eq 0 ]; then
    if [ -x "./cov_miniscript" ]; then
      with_lock python3 "$HERE/measure_coverage.py" --stats "$STATS_FILE" 2>&1 | tee -a "$LOG_FILE" || true
    fi
    if [ -x "./ctgrind_secp256k1" ] && command -v valgrind >/dev/null 2>&1; then
      ct_ok=1
      valgrind --quiet --error-exitcode=42 ./ctgrind_secp256k1 2>&1 | tee -a "$LOG_FILE" || ct_ok=0
      if [ -x "./ctgrind_custody" ]; then
        valgrind --quiet --error-exitcode=42 ./ctgrind_custody 2>&1 | tee -a "$LOG_FILE" || ct_ok=0
      fi
      if [ "$ct_ok" -eq 1 ]; then
        with_lock python3 "$HERE/record_fuzz_stats.py" --stats "$STATS_FILE" --record-ctgrind PASS >/dev/null 2>&1 || true
      else
        with_lock python3 "$HERE/record_fuzz_stats.py" --stats "$STATS_FILE" --record-ctgrind FAIL >/dev/null 2>&1 || true
      fi
    fi
  fi

  if [ "$MAX_ROUNDS" -gt 0 ] && [ "$round" -ge "$MAX_ROUNDS" ]; then
    break
  fi
done
