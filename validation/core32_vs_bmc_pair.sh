#!/usr/bin/env bash
# validation/core32_vs_bmc_pair.sh -- Sequential head-to-head logged IBD benchmark:
#   Phase A: Bitcoin Core v32.1 (fresh datadir on /srv/nvme8tb/bench/core32)
#   Phase B: bmc v0.2.1         (fresh datadir on /srv/nvme8tb/bench/run52-v021-core32)
#   Phase C: Stage-by-stage comparison report via validation/ibd_stage_report.py
#
# Both nodes run one at a time on identical hardware with dbcache=8192,
# txindex=1, coinstatsindex=1, blockfilterindex=1, matching Core v32.1
# defaultAssumeValid (height 966,143), Nice=0, proc_sampler.sh every 5 s,
# and zero RPC polling during IBD.
#
# Launch detached from a shell:
#   cd /storage/bitcoinmachinecode
#   setsid nohup bash validation/core32_vs_bmc_pair.sh \
#       > /srv/nvme8tb/bench/core32-pair.launch.log 2>&1 < /dev/null &
set -u
REPO=$(cd "$(dirname "$0")/.." && pwd)
BENCH=${BENCH:-/srv/nvme8tb/bench}
CORE_DD=$BENCH/core32
WATCHDIR=$BENCH/core32-watch
CORE_UNIT=${CORE_UNIT:-bitcoin-core-bench.service}
CORE_CLI=${CORE_CLI:-/storage/bitcoin-core-v32.1/bin/bitcoin-cli}
ORACLE=${ORACLE:-"/storage/bitcoin-core-v32.1/bin/bitcoin-cli -conf=/storage/core-oracle/bitcoin.conf -datadir=/storage/core-oracle"}
CONF=$REPO/config/core-bench/bitcoin.v32.logged.conf
BMC_RUN=${BMC_RUN:-run52-v021-core32}
BMC_DEST=$BENCH/$BMC_RUN
SRCREF=${SRCREF:-main}
LOG=${PAIRLOG:-$BENCH/core32-pair.log}
POLL_S=${POLL_S:-120}
PAUSE_FUZZ=${PAUSE_FUZZ:-1}
RUN_BMC=${RUN_BMC:-1}

w(){ echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*" | tee -a "$LOG"; }
die(){ w "ABORT: $*"; exit 1; }
pid_alive(){ [ -s "$1" ] && kill -0 "$(cat "$1")" 2>/dev/null; }
free_gib(){ df --output=avail -BG "$BENCH" | tail -1 | tr -dc '0-9'; }

FUZZ_WAS_ACTIVE=0
cleanup(){
    if [ "$FUZZ_WAS_ACTIVE" = 1 ]; then
        w "Restoring bmc-fuzz.service..."
        sudo -n systemctl start bmc-fuzz.service 2>/dev/null || w "WARN failed to restart bmc-fuzz.service"
    fi
}
trap cleanup EXIT

mkdir -p "$BENCH" 2>/dev/null
w "START Core v32.1 vs bmc v0.2.1 IBD pair (repo @ $(git -C "$REPO" rev-parse --short HEAD), free=$(free_gib) GiB, run_bmc=$RUN_BMC)"
[ "$(free_gib)" -ge 2500 ] || [ "$RUN_BMC" = 0 ] || die "Need >= 2500 GiB free on $BENCH for paired run (have $(free_gib) GiB)"
[ -r "$CONF" ] || die "Missing $CONF"

# Pause continuous fuzzer so both timed runs see an uncontested machine.
if [ "$PAUSE_FUZZ" = 1 ] && systemctl is-active --quiet bmc-fuzz.service; then
    w "Pausing bmc-fuzz.service for clean uncontested IBD timing"
    sudo -n systemctl stop bmc-fuzz.service || die "Failed to stop bmc-fuzz.service"
    FUZZ_WAS_ACTIVE=1
    sleep 5
fi

# ---- Phase A: Bitcoin Core v32.1 fresh logged IBD ----
w "=== PHASE A: Bitcoin Core v32.1 logged IBD ==="
systemctl is-active --quiet "$CORE_UNIT" && die "$CORE_UNIT is already active"
if [ -e "$CORE_DD" ]; then
    [ -z "$(ls -A "$CORE_DD" 2>/dev/null)" ] || die "$CORE_DD is not empty; move aside first"
else
    mkdir -p "$CORE_DD" || die "mkdir $CORE_DD failed"
fi
cp "$CONF" "$CORE_DD/bitcoin.conf" || die "cp $CONF failed"

mkdir -p "$WATCHDIR/lib"
for f in core_bench_watch.sh lib/ibd_harness_lib.sh proc_sampler.sh; do
    cp "$REPO/validation/$f" "$WATCHDIR/$f" || die "install $f failed"
    chmod +x "$WATCHDIR/$f"
done

sudo -n systemctl start "$CORE_UNIT" || die "systemctl start $CORE_UNIT failed"
sleep 30
pid_alive "$CORE_DD/bitcoind.pid" || die "Core v32.1 did not stay up (check journalctl -u $CORE_UNIT)"
w "Core v32.1 started: BENCH_START=$(cat "$CORE_DD/BENCH_START.txt" 2>/dev/null) pid=$(cat "$CORE_DD/bitcoind.pid")"

until grep -aqE ' (READY_INDEXES|FAIL) ' "$CORE_DD/watch.log" 2>/dev/null; do
    if ! pid_alive "$CORE_DD/bitcoind.pid"; then
        sleep 60
        grep -aqE ' (READY_INDEXES|FAIL) ' "$CORE_DD/watch.log" 2>/dev/null && break
        die "Core v32.1 exited without READY_INDEXES"
    fi
    sleep "$POLL_S"
done
grep -aq ' FAIL ' "$CORE_DD/watch.log" && die "Core watcher FAIL: $(grep -a ' FAIL ' "$CORE_DD/watch.log" | tail -1)"
for k in IBD_END READY_TIP READY_INDEXES; do
    w "Core v32.1: $(grep -a " $k " "$CORE_DD/watch.log" | tail -1 | cut -d' ' -f2-)"
done
grep -a ' MEM ' "$CORE_DD/watch.log" | tail -2 | while read -r l; do w "Core v32.1: $l"; done

# Capture Core v32.1 disk footprint & MuHash at tip before stopping
du -sb "$CORE_DD" "$CORE_DD/blocks" "$CORE_DD/chainstate" "$CORE_DD/indexes" > "$CORE_DD/disk-bytes.txt" 2>/dev/null || true
"$CORE_CLI" -conf="$CORE_DD/bitcoin.conf" -datadir="$CORE_DD" -rpcport=8340 -rpcclienttimeout=300 gettxoutsetinfo muhash > "$CORE_DD/muhash.json" 2>/dev/null || true
w "Core v32.1 disk bytes recorded ($(du -sh "$CORE_DD" 2>/dev/null | cut -f1))"

sudo -n systemctl stop "$CORE_UNIT" || die "systemctl stop $CORE_UNIT failed"
for i in $(seq 1 180); do pid_alive "$CORE_DD/bitcoind.pid" || break; sleep 10; done
pid_alive "$CORE_DD/bitcoind.pid" && die "Core v32.1 still running 30 min after stop"
sleep 30

SD=$(cut -c1-10 "$CORE_DD/BENCH_START.txt" 2>/dev/null | tr -d '-')
CORE_LOGS="$BENCH/core32-run1-${SD:-unknown}-logs"
CORE_ASIDE="$BENCH/core32-run1-${SD:-unknown}"
mkdir -p "$CORE_LOGS"
for f in debug.log watch.log proc.log BENCH_START.txt bitcoin.conf ready-getindexinfo.json disk-bytes.txt muhash.json; do
    [ -e "$CORE_DD/$f" ] && cp "$CORE_DD/$f" "$CORE_LOGS/"
done
mv "$CORE_DD" "$CORE_ASIDE" || die "mv $CORE_DD $CORE_ASIDE failed"
w "Core v32.1 logs archived to $CORE_LOGS; datadir moved to $CORE_ASIDE"

# ---- Phase B: bmc v0.2.1 fresh logged IBD ----
if [ "$RUN_BMC" = 1 ]; then
    w "=== PHASE B: bmc v0.2.1 logged IBD ($BMC_DEST) ==="
    [ ! -e "$BMC_DEST" ] || die "$BMC_DEST already exists"
    DEST="$BMC_DEST" SRCREF="$SRCREF" PARITY=1 BENCHLOG=1 READY_WAIT=1 NICE=0 ORACLE="$ORACLE" \
        bash "$REPO/validation/fresh_ibd_run.sh" >> "$BENCH/$BMC_RUN.launch.log" 2>&1
    rc=$?
    w "bmc v0.2.1 fresh_ibd_run.sh exited rc=$rc RESULT=$(cat "$BMC_DEST/RESULT" 2>/dev/null || echo none)"
    du -sb "$BMC_DEST/data/main" "$BMC_DEST/data/main"/* > "$BMC_DEST/disk-bytes.txt" 2>/dev/null || true
    # Stop idle bmc bench daemon cleanly if still running
    if pid_alive "$BMC_DEST/daemon.pid"; then
        kill -TERM "$(cat "$BMC_DEST/daemon.pid")" 2>/dev/null || true
        for i in $(seq 1 60); do pid_alive "$BMC_DEST/daemon.pid" || break; sleep 5; done
    fi
    # ---- Phase C: Stage-by-stage comparison report ----
    REPORT="$BENCH/core32-vs-bmc-v021-${SD:-unknown}-stage-report.md"
    if [ -x "$REPO/validation/ibd_stage_report.py" ] || [ -r "$REPO/validation/ibd_stage_report.py" ]; then
        python3 "$REPO/validation/ibd_stage_report.py" --core-dir "$CORE_LOGS" --bmc-dir "$BMC_DEST" > "$REPORT" 2>&1 || true
        w "Stage report written to $REPORT"
    fi
fi

w "DONE Core v32.1 vs bmc v0.2.1 IBD pair"
