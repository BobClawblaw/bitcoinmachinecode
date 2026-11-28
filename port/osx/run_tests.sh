#!/bin/bash
# run_tests.sh -- `make test`, natively on macOS/arm64 (bmc_osx).
#
# Builds the Mac daemon objects (build_daemon.sh), the daemon's tools and the
# test helpers (build_tools.sh), then runs every ./tests/* command of
# asm/Makefile's `test:` recipe through run_tests.py, which knows how to link
# each test against the Mac objects (see its header). Exit status is 0 when
# every test is PASS, SKIP or N/A.
#
#   port/osx/run_tests.sh                    the whole suite
#   port/osx/run_tests.sh test_bip152 ...    only those tests
#   port/osx/run_tests.sh --no-build ...     skip the three build steps
#   port/osx/run_tests.sh --timeout 300 ...  per-test limit (default 900 s)
#   port/osx/run_tests.sh --out DIR ...      keep results in DIR
#
# The x86-only tests are reported N/A (port/OSX_STATE.md). Three tests need
# 127.0.0.2-4 on lo0 and SKIP with the command when they are absent:
#   sudo ifconfig lo0 alias 127.0.0.2 up   (and .3, .4)
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
build=1
args=()
for a in "$@"; do
    if [ "$a" = "--no-build" ]; then build=0; else args+=("$a"); fi
done
# the block Core's benchmarks use, when port/osx/fetch_fixtures.sh has put it
# here: bench_abi_audit's cons_verify / hash160 sections and
# test_strip_witness_diff run instead of SKIPping (the Makefile's `?=` takes
# the environment)
if [ -z "${CORE_BENCH_BLOCK:-}" ] && [ -f "$here/../../asm/tests/fixtures/block413567.raw" ]; then
    export CORE_BENCH_BLOCK=tests/fixtures/block413567.raw
fi
if [ $build -eq 1 ]; then
    echo "== static audits: AArch64 ABI/syscall & dual-arch consensus limits"
    python3 "$here/../../scripts/arm64_abi_audit.py" --osxdir "$here" --check || exit 2
    python3 "$here/../../scripts/gen_consensus_inc.py" --root "$here/../.." --check || exit 2
    echo "== building: daemon objects, tools, test helpers"
    bash "$here/build_daemon.sh" 2>&1 | tail -1 || exit 2
    bash "$here/build_tools.sh" 2>&1 | tail -1 || exit 2
    bash "$here/build_tools.sh" --test-helpers 2>&1 | tail -1 || exit 2
fi
exec python3 "$here/run_tests.py" ${args[@]+"${args[@]}"}
