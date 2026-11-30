#!/usr/bin/env bash
# scripts/repro_build.sh -- Verify deterministic reproducible builds of bmcbitcoind.
#
# Builds bmcbitcoind twice in two distinct directory paths with normalized
# SOURCE_DATE_EPOCH=0, TZ=UTC, LC_ALL=C, -ffile-prefix-map, and deterministic
# build-date macros, then asserts identical SHA-256 digests across both outputs.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK_A="$(mktemp -d "${TMPDIR:-/tmp}/bmc-repro-A-XXXXXX")"
WORK_B="$(mktemp -d "${TMPDIR:-/tmp}/bmc-repro-B-XXXXXX")"
cleanup() { rm -rf "$WORK_A" "$WORK_B"; }
trap cleanup EXIT

export SOURCE_DATE_EPOCH=0
export TZ=UTC
export LC_ALL=C
export ZERO_AR_DATE=1

copy_tree() {
    local dst="$1"
    mkdir -p "$dst"
    (cd "$ROOT" && tar -cf - asm port scripts) | (cd "$dst" && tar -xf -)
}

build_one() {
    local dir="$1"
    local os
    os="$(uname -s)"
    if [ "$os" = "Linux" ]; then
        make -C "$dir/asm" clean >/dev/null 2>&1 || true
        make -C "$dir/asm" daemon/bmcbitcoind \
            EXTRA_CFLAGS="-ffile-prefix-map=$dir=/bmc -DBMC_BUILD_DATE=\\\"reproducible\\\" -DBMC_BUILD_TIME=\\\"00:00:00\\\" -frandom-seed=bmc" \
            EXTRA_LDFLAGS="-Wl,--build-id=none" >/dev/null
        echo "$dir/asm/daemon/bmcbitcoind"
    elif [ "$os" = "Darwin" ]; then
        (cd "$dir" && BMC_REPRO=1 BMC_PREFIX_MAP="$dir" bash port/osx/build_daemon.sh >/dev/null)
        # Strip Mach-O LC_UUID (randomized by Apple ld unless -no_uuid) before digest if needed,
        # or build_daemon.sh passes -Wl,-no_uuid when BMC_REPRO=1.
        echo "$dir/port/osx/daemon_out/bmcbitcoind"
    else
        echo "Unsupported OS: $os" >&2
        exit 1
    fi
}

hash_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

echo "[repro] staging two independent build directories..."
copy_tree "$WORK_A"
copy_tree "$WORK_B"

echo "[repro] building copy A ($WORK_A)..."
BIN_A="$(build_one "$WORK_A")"
echo "[repro] building copy B ($WORK_B)..."
BIN_B="$(build_one "$WORK_B")"

HASH_A="$(hash_file "$BIN_A")"
HASH_B="$(hash_file "$BIN_B")"

echo "[repro] SHA-256 A: $HASH_A"
echo "[repro] SHA-256 B: $HASH_B"

if [ "$HASH_A" != "$HASH_B" ]; then
    echo "[repro] FAIL: binaries differ across build directories!" >&2
    exit 1
fi

echo "[repro] PASS: bit-identical bmcbitcoind verified ($HASH_A)"
