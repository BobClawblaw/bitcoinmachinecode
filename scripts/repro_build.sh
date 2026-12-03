#!/usr/bin/env bash
# scripts/repro_build.sh -- Verify deterministic reproducible builds across all
# core custody binaries (bmcbitcoind, bmc_cli, bmc_wallet_cli; optionally
# bmc-gui when --with-gui is passed).
#
# Builds twice in two distinct directory paths with normalized
# SOURCE_DATE_EPOCH=0, TZ=UTC, LC_ALL=C, ZERO_AR_DATE=1, -ffile-prefix-map,
# and deterministic build-date macros, then asserts identical SHA-256 digests
# for every binary across both outputs.
set -euo pipefail

WITH_GUI=0
for arg in "$@"; do
    case "$arg" in
        --with-gui) WITH_GUI=1 ;;
        -h|--help)
            echo "Usage: bash scripts/repro_build.sh [--with-gui]"
            exit 0
            ;;
        *)
            echo "Unknown option: $arg" >&2
            exit 2
            ;;
    esac
done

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
    local dirs=(asm port scripts)
    if [ "$WITH_GUI" = "1" ]; then
        dirs+=(gui)
    fi
    (cd "$ROOT" && tar --exclude='gui/target' --exclude='port/osx/daemon_out' --exclude='port/win/out' --exclude='port/win/.deps' --exclude='asm/.link-audit-cache' -cf - "${dirs[@]}") | (cd "$dst" && tar -xf -)
}

build_one() {
    local dir="$1"
    local os
    os="$(uname -s)"
    if [ "$os" = "Linux" ]; then
        make -C "$dir/asm" clean >/dev/null 2>&1 || true
        make -C "$dir/asm" -j"$(nproc 2>/dev/null || echo 4)" \
            daemon/bmcbitcoind daemon/bmc_cli daemon/bmc_wallet_cli \
            EXTRA_CFLAGS="-ffile-prefix-map=$dir=/bmc -DBMC_BUILD_DATE=\\\"reproducible\\\" -DBMC_BUILD_TIME=\\\"00:00:00\\\" -frandom-seed=bmc" \
            EXTRA_LDFLAGS="-Wl,--build-id=none" >/dev/null
    elif [ "$os" = "Darwin" ]; then
        (cd "$dir" && BMC_REPRO=1 BMC_PREFIX_MAP="$dir" bash port/osx/build_daemon.sh >/dev/null)
        (cd "$dir" && BMC_REPRO=1 BMC_PREFIX_MAP="$dir" bash port/osx/build_wallet_cli.sh >/dev/null)
        (cd "$dir" && BMC_REPRO=1 BMC_PREFIX_MAP="$dir" bash port/osx/build_tools.sh bmc_cli >/dev/null)
    else
        echo "Unsupported OS: $os" >&2
        exit 1
    fi

    if [ "$WITH_GUI" = "1" ]; then
        (cd "$dir/gui" && \
            CARGO_INCREMENTAL=0 \
            RUSTFLAGS="--remap-path-prefix=$dir=/bmc -C debuginfo=0 -D warnings" \
            cargo build --release --locked --offline >/dev/null 2>&1 || \
            CARGO_INCREMENTAL=0 \
            RUSTFLAGS="--remap-path-prefix=$dir=/bmc -C debuginfo=0 -D warnings" \
            cargo build --release --locked >/dev/null)
    fi
}

bin_path() {
    local dir="$1" name="$2" os
    os="$(uname -s)"
    case "$name" in
        bmcbitcoind)
            if [ "$os" = "Darwin" ]; then echo "$dir/port/osx/daemon_out/bmcbitcoind"
            else echo "$dir/asm/daemon/bmcbitcoind"; fi ;;
        bmc_wallet_cli)
            if [ "$os" = "Darwin" ]; then echo "$dir/port/osx/daemon_out/bmc_wallet_cli"
            else echo "$dir/asm/daemon/bmc_wallet_cli"; fi ;;
        bmc_cli)
            echo "$dir/asm/daemon/bmc_cli" ;;
        bmc-gui)
            echo "$dir/gui/target/release/bmc-gui" ;;
    esac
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
build_one "$WORK_A"
echo "[repro] building copy B ($WORK_B)..."
build_one "$WORK_B"

BINS=(bmcbitcoind bmc_cli bmc_wallet_cli)
if [ "$WITH_GUI" = "1" ]; then
    BINS+=(bmc-gui)
fi

fails=0
for name in "${BINS[@]}"; do
    PA="$(bin_path "$WORK_A" "$name")"
    PB="$(bin_path "$WORK_B" "$name")"
    HA="$(hash_file "$PA")"
    HB="$(hash_file "$PB")"
    if [ "$HA" = "$HB" ]; then
        echo "[repro] PASS %-15s %s" "$name" "$HA" | sed 's/PASS %-15s %s//' >/dev/null
        printf '[repro] PASS  %-15s  %s\n' "$name" "$HA"
    else
        printf '[repro] FAIL  %-15s  A=%s  B=%s\n' "$name" "$HA" "$HB" >&2
        fails=$((fails + 1))
    fi
done

if [ "$fails" -ne 0 ]; then
    echo "[repro] FAILED: $fails binary(ies) differed across build directories!" >&2
    exit 1
fi

echo "[repro] ALL ${#BINS[@]} BINARIES BIT-IDENTICAL ACROSS DISTINCT BUILD DIRECTORIES"
