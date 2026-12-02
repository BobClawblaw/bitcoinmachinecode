#!/usr/bin/env python3
"""scripts/arch_parity_audit.py -- Cross-architecture symbol parity gate (v0.5.0).

Verifies that every x86-64 NASM global symbol in `asm/*.asm` referenced by
shared C code (`asm/*.c`, `asm/daemon/*.c`) has a matching Apple Silicon
AArch64 counterpart exported in `port/osx/*.S` or `port/osx/*.c` (or is
implemented in shared C on both platforms).

Exits 0 on 100% parity, 1 on any missing ARM64 counterpart.
"""
import glob
import os
import re
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

# Symbols defined in an x86-only legacy shadow twin (e.g. bitcoin_undo.asm)
# where the live daemon on BOTH Linux x86-64 and macOS ARM64 links the shared
# C implementation (asm/daemon/undo_log.c).
SHARED_C_PROVIDED = {
    "undo_capture_and_del",
    "undo_discard",
    "undo_prune_from",
    "undo_replay",
    "undo_replay_tolerant",
}

# Intentional x86-64-only hardware SIMD micro-helpers guarded by CPUID/ifdefs.
X86_ONLY_ALLOWLIST = {
    "sha256_blocks_shani",
    "muhash_mul_avx2",
}


def main() -> int:
    x86 = {}
    for p in sorted(glob.glob(os.path.join(ROOT, "asm", "*.asm"))):
        txt = open(p, encoding="utf-8", errors="replace").read()
        for m in re.finditer(r"^\s*global\s+([A-Za-z_]\w*)", txt, re.M):
            x86[m.group(1)] = os.path.basename(p)

    arm = {}
    for pat in ("*.S", "*.c"):
        for p in sorted(glob.glob(os.path.join(ROOT, "port", "osx", pat))):
            txt = open(p, encoding="utf-8", errors="replace").read()
            for m in re.finditer(r"^\s*\.globl\s+_?([A-Za-z_]\w*)", txt, re.M):
                arm[m.group(1)] = os.path.basename(p)
            if p.endswith(".c"):
                for m in re.finditer(
                    r"^(?:int|long|void|uint\d+_t|int\d+_t|unsigned\s+\w+|size_t)\s+([A-Za-z_]\w*)\s*\(",
                    txt,
                    re.M,
                ):
                    arm[m.group(1)] = os.path.basename(p)

    c_refs = set()
    for pat in (
        os.path.join(ROOT, "asm", "*.c"),
        os.path.join(ROOT, "asm", "*.h"),
        os.path.join(ROOT, "asm", "daemon", "*.c"),
        os.path.join(ROOT, "asm", "daemon", "*.h"),
    ):
        for p in glob.glob(pat):
            txt = open(p, encoding="utf-8", errors="replace").read()
            for m in re.finditer(r"\bextern\b[^;]*?\b([A-Za-z_]\w*)\s*\(", txt):
                c_refs.add(m.group(1))

    shared = sorted(sym for sym in x86 if sym in c_refs)
    missing = [
        sym for sym in shared
        if sym not in arm and sym not in SHARED_C_PROVIDED and sym not in X86_ONLY_ALLOWLIST
    ]

    if missing:
        print(f"ARCH-PARITY FAILED: {len(missing)} x86-64 asm symbol(s) missing on ARM64:")
        for sym in missing:
            print(f"  MISSING: {sym} (defined in asm/{x86[sym]})")
        return 1

    matched = sum(1 for sym in shared if sym in arm)
    print(
        f"ARCH-PARITY OK: {matched}/{len(shared)} shared C-referenced x86-64 asm symbols "
        f"matched 1:1 on Apple Silicon ARM64 ({len(SHARED_C_PROVIDED)} shared-C, 0 missing)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
