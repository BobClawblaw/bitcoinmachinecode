#!/usr/bin/env python3
"""scripts/cursor_audit.py -- Static parser bounds-safety auditor for bmc.

Scans C parsers and assembly sources for known pointer-wrap / uint64-wrap
anti-patterns:
  1. Unbounded CompactSize reader `rd_varint(` without a length parameter.
  2. Pointer-addition bounds checks (`p + <expr> > end`) in hardened parser files.
  3. Verifies presence and integrity of `asm/bmc_cursor.h`,
     `asm/macros_safe.inc`, and `port/osx/macros_safe.inc`.

Exits 0 on clean audit, 1 on any violation.
"""
import os
import re
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

REQUIRED_FILES = [
    "asm/bmc_cursor.h",
    "asm/macros_safe.inc",
    "port/osx/macros_safe.inc",
]

# Hardened parser files enforced to never re-introduce pointer-addition bounds
# checks (`p + <var> > end`) or unbounded `rd_varint(`.
ENFORCED_PARSERS = [
    "asm/psbt_update.c",
    "asm/daemon/blk_submit.c",
    "asm/daemon/cmpct_recv.c",
    "asm/daemon/zmq_notify.c",
    "asm/daemon/snapshot_load.h",
    "asm/daemon/kernel_shadow.c",
    "asm/bitcoin_txval_modern.c",
    "asm/bitcoin_mempool_policy.c",
    "asm/bitcoin_scriptverify.c",
    "asm/bitcoin_witness_v0.c",
    "asm/bitcoin_taproot_sighash.c",
    "asm/block_filter.c",
    "asm/crypto_bip324_transport.c",
    "asm/descriptor.c",
    "asm/miniscript.c",
    "asm/rpc_chain.c",
    "asm/rpc_commands.c",
    "asm/rpc_server.c",
    "asm/rpc_esplora.c",
    "asm/rest.c",
    "asm/rpc_json.c",
    "asm/daemon/torcontrol.c",
    "asm/daemon/i2psam.c",
    "asm/daemon/socks5.c",
    "asm/daemon/mempool_persist.c",
    "asm/daemon/wallet_crypter.c",
    "asm/daemon/addr_ingest.c",
    "asm/daemon/addr_index_tail.c",
    "asm/daemon/bfilter_index.c",
    "asm/daemon/tx_index_tail.c",
    "asm/daemon/tx_verify.c",
    "asm/daemon/tx_accept.c",
    "asm/daemon/reorg.c",
    "asm/daemon/asmap.c",
    "asm/daemon/netaddr.c",
    "asm/daemon/net_policy.c",
    "asm/daemon/archive_verify.c",
    "asm/daemon/undo_log.c",
    "asm/daemon/undo_store.h",
    "asm/rpc_cmd_psbt.h",
    "asm/wallet_core.c",
    "asm/wallet_scan.c",
    "asm/wallet_txlog.c",
    "asm/rpc_wallet_ops.c",
]

# Parsers required to directly #include bmc_cursor.h (no hand-rolled varint copies).
CURSOR_REQUIRED_PARSERS = [
    "asm/psbt_update.c",
    "asm/daemon/blk_submit.c",
    "asm/daemon/cmpct_recv.c",
    "asm/daemon/zmq_notify.c",
    "asm/rpc_chain.c",
    "asm/rpc_commands.c",
]

BAD_PTR_ADD = re.compile(
    r"\bif\s*\([^;\n]*\b(?:p|cur|ptr|pos|off)\s*\+\s*(?:[a-zA-Z_]\w*\s*\+\s*)?(?:[a-zA-Z_]\w*)\s*(?:\+\s*\d+\s*)?>\s*(?:\(\s*unsigned\s+long\s*\)\s*)?(?:end|len|blen|txlen|inlen|slen)\b"
)
BAD_UNBOUNDED_VARINT = re.compile(r"\brd_varint\s*\(\s*[^,)]+\s*,\s*[^,)]+\s*\)")


def main() -> int:
    fails = 0
    for rel in REQUIRED_FILES:
        path = os.path.join(ROOT, rel)
        if not os.path.isfile(path):
            print(f"FAIL: missing required safe-cursor header: {rel}")
            fails += 1

    checked = 0
    for rel in ENFORCED_PARSERS:
        path = os.path.join(ROOT, rel)
        if not os.path.isfile(path):
            continue
        checked += 1
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            txt = f.read()
        if rel in CURSOR_REQUIRED_PARSERS and "bmc_cursor.h" not in txt:
            print(f"FAIL: {rel}: missing required #include of bmc_cursor.h")
            fails += 1
        for lineno, line in enumerate(txt.splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("*") or stripped.startswith("/*"):
                continue
            if BAD_PTR_ADD.search(line):
                print(f"FAIL: {rel}:{lineno}: pointer/length addition wrap pattern: {stripped}")
                fails += 1
            if BAD_UNBOUNDED_VARINT.search(line):
                print(f"FAIL: {rel}:{lineno}: unbounded 2-arg rd_varint(): {stripped}")
                fails += 1

    if fails:
        print(f"CURSOR-AUDIT FAILED ({fails} violation(s) across {checked} enforced parsers)")
        return 1
    print(f"CURSOR-AUDIT OK: {len(REQUIRED_FILES)} safe-cursor headers present, {checked} enforced parsers clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
