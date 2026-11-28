#!/usr/bin/env python3
"""
seed_qa_assets.py -- Seed bmc's live coverage-guided corpora (`corpus_live/`)
from both bmc's pinned regression seeds (`corpus/`) AND Bitcoin Core's public
`qa-assets/fuzz_corpora/` repository.

Adapts Core's `script` / `script_flags` seeds by also emitting variants wrapped
with valid 18-byte `fuzz_script_asm` / `fuzz_script_diff_inproc` headers so
both raw and framed script bytecode immediately explore deep interpreter paths.
"""
import argparse
import hashlib
import os
import shutil
import struct

DEFAULT_MAP = {
    "tx": ["transaction", "tx_in", "tx_out"],
    "tx_diff": ["transaction", "tx_in", "tx_out"],
    "cons": ["block", "block_header"],
    "script": ["script", "script_flags"],
    "script_diff": ["script", "script_flags"],
    "miniscript": ["miniscript_string", "descriptor_parse"],
    "wallet_addr": ["bech32", "parse_hd_keypath"],
    "rpc_json": ["parse_univalue"],
    "muhash_diff": ["muhash"],
    "secp256k1_diff": ["bip324_cipher_roundtrip", "script"],
    "bip324_diff": ["bip324_cipher_roundtrip"],
    "bech32_diff": ["bech32"],
    "blockfilter_diff": ["muhash", "block"],
    "p2p_cmpct": ["p2p_transport_serialization", "block", "block_header"],
    "cluster_mempool": ["coinselection", "muhash"],
    "psbt_descriptor": ["psbt", "descriptor_parse"],
    "wallet_coinsel": ["coinselection"],
    "utxo_lsm_chaos": ["muhash"],
}


def put_seed(dst_dir: str, payload: bytes, prefix: str = "") -> bool:
    if not payload or len(payload) > 131072:
        return False
    h = hashlib.sha256(payload).hexdigest()[:16]
    name = f"{prefix}{h}" if prefix else h
    out = os.path.join(dst_dir, name)
    if os.path.exists(out):
        return False
    with open(out, "wb") as f:
        f.write(payload)
    return True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--qa-assets", default="/storage/bmc-qa-assets/fuzz_corpora")
    ap.add_argument("--bmc-corpus", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "corpus"))
    ap.add_argument("--out", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "corpus_live"))
    ap.add_argument("--max-per-src", type=int, default=1500)
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)

    # Map bmc pinned corpus dirs
    bmc_src_map = {
        "tx": "tx",
        "tx_diff": "tx",
        "cons": "cons",
        "script": "script",
        "script_diff": "script",
        "miniscript": "miniscript",
        "wallet_addr": "wallet_addr",
        "rpc_json": "rpc_json",
        "muhash_diff": "tx",
        "secp256k1_diff": "tx",
        "bip324_diff": "tx",
        "bech32_diff": "wallet_addr",
        "blockfilter_diff": "cons",
        "p2p_cmpct": "cons",
        "cluster_mempool": "tx",
        "psbt_descriptor": "miniscript",
        "wallet_coinsel": "tx",
        "utxo_lsm_chaos": "tx",
    }

    for target, qa_dirs in DEFAULT_MAP.items():
        dst = os.path.join(args.out, target)
        os.makedirs(dst, exist_ok=True)
        added = 0

        # 1. Always include bmc's deterministic pinned seeds first
        bdir = os.path.join(args.bmc_corpus, bmc_src_map[target])
        if os.path.isdir(bdir):
            for fn in sorted(os.listdir(bdir)):
                p = os.path.join(bdir, fn)
                if os.path.isfile(p):
                    if put_seed(dst, open(p, "rb").read(), "bmc_"):
                        added += 1

        # 2. Import Bitcoin Core qa-assets corpora if available
        if os.path.isdir(args.qa_assets):
            for qname in qa_dirs:
                qdir = os.path.join(args.qa_assets, qname)
                if not os.path.isdir(qdir):
                    continue
                files = sorted(os.listdir(qdir))[: args.max_per_src]
                for fn in files:
                    p = os.path.join(qdir, fn)
                    if not os.path.isfile(p):
                        continue
                    raw = open(p, "rb").read()
                    if target in ("script", "script_diff"):
                        # Direct raw seed (if >= 18 bytes) + wrapped BASE/WITNESS_V0 variants
                        if len(raw) >= 18 and put_seed(dst, raw, "qa_"):
                            added += 1
                        hdr_base = struct.pack("<IIIIBB", 0x265e, 2, 0, 0xffffffff, 0, 0)
                        if put_seed(dst, hdr_base + raw[:1024], "qab_"):
                            added += 1
                        hdr_w0 = struct.pack("<IIIIBB", 0x265e, 2, 0, 0xffffffff, 1, 0)
                        if put_seed(dst, hdr_w0 + raw[:1024], "qaw_"):
                            added += 1
                    else:
                        if put_seed(dst, raw, "qa_"):
                            added += 1

        total = len([f for f in os.listdir(dst) if os.path.isfile(os.path.join(dst, f))])
        print(f"corpus_live/{target:12s}: +{added:5d} new  ({total:5d} total seeds)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
