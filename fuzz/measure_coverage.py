#!/usr/bin/env python3
"""
measure_coverage.py -- Measure true LLVM source-based line/branch/function coverage
of bmc's C targets by replaying `corpus_live/` through `cov_*` binaries and
exporting `llvm-cov export --summary-only` into `fuzz_stats.json`.
"""
import argparse
import json
import os
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))

COV_TARGETS = [
    ("fuzz_miniscript", "cov_miniscript", "corpus_live/miniscript", ["miniscript.c"]),
    ("fuzz_wallet_addr", "cov_wallet_addr", "corpus_live/wallet_addr", ["wallet_core.c", "bip32_ckdpub.c"]),
    ("fuzz_rpc_json", "cov_rpc_json", "corpus_live/rpc_json", ["rpc_json.c"]),
    ("fuzz_cluster_mempool", "cov_cluster_mempool", "corpus_live/cluster_mempool", ["mempool_cluster.c"]),
    ("fuzz_psbt_descriptor", "cov_psbt_descriptor", "corpus_live/psbt_descriptor", ["descriptor.c", "psbt_update.c"]),
    ("fuzz_wallet_coinsel", "cov_wallet_coinsel", "corpus_live/wallet_coinsel", ["wallet_bnb.c", "wallet_coinsel.c"]),
]


def measure_one(bin_path: str, corpus_dir: str, source_filters: list[str]) -> dict | None:
    if not (os.path.isfile(bin_path) and os.access(bin_path, os.X_OK) and os.path.isdir(corpus_dir)):
        return None
    with tempfile.TemporaryDirectory(prefix="bmc_cov_") as td:
        profraw = os.path.join(td, "cov.profraw")
        profdata = os.path.join(td, "cov.profdata")
        env = os.environ.copy()
        env["LLVM_PROFILE_FILE"] = profraw
        res = subprocess.run(
            [bin_path, corpus_dir],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=300,
        )
        if res.returncode != 0 or not os.path.isfile(profraw):
            return None
        subprocess.check_call(["llvm-profdata", "merge", "-sparse", profraw, "-o", profdata])
        out = subprocess.check_output(
            ["llvm-cov", "export", "--summary-only", bin_path, f"-instr-profile={profdata}"],
            text=True,
        )
        data = json.loads(out)
        files = data.get("data", [{}])[0].get("files", [])
        lines_cov = lines_tot = branches_cov = branches_tot = funcs_cov = funcs_tot = 0
        for fentry in files:
            fn = os.path.basename(fentry.get("filename", ""))
            if fn not in source_filters:
                continue
            s = fentry.get("summary", {})
            lines_cov += s.get("lines", {}).get("covered", 0)
            lines_tot += s.get("lines", {}).get("count", 0)
            branches_cov += s.get("branches", {}).get("covered", 0)
            branches_tot += s.get("branches", {}).get("count", 0)
            funcs_cov += s.get("functions", {}).get("covered", 0)
            funcs_tot += s.get("functions", {}).get("count", 0)
        if lines_tot == 0:
            return None
        return {
            "lines_covered": lines_cov,
            "lines_total": lines_tot,
            "lines_pct": round(100.0 * lines_cov / lines_tot, 1),
            "branches_covered": branches_cov,
            "branches_total": branches_tot,
            "branches_pct": round(100.0 * branches_cov / branches_tot, 1) if branches_tot else 0.0,
            "functions_covered": funcs_cov,
            "functions_total": funcs_tot,
            "functions_pct": round(100.0 * funcs_cov / funcs_tot, 1) if funcs_tot else 0.0,
        }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stats", default=os.path.join(HERE, "fuzz_stats.json"))
    args = ap.parse_args()

    per_target = {}
    lc = lt = bc = bt = fc = ft = 0
    for name, bname, cdir, sfiles in COV_TARGETS:
        m = measure_one(os.path.join(HERE, bname), os.path.join(HERE, cdir), sfiles)
        if m:
            per_target[name] = m
            lc += m["lines_covered"]
            lt += m["lines_total"]
            bc += m["branches_covered"]
            bt += m["branches_total"]
            fc += m["functions_covered"]
            ft += m["functions_total"]

    if not per_target:
        print("[cov] no cov_* binaries or llvm-cov output available; skipping")
        return 0

    summary = {
        "lines_covered": lc,
        "lines_total": lt,
        "lines_pct": round(100.0 * lc / lt, 1) if lt else 0.0,
        "branches_covered": bc,
        "branches_total": bt,
        "branches_pct": round(100.0 * bc / bt, 1) if bt else 0.0,
        "functions_covered": fc,
        "functions_total": ft,
        "functions_pct": round(100.0 * fc / ft, 1) if ft else 0.0,
        "per_target": per_target,
    }

    subprocess.check_call([
        "python3",
        os.path.join(HERE, "record_fuzz_stats.py"),
        "--stats", args.stats,
        "--record-cov-json", json.dumps(summary),
    ])
    print(
        f"[cov] llvm-cov updated: lines={summary['lines_pct']}% ({lc}/{lt}), "
        f"branches={summary['branches_pct']}% ({bc}/{bt}), "
        f"functions={summary['functions_pct']}% ({fc}/{ft})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
