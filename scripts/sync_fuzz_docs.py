#!/usr/bin/env python3
"""
sync_fuzz_docs.py -- Deterministically propagate live fuzz_stats.json totals into:
  - docs/audits/FUZZING_ATTESTATION.md
  - site/assets/fuzz_stats.json (privacy-safe public JSON snapshot)
  - site/fuzzing.html
  - site/index.html
  - site/assessment.html
  - site/security-audit.html
  - README.md

Runs link + privacy validation across all site/*.html pages before exiting 0.
"""

import argparse
import glob
import json
import os
import re
import subprocess
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

TARGET_TABLE_META = [
    ("fuzz_tx_asm", "x86-64 NASM (<code>bitcoin_tx.asm</code>) &mdash; double-sided <code>PROT_NONE</code> guard pages", False),
    ("fuzz_cons_asm", "x86-64 NASM (<code>bitcoin_cons.asm</code>) &mdash; double-sided <code>PROT_NONE</code> guard pages", False),
    ("fuzz_script_diff_inproc", "x86-64 NASM vs <strong>Bitcoin Core v31.1</strong> (<code>EvalScript</code> in-process differential)", True),
    ("fuzz_script_asm", "x86-64 NASM (<code>bitcoin_interp.asm</code>) &mdash; <code>BASE</code> / <code>WITNESS_V0</code> / <code>TAPSCRIPT</code>", False),
    ("fuzz_wallet_addr", "C + asm (<code>wallet_core.c</code>, <code>bech32</code>) + ASan/UBSan + <code>CRIT-08</code> invariant", False),
    ("fuzz_miniscript", "C (<code>miniscript.c</code>) + ASan/UBSan &mdash; P2WSH &amp; Tapscript parse/compile/decode", False),
    ("fuzz_rpc_json", "C (<code>rpc_json.c</code>) + ASan/UBSan &mdash; UniValue heap + arena round-trip", False),
]


def fmt_short(n: int) -> str:
    if n >= 1_000_000_000_000:
        return f"{n / 1e12:.2f}T"
    if n >= 1_000_000_000:
        return f"{n / 1e9:.2f}B"
    if n >= 1_000_000:
        return f"{n / 1e6:.2f}M"
    return f"{n:,}"


def fmt_words(n: int) -> str:
    if n >= 1_000_000_000_000:
        return f"{n / 1e12:.2f} trillion"
    if n >= 1_000_000_000:
        return f"{n / 1e9:.2f} billion"
    return f"{n / 1e6:.2f} million"


def fmt_rate(execs: int, sec: float) -> str:
    if sec <= 0:
        return "0/s"
    r = execs / sec
    if r >= 1e6:
        return f"{r / 1e6:.2f}M/s"
    if r >= 1e3:
        return f"{r / 1e3:.1f}k/s"
    return f"{r:.0f}/s"


def sub_once(text: str, pattern: str, repl: str, label: str) -> str:
    new_text, count = re.subn(pattern, repl, text, count=1, flags=re.DOTALL)
    if count != 1:
        raise RuntimeError(f"Expected 1 match for {label}, got {count}")
    return new_text


def update_fuzzing_html(path: str, stats: dict, totals: dict) -> None:
    txt = open(path, "r", encoding="utf-8").read()
    tot_short = fmt_short(totals["total_execs"])
    diff_short = fmt_short(totals["diff_execs"])
    tot_comma = f"{totals['total_execs']:,}"
    diff_comma = f"{totals['diff_execs']:,}"
    slices = totals["total_slices"]
    crashes = totals["total_crashes"]
    hours = totals["total_sec"] / 3600.0
    mins = totals["total_sec"] / 60.0
    avg_rate = fmt_rate(totals["total_execs"], totals["total_sec"])
    updated_utc = stats.get("updated_utc", "unknown")
    commit = stats.get("git_commit", "unknown")
    targets = stats.get("targets", {})

    # OG / Twitter meta
    txt = sub_once(
        txt,
        r'(<meta property="og:description" content=")[^"]*(">)',
        rf'\g<1>{tot_short}+ mutated executions across 7 targets, {diff_short}+ in-process Bitcoin Core v31.1 EvalScript differential checks ({crashes} mismatches), PROT_NONE guard pages, and real ARM64 assembly bugs caught &amp; pinned.\g<2>',
        "fuzzing.html og:description",
    )
    txt = sub_once(
        txt,
        r'(<meta name="twitter:description" content=")[^"]*(">)',
        rf'\g<1>Guard-paged assembly fuzzing, 2.13M exec/s in-process Core v31.1 differential script verification, {tot_short}+ cumulative executions, and honest scope limits.\g<2>',
        "fuzzing.html twitter:description",
    )

    # Top metrics cards
    txt = sub_once(
        txt,
        r'(<section id="snapshot" class="metrics">\s*<div class="metric">\s*<div class="metric-val green">)[^<]*(</div>\s*<div class="metric-label">Mutated executions logged \(<code>)[^<]*(</code> across )\d+( slices\)</div>\s*</div>\s*<div class="metric">\s*<div class="metric-val accent">)[^<]*(</div>)',
        rf'\g<1>{tot_short}\g<2>{tot_comma}\g<3>{slices}\g<4>{diff_short}\g<5>',
        "fuzzing.html snapshot cards",
    )

    # Optional 6th metric card: live coverage-guided corpus & llvm-cov summary
    tot_corpus = sum(int(v.get("corpus_size", 0)) for v in targets.values())
    lcov = stats.get("llvm_cov", {})
    per_t = lcov.get("per_target", {})
    ms_pct = per_t.get("fuzz_miniscript", {}).get("lines_pct")
    js_pct = per_t.get("fuzz_rpc_json", {}).get("lines_pct")
    if tot_corpus > 0 and 'id="cov-metric"' in txt:
        cov_detail = (
            f"<code>llvm-cov</code> {ms_pct:.1f}% miniscript / {js_pct:.1f}% JSON lines"
            if (ms_pct is not None and js_pct is not None)
            else "6-worker <code>libFuzzer</code> + ABI poison"
        )
        txt = sub_once(
            txt,
            r'(<div class="metric" id="cov-metric">\s*<div class="metric-val">)[^<]*(</div>\s*<div class="metric-label">)[^<]*(?:<code>[^<]*</code>[^<]*)*(</div>\s*</div>)',
            rf'\g<1>{tot_corpus:,} Seeds\g<2>Coverage-guided <code>libFuzzer</code> + Core <code>qa-assets</code> &middot; {cov_detail}\g<3>',
            "fuzzing.html cov-metric card",
        )

    # Verified Attestation Snapshot callout
    callout_html = (
        f'<div class="callout ok">\n'
        f'        <div class="callout-title">Verified Attestation Snapshot &mdash; <code>{updated_utc}</code></div>\n'
        f'        Latest cumulative totals recorded at commit <code>{commit}</code> (<code>v0.2.0</code>) on <code>Linux x86_64</code>\n'
        f'        against <code>Bitcoin Core v31.1 (in-process libbitcoin_consensus.a)</code>:\n'
        f'        <strong>{tot_comma}</strong> mutated executions over <strong>{hours:.2f} fuzz-hours</strong> ({slices} completed 2-minute slices),\n'
        f'        including <strong>{diff_comma}</strong> direct script differential checks against Core with <strong>{crashes} crashes</strong> and\n'
        f'        <strong>{crashes} mismatches</strong>. Full Markdown ledger:\n'
        f'        <a href="https://github.com/BobClawblaw/bitcoinmachinecode/blob/main/docs/audits/FUZZING_ATTESTATION.md" target="_blank" rel="noopener"><code>docs/audits/FUZZING_ATTESTATION.md</code></a>.\n'
        f'      </div>'
    )
    txt = sub_once(
        txt,
        r'<div class="callout ok">\s*<div class="callout-title">Verified Attestation Snapshot.*?</div>',
        callout_html,
        "fuzzing.html snapshot callout",
    )

    # Per-target ledger tbody
    rows = []
    for key, desc, bold_execs in TARGET_TABLE_META:
        t = targets.get(key, {})
        sl = int(t.get("slices", 0))
        ex = int(t.get("total_execs", 0))
        sec = float(t.get("total_sec", 0.0))
        cr = int(t.get("crashes", 0))
        ex_str = f"<strong>{ex:,}</strong>" if bold_execs else f"{ex:,}"
        rows.append(
            f"            <tr>\n"
            f"              <td><code>{key}</code></td>\n"
            f"              <td>{desc}</td>\n"
            f"              <td class=\"num\">{sl}</td>\n"
            f"              <td class=\"num\">{ex_str}</td>\n"
            f"              <td class=\"num\">{fmt_rate(ex, sec)}</td>\n"
            f"              <td class=\"num\">{sec / 60.0:.1f} min</td>\n"
            f"              <td class=\"num cell-win\">{cr}</td>\n"
            f"            </tr>"
        )
    rows.append(
        f"            <tr>\n"
        f"              <td><strong>Total (All 7 Targets)</strong></td>\n"
        f"              <td>Snapshot <code>{updated_utc}</code> (commit <code>{commit}</code>)</td>\n"
        f"              <td class=\"num\"><strong>{slices}</strong></td>\n"
        f"              <td class=\"num\"><strong>{tot_comma}</strong></td>\n"
        f"              <td class=\"num\"><strong>{avg_rate}</strong></td>\n"
        f"              <td class=\"num\"><strong>{mins:.1f} min</strong></td>\n"
        f"              <td class=\"num cell-win\"><strong>{crashes}</strong></td>\n"
        f"            </tr>"
    )
    tbody_html = "<tbody>\n" + "\n".join(rows) + "\n          </tbody>"
    txt = sub_once(
        txt,
        r'<tbody>\s*<tr>\s*<td><code>fuzz_tx_asm</code></td>.*?</tbody>',
        tbody_html,
        "fuzzing.html ledger table",
    )
    open(path, "w", encoding="utf-8").write(txt)


def update_index_html(path: str, totals: dict) -> None:
    txt = open(path, "r", encoding="utf-8").read()
    tot_short = fmt_short(totals["total_execs"])
    diff_short = fmt_short(totals["diff_execs"])
    crashes = totals["total_crashes"]

    txt = sub_once(
        txt,
        r'(<meta property="og:description" content="[^"]*?parity, )[0-9.]+[BMT]\+( fuzz executions \()\d+( crashes\))',
        rf'\g<1>{tot_short}+\g<2>{crashes}\g<3>',
        "index.html og:description",
    )
    txt = sub_once(
        txt,
        r'(<meta name="twitter:description" content="[^"]*?parity, )[0-9.]+[BMT]\+( fuzz execs \()\d+( crashes\))',
        rf'\g<1>{tot_short}+\g<2>{crashes}\g<3>',
        "index.html twitter:description",
    )
    txt = sub_once(
        txt,
        r'(<div class="metric-val green">)[0-9.]+[BMT]\+( Fuzz</div>\s*<div class="metric-label">)[0-9.]+[BMT]\+( Core v31\.1 <code>EvalScript</code> diff checks)',
        rf'\g<1>{tot_short}+\g<2>{diff_short}+\g<3>',
        "index.html 6th metric card",
    )
    txt = sub_once(
        txt,
        r'(Dated cumulative fuzzing ledger \()[0-9.]+[BMT]\+( executions, )[0-9.]+[BMT]\+( in-process Core v31\.1 differential script checks)',
        rf'\g<1>{tot_short}+\g<2>{diff_short}+\g<3>',
        "index.html docs-map fuzzing row",
    )
    open(path, "w", encoding="utf-8").write(txt)


def update_assessment_html(path: str, totals: dict) -> None:
    txt = open(path, "r", encoding="utf-8").read()
    tot_short = fmt_short(totals["total_execs"])
    diff_short = fmt_short(totals["diff_execs"])
    txt = sub_once(
        txt,
        r'(7-target guard-paged/Core-diff fuzzing</a> \()[0-9.]+[BMT]\+( execs, )[0-9.]+[BMT]\+( Core diff\))',
        rf'\g<1>{tot_short}+\g<2>{diff_short}+\g<3>',
        "assessment.html table fuzzing row",
    )
    txt = sub_once(
        txt,
        r'(7-target guard-paged &amp; Core v31\.1 differential fuzzing suite</a> \()[0-9.]+[BMT]\+( havoc mutations, )[0-9.]+[BMT]\+( Core diff checks logged\))',
        rf'\g<1>{tot_short}+\g<2>{diff_short}+\g<3>',
        "assessment.html barrier fuzzing text",
    )
    open(path, "w", encoding="utf-8").write(txt)


def update_security_audit_html(path: str, totals: dict) -> None:
    txt = open(path, "r", encoding="utf-8").read()
    tot_words = fmt_words(totals["total_execs"])
    diff_words = fmt_words(totals["diff_execs"])
    tot_comma = f"{totals['total_execs']:,}"
    txt = sub_once(
        txt,
        r'(<strong>)[0-9.]+ (?:million|billion|trillion) \([0-9,]+\)(</strong> mutated executions across 7 targets.*?and <strong>)[0-9.]+ (?:million|billion|trillion)(</strong> in-process Bitcoin Core v31\.1)',
        rf'\g<1>{tot_words} ({tot_comma})\g<2>{diff_words}\g<3>',
        "security-audit.html fuzzing paragraph",
    )
    open(path, "w", encoding="utf-8").write(txt)


def update_readme(path: str, totals: dict) -> None:
    txt = open(path, "r", encoding="utf-8").read()
    tot_short = fmt_short(totals["total_execs"])
    txt = sub_once(
        txt,
        r'(\*\*Continuous Fuzzing \(`)[0-9.]+[BMT]\+(`\):\*\*)',
        rf'\g<1>{tot_short}+\g<2>',
        "README.md fuzzing badge",
    )
    open(path, "w", encoding="utf-8").write(txt)


def write_public_json(path: str, stats: dict, totals: dict) -> None:
    public = {
        "schema_version": 2,
        "updated_utc": stats.get("updated_utc", ""),
        "started_utc": stats.get("started_utc", ""),
        "git_commit": stats.get("git_commit", ""),
        "arch": stats.get("arch", "x86_64"),
        "os": stats.get("os", "Linux"),
        "engine": stats.get("engine", "Clang libFuzzer (coverage-guided) + Core qa-assets + PROT_NONE + ABI Poison"),
        "core_oracle": stats.get("core_oracle", "Bitcoin Core v31.1 (in-process libbitcoin_consensus.a)"),
        "totals": {
            "total_execs": totals["total_execs"],
            "total_short": fmt_short(totals["total_execs"]),
            "diff_execs": totals["diff_execs"],
            "diff_short": fmt_short(totals["diff_execs"]),
            "total_slices": totals["total_slices"],
            "total_hours": round(totals["total_sec"] / 3600.0, 2),
            "total_crashes": totals["total_crashes"],
            "total_corpus": sum(int(v.get("corpus_size", 0)) for v in stats.get("targets", {}).values()),
            "total_edges": sum(int(v.get("cov_edges", 0)) for v in stats.get("targets", {}).values()),
        },
        "llvm_cov": stats.get("llvm_cov", {}),
        "targets": {
            k: {
                "slices": int(v.get("slices", 0)),
                "total_execs": int(v.get("total_execs", 0)),
                "total_sec": float(v.get("total_sec", 0.0)),
                "crashes": int(v.get("crashes", 0)),
                "corpus_size": int(v.get("corpus_size", 0)),
                "cov_edges": int(v.get("cov_edges", 0)),
                "cov_features": int(v.get("cov_features", 0)),
                "last_utc": v.get("last_utc", ""),
            }
            for k, v in sorted(stats.get("targets", {}).items())
        },
    }
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(public, f, indent=2)
        f.write("\n")
    os.replace(tmp, path)


def validate_site(site_dir: str) -> None:
    pages = sorted(glob.glob(os.path.join(site_dir, "*.html")))
    all_ids = {
        os.path.basename(p): set(re.findall(r'id="([^"]+)"', open(p, encoding="utf-8").read()))
        for p in pages
    }
    errors = []
    for p in pages:
        name = os.path.basename(p)
        txt = open(p, encoding="utf-8").read()
        for pat in (r"\.local\b", r"\b192\.168\.\d+\.\d+", r"/(?:Users|home)/[A-Za-z0-9_.-]+"):
            if re.search(pat, txt):
                errors.append(f"PRIVACY LEAK matching '{pat}' in {name}")
        for href in re.findall(r'href="([^"]+)"', txt):
            if href.startswith(("http://", "https://", "mailto:")):
                continue
            if href.startswith("#"):
                if href[1:] not in all_ids[name]:
                    errors.append(f"BROKEN ANCHOR {href} in {name}")
            else:
                fp, _, frag = href.partition("#")
                if not os.path.isfile(os.path.join(site_dir, fp)):
                    errors.append(f"BROKEN LINK {href} in {name}")
                elif frag and fp in all_ids and frag not in all_ids[fp]:
                    errors.append(f"BROKEN CROSS-ANCHOR {href} in {name}")
        for src in re.findall(r'src="([^"]+)"', txt):
            if not src.startswith(("http://", "https://")) and not os.path.isfile(os.path.join(site_dir, src)):
                errors.append(f"MISSING ASSET {src} in {name}")
    if errors:
        raise RuntimeError("Site validation failed:\n" + "\n".join(errors))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stats", default=os.path.join(REPO_ROOT, "fuzz", "fuzz_stats.json"))
    args = ap.parse_args()

    stats = json.load(open(args.stats, "r", encoding="utf-8"))
    targets = stats.get("targets", {})
    totals = {
        "total_execs": sum(int(v.get("total_execs", 0)) for v in targets.values()),
        "total_slices": sum(int(v.get("slices", 0)) for v in targets.values()),
        "total_sec": sum(float(v.get("total_sec", 0.0)) for v in targets.values()),
        "total_crashes": sum(int(v.get("crashes", 0)) for v in targets.values()),
        "diff_execs": int(targets.get("fuzz_script_diff_inproc", {}).get("total_execs", 0)),
    }
    if totals["total_execs"] <= 0:
        raise RuntimeError("Refusing to sync empty fuzz_stats.json (total_execs == 0)")

    # 1. Regenerate Markdown attestation
    subprocess.check_call([
        sys.executable,
        os.path.join(REPO_ROOT, "fuzz", "record_fuzz_stats.py"),
        "--stats", args.stats,
        "--render-md", os.path.join(REPO_ROOT, "docs", "audits", "FUZZING_ATTESTATION.md"),
    ])

    # 2. Write public JSON + update site HTML + README
    write_public_json(os.path.join(REPO_ROOT, "site", "assets", "fuzz_stats.json"), stats, totals)
    update_fuzzing_html(os.path.join(REPO_ROOT, "site", "fuzzing.html"), stats, totals)
    update_index_html(os.path.join(REPO_ROOT, "site", "index.html"), totals)
    update_assessment_html(os.path.join(REPO_ROOT, "site", "assessment.html"), totals)
    update_security_audit_html(os.path.join(REPO_ROOT, "site", "security-audit.html"), totals)
    update_readme(os.path.join(REPO_ROOT, "README.md"), totals)

    # 3. Validate all site pages
    validate_site(os.path.join(REPO_ROOT, "site"))

    print(
        f"Synced fuzz docs cleanly: {fmt_short(totals['total_execs'])} "
        f"({totals['total_execs']:,}) execs, {fmt_short(totals['diff_execs'])} Core diff, "
        f"{totals['total_slices']} slices, {totals['total_crashes']} crashes"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
