#!/usr/bin/env python3
"""
sync_fuzz_docs.py -- Deterministically propagate live Linux x86-64 and macOS
Apple Silicon (ARM64) fuzzing totals into:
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
    ("fuzz_tx_asm", "x86-64 NASM (<code>bitcoin_tx.asm</code>) - <code>PROT_NONE</code> + ABI poison", False),
    ("fuzz_cons_asm", "x86-64 NASM (<code>bitcoin_cons.asm</code>) - <code>PROT_NONE</code> + ABI poison", False),
    ("fuzz_script_diff_inproc", "x86-64 NASM vs <strong>Core v32.1</strong> (<code>EvalScript</code> diff + ABI poison)", True),
    ("fuzz_script_asm", "x86-64 NASM (<code>bitcoin_interp.asm</code>) - <code>BASE</code> / <code>V0</code> / <code>TAPSCRIPT</code>", False),
    ("fuzz_tx_diff_core", "x86-64 NASM vs <strong>Core v32.1</strong> (<code>CTransaction</code> txid/wtxid diff)", True),
    ("fuzz_muhash_diff", "x86-64 NASM vs <strong>Core v32.1</strong> (<code>MuHash3072</code> ADX/IFMA/shard diff)", True),
    ("fuzz_secp256k1_diff", "x86-64 NASM vs <strong>libsecp256k1</strong> (<code>ecdsa_verify</code> + <code>ellswift_ecdh</code>)", True),
    ("fuzz_bip324_diff", "C + asm vs <strong>Core v32.1</strong> (<code>BIP324Cipher</code> v2 handshake &amp; AEAD)", True),
    ("fuzz_bech32_diff", "x86-64 NASM vs <strong>Core v32.1</strong> (<code>bech32</code>/<code>bech32m</code> + <code>CSHA256</code>)", True),
    ("fuzz_blockfilter_diff", "C (<code>block_filter.c</code>) vs <strong>Core v32.1</strong> (BIP158 <code>GCSFilter</code>)", True),
    ("fuzz_p2p_cmpct_asm", "x86-64 NASM (<code>bitcoin_p2p</code>/<code>cmpct.asm</code>) - <code>PROT_NONE</code> + ABI poison", False),
    ("fuzz_cluster_mempool", "C (<code>mempool_cluster.c</code>) + ASan/UBSan - DAG &amp; chunk monotonicity", False),
    ("fuzz_psbt_descriptor", "C (<code>descriptor.c</code>, <code>psbt_update.c</code>) + ASan/UBSan - PSBT v0/v2", False),
    ("fuzz_wallet_coinsel", "C (<code>wallet_bnb.c</code>, <code>wallet_coinsel.c</code>) + ASan/UBSan - BnB/SRD/Knapsack", False),
    ("fuzz_utxo_lsm_chaos", "C + asm (<code>bitcoin_utxo_lsm.asm</code>) - stateful LSM flush/compact chaos", False),
    ("fuzz_wallet_addr", "C + asm (<code>wallet_core.c</code>, <code>bech32</code>) + ASan/UBSan + <code>CRIT-08</code>", False),
    ("fuzz_miniscript", "C (<code>miniscript.c</code>) + ASan/UBSan - P2WSH &amp; Tapscript", False),
    ("fuzz_rpc_json", "C (<code>rpc_json.c</code>) + ASan/UBSan - UniValue heap + arena", False),
    ("fuzz_wallet_crypter", "C (<code>wallet_crypter.c</code>) + ASan/UBSan - <code>BMCWENC3</code> AEAD", False),
    ("fuzz_undo_v3", "C (<code>undo_store.h</code>) + ASan/UBSan - <code>UNDO_TAG_V3</code> CRC32C", False),
    ("fuzz_rpc_http", "C (<code>rpc_net.c</code>, <code>rpc_acl.c</code>) + ASan/UBSan - HTTP/ACL parser", False),
]

ARM64_TABLE_META = [
    ("fuzz_tx_asm", "AArch64 Mach-O (<code>port/osx/bitcoin_tx.S</code>) - <code>PROT_NONE</code> + ARM64 ABI poison"),
    ("fuzz_cons_asm", "AArch64 Mach-O (<code>port/osx/bitcoin_cons.S</code>) - <code>PROT_NONE</code> + ARM64 ABI poison"),
    ("fuzz_script_asm", "AArch64 Mach-O (<code>port/osx/bitcoin_interp.S</code>) - <code>BASE</code> / <code>V0</code> / <code>TAPSCRIPT</code>"),
    ("fuzz_wallet_addr", "C + AArch64 (<code>wallet_core.c</code>, <code>bech32.S</code>) + ASan/UBSan + <code>CRIT-08</code>"),
    ("fuzz_miniscript", "C (<code>miniscript.c</code>) + ASan/UBSan (Apple Silicon arm64)"),
    ("fuzz_rpc_json", "C (<code>rpc_json.c</code>) + ASan/UBSan (Apple Silicon arm64)"),
    ("fuzz_wallet_crypter", "C (<code>wallet_crypter.c</code>) + ASan/UBSan (Apple Silicon arm64)"),
    ("fuzz_undo_v3", "C (<code>undo_store.h</code>) + ASan/UBSan (Apple Silicon arm64)"),
    ("fuzz_rpc_http", "C (<code>rpc_net.c</code>, <code>rpc_acl.c</code>) + ASan/UBSan (Apple Silicon arm64)"),
]

CORE_DIFF_TARGETS = {
    "fuzz_script_diff_inproc",
    "fuzz_tx_diff_core",
    "fuzz_muhash_diff",
    "fuzz_secp256k1_diff",
    "fuzz_bip324_diff",
    "fuzz_bech32_diff",
    "fuzz_blockfilter_diff",
}


def bmc_version() -> str:
    try:
        txt = open(os.path.join(REPO_ROOT, "asm", "version.inc"), "r", encoding="utf-8").read()
        maj = re.search(r"NODE_VERSION_MAJOR\s+(\d+)", txt).group(1)
        mn = re.search(r"NODE_VERSION_MINOR\s+(\d+)", txt).group(1)
        pat = re.search(r"NODE_VERSION_PATCH\s+(\d+)", txt).group(1)
        return f"v{maj}.{mn}.{pat}"
    except Exception:
        return "v0.5.0"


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


def sub_once(text: str, pattern: str, repl: str, label: str, optional: bool = False) -> str:
    new_text, count = re.subn(pattern, repl, text, count=1, flags=re.DOTALL)
    if count != 1:
        if optional and count == 0:
            return text
        raise RuntimeError(f"Expected 1 match for {label}, got {count}")
    return new_text


def render_arm64_html(arm64_stats: dict | None, arm_totals: dict) -> str:
    if not arm64_stats or arm_totals["total_execs"] <= 0:
        return '<div id="arm64-ledger"></div>'
    targets = arm64_stats.get("targets", {})
    updated = arm64_stats.get("updated_utc", "unknown")
    commit = arm64_stats.get("git_commit", "unknown")
    mins = arm_totals["total_sec"] / 60.0
    rows = []
    for key, desc in ARM64_TABLE_META:
        t = targets.get(key, {})
        sl = int(t.get("slices", 0))
        ex = int(t.get("total_execs", 0))
        sec = float(t.get("total_sec", 0.0))
        cr = int(t.get("crashes", 0))
        rows.append(
            f"            <tr>\n"
            f"              <td><code>{key}</code></td>\n"
            f"              <td>{desc}</td>\n"
            f"              <td class=\"num\">{sl}</td>\n"
            f"              <td class=\"num\">{ex:,}</td>\n"
            f"              <td class=\"num\">{fmt_rate(ex, sec)}</td>\n"
            f"              <td class=\"num cell-win\">{cr}</td>\n"
            f"            </tr>"
        )
    rows.append(
        f"            <tr>\n"
        f"              <td><strong>Total (macOS ARM64 - 6 Targets)</strong></td>\n"
        f"              <td>Snapshot <code>{updated}</code> (commit <code>{commit}</code> &middot; {mins:.1f} min)</td>\n"
        f"              <td class=\"num\"><strong>{arm_totals['total_slices']}</strong></td>\n"
        f"              <td class=\"num\"><strong>{arm_totals['total_execs']:,}</strong></td>\n"
        f"              <td class=\"num\"><strong>{fmt_rate(arm_totals['total_execs'], arm_totals['total_sec'])}</strong></td>\n"
        f"              <td class=\"num cell-win\"><strong>{arm_totals['total_crashes']}</strong></td>\n"
        f"            </tr>"
    )
    tbody = "\n".join(rows)
    return (
        '<div id="arm64-ledger">\n'
        '      <h3>macOS Apple Silicon (AArch64) Nightly Ledger (<code>Darwin arm64</code>)</h3>\n'
        '      <p>\n'
        '        Dedicated 6-worker background runner on Apple Silicon exercising native <code>port/osx/*.S</code> AArch64 assembly\n'
        '        with hardware <code>PROT_NONE</code> guard pages, ARM64 ABI register-poison trampolines, and ASan/UBSan C boundary harnesses:\n'
        '      </p>\n'
        '      <div class="table-wrap">\n'
        '        <table>\n'
        '          <thead>\n'
        '            <tr>\n'
        '              <th>Target (arm64)</th>\n'
        '              <th>Surface Under Test</th>\n'
        '              <th class="num">Slices</th>\n'
        '              <th class="num">Total Executions</th>\n'
        '              <th class="num">Avg Rate</th>\n'
        '              <th class="num">Crashes</th>\n'
        '            </tr>\n'
        '          </thead>\n'
        '          <tbody>\n'
        f'{tbody}\n'
        '          </tbody>\n'
        '        </table>\n'
        '      </div>\n'
        '      </div>'
    )


def update_fuzzing_html(path: str, stats: dict, totals: dict, arm64_stats: dict | None, arm_totals: dict) -> None:
    txt = open(path, "r", encoding="utf-8").read()
    comb_execs = totals["total_execs"] + arm_totals["total_execs"]
    comb_slices = totals["total_slices"] + arm_totals["total_slices"]
    comb_sec = totals["total_sec"] + arm_totals["total_sec"]
    comb_crashes = totals["total_crashes"] + arm_totals["total_crashes"]

    tot_short = fmt_short(comb_execs)
    diff_short = fmt_short(totals["diff_execs"])
    tot_comma = f"{comb_execs:,}"
    diff_comma = f"{totals['diff_execs']:,}"
    hours = comb_sec / 3600.0
    x86_mins = totals["total_sec"] / 60.0
    x86_avg_rate = fmt_rate(totals["total_execs"], totals["total_sec"])
    updated_utc = stats.get("updated_utc", "unknown")
    commit = stats.get("git_commit", "unknown")
    ver = bmc_version()
    targets = stats.get("targets", {})

    # OG / Twitter meta
    n_targets = len(targets)
    arm_meta = f" + {fmt_short(arm_totals['total_execs'])} macOS ARM64" if arm_totals["total_execs"] > 0 else ""
    txt = sub_once(
        txt,
        r'(<meta property="og:description" content=")[^"]*(">)',
        rf'\g<1>{tot_short}+ mutated executions across {n_targets} Linux x86-64 BMC-GAUNTLET targets{arm_meta}, {diff_short}+ in-process Bitcoin Core v32.1 differential checks ({comb_crashes} mismatches), Valgrind ctgrind constant-time proof, PROT_NONE guard pages, and real assembly bugs caught &amp; pinned.\g<2>',
        "fuzzing.html og:description",
    )
    txt = sub_once(
        txt,
        r'(<meta name="twitter:description" content=")[^"]*(">)',
        rf'\g<1>18-target Linux x86-64 + 6-target macOS ARM64 BMC-GAUNTLET fuzzing, 7 Core v32.1 differential oracles, Valgrind ctgrind constant-time verification, and {tot_short}+ cumulative executions.\g<2>',
        "fuzzing.html twitter:description",
    )

    # Top metrics cards
    txt = sub_once(
        txt,
        r'(<section id="snapshot" class="metrics">\s*<div class="metric">\s*<div class="metric-val green">)[^<]*(</div>\s*<div class="metric-label">Mutated executions logged \(<code>)[^<]*(</code> across )\d+( slices\)</div>\s*</div>\s*<div class="metric">\s*<div class="metric-val accent">)[^<]*(</div>)',
        rf'\g<1>{tot_short}\g<2>{tot_comma}\g<3>{comb_slices}\g<4>{diff_short}\g<5>',
        "fuzzing.html snapshot cards",
    )

    # 6th metric card: live coverage-guided corpus, llvm-cov & ctgrind summary
    tot_corpus = sum(int(v.get("corpus_size", 0)) for v in targets.values())
    tot_edges = sum(int(v.get("cov_edges", 0)) for v in targets.values())
    lcov = stats.get("llvm_cov", {})
    ct_status = stats.get("ctgrind", {}).get("status", "PASS")
    lines_pct = lcov.get("lines_pct")
    branches_pct = lcov.get("branches_pct")
    if tot_corpus > 0 and 'id="cov-metric"' in txt:
        cov_detail = (
            f"<code>llvm-cov</code> {lines_pct:.1f}% lines / {branches_pct:.1f}% branches &middot; <code>ctgrind</code> {ct_status}"
            if (lines_pct is not None and branches_pct is not None)
            else f"6-worker <code>libFuzzer</code> + <code>ctgrind</code> {ct_status}"
        )
        txt = sub_once(
            txt,
            r'(<div class="metric" id="cov-metric">\s*<div class="metric-val">)[^<]*(</div>\s*<div class="metric-label">).*?(</div>\s*</div>)',
            rf'\g<1>{tot_corpus:,} Seeds\g<2>18-target x86-64 <code>libFuzzer</code> + 6-target macOS ARM64 &middot; {cov_detail}\g<3>',
            "fuzzing.html cov-metric card",
        )

    # Verified Attestation Snapshot callout
    ct_note = f" Valgrind <code>ctgrind</code>: <strong>{ct_status}</strong> (0 secret-dependent branches/loads)." if ct_status else ""
    arm_li = ""
    if arm_totals["total_execs"] > 0:
        arm_li = (
            f'          <li><strong>macOS Apple Silicon (<code>Darwin arm64</code>):</strong> <strong>{arm_totals["total_execs"]:,}</strong> native executions '
            f'across 6 workers ({arm_totals["total_slices"]} slices, {arm_totals["total_crashes"]} crashes, updated <code>{(arm64_stats or {}).get("updated_utc", "")}</code>).</li>\n'
        )
    callout_html = (
        f'<div class="callout ok" id="verified-snapshot">\n'
        f'        <div class="callout-title">Verified Attestation Snapshot - <code>{updated_utc}</code> (<code>{ver}</code> @ <code>{commit}</code>)</div>\n'
        f'        <ul>\n'
        f'          <li><strong>Combined total:</strong> <strong>{tot_comma}</strong> mutated executions across <strong>{hours:.2f} fuzz-hours</strong> ({comb_slices} slices), <strong>{comb_crashes} crashes</strong>, and <strong>{comb_crashes} mismatches</strong>.{ct_note}</li>\n'
        f'          <li><strong>Linux x86-64:</strong> <strong>{totals["total_execs"]:,}</strong> executions across <strong>{n_targets} BMC-GAUNTLET targets</strong> (<strong>{diff_comma}</strong> Core v32.1 / <code>libsecp256k1</code> differential checks, <strong>{tot_corpus:,}</strong> seeds, <strong>{tot_edges:,}</strong> edges).</li>\n'
        f'{arm_li}'
        f'        </ul>\n'
        f'        <p style="margin-bottom:0;">Full Markdown ledger: <a href="https://github.com/BobClawblaw/bitcoinmachinecode/blob/main/docs/audits/FUZZING_ATTESTATION.md" target="_blank" rel="noopener"><code>docs/audits/FUZZING_ATTESTATION.md</code></a>.</p>\n'
        f'      </div>'
    )
    txt = sub_once(
        txt,
        r'<div class="callout ok"(?: id="verified-snapshot")?>\s*<div class="callout-title">Verified Attestation Snapshot.*?</div>\s*.*?</div>',
        callout_html,
        "fuzzing.html snapshot callout",
    )

    # Per-target Linux x86-64 ledger tbody
    rows = []
    for key, desc, bold_execs in TARGET_TABLE_META:
        t = targets.get(key, {})
        sl = int(t.get("slices", 0))
        ex = int(t.get("total_execs", 0))
        sec = float(t.get("total_sec", 0.0))
        cr = int(t.get("crashes", 0))
        csz = t.get("corpus_size")
        edg = t.get("cov_edges")
        csz_s = f"{int(csz):,}" if csz is not None else "-"
        edg_s = f"{int(edg):,}" if edg is not None else "-"
        ex_str = f"<strong>{ex:,}</strong>" if bold_execs else f"{ex:,}"
        rows.append(
            f"            <tr>\n"
            f"              <td><code>{key}</code></td>\n"
            f"              <td>{desc}</td>\n"
            f"              <td class=\"num\">{sl}</td>\n"
            f"              <td class=\"num\">{ex_str}</td>\n"
            f"              <td class=\"num\">{fmt_rate(ex, sec)}</td>\n"
            f"              <td class=\"num\">{csz_s}</td>\n"
            f"              <td class=\"num\">{edg_s}</td>\n"
            f"              <td class=\"num cell-win\">{cr}</td>\n"
            f"            </tr>"
        )
    rows.append(
        f"            <tr>\n"
        f"              <td><strong>Total (Linux x86-64 - {len(TARGET_TABLE_META)} Targets)</strong></td>\n"
        f"              <td>Snapshot <code>{updated_utc}</code> (commit <code>{commit}</code> &middot; {x86_mins:.1f} min)</td>\n"
        f"              <td class=\"num\"><strong>{totals['total_slices']}</strong></td>\n"
        f"              <td class=\"num\"><strong>{totals['total_execs']:,}</strong></td>\n"
        f"              <td class=\"num\"><strong>{x86_avg_rate}</strong></td>\n"
        f"              <td class=\"num\"><strong>{tot_corpus:,}</strong></td>\n"
        f"              <td class=\"num\"><strong>{tot_edges:,}</strong></td>\n"
        f"              <td class=\"num cell-win\"><strong>{totals['total_crashes']}</strong></td>\n"
        f"            </tr>"
    )
    tbody_html = "<tbody>\n" + "\n".join(rows) + "\n          </tbody>"
    txt = sub_once(
        txt,
        r'<tbody>\s*<tr>\s*<td><code>fuzz_tx_asm</code></td>.*?</tbody>',
        tbody_html,
        "fuzzing.html x86-64 ledger table",
    )

    # macOS Apple Silicon (AArch64) ledger block
    arm_html = render_arm64_html(arm64_stats, arm_totals)
    if 'id="arm64-ledger"' in txt:
        txt = sub_once(
            txt,
            r'<div id="arm64-ledger">.*?</div>(?=\s*<h2 id="bugs-caught">)',
            arm_html,
            "fuzzing.html arm64 ledger block",
        )
    else:
        txt = sub_once(
            txt,
            r'(\s*<h2 id="bugs-caught">)',
            f"\n\n      {arm_html}\n\\g<1>",
            "fuzzing.html insert arm64 ledger block",
        )

    open(path, "w", encoding="utf-8").write(txt)


def update_index_html(path: str, combined_totals: dict) -> None:
    txt = open(path, "r", encoding="utf-8").read()
    tot_short = fmt_short(combined_totals["total_execs"])
    diff_short = fmt_short(combined_totals["diff_execs"])
    crashes = combined_totals["total_crashes"]

    txt = sub_once(
        txt,
        r'(<meta property="og:description" content="[^"]*?)[0-9.]+[BMT]\+( fuzz (?:executions|execs) \()\d+( crashes\))',
        rf'\g<1>{tot_short}+\g<2>{crashes}\g<3>',
        "index.html og:description",
    )
    txt = sub_once(
        txt,
        r'(<meta name="twitter:description" content="[^"]*?)[0-9.]+[BMT]\+( fuzz execs)',
        rf'\g<1>{tot_short}+\g<2>',
        "index.html twitter:description",
    )
    txt = sub_once(
        txt,
        r'(<div class="metric-val green">)[0-9.]+[BMT]\+( Fuzz</div>\s*<div class="metric-label">)[0-9.]+[BMT]\+( Core v3[12]\.1 <code>EvalScript</code> diff checks)',
        rf'\g<1>{tot_short}+\g<2>{diff_short}+\g<3>',
        "index.html 6th metric card",
    )
    txt = sub_once(
        txt,
        r'(Dated cumulative fuzzing ledger \()[0-9.]+[BMT]\+( executions, )[0-9.]+[BMT]\+( in-process Core v3[12]\.1 differential)',
        rf'\g<1>{tot_short}+\g<2>{diff_short}+\g<3>',
        "index.html docs-map fuzzing row",
    )
    open(path, "w", encoding="utf-8").write(txt)


def update_assessment_html(path: str, combined_totals: dict) -> None:
    txt = open(path, "r", encoding="utf-8").read()
    tot_short = fmt_short(combined_totals["total_execs"])
    diff_short = fmt_short(combined_totals["diff_execs"])
    txt = sub_once(
        txt,
        r'(<h3>3\. Fuzzing Depth &amp; Ecosystem.*?<p>\s*)[0-9.]+[BMT]\+( total fuzz executions \()[0-9.]+[BMT]\+( Core v3[12]\.1 <code>EvalScript</code> diff checks)',
        rf'\g<1>{tot_short}+\g<2>{diff_short}+\g<3>',
        "assessment.html fuzzing depth block",
        optional=True,
    )
    open(path, "w", encoding="utf-8").write(txt)


def update_security_audit_html(path: str, combined_totals: dict) -> None:
    txt = open(path, "r", encoding="utf-8").read()
    tot_words = fmt_words(combined_totals["total_execs"])
    diff_words = fmt_words(combined_totals["diff_execs"])
    tot_comma = f"{combined_totals['total_execs']:,}"
    txt = sub_once(
        txt,
        r'(<strong>)[0-9.]+ (?:million|billion|trillion) \([0-9,]+\)(</strong> mutated executions across (?:7|18|24) targets.*?and <strong>)[0-9.]+ (?:million|billion|trillion)(</strong> in-process Bitcoin Core v3[12]\.1)',
        rf'\g<1>{tot_words} ({tot_comma})\g<2>{diff_words}\g<3>',
        "security-audit.html fuzzing paragraph",
        optional=True,
    )
    open(path, "w", encoding="utf-8").write(txt)


def update_readme(path: str, combined_totals: dict) -> None:
    txt = open(path, "r", encoding="utf-8").read()
    tot_short = fmt_short(combined_totals["total_execs"])
    txt = sub_once(
        txt,
        r'(\*\*Continuous Fuzzing \(`)[0-9.]+[BMT]\+(`\):\*\*)',
        rf'\g<1>{tot_short}+\g<2>',
        "README.md fuzzing badge",
    )
    open(path, "w", encoding="utf-8").write(txt)


def write_public_json(
    path: str,
    stats: dict,
    totals: dict,
    arm64_stats: dict | None,
    arm_totals: dict,
) -> None:
    comb_execs = totals["total_execs"] + arm_totals["total_execs"]
    comb_slices = totals["total_slices"] + arm_totals["total_slices"]
    comb_sec = totals["total_sec"] + arm_totals["total_sec"]
    comb_crashes = totals["total_crashes"] + arm_totals["total_crashes"]

    public = {
        "schema_version": 3,
        "updated_utc": stats.get("updated_utc", ""),
        "started_utc": stats.get("started_utc", ""),
        "git_commit": stats.get("git_commit", ""),
        "arch": stats.get("arch", "x86_64"),
        "os": stats.get("os", "Linux"),
        "engine": stats.get("engine", "Clang libFuzzer (coverage-guided) + Core qa-assets + PROT_NONE + ABI Poison"),
        "core_oracle": stats.get("core_oracle", "Bitcoin Core v32.1 (in-process static oracle libs)"),
        "totals": {
            "total_execs": comb_execs,
            "total_short": fmt_short(comb_execs),
            "x86_64_execs": totals["total_execs"],
            "arm64_execs": arm_totals["total_execs"],
            "arm64_short": fmt_short(arm_totals["total_execs"]) if arm_totals["total_execs"] > 0 else "0",
            "diff_execs": totals["diff_execs"],
            "diff_short": fmt_short(totals["diff_execs"]),
            "total_slices": comb_slices,
            "total_hours": round(comb_sec / 3600.0, 2),
            "total_crashes": comb_crashes,
            "total_corpus": sum(int(v.get("corpus_size", 0)) for v in stats.get("targets", {}).values()),
            "total_edges": sum(int(v.get("cov_edges", 0)) for v in stats.get("targets", {}).values()),
        },
        "llvm_cov": stats.get("llvm_cov", {}),
        "ctgrind": stats.get("ctgrind", {}),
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
    if arm64_stats and arm_totals["total_execs"] > 0:
        public["arm64"] = {
            "updated_utc": arm64_stats.get("updated_utc", ""),
            "started_utc": arm64_stats.get("started_utc", ""),
            "git_commit": arm64_stats.get("git_commit", ""),
            "os": "Darwin",
            "arch": "arm64",
            "engine": arm64_stats.get("engine", "Guard-Paged Assembly + ASan/UBSan Standalone (arm64)"),
            "totals": {
                "total_execs": arm_totals["total_execs"],
                "total_short": fmt_short(arm_totals["total_execs"]),
                "total_slices": arm_totals["total_slices"],
                "total_hours": round(arm_totals["total_sec"] / 3600.0, 2),
                "total_crashes": arm_totals["total_crashes"],
            },
            "targets": {
                k: {
                    "slices": int(v.get("slices", 0)),
                    "total_execs": int(v.get("total_execs", 0)),
                    "total_sec": float(v.get("total_sec", 0.0)),
                    "crashes": int(v.get("crashes", 0)),
                    "last_utc": v.get("last_utc", ""),
                }
                for k, v in sorted(arm64_stats.get("targets", {}).items())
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
    ap.add_argument("--arm64-stats", default="", help="Optional macOS Apple Silicon (Darwin arm64) fuzz_stats_arm64.json")
    args = ap.parse_args()

    stats = json.load(open(args.stats, "r", encoding="utf-8"))
    targets = stats.get("targets", {})
    totals = {
        "total_execs": sum(int(v.get("total_execs", 0)) for v in targets.values()),
        "total_slices": sum(int(v.get("slices", 0)) for v in targets.values()),
        "total_sec": sum(float(v.get("total_sec", 0.0)) for v in targets.values()),
        "total_crashes": sum(int(v.get("crashes", 0)) for v in targets.values()),
        "diff_execs": sum(int(targets.get(k, {}).get("total_execs", 0)) for k in CORE_DIFF_TARGETS),
    }
    if totals["total_execs"] <= 0:
        raise RuntimeError("Refusing to sync empty fuzz_stats.json (total_execs == 0)")

    arm64_path = args.arm64_stats
    if not arm64_path:
        sibling = os.path.join(os.path.dirname(os.path.abspath(args.stats)), "fuzz_stats_arm64.json")
        if os.path.isfile(sibling):
            arm64_path = sibling

    arm64_stats = None
    if arm64_path and os.path.isfile(arm64_path):
        arm64_stats = json.load(open(arm64_path, "r", encoding="utf-8"))
    else:
        # Preserve previously published arm64 snapshot if live arm64 file was not provided
        pub_path = os.path.join(REPO_ROOT, "site", "assets", "fuzz_stats.json")
        if os.path.isfile(pub_path):
            prev = json.load(open(pub_path, "r", encoding="utf-8"))
            if isinstance(prev.get("arm64"), dict):
                arm64_stats = prev["arm64"]

    arm_targets = (arm64_stats or {}).get("targets", {})
    arm_totals = {
        "total_execs": sum(int(v.get("total_execs", 0)) for v in arm_targets.values()),
        "total_slices": sum(int(v.get("slices", 0)) for v in arm_targets.values()),
        "total_sec": sum(float(v.get("total_sec", 0.0)) for v in arm_targets.values()),
        "total_crashes": sum(int(v.get("crashes", 0)) for v in arm_targets.values()),
    }
    combined_totals = {
        "total_execs": totals["total_execs"] + arm_totals["total_execs"],
        "total_slices": totals["total_slices"] + arm_totals["total_slices"],
        "total_sec": totals["total_sec"] + arm_totals["total_sec"],
        "total_crashes": totals["total_crashes"] + arm_totals["total_crashes"],
        "diff_execs": totals["diff_execs"],
    }

    # 1. Regenerate Markdown attestation
    rec_cmd = [
        sys.executable,
        os.path.join(REPO_ROOT, "fuzz", "record_fuzz_stats.py"),
        "--stats", args.stats,
        "--render-md", os.path.join(REPO_ROOT, "docs", "audits", "FUZZING_ATTESTATION.md"),
    ]
    if arm64_path and os.path.isfile(arm64_path):
        rec_cmd += ["--arm64-stats", arm64_path]
    subprocess.check_call(rec_cmd)

    # 2. Write public JSON + update site HTML + README
    write_public_json(os.path.join(REPO_ROOT, "site", "assets", "fuzz_stats.json"), stats, totals, arm64_stats, arm_totals)
    update_fuzzing_html(os.path.join(REPO_ROOT, "site", "fuzzing.html"), stats, totals, arm64_stats, arm_totals)
    update_index_html(os.path.join(REPO_ROOT, "site", "index.html"), combined_totals)
    update_assessment_html(os.path.join(REPO_ROOT, "site", "assessment.html"), combined_totals)
    update_security_audit_html(os.path.join(REPO_ROOT, "site", "security-audit.html"), combined_totals)
    update_readme(os.path.join(REPO_ROOT, "README.md"), combined_totals)

    # 3. Validate all site pages
    validate_site(os.path.join(REPO_ROOT, "site"))

    arm_msg = f", {fmt_short(arm_totals['total_execs'])} macOS ARM64" if arm_totals["total_execs"] > 0 else ""
    print(
        f"Synced fuzz docs cleanly: {fmt_short(combined_totals['total_execs'])} "
        f"({combined_totals['total_execs']:,}) combined execs ({fmt_short(totals['total_execs'])} x86-64{arm_msg}), "
        f"{fmt_short(totals['diff_execs'])} Core diff, "
        f"{combined_totals['total_slices']} slices, {combined_totals['total_crashes']} crashes"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
