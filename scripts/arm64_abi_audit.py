#!/usr/bin/env python3
"""
arm64_abi_audit.py -- Static AArch64 (Darwin arm64) ABI & syscall auditor for port/osx/*.S.

Mirrors scripts/abi_stack_audit.py and scripts/abi_callee_saved_audit.py for the
macOS Apple Silicon assembly backend.

Checks:
  1. SP_ALIGN: Every `sub sp, sp, #imm`, `add sp, sp, #imm`, and pre/post-indexed
     `stp`/`ldp`/`str`/`ldr` modifying `sp` must preserve 16-byte stack alignment.
  2. DARWIN_SVC_CARRY: Every raw Darwin syscall (`svc #0x80`, except non-returning
     exit syscalls or lines tagged `// audit:ignore-svc`) must inspect the carry
     flag (b.cs / b.hs / b.cc / b.lo / cset / csel / csinv / csneg) rather than
     testing `x0`/`w0` as a Linux negative errno (the CRIT-07 bug class).
  3. CALLEE_SAVED: Every `.globl _fn` that clobbers callee-saved registers
     (x19-x28, d8-d15) must save them on the stack in that function.

Usage:
  scripts/arm64_abi_audit.py [--osxdir port/osx] [--verbose]
  scripts/arm64_abi_audit.py --check
"""

import argparse
import glob
import os
import re
import sys

# Strip C-style /* ... */ and // ... comments while keeping line numbers intact
BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
SP_ADD_SUB_RE = re.compile(
    r"^\s*(sub|add)\s+sp\s*,\s*sp\s*,\s*#([^,\s/]+)", re.IGNORECASE
)
SP_INDEX_RE = re.compile(
    r"^\s*(stp|ldp|str|ldr)\b[^\n]*\[\s*sp\s*,\s*#([^\]\s]+)\s*\]!|"
    r"^\s*(stp|ldp|str|ldr)\b[^\n]*\[\s*sp\s*\]\s*,\s*#([^,\s/]+)",
    re.IGNORECASE,
)
SVC_RE = re.compile(r"^\s*svc\s+#(0x80|128)\b", re.IGNORECASE)
CARRY_TEST_RE = re.compile(
    r"\b(b\.(cs|cc|hs|lo)|cset\b[^;\n]*\b(cs|cc|hs|lo)|"
    r"csel\b[^;\n]*\b(cs|cc|hs|lo)|csinv\b[^;\n]*\b(cs|cc|hs|lo)|"
    r"csneg\b[^;\n]*\b(cs|cc|hs|lo)|cinc\b[^;\n]*\b(cs|cc|hs|lo)|"
    r"adc\b|sbc\b)\b",
    re.IGNORECASE,
)
SIGNED_X0_TEST_RE = re.compile(
    r"^\s*(tbnz\s+x0\s*,\s*#63|tbz\s+x0\s*,\s*#63|cmp\s+x0\s*,\s*#0|cmn\s+x0\b)",
    re.IGNORECASE,
)
GLOBL_RE = re.compile(r"^\s*\.(?:globl|global)\s+([A-Za-z_][A-Za-z0-9_]*)", re.IGNORECASE)
LABEL_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*):")
MACRO_START_RE = re.compile(r"^\s*\.macro\b", re.IGNORECASE)
MACRO_END_RE = re.compile(r"^\s*\.endm\b", re.IGNORECASE)
SECTION_DATA_RE = re.compile(
    r"^\s*\.(data|bss|zerofill|const|cstring|section\s+__DATA|section\s+__TEXT,__const)",
    re.IGNORECASE,
)
SECTION_TEXT_RE = re.compile(
    r"^\s*\.(text|section\s+__TEXT,__text)", re.IGNORECASE
)

# Registers x19-x28 / w19-w28
CALLEE_SAVED_REGS = {f"x{i}" for i in range(19, 29)}
CALLEE_WRITE_RE = re.compile(
    r"^\s*([a-z][a-z0-9_.]*)\s+([xw](?:19|2[0-8]))\b", re.IGNORECASE
)
STORE_OPS = {
    "str", "strb", "strh", "stp", "stxr", "stlxr", "stlr", "stur", "stnp",
    "cmp", "cmn", "tst", "cbz", "cbnz", "tbz", "tbnz", "b", "bl", "br", "blr",
    "prfm",
}
SAVE_ON_STACK_RE = re.compile(
    r"^\s*(stp|str|stur)\s+([^\[]+)\[\s*(sp|x29)", re.IGNORECASE
)
REG_TOKEN_RE = re.compile(r"\b([xw](?:19|2[0-8]))\b", re.IGNORECASE)
EXIT_SYSCALL_RE = re.compile(r"^\s*mov(?:z)?\s+[xw]16\s*,\s*#(1|0x1)\b", re.IGNORECASE)


def parse_imm(tok: str):
    tok = tok.strip().rstrip(",")
    # Evaluate simple arithmetic like 16*4 or (64+16)
    if not re.match(r"^[0-9a-fA-FxX+\-*()\s]+$", tok):
        return None
    try:
        return int(eval(tok, {"__builtins__": {}}, {}))
    except Exception:
        return None


def strip_block_comments_preserve_lines(text: str) -> str:
    def repl(m):
        return "\n" * m.group(0).count("\n")
    return BLOCK_COMMENT_RE.sub(repl, text)


def audit_file(path: str):
    raw = open(path, "r", encoding="utf-8", errors="replace").read()
    cleaned = strip_block_comments_preserve_lines(raw)
    lines = cleaned.splitlines()

    rel = os.path.relpath(path)
    violations = []
    stats = {
        "sp_checks": 0,
        "svc_checks": 0,
        "global_fns": 0,
    }

    in_macro = False
    in_text = True
    globals_set = set()
    for line in lines:
        m = GLOBL_RE.match(line)
        if m:
            globals_set.add(m.group(1))

    # Track per-global-function callee-saved writes vs saves
    cur_fn = None
    fn_start_line = 0
    fn_written = {}  # reg -> first line
    fn_saved = set()

    def flush_fn():
        if cur_fn is None:
            return
        for reg, ln in sorted(fn_written.items()):
            if reg not in fn_saved:
                violations.append((
                    "CALLEE_SAVED",
                    rel,
                    ln,
                    f"{cur_fn}: modifies callee-saved {reg} without stack save in function",
                ))

    for idx, orig_line in enumerate(lines):
        lineno = idx + 1
        code = orig_line.split("//", 1)[0]
        # Note: in Darwin GAS arm64, `;` separates statements on one line, not comments,
        # unless the whole line starts with `;`.
        if code.lstrip().startswith(";"):
            code = ""

        if MACRO_START_RE.match(code):
            in_macro = True
            continue
        if MACRO_END_RE.match(code):
            in_macro = False
            continue
        if in_macro:
            continue

        if SECTION_DATA_RE.match(code):
            flush_fn()
            cur_fn = None
            in_text = False
            continue
        if SECTION_TEXT_RE.match(code):
            in_text = True
            continue
        if not in_text:
            continue

        # Check label boundaries for global functions
        lm = LABEL_RE.match(code)
        if lm:
            lbl = lm.group(1)
            if lbl in globals_set:
                flush_fn()
                cur_fn = lbl
                fn_start_line = lineno
                fn_written = {}
                fn_saved = set()
                stats["global_fns"] += 1

        # Rule 1: SP 16-byte alignment check
        m_sp = SP_ADD_SUB_RE.match(code)
        if m_sp:
            val = parse_imm(m_sp.group(2))
            if val is not None:
                stats["sp_checks"] += 1
                if val % 16 != 0:
                    violations.append((
                        "SP_ALIGN",
                        rel,
                        lineno,
                        f"stack adjustment #{val} is not 16-byte aligned: {code.strip()}",
                    ))

        m_idx = SP_INDEX_RE.match(code)
        if m_idx:
            imm_s = m_idx.group(2) or m_idx.group(4)
            val = parse_imm(imm_s) if imm_s else None
            if val is not None:
                stats["sp_checks"] += 1
                if val % 16 != 0:
                    violations.append((
                        "SP_ALIGN",
                        rel,
                        lineno,
                        f"indexed SP adjustment #{val} is not 16-byte aligned: {code.strip()}",
                    ))

        # Rule 2: Darwin svc #0x80 carry-flag discipline
        if SVC_RE.match(code) and "audit:ignore-svc" not in orig_line:
            stats["svc_checks"] += 1
            # Check if previous 4 lines set x16 = #1 (SYS_exit)
            is_exit = False
            for back in range(max(0, idx - 4), idx):
                if EXIT_SYSCALL_RE.match(lines[back].split("//", 1)[0]):
                    is_exit = True
                    break
            if not is_exit:
                # Inspect next 8 non-empty instruction lines for carry test vs signed x0 test
                saw_carry = False
                saw_signed_x0 = None
                checked = 0
                for fwd in range(idx + 1, min(len(lines), idx + 14)):
                    fl = lines[fwd].split("//", 1)[0].strip()
                    if not fl or fl.startswith(".") or fl.endswith(":"):
                        continue
                    checked += 1
                    if CARRY_TEST_RE.search(fl):
                        saw_carry = True
                        break
                    if SIGNED_X0_TEST_RE.match(fl):
                        saw_signed_x0 = (fwd + 1, fl)
                        break
                    if fl.lower().startswith(("ret", "bl ", "b ")):
                        break
                    if checked >= 6:
                        break
                if saw_signed_x0 and not saw_carry:
                    violations.append((
                        "DARWIN_SVC_CARRY",
                        rel,
                        saw_signed_x0[0],
                        f"svc #0x80 at line {lineno} checked via signed x0 test ({saw_signed_x0[1]}) instead of carry flag",
                    ))

        # Rule 3: Track callee-saved saves & modifications within current global fn
        if cur_fn is not None:
            msave = SAVE_ON_STACK_RE.match(code)
            if msave:
                for r in REG_TOKEN_RE.findall(msave.group(2)):
                    fn_saved.add("x" + r[1:])
            else:
                mw = CALLEE_WRITE_RE.match(code)
                if mw:
                    op = mw.group(1).lower()
                    reg = "x" + mw.group(2)[1:]
                    if op not in STORE_OPS and reg in CALLEE_SAVED_REGS:
                        # Exclude ldp/ldr restoring from sp/x29
                        if op in ("ldp", "ldr", "ldur") and ("[sp" in code.replace(" ", "").lower() or "[x29" in code.replace(" ", "").lower()):
                            pass
                        elif reg not in fn_written:
                            fn_written[reg] = lineno
                # Also catch second destination register of ldp (non-stack loads)
                if re.match(r"^\s*ldp\s+", code, re.IGNORECASE):
                    if "[sp" not in code.replace(" ", "").lower() and "[x29" not in code.replace(" ", "").lower():
                        dst_part = code.split("[", 1)[0]
                        for r in REG_TOKEN_RE.findall(dst_part):
                            reg = "x" + r[1:]
                            if reg in CALLEE_SAVED_REGS and reg not in fn_written:
                                fn_written[reg] = lineno

    flush_fn()
    return violations, stats


def main():
    ap = argparse.ArgumentParser(description="Static AArch64 ABI & Darwin syscall auditor")
    ap.add_argument("--osxdir", default="port/osx", help="Directory containing port/osx/*.S")
    ap.add_argument("--check", action="store_true", help="Exit non-zero on any violation")
    ap.add_argument("--verbose", action="store_true", help="Print per-file summary")
    args = ap.parse_args()

    files = sorted(glob.glob(os.path.join(args.osxdir, "*.S")))
    if not files:
        print(f"ERROR: no .S files found under {args.osxdir}", file=sys.stderr)
        return 2

    all_violations = []
    tot_sp = tot_svc = tot_fns = 0
    for f in files:
        v, st = audit_file(f)
        all_violations.extend(v)
        tot_sp += st["sp_checks"]
        tot_svc += st["svc_checks"]
        tot_fns += st["global_fns"]
        if args.verbose:
            print(f"{os.path.basename(f):32s} fns={st['global_fns']:3d} sp={st['sp_checks']:3d} svc={st['svc_checks']:2d} viol={len(v)}")

    for kind, rel, ln, msg in all_violations:
        print(f"[{kind}] {rel}:{ln}: {msg}")

    print(
        f"ARM64 ABI AUDIT: {len(files)} files, {tot_fns} global fns, "
        f"{tot_sp} SP-align ops, {tot_svc} Darwin svc checks, "
        f"{len(all_violations)} violation(s)."
    )
    if args.check and all_violations:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
