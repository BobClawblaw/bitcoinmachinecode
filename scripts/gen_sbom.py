#!/usr/bin/env python3
"""scripts/gen_sbom.py -- Deterministic CycloneDX 1.5 SBOM generator for bmc.

Emits a reproducible CycloneDX JSON SBOM documenting:
  - bmcbitcoind / bmc_cli / bmc_wallet_cli: 0 third-party runtime dependencies on
    Linux/macOS; statically linked in-tree musl 1.2.5 C runtime on Windows x64.
  - bmc-gui: exact Rust crate versions and SHA-256 checksums parsed from gui/Cargo.lock.
"""
import argparse
import hashlib
import json
import os
import re
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def read_version() -> str:
    vinc = os.path.join(ROOT, "asm", "version.inc")
    if os.path.isfile(vinc):
        txt = open(vinc, encoding="utf-8").read()
        maj = re.search(r'%define\s+NODE_VERSION_MAJOR\s+(\d+)', txt)
        mn = re.search(r'%define\s+NODE_VERSION_MINOR\s+(\d+)', txt)
        pat = re.search(r'%define\s+NODE_VERSION_PATCH\s+(\d+)', txt)
        if maj and mn and pat:
            return f"{maj.group(1)}.{mn.group(1)}.{pat.group(1)}"
    raise RuntimeError("scripts/gen_sbom.py: unable to parse NODE_VERSION_* from asm/version.inc")


def parse_cargo_lock(path: str) -> list[dict]:
    if not os.path.isfile(path):
        return []
    txt = open(path, encoding="utf-8").read()
    pkgs = []
    cur = {}
    for line in txt.splitlines():
        s = line.strip()
        if s == "[[package]]":
            if cur.get("name") and cur.get("version") and cur.get("name") != "bmc-gui":
                pkgs.append(cur)
            cur = {}
        elif "=" in s:
            k, v = s.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"')
            if k in ("name", "version", "source", "checksum"):
                cur[k] = v
    if cur.get("name") and cur.get("version") and cur.get("name") != "bmc-gui":
        pkgs.append(cur)
    pkgs.sort(key=lambda x: (x["name"], x["version"]))
    return pkgs


def build_sbom(version: str) -> dict:
    gui_crates = parse_cargo_lock(os.path.join(ROOT, "gui", "Cargo.lock"))
    serial_seed = hashlib.sha256(f"bmc-sbom-{version}-{len(gui_crates)}".encode()).hexdigest()
    serial_uuid = f"{serial_seed[:8]}-{serial_seed[8:12]}-5{serial_seed[13:16]}-8{serial_seed[17:20]}-{serial_seed[20:32]}"

    musl_ref = "pkg:generic/musl@1.2.5"
    components = [
        {
            "type": "application",
            "bom-ref": f"pkg:generic/bmcbitcoind@{version}",
            "name": "bmcbitcoind",
            "version": version,
            "description": "Bitcoin Machine Code full validating node daemon (x86-64 NASM / ARM64 Mach-O + C, zero third-party runtime dependencies on Linux/macOS)",
            "licenses": [{"license": {"id": "MIT"}}],
            "properties": [
                {"name": "bmc:runtime-dependencies", "value": "system libc/libpthread/libdl on Linux/macOS; static musl 1.2.5 + Win32 kernel32/bcrypt on Windows"},
                {"name": "bmc:optional-dlopen", "value": "libbitcoinkernel (only when --consensus-engine=dual|kernel)"},
            ],
        },
        {
            "type": "application",
            "bom-ref": f"pkg:generic/bmc_cli@{version}",
            "name": "bmc_cli",
            "version": version,
            "description": "Bitcoin Machine Code JSON-RPC command-line client",
            "licenses": [{"license": {"id": "MIT"}}],
        },
        {
            "type": "application",
            "bom-ref": f"pkg:generic/bmc_wallet_cli@{version}",
            "name": "bmc_wallet_cli",
            "version": version,
            "description": "Bitcoin Machine Code standalone offline/hot wallet CLI",
            "licenses": [{"license": {"id": "MIT"}}],
        },
        {
            "type": "application",
            "bom-ref": f"pkg:generic/bmc-gui@{version}",
            "name": "bmc-gui",
            "version": version,
            "description": "Native Rust desktop wallet and node console (egui/eframe, zero Electron/WebView)",
            "licenses": [{"license": {"id": "MIT"}}],
        },
        {
            "type": "library",
            "bom-ref": musl_ref,
            "name": "musl",
            "version": "1.2.5",
            "purl": musl_ref,
            "description": "Statically linked C standard library used by the Windows x86-64 port (port/win)",
            "licenses": [{"license": {"id": "MIT"}}],
            "properties": [
                {"name": "bmc:platform-scope", "value": "windows-x86_64"},
            ],
        },
    ]

    gui_refs = []
    for p in gui_crates:
        ref = f"pkg:cargo/{p['name']}@{p['version']}"
        gui_refs.append(ref)
        comp = {
            "type": "library",
            "bom-ref": ref,
            "name": p["name"],
            "version": p["version"],
            "purl": ref,
        }
        if p.get("checksum"):
            comp["hashes"] = [{"alg": "SHA-256", "content": p["checksum"]}]
        components.append(comp)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial_uuid}",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": f"pkg:github/BobClawblaw/bitcoinmachinecode@v{version}",
                "name": "bitcoinmachinecode",
                "version": version,
                "licenses": [{"license": {"id": "MIT"}}],
            }
        },
        "components": components,
        "dependencies": [
            {"ref": f"pkg:generic/bmcbitcoind@{version}", "dependsOn": [musl_ref]},
            {"ref": f"pkg:generic/bmc_cli@{version}", "dependsOn": [musl_ref]},
            {"ref": f"pkg:generic/bmc_wallet_cli@{version}", "dependsOn": [musl_ref]},
            {"ref": f"pkg:generic/bmc-gui@{version}", "dependsOn": gui_refs},
        ],
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", default=None)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    ver = args.version or read_version()
    sbom = build_sbom(ver)
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(sbom, f, indent=2, sort_keys=False)
        f.write("\n")
    print(f"SBOM OK: {args.out} (version={ver}, core_bins=3, win_musl=1.2.5, bmc_gui_crates={len(sbom['dependencies'][3]['dependsOn'])})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
