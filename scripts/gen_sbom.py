#!/usr/bin/env python3
"""scripts/gen_sbom.py -- Deterministic CycloneDX 1.5 SBOM generator for bmc (v0.5.0).

Emits a reproducible CycloneDX JSON SBOM documenting:
  - bmcbitcoind / bmc_cli / bmc_wallet_cli: 0 third-party runtime dependencies
  - bmc-gui: exact Rust crate versions parsed from gui/Cargo.lock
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
        m = re.search(r'BMC_VERSION\s+"([^"]+)"', txt)
        if m:
            return m.group(1)
        maj = re.search(r'BMC_VER_MAJOR\s+equ\s+(\d+)', txt)
        mn = re.search(r'BMC_VER_MINOR\s+equ\s+(\d+)', txt)
        pat = re.search(r'BMC_VER_PATCH\s+equ\s+(\d+)', txt)
        if maj and mn and pat:
            return f"{maj.group(1)}.{mn.group(1)}.{pat.group(1)}"
    return "0.5.0"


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

    components = [
        {
            "type": "application",
            "bom-ref": f"pkg:generic/bmcbitcoind@{version}",
            "name": "bmcbitcoind",
            "version": version,
            "description": "Bitcoin Machine Code full validating node daemon (x86-64 NASM / ARM64 Mach-O + C, zero third-party runtime dependencies)",
            "licenses": [{"license": {"id": "MIT"}}],
            "properties": [
                {"name": "bmc:runtime-dependencies", "value": "none (system libc/libpthread/libdl only)"},
                {"name": "bmc:optional-dlopen", "value": "libbitcoinkernel.so (only when --consensus-engine=dual|kernel)"},
            ],
        },
        {
            "type": "application",
            "bom-ref": f"pkg:generic/bmc-gui@{version}",
            "name": "bmc-gui",
            "version": version,
            "description": "Native Rust desktop wallet and node console (egui/eframe, zero Electron/WebView)",
            "licenses": [{"license": {"id": "MIT"}}],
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
            {"ref": f"pkg:generic/bmcbitcoind@{version}", "dependsOn": []},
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
    print(f"SBOM OK: {args.out} (version={ver}, bmcbitcoind_deps=0, bmc_gui_crates={len(sbom['dependencies'][1]['dependsOn'])})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
