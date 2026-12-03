#!/usr/bin/env python3
"""scripts/version_sync_check.py -- Enforce single-source version sync across repo files.

Checks that asm/version.inc (NODE_VERSION_MAJOR/MINOR/PATCH) matches:
  - gui/Cargo.toml (version = "X.Y.Z" or "X.Y.Z-rc...")
  - flake.nix (version = "X.Y.Z" or "X.Y.Z-rc...")
  - CHANGELOG.md (top release heading ## [X.Y.Z...])
  - SECURITY.md (Supported Versions table mentions X.Y.x)
  - scripts/gen_sbom.py read_version()
"""
import argparse
import os
import re
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def read_asm_version() -> tuple[int, int, int]:
    txt = open(os.path.join(ROOT, "asm", "version.inc"), encoding="utf-8").read()
    maj = int(re.search(r"%define\s+NODE_VERSION_MAJOR\s+(\d+)", txt).group(1))
    mn = int(re.search(r"%define\s+NODE_VERSION_MINOR\s+(\d+)", txt).group(1))
    pat = int(re.search(r"%define\s+NODE_VERSION_PATCH\s+(\d+)", txt).group(1))
    return maj, mn, pat


def base_xyz(ver_str: str) -> str:
    m = re.match(r"^v?(\d+\.\d+\.\d+)", ver_str.strip())
    return m.group(1) if m else ""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--expect-tag", default=None, help="Optional release tag (e.g. v0.9.0-rc1) to cross-check")
    args = ap.parse_args()

    maj, mn, pat = read_asm_version()
    xyz = f"{maj}.{mn}.{pat}"
    xy_series = f"{maj}.{mn}.x"
    errors: list[str] = []

    if args.expect_tag and base_xyz(args.expect_tag) != xyz:
        errors.append(f"release tag {args.expect_tag} base ({base_xyz(args.expect_tag)}) != asm/version.inc ({xyz})")

    # 1. gui/Cargo.toml
    cargo_txt = open(os.path.join(ROOT, "gui", "Cargo.toml"), encoding="utf-8").read()
    m = re.search(r'^version\s*=\s*"([^"]+)"', cargo_txt, re.M)
    if not m or base_xyz(m.group(1)) != xyz:
        errors.append(f"gui/Cargo.toml version ({m.group(1) if m else 'missing'}) != {xyz}")

    # 2. flake.nix
    flake_txt = open(os.path.join(ROOT, "flake.nix"), encoding="utf-8").read()
    m = re.search(r'version\s*=\s*"([^"]+)"', flake_txt)
    if not m or base_xyz(m.group(1)) != xyz:
        errors.append(f"flake.nix version ({m.group(1) if m else 'missing'}) != {xyz}")

    # 3. CHANGELOG.md top entry
    cl_txt = open(os.path.join(ROOT, "CHANGELOG.md"), encoding="utf-8").read()
    m = re.search(r"^##\s+\[([^\]]+)\]", cl_txt, re.M)
    if not m or base_xyz(m.group(1)) != xyz:
        errors.append(f"CHANGELOG.md top heading ({m.group(1) if m else 'missing'}) != {xyz}")

    # 4. SECURITY.md mentions active minor series
    sec_txt = open(os.path.join(ROOT, "SECURITY.md"), encoding="utf-8").read()
    if xy_series not in sec_txt:
        errors.append(f"SECURITY.md does not list active supported series {xy_series}")

    # 5. scripts/gen_sbom.py
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    import gen_sbom  # type: ignore
    sbom_v = gen_sbom.read_version()
    if sbom_v != xyz:
        errors.append(f"scripts/gen_sbom.py read_version() ({sbom_v}) != {xyz}")

    if errors:
        for e in errors:
            print(f"VERSION-SYNC FAIL: {e}", file=sys.stderr)
        return 1

    print(f"VERSION-SYNC OK: asm/version.inc ({xyz}) aligned with gui/Cargo.toml, flake.nix, CHANGELOG.md, SECURITY.md ({xy_series}), and gen_sbom.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
