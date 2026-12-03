#!/usr/bin/env python3
"""scripts/verify_release_attestations.py -- Multi-party offline release verifier.

Verifies that a release's SHA256SUMS.txt carries at least M valid, distinct
detached PGP signatures from pinned maintainer fingerprints listed in
contrib/builder-keys/keys.txt, and optionally checks that local release
archive files match every digest in SHA256SUMS.txt.

Follows Bitcoin Core's Guix multi-signer attestation model: release signing
private keys MUST live on offline hardware tokens / air-gapped machines, never
in cloud CI secrets.
"""
import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DEFAULT_KEYS = os.path.join(ROOT, "contrib", "builder-keys", "keys.txt")
FP_RE = re.compile(r"^[0-9A-F]{40}$")


def parse_keys_file(path: str) -> dict[str, str]:
    """Return {40-hex-fingerprint: handle} from keys.txt (ignoring comments/blanks)."""
    out: dict[str, str] = {}
    with open(path, encoding="utf-8") as f:
        for lineno, raw in enumerate(f, 1):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) < 2:
                raise ValueError(f"{path}:{lineno}: expected '<40-hex-fingerprint> <handle>'")
            fp = parts[0].upper()
            handle = parts[1]
            if not FP_RE.match(fp):
                raise ValueError(f"{path}:{lineno}: invalid 40-char uppercase hex fingerprint: {fp}")
            out[fp] = handle
    return out


def parse_sha256sums(path: str) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    with open(path, encoding="utf-8") as f:
        for lineno, raw in enumerate(f, 1):
            line = raw.strip()
            if not line:
                continue
            m = re.match(r"^([0-9a-fA-F]{64})\s+\*?(.+)$", line)
            if not m:
                raise ValueError(f"{path}:{lineno}: malformed SHA256SUMS line")
            entries.append((m.group(1).lower(), m.group(2)))
    return entries


def verify_digests(sums_path: str, asset_dir: str) -> int:
    entries = parse_sha256sums(sums_path)
    if not entries:
        raise ValueError(f"{sums_path}: no checksum entries found")
    for want, rel in entries:
        target = os.path.join(asset_dir, os.path.basename(rel))
        if not os.path.isfile(target):
            raise FileNotFoundError(f"missing release asset: {target}")
        h = hashlib.sha256()
        with open(target, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        got = h.hexdigest()
        if got != want:
            raise ValueError(f"digest mismatch for {rel}: expected {want}, got {got}")
    return len(entries)


def verify_gpg_signatures(sums_path: str, sig_paths: list[str], allowed: dict[str, str],
                          keyring_dir: str | None) -> set[str]:
    if not shutil.which("gpg"):
        raise RuntimeError("gpg not found in PATH")
    verified: set[str] = set()
    with tempfile.TemporaryDirectory(prefix="bmc-gpg-verify-") as gnupg_home:
        os.chmod(gnupg_home, 0o700)
        env = dict(os.environ, GNUPGHOME=gnupg_home)
        if keyring_dir and os.path.isdir(keyring_dir):
            for fn in sorted(os.listdir(keyring_dir)):
                if fn.endswith((".asc", ".gpg", ".pub")):
                    subprocess.run(
                        ["gpg", "--batch", "--quiet", "--import", os.path.join(keyring_dir, fn)],
                        env=env, check=True,
                    )
        for sig in sig_paths:
            proc = subprocess.run(
                ["gpg", "--batch", "--status-fd=1", "--verify", sig, sums_path],
                env=env, capture_output=True, text=True,
            )
            if proc.returncode != 0:
                continue
            for line in proc.stdout.splitlines():
                if line.startswith("[GNUPG:] VALIDSIG "):
                    fields = line.split()
                    # VALIDSIG <sig-fp> ... <primary-key-fp> (last field if >= 11 fields)
                    fps = {fields[2].upper()}
                    if len(fields) >= 12:
                        fps.add(fields[11].upper())
                    for fp in fps:
                        if fp in allowed:
                            verified.add(fp)
    return verified


def selftest() -> int:
    with tempfile.TemporaryDirectory(prefix="bmc-att-selftest-") as tmp:
        kf = os.path.join(tmp, "keys.txt")
        with open(kf, "w", encoding="utf-8") as f:
            f.write("# sample builder keys\n")
            f.write("0123456789ABCDEF0123456789ABCDEF01234567 alice\n")
            f.write("FEDCBA9876543210FEDCBA9876543210FEDCBA98 bob\n")
        keys = parse_keys_file(kf)
        assert len(keys) == 2 and keys["0123456789ABCDEF0123456789ABCDEF01234567"] == "alice"

        payload = os.path.join(tmp, "bmc-test.tar.gz")
        with open(payload, "wb") as f:
            f.write(b"deterministic-release-bytes")
        digest = hashlib.sha256(b"deterministic-release-bytes").hexdigest()
        sf = os.path.join(tmp, "SHA256SUMS.txt")
        with open(sf, "w", encoding="utf-8") as f:
            f.write(f"{digest}  bmc-test.tar.gz\n")
        assert verify_digests(sf, tmp) == 1

        # Negative test: corrupt asset must fail
        with open(payload, "wb") as f:
            f.write(b"tampered-bytes")
        try:
            verify_digests(sf, tmp)
            raise AssertionError("tampered asset should have failed")
        except ValueError:
            pass
    print("VERIFY_RELEASE_ATTESTATIONS SELFTEST OK")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--sums", help="Path to SHA256SUMS.txt")
    ap.add_argument("--assets", help="Directory containing release tarballs/zips to verify")
    ap.add_argument("--sigs", nargs="*", default=[], help="Detached .asc signature files over SHA256SUMS.txt")
    ap.add_argument("--keys", default=DEFAULT_KEYS, help="Path to pinned keys.txt")
    ap.add_argument("--keyring-dir", default=os.path.join(ROOT, "contrib", "builder-keys"))
    ap.add_argument("--threshold", type=int, default=2, help="Minimum distinct valid maintainer signatures")
    args = ap.parse_args()

    if args.selftest:
        return selftest()

    if not args.sums:
        ap.error("--sums is required unless --selftest is given")

    if args.assets:
        n = verify_digests(args.sums, args.assets)
        print(f"[attest] verified {n} asset digest(s) in {args.sums}")

    allowed = parse_keys_file(args.keys)
    if len(allowed) < args.threshold:
        print(f"[attest] FAIL: only {len(allowed)} maintainer key(s) pinned in {args.keys}; need >= {args.threshold}", file=sys.stderr)
        return 1

    good = verify_gpg_signatures(args.sums, args.sigs, allowed, args.keyring_dir)
    handles = sorted(allowed[fp] for fp in good)
    print(f"[attest] valid pinned maintainer signatures: {len(good)}/{args.threshold} ({', '.join(handles) or 'none'})")
    if len(good) < args.threshold:
        print("[attest] FAIL: threshold quorum not met", file=sys.stderr)
        return 1
    print("[attest] PASS: multi-party offline release attestation verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
