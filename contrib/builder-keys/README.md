# Multi-Party Offline Release Builder Keys (`contrib/builder-keys/`)

Bitcoin Machine Code (`bmc`) follows Bitcoin Core's multi-maintainer offline deterministic build attestation model. Release signing private keys are **never** stored in GitHub Actions secrets or cloud CI environments.

## Release Attestation Workflow (Required for `v0.9.0-rc` and `v1.0.0+`)

1. **Deterministic Build:** Each release builder independently checks out the signed git release tag `vX.Y.Z` and runs the deterministic build (`scripts/repro_build.sh` / `nix build` / normalized release packaging) to produce `SHA256SUMS.txt`.
2. **Independent Digest Comparison:** All participating builders confirm identical SHA-256 digests across Linux x86-64, macOS Apple Silicon ARM64, Windows x64, and `sbom-vX.Y.Z.cdx.json`.
3. **Offline Hardware-Backed Signing:** Each builder signs `SHA256SUMS.txt` offline on an air-gapped machine or hardware PGP token (YubiKey / smartcard):
   ```sh
   gpg --armor --detach-sign --output SHA256SUMS.txt.<handle>.asc SHA256SUMS.txt
   ```
4. **Publication & User Verification:** Detached builder signatures (`SHA256SUMS.txt.<handle>.asc`) are attached to the GitHub Release alongside GitHub SLSA Build Provenance attestations. Operators verify an M-of-N threshold quorum before installing:
   ```sh
   python3 scripts/verify_release_attestations.py \
     --sums SHA256SUMS.txt \
     --assets ./release-assets \
     --sigs SHA256SUMS.txt.*.asc \
     --threshold 2
   ```

## Pinning Maintainer Keys (`keys.txt`)

Before tagging `v1.0.0`, add each release maintainer's 40-character uppercase PGP primary key fingerprint to `contrib/builder-keys/keys.txt` (format: `<40-HEX-FINGERPRINT> <handle>`) and commit their armored public key `<handle>.asc` in this directory via multi-maintainer PR review.
