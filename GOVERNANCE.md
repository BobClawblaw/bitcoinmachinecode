# Project Governance, Compatibility & Release Policy

This document defines the maintainer governance model, review quorum, on-disk format compatibility contracts, and the binding exit criteria for promoting Bitcoin Machine Code (`bmc`) from `v0.9.0-rc` to `v1.0.0` mainnet custody.

---

## 1. Maintainer Governance & Review Quorum

To eliminate single-maintainer bus factor prior to `v1.0.0`, changes to security-critical paths require structured review and green automated gates:

| Path / Subsystem | Minimum Maintainer Approvals (`v1.0.0+`) | Mandatory Automated Gates |
| --- | --- | --- |
| **Consensus, Script/Taproot VM, `kernel_shadow.c`** | 2 distinct maintainers | All 11 static auditors, full Linux 496-test suite, macOS & Windows gates, `formal/arith`, fuzz replay |
| **Cryptography (`secp256k1*`, `bip340_sign`, `musig2`, `bip32/39`, `wallet_crypter`, `bmc_argon2id`)** | 2 distinct maintainers | Above + Valgrind `ctgrind` (`ctgrind_secp256k1` + `ctgrind_custody` = 0 errors), `formal/secp`, `P-WCRYPT` |
| **Wallet, PSBT, HWI, `bmc-gui`** | 2 distinct maintainers | Above + `test_wallet_*`, `test_rpc_signer`, `P-PSBTUPD`, `cargo test --locked` (`-D warnings`) across all 3 OSes |
| **Storage (`utxo_live`, `lsm_manifest`, `undo_store`, `utxo_lsm_mm`)** | 2 distinct maintainers | Above + `test_sto_crash`, `test_v070_storage_durability`, `P-LSMMAN`, `P-UNDOV3`, `formal/storage` TLA+ |
| **CI, Release Workflows, `contrib/builder-keys/`** | 2 distinct maintainers (unanimous for key rotation) | `repro_build.sh`, `version_sync_check.py`, `verify_release_attestations.py --selftest` |
| **Documentation & non-critical tooling** | 1 maintainer | `version_sync_check.py` + CI lint/audit pass |

Code ownership is enforced via `.github/CODEOWNERS`.

---

## 2. On-Disk Format Compatibility & Upgrade / Downgrade Contract

Every persisted custody and chainstate format follows explicit backward-read compatibility and fail-closed corruption semantics:

| Format | Current Default | Backward Read Support | Downgrade Compatibility | Integrity Mechanism |
| --- | --- | --- | --- | --- |
| **Encrypted Wallet (`bmcwallet.enc`)** | `BMCWENC3` (Argon2id + ChaCha20-Poly1305 AEAD) | Reads `BMCWENC1`, `BMCWENC2`, and `BMCWENC3` transparently | **One-way upgrade** (`v0.4.x` and older cannot read `BMCWENC3`); always retain a verified mnemonic or `BMCWBAK1` backup before upgrading | Authenticated header AAD + dual Poly1305 tags + trailing SHA-256; fail-closed boot on corruption |
| **Wallet Backup (`BMCWBAK1`)** | `BMCWBAK1` atomic `0600` container | Self-contained (`v0.6.0+`) | Not readable by `<= v0.5.0` | Trailing SHA-256 checksum + atomic write-fsync-rename + companion `labels.dat` preservation |
| **Undo Files (`rev*.dat` / `undo.idx`)** | `UNDO_TAG_V3` (`UND3`, txid-free + CompressAmount/Script + CRC32C) | Reads `UNDO_TAG` (v1), `UNDO_TAG_V2` (v2), and `UNDO_TAG_V3` (v3) transparently | **One-way upgrade** (`v0.4.x` cannot read `UNDO_TAG_V3`) | Per-block Castagnoli CRC32C + block-hash binding + short-write rollback |
| **UTXO Manifest & Runs (`utxo_manifest.dat`, `utxo_run_*.dat`)** | `CRC3` manifest / `CRC4` run trailers (`v0.7.0+`) | Reads legacy unchecksummed manifests/runs when upgrading; writes `CRC3`/`CRC4` on new flushes | Forward-only checksum trailers (`<= v0.6.0` does not verify `CRC3`/`CRC4`) | Full Castagnoli CRC32C verification on open/reload; fail-closed halt on bit-rot |

**Upgrade Rule:** Always run `backupwallet` (and verify offline mnemonic backups) before upgrading a custody node across minor versions. Never share a live datadir concurrently between two node versions.

---

## 3. Release Signing & Supply-Chain Policy

1. **Zero Cloud Signing Keys:** Release signing private keys must never exist in GitHub Actions secrets or third-party CI providers.
2. **Deterministic Builds:** Every release candidate and production release must pass `scripts/repro_build.sh` across distinct build directories and package normalized, timestamp-zeroed archives.
3. **M-of-N Offline Attestations:** Each participating builder independently reproduces the signed release tag, verifies identical `SHA256SUMS.txt` digests, signs `SHA256SUMS.txt` offline on a hardware PGP token, and publishes `SHA256SUMS.txt.<handle>.asc` verified against `contrib/builder-keys/keys.txt`.
4. **Backport & EOL Policy:** Once `v1.0.0` is released, the active major release line (`1.x`) receives security fixes for at least 18 months after the next minor release, with explicit EOL dates published in `SECURITY.md`.

---

## 4. Binding Go / No-Go Exit Criteria (`v0.9.0-rc` -> `v1.0.0`)

`v1.0.0` **may not be tagged** until every criterion below is publicly verified and documented:

1. **Independent Human Security Audits:** At least 2 independent external audit reports covering the full `docs/audits/AUDIT_SCOPE.md` surface (Cryptography/CT, Wallet/PSBT/GUI, Consensus/Storage/Sandbox) are published unredacted, with 100% of Critical and High findings remediated and regression-tested.
2. **Public Bug Bounty:** A funded public vulnerability bounty has run across `v0.9.x` release candidates for at least 90 days with zero unresolved Critical or High reports.
3. **90-Day Mainnet Soak:** Documented continuous mainnet soak across Linux x86-64, macOS Apple Silicon ARM64, and Windows x64 (covering archival, pruned, Tor/I2P, `--consensus-engine=dual`, HWI hardware signers, simulated power-loss crash recovery, and canary funds) with zero unexplained crashes, zero MuHash3072 divergences, and zero data loss.
4. **Multi-Maintainer Release Quorum:** At least 2 independent maintainers with pinned hardware PGP keys in `contrib/builder-keys/keys.txt` independently reproduce and attest identical `v1.0.0` release digests, alongside OS code signing (macOS Developer ID + notarization, Windows Authenticode) for shipped installers/binaries.
