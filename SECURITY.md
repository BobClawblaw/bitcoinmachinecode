# Security Policy

## Supported Versions & Release Lines

| Release Line | Status | Custody / Production Guidance |
| --- | --- | --- |
| `0.9.x` (`v0.9.0-rc1`) | **Active (Release Candidate)** | Feature-frozen release candidate for external human audits, public bug bounty, and 90-day mainnet soak. Includes `BMCWENC3` Argon2id+AEAD hot wallet custody, `--consensus-engine=dual\|kernel`, CRC32C storage integrity, per-worker OS sandboxing, hardened `bmc-gui`, and full Tier-1 Linux/macOS/Windows parity. |
| `0.6.x` - `0.8.x` | Superseded by `0.9.x` | Internal custody-hardening milestones; upgrade to `0.9.x`. |
| `<= 0.5.x` | **End of Life (Unsupported)** | Known wallet/custody and parser hardening gaps closed in `0.6.0` - `0.8.0`. Do not hold funds on `<= 0.5.x`. |

> **Pre-1.0.0 Custody Notice:** `v0.9.0-rc1` has completed internal multi-surface remediation, 4-suite formal verification (Z3, CBMC, TLC2, angr), Valgrind `ctgrind_custody` verification, and continuous fuzzing, **but has not yet completed independent external human security audits or its 90-day mainnet soak period**. Until `v1.0.0` is tagged with published external audit reports, treat `bmc` as pre-production software for mainnet funds.

---

## Reporting a Vulnerability

**Do NOT open a public GitHub issue, pull request, or public discussion** for security vulnerabilities, consensus divergences, parser memory-safety bugs, cryptographic side-channels, wallet encryption weaknesses, or sandbox escapes.

### Private Reporting Channels
1. **GitHub Security Advisories (preferred):** Open a private vulnerability report at `https://github.com/BobClawblaw/bitcoinmachinecode/security/advisories/new`.
2. **Encrypted PGP disclosure:** For reporters requiring end-to-end PGP encryption outside GitHub, encrypt your report to the pinned security contact fingerprint(s) published in `contrib/builder-keys/keys.txt` before `v1.0.0` release.

### What to Include
1. Affected component and file path (for example, `asm/bitcoin_scriptverify.c`, `asm/daemon/wallet_crypter.c`, `port/osx/secp256k1_point_ct.S`, `gui/src/rpc.rs`).
2. Affected version/commit (`bmc_cli getnetworkinfo`) and platform (`x86_64-linux`, `aarch64-darwin`, or `x86_64-windows`).
3. Minimal reproduction input (raw tx/block hex, PSBT, RPC request, config flags, or fuzz artifact) and expected vs. observed behavior.
4. Impact classification under the severity rubric below.

---

## Severity Rubric & Coordinated Disclosure SLA

| Severity | Scope Examples | Ack SLA | Triage SLA | Target Fix Window |
| --- | --- | --- | --- | --- |
| **Critical** | Consensus split vs Bitcoin Core `v32.1`, remote P2P/RPC RCE, private key/seed extraction, nonce reuse, wallet fee-spoofing or funds loss | <= 24 hours | <= 48 hours | Immediate emergency patch + advisory |
| **High** | Remote pre-auth crash/OOM DoS, sandbox escape, constant-time secret leak, eclipse/partition attack, silent storage/reorg corruption | <= 48 hours | <= 5 business days | <= 14 days |
| **Medium** | Authenticated RPC bug, local privilege/file-permission issue, non-fatal crash, watch-only privacy leak | <= 48 hours | <= 5 business days | Next scheduled point release |
| **Low** | Defense-in-depth improvement, minor UX/warning gap, non-exploitable UB | <= 5 business days | <= 10 business days | Next scheduled release |

### Embargo & CVE Policy
- Confirmed Critical and High issues are assigned a GitHub Security Advisory (GHSA) and CVE identifier prior to public disclosure.
- Fixes are developed privately, paired with a regression test and (where applicable) a formal/fuzz corpus entry, and released before publishing technical root-cause details.
- Reporters receive public credit in release notes and post-mortems unless anonymity is requested.

---

## Emergency Chain-Split Response Playbook

If a consensus divergence against Bitcoin Core `v32.1` is detected (either via `--consensus-engine=dual` halt or an external report):

1. **Immediate Containment:** Operators running `--consensus-engine=dual` with `bmc.kernelhalt=1` automatically halt before advancing the UTXO tip; operators on native `bmc` mode should immediately switch to `--consensus-engine=kernel` or stop economic acceptance until verified.
2. **Triage & Reproduction:** Capture the exact diverging block hash/height, raw block bytes, and `gettxoutsetinfo muhash` digest, and isolate the divergence via `fuzz/fuzz_script_diff_inproc` or `test_v070_consensus_kernel`.
3. **Emergency Patch Release:** Cut an out-of-band patch release with a minimal consensus fix, add the triggering block/script to the gated regression & fuzz corpus, publish deterministic digests + offline maintainer attestations, and issue a high-priority advisory.

---

## Operational Security & Verification Guidance

- **Consensus defense-in-depth:** Run economic and custody nodes with `--consensus-engine=dual` (shadow validation against Bitcoin Core's `libbitcoinkernel`; halts on any verdict divergence) or `--consensus-engine=kernel` (authoritative `libbitcoinkernel` pre-mutation validation).
- **Wallet custody:** Use `BMCWENC3` encryption (RFC 9106 Argon2id 64 MiB + RFC 8439 ChaCha20-Poly1305 AEAD, default since `v0.5.0`) or Watch-Only + Hardware Signer (`signer=` / PSBT). Legacy `BMCWENC1`/`BMCWENC2` wallets upgrade to `BMCWENC3` via `walletpassphrasechange`.
- **Reproducible & offline-attested binaries:** Never trust unsigned release binaries. Verify reproducible builds via `bash scripts/repro_build.sh` or `nix build` (`flake.nix`), check GitHub SLSA Build Provenance, and verify M-of-N offline maintainer PGP signatures over `SHA256SUMS.txt` using `scripts/verify_release_attestations.py`.
