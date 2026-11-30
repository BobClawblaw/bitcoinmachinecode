# Security Policy

## Supported Versions

| Version | Supported | Notes |
| --- | --- | --- |
| `0.3.x` | Yes | Current release line: `BMCWENC2` AEAD wallet encryption, `--consensus-engine=bmc\|dual\|kernel`, bounded LSM PSS, deterministic builds |
| `0.2.x` | Security fixes only | Legacy `BMCWENC1` wallets upgrade automatically on passphrase change in `0.3.x` |
| `< 0.2.0` | No | Upgrade to `0.3.x` |

## Reporting a Vulnerability

Do NOT open a public GitHub issue for security vulnerabilities, consensus divergences, parser memory-safety bugs, cryptographic side-channels, or wallet encryption weaknesses.

Instead, report vulnerabilities privately via GitHub Security Advisories:

- Open a private vulnerability report at: `https://github.com/bobclawblaw/bitcoinmachinecode/security/advisories/new`

Please include:

1. Component and file path (e.g., `asm/bitcoin_scriptverify.c`, `asm/daemon/wallet_crypter.c`, `port/osx/asm/secp256k1.S`).
2. Affected version and architecture (`x86_64-linux`, `aarch64-darwin`, or `x86_64-windows`).
3. Minimal reproduction input (hex transaction/block, RPC payload, or fuzz artifact) and expected vs. observed behavior.
4. Whether the issue is a consensus split against Bitcoin Core, remote DoS/crash, or local/wallet confidentiality issue.

### Response Targets

- **Acknowledgment:** within 48 hours.
- **Triage & severity assessment:** within 5 business days.
- **Coordinated disclosure:** once a fix and regression test are merged and tagged, we publish a full post-mortem and credit the reporter (unless anonymity is requested).

## Consensus Safety & Production Guidance

`bmc` is an independent clean-room Bitcoin full node written in x86-64 NASM, ARM64 assembly, and C. Despite extensive differential fuzzing, live mainnet parity against Bitcoin Core `v32.1`, and 4-suite formal verification (Coq/SMT, CBMC, TLC2), an independent consensus implementation carries nonzero chain-split risk relative to Bitcoin Core.

- **Recommended defense-in-depth for economic nodes:** run with `--consensus-engine=dual` (shadow validation against Bitcoin Core's official `libbitcoinkernel` C API; halts on any 1-bit verdict divergence) or `--consensus-engine=kernel` (authoritative `libbitcoinkernel` validation).
- **Wallet custody:** `v0.3.0` encrypts wallets with `BMCWENC2` (RFC 8439 ChaCha20-Poly1305 AEAD with 200,000-round domain-separated SHA-512 KDF and authenticated headers). Legacy `BMCWENC1` wallets automatically upgrade to `BMCWENC2` when changing passphrase via `walletpassphrasechange`.
- **Reproducible verification:** release binaries can be rebuilt deterministically via `scripts/repro_build.sh` or `nix build` (`flake.nix`) to confirm bit-identical SHA-256 digests.
