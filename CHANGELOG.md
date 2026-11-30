# Changelog

All notable changes to Bitcoin Machine Code (`bmc`) are documented in this file.

## [0.3.0] - 2026-11-29

Comprehensive 4-track engineering release closing every actionable technical gap from the 2026-11-27 project assessment against Bitcoin Core v32.1.

### Track 1: Consensus Safety & Parser Hardening
- **`--consensus-engine=bmc|dual|kernel`** (`asm/daemon/kernel_shadow.c`, `asm/daemon/kernel_shadow.h`): dynamically loads Bitcoin Core v32.1's official `libbitcoinkernel` (`btck_*` C ABI) via `dlopen()`, supporting native `bmc` (default), `dual` shadow validation with optional divergence halt (`bmc.kernelhalt=1`), and `kernel` primary validation (`bmc.kernellib=`). Zero runtime overhead or dependency in default `bmc` mode.
- **Unified overflow-free checked binary cursor** (`asm/bmc_cursor.h`) + static auditor (`scripts/cursor_audit.py`): subtraction-only remaining-length cursor helpers (`bmc_cur_u8/16/32/64le`, `bmc_cur_cs_canon`, `bmc_cur_bytes`, `bmc_cur_skip`) audited automatically in `make -C asm test` and GitHub Actions CI.
- **`bitcoinfuzz` differential module** (`fuzz/bitcoinfuzz/`): C++20 drop-in module wiring `bmc`'s `tx_parse`, `miniscript` parser, and `bitcoin_scriptverify` engine into the cross-client `bitcoinfuzz` ecosystem.

### Track 2: Disk & RAM Footprint Optimization
- **Bounded LSM mmap PSS budget + `pread` block cache** (`asm/utxo_lsm_mm.c`, `port/osx/utxo_lsm_mm.c`): `bmc.lsmmaxmapmb=<MB>` advises the kernel (`madvise(MADV_DONTNEED)`) to release cold LSM run record pages while preserving hot headers, Bloom filters, and sparse indexes; `pread` mode adds a per-thread 256-entry 4 KiB block cache (1 MiB/thread) to avoid repeated syscalls.
- **Core-compatible compact undo v2** (`asm/daemon/undo_store.h`, `asm/daemon/undo_log.c`): opt-in `bmc.compactundo=1` writes `UNDO_TAG_V2` (`UND2`) records using Core `CompressScript` (P2PKH/P2SH/P2WPKH/P2WSH/P2TR/raw) + LEB128 varints (~26.7% smaller in tests), transparently readable alongside legacy v1 runs.
- **Concurrent cold-cache `addr_hist` reads** (`asm/daemon/addr_hist.c`): upgraded global lock to `pthread_rwlock_t` for parallel `/address` queries plus `MADV_RANDOM` on postings and `MADV_WILLNEED` on sparse indexes.

### Track 3: Wallet Custody, Lightning & RPC Parity
- **`BMCWENC2` RFC 8439 ChaCha20-Poly1305 AEAD wallet encryption** (`asm/daemon/wallet_crypter.c`, `asm/wallet_store.c`, `asm/daemon/wallet_enc_state.c`): authenticated encryption with 16B salt, 200k-round domain-separated SHA-512 KDF, full header AAD authentication, and independent Poly1305 tags for wrapped master key and seed. Seamlessly reads legacy `BMCWENC1` wallets and auto-upgrades them to `BMCWENC2` on `walletpassphrasechange`.
- **ZMQ block-connected `hashtx`/`rawtx` parity** (`asm/daemon/zmq_notify.c`, `asm/daemon/main.c`): `zmqn_publish_block_txs()` publishes display-order `hashtx` (witness-stripped txid) and `rawtx` for every transaction in a connected block (including coinbase and non-mempool txs), matching Core's `CZMQNotificationInterface::BlockConnected` for LND/CLN compatibility.
- **Per-method `help <cmd>`** (`asm/rpc_help.h`, `asm/rpc_commands.c`): Core-aligned usage and summary text for 90+ blockchain, mempool, wallet, network, ZMQ, and `bmc` extension RPCs.
- **`loadtxoutset` Core H2TXOUT v2 snapshot verifier** (`asm/daemon/snapshot_load.h`, `asm/rpc_chain.c`): streams and validates magic, version, network magic, coin counts, `MAX_MONEY` bounds, and absence of trailing garbage (exact inverse of `dumptxoutset`).
- **Core-calibrated `getmempoolinfo.usage`** (`asm/rpc_node.c`) matching Core's `DynamicMemoryUsage` overhead model, plus multi-worker sustained-load p50/p95/p99 RPC latency benchmark (`validation/rpc_sustained_bench.py`).

### Track 4: Maintainability, Reproducible Builds & Governance
- **Modularized `asm/daemon/main.c`**: extracted 3,026 lines (-20.6%, down from 14,694 to 11,674 LOC) into 5 focused subsystem modules (`main_banlist.h`, `main_lock.h`, `main_peer_mem.h`, `main_header_sync.h`, `main_leg_sweep.h`), all enforced by `MAIN_C_HDRS` and `makefile_header_audit.py`.
- **`posix_spawn()` index workers** (`asm/daemon/index_trail.c`): replaces `fork()`/`execl()` with `posix_spawn()` + kernel FD close-from / `POSIX_SPAWN_CLOEXEC_DEFAULT` on Linux (glibc >= 2.34) and macOS, avoiding multi-GB page-table duplication and leaked descriptors.
- **Deterministic reproducible builds** (`flake.nix`, `scripts/repro_build.sh`, `.github/workflows/ci.yml`): verified bit-identical `bmcbitcoind` SHA-256 across independent build directories on both Linux x86-64 and macOS ARM64.
- **Formal security disclosure policy** (`SECURITY.md`), Core `v32.1` `defaultAssumeValid` (`966,143`) and `nMinimumChainWork` sync (`asm/daemon/chainparams.c`), and 8 new gated unit tests (491 total gated tests).

## [0.2.1] - 2026-11-28
- Full Bitcoin Core `v32.1` RPC, mempool, deployment, and Tor PoW defense parity.
- 4-suite formal verification campaign (80/80 Z3 CT proofs with 0 forced branches, 142/142 arithmetic checks, 30/30 TLC2 + 42/42 crash + 12/12 mutants, 19/19 CBMC + 27/27 mutants) fixing 2 wallet/PSBT bugs (`asm/wallet_coinsel.c`, `asm/psbt_update.c`).
- Live mainnet MuHash3072 parity verified against Bitcoin Core `v32.1` at height `977,993` (`2fb8d471d06986eb`).

## [0.2.0] - 2026-11-28
- Native cross-platform Rust desktop GUI (`bmc-gui`, `egui`/`eframe`, zero Electron/WebView) with Watch-Only + Hardware Signer (PSBT/HWI), Coin Control, BIP21 QR codes, and `bmcbitcoind`-only RPC enforcement.
- 24/7 continuous guard-paged assembly & Core differential fuzzing suite (`248.70B+` executions, 0 crashes).

## [0.1.0] - 2026-11-27
- Initial tagged release following the 2026-11-27 8-track security audit remediation (15/15 CRITICAL, 21/21 HIGH, 12 MEDIUM fixed), AArch64 ABI auditor, and single-source consensus limits codegen.
