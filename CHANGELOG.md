# Changelog

All notable changes to Bitcoin Machine Code (`bmc`) are documented in this file.

## [0.9.0-rc1] - 2026-12-02

Feature-frozen mainnet custody release candidate (profile `A2 + B1 + C2`: full hot + hardware wallet custody, hardened `libbitcoinkernel` dual/kernel support, and Tier-1 Linux x86-64, macOS Apple Silicon ARM64, Windows x64, and `bmc-gui` parity) prepared for independent external human security audits, public bug bounty, and 90-day mainnet soak ahead of `v1.0.0`.

### Highlights
- **Reproducible Builds & Release Supply Chain:** Expanded `scripts/repro_build.sh` to verify bit-identical SHA-256 digests across two independent build directories for `bmcbitcoind`, `bmc_cli`, and `bmc_wallet_cli` (with `--with-gui` support) on both Linux x86-64 and macOS ARM64; fixed `BMC_REPRO=1` escaping in `port/osx/build_daemon.sh`, `build_wallet_cli.sh`, and `build_tools.sh`; added `BMC_REPRO=1` prefix-mapping in `port/win/build.py`; normalized tarball/zip timestamps and ownership in `.github/workflows/release.yml`; updated `flake.nix`; fixed `scripts/gen_sbom.py` version parsing and added `bmc_cli`, `bmc_wallet_cli`, and Windows `musl 1.2.5` entries.
- **Full CI & Release Gates + Multi-Party Offline Attestations:** Upgraded `.github/workflows/ci.yml` and `.github/workflows/release.yml` to run full Linux/macOS/Windows custody test gates, Valgrind `ctgrind`, PE 64-bit ASLR/CET checks, `RUSTFLAGS="-D warnings" cargo test --locked`, and `scripts/version_sync_check.py`. Removed cloud GPG private-key signing in favor of Bitcoin Core-style multi-maintainer offline hardware PGP attestations (`contrib/builder-keys/`, `scripts/verify_release_attestations.py`) + GitHub SLSA Build Provenance.
- **Audit Scope, Security & Governance:** Rewrote `docs/audits/AUDIT_SCOPE.md` with exact script-measured line counts across all 109 critical custody files (90,364 LOC) and a 3-stream independent human audit plan; upgraded `SECURITY.md` with a 4-tier severity rubric, disclosure SLAs, CVE/embargo policy, and emergency chain-split playbook; added `GOVERNANCE.md` (multi-maintainer merge quorum, on-disk format compatibility matrix, and binding `v0.9.0-rc` -> `v1.0.0` Go/No-Go exit criteria), `CONTRIBUTING.md`, and `.github/CODEOWNERS`.

## [0.8.0] - 2026-12-02

Desktop GUI custody hardening, macOS ARM64 & Windows x64 Tier-1 parity, adversarial fuzzing + Valgrind `ctgrind_custody`, and formal verification refresh (`09a0b4dc`).

- **Desktop GUI (`bmc-gui`):** Exact integer satoshi parsing/formatting (zero `f64` money math), volatile `SecretString` scrubbing, strict per-chain `.cookie`, IPv6 bracketed `/wallet/<name>` URLs, loopback-only default + `--allow-insecure-remote-rpc` opt-in, `0600`/`0700` config perms, removed `--rpcpassword=` CLI flag and 5s `enumeratesigners` polling, bounded worker queue + urgent `LockWallet`, `chain_mismatch` send block, confirmation modals for hot sends / PSBT broadcast / RBF bumps, binary BIP174 `.psbt` I/O (4 MiB cap), live unlock countdown, and Restore Wallet UI.
- **macOS ARM64 & Windows x64 Parity:** Fixed macOS 8-thread mmap `EMFILE` / LRU thrash (64 -> 512 slots, ~500s -> 7.8s) / 16 KiB `madvise` alignment / C11 atomics (mmap ON by default with `CRC4` verification), added `PT_DENY_ATTACH`, `-mbranch-protection=standard`, and `-Wall -Werror` across all 18 macOS tools; eliminated `/bin/sh -c` and `cmd.exe /c` from `asm/rpc_signer.c` across all 3 OSes; eliminated all 37 `IMAGE_REL_AMD64_ADDR32` (`HIGHLOW`) relocations across 7 x86-64 `.asm` files, enabling full 64-bit Windows ASLR (`/dynamicbase /highentropyva /cetcompat /nxcompat`) + `.rdata$.refptr.*` weak data globals, fail-closed owner-only DACLs, NTFS directory `FlushFileBuffers`, and Win32 process mitigation policies + job objects.
- **Fuzzing, Valgrind `ctgrind` & Formal Verification:** Wired real DER + secp256k1 ECDSA/Schnorr verification into `fuzz_script_asm` and `fuzz/bitcoinfuzz/bmc_module.cpp`; added ASan+UBSan harnesses (`fuzz_wallet_crypter`, `fuzz_undo_v3`, `fuzz_rpc_http`) and 11 aligned OSS-Fuzz targets; added `ctgrind_custody` across the full custody crypto stack, catching and fixing real constant-time leaks in `bitcoin_keys.asm`, `bitcoin_bip32.asm`, `bip340_sign.c`, and `crypto_ellswift_ecdh.c` (0 Valgrind errors across 0 contexts); fixed Windows LLP64 `long` overflow in `wallet_crypter.c` and signed conversion overflow in `bmc_crc32c.h`; added CBMC proofs `P-WCRYPT` and `P-UNDOV3` with mutants, refreshed `formal/arith/limits`, `P-LSMMAN`, `P-PSBTUPD`, and `formal/secp` (`SC-RANGE` proved over all 2^256 inputs + 23/23 mutants), and added TLA+ `StorageReorgEnospc.tla`.

## [0.7.0] - 2026-12-02

Consensus safety, cross-platform `libbitcoinkernel`, storage CRC32C durability, network/RPC hardening, and per-worker OS sandboxing (`43f8bafe`).

- **Consensus & `libbitcoinkernel`:** Win64 `ms_abi` dynamic loader bridge, Core v32.1 tip query + boot-time `ks_verify_or_catchup()`, unified `apply_block_with_kernel()` across catchup and reorgs, full script/Taproot policy flags + mempool annex rejection across x86-64/ARM64/C, 2-week work-on-top assumevalid guard, height-0 coinbase fail-closed maturity, and dry-run reorgs + mempool revalidation.
- **Storage Durability:** Darwin `F_FULLFSYNC` + directory fsyncs across C and ARM64 asm, Castagnoli CRC32C (`asm/bmc_crc32c.h`) across `rev*.dat` v3, `utxo_manifest.dat` (`CRC3`), and `utxo_run_*.dat` (`CRC4`), checked `undo_discard()`, reconciled `chainwork.dat`, proactive 50 MiB `ENOSPC` guard, and continuous `-prune` including undo files.
- **Network, RPC & Sandboxing:** Proxy-honoring feelers, hardened I2P SAM & Tor control, BIP324 `V2_FD_MAX=65536` + slowloris deadline, ASMap + IPv6 `/32` netgroup diversity, RPC DNS-rebinding `Host` check, 44 enforced `bmc_cursor.h` parsers, and Linux Landlock LSM + `seccomp-bpf` per-worker sandboxing.

## [0.6.0] - 2026-12-02

Wallet custody safety, RFC 6979 / BIP340 / MuSig2 signing hardening, BIP174 PSBT verification, secret lifecycle elimination, multi-wallet encryption, atomic backup/restore, and reorg-safe scanning (`dc1caf5a`).

- Unified fail-closed OS CSPRNG (`asm/bmc_csprng.h`) and page-aligned locked `bmc_secmem` arenas (`mlock`/`MADV_DONTDUMP`/`VirtualLock`); full RFC 6979 HMAC-SHA256 ECDSA + verify-after-sign, CSPRNG-hedged BIP340, single-use MuSig2 `secnonce` zeroing; moved BIP39 off `.bss`, wiped all static/RPC/stack secrets, monotonic active unlock expiry; dynamic gap limit + on-demand single-key signing, 100-block coinbase maturity, dust/fee-cap/`sendall`/`bumpfee` safety, BIP174 `non_witness_utxo` txid & HWI key-origin descriptors, per-wallet `BMCWENC3` encryption, atomic `0600` `BMCWBAK1` backup/restore, and reorg-safe wallet scanning.

## [0.5.0] - 2026-12-01

Baseline custody-architecture milestone introducing `BMCWENC3` RFC 9106 Argon2id + AEAD wallet vault, txid-free `UNDO_TAG_V3` (-59.52% `rev*.dat`), Linux `seccomp-bpf` sandboxing, BIP329 JSONL labels, CycloneDX SBOM, and GitHub SLSA Build Provenance.

## [0.4.0] - 2026-11-30

Engineering and performance release shipping live Bitcoin Core `v32.1` `libbitcoinkernel.so` validation, HTTP/1.1 persistent keep-alive RPC optimization, compact undo v2 as default, full C binary-parser migration onto `bmc_cursor.h`, major monolith decomposition, `posix_spawn()` notify hooks, and ELF TLS hardening.

### Highlights
- **HTTP/1.1 persistent keep-alive & zero-mmap RPC server** (`asm/rpc_server.c`): replaced per-request `malloc(262144)`/`malloc(65536)` with thread-local reusable 64 KiB read/write buffers, eliminated double `rj_parse()` on FAST-lane RPCs, added `TCP_NODELAY`, raised `listen()` backlog (`16` -> `128`), and added `poll()`-parked HTTP/1.1 keep-alive across both intake and execution pool workers. Under 32 concurrent workers (8s sustained, 470,246 requests, 0 errors): `getblockchaininfo` jumped +35.5% to `14,104.5 req/s` (`max 14.95 ms`), `getpeerinfo` jumped +41.3% to `14,287.9 req/s` (1.21x Core `v32.1`, `max 14.10 ms`), `getchaintips` jumped +59.5% to `14,979.4 req/s` (1,544x Core `v32.1`, `max 11.45 ms`), and `getblock 900000 1` sustained `5,889.7 req/s` (1.42x Core `v32.1`, `p99 6.57 ms`, `max 9.72 ms`) with worst-case max latency `<= 17.28 ms` across all 5 RPCs (vs Core `v32.1`'s `8,000 - 11,183 ms` queue stalls).
- **Live Bitcoin Core `v32.1` `libbitcoinkernel.so` verification** (`asm/daemon/kernel_shadow.c`, `asm/tests/test_kernel_shadow.c`): built and verified against real Core `v32.1` `libbitcoinkernel.so` (`btck_*` C ABI), accepting 2,500/2,500 real mainnet blocks in 39 ms, advancing the kernel active chain tip, and halting immediately on 1-byte block corruption divergence; added optional `BMC_TEST_KERNEL_LIB` live-library integration hook in `test_kernel_shadow.c` (24/24 checks pass).
- **`bmc.compactundo=1` enabled by default** (`asm/daemon/node_config.c`): new blocks now write Core-compressed `UNDO_TAG_V2` (`UND2`) undo records by default while transparently reading legacy v1 undo files. Benchmarked on real mainnet blocks `900,000..901,999` (1,995 blocks, 13,513,619 spent coins): `1,036.01 MB` (v1) -> `851.25 MB` (v2) = **17.83% real-mainnet savings** (~48 GB across a full chain).
- **Full C parser migration onto `bmc_cursor.h` + 9-parser static audit** (`asm/daemon/blk_submit.c`, `asm/psbt_update.c`, `asm/daemon/cmpct_recv.c`, `asm/rpc_chain.c`, `asm/rpc_commands.c`, `scripts/cursor_audit.py`): eliminated raw pointer-wrap arithmetic in `blk_submit.c`, `psbt_update.c`, `cmpct_recv.c`, `rpc_chain.c` (`gbf_count_spends`), and `rpc_commands.c` (`fin_spk`, also fixing an unbounded `srw_varint` read in `finalizepsbt`); expanded `cursor_audit.py` to enforce 9 critical C parsers.
- **Monolith decomposition & `posix_spawn()` notify hooks**:
  - Split `asm/daemon/main.c` from `11,674` -> `5,463` LOC (-67% from `v0.2.1`'s 16,600 LOC) across 10 focused `main_*.h` headers (`main_net_book.h`, `main_tip_sync.h`, `main_outbound_dial.h`, `main_dlc_workers.h`, `main_tx_choke.h` added in `v0.4.0`), all enforced by `MAIN_C_HDRS`, `makefile_header_audit.py`, and updated `test_leg_close_labels.c`.
  - Split `asm/rpc_chain.c` (`6,411` -> `3,089` LOC, -52%) into `rpc_chain_mining.h`, `rpc_chain_indexes.h`, and `rpc_chain_addr.h`.
  - Split `asm/rpc_commands.c` (`5,561` -> `2,493` LOC, -55%) into `rpc_cmd_psbt.h`, `rpc_cmd_signing.h`, and `rpc_cmd_musig_desc.h`.
  - Replaced double-`fork()`/`execl()` in `asm/daemon/notify.c` with `posix_spawn()` using atomic FD close-from (`posix_spawn_file_actions_addclosefrom_np` on glibc >= 2.34, `POSIX_SPAWN_CLOEXEC_DEFAULT` on macOS).
- **ELF static TLS hardening (`PT_TLS` < 1 MiB)** (`asm/utxo_lsm_mm.c`): converted the 1 MiB per-thread pread block cache (`g_pcache`) from a static `__thread` array to lazy heap allocation with a `pthread_key_t` destructor, reducing `PT_TLS` from `1.21 MiB` down to `272 KiB` across all 19 Linux x86-64 binaries (`test_elf_hardening` 19/19 PASS).
- **Full verification gate**: 491/491 Linux x86-64 gated tests PASS (`GATE LOG AUDIT OK`), 0 warnings under GCC `-Wall -Werror -D_FORTIFY_SOURCE=2`, bit-identical reproducible build verified (`scripts/repro_build.sh`), 6/6 fuzz harnesses clean, `bmc-gui v0.4.0` 4/4 tests PASS, deployed live on mainnet.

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
