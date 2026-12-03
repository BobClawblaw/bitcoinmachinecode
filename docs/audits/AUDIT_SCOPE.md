# External Human Security Audit Scope (`bmc v0.9.0-rc1`)

This document defines the complete, script-measured security-critical attack surface of Bitcoin Machine Code (`bmc`) for independent external human security audits ahead of `v1.0.0` mainnet custody release.

Unlike earlier drafts that listed only ~15k LOC of core parsers, this scope reflects the **actual locked `A2 + B1 + C2` custody surface**: **109 source files totaling 90,364 LOC** across x86-64 NASM, Apple Silicon ARM64 assembly, C, and Rust (`bmc-gui`).

---

## 1. Threat Model & Custody Trust Boundaries

| Priority | Attack Class | Impact | Primary Mitigation Already In-Tree |
|---|---|---|---|
| **P0** | Remote P2P / RPC / Esplora memory corruption | RCE or node crash from anonymous peers or RPC clients | `bmc_cursor.h` (44 enforced parsers), ASan/UBSan + guard-paged fuzzing, Linux Landlock + `seccomp-bpf`, macOS `PT_DENY_ATTACH`, Windows 64-bit ASLR/CET + mitigations |
| **P0** | Consensus divergence vs Bitcoin Core `v32.1` | Chain split / accepting invalid funds | `--consensus-engine=dual` or `kernel` (`libbitcoinkernel` across Linux, macOS, Windows), MuHash3072 genesis-to-tip parity, `formal/arith`, Core differential fuzzing |
| **P0** | Private key / seed extraction or nonce reuse | Direct loss of custodied BTC | RFC 6979 HMAC-SHA256 ECDSA + verify-after-sign, CSPRNG-hedged BIP340, single-use MuSig2 `secnonce` zeroing, `bmc_secmem.h`, `BMCWENC3` Argon2id + AEAD, Valgrind `ctgrind_custody` (0 errors) + Z3 CT proofs |
| **P0** | Fee spoofing, change theft, stuck funds, or coinbase/reorg misaccounting | Direct loss or lockup of funds | BIP174 `non_witness_utxo` txid + `witness_utxo` equality checks, dynamic gap limit, on-demand single-key signing, integer satoshi GUI math, confirmation review modals |
| **P1** | Crash inconsistency, silent disk bit-rot, or `ENOSPC` corruption | Unrecoverable UTXO state or reorg wedge | `F_FULLFSYNC` / NTFS dir flush, Castagnoli CRC32C (`CRC3` manifest, `CRC4` runs, `UNDO_TAG_V3`), proactive `ENOSPC` guard, TLA+ (`StorageCrash.tla` + `StorageReorgEnospc.tla`) + 42 real-code crash scenarios |
| **P1** | Supply-chain / release tampering | Trojanized custody binaries | Cross-directory `scripts/repro_build.sh`, normalized deterministic archives, CycloneDX 1.5 SBOM, SLSA provenance, offline multi-party PGP attestations |

---

## 2. Measured Security-Critical Surface (109 Files, 90,364 LOC)

### A. P2P, Network & RPC/REST/Esplora Parsers (20 files, 12,050 LOC)
| Files | Lang / ISA | Scope & Existing Verification |
|---|---|---|
| `asm/bitcoin_tx.asm`, `port/osx/bitcoin_tx.S`, `asm/bitcoin_cons.asm`, `port/osx/bitcoin_cons.S` | x86-64 / ARM64 | Transaction, CompactSize, block header, merkle/witness validation (`fuzz_tx_asm`, `fuzz_cons_asm`, CBMC) |
| `asm/bitcoin_cmpct.asm`, `asm/daemon/cmpct_recv.c`, `asm/bitcoin_serve.asm`, `asm/daemon/addr_ingest.c` | asm + C | BIP152 compact blocks, inbound P2P dispatch, BIP155 `addrv2` (`fuzz_p2p_cmpct_asm`, `cursor_audit.py`) |
| `asm/rpc_server.c`, `asm/rpc_json.c`, `asm/rpc_net.c`, `asm/rpc_esplora.c`, `asm/rest.c`, `asm/daemon/rpc_acl.c` | C | HTTP/1.1 keep-alive framing, Host DNS-rebinding check, auth/ACL, JSON, REST, Esplora (`fuzz_rpc_json`, `fuzz_rpc_http`, `san_rpc_json_depth`) |
| `asm/daemon/torcontrol.c`, `asm/daemon/i2psam.c`, `asm/daemon/socks5.c`, `asm/daemon/asmap.c`, `asm/daemon/inbound_evict.c`, `asm/bmc_cursor.h` | C | Tor/I2P/SOCKS5 privacy transports, ASMap bytecode, netgroup diversity & eclipse eviction (`test_v070_net_rpc_sandbox`) |

### B. Consensus Script/Taproot VM & `libbitcoinkernel` Bridge (13 files, 20,079 LOC)
| Files | Lang / ISA | Scope & Existing Verification |
|---|---|---|
| `asm/bitcoin_interp.asm`, `port/osx/bitcoin_interp.S`, `asm/bitcoin_sighash.asm`, `port/osx/bitcoin_sighash.S` | x86-64 / ARM64 | Legacy, SegWit v0, and Tapscript interpreter + sighash (`fuzz_script_asm`, `fuzz_script_diff_inproc`, `bitcoinfuzz`) |
| `asm/bitcoin_scriptverify.c`, `asm/bitcoin_taproot_sighash.c`, `asm/bitcoin_txval_modern.c`, `asm/bitcoin_segwit.c`, `asm/bitcoin_witness_v0.c`, `asm/daemon/tx_verify.c` | C | Top-level script verification, Taproot annex & policy flags, sigops, sequence locks (`formal/arith`) |
| `asm/daemon/utxo_live.c`, `asm/daemon/reorg.c`, `asm/daemon/kernel_shadow.c` | C | Block connect/disconnect, dry-run reorgs, cross-platform `libbitcoinkernel` dual/kernel validation (`test_v070_consensus_kernel`) |

### C. Cryptography & Constant-Time Paths (33 files, 15,279 LOC)
| Files | Lang / ISA | Scope & Existing Verification |
|---|---|---|
| `asm/secp256k1_{fe,point,point_ct,scalar,ecdsa,schnorr}.asm` + `port/osx/secp256k1_*.S` | x86-64 / ARM64 | Field, scalar, CT point mul, ECDSA/Schnorr verify (`formal/secp` Z3 proofs + 23/23 mutants, Valgrind `ctgrind_secp256k1`) |
| `asm/bitcoin_{keys,bip32,bip39,hmac}.asm` + `port/osx/bitcoin_{keys,bip32,bip39}.S`, `port/osx/bitcoin_hmac_c.c` | x86-64 / ARM64 / C | Branchless key range & pubkey derivation, BIP32/39, HMAC (`SC-RANGE` Z3 proof, `ctgrind_custody`, `test_secret_zeroization`) |
| `asm/bip340_sign.c`, `asm/musig2.c`, `asm/crypto_{bip324*,chacha20,poly1305,ellswift_ecdh}.c` | C | BIP340 Schnorr signing, BIP327 MuSig2, BIP324 v2 encrypted P2P (`ctgrind_custody`, `test_bip340_musig2_safety`, `test_ellswift_ecdh`) |
| `asm/bmc_argon2id.h`, `asm/bmc_csprng.h`, `asm/bmc_secmem.h`, `asm/bmc_ctgrind.h`, `asm/daemon/secure_zero.h` | C | RFC 9106 Argon2id, fail-closed OS CSPRNG, page-aligned `mlock`/`MADV_DONTDUMP`/`VirtualLock`, volatile wiping |

### D. Wallet Custody, Signing, PSBT & Hardware Signers (22 files, 18,919 LOC)
| Files | Lang | Scope & Existing Verification |
|---|---|---|
| `asm/wallet_core.c`, `asm/wallet_store.c`, `asm/wallet_scan.c`, `asm/wallet_coinsel.c`, `asm/wallet_bnb.c`, `asm/wallet_msgsign.c`, `asm/wallet_txlog.c`, `asm/wallet_book.c`, `asm/bip32_ckdpub.c` | C | RFC 6979 ECDSA, dynamic gap limit, coin selection (CBMC `P-COINSEL`/`P-COINSEL-BNB`), reorg-safe scanning (`test_wallet_scan_reorg_history`) |
| `asm/descriptor.c`, `asm/miniscript.c`, `asm/miniscript_sign.c`, `asm/psbt_update.c` | C | Output descriptors, Miniscript policy/signing, BIP174 `non_witness_utxo` txid verification (CBMC `P-PSBTUPD`, `fuzz_miniscript`) |
| `asm/daemon/wallet_crypter.c`, `asm/daemon/wallet_enc_state.c`, `asm/daemon/wallet_cli.c` | C | `BMCWENC1/2/3` wallet encryption, monotonic unlock watchdog, standalone CLI (CBMC `P-WCRYPT`, `fuzz_wallet_crypter`, `test_wallet_aead`) |
| `asm/rpc_wallet_ops.c`, `asm/rpc_wallet_mgmt.h`, `asm/rpc_cmd_{psbt,signing,musig_desc}.h`, `asm/rpc_signer.c` | C | Multi-wallet RPCs, `BMCWBAK1` backup/restore, zero-shell `execve` HWI spawning (`test_wallet_custody_invariants`, `test_wallet_backup_restore_multi`, `test_rpc_signer`) |

### E. Storage Durability, LSM & Undo v3 (11 files, 14,122 LOC)
| Files | Lang / ISA | Scope & Existing Verification |
|---|---|---|
| `asm/bitcoin_utxo_lsm.asm`, `port/osx/bitcoin_utxo_lsm.S`, `asm/bitcoin_utxo_store.asm`, `port/osx/bitcoin_utxo_store.S`, `asm/utxo_lsm_mm.c` | asm + C | LSM memtable/runs, WAL reload, 512-slot mmap cache with `CRC4` verification (`test_lsm_mmap_diff`, `test_lsm_mm_budget`) |
| `asm/daemon/lsm_manifest.c`, `asm/daemon/undo_store.h`, `asm/daemon/undo_log.c`, `asm/bmc_crc32c.h`, `asm/bmc_fsync.h`, `asm/daemon/snapshot_load.h` | C | `CRC3` manifest, `UNDO_TAG_V3` + CRC32C, `F_FULLFSYNC`, H2TXOUT snapshot verifier (CBMC `P-LSMMAN`, `P-UNDOV3`, TLA+ `StorageCrash` & `StorageReorgEnospc`, 42/42 `test_sto_crash`) |

### F. OS Sandboxing, Windows Layer & Desktop GUI (10 files, 9,915 LOC)
| Files | Lang | Scope & Existing Verification |
|---|---|---|
| `asm/daemon/bmc_sandbox.c` | C | Linux Landlock + `seccomp-bpf`, macOS `PT_DENY_ATTACH`, Windows process mitigations & job objects (`test_sandbox`) |
| `port/win/winsys/ws_{fd,fork,exec,mem,entry}.c` | C | Windows NT/Win32 syscall emulation, owner-only DACLs, NTFS dir flush, `BCryptGenRandom`, `VirtualLock`, PE mitigations (`port/win/run_tests.py`) |
| `gui/src/{main,rpc,state,ui}.rs` | Rust | Integer satoshi math, volatile `SecretString`, strict `.cookie` & loopback defaults, review modals, binary `.psbt` I/O, HWI flow (`cargo test --locked`) |

---

## 3. Recommended Independent Human Audit Plan (3 Parallel Streams, 8-12 Engineer-Weeks)

Before removing the experimental warning for `v1.0.0`, commission at least **2 independent security firms / Bitcoin protocol researchers** across three scoped engagements:

1. **Stream 1 - Cryptography, Constant-Time & Dual-ISA Assembly (3-4 weeks):**
   - Full manual review of x86-64 and ARM64 secp256k1/BIP32/BIP39/HMAC implementations, RFC 6979 ECDSA, BIP340 Schnorr, BIP327 MuSig2 nonce lifecycle, BIP324 ElligatorSwift ECDH, and `BMCWENC3` Argon2id + AEAD vault.
   - Independent timing/microarchitectural review on real x86-64 and Apple Silicon hardware beyond Valgrind `ctgrind_custody`.
2. **Stream 2 - Wallet Custody, PSBT, HWI, RPC & Desktop GUI (3-4 weeks):**
   - Review coin selection, dust/fee-cap/RBF/sendall edge cases, BIP174 `non_witness_utxo` and HWI descriptor generation, multi-wallet session isolation, `BMCWBAK1` backup/restore, zero-shell `rpc_signer.c`, and all `bmc-gui` signing/confirmation flows.
3. **Stream 3 - Consensus, `libbitcoinkernel`, Storage Crash Safety & OS Sandboxes (2-4 weeks):**
   - Review `kernel_shadow.c` dual/kernel invariants, script/Taproot policy flags, LSM/WAL/`UNDO_TAG_V3` crash & reorg recovery, P2P/Tor/I2P/ASMap eclipse resistance, Linux Landlock/seccomp, macOS sandbox, and Windows `winsys` ACL/fork/process mitigations.

---

## 4. Auditor Quick-Start Verification Commands

```sh
# Linux x86-64: static audits + ASan/UBSan + full 496-test gate
make -C asm abi-check callee-saved-check prereq-check runlist-check header-check link-check cursor-check san-check
python3 scripts/arch_parity_audit.py && python3 scripts/version_sync_check.py
make -C asm -j"$(nproc)" test

# Fuzzing + Valgrind secret-taint constant-time verification
make -C fuzz replay smoke ctgrind

# Formal verification suites (requires Z3, CBMC 6.x + CaDiCaL, TLC2)
bash formal/arith/run.sh
bash formal/secp/run.sh
bash formal/parsers/run.sh
bash formal/storage/run.sh

# Deterministic reproducible build check (Linux or macOS)
bash scripts/repro_build.sh
```
