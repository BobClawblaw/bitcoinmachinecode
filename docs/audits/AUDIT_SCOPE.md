# External Human Security Audit Scope (`bmc v0.5.0`)

This document maps the exact security-critical attack surface of Bitcoin Machine Code (`bmc`) so an independent human auditor can focus review effort on the ~15k LOC that govern consensus, cryptography, and untrusted network/RPC parsing rather than wading through 400k+ LOC of tests and tooling.

---

## 1. Threat Model & Highest-Value Targets

1. **Remote P2P / RPC Memory Safety (Priority 0):** Untrusted bytes from anonymous P2P peers or RPC clients entering x86-64 NASM, ARM64 Mach-O, or C parsers.
2. **Consensus Divergence vs Bitcoin Core `v32.1` (Priority 0):** Any block or transaction accepted by `bmc` and rejected by Core (or vice versa). Note that operators can eliminate this risk at runtime via `--consensus-engine=dual` or `--consensus-engine=kernel` (`libbitcoinkernel.so`).
3. **Cryptographic & Constant-Time Correctness (Priority 1):** Secret-key scalar multiplication, BIP340/ECDSA signing, BIP324 v2 transport, MuSig2 nonce handling, and `BMCWENC3` Argon2id + ChaCha20-Poly1305 AEAD wallet storage.
4. **Crash Consistency & Storage Integrity (Priority 2):** LSM UTXO WAL/manifest recovery, `rev*.dat` (`UNDO_TAG_V3`) reorgs, and `store_truncate_to` / `store_prune`.

---

## 2. Exact Critical File Map (~15k LOC Core Surface)

### A. Untrusted P2P & Wire Parsers (~3.2k LOC)
| File | ISA / Lang | Role & Existing Verification |
|---|---|---|
| `asm/bitcoin_tx.asm`, `port/osx/bitcoin_tx.S` | x86-64 / ARM64 | Transaction & CompactSize parser (`fuzz_tx_asm`, `fuzz_tx_diff_core`, CBMC) |
| `asm/bitcoin_cons.asm`, `port/osx/bitcoin_cons.S` | x86-64 / ARM64 | Block header & merkle/witness validation (`fuzz_cons_asm`, CBMC) |
| `asm/bitcoin_cmpct.asm`, `asm/daemon/cmpct_recv.c` | asm + C | BIP152 compact block reconstruction (`fuzz_p2p_cmpct_asm`, `bmc_cursor.h`) |
| `asm/bitcoin_serve.asm`, `asm/daemon/addr_ingest.c` | asm + C | Inbound P2P dispatch and BIP155 `addrv2` parsing (`cursor_audit.py`) |
| `asm/rpc_server.c`, `asm/rpc_json.c`, `asm/rpc_esplora.c` | C | HTTP/1.1 keep-alive framing & JSON parser (`san_rpc_json_depth`, `fuzz_rpc_json`, `cursor_audit.py`) |

### B. Consensus Script & Taproot VM (~6.8k LOC)
| File | ISA / Lang | Role & Existing Verification |
|---|---|---|
| `asm/bitcoin_interp.asm`, `port/osx/bitcoin_interp.S` | x86-64 / ARM64 | Legacy/SegWit/Tapscript interpreter (`fuzz_script_diff_inproc` vs Core `v32.1`, 119B+ checks) |
| `asm/bitcoin_sighash.asm`, `asm/bitcoin_bip143.asm`, `asm/bitcoin_bip341.asm` | x86-64 (+ ARM64) | Legacy, BIP143, and BIP341 sighash engines |
| `asm/bitcoin_scriptverify.c`, `asm/bitcoin_taproot_sighash.c` | C | Top-level script verification driver and Taproot annex/control-block checks |
| `asm/daemon/utxo_live.c`, `asm/daemon/kernel_shadow.c` | C | Block connect/disconnect, reorgs, and `libbitcoinkernel.so` bridge |

### C. Cryptography & Constant-Time Paths (~4.0k LOC)
| File | ISA / Lang | Role & Existing Verification |
|---|---|---|
| `asm/secp256k1_fe.asm`, `asm/secp256k1_point_ct.asm`, `asm/secp256k1_scalar.asm` | x86-64 (+ ARM64) | Field, scalar, and CT projective point ops (80/80 Z3 CT proofs, Valgrind `ctgrind` PASS) |
| `asm/secp256k1_ecdsa.asm`, `asm/secp256k1_schnorr.asm`, `asm/bip340_sign.c` | asm + C | ECDSA/BIP340 verification and signing (`fuzz_secp256k1_diff`) |
| `asm/crypto_bip324*.c`, `asm/crypto_chacha20.c`, `asm/crypto_poly1305.c` | C | BIP324 ElligatorSwift + ChaCha20-Poly1305 P2P encryption |
| `asm/daemon/wallet_crypter.c`, `asm/bmc_argon2id.h`, `asm/bmc_secmem.h`, `asm/musig2.c` | C | `BMCWENC3` Argon2id + AEAD wallet vault, `mlock`/`MADV_DONTDUMP`, BIP327 MuSig2 |

### D. Sandbox & Storage Boundaries (~1.8k LOC)
| File | ISA / Lang | Role & Existing Verification |
|---|---|---|
| `asm/daemon/bmc_sandbox.c` | C | Linux `seccomp-bpf` denylist + `PR_SET_NO_NEW_PRIVS` + `RLIMIT_CORE=0` (`test_sandbox`) |
| `asm/daemon/undo_store.h`, `asm/daemon/undo_log.c` | C | Packed `rev*.dat` v1/v2/v3 undo storage (`test_undo_compact`, `test_undo_v3`) |
| `asm/utxo_lsm_mm.c`, `asm/daemon/lsm_manifest.c` | C | UTXO LSM mmap/pread lookups and manifest recovery (30/30 TLC2 TLA+ configs) |

---

## 3. Recommended 2-Week External Audit Plan

1. **Days 1-3 (Boundary & Parser Audit):** Review `bitcoin_tx.asm`, `bitcoin_cons.asm`, `bitcoin_serve.asm`, `cmpct_recv.c`, `rpc_server.c`, and `bmc_sandbox.c` for OOB reads/writes, integer wraps, and sandbox bypasses.
2. **Days 4-7 (Script VM & Consensus Edge Cases):** Audit `bitcoin_interp.asm`, `bitcoin_taproot_sighash.c`, `bitcoin_scriptverify.c`, and `utxo_live.c` for subtle consensus mismatches vs Bitcoin Core `v32.1`.
3. **Days 8-11 (Cryptography & Wallet Vault):** Audit `secp256k1_point_ct.asm`, `bip340_sign.c`, `musig2.c`, `bmc_argon2id.h`, `wallet_crypter.c`, and `port/osx/secp256k1*.S` for timing side-channels, nonce reuse, and key-wiping gaps.
4. **Days 12-14 (Cross-Arch & Storage):** Audit `port/osx/*.S` ABI/parity against x86-64 (`scripts/arch_parity_audit.py`), `undo_store.h` v3 reorg edge cases, and report findings per [`SECURITY.md`](../../SECURITY.md).
