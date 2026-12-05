# Bitcoin Machine Code

[![Bitcoin Machine Code](site/assets/social-card.png)](https://bobclawblaw.github.io/bitcoinmachinecode/)

> **Release Candidate [`v0.9.0-rc1`](https://github.com/BobClawblaw/bitcoinmachinecode/releases/tag/v0.9.0-rc1)** (Core `v32.1` parity, `BMCWENC3` Argon2id AEAD + RFC 6979/BIP340/MuSig2/PSBT/HWI custody hardening, `libbitcoinkernel` across Linux/macOS/Windows, CRC32C storage integrity, Landlock/seccomp + macOS/Windows parity, Valgrind `ctgrind_custody`, SLSA + SBOM + reproducible builds) &nbsp;|&nbsp; **Docs:** https://bobclawblaw.github.io/bitcoinmachinecode/ &nbsp;|&nbsp; **Desktop GUI:** [screenshots & guide](https://bobclawblaw.github.io/bitcoinmachinecode/gui.html) &nbsp;|&nbsp; **Continuous Fuzzing (`2.98T+`):** [live ledger](https://bobclawblaw.github.io/bitcoinmachinecode/fuzzing.html) &nbsp;|&nbsp; **Security:** [`SECURITY.md`](SECURITY.md) &nbsp;|&nbsp; **Governance:** [`GOVERNANCE.md`](GOVERNANCE.md) &nbsp;|&nbsp; **Audit Scope:** [`AUDIT_SCOPE.md`](docs/audits/AUDIT_SCOPE.md)

Bitcoin Machine Code (`bmc`) is an independent, from-scratch validating Bitcoin node written in hand-authored assembly (x86-64 NASM + Apple Silicon AArch64) with a shared C orchestration layer and a native Rust desktop GUI (`bmc-gui`, `egui`/`eframe`, zero Electron/WebView).

It runs natively on **Linux x86-64**, **macOS Apple Silicon (arm64)**, and **Windows 10/11 x86-64** (via an in-tree Win32/NT syscall layer with full 64-bit ASLR/CET, no WSL or Cygwin). Every line of assembly and C in this repository is AI-authored.

> **Status: v0.9.0-rc1 pre-1.0 release candidate (pending independent external human audits & 90-day mainnet soak).**
> All internal custody, consensus, storage, network, GUI, platform parity, Valgrind `ctgrind_custody`, and 4-suite formal verification (Z3, CBMC, TLC2, angr) workstreams are complete and verified across Linux x86-64, macOS ARM64, and Windows x64.
> **It has not yet completed independent external human security audits or its 90-day mainnet soak** (see [`GOVERNANCE.md`](GOVERNANCE.md) and [`docs/audits/AUDIT_SCOPE.md`](docs/audits/AUDIT_SCOPE.md)). Do not custody significant mainnet funds until `v1.0.0` is tagged with published external audit reports. For production custody today, run [Bitcoin Core](https://bitcoincore.org).

[![bmc-gui Native Desktop Wallet & Node Console](site/assets/gui-overview.png)](https://bobclawblaw.github.io/bitcoinmachinecode/gui.html)
*Native Rust desktop GUI (`bmc-gui`, ~4.8 MB stripped): Watch-Only + Hardware Signer (PSBT/HWI), Coin Control, BIP21 QR codes, and `bmcbitcoind`-only RPC enforcement. [See all 6 screens &rarr;](https://bobclawblaw.github.io/bitcoinmachinecode/gui.html)*

---

## At a Glance (`v0.9.0-rc1` vs Bitcoin Core `v32.1`)

Measured head-to-head on identical hardware (Ryzen 9 9950X3D, 16 cores, 123 GiB RAM, NVMe, `dbcache=8192`, `txindex` + `coinstatsindex` + `blockfilterindex`). Full report: [`CORE32_VS_BMC_V030_2026-11-30.md`](docs/reports/CORE32_VS_BMC_V030_2026-11-30.md).

| Metric | `bmc` (`v0.9.0-rc1`) | Bitcoin Core `v32.1` | Notes |
|---|---|---|---|
| **Mainnet IBD (all indexes ready)** | **5h 09m 54s** (`3h 17m` peak P2P) | 9h 44m 01s | **1.88x - 3.0x faster**, identical MuHash3072 at height `978,196` |
| **Total IBD CPU time** | **5h 44m 40s** | 13h 13m 42s | **2.30x less CPU** |
| **Steady-state PSS (post-sync)** | **9.75 GB** | 23.67 GB | **2.43x lower RAM** (`bmc.lsmmaxmapmb=auto` bounds IBD PSS) |
| **UTXO set / 3-index disk** | **13.0 GiB** / **~891 GiB** | 14.1 GiB / 891 GiB | Custom LSM store + `UNDO_TAG_V3` (-59.52% `rev*.dat` -> Core parity) |
| **Sustained RPC (32 workers, 0 err)** | **14,288 RPS** `getpeerinfo`, **5,890 RPS** `getblock` | 11,820 / 4,141 RPS | `bmc` max latency **<= 17.28 ms** vs Core 8-11s spikes |
| **`getchaintips` (32 workers)** | **14,979 RPS** (`5.59 ms` p99) | 9.7 RPS (`11,070 ms` p99) | **1,544x throughput** |
| **1-core secp256k1 verify** | **20.2 us** ECDSA / **22.3 us** BIP340 | 21.0 us / 22.0 us | Hand-written x86-64 asm (safegcd + GLV) |
| **Runtime dependencies** | **None** | LevelDB, libevent, SQLite, libzmq, Qt | Optional `dlopen()` of Core's `libbitcoinkernel.so` |

---

## Key Capabilities

### Consensus & Verification
- **Full Bitcoin rules:** Legacy, P2SH, SegWit v0 (BIP141/143/144), Taproot/Tapscript (BIP340/341/342), BIP30, CSV/CLTV/NULLDUMMY, `MAX_MONEY`, and `nBits`/BIP94 rules. Script flags are auto-generated directly from Bitcoin Core (`validation/gen_script_flags.py`).
- **MuHash3072 UTXO parity:** Matches Bitcoin Core `v32.1` entry-for-entry (`gettxoutsetinfo muhash` at height `978,196`). A full `assumevalid=0` sync from genesis completed in 8h 0m with identical per-height MuHash digests.
- **Optional `libbitcoinkernel` mode:** `--consensus-engine=bmc|dual|kernel` dynamically loads Bitcoin Core `v32.1`'s `libbitcoinkernel` (`.so` / `.dylib` / `.dll` via `dlopen()`/`LoadLibraryA`, verified across **200,000 real mainnet blocks**, 0 divergences, halting immediately on any mismatch).
- **Sandboxing, CFI & continuous fuzzing:** Linux Landlock LSM + `seccomp-bpf` + `RLIMIT_CORE=0` per-worker sandboxing, macOS `PT_DENY_ATTACH`, Windows 64-bit ASLR (`/dynamicbase /highentropyva /cetcompat /nxcompat`) + Win32 DACLs/mitigations & job objects, hardware CFI (`-fcf-protection=full` / `-mbranch-protection=standard`), 44-parser cursor audit, 189/194 x86-64 vs ARM64 symbol parity gate, dual-ISA fuzzing (**2.98T** executions, 0 crashes; continuous runners paused 2026-12-05 for resource reallocation), Valgrind `ctgrind_secp256k1` + `ctgrind_custody` (0 errors across the custody crypto stack), and 4-suite formal proofs (Z3 CT, CBMC, arithmetic, TLC2).

### Storage, IBD & Zero-Delay Indexes
- **Parallel headers-first IBD:** Probes 4 peers for headers, then runs 10 chunk workers (16-block chunks inside Core's 1,024-block window) with Core's 2s-to-64s stall clock. A single committer writes `blk*.dat` strictly in height order (zero holes).
- **Custom LSM UTXO store:** Bounded anonymous-memory memtable (`dbcache`), forked async flushes, Bloom-filtered sorted runs, leveled compaction, Castagnoli CRC32C (`CRC3`/`CRC4`) integrity, fail-closed WAL reload, proactive `ENOSPC` / continuous `-prune` protection, and macOS 8-thread mmap parity.
- **Txid-free compact v3 undo & auto-bounded PSS:** Packed `rev*.dat` uses `UNDO_TAG_V3` with CRC32C integrity (`bmc.compactundo=2`, **-59.52%** measured across 13.5M real mainnet inputs -> `~109.7 GB` parity with Core's `110 GB`; transparently reads v1/v2/v3), plus auto-bounded IBD PSS (`bmc.lsmmaxmapmb=auto`).
- **All 5 indexes built during IBD:** `txindex`, `txospenderindex`, `coinstatsindex`, `blockfilterindex`, and native `addrindex` build asynchronously as sorted runs via `posix_spawn()`. When IBD hits tip, every index is already ready.

### Mempool, P2P & Privacy Networks
- **Core `v32.1` cluster mempool:** Enforces `limitclustercount=64`, `limitclustersize=101 kvB`, optimal cluster linearization, unconditional full RBF with feerate-diagram checks, TRUC (BIP431 v3), ephemeral dust, `submitpackage`, and 1p1c relay.
- **Block-policy fee estimator:** Direct port of Core's 3-horizon, 237-bucket `CBlockPolicyEstimator` with atomic `fee_estimates.dat` persistence.
- **Modern P2P:** BIP324 v2 encrypted transport (default on), BIP152 compact blocks (send + receive with witness-commitment verification), BIP155 `addrv2`, BIP157/158 compact filter serving, BIP339 `wtxidrelay`, and `feefilter`.
- **Anonymity networks:** Dual-stack IPv4/IPv6, Tor v3 onion services (SAFECOOKIE/HASHEDPASSWORD + per-connection `proxyrandomize` stream isolation), I2P SAM 3.1, and CJDNS (`fc00::/8`).

### RPC, Esplora, ZMQ & Wallet
- **162 Core JSON-RPC methods + REST:** Embedded multi-lane HTTP/1.1 keep-alive RPC server (`FAST` / `NOLOCK` / `EXCL`), `.cookie` / `rpcauth` / `rpcwhitelist`, per-method `help <cmd>`, and Core's 14 `/rest/*` routes (`rest=1`).
- **Native Esplora facade:** Enable `bmc.esploraport=3002` with `txindex`, `txospenderindex`, and `addrindex` to point an unpatched `mempool.space` backend directly at `bmcbitcoind` without `electrs` ([`docs/MEMPOOL_SPACE.md`](docs/MEMPOOL_SPACE.md)).
- **Zero-dependency ZMQ:** Native ZMTP 3.1 PUB server (no `libzmq`) publishing `hashblock`, `hashtx`, `rawblock`, `rawtx` (including block-connected txs for LND/CLN), and `sequence`, plus `blocknotify`/`startupnotify` hooks.
- **HD Wallet, Descriptors, Miniscript & MuSig2:** BIP32/BIP39 multi-wallet with `BMCWENC3` RFC 9106 **Argon2id (64 MiB)** + RFC 8439 ChaCha20-Poly1305 AEAD encryption, `mlock`/`MADV_DONTDUMP` secret memory locking, BIP329 JSONL labels (`exportlabels`/`importlabels`), full descriptors + iterative Miniscript, BIP327 MuSig2, PSBT v0/v2, and external HWI signers (`signer=`).
- **Chains:** `main`, `testnet4`, `signet` (public or custom `signetchallenge`), and `regtest`. Legacy `testnet3` is explicitly refused.

---

## Requirements & Build

### Prerequisites
- **Linux x86-64:** `nasm`, `gcc`, GNU `ld`, `make`, `python3`.
- **macOS Apple Silicon (arm64):** Apple `clang` (`cc -arch arm64`), `python3` (no NASM or GNU tools needed).
- **Windows 10/11 x86-64:** LLVM/`clang` (`lld-link`), `nasm`, Windows SDK import libs, `python3`, Git for Windows.
- **Hardware:** ~1 TB disk for a full archival mainnet node (a few GB if pruned), several GB RAM.
- **Optional:** `tor`, `i2pd`, `cjdroute`, or CUDA for `asm/cuda/` batch hashing.

### Build on Linux x86-64

```sh
cd asm
make daemon/bmcbitcoind    # builds bmcbitcoind, bmc_cli, bmc_rpcd, wallet_cli, archive tools
make test                  # 12 static audits + ASan/UBSan + full 505-command test gate
```

Deterministic builds are verified in CI via `flake.nix` and `scripts/repro_build.sh`. Key static audits run inside `make test`:

| Audit | What It Checks |
|---|---|
| `abi-check` / `callee-saved-check` / `arm64-abi-check` | SysV 16-byte stack alignment, callee-saved regs, and AArch64 ABI across both assembly backends |
| `arch-parity-check` | Enforces 1:1 symbol parity between shared x86-64 NASM and macOS ARM64 exports (189/194 matched, 5 shared-C, 0 missing) |
| `cursor-audit` | Enforces checked `bmc_cursor.h` bounds across 44 untrusted binary C parsers |
| `prereq-check` / `header-check` / `link-check` | Complete Makefile dependencies, modular headers, and symbol resolution |
| `runlist-check` / `gate-log-check` | Confirms all 496 gated test sources (505 commands) executed and exited 0 |

### Build on macOS Apple Silicon (arm64)

Every x86-64 assembly module has an AArch64 Mach-O counterpart in `port/osx/` exporting the exact same C ABI symbols, compiled with `-Wall -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=2` and Darwin `F_FULLFSYNC` durability barriers.

```sh
port/osx/build_daemon.sh        # bmcbitcoind + tools into port/osx/daemon_out/
port/osx/build_wallet_cli.sh    # bmc_wallet_cli
port/osx/run_tests.sh           # full native arm64 gate (0 FAIL)
```

See [`port/OSX_STATE.md`](port/OSX_STATE.md) and [`port/osx/BENCHMARKS_OSX.md`](port/osx/BENCHMARKS_OSX.md) for Apple Silicon details.

### Build on Windows x86-64

Reuses the exact Linux x86-64 NASM assembly (`-f win64`) and LLVM-retargeted C over `port/win/winsys/` (native Win32/NT syscall emulation, `fork` included; no WSL or Cygwin).

```bat
python port\win\build.py daemon:bmcbitcoind daemon:bmc_cli daemon:bmc_wallet_cli
python port\win\run_tests.py
port\win\out\bin\bmcbitcoind.exe serve C:\bmc-data
```

See [`port/WIN_STATE.md`](port/WIN_STATE.md) and [`port/WIN_PORT.md`](port/WIN_PORT.md) for Windows port notes.

### Build Desktop GUI (`bmc-gui`, Rust 1.75+)

```sh
cd gui
cargo build --release           # produces ~4.8 MB native binary target/release/bmc-gui
```

Prebuilt binaries for all 3 platforms (including `bmc-gui`, CycloneDX SBOM, SLSA provenance, and `SHA256SUMS.txt`) are published on the [Releases page](https://github.com/BobClawblaw/bitcoinmachinecode/releases/tag/v0.9.0-rc1).

---

## Quick Start

### 1. Create `bitcoin.conf`

```sh
mkdir -p /path/to/datadir
cp config/bitcoin.sample.conf /path/to/datadir/bitcoin.conf
```

The daemon looks for `<datadir>/bitcoin.conf`, `<datadir>/../config/bitcoin.conf`, or `$BITCOIN_CONF`. Keep one shared `bitcoin.conf` at the datadir root (not inside chain subdirectories).

### 2. Run the Node

```sh
asm/daemon/bmcbitcoind serve /path/to/datadir
```

`serve` binds P2P, syncs headers, runs parallel block download + UTXO verification + trailing index builders, and serves JSON-RPC while following the tip. Stop cleanly via `SIGTERM` or `bmc_cli stop`.

### 3. Query via JSON-RPC

Cookie auth (`<datadir>/<chain>/.cookie`, mode `0600`) is enabled by default. Use `bmc_cli`, `bitcoin-cli`, or `curl`:

```sh
asm/daemon/bmc_cli -datadir=/path/to/datadir getblockchaininfo
asm/daemon/bmc_cli -datadir=/path/to/datadir -signet getblockcount

curl --user "$(cat /path/to/datadir/main/.cookie)" \
     --data '{"jsonrpc":"2.0","id":1,"method":"getblockcount","params":[]}' \
     http://127.0.0.1:8332/
```

### Datadir Layout

```text
<datadir>/
  bitcoin.conf                 shared config (optional)
  main/                        one directory per chain: main, testnet4, signet, regtest
    blk*.dat rev*.dat index.dat headers.dat chainwork.dat
    utxo.dat utxo_run_*.dat utxo_manifest.dat
    txindex.* txospender.* addr_hist.* bfilters.* coinstats.*
    peers2.dat mempool.dat fee_estimates.dat .cookie debug.log
    bmcwallet.enc              BMCWENC3 Argon2id (64 MiB) + ChaCha20-Poly1305 AEAD encrypted wallet
```

### Minimal `systemd` Unit

```ini
[Unit]
Description=Bitcoin Machine Code daemon
After=network-online.target

[Service]
User=bitcoin
WorkingDirectory=/path/to/repo/asm
ExecStart=/path/to/repo/asm/daemon/bmcbitcoind serve /path/to/datadir
Restart=on-failure
KillSignal=SIGTERM
TimeoutStopSec=300

[Install]
WantedBy=multi-user.target
```

For Tor onion service creation, grant read access to Tor's control cookie (e.g. `SupplementaryGroups=debian-tor`). Log rotation template: [`config/logrotate-bmc.conf`](config/logrotate-bmc.conf).

---

## Configuration Reference

[`config/bitcoin.sample.conf`](config/bitcoin.sample.conf) documents every key at its default value. Keys follow Bitcoin Core names and units; invalid or unimplemented keys are logged clearly at startup.

| Key | Default | Meaning |
|---|---|---|
| `chain` / `signet` / `testnet4` / `regtest` | `main` | Network selection (legacy `testnet3` is refused) |
| `signetchallenge` | public signet | Custom BIP325 signet challenge (derives network magic) |
| `listen` / `port` / `bind` | `1` / default / all | Dual-stack IPv4 + IPv6 P2P listener (`8333` main, `48333` testnet4, `38333` signet) |
| `connect` / `addnode` / `seednode` / `dnsseed` | none / none / none / `1` | Outbound peer selection (`connect=` disables discovery) |
| `proxy` / `onion` / `proxyrandomize` | none / `proxy` / `1` | SOCKS5 proxy + per-connection Tor circuit isolation |
| `torcontrol` / `torpassword` / `listenonion` | `127.0.0.1:9051` / none / `1` | Ephemeral Tor v3 onion service (SAFECOOKIE / HASHEDPASSWORD) |
| `i2psam` / `i2pacceptincoming` / `cjdnsreachable` | none / `1` / `0` | I2P SAM 3.1 bridge and CJDNS `fc00::/8` routing |
| `onlynet` / `v2transport` / `asmap` | all / `1` / none | Network restrictions, BIP324 v2 transport, ASMap bucketing |
| `rpcport` / `rpcbind` / `rpcallowip` | default / loopback | JSON-RPC listener (`rpcbind` requires `rpcallowip`, as in Core) |
| `rpcauth` / `rpcwhitelist` / `rpcthreads` | `.cookie` / none / `4` | Auth credentials, per-user whitelists, and worker threads |
| `maxmempool` / `mempoolexpiry` / `persistmempool` | `300` MiB / `336` h / `1` | Shared mempool budget, expiry, and `mempool.dat` persistence |
| `limitclustercount` / `limitclustersize` | `64` / `101` kvB | Core `v32.1` cluster mempool limits |
| `dbcache` / `par` / `prune` | `450` MiB / `0` (auto) / `0` | UTXO memtable budget, script threads, pruning (`0`, `1`, `>=550` MiB) |
| `txindex` / `txospenderindex` / `coinstatsindex` | `0` | Optional sorted-run indexes built during IBD |
| `blockfilterindex` / `addrindex` | `0` | BIP158 filters and native address history (set `addrindex=1` before sync) |
| `rest` / `bmc.esploraport` / `bmc.esplorabind` | `0` / `0` / `127.0.0.1` | Core `/rest/*` routes and Esplora facade (keep loopback-bound) |
| `zmqpub*` / `*notify` | none | Native ZMTP 3.1 publishers (`tcp://*` refused) and sanitized shell hooks |
| `signer` / `walletdir` / `disablewallet` | none / chain dir / `0` | External HWI signer command, wallet path, or wallet disable |
| `bmc.consensusengine` / `bmc.kernellib` / `bmc.kernelhalt` | `bmc` / auto / `1` | `bmc`, `dual` (shadow Core `libbitcoinkernel`), or `kernel` primary mode |
| `bmc.compactundo` | `2` (default) | Txid-free Core-compressed v3 undo with CRC32C (`-59.52%` on real mainnet; `1` = v2, `0` = legacy v1) |
| `bmc.sandbox` | `1` (default) | OS process sandboxing (Linux Landlock + `seccomp-bpf` + `RLIMIT_CORE=0`, macOS `PT_DENY_ATTACH`, Windows mitigations; `0` disables for debugging) |
| `bmc.asyncflush` / `bmc.memtableanon` | `1` / `1` | Forked async UTXO flush and anonymous huge-page memtable |
| `bmc.lsmreads` / `bmc.lsmmaxmapmb` / `bmc.dropappends` | `mmap` / `auto` / `0` | Low-PSS `pread` cache mode, auto-bounded mmap PSS cap (25% RAM, `0` = unbounded), and page-cache drop |
| `bmc.benchlog` / `bmc.indexrunblocks` | `0` / `20000` | Per-stage timing logs and index sorted-run block interval |

Wire identity: user agent `/BitcoinMachineCode:0.9.0/`, protocol version `70016` (`asm/version.inc`).

---

## Intentional Differences from Bitcoin Core

Full list in [`docs/FEATURE_GAPS.md`](docs/FEATURE_GAPS.md) and [`docs/CORE_DIVERGENCES.md`](docs/CORE_DIVERGENCES.md):

- **Binary & file names:** Ships `bmcbitcoind`, `bmc_cli`, `bmc_rpcd`, `bmc-gui`, and `bmcbitcoind.pid` so `bmc` and Bitcoin Core can run side-by-side on the same host without collisions.
- **Datadir format:** Custom monotonic `blk*.dat` archive and custom LSM UTXO store (not interchangeable with Core datadirs). Use `reindex=1` or `reindex-chainstate=1` to rebuild.
- **Wallet format:** Uses `BMCWENC3` RFC 9106 Argon2id (64 MiB) + ChaCha20-Poly1305 AEAD files rather than Core's SQLite `wallet.dat`; interoperates via BIP39, output descriptors, BIP329 JSONL labels (`exportlabels`/`importlabels`), and PSBT v0/v2.
- **`gettxoutsetinfo`:** Defaults to `muhash` (via `coinstatsindex`); `hash_serialized_3` is explicitly refused.
- **`loadtxoutset`:** Cryptographically and structurally verifies Core H2TXOUT v2 snapshots and streams decompressed coins (`sl_import_snapshot`); live background dual-chainstate activation remains gated on full validation from genesis.
- **Mempool eviction:** `TrimToSize` evicts by lowest-feerate leaf inward (block template assembly uses whole optimal linearization chunks).
- **Omitted features:** Legacy `testnet3`, UPnP/NAT-PMP, BIP37 bloom filters, Erlay reconciliation rounds (`sendtxrcncl` negotiation only), and persistent RPC `settings.json`. Unimplemented options log an explicit notice at startup.

---

## Security Audits & Verification History

- **2026-10-23 Review & Formal Proofs:** Fixed 9 HIGH (5 consensus), 18 MEDIUM, and 36 LOW findings alongside initial Z3/CBMC/TLC2/angr formal verification ([`docs/history/2026-10-23-the-review/`](docs/history/2026-10-23-the-review/)).
- **2026-11-27 Full 8-Track Code Audit:** Audited ~363k LOC across 258 files; remediated **15/15 CRITICAL**, **21/21 HIGH**, and **12 MEDIUM** findings across Linux x86-64, macOS ARM64, and CUDA ([`docs/audits/REMEDIATION_REPORT_2026-11-27.md`](docs/audits/REMEDIATION_REPORT_2026-11-27.md)).
- **2026-12-02 `v0.6.0` - `v0.9.0-rc1` Custody, Platform Parity & Release Hardening:** Hardened hot/hardware custody (RFC 6979 ECDSA, hedged BIP340, MuSig2 nonce zeroing, `bmc_csprng.h`, `bmc_secmem.h`, BIP174 `non_witness_utxo` checks, atomic `BMCWBAK1` backups, per-wallet `BMCWENC3`), cross-platform `libbitcoinkernel` + Castagnoli CRC32C storage + Landlock/`seccomp-bpf`, macOS `PT_DENY_ATTACH` & 8-thread mmap parity, Windows 64-bit ASLR/CET (0 `ADDR32` relocations) + Win32 DACLs, Valgrind `ctgrind_custody` (catching and fixing 4 constant-time leaks; 0 errors/0 contexts), expanded CBMC (`P-WCRYPT`, `P-UNDOV3`) + Z3 `SC-RANGE` + TLA+ `StorageReorgEnospc.tla`, and 3-platform reproducible release CI ([`docs/releases/v0.9.0-rc1.md`](docs/releases/v0.9.0-rc1.md)).
- **2026-11-29 Formal Re-Verification:** Re-verified all 4 formal suites against `v0.2.1+`, caught and fixed 2 real wallet/PSBT bugs (`FV-2026-11-29-01/02`), and removed the final CT branch exemption ([`docs/audits/FORMAL_VERIFICATION_2026-11-29.md`](docs/audits/FORMAL_VERIFICATION_2026-11-29.md)).
- **Dual-ISA Continuous Fuzzing (Temporarily Paused 2026-12-05):** Logged **2.98T** combined executions (**289.39B** in-process Bitcoin Core v32.1 differential checks, 0 crashes/mismatches) across 21 Linux x86-64 `libFuzzer`/differential targets + 9 macOS Apple Silicon AArch64 targets with Valgrind `ctgrind_secp256k1` + `ctgrind_custody` constant-time checks. Continuous host runners are temporarily paused as of `2026-12-05` while compute resources are allocated to other projects; CI replay, smoke, and `ctgrind` gates remain active ([`docs/audits/FUZZING_ATTESTATION.md`](docs/audits/FUZZING_ATTESTATION.md)).

---

## Documentation Map

| Document | Contents |
|---|---|
| [GitHub Pages Docs](https://bobclawblaw.github.io/bitcoinmachinecode/) | Browsable web docs: architecture, Core parity, benchmarks, fuzzing ledger, and interactive audit table |
| [`docs/releases/v0.9.0-rc1.md`](docs/releases/v0.9.0-rc1.md) | `v0.9.0-rc1` release candidate notes: `v0.6.0` custody, `v0.7.0` consensus/storage/network/sandbox, `v0.8.0` GUI/platform/fuzz/`ctgrind_custody`/formal, and `v0.9.0-rc1` reproducible supply chain |
| [`docs/audits/AUDIT_SCOPE.md`](docs/audits/AUDIT_SCOPE.md) | External security auditor guide mapping the 109-file (90,364 LOC) custody, consensus, storage, GUI, and platform attack surface |
| [`GOVERNANCE.md`](GOVERNANCE.md) / [`CONTRIBUTING.md`](CONTRIBUTING.md) | Release signing quorum policy, binary compatibility matrix, `v1.0.0` promotion criteria, and contributor gates |
| [`docs/releases/v0.5.0.md`](docs/releases/v0.5.0.md) | `v0.5.0` release notes: sandboxing/CFI, `UNDO_TAG_V3`, `BMCWENC3` Argon2id, 200k kernel blocks, SBOM/SLSA, 189/189 arch-parity gate |
| [`docs/audits/REMEDIATION_REPORT_2026-11-27.md`](docs/audits/REMEDIATION_REPORT_2026-11-27.md) | 2026-11-27 full code audit remediation ledger |
| [`docs/audits/FORMAL_VERIFICATION_2026-11-29.md`](docs/audits/FORMAL_VERIFICATION_2026-11-29.md) | 4-suite formal verification attestation (Z3 CT, CBMC, arithmetic, TLC2) |
| [`docs/audits/FUZZING_ATTESTATION.md`](docs/audits/FUZZING_ATTESTATION.md) | Daily updated dual-ISA fuzzing ledger & bug history |
| [`docs/reports/CORE32_VS_BMC_V030_2026-11-30.md`](docs/reports/CORE32_VS_BMC_V030_2026-11-30.md) | Head-to-head mainnet IBD and 32-worker RPC benchmarks vs Core `v32.1` |
| [`docs/OPERATIONS.md`](docs/OPERATIONS.md) | Running, configuring, monitoring, upgrading, and recovering the node |
| [`docs/RPC_LIVE_NODE.md`](docs/RPC_LIVE_NODE.md) | Embedded JSON-RPC architecture and method notes |
| [`docs/MEMPOOL_SPACE.md`](docs/MEMPOOL_SPACE.md) | Running unpatched `mempool.space` against `bmcbitcoind` via Esplora |
| [`docs/ENGINEERING.md`](docs/ENGINEERING.md) | Internals, on-disk formats, binaries, and validation gates |
| [`docs/FEATURE_GAPS.md`](docs/FEATURE_GAPS.md) | Detailed comparison of implemented and omitted Bitcoin Core features |
| [`port/OSX_STATE.md`](port/OSX_STATE.md) / [`port/WIN_STATE.md`](port/WIN_STATE.md) | macOS Apple Silicon and Windows x86-64 port status |
| [`SECURITY.md`](SECURITY.md) | Vulnerability disclosure policy |
| [`docs/README.md`](docs/README.md) | Full index of `docs/`, `worklog/`, and `validation/` |
