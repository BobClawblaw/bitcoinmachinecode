# `bmc-gui` — Native Cross-Platform Desktop Wallet & Node GUI

Pure native Rust (`egui`/`eframe`) desktop application for **Bitcoin Machine Code (`bmcbitcoind`)** — zero WebView, zero Electron, zero JavaScript runtime, compiling to a single native binary on **macOS Apple Silicon**, **Linux x86-64**, and **Windows x86-64**.

## Design & Security Posture

- **Watch-Only + Hardware Signer (PSBT / HWI) First:** Create a watch-only wallet, import output descriptors (`wpkh(...)`, `tr(...)`, `sh(wpkh(...))`, `pkh(...)`), build unsigned PSBTs with Coin Control and live `estimatesmartfee` rates, verify receive addresses on your hardware device screen (`walletdisplayaddress`), sign via USB hardware wallet (`-signer=hwi` -> `signtx`) or air-gapped `.psbt` / QR code, dry-run (`testmempoolaccept`), and broadcast (`sendrawtransaction`).
- **Standard BIP44/49/84/86 Interoperability:** Paired with `bmc`'s standard `m/<purpose>'/<coin>'/0'/<change>/<i>` derivation, non-reusing receive/change address indexing (`wallet.idx`), live tip-following/reorg-safe wallet scanner (`BMCWSCN5`), and mempool unconfirmed balance awareness.
- **Hot Wallet Support (Experimental):** Supports encrypted hot HD wallets (`encryptwallet`, timed `walletpassphrase`, `walletlock`, `backupwallet`, direct send with confirmation modal, and RBF `bumpfee`) with clear mainnet safety warnings.

## Build & Run

Requires Rust (`rustc` / `cargo` 1.78+).

```sh
# Build release binary
cd gui
cargo build --release

# Run against a local bmcbitcoind (auto-reads <datadir>/<chain>/.cookie)
./target/release/bmc-gui --datadir=/path/to/datadir --signet

# Or connect to a remote node over an SSH tunnel / LAN with RPC credentials
./target/release/bmc-gui --rpchost=127.0.0.1 --rpcport=8332 --rpcuser=alice --rpcpassword=secret
```

### Platform Notes
- **macOS (Apple Silicon / Intel):** Builds out of the box with Xcode Command Line Tools (`cargo build --release`).
- **Linux (x86-64 / ARM64):** Install native GUI dev headers (`sudo apt install libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libxkbcommon-dev libgtk-3-dev`).
- **Windows (x86-64):** Builds natively with MSVC or GNU Rust toolchain (`cargo build --release`).

## Running Unit Tests

```sh
cd gui && cargo test
```
