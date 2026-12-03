# Contributing to Bitcoin Machine Code (`bmc`)

Thank you for contributing to Bitcoin Machine Code (`bmc`). Because `bmc` is a clean-room Bitcoin validating node and custody wallet written in assembly, C, and Rust, every pull request must meet strict correctness, security, and cross-platform parity standards.

## Mandatory Local Checks Before Opening a PR

### 1. Static Auditors & Version Hygiene (Linux x86-64)
```sh
python3 scripts/gen_consensus_inc.py --check
python3 scripts/arm64_abi_audit.py --check
python3 scripts/abi_stack_audit.py --asmdir asm --external-only --check
python3 scripts/abi_callee_saved_audit.py --asmdir asm --check
python3 scripts/makefile_prereq_audit.py --check
python3 scripts/makefile_runlist_audit.py
python3 scripts/makefile_header_audit.py --asmdir asm --check
python3 scripts/makefile_link_audit.py --asmdir asm --check
python3 scripts/cursor_audit.py
python3 scripts/arch_parity_audit.py
python3 scripts/log_literal_len_check.py
python3 scripts/version_sync_check.py
```

### 2. Full Test, Sanitizer, Fuzz & Constant-Time Gates
```sh
make -C asm san-check
make -C asm -j"$(nproc)" test
make -C fuzz replay smoke ctgrind
bash scripts/repro_build.sh
```

### 3. Desktop GUI (`gui/`)
```sh
cd gui
RUSTFLAGS="-D warnings" cargo test --locked
RUSTFLAGS="-D warnings" cargo build --release --locked
```

### 4. Dual-ISA & Cross-Platform Parity
- Any change to x86-64 assembly (`asm/*.asm`) that exports C-referenced symbols or modifies consensus/crypto behavior **must** be mirrored in Apple Silicon ARM64 (`port/osx/*.S`) and pass `scripts/arch_parity_audit.py` and `scripts/arm64_abi_audit.py`.
- All C code must compile cleanly under `-Wall -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=2` on Linux GCC, macOS Clang (Apple Silicon), and Windows LLVM/Clang (LLP64 where `sizeof(long) == 4`).
- Untrusted network, RPC, PSBT, and storage parsers must use `asm/bmc_cursor.h` (never raw `p + len > end` pointer addition) and pass `scripts/cursor_audit.py`.
- Secret-handling crypto paths must use `secure_zero()` / `bmc_secmem.h`, have zero secret-dependent branches or table lookups, and pass Valgrind `make -C fuzz ctgrind`.

## Security Reports
Do not submit security vulnerabilities as public issues or PRs. Follow [`SECURITY.md`](SECURITY.md).
