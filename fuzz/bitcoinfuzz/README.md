# `bitcoinfuzz` Differential Module for Bitcoin Machine Code (`bmc`)

Drop-in `bitcoinfuzz::BaseModule` adapter exposing `bmc`'s native x86-64/ARM64 assembly and C implementations to Bitcoin's community cross-implementation differential fuzzer ([bitcoinfuzz](https://github.com/bitcoinfuzz/bitcoinfuzz)).

## Exposed Differential Targets

| Target | `bmc` Entry Point | Implementation |
|---|---|---|
| `script_eval` | `script_eval()` | Hand-written x86-64 NASM (`asm/bitcoin_interp.asm`) / AArch64 (`port/osx/bitcoin_interp.S`) |
| `descriptor_parse` | `descr_parse()` / `descr_to_string()` | Output Script Descriptors (`asm/descriptor.c`) |
| `miniscript_parse` | `ms_parse()` | Miniscript compiler/analyzer (`asm/miniscript.c`) |
| `address_parse` | `wallet_validate_address_ex()` | Base58Check + Bech32/Bech32m (`asm/wallet_core.c`, `asm/bech32.asm`) |
| `psbt_parse` | `psbt_update_bytes_from_descs()` | BIP174/BIP371 PSBT parser (`asm/psbt_update.c`) |
| `transaction_eval` | `tx_parse()` | SegWit/legacy transaction splitter (`asm/bitcoin_tx.asm`) |

## Building with `bitcoinfuzz`

1. Build `bmc` objects: `make -C asm asm descriptor.o miniscript.o psbt_update.o wallet_core.o`
2. Add `fuzz/bitcoinfuzz` as a module directory in `bitcoinfuzz/modules/bmc/` and link against `bmc`'s `.o` archive.
3. For standalone compile verification without `bitcoinfuzz` headers:
   ```sh
   c++ -std=c++20 -DBITCOINFUZZ_STANDALONE -Iasm -c fuzz/bitcoinfuzz/bmc_module.cpp -o /tmp/bmc_module.o
   ```
