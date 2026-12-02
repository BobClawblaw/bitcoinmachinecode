#!/bin/bash -eu
# Google OSS-Fuzz build script for Bitcoin Machine Code (bmc)
cd "$SRC/bmc"

# Assemble x86-64 NASM modules and build libFuzzer harnesses into $OUT
make -C asm asm
make -C fuzz \
  CC="$CC" \
  CXX="$CXX" \
  LIBFUZZER_FLAGS="$LIB_FUZZING_ENGINE" \
  EXTRA_CFLAGS="$CFLAGS" \
  fuzz_tx_asm \
  fuzz_script_asm \
  fuzz_cons_asm \
  fuzz_rpc_json \
  fuzz_miniscript \
  fuzz_psbt_descriptor \
  fuzz_p2p_cmpct_asm \
  fuzz_wallet_coinsel

for t in fuzz_tx_asm fuzz_script_asm fuzz_cons_asm fuzz_rpc_json \
         fuzz_miniscript fuzz_psbt_descriptor fuzz_p2p_cmpct_asm fuzz_wallet_coinsel; do
  if [ -x "fuzz/$t" ]; then
    cp "fuzz/$t" "$OUT/$t"
  fi
done
