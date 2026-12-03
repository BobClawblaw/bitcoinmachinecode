#!/bin/bash -eu
# Google OSS-Fuzz build script for Bitcoin Machine Code (bmc)
cd "$SRC/bmc"

# Build all 11 libFuzzer targets using OSS-Fuzz compiler & sanitizer flags
make -C fuzz \
  CC="$CC" \
  CXX="$CXX" \
  LIBFUZZER_FLAGS="$LIB_FUZZING_ENGINE" \
  EXTRA_CFLAGS="$CFLAGS" \
  oss-fuzz

for t in lf_tx_asm lf_script_asm lf_cons_asm lf_rpc_json lf_rpc_http \
         lf_miniscript lf_psbt_descriptor lf_p2p_cmpct_asm \
         lf_wallet_coinsel lf_wallet_crypter lf_undo_v3; do
  if [ -x "fuzz/$t" ]; then
    cp "fuzz/$t" "$OUT/${t#lf_}"
  fi
done
