# fuzz/Makefile -- Assembly-native & C adversarial fuzzing suite for bmc.
#
# Supports:
#   make all          Build all 6 standalone guard-paged asm + C ASan/UBSan fuzzers
#   make replay       Deterministic corpus replay across all targets (CI gate)
#   make smoke        Short adversarial mutation campaign (25,000 execs/target)
#   make diff-inproc  Build in-process Bitcoin Core v31.1 differential fuzzer (Linux)
#   make libfuzzer    Build Clang libFuzzer targets (-fsanitize=fuzzer,address,undefined)
#   make clean        Remove built fuzz binaries

UNAME_S := $(shell uname -s)
CC ?= cc
CXX ?= g++
SAN_FLAGS ?= -fsanitize=address,undefined -fno-omit-frame-pointer
BASE_CFLAGS := -O2 -g -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare -I. -I../asm

ifeq ($(UNAME_S),Darwin)
  OBJ_DIR := ../port/osx/daemon_out
  NOPIE :=
  TX_OBJS     := $(OBJ_DIR)/px_bitcoin_tx.o $(OBJ_DIR)/px_bitcoin_hash.o $(OBJ_DIR)/px_sha256.o
  CONS_OBJS   := $(OBJ_DIR)/px_bitcoin_cons.o $(OBJ_DIR)/px_bitcoin_tx.o \
                 $(OBJ_DIR)/px_bitcoin_hash.o $(OBJ_DIR)/px_sha256.o
  INTERP_OBJS := $(OBJ_DIR)/px_bitcoin_interp.o $(OBJ_DIR)/px_tls_bitcoin_interp.o \
                 $(OBJ_DIR)/px_bitcoin_scriptcodec.o $(OBJ_DIR)/px_tls_bitcoin_scriptcodec.o \
                 $(OBJ_DIR)/px_sha256.o $(OBJ_DIR)/px_sha1.o $(OBJ_DIR)/px_ripemd160.o \
                 $(OBJ_DIR)/px_bitcoin_hash.o $(OBJ_DIR)/px_bitcoin_sighash.o
  WALLET_OBJS := $(OBJ_DIR)/wallet_core.o $(OBJ_DIR)/px_bech32.o $(OBJ_DIR)/px_bitcoin_addr.o \
                 $(OBJ_DIR)/px_bitcoin_keys.o $(OBJ_DIR)/px_bitcoin_pubkey.o $(OBJ_DIR)/px_bitcoin_hash.o \
                 $(OBJ_DIR)/px_sha256.o $(OBJ_DIR)/px_ripemd160.o $(OBJ_DIR)/px_sha512.o \
                 $(OBJ_DIR)/px_bitcoin_hmac.o $(OBJ_DIR)/px_bitcoin_bip32.o $(OBJ_DIR)/px_bitcoin_bip39.o \
                 $(OBJ_DIR)/px_bitcoin_sighash.o $(OBJ_DIR)/px_bitcoin_utxo.o \
                 $(OBJ_DIR)/px_secp256k1_fe.o $(OBJ_DIR)/px_secp256k1_point.o $(OBJ_DIR)/secp256k1_glv_c.o \
                 $(OBJ_DIR)/px_secp256k1_point_ct.o $(OBJ_DIR)/px_secp256k1_scalar.o \
                 $(OBJ_DIR)/secp256k1_scalar_c.o $(OBJ_DIR)/px_secp256k1_ecdsa.o \
                 $(OBJ_DIR)/px_g_comb_table_data.o $(OBJ_DIR)/px_bitcoin_script.o $(OBJ_DIR)/px_bitcoin_tx.o \
                 $(OBJ_DIR)/bip32_ckdpub.o $(OBJ_DIR)/bitcoin_aes.o \
                 $(OBJ_DIR)/wallet_crypter.o $(OBJ_DIR)/wallet_store.o $(OBJ_DIR)/wallet_bnb.o \
                 $(OBJ_DIR)/wallet_coinsel.o $(OBJ_DIR)/wallet_msgsign.o $(OBJ_DIR)/wallet_pass.o
  MINI_EXTRA  := $(OBJ_DIR)/px_sha256.o $(OBJ_DIR)/px_sha1.o $(OBJ_DIR)/px_ripemd160.o $(OBJ_DIR)/px_bitcoin_hash.o
  LDFLAGS_EXTRA := -lm -lpthread
else
  OBJ_DIR := ../asm
  NOPIE := -no-pie
  TX_OBJS     := $(OBJ_DIR)/bitcoin_tx.o $(OBJ_DIR)/bitcoin_hash.o $(OBJ_DIR)/sha256.o
  CONS_OBJS   := $(OBJ_DIR)/bitcoin_cons.o $(OBJ_DIR)/bitcoin_tx.o $(OBJ_DIR)/bitcoin_hash.o $(OBJ_DIR)/sha256.o
  INTERP_OBJS := $(OBJ_DIR)/bitcoin_interp.o $(OBJ_DIR)/bitcoin_scriptcodec.o \
                 $(OBJ_DIR)/sha256.o $(OBJ_DIR)/sha1.o $(OBJ_DIR)/ripemd160.o \
                 $(OBJ_DIR)/bitcoin_hash.o $(OBJ_DIR)/bitcoin_sighash.o
  WALLET_OBJS := $(OBJ_DIR)/wallet_core.c $(OBJ_DIR)/bip32_ckdpub.c $(OBJ_DIR)/wallet_msgsign.c \
                 $(OBJ_DIR)/wallet_store.c $(OBJ_DIR)/daemon/wallet_crypter.c $(OBJ_DIR)/bitcoin_aes.c \
                 $(OBJ_DIR)/wallet_bnb.c $(OBJ_DIR)/wallet_coinsel.c $(OBJ_DIR)/daemon/wallet_pass.c \
                 $(OBJ_DIR)/secp256k1_fe.o $(OBJ_DIR)/secp256k1_point.o $(OBJ_DIR)/secp256k1_glv_c.o \
                 $(OBJ_DIR)/secp256k1_point_ct.o $(OBJ_DIR)/secp256k1_scalar.o \
                 $(OBJ_DIR)/secp256k1_scalar_c.o $(OBJ_DIR)/secp256k1_ecdsa.o \
                 $(OBJ_DIR)/bitcoin_keys.o $(OBJ_DIR)/bitcoin_addr.o $(OBJ_DIR)/bitcoin_pubkey.o \
                 $(OBJ_DIR)/bitcoin_sighash.o $(OBJ_DIR)/bitcoin_hash.o $(OBJ_DIR)/sha256.o \
                 $(OBJ_DIR)/ripemd160.o $(OBJ_DIR)/bitcoin_bip39.o $(OBJ_DIR)/sha512.o \
                 $(OBJ_DIR)/bitcoin_hmac.o $(OBJ_DIR)/bitcoin_bip32.o $(OBJ_DIR)/bech32.o \
                 $(OBJ_DIR)/bitcoin_utxo.o $(OBJ_DIR)/bitcoin_script.o $(OBJ_DIR)/bitcoin_tx.o
  MINI_EXTRA  := $(OBJ_DIR)/sha256.o $(OBJ_DIR)/sha1.o $(OBJ_DIR)/ripemd160.o $(OBJ_DIR)/bitcoin_hash.o
  LDFLAGS_EXTRA := -lm -lpthread
endif

# Bitcoin Core v31.1 build tree for in-process differential fuzzing
CORE_SRC   ?= /storage/bitcoin-core-v31.1/source
CORE_BUILD ?= $(CORE_SRC)/build
CORE_LIBS  := $(CORE_BUILD)/lib/libbitcoin_consensus.a \
              $(CORE_BUILD)/lib/libbitcoin_common.a \
              $(CORE_BUILD)/lib/libbitcoin_util.a \
              $(CORE_BUILD)/lib/libbitcoin_crypto.a \
              $(CORE_BUILD)/src/secp256k1/lib/libsecp256k1.a \
              $(CORE_BUILD)/lib/libbitcoin_consensus.a \
              $(CORE_BUILD)/lib/libbitcoin_util.a

TARGETS := fuzz_tx_asm fuzz_script_asm fuzz_cons_asm fuzz_miniscript fuzz_wallet_addr fuzz_rpc_json

.PHONY: all prep seeds replay smoke diff-inproc libfuzzer clean

all: prep $(TARGETS)

prep:
ifeq ($(UNAME_S),Darwin)
	@if [ ! -f "$(OBJ_DIR)/px_bitcoin_tx.o" ] || [ ! -f "$(OBJ_DIR)/px_bitcoin_interp.o" ]; then \
	  echo "== building macOS ARM64 assembly objects via port/osx/build_daemon.sh"; \
	  bash ../port/osx/build_daemon.sh >/dev/null; \
	fi
else
	@$(MAKE) -C ../asm --no-print-directory \
	  bitcoin_tx.o bitcoin_hash.o sha256.o sha1.o ripemd160.o sha512.o \
	  bitcoin_cons.o bitcoin_interp.o bitcoin_scriptcodec.o bitcoin_sighash.o \
	  secp256k1_fe.o secp256k1_point.o secp256k1_glv_c.o secp256k1_point_ct.o \
	  secp256k1_scalar.o secp256k1_scalar_c.o secp256k1_ecdsa.o \
	  bitcoin_keys.o bitcoin_addr.o bitcoin_pubkey.o bitcoin_bip39.o \
	  bitcoin_hmac.o bitcoin_bip32.o bech32.o bitcoin_utxo.o bitcoin_script.o
endif

# Assembly guard-page fuzz targets (non-ASan driver + double-sided PROT_NONE pages)
fuzz_tx_asm: fuzz_tx_asm.c fuzz_main_standalone.c guard_buf.h
	$(CC) $(NOPIE) $(BASE_CFLAGS) -o $@ fuzz_tx_asm.c fuzz_main_standalone.c $(TX_OBJS) $(LDFLAGS_EXTRA)

fuzz_script_asm: fuzz_script_asm.c fuzz_main_standalone.c guard_buf.h
	$(CC) $(NOPIE) $(BASE_CFLAGS) -o $@ fuzz_script_asm.c fuzz_main_standalone.c $(INTERP_OBJS) $(LDFLAGS_EXTRA)

fuzz_cons_asm: fuzz_cons_asm.c fuzz_main_standalone.c guard_buf.h
	$(CC) $(NOPIE) $(BASE_CFLAGS) -o $@ fuzz_cons_asm.c fuzz_main_standalone.c $(CONS_OBJS) $(LDFLAGS_EXTRA)

# C boundary fuzz targets (ASan + UBSan enabled)
fuzz_miniscript: fuzz_miniscript.c fuzz_main_standalone.c ../asm/miniscript.c
	$(CC) $(NOPIE) $(BASE_CFLAGS) $(SAN_FLAGS) -o $@ fuzz_miniscript.c fuzz_main_standalone.c ../asm/miniscript.c $(MINI_EXTRA) $(LDFLAGS_EXTRA)

fuzz_wallet_addr: fuzz_wallet_addr.c fuzz_main_standalone.c
	$(CC) $(NOPIE) $(BASE_CFLAGS) $(SAN_FLAGS) -I../asm/daemon -o $@ fuzz_wallet_addr.c fuzz_main_standalone.c $(WALLET_OBJS) $(LDFLAGS_EXTRA)

fuzz_rpc_json: fuzz_rpc_json.c fuzz_main_standalone.c ../asm/rpc_json.c
	$(CC) $(NOPIE) $(BASE_CFLAGS) $(SAN_FLAGS) -o $@ fuzz_rpc_json.c fuzz_main_standalone.c ../asm/rpc_json.c $(LDFLAGS_EXTRA)

# In-process Bitcoin Core v31.1 differential fuzzer (Linux x86-64 with Core build)
diff-inproc: prep fuzz_script_diff_inproc

fuzz_script_diff_inproc: fuzz_script_diff_inproc.cpp fuzz_main_standalone.c guard_buf.h
	$(CC) $(NOPIE) $(BASE_CFLAGS) -c fuzz_main_standalone.c -o fuzz_main_standalone.o
	$(CXX) $(NOPIE) -std=c++20 -O2 -g -I. -I$(CORE_SRC)/src -I$(CORE_BUILD)/src \
	  -o $@ fuzz_script_diff_inproc.cpp fuzz_main_standalone.o $(INTERP_OBJS) $(CORE_LIBS) $(LDFLAGS_EXTRA)

# Clang libFuzzer build (requires clang with compiler-rt fuzzer runtime)
libfuzzer: prep
	clang $(NOPIE) $(BASE_CFLAGS) -fsanitize=fuzzer -o lf_tx_asm fuzz_tx_asm.c $(TX_OBJS) $(LDFLAGS_EXTRA)
	clang $(NOPIE) $(BASE_CFLAGS) -fsanitize=fuzzer -o lf_script_asm fuzz_script_asm.c $(INTERP_OBJS) $(LDFLAGS_EXTRA)
	clang $(NOPIE) $(BASE_CFLAGS) -fsanitize=fuzzer -o lf_cons_asm fuzz_cons_asm.c $(CONS_OBJS) $(LDFLAGS_EXTRA)
	clang $(NOPIE) $(BASE_CFLAGS) -fsanitize=fuzzer,address,undefined -o lf_miniscript fuzz_miniscript.c ../asm/miniscript.c $(MINI_EXTRA) $(LDFLAGS_EXTRA)
	clang $(NOPIE) $(BASE_CFLAGS) -fsanitize=fuzzer,address,undefined -o lf_rpc_json fuzz_rpc_json.c ../asm/rpc_json.c $(LDFLAGS_EXTRA)

seeds:
	@python3 gen_seeds.py

replay: all seeds
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 ./fuzz_tx_asm corpus/tx
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 ./fuzz_script_asm corpus/script
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 ./fuzz_cons_asm corpus/cons
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 ./fuzz_miniscript corpus/miniscript
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 ./fuzz_wallet_addr corpus/wallet_addr
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 ./fuzz_rpc_json corpus/rpc_json

smoke: all seeds
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 ./fuzz_tx_asm --mutate=25000 --seed=0x20261127 corpus/tx
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 ./fuzz_script_asm --mutate=25000 --seed=0x20261127 corpus/script
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 ./fuzz_cons_asm --mutate=15000 --seed=0x20261127 corpus/cons
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 ./fuzz_miniscript --mutate=15000 --seed=0x20261127 corpus/miniscript
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 ./fuzz_wallet_addr --mutate=15000 --seed=0x20261127 corpus/wallet_addr
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 ./fuzz_rpc_json --mutate=25000 --seed=0x20261127 corpus/rpc_json

clean:
	rm -f $(TARGETS) fuzz_script_diff_inproc fuzz_main_standalone.o lf_*
