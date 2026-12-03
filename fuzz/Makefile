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
EXTRA_CFLAGS ?=
LIBFUZZER_FLAGS ?= -fsanitize=fuzzer
BASE_CFLAGS := -O2 -g -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare -I. -I../asm $(EXTRA_CFLAGS)

ifeq ($(UNAME_S),Darwin)
  OBJ_DIR := ../port/osx/daemon_out
  NOPIE :=
  TX_OBJS     := $(OBJ_DIR)/px_bitcoin_tx.o $(OBJ_DIR)/px_bitcoin_hash.o $(OBJ_DIR)/px_sha256.o
  CONS_OBJS   := $(OBJ_DIR)/px_bitcoin_cons.o $(OBJ_DIR)/px_bitcoin_tx.o \
                 $(OBJ_DIR)/px_bitcoin_hash.o $(OBJ_DIR)/px_sha256.o
  SECP_VERIFY := $(OBJ_DIR)/px_secp256k1_fe.o $(OBJ_DIR)/px_secp256k1_point.o $(OBJ_DIR)/secp256k1_glv_c.o \
                 $(OBJ_DIR)/px_secp256k1_point_ct.o $(OBJ_DIR)/px_secp256k1_scalar.o \
                 $(OBJ_DIR)/secp256k1_scalar_c.o $(OBJ_DIR)/px_secp256k1_ecdsa.o \
                 $(OBJ_DIR)/px_secp256k1_schnorr.o $(OBJ_DIR)/px_bitcoin_pubkey.o \
                 $(OBJ_DIR)/px_g_comb_table_data.o
  INTERP_OBJS := $(OBJ_DIR)/px_bitcoin_interp.o $(OBJ_DIR)/px_tls_bitcoin_interp.o \
                 $(OBJ_DIR)/px_bitcoin_scriptcodec.o $(OBJ_DIR)/px_tls_bitcoin_scriptcodec.o \
                 $(OBJ_DIR)/px_sha256.o $(OBJ_DIR)/px_sha1.o $(OBJ_DIR)/px_ripemd160.o \
                 $(OBJ_DIR)/px_bitcoin_hash.o $(OBJ_DIR)/px_bitcoin_sighash.o $(SECP_VERIFY)
  CRYPTER_OBJS := ../asm/daemon/wallet_crypter.c ../asm/bitcoin_aes.c \
                  $(OBJ_DIR)/px_sha256.o $(OBJ_DIR)/px_sha512.o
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
  SECP_VERIFY := $(OBJ_DIR)/secp256k1_fe.o $(OBJ_DIR)/secp256k1_point.o $(OBJ_DIR)/secp256k1_glv_c.o \
                 $(OBJ_DIR)/secp256k1_point_ct.o $(OBJ_DIR)/secp256k1_scalar.o \
                 $(OBJ_DIR)/secp256k1_scalar_c.o $(OBJ_DIR)/secp256k1_ecdsa.o \
                 $(OBJ_DIR)/secp256k1_schnorr.o $(OBJ_DIR)/bitcoin_pubkey.o
  INTERP_OBJS := $(OBJ_DIR)/bitcoin_interp.o $(OBJ_DIR)/bitcoin_scriptcodec.o \
                 $(OBJ_DIR)/sha256.o $(OBJ_DIR)/sha1.o $(OBJ_DIR)/ripemd160.o \
                 $(OBJ_DIR)/bitcoin_hash.o $(OBJ_DIR)/bitcoin_sighash.o $(SECP_VERIFY)
  CRYPTER_OBJS := $(OBJ_DIR)/daemon/wallet_crypter.c $(OBJ_DIR)/bitcoin_aes.c \
                  $(OBJ_DIR)/sha256.o $(OBJ_DIR)/sha512.o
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

# Bitcoin Core v32.1 build tree for in-process differential fuzzing
CORE_SRC   ?= /storage/bitcoin-core-v32.1/source
CORE_BUILD ?= $(CORE_SRC)/build
CORE_LIBS  := $(CORE_BUILD)/lib/libbitcoin_consensus.a \
              $(CORE_BUILD)/lib/libbitcoin_common.a \
              $(CORE_BUILD)/lib/libbitcoin_util.a \
              $(CORE_BUILD)/lib/libbitcoin_crypto.a \
              $(CORE_BUILD)/src/secp256k1/lib/libsecp256k1.a \
              $(CORE_BUILD)/lib/libbitcoin_consensus.a \
              $(CORE_BUILD)/lib/libbitcoin_util.a \
              $(CORE_BUILD)/lib/libbitcoin_clientversion.a
CORE_NODE_LIBS := $(CORE_BUILD)/lib/libbitcoin_node.a $(CORE_LIBS) $(CORE_BUILD)/lib/libbitcoin_common.a $(CORE_BUILD)/lib/libbitcoin_crypto.a $(CORE_BUILD)/lib/libbitcoin_util.a $(CORE_BUILD)/lib/libbitcoin_clientversion.a $(CORE_BUILD)/src/univalue/libunivalue.a

TARGETS := fuzz_tx_asm fuzz_script_asm fuzz_cons_asm fuzz_miniscript fuzz_wallet_addr fuzz_rpc_json \
           fuzz_wallet_crypter fuzz_undo_v3 fuzz_rpc_http

.PHONY: all prep seeds replay smoke diff-inproc libfuzzer oss-fuzz ctgrind clean

all: prep $(TARGETS)

$(TARGETS): | prep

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
	  bitcoin_muhash.o chacha20_avx2.o bitcoin_cmpct.o bitcoin_p2p.o bitcoin_net.o \
	  bitcoin_utxo_lsm.o utxo_lsm_mm.o bitcoin_utxo_store.o bitcoin_utxo.o \
	  secp256k1_fe.o secp256k1_point.o secp256k1_glv_c.o secp256k1_point_ct.o \
	  secp256k1_scalar.o secp256k1_scalar_c.o secp256k1_ecdsa.o secp256k1_schnorr.o \
	  bitcoin_keys.o bitcoin_addr.o bitcoin_pubkey.o bitcoin_bip39.o \
	  bitcoin_hmac.o bitcoin_bip32.o bech32.o bitcoin_script.o
endif

# Shared Linux x86-64 object groups for BMC-GAUNTLET Phases 2-4
BIP324_SRCS := $(OBJ_DIR)/crypto_bip324.c $(OBJ_DIR)/crypto_bip324_fs.c \
               $(OBJ_DIR)/crypto_chacha20.c $(OBJ_DIR)/crypto_poly1305.c \
               $(OBJ_DIR)/crypto_hkdf.c $(OBJ_DIR)/crypto_ellswift_ecdh.c \
               $(OBJ_DIR)/crypto_ellswift.c $(OBJ_DIR)/crypto_ellswift_enc.c \
               $(OBJ_DIR)/crypto_fe_sqrt.c
SECP_OBJS   := $(OBJ_DIR)/secp256k1_fe.o $(OBJ_DIR)/secp256k1_point.o \
               $(OBJ_DIR)/secp256k1_glv_c.o $(OBJ_DIR)/secp256k1_point_ct.o \
               $(OBJ_DIR)/secp256k1_scalar.o $(OBJ_DIR)/secp256k1_scalar_c.o \
               $(OBJ_DIR)/secp256k1_ecdsa.o
ELL_SRCS    := $(OBJ_DIR)/crypto_ellswift_ecdh.c $(OBJ_DIR)/crypto_ellswift.c \
               $(OBJ_DIR)/crypto_ellswift_enc.c $(OBJ_DIR)/crypto_fe_sqrt.c
DESCR_SRCS  := $(OBJ_DIR)/descriptor.c $(OBJ_DIR)/psbt_update.c $(OBJ_DIR)/miniscript.c $(OBJ_DIR)/musig2.c
P2P_OBJS    := $(OBJ_DIR)/bitcoin_p2p.o $(OBJ_DIR)/bitcoin_net.o $(OBJ_DIR)/bitcoin_cmpct.o \
               $(OBJ_DIR)/bitcoin_tx.o $(OBJ_DIR)/bitcoin_hash.o $(OBJ_DIR)/sha256.o
UTXOLSM_OBJS := $(OBJ_DIR)/bitcoin_utxo_lsm.o $(OBJ_DIR)/utxo_lsm_mm.o \
                $(OBJ_DIR)/bitcoin_utxo_store.o $(OBJ_DIR)/bitcoin_utxo.o

# Assembly guard-page + ABI register-poison fuzz targets (non-ASan driver + double-sided PROT_NONE pages)
abi_poison.o: abi_poison.S
	$(CC) $(NOPIE) -c -O2 -g abi_poison.S -o abi_poison.o

fuzz_tx_asm: fuzz_tx_asm.c fuzz_main_standalone.c guard_buf.h abi_poison.h abi_poison.o
	$(CC) $(NOPIE) $(BASE_CFLAGS) -o $@ fuzz_tx_asm.c fuzz_main_standalone.c abi_poison.o $(TX_OBJS) $(LDFLAGS_EXTRA)

fuzz_script_asm: fuzz_script_asm.c fuzz_main_standalone.c guard_buf.h abi_poison.h abi_poison.o
	$(CC) $(NOPIE) $(BASE_CFLAGS) -o $@ fuzz_script_asm.c fuzz_main_standalone.c abi_poison.o $(INTERP_OBJS) $(LDFLAGS_EXTRA)

fuzz_cons_asm: fuzz_cons_asm.c fuzz_main_standalone.c guard_buf.h abi_poison.h abi_poison.o
	$(CC) $(NOPIE) $(BASE_CFLAGS) -o $@ fuzz_cons_asm.c fuzz_main_standalone.c abi_poison.o $(CONS_OBJS) $(LDFLAGS_EXTRA)

# C boundary fuzz targets (ASan + UBSan enabled)
fuzz_miniscript: fuzz_miniscript.c fuzz_main_standalone.c ../asm/miniscript.c
	$(CC) $(NOPIE) $(BASE_CFLAGS) $(SAN_FLAGS) -o $@ fuzz_miniscript.c fuzz_main_standalone.c ../asm/miniscript.c $(MINI_EXTRA) $(LDFLAGS_EXTRA)

fuzz_wallet_addr: fuzz_wallet_addr.c fuzz_main_standalone.c
	$(CC) $(NOPIE) $(BASE_CFLAGS) $(SAN_FLAGS) -I../asm/daemon -o $@ fuzz_wallet_addr.c fuzz_main_standalone.c $(WALLET_OBJS) $(LDFLAGS_EXTRA)

fuzz_rpc_json: fuzz_rpc_json.c fuzz_main_standalone.c ../asm/rpc_json.c
	$(CC) $(NOPIE) $(BASE_CFLAGS) $(SAN_FLAGS) -o $@ fuzz_rpc_json.c fuzz_main_standalone.c ../asm/rpc_json.c $(LDFLAGS_EXTRA)

fuzz_wallet_crypter: fuzz_wallet_crypter.c fuzz_main_standalone.c
	$(CC) $(NOPIE) $(BASE_CFLAGS) $(SAN_FLAGS) -I../asm/daemon -o $@ fuzz_wallet_crypter.c fuzz_main_standalone.c $(CRYPTER_OBJS) $(LDFLAGS_EXTRA)

fuzz_undo_v3: fuzz_undo_v3.c fuzz_main_standalone.c ../asm/daemon/undo_store.h
	$(CC) $(NOPIE) $(BASE_CFLAGS) $(SAN_FLAGS) -I../asm/daemon -o $@ fuzz_undo_v3.c fuzz_main_standalone.c $(LDFLAGS_EXTRA)

fuzz_rpc_http: fuzz_rpc_http.c fuzz_main_standalone.c ../asm/rpc_net.c ../asm/rpc_json.c ../asm/daemon/rpc_acl.c ../asm/daemon/subnet.c
	$(CC) $(NOPIE) $(BASE_CFLAGS) $(SAN_FLAGS) -I../asm/daemon -o $@ fuzz_rpc_http.c fuzz_main_standalone.c ../asm/rpc_net.c ../asm/rpc_json.c ../asm/daemon/rpc_acl.c ../asm/daemon/subnet.c $(LDFLAGS_EXTRA)

# In-process Bitcoin Core v32.1 differential fuzzer (Linux x86-64 with Core build)
diff-inproc: prep fuzz_script_diff_inproc

fuzz_script_diff_inproc: fuzz_script_diff_inproc.cpp fuzz_main_standalone.c guard_buf.h abi_poison.h abi_poison.o
	$(CC) $(NOPIE) $(BASE_CFLAGS) $(SAN_FLAGS) -c fuzz_main_standalone.c -o fuzz_main_standalone.o
	$(CXX) $(NOPIE) -std=c++20 -O2 -g $(SAN_FLAGS) -I. -I$(CORE_SRC)/src -I$(CORE_BUILD)/src \
	  -o $@ fuzz_script_diff_inproc.cpp fuzz_main_standalone.o abi_poison.o $(INTERP_OBJS) $(CORE_LIBS) $(LDFLAGS_EXTRA)

# Coverage-guided Clang libFuzzer targets (Linux x86-64 / Clang 17+ with compiler-rt fuzzer)
libfuzzer: prep abi_poison.o
	clang $(NOPIE) $(BASE_CFLAGS) $(LIBFUZZER_FLAGS) -o lf_tx_asm fuzz_tx_asm.c abi_poison.o $(TX_OBJS) $(LDFLAGS_EXTRA)
	clang $(NOPIE) $(BASE_CFLAGS) $(LIBFUZZER_FLAGS) -o lf_script_asm fuzz_script_asm.c abi_poison.o $(INTERP_OBJS) $(LDFLAGS_EXTRA)
	clang $(NOPIE) $(BASE_CFLAGS) $(LIBFUZZER_FLAGS) -o lf_cons_asm fuzz_cons_asm.c abi_poison.o $(CONS_OBJS) $(LDFLAGS_EXTRA)
	clang $(NOPIE) $(BASE_CFLAGS) $(LIBFUZZER_FLAGS) $(SAN_FLAGS) -o lf_miniscript fuzz_miniscript.c ../asm/miniscript.c $(MINI_EXTRA) $(LDFLAGS_EXTRA)
	clang $(NOPIE) $(BASE_CFLAGS) $(LIBFUZZER_FLAGS) $(SAN_FLAGS) -I../asm/daemon -o lf_wallet_addr fuzz_wallet_addr.c $(WALLET_OBJS) $(LDFLAGS_EXTRA)
	clang $(NOPIE) $(BASE_CFLAGS) $(LIBFUZZER_FLAGS) $(SAN_FLAGS) -o lf_rpc_json fuzz_rpc_json.c ../asm/rpc_json.c $(LDFLAGS_EXTRA)
	clang $(NOPIE) $(BASE_CFLAGS) $(LIBFUZZER_FLAGS) $(SAN_FLAGS) -I../asm/daemon -o lf_wallet_crypter fuzz_wallet_crypter.c $(CRYPTER_OBJS) $(LDFLAGS_EXTRA)
	clang $(NOPIE) $(BASE_CFLAGS) $(LIBFUZZER_FLAGS) $(SAN_FLAGS) -I../asm/daemon -o lf_undo_v3 fuzz_undo_v3.c $(LDFLAGS_EXTRA)
	clang $(NOPIE) $(BASE_CFLAGS) $(LIBFUZZER_FLAGS) $(SAN_FLAGS) -I../asm/daemon -o lf_rpc_http fuzz_rpc_http.c ../asm/rpc_net.c ../asm/rpc_json.c ../asm/daemon/rpc_acl.c ../asm/daemon/subnet.c $(LDFLAGS_EXTRA)

# OSS-Fuzz aligned target set (uses CC, EXTRA_CFLAGS, LIBFUZZER_FLAGS from oss-fuzz/build.sh)
oss-fuzz: prep abi_poison.o
	$(CC) $(NOPIE) $(BASE_CFLAGS) $(LIBFUZZER_FLAGS) -o lf_tx_asm fuzz_tx_asm.c abi_poison.o $(TX_OBJS) $(LDFLAGS_EXTRA)
	$(CC) $(NOPIE) $(BASE_CFLAGS) $(LIBFUZZER_FLAGS) -o lf_script_asm fuzz_script_asm.c abi_poison.o $(INTERP_OBJS) $(LDFLAGS_EXTRA)
	$(CC) $(NOPIE) $(BASE_CFLAGS) $(LIBFUZZER_FLAGS) -o lf_cons_asm fuzz_cons_asm.c abi_poison.o $(CONS_OBJS) $(LDFLAGS_EXTRA)
	$(CC) $(NOPIE) $(BASE_CFLAGS) $(LIBFUZZER_FLAGS) -o lf_rpc_json fuzz_rpc_json.c ../asm/rpc_json.c $(LDFLAGS_EXTRA)
	$(CC) $(NOPIE) $(BASE_CFLAGS) $(LIBFUZZER_FLAGS) -I../asm/daemon -o lf_rpc_http fuzz_rpc_http.c ../asm/rpc_net.c ../asm/rpc_json.c ../asm/daemon/rpc_acl.c ../asm/daemon/subnet.c $(LDFLAGS_EXTRA)
	$(CC) $(NOPIE) $(BASE_CFLAGS) $(LIBFUZZER_FLAGS) -o lf_miniscript fuzz_miniscript.c ../asm/miniscript.c $(MINI_EXTRA) $(LDFLAGS_EXTRA)
	$(CC) $(NOPIE) $(BASE_CFLAGS) $(LIBFUZZER_FLAGS) -I../asm/daemon -o lf_psbt_descriptor fuzz_psbt_descriptor.c $(DESCR_SRCS) $(WALLET_OBJS) $(OBJ_DIR)/secp256k1_schnorr.o $(LDFLAGS_EXTRA)
	$(CC) $(NOPIE) $(BASE_CFLAGS) $(LIBFUZZER_FLAGS) -o lf_p2p_cmpct_asm fuzz_p2p_cmpct_asm.c abi_poison.o $(P2P_OBJS) $(LDFLAGS_EXTRA)
	$(CC) $(NOPIE) $(BASE_CFLAGS) $(LIBFUZZER_FLAGS) -o lf_wallet_coinsel fuzz_wallet_coinsel.c $(OBJ_DIR)/wallet_bnb.c $(OBJ_DIR)/wallet_coinsel.c $(LDFLAGS_EXTRA)
	$(CC) $(NOPIE) $(BASE_CFLAGS) $(LIBFUZZER_FLAGS) -I../asm/daemon -o lf_wallet_crypter fuzz_wallet_crypter.c $(CRYPTER_OBJS) $(LDFLAGS_EXTRA)
	$(CC) $(NOPIE) $(BASE_CFLAGS) $(LIBFUZZER_FLAGS) -I../asm/daemon -o lf_undo_v3 fuzz_undo_v3.c $(LDFLAGS_EXTRA)

libfuzzer-diff: prep abi_poison.o
	clang++ $(NOPIE) -std=c++20 -O2 -g -fsanitize=fuzzer -I. -I$(CORE_SRC)/src -I$(CORE_BUILD)/src \
	  -o lf_script_diff_inproc fuzz_script_diff_inproc.cpp abi_poison.o $(INTERP_OBJS) $(CORE_LIBS) $(LDFLAGS_EXTRA)

# BMC-GAUNTLET Phases 2, 3 & 4 (Linux x86-64: 11 new coverage-guided libFuzzer + Core v31.1 diff + ctgrind)
gauntlet: prep abi_poison.o libfuzzer libfuzzer-diff coverage-bins ctgrind_secp256k1
	clang++ $(NOPIE) -std=c++20 -O2 -g -fsanitize=fuzzer -I. -I$(CORE_SRC)/src -I$(CORE_BUILD)/src \
	  -o lf_tx_diff_core fuzz_tx_diff_core.cpp abi_poison.o $(OBJ_DIR)/bitcoin_tx.o $(OBJ_DIR)/bitcoin_cmpct.o $(OBJ_DIR)/bitcoin_hash.o $(OBJ_DIR)/sha256.o $(CORE_LIBS) $(LDFLAGS_EXTRA)
	clang++ $(NOPIE) -std=c++20 -O2 -g -fsanitize=fuzzer -I. -I$(CORE_SRC)/src -I$(CORE_BUILD)/src \
	  -o lf_muhash_diff fuzz_muhash_diff.cpp abi_poison.o $(OBJ_DIR)/bitcoin_muhash.o $(OBJ_DIR)/chacha20_avx2.o $(OBJ_DIR)/sha256.o $(CORE_LIBS) $(LDFLAGS_EXTRA)
	mkdir -p .cov_objs
	for s in $(BIP324_SRCS) $(OBJ_DIR)/block_filter.c; do \
	  clang -O2 -g -fsanitize=fuzzer-no-link -I../asm -c "$$s" -o ".cov_objs/$$(basename "$$s" .c).o"; \
	done
	clang++ $(NOPIE) -std=c++20 -O2 -g -fsanitize=fuzzer -I. -I../asm -I$(CORE_SRC)/src/secp256k1/include \
	  -o lf_secp256k1_diff fuzz_secp256k1_diff.cpp abi_poison.o .cov_objs/crypto_ellswift_ecdh.o .cov_objs/crypto_ellswift.o .cov_objs/crypto_ellswift_enc.o .cov_objs/crypto_fe_sqrt.o $(SECP_OBJS) $(OBJ_DIR)/sha256.o $(CORE_BUILD)/src/secp256k1/lib/libsecp256k1.a $(LDFLAGS_EXTRA)
	clang++ $(NOPIE) -std=c++20 -O2 -g -fsanitize=fuzzer -I. -I../asm -I$(CORE_SRC)/src -I$(CORE_BUILD)/src -I$(CORE_SRC)/src/secp256k1/include \
	  -o lf_bip324_diff fuzz_bip324_diff.cpp .cov_objs/crypto_bip324.o .cov_objs/crypto_bip324_fs.o .cov_objs/crypto_chacha20.o .cov_objs/crypto_poly1305.o .cov_objs/crypto_hkdf.o .cov_objs/crypto_ellswift_ecdh.o .cov_objs/crypto_ellswift.o .cov_objs/crypto_ellswift_enc.o .cov_objs/crypto_fe_sqrt.o $(SECP_OBJS) $(OBJ_DIR)/sha256.o $(OBJ_DIR)/chacha20_avx2.o $(CORE_NODE_LIBS) $(LDFLAGS_EXTRA)
	clang++ $(NOPIE) -std=c++20 -O2 -g -fsanitize=fuzzer -I. -I$(CORE_SRC)/src -I$(CORE_BUILD)/src \
	  -o lf_bech32_diff fuzz_bech32_diff.cpp abi_poison.o $(OBJ_DIR)/bech32.o $(OBJ_DIR)/sha256.o $(CORE_LIBS) $(LDFLAGS_EXTRA)
	clang++ $(NOPIE) -std=c++20 -O2 -g -fsanitize=fuzzer -I. -I../asm -I$(CORE_SRC)/src -I$(CORE_BUILD)/src \
	  -o lf_blockfilter_diff fuzz_blockfilter_diff.cpp .cov_objs/block_filter.o $(OBJ_DIR)/bitcoin_hash.o $(OBJ_DIR)/sha256.o $(CORE_NODE_LIBS) $(LDFLAGS_EXTRA)
	clang $(NOPIE) $(BASE_CFLAGS) -fsanitize=fuzzer -o lf_p2p_cmpct_asm fuzz_p2p_cmpct_asm.c abi_poison.o $(P2P_OBJS) $(LDFLAGS_EXTRA)
	clang $(NOPIE) $(BASE_CFLAGS) -fsanitize=fuzzer,address,undefined -o lf_cluster_mempool fuzz_cluster_mempool.c $(OBJ_DIR)/mempool_cluster.c $(LDFLAGS_EXTRA)
	clang $(NOPIE) $(BASE_CFLAGS) -fsanitize=fuzzer,address,undefined -I../asm/daemon -o lf_psbt_descriptor fuzz_psbt_descriptor.c $(DESCR_SRCS) $(WALLET_OBJS) $(OBJ_DIR)/secp256k1_schnorr.o $(LDFLAGS_EXTRA)
	clang $(NOPIE) $(BASE_CFLAGS) -fsanitize=fuzzer,address,undefined -o lf_wallet_coinsel fuzz_wallet_coinsel.c $(OBJ_DIR)/wallet_bnb.c $(OBJ_DIR)/wallet_coinsel.c $(LDFLAGS_EXTRA)
	clang $(NOPIE) $(BASE_CFLAGS) -fsanitize=fuzzer -o lf_utxo_lsm_chaos fuzz_utxo_lsm_chaos.c $(UTXOLSM_OBJS) $(LDFLAGS_EXTRA)

ctgrind_secp256k1: prep ctgrind_secp256k1.c
	$(CC) $(NOPIE) -O1 -g -Wall -Wextra -o $@ ctgrind_secp256k1.c $(SECP_OBJS) $(LDFLAGS_EXTRA)

ctgrind_custody: prep ctgrind_custody.c
	$(CC) $(NOPIE) -O1 -g -DBMC_CTGRIND -Wall -Wextra -I../asm -I../asm/daemon -o $@ ctgrind_custody.c \
	  $(OBJ_DIR)/bip340_sign.c $(OBJ_DIR)/crypto_chacha20.c $(OBJ_DIR)/crypto_poly1305.c \
	  $(OBJ_DIR)/chacha20_avx2.o $(ELL_SRCS) $(WALLET_OBJS) $(OBJ_DIR)/secp256k1_schnorr.o $(LDFLAGS_EXTRA)

ctgrind: ctgrind_secp256k1 ctgrind_custody
	valgrind --error-exitcode=42 --track-origins=yes ./ctgrind_secp256k1
	valgrind --error-exitcode=42 --track-origins=yes ./ctgrind_custody

# Source-based LLVM coverage binaries for C boundary targets (llvm-cov report/export)
coverage-bins: prep
	clang $(NOPIE) $(BASE_CFLAGS) -fprofile-instr-generate -fcoverage-mapping \
	  -o cov_miniscript fuzz_miniscript.c fuzz_main_standalone.c ../asm/miniscript.c $(MINI_EXTRA) $(LDFLAGS_EXTRA)
	clang $(NOPIE) $(BASE_CFLAGS) -fprofile-instr-generate -fcoverage-mapping -I../asm/daemon \
	  -o cov_wallet_addr fuzz_wallet_addr.c fuzz_main_standalone.c $(WALLET_OBJS) $(LDFLAGS_EXTRA)
	clang $(NOPIE) $(BASE_CFLAGS) -fprofile-instr-generate -fcoverage-mapping \
	  -o cov_rpc_json fuzz_rpc_json.c fuzz_main_standalone.c ../asm/rpc_json.c $(LDFLAGS_EXTRA)
	clang $(NOPIE) $(BASE_CFLAGS) -fprofile-instr-generate -fcoverage-mapping \
	  -o cov_cluster_mempool fuzz_cluster_mempool.c fuzz_main_standalone.c ../asm/mempool_cluster.c $(LDFLAGS_EXTRA)
	clang $(NOPIE) $(BASE_CFLAGS) -fprofile-instr-generate -fcoverage-mapping -I../asm/daemon \
	  -o cov_psbt_descriptor fuzz_psbt_descriptor.c fuzz_main_standalone.c $(DESCR_SRCS) $(WALLET_OBJS) $(OBJ_DIR)/secp256k1_schnorr.o $(LDFLAGS_EXTRA)
	clang $(NOPIE) $(BASE_CFLAGS) -fprofile-instr-generate -fcoverage-mapping \
	  -o cov_wallet_coinsel fuzz_wallet_coinsel.c fuzz_main_standalone.c ../asm/wallet_bnb.c ../asm/wallet_coinsel.c $(LDFLAGS_EXTRA)

seeds:
	@python3 gen_seeds.py

replay: all seeds
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 ./fuzz_tx_asm corpus/tx
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 ./fuzz_script_asm corpus/script
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 ./fuzz_cons_asm corpus/cons
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 ./fuzz_miniscript corpus/miniscript
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 ./fuzz_wallet_addr corpus/wallet_addr
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 ./fuzz_rpc_json corpus/rpc_json
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 ./fuzz_wallet_crypter corpus/wallet_crypter
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 ./fuzz_undo_v3 corpus/undo_v3
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 ./fuzz_rpc_http corpus/rpc_http

smoke: all seeds
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 ./fuzz_tx_asm --mutate=25000 --seed=0x20261127 corpus/tx
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 ./fuzz_script_asm --mutate=25000 --seed=0x20261127 corpus/script
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 ./fuzz_cons_asm --mutate=15000 --seed=0x20261127 corpus/cons
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 ./fuzz_miniscript --mutate=15000 --seed=0x20261127 corpus/miniscript
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 ./fuzz_wallet_addr --mutate=15000 --seed=0x20261127 corpus/wallet_addr
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 ./fuzz_rpc_json --mutate=25000 --seed=0x20261127 corpus/rpc_json
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 ./fuzz_wallet_crypter --mutate=15000 --seed=0x20261127 corpus/wallet_crypter
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 ./fuzz_undo_v3 --mutate=25000 --seed=0x20261127 corpus/undo_v3
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 ./fuzz_rpc_http --mutate=25000 --seed=0x20261127 corpus/rpc_http

clean:
	rm -f $(TARGETS) ctgrind_secp256k1 ctgrind_custody fuzz_script_diff_inproc fuzz_main_standalone.o abi_poison.o lf_* cov_* *.profraw *.profdata
