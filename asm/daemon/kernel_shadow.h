/* asm/daemon/kernel_shadow.h -- Optional Bitcoin Core libbitcoinkernel C API
 * shadow/primary consensus engine (--consensus-engine=bmc|dual|kernel).
 *
 * Dynamically loads libbitcoinkernel.so / libbitcoinkernel.dylib via dlopen()
 * using Bitcoin Core v32.1's official btck_* C ABI (src/kernel/bitcoinkernel.h),
 * keeping bmc's zero-dependency runtime intact when running in default `bmc` mode.
 *
 * Modes:
 *   KS_MODE_BMC    (0): default; native bmc assembly/C consensus engine only.
 *   KS_MODE_DUAL   (1): native bmc AND libbitcoinkernel validate every block;
 *                       any 1-bit verdict mismatch logs CRITICAL divergence,
 *                       increments divergence counter, and optionally halts.
 *   KS_MODE_KERNEL (2): libbitcoinkernel is the authoritative block validator
 *                       (fails closed at boot if the library cannot be loaded).
 */
#ifndef BMC_KERNEL_SHADOW_H
#define BMC_KERNEL_SHADOW_H

#include <stddef.h>
#include <stdint.h>

enum {
    KS_MODE_BMC    = 0,
    KS_MODE_DUAL   = 1,
    KS_MODE_KERNEL = 2
};

typedef struct {
    int      mode;
    int      loaded;
    int      halt_on_diverge;
    uint64_t blocks_checked;
    uint64_t blocks_agreed;
    uint64_t divergences;
    long     last_diverge_height;
    char     lib_path[512];
    char     last_error[256];
} ks_stats_t;

/* Parse mode string ("bmc", "dual", "kernel") -> KS_MODE_* or -1 on error. */
int  ks_parse_mode(const char* s);
const char* ks_mode_name(int mode);

/* Initialize the kernel shadow engine for `chain_name` ("main", "testnet4",
 * "signet", "regtest") with shadow data dir `datadir`.
 * Returns 1 on success, 0 on failure (KS_MODE_BMC always succeeds). */
int  ks_init(int mode, const char* lib_path, const char* chain_name,
             const char* datadir, int halt_on_diverge);

/* Validate raw serialized block `blk[0..blen)` at `height` against
 * libbitcoinkernel.
 *   bmc_ok: 1 if bmc's native engine accepted the block, 0 if rejected.
 * Returns:
 *   1 = verdict accepted / agreed (continue)
 *   0 = rejected by kernel (in KS_MODE_KERNEL) or divergence halt (in KS_MODE_DUAL)
 *  -1 = internal kernel error */
int  ks_check_block(long height, const unsigned char* blk, size_t blen, int bmc_ok);

/* Copy current telemetry counters into *out. */
void ks_get_stats(ks_stats_t* out);

/* Query active tip height and 32-byte internal-order block hash from
 * libbitcoinkernel if chain-query symbols are exported. Returns 1 on success,
 * 0 if unavailable or not loaded. */
int  ks_get_tip(long* height_out, unsigned char hash32_out[32]);

/* Block reader callback for ks_verify_or_catchup: read raw serialized block
 * at `height` into `buf[0..cap)`. Returns block length >= 80 on success, < 0 on error. */
typedef long (*ks_block_reader_fn)(void* ctx, long height, unsigned char* buf, size_t cap);

/* Reconcile libbitcoinkernel chainstate against an existing bmc datadir at boot:
 * replays blocks from (kernel_tip + 1) up to `bmc_height` using `reader`, then
 * verifies tip height and 32-byte block hash equality (when supported by the
 * loaded library). Fails closed (returns 0) on replay failure or tip mismatch.
 * Returns 1 on success (always 1 in KS_MODE_BMC or when bmc_height < 0). */
int  ks_verify_or_catchup(long bmc_height, const unsigned char* bmc_tip_hash32,
                          ks_block_reader_fn reader, void* reader_ctx);

/* Cleanly destroy kernel chainstate/context and dlclose()/FreeLibrary(). */
void ks_shutdown(void);

#endif /* BMC_KERNEL_SHADOW_H */
