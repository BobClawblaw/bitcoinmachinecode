/* asm/daemon/kernel_shadow.c -- Dynamic bridge to Bitcoin Core v32.1's
 * libbitcoinkernel C API (src/kernel/bitcoinkernel.h) across Linux, macOS,
 * and Windows (via winsys LoadLibraryW + ms_abi). */
#include "kernel_shadow.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef BMC_WIN
#include <dlfcn.h>
#else
extern __attribute__((ms_abi)) void* __bmc_win_dlopen(const char* path, char* errbuf, size_t errcap);
extern __attribute__((ms_abi)) void* __bmc_win_dlsym(void* handle, const char* sym);
extern __attribute__((ms_abi)) void  __bmc_win_dlclose(void* handle);
#endif
#include <sys/stat.h>
#include <errno.h>
#include "log_ts.h"

#ifdef BMC_WIN
#define BTCK_ABI __attribute__((ms_abi))
#else
#define BTCK_ABI
#endif

/* Official Bitcoin Core v32.1 btck_* ABI types & constants */
typedef uint8_t btck_ChainType;
#define BTCK_CHAIN_MAINNET   ((btck_ChainType)0)
#define BTCK_CHAIN_TESTNET   ((btck_ChainType)1)
#define BTCK_CHAIN_TESTNET_4 ((btck_ChainType)2)
#define BTCK_CHAIN_SIGNET    ((btck_ChainType)3)
#define BTCK_CHAIN_REGTEST   ((btck_ChainType)4)

typedef struct btck_ChainParameters btck_ChainParameters;
typedef struct btck_ContextOptions btck_ContextOptions;
typedef struct btck_Context btck_Context;
typedef struct btck_ChainstateManagerOptions btck_ChainstateManagerOptions;
typedef struct btck_ChainstateManager btck_ChainstateManager;
typedef struct btck_Block btck_Block;
typedef struct btck_Chain btck_Chain;
typedef struct btck_BlockTreeEntry btck_BlockTreeEntry;
typedef struct btck_BlockHash btck_BlockHash;

typedef BTCK_ABI btck_ChainParameters* (*fn_chainparams_create)(btck_ChainType);
typedef BTCK_ABI void (*fn_chainparams_destroy)(btck_ChainParameters*);
typedef BTCK_ABI btck_ContextOptions* (*fn_ctx_opts_create)(void);
typedef BTCK_ABI void (*fn_ctx_opts_set_cp)(btck_ContextOptions*, const btck_ChainParameters*);
typedef BTCK_ABI void (*fn_ctx_opts_destroy)(btck_ContextOptions*);
typedef BTCK_ABI btck_Context* (*fn_ctx_create)(const btck_ContextOptions*);
typedef BTCK_ABI void (*fn_ctx_destroy)(btck_Context*);
typedef BTCK_ABI btck_ChainstateManagerOptions* (*fn_csm_opts_create)(
    const btck_Context*, const char*, size_t, const char*, size_t);
typedef BTCK_ABI void (*fn_csm_opts_destroy)(btck_ChainstateManagerOptions*);
typedef BTCK_ABI btck_ChainstateManager* (*fn_csm_create)(const btck_ChainstateManagerOptions*);
typedef BTCK_ABI void (*fn_csm_destroy)(btck_ChainstateManager*);
typedef BTCK_ABI btck_Block* (*fn_block_create)(const void*, size_t);
typedef BTCK_ABI void (*fn_block_destroy)(btck_Block*);
typedef BTCK_ABI int (*fn_csm_process_block)(btck_ChainstateManager*, const btck_Block*, int*);

/* Optional chain-tip query ABI (present in Core v32.1 libbitcoinkernel; optional for minimal mocks) */
typedef BTCK_ABI const btck_Chain* (*fn_csm_get_active_chain)(const btck_ChainstateManager*);
typedef BTCK_ABI const btck_BlockTreeEntry* (*fn_chain_get_tip)(const btck_Chain*);
typedef BTCK_ABI int32_t (*fn_entry_get_height)(const btck_BlockTreeEntry*);
typedef BTCK_ABI const btck_BlockHash* (*fn_entry_get_hash)(const btck_BlockTreeEntry*);
typedef BTCK_ABI void (*fn_hash_to_bytes)(const btck_BlockHash*, unsigned char[32]);

static struct {
    int mode;
    int loaded;
    int halt_on_diverge;
    void* dl;
    btck_ChainParameters* cp;
    btck_Context* ctx;
    btck_ChainstateManager* csm;
    fn_chainparams_create          chainparams_create;
    fn_chainparams_destroy         chainparams_destroy;
    fn_ctx_opts_create             ctx_opts_create;
    fn_ctx_opts_set_cp             ctx_opts_set_cp;
    fn_ctx_opts_destroy            ctx_opts_destroy;
    fn_ctx_create                  ctx_create;
    fn_ctx_destroy                 ctx_destroy;
    fn_csm_opts_create             csm_opts_create;
    fn_csm_opts_destroy            csm_opts_destroy;
    fn_csm_create                  csm_create;
    fn_csm_destroy                 csm_destroy;
    fn_block_create                block_create;
    fn_block_destroy               block_destroy;
    fn_csm_process_block           csm_process_block;
    fn_csm_get_active_chain        csm_get_active_chain;
    fn_chain_get_tip               chain_get_tip;
    fn_entry_get_height            entry_get_height;
    fn_entry_get_hash              entry_get_hash;
    fn_hash_to_bytes               hash_to_bytes;
    uint64_t blocks_checked;
    uint64_t blocks_agreed;
    uint64_t divergences;
    long     last_diverge_height;
    char     lib_path[512];
    char     last_error[256];
} g_ks;

int ks_parse_mode(const char* s){
    if (!s || !s[0] || !strcmp(s, "bmc")) return KS_MODE_BMC;
    if (!strcmp(s, "dual") || !strcmp(s, "shadow")) return KS_MODE_DUAL;
    if (!strcmp(s, "kernel")) return KS_MODE_KERNEL;
    return -1;
}

const char* ks_mode_name(int mode){
    switch (mode){
        case KS_MODE_DUAL:   return "dual";
        case KS_MODE_KERNEL: return "kernel";
        default:             return "bmc";
    }
}

static btck_ChainType map_chain(const char* name){
    if (!name || !strcmp(name, "main") || !strcmp(name, "mainnet")) return BTCK_CHAIN_MAINNET;
    if (!strcmp(name, "testnet4")) return BTCK_CHAIN_TESTNET_4;
    if (!strcmp(name, "signet"))   return BTCK_CHAIN_SIGNET;
    if (!strcmp(name, "regtest"))  return BTCK_CHAIN_REGTEST;
    return BTCK_CHAIN_MAINNET;
}

static void ks_set_err(const char* msg){
    snprintf(g_ks.last_error, sizeof g_ks.last_error, "%s", msg ? msg : "unknown error");
}

static void* ks_raw_sym(void* dl, const char* name){
#ifdef BMC_WIN
    return __bmc_win_dlsym(dl, name);
#else
    return dlsym(dl, name);
#endif
}

static void* ks_sym(void* dl, const char* name){
    void* p = ks_raw_sym(dl, name);
    if (!p){
        char buf[256];
        snprintf(buf, sizeof buf, "missing symbol %s in libbitcoinkernel", name);
        ks_set_err(buf);
    }
    return p;
}

int ks_init(int mode, const char* lib_path, const char* chain_name,
            const char* datadir, int halt_on_diverge){
    ks_shutdown();
    memset(&g_ks, 0, sizeof g_ks);
    g_ks.mode = mode;
    g_ks.halt_on_diverge = halt_on_diverge ? 1 : 0;
    g_ks.last_diverge_height = -1;

    if (mode == KS_MODE_BMC) return 1;

    const char* path = (lib_path && lib_path[0]) ? lib_path :
#ifdef BMC_WIN
        "libbitcoinkernel.dll";
#elif defined(__APPLE__)
        "libbitcoinkernel.dylib";
#else
        "libbitcoinkernel.so";
#endif
    snprintf(g_ks.lib_path, sizeof g_ks.lib_path, "%s", path);

#ifdef BMC_WIN
    char werr[256]; werr[0] = 0;
    g_ks.dl = __bmc_win_dlopen(path, werr, sizeof werr);
    if (!g_ks.dl){
        ks_set_err(werr[0] ? werr : "LoadLibraryW(libbitcoinkernel.dll) failed");
        fprintf(stderr, "[kernel-shadow] ERROR: failed to load '%s': %s\n", path, g_ks.last_error);
        return 0;
    }
#else
    g_ks.dl = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!g_ks.dl){
        const char* e = dlerror();
        ks_set_err(e ? e : "dlopen(libbitcoinkernel) failed");
        fprintf(stderr, "[kernel-shadow] ERROR: failed to load '%s': %s\n", path, g_ks.last_error);
        return 0;
    }
#endif

    g_ks.chainparams_create  = (fn_chainparams_create)ks_sym(g_ks.dl, "btck_chain_parameters_create");
    g_ks.chainparams_destroy = (fn_chainparams_destroy)ks_sym(g_ks.dl, "btck_chain_parameters_destroy");
    g_ks.ctx_opts_create     = (fn_ctx_opts_create)ks_sym(g_ks.dl, "btck_context_options_create");
    g_ks.ctx_opts_set_cp     = (fn_ctx_opts_set_cp)ks_sym(g_ks.dl, "btck_context_options_set_chainparams");
    g_ks.ctx_opts_destroy    = (fn_ctx_opts_destroy)ks_sym(g_ks.dl, "btck_context_options_destroy");
    g_ks.ctx_create          = (fn_ctx_create)ks_sym(g_ks.dl, "btck_context_create");
    g_ks.ctx_destroy         = (fn_ctx_destroy)ks_sym(g_ks.dl, "btck_context_destroy");
    g_ks.csm_opts_create     = (fn_csm_opts_create)ks_sym(g_ks.dl, "btck_chainstate_manager_options_create");
    g_ks.csm_opts_destroy    = (fn_csm_opts_destroy)ks_sym(g_ks.dl, "btck_chainstate_manager_options_destroy");
    g_ks.csm_create          = (fn_csm_create)ks_sym(g_ks.dl, "btck_chainstate_manager_create");
    g_ks.csm_destroy         = (fn_csm_destroy)ks_sym(g_ks.dl, "btck_chainstate_manager_destroy");
    g_ks.block_create        = (fn_block_create)ks_sym(g_ks.dl, "btck_block_create");
    g_ks.block_destroy       = (fn_block_destroy)ks_sym(g_ks.dl, "btck_block_destroy");
    g_ks.csm_process_block   = (fn_csm_process_block)ks_sym(g_ks.dl, "btck_chainstate_manager_process_block");

    if (!g_ks.chainparams_create || !g_ks.chainparams_destroy ||
        !g_ks.ctx_opts_create || !g_ks.ctx_opts_set_cp || !g_ks.ctx_opts_destroy ||
        !g_ks.ctx_create || !g_ks.ctx_destroy ||
        !g_ks.csm_opts_create || !g_ks.csm_opts_destroy ||
        !g_ks.csm_create || !g_ks.csm_destroy ||
        !g_ks.block_create || !g_ks.block_destroy || !g_ks.csm_process_block){
        fprintf(stderr, "[kernel-shadow] ERROR: %s\n", g_ks.last_error);
        ks_shutdown();
        return 0;
    }

    /* Optional chain-tip inspection symbols */
    g_ks.csm_get_active_chain = (fn_csm_get_active_chain)ks_raw_sym(g_ks.dl, "btck_chainstate_manager_get_active_chain");
    g_ks.chain_get_tip        = (fn_chain_get_tip)ks_raw_sym(g_ks.dl, "btck_chain_get_tip");
    g_ks.entry_get_height     = (fn_entry_get_height)ks_raw_sym(g_ks.dl, "btck_block_tree_entry_get_height");
    g_ks.entry_get_hash       = (fn_entry_get_hash)ks_raw_sym(g_ks.dl, "btck_block_tree_entry_get_block_hash");
    g_ks.hash_to_bytes        = (fn_hash_to_bytes)ks_raw_sym(g_ks.dl, "btck_block_hash_to_bytes");

    char kdir[640], bdir[700];
    snprintf(kdir, sizeof kdir, "%s/kernel_shadow", (datadir && datadir[0]) ? datadir : ".");
    snprintf(bdir, sizeof bdir, "%s/blocks", kdir);
    (void)mkdir(kdir, 0755);
    (void)mkdir(bdir, 0755);

    g_ks.cp = g_ks.chainparams_create(map_chain(chain_name));
    if (!g_ks.cp){ ks_set_err("btck_chain_parameters_create failed"); ks_shutdown(); return 0; }

    btck_ContextOptions* copts = g_ks.ctx_opts_create();
    if (!copts){ ks_set_err("btck_context_options_create failed"); ks_shutdown(); return 0; }
    g_ks.ctx_opts_set_cp(copts, g_ks.cp);
    g_ks.ctx = g_ks.ctx_create(copts);
    g_ks.ctx_opts_destroy(copts);
    if (!g_ks.ctx){ ks_set_err("btck_context_create failed"); ks_shutdown(); return 0; }

    btck_ChainstateManagerOptions* mopts =
        g_ks.csm_opts_create(g_ks.ctx, kdir, strlen(kdir), bdir, strlen(bdir));
    if (!mopts){ ks_set_err("btck_chainstate_manager_options_create failed"); ks_shutdown(); return 0; }
    g_ks.csm = g_ks.csm_create(mopts);
    g_ks.csm_opts_destroy(mopts);
    if (!g_ks.csm){ ks_set_err("btck_chainstate_manager_create failed"); ks_shutdown(); return 0; }

    g_ks.loaded = 1;
    fprintf(stderr, "[kernel-shadow] ACTIVE mode=%s lib=%s chain=%s halt_on_diverge=%d\n",
            ks_mode_name(mode), g_ks.lib_path, chain_name ? chain_name : "main",
            g_ks.halt_on_diverge);
    return 1;
}

int ks_get_tip(long* height_out, unsigned char hash32_out[32]){
    if (!g_ks.loaded || !g_ks.csm) return 0;
    if (!g_ks.csm_get_active_chain || !g_ks.chain_get_tip || !g_ks.entry_get_height) return 0;
    const btck_Chain* ch = g_ks.csm_get_active_chain(g_ks.csm);
    if (!ch) return 0;
    const btck_BlockTreeEntry* tip = g_ks.chain_get_tip(ch);
    if (!tip) return 0;
    if (height_out) *height_out = (long)g_ks.entry_get_height(tip);
    if (hash32_out){
        if (g_ks.entry_get_hash && g_ks.hash_to_bytes){
            const btck_BlockHash* bh = g_ks.entry_get_hash(tip);
            if (!bh) return 0;
            g_ks.hash_to_bytes(bh, hash32_out);
        } else {
            memset(hash32_out, 0, 32);
        }
    }
    return 1;
}

int ks_verify_or_catchup(long bmc_height, const unsigned char* bmc_tip_hash32,
                         ks_block_reader_fn reader, void* reader_ctx){
    if (g_ks.mode == KS_MODE_BMC) return 1;
    if (!g_ks.loaded || !g_ks.csm) return 0;
    if (bmc_height < 0) return 1;

    long ks_tip_h = -1;
    unsigned char ks_tip_hash[32];
    memset(ks_tip_hash, 0, sizeof ks_tip_hash);
    int has_tip_api = ks_get_tip(&ks_tip_h, ks_tip_hash);
    if (!has_tip_api) return 1;

    if (ks_tip_h < bmc_height){
        if (!reader){
            ks_set_err("kernel_shadow behind bmc chainstate and no block reader supplied");
            fprintf(stderr, "[kernel-shadow] ERROR: %s (ks_tip=%ld bmc_height=%ld)\n",
                    g_ks.last_error, ks_tip_h, bmc_height);
            return 0;
        }
        size_t cap = 8u << 20;
        unsigned char* buf = (unsigned char*)malloc(cap);
        if (!buf){
            ks_set_err("out of memory during kernel_shadow catchup");
            return 0;
        }
        fprintf(stderr, "[kernel-shadow] catching up existing datadir from height %ld to %ld...\n",
                ks_tip_h + 1, bmc_height);
        for (long h = ks_tip_h + 1; h <= bmc_height; h++){
            long blen = reader(reader_ctx, h, buf, cap);
            if (blen < 80){
                char eb[160];
                snprintf(eb, sizeof eb, "failed to read archived block at height %ld during catchup (rc=%ld)", h, blen);
                ks_set_err(eb);
                fprintf(stderr, "[kernel-shadow] FATAL: %s\n", g_ks.last_error);
                free(buf);
                return 0;
            }
            btck_Block* b = g_ks.block_create(buf, (size_t)blen);
            int rc = -1;
            if (b){
                int new_block = 0;
                rc = g_ks.csm_process_block(g_ks.csm, b, &new_block);
                g_ks.block_destroy(b);
            }
            if (rc != 0){
                char eb[160];
                snprintf(eb, sizeof eb, "libbitcoinkernel rejected archived block at height %ld during catchup (rc=%d)", h, rc);
                ks_set_err(eb);
                fprintf(stderr, "[kernel-shadow] FATAL: %s\n", g_ks.last_error);
                free(buf);
                return 0;
            }
        }
        free(buf);
        if (!ks_get_tip(&ks_tip_h, ks_tip_hash)){
            ks_set_err("could not query libbitcoinkernel tip after catchup");
            return 0;
        }
    }

    if (ks_tip_h != bmc_height){
        char eb[160];
        snprintf(eb, sizeof eb, "kernel_shadow tip height mismatch: kernel=%ld bmc=%ld", ks_tip_h, bmc_height);
        ks_set_err(eb);
        fprintf(stderr, "[kernel-shadow] FATAL: %s\n", g_ks.last_error);
        return 0;
    }
    if (bmc_tip_hash32 && g_ks.entry_get_hash && g_ks.hash_to_bytes &&
        memcmp(ks_tip_hash, bmc_tip_hash32, 32) != 0){
        ks_set_err("kernel_shadow tip block hash diverges from bmc active chain");
        fprintf(stderr, "[kernel-shadow] FATAL: %s at height %ld\n", g_ks.last_error, bmc_height);
        return 0;
    }
    return 1;
}

int ks_check_block(long height, const unsigned char* blk, size_t blen, int bmc_ok){
    if (g_ks.mode == KS_MODE_BMC) return 1;
    if (!g_ks.loaded || !g_ks.csm || !blk || blen < 80) return -1;

    btck_Block* b = g_ks.block_create(blk, blen);
    int kernel_ok = 0;
    if (b){
        int new_block = 0;
        /* btck_chainstate_manager_process_block returns 0 on valid block processed, non-zero on invalid */
        int rc = g_ks.csm_process_block(g_ks.csm, b, &new_block);
        kernel_ok = (rc == 0) ? 1 : 0;
        g_ks.block_destroy(b);
    }

    __atomic_fetch_add(&g_ks.blocks_checked, 1ULL, __ATOMIC_RELAXED);

    if (g_ks.mode == KS_MODE_KERNEL){
        if (kernel_ok) __atomic_fetch_add(&g_ks.blocks_agreed, 1ULL, __ATOMIC_RELAXED);
        return kernel_ok ? 1 : 0;
    }

    /* KS_MODE_DUAL: compare bmc native verdict against libbitcoinkernel */
    if ((bmc_ok ? 1 : 0) == kernel_ok){
        __atomic_fetch_add(&g_ks.blocks_agreed, 1ULL, __ATOMIC_RELAXED);
        return 1;
    }

    __atomic_fetch_add(&g_ks.divergences, 1ULL, __ATOMIC_RELAXED);
    g_ks.last_diverge_height = height;
    fprintf(stderr,
            "[kernel-shadow] CRITICAL CONSENSUS DIVERGENCE at height=%ld: "
            "bmc=%s libbitcoinkernel=%s (halt=%d)\n",
            height, bmc_ok ? "ACCEPT" : "REJECT", kernel_ok ? "ACCEPT" : "REJECT",
            g_ks.halt_on_diverge);
    return g_ks.halt_on_diverge ? 0 : 1;
}

void ks_get_stats(ks_stats_t* out){
    if (!out) return;
    memset(out, 0, sizeof *out);
    out->mode = g_ks.mode;
    out->loaded = g_ks.loaded;
    out->halt_on_diverge = g_ks.halt_on_diverge;
    out->blocks_checked = __atomic_load_n(&g_ks.blocks_checked, __ATOMIC_RELAXED);
    out->blocks_agreed  = __atomic_load_n(&g_ks.blocks_agreed, __ATOMIC_RELAXED);
    out->divergences    = __atomic_load_n(&g_ks.divergences, __ATOMIC_RELAXED);
    out->last_diverge_height = g_ks.last_diverge_height;
    snprintf(out->lib_path, sizeof out->lib_path, "%s", g_ks.lib_path);
    snprintf(out->last_error, sizeof out->last_error, "%s", g_ks.last_error);
}

void ks_shutdown(void){
    if (g_ks.csm && g_ks.csm_destroy){ g_ks.csm_destroy(g_ks.csm); g_ks.csm = NULL; }
    if (g_ks.ctx && g_ks.ctx_destroy){ g_ks.ctx_destroy(g_ks.ctx); g_ks.ctx = NULL; }
    if (g_ks.cp && g_ks.chainparams_destroy){ g_ks.chainparams_destroy(g_ks.cp); g_ks.cp = NULL; }
    if (g_ks.dl){
#ifdef BMC_WIN
        __bmc_win_dlclose(g_ks.dl);
#else
        dlclose(g_ks.dl);
#endif
        g_ks.dl = NULL;
    }
    g_ks.loaded = 0;
}
