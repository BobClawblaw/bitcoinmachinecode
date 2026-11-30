/* asm/daemon/kernel_shadow.c -- dlopen() bridge to Bitcoin Core v32.1's
 * libbitcoinkernel C API (src/kernel/bitcoinkernel.h). */
#include "kernel_shadow.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef BMC_WIN
#include <dlfcn.h>
#endif
#include <sys/stat.h>
#include <errno.h>
#include "log_ts.h"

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

typedef btck_ChainParameters* (*fn_chainparams_create)(btck_ChainType);
typedef void (*fn_chainparams_destroy)(btck_ChainParameters*);
typedef btck_ContextOptions* (*fn_ctx_opts_create)(void);
typedef void (*fn_ctx_opts_set_cp)(btck_ContextOptions*, const btck_ChainParameters*);
typedef void (*fn_ctx_opts_destroy)(btck_ContextOptions*);
typedef btck_Context* (*fn_ctx_create)(const btck_ContextOptions*);
typedef void (*fn_ctx_destroy)(btck_Context*);
typedef btck_ChainstateManagerOptions* (*fn_csm_opts_create)(
    const btck_Context*, const char*, size_t, const char*, size_t);
typedef void (*fn_csm_opts_destroy)(btck_ChainstateManagerOptions*);
typedef btck_ChainstateManager* (*fn_csm_create)(const btck_ChainstateManagerOptions*);
typedef void (*fn_csm_destroy)(btck_ChainstateManager*);
typedef btck_Block* (*fn_block_create)(const void*, size_t);
typedef void (*fn_block_destroy)(btck_Block*);
typedef int (*fn_csm_process_block)(btck_ChainstateManager*, const btck_Block*, int*);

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

#ifndef BMC_WIN
static btck_ChainType map_chain(const char* name){
    if (!name || !strcmp(name, "main") || !strcmp(name, "mainnet")) return BTCK_CHAIN_MAINNET;
    if (!strcmp(name, "testnet4")) return BTCK_CHAIN_TESTNET_4;
    if (!strcmp(name, "signet"))   return BTCK_CHAIN_SIGNET;
    if (!strcmp(name, "regtest"))  return BTCK_CHAIN_REGTEST;
    return BTCK_CHAIN_MAINNET;
}
#endif

static void ks_set_err(const char* msg){
    snprintf(g_ks.last_error, sizeof g_ks.last_error, "%s", msg ? msg : "unknown error");
}

#ifndef BMC_WIN
static void* ks_sym(void* dl, const char* name){
    void* p = dlsym(dl, name);
    if (!p){
        char buf[256];
        snprintf(buf, sizeof buf, "missing symbol %s in libbitcoinkernel", name);
        ks_set_err(buf);
    }
    return p;
}
#endif

int ks_init(int mode, const char* lib_path, const char* chain_name,
            const char* datadir, int halt_on_diverge){
    ks_shutdown();
    memset(&g_ks, 0, sizeof g_ks);
    g_ks.mode = mode;
    g_ks.halt_on_diverge = halt_on_diverge ? 1 : 0;
    g_ks.last_diverge_height = -1;

    if (mode == KS_MODE_BMC) return 1;

#ifdef BMC_WIN
    (void)lib_path; (void)chain_name; (void)datadir;
    ks_set_err("libbitcoinkernel dlopen is not supported on static BMC_WIN builds");
    fprintf(stderr, "[kernel-shadow] ERROR: %s\n", g_ks.last_error);
    return 0;
#else

    const char* path = (lib_path && lib_path[0]) ? lib_path :
#ifdef __APPLE__
        "libbitcoinkernel.dylib";
#else
        "libbitcoinkernel.so";
#endif
    snprintf(g_ks.lib_path, sizeof g_ks.lib_path, "%s", path);

    g_ks.dl = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!g_ks.dl){
        const char* e = dlerror();
        ks_set_err(e ? e : "dlopen(libbitcoinkernel) failed");
        fprintf(stderr, "[kernel-shadow] ERROR: failed to load '%s': %s\n", path, g_ks.last_error);
        return 0;
    }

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
#endif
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
#ifndef BMC_WIN
    if (g_ks.dl){ dlclose(g_ks.dl); g_ks.dl = NULL; }
#endif
    g_ks.loaded = 0;
}
