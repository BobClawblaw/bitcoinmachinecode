/* asm/tests/test_kernel_shadow.c -- Unit tests for daemon/kernel_shadow.c:
 * compiles a mock libbitcoinkernel shared library implementing Core v32.1's
 * btck_* C ABI and exercises bmc, dual (agree + divergence halt/continue),
 * and kernel primary modes. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include "daemon/kernel_shadow.h"

static int checks, fails;
static void ck(const char* name, int ok){
    checks++;
    if (ok) printf("  ok  %s\n", name);
    else { printf("  FAIL %s\n", name); fails++; }
}

static const char* MOCK_SRC =
    "#include <stddef.h>\n"
    "#include <stdint.h>\n"
    "#include <stdlib.h>\n"
    "typedef uint8_t btck_ChainType;\n"
    "struct dummy { int tag; uint8_t first_byte; };\n"
    "void* btck_chain_parameters_create(btck_ChainType t){ struct dummy* d = calloc(1, sizeof *d); if(d) d->tag = (int)t; return d; }\n"
    "void  btck_chain_parameters_destroy(void* p){ free(p); }\n"
    "void* btck_context_options_create(void){ return calloc(1, sizeof(struct dummy)); }\n"
    "void  btck_context_options_set_chainparams(void* o, const void* cp){ (void)o; (void)cp; }\n"
    "void  btck_context_options_destroy(void* p){ free(p); }\n"
    "void* btck_context_create(const void* o){ (void)o; return calloc(1, sizeof(struct dummy)); }\n"
    "void  btck_context_destroy(void* p){ free(p); }\n"
    "void* btck_chainstate_manager_options_create(const void* c, const char* d, size_t dl, const char* b, size_t bl){ (void)c;(void)d;(void)dl;(void)b;(void)bl; return calloc(1, sizeof(struct dummy)); }\n"
    "void  btck_chainstate_manager_options_destroy(void* p){ free(p); }\n"
    "void* btck_chainstate_manager_create(const void* o){ (void)o; return calloc(1, sizeof(struct dummy)); }\n"
    "void  btck_chainstate_manager_destroy(void* p){ free(p); }\n"
    "void* btck_block_create(const void* raw, size_t len){ if (!raw || len < 80) return NULL; struct dummy* d = calloc(1, sizeof *d); if(d) d->first_byte = ((const uint8_t*)raw)[0]; return d; }\n"
    "void  btck_block_destroy(void* p){ free(p); }\n"
    "/* Mock rule: blocks starting with byte 0x01 are valid (rc=0); 0xFF are invalid (rc=1). */\n"
    "int   btck_chainstate_manager_process_block(void* csm, const void* blk, int* nb){ (void)csm; if(nb) *nb = 1; const struct dummy* d = (const struct dummy*)blk; return (d && d->first_byte == 0x01) ? 0 : 1; }\n";

int main(void){
    printf("== test_kernel_shadow ==\n");

    ck("mode parse bmc", ks_parse_mode("bmc") == KS_MODE_BMC);
    ck("mode parse dual", ks_parse_mode("dual") == KS_MODE_DUAL);
    ck("mode parse shadow alias", ks_parse_mode("shadow") == KS_MODE_DUAL);
    ck("mode parse kernel", ks_parse_mode("kernel") == KS_MODE_KERNEL);
    ck("mode parse invalid", ks_parse_mode("invalid") == -1);

    /* Default KS_MODE_BMC succeeds without any library */
    ck("bmc mode init ok without lib", ks_init(KS_MODE_BMC, NULL, "main", "/tmp", 1) == 1);
    unsigned char blk_valid[80]; memset(blk_valid, 0, sizeof blk_valid); blk_valid[0] = 0x01;
    unsigned char blk_bad[80];   memset(blk_bad, 0, sizeof blk_bad);     blk_bad[0]   = 0xFF;
    ck("bmc mode check passes", ks_check_block(1, blk_valid, sizeof blk_valid, 1) == 1);

    /* Missing library fails closed in dual/kernel modes */
    ck("dual mode fails closed on missing lib",
       ks_init(KS_MODE_DUAL, "/nonexistent/libbitcoinkernel.so", "main", "/tmp", 1) == 0);
    ck("kernel mode fails closed on missing lib",
       ks_init(KS_MODE_KERNEL, "/nonexistent/libbitcoinkernel.so", "main", "/tmp", 1) == 0);

    /* Build mock libbitcoinkernel shared object in temp dir */
    char dir[] = "/tmp/bmc_ks_test_XXXXXX";
    if (!mkdtemp(dir)){ printf("  FAIL mkdtemp\n"); return 1; }
    char src[256], lib[256], cmd[640];
    snprintf(src, sizeof src, "%s/mock_kernel.c", dir);
#ifdef __APPLE__
    snprintf(lib, sizeof lib, "%s/libmockkernel.dylib", dir);
    snprintf(cmd, sizeof cmd, "cc -shared -fPIC -O2 -o %s %s 2>/dev/null", lib, src);
#else
    snprintf(lib, sizeof lib, "%s/libmockkernel.so", dir);
    snprintf(cmd, sizeof cmd, "cc -shared -fPIC -O2 -o %s %s 2>/dev/null", lib, src);
#endif
    FILE* f = fopen(src, "w");
    if (!f){ printf("  FAIL fopen mock\n"); return 1; }
    fputs(MOCK_SRC, f);
    fclose(f);
    int brc = system(cmd);
    ck("mock libbitcoinkernel compiled", brc == 0);

    if (brc == 0){
        ks_stats_t st;
        /* Dual mode with halt_on_diverge=1 */
        ck("dual mode loads mock libbitcoinkernel", ks_init(KS_MODE_DUAL, lib, "regtest", dir, 1) == 1);
        ck("dual mode: both accept -> returns 1", ks_check_block(100, blk_valid, sizeof blk_valid, 1) == 1);
        ck("dual mode: both reject -> returns 1 (agreement)", ks_check_block(101, blk_bad, sizeof blk_bad, 0) == 1);
        ck("dual mode: bmc accepts, kernel rejects -> halts (returns 0)",
           ks_check_block(102, blk_bad, sizeof blk_bad, 1) == 0);
        ks_get_stats(&st);
        ck("dual stats: checked=3 agreed=2 divergences=1 last_h=102",
           st.loaded == 1 && st.blocks_checked == 3 && st.blocks_agreed == 2 &&
           st.divergences == 1 && st.last_diverge_height == 102);

        /* Dual mode with halt_on_diverge=0 logs divergence but returns 1 */
        ck("dual mode (no-halt) init ok", ks_init(KS_MODE_DUAL, lib, "main", dir, 0) == 1);
        ck("dual mode (no-halt): divergence returns 1 but increments counter",
           ks_check_block(200, blk_bad, sizeof blk_bad, 1) == 1);
        ks_get_stats(&st);
        ck("dual (no-halt) recorded divergence at 200", st.divergences == 1 && st.last_diverge_height == 200);

        /* Kernel primary mode */
        ck("kernel mode init ok", ks_init(KS_MODE_KERNEL, lib, "main", dir, 1) == 1);
        ck("kernel mode accepts valid block regardless of bmc_ok",
           ks_check_block(300, blk_valid, sizeof blk_valid, 0) == 1);
        ck("kernel mode rejects invalid block regardless of bmc_ok",
           ks_check_block(301, blk_bad, sizeof blk_bad, 1) == 0);
        ks_shutdown();
    }

    /* Optional real Bitcoin Core libbitcoinkernel.so integration check */
    {
        const char* real_lib = getenv("BMC_TEST_KERNEL_LIB");
        if (real_lib && real_lib[0]) {
            char rdir[256];
            snprintf(rdir, sizeof rdir, "%s/real_kernel", dir);
            int rok = ks_init(KS_MODE_DUAL, real_lib, "regtest", rdir, 1);
            ck("real libbitcoinkernel.so loads and initializes btck_* ABI", rok == 1);
            if (rok == 1) {
                unsigned char junk[80];
                memset(junk, 0xaa, sizeof junk);
                ck("real libbitcoinkernel rejects corrupt block (bmc_ok=0 -> agree)",
                   ks_check_block(1, junk, sizeof junk, 0) == 1);
                ck("real libbitcoinkernel halts on divergence (bmc_ok=1 -> halt)",
                   ks_check_block(1, junk, sizeof junk, 1) == 0);
                ks_shutdown();
            }
        }
    }

    /* Clean temp files */
    snprintf(cmd, sizeof cmd, "rm -rf %s", dir);
    if (system(cmd) != 0) {}

    printf("\n%s (%d checks, %d failures)\n", fails ? "TESTS FAILED" : "ALL TESTS PASSED", checks, fails);
    return fails ? 1 : 0;
}
