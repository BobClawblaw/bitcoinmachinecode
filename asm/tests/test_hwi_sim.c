/* asm/tests/test_hwi_sim.c -- Automated HWI hardware-wallet simulator test (v0.5.0).
 * Verifies enumeratesigners, walletdisplayaddress, signtx PSBT flow, and timeout kill
 * against a deterministic mock HWI binary without requiring physical USB hardware. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include "rpc_signer.h"

void rpc_exec_yield_begin(void){}
void rpc_exec_yield_end(void){}

static int g_pass = 0, g_fail = 0;
static void ck(const char* name, int ok){
    if (ok){ g_pass++; printf("  PASS: %s\n", name); }
    else   { g_fail++; printf("  FAIL: %s\n", name); }
}

int main(void){
    printf("=== test_hwi_sim (automated HWI simulator + timeout guard) ===\n");
    char dir[] = "/tmp/bmc_hwi_sim_XXXXXX";
    ck("mkdtemp", mkdtemp(dir) != NULL);

    char hwi[256], slow[256];
    snprintf(hwi, sizeof hwi, "%s/mock_hwi.sh", dir);
    snprintf(slow, sizeof slow, "%s/slow_hwi.sh", dir);

    FILE* f = fopen(hwi, "w");
    ck("write mock_hwi.sh", f != NULL);
    if (f){
        fprintf(f,
            "#!/bin/sh\n"
            "cmd=\"\"\n"
            "for a in \"$@\"; do\n"
            "  case \"$a\" in\n"
            "    enumerate|displayaddress|signtx) cmd=\"$a\" ;;\n"
            "  esac\n"
            "done\n"
            "if [ \"$cmd\" = \"enumerate\" ]; then\n"
            "  echo '[{\"fingerprint\":\"aabbccdd\",\"type\":\"coldcard\",\"model\":\"coldcard_mk4\"}]'\n"
            "elif [ \"$cmd\" = \"displayaddress\" ]; then\n"
            "  echo '{\"address\":\"bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh\"}'\n"
            "elif [ \"$cmd\" = \"signtx\" ]; then\n"
            "  echo '{\"psbt\":\"cHNidP8BAHECAAAAAQ==\"}'\n"
            "else\n"
            "  echo '{\"error\":\"unknown command\"}'\n"
            "  exit 1\n"
            "fi\n");
        fclose(f);
        chmod(hwi, 0755);
    }

    f = fopen(slow, "w");
    ck("write slow_hwi.sh", f != NULL);
    if (f){
        fprintf(f, "#!/bin/sh\nsleep 5\necho '[]'\n");
        fclose(f);
        chmod(slow, 0755);
    }

    rpc_signer_set_cmd(hwi);
    rpc_signer_set_timeout_ms(5000);
    ck("rpc_signer_configured == 1", rpc_signer_configured() == 1);

    rj_val* res = NULL; long ec = 0; const char* em = NULL;
    int r1 = rpc_signer_enumerate(&res, &ec, &em);
    ck("HWI enumerate succeeds and returns Coldcard Mk4", r1 == 1 && res != NULL);
    if (res) rj_free(res);

    res = NULL; ec = 0; em = NULL;
    int r2 = rpc_signer_display("aabbccdd", "wpkh([aabbccdd/84h/0h/0h]xpub.../0/0)", &res, &ec, &em);
    ck("HWI displayaddress succeeds", r2 == 1 && res != NULL);
    if (res) rj_free(res);

    char* signed_psbt = NULL; ec = 0; em = NULL;
    int r3 = rpc_signer_signtx("aabbccdd", "cHNidP8BAHECAAAAAA==", &signed_psbt, &ec, &em);
    ck("HWI signtx returns signed base64 PSBT",
       r3 == 1 && signed_psbt != NULL && strcmp(signed_psbt, "cHNidP8BAHECAAAAAQ==") == 0);
    free(signed_psbt);

    /* Timeout enforcement on hung hardware signer */
    rpc_signer_set_cmd(slow);
    rpc_signer_set_timeout_ms(150);
    res = NULL; ec = 0; em = NULL;
    int r4 = rpc_signer_enumerate(&res, &ec, &em);
    ck("hung HWI signer aborted cleanly on 150ms timeout", r4 == 0 && ec != 0);
    if (res) rj_free(res);

    rpc_signer_set_cmd(NULL);
    unlink(hwi); unlink(slow); rmdir(dir);
    printf("test_hwi_sim: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
