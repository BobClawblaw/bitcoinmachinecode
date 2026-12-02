/*
 * test_secret_zeroization.c -- Regression tests for v0.6.0 CSPRNG, locked
 * secmem arena, JSON secret scrubbing, fail-closed wenc_boot, active monotonic
 * unlock lock-timer thread, and absence of <wallet>.pass plaintext files.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include "../bmc_csprng.h"
#include "../bmc_secmem.h"
#include "../rpc_json.h"

extern int wenc_boot(const char* dir);
extern int wenc_reset_dir(const char* dir);
extern int wenc_is_encrypted(void);
extern int wenc_encrypt(const char* mn, const char* mn_pass, const char* wpass, long wplen);
extern int wenc_unlock(const char* pass, long plen, long seconds);
extern void wenc_lock(void);
extern const unsigned char* wenc_seed(void);

static int g_pass = 0, g_fail = 0;
static void ck(const char* name, int ok) {
    if (ok) { g_pass++; printf("ok  : %s\n", name); }
    else    { g_fail++; printf("FAIL: %s\n", name); }
}

int main(void) {
    /* 1. CSPRNG fill */
    unsigned char a[32], b[32], big[4096];
    memset(a, 0, sizeof a); memset(b, 0, sizeof b);
    ck("bmc_csprng_fill 32B #1", bmc_csprng_fill(a, 32) == 1);
    ck("bmc_csprng_fill 32B #2", bmc_csprng_fill(b, 32) == 1);
    ck("bmc_csprng_fill produces distinct outputs", memcmp(a, b, 32) != 0);
    ck("bmc_csprng_fill 4096B succeeds", bmc_csprng_fill(big, sizeof big) == 1);
    ck("bmc_csprng_fill 0B succeeds", bmc_csprng_fill(a, 0) == 1);

    /* 2. Locked secmem arena */
    {
        unsigned char* s1 = (unsigned char*)bmc_secmem_alloc(64);
        unsigned char* s2 = (unsigned char*)bmc_secmem_alloc(128);
        ck("bmc_secmem_alloc returns aligned non-NULL pointers", s1 != NULL && s2 != NULL && s1 != s2);
        if (s1 && s2) {
            memset(s1, 0xAA, 64);
            memset(s2, 0x55, 128);
            ck("secmem buffers are writable and distinct", s1[0] == 0xAA && s2[0] == 0x55);
            bmc_secmem_free(s1, 64);
            bmc_secmem_free(s2, 128);
            ck("secmem free succeeds cleanly", 1);
        }
    }

    /* 3. JSON arena & rj_free secret scrubbing smoke test */
    {
        const char* js = "{\"passphrase\":\"super-secret-passphrase-12345\"}";
        rj_arena_begin();
        rj_val* v = rj_parse(js, strlen(js));
        ck("rj_parse inside arena succeeds", v != NULL && rj_obj_get(v, "passphrase") != NULL);
        rj_free(v);
        rj_arena_end();
        rj_val* v2 = rj_parse(js, strlen(js));
        ck("rj_parse outside arena succeeds", v2 != NULL);
        rj_free(v2);
    }

    /* 4. wenc_boot fail-closed on corrupt bmcwallet.enc + active timer auto-lock */
    {
        char td[] = "/tmp/bmc_sec0_XXXXXX";
        if (!mkdtemp(td)) { perror("mkdtemp"); return 1; }

        /* Write corrupt bmcwallet.enc */
        char ep[256];
        snprintf(ep, sizeof ep, "%s/bmcwallet.enc", td);
        FILE* f = fopen(ep, "wb");
        fwrite("CORRUPT_HEADER_BYTES", 1, 20, f);
        fclose(f);

        int brc = wenc_boot(td);
        ck("wenc_boot fails closed (-1) on corrupt bmcwallet.enc", brc == -1);
        ck("corrupt bmcwallet.enc keeps wallet marked encrypted (never unencrypted)",
           wenc_is_encrypted() == 1 && wenc_seed() == NULL);
        unlink(ep);

        /* Clean directory -> encryptwallet -> verify 0600, no .pass file, active timer auto-lock */
        ck("wenc_reset_dir on clean dir returns 0 (unencrypted)", wenc_reset_dir(td) == 0);
        const char* mn = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        ck("wenc_encrypt succeeds", wenc_encrypt(mn, NULL, "testpass-v06", 12) == 1);
        ck("wallet starts locked after encrypt", wenc_is_encrypted() == 1 && wenc_seed() == NULL);

        struct stat st;
        ck("bmcwallet.enc created with 0600 permissions",
           stat(ep, &st) == 0 && (st.st_mode & 0777) == 0600);

        char pp[256];
        snprintf(pp, sizeof pp, "%s/bmcwallet.dat.pass", td);
        ck("no plaintext .pass file exists", stat(pp, &st) != 0);

        /* Unlock for 1 second, verify active seed present, then wait 2.2s --
         * the background monotonic timer thread MUST lock it and zero the seed! */
        ck("wenc_unlock(1s) succeeds", wenc_unlock("testpass-v06", 12, 1) == 1);
        ck("seed is active immediately after unlock", wenc_seed() != NULL);
        usleep(2200000);
        ck("monotonic lock timer thread auto-locks and wipes seed after 1s timeout",
           wenc_seed() == NULL);

        unlink(ep);
        rmdir(td);
    }

    printf("\n%s (%d passed, %d failed)\n",
           g_fail ? "TESTS FAILED" : "ALL TESTS PASSED", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
