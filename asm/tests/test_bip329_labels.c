/* asm/tests/test_bip329_labels.c -- Verify BIP329 JSONL wallet label export/import (v0.5.0). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

extern int lbl_set(const char* path, const char* addr, const char* label);
extern int lbl_get(const char* path, const char* addr, char* out, int cap);
extern int lbl_count(const char* path);
extern int lbl_export_bip329(const char* labels_path, const char* out_jsonl_path);
extern int lbl_import_bip329(const char* labels_path, const char* in_jsonl_path);

static int g_pass = 0, g_fail = 0;
static void ck(const char* name, int ok){
    if (ok){ g_pass++; printf("  PASS: %s\n", name); }
    else   { g_fail++; printf("  FAIL: %s\n", name); }
}

int main(void){
    printf("=== test_bip329_labels (BIP329 JSONL export/import) ===\n");
    char dir[] = "/tmp/bmc_bip329_XXXXXX";
    ck("mkdtemp", mkdtemp(dir) != NULL);

    char l1[256], l2[256], jpath[256];
    snprintf(l1, sizeof l1, "%s/labels1.dat", dir);
    snprintf(l2, sizeof l2, "%s/labels2.dat", dir);
    snprintf(jpath, sizeof jpath, "%s/export.jsonl", dir);

    ck("set label 1", lbl_set(l1, "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh", "cold storage \"vault\"") == 0);
    ck("set label 2", lbl_set(l1, "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr", "taproot \\ hardware") == 0);

    int exp_n = lbl_export_bip329(l1, jpath);
    ck("lbl_export_bip329 exported 2 records", exp_n == 2);

    struct stat sb;
    ck("exported jsonl file has mode 0600", stat(jpath, &sb) == 0 && (sb.st_mode & 0777) == 0600);

    /* Append a non-addr BIP329 tx record to verify importer skips non-addr lines cleanly */
    FILE* f = fopen(jpath, "a");
    if (f){
        fprintf(f, "{\"type\":\"tx\",\"ref\":\"0000000000000000000000000000000000000000000000000000000000000001\",\"label\":\"ignored tx\"}\n");
        fclose(f);
    }

    int imp_n = lbl_import_bip329(l2, jpath);
    ck("lbl_import_bip329 imported 2 addr records and skipped tx record", imp_n == 2 && lbl_count(l2) == 2);

    char got1[256] = "", got2[256] = "";
    lbl_get(l2, "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh", got1, sizeof got1);
    lbl_get(l2, "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr", got2, sizeof got2);
    ck("label 1 quotes unescaped identically", strcmp(got1, "cold storage \"vault\"") == 0);
    ck("label 2 backslash unescaped identically", strcmp(got2, "taproot \\ hardware") == 0);

    unlink(l1); unlink(l2); unlink(jpath); rmdir(dir);
    printf("test_bip329_labels: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
