/* fuzz/fuzz_psbt_descriptor.c -- Coverage-guided ASan+UBSan fuzzer for
 * output descriptors (`asm/descriptor.c`) and PSBT v0/v2 Updater
 * (`asm/psbt_update.c`), seeded with Core qa-assets (7,146 PSBT + 3,699 descriptor seeds).
 */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "descriptor.h"
#include "psbt_update.h"

static descr_t g_d;
static descr_t g_fixed_d;
static int g_fixed_ok = 0;

static void ensure_fixed_desc(void) {
    if (!g_fixed_ok) {
        char err[256];
        /* Standard BIP84 test vector descriptor for PSBT Updater torture */
        const char* s =
            "wpkh([73c5da0a/84h/0h/0h]xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V/0/*)";
        g_fixed_ok = descr_parse(s, &g_fixed_d, err, sizeof(err)) ? 1 : -1;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    ensure_fixed_desc();
    if (size == 0 || size > 65536) return 0;

    /* 1. Descriptor parser + checksum + expansion at indices 0..2 */
    size_t slen = size < 1350 ? size : 1350;
    char text[1400];
    size_t out_n = 0;
    for (size_t i = 0; i < slen; i++) {
        if (data[i] == 0) break;
        text[out_n++] = (char)data[i];
    }
    text[out_n] = '\0';

    char csum[9] = {0};
    (void)descr_checksum(text, csum);

    char err[256] = {0};
    memset(&g_d, 0, sizeof(g_d));
    if (descr_parse(text, &g_d, err, sizeof(err)) == 1) {
        descr_spk_t spks[4];
        (void)descr_expand(&g_d, 0, spks, 4);
        if (g_d.ranged) {
            (void)descr_expand(&g_d, 1, spks, 4);
        }
    }

    /* 2. PSBT raw binary updater with valid descriptor set (catches malformed PSBT varints/keys/maps) */
    if (g_fixed_ok == 1) {
        pu_desc_t dv[1];
        dv[0].d = &g_fixed_d;
        dv[0].lo = 0;
        dv[0].hi = 8;
        unsigned char outbuf[65536];
        (void)psbt_update_bytes_from_descs(data, (long)size, dv, 1, outbuf, sizeof(outbuf));
    }
    return 0;
}
