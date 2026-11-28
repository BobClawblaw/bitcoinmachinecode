/* fuzz/fuzz_miniscript.c -- ASan+UBSan adversarial fuzzer for Miniscript parser,
 * compiler, and script decoder (asm/miniscript.c) across P2WSH & Tapscript.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "../asm/miniscript.h"

typedef struct {
    int tapscript;
} fkey_user_t;

static int fk_from_str(void* u, const char* s, size_t n, int* key, char* err, size_t ecap) {
    (void)u;
    if (n == 0 || n > 66) {
        if (ecap) snprintf(err, ecap, "bad key len");
        return 0;
    }
    unsigned h = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_')) {
            if (ecap) snprintf(err, ecap, "bad key char");
            return 0;
        }
        h = h * 131u + c;
    }
    *key = (int)(h & 0x7fff);
    return 1;
}

static int fk_from_bytes(void* u, const uint8_t* b, size_t n, int* key) {
    fkey_user_t* ku = (fkey_user_t*)u;
    if (ku->tapscript ? (n != 32) : (n != 33)) return 0;
    unsigned h = 0;
    for (size_t i = 0; i < n; i++) h = h * 131u + b[i];
    *key = (int)(h & 0x7fff);
    return 1;
}

static int fk_from_hash(void* u, const uint8_t h20[20], int* key) {
    (void)u;
    unsigned h = 0;
    for (int i = 0; i < 20; i++) h = h * 131u + h20[i];
    *key = (int)(h & 0x7fff);
    return 1;
}

static int fk_bytes(void* u, int key, uint8_t out[33], int* n) {
    fkey_user_t* ku = (fkey_user_t*)u;
    int len = ku->tapscript ? 32 : 33;
    memset(out, 0x11, (size_t)len);
    if (!ku->tapscript) out[0] = 0x02;
    out[len - 2] = (uint8_t)((key >> 8) & 0xff);
    out[len - 1] = (uint8_t)(key & 0xff);
    *n = len;
    return 1;
}

static int fk_hash(void* u, int key, uint8_t out[20]) {
    (void)u;
    memset(out, 0x22, 20);
    out[18] = (uint8_t)((key >> 8) & 0xff);
    out[19] = (uint8_t)(key & 0xff);
    return 1;
}

static int fk_to_str(void* u, int key, char* out, size_t cap) {
    (void)u;
    int w = snprintf(out, cap, "k%d", key);
    return (w > 0 && (size_t)w < cap) ? 1 : 0;
}

static int fk_cmp(void* u, int a, int b) {
    (void)u;
    return (a < b) ? -1 : (a > b ? 1 : 0);
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) return 0;
    int tap = (data[0] & 1) ? 1 : 0;
    int mode = (data[0] >> 1) & 1;
    const uint8_t* payload = data + 1;
    size_t plen = size - 1;
    if (plen > 8192) plen = 8192;

    fkey_user_t ku = { tap };
    ms_ctx_t ctx = {
        &ku, fk_from_str, fk_from_bytes, fk_from_hash,
        fk_bytes, fk_hash, fk_to_str, fk_cmp
    };

    ms_tree_t t;
    ms_tree_init(&t, tap);
    char err[256] = {0};

    if (mode == 0) {
        /* Textual miniscript parse -> compile -> stringify */
        int root = ms_parse(&t, &ctx, (const char*)payload, plen, err, sizeof(err));
        if (root >= 0) {
            (void)ms_is_valid_top(&t, root);
            (void)ms_is_sane(&t, root);
            uint8_t sc[12000];
            int sclen = ms_to_script(&t, &ctx, root, sc, sizeof(sc));
            char str[12000];
            (void)ms_to_string(&t, &ctx, root, str, sizeof(str));
            if (sclen > 0) {
                ms_tree_t t2;
                ms_tree_init(&t2, tap);
                (void)ms_decode(&t2, &ctx, sc, (size_t)sclen);
                ms_tree_free(&t2);
            }
        }
    } else {
        /* Raw Bitcoin script decode -> stringify */
        int root = ms_decode(&t, &ctx, payload, plen);
        if (root >= 0) {
            char str[12000];
            (void)ms_to_string(&t, &ctx, root, str, sizeof(str));
        }
    }

    ms_tree_free(&t);
    return 0;
}
