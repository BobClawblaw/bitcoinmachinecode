/* fuzz/fuzz_rpc_json.c -- ASan+UBSan adversarial fuzzer for JSON-RPC parser
 * and serializer (asm/rpc_json.c), exercising both heap and arena allocators.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include "../asm/rpc_json.h"

static int null_sink(void* ctx, const char* p, size_t n) {
    (void)p;
    size_t* tot = (size_t*)ctx;
    *tot += n;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > 65536) size = 65536;
    if (size == 0) return 0;

    int use_arena = (data[0] & 1);
    int pretty = (data[0] & 2) ? 2 : 0;
    const char* body = (const char*)(data + 1);
    size_t blen = size - 1;

    if (use_arena) rj_arena_begin();
    rj_val* v = rj_parse(body, blen);
    if (v) {
        long m = rj_measure(v, pretty);
        size_t written = 0;
        int rc = rj_write_to(v, pretty, null_sink, &written);
        if (rc == 0 && m >= 0 && (size_t)m != written) abort();
        rj_free(v);
    }
    if (use_arena) rj_arena_end();
    return 0;
}
