/* bmc_cur_cs_relaxed (asm/bmc_cursor.h, used by asm/daemon/blk_submit.c): submitblock pre-parse. */
#include <stdint.h>
#include <string.h>
typedef unsigned char u8; typedef unsigned long long u64;
#include "../gen/cs_blk_submit.inc"
static int bmc_rd(const u8* b, const u8* end, uint64_t* v, unsigned* used){
    bmc_cur_t cur;
    bmc_cur_init(&cur, b, (size_t)(end - b));
    uint64_t x = 0;
    int ok = bmc_cur_cs_relaxed(&cur, &x);
    *v = x;
    *used = ok ? (unsigned)(cur.p - b) : 0u;
    return ok;
}
#include "cs_check.h"
