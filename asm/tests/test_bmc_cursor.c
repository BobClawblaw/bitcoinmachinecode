/* asm/tests/test_bmc_cursor.c -- Unit tests for asm/bmc_cursor.h overflow-free
 * checked binary slice cursor. */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "bmc_cursor.h"

static int checks, fails;
static void ck(const char* name, int ok){
    checks++;
    if (ok) printf("  ok  %s\n", name);
    else { printf("  FAIL %s\n", name); fails++; }
}

int main(void){
    printf("== test_bmc_cursor ==\n");

    /* 1. Basic integer reads + exact remaining tracking */
    {
        unsigned char raw[] = { 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77 };
        bmc_cur_t c; bmc_cur_init(&c, raw, sizeof raw);
        uint8_t b = 0; uint16_t w = 0; uint32_t d = 0; uint64_t q = 0;
        ck("u8 read", bmc_cur_u8(&c, &b) && b == 0x12 && bmc_cur_rem(&c) == 14);
        ck("u16le read", bmc_cur_u16le(&c, &w) && w == 0x5634u && bmc_cur_rem(&c) == 12);
        ck("u32le read", bmc_cur_u32le(&c, &d) && d == 0xdebc9a78u && bmc_cur_rem(&c) == 8);
        ck("u64le read", bmc_cur_u64le(&c, &q) && q == 0x77665544332211f0ULL && bmc_cur_rem(&c) == 0);
        ck("u8 at EOF fails", !bmc_cur_u8(&c, &b));
    }

    /* 2. Overflow-free skip & bytes guards (including SIZE_MAX) */
    {
        unsigned char raw[4] = { 1, 2, 3, 4 };
        bmc_cur_t c; bmc_cur_init(&c, raw, sizeof raw);
        const unsigned char* slice = NULL;
        volatile size_t huge = (size_t)-1;
        ck("skip SIZE_MAX rejected without wrap", !bmc_cur_skip(&c, huge));
        ck("bytes SIZE_MAX rejected without wrap", !bmc_cur_bytes(&c, huge, &slice));
        ck("bytes 5 > 4 rejected", !bmc_cur_bytes(&c, 5, &slice));
        ck("bytes 4 exact accepted", bmc_cur_bytes(&c, 4, &slice) && slice == raw && bmc_cur_rem(&c) == 0);
    }

    /* 3. Canonical CompactSize: minimal forms pass, non-canonical & truncated fail */
    {
        uint64_t v = 0;
        unsigned char ok1[] = { 0xfc };
        bmc_cur_t c; bmc_cur_init(&c, ok1, sizeof ok1);
        ck("cs_canon 0xfc", bmc_cur_cs_canon(&c, 0x02000000ULL, &v) && v == 0xfc);

        unsigned char bad_fd[] = { 0xfd, 0xfc, 0x00 };
        bmc_cur_init(&c, bad_fd, sizeof bad_fd);
        ck("cs_canon rejects non-canonical 0xfd(0xfc)", !bmc_cur_cs_canon(&c, 0x02000000ULL, &v));
        bmc_cur_init(&c, bad_fd, sizeof bad_fd);
        ck("cs_relaxed accepts non-canonical 0xfd(0xfc)", bmc_cur_cs_relaxed(&c, &v) && v == 0xfc);

        unsigned char ok_fd[] = { 0xfd, 0xfd, 0x00 };
        bmc_cur_init(&c, ok_fd, sizeof ok_fd);
        ck("cs_canon accepts 0xfd(0xfd)", bmc_cur_cs_canon(&c, 0x02000000ULL, &v) && v == 0xfd);

        unsigned char bad_fe[] = { 0xfe, 0xff, 0xff, 0x00, 0x00 };
        bmc_cur_init(&c, bad_fe, sizeof bad_fe);
        ck("cs_canon rejects non-canonical 0xfe(0xffff)", !bmc_cur_cs_canon(&c, 0x02000000ULL, &v));

        unsigned char ok_fe[] = { 0xfe, 0x00, 0x00, 0x01, 0x00 };
        bmc_cur_init(&c, ok_fe, sizeof ok_fe);
        ck("cs_canon accepts 0xfe(0x10000)", bmc_cur_cs_canon(&c, 0x02000000ULL, &v) && v == 0x10000ULL);

        unsigned char over_max[] = { 0xfe, 0x01, 0x00, 0x00, 0x02 };
        bmc_cur_init(&c, over_max, sizeof over_max);
        ck("cs_canon enforces MAX_SIZE (0x02000001 rejected)", !bmc_cur_cs_canon(&c, 0x02000000ULL, &v));

        unsigned char trunc_ff[] = { 0xff, 0x01, 0x02, 0x03 };
        bmc_cur_init(&c, trunc_ff, sizeof trunc_ff);
        ck("cs_canon rejects truncated 0xff", !bmc_cur_cs_canon(&c, 0, &v));

        unsigned char ok_ff[] = { 0xff, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00 };
        bmc_cur_init(&c, ok_ff, sizeof ok_ff);
        ck("cs_canon accepts canonical 0xff(2^32)", bmc_cur_cs_canon(&c, 0, &v) && v == 0x100000000ULL);
    }

    printf("\n%s (%d checks, %d failures)\n", fails ? "TESTS FAILED" : "ALL TESTS PASSED", checks, fails);
    return fails ? 1 : 0;
}
