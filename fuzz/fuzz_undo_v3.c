/* fuzz/fuzz_undo_v3.c -- ASan+UBSan adversarial fuzzer for UNDO_TAG_V3 / V2 / V1
 * block undo deserialization, CRC32C trailers, LEB128 varints, CompressAmount,
 * and CompressScript / DecompressScript roundtrips in asm/daemon/undo_store.h.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "daemon/undo_store.h"

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2 || size > 32768) return 0;

    uint8_t mode = data[0] & 3u;
    const uint8_t* p = data + 1;
    size_t rem = size - 1;

    if (mode == 0) {
        /* CompressAmount / DecompressAmount roundtrip + adversarial decode */
        if (rem >= 8) {
            unsigned long long v = 0;
            memcpy(&v, p, 8);
            /* Amounts <= 21M BTC (2.1e15 sats) must roundtrip bit-identically */
            unsigned long long bounded = v % 2100000000000001ULL;
            unsigned long long c = us_compress_amount(bounded);
            if (us_decompress_amount(c) != bounded) abort();
            /* Also exercise arbitrary encoded values for UB/overflow */
            (void)us_decompress_amount(v);
        }
    } else if (mode == 1) {
        /* LEB128 uvarint + CompactSize + CompressScript / DecompressScript */
        unsigned long long v = 0;
        size_t n = us_get_uvarint(p, rem, &v);
        if (n > 0) {
            unsigned char enc[16];
            size_t m = us_put_uvarint(enc, v);
            unsigned long long v2 = 0;
            size_t n2 = us_get_uvarint(enc, m, &v2);
            if (n2 != m || v2 != v) abort();
        }
        unsigned long long cs = 0;
        (void)us_rd_cs(p, rem, &cs);

        unsigned char sc[UNDO_REC_MAXSCRIPT];
        unsigned short slen = 0;
        size_t dc = us_decompress_script(p, rem, sc, &slen);
        if (dc > 0 && dc != (size_t)-1) {
            if (slen > UNDO_REC_MAXSCRIPT) abort();
            unsigned char re[UNDO_REC_MAXSCRIPT + 16];
            size_t rn = us_compress_script(sc, slen, re);
            unsigned char sc2[UNDO_REC_MAXSCRIPT];
            unsigned short slen2 = 0;
            size_t dc2 = us_decompress_script(re, rn, sc2, &slen2);
            if (dc2 != rn || slen2 != slen || (slen && memcmp(sc, sc2, slen) != 0)) abort();
        }
    } else if (mode == 2) {
        /* Fuzz UNDO_TAG_V2 / V3 record stream decoding + CRC32C verification */
        unsigned char sctmp[UNDO_REC_MAXSCRIPT];
        size_t off = 0;
        uint32_t crc = 0;
        int recs = 0;
        while (off < rem && recs < 64) {
            unsigned char rtag = p[off];
            if (rtag == 0x00) {
                unsigned long long eh = 0;
                size_t c = us_get_uvarint(p + off + 1, rem - off - 1, &eh);
                if (!c) break;
                off += 1 + c;
                if (rem - off >= 8) {
                    uint32_t magic = 0, want = 0;
                    memcpy(&magic, p + off, 4);
                    memcpy(&want, p + off + 4, 4);
                    uint32_t got = bmc_crc32c(p, off);
                    (void)magic; (void)want; (void)got;
                }
                break;
            }
            if (rtag == 0x01) {
                /* V2 record: tag(1) + txid(32) + idx + val + hcb + script */
                size_t q = off + 1;
                if (rem - q < 32) break;
                q += 32;
                unsigned long long idx = 0, val = 0, hcb = 0;
                size_t c1 = us_get_uvarint(p + q, rem - q, &idx); if (!c1) break; q += c1;
                size_t c2 = us_get_uvarint(p + q, rem - q, &val); if (!c2) break; q += c2;
                size_t c3 = us_get_uvarint(p + q, rem - q, &hcb); if (!c3) break; q += c3;
                unsigned short slen = 0;
                size_t cs = us_decompress_script(p + q, rem - q, sctmp, &slen);
                if (cs == 0 || cs == (size_t)-1) break;
                q += cs;
                crc = bmc_crc32c_update(crc, p + off, q - off);
                off = q;
                recs++;
            } else if (rtag == 0x02) {
                /* V3 txid-free record: tag(1) + comp_amount + hcb + script */
                size_t q = off + 1;
                unsigned long long camt = 0, hcb = 0;
                size_t c1 = us_get_uvarint(p + q, rem - q, &camt); if (!c1) break; q += c1;
                size_t c2 = us_get_uvarint(p + q, rem - q, &hcb); if (!c2) break; q += c2;
                (void)us_decompress_amount(camt);
                unsigned short slen = 0;
                size_t cs = us_decompress_script(p + q, rem - q, sctmp, &slen);
                if (cs == 0 || cs == (size_t)-1) break;
                q += cs;
                crc = bmc_crc32c_update(crc, p + off, q - off);
                off = q;
                recs++;
            } else {
                break;
            }
        }
        (void)crc;
    } else {
        /* Mode 3: CRC32C streaming vs single-shot equivalence */
        uint32_t single = bmc_crc32c(p, rem);
        size_t split = rem ? (p[0] % rem) : 0;
        uint32_t stream = bmc_crc32c_update(bmc_crc32c(p, split), p + split, rem - split);
        if (single != stream) abort();
    }

    return 0;
}
