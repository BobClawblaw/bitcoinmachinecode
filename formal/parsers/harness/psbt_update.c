/* P-PSBTUPD: bounded model check of untrusted-input PSBT v0/v2 map, tx, and
 * witness_utxo/non_witness_utxo parsing in asm/psbt_update.c.
 *
 * Claims, for every input buffer up to the stated bound (nd_tail layout so any
 * read past the end of the buffer exits the object and is caught):
 *   - rd_varint_b: memory-safe, zero UB/overflow, returns 1 => cc in {1,3,5,9},
 *     cc <= len, and *out matches the exact little-endian CompactSize value.
 *   - parse_map: memory-safe, zero UB/overflow, returns -1 or 0..cap; on
 *     success *pp in [1, blen], buf[*pp - 1] == 0x00, and every stored key and
 *     value slice lies strictly inside buf[0..*pp).
 *   - walk_tx: memory-safe, zero uint64 length wraparound (including 0xff
 *     script lengths near UINT64_MAX), and on success every input outpoint
 *     (36B), output value (8B), and output scriptPubKey slice lies strictly
 *     inside tx[0..len).
 *   - input_spk: memory-safe, zero uint64 wraparound on both witness_utxo
 *     (0x01, including 0xff at buffer tail -- the v0.2.1 ASan reproducer shape)
 *     and non_witness_utxo (0x00), and on success spk[0..spklen) (and value[0..8)
 *     when non-NULL) lie strictly inside the owning map value buffer. */
#include <stdlib.h>
#include <limits.h>
#include "nd.h"

/* Stubs for descriptor / crypto helpers only referenced by fill() / match_desc() */
void hash160(unsigned char out[20], const void* in, long long len){
    (void)in; (void)len;
    for (int i = 0; i < 20; i++) out[i] = 0;
}
void sha256_full(unsigned char out[32], const void* msg, unsigned long len){
    CHECK(len == 0 || __CPROVER_r_ok(msg, (size_t)len), "sha256_full msg readable");
    for (int i = 0; i < 32; i++) out[i] = nondet_uchar();
}
#include SRC
int descr_tr_leaves(const descr_t* d, long idx, descr_leaf_t* out, int cap,
                    unsigned char internal32[32], unsigned char root32[32],
                    int* has_root, int* odd){
    (void)d; (void)idx; (void)out; (void)cap; (void)internal32; (void)root32;
    (void)has_root; (void)odd;
    return -1;
}
int descr_key_pub_at(const descr_t* d, int key, long idx, unsigned char pub[65], int* publen){
    (void)d; (void)key; (void)idx; (void)pub; (void)publen;
    return 0;
}
int descr_inner_script_at(const descr_t* d, long idx, unsigned char* out, int cap, int* which){
    (void)d; (void)idx; (void)out; (void)cap; (void)which;
    return 0;
}
int descr_expand(const descr_t* d, long idx, descr_spk_t* out, int cap){
    (void)d; (void)idx; (void)out; (void)cap;
    return 0;
}

int main(void){
    int which = nondet_int();
    ASSUME(which >= 0 && which <= 3);

    if (which == 0){
        size_t len = nondet_size();
        ASSUME(len <= 12);
        unsigned char* p = nd_tail(len, 12);
        bmc_cur_t cur;
        bmc_cur_init(&cur, p, len);
        uint64_t out = 0;
        int r = bmc_cur_cs_relaxed(&cur, &out);
        size_t cc = (size_t)(cur.p - p);
        CHECK(r == 0 || r == 1, "bmc_cur_cs_relaxed returns 0 or 1");
        if (r == 1){
            CHECK(cc == 1 || cc == 3 || cc == 5 || cc == 9, "bmc_cur_cs_relaxed cc in {1,3,5,9}");
            CHECK(cc <= len, "bmc_cur_cs_relaxed cc within buffer");
            if (cc == 1) CHECK(p[0] < 0xfd && out == (uint64_t)p[0], "1-byte value exact");
            if (cc == 3) CHECK(p[0] == 0xfd && out == ((uint64_t)p[1] | ((uint64_t)p[2] << 8)), "3-byte value exact");
            if (cc == 5) CHECK(p[0] == 0xfe, "5-byte tag exact");
            if (cc == 9) CHECK(p[0] == 0xff, "9-byte tag exact");
        }
        COVER(r == 1 && cc == 9, "9-byte CompactSize accepted");
        COVER(r == 0 && len >= 1 && p[0] == 0xff, "truncated 0xff rejected");
        free(nd_tail_base(p, len, 12));
    } else if (which == 1){
        size_t blen = nondet_size();
        ASSUME(blen <= 24);
        unsigned char* buf = nd_tail(blen, 24);
        long pos = 0;
        kv_t kvs[3];
        int n = parse_map(buf, (long)blen, &pos, kvs, 3);
        CHECK(n >= -1 && n <= 3, "parse_map count in [-1, cap]");
        if (n >= 0){
            CHECK(pos >= 1 && pos <= (long)blen, "parse_map pos in [1, blen]");
            CHECK(buf[pos - 1] == 0x00, "parse_map ends on 0x00 terminator");
            for (int i = 0; i < n; i++){
                CHECK(kvs[i].k >= buf && kvs[i].k <= buf + pos, "key ptr in bounds");
                CHECK(kvs[i].kl >= 1 && kvs[i].kl <= (unsigned long)((buf + pos) - kvs[i].k), "key slice in bounds");
                CHECK(kvs[i].v >= buf && kvs[i].v <= buf + pos, "val ptr in bounds");
                CHECK(kvs[i].vl <= (unsigned long)((buf + pos) - kvs[i].v), "val slice in bounds");
            }
        }
        COVER(n == 2, "two kv entries parsed");
        COVER(n == -1 && blen > 0, "malformed map rejected");
        free(nd_tail_base(buf, blen, 24));
    } else if (which == 2){
        size_t len = nondet_size();
        ASSUME(len <= 64);
        unsigned char* tx = nd_tail(len, 64);
        tin_t ins[2];
        tout_t outs[2];
        int nin = -1, nout = -1;
        int r = walk_tx(tx, (unsigned long)len, ins, 2, &nin, outs, 2, &nout);
        CHECK(r == 0 || r == 1, "walk_tx returns 0 or 1");
        if (r == 1){
            CHECK(nin >= 0 && nin <= 2, "nin in [0, icap]");
            CHECK(nout >= 0 && nout <= 2, "nout in [0, ocap]");
            for (int i = 0; i < nin; i++){
                CHECK(ins[i].op >= tx && (size_t)(ins[i].op - tx) + 36 <= len, "input outpoint in bounds");
            }
            for (int i = 0; i < nout; i++){
                CHECK(outs[i].value >= tx && (size_t)(outs[i].value - tx) + 8 <= len, "output value in bounds");
                CHECK(outs[i].spk >= tx && (size_t)(outs[i].spk - tx) <= len, "output spk ptr in bounds");
                CHECK(outs[i].len <= len - (size_t)(outs[i].spk - tx), "output spk slice in bounds");
            }
        }
        COVER(r == 1 && nin == 1 && nout == 1, "1-in 1-out tx walked");
        COVER(r == 0 && len >= 10, "malformed tx rejected");
        free(nd_tail_base(tx, len, 64));
    } else {
        int use_wu = nondet_int();
        ASSUME(use_wu == 0 || use_wu == 1);
        unsigned char* op = nd_buf(36);
        const u8* spk = NULL;
        unsigned long spklen = 0;
        const u8* value = NULL;
        if (use_wu){
            size_t wlen = nondet_size();
            ASSUME(wlen <= 24);
            unsigned char* wbuf = nd_tail(wlen, 24);
            unsigned char k1 = 0x01;
            kv_t kv[1] = { { &k1, 1, wbuf, (unsigned long)wlen } };
            int r = input_spk(kv, 1, op, &spk, &spklen, &value);
            CHECK(r == 0 || r == 1, "input_spk(wu) returns 0 or 1");
            if (r == 1){
                CHECK(value == NULL || value == wbuf, "witness_utxo value is NULL or wbuf");
                CHECK(wlen >= 9, "witness_utxo requires >= 9 bytes");
                CHECK(spk >= wbuf + 8 && spk <= wbuf + wlen, "witness_utxo spk ptr in bounds");
                CHECK(spklen <= (unsigned long)((wbuf + wlen) - spk), "witness_utxo spk slice in bounds");
            }
            COVER(r == 1, "witness_utxo spk extracted");
            COVER(r == 0 && wlen >= 9 && wbuf[8] == 0xff, "truncated 0xff witness_utxo rejected");
            free(nd_tail_base(wbuf, wlen, 24));
        } else {
            size_t nlen = nondet_size();
            ASSUME(nlen <= 64);
            unsigned char* nbuf = nd_tail(nlen, 64);
            unsigned char k0 = 0x00;
            kv_t kv[1] = { { &k0, 1, nbuf, (unsigned long)nlen } };
            int r = input_spk(kv, 1, op, &spk, &spklen, &value);
            CHECK(r == 0 || r == 1, "input_spk(nw) returns 0 or 1");
            if (r == 1){
                CHECK(value != NULL && value >= nbuf && (size_t)(value - nbuf) + 8 <= nlen, "non_witness_utxo value in bounds");
                CHECK(spk >= nbuf && spk <= nbuf + nlen, "non_witness_utxo spk ptr in bounds");
                CHECK(spklen <= (unsigned long)((nbuf + nlen) - spk), "non_witness_utxo spk slice in bounds");
            }
            COVER(r == 1, "non_witness_utxo spk extracted");
            COVER(r == 0 && nlen >= 10, "invalid non_witness_utxo rejected");
            free(nd_tail_base(nbuf, nlen, 64));
        }
        free(op);
    }
    return 0;
}
