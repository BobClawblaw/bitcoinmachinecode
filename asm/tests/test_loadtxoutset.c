/* test_loadtxoutset.c -- round-trip + corruption tests for Core H2TXOUT v2
 * snapshot verifier (asm/daemon/snapshot_load.h) against asm/utxo_snapshot.c. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "../utxo_snapshot.h"
#include "../daemon/snapshot_load.h"

/* Stub pubkey_parse for uncompressed-pubkey branch in utxo_snapshot.c */
int pubkey_parse(const unsigned char* pub, unsigned long publen,
                 unsigned long long qx[4], unsigned long long qy[4]){
    (void)pub; (void)publen; (void)qx; (void)qy;
    return 0;
}

static int g_pass = 0, g_fail = 0;
typedef struct { uint64_t n, sum; int saw_p2pkh, saw_p2wpkh; } test_imp_st_t;
int test_imp_cb(void* ctx, const unsigned char txid[32], uint32_t vout,
                uint64_t amt, uint32_t h, int is_cb, const unsigned char* spk, size_t spklen){
    (void)txid; (void)vout; (void)h; (void)is_cb;
    test_imp_st_t* s = (test_imp_st_t*)ctx;
    s->n++; s->sum += amt;
    if (spklen == 25 && spk[0] == 0x76 && spk[1] == 0xa9 && spk[2] == 0x14) s->saw_p2pkh = 1;
    if (spklen == 22 && spk[0] == 0x00 && spk[1] == 0x14) s->saw_p2wpkh = 1;
    return 1;
}
#define CK(msg, cond) do { if (cond){ g_pass++; } else { g_fail++; fprintf(stderr, "FAIL: %s\n", msg); } } while (0)

static int write_valid_snapshot(const char* path, unsigned char base_hash[32]){
    FILE* f = fopen(path, "wb");
    if (!f) return 0;
    unsigned char hdr[51];
    long hl = usnap_header(base_hash, 3, hdr);
    if (hl != 51 || fwrite(hdr, 1, 51, f) != 51){ fclose(f); return 0; }

    /* tx 1: 2 coins (P2PKH + P2WPKH) */
    unsigned char txid1[32]; memset(txid1, 0x11, 32);
    unsigned char n2 = 2;
    fwrite(txid1, 1, 32, f);
    fwrite(&n2, 1, 1, f);

    unsigned char p2pkh[25] = {0x76,0xa9,0x14, 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20, 0x88,0xac};
    unsigned char p2wpkh[22] = {0x00,0x14, 21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40};
    unsigned char p2tr[34]; p2tr[0]=0x51; p2tr[1]=0x20; for(int i=0;i<32;i++) p2tr[2+i]=(unsigned char)(0xa0+i);

    unsigned char buf[256];
    long l1 = usnap_coin(0, 100, 1, 5000000000ULL, p2pkh, 25, buf, sizeof buf);
    fwrite(buf, 1, (size_t)l1, f);
    long l2 = usnap_coin(1, 100, 0, 12345678ULL, p2wpkh, 22, buf, sizeof buf);
    fwrite(buf, 1, (size_t)l2, f);

    /* tx 2: 1 coin (P2TR) */
    unsigned char txid2[32]; memset(txid2, 0x22, 32);
    unsigned char n1 = 1;
    fwrite(txid2, 1, 32, f);
    fwrite(&n1, 1, 1, f);
    long l3 = usnap_coin(2, 850000, 0, 330ULL, p2tr, 34, buf, sizeof buf);
    fwrite(buf, 1, (size_t)l3, f);

    fclose(f);
    return 1;
}

int main(void){
    char path[128];
    snprintf(path, sizeof path, "/tmp/test_snap_%d.dat", (int)getpid());
    unsigned char base_hash[32];
    for (int i = 0; i < 32; i++) base_hash[i] = (unsigned char)(0x80 + i);

    CK("write valid snapshot", write_valid_snapshot(path, base_hash));

    sl_result_t r;
    CK("verify valid mainnet snapshot", sl_verify_snapshot(path, 0xd9b4bef9u, &r) == 1);
    CK("version == 2", r.version == 2);
    CK("parsed_coins == 3", r.parsed_coins == 3);
    CK("total_txids == 2", r.total_txids == 2);
    CK("total_amount exact", r.total_amount_sat == 5000000000ULL + 12345678ULL + 330ULL);
    CK("base_hash exact", memcmp(r.base_hash, base_hash, 32) == 0);

    /* Full coin-decompression import callback test (v0.5.0 AssumeUTXO hydration) */
    {
        struct { uint64_t n, sum; int saw_p2pkh, saw_p2wpkh; } st = {0, 0, 0, 0};
        typedef struct { uint64_t n, sum; int saw_p2pkh, saw_p2wpkh; } imp_st;
        (void)st;
        imp_st ist = {0, 0, 0, 0};
        int cb_ok = 1;
        /* Use helper function below */
        extern int test_imp_cb(void*, const unsigned char[32], uint32_t, uint64_t, uint32_t, int, const unsigned char*, size_t);
        cb_ok = sl_import_snapshot(path, 0xd9b4bef9u, test_imp_cb, &ist, &r);
        CK("sl_import_snapshot streams & decompresses all 3 coins",
           cb_ok == 1 && ist.n == 3 && ist.sum == 5000000000ULL + 12345678ULL + 330ULL && ist.saw_p2pkh);
    }

    /* Wrong network magic rejected */
    CK("wrong network magic rejected", sl_verify_snapshot(path, 0xdab5bffau, &r) == 0);

    /* Trailing garbage rejected */
    {
        FILE* f = fopen(path, "ab");
        unsigned char z = 0x00;
        fwrite(&z, 1, 1, f);
        fclose(f);
        CK("trailing byte rejected", sl_verify_snapshot(path, 0xd9b4bef9u, &r) == 0);
    }

    /* Truncated file rejected */
    {
        FILE* f = fopen(path, "wb");
        unsigned char bad[10] = "utxo\xff\x02\x00\xf9\xbe\xb4";
        fwrite(bad, 1, 10, f);
        fclose(f);
        CK("truncated header rejected", sl_verify_snapshot(path, 0xd9b4bef9u, &r) == 0);
    }

    /* Bad magic rejected */
    {
        FILE* f = fopen(path, "wb");
        unsigned char bad[51]; memset(bad, 0, sizeof bad);
        memcpy(bad, "NOPE!", 5);
        fwrite(bad, 1, sizeof bad, f);
        fclose(f);
        CK("bad magic rejected", sl_verify_snapshot(path, 0xd9b4bef9u, &r) == 0);
    }

    /* Nonexistent file rejected */
    unlink(path);
    CK("missing file rejected", sl_verify_snapshot(path, 0xd9b4bef9u, &r) == 0);

    printf("test_loadtxoutset: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
