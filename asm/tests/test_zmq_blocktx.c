/* test_zmq_blocktx.c -- verifies zmqn_publish_block_txs() publishes display-order
 * hashtx + witness rawtx for both legacy (coinbase) and segwit transactions in
 * a connected block, and rejects truncated blocks safely. */
#include <stdio.h>
#include <string.h>
#include <stdint.h>

extern int zmqn_publish_block_txs(const unsigned char* blk, unsigned long blen);

/* Mock ZMQ publisher capture */
static int g_active = 1;
static int g_hash_on = 1;
static int g_raw_on = 1;
static int g_hash_n = 0;
static int g_raw_n = 0;
static unsigned char g_hashes[8][32];
static unsigned long g_raw_lens[8];

int zmqpub_active(void){ return g_active; }
int zmqpub_topic_active(const char* topic){
    if (!strcmp(topic, "hashtx")) return g_hash_on;
    if (!strcmp(topic, "rawtx")) return g_raw_on;
    return 0;
}
void zmqpub_skip(const char* topic, unsigned long n){ (void)topic; (void)n; }
void* mpseq_area(void){ return 0; }
void zmqpub_notify(const char* topic, const void* body, unsigned long blen){
    if (!strcmp(topic, "hashtx") && g_hash_n < 8 && blen == 32){
        memcpy(g_hashes[g_hash_n++], body, 32);
    } else if (!strcmp(topic, "rawtx") && g_raw_n < 8){
        g_raw_lens[g_raw_n++] = blen;
    }
}

/* Deterministic mock sha256d: sets byte[0] = (u8)len, byte[31] = in[0], rest = XOR/index.
 * This lets us verify both witness stripping (non-witness length != raw length)
 * and display-order reversal (rev[0] == txid[31], rev[31] == txid[0]). */
void sha256d(unsigned char out[32], const unsigned char* in, unsigned long len){
    memset(out, 0, 32);
    out[0] = (unsigned char)(len & 0xffu);
    out[1] = (unsigned char)((len >> 8) & 0xffu);
    out[31] = in[0];
    unsigned char acc = 0;
    for (unsigned long i = 0; i < len; i++) acc ^= in[i];
    out[15] = acc;
}

static int g_pass = 0, g_fail = 0;
#define CK(msg, cond) do { if (cond){ g_pass++; } else { g_fail++; fprintf(stderr, "FAIL: %s\n", msg); } } while (0)

int main(void){
    /* Build a synthetic 2-tx block:
     *   tx 0: legacy coinbase (ver=1, 1 in with 4B scriptSig, 1 out with 2B spk, locktime=0) -> 66 bytes
     *   tx 1: segwit tx (ver=2, marker=00, flag=01, 1 in with 0B scriptSig, 1 out with 22B spk,
     *         witness stack: 1 item of 3 bytes, locktime=0) -> raw=89B, stripped=81B */
    unsigned char blk[512];
    size_t o = 0;
    memset(blk, 0xaa, 80); o += 80;    /* 80B header */
    blk[o++] = 2;                      /* 2 txs */

    /* tx 0 (legacy) */
    size_t tx0_start = o;
    blk[o++]=1; blk[o++]=0; blk[o++]=0; blk[o++]=0;   /* ver = 1 */
    blk[o++]=1;                                        /* 1 input */
    memset(blk+o, 0, 32); o += 32;                     /* coinbase prevhash */
    memset(blk+o, 0xff, 4); o += 4;                    /* prevout = ffffffff */
    blk[o++]=4; blk[o++]=1; blk[o++]=2; blk[o++]=3; blk[o++]=4; /* 4B scriptSig */
    memset(blk+o, 0xff, 4); o += 4;                    /* sequence */
    blk[o++]=1;                                        /* 1 output */
    memset(blk+o, 0, 8); o += 8;                       /* value */
    blk[o++]=2; blk[o++]=0x6a; blk[o++]=0x00;          /* 2B OP_RETURN */
    memset(blk+o, 0, 4); o += 4;                       /* locktime */
    size_t tx0_len = o - tx0_start;

    /* tx 1 (segwit) */
    size_t tx1_start = o;
    blk[o++]=2; blk[o++]=0; blk[o++]=0; blk[o++]=0;   /* ver = 2 */
    blk[o++]=0x00; blk[o++]=0x01;                      /* segwit marker + flag */
    blk[o++]=1;                                        /* 1 input */
    memset(blk+o, 0x55, 32); o += 32;                  /* prevhash */
    blk[o++]=0; blk[o++]=0; blk[o++]=0; blk[o++]=0;    /* vout = 0 */
    blk[o++]=0;                                        /* 0B scriptSig */
    memset(blk+o, 0xfe, 4); o += 4;                    /* sequence */
    blk[o++]=1;                                        /* 1 output */
    memset(blk+o, 0x10, 8); o += 8;                    /* value */
    blk[o++]=22; memset(blk+o, 0x00, 22); o += 22;     /* 22B P2WPKH */
    /* witness for input 0: 1 item of 3 bytes (total 5 witness bytes) */
    blk[o++]=1; blk[o++]=3; blk[o++]=0xde; blk[o++]=0xad; blk[o++]=0xbe;
    memset(blk+o, 0, 4); o += 4;                       /* locktime */
    size_t tx1_len = o - tx1_start;
    size_t tx1_nw_len = tx1_len - 2 - 5;               /* minus marker/flag (2) and witness (5) */

    int n = zmqn_publish_block_txs(blk, (unsigned long)o);
    CK("published 2 txs", n == 2);
    CK("2 hashtx notifications", g_hash_n == 2);
    CK("2 rawtx notifications", g_raw_n == 2);
    CK("tx0 raw len exact", g_raw_lens[0] == tx0_len);
    CK("tx1 raw len includes witness", g_raw_lens[1] == tx1_len);
    /* Display order reversal: rev[31] == txid[0] == stripped_len, rev[0] == txid[31] == ver_byte */
    CK("tx0 hashtx reversed + legacy len", g_hashes[0][31] == (unsigned char)tx0_len && g_hashes[0][0] == 1);
    CK("tx1 hashtx reversed + witness stripped", g_hashes[1][31] == (unsigned char)tx1_nw_len && g_hashes[1][0] == 2);

    /* Inactive topics -> 0 published */
    g_hash_n = g_raw_n = 0; g_hash_on = 0; g_raw_on = 0;
    CK("unsubscribed -> 0 published", zmqn_publish_block_txs(blk, (unsigned long)o) == 0);
    g_hash_on = 1; g_raw_on = 1;

    /* Truncated block -> publishes only complete tx0, stops safely on tx1 */
    g_hash_n = g_raw_n = 0;
    CK("truncated tx1 safely stops after tx0", zmqn_publish_block_txs(blk, (unsigned long)(o - 10)) == 1);

    printf("test_zmq_blocktx: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
