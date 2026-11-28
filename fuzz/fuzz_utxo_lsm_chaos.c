/* fuzz/fuzz_utxo_lsm_chaos.c -- Stateful model-checked storage fuzzer for
 * bmc's LSM UTXO engine (`utxo_lsm_put`, `utxo_lsm_del`, `utxo_lsm_get`,
 * `utxo_lsm_flush`, `utxo_lsm_compact`, `utxo_lsm_reload`).
 *
 * Drives random sequences of Put / Overwrite / Delete / Flush / Compact / Reload
 * on a RAM-backed tmpfs directory and asserts 100% key/value/height/coinbase/script
 * equivalence against an exact in-memory ground-truth model after every flush/reload!
 */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/stat.h>

extern unsigned long utxo_struct_size(unsigned long slots);
extern void utxo_init(void* u, unsigned long slots, void* blob, unsigned long cap);
extern long utxo_lsm_init(void* lst);
extern long utxo_lsm_put(void* lst, void* u, const unsigned char txid[32], unsigned index,
                         unsigned long long value, unsigned long height, unsigned long cb,
                         const unsigned char* script, unsigned slen);
extern long utxo_lsm_del(void* lst, void* u, const unsigned char txid[32], unsigned index);
extern long utxo_lsm_get(void* lst, void* u, const unsigned char txid[32], unsigned index,
                         unsigned long long* value, unsigned long* height, unsigned long* cb,
                         const unsigned char** script, unsigned long* slen);
extern long utxo_lsm_flush(void* lst, void* u);
extern long utxo_lsm_reload(void* lst, void* u);
extern long utxo_lsm_compact(void* lst);
extern void utxo_lsm_close(void* lst);

struct LST {
    long log_fd, idx_fd;
    unsigned long long log_len, ckpt_log_off, ckpt_n;
    unsigned long long op_count, op_threshold, fill_threshold;
    void* tomb_buf;      unsigned long long tomb_cap, tomb_n;
    unsigned long long total_live, next_gen;
    void* manifest_buf;  unsigned long long manifest_cap, manifest_n;
    void* scratch_buf;   unsigned long long scratch_cap, next_run_no;
    void* tomb_hash_buf; unsigned long long tomb_hash_mask;
};

#define NKEYS 32
typedef struct {
    int present;
    uint64_t val;
    unsigned long height;
    unsigned long cb;
    unsigned char script[34];
    unsigned slen;
} model_entry_t;

static unsigned char g_u_buf[65536];
static unsigned char g_blob[256 * 1024];
static unsigned char g_tomb[64 * 1024];
static unsigned char g_mani[64 * 1024];
static unsigned char g_scr[1024 * 1024];
static char g_dir[128] = {0};

static void key_txid(unsigned char out[32], int k) {
    memset(out, 0x42, 32);
    out[0] = (unsigned char)(k & 0xff);
    out[1] = (unsigned char)((k * 37) & 0xff);
    out[31] = (unsigned char)(0xa0 + (k & 0x3f));
}

static void clean_dir(void) {
    if (!g_dir[0]) {
        snprintf(g_dir, sizeof(g_dir), "/tmp/bmc_lsm_fuzz_%d", (int)getpid());
        mkdir(g_dir, 0700);
    }
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "rm -f %s/utxo*.dat %s/utxo_run_*.dat %s/utxo_manifest.dat", g_dir, g_dir, g_dir);
    (void)system(cmd);
}

static void verify_all(struct LST* lst, void* u, const model_entry_t* m) {
    for (int k = 0; k < NKEYS; k++) {
        unsigned char txid[32];
        key_txid(txid, k);
        unsigned long long val = 0;
        unsigned long h = 0, cb = 0, slen = 0;
        const unsigned char* sp = NULL;
        long found = utxo_lsm_get(lst, u, txid, (unsigned)(k & 3), &val, &h, &cb, &sp, &slen);
        if ((found == 1) != (m[k].present == 1)) {
            fprintf(stderr, "LSM CHAOS MISMATCH: key=%d found=%ld expected=%d\n", k, found, m[k].present);
            abort();
        }
        if (found == 1) {
            if (val != m[k].val || h != m[k].height || cb != m[k].cb || slen != m[k].slen ||
                (slen > 0 && memcmp(sp, m[k].script, slen) != 0)) {
                fprintf(stderr, "LSM CHAOS PAYLOAD MISMATCH: key=%d\n", k);
                abort();
            }
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4 || size > 4096) return 0;

    char orig_cwd[512];
    if (!getcwd(orig_cwd, sizeof(orig_cwd))) return 0;
    clean_dir();
    if (chdir(g_dir) != 0) return 0;

    model_entry_t model[NKEYS];
    memset(model, 0, sizeof(model));

    struct LST lst;
    memset(&lst, 0, sizeof(lst));
    lst.op_threshold = 64;
    lst.fill_threshold = 128;
    lst.tomb_buf = g_tomb;     lst.tomb_cap = sizeof(g_tomb);
    lst.manifest_buf = g_mani; lst.manifest_cap = sizeof(g_mani);
    lst.scratch_buf = g_scr;   lst.scratch_cap = sizeof(g_scr);

    unsigned long usz = utxo_struct_size(256);
    if (usz > sizeof(g_u_buf)) abort();
    memset(g_u_buf, 0, usz);
    utxo_init(g_u_buf, 256, g_blob, sizeof(g_blob));
    if (utxo_lsm_init(&lst) != 0) {
        (void)chdir(orig_cwd);
        return 0;
    }

    size_t off = 0;
    int ops = 0;
    while (off < size && ops < 48) {
        uint8_t op = data[off++];
        int k = op & (NKEYS - 1);
        uint8_t kind = (op >> 5) & 7;
        unsigned char txid[32];
        key_txid(txid, k);

        if (kind <= 3) {
            /* PUT / OVERWRITE */
            uint64_t val = 1000ULL + (uint64_t)(off < size ? data[off++] : k) * 777ULL;
            unsigned long h = (unsigned long)(off < size ? data[off++] : 1);
            unsigned long cb = (op >> 4) & 1;
            unsigned slen = 22;
            unsigned char sc[34];
            sc[0] = 0x00; sc[1] = 0x14;
            for (unsigned j = 2; j < slen; j++) sc[j] = (unsigned char)((k + j + ops) & 0xff);
            if (utxo_lsm_put(&lst, g_u_buf, txid, (unsigned)(k & 3), val, h, cb, sc, slen) != 0) abort();
            model[k].present = 1;
            model[k].val = val;
            model[k].height = h;
            model[k].cb = cb;
            model[k].slen = slen;
            memcpy(model[k].script, sc, slen);
        } else if (kind == 4 || kind == 5) {
            /* DEL */
            (void)utxo_lsm_del(&lst, g_u_buf, txid, (unsigned)(k & 3));
            model[k].present = 0;
        } else if (kind == 6) {
            /* FLUSH + verify */
            if (utxo_lsm_flush(&lst, g_u_buf) != 0) abort();
            verify_all(&lst, g_u_buf, model);
        } else {
            /* COMPACT + RELOAD + verify */
            (void)utxo_lsm_compact(&lst);
            utxo_lsm_close(&lst);
            memset(g_u_buf, 0, usz);
            utxo_init(g_u_buf, 256, g_blob, sizeof(g_blob));
            memset(&lst, 0, sizeof(lst));
            lst.op_threshold = 64;
            lst.fill_threshold = 128;
            lst.tomb_buf = g_tomb;     lst.tomb_cap = sizeof(g_tomb);
            lst.manifest_buf = g_mani; lst.manifest_cap = sizeof(g_mani);
            lst.scratch_buf = g_scr;   lst.scratch_cap = sizeof(g_scr);
            if (utxo_lsm_reload(&lst, g_u_buf) != 0) abort();
            verify_all(&lst, g_u_buf, model);
        }
        ops++;
    }

    verify_all(&lst, g_u_buf, model);
    utxo_lsm_close(&lst);
    (void)chdir(orig_cwd);
    return 0;
}
