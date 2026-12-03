/* fuzz/fuzz_script_asm.c -- Guard-paged adversarial fuzzer for assembly script_eval
 * with REAL ECDSA (secp256k1_ecdsa) + BIP340 Schnorr (secp256k1_schnorr) checksig.
 *
 * Directly targets asm/bitcoin_interp.asm (x86-64) and port/osx/bitcoin_interp.S (ARM64)
 * across fuzzed verification flags, sigversions (BASE / WITNESS_V0 / TAPSCRIPT),
 * transaction locktime/sequence/version contexts, initial stack items, real DER/pubkey/
 * ECDSA/Schnorr cryptographic verification, and double-sided PROT_NONE guard-paged
 * script bytecode.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "guard_buf.h"
#include "abi_poison.h"

#define ELEM_SIZE 528
#define MAX_STACK 1000

struct sc_slice { const uint8_t* p; size_t n; };
struct script_state {
    uint8_t* main_elems; size_t main_sp;
    uint8_t* alt_elems;  size_t alt_sp;
    uint8_t* script;     size_t script_len;
    int      sigversion;
    uint64_t flags;
    uint8_t* work;       size_t work_cap;
    uint64_t* error_out;
    void*    checksig_ctx;
    uint64_t (*checksig_fn)(void*, const uint8_t*, size_t, const uint8_t*, size_t, const struct sc_slice*);
    uint32_t tx_locktime, in_sequence, tx_version, pad_;
};

extern int script_eval(struct script_state* st);
extern void sha256_full(uint8_t out[32], const void* msg, size_t len);
extern void sha256d(uint8_t out[32], const void* msg, size_t len);
extern int pubkey_parse(const uint8_t* pk, size_t len, uint64_t x[4], uint64_t y[4]);
extern int ecdsa_verify(const uint64_t z[4], const uint64_t r[4], const uint64_t s[4],
                        const uint64_t Qx[4], const uint64_t Qy[4]);
extern int schnorr_verify(const uint8_t sig[64], const uint8_t pub_xonly[32],
                          const uint8_t* msg, int msglen);

typedef struct {
    int sigversion;
} fuzz_cs_ctx_t;

static void be32_to_le4(uint64_t out[4], const uint8_t in[32]) {
    for (int i = 0; i < 4; i++) {
        uint64_t v = 0;
        const uint8_t* p = in + (3 - i) * 8;
        for (int b = 0; b < 8; b++) v = (v << 8) | p[b];
        out[i] = v;
    }
}

static int parse_der_rs(const uint8_t* der, size_t len, uint64_t r_out[4], uint64_t s_out[4]) {
    if (len < 8 || der[0] != 0x30) return 0;
    size_t body = der[1];
    if (body + 2 != len) return 0;
    size_t p = 2;
    for (int which = 0; which < 2; which++) {
        if (p + 2 > len || der[p] != 0x02) return 0;
        size_t l = der[p + 1];
        p += 2;
        if (l == 0 || p + l > len) return 0;
        const uint8_t* val = der + p;
        p += l;
        while (l > 0 && *val == 0) { val++; l--; }
        if (l > 32) return 0;
        uint8_t buf[32];
        memset(buf, 0, sizeof(buf));
        if (l > 0) memcpy(buf + (32 - l), val, l);
        be32_to_le4(which == 0 ? r_out : s_out, buf);
    }
    return p == len;
}

static uint64_t fuzz_checksig_real(void* c, const uint8_t* s, size_t sn,
                                   const uint8_t* p, size_t pn, const struct sc_slice* sc) {
    const fuzz_cs_ctx_t* ctx = (const fuzz_cs_ctx_t*)c;
    if (sn == 0) return 0;

    /* Derive a deterministic 32-byte sighash from scriptCode + pubkey */
    uint8_t msg[32];
    uint8_t pre[96];
    size_t n = 0;
    if (sc && sc->p && sc->n > 0) {
        size_t cp = sc->n < 48 ? sc->n : 48;
        memcpy(pre, sc->p, cp);
        n += cp;
    }
    if (p && pn > 0) {
        size_t cp = pn < 48 ? pn : 48;
        memcpy(pre + n, p, cp);
        n += cp;
    }
    sha256d(msg, pre, n);

    if (ctx && ctx->sigversion == 2) {
        /* BIP342 Tapscript checksig */
        if (pn == 0) return 0;
        if (pn != 32) return 1; /* BIP342 unknown pubkey version succeeds */
        if (sn != 64 && sn != 65) return 0;
        if (sn == 65) {
            uint8_t ht = s[64];
            if (ht == 0) return 0;
        }
        return schnorr_verify(s, p, msg, 32) ? 1 : 0;
    }

    /* Legacy / Witness v0 ECDSA checksig: strip sighash byte, parse DER + pubkey, verify */
    if (sn < 2 || pn < 33 || pn > 65) return 0;
    uint64_t Qx[4], Qy[4], r[4], sv[4], z[4];
    if (!pubkey_parse(p, pn, Qx, Qy)) return 0;
    if (!parse_der_rs(s, sn - 1, r, sv)) return 0;
    be32_to_le4(z, msg);
    return ecdsa_verify(z, r, sv, Qx, Qy) ? 1 : 0;
}

static uint8_t g_main[MAX_STACK * ELEM_SIZE];
static uint8_t g_alt[MAX_STACK * ELEM_SIZE];
static uint8_t g_work[65536];
static guard_buf_t g_script;
static int g_inited = 0;

static void ensure_init(void) {
    if (!g_inited) {
        if (guard_buf_init(&g_script, 65536) != 0) abort();
        g_inited = 1;
    }
}

static void run_one(uint8_t* script_ptr, size_t script_len,
                    uint64_t flags, int sigv, uint32_t txv, uint32_t lt, uint32_t seq,
                    const uint8_t* stack_raw, size_t stack_raw_len,
                    int* ok_out, uint64_t* err_out, size_t* sp_out) {
    struct script_state st;
    fuzz_cs_ctx_t cs_ctx;
    cs_ctx.sigversion = sigv;
    memset(&st, 0, sizeof(st));
    st.main_elems = g_main;
    st.alt_elems = g_alt;
    st.script = script_ptr;
    st.script_len = script_len;
    st.sigversion = sigv;
    st.flags = flags;
    st.work = g_work;
    st.work_cap = sizeof(g_work);
    uint64_t err = 0;
    st.error_out = &err;
    st.checksig_ctx = &cs_ctx;
    st.checksig_fn = fuzz_checksig_real;
    st.tx_version = txv;
    st.tx_locktime = lt;
    st.in_sequence = seq;

    /* Populate bounded initial stack from fuzzed header bytes */
    size_t off = 0;
    while (off < stack_raw_len && st.main_sp < 16) {
        size_t elen = stack_raw[off++];
        if (elen > 80) elen = 80;
        if (off + elen > stack_raw_len) elen = stack_raw_len - off;
        uint8_t* slot = g_main + st.main_sp * ELEM_SIZE;
        uint32_t l32 = (uint32_t)elen;
        memcpy(slot, &l32, 4);
        if (elen) memcpy(slot + 4, stack_raw + off, elen);
        st.main_sp++;
        off += elen;
    }

    uint64_t p = abi_poison_seed(script_ptr, script_len, flags ^ (uint64_t)sigv);
    int ok = (int)abi_poison_call1((void*)script_eval, (uint64_t)(uintptr_t)&st, p);
    if (st.main_sp > MAX_STACK || st.alt_sp > MAX_STACK) abort();
    *ok_out = ok;
    *err_out = err;
    *sp_out = st.main_sp;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    ensure_init();
    if (size < 18) return 0;

    uint32_t flags32 = 0, txv = 0, lt = 0, seq = 0;
    memcpy(&flags32, data + 0, 4);
    memcpy(&txv,     data + 4, 4);
    memcpy(&lt,      data + 8, 4);
    memcpy(&seq,     data + 12, 4);
    int sigv = (int)(data[16] % 3); /* 0=BASE, 1=WITNESS_V0, 2=TAPSCRIPT */
    size_t st_len = data[17] & 0x7f;
    if (18 + st_len > size) st_len = size - 18;

    const uint8_t* stack_raw = data + 18;
    const uint8_t* sc = data + 18 + st_len;
    size_t sc_len = size - (18 + st_len);
    if (sc_len > 12000) sc_len = 12000;

    int ok_hi = 0, ok_lo = 0;
    uint64_t err_hi = 0, err_lo = 0;
    size_t sp_hi = 0, sp_lo = 0;

    uint8_t* p_hi = guard_buf_place_hi(&g_script, sc, sc_len);
    run_one(p_hi, sc_len, (uint64_t)flags32, sigv, txv, lt, seq, stack_raw, st_len, &ok_hi, &err_hi, &sp_hi);

    uint8_t* p_lo = guard_buf_place_lo(&g_script, sc, sc_len);
    run_one(p_lo, sc_len, (uint64_t)flags32, sigv, txv, lt, seq, stack_raw, st_len, &ok_lo, &err_lo, &sp_lo);

    if (ok_hi != ok_lo || err_hi != err_lo || (ok_hi && sp_hi != sp_lo)) abort();
    return 0;
}
