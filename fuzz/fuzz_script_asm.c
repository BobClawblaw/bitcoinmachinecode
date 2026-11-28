/* fuzz/fuzz_script_asm.c -- Guard-paged adversarial fuzzer for assembly script_eval.
 *
 * Directly targets asm/bitcoin_interp.asm (x86-64) and port/osx/bitcoin_interp.S (ARM64)
 * across fuzzed verification flags, sigversions (BASE / WITNESS_V0 / TAPSCRIPT),
 * transaction locktime/sequence/version contexts, initial stack items, and
 * double-sided PROT_NONE guard-paged script bytecode.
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

static uint64_t fuzz_checksig(void* c, const uint8_t* s, size_t sn,
                              const uint8_t* p, size_t pn, const struct sc_slice* sc) {
    (void)c; (void)sc;
    /* Deterministic non-trivial oracle: succeed on specific synthetic markers to exercise both branches */
    return (sn > 0 && pn > 0 && ((s[0] ^ p[0]) == 0x5a)) ? 1 : 0;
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
    st.checksig_fn = fuzz_checksig;
    st.tx_version = txv;
    st.tx_locktime = lt;
    st.in_sequence = seq;

    /* Populate bounded initial stack from fuzzed header bytes */
    size_t off = 0;
    while (off < stack_raw_len && st.main_sp < 16) {
        size_t elen = stack_raw[off++];
        if (elen > 64) elen = 64;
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
    size_t st_len = data[17] & 0x3f;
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
