/* fuzz/bitcoinfuzz/bmc_module.cpp -- bitcoinfuzz differential adapter for bmc. */
#include "bmc_module.h"

#include <cstdint>
#include <cstring>
#include <iomanip>
#include <sstream>

extern "C" {
#include "descriptor.h"
#include "miniscript.h"
#include "psbt_update.h"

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
extern void sha256d(uint8_t out[32], const void* msg, size_t len);
extern int pubkey_parse(const uint8_t* pk, size_t len, uint64_t x[4], uint64_t y[4]);
extern int ecdsa_verify(const uint64_t z[4], const uint64_t r[4], const uint64_t s[4],
                        const uint64_t Qx[4], const uint64_t Qy[4]);
extern int schnorr_verify(const uint8_t sig[64], const uint8_t pub_xonly[32],
                          const uint8_t* msg, int msglen);
extern int tx_parse(const unsigned char* raw, unsigned long len, void* out_tx);
extern int wallet_validate_address_ex(const char* addr, int* kind_out,
                                      unsigned char prog32[32], int* proglen_out,
                                      int* testnet_out);
}

namespace bitcoinfuzz {
namespace module {

namespace {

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
        uint8_t buf[32] = {0};
        if (l > 0) std::memcpy(buf + (32 - l), val, l);
        be32_to_le4(which == 0 ? r_out : s_out, buf);
    }
    return p == len;
}

static uint64_t bf_checksig(void* c, const uint8_t* s, size_t sn,
                            const uint8_t* p, size_t pn, const struct sc_slice* sc) {
    int sigv = c ? *static_cast<const int*>(c) : 0;
    if (sn == 0) return 0;
    uint8_t msg[32];
    uint8_t pre[96];
    size_t n = 0;
    if (sc && sc->p && sc->n > 0) {
        size_t cp = sc->n < 48 ? sc->n : 48;
        std::memcpy(pre, sc->p, cp);
        n += cp;
    }
    if (p && pn > 0) {
        size_t cp = pn < 48 ? pn : 48;
        std::memcpy(pre + n, p, cp);
        n += cp;
    }
    ::sha256d(msg, pre, n);
    if (sigv == 2) {
        if (pn == 0) return 0;
        if (pn != 32) return 1;
        if (sn != 64 && sn != 65) return 0;
        if (sn == 65 && s[64] == 0) return 0;
        return ::schnorr_verify(s, p, msg, 32) ? 1 : 0;
    }
    if (sn < 2 || pn < 33 || pn > 65) return 0;
    uint64_t Qx[4], Qy[4], r[4], sv[4], z[4];
    if (!::pubkey_parse(p, pn, Qx, Qy)) return 0;
    if (!parse_der_rs(s, sn - 1, r, sv)) return 0;
    be32_to_le4(z, msg);
    return ::ecdsa_verify(z, r, sv, Qx, Qy) ? 1 : 0;
}

} // namespace

Bmc::Bmc() : BaseModule("Bmc") {}

std::optional<bool> Bmc::script_eval(const std::vector<uint8_t>& input_data,
                                     unsigned int flags, size_t version) const {
    if (version > 2) return std::nullopt; /* 0=BASE, 1=WITNESS_V0, 2=TAPSCRIPT */
    if (input_data.size() > 10000) return std::nullopt;

    static constexpr size_t ELEM_SIZE = 528;
    static constexpr size_t MAX_STACK = 1000;
    std::vector<uint8_t> main_elems(MAX_STACK * ELEM_SIZE, 0);
    std::vector<uint8_t> alt_elems(MAX_STACK * ELEM_SIZE, 0);
    std::vector<uint8_t> work(65536, 0);
    std::vector<uint8_t> script(input_data.begin(), input_data.end());

    int sigv = static_cast<int>(version);
    uint64_t err = 0;
    struct script_state st;
    std::memset(&st, 0, sizeof(st));
    st.main_elems = main_elems.data();
    st.alt_elems = alt_elems.data();
    st.script = script.data();
    st.script_len = script.size();
    st.sigversion = sigv;
    st.flags = static_cast<uint64_t>(flags);
    st.work = work.data();
    st.work_cap = work.size();
    st.error_out = &err;
    st.checksig_ctx = &sigv;
    st.checksig_fn = bf_checksig;
    st.tx_version = 2;

    int rc = ::script_eval(&st);
    return rc != 0;
}

std::optional<std::string> Bmc::descriptor_parse(std::string str) const {
    descr_t d;
    char err[256] = {0};
    if (!::descr_parse(str.c_str(), &d, err, sizeof(err))) {
        return std::string("invalid");
    }
    char out[2048] = {0};
    if (!::descr_to_string(&d, 0, out, sizeof(out))) {
        return std::string("valid");
    }
    return std::string(out);
}

std::optional<std::string> Bmc::miniscript_parse(std::string str) const {
    static ms_node_t nodes[MS_DESC_NODES];
    static int32_t subs[MS_DESC_SUBS];
    static int32_t keys[MS_DESC_KEYS];
    ms_tree_t t;
    std::memset(&t, 0, sizeof(t));
    t.nodes = nodes; t.ncap = MS_DESC_NODES;
    t.subs  = subs;  t.scap = MS_DESC_SUBS;
    t.keys  = keys;  t.kcap = MS_DESC_KEYS;
    char err[256] = {0};
    ms_ctx_t ctx;
    std::memset(&ctx, 0, sizeof(ctx));
    int root = ::ms_parse(&t, &ctx, str.data(), str.size(), err, sizeof(err));
    return root >= 0 ? std::string("valid") : std::string("invalid");
}

std::optional<std::string> Bmc::address_parse(std::string str) const {
    int kind = -1, proglen = 0, testnet = 0;
    unsigned char prog[32] = {0};
    if (!::wallet_validate_address_ex(str.c_str(), &kind, prog, &proglen, &testnet)) {
        return std::string("invalid");
    }
    std::ostringstream oss;
    oss << "kind=" << kind << ",net=" << (testnet ? "test" : "main") << ",prog=";
    for (int i = 0; i < proglen && i < 32; i++) {
        oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(prog[i]);
    }
    return oss.str();
}

std::optional<std::string> Bmc::psbt_parse(std::span<const uint8_t> buffer) const {
    static unsigned char out[262144];
    long r = ::psbt_update_bytes_from_descs(buffer.data(), static_cast<long>(buffer.size()),
                                            nullptr, 0, out, sizeof(out));
    return r >= 0 ? std::string("valid") : std::string("invalid");
}

std::optional<std::string> Bmc::transaction_eval(std::span<const uint8_t> buffer) const {
    unsigned char tx_scratch[8192];
    int ok = ::tx_parse(buffer.data(), static_cast<unsigned long>(buffer.size()), tx_scratch);
    return ok ? std::string("valid") : std::string("invalid");
}

} // namespace module
} // namespace bitcoinfuzz
