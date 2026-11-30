/* fuzz/bitcoinfuzz/bmc_module.cpp -- bitcoinfuzz differential adapter for bmc. */
#include "bmc_module.h"

#include <cstring>
#include <iomanip>
#include <sstream>

extern "C" {
#include "descriptor.h"
#include "miniscript.h"
#include "psbt_update.h"

extern int script_eval(const unsigned char* sig, unsigned long sig_len,
                       const unsigned char* pub, unsigned long pub_len,
                       unsigned int flags, const void* tx_ctx);
extern int tx_parse(const unsigned char* raw, unsigned long len, void* out_tx);
extern int wallet_validate_address_ex(const char* addr, int* kind_out,
                                      unsigned char prog32[32], int* proglen_out,
                                      int* testnet_out);
}

namespace bitcoinfuzz {
namespace module {

Bmc::Bmc() : BaseModule("Bmc") {}

std::optional<bool> Bmc::script_eval(const std::vector<uint8_t>& input_data,
                                     unsigned int flags, size_t version) const {
    if (version != 0) return std::nullopt; /* legacy / base script eval */
    if (input_data.size() < 2) return std::nullopt;
    size_t split = input_data[0] % (input_data.size() - 1);
    const unsigned char* sig = input_data.data() + 1;
    const unsigned char* pub = input_data.data() + 1 + split;
    unsigned long pub_len = static_cast<unsigned long>(input_data.size() - 1 - split);
    int rc = ::script_eval(sig, static_cast<unsigned long>(split), pub, pub_len, flags, nullptr);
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
