/* fuzz/bitcoinfuzz/bmc_module.h -- Drop-in bitcoinfuzz BaseModule for
 * Bitcoin Machine Code (bmc).
 *
 * Exposes bmc's native x86-64/ARM64 assembly + C consensus, script, address,
 * PSBT, and Miniscript engines to Bitcoin's community cross-implementation
 * differential fuzzer (https://github.com/bitcoinfuzz/bitcoinfuzz). */
#ifndef BITCOINFUZZ_BMC_MODULE_H
#define BITCOINFUZZ_BMC_MODULE_H

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

#ifdef BITCOINFUZZ_STANDALONE
namespace bitcoinfuzz {
class BaseModule {
public:
    explicit BaseModule(std::string name) : name_(std::move(name)) {}
    virtual ~BaseModule() = default;
    const std::string& name() const { return name_; }
    virtual std::optional<bool> script_eval(const std::vector<uint8_t>& input_data,
                                            unsigned int flags, size_t version) const {
        (void)input_data; (void)flags; (void)version; return std::nullopt;
    }
    virtual std::optional<std::string> descriptor_parse(std::string str) const {
        (void)str; return std::nullopt;
    }
    virtual std::optional<std::string> miniscript_parse(std::string str) const {
        (void)str; return std::nullopt;
    }
    virtual std::optional<std::string> address_parse(std::string str) const {
        (void)str; return std::nullopt;
    }
    virtual std::optional<std::string> psbt_parse(std::span<const uint8_t> buffer) const {
        (void)buffer; return std::nullopt;
    }
    virtual std::optional<std::string> transaction_eval(std::span<const uint8_t> buffer) const {
        (void)buffer; return std::nullopt;
    }
private:
    std::string name_;
};
} // namespace bitcoinfuzz
#else
#include <bitcoinfuzz/basemodule.h>
#endif

namespace bitcoinfuzz {
namespace module {

class Bmc : public BaseModule {
public:
    Bmc();
    std::optional<bool> script_eval(const std::vector<uint8_t>& input_data,
                                    unsigned int flags, size_t version) const override;
    std::optional<std::string> descriptor_parse(std::string str) const override;
    std::optional<std::string> miniscript_parse(std::string str) const override;
    std::optional<std::string> address_parse(std::string str) const override;
    std::optional<std::string> psbt_parse(std::span<const uint8_t> buffer) const override;
    std::optional<std::string> transaction_eval(std::span<const uint8_t> buffer) const override;
};

} // namespace module
} // namespace bitcoinfuzz

#endif /* BITCOINFUZZ_BMC_MODULE_H */
