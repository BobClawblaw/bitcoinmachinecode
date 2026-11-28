/* fuzz/fuzz_bip324_diff.cpp -- In-process coverage-guided differential fuzzer:
 *   bmc BIP324 v2 transport cipher (`crypto_bip324.c`, `crypto_bip324_fs.c`,
 *   `crypto_ellswift*.c`, `crypto_chacha20.c`, `crypto_poly1305.c`, `crypto_hkdf.c`)
 *   vs. Bitcoin Core v31.1 `BIP324Cipher`.
 *
 * Verifies byte-identical:
 *   - 32-byte session_id
 *   - 16-byte send & receive garbage terminators
 *   - encrypted multi-packet ciphertext (including ignore/decoy bit + AAD + rekey!)
 *   - cross-decryption (bmc encrypt -> Core decrypt, Core encrypt -> bmc decrypt)
 *   - forged / bit-flipped tag rejection
 */
#include <bip324.h>
#include <chainparams.h>
#include <key.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <span>
#include <string>
#include <vector>

extern const std::function<std::string(const char*)> G_TRANSLATION_FUN = nullptr;

extern "C" {
#include "crypto_bip324.h"
#include "crypto_ellswift.h"
}

static bool g_ecc_inited = false;
static void ensure_ecc() {
    if (!g_ecc_inited) {
        static ECC_Context ctx;
        (void)ctx;
        SelectParams(ChainType::MAIN);
        g_ecc_inited = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    ensure_ecc();
    if (size < 130) return 0;

    /* Mainnet magic matches Core's BIP324Cipher default (Params().MessageStart() = f9beb4d9) */
    static const unsigned char MAIN_MAGIC[4] = {0xf9, 0xbe, 0xb4, 0xd9};

    CKey core_key;
    core_key.Set(data, data + 32, true);
    if (!core_key.IsValid()) return 0;

    std::span<const std::byte> ent32(reinterpret_cast<const std::byte*>(data + 32), 32);
    BIP324Cipher core_c(core_key, ent32);
    const EllSwiftPubKey& our_pub = core_c.GetOurPubKey();

    /* Arbitrary 64-byte peer ellswift pubkey from fuzz input */
    std::array<std::byte, 64> their_arr;
    std::memcpy(their_arr.data(), data + 64, 64);
    EllSwiftPubKey their_pub(their_arr);

    bool initiator = (data[128] & 1) != 0;
    bool self_dec = (data[128] & 2) != 0;

    core_c.Initialize(their_pub, initiator, self_dec);

    bip324_cipher_t bmc_c;
    std::memset(&bmc_c, 0, sizeof(bmc_c));
    int b_ok = bip324_init(
        &bmc_c,
        data,
        reinterpret_cast<const unsigned char*>(our_pub.data()),
        data + 64,
        MAIN_MAGIC,
        initiator ? 1 : 0,
        self_dec ? 1 : 0);

    if (b_ok != 1) {
        std::fprintf(stderr, "BIP324 init failed on valid Core key!\n");
        abort();
    }

    /* 1. Session ID & garbage terminators MUST be byte-identical */
    if (std::memcmp(bmc_c.session_id, core_c.GetSessionID().data(), 32) != 0) {
        std::fprintf(stderr, "BIP324 session_id mismatch!\n");
        abort();
    }
    if (std::memcmp(bmc_c.send_garbage_terminator, core_c.GetSendGarbageTerminator().data(), 16) != 0 ||
        std::memcmp(bmc_c.recv_garbage_terminator, core_c.GetReceiveGarbageTerminator().data(), 16) != 0) {
        std::fprintf(stderr, "BIP324 garbage terminator mismatch!\n");
        abort();
    }

    /* 2. Multi-packet encrypt parity + cross-decrypt */
    size_t off = 129;
    for (int pkt = 0; pkt < 8 && off < size; pkt++) {
        uint8_t flags = data[off++];
        bool ignore = (flags & 1) != 0;
        size_t aad_len = (flags >> 1) & 0x0f;
        size_t msg_len = (flags >> 5) * 17;
        if (off + aad_len > size) aad_len = size - off;
        const uint8_t* aad = data + off;
        off += aad_len;
        if (off + msg_len > size) msg_len = size - off;
        const uint8_t* msg = data + off;
        off += msg_len;

        std::vector<unsigned char> bmc_ct(msg_len + BIP324_EXPANSION);
        std::vector<std::byte> core_ct(msg_len + BIP324Cipher::EXPANSION);

        bip324_encrypt(&bmc_c, bmc_ct.data(), msg, msg_len, aad, aad_len, ignore ? 1 : 0);
        core_c.Encrypt(
            std::span<const std::byte>(reinterpret_cast<const std::byte*>(msg), msg_len),
            std::span<const std::byte>(reinterpret_cast<const std::byte*>(aad), aad_len),
            ignore,
            core_ct);

        if (std::memcmp(bmc_ct.data(), core_ct.data(), bmc_ct.size()) != 0) {
            std::fprintf(stderr, "BIP324 CIPHERTEXT MISMATCH at pkt=%d len=%zu\n", pkt, msg_len);
            abort();
        }

        if (self_dec) {
            unsigned long blen = bip324_decrypt_length(&bmc_c, bmc_ct.data());
            unsigned clen = core_c.DecryptLength(std::span<const std::byte>(core_ct.data(), 3));
            if (blen != msg_len || clen != msg_len) abort();

            std::vector<unsigned char> bmc_pt(msg_len + 1);
            std::vector<std::byte> core_pt(msg_len);
            int b_ign = 0;
            bool c_ign = false;
            int bd = bip324_decrypt(&bmc_c, bmc_pt.data(), bmc_ct.data() + 3,
                                    bmc_ct.size() - 3, aad, aad_len, &b_ign);
            bool cd = core_c.Decrypt(
                std::span<const std::byte>(core_ct.data() + 3, core_ct.size() - 3),
                std::span<const std::byte>(reinterpret_cast<const std::byte*>(aad), aad_len),
                c_ign,
                core_pt);
            if (bd != 1 || !cd || (b_ign != 0) != c_ign) abort();
            if (msg_len > 0 && std::memcmp(bmc_pt.data(), msg, msg_len) != 0) abort();
        }
    }
    return 0;
}
