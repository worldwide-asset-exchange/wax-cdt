#include <pqguard/slh_dsa_sha2_128s.hpp>
#include <openssl/evp.h>
#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

using Bytes = std::vector<std::uint8_t>;

struct IncrementalSha256 {
    static bool sha256(const pqguard::slh::part* parts, std::size_t count, std::uint8_t out[32]) {
        EVP_MD_CTX* ctx = EVP_MD_CTX_new();
        if (!ctx) return false;
        bool ok = EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1;
        for (std::size_t i = 0; ok && i < count; ++i)
            ok = EVP_DigestUpdate(ctx, parts[i].data, parts[i].len) == 1;
        ok = ok && EVP_DigestFinal_ex(ctx, out, nullptr) == 1;
        EVP_MD_CTX_free(ctx);
        return ok;
    }
};

struct CheckedSha256 {
    static inline std::size_t calls;
    static inline std::size_t fail_on;

    static bool sha256(const pqguard::slh::part* parts, std::size_t count, std::uint8_t out[32]) {
        if (!IncrementalSha256::sha256(parts, count, out))
            throw std::runtime_error("OpenSSL SHA-256 failed");
        return ++calls != fail_on;
    }
};

int test_native_api() {
    // Generate the empty-message signature in memory and export only the public key and signature.
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> keygen(
        EVP_PKEY_CTX_new_from_name(nullptr, "SLH-DSA-SHA2-128s", nullptr), EVP_PKEY_CTX_free);
    EVP_PKEY* generated = nullptr;
    if (!keygen || EVP_PKEY_keygen_init(keygen.get()) != 1 || EVP_PKEY_generate(keygen.get(), &generated) != 1)
        throw std::runtime_error("OpenSSL could not generate an SLH-DSA-SHA2-128s test key");
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(generated, EVP_PKEY_free);
    std::array<std::uint8_t, pqguard::slh::pk_size> pk;
    auto pk_len = pk.size();
    if (EVP_PKEY_get_raw_public_key(key.get(), pk.data(), &pk_len) != 1 || pk_len != pk.size())
        throw std::runtime_error("OpenSSL could not export the public key");
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> signer(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    std::array<std::uint8_t, pqguard::slh::sig_size> sig;
    auto sig_len = sig.size();
    const std::uint8_t empty[] = {0};
    if (!signer || EVP_DigestSignInit(signer.get(), nullptr, nullptr, nullptr, key.get()) != 1 ||
        EVP_DigestSign(signer.get(), sig.data(), &sig_len, empty, 0) != 1 || sig_len != sig.size())
        throw std::runtime_error("OpenSSL could not sign the empty message");

    auto verify_empty = [&](std::size_t fail_on) {
        CheckedSha256::calls = 0;
        CheckedSha256::fail_on = fail_on;
        return pqguard::slh::verify<CheckedSha256>(pk.data(), nullptr, 0, nullptr, 0, sig.data(), sig.size());
    };
    int total = 0, failures = 0;
    auto check = [&](bool passed, const std::string& description) {
        ++total;
        if (!passed) {
            std::cerr << description << '\n';
            ++failures;
        }
    };
    check(verify_empty(0), "Valid empty-message signature rejected");
    auto expect_early_rejection = [&](const char* description, const std::uint8_t* public_key,
                                      const std::uint8_t* msg, std::size_t msg_len,
                                      const std::uint8_t* ctx, std::size_t ctx_len, const std::uint8_t* signature) {
        CheckedSha256::calls = 0;
        const bool accepted = pqguard::slh::verify<CheckedSha256>(
            public_key, msg, msg_len, ctx, ctx_len, signature, sig.size());
        check(!accepted && CheckedSha256::calls == 0, std::string("Expected rejection of ") + description + " before hashing");
    };
    std::array<std::uint8_t, 256> context{};
    expect_early_rejection("256-byte context", pk.data(), nullptr, 0, context.data(), context.size(), sig.data());
    expect_early_rejection("null public key", nullptr, nullptr, 0, nullptr, 0, sig.data());
    expect_early_rejection("null signature", pk.data(), nullptr, 0, nullptr, 0, nullptr);
    expect_early_rejection("null message with positive length", pk.data(), nullptr, 1, nullptr, 0, sig.data());
    expect_early_rejection("null context with positive length", pk.data(), nullptr, 0, nullptr, 1, sig.data());
    check(!verify_empty(2) && CheckedSha256::calls == 2,
          "Expected rejection immediately after the second hash reported failure");
    std::cout << total - failures << '/' << total << " native API checks passed\n";
    return failures;
}

// FIPS 205 section 11.2.1: H takes a padded seed, compressed address and two nodes.
struct TopRootSha256 {
    static inline Bytes replacement;
    static inline unsigned hits;

    static bool sha256(const pqguard::slh::part* parts, std::size_t count, std::uint8_t out[32]) {
        std::array<std::uint8_t, 64 + 22 + 2 * 16> input;
        std::size_t used = 0;
        for (std::size_t i = 0; i < count; ++i) {
            if (parts[i].len > input.size() - used)
                return IncrementalSha256::sha256(parts, count, out);
            std::copy_n(parts[i].data, parts[i].len, input.data() + used);
            used += parts[i].len;
        }
        // ADRS^c of the top root hash: layer 6, tree and node indices 0, type TREE (2), height 9.
        std::array<std::uint8_t, 22> address{};
        address[0] = 6;
        address[9] = 2;
        address[17] = 9;
        if (used == input.size() && std::equal(address.begin(), address.end(), input.begin() + 64)) {
            ++hits;
            std::fill_n(out, 32, 0);
            std::copy(replacement.begin(), replacement.end(), out);
            return true;
        }
        return IncrementalSha256::sha256(parts, count, out);
    }
};

Bytes read_hex(const char* field) {
    std::string hex;
    if (!(std::cin >> hex)) throw std::runtime_error(std::string("missing ") + field);
    if (hex == "-") return {};
    if (hex.size() % 2) throw std::runtime_error(std::string(field) + ": odd hex length");
    Bytes out(hex.size() / 2);
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        const char* byte = hex.data() + i;
        const auto result = std::from_chars(byte, byte + 2, out[i / 2], 16);
        if (result.ec != std::errc{} || result.ptr != byte + 2)
            throw std::runtime_error(std::string(field) + ": expected hexadecimal byte at offset " + std::to_string(i / 2));
    }
    return out;
}

int main() try {
    std::string name;
    int signatures = 0, roots = 0, failed = 0;
    while (std::cin >> name) {
        std::string verdict;
        if (!(std::cin >> verdict) || (verdict != "0" && verdict != "1"))
            throw std::runtime_error(name + ": expected verdict 0 or 1");
        const bool expected = verdict == "1";
        auto pk = read_hex("public key"), msg = read_hex("message");
        auto ctx = read_hex("context"), sig = read_hex("signature");
        if (pk.size() != pqguard::slh::pk_size) throw std::runtime_error(name + ": expected 32-byte public key");
        TopRootSha256::replacement = read_hex("root replacement");
        bool actual;
        if (TopRootSha256::replacement.empty()) {
            actual = pqguard::slh::verify<IncrementalSha256>(
                pk.data(), msg.data(), msg.size(), ctx.data(), ctx.size(), sig.data(), sig.size());
        } else {
            if (TopRootSha256::replacement.size() != 16)
                throw std::runtime_error(name + ": expected 16-byte root replacement");
            TopRootSha256::hits = 0;
            actual = pqguard::slh::verify<TopRootSha256>(
                pk.data(), msg.data(), msg.size(), ctx.data(), ctx.size(), sig.data(), sig.size());
            if (TopRootSha256::hits != 1) {
                std::cerr << name << ": expected one root substitution, got " << TopRootSha256::hits << '\n';
                ++failed;
                continue;
            }
        }
        if (actual != expected) {
            std::cerr << name << ": expected " << expected << ", got " << actual << '\n';
            ++failed;
        } else if (TopRootSha256::replacement.empty()) {
            ++signatures;
        } else {
            ++roots;
        }
    }
    if (std::cin.bad()) throw std::runtime_error("could not read cases from standard input");
    if (!failed && (!signatures || !roots))
        throw std::runtime_error("expected signature and root comparison cases on standard input");
    std::cout << signatures << " signature verdicts matched, " << roots << " root comparisons matched\n";
    failed += test_native_api();
    std::cout << failed << " failures\n";
    return failed != 0;
} catch (const std::exception& error) {
    std::cerr << "Native test runner: " << error.what() << '\n';
    return 2;
}
