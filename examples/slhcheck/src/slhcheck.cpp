// Verify one SLH-DSA-SHA2-128s signature on a WAX node. The caller supplies the public key.
// This example measures verification cost without changing any account permissions.

#include <eosio/check.hpp>
#include <eosio/contract.hpp>
#include <eosio/crypto.hpp>
#include <eosio/fixed_bytes.hpp>
#include <eosio/ignore.hpp>

#include <pqguard/slh_dsa_sha2_128s.hpp>

#include <cstddef>
#include <cstdint>
#include <vector>

namespace {

// Hash policy: copies the parts into a bounded buffer and hashes it with the one-shot `sha256`
// intrinsic. 704 bytes cover every hash input of a 32-byte message with the empty context (the
// largest is the WOTS+ public-key compression, 16 + 48 + 22 + 35 * 16 = 646 bytes). Longer
// inputs are refused, which makes `verify` return false.
struct chain_sha256 {
   static constexpr std::size_t capacity = 704;
   static std::uint8_t buffer[capacity];  // linear memory, not the 8 KB stack

   static bool sha256(const pqguard::slh::part* parts, std::size_t count, std::uint8_t out[32]) {
      std::size_t used = 0;
      for (std::size_t p = 0; p < count; ++p) {
         if (parts[p].len > capacity - used) return false;
         for (std::size_t i = 0; i < parts[p].len; ++i) buffer[used + i] = parts[p].data[i];
         used += parts[p].len;
      }
      const auto digest = eosio::sha256(reinterpret_cast<const char*>(buffer),
                                        static_cast<std::uint32_t>(used))
                             .extract_as_byte_array();
      for (std::size_t i = 0; i < 32; ++i) out[i] = digest[i];
      return true;
   }
};

std::uint8_t chain_sha256::buffer[chain_sha256::capacity];

// Action data of `verify(bytes pk, checksum256 digest, bytes sig)`:
// [length 32 | pk | digest | length 7856 | sig], each length a varuint32 in its shortest form.
constexpr std::size_t digest_size = 32;
constexpr std::size_t pk_at = 1;
constexpr std::size_t digest_at = pk_at + pqguard::slh::pk_size;
constexpr std::size_t sig_len_at = digest_at + digest_size;
constexpr std::size_t sig_at = sig_len_at + 2;
constexpr std::size_t data_size = sig_at + pqguard::slh::sig_size;
constexpr std::uint8_t sig_len_low = 0x80 | (pqguard::slh::sig_size & 0x7F);
constexpr std::uint8_t sig_len_high = pqguard::slh::sig_size >> 7;
static_assert(pqguard::slh::pk_size < 0x80, "the key length takes one byte");
static_assert(pqguard::slh::sig_size >= 0x80 && pqguard::slh::sig_size < 0x4000,
              "the signature length takes two bytes");
static_assert(data_size == 7923, "the size named in the error message");

}  // namespace

class [[eosio::contract("slhcheck")]] slhcheck : public eosio::contract {
 public:
   using eosio::contract::contract;

   // Fails unless `sig` is a valid SLH-DSA-SHA2-128s signature of the 32 digest bytes (in their
   // serialized order) under `pk` and the empty context.
   //
   // The parameters are `ignore`d: the ABI stays (bytes, checksum256, bytes), and the generated
   // dispatcher decodes none of them. Its vector decoder allocates what a length prefix declares
   // before it looks at the bytes that follow. The fields are read in place instead, once both
   // length prefixes and the size of the action data are the expected ones.
   [[eosio::action]] void verify(eosio::ignore<std::vector<char>> pk,
                                 eosio::ignore<eosio::checksum256> digest,
                                 eosio::ignore<std::vector<char>> sig) {
      const auto& ds = get_datastream();
      const auto* data = reinterpret_cast<const std::uint8_t*>(ds.pos());
      const std::size_t size = ds.remaining();
      eosio::check(size > 0 && data[0] == pqguard::slh::pk_size, "public key must be 32 bytes");
      eosio::check(size >= sig_at && data[sig_len_at] == sig_len_low &&
                      data[sig_len_at + 1] == sig_len_high,
                   "signature must be 7856 bytes");
      eosio::check(size == data_size, "action data must be 7923 bytes");
      const bool ok = pqguard::slh::verify<chain_sha256>(
         data + pk_at, data + digest_at, digest_size, nullptr, 0, data + sig_at,
         pqguard::slh::sig_size);
      eosio::check(ok, "invalid signature");
   }
};
