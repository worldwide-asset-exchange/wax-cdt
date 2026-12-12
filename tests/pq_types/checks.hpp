#pragma once

#include <eosio/crypto.hpp>
#include <eosio/datastream.hpp>
#include <eosio/name.hpp>
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <utility>
#include <variant>
#include <vector>

namespace pq_tests {
using stream = eosio::datastream<const char*>;

template<typename T>
void check_frame(stream& input) {
   uint8_t tag;
   uint16_t consumed;
   std::vector<char> remainder;
   input >> tag >> consumed >> remainder;
   uint16_t canonical_size;
   input >> canonical_size;
   std::vector<char> canonical(canonical_size);
   input.read(canonical.data(), canonical_size);

   const char* start = input.pos();
   T value;
   input >> value;
   eosio::check(value.index() == tag, "decoded tag");
   // The released CDT has only the first three alternatives.
   if constexpr (std::variant_size_v<T> > 4) {
      auto check_payload = [&](const auto& payload) {
         eosio::check(canonical.size() == 1 + payload.size() &&
                      std::memcmp(payload.data(), canonical.data() + 1, payload.size()) == 0,
                      "decoded payload bytes");
      };
      if (tag == 3) check_payload(std::get<3>(value));
      if (tag == 4) check_payload(std::get<4>(value));
   }
   eosio::check(input.pos() - start == consumed, "consumed length");
   eosio::check(input.remaining() == remainder.size() &&
                std::equal(remainder.begin(), remainder.end(), input.pos()), "remaining bytes");

   T copy(value);
   T moved(std::move(copy));
   eosio::check(moved == eosio::unpack<T>(canonical), "decoded object differs from exact case");
   eosio::check(eosio::pack(moved) == canonical, "canonical packed bytes");
}

inline void compare_keys(stream& input) {
   int8_t sign;
   bool equal;
   eosio::public_key a, b;
   input >> sign >> equal >> a >> b;
   eosio::check(input.remaining() == 0, "key pair framing");
   eosio::check((a == b) == equal && (a != b) != equal, "key identity");
   eosio::check((a < b) == (sign < 0) && (b < a) == (sign > 0), "key order");
}

inline void compare_signatures(stream& input) {
   bool equal;
   eosio::signature a, b;
   input >> equal >> a >> b;
   eosio::check(input.remaining() == 0, "signature pair framing");
   eosio::check((a == b) == equal && (a != b) != equal, "signature identity");
}

inline void run(eosio::name action, const std::vector<char>& data) {
   stream input(data.data(), data.size());
   if (action == "keyframe"_n) check_frame<eosio::public_key>(input);
   else if (action == "sigframe"_n) check_frame<eosio::signature>(input);
   else if (action == "keyorder"_n) compare_keys(input);
   else if (action == "sigequal"_n) compare_signatures(input);
   else eosio::check(false, "unknown test action");
}
}
