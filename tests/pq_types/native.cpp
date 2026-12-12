#include <eosio/tester.hpp>
#include "checks.hpp"
#include <string_view>
#include <vector>

int hex_digit(char c) {
   if (c >= '0' && c <= '9') return c - '0';
   if (c >= 'a' && c <= 'f') return c - 'a' + 10;
   if (c >= 'A' && c <= 'F') return c - 'A' + 10;
   eosio::check(false, "invalid hex digit");
   return 0;
}

// The chain harness supplies the same action and bytes to this binary and to WASM.
int main(int argc, char** argv) {
   eosio::check(argc == 4, "expected action, hex action data and expected outcome");
   std::string_view hex(argv[2]);
   eosio::check(hex.size() % 2 == 0, "odd hex length");
   std::vector<char> data;
   for (size_t i = 0; i < hex.size(); i += 2) {
      data.push_back((hex_digit(hex[i]) << 4) | hex_digit(hex[i+1]));
   }
   auto run = [&] { pq_tests::run(eosio::name(argv[1]), data); };
   std::string_view expected(argv[3]);
   if (expected == "accept") {
      run();
   } else if (expected == "datastream attempted to read past the end") {
      CHECK_ASSERT("datastream attempted to read past the end", run)
   } else if (expected == "invalid variant index") {
      CHECK_ASSERT("invalid variant index", run)
   } else if (expected == "get") {
      CHECK_ASSERT("get", run)
   } else {
      eosio::check(false, "unknown expected outcome");
   }
   return has_failed();
}
