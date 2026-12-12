#include "checks.hpp"
#include <eosio/eosio.hpp>

class wire_contract : public eosio::contract {
public:
   using eosio::contract::contract;

   void roundtrip(eosio::public_key key, eosio::signature sig) {
      auto copied = sig;
      auto fields = std::make_tuple(key, std::move(copied));
      eosio::check(std::get<1>(fields) == sig, "dispatched signature identity");
      std::vector<char> wire(eosio::action_data_size());
      eosio::read_action_data(wire.data(), wire.size());
      eosio::check(eosio::pack(fields) == wire, "dispatched action bytes");
   }
};

extern "C" [[eosio::wasm_entry]]
void apply(uint64_t receiver, uint64_t code, uint64_t action) {
   eosio::check(receiver == code, "unexpected notification");
   if (eosio::name(action) == "roundtrip"_n) {
      eosio::execute_action(eosio::name(receiver), eosio::name(code), &wire_contract::roundtrip);
      return;
   }
   std::vector<char> data(eosio::action_data_size());
   eosio::read_action_data(data.data(), data.size());
   pq_tests::run(eosio::name(action), data);
}
