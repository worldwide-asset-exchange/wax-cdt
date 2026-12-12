# Post-quantum key and signature wire types

These tests cover the experimental index 3 (SLH-DSA-SHA2-128s) and index 4 (ML-DSA-65)
alternatives of `eosio::public_key` and `eosio::signature`, declared and documented in
`<eosio/crypto.hpp>`. They check encoding, decoding, comparison and action dispatch in contracts
and native code built from this checkout.

| Index | Algorithm | `public_key` payload | `signature` payload | Host feature |
|---|---|---|---|---|
| 3 | SLH-DSA-SHA2-128s | 32-byte public key | 32-byte public key and 7856-byte signature | `SLH_DSA_KEY` |
| 4 | ML-DSA-65 | 32-byte SHA-256 of the public key | 1952-byte public key and 3309-byte signature | `ML_DSA_KEY` |

## Before use

- The library encodes, decodes and compares these types. The node verifies signatures and checks
  that an ML-DSA-65 signature carries the public key behind the key commitment.
- A chain accepts these keys and signatures only after its node implements and activates the
  matching feature. `ML_DSA_KEY` depends on `SLH_DSA_KEY`.
- Code built with an earlier CDT rejects index 3 and 4 with `invalid variant index`. Rebuild
  every contract, native test and library that uses these types against this checkout,
  including `libeosio.a` and `libnative_eosio.a`.
- K1, R1 and WebAuthn keep their encoding and order. The in-memory size of both variants is
  unchanged.

Indexes 3 and 4 share the payload type `std::array<uint8_t, 32>`, so code selects them by index.

```cpp
#include <eosio/crypto.hpp>
#include <utility>
#include <variant>

std::pair<eosio::public_key, eosio::public_key>
make_keys(const eosio::slh_dsa_public_key& slh,      // PK.seed, then PK.root
          const eosio::ml_dsa_key_commitment& ml) {  // SHA-256 of the ML-DSA-65 public key
   eosio::public_key slh_key{std::in_place_index<3>, slh};
   eosio::public_key ml_key{std::in_place_index<4>, ml};
   return {slh_key, ml_key};
}
```

## Coverage

All inputs are synthetic serialization data. The tests run in one disposable Linux amd64
container from the pinned image `waxteam/cdt-node:ce-v1.3.1wax01-v4.1.1wax01` with networking
disabled. The container builds a control contract with the CDT of the image. It then installs
this checkout's `eosiolib`, rebuilds the CDT libraries, and builds the same contract and a native
test program. A local WAX node in the container runs both contracts. Each case runs on the
current contract and, except action dispatch, natively. Cases the released CDT can decode also
run on the control.

- Exact objects, one-byte truncation and a single surplus byte for every index, and a
  following object for indexes 3 and 4.
- Canonical re-encoding after a nonminimal index for indexes 3 and 4.
- Rejection of the unknown index 5 by every build, and of indexes 3 and 4 by the control.
- Key order and equality, signature equality, and action dispatch of a key and signature pair.
- K1, R1 and WebAuthn results that match between the control and the current build.

## Running

The tests need Docker with Linux containers, Python 3.10 or later, and pytest. Run them from the
repository root.

```sh
python -B -m pytest -p no:cacheprovider -q tests/pq_types
```
