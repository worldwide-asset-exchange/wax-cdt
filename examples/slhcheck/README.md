# SLH-DSA verification on WAX

This experimental example verifies **SLH-DSA-SHA2-128s** signatures in a WAX smart contract.
The same C++17 header runs in a native test program and in WebAssembly compiled with WAX CDT.
The `slhcheck` example uses the existing SHA-256 host function and needs no protocol upgrade.

**Scope.** The caller supplies the public key, digest and signature. A successful call shows
that the signature verifies for that input. It grants no account authority and makes no
changes to permissions or balances. This example demonstrates contract-level verification.
It makes no claim of native transaction signing, mainnet activation or certification.

## Try it on a local WAX node

Use Python 3.10 or later, pytest and Docker with Linux containers. From the root of
`wax-cdt`, run `cd examples/slhcheck` before using any commands below.
Use `python3` in place of `python` if needed.

~~~sh
python -m pytest -p no:cacheprovider -q tests/chain
~~~

The tests build the contract, start a disposable WAX node and wallet, deploy the contract,
and check acceptance and rejection of example signatures and action data. Docker may need
to fetch the image on the first run. The test container runs without network access and uses
temporary keys. No WAX account or funds are required.

See the [test instructions](tests/README.md) for native verification, the OpenSSL reference
checks and [recorded results](tests/reference/RESULTS.md).

## Build the contract separately

With Bash and WAX CDT installed, run `bash ./build.sh`. Set `CDT_CPP` to select a compiler
outside your PATH. The optional first argument sets the output directory.
On Windows, `build.ps1` runs the same script in WSL. Use `-Distro` to choose a distribution
with WAX CDT installed.

Alternatively, run these commands in Bash with Docker. The image is pinned by digest,
the tag only labels the version, and `linux/amd64` is the tested platform.

~~~sh
image=waxteam/cdt-node:ce-v1.3.1wax01-v4.1.1wax01@sha256:ee2ea92281df8056e828415e45fae40ac6697171152729e800a2a6e89bd7ac88
mkdir -p build
docker run --rm --network none --platform linux/amd64 \
  -v "$PWD:/repo:ro" -v "$PWD/build:/out" -w /repo \
  "$image" bash ./build.sh /out
~~~

Both methods produce `build/slhcheck.wasm` and `build/slhcheck.abi` by default.
CDT may warn about missing Ricardian text for the example action.

## Contract interface

The [contract](src/slhcheck.cpp) exposes one action, `verify(bytes pk, checksum256 digest, bytes sig)`.

| Field | Size | Meaning |
| --- | ---: | --- |
| `pk` | 32 bytes | Public key, with the seed followed by the root |
| `digest` | 32 bytes | Exact message bytes in serialized order |
| `sig` | 7,856 bytes | SLH-DSA-SHA2-128s signature |

The action uses the pure external verification interface from
[NIST FIPS 205, Algorithm 24](https://doi.org/10.6028/NIST.FIPS.205) with an empty context.
It treats the supplied digest as the message. HashSLH-DSA uses a different interface.
The action requires canonical length prefixes for the key and signature, giving 7,923 bytes
of action data. It aborts on invalid input. A successful call has no return value.

## Native C++ interface

Include [the header](include/pqguard/slh_dsa_sha2_128s.hpp) and call
`pqguard::slh::verify<H>(pk, msg, msg_len, ctx, ctx_len, sig, sig_len)`.
The verifier cannot check buffer extents. The caller must ensure that a non-null key pointer
covers 32 readable bytes and that every other non-null pointer covers its declared length.
Verification returns false if the key or signature pointer is null, if the message or
context pointer is null with a nonzero length, if the signature is not 7,856 bytes or if
the context exceeds 255 bytes. Messages may have any length.

The hash policy `H` must provide the following function to hash the concatenated parts in order.

~~~cpp
static bool sha256(const pqguard::slh::part* parts, std::size_t count, std::uint8_t out[32]);
~~~

Verification returns false if hashing fails. The [native test program](tests/native/test_verify.cpp)
uses OpenSSL for SHA-256. The contract uses a bounded buffer sized for its fixed message
and empty context. The verifier operates on public inputs and has no constant-time guarantee.

The [NIST test-vector provenance](tests/vectors/PROVENANCE.md) and
[upstream notice](tests/vectors/NIST-NOTICE.md) apply to the bundled NIST samples.
