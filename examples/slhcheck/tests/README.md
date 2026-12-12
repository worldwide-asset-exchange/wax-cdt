# Reproducing the verification tests

Run all commands from `examples/slhcheck/` in the `wax-cdt` checkout. The examples use
Bash and Docker with Linux containers. The verifier checks mount this directory read-only and use temporary
build directories in the container. Docker may need to download the images before the first run.

## OpenSSL reference and native C++ verifier

~~~sh
image=gcc@sha256:169ad652c36ea40af75d6a66682f527dbf0ad02982295d0a8c76f2ee803efeae
docker run --rm --network none --platform linux/amd64 \
  -v "$PWD:/repo:ro" -w /repo "$image" python3 tests/reference/run.py &&
docker run --rm --network none --platform linux/amd64 \
  -v "$PWD:/repo:ro" -w /repo "$image" python3 tests/native/run.py
~~~

Both runners first compare the two checked-in NIST files with their pinned SHA-256 digests
and stop on a mismatch. This check needs no network access.

The **reference runner** checks 42 NIST sample cases and 25 supplemental cases against
OpenSSL 3.5.9. It runs independently of the C++ implementation. The sample groups cover
pure external, prehash external and internal verification. Only the pure external group
uses the interface implemented by the public C++ header.

The **native runner** builds the header with AddressSanitizer and UndefinedBehaviorSanitizer.
It runs 39 signature verification cases from the 14 pure external NIST samples and the
25 supplemental cases.
Its 130 root comparison checks isolate the final comparison with `PK.root`. A test hash
policy replaces the computed root with the correct value, with each of 128 single-bit
variants and with one two-byte variant whose byte differences cancel modulo 256.
Seven native API checks cover inputs that the WAX action never passes. OpenSSL generates a
fresh key in memory and signs the empty message with an empty context. The header must
accept that signature with null message and context pointers of length zero. It must reject
a 256-byte context, a null public key, a null signature and a null message or context pointer
with a nonzero length, each before any hash call. It must also stop with a rejection when the
hash provider computes the correct digest but reports failure on its second call.
Expect this output.

~~~text
39 signature verdicts matched, 130 root comparisons matched
7/7 native API checks passed
0 failures
~~~

The supplemental signatures cover the SHA-256 digest of the UTF-8 string
`WAX slhcheck verification fixture`. OpenSSL generated signatures with an empty context
and a 255-byte context using a disposable key. The fixtures contain only public test data.
See [vector provenance](vectors/PROVENANCE.md) for the optional upstream comparison.

## WAX contract

Install pytest in a Python 3.10+ environment with Docker available on PATH.
The suite starts the WAX CDT image for `linux/amd64` by the digest in the
[recorded results](reference/RESULTS.md), labelled with the tag `ce-v1.3.1wax01-v4.1.1wax01`.

~~~sh
python -m pytest -p no:cacheprovider -q tests/chain
~~~

The suite deploys the contract on a temporary local chain and confirms inclusion of the
valid transaction in a block. It then changes the last byte of the key, the digest and the
signature, one at a time, and requires the `invalid signature` assertion for each. It also
requires the specific assertion message for each malformed action encoding. Expect 11 tests to pass.

For an optional local CPU reading, run the single test below. A receipt from this
environment measures that particular run and cannot predict mainnet costs.

~~~sh
python -m pytest -p no:cacheprovider -q -s tests/chain/test_verify.py::test_verify_digest --report-billed-cpu
~~~

[Recorded results and build identifiers](reference/RESULTS.md)
