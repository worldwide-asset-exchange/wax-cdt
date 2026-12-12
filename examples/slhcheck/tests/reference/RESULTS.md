# Verification results

Local run on 12 December 2026 using Linux containers. The [test instructions](../README.md)
describe how to reproduce each check. These results cover the code in this snapshot.

| Check | Result |
| --- | --- |
| OpenSSL reference | 67 of 67 expected outcomes matched |
| Native signature verdicts with sanitizers | 39 of 39 matched |
| Native root comparison checks | 130 of 130 matched |
| Native API checks | 7 of 7 passed |
| WAX contract on a disposable node | 11 of 11 tests passed |

The 39 native signature verdicts cover the 14 pure external NIST samples and the 25
supplemental cases. Both runners check the pinned SHA-256 digests of the NIST files
before any case runs.

## Reference breakdown

| Case set | Accepted | Rejected | Disagreements |
| --- | ---: | ---: | ---: |
| ACVP pure external, group 19 | 2 | 12 | 0 |
| ACVP prehash external, group 20 | 2 | 12 | 0 |
| ACVP internal, group 31 | 2 | 12 | 0 |
| Supplemental digest, context and mutation cases | 2 | 23 | 0 |

Only the reference runner tests prehash and internal interfaces. Some inputs overlap
across suites. The counts above should be read separately.

## Environment and build outputs

- Both images ran on `linux/amd64`
- Native and reference image with OpenSSL 3.5.9
  `gcc@sha256:169ad652c36ea40af75d6a66682f527dbf0ad02982295d0a8c76f2ee803efeae`
- Contract test image with WAX CDT 4.1.1wax01, tag `ce-v1.3.1wax01-v4.1.1wax01`
  `waxteam/cdt-node@sha256:ee2ea92281df8056e828415e45fae40ac6697171152729e800a2a6e89bd7ac88`
- Host test runner with Python 3.12 and pytest 9.0.3

The [standalone Docker build](../../README.md#build-the-contract-separately) produced
these SHA-256 digests.

| File | SHA-256 |
| --- | --- |
| `slhcheck.wasm` | `b442ae1b26ba0642e42309090eee5b77080e9c5c65575771a2c6baa8e80c7657` |
| `slhcheck.abi` | `1275ca74f0114f4956f86506cfd2f43952b4120840069edf1131e4dd88533af8` |

Both checked-in [vector subsets](../vectors/PROVENANCE.md) matched the files regenerated
from the pinned NIST sources byte for byte.
