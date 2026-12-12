# NIST ACVP SLH-DSA sigVer sample vectors

Source commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`, directory [SLH-DSA-sigVer-FIPS205](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/SLH-DSA-sigVer-FIPS205).

| File | SHA-256 upstream | SHA-256 here |
| --- | --- | --- |
| [prompt.json](https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/SLH-DSA-sigVer-FIPS205/prompt.json) | `42c00dcb860901b310ab6b3b3e25c6cb18d473306cb6a173a8675e93c88245ad` | `6a9c2c41355085b1087e3a01d507fba508ef5af0baf5f42460be043373fde3a5` |
| [expectedResults.json](https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/SLH-DSA-sigVer-FIPS205/expectedResults.json) | `f7a5744806df55bd603fbefc637f438756246f963cd5160c5596ec3c7919d3fe` | `2c71211e8e68a389ed233129de23c9bef2eff90c1621738d4e194fb053a0f0e2` |

Retained every group whose prompt parameterSet equals SLH-DSA-SHA2-128s and the corresponding result groups by tgId. Groups 19, 20 and 31 each have 14 cases. All retained fields, case ordering, hexadecimal strings and verdicts are unchanged. Subset encoding is Python json.dumps with indent=2, UTF-8 and a final LF. Verdicts are joined by tgId and tcId.

From `examples/slhcheck/` in the `wax-cdt` checkout, run `python tests/vectors/extract.py` to download both pinned files, verify their upstream SHA-256 digests and compare each regenerated subset byte for byte with this checkout. Add `--output-dir <directory>` to write the regenerated files, or `--source-dir <directory>` to read previously downloaded upstream files.
