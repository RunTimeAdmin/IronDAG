# NIST ACVP signature vectors

These are NIST's Automated Cryptographic Validation Protocol (ACVP) test cases for
the signature schemes IronDAG consensus uses, trimmed to IronDAG's parameter
sets. The tests are in `src/pqc/nist_acvp.rs`.

| File | Scheme | Key generation | Signing | Verification |
|---|---|---|---|---|
| `ml-dsa-65.json` | ML-DSA-65 (FIPS 204) | 25 | 30 | 15 |
| `ml-dsa-87.json` | ML-DSA-87 (FIPS 204) | 25 | 30 | 15 |
| `slh-dsa-sha2-192s.json` | SLH-DSA-SHA2-192s (FIPS 205) | 10 | 28 | 14 |

## Source

`gen-val/json-files/<set>/internalProjection.json` from
[usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server) at commit
`c719d09ba78c58c8a2083f0967c23fafb2e088bc`, for the sets `ML-DSA-keyGen-FIPS204`,
`ML-DSA-sigGen-FIPS204`, `ML-DSA-sigVer-FIPS204`, `SLH-DSA-keyGen-FIPS205`,
`SLH-DSA-sigGen-FIPS205` and `SLH-DSA-sigVer-FIPS205`. Downloaded 2026-12-10; the
three ML-DSA sets were downloaded again on 2026-12-11 for ML-DSA-87, and the
ML-DSA-65 file rebuilt from them byte for byte.

To rebuild the three JSON files, save each set's `internalProjection.json` as
`<set>.json` in one folder and run:

```
python trim.py <that folder> .
```

## What was changed (2026-12-10)

`trim.py` changes NIST's files as follows:

- Only ML-DSA-65, ML-DSA-87 (added 2026-12-11) and SLH-DSA-SHA2-192s cases are kept.
- Pre-hash groups (HashML-DSA, HashSLH-DSA) are left out. IronDAG signs in the pure
  mode with a context string, and the Rust crates do not implement pre-hash signing.
- Signing cases keep the first 5 of each ML-DSA group (SLH-DSA keeps all 28), and
  store the SHA-256 of the expected signature instead of the signature.
- Verification cases keep the first case of each (group, reason) pair, so each kind
  of corruption NIST tests (modified message, hint, commitment, z, R, FORS or
  hypertree part, too short, too long) is still checked once per interface.
- ML-DSA key generation stores the SHA-256 of the expected secret key.

All of this cuts the files from about 84 MB (every parameter set) to about 2.5 MB.

## NIST notice

The following is NIST's license notice for ACVP-Server, kept intact as it asks:

> NIST-developed software is provided by NIST as a public service. You may use, copy, and distribute copies of the software in any medium, provided that you keep intact this entire notice. You may improve, modify, and create derivative works of the software or any portion of the software, and you may copy and distribute such modifications or works. Modified works should carry a notice stating that you changed the software and should note the date and nature of any such change. Please explicitly acknowledge the National Institute of Standards and Technology as the source of the software.
>
> NIST-developed software is expressly provided "AS IS." NIST MAKES NO WARRANTY OF ANY KIND, EXPRESS, IMPLIED, IN FACT, OR ARISING BY OPERATION OF LAW, INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTY OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, AND DATA ACCURACY. NIST NEITHER REPRESENTS NOR WARRANTS THAT THE OPERATION OF THE SOFTWARE WILL BE UNINTERRUPTED OR ERROR-FREE, OR THAT ANY DEFECTS WILL BE CORRECTED. NIST DOES NOT WARRANT OR MAKE ANY REPRESENTATIONS REGARDING THE USE OF THE SOFTWARE OR THE RESULTS THEREOF, INCLUDING BUT NOT LIMITED TO THE CORRECTNESS, ACCURACY, RELIABILITY, OR USEFULNESS OF THE SOFTWARE.
>
> You are solely responsible for determining the appropriateness of using and distributing the software and you assume all risks associated with its use, including but not limited to the risks and costs of program errors, compliance with applicable laws, damage to or loss of data, programs or equipment, and the unavailability or interruption of operation. This software is not intended to be used in any situation where a failure could cause risk of injury or damage to property. The software developed by NIST employees is not subject to copyright protection within the United States.

The vectors are acknowledged here as coming from the National Institute of Standards
and Technology.
