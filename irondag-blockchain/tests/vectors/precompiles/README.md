# Precompile test vectors

`vectors.json` holds input and expected output pairs for the EVM precompiles
0x01, 0x03 and 0x05 to 0x09. They come from the test files of
[ethereum/execution-specs](https://github.com/ethereum/execution-specs) at commit
`fe2dd431aaefe43ae392f863fe48739013166ec8`, which are CC0-1.0:

| Set | Source file |
|---|---|
| ecrecover | `tests/frontier/precompiles/test_ecrecover.py` |
| ripemd160 | `tests/frontier/precompiles/test_ripemd.py` |
| modexp | `tests/byzantium/eip198_modexp_precompile/test_modexp.py` |
| ecadd | `tests/byzantium/eip196_ec_add_mul/test_ecadd.py` |
| ecmul | `tests/byzantium/eip196_ec_add_mul/test_ecmul.py` |
| ecpairing | `tests/byzantium/eip197_ec_pairing/test_ecpairing.py` |
| blake2f | `tests/istanbul/eip152_blake2/test_blake2.py` |

Those files build their inputs from Python helper classes. The vectors here were
pulled out by parsing the files (not running them) and turning each case into hex.
An empty `expected` on ecadd, ecmul, ecpairing or blake2f means the call must fail;
on the others it means success with no output. ripemd160 outputs are stored
left-padded to 32 bytes, as the precompile returns them (the source compares a
32-byte storage word).

Not included: modexp out-of-gas cases and the ecpairing `test_gas` cases (they
depend on the gas given to the call, covered by the gas tests instead), blake2f malformed-input cases (covered by
`blake2f_refuses_malformed_input`), and two modexp and two blake2f cases whose
inputs are built by code the parser does not evaluate. sha256 and identity are
checked against known values in `src/evm/precompiles.rs`.
