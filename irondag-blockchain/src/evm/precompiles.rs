//! Ethereum precompiled contracts 0x01-0x09 at Shanghai rules (roadmap 1.3, H-3).
//!
//! Before this, the executor ran with an empty precompile set: a call to 0x01-0x09
//! succeeded with no output, so `sha256` returned nothing and `ecrecover` returned
//! address 0. These follow the Ethereum rules and gas costs as of Shanghai
//! (EIP-2565 modexp pricing, EIP-1108 BN254 pricing, EIP-152 blake2f).
//!
//! 0x0a (KZG point evaluation, EIP-4844) is Cancun and is not registered: a call to
//! it behaves like a call to an empty account, as on Shanghai Ethereum.

use evm::executor::stack::{
    IsPrecompileResult, PrecompileFailure, PrecompileHandle, PrecompileOutput, PrecompileSet,
};
use evm::{ExitError, ExitSucceed};
use primitive_types::H160;

/// Not re-exported by `evm::executor::stack`.
type PrecompileResult = Result<PrecompileOutput, PrecompileFailure>;

/// The highest precompile address registered (blake2f).
const LAST: u8 = 0x09;

/// Why a precompile refused its input. Like Ethereum, a refusal consumes all the
/// gas given to the call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrecompileError {
    OutOfGas,
    Invalid(&'static str),
}

/// The precompiles 0x01-0x09.
#[derive(Debug, Clone, Copy, Default)]
pub struct IronDagPrecompiles;

fn index(address: H160) -> Option<u8> {
    let b = address.as_bytes();
    if b[..19].iter().all(|x| *x == 0) && (1..=LAST).contains(&b[19]) {
        Some(b[19])
    } else {
        None
    }
}

impl PrecompileSet for IronDagPrecompiles {
    fn execute(&self, handle: &mut impl PrecompileHandle) -> Option<PrecompileResult> {
        let id = index(handle.code_address())?;
        let input = handle.input().to_vec();
        let cost = match gas_cost(id, &input) {
            Some(cost) => cost,
            None => return Some(Err(ExitError::OutOfGas.into())),
        };
        if let Err(e) = handle.record_cost(cost) {
            return Some(Err(e.into()));
        }
        Some(match run(id, &input) {
            Ok(output) => Ok(PrecompileOutput {
                exit_status: ExitSucceed::Returned,
                output,
            }),
            Err(PrecompileError::OutOfGas) => Err(ExitError::OutOfGas.into()),
            Err(PrecompileError::Invalid(why)) => Err(PrecompileFailure::Error {
                exit_status: ExitError::Other(why.into()),
            }),
        })
    }

    fn is_precompile(&self, address: H160, _remaining_gas: u64) -> IsPrecompileResult {
        IsPrecompileResult::Answer {
            is_precompile: index(address).is_some(),
            extra_cost: 0,
        }
    }
}

/// Run precompile `id` on `input` with `gas_limit` gas: the output and the gas used.
pub fn call(id: u8, input: &[u8], gas_limit: u64) -> Result<(Vec<u8>, u64), PrecompileError> {
    if !(1..=LAST).contains(&id) {
        return Err(PrecompileError::Invalid("not a precompile"));
    }
    let cost = gas_cost(id, input).ok_or(PrecompileError::OutOfGas)?;
    if cost > gas_limit {
        return Err(PrecompileError::OutOfGas);
    }
    Ok((run(id, input)?, cost))
}

fn words(len: usize) -> u64 {
    (len as u64).div_ceil(32)
}

/// Gas for a call, or `None` when it does not fit in a u64 (always out of gas).
pub fn gas_cost(id: u8, input: &[u8]) -> Option<u64> {
    match id {
        0x01 => Some(3_000),
        0x02 => Some(60 + 12 * words(input.len())),
        0x03 => Some(600 + 120 * words(input.len())),
        0x04 => Some(15 + 3 * words(input.len())),
        0x05 => modexp_gas(input),
        0x06 => Some(150),
        0x07 => Some(6_000),
        // EIP-1108: 45,000 plus 34,000 per pair (Fork 4; it had the two swapped).
        0x08 => Some(45_000 + 34_000 * (input.len() / 192) as u64),
        // Wrong-length input still pays nothing extra: it fails in `run`.
        0x09 => Some(if input.len() == 213 {
            u32::from_be_bytes([input[0], input[1], input[2], input[3]]) as u64
        } else {
            0
        }),
        _ => None,
    }
}

fn run(id: u8, input: &[u8]) -> Result<Vec<u8>, PrecompileError> {
    match id {
        0x01 => Ok(ecrecover(input)),
        0x02 => {
            use sha2::{Digest, Sha256};
            Ok(Sha256::digest(input).to_vec())
        }
        0x03 => {
            use ripemd::{Digest, Ripemd160};
            let mut out = vec![0u8; 12];
            out.extend_from_slice(&Ripemd160::digest(input));
            Ok(out)
        }
        0x04 => Ok(input.to_vec()),
        0x05 => Ok(modexp(input)),
        0x06 => bn_add(input),
        0x07 => bn_mul(input),
        0x08 => bn_pairing(input),
        0x09 => blake2f(input),
        _ => Err(PrecompileError::Invalid("not a precompile")),
    }
}

/// `input[offset..offset + len]`, zero-padded on the right where the input is short.
fn padded(input: &[u8], offset: usize, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    if offset < input.len() {
        let end = input.len().min(offset.saturating_add(len));
        out[..end - offset].copy_from_slice(&input[offset..end]);
    }
    out
}

// ---- 0x01 ecrecover ----

/// Recovers the signer address, left-padded to 32 bytes. Any bad input returns no
/// output and the call still succeeds, as on Ethereum.
fn ecrecover(input: &[u8]) -> Vec<u8> {
    use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
    use sha3::{Digest, Keccak256};

    let data = padded(input, 0, 128);
    let (hash, v, sig) = (&data[0..32], &data[32..64], &data[64..128]);
    if v[..31].iter().any(|b| *b != 0) || !(v[31] == 27 || v[31] == 28) {
        return Vec::new();
    }
    let Ok(mut signature) = Signature::from_slice(sig) else {
        return Vec::new();
    };
    let mut recid = v[31] - 27;
    // Ethereum accepts high-s signatures here; k256 wants low s, so flip both.
    if let Some(low) = signature.normalize_s() {
        signature = low;
        recid ^= 1;
    }
    let Some(recid) = RecoveryId::from_byte(recid) else {
        return Vec::new();
    };
    let Ok(key) = VerifyingKey::recover_from_prehash(hash, &signature, recid) else {
        return Vec::new();
    };
    let point = key.to_encoded_point(false);
    let digest = Keccak256::digest(&point.as_bytes()[1..]);
    let mut out = vec![0u8; 12];
    out.extend_from_slice(&digest[12..]);
    out
}

// ---- 0x05 modexp (EIP-198, priced by EIP-2565) ----

/// Reads a 32-byte big-endian length. Lengths past `usize` saturate; the gas
/// check refuses those calls before anything is allocated.
fn read_len(input: &[u8], offset: usize) -> usize {
    let word = padded(input, offset, 32);
    if word[..24].iter().any(|b| *b != 0) {
        return usize::MAX;
    }
    u64::from_be_bytes(word[24..32].try_into().unwrap_or([0xff; 8])).min(usize::MAX as u64) as usize
}

fn modexp_gas(input: &[u8]) -> Option<u64> {
    let (blen, elen, mlen) = (read_len(input, 0), read_len(input, 32), read_len(input, 64));
    // No real call can pay for a base or modulus over 2^32 bytes: the complexity
    // alone is over u64.
    if blen > u32::MAX as usize || mlen > u32::MAX as usize {
        return None;
    }
    let words = (blen.max(mlen) as u128).div_ceil(8);
    let complexity = words * words;
    // With no base and no modulus the complexity is zero, so the call costs the
    // 200 minimum whatever the exponent length, as on Ethereum (Fork 4).
    if complexity == 0 {
        return Some(200);
    }

    let head_len = elen.min(32);
    let head = padded(input, 96usize.checked_add(blen)?, head_len);
    let head_bits = head
        .iter()
        .position(|b| *b != 0)
        .map(|i| ((head_len - i) * 8) as u128 - head[i].leading_zeros() as u128)
        .unwrap_or(0);
    let iterations = if elen <= 32 {
        head_bits.saturating_sub(1)
    } else {
        (8 * (elen as u128 - 32)).saturating_add(head_bits.saturating_sub(1))
    }
    .max(1);

    let gas = (complexity.saturating_mul(iterations) / 3).max(200);
    u64::try_from(gas).ok()
}

fn modexp(input: &[u8]) -> Vec<u8> {
    let (blen, elen, mlen) = (read_len(input, 0), read_len(input, 32), read_len(input, 64));
    if mlen == 0 {
        return Vec::new();
    }
    let base = padded(input, 96, blen);
    let exp = padded(input, 96 + blen, elen);
    let modulus = padded(input, 96 + blen + elen, mlen);
    let result = aurora_engine_modexp::modexp(&base, &exp, &modulus);
    // The result is left-padded to the modulus length.
    let mut out = vec![0u8; mlen];
    let n = result.len().min(mlen);
    out[mlen - n..].copy_from_slice(&result[result.len() - n..]);
    out
}

// ---- 0x06-0x08 BN254 (EIP-196, EIP-197) ----

fn read_fq(data: &[u8]) -> Result<bn::Fq, PrecompileError> {
    bn::Fq::from_slice(data).map_err(|_| PrecompileError::Invalid("bn254: coordinate not in field"))
}

fn read_g1(data: &[u8]) -> Result<bn::G1, PrecompileError> {
    use bn::Group;
    let (x, y) = (read_fq(&data[0..32])?, read_fq(&data[32..64])?);
    if x.is_zero() && y.is_zero() {
        return Ok(bn::G1::zero());
    }
    bn::AffineG1::new(x, y)
        .map(Into::into)
        .map_err(|_| PrecompileError::Invalid("bn254: G1 point not on curve"))
}

fn write_g1(point: bn::G1) -> Vec<u8> {
    let mut out = vec![0u8; 64];
    if let Some(affine) = bn::AffineG1::from_jacobian(point) {
        // Field elements are always 32 bytes, so these cannot fail.
        let _ = affine.x().to_big_endian(&mut out[0..32]);
        let _ = affine.y().to_big_endian(&mut out[32..64]);
    }
    out
}

fn bn_add(input: &[u8]) -> Result<Vec<u8>, PrecompileError> {
    let data = padded(input, 0, 128);
    Ok(write_g1(read_g1(&data[0..64])? + read_g1(&data[64..128])?))
}

fn bn_mul(input: &[u8]) -> Result<Vec<u8>, PrecompileError> {
    let data = padded(input, 0, 96);
    let point = read_g1(&data[0..64])?;
    // Any 256-bit scalar is allowed; it is taken mod the group order.
    let scalar = bn::Fr::from_slice(&data[64..96])
        .map_err(|_| PrecompileError::Invalid("bn254: bad scalar"))?;
    Ok(write_g1(point * scalar))
}

fn bn_pairing(input: &[u8]) -> Result<Vec<u8>, PrecompileError> {
    use bn::Group;
    if input.len() % 192 != 0 {
        return Err(PrecompileError::Invalid(
            "bn254: pairing input not a multiple of 192",
        ));
    }
    let mut pairs = Vec::with_capacity(input.len() / 192);
    for chunk in input.chunks(192) {
        let g1 = read_g1(&chunk[0..64])?;
        // G2 coordinates are encoded imaginary part first.
        let x = bn::Fq2::new(read_fq(&chunk[96..128])?, read_fq(&chunk[64..96])?);
        let y = bn::Fq2::new(read_fq(&chunk[160..192])?, read_fq(&chunk[128..160])?);
        let g2 = if x.is_zero() && y.is_zero() {
            bn::G2::zero()
        } else {
            bn::AffineG2::new(x, y)
                .map(Into::into)
                .map_err(|_| PrecompileError::Invalid("bn254: G2 point not on curve or subgroup"))?
        };
        pairs.push((g1, g2));
    }
    let ok = bn::pairing_batch(&pairs) == bn::Gt::one();
    let mut out = vec![0u8; 32];
    out[31] = ok as u8;
    Ok(out)
}

// ---- 0x09 blake2f (EIP-152) ----

const BLAKE2B_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

#[allow(clippy::many_single_char_names)]
fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

/// The BLAKE2b compression function F (RFC 7693 section 3.2) with a chosen round count.
fn blake2b_f(rounds: u32, h: &mut [u64; 8], m: &[u64; 16], t: [u64; 2], last: bool) {
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&BLAKE2B_IV);
    v[12] ^= t[0];
    v[13] ^= t[1];
    if last {
        v[14] = !v[14];
    }
    for i in 0..rounds as usize {
        let s = &SIGMA[i % 10];
        g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

fn le_u64(b: &[u8]) -> u64 {
    let mut w = [0u8; 8];
    w.copy_from_slice(&b[..8]);
    u64::from_le_bytes(w)
}

fn blake2f(input: &[u8]) -> Result<Vec<u8>, PrecompileError> {
    if input.len() != 213 {
        return Err(PrecompileError::Invalid("blake2f: input must be 213 bytes"));
    }
    let last = match input[212] {
        0 => false,
        1 => true,
        _ => {
            return Err(PrecompileError::Invalid(
                "blake2f: final block flag must be 0 or 1",
            ))
        }
    };
    let rounds = u32::from_be_bytes([input[0], input[1], input[2], input[3]]);
    let mut h = [0u64; 8];
    for (i, w) in h.iter_mut().enumerate() {
        *w = le_u64(&input[4 + 8 * i..]);
    }
    let mut m = [0u64; 16];
    for (i, w) in m.iter_mut().enumerate() {
        *w = le_u64(&input[68 + 8 * i..]);
    }
    let t = [le_u64(&input[196..]), le_u64(&input[204..])];
    blake2b_f(rounds, &mut h, &m, t, last);
    Ok(h.iter().flat_map(|w| w.to_le_bytes()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct Vector {
        name: String,
        input: String,
        expected: String,
    }

    /// Vectors from ethereum/execution-specs (CC0), see tests/vectors/precompiles/README.md.
    fn vectors(set: &str) -> Vec<Vector> {
        let all: std::collections::HashMap<String, serde_json::Value> =
            serde_json::from_str(include_str!("../../tests/vectors/precompiles/vectors.json"))
                .expect("vectors.json parses");
        let list = all.get(set).unwrap_or_else(|| panic!("no {set} vectors"));
        serde_json::from_value(list.clone()).expect("vector list parses")
    }

    /// Runs every vector for `id`. An empty expected output on a precompile that can
    /// fail means the call must fail; elsewhere it means success with no output.
    fn check(id: u8, set: &str, empty_means_failure: bool) -> usize {
        let list = vectors(set);
        assert!(!list.is_empty());
        for v in &list {
            let input = hex::decode(&v.input).unwrap();
            let expected = hex::decode(&v.expected).unwrap();
            let got = call(id, &input, u64::MAX);
            if expected.is_empty() && empty_means_failure {
                assert!(
                    matches!(got, Err(PrecompileError::Invalid(_))),
                    "{set} {}: expected failure, got {got:?}",
                    v.name
                );
            } else {
                let (out, _) = got.unwrap_or_else(|e| panic!("{set} {}: {e:?}", v.name));
                assert_eq!(hex::encode(out), v.expected, "{set} {}", v.name);
            }
        }
        list.len()
    }

    #[test]
    fn ecrecover_matches_ethereum_vectors() {
        check(0x01, "ecrecover", false);
    }

    #[test]
    fn ripemd160_matches_ethereum_vectors() {
        check(0x03, "ripemd160", false);
    }

    #[test]
    fn modexp_matches_ethereum_vectors() {
        check(0x05, "modexp", false);
    }

    #[test]
    fn bn_add_matches_ethereum_vectors() {
        check(0x06, "ecadd", true);
    }

    #[test]
    fn bn_mul_matches_ethereum_vectors() {
        check(0x07, "ecmul", true);
    }

    #[test]
    fn bn_pairing_matches_ethereum_vectors() {
        check(0x08, "ecpairing", true);
    }

    #[test]
    fn blake2f_matches_ethereum_vectors() {
        check(0x09, "blake2f", true);
    }

    #[test]
    fn sha256_and_identity() {
        let (out, gas) = call(0x02, b"", u64::MAX).unwrap();
        assert_eq!(
            hex::encode(out),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(gas, 60);
        let (out, gas) = call(0x02, b"abc", u64::MAX).unwrap();
        assert_eq!(
            hex::encode(out),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(gas, 72);
        let (out, gas) = call(0x04, &[1, 2, 3], u64::MAX).unwrap();
        assert_eq!(out, vec![1, 2, 3]);
        assert_eq!(gas, 18);
    }

    /// EIP-152 failure cases: wrong length and a final-block flag other than 0 or 1.
    #[test]
    fn blake2f_refuses_malformed_input() {
        let good = hex::decode(&vectors("blake2f")[0].input).unwrap();
        assert!(call(0x09, &good[..212], u64::MAX).is_err());
        let mut long = good.clone();
        long.push(0);
        assert!(call(0x09, &long, u64::MAX).is_err());
        let mut flag = good.clone();
        flag[212] = 2;
        assert!(call(0x09, &flag, u64::MAX).is_err());
        assert!(call(0x09, &[], u64::MAX).is_err());
    }

    /// Gas follows Shanghai rules (EIP-2565 for modexp, EIP-1108 for BN254).
    #[test]
    fn gas_costs_match_shanghai() {
        assert_eq!(gas_cost(0x01, &[]), Some(3_000));
        assert_eq!(gas_cost(0x03, &[0; 33]), Some(840));
        assert_eq!(gas_cost(0x06, &[]), Some(150));
        assert_eq!(gas_cost(0x07, &[]), Some(6_000));
        assert_eq!(gas_cost(0x08, &[]), Some(45_000));
        assert_eq!(gas_cost(0x08, &[0; 384]), Some(113_000));
        let mut b2 = vec![0u8; 213];
        b2[3] = 12;
        assert_eq!(gas_cost(0x09, &b2), Some(12));

        // Base length 1, exponent length 32 (all 0xff), modulus length 32.
        let mut input = Vec::new();
        for n in [1u64, 32, 32] {
            input.extend_from_slice(&[0u8; 24]);
            input.extend_from_slice(&n.to_be_bytes());
        }
        input.push(3);
        input.extend_from_slice(&[0xff; 32]);
        input.extend_from_slice(&[0xff; 32]);
        // complexity 4*4 = 16, iterations 255, 16 * 255 / 3 = 1360.
        assert_eq!(gas_cost(0x05, &input), Some(1_360));
        // The floor is 200.
        assert_eq!(gas_cost(0x05, &[]), Some(200));
        // A huge declared length cannot be paid for.
        let mut huge = vec![0u8; 96];
        huge[0] = 1;
        assert_eq!(gas_cost(0x05, &huge), None);
        assert_eq!(call(0x05, &huge, u64::MAX), Err(PrecompileError::OutOfGas));
    }

    /// Fork 4: with no base and no modulus the complexity is zero, so modexp costs
    /// the 200 minimum and returns nothing, however long the exponent is declared.
    /// Ethereum's stPreCompiledContracts/modexp cases 29 and 30.
    #[test]
    fn modexp_with_no_base_or_modulus_costs_the_minimum() {
        for exponent_len in [[0u8, 0, 4, 0, 0, 0, 0, 0], [0x80, 0, 0, 0, 0, 0, 0, 0]] {
            let mut input = vec![0u8; 96];
            if exponent_len[0] == 0x80 {
                input[32] = 0x80; // 2^255
            } else {
                input[56..64].copy_from_slice(&exponent_len); // 2^42
            }
            assert_eq!(gas_cost(0x05, &input), Some(200));
            assert_eq!(call(0x05, &input, 200), Ok((Vec::new(), 200)));
        }
        // With a base, that exponent length is priced as EIP-2565 says, far over
        // any block's gas: complexity 1, iterations 8 * (2^42 - 32).
        let mut input = vec![0u8; 96];
        input[31] = 1; // base length 1
        input[58] = 4; // exponent length 2^42
        assert_eq!(gas_cost(0x05, &input), Some(((1u64 << 45) - 256) / 3));
    }

    #[test]
    fn out_of_gas_and_unknown_addresses() {
        assert_eq!(call(0x01, &[], 2_999), Err(PrecompileError::OutOfGas));
        assert!(call(0x0a, &[], u64::MAX).is_err());
        assert!(index(H160::from_low_u64_be(0x0a)).is_none());
        assert!(index(H160::zero()).is_none());
        assert_eq!(index(H160::from_low_u64_be(0x09)), Some(9));
        let mut high = H160::from_low_u64_be(1);
        high.0[0] = 1;
        assert!(index(high).is_none());
    }
}
