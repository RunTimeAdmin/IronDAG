//! NIST ACVP vectors for the consensus signature schemes (roadmap 3.4).
//!
//! The vectors are NIST's own ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) test
//! cases, trimmed to ML-DSA-65, ML-DSA-87 and SLH-DSA-SHA2-192s; see
//! tests/vectors/nist-acvp/README.md. Each test calls the crate functions the
//! node uses (key from seed, signing and verifying with a context), plus the
//! FIPS "internal" functions the vectors also cover.

use ml_dsa::{
    EncodedVerifyingKey, ExpandedSigningKey, ExpandedSigningKeyBytes, MlDsa65, MlDsa87,
    MlDsaParams, Signature, VerifyingKey, B32,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use slh_dsa::Sha2_192s;

use super::PqAccount;

const ML_DSA_65: &str = include_str!("../../tests/vectors/nist-acvp/ml-dsa-65.json");
const ML_DSA_87: &str = include_str!("../../tests/vectors/nist-acvp/ml-dsa-87.json");
const SLH_DSA_192S: &str = include_str!("../../tests/vectors/nist-acvp/slh-dsa-sha2-192s.json");

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MlDsaFile {
    key_gen: Vec<MlDsaKeyGen>,
    sig_gen: Vec<SigGen>,
    sig_ver: Vec<SigVer>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MlDsaKeyGen {
    tc_id: u32,
    seed: String,
    pk: String,
    sk_sha256: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SlhDsaFile {
    key_gen: Vec<SlhDsaKeyGen>,
    sig_gen: Vec<SigGen>,
    sig_ver: Vec<SigVer>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SlhDsaKeyGen {
    tc_id: u32,
    sk_seed: String,
    sk_prf: String,
    pk_seed: String,
    sk: String,
    pk: String,
}

/// One signing case. `interface` is "external" (ML-DSA.Sign / slh_sign with a
/// context), "internal" (Sign_internal) or, for ML-DSA, "mu" (external mu).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SigGen {
    tc_id: u32,
    interface: String,
    deterministic: bool,
    sk: String,
    message: String,
    context: String,
    #[serde(default)]
    rnd: String,
    #[serde(default)]
    additional_randomness: String,
    signature_sha256: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SigVer {
    tc_id: u32,
    interface: String,
    pk: String,
    message: String,
    context: String,
    signature: String,
    valid: bool,
    reason: String,
}

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("vector hex")
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Hands out the vector's `rnd` as if it came from the RNG, so the hedged
/// signing call the node makes (`sign_randomized`) can be checked exactly.
struct FixedRng(Vec<u8>);

impl rand_core_09::TryRng for FixedRng {
    type Error = rand_core_09::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!("ML-DSA draws rnd with fill_bytes")
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!("ML-DSA draws rnd with fill_bytes")
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        assert_eq!(dst.len(), self.0.len(), "rnd length");
        dst.copy_from_slice(&self.0);
        Ok(())
    }
}

impl rand_core_09::TryCryptoRng for FixedRng {}

fn mu(bytes: &[u8]) -> ml_dsa::common::array::Array<u8, ml_dsa::common::typenum::U64> {
    let mu: [u8; 64] = bytes.try_into().expect("mu is 64 bytes");
    mu.into()
}

#[test]
fn ml_dsa_65_key_generation_matches_nist() {
    check_ml_dsa_key_generation::<MlDsa65>(ML_DSA_65, PqAccount::from_ml_dsa_seed);
}

#[test]
fn ml_dsa_87_key_generation_matches_nist() {
    check_ml_dsa_key_generation::<MlDsa87>(ML_DSA_87, PqAccount::from_ml_dsa_87_seed);
}

#[test]
fn ml_dsa_65_signing_matches_nist() {
    check_ml_dsa_signing::<MlDsa65>(ML_DSA_65);
}

#[test]
fn ml_dsa_87_signing_matches_nist() {
    check_ml_dsa_signing::<MlDsa87>(ML_DSA_87);
}

#[test]
fn ml_dsa_65_verification_matches_nist() {
    check_ml_dsa_verification::<MlDsa65>(ML_DSA_65);
}

#[test]
fn ml_dsa_87_verification_matches_nist() {
    check_ml_dsa_verification::<MlDsa87>(ML_DSA_87);
}

/// `from_seed` is the node's own path: an account from its 32-byte FIPS 204 seed.
fn check_ml_dsa_key_generation<P: MlDsaParams>(
    vectors: &str,
    from_seed: fn(&[u8; 32]) -> PqAccount,
) {
    let file: MlDsaFile = serde_json::from_str(vectors).unwrap();
    assert_eq!(file.key_gen.len(), 25);
    for case in &file.key_gen {
        let seed: [u8; 32] = unhex(&case.seed).try_into().unwrap();
        let account = from_seed(&seed);
        assert_eq!(
            hex::encode(account.public_key()),
            case.pk.to_lowercase(),
            "keyGen tcId {} public key",
            case.tc_id
        );
        #[allow(deprecated)] // skEncode is only needed to compare with NIST's sk
        let sk = ExpandedSigningKey::<P>::from_seed(&seed.into()).to_expanded();
        assert_eq!(
            sha256_hex(&sk),
            case.sk_sha256,
            "keyGen tcId {} secret key",
            case.tc_id
        );
    }
}

fn check_ml_dsa_signing<P: MlDsaParams>(vectors: &str) {
    let file: MlDsaFile = serde_json::from_str(vectors).unwrap();
    assert_eq!(file.sig_gen.len(), 30);
    for case in &file.sig_gen {
        let enc = ExpandedSigningKeyBytes::<P>::try_from(unhex(&case.sk).as_slice()).unwrap();
        #[allow(deprecated)] // NIST gives expanded keys, not seeds
        let sk = ExpandedSigningKey::<P>::from_expanded(&enc);
        let msg = unhex(&case.message);
        let ctx = unhex(&case.context);
        let rnd = unhex(&case.rnd);
        let sig = match (case.interface.as_str(), case.deterministic) {
            ("external", true) => sk.sign_deterministic(&msg, &ctx).unwrap(),
            // The node signs this way (accounts.rs), with real randomness.
            ("external", false) => sk.sign_randomized(&msg, &ctx, &mut FixedRng(rnd)).unwrap(),
            ("internal", true) => sk.sign_internal(&[&msg], &B32::default()),
            ("internal", false) => {
                sk.sign_internal(&[&msg], &B32::try_from(rnd.as_slice()).unwrap())
            }
            ("mu", true) => sk.sign_mu_deterministic(&mu(&msg)),
            ("mu", false) => sk
                .sign_mu_randomized(&mu(&msg), &mut FixedRng(rnd))
                .unwrap(),
            (other, _) => panic!("unknown interface {other}"),
        };
        assert_eq!(
            sha256_hex(&sig.encode()),
            case.signature_sha256,
            "sigGen tcId {} ({}, deterministic {})",
            case.tc_id,
            case.interface,
            case.deterministic
        );
    }
}

fn check_ml_dsa_verification<P: MlDsaParams>(vectors: &str) {
    let file: MlDsaFile = serde_json::from_str(vectors).unwrap();
    assert_eq!(file.sig_ver.len(), 15);
    for case in &file.sig_ver {
        let pk = EncodedVerifyingKey::<P>::try_from(unhex(&case.pk).as_slice()).unwrap();
        let vk = VerifyingKey::<P>::decode(&pk);
        let msg = unhex(&case.message);
        let ctx = unhex(&case.context);
        // Same decoding as the node: a signature that fails sigDecode is refused.
        let accepted = match Signature::<P>::try_from(unhex(&case.signature).as_slice()) {
            Err(_) => false,
            Ok(sig) => match case.interface.as_str() {
                "external" => vk.verify_with_context(&msg, &ctx, &sig),
                "internal" => vk.verify_internal(&msg, &sig),
                "mu" => vk.verify_mu(&mu(&msg), &sig),
                other => panic!("unknown interface {other}"),
            },
        };
        assert_eq!(
            accepted, case.valid,
            "sigVer tcId {} ({}): {}",
            case.tc_id, case.interface, case.reason
        );
    }
}

#[test]
fn slh_dsa_sha2_192s_key_generation_matches_nist() {
    let file: SlhDsaFile = serde_json::from_str(SLH_DSA_192S).unwrap();
    assert_eq!(file.key_gen.len(), 10);
    for case in &file.key_gen {
        let sk = slh_dsa::SigningKey::<Sha2_192s>::slh_keygen_internal(
            &unhex(&case.sk_seed),
            &unhex(&case.sk_prf),
            &unhex(&case.pk_seed),
        );
        let vk: &slh_dsa::VerifyingKey<Sha2_192s> = sk.as_ref();
        assert_eq!(
            hex::encode(sk.to_vec()),
            case.sk.to_lowercase(),
            "keyGen tcId {}",
            case.tc_id
        );
        assert_eq!(
            hex::encode(vk.to_vec()),
            case.pk.to_lowercase(),
            "keyGen tcId {}",
            case.tc_id
        );
        // The node stores the encoded secret key and decodes it to sign.
        let decoded =
            slh_dsa::SigningKey::<Sha2_192s>::try_from(unhex(&case.sk).as_slice()).unwrap();
        assert_eq!(
            decoded.to_vec(),
            sk.to_vec(),
            "keyGen tcId {} round trip",
            case.tc_id
        );
    }
}

/// SLH-DSA-SHA2-192s signing is slow in debug builds (about 15 s a signature on
/// the maintainer's machine, since the generic code compiles at the test crate's
/// opt-level). Each pull request signs the first case of each of the four groups;
/// the nightly job (`cargo test -- --ignored`) signs all 28.
#[test]
fn slh_dsa_sha2_192s_signing_matches_nist() {
    let file: SlhDsaFile = serde_json::from_str(SLH_DSA_192S).unwrap();
    let mut seen = std::collections::HashSet::new();
    let first_of_each: Vec<&SigGen> = file
        .sig_gen
        .iter()
        .filter(|c| seen.insert((c.interface.clone(), c.deterministic)))
        .collect();
    assert_eq!(first_of_each.len(), 4);
    check_slh_dsa_signing(&first_of_each);
}

#[test]
#[ignore = "slow in debug builds; runs in the nightly job"]
fn slh_dsa_sha2_192s_signing_matches_nist_all_cases() {
    let file: SlhDsaFile = serde_json::from_str(SLH_DSA_192S).unwrap();
    assert_eq!(file.sig_gen.len(), 28);
    check_slh_dsa_signing(&file.sig_gen.iter().collect::<Vec<_>>());
}

fn check_slh_dsa_signing(cases: &[&SigGen]) {
    for case in cases {
        let sk = slh_dsa::SigningKey::<Sha2_192s>::try_from(unhex(&case.sk).as_slice()).unwrap();
        let msg = unhex(&case.message);
        let ctx = unhex(&case.context);
        let opt_rand = unhex(&case.additional_randomness);
        // Deterministic signing uses PK.seed as the randomness (FIPS 205 section 10.2.1).
        let opt_rand = (!case.deterministic).then_some(opt_rand.as_slice());
        let sig = match case.interface.as_str() {
            // The node signs this way (accounts.rs), with fresh opt_rand.
            "external" => sk.try_sign_with_context(&msg, &ctx, opt_rand).unwrap(),
            "internal" => sk.slh_sign_internal(&[&msg], opt_rand),
            other => panic!("unknown interface {other}"),
        };
        assert_eq!(
            sha256_hex(&sig.to_vec()),
            case.signature_sha256,
            "sigGen tcId {} ({}, deterministic {})",
            case.tc_id,
            case.interface,
            case.deterministic
        );
    }
}

#[test]
fn slh_dsa_sha2_192s_verification_matches_nist() {
    let file: SlhDsaFile = serde_json::from_str(SLH_DSA_192S).unwrap();
    assert_eq!(file.sig_ver.len(), 14);
    for case in &file.sig_ver {
        let vk = slh_dsa::VerifyingKey::<Sha2_192s>::try_from(unhex(&case.pk).as_slice()).unwrap();
        let msg = unhex(&case.message);
        let ctx = unhex(&case.context);
        // Wrong-length signatures fail to decode, as in the node.
        let accepted =
            match slh_dsa::Signature::<Sha2_192s>::try_from(unhex(&case.signature).as_slice()) {
                Err(_) => false,
                Ok(sig) => match case.interface.as_str() {
                    "external" => vk.try_verify_with_context(&msg, &ctx, &sig).is_ok(),
                    "internal" => vk.slh_verify_internal(&[&msg], &sig).is_ok(),
                    other => panic!("unknown interface {other}"),
                },
            };
        assert_eq!(
            accepted, case.valid,
            "sigVer tcId {} ({}): {}",
            case.tc_id, case.interface, case.reason
        );
    }
}
