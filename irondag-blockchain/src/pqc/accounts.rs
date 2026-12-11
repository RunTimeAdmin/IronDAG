//! Post-Quantum Account Types
//!
//! Transactions on IronDAG are authorized only by post-quantum signatures:
//! - ML-DSA-65 (FIPS 204), lattice based, the default account type
//! - SLH-DSA-SHA2-192s (FIPS 205), hash based, for accounts that want security
//!   resting only on hash functions
//! - SQIsign level III (NIST additional signatures, round 3), isogeny based, opt-in:
//!   435 bytes of key and signature per transaction instead of about 5 KB, for about
//!   80 times the verification work. Not a NIST standard yet, and its implementation
//!   is not audited. Its signatures are malleable (not strongly unforgeable): anyone
//!   can turn one valid signature into another. Transaction hashes leave signatures
//!   out, and blocks commit to every signature byte through the witness root
//!   (`Transaction::witness_hash`), so this changes no identifier and no stored block.
//!   Testnet only: a mainnet refuses it until SQIsign is a NIST standard and signing
//!   is constant time (docs/POST_QUANTUM_THREAT_MODEL.md, T8).
//!
//! All three are NIST security category 3.

use crate::types::{Address, Hash};
use ml_dsa::{MlDsa65, SigningKey as MlDsaSigningKey};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use slh_dsa::Sha2_192s;
use std::sync::Arc;
use tracing::warn;
use zeroize::Zeroize;

/// What a signature is for. Each purpose signs under its own FIPS 204 / FIPS 205
/// context string, for ML-DSA and SLH-DSA alike (SQIsign, which has no context
/// argument, signs it in front of the message), so a signature made for one purpose
/// (or for another protocol with the same key) never verifies for another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignaturePurpose {
    /// A transaction's PQ signature over its hash.
    Transaction,
    /// A miner's signature over a block header's signing hash.
    BlockHeader,
    /// A node's proof of its identity key in the QUIC peer handshake.
    PeerAuth,
    /// A genesis allocation owner's proof of the key behind its address.
    GenesisAllocation,
}

impl SignaturePurpose {
    pub const ALL: [SignaturePurpose; 4] = [
        SignaturePurpose::Transaction,
        SignaturePurpose::BlockHeader,
        SignaturePurpose::PeerAuth,
        SignaturePurpose::GenesisAllocation,
    ];

    /// The context string passed to ML-DSA.Sign / SLH-DSA.Sign for this purpose.
    pub const fn context(self) -> &'static [u8] {
        match self {
            SignaturePurpose::Transaction => b"IronDAG-tx-v1",
            SignaturePurpose::BlockHeader => b"IronDAG-block-v1",
            SignaturePurpose::PeerAuth => b"IronDAG-peer-v1",
            SignaturePurpose::GenesisAllocation => b"IronDAG-genesis-v1",
        }
    }
}

/// SLH-DSA-SHA2-192s sizes (FIPS 205, Table 2)
const SLH_DSA_192S_PK: usize = 48;
const SLH_DSA_192S_SK: usize = 96;
const SLH_DSA_192S_SIG: usize = 16224;
const SLH_DSA_192S_N: usize = 24;

/// ML-DSA-65 sizes (FIPS 204, Table 2). Signatures are stored in attached form
/// (signature followed by the 32-byte message hash). The secret key is stored as the
/// 32-byte FIPS 204 seed, the format the desktop wallet also uses.
const ML_DSA_65_PK: usize = 1952;
const ML_DSA_65_SEED: usize = 32;
const ML_DSA_65_SIG: usize = 3309;

/// SQIsign level III sizes (round-3 specification, version 3.0). The secret key is the
/// reference encoding, which carries the public key.
const SQISIGN_3_PK: usize = 129;
const SQISIGN_3_SK: usize = 417;
const SQISIGN_3_SIG: usize = 306;

/// PQ account type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PqAccountType {
    /// ML-DSA-65 (FIPS 204). Name kept for wire compatibility.
    Dilithium3,
    /// SLH-DSA-SHA2-192s (FIPS 205). Name kept for wire compatibility.
    SphincsPlus,
    /// Not post-quantum. Never valid as a PQ signature.
    Ed25519,
    /// SQIsign level III, specification v3.0 (round 3). Opt-in; see the module
    /// documentation. Its parameters and encodings are fixed for good: a later SQIsign
    /// revision becomes a new variant, so existing accounts keep verifying.
    SqiSign3,
}

impl PqAccountType {
    /// Signature size in bytes as stored in `PqSignature::signature`
    pub fn signature_size(&self) -> usize {
        match self {
            PqAccountType::Dilithium3 => ML_DSA_65_SIG + 32,
            PqAccountType::SphincsPlus => SLH_DSA_192S_SIG,
            PqAccountType::Ed25519 => 64,
            PqAccountType::SqiSign3 => SQISIGN_3_SIG,
        }
    }

    /// Public key size in bytes
    pub fn public_key_size(&self) -> usize {
        match self {
            PqAccountType::Dilithium3 => ML_DSA_65_PK,
            PqAccountType::SphincsPlus => SLH_DSA_192S_PK,
            PqAccountType::Ed25519 => 32,
            PqAccountType::SqiSign3 => SQISIGN_3_PK,
        }
    }

    /// Secret key size in bytes
    pub fn secret_key_size(&self) -> usize {
        match self {
            PqAccountType::Dilithium3 => ML_DSA_65_SEED,
            PqAccountType::SphincsPlus => SLH_DSA_192S_SK,
            PqAccountType::Ed25519 => 32,
            PqAccountType::SqiSign3 => SQISIGN_3_SK,
        }
    }

    /// Gas for one verification of this scheme's signature. Part of consensus.
    ///
    /// Priced at 60 gas per microsecond of verification, measured on one core of the
    /// reference machine (an Intel i5-6600K): ML-DSA-65 0.16 ms, SLH-DSA-SHA2-192s
    /// 1.06 ms, SQIsign level III 12 to 14 ms. The transaction base of 21,000 gas
    /// already pays for one ML-DSA-65 verification (`SIGNATURE_GAS_IN_BASE`); a
    /// scheme pays only what it costs above that
    /// (`crate::blockchain::signature_surcharge`).
    pub fn verification_gas(&self) -> u64 {
        match self {
            PqAccountType::Dilithium3 => 10_000,
            PqAccountType::SphincsPlus => 64_000,
            // Never valid as a PQ signature, so never verified.
            PqAccountType::Ed25519 => 0,
            PqAccountType::SqiSign3 => 800_000,
        }
    }
}

/// The verification gas the 21,000-gas transaction base already includes: one
/// ML-DSA-65 verification, the default account type's.
pub const SIGNATURE_GAS_IN_BASE: u64 = 10_000;

/// The message SQIsign signs for `purpose`. SQIsign takes no context string, so the
/// context goes in front of the hash, with its length first, as FIPS 204 and 205 do it.
fn sqisign_message(purpose: SignaturePurpose, message_hash: &Hash) -> Vec<u8> {
    let context = purpose.context();
    let mut message = Vec::with_capacity(1 + context.len() + 32);
    message.push(context.len() as u8);
    message.extend_from_slice(context);
    message.extend_from_slice(message_hash.as_ref());
    message
}

/// PQ signature wrapper
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqSignature {
    /// Account type used for this signature
    pub account_type: PqAccountType,
    /// Signature bytes (size depends on account_type)
    pub signature: Vec<u8>,
    /// Public key bytes (size depends on account_type)
    pub public_key: Vec<u8>,
}

impl PqSignature {
    /// Create a new PQ signature
    pub fn new(account_type: PqAccountType, signature: Vec<u8>, public_key: Vec<u8>) -> Self {
        Self {
            account_type,
            signature,
            public_key,
        }
    }

    /// Verify signature size matches account type
    pub fn verify_size(&self) -> bool {
        self.signature.len() == self.account_type.signature_size()
            && self.public_key.len() == self.account_type.public_key_size()
    }

    /// Address that the embedded public key controls.
    /// A PQ signature only authorizes a transaction whose `from` equals this address.
    pub fn signer_address(&self) -> Address {
        PqAccount::derive_address(&self.public_key, self.account_type)
    }
}

/// Post-Quantum Account
///
/// Manages PQ keypairs and signing operations. The secret key is wiped on drop.
#[derive(Clone)]
pub struct PqAccount {
    account_type: PqAccountType,
    secret_key: Vec<u8>,
    public_key: Vec<u8>,
    address: Address,
    /// ML-DSA-65 accounts: the signing key expanded from the seed once, so each
    /// signature does not repeat FIPS 204 KeyGen_internal. Clones share it; the
    /// key wipes itself when the last one drops.
    ml_dsa_key: Option<Arc<MlDsaSigningKey<MlDsa65>>>,
}

impl Drop for PqAccount {
    fn drop(&mut self) {
        self.secret_key.zeroize();
    }
}

impl PqAccount {
    /// Generate a new ML-DSA-65 account (the default account type)
    pub fn new_dilithium3() -> Self {
        let mut seed = [0u8; ML_DSA_65_SEED];
        {
            use rand::RngCore;
            rand::rngs::OsRng.fill_bytes(&mut seed);
        }
        let account = Self::from_ml_dsa_seed(&seed);
        seed.zeroize();
        account
    }

    /// ML-DSA-65 account from its 32-byte FIPS 204 seed, the secret key format the
    /// desktop wallet uses.
    pub fn from_ml_dsa_seed(seed: &[u8; ML_DSA_65_SEED]) -> Self {
        let key = Self::ml_dsa_key(seed);
        let public_key = key.expanded_key().verifying_key().encode().to_vec();
        let address = Self::derive_address(&public_key, PqAccountType::Dilithium3);
        Self {
            account_type: PqAccountType::Dilithium3,
            secret_key: seed.to_vec(),
            public_key,
            address,
            ml_dsa_key: Some(Arc::new(key)),
        }
    }

    /// Generate a new SLH-DSA-SHA2-192s account (hash-based, FIPS 205)
    pub fn new_sphincsplus() -> Result<Self, String> {
        let mut rng = rand_core_09::UnwrapErr(super::OsRngCompat);
        let sk = slh_dsa::SigningKey::<Sha2_192s>::new(&mut rng);
        let vk: &slh_dsa::VerifyingKey<Sha2_192s> = sk.as_ref();
        let public_key = vk.to_vec();
        let secret_key = sk.to_vec();
        let address = Self::derive_address(&public_key, PqAccountType::SphincsPlus);

        Ok(Self {
            account_type: PqAccountType::SphincsPlus,
            secret_key,
            public_key,
            address,
            ml_dsa_key: None,
        })
    }

    /// Generate a new SQIsign level III account (isogeny based, opt-in)
    pub fn new_sqisign3() -> Self {
        let (pk, sk) = sqisign_rs::generate::<sqisign_rs::Level3>(&mut rand::rngs::OsRng);
        Self::from_sqisign3_key(&sk, pk.to_bytes().to_vec())
    }

    /// SQIsign level III account from a signing key and its encoded public key.
    pub fn from_sqisign3_key(
        key: &sqisign_rs::SigningKey<sqisign_rs::Level3>,
        public_key: Vec<u8>,
    ) -> Self {
        let address = Self::derive_address(&public_key, PqAccountType::SqiSign3);
        Self {
            account_type: PqAccountType::SqiSign3,
            secret_key: key.to_bytes().to_vec(),
            public_key,
            address,
            ml_dsa_key: None,
        }
    }

    /// Create account from existing keypair
    pub fn from_keypair(
        account_type: PqAccountType,
        secret_key: Vec<u8>,
        public_key: Vec<u8>,
    ) -> Result<Self, String> {
        let expected_public_size = account_type.public_key_size();

        if public_key.len() != expected_public_size {
            return Err(format!(
                "Invalid public key size for {:?}: expected {}, got {}",
                account_type,
                expected_public_size,
                public_key.len()
            ));
        }

        let mut ml_dsa_key = None;
        if account_type == PqAccountType::Dilithium3 {
            let seed: [u8; ML_DSA_65_SEED] = secret_key.as_slice().try_into().map_err(|_| {
                format!(
                    "Invalid ML-DSA-65 secret key size: expected a {}-byte seed, got {} bytes",
                    ML_DSA_65_SEED,
                    secret_key.len()
                )
            })?;
            let key = Self::ml_dsa_key(&seed);
            let derived = key.expanded_key().verifying_key().encode();
            if derived.as_slice() != public_key.as_slice() {
                return Err("ML-DSA-65 secret key does not match the public key".to_string());
            }
            ml_dsa_key = Some(Arc::new(key));
        }
        if account_type == PqAccountType::SqiSign3 {
            // The reference encoding carries the public key; it must be this one.
            let key = sqisign_rs::SigningKey::<sqisign_rs::Level3>::from_bytes(&secret_key)
                .map_err(|_| "Invalid SQIsign level III secret key".to_string())?;
            if key.public_key().to_bytes().as_slice() != public_key.as_slice() {
                return Err("SQIsign secret key does not match the public key".to_string());
            }
        }

        let address = Self::derive_address(&public_key, account_type);

        Ok(Self {
            account_type,
            secret_key,
            public_key,
            address,
            ml_dsa_key,
        })
    }

    /// Sign a message hash for `purpose`
    pub fn sign(
        &self,
        purpose: SignaturePurpose,
        message_hash: &Hash,
    ) -> Result<PqSignature, String> {
        let context = purpose.context();
        match self.account_type {
            PqAccountType::Dilithium3 => {
                let sk = self
                    .ml_dsa_key
                    .as_ref()
                    .ok_or_else(|| "ML-DSA-65 account has no signing key".to_string())?;

                // Hedged signing (FIPS 204 section 3.4) under the purpose's context.
                let sig = sk
                    .expanded_key()
                    .sign_randomized(message_hash.as_ref(), context, &mut super::OsRngCompat)
                    .map_err(|_| "ML-DSA-65 signing failed".to_string())?;
                let mut signature = sig.encode().to_vec();
                signature.extend_from_slice(message_hash.as_ref());

                Ok(PqSignature::new(
                    self.account_type,
                    signature,
                    self.public_key.clone(),
                ))
            }
            PqAccountType::SphincsPlus => {
                let sk = slh_dsa::SigningKey::<Sha2_192s>::try_from(self.secret_key.as_slice())
                    .map_err(|_| "Invalid or corrupted SLH-DSA secret key".to_string())?;

                // Hedged signing (FIPS 205 section 9.2): fresh randomness per signature.
                let mut opt_rand = [0u8; SLH_DSA_192S_N];
                {
                    use rand::RngCore;
                    rand::rngs::OsRng.fill_bytes(&mut opt_rand);
                }
                let sig = sk
                    .try_sign_with_context(message_hash.as_ref(), context, Some(&opt_rand))
                    .map_err(|_| "SLH-DSA signing failed".to_string())?;

                Ok(PqSignature::new(
                    self.account_type,
                    sig.to_vec(),
                    self.public_key.clone(),
                ))
            }
            PqAccountType::SqiSign3 => {
                let sk = sqisign_rs::SigningKey::<sqisign_rs::Level3>::from_bytes(&self.secret_key)
                    .map_err(|_| "Invalid or corrupted SQIsign secret key".to_string())?;
                // SQIsign signing is randomized; it takes fresh randomness each time.
                let sig = sk
                    .sign(
                        &sqisign_message(purpose, message_hash),
                        &mut rand::rngs::OsRng,
                    )
                    .map_err(|_| "SQIsign signing failed".to_string())?;

                Ok(PqSignature::new(
                    self.account_type,
                    sig.to_bytes().to_vec(),
                    self.public_key.clone(),
                ))
            }
            PqAccountType::Ed25519 => {
                Err("Ed25519 is not post-quantum. Use ML-DSA-65 or SLH-DSA accounts.".to_string())
            }
        }
    }

    /// Verify a signature made for `purpose`
    pub fn verify_signature(
        purpose: SignaturePurpose,
        message_hash: &Hash,
        signature: &PqSignature,
    ) -> bool {
        if !signature.verify_size() {
            return false;
        }
        let context = purpose.context();
        match signature.account_type {
            PqAccountType::Dilithium3 => {
                // Attached form: the signed message hash follows the signature.
                let (sig_bytes, attached) = signature.signature.split_at(ML_DSA_65_SIG);
                if attached != message_hash.as_ref() {
                    return false;
                }
                let pk_enc = match ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(
                    signature.public_key.as_slice(),
                ) {
                    Ok(enc) => enc,
                    Err(_) => return false,
                };
                let vk = ml_dsa::VerifyingKey::<MlDsa65>::decode(&pk_enc);
                // Signature decoding rejects malformed hints and out-of-range z (FIPS 204
                // sigDecode), so every node accepts exactly the same set of signatures.
                let sig = match ml_dsa::Signature::<MlDsa65>::try_from(sig_bytes) {
                    Ok(sig) => sig,
                    Err(_) => return false,
                };
                vk.verify_with_context(message_hash.as_ref(), context, &sig)
            }
            PqAccountType::SphincsPlus => {
                let vk = match slh_dsa::VerifyingKey::<Sha2_192s>::try_from(
                    signature.public_key.as_slice(),
                ) {
                    Ok(vk) => vk,
                    Err(_) => return false,
                };
                let sig =
                    match slh_dsa::Signature::<Sha2_192s>::try_from(signature.signature.as_slice())
                    {
                        Ok(sig) => sig,
                        Err(_) => return false,
                    };
                vk.try_verify_with_context(message_hash.as_ref(), context, &sig)
                    .is_ok()
            }
            PqAccountType::SqiSign3 => {
                // The decoders are strict (fixed length, canonical field elements);
                // random bytes are refused here, before any isogeny is computed.
                let Ok(pk) = sqisign_verify::PublicKey::<sqisign_verify::Level3>::from_bytes(
                    &signature.public_key,
                ) else {
                    return false;
                };
                let Ok(sig) = sqisign_verify::Signature::<sqisign_verify::Level3>::from_bytes(
                    &signature.signature,
                ) else {
                    return false;
                };
                pk.verify(&sqisign_message(purpose, message_hash), &sig)
                    .is_ok()
            }
            PqAccountType::Ed25519 => {
                warn!("Ed25519 is not a post-quantum signature type");
                false
            }
        }
    }

    /// Expand an ML-DSA-65 seed into a signing key (FIPS 204 KeyGen_internal)
    fn ml_dsa_key(seed: &[u8; ML_DSA_65_SEED]) -> MlDsaSigningKey<MlDsa65> {
        MlDsaSigningKey::<MlDsa65>::from_seed(&(*seed).into())
    }

    /// Derive address from public key, domain-separated by algorithm
    fn derive_address(public_key: &[u8], account_type: PqAccountType) -> Address {
        let mut hasher = Keccak256::new();
        match account_type {
            PqAccountType::Dilithium3 => hasher.update(b"ML-DSA-65"),
            PqAccountType::SphincsPlus => hasher.update(b"SLH-DSA-SHA2-192s"),
            PqAccountType::Ed25519 => hasher.update(b"ED25519"),
            PqAccountType::SqiSign3 => hasher.update(b"SQIsign-III"),
        };
        hasher.update(public_key);
        let hash = hasher.finalize();

        let mut addr_bytes = [0u8; 20];
        addr_bytes.copy_from_slice(&hash[12..32]);
        Address::new(addr_bytes)
    }

    /// Get account type
    pub fn account_type(&self) -> PqAccountType {
        self.account_type
    }

    /// Get public key
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Get address
    pub fn address(&self) -> Address {
        self.address
    }

    /// Get secret key (use with caution!)
    pub fn secret_key(&self) -> &[u8] {
        &self.secret_key
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every way to get an ML-DSA-65 account (new key, seed, stored keypair, a
    /// clone that outlives the original) signs with the key its public key names.
    #[test]
    fn test_every_ml_dsa_account_signs_with_its_own_key() {
        let message = Hash([7u8; 32]);
        let original = PqAccount::new_dilithium3();
        let seed: [u8; ML_DSA_65_SEED] = original.secret_key().try_into().unwrap();
        let from_seed = PqAccount::from_ml_dsa_seed(&seed);
        let from_keypair = PqAccount::from_keypair(
            PqAccountType::Dilithium3,
            original.secret_key().to_vec(),
            original.public_key().to_vec(),
        )
        .unwrap();
        let clone = original.clone();
        drop(original);
        for account in [&from_seed, &from_keypair, &clone] {
            assert_eq!(account.public_key(), clone.public_key());
            let signature = account
                .sign(SignaturePurpose::Transaction, &message)
                .unwrap();
            assert!(PqAccount::verify_signature(
                SignaturePurpose::Transaction,
                &message,
                &signature
            ));
        }
    }

    #[test]
    fn test_dilithium3_account() {
        let account = PqAccount::new_dilithium3();
        assert_eq!(account.account_type(), PqAccountType::Dilithium3);
        assert_eq!(
            account.public_key().len(),
            PqAccountType::Dilithium3.public_key_size()
        );
        assert_eq!(
            account.secret_key().len(),
            PqAccountType::Dilithium3.secret_key_size()
        );

        let message_hash = Hash([1u8; 32]);
        let signature = account
            .sign(SignaturePurpose::Transaction, &message_hash)
            .expect("ML-DSA-65 signing should succeed");
        assert!(
            signature.verify_size(),
            "ML-DSA-65 size constants are wrong"
        );
        assert!(PqAccount::verify_signature(
            SignaturePurpose::Transaction,
            &message_hash,
            &signature
        ));
        assert_eq!(signature.signer_address(), account.address());

        let wrong_message = Hash([2u8; 32]);
        assert!(!PqAccount::verify_signature(
            SignaturePurpose::Transaction,
            &wrong_message,
            &signature
        ));
    }

    #[test]
    fn test_ml_dsa_malformed_hint_is_rejected() {
        // RUSTSEC-2026-0586: a signature whose hint encoding is non-canonical must be
        // rejected. The last K (= 6) bytes of the encoded signature hold the hint
        // counters; 0xFF exceeds OMEGA and is never a valid encoding.
        let account = PqAccount::new_dilithium3();
        let message_hash = Hash([3u8; 32]);
        let mut signature = account
            .sign(SignaturePurpose::Transaction, &message_hash)
            .expect("ML-DSA-65 signing");
        signature.signature[ML_DSA_65_SIG - 1] = 0xFF;
        assert!(!PqAccount::verify_signature(
            SignaturePurpose::Transaction,
            &message_hash,
            &signature
        ));
    }

    #[test]
    fn test_ml_dsa_from_keypair_checks_seed() {
        let account = PqAccount::new_dilithium3();
        let restored = PqAccount::from_keypair(
            PqAccountType::Dilithium3,
            account.secret_key().to_vec(),
            account.public_key().to_vec(),
        )
        .expect("matching seed and public key");
        assert_eq!(restored.address(), account.address());

        let other = PqAccount::new_dilithium3();
        assert!(PqAccount::from_keypair(
            PqAccountType::Dilithium3,
            other.secret_key().to_vec(),
            account.public_key().to_vec(),
        )
        .is_err());
        assert!(PqAccount::from_keypair(
            PqAccountType::Dilithium3,
            vec![0u8; 4032],
            account.public_key().to_vec(),
        )
        .is_err());
    }

    #[test]
    fn test_slh_dsa_account() {
        let account = PqAccount::new_sphincsplus().expect("SLH-DSA account creation");
        assert_eq!(account.account_type(), PqAccountType::SphincsPlus);
        assert_eq!(account.public_key().len(), SLH_DSA_192S_PK);
        assert_eq!(account.secret_key().len(), SLH_DSA_192S_SK);

        let message_hash = Hash([1u8; 32]);
        let signature = account
            .sign(SignaturePurpose::Transaction, &message_hash)
            .expect("SLH-DSA signing");
        assert_eq!(signature.signature.len(), SLH_DSA_192S_SIG);
        assert!(PqAccount::verify_signature(
            SignaturePurpose::Transaction,
            &message_hash,
            &signature
        ));
        assert_eq!(signature.signer_address(), account.address());

        let wrong_message = Hash([2u8; 32]);
        assert!(!PqAccount::verify_signature(
            SignaturePurpose::Transaction,
            &wrong_message,
            &signature
        ));

        // A key from one algorithm must not verify as the other.
        let mut relabeled = signature.clone();
        relabeled.account_type = PqAccountType::Dilithium3;
        assert!(!PqAccount::verify_signature(
            SignaturePurpose::Transaction,
            &message_hash,
            &relabeled
        ));
    }

    #[test]
    fn test_sqisign3_account() {
        let account = PqAccount::new_sqisign3();
        assert_eq!(account.account_type(), PqAccountType::SqiSign3);
        assert_eq!(account.public_key().len(), SQISIGN_3_PK);
        assert_eq!(account.secret_key().len(), SQISIGN_3_SK);

        let message_hash = Hash([3u8; 32]);
        let signature = account
            .sign(SignaturePurpose::Transaction, &message_hash)
            .expect("SQIsign signing");
        assert_eq!(signature.signature.len(), SQISIGN_3_SIG);
        assert!(signature.verify_size());
        assert!(PqAccount::verify_signature(
            SignaturePurpose::Transaction,
            &message_hash,
            &signature
        ));
        assert_eq!(signature.signer_address(), account.address());

        // Wrong message, wrong purpose, another scheme's label: all refused.
        assert!(!PqAccount::verify_signature(
            SignaturePurpose::Transaction,
            &Hash([4u8; 32]),
            &signature
        ));
        for purpose in SignaturePurpose::ALL {
            if purpose != SignaturePurpose::Transaction {
                assert!(!PqAccount::verify_signature(
                    purpose,
                    &message_hash,
                    &signature
                ));
            }
        }
        let mut relabeled = signature.clone();
        relabeled.account_type = PqAccountType::SphincsPlus;
        assert!(!PqAccount::verify_signature(
            SignaturePurpose::Transaction,
            &message_hash,
            &relabeled
        ));

        // The address is domain-separated from the other schemes'.
        assert_ne!(
            PqAccount::derive_address(account.public_key(), PqAccountType::SqiSign3),
            PqAccount::derive_address(account.public_key(), PqAccountType::SphincsPlus)
        );

        // A stored key loads back, and signs.
        let loaded = PqAccount::from_keypair(
            PqAccountType::SqiSign3,
            account.secret_key().to_vec(),
            account.public_key().to_vec(),
        )
        .expect("stored SQIsign key loads");
        assert_eq!(loaded.address(), account.address());
        let again = loaded
            .sign(SignaturePurpose::Transaction, &message_hash)
            .expect("SQIsign signing");
        assert!(PqAccount::verify_signature(
            SignaturePurpose::Transaction,
            &message_hash,
            &again
        ));
    }

    /// Known-answer vectors from the SQIsign reference implementation
    /// (github.com/SQIsign/the-sqisign, `KAT/PQCsignKAT_417_SQIsign_p500_27.rsp`, commit
    /// 6d017708db, Apache-2.0): the first 10 of its 100 level III vectors. Each
    /// reference signature must verify on our path, and each reference key must load.
    #[test]
    fn test_sqisign3_reference_known_answers() {
        // Line endings depend on the checkout.
        let kat = include_str!("testdata/sqisign_lvl3_kat.rsp").replace("\r\n", "\n");
        let mut checked = 0;
        for block in kat.split("\n\n") {
            let field = |name: &str| {
                block
                    .lines()
                    .find_map(|l| l.trim().strip_prefix(name)?.strip_prefix(" = "))
                    .map(|v| hex::decode(v.trim()).expect("hex"))
            };
            let (Some(pk), Some(sk), Some(msg), Some(sm)) =
                (field("pk"), field("sk"), field("msg"), field("sm"))
            else {
                continue;
            };
            // `sm` is the signature followed by the message.
            assert_eq!(sm.len(), SQISIGN_3_SIG + msg.len());
            let sig = &sm[..SQISIGN_3_SIG];
            assert_eq!(&sm[SQISIGN_3_SIG..], msg.as_slice());

            let vk = sqisign_verify::PublicKey::<sqisign_verify::Level3>::from_bytes(&pk)
                .expect("reference public key decodes");
            let signature = sqisign_verify::Signature::<sqisign_verify::Level3>::from_bytes(sig)
                .expect("reference signature decodes");
            assert!(vk.verify(&msg, &signature).is_ok(), "vector {checked}");
            let mut other = msg.clone();
            other[0] ^= 1;
            assert!(vk.verify(&other, &signature).is_err(), "vector {checked}");

            // Reference keys load as accounts; the secret key carries the public key.
            let account = PqAccount::from_keypair(PqAccountType::SqiSign3, sk, pk.clone())
                .expect("reference key loads");
            assert_eq!(account.public_key(), pk.as_slice());
            checked += 1;
        }
        assert_eq!(checked, kat.matches("count = ").count());
        assert!(checked >= 10, "only {checked} vectors found");

        // A reference key also signs on our path.
        let block = kat.split("\n\n").find(|b| b.contains("sk = ")).unwrap();
        let hex_of = |name: &str| {
            let line = block.lines().find(|l| l.starts_with(name)).unwrap();
            hex::decode(line.split(" = ").nth(1).unwrap().trim()).unwrap()
        };
        let account =
            PqAccount::from_keypair(PqAccountType::SqiSign3, hex_of("sk"), hex_of("pk")).unwrap();
        let hash = Hash([9u8; 32]);
        let signature = account.sign(SignaturePurpose::Transaction, &hash).unwrap();
        assert!(PqAccount::verify_signature(
            SignaturePurpose::Transaction,
            &hash,
            &signature
        ));
    }

    #[test]
    fn test_sqisign3_from_keypair_checks_the_public_key() {
        let a = PqAccount::new_sqisign3();
        let b = PqAccount::new_sqisign3();
        assert!(PqAccount::from_keypair(
            PqAccountType::SqiSign3,
            a.secret_key().to_vec(),
            b.public_key().to_vec(),
        )
        .is_err());
        assert!(PqAccount::from_keypair(
            PqAccountType::SqiSign3,
            vec![0u8; SQISIGN_3_SK],
            a.public_key().to_vec(),
        )
        .is_err());
    }

    /// Malformed SQIsign keys and signatures are refused by the decoders, and the
    /// known malleability (a valid signature with one bit flipped is still valid) is
    /// pinned, so a crate upgrade that changes either shows up here. The witness
    /// commitment in the block hash is what makes the malleability harmless.
    #[test]
    fn test_sqisign3_malformed_and_malleable_signatures() {
        let account = PqAccount::new_sqisign3();
        let message_hash = Hash([5u8; 32]);
        let signature = account
            .sign(SignaturePurpose::Transaction, &message_hash)
            .expect("SQIsign signing");
        let verifies = |sig: &PqSignature| {
            PqAccount::verify_signature(SignaturePurpose::Transaction, &message_hash, sig)
        };

        for fill in [0x00u8, 0xFF] {
            let mut bad = signature.clone();
            bad.signature = vec![fill; SQISIGN_3_SIG];
            assert!(!verifies(&bad));
            let mut bad_key = signature.clone();
            bad_key.public_key = vec![fill; SQISIGN_3_PK];
            assert!(!verifies(&bad_key));
        }
        let mut short = signature.clone();
        short.signature.pop();
        assert!(!verifies(&short));

        let mut flipped = signature.clone();
        flipped.signature[203] ^= 0x80;
        assert_ne!(flipped.signature, signature.signature);
        assert!(
            verifies(&flipped),
            "sqisign 0.6.1 accepts this second encoding; if it no longer does, update \
             the module documentation"
        );
    }

    #[test]
    fn test_verification_gas_per_scheme() {
        assert_eq!(
            PqAccountType::Dilithium3.verification_gas(),
            SIGNATURE_GAS_IN_BASE
        );
        assert_eq!(PqAccountType::SphincsPlus.verification_gas(), 64_000);
        assert_eq!(PqAccountType::SqiSign3.verification_gas(), 800_000);
        assert_eq!(PqAccountType::Ed25519.verification_gas(), 0);
    }

    #[test]
    fn test_signature_without_context_is_rejected() {
        // An SLH-DSA signature made for a different context must not verify.
        let account = PqAccount::new_sphincsplus().expect("SLH-DSA account creation");
        let sk = slh_dsa::SigningKey::<Sha2_192s>::try_from(account.secret_key()).unwrap();
        let message_hash = Hash([7u8; 32]);
        let foreign = sk
            .try_sign_with_context(message_hash.as_ref(), b"other-protocol", None)
            .unwrap();
        let sig = PqSignature::new(
            PqAccountType::SphincsPlus,
            foreign.to_vec(),
            account.public_key().to_vec(),
        );
        assert!(!PqAccount::verify_signature(
            SignaturePurpose::Transaction,
            &message_hash,
            &sig
        ));
    }

    #[test]
    fn test_purpose_contexts_are_distinct_and_non_empty() {
        let contexts: Vec<&[u8]> = SignaturePurpose::ALL.iter().map(|p| p.context()).collect();
        for (i, a) in contexts.iter().enumerate() {
            // FIPS 204 and FIPS 205 allow at most 255 bytes of context.
            assert!(!a.is_empty() && a.len() <= 255);
            for b in &contexts[i + 1..] {
                assert_ne!(a, b);
            }
        }
        // SLH-DSA transaction signatures made before contexts were split stay valid.
        assert_eq!(SignaturePurpose::Transaction.context(), b"IronDAG-tx-v1");
    }

    /// A signature made for one purpose verifies for that purpose only, for both
    /// algorithms.
    #[test]
    fn test_signature_verifies_only_for_its_purpose() {
        let message_hash = Hash([9u8; 32]);
        let accounts = [
            PqAccount::new_dilithium3(),
            PqAccount::new_sphincsplus().expect("SLH-DSA keygen"),
        ];
        for account in &accounts {
            for signed_for in SignaturePurpose::ALL {
                let signature = account.sign(signed_for, &message_hash).unwrap();
                for checked_for in SignaturePurpose::ALL {
                    assert_eq!(
                        PqAccount::verify_signature(checked_for, &message_hash, &signature),
                        signed_for == checked_for,
                        "{:?} signed for {:?}, checked for {:?}",
                        account.account_type(),
                        signed_for,
                        checked_for
                    );
                }
                // SLH-DSA signing takes about half a second; one purpose is enough.
                if account.account_type() == PqAccountType::SphincsPlus {
                    break;
                }
            }
        }
    }

    /// ML-DSA signatures with the empty context, the format before contexts were added,
    /// no longer verify for any purpose.
    #[test]
    fn test_ml_dsa_empty_context_is_rejected() {
        let account = PqAccount::new_dilithium3();
        let message_hash = Hash([5u8; 32]);
        let sk = account.ml_dsa_key.as_ref().unwrap();
        let sig = sk
            .expanded_key()
            .sign_randomized(message_hash.as_ref(), &[], &mut super::super::OsRngCompat)
            .unwrap();
        let mut bytes = sig.encode().to_vec();
        bytes.extend_from_slice(message_hash.as_ref());
        let old = PqSignature::new(
            PqAccountType::Dilithium3,
            bytes,
            account.public_key().to_vec(),
        );
        for purpose in SignaturePurpose::ALL {
            assert!(!PqAccount::verify_signature(purpose, &message_hash, &old));
        }
    }

    /// The desktop wallet signs ML-DSA transactions with ML-DSA.Sign_internal over
    /// M' = 0x00 || len(ctx) || ctx || M (FIPS 204 Algorithm 2). The node must accept
    /// exactly that encoding under the transaction context.
    #[test]
    fn test_wallet_style_ml_dsa_signature_verifies_as_a_transaction() {
        let account = PqAccount::new_dilithium3();
        let message_hash = Hash([6u8; 32]);
        let ctx = SignaturePurpose::Transaction.context();
        let sk = account.ml_dsa_key.as_ref().unwrap();
        let rnd = [1u8; 32];
        let sig = sk.expanded_key().sign_internal(
            &[&[0u8, ctx.len() as u8], ctx, message_hash.as_ref()],
            &rnd.into(),
        );
        let mut bytes = sig.encode().to_vec();
        bytes.extend_from_slice(message_hash.as_ref());
        let signature = PqSignature::new(
            PqAccountType::Dilithium3,
            bytes,
            account.public_key().to_vec(),
        );
        assert!(PqAccount::verify_signature(
            SignaturePurpose::Transaction,
            &message_hash,
            &signature
        ));
        assert!(!PqAccount::verify_signature(
            SignaturePurpose::BlockHeader,
            &message_hash,
            &signature
        ));
    }
}
