//! Post-Quantum Account Types
//!
//! Transactions on IronDAG are authorized only by post-quantum signatures:
//! - ML-DSA-65 (FIPS 204), lattice based, the default account type
//! - SLH-DSA-SHA2-192s (FIPS 205), hash based, for accounts that want security
//!   resting only on hash functions
//!
//! Both are NIST security category 3.

use crate::types::{Address, Hash};
use pqcrypto_mldsa::mldsa65;
use pqcrypto_traits::sign::{PublicKey, SecretKey, SignedMessage};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use slh_dsa::Sha2_192s;
use tracing::warn;
use zeroize::Zeroize;

/// FIPS 205 context string. Binds every SLH-DSA signature to IronDAG transactions,
/// so a signature made for another protocol with the same key cannot be replayed here.
const SLH_DSA_CONTEXT: &[u8] = b"IronDAG-tx-v1";

/// SLH-DSA-SHA2-192s sizes (FIPS 205, Table 2)
const SLH_DSA_192S_PK: usize = 48;
const SLH_DSA_192S_SK: usize = 96;
const SLH_DSA_192S_SIG: usize = 16224;
const SLH_DSA_192S_N: usize = 24;

/// ML-DSA-65 sizes (FIPS 204, Table 2). Signatures are stored in attached form
/// (signature followed by the 32-byte message hash), as produced by `mldsa65::sign`.
const ML_DSA_65_PK: usize = 1952;
const ML_DSA_65_SK: usize = 4032;
const ML_DSA_65_SIG: usize = 3309;

/// PQ account type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PqAccountType {
    /// ML-DSA-65 (FIPS 204). Name kept for wire compatibility.
    Dilithium3,
    /// SLH-DSA-SHA2-192s (FIPS 205). Name kept for wire compatibility.
    SphincsPlus,
    /// Not post-quantum. Never valid as a PQ signature.
    Ed25519,
}

impl PqAccountType {
    /// Signature size in bytes as stored in `PqSignature::signature`
    pub fn signature_size(&self) -> usize {
        match self {
            PqAccountType::Dilithium3 => ML_DSA_65_SIG + 32,
            PqAccountType::SphincsPlus => SLH_DSA_192S_SIG,
            PqAccountType::Ed25519 => 64,
        }
    }

    /// Public key size in bytes
    pub fn public_key_size(&self) -> usize {
        match self {
            PqAccountType::Dilithium3 => ML_DSA_65_PK,
            PqAccountType::SphincsPlus => SLH_DSA_192S_PK,
            PqAccountType::Ed25519 => 32,
        }
    }

    /// Secret key size in bytes
    pub fn secret_key_size(&self) -> usize {
        match self {
            PqAccountType::Dilithium3 => ML_DSA_65_SK,
            PqAccountType::SphincsPlus => SLH_DSA_192S_SK,
            PqAccountType::Ed25519 => 32,
        }
    }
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
}

impl Drop for PqAccount {
    fn drop(&mut self) {
        self.secret_key.zeroize();
    }
}

impl PqAccount {
    /// Generate a new ML-DSA-65 account (the default account type)
    pub fn new_dilithium3() -> Self {
        let (pk, sk) = mldsa65::keypair();
        let public_key = pk.as_bytes().to_vec();
        let secret_key = sk.as_bytes().to_vec();
        let address = Self::derive_address(&public_key, PqAccountType::Dilithium3);

        Self {
            account_type: PqAccountType::Dilithium3,
            secret_key,
            public_key,
            address,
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
        })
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

        let address = Self::derive_address(&public_key, account_type);

        Ok(Self {
            account_type,
            secret_key,
            public_key,
            address,
        })
    }

    /// Sign a message hash
    pub fn sign(&self, message_hash: &Hash) -> Result<PqSignature, String> {
        match self.account_type {
            PqAccountType::Dilithium3 => {
                let sk = mldsa65::SecretKey::from_bytes(&self.secret_key)
                    .map_err(|_| "Invalid or corrupted ML-DSA-65 secret key".to_string())?;

                let signed_msg = mldsa65::sign(message_hash.as_ref(), &sk);
                let signature = signed_msg.as_bytes().to_vec();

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
                    .try_sign_with_context(
                        message_hash.as_ref(),
                        SLH_DSA_CONTEXT,
                        Some(&opt_rand),
                    )
                    .map_err(|_| "SLH-DSA signing failed".to_string())?;

                Ok(PqSignature::new(
                    self.account_type,
                    sig.to_vec(),
                    self.public_key.clone(),
                ))
            }
            PqAccountType::Ed25519 => {
                Err("Ed25519 is not post-quantum. Use ML-DSA-65 or SLH-DSA accounts.".to_string())
            }
        }
    }

    /// Verify a signature
    pub fn verify_signature(message_hash: &Hash, signature: &PqSignature) -> bool {
        if !signature.verify_size() {
            return false;
        }
        match signature.account_type {
            PqAccountType::Dilithium3 => {
                let pk = match mldsa65::PublicKey::from_bytes(&signature.public_key) {
                    Ok(pk) => pk,
                    Err(_) => return false,
                };

                let signed_msg = match mldsa65::SignedMessage::from_bytes(&signature.signature) {
                    Ok(sm) => sm,
                    Err(_) => return false,
                };

                match mldsa65::open(&signed_msg, &pk) {
                    Ok(msg) => msg.as_slice() == message_hash.as_ref(),
                    Err(_) => false,
                }
            }
            PqAccountType::SphincsPlus => {
                let vk = match slh_dsa::VerifyingKey::<Sha2_192s>::try_from(
                    signature.public_key.as_slice(),
                ) {
                    Ok(vk) => vk,
                    Err(_) => return false,
                };
                let sig =
                    match slh_dsa::Signature::<Sha2_192s>::try_from(signature.signature.as_slice()) {
                        Ok(sig) => sig,
                        Err(_) => return false,
                    };
                vk.try_verify_with_context(message_hash.as_ref(), SLH_DSA_CONTEXT, &sig)
                    .is_ok()
            }
            PqAccountType::Ed25519 => {
                warn!("Ed25519 is not a post-quantum signature type");
                false
            }
        }
    }

    /// Derive address from public key, domain-separated by algorithm
    fn derive_address(public_key: &[u8], account_type: PqAccountType) -> Address {
        let mut hasher = Keccak256::new();
        match account_type {
            PqAccountType::Dilithium3 => hasher.update(b"ML-DSA-65"),
            PqAccountType::SphincsPlus => hasher.update(b"SLH-DSA-SHA2-192s"),
            PqAccountType::Ed25519 => hasher.update(b"ED25519"),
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
            .sign(&message_hash)
            .expect("ML-DSA-65 signing should succeed");
        assert!(signature.verify_size(), "ML-DSA-65 size constants are wrong");
        assert!(PqAccount::verify_signature(&message_hash, &signature));
        assert_eq!(signature.signer_address(), account.address());

        let wrong_message = Hash([2u8; 32]);
        assert!(!PqAccount::verify_signature(&wrong_message, &signature));
    }

    #[test]
    fn test_slh_dsa_account() {
        let account = PqAccount::new_sphincsplus().expect("SLH-DSA account creation");
        assert_eq!(account.account_type(), PqAccountType::SphincsPlus);
        assert_eq!(account.public_key().len(), SLH_DSA_192S_PK);
        assert_eq!(account.secret_key().len(), SLH_DSA_192S_SK);

        let message_hash = Hash([1u8; 32]);
        let signature = account.sign(&message_hash).expect("SLH-DSA signing");
        assert_eq!(signature.signature.len(), SLH_DSA_192S_SIG);
        assert!(PqAccount::verify_signature(&message_hash, &signature));
        assert_eq!(signature.signer_address(), account.address());

        let wrong_message = Hash([2u8; 32]);
        assert!(!PqAccount::verify_signature(&wrong_message, &signature));

        // A key from one algorithm must not verify as the other.
        let mut relabeled = signature.clone();
        relabeled.account_type = PqAccountType::Dilithium3;
        assert!(!PqAccount::verify_signature(&message_hash, &relabeled));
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
        assert!(!PqAccount::verify_signature(&message_hash, &sig));
    }
}
