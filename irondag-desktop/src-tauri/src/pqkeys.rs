//! Post-quantum wallet keys.
//!
//! The wallet secret is a 32-byte random seed. The signing key is derived from it:
//! - ML-DSA-65 (FIPS 204), the default, via ML-DSA.KeyGen_internal(seed)
//! - SLH-DSA-SHA2-192s (FIPS 205), for accounts that want hash-only assumptions; its three
//!   24-byte seeds are expanded from the wallet seed with SHAKE256
//!
//! Addresses and signature formats match the node (`irondag-blockchain/src/pqc/accounts.rs`):
//! address = Keccak256(algorithm tag || public key)[12..32]; ML-DSA signatures are sent in
//! attached form (signature || 32-byte message hash). Both schemes sign transactions under the
//! FIPS 204 / FIPS 205 context string `IronDAG-tx-v1` (the node's SignaturePurpose::Transaction).

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

const TX_CONTEXT: &[u8] = b"IronDAG-tx-v1";
const SLH_DSA_SEED_DOMAIN: &[u8] = b"IronDAG SLH-DSA-SHA2-192s keygen v1";
const SLH_DSA_N: usize = 24;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Scheme {
    #[serde(rename = "ml-dsa-65")]
    MlDsa65,
    #[serde(rename = "slh-dsa-sha2-192s")]
    SlhDsaSha2_192s,
}

impl Scheme {
    /// Parse a scheme name; `None` or an empty string selects the default (ML-DSA-65).
    pub fn parse(name: Option<&str>) -> Result<Self, String> {
        match name.map(str::trim).unwrap_or("") {
            "" | "ml-dsa-65" => Ok(Scheme::MlDsa65),
            "slh-dsa-sha2-192s" => Ok(Scheme::SlhDsaSha2_192s),
            other => Err(format!(
                "Unknown key scheme '{}': use ml-dsa-65 or slh-dsa-sha2-192s",
                other
            )),
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Scheme::MlDsa65 => "ml-dsa-65",
            Scheme::SlhDsaSha2_192s => "slh-dsa-sha2-192s",
        }
    }

    /// `PqAccountType` name the node expects in `pq_signature.account_type`.
    pub fn node_account_type(&self) -> &'static str {
        match self {
            Scheme::MlDsa65 => "Dilithium3",
            Scheme::SlhDsaSha2_192s => "SphincsPlus",
        }
    }

    /// Gas a plain transfer signed with this scheme must declare: the 21,000 base
    /// plus the node's surcharge for checking the signature
    /// (`irondag::blockchain::signature_surcharge`).
    pub fn transfer_gas(&self) -> u64 {
        match self {
            Scheme::MlDsa65 => 21_000,
            Scheme::SlhDsaSha2_192s => 75_000,
        }
    }

    fn address_tag(&self) -> &'static [u8] {
        match self {
            Scheme::MlDsa65 => b"ML-DSA-65",
            Scheme::SlhDsaSha2_192s => b"SLH-DSA-SHA2-192s",
        }
    }
}

/// A wallet signing key. The seed is wiped when the value is dropped.
#[derive(Clone)]
pub struct WalletKey {
    scheme: Scheme,
    seed: [u8; 32],
    public_key: Vec<u8>,
}

impl Drop for WalletKey {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl WalletKey {
    pub fn generate(scheme: Scheme) -> Self {
        use rand::RngCore;
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        let key = Self::from_seed(scheme, &seed);
        seed.zeroize();
        key
    }

    pub fn from_seed(scheme: Scheme, seed: &[u8; 32]) -> Self {
        let public_key = match scheme {
            Scheme::MlDsa65 => {
                let sk = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa65>::from_seed(&(*seed).into());
                sk.verifying_key().encode().to_vec()
            }
            Scheme::SlhDsaSha2_192s => {
                let sk = slh_dsa_key(seed);
                let vk: &slh_dsa::VerifyingKey<slh_dsa::Sha2_192s> = sk.as_ref();
                vk.to_vec()
            }
        };
        Self { scheme, seed: *seed, public_key }
    }

    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    pub fn address(&self) -> [u8; 20] {
        use sha3::{Digest, Keccak256};
        let mut hasher = Keccak256::new();
        Digest::update(&mut hasher, self.scheme.address_tag());
        Digest::update(&mut hasher, &self.public_key);
        let hash = hasher.finalize();
        let mut addr = [0u8; 20];
        addr.copy_from_slice(&hash[12..32]);
        addr
    }

    /// Sign a 32-byte transaction hash, returning the bytes for `pq_signature.signature`.
    /// Both schemes use hedged signing (fresh randomness per signature).
    pub fn sign(&self, message_hash: &[u8; 32]) -> Result<Vec<u8>, String> {
        use rand::RngCore;
        match self.scheme {
            Scheme::MlDsa65 => {
                let sk = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa65>::from_seed(&self.seed.into());
                let mut rnd = [0u8; 32];
                rand::rngs::OsRng.fill_bytes(&mut rnd);
                // FIPS 204 Algorithm 2: M' = 0x00 || len(ctx) || ctx || M.
                let sig = sk.sign_internal(
                    &[&[0u8, TX_CONTEXT.len() as u8], TX_CONTEXT, message_hash],
                    &rnd.into(),
                );
                rnd.zeroize();
                let mut attached = sig.encode().to_vec();
                attached.extend_from_slice(message_hash);
                Ok(attached)
            }
            Scheme::SlhDsaSha2_192s => {
                let sk = slh_dsa_key(&self.seed);
                let mut opt_rand = [0u8; SLH_DSA_N];
                rand::rngs::OsRng.fill_bytes(&mut opt_rand);
                let sig = sk
                    .try_sign_with_context(message_hash, TX_CONTEXT, Some(&opt_rand[..]))
                    .map_err(|_| "SLH-DSA signing failed".to_string())?;
                opt_rand.zeroize();
                Ok(sig.to_vec())
            }
        }
    }
}

/// Expand the wallet seed into the three FIPS 205 seeds (SK.seed, SK.prf, PK.seed).
fn slh_dsa_key(seed: &[u8; 32]) -> slh_dsa::SigningKey<slh_dsa::Sha2_192s> {
    use sha3::digest::{ExtendableOutput, Update, XofReader};
    let mut xof = sha3::Shake256::default();
    xof.update(SLH_DSA_SEED_DOMAIN);
    xof.update(seed);
    let mut material = [0u8; 3 * SLH_DSA_N];
    xof.finalize_xof().read(&mut material);
    let key = slh_dsa::SigningKey::<slh_dsa::Sha2_192s>::slh_keygen_internal(
        &material[..SLH_DSA_N],
        &material[SLH_DSA_N..2 * SLH_DSA_N],
        &material[2 * SLH_DSA_N..],
    );
    material.zeroize();
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_seed_gives_same_address_and_schemes_differ() {
        let seed = [7u8; 32];
        let a = WalletKey::from_seed(Scheme::MlDsa65, &seed);
        let b = WalletKey::from_seed(Scheme::MlDsa65, &seed);
        let c = WalletKey::from_seed(Scheme::SlhDsaSha2_192s, &seed);
        assert_eq!(a.address(), b.address());
        assert_ne!(a.address(), c.address());
        assert_eq!(a.public_key().len(), 1952);
        assert_eq!(c.public_key().len(), 48);
    }

    /// The node verifies transaction signatures under `IronDAG-tx-v1`, not the empty
    /// context.
    #[test]
    fn ml_dsa_signature_uses_the_tx_context() {
        let key = WalletKey::from_seed(Scheme::MlDsa65, &[3u8; 32]);
        let msg = [4u8; 32];
        let attached = key.sign(&msg).unwrap();
        let (sig, tail) = attached.split_at(attached.len() - 32);
        assert_eq!(tail, msg);
        let enc =
            ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(key.public_key()).unwrap();
        let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(&enc);
        let sig = ml_dsa::Signature::<ml_dsa::MlDsa65>::try_from(sig).unwrap();
        assert!(vk.verify_with_context(&msg, TX_CONTEXT, &sig));
        assert!(!vk.verify_with_context(&msg, &[], &sig));
    }

    #[test]
    fn scheme_parsing() {
        assert_eq!(Scheme::parse(None).unwrap(), Scheme::MlDsa65);
        assert_eq!(
            Scheme::parse(Some("slh-dsa-sha2-192s")).unwrap(),
            Scheme::SlhDsaSha2_192s
        );
        assert!(Scheme::parse(Some("ed25519")).is_err());
    }
}
