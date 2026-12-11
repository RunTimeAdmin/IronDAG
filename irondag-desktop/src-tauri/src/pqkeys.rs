//! Post-quantum wallet keys.
//!
//! For ML-DSA and SLH-DSA the wallet secret is a 32-byte random seed and the signing key is
//! derived from it:
//! - ML-DSA-87 (FIPS 204, NIST category 5), the default for new keys, and ML-DSA-65
//!   (category 3, the default before era 4), via ML-DSA.KeyGen_internal(seed)
//! - SLH-DSA-SHA2-192s (FIPS 205), for accounts that want hash-only assumptions; its three
//!   24-byte seeds are expanded from the wallet seed with SHAKE256
//!
//! SQIsign level III (round 3, specification v3.0; isogeny based, opt-in, not a standard)
//! has no specified key derivation from a seed: its key generation draws randomness as it
//! goes, and the order could change in another release of the crate. So its wallet secret
//! is the 417-byte secret key in the reference encoding, which the node freezes for its
//! account type and which carries the public key. Its signatures cover the context with
//! its length in front, as the node verifies them.
//!
//! Addresses and signature formats match the node (`irondag-blockchain/src/pqc/accounts.rs`):
//! address = Keccak256(algorithm tag || public key)[12..32]; ML-DSA signatures are sent in
//! attached form (signature || 32-byte message hash). Both schemes sign transactions under the
//! FIPS 204 / FIPS 205 context string `IronDAG-tx-v1` (the node's SignaturePurpose::Transaction).

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

const TX_CONTEXT: &[u8] = b"IronDAG-tx-v1";
const SLH_DSA_SEED_DOMAIN: &[u8] = b"IronDAG SLH-DSA-SHA2-192s keygen v1";
const SLH_DSA_N: usize = 24;
const SEED_LEN: usize = 32;
const SQISIGN_3_SK: usize = 417;

type SqiSignKey = sqisign_rs::SigningKey<sqisign_rs::Level3>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Scheme {
    #[serde(rename = "ml-dsa-65")]
    MlDsa65,
    #[serde(rename = "ml-dsa-87")]
    MlDsa87,
    #[serde(rename = "slh-dsa-sha2-192s")]
    SlhDsaSha2_192s,
    #[serde(rename = "sqisign-iii")]
    SqiSign3,
}

impl Scheme {
    /// Parse the scheme of an existing key; `None` or an empty string means ML-DSA-65,
    /// because backups without a scheme prefix were all ML-DSA-65 seeds.
    pub fn parse(name: Option<&str>) -> Result<Self, String> {
        match name.map(str::trim).unwrap_or("") {
            "" | "ml-dsa-65" => Ok(Scheme::MlDsa65),
            "ml-dsa-87" => Ok(Scheme::MlDsa87),
            "slh-dsa-sha2-192s" => Ok(Scheme::SlhDsaSha2_192s),
            "sqisign-iii" => Ok(Scheme::SqiSign3),
            other => Err(format!(
                "Unknown key scheme '{}': use ml-dsa-87, ml-dsa-65, slh-dsa-sha2-192s or sqisign-iii",
                other
            )),
        }
    }

    /// Parse the scheme for a new key; `None` or an empty string selects the default,
    /// ML-DSA-87 (the scheme block headers use, and CNSA 2.0's signature).
    pub fn for_new_key(name: Option<&str>) -> Result<Self, String> {
        match name.map(str::trim).unwrap_or("") {
            "" => Ok(Scheme::MlDsa87),
            other => Self::parse(Some(other)),
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Scheme::MlDsa65 => "ml-dsa-65",
            Scheme::MlDsa87 => "ml-dsa-87",
            Scheme::SlhDsaSha2_192s => "slh-dsa-sha2-192s",
            Scheme::SqiSign3 => "sqisign-iii",
        }
    }

    /// Length of the wallet secret: a 32-byte seed, or SQIsign's 417-byte secret key.
    pub fn secret_len(&self) -> usize {
        match self {
            Scheme::MlDsa65 | Scheme::MlDsa87 | Scheme::SlhDsaSha2_192s => SEED_LEN,
            Scheme::SqiSign3 => SQISIGN_3_SK,
        }
    }

    /// `PqAccountType` name the node expects in `pq_signature.account_type`.
    pub fn node_account_type(&self) -> &'static str {
        match self {
            Scheme::MlDsa65 => "Dilithium3",
            Scheme::MlDsa87 => "MlDsa87",
            Scheme::SlhDsaSha2_192s => "SphincsPlus",
            Scheme::SqiSign3 => "SqiSign3",
        }
    }

    /// Gas a plain transfer signed with this scheme must declare: the 21,000 base
    /// plus the node's surcharge for checking the signature
    /// (`irondag::blockchain::signature_surcharge`).
    pub fn transfer_gas(&self) -> u64 {
        match self {
            Scheme::MlDsa65 => 21_000,
            // MEASURE-BEFORE-PR: follows the node's provisional ML-DSA-87 verification gas.
            Scheme::MlDsa87 => 27_000,
            Scheme::SlhDsaSha2_192s => 75_000,
            Scheme::SqiSign3 => 811_000,
        }
    }

    fn address_tag(&self) -> &'static [u8] {
        match self {
            Scheme::MlDsa65 => b"ML-DSA-65",
            Scheme::MlDsa87 => b"ML-DSA-87",
            Scheme::SlhDsaSha2_192s => b"SLH-DSA-SHA2-192s",
            Scheme::SqiSign3 => b"SQIsign-III",
        }
    }
}

/// A wallet signing key. The secret is wiped when the value is dropped.
#[derive(Clone)]
pub struct WalletKey {
    scheme: Scheme,
    /// `Scheme::secret_len` bytes: the seed, or SQIsign's encoded secret key
    secret: Zeroizing<Vec<u8>>,
    public_key: Vec<u8>,
}

impl WalletKey {
    pub fn generate(scheme: Scheme) -> Self {
        let secret = match scheme {
            Scheme::SqiSign3 => {
                let (_, sk) = sqisign_rs::generate::<sqisign_rs::Level3>(&mut rand::rngs::OsRng);
                sk.to_bytes()
            }
            Scheme::MlDsa65 | Scheme::MlDsa87 | Scheme::SlhDsaSha2_192s => {
                use rand::RngCore;
                let mut seed = Zeroizing::new(vec![0u8; SEED_LEN]);
                rand::rngs::OsRng.fill_bytes(&mut seed);
                seed
            }
        };
        Self::from_secret(scheme, &secret).expect("a fresh key loads")
    }

    /// Load a key from its wallet secret (`Scheme::secret_len` bytes). A SQIsign secret
    /// must also sign a test message that its own public key verifies, so a damaged
    /// backup is refused here rather than at the first send.
    pub fn from_secret(scheme: Scheme, secret: &[u8]) -> Result<Self, String> {
        if secret.len() != scheme.secret_len() {
            return Err(format!(
                "A {} key must be {} bytes, got {}",
                scheme.name(),
                scheme.secret_len(),
                secret.len()
            ));
        }
        let public_key = match scheme {
            Scheme::MlDsa65 => ml_dsa_public_key::<ml_dsa::MlDsa65>(secret),
            Scheme::MlDsa87 => ml_dsa_public_key::<ml_dsa::MlDsa87>(secret),
            Scheme::SlhDsaSha2_192s => {
                let mut seed = [0u8; SEED_LEN];
                seed.copy_from_slice(secret);
                let sk = slh_dsa_key(&seed);
                seed.zeroize();
                let vk: &slh_dsa::VerifyingKey<slh_dsa::Sha2_192s> = sk.as_ref();
                vk.to_vec()
            }
            Scheme::SqiSign3 => check_sqisign_secret(secret)?,
        };
        Ok(Self { scheme, secret: Zeroizing::new(secret.to_vec()), public_key })
    }

    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// The wallet secret: what the keystore encrypts and a backup carries.
    pub fn secret(&self) -> &[u8] {
        &self.secret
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
    /// Every scheme signs with fresh randomness (hedged for ML-DSA and SLH-DSA; SQIsign
    /// signing is randomized).
    pub fn sign(&self, message_hash: &[u8; 32]) -> Result<Vec<u8>, String> {
        use rand::RngCore;
        match self.scheme {
            Scheme::MlDsa65 => Ok(ml_dsa_sign::<ml_dsa::MlDsa65>(&self.secret, message_hash)),
            Scheme::MlDsa87 => Ok(ml_dsa_sign::<ml_dsa::MlDsa87>(&self.secret, message_hash)),
            Scheme::SlhDsaSha2_192s => {
                let mut seed = [0u8; SEED_LEN];
                seed.copy_from_slice(&self.secret);
                let sk = slh_dsa_key(&seed);
                seed.zeroize();
                let mut opt_rand = [0u8; SLH_DSA_N];
                rand::rngs::OsRng.fill_bytes(&mut opt_rand);
                let sig = sk
                    .try_sign_with_context(message_hash, TX_CONTEXT, Some(&opt_rand[..]))
                    .map_err(|_| "SLH-DSA signing failed".to_string())?;
                opt_rand.zeroize();
                Ok(sig.to_vec())
            }
            Scheme::SqiSign3 => {
                let sk = sqisign_key(&self.secret)?;
                let sig = sk
                    .sign(&sqisign_message(message_hash), &mut rand::rngs::OsRng)
                    .map_err(|_| "SQIsign signing failed".to_string())?;
                Ok(sig.to_bytes().to_vec())
            }
        }
    }
}

/// The ML-DSA signing key for a 32-byte seed, at parameter set `P`.
fn ml_dsa_key<P: ml_dsa::MlDsaParams>(secret: &[u8]) -> ml_dsa::ExpandedSigningKey<P> {
    let mut seed = [0u8; SEED_LEN];
    seed.copy_from_slice(secret);
    let sk = ml_dsa::ExpandedSigningKey::<P>::from_seed(&seed.into());
    seed.zeroize();
    sk
}

fn ml_dsa_public_key<P: ml_dsa::MlDsaParams>(secret: &[u8]) -> Vec<u8> {
    ml_dsa_key::<P>(secret).verifying_key().encode().to_vec()
}

/// Sign a transaction hash under `IronDAG-tx-v1` with fresh randomness, in attached form.
fn ml_dsa_sign<P: ml_dsa::MlDsaParams>(secret: &[u8], message_hash: &[u8; 32]) -> Vec<u8> {
    use rand::RngCore;
    let sk = ml_dsa_key::<P>(secret);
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
    attached
}

/// How long the load check may take. A good key signs in well under a second.
const SQISIGN_CHECK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// Check that a SQIsign secret signs a test message its own public key verifies, and return
/// that public key. The crate decodes the secret ideal without validating it, and signing
/// with a damaged one trips an assertion (debug builds) or may search without end (release),
/// so the check runs on its own thread with a time limit and a damaged backup comes back as
/// an error.
fn check_sqisign_secret(secret: &[u8]) -> Result<Vec<u8>, String> {
    const DAMAGED: &str = "SQIsign secret key is damaged: it does not sign for its public key";
    let secret = Zeroizing::new(secret.to_vec());
    let (tx, rx) = std::sync::mpsc::channel();
    // shortcut: on a timeout the check thread is left running until the wallet exits; only a
    // damaged key can cause it. Upgrade if sqisign-rs validates secret keys on decode.
    std::thread::spawn(move || {
        let result = (|| {
            let sk = sqisign_key(&secret)?;
            let check = sqisign_message(&[0u8; 32]);
            let sig = sk.sign(&check, &mut rand::rngs::OsRng).map_err(|_| DAMAGED.to_string())?;
            sk.public_key().verify(&check, &sig).map_err(|_| DAMAGED.to_string())?;
            Ok(sk.public_key().to_bytes().to_vec())
        })();
        let _ = tx.send(result);
    });
    match rx.recv_timeout(SQISIGN_CHECK_TIMEOUT) {
        Ok(result) => result,
        // Disconnected: the thread panicked inside the crate.
        Err(_) => Err(DAMAGED.to_string()),
    }
}

fn sqisign_key(secret: &[u8]) -> Result<SqiSignKey, String> {
    SqiSignKey::from_bytes(secret).map_err(|_| "Invalid SQIsign secret key".to_string())
}

/// What a SQIsign transaction signature covers: `len(ctx) || ctx || hash`, matching the
/// node (SQIsign has no context argument).
fn sqisign_message(message_hash: &[u8; 32]) -> Vec<u8> {
    let mut message = Vec::with_capacity(1 + TX_CONTEXT.len() + 32);
    message.push(TX_CONTEXT.len() as u8);
    message.extend_from_slice(TX_CONTEXT);
    message.extend_from_slice(message_hash);
    message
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
        let a = WalletKey::from_secret(Scheme::MlDsa65, &seed).unwrap();
        let b = WalletKey::from_secret(Scheme::MlDsa65, &seed).unwrap();
        let c = WalletKey::from_secret(Scheme::SlhDsaSha2_192s, &seed).unwrap();
        let d = WalletKey::from_secret(Scheme::MlDsa87, &seed).unwrap();
        assert_eq!(a.address(), b.address());
        assert_ne!(a.address(), c.address());
        assert_ne!(a.address(), d.address());
        assert_eq!(a.public_key().len(), 1952);
        assert_eq!(c.public_key().len(), 48);
        assert_eq!(d.public_key().len(), 2592);
    }

    /// The node verifies transaction signatures under `IronDAG-tx-v1`, not the empty
    /// context.
    #[test]
    fn ml_dsa_signature_uses_the_tx_context() {
        let key = WalletKey::from_secret(Scheme::MlDsa65, &[3u8; 32]).unwrap();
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
    fn ml_dsa_87_signature_uses_the_tx_context() {
        let key = WalletKey::from_secret(Scheme::MlDsa87, &[3u8; 32]).unwrap();
        let msg = [4u8; 32];
        let attached = key.sign(&msg).unwrap();
        assert_eq!(attached.len(), 4627 + 32);
        let (sig, tail) = attached.split_at(attached.len() - 32);
        assert_eq!(tail, msg);
        let enc =
            ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa87>::try_from(key.public_key()).unwrap();
        let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa87>::decode(&enc);
        let sig = ml_dsa::Signature::<ml_dsa::MlDsa87>::try_from(sig).unwrap();
        assert!(vk.verify_with_context(&msg, TX_CONTEXT, &sig));
        assert!(!vk.verify_with_context(&msg, &[], &sig));
    }

    /// New keys default to ML-DSA-87; an existing key with no scheme named is ML-DSA-65.
    #[test]
    fn scheme_parsing() {
        assert_eq!(Scheme::for_new_key(None).unwrap(), Scheme::MlDsa87);
        assert_eq!(Scheme::for_new_key(Some(" ")).unwrap(), Scheme::MlDsa87);
        assert_eq!(Scheme::for_new_key(Some("ml-dsa-65")).unwrap(), Scheme::MlDsa65);
        assert_eq!(Scheme::parse(Some("ml-dsa-87")).unwrap(), Scheme::MlDsa87);
        assert_eq!(Scheme::parse(None).unwrap(), Scheme::MlDsa65);
        assert_eq!(
            Scheme::parse(Some("slh-dsa-sha2-192s")).unwrap(),
            Scheme::SlhDsaSha2_192s
        );
        assert_eq!(Scheme::parse(Some("sqisign-iii")).unwrap(), Scheme::SqiSign3);
        assert!(Scheme::parse(Some("ed25519")).is_err());
    }

    /// A SQIsign key is kept as its 417-byte secret, reloads to the same address, and
    /// signs what SQIsign verifies over `len(ctx) || ctx || hash`.
    #[test]
    fn sqisign_key_round_trips_and_signs() {
        let key = WalletKey::generate(Scheme::SqiSign3);
        assert_eq!(key.secret().len(), 417);
        assert_eq!(key.public_key().len(), 129);
        let again = WalletKey::from_secret(Scheme::SqiSign3, key.secret()).unwrap();
        assert_eq!(again.address(), key.address());

        let msg = [5u8; 32];
        let sig = key.sign(&msg).unwrap();
        assert_eq!(sig.len(), 306);
        let pk = sqisign_rs::PublicKey::<sqisign_rs::Level3>::from_bytes(key.public_key()).unwrap();
        let sig = sqisign_rs::Signature::<sqisign_rs::Level3>::from_bytes(&sig).unwrap();
        assert!(pk.verify(&sqisign_message(&msg), &sig).is_ok());
        assert!(pk.verify(&msg, &sig).is_err());

        // A seed-length or damaged secret is refused.
        assert!(WalletKey::from_secret(Scheme::SqiSign3, &[1u8; 32]).is_err());
        // Damage in the public-key part or in the secret ideal (which the crate does not
        // validate on decode) is caught by the load check, not by a panic.
        for at in [10, 200, 400] {
            let mut damaged = key.secret().to_vec();
            damaged[at] ^= 0x5a;
            assert!(WalletKey::from_secret(Scheme::SqiSign3, &damaged).is_err(), "byte {}", at);
        }
    }
}
