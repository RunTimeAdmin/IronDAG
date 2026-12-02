//! Post-Quantum Cryptography Module
//!
//! Provides PQ account types (ML-DSA-65/SLH-DSA) and ML-KEM-768 key exchange
//! for quantum-resistant blockchain operations.

pub mod accounts;
pub mod encryption;
pub mod kyber;
pub mod tooling;

pub use accounts::{PqAccount, PqAccountType, PqSignature};
pub use encryption::{EncryptedMessage, PqEncryption};
pub use kyber::{KemAlgorithm, KyberKeyExchange, SessionKey};
pub use tooling::{
    create_pq_transaction, derive_address_from_pq_account, format_pq_account, generate_pq_account,
    PqAccountExport,
};

/// Bridge rand 0.8 OsRng to the rand_core 0.10 CryptoRng that ml-kem and slh-dsa expect.
pub(crate) struct OsRngCompat;

impl rand_core_09::TryRng for OsRngCompat {
    type Error = rand_core_09::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        use rand::RngCore;
        Ok(rand::rngs::OsRng.next_u32())
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        use rand::RngCore;
        Ok(rand::rngs::OsRng.next_u64())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        use rand::RngCore;
        rand::rngs::OsRng.fill_bytes(dst);
        Ok(())
    }
}

impl rand_core_09::TryCryptoRng for OsRngCompat {}
