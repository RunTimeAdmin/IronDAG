//! Post-quantum signature checks on keys and signatures a peer chose. The first
//! byte picks ML-DSA-65, SLH-DSA-SHA2-192s, SQIsign level III or ML-DSA-87; then come the
//! public key, the signature and a 32-byte message hash, at that scheme's sizes.
//! Malformed input must be refused, never panic.
#![no_main]

use irondag::pqc::accounts::{PqAccount, PqAccountType, PqSignature, SignaturePurpose};
use irondag::types::Hash;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((pick, rest)) = data.split_first() else {
        return;
    };
    let account_type = match pick % 4 {
        0 => PqAccountType::Dilithium3,
        1 => PqAccountType::SphincsPlus,
        2 => PqAccountType::SqiSign3,
        _ => PqAccountType::MlDsa87,
    };
    let (pk_len, sig_len) = (
        account_type.public_key_size(),
        account_type.signature_size(),
    );
    if rest.len() < pk_len + sig_len + 32 {
        return;
    }
    let (public_key, rest) = rest.split_at(pk_len);
    let (signature, rest) = rest.split_at(sig_len);
    let mut message = [0u8; 32];
    message.copy_from_slice(&rest[..32]);
    let signature = PqSignature {
        account_type,
        signature: signature.to_vec(),
        public_key: public_key.to_vec(),
    };
    let _ = PqAccount::verify_signature(SignaturePurpose::Transaction, &Hash(message), &signature);
});
