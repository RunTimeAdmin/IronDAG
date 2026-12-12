//! State Proof Verification
//!
//! Provides proof verification for light clients to verify state
//! without storing the full state tree.
//!
//! The checks here are structural placeholders: nothing is verified
//! cryptographically.

use crate::types::{Address, Hash};

// ============================================================================
// KZG Verkle Proof Verification
// ============================================================================

/// State proof structure
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct StateProof {
    /// The value being proven (balance or nonce)
    pub value: Vec<u8>,
    /// Proof path (sibling hashes)
    pub proof: Vec<Hash>,
    /// State root at time of proof
    pub state_root: Hash,
    /// Address being proven
    pub address: Address,
}

/// Verkle proof with KZG commitments
///
/// Contains KZG opening proofs for each level of the Verkle tree,
/// allowing verification that a key-value pair exists in the tree.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct VerkleProof {
    /// The key (address) being proven
    pub key: Vec<u8>,
    /// The value being proven
    pub value: Vec<u8>,
    /// Path from root to leaf: list of (commitment, proof, index, child_value_or_commitment)
    pub path: Vec<VerkleProofStep>,
    /// Root commitment hash
    pub root_hash: [u8; 32],
}

/// A single step in a Verkle proof path
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct VerkleProofStep {
    /// KZG commitment to the node's children polynomial
    pub commitment: [u8; 32],
    /// KZG opening proof for this level
    pub proof: [u8; 32],
    /// Index in the parent's children array (0-255)
    pub index: u8,
    /// The value at this index (either a leaf value hash or child commitment)
    pub child_value: [u8; 32],
}

impl StateProof {
    /// Create a new state proof
    pub fn new(address: Address, value: Vec<u8>, proof: Vec<Hash>, state_root: Hash) -> Self {
        Self {
            value,
            proof,
            state_root,
            address,
        }
    }

    /// Serialize proof to bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        bincode::serialize(self).unwrap_or_default()
    }

    /// Deserialize proof from bytes
    pub fn from_bytes(data: &[u8]) -> Result<Self, bincode::Error> {
        bincode::deserialize(data)
    }
}

/// Proof verifier for light clients
pub struct ProofVerifier;

impl ProofVerifier {
    /// Verify a state proof
    ///
    /// Basic structural validation only (placeholder).
    pub fn verify_proof(
        _address: Address,
        expected_value: &[u8],
        proof: &[Hash],
        state_root: Hash,
    ) -> bool {
        // Basic validation: proof should not be empty for non-zero values
        if !expected_value.is_empty() && proof.is_empty() {
            return false;
        }

        // Verify state root is not zero
        if state_root.is_zero() {
            return false;
        }

        // Placeholder: a well-formed proof passes. Nothing is verified
        // cryptographically.
        true
    }

    /// Verify a Verkle proof (structural checks only)
    ///
    /// Performs basic structural validation without cryptographic verification.
    pub fn verify_verkle_proof(proof: &VerkleProof, root: &[u8; 32]) -> bool {
        // Verify root matches
        if proof.root_hash != *root {
            return false;
        }

        // Basic structural checks
        if proof.key.is_empty() {
            return false;
        }

        // Path should not be empty for non-empty values
        if !proof.value.is_empty() && proof.path.is_empty() {
            return false;
        }

        true
    }

    /// Verify a KZG-based Verkle proof (structural checks only)
    ///
    /// Performs basic structural validation only.
    pub fn verify_with_kzg(proof: &super::tree::KzgVerkleProof, expected_root: &[u8]) -> bool {
        // Basic structural checks
        if proof.key.is_empty() {
            return false;
        }

        // Root commitment should match
        if proof.root_commitment != expected_root {
            return false;
        }

        // Non-empty value should have proof steps
        if !proof.value.is_empty() && proof.steps.is_empty() {
            return false;
        }

        true
    }

    /// Verify balance proof
    pub fn verify_balance_proof(address: Address, balance: u128, proof: &StateProof) -> bool {
        if proof.address != address {
            return false;
        }

        // Extract balance from proof value
        if proof.value.len() < 16 {
            return false;
        }

        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&proof.value[0..16]);
        let proof_balance = u128::from_le_bytes(bytes);

        if proof_balance != balance {
            return false;
        }

        Self::verify_proof(address, &proof.value, &proof.proof, proof.state_root)
    }

    /// Verify nonce proof
    pub fn verify_nonce_proof(address: Address, nonce: u64, proof: &StateProof) -> bool {
        if proof.address != address {
            return false;
        }

        // Extract nonce from proof value
        if proof.value.len() < 24 {
            return false;
        }

        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&proof.value[16..24]);
        let proof_nonce = u64::from_le_bytes(bytes);

        if proof_nonce != nonce {
            return false;
        }

        Self::verify_proof(address, &proof.value, &proof.proof, proof.state_root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_proof_serialization() {
        let address = Address([1u8; 20]);
        let value = vec![1, 2, 3, 4];
        let proof = vec![Hash([5u8; 32]), Hash([6u8; 32])];
        let state_root = Hash([7u8; 32]);

        let state_proof = StateProof::new(address, value.clone(), proof.clone(), state_root);

        let bytes = state_proof.to_bytes();
        let deserialized = StateProof::from_bytes(&bytes).unwrap();

        assert_eq!(deserialized.address, address);
        assert_eq!(deserialized.value, value);
        assert_eq!(deserialized.proof, proof);
        assert_eq!(deserialized.state_root, state_root);
    }

    #[test]
    fn test_verkle_proof_struct() {
        let proof = VerkleProof {
            key: vec![1, 2, 3],
            value: vec![4, 5, 6],
            path: vec![],
            root_hash: [7u8; 32],
        };

        assert_eq!(proof.key, vec![1, 2, 3]);
        assert_eq!(proof.value, vec![4, 5, 6]);
        assert!(proof.path.is_empty());
    }

    #[test]
    fn test_verify_proof_empty_value() {
        let address = Address([1u8; 20]);
        let state_root = Hash([7u8; 32]);

        // Empty value with empty proof should pass
        assert!(ProofVerifier::verify_proof(address, &[], &[], state_root));
    }

    #[test]
    fn test_verify_proof_non_empty_requires_proof() {
        let address = Address([1u8; 20]);
        let state_root = Hash([7u8; 32]);

        // Non-empty value with empty proof should fail
        assert!(!ProofVerifier::verify_proof(
            address,
            &[1, 2, 3],
            &[],
            state_root
        ));
    }

    #[test]
    fn test_verify_proof_zero_root_fails() {
        let address = Address([1u8; 20]);

        // Zero state root should fail
        assert!(!ProofVerifier::verify_proof(
            address,
            &[1, 2, 3],
            &[Hash([0u8; 32])],
            Hash([0u8; 32])
        ));
    }

    #[test]
    fn test_verkle_proof_root_mismatch() {
        let proof = VerkleProof {
            key: vec![1],
            value: vec![2],
            path: vec![],
            root_hash: [1u8; 32],
        };

        let wrong_root = [2u8; 32];
        assert!(!ProofVerifier::verify_verkle_proof(&proof, &wrong_root));
    }

    #[test]
    fn test_verkle_proof_empty_key() {
        let proof = VerkleProof {
            key: vec![],
            value: vec![1],
            path: vec![],
            root_hash: [1u8; 32],
        };

        // An empty key fails
        assert!(!ProofVerifier::verify_verkle_proof(&proof, &[1u8; 32]));
    }
}
