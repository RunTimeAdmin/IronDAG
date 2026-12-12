//! Placeholder KZG types for the Verkle tree. The pairing-based implementation
//! was removed in network era 4; these hold 32 bytes and do no cryptography.

// ============================================================================
// Placeholder types
// ============================================================================

/// Placeholder KZG commitment type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KzgCommitment(pub [u8; 32]);

/// Placeholder KZG proof type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KzgProof(pub [u8; 32]);

impl KzgCommitment {
    /// Create a zero commitment
    pub fn zero() -> Self {
        Self([0u8; 32])
    }

    /// Convert to bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_vec()
    }
}

impl KzgProof {
    /// Create a zero proof
    pub fn zero() -> Self {
        Self([0u8; 32])
    }
}
