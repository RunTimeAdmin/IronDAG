//! Per-block state overlay and undo record (design item D3a).
//!
//! While a block executes, every state write goes into a `BlockOverlay` and every
//! read checks the overlay before the committed state. When the whole block
//! succeeds the overlay is committed in one step. When anything fails it is dropped
//! and the block leaves no trace.

use super::TxReceipt;
use crate::types::{Address, Hash};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

/// State written by the block that is executing, not yet committed.
#[derive(Default)]
pub(crate) struct BlockOverlay {
    pub balances: BTreeMap<Address, u128>,
    pub nonces: BTreeMap<Address, u64>,
    pub code: BTreeMap<Address, Vec<u8>>,
    pub storage: BTreeMap<(Address, [u8; 32]), [u8; 32]>,
    pub receipts: Vec<(Hash, TxReceipt)>,
    pub burned_fees: u128,
    /// (sender, nonce) pairs spent by this block, for double-spend detection.
    pub spent_outputs: Vec<(Address, u64)>,
    /// (sponsor, fee) pairs to add to the sponsors' spend windows.
    pub sponsor_spends: Vec<(Address, u128)>,
    /// Commitments of privacy pool deposits.
    pub pool_deposits: Vec<Hash>,
}

/// In-memory side effects of a committed block. They are applied only once GhostDAG
/// has accepted the block, so a block that is reverted at that point leaves none.
pub(crate) struct BlockEffects {
    pub sponsor_spends: Vec<(Address, u128)>,
    /// Commitments to register in the privacy pool.
    pub pool_deposits: Vec<Hash>,
    /// Write lock on the pool, taken before the commit so that registering the
    /// deposits needs no await.
    pub pool: Option<tokio::sync::OwnedRwLockWriteGuard<crate::privacy_pool::PrivacyPool>>,
}

/// Shared slot holding the overlay of the block being executed, if any.
pub(crate) type OverlaySlot = Arc<parking_lot::Mutex<Option<BlockOverlay>>>;

/// Owns the active overlay for the duration of one block execution. Dropping the
/// guard (an error, a panic, or a cancelled future) discards the overlay.
pub(crate) struct OverlayGuard(OverlaySlot);

impl OverlayGuard {
    /// Put a fresh overlay into the slot.
    pub fn begin(slot: &OverlaySlot) -> Self {
        *slot.lock() = Some(BlockOverlay::default());
        Self(Arc::clone(slot))
    }

    /// Take the finished overlay out of the slot.
    pub fn finish(self) -> BlockOverlay {
        self.0.lock().take().unwrap_or_default()
    }
}

impl Drop for OverlayGuard {
    fn drop(&mut self) {
        self.0.lock().take();
    }
}

/// What a committed block overwrote. Stored in sled under
/// `[STORAGE_VERSION][key_prefix::BLOCK_UNDO][block hash]`, bincode encoded.
///
/// Each state entry holds the key, the value before the block (`None` when the key
/// did not exist) and the value the block wrote.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockUndo {
    pub balances: Vec<(Address, Option<u128>, u128)>,
    pub nonces: Vec<(Address, Option<u64>, u64)>,
    pub code: Vec<(Address, Option<Vec<u8>>, Vec<u8>)>,
    pub storage: Vec<(Address, [u8; 32], Option<Vec<u8>>, [u8; 32])>,
    /// The block's transactions. Their receipts are removed on undo.
    pub tx_hashes: Vec<Hash>,
    /// Fees the block added to the burned total.
    pub burned_fees: u128,
    /// Commitments the block registered in the privacy pool. Removed on undo.
    pub pool_deposits: Vec<Hash>,
    /// (sponsor, fee) pairs the block added to sponsors' spend windows. Taken off on undo.
    pub sponsor_spends: Vec<(Address, u128)>,
}
