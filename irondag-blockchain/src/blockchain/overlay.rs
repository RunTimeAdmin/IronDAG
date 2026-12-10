//! Per-block state overlay and undo record (design items D3a, D3b).
//!
//! While a block executes, every state write goes into a `BlockOverlay` and every
//! read checks the overlay before the committed state. When the whole block
//! succeeds the overlay is committed in one step. When anything fails it is dropped
//! and the block leaves no trace.
//!
//! Each transaction writes to a layer of its own on top of the block's writes. A
//! transaction that applies is merged into the block; one that fails is skipped and
//! its layer dropped, so it leaves nothing behind (D3b-1).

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
    /// (sponsor, fee) pairs to add to the sponsors' spend windows.
    pub sponsor_spends: Vec<(Address, u128)>,
    /// Commitments of privacy pool deposits.
    pub pool_deposits: Vec<Hash>,
    /// Writes of the transaction that is executing, kept apart until it applies.
    tx: Option<Box<BlockOverlay>>,
}

impl BlockOverlay {
    /// Open a layer for the next transaction's writes.
    pub fn begin_tx(&mut self) {
        self.tx = Some(Box::default());
    }

    /// Merge the open transaction's writes into the block's.
    pub fn apply_tx(&mut self) {
        let Some(tx) = self.tx.take() else {
            return;
        };
        let tx = *tx;
        self.balances.extend(tx.balances);
        self.nonces.extend(tx.nonces);
        self.code.extend(tx.code);
        self.storage.extend(tx.storage);
        self.receipts.extend(tx.receipts);
        self.burned_fees = self.burned_fees.saturating_add(tx.burned_fees);
        self.sponsor_spends.extend(tx.sponsor_spends);
        self.pool_deposits.extend(tx.pool_deposits);
    }

    /// Drop the open transaction's writes.
    pub fn discard_tx(&mut self) {
        self.tx = None;
    }

    /// Where writes go: the open transaction's layer, else the block's.
    pub fn top_mut(&mut self) -> &mut BlockOverlay {
        if self.tx.is_some() {
            self.tx.as_deref_mut().expect("checked above")
        } else {
            self
        }
    }

    /// Look a value up in the open transaction's layer, then in the block's.
    pub fn read<R>(&self, f: impl Fn(&BlockOverlay) -> Option<R>) -> Option<R> {
        self.tx.as_deref().and_then(&f).or_else(|| f(self))
    }

    /// Storage slots of `address` written so far in this block, both layers.
    pub fn storage_keys(&self, address: &Address) -> Vec<[u8; 32]> {
        let mut keys: Vec<[u8; 32]> = self
            .storage
            .range((*address, [0u8; 32])..=(*address, [0xffu8; 32]))
            .map(|((_, key), _)| *key)
            .collect();
        if let Some(tx) = &self.tx {
            keys.extend(tx.storage_keys(address));
        }
        keys
    }

    /// Fees charged to `sponsor` so far in this block, both layers counted.
    pub fn sponsor_spend(&self, sponsor: &Address) -> u128 {
        let own = self
            .sponsor_spends
            .iter()
            .filter(|(s, _)| s == sponsor)
            .fold(0u128, |sum, (_, fee)| sum.saturating_add(*fee));
        let open = self.tx.as_ref().map_or(0, |tx| tx.sponsor_spend(sponsor));
        own.saturating_add(open)
    }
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

    /// Take the finished overlay out of the slot. A transaction layer still open
    /// at this point never applied, so it is dropped.
    pub fn finish(self) -> BlockOverlay {
        let mut overlay = self.0.lock().take().unwrap_or_default();
        overlay.discard_tx();
        overlay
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
    /// The block's transactions that applied (skipped ones wrote nothing). Their
    /// receipts are removed on undo.
    pub tx_hashes: Vec<Hash>,
    /// Position of the block in the applied-block log (`key_prefix::APPLIED_BLOCK`).
    /// Only the block at the end of the log can be undone.
    pub applied_seq: u64,
    /// Fees the block added to the burned total.
    pub burned_fees: u128,
    /// Commitments the block registered in the privacy pool. Removed on undo.
    pub pool_deposits: Vec<Hash>,
    /// (sponsor, fee) pairs the block added to sponsors' spend windows. Taken off on undo.
    pub sponsor_spends: Vec<(Address, u128)>,
    /// State digest after the block, in the order it was applied in (H-2). A
    /// block on the best tip's selected chain commits its selected parent's
    /// digest in `state_root`.
    pub state_digest: Hash,
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Address = Address([1u8; 20]);
    const B: Address = Address([2u8; 20]);

    fn balance(o: &BlockOverlay, address: Address) -> Option<u128> {
        o.read(|layer| layer.balances.get(&address).copied())
    }

    #[test]
    fn transaction_layer_is_dropped_or_merged() {
        let mut o = BlockOverlay::default();
        o.top_mut().balances.insert(A, 10);

        // A skipped transaction: its writes are visible while it runs, then gone.
        o.begin_tx();
        o.top_mut().balances.insert(A, 3);
        o.top_mut().balances.insert(B, 7);
        o.top_mut().burned_fees = 5;
        assert_eq!(balance(&o, A), Some(3));
        assert_eq!(balance(&o, B), Some(7));
        o.discard_tx();
        assert_eq!(balance(&o, A), Some(10));
        assert_eq!(balance(&o, B), None);
        assert_eq!(o.burned_fees, 0);

        // An applied transaction: merged into the block's writes.
        o.begin_tx();
        o.top_mut().balances.insert(B, 7);
        o.top_mut().burned_fees = 5;
        o.top_mut().sponsor_spends.push((A, 2));
        assert_eq!(o.sponsor_spend(&A), 2);
        o.apply_tx();
        assert_eq!(balance(&o, A), Some(10));
        assert_eq!(balance(&o, B), Some(7));
        assert_eq!(o.burned_fees, 5);
        assert_eq!(o.sponsor_spend(&A), 2);

        // Both layers count toward a sponsor's spend.
        o.begin_tx();
        o.top_mut().sponsor_spends.push((A, 3));
        assert_eq!(o.sponsor_spend(&A), 5);
        assert_eq!(o.sponsor_spend(&B), 0);
    }
}
