//! Consensus rule changes that start at a block number (SPEC VER-3).
//!
//! A block's own number picks its rules, forever: below a fork's height the old
//! ones, at or above it the new ones. The number is fixed by the block's parents
//! (`Blockchain::expected_block_number`), so every node agrees on it.
//!
//! Blocks are applied in DAG order, which does not always rise by number: a block
//! from below a fork can be applied after one from above it. So ask the schedule
//! with the number of the block at hand, and never keep a "fork is on" flag.

use crate::blockchain::block::HASH_VERSION_BLAKE3;
use crate::blockchain::BlockHeader;
use crate::error::BlockValidationError;
use crate::types::DEFAULT_CHAIN_ID;

/// The height of Fork 5 on the public chain, `DEFAULT_CHAIN_ID`. Set on 22 December
/// 2026 with the tip near 219,500: about 14 days' notice at 21,600 numbers a day.
const FORK5_HEIGHT: Option<u64> = Some(525_000);

/// `hash_version` of a block under Fork 5. Blocks before it declare
/// `HASH_VERSION_BLAKE3`. The hash algorithms are the same; the byte marks the
/// rules, so nodes that don't know them refuse the block at once.
pub const RULES_VERSION_FORK5: u8 = 0x02;

/// Which consensus rules apply to a block, by its number. The default has no forks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ForkSchedule {
    fork5: Option<u64>,
}

impl ForkSchedule {
    /// The schedule of `chain_id`. `fork5_height` rehearses a fork on another chain
    /// than the public one, which refuses it: a node with its own height would
    /// split from the network.
    pub fn for_chain(chain_id: u64, fork5_height: Option<u64>) -> Result<Self, String> {
        match fork5_height {
            Some(_) if chain_id == DEFAULT_CHAIN_ID => Err(format!(
                "the fork height of chain {} is fixed in the code; set another --chain-id to rehearse a fork",
                chain_id
            )),
            // Genesis is block 0 and is the same under every schedule.
            Some(0) => Err("a fork height must be at least 1".to_string()),
            None if chain_id == DEFAULT_CHAIN_ID => Ok(Self {
                fork5: FORK5_HEIGHT,
            }),
            fork5 => Ok(Self { fork5 }),
        }
    }

    /// The first block number under Fork 5, if it is set.
    pub fn fork5_height(&self) -> Option<u64> {
        self.fork5
    }

    /// Whether a block with this number is under Fork 5.
    pub fn is_fork5(&self, block_number: u64) -> bool {
        self.fork5.is_some_and(|height| block_number >= height)
    }

    /// The `hash_version` a block with this number must declare.
    pub fn rules_version(&self, block_number: u64) -> u8 {
        if self.is_fork5(block_number) {
            RULES_VERSION_FORK5
        } else {
            HASH_VERSION_BLAKE3
        }
    }

    /// Refuse a header that declares other rules than its number requires.
    pub fn check_rules_version(&self, header: &BlockHeader) -> Result<(), BlockValidationError> {
        let expected = self.rules_version(header.block_number);
        if header.hash_version != expected {
            return Err(BlockValidationError::WrongRulesVersion {
                declared: header.hash_version,
                expected,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_block_number_picks_the_rules() {
        let forks = ForkSchedule::for_chain(1, Some(300)).unwrap();
        assert_eq!(forks.rules_version(0), HASH_VERSION_BLAKE3);
        assert_eq!(forks.rules_version(299), HASH_VERSION_BLAKE3);
        assert_eq!(forks.rules_version(300), RULES_VERSION_FORK5);
        assert_eq!(forks.rules_version(u64::MAX), RULES_VERSION_FORK5);

        let none = ForkSchedule::default();
        assert_eq!(none.rules_version(u64::MAX), HASH_VERSION_BLAKE3);
    }

    #[test]
    fn the_public_chain_has_only_the_height_in_the_code() {
        assert!(ForkSchedule::for_chain(DEFAULT_CHAIN_ID, Some(300)).is_err());
        assert_eq!(
            ForkSchedule::for_chain(DEFAULT_CHAIN_ID, None)
                .unwrap()
                .fork5_height(),
            FORK5_HEIGHT
        );
        // Another chain has no fork unless it sets one, and never at genesis.
        assert_eq!(
            ForkSchedule::for_chain(1, None).unwrap(),
            ForkSchedule::default()
        );
        assert!(ForkSchedule::for_chain(1, Some(0)).is_err());
    }
}
