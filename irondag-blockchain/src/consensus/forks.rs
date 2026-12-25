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

/// The height of Fork 6 on the public chain. Set on 24 December 2026 with the tip
/// near 253,700: about 34 days' notice at 21,600 numbers a day.
const FORK6_HEIGHT: Option<u64> = Some(1_000_000);

/// The height of Fork 7 on the public chain. Not set: its rules apply only on a
/// private chain that sets one.
const FORK7_HEIGHT: Option<u64> = None;

/// `hash_version` of a block under Fork 5. Blocks before it declare
/// `HASH_VERSION_BLAKE3`. The hash algorithms are the same; the byte marks the
/// rules, so nodes that don't know them refuse the block at once.
pub const RULES_VERSION_FORK5: u8 = 0x02;

/// `hash_version` of a block under Fork 6, which also keeps every Fork 5 rule.
pub const RULES_VERSION_FORK6: u8 = 0x03;

/// `hash_version` of a block under Fork 7, which also keeps every Fork 6 rule. A rule
/// that reads the version asks for its own fork's or a later one.
pub const RULES_VERSION_FORK7: u8 = 0x04;

/// Which consensus rules apply to a block, by its number. The default has no forks.
///
/// No fork is below the one before it, so a block under Fork 6 is under Fork 5 too,
/// and a Fork 5 rule asks only `is_fork5`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ForkSchedule {
    fork5: Option<u64>,
    fork6: Option<u64>,
    fork7: Option<u64>,
}

impl ForkSchedule {
    /// The schedule of `chain_id`. The heights rehearse forks on another chain than
    /// the public one, which refuses them: a node with its own heights would split
    /// from the network.
    pub fn for_chain(
        chain_id: u64,
        fork5_height: Option<u64>,
        fork6_height: Option<u64>,
        fork7_height: Option<u64>,
    ) -> Result<Self, String> {
        if chain_id == DEFAULT_CHAIN_ID {
            if fork5_height.is_some() || fork6_height.is_some() || fork7_height.is_some() {
                return Err(format!(
                    "the fork heights of chain {} are fixed in the code; set another --chain-id to rehearse a fork",
                    chain_id
                ));
            }
            return Ok(Self {
                fork5: FORK5_HEIGHT,
                fork6: FORK6_HEIGHT,
                fork7: FORK7_HEIGHT,
            });
        }
        // Genesis is block 0 and is the same under every schedule.
        if [fork5_height, fork6_height, fork7_height].contains(&Some(0)) {
            return Err("a fork height must be at least 1".to_string());
        }
        if let Some(fork6) = fork6_height {
            if fork5_height.is_none_or(|fork5| fork5 > fork6) {
                return Err(
                    "the height of Fork 6 needs a height of Fork 5 at or below it".to_string(),
                );
            }
        }
        if let Some(fork7) = fork7_height {
            if fork6_height.is_none_or(|fork6| fork6 > fork7) {
                return Err(
                    "the height of Fork 7 needs a height of Fork 6 at or below it".to_string(),
                );
            }
        }
        Ok(Self {
            fork5: fork5_height,
            fork6: fork6_height,
            fork7: fork7_height,
        })
    }

    /// The first block number under Fork 5, if it is set.
    pub fn fork5_height(&self) -> Option<u64> {
        self.fork5
    }

    /// The first block number under Fork 6, if it is set.
    pub fn fork6_height(&self) -> Option<u64> {
        self.fork6
    }

    /// The first block number under Fork 7, if it is set.
    pub fn fork7_height(&self) -> Option<u64> {
        self.fork7
    }

    /// Each fork's name and height, oldest first, for reports.
    pub fn heights(&self) -> [(&'static str, Option<u64>); 3] {
        [
            ("fork5", self.fork5),
            ("fork6", self.fork6),
            ("fork7", self.fork7),
        ]
    }

    /// Whether a block with this number is under Fork 5.
    pub fn is_fork5(&self, block_number: u64) -> bool {
        self.fork5.is_some_and(|height| block_number >= height)
    }

    /// Whether a block with this number is under Fork 6.
    pub fn is_fork6(&self, block_number: u64) -> bool {
        self.fork6.is_some_and(|height| block_number >= height)
    }

    /// Whether a block with this number is under Fork 7.
    pub fn is_fork7(&self, block_number: u64) -> bool {
        self.fork7.is_some_and(|height| block_number >= height)
    }

    /// The `hash_version` a block with this number must declare: that of the newest
    /// fork it is under.
    pub fn rules_version(&self, block_number: u64) -> u8 {
        if self.is_fork7(block_number) {
            RULES_VERSION_FORK7
        } else if self.is_fork6(block_number) {
            RULES_VERSION_FORK6
        } else if self.is_fork5(block_number) {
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
        let forks = ForkSchedule::for_chain(1, Some(300), None, None).unwrap();
        assert_eq!(forks.rules_version(0), HASH_VERSION_BLAKE3);
        assert_eq!(forks.rules_version(299), HASH_VERSION_BLAKE3);
        assert_eq!(forks.rules_version(300), RULES_VERSION_FORK5);
        assert_eq!(forks.rules_version(u64::MAX), RULES_VERSION_FORK5);
        assert!(!forks.is_fork6(u64::MAX));

        let none = ForkSchedule::default();
        assert_eq!(none.rules_version(u64::MAX), HASH_VERSION_BLAKE3);
    }

    #[test]
    fn fork_6_follows_fork_5() {
        let forks = ForkSchedule::for_chain(1, Some(300), Some(500), None).unwrap();
        assert_eq!(forks.rules_version(299), HASH_VERSION_BLAKE3);
        assert_eq!(forks.rules_version(300), RULES_VERSION_FORK5);
        assert_eq!(forks.rules_version(499), RULES_VERSION_FORK5);
        assert_eq!(forks.rules_version(500), RULES_VERSION_FORK6);
        assert_eq!(forks.rules_version(u64::MAX), RULES_VERSION_FORK6);
        // Every block under Fork 6 keeps the Fork 5 rules.
        assert!(forks.is_fork5(500) && forks.is_fork6(500));
        assert!(forks.is_fork5(499) && !forks.is_fork6(499));

        // Both at once, for a new chain that starts with every rule.
        let both = ForkSchedule::for_chain(1, Some(1), Some(1), None).unwrap();
        assert_eq!(both.rules_version(0), HASH_VERSION_BLAKE3);
        assert_eq!(both.rules_version(1), RULES_VERSION_FORK6);

        // Fork 6 needs Fork 5 at or below it.
        assert!(ForkSchedule::for_chain(1, None, Some(500), None).is_err());
        assert!(ForkSchedule::for_chain(1, Some(501), Some(500), None).is_err());
        assert!(ForkSchedule::for_chain(1, Some(1), Some(0), None).is_err());
    }

    #[test]
    fn fork_7_follows_fork_6() {
        let forks = ForkSchedule::for_chain(1, Some(300), Some(500), Some(700)).unwrap();
        assert_eq!(forks.rules_version(699), RULES_VERSION_FORK6);
        assert_eq!(forks.rules_version(700), RULES_VERSION_FORK7);
        assert_eq!(forks.rules_version(u64::MAX), RULES_VERSION_FORK7);
        // Every block under Fork 7 keeps the rules of the two before it.
        assert!(forks.is_fork5(700) && forks.is_fork6(700) && forks.is_fork7(700));
        assert!(forks.is_fork6(699) && !forks.is_fork7(699));

        // Fork 7 needs Fork 6 at or below it.
        assert!(ForkSchedule::for_chain(1, Some(300), None, Some(700)).is_err());
        assert!(ForkSchedule::for_chain(1, Some(300), Some(701), Some(700)).is_err());
        assert!(ForkSchedule::for_chain(1, Some(1), Some(1), Some(0)).is_err());
        assert!(ForkSchedule::for_chain(DEFAULT_CHAIN_ID, None, None, Some(700)).is_err());
    }

    #[test]
    fn the_public_chain_has_only_the_heights_in_the_code() {
        assert!(ForkSchedule::for_chain(DEFAULT_CHAIN_ID, Some(300), None, None).is_err());
        assert!(ForkSchedule::for_chain(DEFAULT_CHAIN_ID, None, Some(300), None).is_err());
        let public = ForkSchedule::for_chain(DEFAULT_CHAIN_ID, None, None, None).unwrap();
        assert_eq!(public.fork5_height(), FORK5_HEIGHT);
        assert_eq!(public.fork6_height(), FORK6_HEIGHT);
        assert_eq!(public.fork7_height(), FORK7_HEIGHT);
        // Another chain has no fork unless it sets one, and never at genesis.
        assert_eq!(
            ForkSchedule::for_chain(1, None, None, None).unwrap(),
            ForkSchedule::default()
        );
        assert!(ForkSchedule::for_chain(1, Some(0), None, None).is_err());
    }

    #[test]
    fn the_public_heights_keep_the_order_of_the_forks() {
        if let Some(fork6) = FORK6_HEIGHT {
            assert!(FORK5_HEIGHT.is_some_and(|fork5| fork5 <= fork6));
        }
        if let Some(fork7) = FORK7_HEIGHT {
            assert!(FORK6_HEIGHT.is_some_and(|fork6| fork6 <= fork7));
            // Its halvings come later (RWD-1): past the first one, the reward would rise.
            assert!(fork7 < crate::mining::HALVING_INTERVAL);
        }
    }
}
