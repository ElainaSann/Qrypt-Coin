//! Network parameters. All values are integer-only and explicit.

use crate::amount::{COIN, INITIAL_SUBSIDY, MAX_SUPPLY};
use primitive_types::U256;
use qrypt_crypto::NetworkKind;

/// Consensus protocol version negotiated between nodes and stored in blocks.
pub const PROTOCOL_VERSION: u32 = 1;
/// Explicit database schema version stored in redb metadata.
pub const DB_SCHEMA_VERSION: u32 = 1;

/// Global PoW target bound: a leading zero byte (~1/256 SHA3-256 space).
/// This is an early-development parameter, NOT a mainnet-calibrated difficulty.
pub fn default_pow_limit() -> U256 {
    let mut bytes = [0xffu8; 32];
    bytes[0] = 0x00;
    U256::from_big_endian(&bytes)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Params {
    pub network: NetworkKind,
    /// Easiest allowed target (highest numeric value); also the difficulty denominator.
    pub pow_limit: U256,
    /// Hardest allowed target (lowest positive value).
    pub min_target: U256,
    pub halving_interval: u64,
    pub retarget_interval: u64,
    pub target_timespan: u64,
    pub coinbase_maturity: u64,
    pub max_block_size: usize,
    pub max_block_txs: usize,
    pub max_inputs: usize,
    pub max_outputs: usize,
    pub max_future_seconds: u64,
    pub mtp_window: usize,
    pub max_reorg_depth: u64,
    /// Genesis coinbase output value (equals initial subsidy at height 0).
    pub genesis_subsidy: u64,
    /// Network-specific genesis timestamp.
    pub genesis_timestamp: u64,
    /// Nonce solving the genesis PoW target.
    pub genesis_nonce: u64,
}

impl Params {
    pub fn mainnet() -> Self {
        Self {
            network: NetworkKind::Mainnet,
            pow_limit: default_pow_limit(),
            min_target: U256::from(1),
            halving_interval: 210_000,
            retarget_interval: 2_016,
            target_timespan: 1_209_600,
            coinbase_maturity: 100,
            max_block_size: 1_000_000,
            max_block_txs: 4_096,
            max_inputs: 1_024,
            max_outputs: 1_024,
            max_future_seconds: 7_200,
            mtp_window: 11,
            max_reorg_depth: 128,
            genesis_subsidy: INITIAL_SUBSIDY,
            genesis_timestamp: 1_767_225_600,
            genesis_nonce: 270,
        }
    }

    pub fn testnet() -> Self {
        Self {
            network: NetworkKind::Testnet,
            retarget_interval: 2_016,
            genesis_timestamp: 1_767_312_000,
            genesis_nonce: 12,
            ..Self::mainnet()
        }
    }

    /// Local deterministic development network with fast retarget and short coinbase maturity.
    pub fn regtest() -> Self {
        Self {
            network: NetworkKind::Regtest,
            retarget_interval: 16,
            target_timespan: 160,
            coinbase_maturity: 10,
            max_reorg_depth: 256,
            genesis_timestamp: 1_767_398_400,
            genesis_nonce: 183,
            ..Self::mainnet()
        }
    }

    pub fn for_network(network: NetworkKind) -> Self {
        match network {
            NetworkKind::Mainnet => Self::mainnet(),
            NetworkKind::Testnet => Self::testnet(),
            NetworkKind::Regtest => Self::regtest(),
        }
    }

    pub fn coin_unit(&self) -> u64 {
        COIN
    }

    pub fn max_supply(&self) -> u64 {
        MAX_SUPPLY
    }
}

impl Default for Params {
    fn default() -> Self {
        Self::mainnet()
    }
}
