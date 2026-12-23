//! Pure, deterministic block validation against a parent chain state and UTXO view.

use crate::backend::{BlockMeta, BlockUndo, UtxoKey};
use crate::error::ConsensusError;
use primitive_types::U256;
use qrypt_core::amount::{Amount, MAX_SUPPLY, block_subsidy};
use qrypt_core::block::{Block, HEADER_VERSION};
use qrypt_core::params::Params;
use qrypt_core::target::{block_work, meets_target, retarget_target};
use qrypt_core::transaction::Utxo;
use qrypt_core::{Hash, Transaction};
use qrypt_transaction::{UtxoView, validate_coinbase, validate_transaction};
use std::collections::{HashMap, HashSet};

/// UTXO overlay tracking writes within a single block (allows intra-block spends).
pub struct UtxoOverlay<'a, V: UtxoView> {
    base: &'a V,
    spent: HashSet<UtxoKey>,
    added: HashMap<UtxoKey, Utxo>,
}

impl<'a, V: UtxoView> UtxoOverlay<'a, V> {
    pub fn new(base: &'a V) -> Self {
        Self {
            base,
            spent: HashSet::new(),
            added: HashMap::new(),
        }
    }

    pub fn spend(&mut self, key: UtxoKey) {
        self.spent.insert(key);
        self.added.remove(&key);
    }

    pub fn add(&mut self, key: UtxoKey, utxo: Utxo) {
        self.spent.remove(&key);
        self.added.insert(key, utxo);
    }
}

impl<V: UtxoView> UtxoView for UtxoOverlay<'_, V> {
    fn utxo(&self, prev_tx: &Hash, prev_out: u32) -> Option<Utxo> {
        let key = (*prev_tx, prev_out);
        if self.spent.contains(&key) {
            return None;
        }
        if let Some(u) = self.added.get(&key) {
            return Some(u.clone());
        }
        self.base.utxo(prev_tx, prev_out)
    }
}

/// Result of validating a block; contains the exact UTXO delta and undo record.
#[derive(Debug, Clone)]
pub struct ValidatedBlock {
    pub spent: Vec<(UtxoKey, Utxo)>,
    pub added: Vec<(UtxoKey, Utxo)>,
    pub fees: u64,
    pub total_minted: u64,
    pub work: U256,
    pub undo: BlockUndo,
    pub expected_target: Hash,
}

/// Compute the expected PoW target for `height` given the parent's target, the candidate
/// block's timestamp, and the timestamp of the block `retarget_interval` blocks earlier
/// on the parent's chain.
pub fn expected_target(
    height: u64,
    parent_meta: &BlockMeta,
    retarget_anchor_ts: Option<u64>,
    block_timestamp: u64,
    params: &Params,
) -> Hash {
    if height > 0
        && height.is_multiple_of(params.retarget_interval)
        && let Some(anchor_ts) = retarget_anchor_ts
    {
        let actual = block_timestamp.saturating_sub(anchor_ts);
        retarget_target(parent_meta.target, actual, params)
    } else {
        parent_meta.target
    }
}

/// Context required to validate a candidate block on top of a parent.
///
/// Grouping chain-dependent fields keeps `validate_block` deterministic and avoids
/// an unwieldy positional signature while letting callers pass explicit test values.
#[derive(Debug, Clone, Copy)]
pub struct BlockContext {
    pub height: u64,
    pub parent_hash: Hash,
    pub parent_minted: u64,
    /// Median time past of the parent chain (seconds).
    pub mtp: u64,
    /// Timestamp of the block `retarget_interval` blocks before `height`, if applicable.
    pub retarget_anchor_ts: Option<u64>,
    /// Current Unix time in seconds (explicit for deterministic tests).
    pub now: u64,
    pub genesis_hash: Hash,
}

/// Validate every consensus rule for `block` on top of `parent_meta` and `view`.
///
/// `ctx.now` is Unix time in seconds (passed explicitly for deterministic tests).
pub fn validate_block<V: UtxoView>(
    block: &Block,
    parent_meta: &BlockMeta,
    view: &V,
    params: &Params,
    ctx: &BlockContext,
) -> Result<ValidatedBlock, ConsensusError> {
    let BlockContext {
        height,
        parent_hash,
        parent_minted,
        mtp,
        retarget_anchor_ts,
        now,
        genesis_hash,
    } = *ctx;
    // 1. Structural checks.
    if block.header.version != HEADER_VERSION {
        return Err(ConsensusError::UnsupportedHeaderVersion(
            block.header.version,
        ));
    }
    let block_size = block.to_bytes().len();
    if block_size > params.max_block_size {
        return Err(ConsensusError::BlockTooLarge(block_size));
    }
    if block.transactions.is_empty() || block.transactions.len() > params.max_block_txs {
        return Err(ConsensusError::InvalidTransactionCount);
    }
    if block.prev_hash() != parent_hash {
        return Err(ConsensusError::Orphan);
    }

    // 2. Expected target and PoW.
    let target = expected_target(
        height,
        parent_meta,
        retarget_anchor_ts,
        block.header.timestamp,
        params,
    );
    if block.header.target != target {
        return Err(ConsensusError::InvalidTarget { height });
    }
    if !meets_target(&block.hash(), &block.header.target) {
        return Err(ConsensusError::InvalidPow);
    }

    // 3. Timestamp rules.
    if block.header.timestamp <= mtp {
        return Err(ConsensusError::TimestampTooOld);
    }
    if block.header.timestamp > now.saturating_add(params.max_future_seconds) {
        return Err(ConsensusError::TimestampTooFuture);
    }

    // 4. Merkle root.
    if block.computed_merkle_root() != block.header.merkle_root {
        return Err(ConsensusError::MerkleMismatch(
            qrypt_core::merkle::MerkleError::InvalidProof,
        ));
    }

    // 5. Validate all non-coinbase transactions against an overlay of the parent UTXO set.
    let mut overlay = UtxoOverlay::new(view);
    let mut spent: Vec<(UtxoKey, Utxo)> = Vec::new();
    let mut added: Vec<(UtxoKey, Utxo)> = Vec::new();
    let mut fees = 0u64;

    for (index, tx) in block.transactions.iter().enumerate().skip(1) {
        let fee = validate_transaction(tx, &overlay, height, params, genesis_hash)
            .map_err(|source| ConsensusError::Transaction { index, source })?;
        fees = fees
            .checked_add(fee.units())
            .ok_or(ConsensusError::SupplyCapExceeded)?;
        apply_tx_to_overlay(tx, height, &mut overlay, &mut spent, &mut added);
    }

    // 6. Coinbase reward = subsidy + fees; supply cap strictly enforced.
    let subsidy = block_subsidy(height, params.halving_interval, parent_minted);
    let expected_reward = subsidy.checked_add(Amount(fees))?;
    let coinbase = &block.transactions[0];
    validate_coinbase(coinbase, height, expected_reward, params)?;
    let total_minted = parent_minted
        .checked_add(subsidy.units())
        .ok_or(ConsensusError::SupplyCapExceeded)?;
    if total_minted > MAX_SUPPLY {
        return Err(ConsensusError::SupplyCapExceeded);
    }
    apply_tx_to_overlay(coinbase, height, &mut overlay, &mut spent, &mut added);

    let undo = BlockUndo {
        spent: spent.clone(),
        added: added.iter().map(|(k, _)| *k).collect(),
    };
    Ok(ValidatedBlock {
        spent,
        added,
        fees,
        total_minted,
        work: block_work(params.pow_limit, &block.header.target),
        undo,
        expected_target: target,
    })
}

fn apply_tx_to_overlay<V: UtxoView>(
    tx: &Transaction,
    height: u64,
    overlay: &mut UtxoOverlay<'_, V>,
    spent: &mut Vec<(UtxoKey, Utxo)>,
    added: &mut Vec<(UtxoKey, Utxo)>,
) {
    for input in &tx.inputs {
        let key = (input.prev_tx, input.prev_out);
        if let Some(prev) = overlay.utxo(&input.prev_tx, input.prev_out) {
            spent.push((key, prev));
            overlay.spend(key);
        }
    }
    let tx_hash = tx.tx_hash();
    for (i, out) in tx.outputs.iter().enumerate() {
        let key = (tx_hash, i as u32);
        let utxo = Utxo {
            value: out.value,
            pubkey_hash: out.pubkey_hash,
            created_height: height,
            is_coinbase: tx.is_coinbase(),
        };
        added.push((key, utxo.clone()));
        overlay.add(key, utxo);
    }
}

/// Compute a plain UTXO view from a vector of `(key, utxo)` pairs.
pub struct MapUtxoView(pub HashMap<UtxoKey, Utxo>);

impl UtxoView for MapUtxoView {
    fn utxo(&self, prev_tx: &Hash, prev_out: u32) -> Option<Utxo> {
        self.0.get(&(*prev_tx, prev_out)).cloned()
    }
}
