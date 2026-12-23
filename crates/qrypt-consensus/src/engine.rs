//! Consensus engine: chain initialization, block acceptance, fork choice and reorgs.

use crate::backend::{BlockMeta, BlockUndo, ChainBackend, ChainState, CommitOp, UtxoKey};
use crate::error::ConsensusError;
use crate::validation::{BlockContext, MapUtxoView, ValidatedBlock, validate_block};
use primitive_types::U256;
use qrypt_core::Hash;
use qrypt_core::block::Block;
use qrypt_core::genesis::genesis_block;
use qrypt_core::params::Params;
use qrypt_core::transaction::Utxo;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::RwLock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcceptResult {
    /// Block extended the active tip.
    Extended { height: u64, hash: Hash },
    /// A competing valid chain replaced the active chain.
    Reorged {
        disconnected: u64,
        connected: u64,
        new_tip: Hash,
        new_height: u64,
    },
    /// Valid block on a side branch that did not win fork choice.
    Fork { height: u64, hash: Hash },
    /// Block already known (duplicate).
    Duplicate,
    /// Parent block is not known yet.
    Orphan,
}

struct EngineInner {
    state: ChainState,
    metas: HashMap<Hash, BlockMeta>,
    utxos: HashMap<UtxoKey, Utxo>,
    main: HashMap<u64, Hash>,
}

pub struct Consensus<B: ChainBackend> {
    pub params: Params,
    pub genesis_hash: Hash,
    backend: Arc<B>,
    inner: RwLock<EngineInner>,
    /// Serializes block acceptance so validation, fork choice, commit and the in-memory state
    /// update happen as one atomic critical section.
    accept_lock: Mutex<()>,
}

impl<B: ChainBackend> Consensus<B> {
    /// Open an existing chain or initialize genesis atomically.
    pub fn open(backend: Arc<B>, params: Params) -> Result<Self, ConsensusError> {
        let genesis = genesis_block(&params);
        let genesis_hash = genesis.hash;
        let existing_state = backend.get_state()?;

        if existing_state.is_none() {
            let work =
                qrypt_core::target::block_work(params.pow_limit, &genesis.block.header.target);
            let meta = BlockMeta {
                height: 0,
                cumulative_work: work,
                total_minted: params.genesis_subsidy,
                timestamp: genesis.block.header.timestamp,
                target: genesis.block.header.target,
            };
            let state = ChainState {
                tip: genesis_hash,
                height: 0,
                total_minted: params.genesis_subsidy,
                cumulative_work: work,
            };
            // Genesis coinbase is unspendable: it is excluded from the UTXO set.
            backend.commit(vec![
                CommitOp::PutBlock {
                    block: genesis.block,
                    meta: meta.clone(),
                    undo: BlockUndo {
                        spent: vec![],
                        added: vec![],
                    },
                },
                CommitOp::SetMainHash {
                    height: 0,
                    hash: genesis_hash,
                },
                CommitOp::SetState(state),
            ])?;
        }

        let state = backend
            .get_state()?
            .ok_or(ConsensusError::Storage("missing chain state".into()))?;
        let metas: HashMap<Hash, BlockMeta> = backend.all_metas()?.into_iter().collect();
        let utxos: HashMap<UtxoKey, Utxo> = backend.all_utxos()?.into_iter().collect();
        let mut main = HashMap::new();
        for h in 0..=state.height {
            if let Some(hash) = backend.get_main_hash(h)? {
                main.insert(h, hash);
            }
        }
        Ok(Self {
            params,
            genesis_hash,
            backend,
            inner: RwLock::new(EngineInner {
                state,
                metas,
                utxos,
                main,
            }),
            accept_lock: Mutex::new(()),
        })
    }

    pub fn state(&self) -> ChainState {
        self.inner.read().unwrap().state.clone()
    }

    pub fn height(&self) -> u64 {
        self.inner.read().unwrap().state.height
    }

    pub fn tip(&self) -> Hash {
        self.inner.read().unwrap().state.tip
    }

    pub fn cumulative_work(&self) -> U256 {
        self.inner.read().unwrap().state.cumulative_work
    }

    pub fn get_block(&self, hash: &Hash) -> Result<Option<Block>, ConsensusError> {
        self.backend.get_block(hash)
    }

    pub fn get_meta(&self, hash: &Hash) -> Option<BlockMeta> {
        self.inner.read().unwrap().metas.get(hash).cloned()
    }

    pub fn block_by_height(&self, height: u64) -> Result<Option<Block>, ConsensusError> {
        let hash = self.inner.read().unwrap().main.get(&height).copied();
        match hash {
            Some(h) => self.backend.get_block(&h),
            None => Ok(None),
        }
    }

    pub fn main_hash_at(&self, height: u64) -> Option<Hash> {
        self.inner.read().unwrap().main.get(&height).copied()
    }

    pub fn get_utxo(&self, prev_tx: &Hash, prev_out: u32) -> Option<Utxo> {
        self.inner
            .read()
            .unwrap()
            .utxos
            .get(&(*prev_tx, prev_out))
            .cloned()
    }

    pub fn utxo_snapshot(&self) -> HashMap<UtxoKey, Utxo> {
        self.inner.read().unwrap().utxos.clone()
    }

    /// Main-chain blocks from `start_height` (inclusive), up to `limit` blocks.
    pub fn main_chain_blocks(
        &self,
        start_height: u64,
        limit: usize,
    ) -> Result<Vec<Block>, ConsensusError> {
        let (tip_height, main) = {
            let g = self.inner.read().unwrap();
            (g.state.height, g.main.clone())
        };
        let mut out = Vec::new();
        for h in start_height..=tip_height {
            if out.len() >= limit {
                break;
            }
            if let Some(&hash) = main.get(&h)
                && let Some(block) = self.backend.get_block(&hash)?
            {
                out.push(block);
            }
        }
        Ok(out)
    }

    /// Accept a block using the current system clock for the timestamp upper bound.
    pub fn accept_block(&self, block: &Block) -> Result<AcceptResult, ConsensusError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.accept_block_at(block, now)
    }

    /// Accept a block with an explicit `now` (Unix seconds) for deterministic testing.
    pub fn accept_block_at(&self, block: &Block, now: u64) -> Result<AcceptResult, ConsensusError> {
        let _guard = self.accept_lock.lock().unwrap_or_else(|e| e.into_inner());
        let hash = block.hash();
        let parent_hash = block.prev_hash();
        {
            let g = self.inner.read().unwrap();
            if g.metas.contains_key(&hash) {
                return Ok(AcceptResult::Duplicate);
            }
            if !g.metas.contains_key(&parent_hash) {
                return Ok(AcceptResult::Orphan);
            }
        }
        let parent_meta = self.get_meta(&parent_hash).unwrap();
        let height = parent_meta.height + 1;
        let parent_minted = parent_meta.total_minted;
        let utxo_map = self.utxo_state_at(&parent_hash)?;
        let mtp = self.median_time_past_at(&parent_hash)?;
        let anchor_ts = self.retarget_anchor_at(&parent_hash, height)?;

        let ctx = BlockContext {
            height,
            parent_hash,
            parent_minted,
            mtp,
            retarget_anchor_ts: anchor_ts,
            now,
            genesis_hash: self.genesis_hash,
        };
        let validated = validate_block(
            block,
            &parent_meta,
            &MapUtxoView(utxo_map),
            &self.params,
            &ctx,
        )?;

        let new_work = parent_meta
            .cumulative_work
            .checked_add(validated.work)
            .ok_or(ConsensusError::Storage("cumulative work overflow".into()))?;
        let new_meta = BlockMeta {
            height,
            cumulative_work: new_work,
            total_minted: validated.total_minted,
            timestamp: block.header.timestamp,
            target: block.header.target,
        };
        let mut ops = vec![CommitOp::PutBlock {
            block: block.clone(),
            meta: new_meta.clone(),
            undo: validated.undo.clone(),
        }];

        let current = self.state();
        let wins = new_work > current.cumulative_work
            || (new_work == current.cumulative_work && hash < current.tip);

        if parent_hash == current.tip && wins {
            ops.extend(delta_ops(&validated));
            ops.push(CommitOp::SetMainHash { height, hash });
            ops.push(CommitOp::SetState(ChainState {
                tip: hash,
                height,
                total_minted: validated.total_minted,
                cumulative_work: new_work,
            }));
            self.backend.commit(ops)?;
            {
                let mut g = self.inner.write().unwrap();
                apply_delta(&mut g.utxos, &validated);
                g.metas.insert(hash, new_meta);
                g.main.insert(height, hash);
                g.state = ChainState {
                    tip: hash,
                    height,
                    total_minted: validated.total_minted,
                    cumulative_work: new_work,
                };
            }
            return Ok(AcceptResult::Extended { height, hash });
        }

        if wins && parent_hash != current.tip {
            let ancestor = self.common_ancestor(&parent_hash, &current.tip)?;
            let ancestor_height = self.get_meta(&ancestor).unwrap().height;
            let depth = current.height - ancestor_height;
            if depth > self.params.max_reorg_depth {
                return Err(ConsensusError::ReorgTooDeep(self.params.max_reorg_depth));
            }
            let old_branch = self.chain_between(&ancestor, &current.tip)?; // ascending
            let new_branch = self.chain_between(&ancestor, &parent_hash)?; // ascending

            // Tentatively build the replacement UTXO state and full atomic commit ops.
            let mut trial = self.utxo_state_at(&ancestor)?;
            for (h, old_hash) in old_branch.iter().rev() {
                let undo = self
                    .backend
                    .get_undo(old_hash)?
                    .ok_or(ConsensusError::Storage("missing undo".into()))?;
                for (key, utxo) in &undo.spent {
                    trial.insert(*key, utxo.clone());
                }
                for key in &undo.added {
                    trial.remove(key);
                }
                ops.push(CommitOp::DeleteMainHash { height: *h });
            }
            for (h, new_hash) in &new_branch {
                let block = self
                    .backend
                    .get_block(new_hash)?
                    .ok_or(ConsensusError::Storage("missing branch block".into()))?;
                let undo = self
                    .backend
                    .get_undo(new_hash)?
                    .ok_or(ConsensusError::Storage("missing branch undo".into()))?;
                apply_block_forward(&mut trial, &undo, &block, *h);
                ops.push(CommitOp::SetMainHash {
                    height: *h,
                    hash: *new_hash,
                });
            }
            apply_block_forward(&mut trial, &validated.undo, block, height);
            ops.push(CommitOp::SetMainHash { height, hash });
            ops.push(CommitOp::SetState(ChainState {
                tip: hash,
                height,
                total_minted: validated.total_minted,
                cumulative_work: new_work,
            }));

            // Convert the full trial UTXO diff into explicit put/delete ops for atomicity.
            let current_utxos = self.inner.read().unwrap().utxos.clone();
            ops.extend(utxo_diff_ops(&current_utxos, &trial));
            self.backend.commit(ops)?;

            {
                let mut g = self.inner.write().unwrap();
                for h in (ancestor_height + 1)..=current.height {
                    g.main.remove(&h);
                }
                for (h, new_hash) in &new_branch {
                    g.main.insert(*h, *new_hash);
                }
                g.main.insert(height, hash);
                g.utxos = trial;
                g.metas.insert(hash, new_meta);
                g.state = ChainState {
                    tip: hash,
                    height,
                    total_minted: validated.total_minted,
                    cumulative_work: new_work,
                };
            }
            return Ok(AcceptResult::Reorged {
                disconnected: old_branch.len() as u64,
                connected: new_branch.len() as u64 + 1,
                new_tip: hash,
                new_height: height,
            });
        }

        // Valid side branch that does not win fork choice: store block + metadata only.
        self.backend.commit(ops)?;
        self.inner.write().unwrap().metas.insert(hash, new_meta);
        Ok(AcceptResult::Fork { height, hash })
    }

    /// Median timestamp of up to `mtp_window` blocks ending at `chain_tip`.
    pub fn median_time_past_at(&self, chain_tip: &Hash) -> Result<u64, ConsensusError> {
        let mut timestamps = Vec::with_capacity(self.params.mtp_window);
        let mut cursor = *chain_tip;
        for _ in 0..self.params.mtp_window {
            let meta = self.get_meta(&cursor).ok_or(ConsensusError::Orphan)?;
            timestamps.push(meta.timestamp);
            if meta.height == 0 {
                break;
            }
            let block = self
                .backend
                .get_block(&cursor)?
                .ok_or(ConsensusError::Storage("missing block".into()))?;
            cursor = block.prev_hash();
        }
        timestamps.sort_unstable();
        Ok(timestamps[timestamps.len() / 2])
    }

    /// Timestamp of the block `retarget_interval` blocks before `height` on `chain_tip`'s chain.
    fn retarget_anchor_at(
        &self,
        chain_tip: &Hash,
        height: u64,
    ) -> Result<Option<u64>, ConsensusError> {
        if height == 0 || !height.is_multiple_of(self.params.retarget_interval) {
            return Ok(None);
        }
        let anchor_height = height - self.params.retarget_interval;
        let anchor = self.hash_on_chain_at_height(chain_tip, anchor_height)?;
        Ok(anchor.and_then(|h| self.get_meta(&h)).map(|m| m.timestamp))
    }

    fn hash_on_chain_at_height(
        &self,
        chain_tip: &Hash,
        target_height: u64,
    ) -> Result<Option<Hash>, ConsensusError> {
        let tip_meta = self.get_meta(chain_tip).ok_or(ConsensusError::Orphan)?;
        if target_height > tip_meta.height {
            return Ok(None);
        }
        let mut cursor = *chain_tip;
        let mut h = tip_meta.height;
        while h > target_height {
            let block = self
                .backend
                .get_block(&cursor)?
                .ok_or(ConsensusError::Storage("missing block".into()))?;
            cursor = block.prev_hash();
            h -= 1;
        }
        Ok(Some(cursor))
    }

    /// Lowest common ancestor hash of two chains.
    pub fn common_ancestor(&self, a: &Hash, b: &Hash) -> Result<Hash, ConsensusError> {
        let mut a = *a;
        let mut b = *b;
        let mut ma = self.get_meta(&a).ok_or(ConsensusError::Orphan)?;
        let mut mb = self.get_meta(&b).ok_or(ConsensusError::Orphan)?;
        while ma.height > mb.height {
            let block = self
                .backend
                .get_block(&a)?
                .ok_or(ConsensusError::Storage("missing block".into()))?;
            a = block.prev_hash();
            ma = self.get_meta(&a).ok_or(ConsensusError::Orphan)?;
        }
        while mb.height > ma.height {
            let block = self
                .backend
                .get_block(&b)?
                .ok_or(ConsensusError::Storage("missing block".into()))?;
            b = block.prev_hash();
            mb = self.get_meta(&b).ok_or(ConsensusError::Orphan)?;
        }
        while a != b {
            if ma.height == 0 || mb.height == 0 {
                return Err(ConsensusError::NoCommonAncestor);
            }
            let ba = self
                .backend
                .get_block(&a)?
                .ok_or(ConsensusError::Storage("missing block".into()))?;
            let bb = self
                .backend
                .get_block(&b)?
                .ok_or(ConsensusError::Storage("missing block".into()))?;
            a = ba.prev_hash();
            b = bb.prev_hash();
            ma = self.get_meta(&a).ok_or(ConsensusError::Orphan)?;
            mb = self.get_meta(&b).ok_or(ConsensusError::Orphan)?;
        }
        Ok(a)
    }

    /// Blocks from `ancestor` (exclusive) to `descendant` (inclusive) in ascending height order.
    pub fn chain_between(
        &self,
        ancestor: &Hash,
        descendant: &Hash,
    ) -> Result<Vec<(u64, Hash)>, ConsensusError> {
        let mut path = Vec::new();
        let mut cursor = *descendant;
        loop {
            if cursor == *ancestor {
                break;
            }
            let meta = self.get_meta(&cursor).ok_or(ConsensusError::Orphan)?;
            path.push((meta.height, cursor));
            if meta.height == 0 {
                return Err(ConsensusError::NoCommonAncestor);
            }
            let block = self
                .backend
                .get_block(&cursor)?
                .ok_or(ConsensusError::Storage("missing block".into()))?;
            cursor = block.prev_hash();
        }
        path.reverse();
        Ok(path)
    }

    /// Reconstruct the UTXO set as it was at `chain_tip` (which may be on a side branch).
    pub fn utxo_state_at(
        &self,
        chain_tip: &Hash,
    ) -> Result<HashMap<UtxoKey, Utxo>, ConsensusError> {
        let active_tip = self.tip();
        let ancestor = self.common_ancestor(chain_tip, &active_tip)?;
        let mut map = self.inner.read().unwrap().utxos.clone();
        let old_branch = self.chain_between(&ancestor, &active_tip)?;
        for (_, old_hash) in old_branch.iter().rev() {
            let undo = self
                .backend
                .get_undo(old_hash)?
                .ok_or(ConsensusError::Storage("missing undo".into()))?;
            apply_undo_to_map(&mut map, &undo);
        }
        let new_branch = self.chain_between(&ancestor, chain_tip)?;
        for (h, new_hash) in &new_branch {
            let block = self
                .backend
                .get_block(new_hash)?
                .ok_or(ConsensusError::Storage("missing block".into()))?;
            let undo = self
                .backend
                .get_undo(new_hash)?
                .ok_or(ConsensusError::Storage("missing undo".into()))?;
            apply_block_forward(&mut map, &undo, &block, *h);
        }
        Ok(map)
    }
}

/// Undo a block's effect on a UTXO map (restore spent outputs, delete created outputs).
pub fn apply_undo_to_map(map: &mut HashMap<UtxoKey, Utxo>, undo: &BlockUndo) {
    for (key, utxo) in &undo.spent {
        map.insert(*key, utxo.clone());
    }
    for key in &undo.added {
        map.remove(key);
    }
}

/// Apply a stored block's effect on a UTXO map (delete spent outputs, create new outputs).
pub fn apply_block_forward(
    map: &mut HashMap<UtxoKey, Utxo>,
    undo: &BlockUndo,
    block: &Block,
    height: u64,
) {
    // Insert all created outputs first, then remove every consumed output, including outputs
    // that were created and spent by the same block (intra-block spends).
    for (key, utxo) in added_utxos_from_block(block, height) {
        map.insert(key, utxo);
    }
    for (key, _) in &undo.spent {
        map.remove(key);
    }
}

fn apply_delta(map: &mut HashMap<UtxoKey, Utxo>, delta: &ValidatedBlock) {
    // Insert created outputs first, then delete spent outputs. An output created and spent
    // within the same block appears in both lists and must end up absent from the UTXO set.
    for (key, utxo) in &delta.added {
        map.insert(*key, utxo.clone());
    }
    for (key, _) in &delta.spent {
        map.remove(key);
    }
}

fn delta_ops(delta: &ValidatedBlock) -> Vec<CommitOp> {
    // Persist created outputs first, then deletes, matching in-memory `apply_delta`.
    // An output created and spent within the same block appears in both lists and must
    // end up deleted in persistent storage.
    let mut ops = Vec::with_capacity(delta.spent.len() + delta.added.len());
    for (key, utxo) in &delta.added {
        ops.push(CommitOp::PutUtxo {
            key: *key,
            utxo: utxo.clone(),
        });
    }
    for (key, _) in &delta.spent {
        ops.push(CommitOp::DeleteUtxo { key: *key });
    }
    ops
}

/// Compute minimal put/delete ops transforming `current` into `target`.
fn utxo_diff_ops(
    current: &HashMap<UtxoKey, Utxo>,
    target: &HashMap<UtxoKey, Utxo>,
) -> Vec<CommitOp> {
    let mut ops = Vec::new();
    for (key, utxo) in target {
        if current.get(key) != Some(utxo) {
            ops.push(CommitOp::PutUtxo {
                key: *key,
                utxo: utxo.clone(),
            });
        }
    }
    for key in current.keys() {
        if !target.contains_key(key) {
            ops.push(CommitOp::DeleteUtxo { key: *key });
        }
    }
    ops
}

/// Rebuild UTXOs added by a stored block (used when replaying a branch).
pub fn added_utxos_from_block(block: &Block, height: u64) -> Vec<(UtxoKey, Utxo)> {
    let mut out = Vec::new();
    for tx in &block.transactions {
        let tx_hash = tx.tx_hash();
        for (i, o) in tx.outputs.iter().enumerate() {
            out.push((
                (tx_hash, i as u32),
                Utxo {
                    value: o.value,
                    pubkey_hash: o.pubkey_hash,
                    created_height: height,
                    is_coinbase: tx.is_coinbase(),
                },
            ));
        }
    }
    out
}
