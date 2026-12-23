//! Bounded, fee-prioritized unconfirmed transaction pool.
//!
//! Every candidate is checked with the exact same `validate_transaction` function used by block
//! consensus, against a view combining confirmed chain UTXOs and unconfirmed mempool outputs.
//! No transaction enters the pool without a valid ML-DSA-65 signature, mature inputs, and
//! non-negative fee. Double-spends within the pool or against the chain are rejected.

use qrypt_consensus::UtxoKey;
use qrypt_core::amount::MAX_SUPPLY;
use qrypt_core::block::Block;
use qrypt_core::params::Params;
use qrypt_core::transaction::{Transaction, Utxo};
use qrypt_core::{Hash, sha3_256};
use qrypt_transaction::{TxError, UtxoView, validate_transaction, validate_transaction_structure};
use std::collections::{HashMap, HashSet};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MempoolConfig {
    pub max_txs: usize,
    pub max_bytes: usize,
    /// Minimum fee per 1,000 serialized bytes, in integer base units.
    pub min_fee_per_kb: u64,
    pub max_ancestors: usize,
    pub max_descendants: usize,
}

impl Default for MempoolConfig {
    fn default() -> Self {
        Self {
            max_txs: 20_000,
            max_bytes: 32 * 1024 * 1024,
            min_fee_per_kb: 1_000, // 0.00001 QRT / kB
            max_ancestors: 25,
            max_descendants: 50,
        }
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MempoolError {
    #[error("transaction already in mempool")]
    Duplicate,
    #[error("transaction too large: {0} bytes")]
    TooLarge(usize),
    #[error("fee rate below minimum: {fee} for {size} bytes")]
    LowFee { fee: u64, size: usize },
    #[error("too many unconfirmed ancestors ({0})")]
    TooManyAncestors(usize),
    #[error("too many unconfirmed descendants ({0})")]
    TooManyDescendants(usize),
    #[error("transaction validation failed: {0}")]
    Invalid(#[from] TxError),
    #[error("conflicts with an unconfirmed transaction spending ({0:?}, {1})")]
    Conflict(Hash, u32),
    #[error("mempool is full and candidate cannot evict lower-priority transactions")]
    Full,
    #[error("coinbase transactions are not allowed in the mempool")]
    Coinbase,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MempoolEntry {
    pub tx: Transaction,
    pub hash: Hash,
    /// Total fee in base units, computed by `validate_transaction`.
    pub fee: u64,
    /// Canonical serialized size in bytes.
    pub size: usize,
}

impl MempoolEntry {
    /// Integer fee rate: fee * 1_000_000 / size (fee per megabyte, no floats).
    pub fn fee_rate(&self) -> u128 {
        (self.fee as u128).saturating_mul(1_000_000) / (self.size.max(1) as u128)
    }

    /// Integer fee per 1,000 serialized bytes (rounded down).
    pub fn fee_per_kb(&self) -> u64 {
        ((self.fee as u128).saturating_mul(1_000) / (self.size.max(1) as u128)) as u64
    }
}

/// Read-only view over confirmed UTXOs plus outputs created by unconfirmed mempool transactions.
struct MempoolUtxoView<'a, V: UtxoView> {
    chain: &'a V,
    entries: &'a HashMap<Hash, MempoolEntry>,
    spent_by: &'a HashMap<UtxoKey, Hash>,
    next_height: u64,
}

impl<V: UtxoView> UtxoView for MempoolUtxoView<'_, V> {
    fn utxo(&self, prev_tx: &Hash, prev_out: u32) -> Option<Utxo> {
        let key = (*prev_tx, prev_out);
        if self.spent_by.contains_key(&key) {
            return None; // already spent by an in-pool transaction
        }
        if let Some(parent) = self.entries.get(prev_tx)
            && let Some(out) = parent.tx.outputs.get(prev_out as usize)
        {
            return Some(Utxo {
                value: out.value,
                pubkey_hash: out.pubkey_hash,
                created_height: self.next_height,
                is_coinbase: false,
            });
        }
        self.chain.utxo(prev_tx, prev_out)
    }
}

pub struct Mempool {
    params: Params,
    genesis_hash: Hash,
    config: MempoolConfig,
    entries: HashMap<Hash, MempoolEntry>,
    /// Outpoint -> hash of the in-pool transaction that spends it.
    spent_by: HashMap<UtxoKey, Hash>,
    total_bytes: usize,
    seq: u64,
}

impl Mempool {
    pub fn new(params: Params, genesis_hash: Hash, config: MempoolConfig) -> Self {
        Self {
            params,
            genesis_hash,
            config,
            entries: HashMap::new(),
            spent_by: HashMap::new(),
            total_bytes: 0,
            seq: 0,
        }
    }

    pub fn config(&self) -> &MempoolConfig {
        &self.config
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn contains(&self, hash: &Hash) -> bool {
        self.entries.contains_key(hash)
    }

    pub fn get(&self, hash: &Hash) -> Option<&MempoolEntry> {
        self.entries.get(hash)
    }

    /// Entries ordered by descending ancestor-package fee rate, then hash for determinism.
    pub fn entries(&self) -> Vec<&MempoolEntry> {
        let mut list: Vec<&MempoolEntry> = self.entries.values().collect();
        list.sort_by(|a, b| {
            b.fee_rate()
                .cmp(&a.fee_rate())
                .then_with(|| a.hash.cmp(&b.hash))
        });
        list
    }

    /// Integer estimated fee per 1,000 bytes (median of current entries, or config minimum).
    pub fn estimated_fee_per_kb(&self) -> u64 {
        if self.entries.is_empty() {
            return self.config.min_fee_per_kb;
        }
        let mut rates: Vec<u64> = self
            .entries
            .values()
            .map(MempoolEntry::fee_per_kb)
            .collect();
        rates.sort_unstable();
        rates[rates.len() / 2]
    }

    /// Full canonical transaction snapshot for disk persistence.
    pub fn snapshot_txs(&self) -> Vec<Transaction> {
        self.entries().into_iter().map(|e| e.tx.clone()).collect()
    }

    /// Restore persisted transactions, validating each against `chain_view`.
    /// Returns the number of transactions restored.
    pub fn load_txs<V: UtxoView>(
        &mut self,
        txs: Vec<Transaction>,
        chain_view: &V,
        next_height: u64,
    ) -> usize {
        let mut restored = 0;
        for tx in txs {
            if self.accept(tx.clone(), chain_view, next_height).is_ok() {
                restored += 1;
            }
        }
        restored
    }

    /// Validate and insert a transaction. `next_height` is the height of the next block to be
    /// mined (used for coinbase maturity checks).
    pub fn accept<V: UtxoView>(
        &mut self,
        tx: Transaction,
        chain_view: &V,
        next_height: u64,
    ) -> Result<(), MempoolError> {
        if tx.is_coinbase() {
            return Err(MempoolError::Coinbase);
        }
        let size = tx.to_bytes().len();
        if size > self.params.max_block_size {
            return Err(MempoolError::TooLarge(size));
        }
        let hash = tx.tx_hash();
        if self.entries.contains_key(&hash) {
            return Err(MempoolError::Duplicate);
        }
        validate_transaction_structure(&tx, &self.params)?;
        for input in &tx.inputs {
            if self.spent_by.contains_key(&(input.prev_tx, input.prev_out)) {
                return Err(MempoolError::Conflict(input.prev_tx, input.prev_out));
            }
        }

        let view = MempoolUtxoView {
            chain: chain_view,
            entries: &self.entries,
            spent_by: &self.spent_by,
            next_height,
        };
        let fee =
            validate_transaction(&tx, &view, next_height, &self.params, self.genesis_hash)?.units();
        if ((fee as u128).saturating_mul(1_000) / (size.max(1) as u128))
            < self.config.min_fee_per_kb as u128
        {
            return Err(MempoolError::LowFee { fee, size });
        }

        let entry = MempoolEntry {
            tx,
            hash,
            fee,
            size,
        };
        let ancestors = self.ancestor_set(&entry);
        if ancestors.len() > self.config.max_ancestors {
            return Err(MempoolError::TooManyAncestors(ancestors.len()));
        }
        let descendants = self.descendant_set(&hash);
        if descendants.len() > self.config.max_descendants {
            return Err(MempoolError::TooManyDescendants(descendants.len()));
        }

        if entry.size > self.config.max_bytes {
            return Err(MempoolError::Full);
        }
        let candidate_rate = self.package_rate(&entry, &ancestors);
        // Plan evictions before mutating the pool so a failed `Full` never leaves the
        // pool partially evicted. Only leaf entries (no remaining in-pool descendants)
        // that are not ancestors of the candidate may be evicted.
        let mut to_evict: Vec<Hash> = Vec::new();
        let mut planned_removed: HashSet<Hash> = HashSet::new();
        let mut remaining_bytes = self.total_bytes;
        let mut remaining_count = self.entries.len();
        while remaining_bytes + entry.size > self.config.max_bytes
            || remaining_count + 1 > self.config.max_txs
        {
            let mut worst: Option<&MempoolEntry> = None;
            for existing in self.entries.values() {
                if ancestors.contains(&existing.hash) || planned_removed.contains(&existing.hash) {
                    continue;
                }
                let has_remaining_descendant = self
                    .descendant_set(&existing.hash)
                    .iter()
                    .any(|h| !planned_removed.contains(h));
                if has_remaining_descendant {
                    continue;
                }
                let worse = match worst {
                    None => true,
                    Some(current) => {
                        existing.fee_rate() < current.fee_rate()
                            || (existing.fee_rate() == current.fee_rate()
                                && existing.hash > current.hash)
                    }
                };
                if worse {
                    worst = Some(existing);
                }
            }
            let Some(worst) = worst else {
                return Err(MempoolError::Full);
            };
            if worst.fee_rate() >= candidate_rate {
                return Err(MempoolError::Full);
            }
            planned_removed.insert(worst.hash);
            to_evict.push(worst.hash);
            remaining_bytes -= worst.size;
            remaining_count -= 1;
        }
        for hash in to_evict {
            self.remove_internal(&hash);
        }

        for input in &entry.tx.inputs {
            self.spent_by.insert((input.prev_tx, input.prev_out), hash);
        }
        self.total_bytes += entry.size;
        self.seq += 1;
        self.entries.insert(hash, entry);
        Ok(())
    }

    /// Remove one transaction and all of its unconfirmed descendants.
    pub fn remove(&mut self, hash: &Hash) -> Option<MempoolEntry> {
        let entry = self.entries.get(hash)?.clone();
        let mut to_remove = self.descendant_set(hash);
        to_remove.insert(*hash);
        for h in to_remove {
            self.remove_internal(&h);
        }
        Some(entry)
    }

    /// Called after a new block connects: drop confirmed transactions and revalidate the rest.
    pub fn remove_confirmed<V: UtxoView>(
        &mut self,
        block: &Block,
        chain_view: &V,
        next_height: u64,
    ) {
        for tx in &block.transactions {
            let h = tx.tx_hash();
            if self.entries.contains_key(&h) {
                self.remove_internal(&h);
            }
        }
        self.reconcile(chain_view, next_height);
    }

    /// Revalidate every entry against the current chain state (e.g. after a reorg) and drop
    /// transactions that have become invalid, including cascading descendants.
    pub fn reconcile<V: UtxoView>(&mut self, chain_view: &V, next_height: u64) {
        let candidates: Vec<Transaction> = self.snapshot_txs();
        self.clear();
        for tx in candidates {
            let _ = self.accept(tx, chain_view, next_height);
        }
    }

    /// Select a valid, fee-prioritized topological package for the next block.
    /// Returns transactions in dependency order (parents before children), never including
    /// conflicts, and respecting `max_bytes` and `max_txs`.
    pub fn select_for_block<V: UtxoView>(
        &self,
        chain_view: &V,
        next_height: u64,
        max_bytes: usize,
        max_txs: usize,
    ) -> Vec<Transaction> {
        let mut chosen: HashSet<Hash> = HashSet::new();
        let mut ordered: Vec<Hash> = Vec::new();
        let mut used_bytes = 0usize;
        let mut available: Vec<Hash> = self.entries.keys().copied().collect();
        available.sort_by(|a, b| {
            let ea = &self.entries[a];
            let eb = &self.entries[b];
            eb.fee_rate().cmp(&ea.fee_rate()).then_with(|| a.cmp(b))
        });

        // Repeatedly pick the highest ancestor-package fee rate among remaining candidates.
        loop {
            let mut best: Option<(u128, Hash)> = None;
            for &h in &available {
                if chosen.contains(&h) {
                    continue;
                }
                let entry = &self.entries[&h];
                let mut pkg = self.ancestor_set(entry);
                pkg.insert(h);
                let pkg_bytes: usize = pkg.iter().map(|x| self.entries[x].size).sum();
                if pkg.len() + chosen.len() > max_txs || pkg_bytes + used_bytes > max_bytes {
                    continue;
                }
                let rate = self.package_rate(entry, &pkg);
                let better = match &best {
                    None => true,
                    Some((brate, bhash)) => rate > *brate || (rate == *brate && h < *bhash),
                };
                if better {
                    best = Some((rate, h));
                }
            }
            let Some((_, seed)) = best else { break };
            let mut pkg = self.ancestor_set(&self.entries[&seed]);
            pkg.insert(seed);
            let mut pkg_list: Vec<Hash> = pkg.into_iter().collect();
            // Topological sort by ancestor count within the package.
            pkg_list.sort_by_key(|h| (self.ancestor_set(&self.entries[h]).len(), *h));
            for h in pkg_list {
                if chosen.contains(&h) {
                    continue;
                }
                let entry = &self.entries[&h];
                let valid = {
                    let view = TemplateUtxoView {
                        chain: chain_view,
                        mempool: self,
                        chosen: &chosen,
                        next_height,
                    };
                    validate_transaction(
                        &entry.tx,
                        &view,
                        next_height,
                        &self.params,
                        self.genesis_hash,
                    )
                    .is_ok()
                };
                if !valid {
                    continue;
                }
                chosen.insert(h);
                ordered.push(h);
                used_bytes += entry.size;
            }
        }
        ordered
            .into_iter()
            .map(|h| self.entries[&h].tx.clone())
            .collect()
    }

    fn ancestor_set(&self, entry: &MempoolEntry) -> HashSet<Hash> {
        let mut out = HashSet::new();
        let mut stack: Vec<Hash> = entry.tx.inputs.iter().map(|i| i.prev_tx).collect();
        while let Some(h) = stack.pop() {
            if h == entry.hash || !out.insert(h) {
                continue;
            }
            if let Some(parent) = self.entries.get(&h) {
                for input in &parent.tx.inputs {
                    stack.push(input.prev_tx);
                }
            }
        }
        out.retain(|h| self.entries.contains_key(h));
        out
    }

    fn descendant_set(&self, hash: &Hash) -> HashSet<Hash> {
        let mut out = HashSet::new();
        let mut stack = vec![*hash];
        while let Some(cur) = stack.pop() {
            for (h, entry) in &self.entries {
                if out.contains(h) || *h == *hash {
                    continue;
                }
                if entry.tx.inputs.iter().any(|i| i.prev_tx == cur) && out.insert(*h) {
                    stack.push(*h);
                }
            }
        }
        out
    }

    fn package_rate(&self, entry: &MempoolEntry, pkg: &HashSet<Hash>) -> u128 {
        let fee = entry.fee as u128
            + pkg
                .iter()
                .map(|h| self.entries[h].fee as u128)
                .sum::<u128>();
        let size = entry.size as u128
            + pkg
                .iter()
                .map(|h| self.entries[h].size as u128)
                .sum::<u128>();
        fee.saturating_mul(1_000_000) / size.max(1)
    }

    fn remove_internal(&mut self, hash: &Hash) {
        if let Some(entry) = self.entries.remove(hash) {
            self.total_bytes = self.total_bytes.saturating_sub(entry.size);
            for input in &entry.tx.inputs {
                let key = (input.prev_tx, input.prev_out);
                if self.spent_by.get(&key) == Some(hash) {
                    self.spent_by.remove(&key);
                }
            }
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.spent_by.clear();
        self.total_bytes = 0;
    }
}

/// View used while assembling a candidate block template: confirmed UTXOs plus already-selected
/// template transactions.
struct TemplateUtxoView<'a, V: UtxoView> {
    chain: &'a V,
    mempool: &'a Mempool,
    chosen: &'a HashSet<Hash>,
    next_height: u64,
}

impl<V: UtxoView> UtxoView for TemplateUtxoView<'_, V> {
    fn utxo(&self, prev_tx: &Hash, prev_out: u32) -> Option<Utxo> {
        if let Some(entry) = self.mempool.entries.get(prev_tx)
            && self.chosen.contains(prev_tx)
        {
            let out = entry.tx.outputs.get(prev_out as usize)?;
            return Some(Utxo {
                value: out.value,
                pubkey_hash: out.pubkey_hash,
                created_height: self.next_height,
                is_coinbase: false,
            });
        }
        // An outpoint spent by a chosen transaction is no longer available.
        for h in self.chosen {
            if let Some(entry) = self.mempool.entries.get(h)
                && entry
                    .tx
                    .inputs
                    .iter()
                    .any(|i| i.prev_tx == *prev_tx && i.prev_out == prev_out)
            {
                return None;
            }
        }
        self.chain.utxo(prev_tx, prev_out)
    }
}

/// Compute the total fee of a selected transaction package against `chain_view`.
pub fn package_fee<V: UtxoView>(
    txs: &[Transaction],
    chain_view: &V,
    next_height: u64,
    params: &Params,
    genesis_hash: Hash,
) -> Result<u64, TxError> {
    let mut working: HashMap<UtxoKey, Utxo> = HashMap::new();
    let mut seen = HashSet::new();
    let mut total = 0u64;
    for tx in txs {
        let th = tx.tx_hash();
        if !seen.insert(th) {
            return Err(TxError::DuplicateInput([0u8; 32], 0));
        }
        if tx.total_output()?.units() > MAX_SUPPLY {
            return Err(TxError::OutputExceedsSupply);
        }
        let view = WorkingView {
            chain: chain_view,
            working: &working,
        };
        let fee = validate_transaction(tx, &view, next_height, params, genesis_hash)?.units();
        for input in &tx.inputs {
            working.remove(&(input.prev_tx, input.prev_out));
        }
        for (i, out) in tx.outputs.iter().enumerate() {
            working.insert(
                (th, i as u32),
                Utxo {
                    value: out.value,
                    pubkey_hash: out.pubkey_hash,
                    created_height: next_height,
                    is_coinbase: false,
                },
            );
        }
        total = total
            .checked_add(fee)
            .ok_or(TxError::Amount(qrypt_core::amount::AmountError::Overflow))?;
    }
    Ok(total)
}

struct WorkingView<'a, V: UtxoView> {
    chain: &'a V,
    working: &'a HashMap<UtxoKey, Utxo>,
}

impl<V: UtxoView> UtxoView for WorkingView<'_, V> {
    fn utxo(&self, prev_tx: &Hash, prev_out: u32) -> Option<Utxo> {
        self.working
            .get(&(*prev_tx, prev_out))
            .cloned()
            .or_else(|| self.chain.utxo(prev_tx, prev_out))
    }
}

/// Deterministic UTXO map convenient for tests and node adapters.
#[derive(Debug, Default, Clone)]
pub struct MapUtxoView(pub HashMap<UtxoKey, Utxo>);

impl UtxoView for MapUtxoView {
    fn utxo(&self, prev_tx: &Hash, prev_out: u32) -> Option<Utxo> {
        self.0.get(&(*prev_tx, prev_out)).cloned()
    }
}

/// Derive a UTXO key from an outpoint.
pub fn key(prev_tx: &Hash, prev_out: u32) -> UtxoKey {
    (*prev_tx, prev_out)
}

/// Utility: deterministic owner hash for a given public key.
pub fn owner_hash(pubkey: &[u8]) -> Hash {
    sha3_256(pubkey)
}

#[cfg(test)]
mod tests {
    use super::*;
    use qrypt_core::amount::{Amount, COIN};
    use qrypt_core::genesis::genesis_block;
    use qrypt_core::transaction::{TransactionInput, TransactionOutput};
    use qrypt_crypto::keys::KeyPair;
    use qrypt_transaction::sign_transaction;

    struct Fixture {
        params: Params,
        genesis_hash: Hash,
        kp: KeyPair,
        view: MapUtxoView,
        funding: Hash,
    }

    impl Fixture {
        fn new() -> Self {
            let params = Params::regtest();
            let genesis_hash = genesis_block(&params).hash;
            let kp = KeyPair::generate();
            let owner = sha3_256(kp.public_key());
            let funding = [0x42u8; 32];
            let mut view = MapUtxoView::default();
            for i in 0..6u32 {
                view.0.insert(
                    (funding, i),
                    Utxo {
                        value: Amount(10 * COIN),
                        pubkey_hash: owner,
                        created_height: 0,
                        is_coinbase: false,
                    },
                );
            }
            Self {
                params,
                genesis_hash,
                kp,
                view,
                funding,
            }
        }

        fn tx(&self, prev: (Hash, u32), out_value: u64, dest: Hash) -> Transaction {
            let mut tx = Transaction {
                version: 1,
                inputs: vec![TransactionInput {
                    prev_tx: prev.0,
                    prev_out: prev.1,
                    coinbase_height: None,
                }],
                outputs: vec![TransactionOutput {
                    value: Amount(out_value),
                    pubkey_hash: dest,
                }],
                lock_time: 0,
                public_key: Vec::new(),
                signature: Vec::new(),
            };
            sign_transaction(&mut tx, &self.kp, self.params.network, self.genesis_hash).unwrap();
            tx
        }
    }

    #[test]
    fn accepts_valid_tx_rejects_duplicates_and_conflicts() {
        let f = Fixture::new();
        let mut pool = Mempool::new(f.params.clone(), f.genesis_hash, MempoolConfig::default());
        let tx = f.tx((f.funding, 0), 9 * COIN, [1u8; 32]);
        let h = tx.tx_hash();
        pool.accept(tx.clone(), &f.view, 1).unwrap();
        assert_eq!(pool.len(), 1);
        assert_eq!(pool.get(&h).unwrap().fee, COIN);
        assert_eq!(pool.accept(tx, &f.view, 1), Err(MempoolError::Duplicate));

        // Another transaction spending the same UTXO is a double-spend.
        let conflict = f.tx((f.funding, 0), 8 * COIN, [2u8; 32]);
        assert_eq!(
            pool.accept(conflict, &f.view, 1),
            Err(MempoolError::Conflict(f.funding, 0))
        );

        // Missing UTXO / bad signature / low fee are all rejected.
        let mut missing = f.tx(([9u8; 32], 0), 9 * COIN, [1u8; 32]);
        sign_transaction(&mut missing, &f.kp, f.params.network, f.genesis_hash).unwrap();
        assert!(matches!(
            pool.accept(missing, &f.view, 1),
            Err(MempoolError::Invalid(TxError::MissingUtxo(..)))
        ));
        let low = f.tx((f.funding, 1), 10 * COIN, [1u8; 32]);
        let low_size = low.to_bytes().len();
        assert_eq!(
            pool.accept(low, &f.view, 1),
            Err(MempoolError::LowFee {
                fee: 0,
                size: low_size
            })
        );
    }

    #[test]
    fn handles_children_and_topological_block_selection() {
        let f = Fixture::new();
        let mut pool = Mempool::new(f.params.clone(), f.genesis_hash, MempoolConfig::default());
        // Low-fee parent, high-fee child spending parent's output: package-aware ordering.
        let parent = f.tx(
            (f.funding, 0),
            10 * COIN - 6_000,
            sha3_256(f.kp.public_key()),
        );
        let child = f.tx((parent.tx_hash(), 0), 9 * COIN - 50_000, [2u8; 32]);
        let high = f.tx((f.funding, 1), 8 * COIN - 200_000, [3u8; 32]);
        pool.accept(parent.clone(), &f.view, 1).unwrap();
        pool.accept(child.clone(), &f.view, 1).unwrap();
        pool.accept(high.clone(), &f.view, 1).unwrap();
        assert_eq!(pool.len(), 3);

        let selected = pool.select_for_block(&f.view, 1, f.params.max_block_size, 100);
        assert_eq!(selected.len(), 3);
        let pos = |h: Hash| selected.iter().position(|t| t.tx_hash() == h).unwrap();
        assert!(
            pos(parent.tx_hash()) < pos(child.tx_hash()),
            "parent must precede child"
        );
        assert_eq!(
            package_fee(&selected, &f.view, 1, &f.params, f.genesis_hash).unwrap(),
            300_250_000
        );
    }

    #[test]
    fn evicts_lowest_fee_when_full_and_respects_limits() {
        let f = Fixture::new();
        let config = MempoolConfig {
            max_txs: 2,
            ..MempoolConfig::default()
        };
        let mut pool = Mempool::new(f.params.clone(), f.genesis_hash, config);
        let a = f.tx((f.funding, 0), 10 * COIN - 10_000, [1u8; 32]); // fee 10_000
        let b = f.tx((f.funding, 1), 10 * COIN - 10_000_000, [2u8; 32]); // fee 10_000_000
        let c = f.tx((f.funding, 2), 10 * COIN - 100_000_000, [3u8; 32]); // fee 100_000_000
        pool.accept(a.clone(), &f.view, 1).unwrap();
        pool.accept(b.clone(), &f.view, 1).unwrap();
        assert_eq!(pool.len(), 2);
        assert!(pool.contains(&a.tx_hash()));

        pool.accept(c.clone(), &f.view, 1).unwrap();
        assert!(
            !pool.contains(&a.tx_hash()),
            "lowest-fee entry must be evicted"
        );
        assert!(pool.contains(&b.tx_hash()));
        assert!(pool.contains(&c.tx_hash()));
        assert_eq!(pool.len(), 2);
        assert_eq!(
            pool.total_bytes(),
            pool.entries().iter().map(|e| e.size).sum::<usize>()
        );
    }

    #[test]
    fn rejects_immature_coinbase_and_reconciles_after_chain_change() {
        let f = Fixture::new();
        let mut view = f.view.clone();
        view.0.insert(
            (f.funding, 0),
            Utxo {
                value: Amount(10 * COIN),
                pubkey_hash: sha3_256(f.kp.public_key()),
                created_height: 10,
                is_coinbase: true,
            },
        );
        let mut pool = Mempool::new(f.params.clone(), f.genesis_hash, MempoolConfig::default());
        let tx = f.tx((f.funding, 0), 9 * COIN, [1u8; 32]);
        assert_eq!(
            pool.accept(tx.clone(), &view, 15),
            Err(MempoolError::Invalid(TxError::ImmatureCoinbase))
        );
        pool.accept(tx.clone(), &view, 20).unwrap();
        assert_eq!(pool.len(), 1);

        // Chain switch: UTXO no longer exists -> reconcile evicts it.
        let empty = MapUtxoView::default();
        pool.reconcile(&empty, 21);
        assert!(pool.is_empty());
        assert_eq!(pool.total_bytes(), 0);
    }

    #[test]
    fn forbids_coinbase_and_cycles() {
        let f = Fixture::new();
        let mut pool = Mempool::new(f.params.clone(), f.genesis_hash, MempoolConfig::default());
        let cb = qrypt_core::transaction::make_coinbase(1, Amount(50 * COIN), [1u8; 32], [0u8; 32]);
        assert_eq!(pool.accept(cb, &f.view, 1), Err(MempoolError::Coinbase));

        // A self-referential input cannot resolve to any UTXO.
        let child = f.tx((f.funding, 0), 9 * COIN, [1u8; 32]);
        let mut cycle = child.clone();
        cycle.inputs[0].prev_tx = child.tx_hash();
        cycle.inputs[0].prev_out = 0;
        sign_transaction(&mut cycle, &f.kp, f.params.network, f.genesis_hash).unwrap();
        assert!(matches!(
            pool.accept(cycle, &f.view, 1),
            Err(MempoolError::Invalid(TxError::MissingUtxo(..)))
        ));
    }

    #[test]
    fn failed_eviction_leaves_pool_completely_unchanged() {
        let f = Fixture::new();
        let config = MempoolConfig {
            max_txs: 2,
            ..MempoolConfig::default()
        };
        let mut pool = Mempool::new(f.params.clone(), f.genesis_hash, config);
        let a = f.tx((f.funding, 0), 10 * COIN - 10_000, [1u8; 32]);
        let b = f.tx((f.funding, 1), 10 * COIN - 10_000_000, [2u8; 32]);
        pool.accept(a.clone(), &f.view, 1).unwrap();
        pool.accept(b.clone(), &f.view, 1).unwrap();
        // Candidate rate is below every existing entry (10_000 fee is the lowest) but still
        // above the minimum fee rate so the rejection comes from capacity, not LowFee.
        let cheap = f.tx((f.funding, 2), 10 * COIN - 6_000, [3u8; 32]);
        assert_eq!(pool.accept(cheap, &f.view, 1), Err(MempoolError::Full));
        assert_eq!(pool.len(), 2);
        assert!(pool.contains(&a.tx_hash()));
        assert!(pool.contains(&b.tx_hash()));
        let total: usize = pool.entries().iter().map(|e| e.size).sum();
        assert_eq!(pool.total_bytes(), total);
    }

    #[test]
    fn respects_byte_limit_and_evicts_but_never_an_ancestor_of_candidate() {
        let f = Fixture::new();
        let sample = f.tx((f.funding, 0), 10 * COIN - 10_000, [1u8; 32]);
        let tx_size = sample.to_bytes().len();
        let config = MempoolConfig {
            max_txs: 100,
            max_bytes: tx_size * 2,
            ..MempoolConfig::default()
        };
        let mut pool = Mempool::new(f.params.clone(), f.genesis_hash, config);
        let a = sample;
        let b = f.tx((f.funding, 1), 10 * COIN - 10_000_000, [2u8; 32]);
        pool.accept(a.clone(), &f.view, 1).unwrap();
        pool.accept(b.clone(), &f.view, 1).unwrap();
        let c = f.tx((f.funding, 2), 10 * COIN - 100_000_000, [3u8; 32]);
        pool.accept(c.clone(), &f.view, 1).unwrap();
        assert!(!pool.contains(&a.tx_hash()));
        assert!(pool.contains(&b.tx_hash()));
        assert!(pool.contains(&c.tx_hash()));
        assert!(pool.total_bytes() <= pool.config().max_bytes);

        // A child whose low-fee parent is the only evictable-looking entry must not cause the
        // parent to be evicted (that would orphan the child and mutate the pool into
        // inconsistency). With room for only 1.5 transactions, accepting the child of the
        // sole entry must fail and leave the pool untouched.
        let owner = sha3_256(f.kp.public_key());
        let low = f.tx((f.funding, 3), 10 * COIN - 20_000, owner);
        let mut pool = Mempool::new(
            f.params.clone(),
            f.genesis_hash,
            MempoolConfig {
                max_bytes: tx_size + tx_size / 2,
                ..pool.config().clone()
            },
        );
        pool.accept(low.clone(), &f.view, 1).unwrap();
        let child = f.tx((low.tx_hash(), 0), 9 * COIN - 90_000_000, [5u8; 32]);
        let res = pool.accept(child, &f.view, 1);
        assert_eq!(res, Err(MempoolError::Full));
        assert!(pool.contains(&low.tx_hash()));
        assert_eq!(pool.len(), 1);
        assert_eq!(pool.total_bytes(), low.to_bytes().len());
    }
}
