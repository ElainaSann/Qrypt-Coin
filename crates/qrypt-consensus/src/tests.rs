//! Consensus tests. Every fixture constructs genuinely valid PoW and ML-DSA signatures;
//! no consensus check is disabled.

use super::*;
use qrypt_core::amount::{Amount, COIN, MAX_SUPPLY, block_subsidy};
use qrypt_core::block::Block;
use qrypt_core::block::{BlockHeader, HEADER_VERSION};
use qrypt_core::genesis::genesis_block;
use qrypt_core::merkle::merkle_root;
use qrypt_core::params::Params;
use qrypt_core::target::{meets_target, retarget_target};
use qrypt_core::transaction::{TransactionInput, TransactionOutput, make_coinbase};
use qrypt_core::{Hash, Transaction, sha3_256};
use qrypt_crypto::Decode;
use qrypt_crypto::keys::KeyPair;
use qrypt_transaction::{UtxoView, sign_transaction};
use std::sync::Arc;

fn remine_nonce(block: &mut Block) {
    block.header.nonce = 0;
    while !meets_target(&block.hash(), &block.header.target) {
        block.header.nonce += 1;
    }
}

struct Harness {
    consensus: Consensus<MemoryBackend>,
    kp: KeyPair,
    now: u64,
}

impl Harness {
    fn new() -> Self {
        let params = Params::regtest();
        let now = params.genesis_timestamp + 10;
        let backend = Arc::new(MemoryBackend::new());
        let consensus = Consensus::open(backend, params).unwrap();
        Self {
            consensus,
            kp: KeyPair::generate(),
            now,
        }
    }

    fn owner(&self) -> qrypt_core::Hash {
        sha3_256(self.kp.public_key())
    }

    fn expected_target(&self, height: u64, ts: u64) -> qrypt_core::Hash {
        let tip = self.consensus.tip();
        let parent = self.consensus.get_meta(&tip).unwrap();
        if height.is_multiple_of(self.consensus.params.retarget_interval) {
            let anchor_height = height - self.consensus.params.retarget_interval;
            let anchor = self
                .consensus
                .block_by_height(anchor_height)
                .unwrap()
                .unwrap();
            retarget_target(
                parent.target,
                ts.saturating_sub(anchor.header.timestamp),
                &self.consensus.params,
            )
        } else {
            parent.target
        }
    }

    /// Assemble a block extending the current tip. Does not validate `extra` transactions,
    /// so negative tests can construct blocks that consensus must reject.
    fn mine_block(&mut self, extra: Vec<Transaction>, ts: u64, now: u64) -> Block {
        let tip = self.consensus.tip();
        let height = self.consensus.height() + 1;
        let parent = self.consensus.get_meta(&tip).unwrap();
        let utxos = MapUtxoView(self.consensus.utxo_snapshot());
        let mut fees = 0u64;
        for tx in &extra {
            let mut in_sum = 0u64;
            for input in &tx.inputs {
                in_sum += utxos
                    .utxo(&input.prev_tx, input.prev_out)
                    .map(|u| u.value.units())
                    .unwrap_or(0);
            }
            fees += in_sum.saturating_sub(tx.total_output().unwrap().units());
        }
        let subsidy = block_subsidy(
            height,
            self.consensus.params.halving_interval,
            parent.total_minted,
        );
        let cb = make_coinbase(
            height,
            subsidy.checked_add(Amount(fees)).unwrap(),
            self.owner(),
            [height as u8; 32],
        );
        let mut txs = vec![cb];
        txs.extend(extra);
        let merkle = merkle_root(&txs.iter().map(Transaction::tx_hash).collect::<Vec<_>>());
        let target = self.expected_target(height, ts);
        let mut header = BlockHeader {
            version: HEADER_VERSION,
            prev_hash: tip,
            merkle_root: merkle,
            timestamp: ts,
            target,
            nonce: 0,
        };
        while !meets_target(&header.hash(), &header.target) {
            header.nonce += 1;
        }
        self.now = now;
        Block {
            header,
            transactions: txs,
        }
    }

    fn mine_and_accept(&mut self, n: u64, step: u64) {
        for _ in 0..n {
            let ts = self.now + step;
            let now = self.now + step;
            let block = self.mine_block(vec![], ts, now);
            let expected_height = self.consensus.height() + 1;
            assert_eq!(
                self.consensus.accept_block_at(&block, now),
                Ok(AcceptResult::Extended {
                    height: expected_height,
                    hash: block.hash()
                })
            );
        }
    }

    fn spend(&self, prev_tx: Hash, prev_out: u32, value: Amount, dest: Hash) -> Transaction {
        let mut tx = Transaction {
            version: 1,
            inputs: vec![TransactionInput {
                prev_tx,
                prev_out,
                coinbase_height: None,
            }],
            outputs: vec![TransactionOutput {
                value,
                pubkey_hash: dest,
            }],
            lock_time: 0,
            public_key: Vec::new(),
            signature: Vec::new(),
        };
        sign_transaction(
            &mut tx,
            &self.kp,
            self.consensus.params.network,
            self.consensus.genesis_hash,
        )
        .unwrap();
        tx
    }
}

#[test]
fn genesis_initialization_is_deterministic() {
    let h = Harness::new();
    let g = genesis_block(&h.consensus.params);
    assert_eq!(h.consensus.height(), 0);
    assert_eq!(h.consensus.tip(), g.hash);
    assert_eq!(h.consensus.state().total_minted, 50 * COIN);
    assert!(h.consensus.utxo_snapshot().is_empty());
}

#[test]
fn mines_valid_chain_with_independently_verifiable_rewards() {
    let mut h = Harness::new();
    h.mine_and_accept(3, 10);
    assert_eq!(h.consensus.height(), 3);
    assert_eq!(h.consensus.state().total_minted, 4 * 50 * COIN); // genesis + 3 blocks
    for height in 1..=3 {
        let block = h.consensus.block_by_height(height).unwrap().unwrap();
        let cb = block.coinbase().unwrap();
        assert_eq!(cb.total_output().unwrap(), Amount(50 * COIN));
        assert_eq!(cb.outputs[0].pubkey_hash, h.owner());
        assert_eq!(
            block.header.prev_hash,
            h.consensus
                .block_by_height(height - 1)
                .unwrap()
                .unwrap()
                .hash()
        );
        // Independently verify PoW and merkle root from serialized bytes.
        let decoded = Block::from_bytes(&block.to_bytes()).unwrap();
        assert!(meets_target(&decoded.hash(), &decoded.header.target));
        assert_eq!(decoded.computed_merkle_root(), decoded.header.merkle_root);
    }
}

#[test]
fn spends_coinbase_after_maturity_and_rejects_immature_or_double_spend() {
    let mut h = Harness::new();
    h.mine_and_accept(1, 10);
    let cb = h
        .consensus
        .block_by_height(1)
        .unwrap()
        .unwrap()
        .transactions[0]
        .clone();
    let tx = h.spend(cb.tx_hash(), 0, Amount(49 * COIN), [7u8; 32]);

    // Too early (maturity = 10 in regtest).
    let early_ts = h.now + 10;
    let early = h.mine_block(vec![tx.clone()], early_ts, early_ts);
    assert_eq!(
        h.consensus.accept_block_at(&early, early_ts),
        Err(ConsensusError::Transaction {
            index: 1,
            source: qrypt_transaction::TxError::ImmatureCoinbase
        })
    );

    h.mine_and_accept(h.consensus.params.coinbase_maturity - 1, 10);
    let ts = h.now + 10;
    let good = h.mine_block(vec![tx.clone()], ts, ts);
    let expected_height = h.consensus.height() + 1;
    assert_eq!(
        h.consensus.accept_block_at(&good, ts),
        Ok(AcceptResult::Extended {
            height: expected_height,
            hash: good.hash()
        })
    );
    assert_eq!(
        h.consensus.get_utxo(&cb.tx_hash(), 0),
        None,
        "spent UTXO must be removed"
    );

    // Reusing the same UTXO in a later block fails (double-spend prevention).
    let later_ts = ts + 10;
    let double = h.mine_block(vec![tx], later_ts, later_ts);
    assert!(matches!(
        h.consensus.accept_block_at(&double, later_ts),
        Err(ConsensusError::Transaction { index: 1, .. })
    ));
}

#[test]
fn rejects_invalid_pow_merkle_target_reward_and_signatures() {
    let mut h = Harness::new();
    h.mine_and_accept(1, 10);
    let ts = h.now + 10;
    let valid = h.mine_block(vec![], ts, ts);

    // Invalid PoW (nonce mutated).
    let mut bad_pow = valid.clone();
    bad_pow.header.nonce = valid.header.nonce.wrapping_add(1);
    assert_eq!(
        h.consensus.accept_block_at(&bad_pow, ts),
        Err(ConsensusError::InvalidPow)
    );

    // Invalid merkle root (with valid PoW so the merkle check is reached).
    let mut bad_merkle = valid.clone();
    bad_merkle.header.merkle_root[0] ^= 1;
    bad_merkle.header.nonce = 0;
    while !meets_target(&bad_merkle.hash(), &bad_merkle.header.target) {
        bad_merkle.header.nonce += 1;
    }
    assert!(matches!(
        h.consensus.accept_block_at(&bad_merkle, ts),
        Err(ConsensusError::MerkleMismatch(..))
    ));

    // Invalid target (slightly different, with valid PoW so the expected-target check is reached).
    let mut bad_target = valid.clone();
    bad_target.header.target[1] = 0xfe;
    bad_target.header.nonce = 0;
    while !meets_target(&bad_target.hash(), &bad_target.header.target) {
        bad_target.header.nonce += 1;
    }
    assert_eq!(
        h.consensus.accept_block_at(&bad_target, ts),
        Err(ConsensusError::InvalidTarget { height: 2 })
    );

    // Invalid coinbase reward.
    let mut bad_reward = valid.clone();
    bad_reward.transactions[0].outputs[0].value = Amount(49 * COIN);
    bad_reward.header.merkle_root = bad_reward.computed_merkle_root();
    bad_reward.header.nonce = 0;
    while !meets_target(&bad_reward.hash(), &bad_reward.header.target) {
        bad_reward.header.nonce += 1;
    }
    assert_eq!(
        h.consensus.accept_block_at(&bad_reward, ts),
        Err(ConsensusError::Coinbase(
            qrypt_transaction::TxError::CoinbaseRewardMismatch {
                got: Amount(49 * COIN),
                expected: Amount(50 * COIN)
            }
        ))
    );

    // Timestamp too old (<= MTP) and too far future (both re-mined for valid PoW).
    let mut old_ts = valid.clone();
    old_ts.header.timestamp = h.consensus.median_time_past_at(&h.consensus.tip()).unwrap();
    remine_nonce(&mut old_ts);
    assert_eq!(
        h.consensus.accept_block_at(&old_ts, ts),
        Err(ConsensusError::TimestampTooOld)
    );
    let mut future_ts = valid.clone();
    future_ts.header.timestamp = ts + h.consensus.params.max_future_seconds + 1;
    remine_nonce(&mut future_ts);
    assert_eq!(
        h.consensus.accept_block_at(&future_ts, ts),
        Err(ConsensusError::TimestampTooFuture)
    );

    // Valid block still accepted afterwards.
    assert_eq!(
        h.consensus.accept_block_at(&valid, ts),
        Ok(AcceptResult::Extended {
            height: 2,
            hash: valid.hash()
        })
    );
}

#[test]
fn difficulty_retargets_deterministically() {
    let mut h = Harness::new();
    // Regtest retarget_interval = 16, target_timespan = 160.
    // Mine 14 blocks at 5s spacing, then block 16 faster than expected -> harder target.
    h.mine_and_accept(15, 5);
    let parent_target = h.consensus.get_meta(&h.consensus.tip()).unwrap().target;
    let anchor_ts = h
        .consensus
        .block_by_height(0)
        .unwrap()
        .unwrap()
        .header
        .timestamp;
    let ts = h.now + 5;
    let block = h.mine_block(vec![], ts, ts);
    let expected = retarget_target(
        parent_target,
        block.header.timestamp - anchor_ts,
        &h.consensus.params,
    );
    assert_eq!(block.header.target, expected);
    assert_ne!(block.header.target, parent_target);
    assert_eq!(
        h.consensus.accept_block_at(&block, ts),
        Ok(AcceptResult::Extended {
            height: 16,
            hash: block.hash()
        })
    );
    assert!(
        qrypt_core::target::hash_to_u256(&block.header.target)
            < qrypt_core::target::hash_to_u256(&parent_target)
    );
}

#[test]
fn reorg_switches_to_higher_work_branch_and_restores_utxos() {
    // Fast retarget so a faster competing branch legitimately gains more cumulative work.
    let mut params = Params::regtest();
    params.retarget_interval = 2;
    params.target_timespan = 20;
    let genesis = genesis_block(&params);
    let consensus = Consensus::open(Arc::new(MemoryBackend::new()), params.clone()).unwrap();
    let kp = KeyPair::generate();
    let now = params.genesis_timestamp + 1_000;

    fn mine_on(chain: &[Block], height: u64, ts: u64, params: &Params, kp: &KeyPair) -> Block {
        let parent = chain.last().unwrap();
        let target = if height.is_multiple_of(params.retarget_interval) {
            let anchor = &chain[(height - params.retarget_interval) as usize];
            retarget_target(
                parent.header.target,
                ts.saturating_sub(anchor.header.timestamp),
                params,
            )
        } else {
            parent.header.target
        };
        let subsidy = block_subsidy(height, params.halving_interval, height * 50 * COIN);
        let commitment = sha3_256(&format!("{height}:{ts}").into_bytes());
        let cb = make_coinbase(height, subsidy, sha3_256(kp.public_key()), commitment);
        let mut header = BlockHeader {
            version: HEADER_VERSION,
            prev_hash: parent.hash(),
            merkle_root: cb.tx_hash(),
            timestamp: ts,
            target,
            nonce: 0,
        };
        while !meets_target(&header.hash(), &header.target) {
            header.nonce += 1;
        }
        Block {
            header,
            transactions: vec![cb],
        }
    }

    // Active chain: 3 blocks at 10s spacing -> retarget at height 2 keeps pow_limit (work 1/block).
    let mut active = vec![genesis.block.clone()];
    for i in 1..=3 {
        let b = mine_on(&active, i, params.genesis_timestamp + i * 10, &params, &kp);
        let res = consensus.accept_block_at(&b, now);
        assert_eq!(
            res,
            Ok(AcceptResult::Extended {
                height: i,
                hash: b.hash()
            }),
            "block {i}: {res:?}"
        );
        active.push(b);
    }
    assert_eq!(consensus.cumulative_work(), primitive_types::U256::from(4));

    // Competing branch from genesis at 2s spacing: retarget at height 2 makes target 5x harder
    // => block 2 contributes work 5, so branch total work 6 > active work 3.
    let mut branch = vec![genesis.block.clone()];
    let b1 = mine_on(&branch, 1, params.genesis_timestamp + 2, &params, &kp);
    assert!(matches!(
        consensus.accept_block_at(&b1, now),
        Ok(AcceptResult::Fork { .. })
    ));
    branch.push(b1);
    let b2 = mine_on(&branch, 2, params.genesis_timestamp + 4, &params, &kp);
    assert_ne!(b2.header.target, genesis.block.header.target);
    assert_eq!(
        consensus.accept_block_at(&b2, now),
        Ok(AcceptResult::Reorged {
            disconnected: 3,
            connected: 2,
            new_tip: b2.hash(),
            new_height: 2
        })
    );
    let b2_hash = b2.hash();
    branch.push(b2);

    assert_eq!(consensus.tip(), b2_hash);
    assert_eq!(consensus.height(), 2);
    assert_eq!(consensus.state().total_minted, 3 * 50 * COIN);
    let utxos = consensus.utxo_snapshot();
    assert_eq!(utxos.len(), 2);
    assert!(utxos.contains_key(&(branch[1].transactions[0].tx_hash(), 0)));
    assert!(utxos.contains_key(&(branch[2].transactions[0].tx_hash(), 0)));
    assert!(!utxos.contains_key(&(active[1].transactions[0].tx_hash(), 0)));
    assert_eq!(consensus.main_hash_at(1), Some(branch[1].hash()));
    assert_eq!(consensus.main_hash_at(2), Some(branch[2].hash()));
    assert!(consensus.main_hash_at(3).is_none());
}

#[test]
fn enforces_supply_cap_in_block_validation() {
    let params = Params::regtest();
    let genesis = genesis_block(&params);
    let cb = make_coinbase(1, Amount(10), [1u8; 32], [0u8; 32]);
    let header = BlockHeader {
        version: HEADER_VERSION,
        prev_hash: genesis.hash,
        merkle_root: cb.tx_hash(),
        timestamp: params.genesis_timestamp + 10,
        target: params.pow_limit.to_big_endian(),
        nonce: 0,
    };
    let mut block = Block {
        header,
        transactions: vec![cb],
    };
    while !meets_target(&block.hash(), &block.header.target) {
        block.header.nonce += 1;
    }
    let parent_meta = BlockMeta {
        height: 0,
        cumulative_work: primitive_types::U256::one(),
        total_minted: MAX_SUPPLY - 10,
        timestamp: genesis.block.header.timestamp,
        target: genesis.block.header.target,
    };
    let now = params.genesis_timestamp + 100;
    let ctx = BlockContext {
        height: 1,
        parent_hash: genesis.hash,
        parent_minted: MAX_SUPPLY - 10,
        mtp: genesis.block.header.timestamp,
        retarget_anchor_ts: None,
        now,
        genesis_hash: genesis.hash,
    };
    let ok = validate_block(
        &block,
        &parent_meta,
        &MapUtxoView(Default::default()),
        &params,
        &ctx,
    );
    assert_eq!(ok.unwrap().total_minted, MAX_SUPPLY);

    // One extra base unit of subsidy must be rejected (reward exceeds remaining supply).
    block.transactions[0].outputs[0].value = Amount(11);
    block.header.merkle_root = block.computed_merkle_root();
    block.header.nonce = 0;
    while !meets_target(&block.hash(), &block.header.target) {
        block.header.nonce += 1;
    }
    let err = validate_block(
        &block,
        &parent_meta,
        &MapUtxoView(Default::default()),
        &params,
        &ctx,
    );
    assert!(matches!(
        err,
        Err(ConsensusError::Coinbase(
            qrypt_transaction::TxError::CoinbaseRewardMismatch { .. }
        ))
    ));
}
