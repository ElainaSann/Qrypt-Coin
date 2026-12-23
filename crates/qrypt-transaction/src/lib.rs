//! Transaction construction, ML-DSA signing and consensus validation.
//!
//! All checks are deterministic and integer-only. Validation is never bypassed.

use qrypt_core::amount::{Amount, AmountError, MAX_SUPPLY};
use qrypt_core::params::Params;
use qrypt_core::transaction::{TX_FORMAT_VERSION, Utxo};
use qrypt_core::{Hash, NetworkKind, Transaction, sha3_256};
use qrypt_crypto::codec::{put_hash, put_u32};
use qrypt_crypto::keys::{
    CryptoError, KeyPair, ML_DSA_65_PUBKEY_LEN, ML_DSA_65_SIG_LEN, verify_signature,
};
use thiserror::Error;

pub const SIGNING_DOMAIN: &[u8] = b"QRYPT_TX_V1";
pub const COINBASE_COMMITMENT_LEN: usize = 32;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TxError {
    #[error("unsupported transaction version {0}")]
    UnsupportedVersion(u16),
    #[error("lock_time must be 0 in transaction version 1")]
    NonZeroLockTime,
    #[error("invalid input count {0}")]
    InvalidInputCount(usize),
    #[error("invalid output count {0}")]
    InvalidOutputCount(usize),
    #[error("duplicate input ({0:?}, {1})")]
    DuplicateInput(Hash, u32),
    #[error("zero-value output")]
    ZeroValueOutput,
    #[error("total output exceeds max supply")]
    OutputExceedsSupply,
    #[error("inputs below outputs (fee would be negative)")]
    NegativeFee,
    #[error("amount error: {0}")]
    Amount(#[from] AmountError),
    #[error("missing UTXO ({0:?}, {1})")]
    MissingUtxo(Hash, u32),
    #[error("immature coinbase output")]
    ImmatureCoinbase,
    #[error("public key does not match UTXO owner hash")]
    OwnerMismatch,
    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("coinbase input fields are invalid")]
    InvalidCoinbaseInput,
    #[error("coinbase reward mismatch: got {got}, expected {expected}")]
    CoinbaseRewardMismatch { got: Amount, expected: Amount },
    #[error("coinbase must not carry a public key")]
    CoinbaseHasPublicKey,
    #[error("invalid coinbase commitment length {0}")]
    InvalidCoinbaseCommitment(usize),
}

/// Read-only UTXO lookup required for stateful transaction validation.
pub trait UtxoView {
    fn utxo(&self, prev_tx: &Hash, prev_out: u32) -> Option<Utxo>;
}

/// Domain-separated canonical signing preimage.
///
/// Binds network magic, genesis hash, signature algorithm ID, format version,
/// all inputs, all outputs, and lock_time. Excludes public_key and signature.
pub fn signing_preimage(tx: &Transaction, network: NetworkKind, genesis_hash: Hash) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + tx.inputs.len() * 45 + tx.outputs.len() * 40);
    out.extend_from_slice(SIGNING_DOMAIN);
    put_u32(&mut out, network.magic());
    put_hash(&mut out, &genesis_hash);
    tx.signing_parts(&mut out);
    out
}

/// Sign a regular (non-coinbase) transaction with an ML-DSA-65 keypair.
pub fn sign_transaction(
    tx: &mut Transaction,
    keypair: &KeyPair,
    network: NetworkKind,
    genesis_hash: Hash,
) -> Result<(), TxError> {
    if tx.version != TX_FORMAT_VERSION {
        return Err(TxError::UnsupportedVersion(tx.version));
    }
    if tx.lock_time != 0 {
        return Err(TxError::NonZeroLockTime);
    }
    let preimage = signing_preimage(tx, network, genesis_hash);
    let sig = keypair.sign(&preimage);
    tx.public_key = keypair.public_key().to_vec();
    tx.signature = sig.0;
    Ok(())
}

/// Structural checks that do not depend on chain state.
pub fn validate_transaction_structure(tx: &Transaction, params: &Params) -> Result<(), TxError> {
    if tx.version != TX_FORMAT_VERSION {
        return Err(TxError::UnsupportedVersion(tx.version));
    }
    if tx.lock_time != 0 {
        return Err(TxError::NonZeroLockTime);
    }
    if tx.inputs.is_empty() || tx.inputs.len() > params.max_inputs {
        return Err(TxError::InvalidInputCount(tx.inputs.len()));
    }
    if tx.outputs.is_empty() || tx.outputs.len() > params.max_outputs {
        return Err(TxError::InvalidOutputCount(tx.outputs.len()));
    }
    for out in &tx.outputs {
        if out.value.units() == 0 {
            return Err(TxError::ZeroValueOutput);
        }
    }
    if tx.total_output()?.units() > MAX_SUPPLY {
        return Err(TxError::OutputExceedsSupply);
    }
    let mut seen = std::collections::HashSet::with_capacity(tx.inputs.len());
    for input in &tx.inputs {
        if input.coinbase_height.is_some() {
            return Err(TxError::InvalidCoinbaseInput);
        }
        if !seen.insert((input.prev_tx, input.prev_out)) {
            return Err(TxError::DuplicateInput(input.prev_tx, input.prev_out));
        }
    }
    Ok(())
}

/// Full validation of a regular transaction: structure, UTXO existence, maturity,
/// ownership hash commitment, ML-DSA-65 signature, and non-negative fee.
/// Returns the fee paid by the transaction.
pub fn validate_transaction<V: UtxoView>(
    tx: &Transaction,
    view: &V,
    height: u64,
    params: &Params,
    genesis_hash: Hash,
) -> Result<Amount, TxError> {
    if tx.is_coinbase() {
        return Err(TxError::InvalidCoinbaseInput);
    }
    validate_transaction_structure(tx, params)?;

    if tx.public_key.len() != ML_DSA_65_PUBKEY_LEN || tx.signature.len() != ML_DSA_65_SIG_LEN {
        return Err(TxError::Crypto(CryptoError::InvalidSignatureLength(
            tx.signature.len(),
        )));
    }
    let owner_hash = sha3_256(&tx.public_key);
    let mut total_in = 0u64;
    for input in &tx.inputs {
        let utxo = view
            .utxo(&input.prev_tx, input.prev_out)
            .ok_or(TxError::MissingUtxo(input.prev_tx, input.prev_out))?;
        if utxo.pubkey_hash != owner_hash {
            return Err(TxError::OwnerMismatch);
        }
        // Overflow-safe maturity check: a `created_height` near `u64::MAX` can never be mature.
        if utxo.is_coinbase {
            let mature_at = utxo
                .created_height
                .checked_add(params.coinbase_maturity)
                .ok_or(TxError::ImmatureCoinbase)?;
            if mature_at > height {
                return Err(TxError::ImmatureCoinbase);
            }
        }
        total_in = total_in
            .checked_add(utxo.value.units())
            .ok_or(AmountError::Overflow)?;
    }
    let total_out = tx.total_output()?.units();
    let fee = total_in
        .checked_sub(total_out)
        .ok_or(TxError::NegativeFee)?;

    let preimage = signing_preimage(tx, params.network, genesis_hash);
    verify_signature(&tx.public_key, &preimage, &tx.signature)?;
    Ok(Amount(fee))
}

/// Validate the coinbase transaction of a block at `height`.
pub fn validate_coinbase(
    tx: &Transaction,
    height: u64,
    expected_reward: Amount,
    params: &Params,
) -> Result<(), TxError> {
    if !tx.is_coinbase() || tx.inputs.len() != 1 || tx.inputs[0].coinbase_height != Some(height) {
        return Err(TxError::InvalidCoinbaseInput);
    }
    if tx.version != TX_FORMAT_VERSION {
        return Err(TxError::UnsupportedVersion(tx.version));
    }
    if tx.lock_time != 0 {
        return Err(TxError::NonZeroLockTime);
    }
    if !tx.public_key.is_empty() {
        return Err(TxError::CoinbaseHasPublicKey);
    }
    if tx.signature.len() != COINBASE_COMMITMENT_LEN {
        return Err(TxError::InvalidCoinbaseCommitment(tx.signature.len()));
    }
    if tx.outputs.is_empty() || tx.outputs.len() > params.max_outputs {
        return Err(TxError::InvalidOutputCount(tx.outputs.len()));
    }
    for out in &tx.outputs {
        if out.value.units() == 0 {
            return Err(TxError::ZeroValueOutput);
        }
    }
    let total = tx.total_output()?;
    if total != expected_reward {
        return Err(TxError::CoinbaseRewardMismatch {
            got: total,
            expected: expected_reward,
        });
    }
    Ok(())
}

/// A simple in-memory UTXO view for tests and mempool simulation.
#[derive(Debug, Default, Clone)]
pub struct MemoryUtxoView {
    pub utxos: std::collections::HashMap<(Hash, u32), Utxo>,
}

impl MemoryUtxoView {
    pub fn insert(&mut self, tx: Hash, index: u32, utxo: Utxo) {
        self.utxos.insert((tx, index), utxo);
    }
}

impl UtxoView for MemoryUtxoView {
    fn utxo(&self, prev_tx: &Hash, prev_out: u32) -> Option<Utxo> {
        self.utxos.get(&(*prev_tx, prev_out)).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qrypt_core::amount::COIN;
    use qrypt_core::genesis::genesis_block;
    use qrypt_core::transaction::{TransactionInput, TransactionOutput, make_coinbase};

    fn setup() -> (Params, Hash, KeyPair, MemoryUtxoView, Hash) {
        let params = Params::regtest();
        let gh = genesis_block(&params).hash;
        let kp = KeyPair::generate();
        let mut view = MemoryUtxoView::default();
        let funding_tx = [7u8; 32];
        view.insert(
            funding_tx,
            0,
            Utxo {
                value: Amount(10 * COIN),
                pubkey_hash: sha3_256(kp.public_key()),
                created_height: 0,
                is_coinbase: false,
            },
        );
        (params, gh, kp, view, funding_tx)
    }

    fn dummy_tx(prev_tx: Hash, value: Amount, pubkey_hash: Hash) -> Transaction {
        Transaction {
            version: 1,
            inputs: vec![TransactionInput {
                prev_tx,
                prev_out: 0,
                coinbase_height: None,
            }],
            outputs: vec![TransactionOutput { value, pubkey_hash }],
            lock_time: 0,
            public_key: Vec::new(),
            signature: Vec::new(),
        }
    }

    #[test]
    fn valid_signed_transaction_and_fee() {
        let (params, gh, kp, view, funding) = setup();
        let mut tx = dummy_tx(funding, Amount(9 * COIN), [3u8; 32]);
        sign_transaction(&mut tx, &kp, params.network, gh).unwrap();
        let fee = validate_transaction(&tx, &view, 20, &params, gh).unwrap();
        assert_eq!(fee, Amount(COIN));
    }

    #[test]
    fn rejects_tampering_wrong_network_and_wrong_key() {
        let (params, gh, kp, view, funding) = setup();
        let mut tx = dummy_tx(funding, Amount(9 * COIN), [3u8; 32]);
        sign_transaction(&mut tx, &kp, params.network, gh).unwrap();
        assert!(validate_transaction(&tx, &view, 20, &params, gh).is_ok());

        // Tampered output invalidates signature.
        let mut tampered = tx.clone();
        tampered.outputs[0].value = Amount(8 * COIN);
        assert_eq!(
            validate_transaction(&tampered, &view, 20, &params, gh),
            Err(TxError::Crypto(CryptoError::InvalidSignature))
        );

        // Cross-network / cross-genesis replay rejected.
        assert!(validate_transaction(&tx, &view, 20, &params, [1u8; 32]).is_err());

        // Wrong owner rejected.
        let mut wrong_view = view.clone();
        wrong_view.utxos.get_mut(&(funding, 0)).unwrap().pubkey_hash = [9u8; 32];
        assert_eq!(
            validate_transaction(&tx, &wrong_view, 20, &params, gh),
            Err(TxError::OwnerMismatch)
        );
    }

    #[test]
    fn rejects_immature_and_missing_utxos_and_overspend() {
        let (params, gh, kp, view, funding) = setup();
        let mut tx = dummy_tx(funding, Amount(9 * COIN), [3u8; 32]);
        sign_transaction(&mut tx, &kp, params.network, gh).unwrap();
        let mut coinbase_view = view.clone();
        coinbase_view
            .utxos
            .get_mut(&(funding, 0))
            .unwrap()
            .is_coinbase = true;
        assert_eq!(
            validate_transaction(
                &tx,
                &coinbase_view,
                params.coinbase_maturity - 1,
                &params,
                gh
            ),
            Err(TxError::ImmatureCoinbase)
        );
        assert!(
            validate_transaction(&tx, &coinbase_view, params.coinbase_maturity, &params, gh)
                .is_ok()
        );
        let mut missing = tx.clone();
        missing.inputs[0].prev_tx = [8u8; 32];
        assert!(matches!(
            validate_transaction(&missing, &view, 20, &params, gh),
            Err(TxError::MissingUtxo(..))
        ));
        let mut overspend = dummy_tx(funding, Amount(11 * COIN), [3u8; 32]);
        sign_transaction(&mut overspend, &kp, params.network, gh).unwrap();
        assert_eq!(
            validate_transaction(&overspend, &view, 20, &params, gh),
            Err(TxError::NegativeFee)
        );
    }

    #[test]
    fn coinbase_validation() {
        let (params, _, _, _, _) = setup();
        let cb = make_coinbase(5, Amount(50 * COIN), [3u8; 32], [0u8; 32]);
        assert!(validate_coinbase(&cb, 5, Amount(50 * COIN), &params).is_ok());
        assert_eq!(
            validate_coinbase(&cb, 6, Amount(50 * COIN), &params),
            Err(TxError::InvalidCoinbaseInput)
        );
        assert_eq!(
            validate_coinbase(&cb, 5, Amount(49 * COIN), &params),
            Err(TxError::CoinbaseRewardMismatch {
                got: Amount(50 * COIN),
                expected: Amount(49 * COIN)
            })
        );
    }
}
