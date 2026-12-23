//! Transaction and UTXO data structures with deterministic canonical encoding.

use crate::amount::Amount;
use crate::{Hash, sha3_256d};
use qrypt_crypto::codec::{
    CodecError, Decode, Encode, Reader, put_bytes, put_hash, put_u16, put_u32, put_u64,
};
use serde::{Deserialize, Serialize};

pub const TX_FORMAT_VERSION: u16 = 1;
pub const COINBASE_NULL_HASH: Hash = [0u8; 32];
pub const COINBASE_NULL_INDEX: u32 = u32::MAX;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionInput {
    /// Hash of the transaction creating the spent output.
    pub prev_tx: Hash,
    /// Index of the output being spent.
    pub prev_out: u32,
    /// Present only in coinbase inputs; binds the coinbase to its block height.
    pub coinbase_height: Option<u64>,
}

impl Encode for TransactionInput {
    fn encode_into(&self, out: &mut Vec<u8>) {
        put_hash(out, &self.prev_tx);
        put_u32(out, self.prev_out);
        match self.coinbase_height {
            Some(h) => {
                out.push(1);
                put_u64(out, h);
            }
            None => out.push(0),
        }
    }
}

impl Decode for TransactionInput {
    fn decode_from(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let prev_tx = r.hash()?;
        let prev_out = r.u32()?;
        let flag = r.u8()?;
        let coinbase_height = match flag {
            0 => None,
            1 => Some(r.u64()?),
            _ => return Err(CodecError::InvalidValue("invalid coinbase_height tag")),
        };
        Ok(Self {
            prev_tx,
            prev_out,
            coinbase_height,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionOutput {
    pub value: Amount,
    /// SHA3-256 of the ML-DSA-65 verifying key allowed to spend this output.
    pub pubkey_hash: Hash,
}

impl Encode for TransactionOutput {
    fn encode_into(&self, out: &mut Vec<u8>) {
        put_u64(out, self.value.units());
        put_hash(out, &self.pubkey_hash);
    }
}

impl Decode for TransactionOutput {
    fn decode_from(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let value = Amount(r.u64()?);
        let pubkey_hash = r.hash()?;
        Ok(Self { value, pubkey_hash })
    }
}

/// Type alias kept for API clarity.
pub type TxIn = TransactionInput;
pub type TxOut = TransactionOutput;

/// An unspent transaction output as tracked by consensus state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Utxo {
    pub value: Amount,
    pub pubkey_hash: Hash,
    /// Block height that created this output.
    pub created_height: u64,
    /// Coinbase outputs are subject to `coinbase_maturity` confirmations.
    pub is_coinbase: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transaction {
    pub version: u16,
    pub inputs: Vec<TransactionInput>,
    pub outputs: Vec<TransactionOutput>,
    pub lock_time: u64,
    /// Encoded ML-DSA-65 verifying key (1952 bytes); empty for coinbase.
    pub public_key: Vec<u8>,
    /// Encoded ML-DSA-65 signature (3309 bytes) or 32-byte coinbase commitment.
    pub signature: Vec<u8>,
}

impl Transaction {
    /// Canonical byte representation (double SHA3-256 gives the transaction ID).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.estimated_size());
        self.encode_into(&mut out);
        out
    }

    fn estimated_size(&self) -> usize {
        2 + 4
            + self.inputs.len() * 45
            + 4
            + self.outputs.len() * 40
            + 8
            + 4
            + self.public_key.len()
            + 4
            + self.signature.len()
    }

    pub fn tx_hash(&self) -> Hash {
        sha3_256d(&self.to_bytes())
    }

    pub fn txid(&self) -> String {
        qrypt_crypto::to_hex(&self.tx_hash())
    }

    pub fn is_coinbase(&self) -> bool {
        self.inputs.len() == 1
            && self.inputs[0].prev_tx == COINBASE_NULL_HASH
            && self.inputs[0].prev_out == COINBASE_NULL_INDEX
            && self.inputs[0].coinbase_height.is_some()
            && self.public_key.is_empty()
    }

    pub fn total_output(&self) -> Result<Amount, crate::amount::AmountError> {
        let mut sum = Amount::ZERO;
        for out in &self.outputs {
            sum = sum.checked_add(out.value)?;
        }
        Ok(sum)
    }

    /// Canonical preimage of the fields committed to by an ML-DSA signature.
    pub fn signing_parts(&self, out: &mut Vec<u8>) {
        put_u16(out, SIG_ALG_ML_DSA_65);
        put_u16(out, self.version);
        put_u32(out, self.inputs.len() as u32);
        for input in &self.inputs {
            input.encode_into(out);
        }
        put_u32(out, self.outputs.len() as u32);
        for output in &self.outputs {
            output.encode_into(out);
        }
        put_u64(out, self.lock_time);
    }
}

/// Signature algorithm identifier committed in the signing preimage.
pub const SIG_ALG_ML_DSA_65: u16 = qrypt_crypto::keys::SIG_ALG_ML_DSA_65;

impl Encode for Transaction {
    fn encode_into(&self, out: &mut Vec<u8>) {
        put_u16(out, self.version);
        put_u32(out, self.inputs.len() as u32);
        for input in &self.inputs {
            input.encode_into(out);
        }
        put_u32(out, self.outputs.len() as u32);
        for output in &self.outputs {
            output.encode_into(out);
        }
        put_u64(out, self.lock_time);
        put_bytes(out, &self.public_key);
        put_bytes(out, &self.signature);
    }
}

impl Decode for Transaction {
    fn decode_from(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let version = r.u16()?;
        let n_in = r.u32()?;
        if n_in > 4_096 {
            return Err(CodecError::LengthLimit {
                len: n_in as usize,
                limit: 4_096,
            });
        }
        let mut inputs = Vec::with_capacity(n_in as usize);
        for _ in 0..n_in {
            inputs.push(TransactionInput::decode_from(r)?);
        }
        let n_out = r.u32()?;
        if n_out > 4_096 {
            return Err(CodecError::LengthLimit {
                len: n_out as usize,
                limit: 4_096,
            });
        }
        let mut outputs = Vec::with_capacity(n_out as usize);
        for _ in 0..n_out {
            outputs.push(TransactionOutput::decode_from(r)?);
        }
        let lock_time = r.u64()?;
        let public_key = r.bytes(4_096)?.to_vec();
        let signature = r.bytes(8_192)?.to_vec();
        Ok(Self {
            version,
            inputs,
            outputs,
            lock_time,
            public_key,
            signature,
        })
    }
}

/// Coinbase transaction constructor (always height-bound).
pub fn make_coinbase(
    height: u64,
    reward: Amount,
    pubkey_hash: Hash,
    commitment: Hash,
) -> Transaction {
    Transaction {
        version: TX_FORMAT_VERSION,
        inputs: vec![TransactionInput {
            prev_tx: COINBASE_NULL_HASH,
            prev_out: COINBASE_NULL_INDEX,
            coinbase_height: Some(height),
        }],
        outputs: vec![TransactionOutput {
            value: reward,
            pubkey_hash,
        }],
        lock_time: 0,
        public_key: Vec::new(),
        signature: commitment.to_vec(),
    }
}

pub use make_coinbase as Coinbase;

#[cfg(test)]
mod tests {
    use super::*;
    use qrypt_crypto::codec::put_u32;

    #[test]
    fn transaction_canonical_roundtrip() {
        let tx = Transaction {
            version: 1,
            inputs: vec![TransactionInput {
                prev_tx: [7u8; 32],
                prev_out: 3,
                coinbase_height: None,
            }],
            outputs: vec![TransactionOutput {
                value: Amount(1_234),
                pubkey_hash: [9u8; 32],
            }],
            lock_time: 0,
            public_key: vec![1u8; 1952],
            signature: vec![2u8; 3309],
        };
        let bytes = tx.to_bytes();
        assert_eq!(Transaction::from_bytes(&bytes).unwrap(), tx);
        assert_eq!(tx.tx_hash(), sha3_256d(&bytes));
        assert!(Transaction::from_bytes(&bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn coinbase_detection_and_signing_preimage() {
        let cb = make_coinbase(42, Amount(5_000_000_000), [3u8; 32], [1u8; 32]);
        assert!(cb.is_coinbase());
        let mut pre = Vec::new();
        put_u32(&mut pre, 0x5152_5401);
        cb.signing_parts(&mut pre);
        assert!(pre.len() > 60);
        let regular = Transaction {
            inputs: vec![TransactionInput {
                prev_tx: [1; 32],
                prev_out: 0,
                coinbase_height: None,
            }],
            ..cb.clone()
        };
        assert!(!regular.is_coinbase());
    }
}
