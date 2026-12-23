//! ML-DSA-65 (FIPS 204) key generation, signing, and verification.
//!
//! QRYPT uses the standardized pure ML-DSA-65 parameter set (NIST Category 3).
//! The crate `ml-dsa` has not been independently audited; see docs/CRYPTOGRAPHY.md.

use ml_dsa::{
    Generate, KeyExport, KeyInit, Keypair, MlDsa65, Signature as MlDsaSignature, SignatureEncoding,
    Signer, SigningKey, Verifier, VerifyingKey,
};
use thiserror::Error;
use zeroize::Zeroize;

/// Length of the ML-DSA-65 32-byte secret seed.
pub const ML_DSA_65_SEED_LEN: usize = 32;
/// Length of the ML-DSA-65 encoded verifying key.
pub const ML_DSA_65_PUBKEY_LEN: usize = 1952;
/// Length of the ML-DSA-65 encoded signature.
pub const ML_DSA_65_SIG_LEN: usize = 3309;

/// Version identifier for the signature algorithm, committed into the signing preimage.
pub const SIG_ALG_ML_DSA_65: u16 = 1;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CryptoError {
    #[error("invalid ML-DSA-65 public key length {0}, expected {ML_DSA_65_PUBKEY_LEN}")]
    InvalidPublicKeyLength(usize),
    #[error("invalid ML-DSA-65 signature length {0}, expected {ML_DSA_65_SIG_LEN}")]
    InvalidSignatureLength(usize),
    #[error("invalid ML-DSA-65 seed length {0}, expected {ML_DSA_65_SEED_LEN}")]
    InvalidSeedLength(usize),
    #[error("ML-DSA signature verification failed")]
    InvalidSignature,
    #[error("ML-DSA encoding error")]
    Encoding,
}

/// A canonical encoded ML-DSA signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature(pub Vec<u8>);

/// An ML-DSA-65 keypair. Only the 32-byte seed is secret; it is zeroized on drop.
#[derive(Clone)]
pub struct KeyPair {
    seed: [u8; ML_DSA_65_SEED_LEN],
    public_key: Vec<u8>,
}

impl Drop for KeyPair {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyPair")
            .field("public_key_len", &self.public_key.len())
            .finish_non_exhaustive()
    }
}

impl KeyPair {
    /// Generate a fresh keypair using the OS cryptographically secure random number generator.
    pub fn generate() -> Self {
        let sk = SigningKey::<MlDsa65>::generate();
        let seed: [u8; ML_DSA_65_SEED_LEN] = sk.to_bytes().into();
        let public_key = sk.verifying_key().to_bytes().to_vec();
        Self { seed, public_key }
    }

    /// Restore a keypair from its canonical 32-byte secret seed.
    pub fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        if seed.len() != ML_DSA_65_SEED_LEN {
            return Err(CryptoError::InvalidSeedLength(seed.len()));
        }
        let mut seed_arr = [0u8; ML_DSA_65_SEED_LEN];
        seed_arr.copy_from_slice(seed);
        let sk = SigningKey::<MlDsa65>::new(&seed_arr.into());
        let public_key = sk.verifying_key().to_bytes().to_vec();
        Ok(Self {
            seed: seed_arr,
            public_key,
        })
    }

    /// Export the secret seed (caller must protect and zeroize it).
    pub fn seed(&self) -> &[u8; ML_DSA_65_SEED_LEN] {
        &self.seed
    }

    /// Export the encoded ML-DSA-65 verifying key (1952 bytes).
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Sign `message` with pure ML-DSA-65.
    pub fn sign(&self, message: &[u8]) -> Signature {
        let sk = SigningKey::<MlDsa65>::new(&self.seed.into());
        let sig = sk.sign(message);
        Signature(sig.to_bytes().to_vec())
    }
}

/// Verify an encoded ML-DSA-65 signature over `message`.
pub fn verify_signature(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    if public_key.len() != ML_DSA_65_PUBKEY_LEN {
        return Err(CryptoError::InvalidPublicKeyLength(public_key.len()));
    }
    if signature.len() != ML_DSA_65_SIG_LEN {
        return Err(CryptoError::InvalidSignatureLength(signature.len()));
    }
    let vk_bytes: ml_dsa::EncodedVerifyingKey<MlDsa65> =
        public_key.try_into().map_err(|_| CryptoError::Encoding)?;
    let vk = VerifyingKey::<MlDsa65>::new(&vk_bytes);
    let sig = MlDsaSignature::<MlDsa65>::try_from(signature).map_err(|_| CryptoError::Encoding)?;
    vk.verify(message, &sig)
        .map_err(|_| CryptoError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_sizes_match_fips_204_ml_dsa_65() {
        let kp = KeyPair::generate();
        assert_eq!(kp.seed().len(), 32);
        assert_eq!(kp.public_key().len(), ML_DSA_65_PUBKEY_LEN);
        let sig = kp.sign(b"qrypt consensus test");
        assert_eq!(sig.0.len(), ML_DSA_65_SIG_LEN);
    }

    #[test]
    fn sign_verify_and_tamper() {
        let kp = KeyPair::generate();
        let msg = b"domain separated message";
        let sig = kp.sign(msg);
        assert!(verify_signature(kp.public_key(), msg, &sig.0).is_ok());
        assert_eq!(
            verify_signature(kp.public_key(), b"different message", &sig.0),
            Err(CryptoError::InvalidSignature)
        );
        let other = KeyPair::generate();
        assert_eq!(
            verify_signature(other.public_key(), msg, &sig.0),
            Err(CryptoError::InvalidSignature)
        );
        let mut bad_sig = sig.0.clone();
        bad_sig[0] ^= 1;
        assert!(verify_signature(kp.public_key(), msg, &bad_sig).is_err());
    }

    #[test]
    fn seed_recovery_is_deterministic() {
        let kp = KeyPair::generate();
        let restored = KeyPair::from_seed(kp.seed()).unwrap();
        assert_eq!(restored.public_key(), kp.public_key());
        let sig = restored.sign(b"recovered");
        assert!(verify_signature(kp.public_key(), b"recovered", &sig.0).is_ok());
        assert!(KeyPair::from_seed(&[0u8; 31]).is_err());
    }
}
