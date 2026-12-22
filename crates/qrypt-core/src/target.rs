//! Proof-of-Work target, difficulty, block work, and deterministic retarget math.

use crate::{Hash, params::Params};
use primitive_types::{U256, U512};

/// Convert a big-endian 32-byte hash to U256.
pub fn hash_to_u256(hash: &Hash) -> U256 {
    U256::from_big_endian(hash)
}

/// Convert U256 to a big-endian 32-byte target.
pub fn u256_to_target(v: U256) -> Hash {
    v.to_big_endian()
}

/// Target bound used as difficulty-1 reference (leading zero byte).
pub const MAX_POW_TARGET: U256 = U256([
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x00ff_ffff_ffff_ffff,
]);

/// Fast lexicographic check: `hash <= target` in big-endian byte order.
/// Returns false for a zero target (unreachable).
pub fn meets_target(hash: &Hash, target: &Hash) -> bool {
    if target.iter().all(|&b| b == 0) {
        return false;
    }
    for (h, t) in hash.iter().zip(target.iter()) {
        if h < t {
            return true;
        }
        if h > t {
            return false;
        }
    }
    true
}

/// Human-readable difficulty ratio `pow_limit / target` (saturating to u64, min 1).
pub fn difficulty(pow_limit: U256, target: &Hash) -> u64 {
    let t = hash_to_u256(target);
    if t.is_zero() {
        return u64::MAX;
    }
    let d = pow_limit / t;
    u64::try_from(d).unwrap_or(u64::MAX).max(1)
}

/// Relative cumulative work contributed by a block at `target` (integer, min 1).
pub fn block_work(pow_limit: U256, target: &Hash) -> U256 {
    let t = hash_to_u256(target);
    if t.is_zero() {
        return U256::MAX;
    }
    (pow_limit / t).max(U256::one())
}

/// Deterministic difficulty retarget using U512 intermediate arithmetic (no overflow).
pub fn retarget_target(prev_target: Hash, actual_timespan: u64, params: &Params) -> Hash {
    let prev = hash_to_u256(&prev_target);
    let target_span = params.target_timespan.max(1);
    let min_span = target_span / 4;
    let max_span = target_span.saturating_mul(4);
    let clamped_span = actual_timespan.clamp(min_span.max(1), max_span);

    let product = U512::from(prev) * U512::from(clamped_span);
    let quotient = product / U512::from(target_span);
    let new_target = U256::try_from(quotient).unwrap_or(params.pow_limit);
    let bounded = new_target.clamp(params.min_target, params.pow_limit);
    u256_to_target(bounded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::default_pow_limit;

    #[test]
    fn target_comparison_is_big_endian() {
        let mut t = [0u8; 32];
        t[0] = 0x01;
        let mut h = [0xffu8; 32];
        h[0] = 0x00;
        assert!(meets_target(&h, &t));
        assert!(meets_target(&t, &t)); // equal
        h[0] = 0x01;
        h[1] = 0x01;
        assert!(!meets_target(&h, &t)); // greater in second byte
        h[1] = 0x00;
        h[0] = 0x02;
        assert!(!meets_target(&h, &t));
        assert!(!meets_target(&h, &[0u8; 32]));
    }

    #[test]
    fn retarget_scales_and_clamps() {
        let p = Params::regtest();
        let start = u256_to_target(p.pow_limit / U256::from(4));
        let doubled = retarget_target(start, p.target_timespan * 2, &p);
        assert_eq!(difficulty(p.pow_limit, &doubled), 2);
        let halved = retarget_target(start, p.target_timespan / 2, &p);
        assert_eq!(difficulty(p.pow_limit, &halved), 8);
        let extreme = retarget_target(start, p.target_timespan * 100, &p);
        assert_eq!(difficulty(p.pow_limit, &extreme), 1); // clamped at pow_limit (4x max)
    }

    #[test]
    fn max_pow_target_constant_matches_params() {
        assert_eq!(MAX_POW_TARGET, default_pow_limit());
    }
}
