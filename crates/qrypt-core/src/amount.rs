//! Fixed-point integer currency arithmetic (1 QRT = 100,000,000 base units).

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use thiserror::Error;

/// Base units per QRT (8 decimal places).
pub const COIN: u64 = 100_000_000;
/// Hard cap: 21,000,000 QRT.
pub const MAX_SUPPLY: u64 = 21_000_000 * COIN;
/// Initial block subsidy: 50 QRT.
pub const INITIAL_SUBSIDY: u64 = 50 * COIN;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AmountError {
    #[error("amount overflow")]
    Overflow,
    #[error("amount underflow")]
    Underflow,
    #[error("invalid decimal amount: {0}")]
    InvalidDecimal(&'static str),
}

/// An integer amount in base units. Never uses floating point.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct Amount(pub u64);

impl Amount {
    pub const ZERO: Amount = Amount(0);
    pub const MAX: Amount = Amount(u64::MAX);

    pub const fn from_coins(coins: u64) -> Self {
        Amount(coins * COIN)
    }

    pub const fn units(self) -> u64 {
        self.0
    }

    pub fn checked_add(self, rhs: Self) -> Result<Self, AmountError> {
        self.0
            .checked_add(rhs.0)
            .map(Amount)
            .ok_or(AmountError::Overflow)
    }

    pub fn checked_sub(self, rhs: Self) -> Result<Self, AmountError> {
        self.0
            .checked_sub(rhs.0)
            .map(Amount)
            .ok_or(AmountError::Underflow)
    }

    /// Format as a decimal QRT string with 8 decimal places.
    pub fn to_qrt_string(self) -> String {
        let whole = self.0 / COIN;
        let frac = self.0 % COIN;
        format!("{whole}.{frac:08}")
    }

    /// Parse a strict decimal QRT string (no sign, no exponent, at most 8 fractional digits).
    pub fn parse_qrt(s: &str) -> Result<Self, AmountError> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
            return Err(AmountError::InvalidDecimal("invalid characters"));
        }
        let mut parts = s.split('.');
        let whole = parts.next().unwrap_or("");
        let frac = parts.next().unwrap_or("");
        if parts.next().is_some() || whole.is_empty() || frac.len() > 8 {
            return Err(AmountError::InvalidDecimal("invalid decimal format"));
        }
        let whole_val: u64 = whole
            .parse()
            .map_err(|_| AmountError::InvalidDecimal("whole part out of range"))?;
        let mut frac_val = 0u64;
        if !frac.is_empty() {
            let padded = format!("{frac:0<8}");
            frac_val = padded
                .parse()
                .map_err(|_| AmountError::InvalidDecimal("fractional part out of range"))?;
        }
        whole_val
            .checked_mul(COIN)
            .and_then(|v| v.checked_add(frac_val))
            .map(Amount)
            .ok_or(AmountError::Overflow)
    }
}

impl FromStr for Amount {
    type Err = AmountError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_qrt(s)
    }
}

impl fmt::Display for Amount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_qrt_string())
    }
}

/// Block subsidy at `height`, with a hard cap at `remaining_supply`.
pub fn block_subsidy(height: u64, halving_interval: u64, total_minted: u64) -> Amount {
    let halvings = height / halving_interval.max(1);
    let subsidy = if halvings >= 64 {
        0
    } else {
        INITIAL_SUBSIDY >> halvings
    };
    let remaining = MAX_SUPPLY.saturating_sub(total_minted);
    Amount(subsidy.min(remaining))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn decimal_parsing_and_formatting() {
        assert_eq!(Amount::parse_qrt("50").unwrap(), Amount(50 * COIN));
        assert_eq!(Amount::parse_qrt("0.00000001").unwrap(), Amount(1));
        assert_eq!(
            Amount::parse_qrt("21.00000000").unwrap().to_qrt_string(),
            "21.00000000"
        );
        assert!(Amount::parse_qrt("1.123456789").is_err());
        assert!(Amount::parse_qrt("-1").is_err());
        assert!(Amount::parse_qrt("1e5").is_err());
        assert!(Amount::parse_qrt("").is_err());
    }

    #[test]
    fn halving_and_supply_cap() {
        assert_eq!(block_subsidy(0, 210_000, 0).units(), 50 * COIN);
        assert_eq!(block_subsidy(209_999, 210_000, 0).units(), 50 * COIN);
        assert_eq!(block_subsidy(210_000, 210_000, 0).units(), 25 * COIN);
        assert_eq!(
            block_subsidy(420_000, 210_000, 0).units(),
            12 * COIN + COIN / 2
        );
        assert_eq!(block_subsidy(0, 210_000, MAX_SUPPLY - 10).units(), 10);
        assert_eq!(block_subsidy(0, 210_000, MAX_SUPPLY).units(), 0);
    }

    proptest! {
        #[test]
        fn checked_add_sub_no_panic(a in any::<u64>(), b in any::<u64>()) {
            let x = Amount(a);
            let y = Amount(b);
            match x.checked_add(y) {
                Ok(sum) => prop_assert_eq!(sum.checked_sub(y).unwrap(), x),
                Err(_) => prop_assert!(a.checked_add(b).is_none()),
            }
        }
    }
}
