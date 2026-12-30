//! Zero-dependency exact 128-bit fixed-point `Decimal` (`i128` mantissa + `u8` scale up to 28)
//! for financial ledgers, billing, and exact numeric aggregates (`#![forbid(unsafe_code)]`).

use std::cmp::Ordering;
use std::fmt;

/// Maximum supported decimal scale (28 fractional digits fits cleanly inside `i128`).
pub const MAX_DECIMAL_SCALE: u8 = 28;

/// Errors returned by exact `Decimal` parsing or arithmetic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecimalError {
    InvalidFormat(String),
    ScaleTooLarge(u8),
    Overflow,
    DivisionByZero,
}

impl fmt::Display for DecimalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFormat(s) => write!(f, "invalid decimal literal: '{s}'"),
            Self::ScaleTooLarge(s) => {
                write!(f, "decimal scale {s} exceeds maximum {MAX_DECIMAL_SCALE}")
            }
            Self::Overflow => write!(f, "decimal 128-bit arithmetic overflow"),
            Self::DivisionByZero => write!(f, "decimal division by zero"),
        }
    }
}

impl std::error::Error for DecimalError {}

#[inline]
pub const fn pow10_i128(exp: u8) -> Option<i128> {
    if exp > 38 {
        return None;
    }
    Some(10i128.pow(exp as u32))
}

/// Exact base-10 fixed-point number (`mantissa * 10^-scale`).
#[derive(Debug, Clone, Copy, Eq)]
pub struct Decimal {
    pub mantissa: i128,
    pub scale: u8,
}

impl Decimal {
    pub const ZERO: Self = Self {
        mantissa: 0,
        scale: 0,
    };

    #[inline]
    pub const fn new(mantissa: i128, scale: u8) -> Result<Self, DecimalError> {
        if scale > MAX_DECIMAL_SCALE {
            return Err(DecimalError::ScaleTooLarge(scale));
        }
        Ok(Self { mantissa, scale })
    }

    /// Parses an exact base-10 decimal string (`"-1234.5600"`, `"+0.05"`, `"42"`).
    pub fn parse(raw: &str) -> Result<Self, DecimalError> {
        let s = raw.trim();
        if s.is_empty() {
            return Err(DecimalError::InvalidFormat(raw.to_string()));
        }
        let (neg, rest) = if let Some(r) = s.strip_prefix('-') {
            (true, r)
        } else if let Some(r) = s.strip_prefix('+') {
            (false, r)
        } else {
            (false, s)
        };
        let (int_part, frac_part) = match rest.split_once('.') {
            Some((a, b)) => (a, b),
            None => (rest, ""),
        };
        if (int_part.is_empty() && frac_part.is_empty())
            || !int_part.bytes().all(|b| b.is_ascii_digit())
            || !frac_part.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(DecimalError::InvalidFormat(raw.to_string()));
        }
        if frac_part.len() > usize::from(MAX_DECIMAL_SCALE) {
            return Err(DecimalError::ScaleTooLarge(frac_part.len().min(255) as u8));
        }
        let mut mag: i128 = 0;
        for b in int_part.bytes().chain(frac_part.bytes()) {
            mag = mag
                .checked_mul(10)
                .and_then(|v| v.checked_add(i128::from(b - b'0')))
                .ok_or(DecimalError::Overflow)?;
        }
        let mantissa = if neg {
            mag.checked_neg().ok_or(DecimalError::Overflow)?
        } else {
            mag
        };
        Ok(Self {
            mantissa,
            scale: frac_part.len() as u8,
        })
    }

    /// Strips trailing fractional zeros while preserving exact numeric value.
    #[inline]
    pub fn normalize(self) -> Self {
        if self.mantissa == 0 {
            return Self::ZERO;
        }
        let mut m = self.mantissa;
        let mut s = self.scale;
        while s > 0 && m % 10 == 0 {
            m /= 10;
            s -= 1;
        }
        Self {
            mantissa: m,
            scale: s,
        }
    }

    /// Rescales to `target_scale` using half-away-from-zero rounding when shrinking scale.
    pub fn rescale(self, target_scale: u8) -> Result<Self, DecimalError> {
        if target_scale > MAX_DECIMAL_SCALE {
            return Err(DecimalError::ScaleTooLarge(target_scale));
        }
        if target_scale == self.scale {
            return Ok(self);
        }
        if target_scale > self.scale {
            let factor = pow10_i128(target_scale - self.scale).ok_or(DecimalError::Overflow)?;
            let mantissa = self
                .mantissa
                .checked_mul(factor)
                .ok_or(DecimalError::Overflow)?;
            Ok(Self {
                mantissa,
                scale: target_scale,
            })
        } else {
            let factor = pow10_i128(self.scale - target_scale).ok_or(DecimalError::Overflow)?;
            let q = self.mantissa / factor;
            let r = self.mantissa % factor;
            let half = factor / 2;
            let adjusted = if r.abs() >= half {
                if self.mantissa >= 0 {
                    q.checked_add(1).ok_or(DecimalError::Overflow)?
                } else {
                    q.checked_sub(1).ok_or(DecimalError::Overflow)?
                }
            } else {
                q
            };
            Ok(Self {
                mantissa: adjusted,
                scale: target_scale,
            })
        }
    }

    /// Aligns two decimals to `max(self.scale, other.scale)`.
    fn align(self, other: Self) -> Result<(i128, i128, u8), DecimalError> {
        let scale = self.scale.max(other.scale);
        let a = self.rescale(scale)?.mantissa;
        let b = other.rescale(scale)?.mantissa;
        Ok((a, b, scale))
    }

    pub fn checked_add(self, other: Self) -> Result<Self, DecimalError> {
        let (a, b, scale) = self.align(other)?;
        Ok(Self {
            mantissa: a.checked_add(b).ok_or(DecimalError::Overflow)?,
            scale,
        })
    }

    pub fn checked_sub(self, other: Self) -> Result<Self, DecimalError> {
        let (a, b, scale) = self.align(other)?;
        Ok(Self {
            mantissa: a.checked_sub(b).ok_or(DecimalError::Overflow)?,
            scale,
        })
    }

    pub fn checked_mul(self, other: Self) -> Result<Self, DecimalError> {
        let raw_scale = self.scale.saturating_add(other.scale);
        let prod = self
            .mantissa
            .checked_mul(other.mantissa)
            .ok_or(DecimalError::Overflow)?;
        if raw_scale <= MAX_DECIMAL_SCALE {
            Ok(Self {
                mantissa: prod,
                scale: raw_scale,
            })
        } else {
            let excess = raw_scale - MAX_DECIMAL_SCALE;
            let factor = pow10_i128(excess).ok_or(DecimalError::Overflow)?;
            Ok(Self {
                mantissa: prod / factor,
                scale: MAX_DECIMAL_SCALE,
            })
        }
    }

    pub fn checked_div(self, other: Self, result_scale: u8) -> Result<Self, DecimalError> {
        if other.mantissa == 0 {
            return Err(DecimalError::DivisionByZero);
        }
        if result_scale > MAX_DECIMAL_SCALE {
            return Err(DecimalError::ScaleTooLarge(result_scale));
        }
        let target_num_scale =
            i16::from(result_scale) + i16::from(other.scale) - i16::from(self.scale);
        let num = if target_num_scale >= 0 {
            let factor = pow10_i128(target_num_scale as u8).ok_or(DecimalError::Overflow)?;
            self.mantissa
                .checked_mul(factor)
                .ok_or(DecimalError::Overflow)?
        } else {
            let factor = pow10_i128((-target_num_scale) as u8).ok_or(DecimalError::Overflow)?;
            self.mantissa / factor
        };
        Ok(Self {
            mantissa: num / other.mantissa,
            scale: result_scale,
        })
    }

    #[inline]
    pub fn to_f64(self) -> f64 {
        (self.mantissa as f64) / 10f64.powi(i32::from(self.scale))
    }
}

impl PartialEq for Decimal {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl PartialOrd for Decimal {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Decimal {
    fn cmp(&self, other: &Self) -> Ordering {
        let a = self.normalize();
        let b = other.normalize();
        if a.scale == b.scale {
            return a.mantissa.cmp(&b.mantissa);
        }
        if let Ok((am, bm, _)) = a.align(b) {
            am.cmp(&bm)
        } else {
            a.to_f64().total_cmp(&b.to_f64())
        }
    }
}

impl fmt::Display for Decimal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.scale == 0 {
            return write!(f, "{}", self.mantissa);
        }
        let neg = self.mantissa < 0;
        let abs = self.mantissa.unsigned_abs();
        let factor = 10u128.pow(u32::from(self.scale));
        let int_part = abs / factor;
        let frac_part = abs % factor;
        if neg {
            write!(
                f,
                "-{int_part}.{frac_part:0width$}",
                width = usize::from(self.scale)
            )
        } else {
            write!(
                f,
                "{int_part}.{frac_part:0width$}",
                width = usize::from(self.scale)
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal_exact_arithmetic_and_rounding() {
        let a = Decimal::parse("19.95").unwrap();
        let b = Decimal::parse("0.05").unwrap();
        assert_eq!(a.checked_add(b).unwrap().to_string(), "20.00");
        assert_eq!(a.checked_add(b).unwrap(), Decimal::parse("20").unwrap());

        let tax = Decimal::parse("19.95")
            .unwrap()
            .checked_mul(Decimal::parse("0.10").unwrap())
            .unwrap()
            .rescale(2)
            .unwrap();
        assert_eq!(tax.to_string(), "2.00");

        let neg = Decimal::parse("-0.005").unwrap().rescale(2).unwrap();
        assert_eq!(neg.to_string(), "-0.01");

        let q = Decimal::parse("10.00")
            .unwrap()
            .checked_div(Decimal::parse("4").unwrap(), 2)
            .unwrap();
        assert_eq!(q.to_string(), "2.50");
        assert_eq!(
            Decimal::parse("1").unwrap().checked_div(Decimal::ZERO, 2),
            Err(DecimalError::DivisionByZero)
        );
    }
}
