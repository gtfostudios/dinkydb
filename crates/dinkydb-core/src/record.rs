//! Strictly typed values, order-preserving binary key encoders, and compact deterministic
//! row serialization (`#![forbid(unsafe_code)]`).

use std::cmp::Ordering;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::CoreError;

/// Maximum supported fractional digits for [`Value::Decimal`].
pub const MAX_DECIMAL_SCALE: u8 = 28;

/// Strict native value types supported by `dinkydb`.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    /// Exact fixed-point decimal (`mantissa / 10^scale`, `scale <= MAX_DECIMAL_SCALE`).
    Decimal(i128, u8),
    Text(String),
    Blob(Vec<u8>),
    Timestamp(i64),
    Uuid([u8; 16]),
    Ip(IpAddr),
}

/// Computes `10^exp` as `i128`, returning `None` if `exp > 38`.
#[inline]
pub const fn pow10_i128(exp: u8) -> Option<i128> {
    if exp > 38 {
        return None;
    }
    let mut acc = 1i128;
    let mut i = 0u8;
    while i < exp {
        acc = match acc.checked_mul(10) {
            Some(v) => v,
            None => return None,
        };
        i += 1;
    }
    Some(acc)
}

/// Computes `10^exp` as `u128`, returning `None` if `exp > 38`.
#[inline]
pub const fn pow10_u128(exp: u8) -> Option<u128> {
    if exp > 38 {
        return None;
    }
    let mut acc = 1u128;
    let mut i = 0u8;
    while i < exp {
        acc = match acc.checked_mul(10) {
            Some(v) => v,
            None => return None,
        };
        i += 1;
    }
    Some(acc)
}

/// Parses an exact base-10 decimal string (optional `+`/`-`, integer and fractional digits).
///
/// Rejects empty inputs, scientific notation, invalid characters, scale `> MAX_DECIMAL_SCALE`,
/// or `i128` overflow.
pub fn parse_decimal_str(raw: &str) -> Option<(i128, u8)> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let (neg, body) = if let Some(rest) = s.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = s.strip_prefix('+') {
        (false, rest)
    } else {
        (false, s)
    };
    if body.is_empty() {
        return None;
    }
    let (int_part, frac_part) = match body.split_once('.') {
        Some((i, f)) => {
            if f.contains('.') || (i.is_empty() && f.is_empty()) {
                return None;
            }
            (i, f)
        }
        None => (body, ""),
    };
    if !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let scale_usize = frac_part.len();
    if scale_usize > MAX_DECIMAL_SCALE as usize {
        return None;
    }
    let mut mag: u128 = 0;
    for b in int_part.bytes().chain(frac_part.bytes()) {
        mag = mag.checked_mul(10)?.checked_add((b - b'0') as u128)?;
    }
    let mantissa = if neg {
        if mag == (i128::MAX as u128) + 1 {
            i128::MIN
        } else if mag <= i128::MAX as u128 {
            -(mag as i128)
        } else {
            return None;
        }
    } else if mag <= i128::MAX as u128 {
        mag as i128
    } else {
        return None;
    };
    Some((mantissa, scale_usize as u8))
}

/// Formats an exact decimal without losing precision (safe for `-0.05` and `i128::MIN`).
pub fn format_decimal(mantissa: i128, scale: u8) -> String {
    let neg = mantissa < 0;
    let mag = mantissa.unsigned_abs();
    let s = scale.min(MAX_DECIMAL_SCALE) as usize;
    let digits = mag.to_string();
    let mut out = String::with_capacity(digits.len() + s + 3);
    if neg && mag != 0 {
        out.push('-');
    }
    if s == 0 {
        out.push_str(&digits);
        return out;
    }
    if digits.len() <= s {
        out.push('0');
        out.push('.');
        for _ in 0..(s - digits.len()) {
            out.push('0');
        }
        out.push_str(&digits);
    } else {
        let split = digits.len() - s;
        out.push_str(&digits[..split]);
        out.push('.');
        out.push_str(&digits[split..]);
    }
    out
}

/// Rescales `mantissa` from `from_scale` to `to_scale` using checked scale-up and
/// round-half-away-from-zero scale-down.
pub fn rescale_decimal(mantissa: i128, from_scale: u8, to_scale: u8) -> Option<i128> {
    if to_scale > MAX_DECIMAL_SCALE {
        return None;
    }
    if from_scale == to_scale {
        return Some(mantissa);
    }
    if to_scale > from_scale {
        let factor = pow10_i128(to_scale - from_scale)?;
        mantissa.checked_mul(factor)
    } else {
        let diff = from_scale - to_scale;
        let div = pow10_u128(diff)?;
        let neg = mantissa < 0;
        let mag = mantissa.unsigned_abs();
        let q = mag / div;
        let rem = mag % div;
        let rounded = if rem >= div / 2 { q.checked_add(1)? } else { q };
        if neg {
            if rounded == (i128::MAX as u128) + 1 {
                Some(i128::MIN)
            } else if rounded <= i128::MAX as u128 {
                Some(-(rounded as i128))
            } else {
                None
            }
        } else if rounded <= i128::MAX as u128 {
            Some(rounded as i128)
        } else {
            None
        }
    }
}

/// Strips trailing fractional zeros so equal numeric values share one canonical `(mantissa, scale)`.
#[inline]
pub fn normalize_decimal(mut mantissa: i128, mut scale: u8) -> (i128, u8) {
    if mantissa == 0 {
        return (0, 0);
    }
    while scale > 0 && mantissa % 10 == 0 {
        mantissa /= 10;
        scale -= 1;
    }
    (mantissa, scale)
}

/// Splits an exact decimal into floor integer `q: i128` and non-negative scaled fraction
/// `r in 0..10^MAX_DECIMAL_SCALE` such that `value = q + r / 10^28`.
pub fn decimal_floor_parts(mantissa: i128, scale: u8) -> (i128, u128) {
    let s = scale.min(MAX_DECIMAL_SCALE);
    let div = pow10_u128(s).unwrap_or(1);
    let frac_mul = pow10_u128(MAX_DECIMAL_SCALE - s).unwrap_or(1);
    if mantissa >= 0 {
        let mag = mantissa as u128;
        let q = (mag / div) as i128;
        let r = (mag % div) * frac_mul;
        (q, r)
    } else {
        let mag = mantissa.unsigned_abs();
        let q_abs = mag / div;
        let rem = mag % div;
        if rem == 0 {
            let q = if q_abs == (i128::MAX as u128) + 1 {
                i128::MIN
            } else {
                -(q_abs as i128)
            };
            (q, 0)
        } else {
            // Floor rounds toward -infinity: e.g. -0.25 -> q = -1, r = 0.75 * 10^28.
            let q = -((q_abs + 1) as i128);
            let r = (div - rem) * frac_mul;
            (q, r)
        }
    }
}

/// Compares two decimals with exact numeric semantics regardless of scale or `i128` overflow.
#[inline]
pub fn cmp_decimal(m1: i128, s1: u8, m2: i128, s2: u8) -> Ordering {
    let (q1, r1) = decimal_floor_parts(m1, s1);
    let (q2, r2) = decimal_floor_parts(m2, s2);
    q1.cmp(&q2).then_with(|| r1.cmp(&r2))
}

/// Returns total decimal digit count of `mantissa` (excluding sign).
pub fn decimal_digit_count(mantissa: i128) -> u8 {
    let mut mag = mantissa.unsigned_abs();
    if mag == 0 {
        return 1;
    }
    let mut count = 0u8;
    while mag > 0 {
        mag /= 10;
        count += 1;
    }
    count
}

/// Adds two decimals exactly, returning `None` on overflow.
pub fn decimal_add(m1: i128, s1: u8, m2: i128, s2: u8) -> Option<(i128, u8)> {
    let target = s1.max(s2).min(MAX_DECIMAL_SCALE);
    let a = rescale_decimal(m1, s1, target)?;
    let b = rescale_decimal(m2, s2, target)?;
    Some((a.checked_add(b)?, target))
}

/// Subtracts two decimals exactly, returning `None` on overflow.
pub fn decimal_sub(m1: i128, s1: u8, m2: i128, s2: u8) -> Option<(i128, u8)> {
    let target = s1.max(s2).min(MAX_DECIMAL_SCALE);
    let a = rescale_decimal(m1, s1, target)?;
    let b = rescale_decimal(m2, s2, target)?;
    Some((a.checked_sub(b)?, target))
}

/// Multiplies two decimals exactly, capping scale at `MAX_DECIMAL_SCALE`.
pub fn decimal_mul(m1: i128, s1: u8, m2: i128, s2: u8) -> Option<(i128, u8)> {
    let raw_scale = s1.checked_add(s2)?;
    let prod = m1.checked_mul(m2)?;
    if raw_scale <= MAX_DECIMAL_SCALE {
        Some((prod, raw_scale))
    } else {
        let excess = raw_scale - MAX_DECIMAL_SCALE;
        let div = pow10_u128(excess)?;
        let neg = prod < 0;
        let mag = prod.unsigned_abs();
        let q = mag / div;
        let rem = mag % div;
        let rounded = if rem >= div / 2 { q.checked_add(1)? } else { q };
        let val = if neg {
            -(rounded as i128)
        } else {
            rounded as i128
        };
        Some((val, MAX_DECIMAL_SCALE))
    }
}

/// Divides two decimals using result scale `s1.max(s2).clamp(6, 18)`.
pub fn decimal_div(m1: i128, s1: u8, m2: i128, s2: u8) -> Option<(i128, u8)> {
    if m2 == 0 {
        return None;
    }
    let out_scale = s1.max(s2).clamp(6, 18);
    // Desired shift: (m1 / 10^s1) / (m2 / 10^s2) * 10^out_scale = m1 * 10^(out_scale + s2 - s1) / m2.
    let shift = out_scale as i32 + s2 as i32 - s1 as i32;
    let num = if shift >= 0 {
        let factor = pow10_i128(shift as u8)?;
        m1.checked_mul(factor)?
    } else {
        rescale_decimal(m1, (-shift) as u8, 0)?
    };
    Some((num.checked_div(m2)?, out_scale))
}

/// Remainder of two exact decimals aligned to `s1.max(s2)`.
pub fn decimal_rem(m1: i128, s1: u8, m2: i128, s2: u8) -> Option<(i128, u8)> {
    if m2 == 0 {
        return None;
    }
    let target = s1.max(s2).min(MAX_DECIMAL_SCALE);
    let a = rescale_decimal(m1, s1, target)?;
    let b = rescale_decimal(m2, s2, target)?;
    Some((a.checked_rem(b)?, target))
}

/// Best-effort conversion of an exact decimal to IEEE-754 `f64` (zero heap allocations).
#[inline]
pub fn decimal_to_f64(mantissa: i128, scale: u8) -> f64 {
    const POW10_F64: [f64; 39] = [
        1e0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15, 1e16,
        1e17, 1e18, 1e19, 1e20, 1e21, 1e22, 1e23, 1e24, 1e25, 1e26, 1e27, 1e28, 1e29, 1e30, 1e31,
        1e32, 1e33, 1e34, 1e35, 1e36, 1e37, 1e38,
    ];
    if let Some(&div) = POW10_F64.get(usize::from(scale)) {
        (mantissa as f64) / div
    } else {
        (mantissa as f64) / 10f64.powi(i32::from(scale))
    }
}

/// Encodes an unsigned `u64` key in big-endian so lexicographic byte order == numeric order.
#[inline]
pub const fn encode_u64_key(v: u64) -> [u8; 8] {
    v.to_be_bytes()
}

/// Decodes a big-endian `u64` key.
#[inline]
pub fn decode_u64_key(bytes: &[u8]) -> Option<u64> {
    Some(u64::from_be_bytes(bytes.try_into().ok()?))
}

/// Encodes a signed `i64` key with sign-bit flip so byte order == signed integer order.
#[inline]
pub const fn encode_i64_key(v: i64) -> [u8; 8] {
    ((v as u64) ^ (1u64 << 63)).to_be_bytes()
}

/// Decodes a sign-flipped `i64` key.
#[inline]
pub fn decode_i64_key(bytes: &[u8]) -> Option<i64> {
    let raw = u64::from_be_bytes(bytes.try_into().ok()?);
    Some((raw ^ (1u64 << 63)) as i64)
}

/// Encodes a slice of typed [`Value`]s into a compact, self-describing binary row.
pub fn encode_row(values: &[Value]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len() * 12 + 4);
    out.extend_from_slice(&(values.len() as u32).to_le_bytes());
    for v in values {
        match v {
            Value::Null => out.push(0),
            Value::Bool(b) => {
                out.push(1);
                out.push(u8::from(*b));
            }
            Value::Int(i) => {
                out.push(2);
                out.extend_from_slice(&i.to_le_bytes());
            }
            Value::Float(f) => {
                out.push(3);
                out.extend_from_slice(&f.to_bits().to_le_bytes());
            }
            Value::Text(s) => {
                out.push(4);
                let b = s.as_bytes();
                out.extend_from_slice(&(b.len() as u32).to_le_bytes());
                out.extend_from_slice(b);
            }
            Value::Blob(b) => {
                out.push(5);
                out.extend_from_slice(&(b.len() as u32).to_le_bytes());
                out.extend_from_slice(b);
            }
            Value::Timestamp(ts) => {
                out.push(6);
                out.extend_from_slice(&ts.to_le_bytes());
            }
            Value::Uuid(u) => {
                out.push(7);
                out.extend_from_slice(u);
            }
            Value::Ip(IpAddr::V4(v4)) => {
                out.push(8);
                out.extend_from_slice(&v4.octets());
            }
            Value::Ip(IpAddr::V6(v6)) => {
                out.push(9);
                out.extend_from_slice(&v6.octets());
            }
            Value::Decimal(mantissa, scale) => {
                out.push(10);
                out.push(*scale);
                out.extend_from_slice(&mantissa.to_le_bytes());
            }
        }
    }
    out
}

/// Decodes a binary row produced by [`encode_row`].
pub fn decode_row(bytes: &[u8]) -> Result<Vec<Value>, CoreError> {
    if bytes.len() < 4 {
        return Err(CoreError::InvalidSuperblock("truncated row header"));
    }
    let count = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
    let mut pos = 4usize;
    let mut out = Vec::with_capacity(count.min(2048));

    for _ in 0..count {
        let Some(&tag) = bytes.get(pos) else {
            return Err(CoreError::InvalidSuperblock("truncated row value tag"));
        };
        pos += 1;
        match tag {
            0 => out.push(Value::Null),
            1 => {
                let Some(&b) = bytes.get(pos) else {
                    return Err(CoreError::InvalidSuperblock("truncated bool"));
                };
                pos += 1;
                out.push(Value::Bool(b != 0));
            }
            2 => {
                if pos + 8 > bytes.len() {
                    return Err(CoreError::InvalidSuperblock("truncated int"));
                }
                let v = i64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap());
                pos += 8;
                out.push(Value::Int(v));
            }
            3 => {
                if pos + 8 > bytes.len() {
                    return Err(CoreError::InvalidSuperblock("truncated float"));
                }
                let v = f64::from_bits(u64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap()));
                pos += 8;
                out.push(Value::Float(v));
            }
            4 => {
                if pos + 4 > bytes.len() {
                    return Err(CoreError::InvalidSuperblock("truncated text len"));
                }
                let len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4;
                if pos + len > bytes.len() {
                    return Err(CoreError::InvalidSuperblock("truncated text body"));
                }
                let s = String::from_utf8(bytes[pos..pos + len].to_vec())
                    .map_err(|_| CoreError::InvalidSuperblock("invalid utf-8 in text value"))?;
                pos += len;
                out.push(Value::Text(s));
            }
            5 => {
                if pos + 4 > bytes.len() {
                    return Err(CoreError::InvalidSuperblock("truncated blob len"));
                }
                let len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4;
                if pos + len > bytes.len() {
                    return Err(CoreError::InvalidSuperblock("truncated blob body"));
                }
                let b = bytes[pos..pos + len].to_vec();
                pos += len;
                out.push(Value::Blob(b));
            }
            6 => {
                if pos + 8 > bytes.len() {
                    return Err(CoreError::InvalidSuperblock("truncated timestamp"));
                }
                let ts = i64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap());
                pos += 8;
                out.push(Value::Timestamp(ts));
            }
            7 => {
                if pos + 16 > bytes.len() {
                    return Err(CoreError::InvalidSuperblock("truncated uuid"));
                }
                let u: [u8; 16] = bytes[pos..pos + 16].try_into().unwrap();
                pos += 16;
                out.push(Value::Uuid(u));
            }
            8 => {
                if pos + 4 > bytes.len() {
                    return Err(CoreError::InvalidSuperblock("truncated ipv4"));
                }
                let o: [u8; 4] = bytes[pos..pos + 4].try_into().unwrap();
                pos += 4;
                out.push(Value::Ip(IpAddr::V4(Ipv4Addr::from(o))));
            }
            9 => {
                if pos + 16 > bytes.len() {
                    return Err(CoreError::InvalidSuperblock("truncated ipv6"));
                }
                let o: [u8; 16] = bytes[pos..pos + 16].try_into().unwrap();
                pos += 16;
                out.push(Value::Ip(IpAddr::V6(Ipv6Addr::from(o))));
            }
            10 => {
                if pos + 17 > bytes.len() {
                    return Err(CoreError::InvalidSuperblock("truncated decimal"));
                }
                let scale = bytes[pos];
                if scale > MAX_DECIMAL_SCALE {
                    return Err(CoreError::InvalidSuperblock("invalid decimal scale"));
                }
                let mantissa = i128::from_le_bytes(bytes[pos + 1..pos + 17].try_into().unwrap());
                pos += 17;
                out.push(Value::Decimal(mantissa, scale));
            }
            _ => return Err(CoreError::InvalidSuperblock("unknown row value tag")),
        }
    }
    Ok(out)
}

/// Selectively decodes only `projection` column indices from a binary row produced by [`encode_row`].
///
/// Unprojected `Text` and `Blob` columns are skipped in `O(1)` via their 4-byte length headers
/// without heap allocation or UTF-8 validation, keeping full-table `SeqScan` memory flat even
/// when rows carry multi-megabyte `LONGTEXT`/`BLOB` payloads.
pub fn decode_row_projected(bytes: &[u8], projection: &[usize]) -> Result<Vec<Value>, CoreError> {
    if bytes.len() < 4 {
        return Err(CoreError::InvalidSuperblock("truncated row header"));
    }
    let count = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
    if projection.is_empty() {
        return Ok(Vec::new());
    }

    // 1. Compute highest needed column index and per-slot reference counts so single-use values move cleanly.
    let max_needed = projection.iter().copied().max().unwrap_or(0);
    let slot_len = count.min(max_needed.saturating_add(1));
    let mut ref_counts = vec![0u16; slot_len];
    for &idx in projection {
        if idx < slot_len {
            ref_counts[idx] = ref_counts[idx].saturating_add(1);
        }
    }

    // 2. Walk columns `0..slot_len`, decoding needed slots and length-jumping over unneeded ones.
    let mut slots: Vec<Option<Value>> = vec![None; slot_len];
    let mut pos = 4usize;
    for col_idx in 0..slot_len {
        let Some(&tag) = bytes.get(pos) else {
            return Err(CoreError::InvalidSuperblock("truncated row value tag"));
        };
        pos += 1;
        let want = ref_counts[col_idx] > 0;
        match tag {
            0 => {
                if want {
                    slots[col_idx] = Some(Value::Null);
                }
            }
            1 => {
                let Some(&b) = bytes.get(pos) else {
                    return Err(CoreError::InvalidSuperblock("truncated bool"));
                };
                pos += 1;
                if want {
                    slots[col_idx] = Some(Value::Bool(b != 0));
                }
            }
            2 => {
                if pos + 8 > bytes.len() {
                    return Err(CoreError::InvalidSuperblock("truncated int"));
                }
                if want {
                    let v = i64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap());
                    slots[col_idx] = Some(Value::Int(v));
                }
                pos += 8;
            }
            3 => {
                if pos + 8 > bytes.len() {
                    return Err(CoreError::InvalidSuperblock("truncated float"));
                }
                if want {
                    let v =
                        f64::from_bits(u64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap()));
                    slots[col_idx] = Some(Value::Float(v));
                }
                pos += 8;
            }
            4 => {
                if pos + 4 > bytes.len() {
                    return Err(CoreError::InvalidSuperblock("truncated text len"));
                }
                let len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4;
                if pos + len > bytes.len() {
                    return Err(CoreError::InvalidSuperblock("truncated text body"));
                }
                if want {
                    let s = String::from_utf8(bytes[pos..pos + len].to_vec())
                        .map_err(|_| CoreError::InvalidSuperblock("invalid utf-8 in text value"))?;
                    slots[col_idx] = Some(Value::Text(s));
                }
                pos += len;
            }
            5 => {
                if pos + 4 > bytes.len() {
                    return Err(CoreError::InvalidSuperblock("truncated blob len"));
                }
                let len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4;
                if pos + len > bytes.len() {
                    return Err(CoreError::InvalidSuperblock("truncated blob body"));
                }
                if want {
                    slots[col_idx] = Some(Value::Blob(bytes[pos..pos + len].to_vec()));
                }
                pos += len;
            }
            6 => {
                if pos + 8 > bytes.len() {
                    return Err(CoreError::InvalidSuperblock("truncated timestamp"));
                }
                if want {
                    let ts = i64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap());
                    slots[col_idx] = Some(Value::Timestamp(ts));
                }
                pos += 8;
            }
            7 => {
                if pos + 16 > bytes.len() {
                    return Err(CoreError::InvalidSuperblock("truncated uuid"));
                }
                if want {
                    let u: [u8; 16] = bytes[pos..pos + 16].try_into().unwrap();
                    slots[col_idx] = Some(Value::Uuid(u));
                }
                pos += 16;
            }
            8 => {
                if pos + 4 > bytes.len() {
                    return Err(CoreError::InvalidSuperblock("truncated ipv4"));
                }
                if want {
                    let o: [u8; 4] = bytes[pos..pos + 4].try_into().unwrap();
                    slots[col_idx] = Some(Value::Ip(IpAddr::V4(Ipv4Addr::from(o))));
                }
                pos += 4;
            }
            9 => {
                if pos + 16 > bytes.len() {
                    return Err(CoreError::InvalidSuperblock("truncated ipv6"));
                }
                if want {
                    let o: [u8; 16] = bytes[pos..pos + 16].try_into().unwrap();
                    slots[col_idx] = Some(Value::Ip(IpAddr::V6(Ipv6Addr::from(o))));
                }
                pos += 16;
            }
            10 => {
                if pos + 17 > bytes.len() {
                    return Err(CoreError::InvalidSuperblock("truncated decimal"));
                }
                let scale = bytes[pos];
                if scale > MAX_DECIMAL_SCALE {
                    return Err(CoreError::InvalidSuperblock("invalid decimal scale"));
                }
                if want {
                    let mantissa =
                        i128::from_le_bytes(bytes[pos + 1..pos + 17].try_into().unwrap());
                    slots[col_idx] = Some(Value::Decimal(mantissa, scale));
                }
                pos += 17;
            }
            _ => return Err(CoreError::InvalidSuperblock("unknown row value tag")),
        }
    }

    // 3. Assemble output in exact `projection` order, moving values on final reference.
    let mut out = Vec::with_capacity(projection.len());
    for &idx in projection {
        if idx < slot_len {
            ref_counts[idx] -= 1;
            let v = if ref_counts[idx] == 0 {
                slots[idx].take().unwrap_or(Value::Null)
            } else {
                slots[idx].clone().unwrap_or(Value::Null)
            };
            out.push(v);
        } else {
            out.push(Value::Null);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn row_roundtrip_and_order_preserving_keys() {
        let row = vec![
            Value::Null,
            Value::Bool(true),
            Value::Int(-42),
            Value::Float(3.5),
            Value::Text("api.example.net".into()),
            Value::Blob(vec![1, 2, 3]),
            Value::Timestamp(1_766_000_000),
            Value::Uuid([7u8; 16]),
            Value::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            Value::Decimal(-123_456, 4),
        ];
        let enc = encode_row(&row);
        assert_eq!(decode_row(&enc).unwrap(), row);

        assert!(encode_i64_key(-100) < encode_i64_key(-1));
        assert!(encode_i64_key(-1) < encode_i64_key(0));
        assert!(encode_i64_key(0) < encode_i64_key(100));
        assert_eq!(decode_i64_key(&encode_i64_key(-999)), Some(-999));

        // Exact decimal arithmetic & formatting checks.
        let (m1, s1) = parse_decimal_str("0.1").unwrap();
        let (m2, s2) = parse_decimal_str("0.2").unwrap();
        let (ms, ss) = decimal_add(m1, s1, m2, s2).unwrap();
        assert_eq!(format_decimal(ms, ss), "0.3");
        assert_eq!(format_decimal(-5, 2), "-0.05");
        assert_eq!(cmp_decimal(100, 2, 10, 1), Ordering::Equal);
        assert_eq!(cmp_decimal(-25, 2, 0, 0), Ordering::Less);
        assert_eq!(decimal_floor_parts(-25, 2).0, -1);
        assert_eq!(normalize_decimal(12_000, 3), (12, 0));

        // Projected decode skips unprojected large Text/Blob columns and handles duplicate/schema-evolved indices.
        assert_eq!(
            decode_row_projected(&enc, &[]).unwrap(),
            Vec::<Value>::new()
        );
        assert_eq!(
            decode_row_projected(&enc, &[6, 2, 9, 2, 99]).unwrap(),
            vec![
                Value::Timestamp(1_766_000_000),
                Value::Int(-42),
                Value::Decimal(-123_456, 4),
                Value::Int(-42),
                Value::Null,
            ]
        );
    }
}
