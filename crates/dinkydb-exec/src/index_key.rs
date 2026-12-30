//! Order-preserving, prefix-free binary key encoding for persistent B+Tree secondary indexes.
//!
//! Every [`Value`] variant encodes with a fixed type tag and self-delimiting payload whose
//! lexicographic byte order strictly matches SQL `ASC` sort order (bitwise-inverted for `DESC`).
//! Because no encoded value is ever a prefix of a distinct value, composite keys and inclusive
//! range scans (`[lo, hi]`) on `"_dinky_idx_<name>"` B+Trees are exact without sentinel collisions.

use std::net::IpAddr;

use dinkydb_core::{decimal_floor_parts, encode_i64_key, Value};
use dinkydb_sql::SortOrder;

/// Reserved prefix for persistent secondary B+Tree index tables in `StorageEngine`.
pub const INDEX_TABLE_PREFIX: &str = "_dinky_idx_";

/// High-byte suffix appended to inclusive upper range keys when scanning prefix-free keys.
const MAX_KEY_SUFFIX_LEN: usize = 512;

/// Canonical backing `StorageEngine` table name for secondary B+Tree index `index_name_lower`.
#[inline]
pub fn index_table_name(index_name_lower: &str) -> String {
    format!("{INDEX_TABLE_PREFIX}{index_name_lower}")
}

/// Encodes an IEEE-754 `f64` into 8 big-endian bytes preserving total numeric order
/// (`-inf < -1.0 < 0.0 == -0.0 < 1.0 < +inf < NaN`).
#[inline]
pub fn encode_f64_key(v: f64) -> [u8; 8] {
    let norm = if v == 0.0 { 0.0 } else { v };
    let bits = norm.to_bits();
    let ordered = if norm.is_nan() {
        u64::MAX
    } else if (bits >> 63) != 0 {
        !bits
    } else {
        bits ^ (1u64 << 63)
    };
    ordered.to_be_bytes()
}

/// Appends an order-preserving, prefix-free binary encoding of `val` onto `out`.
pub fn encode_index_value(val: &Value, order: SortOrder, out: &mut Vec<u8>) {
    let start = out.len();
    match val {
        Value::Null => out.push(0x00),
        Value::Bool(b) => {
            out.push(0x01);
            out.push(u8::from(*b));
        }
        Value::Int(i) => {
            out.push(0x02);
            out.extend_from_slice(&encode_i64_key(*i));
        }
        Value::Float(f) => {
            out.push(0x03);
            out.extend_from_slice(&encode_f64_key(*f));
        }
        Value::Text(s) => {
            out.push(0x04);
            encode_escaped_bytes(s.as_bytes(), out);
        }
        Value::Blob(b) => {
            out.push(0x05);
            encode_escaped_bytes(b, out);
        }
        Value::Timestamp(ts) => {
            out.push(0x06);
            out.extend_from_slice(&encode_i64_key(*ts));
        }
        Value::Uuid(u) => {
            out.push(0x07);
            out.extend_from_slice(u);
        }
        Value::Ip(IpAddr::V4(v4)) => {
            out.push(0x08);
            out.extend_from_slice(&v4.octets());
        }
        Value::Ip(IpAddr::V6(v6)) => {
            out.push(0x09);
            out.extend_from_slice(&v6.octets());
        }
        Value::Decimal(m, s) => {
            out.push(0x0A);
            let (q, r) = decimal_floor_parts(*m, *s);
            let q_ord = (q as u128) ^ (1u128 << 127);
            out.extend_from_slice(&q_ord.to_be_bytes());
            out.extend_from_slice(&r.to_be_bytes());
        }
    }
    if order == SortOrder::Desc {
        for b in &mut out[start..] {
            *b ^= 0xFF;
        }
    }
}

/// Encodes variable-length bytes using `0x00 -> [0x00, 0xFF]` escaping and `[0x00, 0x00]`
/// termination, preserving strict lexicographic order across arbitrary embedded NULs.
#[inline]
fn encode_escaped_bytes(bytes: &[u8], out: &mut Vec<u8>) {
    out.reserve(bytes.len() + 2);
    // SIMD fast path: 99.9%+ of keys/strings contain no embedded NULs -> single bulk memcpy.
    let first_nul = dinkydb_hw::scan_byte(bytes, 0x00, 0);
    if first_nul == bytes.len() {
        out.extend_from_slice(bytes);
        out.extend_from_slice(&[0x00, 0x00]);
        return;
    }
    out.extend_from_slice(&bytes[..first_nul]);
    for &b in &bytes[first_nul..] {
        if b == 0x00 {
            out.push(0x00);
            out.push(0xFF);
        } else {
            out.push(b);
        }
    }
    out.push(0x00);
    out.push(0x00);
}

/// Encodes a composite prefix of indexed column values in their respective sort orders.
pub fn encode_index_prefix(values: &[Value], orders: &[SortOrder]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len() * 16);
    for (v, &ord) in values.iter().zip(orders.iter()) {
        encode_index_value(v, ord, &mut out);
    }
    out
}

/// Encodes the full B+Tree key for an entry in `"_dinky_idx_<name>"`.
///
/// - For `UNIQUE` indexes with all non-NULL values: returns just the encoded column prefix so
///   uniqueness probes are a single `O(log N)` point get.
/// - For non-unique indexes (and rows containing `NULL` in a `UNIQUE` index, since SQL treats
///   `NULL`s as distinct): appends `pk_bytes` so `(indexed_cols, pk)` is unique in the B+Tree.
pub fn encode_index_entry_key(
    values: &[Value],
    orders: &[SortOrder],
    pk_bytes: &[u8],
    unique: bool,
) -> Vec<u8> {
    let mut key = encode_index_prefix(values, orders);
    let has_null = values.iter().any(|v| matches!(v, Value::Null));
    if !unique || has_null {
        key.extend_from_slice(pk_bytes);
    }
    key
}

/// Builds inclusive `(lo_key, hi_key)` B+Tree scan bounds for a prefix of equality predicates
/// `eq_vals` plus an optional range `(range_lo, range_hi)` on the immediately following column.
///
/// Returns `None` if the range is provably empty (e.g., `lo > hi` or any bound is `NULL`).
pub fn build_index_scan_bounds(
    eq_vals: &[Value],
    eq_orders: &[SortOrder],
    range_col: Option<(Option<&Value>, Option<&Value>, SortOrder)>,
) -> Option<(Vec<u8>, Vec<u8>)> {
    if eq_vals.iter().any(|v| matches!(v, Value::Null)) {
        return None;
    }
    let prefix = encode_index_prefix(eq_vals, eq_orders);

    let (lo_key, hi_key) = match range_col {
        None => {
            let mut hi = prefix.clone();
            hi.extend(std::iter::repeat_n(0xFFu8, MAX_KEY_SUFFIX_LEN));
            (prefix, hi)
        }
        Some((lo_opt, hi_opt, order)) => {
            if lo_opt.is_some_and(|v| matches!(v, Value::Null))
                || hi_opt.is_some_and(|v| matches!(v, Value::Null))
            {
                return None;
            }
            match order {
                SortOrder::Asc => {
                    let mut lo = prefix.clone();
                    match lo_opt {
                        Some(v) => encode_index_value(v, SortOrder::Asc, &mut lo),
                        // Skip NULL (tag 0x00); all non-null types start at >= 0x01.
                        None => lo.push(0x01),
                    }
                    let mut hi = prefix;
                    if let Some(v) = hi_opt {
                        encode_index_value(v, SortOrder::Asc, &mut hi);
                    }
                    hi.extend(std::iter::repeat_n(0xFFu8, MAX_KEY_SUFFIX_LEN));
                    (lo, hi)
                }
                SortOrder::Desc => {
                    // In DESC, larger logical values encode to smaller keys, and NULL encodes to
                    // 0xFF while all non-null tags invert to 0xF6..=0xFE.
                    let mut lo = prefix.clone();
                    if let Some(v) = hi_opt {
                        encode_index_value(v, SortOrder::Desc, &mut lo);
                    }
                    let mut hi = prefix;
                    match lo_opt {
                        Some(v) => encode_index_value(v, SortOrder::Desc, &mut hi),
                        None => hi.push(0xFE),
                    }
                    hi.extend(std::iter::repeat_n(0xFFu8, MAX_KEY_SUFFIX_LEN));
                    (lo, hi)
                }
            }
        }
    };

    if lo_key > hi_key {
        return None;
    }
    Some((lo_key, hi_key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn enc(v: &Value, ord: SortOrder) -> Vec<u8> {
        let mut out = Vec::new();
        encode_index_value(v, ord, &mut out);
        out
    }

    #[test]
    fn order_preserving_across_types_and_desc() {
        let ints = [i64::MIN, -1000, -1, 0, 1, 42, i64::MAX];
        for w in ints.windows(2) {
            assert!(
                enc(&Value::Int(w[0]), SortOrder::Asc) < enc(&Value::Int(w[1]), SortOrder::Asc)
            );
            assert!(
                enc(&Value::Int(w[0]), SortOrder::Desc) > enc(&Value::Int(w[1]), SortOrder::Desc)
            );
        }

        let floats = [
            f64::NEG_INFINITY,
            -100.5,
            -0.001,
            0.0,
            0.001,
            100.5,
            f64::INFINITY,
        ];
        for w in floats.windows(2) {
            assert!(
                enc(&Value::Float(w[0]), SortOrder::Asc) < enc(&Value::Float(w[1]), SortOrder::Asc)
            );
            assert!(
                enc(&Value::Float(w[0]), SortOrder::Desc)
                    > enc(&Value::Float(w[1]), SortOrder::Desc)
            );
        }
        assert_eq!(
            enc(&Value::Float(-0.0), SortOrder::Asc),
            enc(&Value::Float(0.0), SortOrder::Asc)
        );

        let texts = ["", "\0", "\0a", "a", "a\0", "a\0b", "aa", "ab", "b"];
        for w in texts.windows(2) {
            let a = enc(&Value::Text(w[0].into()), SortOrder::Asc);
            let b = enc(&Value::Text(w[1].into()), SortOrder::Asc);
            assert!(a < b, "ASC failed for {:?} < {:?}", w[0], w[1]);
            let da = enc(&Value::Text(w[0].into()), SortOrder::Desc);
            let db = enc(&Value::Text(w[1].into()), SortOrder::Desc);
            assert!(da > db, "DESC failed for {:?} > {:?}", w[0], w[1]);
        }

        assert!(
            enc(
                &Value::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
                SortOrder::Asc
            ) < enc(
                &Value::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
                SortOrder::Asc
            )
        );
        assert!(
            enc(&Value::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST)), SortOrder::Asc)
                > enc(&Value::Ip(IpAddr::V4(Ipv4Addr::BROADCAST)), SortOrder::Asc)
        );

        let decs = [
            Value::Decimal(-1050, 2),
            Value::Decimal(-25, 2),
            Value::Decimal(0, 0),
            Value::Decimal(10, 1),
            Value::Decimal(1025, 2),
        ];
        for w in decs.windows(2) {
            assert!(enc(&w[0], SortOrder::Asc) < enc(&w[1], SortOrder::Asc));
            assert!(enc(&w[0], SortOrder::Desc) > enc(&w[1], SortOrder::Desc));
        }
        assert_eq!(
            enc(&Value::Decimal(100, 2), SortOrder::Asc),
            enc(&Value::Decimal(10, 1), SortOrder::Asc)
        );
    }

    #[test]
    fn prefix_bounds_exclude_nulls_and_neighbors() {
        let orders = [SortOrder::Asc, SortOrder::Desc];
        let k_a_10 = encode_index_entry_key(
            &[Value::Text("a".into()), Value::Int(10)],
            &orders,
            b"pk1",
            false,
        );
        let k_a_20 = encode_index_entry_key(
            &[Value::Text("a".into()), Value::Int(20)],
            &orders,
            b"pk2",
            false,
        );
        let k_a_null = encode_index_entry_key(
            &[Value::Text("a".into()), Value::Null],
            &orders,
            b"pk3",
            false,
        );
        let k_ab_10 = encode_index_entry_key(
            &[Value::Text("ab".into()), Value::Int(10)],
            &orders,
            b"pk4",
            false,
        );

        // `col1 = 'a' AND col2 BETWEEN 10 AND 15` (col2 is DESC!)
        let (lo, hi) = build_index_scan_bounds(
            &[Value::Text("a".into())],
            &[SortOrder::Asc],
            Some((
                Some(&Value::Int(10)),
                Some(&Value::Int(15)),
                SortOrder::Desc,
            )),
        )
        .unwrap();

        assert!(k_a_10 >= lo && k_a_10 <= hi);
        assert!(!(k_a_20 >= lo && k_a_20 <= hi));
        assert!(!(k_a_null >= lo && k_a_null <= hi));
        assert!(!(k_ab_10 >= lo && k_ab_10 <= hi));
    }
}
