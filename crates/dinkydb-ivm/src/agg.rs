//! Deterministic value ordering, group keys, and incremental per-group aggregate states.

use std::cmp::Ordering;
use std::collections::btree_map::Entry;
use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};

use dinkydb_core::{cmp_decimal, format_decimal, normalize_decimal, Value};

use crate::IvmError;

/// Wrapper around [`dinkydb_core::Value`] providing a total deterministic order.
///
/// Cross-type ordering follows a fixed discriminant rank:
/// `Null < Bool < Int < Float < Text < Blob < Timestamp < Uuid < Ip`.
/// Floats use [`f64::total_cmp`] (consistent with bit-level `Eq`/`Hash`).
#[derive(Debug, Clone)]
pub struct OrderedValue(pub Value);

impl OrderedValue {
    /// Hashes a [`Value`] reference with identical semantics to `Hash for OrderedValue` (zero cloning).
    #[inline]
    pub fn hash_value<H: Hasher>(v: &Value, state: &mut H) {
        Self::rank_of(v).hash(state);
        match v {
            Value::Null => {}
            Value::Bool(b) => b.hash(state),
            Value::Int(i) => i.hash(state),
            Value::Float(f) => f.to_bits().hash(state),
            Value::Decimal(m, s) => {
                let (nm, ns) = normalize_decimal(*m, *s);
                nm.hash(state);
                ns.hash(state);
            }
            Value::Text(s) => s.hash(state),
            Value::Blob(b) => b.hash(state),
            Value::Timestamp(ts) => ts.hash(state),
            Value::Uuid(u) => u.hash(state),
            Value::Ip(ip) => ip.hash(state),
        }
    }

    /// Compares two [`Value`] references directly with identical total ordering to [`Ord`], zero cloning.
    #[inline]
    pub fn cmp_values(lhs: &Value, rhs: &Value) -> Ordering {
        match (lhs, rhs) {
            (Value::Null, Value::Null) => Ordering::Equal,
            (Value::Bool(a), Value::Bool(b)) => a.cmp(b),
            (Value::Int(a), Value::Int(b)) => a.cmp(b),
            (Value::Float(a), Value::Float(b)) => a.total_cmp(b),
            (Value::Decimal(m1, s1), Value::Decimal(m2, s2)) => cmp_decimal(*m1, *s1, *m2, *s2),
            (Value::Text(a), Value::Text(b)) => a.cmp(b),
            (Value::Blob(a), Value::Blob(b)) => a.cmp(b),
            (Value::Timestamp(a), Value::Timestamp(b)) => a.cmp(b),
            (Value::Uuid(a), Value::Uuid(b)) => a.cmp(b),
            (Value::Ip(a), Value::Ip(b)) => a.cmp(b),
            _ => Self::rank_of(lhs).cmp(&Self::rank_of(rhs)),
        }
    }

    #[inline]
    fn rank_of(v: &Value) -> u8 {
        match v {
            Value::Null => 0,
            Value::Bool(_) => 1,
            Value::Int(_) => 2,
            Value::Float(_) => 3,
            Value::Decimal(_, _) => 3,
            Value::Text(_) => 4,
            Value::Blob(_) => 5,
            Value::Timestamp(_) => 6,
            Value::Uuid(_) => 7,
            Value::Ip(_) => 8,
        }
    }

    /// Returns the discriminant rank used for cross-type total ordering.
    #[inline]
    fn rank(&self) -> u8 {
        Self::rank_of(&self.0)
    }

    /// Borrows the underlying [`Value`].
    #[inline]
    pub fn as_value(&self) -> &Value {
        &self.0
    }

    /// Unwraps and returns a cloned [`Value`].
    #[inline]
    pub fn to_value(&self) -> Value {
        self.0.clone()
    }

    /// Consumes the wrapper and returns the inner [`Value`].
    #[inline]
    pub fn into_inner(self) -> Value {
        self.0
    }

    /// Returns `true` if the inner value is [`Value::Null`].
    #[inline]
    pub fn is_null(&self) -> bool {
        matches!(self.0, Value::Null)
    }
}

impl From<Value> for OrderedValue {
    #[inline]
    fn from(v: Value) -> Self {
        Self(v)
    }
}

impl From<OrderedValue> for Value {
    #[inline]
    fn from(v: OrderedValue) -> Self {
        v.0
    }
}

impl PartialEq for OrderedValue {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for OrderedValue {}

impl PartialOrd for OrderedValue {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for OrderedValue {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        Self::cmp_values(&self.0, &other.0)
    }
}

impl Hash for OrderedValue {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.rank().hash(state);
        match &self.0 {
            Value::Null => {}
            Value::Bool(b) => b.hash(state),
            Value::Int(i) => i.hash(state),
            // Bit-level hash matches f64::total_cmp equivalence classes.
            Value::Float(f) => f.to_bits().hash(state),
            Value::Decimal(m, s) => {
                // Canonicalize trailing zeros so 1.0 and 1.00 hash identically.
                let (nm, ns) = normalize_decimal(*m, *s);
                nm.hash(state);
                ns.hash(state);
            }
            Value::Text(s) => s.hash(state),
            Value::Blob(b) => b.hash(state),
            Value::Timestamp(ts) => ts.hash(state),
            Value::Uuid(u) => u.hash(state),
            Value::Ip(ip) => ip.hash(state),
        }
    }
}

/// Ordered composite key representing a group or tuple in a Z-set.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GroupKey(pub Vec<OrderedValue>);

impl GroupKey {
    /// Creates an empty group key (for ungrouped global aggregations).
    #[inline]
    pub fn empty() -> Self {
        Self(Vec::new())
    }

    /// Extracts selected column positions from `row`, defaulting out-of-bounds indices to `Null`.
    pub fn from_row_cols(row: &[Value], cols: &[usize]) -> Self {
        let mut key = Vec::with_capacity(cols.len());
        for &col in cols {
            let val = row.get(col).cloned().unwrap_or(Value::Null);
            key.push(OrderedValue(val));
        }
        Self(key)
    }

    /// Wraps a full slice of values into a [`GroupKey`].
    pub fn from_values(values: &[Value]) -> Self {
        Self(values.iter().cloned().map(OrderedValue).collect())
    }

    /// Converts the key back into raw [`Value`]s.
    pub fn to_values(&self) -> Vec<Value> {
        self.0.iter().map(|v| v.0.clone()).collect()
    }

    /// Number of key columns.
    #[inline]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the key has zero columns.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Supported incremental aggregate functions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AggSpec {
    /// `COUNT(*)` — counts all rows in the group (including `NULL`s).
    CountAll,
    /// `COUNT(col)` — counts rows where `col` is non-`NULL`.
    CountCol(usize),
    /// `SUM(col)` over `Int` values (`i128` internal accumulator prevents intermediate overflow).
    SumInt(usize),
    /// `SUM(col)` over `Float` (and widened `Int`) values using Neumaier compensated summation.
    SumFloat(usize),
    /// `AVG(col)` over `Float` (and widened `Int`) values using exact sum + count tracking.
    AvgFloat(usize),
    /// `MIN(col)` ignoring `NULL`, maintained via a sorted multiplicity map for exact retractions.
    Min(usize),
    /// `MAX(col)` ignoring `NULL`, maintained via a sorted multiplicity map for exact retractions.
    Max(usize),
    /// `COUNT(*) FILTER (WHERE col = target)` (supports `SUM(CASE WHEN col = target THEN 1 ELSE 0 END)`).
    CountWhereEq { col: usize, target: OrderedValue },
}

/// Incremental state maintained per group for a single [`AggSpec`].
#[derive(Debug, Clone)]
pub enum AggState {
    CountAll(i64),
    CountCol(i64),
    SumInt {
        sum: i128,
        non_null_count: i64,
    },
    SumFloat {
        sum: f64,
        comp: f64,
        non_null_count: i64,
    },
    AvgFloat {
        sum: f64,
        comp: f64,
        non_null_count: i64,
    },
    Min(BTreeMap<OrderedValue, u64>),
    Max(BTreeMap<OrderedValue, u64>),
    CountWhereEq(i64),
}

impl AggState {
    /// Creates an empty accumulator matching `spec`.
    pub fn new(spec: &AggSpec) -> Self {
        match spec {
            AggSpec::CountAll => Self::CountAll(0),
            AggSpec::CountCol(_) => Self::CountCol(0),
            AggSpec::SumInt(_) => Self::SumInt {
                sum: 0,
                non_null_count: 0,
            },
            AggSpec::SumFloat(_) => Self::SumFloat {
                sum: 0.0,
                comp: 0.0,
                non_null_count: 0,
            },
            AggSpec::AvgFloat(_) => Self::AvgFloat {
                sum: 0.0,
                comp: 0.0,
                non_null_count: 0,
            },
            AggSpec::Min(_) => Self::Min(BTreeMap::new()),
            AggSpec::Max(_) => Self::Max(BTreeMap::new()),
            AggSpec::CountWhereEq { .. } => Self::CountWhereEq(0),
        }
    }

    /// Applies one weighted row delta (`weight > 0` insert, `weight < 0` delete).
    ///
    /// Runs in `O(1)` for counters/sums/averages and `O(log distinct_vals)` for `MIN`/`MAX`.
    ///
    /// # Errors
    /// Returns [`IvmError::InvalidRetraction`] if a negative delta removes a `MIN`/`MAX`
    /// value not currently present in the multiset, or [`IvmError::WeightOverflow`] on overflow.
    pub fn apply_row(
        &mut self,
        spec: &AggSpec,
        row: &[Value],
        weight: i64,
        view_name: &str,
    ) -> Result<(), IvmError> {
        if weight == 0 {
            return Ok(());
        }

        match (self, spec) {
            (Self::CountAll(c), AggSpec::CountAll) => {
                *c = c.checked_add(weight).ok_or(IvmError::WeightOverflow)?;
            }
            (Self::CountCol(c), AggSpec::CountCol(col)) => {
                if row.get(*col).is_some_and(|v| !matches!(v, Value::Null)) {
                    *c = c.checked_add(weight).ok_or(IvmError::WeightOverflow)?;
                }
            }
            (
                Self::SumInt {
                    sum,
                    non_null_count,
                },
                AggSpec::SumInt(col),
            ) => {
                if let Some(Value::Int(v)) = row.get(*col) {
                    let contrib = i128::from(*v)
                        .checked_mul(i128::from(weight))
                        .ok_or(IvmError::WeightOverflow)?;
                    *sum = sum.checked_add(contrib).ok_or(IvmError::WeightOverflow)?;
                    *non_null_count = non_null_count
                        .checked_add(weight)
                        .ok_or(IvmError::WeightOverflow)?;
                }
            }
            (
                Self::SumFloat {
                    sum,
                    comp,
                    non_null_count,
                },
                AggSpec::SumFloat(col),
            )
            | (
                Self::AvgFloat {
                    sum,
                    comp,
                    non_null_count,
                },
                AggSpec::AvgFloat(col),
            ) => {
                if let Some(num) = row.get(*col).and_then(as_f64) {
                    let delta = num * (weight as f64);
                    neumaier_add(sum, comp, delta);
                    *non_null_count = non_null_count
                        .checked_add(weight)
                        .ok_or(IvmError::WeightOverflow)?;
                    // Reset residual rounding drift when all numeric values retract.
                    if *non_null_count == 0 {
                        *sum = 0.0;
                        *comp = 0.0;
                    }
                }
            }
            (Self::Min(map), AggSpec::Min(col)) | (Self::Max(map), AggSpec::Max(col)) => {
                if let Some(v) = row.get(*col).filter(|v| !matches!(v, Value::Null)) {
                    apply_multiset(map, OrderedValue(v.clone()), weight, view_name, *col)?;
                }
            }
            (Self::CountWhereEq(c), AggSpec::CountWhereEq { col, target }) => {
                let actual = row.get(*col).cloned().unwrap_or(Value::Null);
                if OrderedValue(actual) == *target {
                    *c = c.checked_add(weight).ok_or(IvmError::WeightOverflow)?;
                }
            }
            _ => {
                return Err(IvmError::SpecStateMismatch {
                    view: view_name.to_string(),
                });
            }
        }

        Ok(())
    }

    /// Materializes the current aggregate result into a [`Value`].
    pub fn finalize(&self) -> Value {
        match self {
            Self::CountAll(c) | Self::CountCol(c) | Self::CountWhereEq(c) => Value::Int(*c),
            Self::SumInt {
                sum,
                non_null_count,
            } => {
                if *non_null_count == 0 {
                    Value::Null
                } else {
                    Value::Int(*sum as i64)
                }
            }
            Self::SumFloat {
                sum,
                comp,
                non_null_count,
            } => {
                if *non_null_count == 0 {
                    Value::Null
                } else {
                    Value::Float(normalize_zero(*sum + *comp))
                }
            }
            Self::AvgFloat {
                sum,
                comp,
                non_null_count,
            } => {
                if *non_null_count == 0 {
                    Value::Null
                } else {
                    Value::Float(normalize_zero((*sum + *comp) / (*non_null_count as f64)))
                }
            }
            Self::Min(map) => map
                .first_key_value()
                .map(|(k, _)| k.0.clone())
                .unwrap_or(Value::Null),
            Self::Max(map) => map
                .last_key_value()
                .map(|(k, _)| k.0.clone())
                .unwrap_or(Value::Null),
        }
    }
}

#[inline]
fn as_f64(value: &Value) -> Option<f64> {
    match value {
        Value::Float(f) => Some(*f),
        Value::Int(i) => Some(*i as f64),
        Value::Decimal(m, s) => format_decimal(*m, *s).parse::<f64>().ok(),
        _ => None,
    }
}

/// Neumaier compensated floating-point addition to limit cancellation drift across retractions.
#[inline]
fn neumaier_add(sum: &mut f64, comp: &mut f64, value: f64) {
    let t = *sum + value;
    if sum.abs() >= value.abs() {
        *comp += (*sum - t) + value;
    } else {
        *comp += (value - t) + *sum;
    }
    *sum = t;
}

#[inline]
fn normalize_zero(v: f64) -> f64 {
    if v == 0.0 {
        0.0
    } else {
        v
    }
}

fn apply_multiset(
    map: &mut BTreeMap<OrderedValue, u64>,
    key: OrderedValue,
    weight: i64,
    view_name: &str,
    col: usize,
) -> Result<(), IvmError> {
    let mag = weight.unsigned_abs();
    if weight > 0 {
        match map.entry(key) {
            Entry::Vacant(slot) => {
                slot.insert(mag);
            }
            Entry::Occupied(mut slot) => {
                *slot.get_mut() = slot
                    .get()
                    .checked_add(mag)
                    .ok_or(IvmError::WeightOverflow)?;
            }
        }
    } else {
        match map.entry(key) {
            Entry::Vacant(_) => {
                return Err(IvmError::InvalidRetraction {
                    view: view_name.to_string(),
                    column: col,
                });
            }
            Entry::Occupied(mut slot) => {
                let current = *slot.get();
                if current < mag {
                    return Err(IvmError::InvalidRetraction {
                        view: view_name.to_string(),
                        column: col,
                    });
                }
                if current == mag {
                    slot.remove();
                } else {
                    *slot.get_mut() = current - mag;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn ordered_value_total_order_all_variants() {
        let mut vals = vec![
            OrderedValue(Value::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST))),
            OrderedValue(Value::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST))),
            OrderedValue(Value::Uuid([2; 16])),
            OrderedValue(Value::Timestamp(10)),
            OrderedValue(Value::Blob(vec![1, 2])),
            OrderedValue(Value::Text("alpha".into())),
            OrderedValue(Value::Float(f64::NAN)),
            OrderedValue(Value::Float(1.5)),
            OrderedValue(Value::Float(0.0)),
            OrderedValue(Value::Float(-0.0)),
            OrderedValue(Value::Float(f64::NEG_INFINITY)),
            OrderedValue(Value::Int(42)),
            OrderedValue(Value::Bool(true)),
            OrderedValue(Value::Bool(false)),
            OrderedValue(Value::Null),
        ];
        vals.sort();
        assert_eq!(vals[0].0, Value::Null);
        assert_eq!(vals[1].0, Value::Bool(false));
        assert_eq!(vals[2].0, Value::Bool(true));
        assert_eq!(vals[3].0, Value::Int(42));
        assert_eq!(vals[4].0, Value::Float(f64::NEG_INFINITY));
        assert!(matches!(vals[5].0, Value::Float(f) if f.is_sign_negative() && f == 0.0));
        assert!(matches!(vals[6].0, Value::Float(f) if f.is_sign_positive() && f == 0.0));
        assert_eq!(vals[7].0, Value::Float(1.5));
        assert!(matches!(vals[8].0, Value::Float(f) if f.is_nan()));
    }

    #[test]
    fn agg_state_handles_min_max_avg_retraction() {
        let min_spec = AggSpec::Min(0);
        let max_spec = AggSpec::Max(0);
        let avg_spec = AggSpec::AvgFloat(0);
        let sum_spec = AggSpec::SumInt(0);
        let mut min_st = AggState::new(&min_spec);
        let mut max_st = AggState::new(&max_spec);
        let mut avg_st = AggState::new(&avg_spec);
        let mut sum_st = AggState::new(&sum_spec);

        for v in [10, 5, 5, 20] {
            let row = [Value::Int(v)];
            min_st.apply_row(&min_spec, &row, 1, "t").unwrap();
            max_st.apply_row(&max_spec, &row, 1, "t").unwrap();
            avg_st.apply_row(&avg_spec, &row, 1, "t").unwrap();
            sum_st.apply_row(&sum_spec, &row, 1, "t").unwrap();
        }
        assert_eq!(min_st.finalize(), Value::Int(5));
        assert_eq!(max_st.finalize(), Value::Int(20));
        assert_eq!(avg_st.finalize(), Value::Float(10.0));
        assert_eq!(sum_st.finalize(), Value::Int(40));

        // Retract one 5 -> min stays 5.
        min_st
            .apply_row(&min_spec, &[Value::Int(5)], -1, "t")
            .unwrap();
        assert_eq!(min_st.finalize(), Value::Int(5));
        // Retract second 5 -> min advances to 10.
        min_st
            .apply_row(&min_spec, &[Value::Int(5)], -1, "t")
            .unwrap();
        assert_eq!(min_st.finalize(), Value::Int(10));

        // Retract 20 -> max drops to 10.
        max_st
            .apply_row(&max_spec, &[Value::Int(20)], -1, "t")
            .unwrap();
        assert_eq!(max_st.finalize(), Value::Int(10));

        // Retracting missing value fails cleanly.
        assert!(matches!(
            min_st.apply_row(&min_spec, &[Value::Int(999)], -1, "t"),
            Err(IvmError::InvalidRetraction { .. })
        ));
    }
}
