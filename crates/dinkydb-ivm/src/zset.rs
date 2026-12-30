//! Signed-weight multiset (Z-set) algebra for incremental view maintenance.
//!
//! Every entry maps a key `K` to a nonzero `i64` multiplicity weight. Keys whose
//! accumulated weight reaches `0` are immediately pruned so canonical equality
//! holds across arbitrary sequences of insertions, updates, and retractions.

use std::collections::btree_map::{Entry, IntoIter, Iter};
use std::collections::BTreeMap;

/// A finite map from element `K` to a nonzero signed multiplicity weight (`i64`).
///
/// Positive weights represent insertions/presence; negative weights represent
/// retractions/deletions. Zero-weight entries are never stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZSet<K: Ord + Clone> {
    entries: BTreeMap<K, i64>,
}

impl<K: Ord + Clone> Default for ZSet<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Ord + Clone> ZSet<K> {
    /// Creates an empty Z-set.
    #[inline]
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Creates a singleton Z-set containing `(key, weight)` (or empty if `weight == 0`).
    #[inline]
    pub fn singleton(key: K, weight: i64) -> Self {
        let mut zs = Self::new();
        zs.insert(key, weight);
        zs
    }

    /// Returns the number of distinct keys with nonzero weight.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no keys have nonzero weight.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the current weight of `key` (`0` if absent).
    #[inline]
    pub fn weight(&self, key: &K) -> i64 {
        self.entries.get(key).copied().unwrap_or(0)
    }

    /// Returns `true` if `key` has a nonzero weight.
    #[inline]
    pub fn contains(&self, key: &K) -> bool {
        self.entries.contains_key(key)
    }

    /// Returns the algebraic sum of all weights as `i128` to prevent overflow.
    pub fn total_weight(&self) -> i128 {
        self.entries.values().map(|&w| i128::from(w)).sum()
    }

    /// Adds `weight` to `key`, removing `key` automatically if the sum becomes `0`.
    ///
    /// # Panics
    /// Panics on `i64` weight overflow.
    pub fn insert(&mut self, key: K, weight: i64) {
        if weight == 0 {
            return;
        }
        match self.entries.entry(key) {
            Entry::Vacant(slot) => {
                slot.insert(weight);
            }
            Entry::Occupied(mut slot) => {
                let next = slot
                    .get()
                    .checked_add(weight)
                    .expect("ZSet weight overflow");
                if next == 0 {
                    slot.remove();
                } else {
                    slot.insert(next);
                }
            }
        }
    }

    /// Replaces the weight of `key`, pruning the entry if `weight == 0`.
    pub fn set_weight(&mut self, key: K, weight: i64) {
        if weight == 0 {
            self.entries.remove(&key);
        } else {
            self.entries.insert(key, weight);
        }
    }

    /// Iterates over all `(&key, weight)` pairs in sorted key order.
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = (&K, i64)> + '_ {
        self.entries.iter().map(|(k, &w)| (k, w))
    }

    /// Iterates over raw `(&key, &weight)` references.
    #[inline]
    pub fn iter_raw(&self) -> Iter<'_, K, i64> {
        self.entries.iter()
    }

    /// Iterates over keys with nonzero weight in sorted order.
    #[inline]
    pub fn keys(&self) -> impl Iterator<Item = &K> + '_ {
        self.entries.keys()
    }

    /// Mutates `self` in place by adding all weighted entries from `other`.
    pub fn add_assign(&mut self, other: &Self) {
        for (k, &w) in &other.entries {
            self.insert(k.clone(), w);
        }
    }

    /// Returns the pointwise Z-set sum `self + other` (bag union).
    pub fn add(&self, other: &Self) -> Self {
        let mut out = self.clone();
        out.add_assign(other);
        out
    }

    /// Returns the pointwise negation `-self`.
    pub fn negate(&self) -> Self {
        let mut out = Self::new();
        for (k, &w) in &self.entries {
            let neg = w.checked_neg().expect("ZSet weight negation overflow");
            out.entries.insert(k.clone(), neg);
        }
        out
    }

    /// Returns the pointwise difference `self - other`.
    pub fn sub(&self, other: &Self) -> Self {
        let mut out = self.clone();
        for (k, &w) in &other.entries {
            let neg = w.checked_neg().expect("ZSet weight negation overflow");
            out.insert(k.clone(), neg);
        }
        out
    }

    /// Clamps every strictly positive weight to `1` and drops non-positive entries.
    pub fn distinct(&self) -> Self {
        let mut out = Self::new();
        for (k, &w) in &self.entries {
            if w > 0 {
                out.entries.insert(k.clone(), 1);
            }
        }
        out
    }

    /// Returns the set union `distinct(self + other)`.
    ///
    /// For bag/multiset addition preserving duplicate weights, use [`Self::add`].
    pub fn union(&self, other: &Self) -> Self {
        self.add(other).distinct()
    }

    /// Returns a new Z-set containing only entries whose key satisfies `pred`.
    pub fn filter<F>(&self, mut pred: F) -> Self
    where
        F: FnMut(&K) -> bool,
    {
        let mut out = Self::new();
        for (k, &w) in &self.entries {
            if pred(k) {
                out.entries.insert(k.clone(), w);
            }
        }
        out
    }

    /// Projects every entry through `f`, summing weights for colliding output keys.
    pub fn map<K2, F>(&self, mut f: F) -> ZSet<K2>
    where
        K2: Ord + Clone,
        F: FnMut(&K) -> K2,
    {
        let mut out = ZSet::new();
        for (k, &w) in &self.entries {
            out.insert(f(k), w);
        }
        out
    }

    /// Computes the incremental distinct delta `distinct(state + delta) - distinct(state)`.
    ///
    /// `state` must be the **pre-delta** integral Z-set. Only keys present in `delta`
    /// are inspected, keeping cost proportional to `|delta| log |state|`.
    pub fn distinct_delta(state: &Self, delta: &Self) -> Self {
        let mut out = Self::new();
        for (k, &dw) in &delta.entries {
            let old_w = state.weight(k);
            let new_w = old_w
                .checked_add(dw)
                .expect("ZSet weight overflow in distinct_delta");
            if old_w <= 0 && new_w > 0 {
                out.entries.insert(k.clone(), 1);
            } else if old_w > 0 && new_w <= 0 {
                out.entries.insert(k.clone(), -1);
            }
        }
        out
    }

    /// Computes the exact incremental equi-join delta using the bilinear identity:
    ///
    /// `Δ(A ⋈ B) = (ΔA ⋈ B) + (A ⋈ ΔB) + (ΔA ⋈ ΔB)`
    ///
    /// `left_state` and `right_state` must be the **pre-delta** integral Z-sets.
    /// Join keys are extracted by `left_key` and `right_key`, and matching pairs
    /// are merged with `combine`. Output weights are multiplied (`w_l * w_r`) and
    /// zero-weight cancellations are automatically pruned.
    pub fn join_delta<R, JK, Out, KL, KR, F>(
        left_state: &ZSet<K>,
        left_delta: &ZSet<K>,
        right_state: &ZSet<R>,
        right_delta: &ZSet<R>,
        mut left_key: KL,
        mut right_key: KR,
        mut combine: F,
    ) -> ZSet<Out>
    where
        R: Ord + Clone,
        JK: Ord + Clone,
        Out: Ord + Clone,
        KL: FnMut(&K) -> JK,
        KR: FnMut(&R) -> JK,
        F: FnMut(&K, &R) -> Out,
    {
        if left_delta.is_empty() && right_delta.is_empty() {
            return ZSet::new();
        }

        let mut out = ZSet::new();

        // 1. Index delta sides by join key so matching only probes active keys.
        let left_delta_idx = index_by_key(left_delta, &mut left_key);
        let right_delta_idx = index_by_key(right_delta, &mut right_key);

        // 2. Term 1: (ΔA ⋈ B)
        if !left_delta_idx.is_empty() && !right_state.is_empty() {
            for (r, &wr) in &right_state.entries {
                let jk = right_key(r);
                if let Some(matches) = left_delta_idx.get(&jk) {
                    for &(l, wl) in matches {
                        let w = wl.checked_mul(wr).expect("ZSet join weight overflow");
                        out.insert(combine(l, r), w);
                    }
                }
            }
        }

        // 3. Term 2: (A ⋈ ΔB)
        if !right_delta_idx.is_empty() && !left_state.is_empty() {
            for (l, &wl) in &left_state.entries {
                let jk = left_key(l);
                if let Some(matches) = right_delta_idx.get(&jk) {
                    for &(r, wr) in matches {
                        let w = wl.checked_mul(wr).expect("ZSet join weight overflow");
                        out.insert(combine(l, r), w);
                    }
                }
            }
        }

        // 4. Term 3: (ΔA ⋈ ΔB)
        if !left_delta_idx.is_empty() && !right_delta_idx.is_empty() {
            for (jk, l_matches) in &left_delta_idx {
                if let Some(r_matches) = right_delta_idx.get(jk) {
                    for &(l, wl) in l_matches {
                        for &(r, wr) in r_matches {
                            let w = wl.checked_mul(wr).expect("ZSet join weight overflow");
                            out.insert(combine(l, r), w);
                        }
                    }
                }
            }
        }

        out
    }

    /// Computes a full equi-join `A ⋈ B` directly from two Z-sets.
    pub fn equi_join<R, JK, Out, KL, KR, F>(
        left: &ZSet<K>,
        right: &ZSet<R>,
        mut left_key: KL,
        mut right_key: KR,
        mut combine: F,
    ) -> ZSet<Out>
    where
        R: Ord + Clone,
        JK: Ord + Clone,
        Out: Ord + Clone,
        KL: FnMut(&K) -> JK,
        KR: FnMut(&R) -> JK,
        F: FnMut(&K, &R) -> Out,
    {
        if left.is_empty() || right.is_empty() {
            return ZSet::new();
        }
        let right_idx = index_by_key(right, &mut right_key);
        let mut out = ZSet::new();
        for (l, &wl) in &left.entries {
            let jk = left_key(l);
            if let Some(matches) = right_idx.get(&jk) {
                for &(r, wr) in matches {
                    let w = wl.checked_mul(wr).expect("ZSet join weight overflow");
                    out.insert(combine(l, r), w);
                }
            }
        }
        out
    }
}

fn index_by_key<'a, T, JK, F>(zset: &'a ZSet<T>, key_fn: &mut F) -> BTreeMap<JK, Vec<(&'a T, i64)>>
where
    T: Ord + Clone,
    JK: Ord + Clone,
    F: FnMut(&T) -> JK,
{
    let mut index: BTreeMap<JK, Vec<(&'a T, i64)>> = BTreeMap::new();
    for (item, &w) in &zset.entries {
        index.entry(key_fn(item)).or_default().push((item, w));
    }
    index
}

impl<K: Ord + Clone> FromIterator<(K, i64)> for ZSet<K> {
    fn from_iter<I: IntoIterator<Item = (K, i64)>>(iter: I) -> Self {
        let mut zs = Self::new();
        for (k, w) in iter {
            zs.insert(k, w);
        }
        zs
    }
}

impl<K: Ord + Clone> IntoIterator for ZSet<K> {
    type Item = (K, i64);
    type IntoIter = IntoIter<K, i64>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.into_iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zset_prunes_zero_weights_and_algebra_laws_hold() {
        let mut a = ZSet::new();
        a.insert("x", 2);
        a.insert("y", 1);
        a.insert("z", 0);
        assert_eq!(a.len(), 2);
        assert_eq!(a.total_weight(), 3);

        a.insert("x", -2);
        assert!(!a.contains(&"x"));
        assert_eq!(a.weight(&"x"), 0);
        assert_eq!(a.len(), 1);

        let b: ZSet<&str> = [("y", 2), ("w", -1)].into_iter().collect();
        let sum = a.add(&b);
        assert_eq!(sum.weight(&"y"), 3);
        assert_eq!(sum.weight(&"w"), -1);

        // a + (-a) == empty
        assert!(a.add(&a.negate()).is_empty());
        assert!(sum.sub(&b) == a);

        // union = distinct(self + other)
        let u = a.union(&b);
        assert_eq!(u.weight(&"y"), 1);
        assert!(!u.contains(&"w"));
    }

    #[test]
    fn distinct_delta_matches_recompute() {
        let mut state = ZSet::new();
        let mut tracked_distinct = ZSet::new();

        let deltas = vec![
            vec![("a", 1), ("b", 2)],
            vec![("a", 3), ("b", -1)],
            vec![("a", -4), ("b", -1), ("c", 1)],
            vec![("a", 1), ("c", -2)],
            vec![("c", 2)],
        ];

        for batch in deltas {
            let delta: ZSet<&str> = batch.into_iter().collect();
            let d_out = ZSet::distinct_delta(&state, &delta);
            state.add_assign(&delta);
            tracked_distinct.add_assign(&d_out);
            assert_eq!(tracked_distinct, state.distinct());
        }
    }

    #[test]
    fn bilinear_join_delta_matches_full_equi_join() {
        let mut left: ZSet<(i32, &str)> =
            [(1, "a"), (2, "b")].into_iter().map(|r| (r, 1)).collect();
        let mut right: ZSet<(i32, &str)> =
            [(1, "x"), (3, "z")].into_iter().map(|r| (r, 1)).collect();
        let mut joined = ZSet::equi_join(&left, &right, |l| l.0, |r| r.0, |l, r| (l.0, l.1, r.1));

        let d_left: ZSet<(i32, &str)> = [((1, "a"), -1), ((2, "b2"), 1), ((3, "c"), 2)]
            .into_iter()
            .collect();
        let d_right: ZSet<(i32, &str)> = [((2, "y"), 1), ((3, "z"), 1), ((3, "w"), 1)]
            .into_iter()
            .collect();

        let d_joined = ZSet::join_delta(
            &left,
            &d_left,
            &right,
            &d_right,
            |l| l.0,
            |r| r.0,
            |l, r| (l.0, l.1, r.1),
        );
        joined.add_assign(&d_joined);
        left.add_assign(&d_left);
        right.add_assign(&d_right);

        let expected = ZSet::equi_join(&left, &right, |l| l.0, |r| r.0, |l, r| (l.0, l.1, r.1));
        assert_eq!(joined, expected);
    }
}
