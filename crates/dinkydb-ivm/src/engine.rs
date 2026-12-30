//! Materialized live view engine and 2-table incremental equi-join view.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use dinkydb_core::Value;

use crate::agg::{AggSpec, AggState, GroupKey, OrderedValue};
use crate::zset::ZSet;
use crate::IvmError;

/// Row-level filter predicate evaluated before grouping or joining.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowFilter {
    Eq(usize, OrderedValue),
    Ne(usize, OrderedValue),
    Gt(usize, OrderedValue),
    Ge(usize, OrderedValue),
    Lt(usize, OrderedValue),
    Le(usize, OrderedValue),
    And(Box<RowFilter>, Box<RowFilter>),
    Or(Box<RowFilter>, Box<RowFilter>),
}

impl RowFilter {
    /// Creates an equality predicate `row[col] = val`.
    pub fn eq(col: usize, val: impl Into<OrderedValue>) -> Self {
        Self::Eq(col, val.into())
    }

    /// Creates an inequality predicate `row[col] != val`.
    pub fn ne(col: usize, val: impl Into<OrderedValue>) -> Self {
        Self::Ne(col, val.into())
    }

    /// Creates a greater-than predicate `row[col] > val`.
    pub fn gt(col: usize, val: impl Into<OrderedValue>) -> Self {
        Self::Gt(col, val.into())
    }

    /// Creates a greater-or-equal predicate `row[col] >= val`.
    pub fn ge(col: usize, val: impl Into<OrderedValue>) -> Self {
        Self::Ge(col, val.into())
    }

    /// Creates a less-than predicate `row[col] < val`.
    pub fn lt(col: usize, val: impl Into<OrderedValue>) -> Self {
        Self::Lt(col, val.into())
    }

    /// Creates a less-or-equal predicate `row[col] <= val`.
    pub fn le(col: usize, val: impl Into<OrderedValue>) -> Self {
        Self::Le(col, val.into())
    }

    /// Combines two predicates with logical conjunction.
    pub fn and(lhs: Self, rhs: Self) -> Self {
        Self::And(Box::new(lhs), Box::new(rhs))
    }

    /// Combines two predicates with logical disjunction.
    pub fn or(lhs: Self, rhs: Self) -> Self {
        Self::Or(Box::new(lhs), Box::new(rhs))
    }

    /// Evaluates the predicate against `row` using SQL `NULL` semantics (`NULL` comparisons yield `false`).
    pub fn matches(&self, row: &[Value]) -> bool {
        match self {
            Self::Eq(col, target) => cmp_non_null(row, *col, target) == Some(Ordering::Equal),
            Self::Ne(col, target) => {
                cmp_non_null(row, *col, target).is_some_and(|o| o != Ordering::Equal)
            }
            Self::Gt(col, target) => cmp_non_null(row, *col, target) == Some(Ordering::Greater),
            Self::Ge(col, target) => {
                cmp_non_null(row, *col, target).is_some_and(|o| o != Ordering::Less)
            }
            Self::Lt(col, target) => cmp_non_null(row, *col, target) == Some(Ordering::Less),
            Self::Le(col, target) => {
                cmp_non_null(row, *col, target).is_some_and(|o| o != Ordering::Greater)
            }
            Self::And(lhs, rhs) => lhs.matches(row) && rhs.matches(row),
            Self::Or(lhs, rhs) => lhs.matches(row) || rhs.matches(row),
        }
    }
}

#[inline]
fn cmp_non_null(row: &[Value], col: usize, target: &OrderedValue) -> Option<Ordering> {
    if target.is_null() {
        return None;
    }
    let val = row.get(col)?;
    if matches!(val, Value::Null) {
        return None;
    }
    Some(OrderedValue::cmp_values(val, target.as_value()))
}

/// Declarative definition of a single-table incremental live view (`CREATE LIVE VIEW`).
#[derive(Debug, Clone)]
pub struct LiveViewDef {
    pub name: String,
    pub source_table: String,
    pub filter: Option<RowFilter>,
    pub group_by_cols: Vec<usize>,
    pub aggs: Vec<(String, AggSpec)>,
}

struct GroupEntry {
    row_count: i64,
    states: Vec<AggState>,
    finalized: Vec<Value>,
}

impl GroupEntry {
    fn new(specs: &[(String, AggSpec)]) -> Self {
        let states = specs.iter().map(|(_, spec)| AggState::new(spec)).collect();
        Self {
            row_count: 0,
            states,
            finalized: Vec::with_capacity(specs.len()),
        }
    }

    fn apply_row(
        &mut self,
        specs: &[(String, AggSpec)],
        row: &[Value],
        weight: i64,
        view_name: &str,
    ) -> Result<(), IvmError> {
        self.row_count = self
            .row_count
            .checked_add(weight)
            .ok_or(IvmError::WeightOverflow)?;
        for (state, (_, spec)) in self.states.iter_mut().zip(specs.iter()) {
            state.apply_row(spec, row, weight, view_name)?;
        }
        Ok(())
    }

    fn refresh_finalized(&mut self) {
        self.finalized.clear();
        for state in &self.states {
            self.finalized.push(state.finalize());
        }
    }
}

struct MaterializedView {
    def: LiveViewDef,
    groups: BTreeMap<GroupKey, GroupEntry>,
}

impl MaterializedView {
    fn new(def: LiveViewDef) -> Self {
        Self {
            def,
            groups: BTreeMap::new(),
        }
    }

    fn apply_delta(
        &mut self,
        inserts: &[Vec<Value>],
        deletes: &[Vec<Value>],
    ) -> Result<(), IvmError> {
        let mut dirty: BTreeSet<GroupKey> = BTreeSet::new();

        // 1. Apply positive deltas first so same-batch (insert x, delete x) cancellations stay >= 0.
        for row in inserts {
            if self.passes_filter(row) {
                let gk = GroupKey::from_row_cols(row, &self.def.group_by_cols);
                let entry = self
                    .groups
                    .entry(gk.clone())
                    .or_insert_with(|| GroupEntry::new(&self.def.aggs));
                entry.apply_row(&self.def.aggs, row, 1, &self.def.name)?;
                dirty.insert(gk);
            }
        }

        // 2. Apply negative deltas (retractions).
        for row in deletes {
            if self.passes_filter(row) {
                let gk = GroupKey::from_row_cols(row, &self.def.group_by_cols);
                let Some(entry) = self.groups.get_mut(&gk) else {
                    return Err(IvmError::InvalidRetraction {
                        view: self.def.name.clone(),
                        column: self.def.group_by_cols.first().copied().unwrap_or(0),
                    });
                };
                entry.apply_row(&self.def.aggs, row, -1, &self.def.name)?;
                dirty.insert(gk);
            }
        }

        // 3. Recompute finalized outputs once per dirty group; prune empty groups.
        for gk in dirty {
            let remove = match self.groups.get_mut(&gk) {
                Some(entry) if entry.row_count == 0 => true,
                Some(entry) => {
                    entry.refresh_finalized();
                    false
                }
                None => false,
            };
            if remove {
                self.groups.remove(&gk);
            }
        }

        Ok(())
    }

    #[inline]
    fn passes_filter(&self, row: &[Value]) -> bool {
        match &self.def.filter {
            Some(f) => f.matches(row),
            None => true,
        }
    }

    fn query_all(&self) -> Vec<(Vec<Value>, Vec<Value>)> {
        let mut out = Vec::with_capacity(self.groups.len());
        for (gk, entry) in &self.groups {
            out.push((gk.to_values(), entry.finalized.clone()));
        }
        out
    }

    fn query_group(&self, key: &[Value]) -> Option<Vec<Value>> {
        let gk = GroupKey::from_values(key);
        self.groups.get(&gk).map(|e| e.finalized.clone())
    }
}

/// Declarative definition of a 2-table incremental equi-join view.
#[derive(Debug, Clone)]
pub struct LiveJoinViewDef {
    pub name: String,
    pub left_table: String,
    pub right_table: String,
    pub left_key_cols: Vec<usize>,
    pub right_key_cols: Vec<usize>,
    pub left_filter: Option<RowFilter>,
    pub right_filter: Option<RowFilter>,
}

/// Materialized 2-table equi-join maintained via the bilinear Z-set identity:
///
/// `Δ(A ⋈ B) = (ΔA ⋈ B) + (A ⋈ ΔB) + (ΔA ⋈ ΔB)`
///
/// Both input relations are partitioned by join key so each delta only touches
/// matching key buckets rather than scanning full base tables.
pub struct LiveJoinView {
    def: LiveJoinViewDef,
    left_state: BTreeMap<GroupKey, ZSet<GroupKey>>,
    right_state: BTreeMap<GroupKey, ZSet<GroupKey>>,
    output: ZSet<GroupKey>,
}

impl LiveJoinView {
    /// Creates and initializes a materialized join view from initial snapshots of both tables.
    pub fn new(
        def: LiveJoinViewDef,
        left_initial: &[Vec<Value>],
        right_initial: &[Vec<Value>],
    ) -> Self {
        let mut view = Self {
            def,
            left_state: BTreeMap::new(),
            right_state: BTreeMap::new(),
            output: ZSet::new(),
        };
        view.apply_deltas(left_initial, &[], right_initial, &[]);
        view
    }

    /// Returns the view definition.
    #[inline]
    pub fn def(&self) -> &LiveJoinViewDef {
        &self.def
    }

    /// Returns the number of distinct joined tuples currently materialized.
    #[inline]
    pub fn len(&self) -> usize {
        self.output.len()
    }

    /// Returns `true` when the materialized join view is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.output.is_empty()
    }

    /// Applies inserts/deletes to the left relation only.
    pub fn apply_left_delta(&mut self, inserts: &[Vec<Value>], deletes: &[Vec<Value>]) {
        self.apply_deltas(inserts, deletes, &[], &[]);
    }

    /// Applies inserts/deletes to the right relation only.
    pub fn apply_right_delta(&mut self, inserts: &[Vec<Value>], deletes: &[Vec<Value>]) {
        self.apply_deltas(&[], &[], inserts, deletes);
    }

    /// Applies simultaneous deltas to both sides atomically using the bilinear identity.
    pub fn apply_deltas(
        &mut self,
        left_inserts: &[Vec<Value>],
        left_deletes: &[Vec<Value>],
        right_inserts: &[Vec<Value>],
        right_deletes: &[Vec<Value>],
    ) {
        let left_delta = partition_rows(
            left_inserts,
            left_deletes,
            &self.def.left_key_cols,
            self.def.left_filter.as_ref(),
        );
        let right_delta = partition_rows(
            right_inserts,
            right_deletes,
            &self.def.right_key_cols,
            self.def.right_filter.as_ref(),
        );

        let mut touched_keys: BTreeSet<GroupKey> = BTreeSet::new();
        touched_keys.extend(left_delta.keys().cloned());
        touched_keys.extend(right_delta.keys().cloned());

        let empty: ZSet<GroupKey> = ZSet::new();

        for jk in touched_keys {
            let l_delta = left_delta.get(&jk).unwrap_or(&empty);
            let r_delta = right_delta.get(&jk).unwrap_or(&empty);
            let l_state = self.left_state.get(&jk).unwrap_or(&empty);
            let r_state = self.right_state.get(&jk).unwrap_or(&empty);

            // 1. Evaluate Δ(A ⋈ B) = (ΔA ⋈ B) + (A ⋈ ΔB) + (ΔA ⋈ ΔB) for this key bucket.
            let d_out = ZSet::join_delta(
                l_state,
                l_delta,
                r_state,
                r_delta,
                |_| (),
                |_| (),
                concat_keys,
            );
            self.output.add_assign(&d_out);

            // 2. Advance integral state buckets, pruning empty buckets.
            if !l_delta.is_empty() {
                apply_bucket(&mut self.left_state, jk.clone(), l_delta);
            }
            if !r_delta.is_empty() {
                apply_bucket(&mut self.right_state, jk, r_delta);
            }
        }
    }

    /// Returns all currently materialized joined rows along with their nonzero weights.
    pub fn query(&self) -> Vec<(Vec<Value>, i64)> {
        self.output
            .iter()
            .map(|(k, w)| (k.to_values(), w))
            .collect()
    }

    /// Borrows the underlying materialized Z-set.
    #[inline]
    pub fn output_zset(&self) -> &ZSet<GroupKey> {
        &self.output
    }
}

fn partition_rows(
    inserts: &[Vec<Value>],
    deletes: &[Vec<Value>],
    key_cols: &[usize],
    filter: Option<&RowFilter>,
) -> BTreeMap<GroupKey, ZSet<GroupKey>> {
    let mut map: BTreeMap<GroupKey, ZSet<GroupKey>> = BTreeMap::new();
    for row in inserts {
        if filter.is_none_or(|f| f.matches(row)) {
            let jk = GroupKey::from_row_cols(row, key_cols);
            map.entry(jk)
                .or_default()
                .insert(GroupKey::from_values(row), 1);
        }
    }
    for row in deletes {
        if filter.is_none_or(|f| f.matches(row)) {
            let jk = GroupKey::from_row_cols(row, key_cols);
            let bucket = map.entry(jk.clone()).or_default();
            bucket.insert(GroupKey::from_values(row), -1);
            if bucket.is_empty() {
                map.remove(&jk);
            }
        }
    }
    map
}

fn apply_bucket(
    state: &mut BTreeMap<GroupKey, ZSet<GroupKey>>,
    jk: GroupKey,
    delta: &ZSet<GroupKey>,
) {
    let bucket = state.entry(jk.clone()).or_default();
    bucket.add_assign(delta);
    if bucket.is_empty() {
        state.remove(&jk);
    }
}

fn concat_keys(left: &GroupKey, right: &GroupKey) -> GroupKey {
    let mut out = Vec::with_capacity(left.0.len() + right.0.len());
    out.extend(left.0.iter().cloned());
    out.extend(right.0.iter().cloned());
    GroupKey(out)
}

/// Registry and dispatcher coordinating single-table live views and 2-table join views.
#[derive(Default)]
pub struct LiveViewEngine {
    views: BTreeMap<String, MaterializedView>,
    table_to_views: BTreeMap<String, Vec<String>>,
    join_views: BTreeMap<String, LiveJoinView>,
    table_to_join_views: BTreeMap<String, Vec<String>>,
}

impl LiveViewEngine {
    /// Creates an empty live view engine.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a single-table live view and populates its initial materialized state.
    ///
    /// Note: empty base tables yield zero materialized groups; once rows arrive, groups
    /// appear (including the empty-key `[]` group for ungrouped rollups) and disappear
    /// automatically when their last row is retracted.
    pub fn register_view(
        &mut self,
        def: LiveViewDef,
        initial_rows: &[Vec<Value>],
    ) -> Result<(), IvmError> {
        if self.views.contains_key(&def.name) || self.join_views.contains_key(&def.name) {
            return Err(IvmError::ViewAlreadyExists(def.name));
        }

        let name = def.name.clone();
        let source = def.source_table.clone();
        let mut mv = MaterializedView::new(def);
        if !initial_rows.is_empty() {
            mv.apply_delta(initial_rows, &[])?;
        }

        self.table_to_views
            .entry(source)
            .or_default()
            .push(name.clone());
        self.views.insert(name, mv);
        Ok(())
    }

    /// Drops a single-table live view by name, returning `true` if it existed.
    pub fn drop_view(&mut self, view_name: &str) -> bool {
        let Some(mv) = self.views.remove(view_name) else {
            return false;
        };
        if let Some(list) = self.table_to_views.get_mut(&mv.def.source_table) {
            list.retain(|n| n != view_name);
            if list.is_empty() {
                self.table_to_views.remove(&mv.def.source_table);
            }
        }
        true
    }

    /// Registers a 2-table incremental equi-join view and populates its initial state.
    pub fn register_join_view(
        &mut self,
        def: LiveJoinViewDef,
        left_initial: &[Vec<Value>],
        right_initial: &[Vec<Value>],
    ) -> Result<(), IvmError> {
        if self.views.contains_key(&def.name) || self.join_views.contains_key(&def.name) {
            return Err(IvmError::ViewAlreadyExists(def.name));
        }

        let name = def.name.clone();
        let left_table = def.left_table.clone();
        let right_table = def.right_table.clone();
        let jv = LiveJoinView::new(def, left_initial, right_initial);

        self.table_to_join_views
            .entry(left_table.clone())
            .or_default()
            .push(name.clone());
        if right_table != left_table {
            self.table_to_join_views
                .entry(right_table)
                .or_default()
                .push(name.clone());
        }
        self.join_views.insert(name, jv);
        Ok(())
    }

    /// Drops a registered join view by name, returning `true` if it existed.
    pub fn drop_join_view(&mut self, view_name: &str) -> bool {
        let Some(jv) = self.join_views.remove(view_name) else {
            return false;
        };
        for tbl in [&jv.def.left_table, &jv.def.right_table] {
            if let Some(list) = self.table_to_join_views.get_mut(tbl) {
                list.retain(|n| n != view_name);
                if list.is_empty() {
                    self.table_to_join_views.remove(tbl);
                }
            }
        }
        true
    }

    /// Propagates inserts and deletes for `table` into every live view watching it.
    pub fn apply_delta(
        &mut self,
        table: &str,
        inserts: &[Vec<Value>],
        deletes: &[Vec<Value>],
    ) -> Result<(), IvmError> {
        if inserts.is_empty() && deletes.is_empty() {
            return Ok(());
        }

        if let Some(names) = self.table_to_views.get(table) {
            for name in names {
                if let Some(mv) = self.views.get_mut(name) {
                    mv.apply_delta(inserts, deletes)?;
                }
            }
        }

        if let Some(names) = self.table_to_join_views.get(table) {
            for name in names {
                if let Some(jv) = self.join_views.get_mut(name) {
                    let is_left = jv.def.left_table == table;
                    let is_right = jv.def.right_table == table;
                    match (is_left, is_right) {
                        // Self-join: apply both sides atomically so ΔA ⋈ ΔA is exact.
                        (true, true) => jv.apply_deltas(inserts, deletes, inserts, deletes),
                        (true, false) => jv.apply_left_delta(inserts, deletes),
                        (false, true) => jv.apply_right_delta(inserts, deletes),
                        (false, false) => {}
                    }
                }
            }
        }

        Ok(())
    }

    /// Returns all precomputed `(group_key_values, aggregate_values)` rows for `view_name`.
    pub fn query_view(&self, view_name: &str) -> Option<Vec<(Vec<Value>, Vec<Value>)>> {
        self.views.get(view_name).map(MaterializedView::query_all)
    }

    /// Performs a point lookup for one group's precomputed aggregate values in `O(log groups)`.
    pub fn query_view_group(&self, view_name: &str, group_key: &[Value]) -> Option<Vec<Value>> {
        self.views.get(view_name)?.query_group(group_key)
    }

    /// Returns all materialized joined tuples and their nonzero weights for a join view.
    pub fn query_join_view(&self, view_name: &str) -> Option<Vec<(Vec<Value>, i64)>> {
        self.join_views.get(view_name).map(LiveJoinView::query)
    }

    /// Lists all registered single-table live view names.
    pub fn view_names(&self) -> Vec<&str> {
        self.views.keys().map(String::as_str).collect()
    }

    /// Returns the definition of a single-table live view, if registered.
    pub fn view_def(&self, view_name: &str) -> Option<&LiveViewDef> {
        self.views.get(view_name).map(|v| &v.def)
    }

    /// Returns the number of active materialized groups in a single-table live view.
    pub fn group_count(&self, view_name: &str) -> Option<usize> {
        self.views.get(view_name).map(|v| v.groups.len())
    }
}
