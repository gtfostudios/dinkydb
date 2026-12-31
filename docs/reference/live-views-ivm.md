# live-views-ivm

Embedded Z-set incremental view maintenance (`dinkydb-ivm`) supporting `CREATE LIVE VIEW`, `DROP LIVE VIEW`, `O(Delta)` commit updates, exact aggregate retractions, and bilinear 2-table equi-join views.

- **Kind:** HTAP
- **Status:** Built-in
- **AI Spec:** [docs/ai/reference/live-views-ivm.txt](../ai/reference/live-views-ivm.txt)

## Overview

`dinkydb-ivm` maintains materialized views incrementally using signed-weight multiset (Z-set) algebra (`#![forbid(unsafe_code)]`). Each row delta carries an `i64` multiplicity weight (positive for inserts, negative for retractions). Entries whose accumulated weight reaches `0` are pruned immediately so canonical equality holds across arbitrary update sequences.

Single-table rollups (`LiveViewDef`) maintain per-group `AggState` accumulators using `i128` for `SumInt`, Neumaier compensated summation for `SumFloat` and `AvgFloat`, and sorted multiplicity maps (`BTreeMap<OrderedValue, u64>`) for exact `Min`/`Max` retractions. Two-table equi-joins (`LiveJoinView`) evaluate the bilinear identity `Delta(A join B) = (Delta A join B) + (A join Delta B) + (Delta A join Delta B)` partitioned by join key.

## Summary Table

| Item | Syntax | Context / Scope | Default | TOML / CLI Key |
| --- | --- | --- | --- | --- |
| `LiveViewEngine` | `LiveViewEngine::new()` | `dinkydb_ivm` | empty | None |
| `LiveViewDef` | `pub struct LiveViewDef { name, source_table, filter, group_by_cols, aggs }` | `dinkydb_ivm` | None | None |
| `LiveJoinViewDef` | `pub struct LiveJoinViewDef { name, left_table, right_table, left_key_cols, right_key_cols, left_filter, right_filter }` | `dinkydb_ivm` | None | None |
| `LiveJoinView` | `LiveJoinView::new(def, left_initial, right_initial)` | `dinkydb_ivm` | None | None |
| `AggSpec` | `pub enum AggSpec { CountAll, CountCol, SumInt, SumFloat, AvgFloat, Min, Max, CountWhereEq }` | `dinkydb_ivm::agg` | None | None |
| `AggState` | `AggState::new(spec: &AggSpec)` | `dinkydb_ivm::agg` | None | None |
| `RowFilter` | `pub enum RowFilter { Eq, Ne, Gt, Ge, Lt, Le, And, Or }` | `dinkydb_ivm::engine` | None | None |
| `ZSet` | `ZSet<K: Ord + Clone>` | `dinkydb_ivm::zset` | empty | None |
| `OrderedValue` | `pub struct OrderedValue(pub Value)` | `dinkydb_ivm::agg` | None | None |
| `GroupKey` | `pub struct GroupKey(pub Vec<OrderedValue>)` | `dinkydb_ivm::agg` | None | None |
| `IvmError` | `pub enum IvmError` | `dinkydb_ivm` | None | None |
| `CREATE LIVE VIEW` | `CREATE LIVE VIEW name AS SELECT ... FROM tbl ...;` | SQL DDL (`dinkydb-sql`, `dinkydb-exec`) | None | None |
| `DROP LIVE VIEW` | `DROP LIVE VIEW [IF EXISTS] name;` | SQL DDL (`dinkydb-sql`, `dinkydb-exec`) | None | None |

## Concise Examples

```sql
CREATE LIVE VIEW event_totals AS
SELECT tenant_id, COUNT(*) AS cnt, SUM(amount) AS total
FROM events
GROUP BY tenant_id;

SELECT tenant_id, cnt, total FROM event_totals;
DROP LIVE VIEW IF EXISTS event_totals;
```

```rust
use dinkydb_core::Value;
use dinkydb_ivm::{AggSpec, LiveViewDef, LiveViewEngine, RowFilter};

let mut ivm = LiveViewEngine::new();
ivm.register_view(
    LiveViewDef {
        name: "active_sales".into(),
        source_table: "orders".into(),
        filter: Some(RowFilter::eq(1, Value::Text("paid".into()))),
        group_by_cols: vec![0],
        aggs: vec![
            ("cnt".into(), AggSpec::CountAll),
            ("sum_amt".into(), AggSpec::SumInt(2)),
        ],
    },
    &[],
)?;
ivm.apply_delta("orders", &[vec![Value::Int(7), Value::Text("paid".into()), Value::Int(50)]], &[])?;
let rows = ivm.query_view("active_sales").unwrap();
```

## Item Reference

### `LiveViewEngine`
Registry and dispatcher coordinating single-table live views and 2-table join views. Exposes `new`, `register_view`, `drop_view`, `register_join_view`, `drop_join_view`, `apply_delta`, `query_view`, `query_view_group` (`O(log groups)` point lookup), `query_join_view`, `view_names`, `view_def`, and `group_count`. Self-joins apply both sides atomically so `Delta A join Delta A` is exact.

### `LiveViewDef`
Declarative definition of a single-table incremental live view: `name`, `source_table`, optional `filter: Option<RowFilter>`, `group_by_cols: Vec<usize>`, and `aggs: Vec<(String, AggSpec)>`.

### `LiveJoinViewDef`
Declarative definition of a 2-table incremental equi-join view specifying `name`, `left_table`, `right_table`, `left_key_cols`, `right_key_cols`, and optional `left_filter` / `right_filter`.

### `LiveJoinView`
Materialized 2-table equi-join maintained via the bilinear Z-set identity partitioned by join key. Exposes `new`, `def`, `len`, `is_empty`, `apply_left_delta`, `apply_right_delta`, `apply_deltas`, `query`, and `output_zset`.

### `AggSpec`
Enum of supported incremental aggregates: `CountAll` (`COUNT(*)`), `CountCol(usize)`, `SumInt(usize)`, `SumFloat(usize)`, `AvgFloat(usize)`, `Min(usize)`, `Max(usize)`, and `CountWhereEq { col, target }`.

### `AggState`
Per-group incremental accumulator matching an `AggSpec`. `apply_row` runs in `O(1)` for counters, sums, and averages, and `O(log distinct_vals)` for `Min`/`Max`. `SumInt` uses an `i128` accumulator; `SumFloat` and `AvgFloat` use Neumaier compensated addition and reset residual drift when `non_null_count == 0`. `finalize` returns `Value::Null` for empty numeric or min/max states.

### `RowFilter`
Row-level predicate tree evaluated before grouping or joining: `Eq`, `Ne`, `Gt`, `Ge`, `Lt`, `Le`, `And`, and `Or`. Uses SQL `NULL` semantics where any comparison against `NULL` yields `false`.

### `ZSet`
Finite `BTreeMap<K, i64>` mapping keys to nonzero signed multiplicity weights. Exposes `new`, `singleton`, `len`, `is_empty`, `weight`, `contains`, `total_weight` (`i128`), `insert`, `set_weight`, `add`, `add_assign`, `negate`, `sub`, `distinct`, `union`, `filter`, `map`, `distinct_delta`, `join_delta`, and `equi_join`.

### `OrderedValue`
Wrapper around `dinkydb_core::Value` providing total deterministic ordering and consistent hashing. Fixed cross-type discriminant rank is `Null(0) < Bool(1) < Int(2) < Float/Decimal(3) < Text(4) < Blob(5) < Timestamp(6) < Uuid(7) < Ip(8)`. Floats use `f64::total_cmp` and bit-level hashing; decimals are normalized to drop trailing zeros before hashing.

### `GroupKey`
Ordered composite key `Vec<OrderedValue>` representing a group or tuple in a Z-set. Provides `empty`, `from_row_cols`, `from_values`, `to_values`, `len`, and `is_empty`.

### `IvmError`
Error enum returned by `dinkydb-ivm`: `ViewAlreadyExists`, `ViewNotFound`, `InvalidRetraction { view, column }`, `SpecStateMismatch`, and `WeightOverflow`.

### `CREATE LIVE VIEW`
SQL DDL registering an incrementally maintained Z-set view (`Statement::CreateView` with `live = true`). On database reopen, `dinkydb-exec` streams referenced base tables to re-seed live view state and routes reads through `[LiveView]`.

`compile_live_view` enforces the following SQL constraints:
- Single base table only (no joins, subqueries, or derived tables).
- No `*` wildcard projection.
- `WHERE` predicates must be column-to-literal comparisons (`=`, `!=`, `<`, `<=`, `>`, `>=`, `AND`, `OR`).
- Each projection item must be a `GROUP BY` column or one of `COUNT(*|col)`, `SUM(col)`, `AVG(col)`, `MIN(col)`, `MAX(col)`, or `SUM(CASE WHEN col = lit THEN 1 ELSE 0 END)`.
- `HAVING`, `DISTINCT`, `GROUP_CONCAT`, and `TEMPORARY LIVE VIEW` are rejected.

### `DROP LIVE VIEW`
SQL DDL removing a registered live view (`Statement::DropView` with `live = true`).

## Security, Performance, and Operational Notes

- **Memory safety:** `dinkydb-ivm` compiles with `#![forbid(unsafe_code)]`.
- **Same-batch cancellation:** `MaterializedView::apply_delta` applies positive insert deltas before negative delete deltas so an insert and delete of the same row within one batch stay non-negative and prune cleanly if `row_count == 0`.
- **Overflow protection:** `ZSet::total_weight` returns `i128`, `AggState::SumInt` accumulates in `i128`, and checked arithmetic guards `i64` counters and join weight multiplication.
- **Empty group behavior:** Empty base tables yield zero materialized groups; ungrouped rollups appear with empty key `[]` once at least one row arrives and disappear when the last row retracts.
- **Retraction accuracy:** Deleting a `Min`/`Max` value not currently present in the group multiset returns `IvmError::InvalidRetraction` rather than corrupting state.

## Live Diagnostics and Introspection

- Call `LiveViewEngine::view_names()` to list registered single-table live views.
- Call `LiveViewEngine::group_count(view_name)` to inspect active group cardinality.
- Call `LiveViewEngine::view_def(view_name)` to inspect source table, filter, grouping columns, and aggregate specs.
- Run `EXPLAIN SELECT ... FROM <live_view>` in SQL to verify execution routes to `[LiveView]`.

## Compatibility Deltas and See Also

- `crates/dinkydb-ivm/src/agg.rs` doc comment for `OrderedValue` omits `Decimal` from the rank list; in implementation (`rank_of`), `Decimal` shares rank `3` with `Float`.
- SQL `CREATE LIVE VIEW` compiles only single-table live views via `compile_live_view` (no joins, no `*` projection, column-to-literal `WHERE` predicates only, and no `HAVING`, `DISTINCT`, `GROUP_CONCAT`, or `TEMPORARY LIVE VIEW`). Two-table `LiveJoinView` is exposed through the Rust `dinkydb-ivm` API only.
- See also: [sql-ddl-dml.md](sql-ddl-dml.md), [sql-functions.md](sql-functions.md), [storage-engine.md](storage-engine.md), [README.md](../../README.md).
