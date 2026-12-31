# Aggregate and Window Functions

Aggregate functions collapse multiple rows into one summary value per group, while window functions compute rankings, offsets, or aggregates across a sliding partition without collapsing rows. Implementation lives in `crates/dinkydb-exec/src/engine.rs` (`RuntimeAgg`, `compute_slice_agg`, and `resolve_window_frame`).

## Common Examples

Summarize rows by group with `COUNT`, `SUM`, `AVG`, `MIN`, `MAX`, and `GROUP_CONCAT`:

```sql
SELECT
  tenant_id,
  COUNT(*) AS total_users,
  COUNT(DISTINCT role) AS distinct_roles,
  SUM(balance) AS total_balance,
  AVG(balance) AS avg_balance,
  MIN(created_at) AS first_signup,
  MAX(created_at) AS last_signup,
  GROUP_CONCAT(DISTINCT role SEPARATOR ',') AS roles
FROM users
GROUP BY tenant_id
HAVING COUNT(*) >= 2;
```

Use the two-argument separator form of `GROUP_CONCAT`:

```sql
SELECT
  tenant_id,
  GROUP_CONCAT(username, ' | ') AS members
FROM users
GROUP BY tenant_id;
```

Rank rows and compute previous/next values within each partition:

```sql
SELECT
  tenant_id,
  id,
  balance,
  ROW_NUMBER() OVER (PARTITION BY tenant_id ORDER BY balance DESC) AS row_num,
  RANK() OVER (PARTITION BY tenant_id ORDER BY balance DESC) AS balance_rank,
  DENSE_RANK() OVER (PARTITION BY tenant_id ORDER BY balance DESC) AS dense_rank,
  LAG(balance, 1, 0) OVER (PARTITION BY tenant_id ORDER BY id) AS prev_balance,
  LEAD(balance, 1, 0) OVER (PARTITION BY tenant_id ORDER BY id) AS next_balance
FROM users;
```

Compute a 3-row rolling sum and a full-partition share with window frames:

```sql
SELECT
  id,
  amount,
  SUM(amount) OVER (
    ORDER BY id
    ROWS BETWEEN 2 PRECEDING AND CURRENT ROW
  ) AS rolling_3_sum,
  LAST_VALUE(amount) OVER (
    ORDER BY id
    ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING
  ) AS final_amount
FROM events;
```

## Evaluation and NULL Rules

Aggregate functions execute after `FROM`, `JOIN`, and `WHERE`, and before `HAVING`, window functions, `SELECT` projections, `ORDER BY`, and `LIMIT`.

All aggregates except `COUNT(*)` ignore `NULL` inputs. On an empty input set (or a group containing only `NULL` values):
- `COUNT(*)` and `COUNT(expr)` return `0`.
- `SUM`, `AVG`, `MIN`, `MAX`, and `GROUP_CONCAT` return `NULL`.

`DISTINCT` inside aggregate calls is tracked by `RuntimeAgg`:
- Supported on `COUNT(DISTINCT x)`, `SUM(DISTINCT x)`, `AVG(DISTINCT x)`, and `GROUP_CONCAT(DISTINCT x ...)`.
- Accepted by the parser but ignored on `MIN` and `MAX` (since duplicates do not change extrema).
- Ignored on windowed aggregates inside `compute_slice_agg`.

## Aggregate Functions (6)

| Function | Signature | Return Type | Default / NULL Behavior | Notes and Aliases |
| :--- | :--- | :--- | :--- | :--- |
| `COUNT` | `COUNT(* \| [DISTINCT] expr)` | `INT` | Returns `0` on empty set | `COUNT(*)` counts all rows including `NULL`s; `COUNT(expr)` skips `NULL`s. |
| `SUM` | `SUM([DISTINCT] expr)` | `INT`, `DECIMAL`, or `FLOAT` | `NULL` on empty or all-`NULL` | `INT` sums accumulate internally in `i128` and cast to `i64` at finalize. |
| `AVG` | `AVG([DISTINCT] expr)` | `DECIMAL` or `FLOAT` | `NULL` on empty or all-`NULL` | Preserves `DECIMAL` when no `FLOAT` input is seen. |
| `MIN` | `MIN(expr)` | Input type | `NULL` on empty or all-`NULL` | `DISTINCT` accepted and ignored. Respects column collation for `TEXT`. |
| `MAX` | `MAX(expr)` | Input type | `NULL` on empty or all-`NULL` | `DISTINCT` accepted and ignored. Respects column collation for `TEXT`. |
| `GROUP_CONCAT` | `GROUP_CONCAT([DISTINCT] expr [, sep_lit])` or `GROUP_CONCAT([DISTINCT] expr SEPARATOR 'sep')` | `TEXT` | Default separator `,`; `NULL` on empty or all-`NULL` | Parser accepts both 2nd-arg literal and MySQL `SEPARATOR 'sep'` (appended internally as arg 2). Not allowed as a window function. No `ORDER BY` inside `GROUP_CONCAT`. |

## Window Functions (16)

16 functions are callable with `OVER (...)`: 11 dedicated window functions and 5 aggregates (`COUNT`, `SUM`, `AVG`, `MIN`, `MAX`). `GROUP_CONCAT(...) OVER (...)` returns `Unsupported`.

### Ranking and Distribution (6)

| Function | Signature | Return Type | Behavior and Notes |
| :--- | :--- | :--- | :--- |
| `ROW_NUMBER` | `ROW_NUMBER()` | `INT` | Sequential 1-based row number within each partition. |
| `RANK` | `RANK()` | `INT` | Same rank for ties; skips numbers after ties (1, 1, 3). |
| `DENSE_RANK` | `DENSE_RANK()` | `INT` | Same rank for ties; no gaps after ties (1, 1, 2). |
| `NTILE` | `NTILE(n)` | `INT` | Splits each partition into `n` buckets numbered `1..n`. |
| `PERCENT_RANK` | `PERCENT_RANK()` | `FLOAT` | Relative rank in `[0.0, 1.0]`: `(rank-1)/(partition_rows-1)`, or `0.0` for a 1-row partition. |
| `CUME_DIST` | `CUME_DIST()` | `FLOAT` | Cumulative distribution in `(0.0, 1.0]`: rows with value `<=` current row divided by partition size. |

### Offset Functions (2)

| Function | Signature | Return Type | Behavior and Notes |
| :--- | :--- | :--- | :--- |
| `LAG` | `LAG(expr [, offset [, default]])` | Input or `default` type | Reads `offset` rows before current row in partition. Default `offset = 1`, `default = NULL`. Negative `offset` is an error. |
| `LEAD` | `LEAD(expr [, offset [, default]])` | Input or `default` type | Reads `offset` rows after current row in partition. Default `offset = 1`, `default = NULL`. Negative `offset` is an error. |

### Value Functions (3)

| Function | Signature | Return Type | Behavior and Notes |
| :--- | :--- | :--- | :--- |
| `FIRST_VALUE` | `FIRST_VALUE(expr)` | Input type | Value of `expr` from the first row of the current window frame. |
| `LAST_VALUE` | `LAST_VALUE(expr)` | Input type | Value of `expr` from the last row of the current window frame. |
| `NTH_VALUE` | `NTH_VALUE(expr, n)` | Input type | Value of `expr` from the 1-based `n`th row of the current window frame (`n >= 1`). Returns `NULL` if frame has fewer than `n` rows. |

### Windowed Aggregates (5)

`COUNT`, `SUM`, `AVG`, `MIN`, and `MAX` can be used with `OVER (...)`. Each evaluates over the resolved frame slice for the current row. `DISTINCT` is ignored inside windowed aggregates.

## Window Specifications and Frames

```sql
<func>(<args>) OVER (
  [PARTITION BY <expr> [, ...]]
  [ORDER BY <expr> [COLLATE <c>] [ASC | DESC] [NULLS FIRST | LAST] [, ...]]
  [<frame_mode> { <frame_bound> | BETWEEN <start_bound> AND <end_bound> }]
)
```

| Frame Mode | Meaning |
| :--- | :--- |
| `ROWS` | Physical row offsets relative to the current row within the partition. |
| `RANGE` | Logical peer/value offsets based on `ORDER BY` key values. |
| `GROUPS` | Peer-group offsets based on distinct `ORDER BY` key tuples. |

Supported frame bounds:
- `UNBOUNDED PRECEDING`
- `<n> PRECEDING`
- `CURRENT ROW`
- `<n> FOLLOWING`
- `UNBOUNDED FOLLOWING`

Default frame when omitted:
- Without `ORDER BY`: full partition (`ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING`).
- With `ORDER BY`: `RANGE BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW` (through the end of the current row's peer group). This is why `LAST_VALUE(x) OVER (ORDER BY y)` stops at the current peer group unless you explicitly specify `UNBOUNDED FOLLOWING`.

## Edge Cases and Error Conditions

`GROUP_CONCAT(...) OVER (...)` is rejected with `Unsupported`.

`FILTER (WHERE ...)` and `WITHIN GROUP (ORDER BY ...)` are not parsed. Rewrite conditional aggregates using `SUM(CASE WHEN cond THEN 1 ELSE 0 END)`.

Named `WINDOW w AS (...)` clauses are not supported. Repeat the inline `OVER (...)` specification for each window expression.

Frame exclusions (`EXCLUDE CURRENT ROW`, `EXCLUDE GROUP`, `EXCLUDE TIES`, `EXCLUDE NO OTHERS`), `IGNORE NULLS`/`RESPECT NULLS`, and `FROM FIRST`/`FROM LAST` are not supported.

`LAG` and `LEAD` reject negative offsets. `NTH_VALUE` requires `n >= 1`.

`SUM` on `INT` accumulates in `i128` during aggregation, then converts back to `i64` at finalize. Sums exceeding `i64::MAX` or below `i64::MIN` fail at finalize.

Missing aggregate functions from other dialects include `ARRAY_AGG`, `JSON_ARRAYAGG`, `JSON_OBJECTAGG`, `STRING_AGG`, `STDDEV`, `VARIANCE`, `MEDIAN`, `PERCENTILE_CONT`, `PERCENTILE_DISC`, `BIT_AND`/`BIT_OR`/`BIT_XOR`, `BOOL_AND`/`BOOL_OR`, and `EVERY`.

## Performance and Index Notes

Sorting and window partition ordering use the spill-safe external merge sorter governed by `work_mem_bytes` (default `16 MiB`, configurable in memory via `ALTER DATABASE SET work_mem_bytes = <bytes>` with minimum `1024`, and `MAX_MERGE_FANIN = 32` open file descriptors).

Unordered `GROUP BY` uses hash aggregation in memory. Adding an index matching `ORDER BY` or `GROUP BY` keys does not guarantee skipping the sort/hash step for complex window partitions; verify with `EXPLAIN`.

For continuously updated single-table aggregates (`COUNT`, `SUM`, `AVG`, `MIN`, `MAX`, and conditional `SUM(CASE WHEN col = lit THEN 1 ELSE 0 END)`), consider a `LIVE VIEW` to maintain results incrementally in `O(Delta)` work at commit time. See [[Native SQL Extensions|SQL-Native-Extensions]].

## Dialect Differences

| Behavior | `dinkydb` | MySQL 8.4/9.x | SQLite 3 | PostgreSQL 17/18 |
| :--- | :--- | :--- | :--- | :--- |
| `GROUP_CONCAT` syntax | Both `GROUP_CONCAT(x, sep)` and `GROUP_CONCAT(x SEPARATOR 'sep')` | `SEPARATOR 'sep'` only | 2nd arg `sep` only | Use `string_agg(x, sep)` |
| `GROUP_CONCAT` internal `ORDER BY` | Not supported | Supported | Not supported | Supported in `string_agg` |
| `GROUP_CONCAT` as window | Not supported | Not supported | Supported | `string_agg` supports `OVER` |
| Window `DISTINCT` | Ignored | Ignored / error | Error | Error |
| `FILTER (WHERE ...)` | Not supported | Not supported | Supported | Supported |
| Named `WINDOW` clause | Not supported | Supported | Supported | Supported |
| `GROUPS` frame mode | Supported | Not supported | Supported | Supported |
| `EXCLUDE` / `IGNORE NULLS` | Not supported | Not supported (`RESPECT` only) | `EXCLUDE` supported | `EXCLUDE` supported |

## See Also

- [[SELECT and Queries|SQL-Queries-and-SELECT]]
- [[Scalar Functions|SQL-Scalar-Functions]]
- [[Native SQL Extensions|SQL-Native-Extensions]]
- [[Utility, Admin, and EXPLAIN|SQL-Utility-Admin-and-EXPLAIN]]
- [[SQL Dialect Compatibility Matrix|SQL-Dialect-Compatibility-Matrix]]
- [sql-functions.md](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/sql-functions.md)
