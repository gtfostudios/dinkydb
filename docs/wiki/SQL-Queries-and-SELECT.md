# SELECT and Queries

`SELECT` queries read rows from tables, views, CTEs, and subqueries. Parsing lives in `crates/dinkydb-sql/src/parser.rs`, and planning and execution live in `crates/dinkydb-exec/src/optimizer.rs` and `crates/dinkydb-exec/src/engine.rs`.

## Common Examples

Filter, join, and paginate active users by tenant:
```sql
SELECT u.id, u.email, t.name AS tenant_name
FROM users AS u
INNER JOIN tenants AS t ON t.id = u.tenant_id
WHERE u.active = TRUE
ORDER BY u.created_at DESC NULLS LAST, u.id ASC
LIMIT 20 OFFSET 40;
```

MySQL-style comma pagination (`LIMIT offset, count`) returns the same page:
```sql
SELECT id, email
FROM users
ORDER BY id ASC
LIMIT 40, 20;
```

Aggregate event counts per tenant with `GROUP BY` and `HAVING`:
```sql
SELECT tenant_id, COUNT(*) AS event_count
FROM events
WHERE created_at >= 1735689600
GROUP BY tenant_id
HAVING COUNT(*) >= 10
ORDER BY event_count DESC;
```

Use a recursive CTE to walk a parent-child hierarchy:
```sql
WITH RECURSIVE tree AS (
    SELECT id, parent_id, title, 0 AS depth
    FROM docs
    WHERE parent_id IS NULL
    UNION ALL
    SELECT d.id, d.parent_id, d.title, t.depth+1
    FROM docs AS d
    INNER JOIN tree AS t ON t.id = d.parent_id
)
SELECT id, title, depth
FROM tree
ORDER BY depth ASC, id ASC;
```

Acquire a pessimistic row lock inside a transaction without blocking other sessions:
```sql
BEGIN;
SELECT id, status
FROM jobs
WHERE status = 'queued'
ORDER BY id ASC
LIMIT 1
FOR UPDATE SKIP LOCKED;
COMMIT;
```

## Syntax

```sql
[WITH [RECURSIVE] <cte_name> [(<col1>, ...)] AS (<query>) [, ...]]
<set_expr>
[ORDER BY <expr> [COLLATE <collation>] [ASC | DESC] [NULLS FIRST | NULLS LAST] [, ...]]
[LIMIT <count_expr> [OFFSET <offset_expr>] | LIMIT <offset_expr>, <count_expr>]
[FOR UPDATE | FOR SHARE [NOWAIT | SKIP LOCKED]]
```

Where `<set_expr>` is a query body combined by set operators, or a parenthesized query:

```sql
SELECT [DISTINCT | ALL] <select_item> [, ...]
[FROM <table_with_joins> [, ...]]
[WHERE <predicate>]
[GROUP BY <expr> [, ...]]
[HAVING <predicate>]
[(UNION | EXCEPT | INTERSECT) [ALL] <set_expr>]
```

Join syntax inside `FROM`:

```sql
<table_factor> [
    [INNER] JOIN |
    LEFT [OUTER] JOIN |
    RIGHT [OUTER] JOIN |
    FULL [OUTER] JOIN |
    CROSS JOIN
] <table_factor> [ON <predicate>]
```

`<table_factor>` is either `[<schema>.]<table> [[AS] <alias>]` or `(<query>) [[AS] <alias>]`. `<select_item>` is `*`, `<table>.*`, or `<expr> [[AS] <alias>]`.

## Evaluation Order and Mechanics

`dinkydb` evaluates a `SELECT` query in this logical order:

1. `WITH` and `WITH RECURSIVE` CTEs are materialized. Recursive CTEs run the anchor term once, then repeat the recursive term until no new rows are produced or the 10,000-iteration cap is hit.
2. `FROM` tables, views, and subqueries are scanned, and explicit or comma joins are combined according to their `ON` predicates.
3. `WHERE` filters rows, evaluating scalar, `IN`, and `EXISTS` subqueries (including correlated outer references).
4. `GROUP BY` partitions remaining rows into groups and computes aggregate functions.
5. `HAVING` filters groups using aggregate expressions and grouping keys.
6. Window functions inside `SELECT` expressions compute their inline `OVER (...)` partitions, ordering, and frames.
7. `SELECT` projection expressions are evaluated and column aliases are assigned.
8. `DISTINCT` removes duplicate projected rows.
9. Set operations (`UNION`, `INTERSECT`, `EXCEPT`, with optional `ALL`) combine query branches. `INTERSECT` binds tighter than `UNION` and `EXCEPT`.
10. `ORDER BY` sorts the result set. It can reference projection aliases, pre-projection columns, or 1-based positional integers.
11. `LIMIT` and `OFFSET` slice the sorted output.
12. `FOR UPDATE` or `FOR SHARE` acquires row locks on matching rows of a single base table in the `main` schema.

Because `WHERE` and `GROUP BY` execute before `SELECT` projection aliases are assigned, reference the original expression rather than a projection alias inside `WHERE`. `ORDER BY` accepts projection aliases directly.

## Clauses and Options

| Clause / Option | Default | Behavior and Notes |
| :--- | :--- | :--- |
| `WITH [RECURSIVE]` | None | Defines named CTEs scoped to the query. Recursive CTEs require `UNION` or `UNION ALL` and cap at `10_000` iterations. No `MATERIALIZED` or `NOT MATERIALIZED` hints. |
| `DISTINCT` / `ALL` | `ALL` | `DISTINCT` deduplicates identical projected rows; `ALL` keeps duplicates. No `DISTINCT ON (...)`. |
| `FROM` | Optional | Queries without `FROM` evaluate expressions once (for example `SELECT 1+1`). Comma joins (`FROM a, b`) behave as cross joins filtered by `WHERE`. |
| `INNER JOIN` | Default for `JOIN` | Keeps rows where the `ON` predicate evaluates to `TRUE`. |
| `LEFT [OUTER] JOIN` | None | Keeps all left rows; unmatched right columns become `NULL`. |
| `RIGHT [OUTER] JOIN` | None | Keeps all right rows; unmatched left columns become `NULL`. |
| `FULL [OUTER] JOIN` | None | Keeps all rows from both sides; unmatched columns become `NULL`. |
| `CROSS JOIN` | None | Produces the Cartesian product of both inputs. `ON` is optional. |
| `WHERE` | None | Filters rows before grouping. Supports scalar subqueries, `[NOT] IN (<query>)`, and `[NOT] EXISTS (<query>)`. |
| `GROUP BY` | None | Groups rows by one or more expressions. No `ROLLUP`, `CUBE`, or `GROUPING SETS`. |
| `HAVING` | None | Filters grouped rows after aggregation. |
| `UNION [ALL]` | Distinct | Combines rows from two branches. `UNION` removes duplicates; `UNION ALL` keeps them. |
| `INTERSECT [ALL]` | Distinct | Returns rows present in both branches. Binds tighter than `UNION` and `EXCEPT`. |
| `EXCEPT [ALL]` | Distinct | Returns rows in the left branch absent from the right branch. |
| `ORDER BY` | Unspecified | Accepts `ASC` (default) or `DESC`, optional `COLLATE <name>`, and `NULLS FIRST` or `NULLS LAST`. |
| `LIMIT` / `OFFSET` | Unbounded / `0` | Supports both `LIMIT count [OFFSET offset]` and MySQL `LIMIT offset, count`. No `FETCH FIRST ... ROWS ONLY` or `LIMIT ALL`. |
| `FOR UPDATE` / `FOR SHARE` | None | Pessimistic row locking on single base table queries in `main`. Supports optional `NOWAIT` or `SKIP LOCKED`. Default blocking wait timeout is `5s`. |

## Behavior, NULLs, and Edge Cases

In `WHERE` and `HAVING`, a predicate that evaluates to `NULL` is treated as false and excludes the row. `DISTINCT`, `GROUP BY`, `UNION`, `INTERSECT`, and `EXCEPT` treat two `NULL` values as equal to each other for deduplication and grouping.

Subqueries appear in three positions:
- Scalar subqueries (`SELECT (SELECT ...)` or `WHERE x = (SELECT ...)`) must return at most one row. An empty result evaluates to `NULL`.
- `IN (<query>)` and `NOT IN (<query>)` follow three-valued logic. If a `NOT IN` subquery returns any `NULL`, the comparison yields `NULL` (filtered out) for non-matching values.
- `EXISTS (<query>)` and `NOT EXISTS (<query>)` test row presence and ignore column values inside the subquery.

`ORDER BY` supports explicit `NULLS FIRST` and `NULLS LAST`. Without an explicit `NULLS` directive, check results when sorting nullable columns across mixed directions, or specify `NULLS FIRST` / `NULLS LAST` explicitly for portable order.

In `dinkydb`, `LAST_INSERT_ID()` is rewritten inside any `SELECT` query (including queries with `FROM`, CTEs, or subqueries) to the engine's last insert ID literal.

Several SQL clauses from other engines are intentionally absent from `SELECT`:
- `NATURAL JOIN`, `JOIN ... USING (<col>)`, `LATERAL`, and `STRAIGHT_JOIN`
- Standalone `VALUES (...)` as a query or table source
- Named `WINDOW w AS (...)` clauses (place window specs inline in `OVER (...)`)
- `TOP N`, `SELECT ... INTO`, and `INTO OUTFILE`
- `FOR UPDATE OF <table>`, `FOR NO KEY UPDATE`, `FOR KEY SHARE`, and `LOCK IN SHARE MODE`

For wire-server session probes (`SELECT VERSION()`, `SELECT @@var`, and similar queries without `FROM`), see [[Utility, Admin, and EXPLAIN|SQL-Utility-Admin-and-EXPLAIN]].

## Error Conditions

| Condition | Result / Error Class | Fix |
| :--- | :--- | :--- |
| Recursive CTE exceeds 10,000 iterations | Runtime execution error | Add a termination condition or cycle check in the recursive term. |
| Scalar subquery returns more than one row | Runtime execution error | Add `LIMIT 1`, aggregate the subquery, or tighten its `WHERE` filter. |
| `FOR UPDATE` / `FOR SHARE` on a join, view, CTE, or attached schema | Unsupported / execution error | Query a single base table in the `main` schema. |
| `FOR UPDATE NOWAIT` hits a row lock held by another transaction | Lock conflict error | Retry later, use blocking wait (omit `NOWAIT`), or use `SKIP LOCKED`. |
| `NATURAL JOIN`, `USING (col)`, or `LATERAL` | Parse error | Rewrite using explicit `ON a.col = b.col` join conditions or CTEs. |
| `FETCH FIRST 10 ROWS ONLY` or `WINDOW w AS (...)` | Parse error | Use `LIMIT 10` and inline `OVER (...)` clauses. |
| Invalid `COLLATE` name in `ORDER BY` | Collation / execution error | Use `BINARY`, `NOCASE`, `RTRIM`, `UNICODE`, or a registered alias. |

## Indexes and Performance

The optimizer inspects `WHERE`, `ORDER BY`, and `LIMIT` to pick B+Tree range scans, partial-index exclusion, Vamana vector search, BM25 full-text search, R-Tree spatial bounds, or PAX columnar pruning. Partial indexes (`CREATE INDEX ... WHERE <pred>`) are maintained on writes but skipped by the optimizer for scan pushdown.

Large `ORDER BY` sorts use an external merge sort governed by `work_mem_bytes` (default `16 MiB`, adjustable in memory via `ALTER DATABASE SET work_mem_bytes = <bytes>` with a minimum of `1024`). Merge fan-in is capped at 32 open file descriptors.

`EXPLAIN <query>` prints the chosen physical plan tree, including index scans, join strategies, sort steps, and live view plans. Run `ANALYZE [<table>]` after bulk loads to refresh `_dinky_stats` row counts, null counts, HyperLogLog NDV estimates, and min/max bounds.

For vector pushdown (`VEC_COSINE`, `VEC_DISTANCE_COSINE`, `VEC_L2`, `VEC_L2_SQ`), BM25 pushdown (`BM25_MATCH` / `MATCH ... AGAINST`), and R-Tree range pushdown rules, see [[Native SQL Extensions|SQL-Native-Extensions]].

## Dialect Differences

| Behavior | `dinkydb` | MySQL 8.4/9.x | SQLite 3 | PostgreSQL 17/18 |
| :--- | :--- | :--- | :--- | :--- |
| `LIMIT offset, count` | Supported | Supported | Supported | Not supported (use `LIMIT count OFFSET offset`) |
| `NULLS FIRST` / `NULLS LAST` | Supported | Not supported | Supported (3.30+) | Supported |
| `INTERSECT` / `EXCEPT` | Supported (with `ALL`) | Supported (8.0.31+) | Supported (`DISTINCT` only) | Supported (with `ALL`) |
| `FOR UPDATE` / `FOR SHARE` | Single `main` base table, `NOWAIT`/`SKIP LOCKED` | Supported (`NOWAIT`/`SKIP LOCKED`) | Not supported | Supported (with `OF tbl`, key share modes) |
| `NATURAL JOIN` / `USING` | Not supported | Supported | Supported | Supported |
| `DISTINCT ON (...)` | Not supported | Not supported | Not supported | Supported |
| `ROLLUP` / `CUBE` / `GROUPING SETS` | Not supported | `WITH ROLLUP` only | Not supported | Supported |
| `FETCH FIRST N ROWS ONLY` | Not supported | Not supported | Not supported | Supported |
| Named `WINDOW w AS (...)` | Not supported | Supported | Supported | Supported |
| Recursive CTE cap | 10,000 iterations | `cte_max_recursion_depth` (1,000 default) | Unlimited | Unlimited |

## See Also

- [[SQL Syntax and Lexical Rules|SQL-Syntax-and-Lexical-Rules]]
- [[Expressions and Operators|SQL-Expressions-and-Operators]]
- [[Aggregate and Window Functions|SQL-Aggregate-and-Window-Functions]]
- [[Transactions, MVCC, and Locking|SQL-Transactions-MVCC-and-Locking]]
- [[Utility, Admin, and EXPLAIN|SQL-Utility-Admin-and-EXPLAIN]]
- [[Native SQL Extensions|SQL-Native-Extensions]]
- [sql-ddl-dml.md](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/sql-ddl-dml.md)
