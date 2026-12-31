# sql-ddl-dml

Reference for every SQL statement, column type, storage layout, index method, constraint, join, locking clause, and transaction command parsed by `dinkydb-sql` and executed by `dinkydb-exec`.

- **Kind:** SQL
- **Status:** Built-in
- **AI Spec:** [docs/ai/reference/sql-ddl-dml.txt](../ai/reference/sql-ddl-dml.txt)

## Overview

`dinkydb-sql` compiles SQL statements into a strictly typed AST (`Statement` enum with 26 variants in `crates/dinkydb-sql/src/ast.rs`). Statements are parsed with a hand-written recursive-descent and Pratt parser, validated against `SchemaCatalog`, and executed inside MVCC transactions with Snapshot Isolation (`SI`) or Serializable Snapshot Isolation (`SSI`). Schema metadata persists in `_dinky_catalog` inside the `.dinky` database file; `TEMP` / `TEMPORARY` tables and views stay isolated in session memory.

## Summary Table

| Item | Syntax | Context / Scope | Default | TOML / CLI Key |
| :--- | :--- | :--- | :--- | :--- |
| `CREATE TABLE` | `CREATE [TEMP\|TEMPORARY] TABLE [IF NOT EXISTS] <tbl> (<cols>, <constraints>, <inline_indexes>) [STRICT] [USING ROW\|COLUMNAR] [mysql_opts]` | DDL | `ROW`, non-`STRICT` | None |
| `CREATE VIRTUAL TABLE` | `CREATE VIRTUAL TABLE [IF NOT EXISTS] <tbl> USING rtree (<args>)` | DDL | None | None |
| `DROP TABLE` | `DROP TABLE [IF EXISTS] <tbl>` | DDL | None | None |
| `CREATE INDEX` | `CREATE [UNIQUE] INDEX [IF NOT EXISTS] <idx> ON <tbl> [USING btree\|vamana\|bm25] (<cols>) [USING btree\|vamana\|bm25] [WHERE <pred>]` | DDL | `btree` | None |
| `DROP INDEX` | `DROP INDEX [IF EXISTS] <idx>` | DDL | None | None |
| `CREATE VIEW` | `CREATE [TEMP\|TEMPORARY] [LIVE] VIEW [IF NOT EXISTS] <view> AS <query>` | DDL | Standard view | None |
| `DROP VIEW` | `DROP [LIVE] VIEW [IF EXISTS] <view>` | DDL | None | None |
| `CREATE TRIGGER` | `CREATE TRIGGER [IF NOT EXISTS] <trg> BEFORE\|AFTER INSERT\|UPDATE\|DELETE ON <tbl> [FOR EACH ROW] [WHEN <pred>] BEGIN <stmts> END` | DDL | None | None |
| `DROP TRIGGER` | `DROP TRIGGER [IF EXISTS] <trg>` | DDL | None | None |
| `ALTER TABLE` | `ALTER TABLE <tbl> ADD\|DROP\|RENAME\|ALTER COLUMN\|ADD INDEX\|DROP INDEX ...` | DDL | None | None |
| `ALTER DATABASE` | `ALTER DATABASE SET <key> = <expr>` | Session / DB (in-memory) | `work_mem_bytes = 16777216` | `memory.work_mem_mib` |
| `INSERT` | `INSERT [IGNORE] [INTO] <tbl> [(<cols>)] VALUES ... \| <query> [ON CONFLICT ... \| ON DUPLICATE KEY UPDATE ...] [RETURNING <items>]` | DML | None | None |
| `UPDATE` | `UPDATE <tbl> [AS <a>] [JOIN ...] SET <col> = <expr>, ... [WHERE <pred>] [RETURNING <items>]` | DML | None | None |
| `DELETE` | `DELETE FROM <tbl> [WHERE <pred>] [ORDER BY ...] [LIMIT <n>] [RETURNING <items>]` | DML | None | None |
| `SELECT` | `[WITH [RECURSIVE] <cte> AS (<q>)] SELECT [DISTINCT] <items> FROM <rel> [JOIN ...] [WHERE <pred>] [GROUP BY ...] [HAVING ...] [UNION\|INTERSECT\|EXCEPT [ALL] ...] [ORDER BY ...] [LIMIT <n> [OFFSET <m>] \| LIMIT <off>, <cnt>] [FOR UPDATE\|SHARE [NOWAIT\|SKIP LOCKED]]` | Query | No row lock | None |
| `BEGIN` | `BEGIN [SI\|SSI] [TRANSACTION]` | Tx | Config default (`si`) | `concurrency.isolation` |
| `COMMIT` | `COMMIT` | Tx | None | `durability.mode` |
| `ROLLBACK` | `ROLLBACK [TO [SAVEPOINT] <name>]` | Tx | None | None |
| `SAVEPOINT` | `SAVEPOINT <name>` | Tx | None | None |
| `RELEASE SAVEPOINT` | `RELEASE [SAVEPOINT] <name>` | Tx | None | None |
| `SET CONSTRAINTS` | `SET CONSTRAINTS ALL DEFERRED\|IMMEDIATE` | Tx / Session | `IMMEDIATE` | None |
| `ATTACH DATABASE` | `ATTACH [DATABASE] <path_expr> AS <alias>` | Session | None | None |
| `DETACH DATABASE` | `DETACH [DATABASE] <alias>` | Session | None | None |
| `VACUUM` | `VACUUM [INTO <path_expr>]` | Maintenance | In-place | `dinky vacuum` |
| `ANALYZE` | `ANALYZE [<table>]` | Maintenance | All tables | `dinky analyze` |
| `EXPLAIN` | `EXPLAIN <statement>` | Diagnostics | None | None |
| `INT` | `INT` | DataType | None | None |
| `FLOAT` | `FLOAT` | DataType | None | None |
| `DECIMAL(p,s)` | `DECIMAL(p, s)` (`p` 1..=38, `s` 0..=`p`) | DataType | None | None |
| `TEXT` | `TEXT` | DataType | None | None |
| `BLOB` | `BLOB` | DataType | None | None |
| `BOOL` | `BOOL` | DataType | None | None |
| `TIMESTAMP` | `TIMESTAMP` | DataType | None | None |
| `UUID` | `UUID` | DataType | None | None |
| `IP` | `IP` | DataType | None | None |
| `JSONB` | `JSONB` | DataType | None | None |
| `VECTOR(N)` | `VECTOR(N)` (`N * 4` little-endian `f32` bytes) | DataType | None | None |
| `STRICT` | `CREATE TABLE <tbl> (...) STRICT` | Table option | Off (`strict = false`) | None |
| `USING ROW\|COLUMNAR` | `CREATE TABLE ... USING ROW \| COLUMNAR` | Storage layout | `ROW` | None |
| `GENERATED ALWAYS AS` | `<col> <type> GENERATED ALWAYS AS (<expr>) STORED \| VIRTUAL` | Column clause | `VIRTUAL` if unspecified | None |
| `FOREIGN KEY` | `REFERENCES <tbl>(<col>) [ON DELETE\|ON UPDATE RESTRICT\|CASCADE\|SET NULL\|NO ACTION] [DEFERRABLE [INITIALLY DEFERRED]]` | Constraint | `RESTRICT`, non-deferrable | None |
| `FOR UPDATE\|SHARE` | `SELECT ... FOR UPDATE\|SHARE [NOWAIT\|SKIP LOCKED]` | Row lock | Wait | None |

## Concise Examples

```sql
CREATE TABLE events (
    id INT UNSIGNED PRIMARY KEY AUTO_INCREMENT,
    tenant_id INT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE DEFERRABLE,
    status ENUM('open', 'closed') NOT NULL DEFAULT 'open',
    payload JSONB NOT NULL,
    embedding VECTOR(4),
    day_bucket INT GENERATED ALWAYS AS (id / 100) STORED,
    KEY idx_events_status (status(32))
) STRICT USING COLUMNAR ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='event log';

CREATE INDEX idx_events_vec ON events USING vamana (embedding);
CREATE INDEX idx_events_active ON events (tenant_id) WHERE tenant_id > 0;

INSERT IGNORE INTO events (tenant_id, payload)
VALUES (1, '{"ok":true}')
ON DUPLICATE KEY UPDATE payload = VALUES(payload)
RETURNING id;

WITH recent AS (
    SELECT id, tenant_id FROM events WHERE tenant_id = 1
)
SELECT e.id, r.tenant_id
FROM events e
INNER JOIN recent r ON e.id = r.id
ORDER BY e.id DESC
LIMIT 0, 20
FOR UPDATE SKIP LOCKED;

BEGIN SSI;
SET CONSTRAINTS ALL DEFERRED;
COMMIT;

EXPLAIN SELECT id FROM events WHERE tenant_id = 1;
ANALYZE events;
VACUUM INTO 'backup.dinky';
```

Equivalent maintenance CLI invocations:

```bash
dinky analyze app.dinky
dinky vacuum app.dinky
```

## Item Reference

### `CREATE TABLE`
Creates a persistent or session-scoped (`TEMP` / `TEMPORARY`) table with `AUTO_INCREMENT`, `PRIMARY KEY`, `UNIQUE`, `NOT NULL`, `DEFAULT`, `CHECK`, `FOREIGN KEY`, `COLLATE`, inline `[UNIQUE] KEY|INDEX` definitions (optional prefix length such as `col(64)` is accepted and ignored), optional `STRICT` mode, and optional `USING ROW` or `USING COLUMNAR` storage hint. Dialect column type `ENUM('a', 'b', ...)` maps to `TEXT` with a synthetic `CHECK (col IN ('a', 'b', ...))` constraint. MySQL compatibility modifiers accepted as no-ops include column-level `UNSIGNED`, `SIGNED`, `ZEROFILL`, `CHARACTER SET`, `CHARSET`, `COMMENT`, and `ON UPDATE <expr>`, plus table-level `ENGINE`, `DEFAULT CHARSET`/`CHARACTER SET`/`COLLATE`, `COMMENT`, and `ROW_FORMAT`. Without `STRICT` (the default), `coerce_for_column` coerces common types on write (`TEXT` to `INT`/`FLOAT`/`BOOL`/`DECIMAL`/`TIMESTAMP`/`UUID`/`IP`, `INT` to `FLOAT`/`BOOL`/`TEXT`/`DECIMAL`/`TIMESTAMP`, `BOOL` to `INT`/`TEXT`, and `FLOAT` to `TEXT`/`DECIMAL`). With `STRICT`, write coercion is restricted to `TIMESTAMP` (from `INT`/`TEXT`), `UUID`/`IP` (from `TEXT`), and `DECIMAL` rescaling.

### `CREATE VIRTUAL TABLE`
Creates a virtual index-backed table using a named module such as `rtree` (`CREATE VIRTUAL TABLE boxes USING rtree (id, min_x, max_x, min_y, max_y)`). Stored in the schema catalog with module name and argument list.

### `DROP TABLE`
Drops an existing table and removes its catalog entry. Adding `IF EXISTS` suppresses missing-table errors.

### `CREATE INDEX`
Creates a secondary index using `USING btree` (default), `USING vamana` (approximate nearest-neighbor vector search), or `USING bm25` (full-text inverted index). Accepts both `ON <tbl> (<cols>) USING <method>` and PostgreSQL-style `ON <tbl> USING <method> (<cols>)`. Supports `UNIQUE`, `IF NOT EXISTS`, per-column `ASC`/`DESC` and `COLLATE`, and partial index predicates via `WHERE <pred>`. Partial indexes are enforced on write and `UNIQUE` checks, but are skipped by the optimizer for B+Tree, Vamana, and BM25 scan pushdown (`!idx.has_where_clause`).

### `DROP INDEX`
Drops a secondary index by name. Adding `IF EXISTS` suppresses missing-index errors.

### `CREATE VIEW`
Defines a standard SQL view or, with `LIVE`, an incrementally maintained Z-set materialized view (`CREATE LIVE VIEW`). Supports `TEMP` / `TEMPORARY` and `IF NOT EXISTS`.

### `DROP VIEW`
Drops a standard view or, with `LIVE`, an incrementally maintained live view (`DROP LIVE VIEW`). Supports `IF EXISTS`.

### `CREATE TRIGGER`
Defines a `BEFORE` or `AFTER` row trigger on `INSERT`, `UPDATE`, or `DELETE` with optional `FOR EACH ROW`, `WHEN <pred>` guard, and `BEGIN <stmts> END` body.

### `DROP TRIGGER`
Drops a trigger by name with optional `IF EXISTS`.

### `ALTER TABLE`
Supports all 7 `AlterTableAction` variants: `ADD COLUMN <col_def>`, `DROP COLUMN [IF EXISTS] <name>`, `RENAME TO <new_name>`, `RENAME COLUMN <old> TO <new>`, `ALTER COLUMN <col> SET DEFAULT <expr>` / `DROP DEFAULT`, `ADD [UNIQUE] INDEX [IF NOT EXISTS] <idx> (<cols>) [USING btree|vamana|bm25]`, and `DROP INDEX [IF EXISTS] <idx>`. `ADD INDEX` has no `WHERE` clause, so partial indexes require standalone `CREATE INDEX`.

### `ALTER DATABASE`
Sets a database-level runtime configuration key via `ALTER DATABASE SET <key> = <expr>`. Dotted keys are accepted. `work_mem_bytes` enforces an integer minimum of `1024` bytes and controls spill thresholds for Grace hash join and external merge sort. Settings live in `state.db_settings` in memory only and are not persisted to `_dinky_catalog`.

### `INSERT`
Inserts rows from `VALUES (...)` or a subquery (`INSERT [INTO] ... SELECT ...`), with optional MySQL `INSERT IGNORE` (skips `Constraint` and `TypeError` failures; SQLite `INSERT OR IGNORE` is a parse error), PostgreSQL/SQLite `ON CONFLICT (<target>) DO NOTHING` or `DO UPDATE SET ... [WHERE <pred>]`, MySQL `ON DUPLICATE KEY UPDATE ...` (rewrites `VALUES(col)` to `excluded.col` and qualifies bare column names with the target table), and `RETURNING <items>`.

### `UPDATE`
Updates matching rows in a table, with optional table alias, MySQL-style `JOIN` clauses, multiple assignments, `WHERE <pred>`, and `RETURNING <items>`. `ORDER BY` and `LIMIT` are not supported on `UPDATE`.

### `DELETE`
Deletes matching rows from a table, with optional `WHERE <pred>`, `ORDER BY`, `LIMIT <n>`, and `RETURNING <items>`. Table aliases and `JOIN` clauses are not supported on `DELETE`.

### `SELECT`
Evaluates queries including `WITH [RECURSIVE]` CTEs, `DISTINCT`, `INNER`/`LEFT`/`RIGHT`/`FULL`/`CROSS` joins, `WHERE`, `GROUP BY`, `HAVING`, set operations (`UNION`, `INTERSECT`, `EXCEPT`, each with optional `ALL`), `ORDER BY` (with `NULLS FIRST`/`LAST` and `COLLATE`), `LIMIT <count> [OFFSET <offset>]` or MySQL `LIMIT <offset>, <count>`, and pessimistic row locking clauses.

### `BEGIN`
Starts an explicit transaction. Accepts `BEGIN`, `BEGIN SI` (Snapshot Isolation), or `BEGIN SSI` (Serializable Snapshot Isolation), with optional `TRANSACTION` keyword.

### `COMMIT`
Commits the active transaction, validating any deferred foreign key constraints and flushing according to `durability.mode`.

### `ROLLBACK`
Rolls back the active transaction, or rolls back partially with `ROLLBACK TO [SAVEPOINT] <name>`.

### `SAVEPOINT`
Creates a named savepoint inside the current transaction.

### `RELEASE SAVEPOINT`
Releases a named savepoint inside the current transaction.

### `SET CONSTRAINTS`
Switches deferrable foreign key checking between `SET CONSTRAINTS ALL DEFERRED` (checked at `COMMIT`) and `SET CONSTRAINTS ALL IMMEDIATE` (checked per statement).

### `ATTACH DATABASE`
Attaches another `.dinky` database file to the current session under `<alias>` using `ATTACH [DATABASE] <path_expr> AS <alias>`.

### `DETACH DATABASE`
Detaches a previously attached database alias using `DETACH [DATABASE] <alias>`.

### `VACUUM`
Reclaims unused space in the current database file, or writes a compacted copy to a target path with `VACUUM INTO <path_expr>`. Disallowed inside an active transaction. `VACUUM INTO` is gated by `state.allow_attach` (disabled on `dinky serve`) and fails if the destination file already exists.

### `ANALYZE`
Refreshes table and column statistics in `_dinky_stats` for one table or for all tables when omitted.

### `EXPLAIN`
Returns the logical and physical execution plan for the wrapped SQL statement without mutating data.

### `INT`
Signed 64-bit integer stored as `Value::Int(i64)`.

### `FLOAT`
IEEE 754 double-precision floating-point number stored as `Value::Float(f64)`.

### `DECIMAL(p,s)`
Exact fixed-point decimal with precision `1..=38` and scale `0..=precision`, stored as `Value::Decimal`.

### `TEXT`
UTF-8 string stored as `Value::Text`.

### `BLOB`
Raw byte slice stored as `Value::Blob`.

### `BOOL`
Boolean value (`true` or `false`) stored as `Value::Bool`.

### `TIMESTAMP`
Unix timestamp in seconds stored as `Value::Timestamp`.

### `UUID`
128-bit universally unique identifier stored as `Value::Uuid`.

### `IP`
IPv4 or IPv6 address stored as `Value::Ip`.

### `JSONB`
Binary JSON document stored as `Value::Blob` (or `Value::Text` when supplied as JSON text).

### `VECTOR(N)`
Fixed-dimension `f32` embedding packed as `N * 4` little-endian bytes inside `Value::Blob`.

### `STRICT`
Restricts write-time type coercion in `coerce_for_column` to `TIMESTAMP` (from `INT`/`TEXT`), `UUID`/`IP` (from `TEXT`), and `DECIMAL` rescaling. Without `STRICT` (default `strict = false`), common scalar conversions are coerced automatically on write.

### `USING ROW|COLUMNAR`
Physical storage hint on `CREATE TABLE`. `ROW` stores records in the B+Tree row store; `COLUMNAR` targets PAX columnar compaction segments for analytical scans.

### `GENERATED ALWAYS AS`
Defines a computed column as `STORED` (persisted on write) or `VIRTUAL` (computed on read).

### `FOREIGN KEY`
Enforces referential integrity across tables with `ON DELETE` and `ON UPDATE` actions (`RESTRICT`, `CASCADE`, `SET NULL`, `NO ACTION`) plus optional `DEFERRABLE` and `INITIALLY DEFERRED`.

### `FOR UPDATE|SHARE`
Acquires pessimistic row-level exclusive (`FOR UPDATE`) or shared (`FOR SHARE`) locks during `SELECT`. Modifiers `NOWAIT` (fail immediately on contention) and `SKIP LOCKED` (skip locked rows) map to all 6 `RowLockMode` variants.

## Security, Performance, and Operational Notes

- Default non-`STRICT` tables coerce common types on write via `coerce_for_column`; add `STRICT` to `CREATE TABLE` when stricter write typing is required.
- `ATTACH DATABASE` and `VACUUM INTO` operate on filesystem paths and are gated by `state.allow_attach` (disabled on `dinky serve`); never expose them directly to untrusted SQL inputs or read-only MCP contexts.
- `ALTER DATABASE SET` stores keys in `state.db_settings` in memory only (not persisted to `_dinky_catalog`); `work_mem_bytes` enforces a lower bound of `1024` bytes to prevent pathological spill thrashing.
- Partial indexes (`WHERE <pred>`) are enforced on writes and `UNIQUE` constraints, but are skipped by the optimizer for B+Tree, Vamana, and BM25 scan pushdown (`!idx.has_where_clause`).
- `EXPLAIN` is read-only and does not execute write side effects.
- Single-column `INT PRIMARY KEY` and PK-less tables avoid unnecessary `_dinky_catalog` write contention on concurrent inserts.

## Live Diagnostics and Introspection

- Use `EXPLAIN <query>` to inspect index selection (`btree`, `vamana`, `bm25`), PAX block pruning, and join strategy.
- Run `ANALYZE` after bulk loads to keep `_dinky_stats` current for cost-based planning.
- Run `dinky inspect <file> --ai` to inspect table schemas, row counts, and internal `_dinky_catalog` / `_dinky_stats` entries.

## Compatibility Deltas and See Also

- Unlike SQLite, `dinkydb` omits `PRAGMA` statements (see [sql-pragmas-settings.md](sql-pragmas-settings.md)) and rejects `INSERT OR IGNORE` (use MySQL `INSERT IGNORE`).
- `CREATE TABLE` accepts `STRICT`, MySQL table/column modifiers (`ENGINE`, `CHARSET`, `COMMENT`, `UNSIGNED`, `ENUM(...)`), and inline `KEY`/`INDEX` prefix lengths.
- `ALTER TABLE` supports `ADD/DROP INDEX` and `ALTER COLUMN ... SET/DROP DEFAULT` directly, which SQLite does not support. `UPDATE` omits `ORDER BY`/`LIMIT`, and `DELETE` omits table aliases and `JOIN`.
- Row locking (`FOR UPDATE|SHARE [NOWAIT|SKIP LOCKED]`), `BEGIN SI|SSI`, `CREATE LIVE VIEW`, `USING COLUMNAR`, `USING vamana|bm25`, and `VECTOR(N)` are native `dinkydb` capabilities.
- See also: [sql-functions.md](sql-functions.md), [sql-pragmas-settings.md](sql-pragmas-settings.md), [README.md](../../README.md).
