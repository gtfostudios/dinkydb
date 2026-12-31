# DML: INSERT, UPDATE, DELETE

`INSERT`, `UPDATE`, and `DELETE` modify rows in persistent or temporary tables. All three statements support `RETURNING`, trigger firing, foreign key checks, and MVCC transactions. Parsing lives in `crates/dinkydb-sql/src/parser.rs`, and execution lives in `crates/dinkydb-exec/src/engine.rs`.

## Common Examples

Insert multiple rows and return generated keys:
```sql
INSERT INTO users (tenant_id, email, active)
VALUES
    (1, 'ada@example.com', TRUE),
    (1, 'grace@example.com', TRUE)
RETURNING id, email;
```

Ignore duplicate or constraint-failing rows using MySQL-style `INSERT IGNORE`:
```sql
INSERT IGNORE INTO users (tenant_id, email)
VALUES (1, 'ada@example.com'), (1, 'linus@example.com');
```

Upsert with PostgreSQL/SQLite `ON CONFLICT` and conditional update:
```sql
INSERT INTO users (tenant_id, email, active)
VALUES (1, 'ada@example.com', TRUE)
ON CONFLICT (email) DO UPDATE
SET active = EXCLUDED.active
WHERE users.active = FALSE
RETURNING id, email, active;
```

Upsert with MySQL `ON DUPLICATE KEY UPDATE` and `VALUES(col)`:
```sql
INSERT INTO users (tenant_id, email, active)
VALUES (1, 'ada@example.com', TRUE)
ON DUPLICATE KEY UPDATE active = VALUES(active);
```

Update with a `JOIN`, then delete oldest expired events with `ORDER BY` and `LIMIT`:
```sql
UPDATE users AS u
INNER JOIN tenants AS t ON t.id = u.tenant_id
SET u.active = FALSE
WHERE t.status = 'suspended'
RETURNING u.id;

DELETE FROM events
WHERE created_at < 1704067200
ORDER BY created_at ASC
LIMIT 1000
RETURNING id;
```

## Syntax

### INSERT

```sql
INSERT [IGNORE] [INTO] [<schema>.]<table> [(<col1>, ...)]
(VALUES (<expr1>, ...) [, ...] | <query>)
[
    ON CONFLICT [(<target_col1>, ...)] DO NOTHING
  | ON CONFLICT [(<target_col1>, ...)] DO UPDATE
        SET <col> = <expr> [, ...] [WHERE <predicate>]
  | ON DUPLICATE KEY UPDATE <col> = <expr> [, ...]
]
[RETURNING <select_item> [, ...]]
```

`INTO` is optional. Use `INSERT IGNORE` (MySQL syntax) to skip rows that fail constraints or type checks. `INSERT OR IGNORE` is a parse error.

### UPDATE

```sql
UPDATE [<schema>.]<table> [[AS] <alias>]
[<join_clause> ...]
SET [<table>.]<col> = <expr> [, ...]
[WHERE <predicate>]
[RETURNING <select_item> [, ...]]
```

`UPDATE` supports MySQL-style table aliases and `JOIN` clauses. It does not support PostgreSQL `UPDATE ... FROM`, `ORDER BY`, or `LIMIT`.

### DELETE

```sql
DELETE FROM [<schema>.]<table>
[WHERE <predicate>]
[ORDER BY <expr> [COLLATE <collation>] [ASC | DESC] [NULLS FIRST | NULLS LAST] [, ...]]
[LIMIT <count_expr>]
[RETURNING <select_item> [, ...]]
```

`FROM` is mandatory on `DELETE`. It supports `ORDER BY`, `LIMIT`, and `RETURNING`, but does not support table aliases, `JOIN`, or PostgreSQL `DELETE ... USING`.

## Evaluation Order and Mechanics

Each write statement runs inside the active transaction or inside an implicit autocommit transaction. When a statement modifies a row, `dinkydb` follows this sequence:

1. Resolve target table and column values. On `INSERT`, apply `DEFAULT` expressions for omitted columns, allocate `AUTO_INCREMENT` values for omitted or `NULL` integer key columns, and compute `GENERATED ALWAYS AS (...)` expressions.
2. Coerce input values using `coerce_for_column` (rules depend on whether the table was created with `STRICT`) and validate column types via `validate_col_value`.
3. Fire `BEFORE INSERT`, `BEFORE UPDATE`, or `BEFORE DELETE` triggers in creation order. Recursive triggers are capped at `MAX_TRIGGER_DEPTH = 16`.
4. Check `NOT NULL`, `CHECK`, `PRIMARY KEY`, and `UNIQUE` constraints. On `INSERT` conflicts, run the `ON CONFLICT` or `ON DUPLICATE KEY UPDATE` action; on `INSERT IGNORE`, skip rows that raise `Constraint` or `TypeError`.
5. Enforce immediate `FOREIGN KEY` constraints (`RESTRICT`, `CASCADE`, `SET NULL`, `NO ACTION`). Deferrable foreign keys are queued until `COMMIT` or `SET CONSTRAINTS ALL IMMEDIATE`. Cascade depth is capped at `MAX_FK_CASCADE_DEPTH = 16`.
6. Apply the write to the base table, update all secondary indexes (`btree`, `vamana`, `bm25`, `rtree`, and partial indexes), and feed row deltas into attached `LIVE VIEW` Z-set state.
7. Fire `AFTER INSERT`, `AFTER UPDATE`, or `AFTER DELETE` triggers in creation order.
8. Evaluate and emit `RETURNING` expressions if specified, and update `LAST_INSERT_ID()` on `INSERT` into an `AUTO_INCREMENT` column.

On `ON DUPLICATE KEY UPDATE`, the parser rewrites `VALUES(col)` to `excluded.col` and qualifies bare target column names with the target table name.

## Clauses and Options

| Statement / Clause | Default | Behavior and Notes |
| :--- | :--- | :--- |
| `INSERT [IGNORE]` | Error on violation | `IGNORE` skips `Constraint` and `TypeError` failures. `INSERT OR IGNORE`, `OR REPLACE`, `OR ABORT`, `OR FAIL`, and `OR ROLLBACK` are not supported. |
| `ON CONFLICT [(cols)] DO NOTHING` | None | Suppresses insert on matching conflict target (or any unique/PK conflict when target columns are omitted). |
| `ON CONFLICT [(cols)] DO UPDATE SET ... [WHERE ...]` | None | Updates the conflicting row. Use `excluded.<col>` to reference proposed values. Optional `WHERE` skips the update when false or `NULL`. |
| `ON DUPLICATE KEY UPDATE` | None | MySQL upsert alias. Rewrites `VALUES(col)` to `excluded.col` and qualifies bare columns with the target table. |
| `UPDATE ... [AS] alias [JOIN ...]` | None | Joins additional tables against the target table using standard `ON` predicates. Not supported on attached databases. |
| `DELETE ... ORDER BY ... LIMIT` | Unordered / All | Restricts deletion to the first N matching rows after sorting. |
| `RETURNING <items>` | None | Supported on `INSERT`, `UPDATE`, and `DELETE`. Returns rows after defaults, generated columns, and updates are applied. |

## Behavior, NULLs, and Edge Cases

Tables default to non-`STRICT` mode (`strict = false`). Add `STRICT` in `CREATE TABLE` to restrict automatic write coercion:
- Always coerced (both `STRICT` and non-`STRICT`): `NULL -> NULL`, exact type match, `INT -> TIMESTAMP`, `TEXT -> TIMESTAMP` (ISO-8601 or integer seconds), `TEXT -> UUID` (32 hex or 36 hyphenated), `TEXT -> IP` (IPv4/IPv6), and `DECIMAL -> DECIMAL(p,s)` rescaling.
- Non-`STRICT` only: `TEXT -> INT` (trimmed `i64`), `BOOL -> INT`, `INT -> FLOAT`, `TEXT -> FLOAT` (finite), `INT -> BOOL` (`!= 0`), `TEXT -> BOOL` (`true`/`1`/`t`/`yes` vs `false`/`0`/`f`/`no`), `INT`/`FLOAT`/`BOOL`/`DECIMAL`/`TIMESTAMP -> TEXT` (`BOOL` becomes `"1"`/`"0"`, `TIMESTAMP` becomes UTC `"YYYY-MM-DD HH:MM:SS"`), and `INT`/`FLOAT`/`TEXT -> DECIMAL(p,s)`.
- `JSONB` accepts `Value::Blob` and `Value::Text` in both modes. `VECTOR(N)` accepts only `Value::Blob` with exact length `N * 4` bytes; wrap JSON arrays in `VEC_FROMTEXT(...)`.

Tables without an explicit `PRIMARY KEY` use an internal auto-incremented rowid counter persisted in `_dinky_catalog` under the key `rowid:<table>`. Renaming or dropping the table moves or deletes that counter entry.

`AUTO_INCREMENT` applies to `INT` columns only (MySQL spelling with underscore; SQLite `AUTOINCREMENT` is not recognized). Inserting rows with an `AUTO_INCREMENT` column updates the engine's `LAST_INSERT_ID()` value, which is readable via `SELECT LAST_INSERT_ID()` in both embedded and wire-server sessions.

`INSERT INTO <attached>.<table>`, `UPDATE <attached>.<table>`, and `DELETE FROM <attached>.<table>` delegate directly to the attached engine. `UPDATE ... JOIN` on an attached database is not supported.

The following DML statements and clauses are not supported:
- `INSERT ... SET col = val` and `INSERT INTO t DEFAULT VALUES`
- `ON CONFLICT ON CONSTRAINT <name>`
- `REPLACE INTO`, `MERGE INTO`, and `TRUNCATE [TABLE]`
- `UPDATE ... FROM`, `UPDATE ... ORDER BY`, and `UPDATE ... LIMIT`
- `DELETE` table aliases, multi-table `DELETE`, and `DELETE ... USING`

## Error Conditions

| Condition | Result / Error Class | Fix |
| :--- | :--- | :--- |
| `INSERT OR IGNORE INTO ...` | Parse error | Replace with MySQL syntax: `INSERT IGNORE INTO ...`. |
| Type mismatch on a `STRICT` table (for example `'42'` into `INT`) | `SqlError::Type` | Cast explicitly with `CAST('42' AS INT)` or pass the matching type. |
| `VECTOR(N)` value is text or wrong byte length | `SqlError::Type` | Wrap JSON array text in `VEC_FROMTEXT('[...]')` with exact dimension `N`. |
| Duplicate `PRIMARY KEY` or `UNIQUE` key without `IGNORE`/upsert | Constraint error | Add `INSERT IGNORE`, `ON CONFLICT`, or `ON DUPLICATE KEY UPDATE`. |
| `UPDATE ... JOIN` targeting an attached database | Unsupported error | Connect directly to that database or update without a join. |
| Trigger recursion exceeds 16 levels | Execution error | Guard the trigger body with a `WHEN` condition to stop self-firing. |
| Foreign key cascade exceeds 16 levels | Execution error | Break the cyclic `ON DELETE`/`ON UPDATE CASCADE` chain. |
| Inserting into or modifying `_dinky_catalog`, `_dinky_stats`, or `_dinky_idx_*` | Reserved table error | Modify schema through DDL statements rather than editing system tables. |

## Indexes and Performance

Every `INSERT`, `UPDATE`, and `DELETE` synchronously updates all B+Tree, partial, Vamana vector, BM25 full-text, and R-Tree indexes defined on the table, plus incremental `LIVE VIEW` Z-set state. For large initial loads, create tables first, load batches inside transactions or via `dinkyrestore` / the Rust bulk loader, and build secondary `vamana` or `bm25` indexes afterward.

After loading or deleting a large share of rows, run `ANALYZE <table>` so `_dinky_stats` reflects the new row counts and distributions.

## Dialect Differences

| Behavior | `dinkydb` | MySQL 8.4/9.x | SQLite 3 | PostgreSQL 17/18 |
| :--- | :--- | :--- | :--- | :--- |
| Ignore conflicts | `INSERT IGNORE` | `INSERT IGNORE` | `INSERT OR IGNORE` | `ON CONFLICT DO NOTHING` |
| Upsert syntax | `ON CONFLICT` and `ON DUPLICATE KEY UPDATE` | `ON DUPLICATE KEY UPDATE` | `ON CONFLICT` | `ON CONFLICT` |
| `VALUES(col)` in upsert | Rewritten to `excluded.col` | Deprecated (8.0.20+, use `AS new`) | Not supported (use `excluded.col`) | Not supported (use `EXCLUDED.col`) |
| `RETURNING` | `INSERT`, `UPDATE`, `DELETE` | Not supported | Supported (3.35+) | Supported |
| `UPDATE ... JOIN` | Supported | Supported | Use `UPDATE ... FROM` | Use `UPDATE ... FROM` |
| `UPDATE ... ORDER BY / LIMIT` | Not supported | Supported | Compile-time option | Not supported |
| `DELETE ... ORDER BY / LIMIT` | Supported | Supported | Compile-time option | Not supported |
| `DELETE` alias / `USING` / `JOIN` | Not supported | Multi-table `DELETE` | Not supported | `DELETE ... USING` |
| `REPLACE INTO` / `TRUNCATE` | Not supported | Supported | `REPLACE INTO` only | `TRUNCATE` only |
| Auto-increment keyword | `AUTO_INCREMENT` | `AUTO_INCREMENT` | `AUTOINCREMENT` | `GENERATED ... AS IDENTITY` / `SERIAL` |

## See Also

- [[SQL Syntax and Lexical Rules|SQL-Syntax-and-Lexical-Rules]]
- [[Data Types and Casting|SQL-Data-Types-and-Casting]]
- [[DDL: Tables, Indexes, and Objects|SQL-DDL-Tables-Indexes-and-Objects]]
- [[Transactions, MVCC, and Locking|SQL-Transactions-MVCC-and-Locking]]
- [[Native SQL Extensions|SQL-Native-Extensions]]
- [[Dump, Restore, and Export|Dump-Restore-and-Export]]
- [sql-ddl-dml.md](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/sql-ddl-dml.md)
