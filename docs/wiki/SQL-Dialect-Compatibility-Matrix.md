# SQL Dialect Compatibility Matrix

This matrix compares `dinkydb` v0.4.3 against MySQL 8.4 LTS / 9.x, SQLite 3, and PostgreSQL 17/18 at the SQL language level. Status markers: `Yes` (supported), `Partial` (subset or constraint applies), `Differs` (same intent, different syntax or semantics), and `No` (not supported).

## Quick Migration Examples

Replace SQLite `PRAGMA` calls with `dinkydb.toml` or `ALTER DATABASE SET`:
```sql
-- SQLite: PRAGMA temp_store = MEMORY; PRAGMA cache_size = -64000;
ALTER DATABASE SET work_mem_bytes = 33554432;
```

Replace PostgreSQL `ILIKE` with `COLLATE NOCASE` equality (`LIKE` itself is case-sensitive and ignores `COLLATE`):
```sql
-- PostgreSQL: SELECT * FROM users WHERE email ILIKE 'alice@example.com';
SELECT * FROM users WHERE email COLLATE NOCASE = 'alice@example.com';
```

Use either `GROUP_CONCAT(x, sep)` or MySQL `SEPARATOR` syntax (no `ORDER BY` inside `GROUP_CONCAT`):
```sql
SELECT tenant_id, GROUP_CONCAT(tag, '|') FROM items GROUP BY tenant_id;
SELECT tenant_id, GROUP_CONCAT(tag SEPARATOR '|') FROM items GROUP BY tenant_id;
```

Replace SQLite `INSERT OR IGNORE` with MySQL `INSERT IGNORE` (or PostgreSQL `ON CONFLICT DO NOTHING`):
```sql
-- SQLite: INSERT OR IGNORE INTO users (id, email) VALUES (1, 'a@b.test');
INSERT IGNORE INTO users (id, email) VALUES (1, 'a@b.test');
INSERT INTO users (id, email) VALUES (1, 'a@b.test') ON CONFLICT (id) DO NOTHING;
```

Select explicit MVCC isolation with `BEGIN SI` or `BEGIN SSI`:
```sql
BEGIN SSI;
UPDATE accounts SET balance = balance-10 WHERE id = 1;
COMMIT;
```

## Data Types Matrix

| Feature | `dinkydb` v0.4.3 | MySQL 8.4/9.x | SQLite 3 | PostgreSQL 17/18 | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `INT` / `BIGINT` / `SMALLINT` | `Yes` (64-bit `i64`) | `Yes` | `Partial` (affinity) | `Yes` | `TINYINT`, `MEDIUMINT`, `INTEGER` alias to `INT`. |
| `FLOAT` / `REAL` / `DOUBLE` | `Yes` (64-bit `f64`) | `Yes` | `Yes` | `Yes` | Optional `(p[,s])` ignored. |
| `DECIMAL(p, s)` / `NUMERIC` | `Yes` (`p` 1..=38, `s` 0..=`min(p,28)`) | `Yes` | `Partial` (affinity) | `Yes` | Default `DECIMAL(18, 4)` when parens omitted. |
| `TEXT` / `VARCHAR` / `CHAR` | `Yes` | `Yes` | `Yes` | `Yes` | `ENUM(...)` lowers to `TEXT` + `CHECK IN`. |
| `BLOB` / `BINARY` / `VARBINARY` | `Yes` | `Yes` | `Yes` | `Differs` (`BYTEA`) | `BYTEA` is not an accepted alias. |
| `BOOL` / `BOOLEAN` | `Yes` (native `bool`) | `Differs` (`TINYINT(1)`) | `No` (uses `0`/`1`) | `Yes` | Stored natively in `dinkydb`. |
| `TIMESTAMP` / `DATETIME` / `DATE` | `Yes` (UTC Unix `i64` secs) | `Yes` | `No` (text/int/real) | `Yes` | No `TIME` or `INTERVAL` column type. |
| `UUID` | `Yes` (16-byte native) | `No` | `No` | `Yes` | Accepts 32-hex or 36-char hyphenated text. |
| `IP` (IPv4 / IPv6) | `Yes` (native `IpAddr`) | `No` | `No` | `Differs` (`INET`/`CIDR`) | `INET`/`CIDR`/`MACADDR` not accepted. |
| `JSONB` / `JSON` | `Yes` (`MAX_DEPTH = 64`) | `Yes` (`JSON`) | `Partial` (text) | `Yes` | Accepts `Blob` or `Text` in both modes. |
| `VECTOR(N)` | `Yes` (`N * 4` LE `f32`, `N > 0`) | `Partial` (9.x) | `No` (extension) | `No` (extension) | Strict byte length on write. |
| `STRICT` table enforcement | `Partial` (default non-`STRICT` coerces) | `Yes` (strict mode) | `Yes` (`STRICT` opt-in) | `Yes` (always strict) | `STRICT` restricts coercion to timestamp/uuid/ip/decimal. |
| `ARRAY` / `T[]` / `SERIAL` / `BIT` | `No` | `Partial` (`BIT`) | `No` | `Yes` | Use `INT PRIMARY KEY AUTO_INCREMENT` for sequences. |

## Lexical and Syntax Matrix

| Feature | `dinkydb` v0.4.3 | MySQL 8.4/9.x | SQLite 3 | PostgreSQL 17/18 | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Double-quoted identifiers `"col"` | `Yes` | `Partial` (`ANSI_QUOTES`) | `Yes` | `Yes` | Always an identifier, never a string literal. |
| Backtick identifiers `` `col` `` | `Yes` | `Yes` | `Yes` | `No` | Doubled backtick escapes literal backtick. |
| Bracket identifiers `[col]` | `No` | `No` | `Yes` | `No` | Lex error in `dinkydb`. |
| Comments `--` and `/* ... */` | `Yes` | `Yes` | `Yes` | `Yes` | Block comments are non-nested. |
| Hash `#` line comments | `No` | `Yes` | `No` | `No` | Unexpected character lex error. |
| Backslash escapes in strings (`\'`) | `No` | `Yes` | `No` | `No` (standard mode) | Use `''` to escape single quotes. |
| Hex blob literals `X'...'` | `Yes` | `Yes` | `Yes` | `No` | `0x...` hex literals are not supported. |
| Positional params `?`, `?1`, `$1` | `Yes` | `Partial` (`?` only) | `Yes` | `Partial` (`$1` only) | Named params (`:name`, `@name`) not supported. |
| Case-insensitive identifiers | `Yes` | `Partial` (OS-dependent) | `Yes` | `Differs` (folds lower) | Original case stored; matched case-insensitively. |

## DDL Matrix

| Feature | `dinkydb` v0.4.3 | MySQL 8.4/9.x | SQLite 3 | PostgreSQL 17/18 | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `CREATE [TEMP] TABLE` | `Yes` | `Yes` | `Yes` | `Yes` | `TEMP` tables live in session memory only. |
| `AUTO_INCREMENT` | `Yes` (`INT` only) | `Yes` | `Differs` (`AUTOINCREMENT`) | `Differs` (`IDENTITY`/`SERIAL`) | `AUTOINCREMENT` without underscore is rejected. |
| `GENERATED ALWAYS AS ... STORED\|VIRTUAL` | `Yes` (default `VIRTUAL`) | `Yes` | `Yes` | `Partial` (`STORED` only) | Cannot have `DEFAULT` or be `PRIMARY KEY`. |
| `FOREIGN KEY` + `DEFERRABLE` | `Yes` (`MAX_FK_CASCADE_DEPTH = 16`) | `Partial` (no deferrable) | `Partial` (off by default) | `Yes` | Always enforced; no `SET DEFAULT` action. |
| `ALTER TABLE` (add/drop/rename/default/idx) | `Partial` (7 actions, 1 per stmt) | `Yes` | `Partial` | `Yes` | No `MODIFY`/`CHANGE COLUMN`, type change, or constraints. |
| `CREATE INDEX ... USING btree\|vamana\|bm25` | `Yes` | `Partial` (`BTREE`/`HASH`/`FULLTEXT`) | `No` (`USING`) | `Yes` (`btree`/`gin`/`gist`) | Accepts PG and MySQL `USING` placement. |
| Partial index (`WHERE <pred>`) | `Partial` (enforced, no scan pushdown) | `No` | `Yes` | `Yes` | Optimizer requires `!idx.has_where_clause`. |
| `CREATE [TEMP] VIEW` | `Yes` | `Yes` | `Yes` | `Yes` | No column alias list or `OR REPLACE`. |
| `CREATE LIVE VIEW` | `Yes` (single table, DBSP Z-set) | `No` | `No` | `Differs` (`MATERIALIZED VIEW`) | No `TEMPORARY LIVE VIEW`, `HAVING`, or `DISTINCT`. |
| `CREATE VIRTUAL TABLE ... USING rtree` | `Yes` (`>= 5` odd cols) | `No` | `Yes` | `No` | Only `rtree` module is supported. |
| `CREATE TRIGGER` (`BEFORE`/`AFTER`) | `Yes` (`MAX_TRIGGER_DEPTH = 16`) | `Yes` | `Yes` | `Yes` | No `INSTEAD OF`, `UPDATE OF col`, or `OR REPLACE`. |
| `CREATE TABLE ... AS SELECT` / `LIKE` | `No` | `Yes` | `Yes` (`AS SELECT`) | `Yes` | Create schema explicitly, then `INSERT ... SELECT`. |

## DML Matrix

| Feature | `dinkydb` v0.4.3 | MySQL 8.4/9.x | SQLite 3 | PostgreSQL 17/18 | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `INSERT [INTO] ... VALUES \| <query>` | `Yes` (`INTO` optional) | `Yes` | `Yes` | `Yes` | No `INSERT ... SET` or `DEFAULT VALUES`. |
| `INSERT IGNORE` | `Yes` | `Yes` | `Differs` (`INSERT OR IGNORE`) | `Differs` (`ON CONFLICT DO NOTHING`) | `INSERT OR IGNORE` is a parse error in `dinkydb`. |
| `ON CONFLICT ... DO NOTHING\|UPDATE` | `Yes` (`excluded.col`) | `No` | `Yes` | `Yes` | No `ON CONSTRAINT <name>`. |
| `ON DUPLICATE KEY UPDATE` + `VALUES(col)` | `Yes` | `Yes` | `No` | `No` | Lowered to `excluded.col`. |
| `UPDATE ... JOIN ... SET` | `Yes` (MySQL style) | `Yes` | `No` (`UPDATE ... FROM`) | `No` (`UPDATE ... FROM`) | No `UPDATE ... ORDER BY/LIMIT`. |
| `DELETE ... ORDER BY ... LIMIT` | `Yes` | `Yes` | `Partial` (compile option) | `No` | No `DELETE` alias, `JOIN`, or `USING`. |
| `RETURNING` on `INSERT`/`UPDATE`/`DELETE` | `Yes` | `No` | `Yes` | `Yes` | Supported on all three DML verbs. |
| `REPLACE INTO` / `MERGE INTO` / `TRUNCATE` | `No` | `Yes` (`REPLACE`/`TRUNCATE`) | `Partial` (`REPLACE`) | `Yes` (`MERGE`/`TRUNCATE`) | Use upsert or `DELETE FROM <table>`. |

## Queries and Joins Matrix

| Feature | `dinkydb` v0.4.3 | MySQL 8.4/9.x | SQLite 3 | PostgreSQL 17/18 | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `WITH [RECURSIVE]` CTEs | `Yes` (cap `10000` iters) | `Yes` | `Yes` | `Yes` | No `MATERIALIZED` hints. |
| `INNER`/`LEFT`/`RIGHT`/`FULL`/`CROSS JOIN` | `Yes` | `Partial` (no `FULL`) | `Yes` | `Yes` | No `NATURAL`, `USING (col)`, or `LATERAL`. |
| `UNION`/`INTERSECT`/`EXCEPT` (`[ALL]`) | `Yes` | `Yes` (8.0.31+) | `Yes` | `Yes` | `INTERSECT` binds tighter than `UNION`/`EXCEPT`. |
| `GROUP BY` / `HAVING` | `Yes` | `Yes` | `Yes` | `Yes` | No `ROLLUP`, `CUBE`, or `GROUPING SETS`. |
| `ORDER BY ... NULLS FIRST\|LAST` | `Yes` | `No` | `Yes` | `Yes` | Spill-safe external merge sort (`16 MiB` default). |
| `LIMIT count OFFSET off` and `LIMIT off, count` | `Yes` | `Yes` | `Yes` | `Partial` (no `off, count`) | No `FETCH FIRST ... ROWS ONLY`. |
| `FOR UPDATE\|SHARE [NOWAIT\|SKIP LOCKED]` | `Yes` (single `main` table) | `Yes` | `No` | `Yes` | Default blocking timeout is `5s`. |
| Named `WINDOW w AS (...)` | `No` | `Yes` | `Yes` | `Yes` | Inline `OVER (...)` specs only. |
| `DISTINCT ON (...)` | `No` | `No` | `No` | `Yes` | Use `ROW_NUMBER()` in a CTE/subquery. |

## Functions and Operators Matrix

| Feature | `dinkydb` v0.4.3 | MySQL 8.4/9.x | SQLite 3 | PostgreSQL 17/18 | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `CAST(x AS type)` | `Yes` | `Yes` | `Yes` | `Yes` | PostgreSQL `::` cast is not supported. |
| `LIKE` (`%`, `_`) | `Partial` (case-sensitive, no `ESCAPE`) | `Yes` | `Yes` | `Yes` | Guaranteed `O(n*m)` matching; ignores `COLLATE`. |
| `ILIKE` / `REGEXP` / `GLOB` / `SIMILAR TO` | `No` | `Partial` (`REGEXP`) | `Partial` (`GLOB`) | `Yes` (`ILIKE`/`SIMILAR TO`) | Use `LOWER()` or `COLLATE NOCASE =`. |
| `COLLATE` (`BINARY`/`NOCASE`/`RTRIM`/`UNICODE`) | `Yes` | `Yes` | `Yes` | `Yes` | Accepts MySQL charset-prefixed aliases (`UTF8MB4_*`). |
| `IF(c, t, e)` / `IFNULL(...)` / `COALESCE(...)` | `Yes` | `Yes` | `Partial` (`IFNULL` 2 args) | `Partial` (no `IF`/`IFNULL`) | `IFNULL` accepts 1+ args in `dinkydb`. |
| `GROUP_CONCAT([DISTINCT] x [, sep \| SEPARATOR 's'])` | `Yes` | `Yes` | `Partial` (no `SEPARATOR`) | `Differs` (`STRING_AGG`) | No `ORDER BY` inside `GROUP_CONCAT`; not windowed. |
| Window funcs (11 dedicated + 5 aggs) | `Yes` | `Yes` | `Yes` | `Yes` | `ROWS`/`RANGE`/`GROUPS`; no `EXCLUDE`/`IGNORE NULLS`. |
| `FILTER (WHERE ...)` on aggregates | `No` | `No` | `Yes` | `Yes` | Use `SUM(CASE WHEN ... THEN ... ELSE 0 END)`. |
| `CEIL`/`FLOOR` on `DECIMAL` | `No` (`TypeError`) | `Yes` | `N/A` | `Yes` | `INT` and `FLOAT` only. |
| `TRIM(s)` | `Partial` (1 arg whitespace) | `Yes` | `Yes` (2 args) | `Yes` | No `LEADING`/`TRAILING`/`BOTH` or `LTRIM`/`RTRIM`. |
| `MATCH(col) AGAINST(q ...)` | `Yes` (lowers to `BM25_MATCH`) | `Yes` | `Differs` (`MATCH`) | `No` | `IN NATURAL LANGUAGE MODE` and `IN BOOLEAN MODE` accepted. |
| `JSONB` (`->`, `->>`, `@>`) | `Yes` | `Partial` (no `@>`) | `Partial` (no `@>`) | `Yes` | Plus `JSON_EXTRACT`/`UNQUOTE`/`CONTAINS`/`VALID`. |
| Vector (`VEC_COSINE`, `VEC_L2`, `VEC_DOT`, etc.) | `Yes` (built-in) | `Partial` (9.x) | `No` (extension) | `No` (extension) | Dual Vamana graphs (`l2_index` + `cosine_index`). |

## Transactions and Locking Matrix

| Feature | `dinkydb` v0.4.3 | MySQL 8.4/9.x | SQLite 3 | PostgreSQL 17/18 | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `BEGIN [SI\|SSI] [TRANSACTION]` | `Yes` | `Differs` (`START TRANSACTION`) | `Differs` (`DEFERRED`/`IMMEDIATE`) | `Yes` | Wire server accepts `START TRANSACTION`, `BEGIN WORK`. |
| `COMMIT` / `ROLLBACK` (`[WORK]`) | `Yes` | `Yes` | `Yes` | `Yes` | `WORK` normalized by wire server. |
| `SAVEPOINT` / `ROLLBACK TO` / `RELEASE` | `Yes` | `Yes` | `Yes` | `Yes` | Nested transactions disallowed (`BEGIN` inside `BEGIN`). |
| `SET CONSTRAINTS ALL DEFERRED\|IMMEDIATE` | `Yes` (active tx only) | `No` | `Partial` (`PRAGMA defer_foreign_keys`) | `Yes` | Checks pending deferred FKs when switching to `IMMEDIATE`. |
| Multi-writer MVCC + SSI | `Yes` | `Partial` (gap locks, no SSI) | `No` (single writer) | `Yes` | Default isolation set in `dinkydb.toml`. |
| `SET TRANSACTION ISOLATION LEVEL` | `No` | `Yes` | `No` | `Yes` | Use `BEGIN SI` or `BEGIN SSI` per transaction. |
| `LOCK TABLES` / `UNLOCK TABLES` | `No` | `Yes` | `No` | `Differs` (`LOCK TABLE`) | Use `SELECT ... FOR UPDATE\|SHARE`. |

## Introspection and Admin Matrix

| Feature | `dinkydb` v0.4.3 | MySQL 8.4/9.x | SQLite 3 | PostgreSQL 17/18 | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `EXPLAIN <stmt>` | `Yes` (plan tree) | `Yes` | `Yes` | `Yes` | No `EXPLAIN ANALYZE` or `FORMAT JSON`. |
| `ANALYZE [<table>]` | `Yes` (updates `_dinky_stats`) | `Yes` | `Yes` | `Yes` | Disallowed inside active tx. |
| `VACUUM [INTO <path>]` | `Yes` (`INTO` disabled on server) | `No` (`OPTIMIZE TABLE`) | `Yes` | `Partial` (no `INTO`) | Disallowed inside active tx. |
| `ATTACH` / `DETACH [DATABASE]` | `Partial` (embedded only) | `No` | `Yes` | `No` | Disabled when `!allow_attach` (on `dinky serve`). |
| `ALTER DATABASE SET <key> = <expr>` | `Partial` (in-memory only) | `No` | `No` | `Yes` (persisted) | `work_mem_bytes >= 1024`. |
| `SHOW` / `DESCRIBE` / `INFORMATION_SCHEMA` | `Partial` (wire server only) | `Yes` | `No` | `Partial` (`INFORMATION_SCHEMA`) | `TABLES` and `COLUMNS` only in `INFORMATION_SCHEMA`. |
| `PRAGMA` | `No` | `No` | `Yes` | `No` | Replaced by `dinkydb.toml`, `ALTER DATABASE SET`, CLI. |

## Intentionally Omitted Features

| Omitted Feature | Origin Dialects | `dinkydb` Alternative or Reason |
| :--- | :--- | :--- |
| `PRAGMA ...` | SQLite | Use `dinkydb.toml`, `ALTER DATABASE SET work_mem_bytes`, `SET CONSTRAINTS`, or `DESCRIBE`. |
| `GRANT` / `REVOKE` / `CREATE ROLE` | MySQL, PostgreSQL | Manage access at file permissions, Unix sockets, or `dinkydb-server` auth configuration. |
| Stored procedures, functions, cursors, events | MySQL, PostgreSQL | Keep business logic in Rust/PHP application code; use `CREATE TRIGGER` for row-level rules. |
| `LOCK TABLES` / `UNLOCK TABLES` | MySQL | Use multi-writer MVCC (`BEGIN SI`/`SSI`) and row-level `FOR UPDATE\|SHARE [NOWAIT\|SKIP LOCKED]`. |
| `ILIKE`, `REGEXP`, `RLIKE`, `SIMILAR TO`, `GLOB` | PG, MySQL, SQLite | Use `LOWER(col)` or `COLLATE NOCASE =` for equality, or BM25 indexes for text search. |
| `SQL PREPARE` / `EXECUTE` / `DEALLOCATE` | MySQL, PostgreSQL | Use binary `COM_STMT_*` on `dinkydb-server` or parameterized Rust/PHP API calls. |
| `TRUNCATE` / `REPLACE INTO` / `MERGE INTO` | MySQL, PostgreSQL | Use `DELETE FROM <table>` or `INSERT ... ON CONFLICT` / `ON DUPLICATE KEY UPDATE`. |
| `SHOW PROCESSLIST` / `KILL` / `CHECKPOINT` | MySQL, PostgreSQL | Use `dinkyadmin` (RPC `Request::ListSessions`, `KillSession`, `Checkpoint`). |

## See Also

- [[Migrating from SQLite|Migrating-from-SQLite]]
- [[Migrating from MySQL and MariaDB|Migrating-from-MySQL-and-MariaDB]]
- [[SQL Syntax and Lexical Rules|SQL-Syntax-and-Lexical-Rules]]
- [[SQL Utility, Admin, and EXPLAIN|SQL-Utility-Admin-and-EXPLAIN]]
- [[SQL Native Extensions|SQL-Native-Extensions]]
- [COMPATIBILITY.md](https://github.com/gtfostudios/dinkydb/blob/main/COMPATIBILITY.md)
