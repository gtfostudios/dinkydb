# DDL: Tables, Indexes, and Objects

This page covers all data definition statements parsed by `dinkydb-sql` (`crates/dinkydb-sql/src/ast.rs` and `parser.rs`): tables, spatial virtual tables, indexes, views, live views, triggers, `ALTER TABLE`, and `ALTER DATABASE SET`. Wire-only `CREATE DATABASE` and `DROP DATABASE` commands are noted briefly and documented fully in [[Utility, Admin, and EXPLAIN|SQL-Utility-Admin-and-EXPLAIN]].

## Common Examples

Create a strict relational table with `AUTO_INCREMENT`, `CHECK`, `GENERATED`, `COLLATE`, and a deferrable foreign key:
```sql
CREATE TABLE tenants (
  id INT PRIMARY KEY AUTO_INCREMENT,
  slug TEXT NOT NULL UNIQUE COLLATE NOCASE,
  plan TEXT NOT NULL CHECK (plan IN ('free', 'pro', 'enterprise'))
) STRICT;

CREATE TABLE users (
  id INT PRIMARY KEY AUTO_INCREMENT,
  tenant_id INT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  first_name TEXT NOT NULL,
  last_name TEXT NOT NULL,
  full_name TEXT GENERATED ALWAYS AS (first_name || ' ' || last_name) STORED,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) STRICT USING ROW;
```

Create a columnar analytics table, a BM25 full-text index, and a Vamana vector index (both standard and PostgreSQL-style `USING` placement are accepted):
```sql
CREATE TABLE docs (
  id INT PRIMARY KEY AUTO_INCREMENT,
  tenant_id INT NOT NULL,
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  embedding VECTOR(3)
) USING COLUMNAR;

CREATE INDEX idx_docs_body_bm25 ON docs (body) USING bm25;
CREATE INDEX idx_docs_emb_vamana ON docs USING vamana (embedding);
```

Create an incremental `LIVE VIEW` and an `AFTER INSERT` audit trigger:
```sql
CREATE LIVE VIEW tenant_doc_counts AS
  SELECT tenant_id, COUNT(*) AS doc_count
  FROM docs
  GROUP BY tenant_id;

CREATE TRIGGER trg_docs_audit
AFTER INSERT ON docs
FOR EACH ROW
BEGIN
  INSERT INTO events (kind, ref_id) VALUES ('doc_created', NEW.id);
END;
```

Create a 2D spatial R-Tree virtual table:
```sql
CREATE VIRTUAL TABLE doc_boxes USING rtree (id, min_x, max_x, min_y, max_y);
```

Evolve a table with single-action `ALTER TABLE` statements:
```sql
ALTER TABLE docs ADD COLUMN lang TEXT NOT NULL DEFAULT 'en';
ALTER TABLE docs ADD INDEX idx_docs_tenant_lang (tenant_id, lang);
ALTER TABLE docs ALTER COLUMN lang SET DEFAULT 'en-US';
ALTER TABLE docs RENAME COLUMN lang TO locale;
```

## Syntax

### `CREATE TABLE` and `DROP TABLE`

```sql
CREATE [ TEMP | TEMPORARY ] TABLE [ IF NOT EXISTS ] <name> (
  <table_item> ( ',' <table_item> )*
) [ <table_opt> ... ]

<table_item> := <col_def> | <table_constraint> | <inline_index>

<col_def> := <col_name> <data_type> [ <col_modifier> ... ]

<col_modifier> := PRIMARY KEY | KEY
                | AUTO_INCREMENT
                | NOT NULL | NULL
                | UNIQUE [ KEY ]
                | DEFAULT ( '(' <expr> ')' | <primary_expr> )
                | CHECK '(' <expr> ')'
                | REFERENCES <table> '(' <col> ')' [ <fk_action> ... ] [ <deferrable> ]
                | GENERATED ALWAYS AS '(' <expr> ')' [ STORED | VIRTUAL ]
                | COLLATE <name_or_str>
                | CHARACTER SET <id> | CHARSET <id>
                | COMMENT '<str>'
                | ON UPDATE <primary_expr>
                | UNSIGNED | SIGNED | ZEROFILL

<table_constraint> := [ CONSTRAINT <name> ] (
    PRIMARY KEY '(' <col_list> ')'
  | UNIQUE [ KEY | INDEX ] [ <name> ] '(' <index_col_list> ')'
  | CHECK '(' <expr> ')'
  | FOREIGN KEY [ <name> ] '(' <col_list> ')' REFERENCES <table> '(' <col_list> ')'
      [ <fk_action> ... ] [ <deferrable> ]
)

<fk_action>  := ON ( DELETE | UPDATE ) ( RESTRICT | CASCADE | SET NULL | NO ACTION )
<deferrable> := DEFERRABLE [ INITIALLY ( DEFERRED | IMMEDIATE ) ] | NOT DEFERRABLE

<inline_index> := [ UNIQUE ] ( KEY | INDEX ) [ <name> ] '(' <index_col_list> ')'

<table_opt> := STRICT
             | USING ( ROW | COLUMNAR )
             | AUTO_INCREMENT [ '=' ] <pos_int>
             | ENGINE [ '=' ] <id>
             | [ DEFAULT ] ( CHARSET | CHARACTER SET | COLLATE ) [ '=' ] <id>
             | COMMENT [ '=' ] '<str>'
             | ROW_FORMAT [ '=' ] <id>

DROP TABLE [ IF EXISTS ] <name>
```

### `CREATE VIRTUAL TABLE`

```sql
CREATE VIRTUAL TABLE [ IF NOT EXISTS ] <name>
USING rtree '(' <id_col> ',' <min_x> ',' <max_x> ',' <min_y> ',' <max_y> [ ',' ... ] ')'
```

### `CREATE INDEX` and `DROP INDEX`

```sql
CREATE [ UNIQUE ] INDEX [ IF NOT EXISTS ] <name>
ON <table>
[ USING ( btree | vamana | bm25 ) ]
'(' <index_col> ( ',' <index_col> )* ')'
[ USING ( btree | vamana | bm25 ) ]
[ WHERE <pred> ]

<index_col> := <col_name> [ '(' <prefix_len> ')' ] [ COLLATE <name_or_str> ] [ ASC | DESC ]

DROP INDEX [ IF EXISTS ] <name>
```

`USING <method>` is accepted either before `(cols)` (PostgreSQL style) or after `(cols)` (MySQL/generic style), but not in both positions in the same statement.

### `CREATE [LIVE] VIEW` and `DROP [LIVE] VIEW`

```sql
CREATE [ TEMP | TEMPORARY ] [ LIVE ] VIEW [ IF NOT EXISTS ] <name> AS <query>
DROP [ LIVE ] VIEW [ IF EXISTS ] <name>
```

### `CREATE TRIGGER` and `DROP TRIGGER`

```sql
CREATE TRIGGER [ IF NOT EXISTS ] <name>
( BEFORE | AFTER ) ( INSERT | UPDATE | DELETE ) ON <table>
[ FOR EACH ROW ]
[ WHEN <pred> ]
BEGIN
  <stmt> ';' [ <stmt> ';' ... ]
END

DROP TRIGGER [ IF EXISTS ] <name>
```

### `ALTER TABLE`

```sql
ALTER TABLE <table> <action>

<action> := ADD [ COLUMN ] <col_def>
          | DROP [ COLUMN ] [ IF EXISTS ] <name>
          | RENAME ( TO | AS ) <new_name>
          | RENAME COLUMN <old_name> TO <new_name>
          | ALTER [ COLUMN ] <col> SET DEFAULT ( '(' <expr> ')' | <primary_expr> )
          | ALTER [ COLUMN ] <col> DROP DEFAULT
          | ADD [ UNIQUE ] ( INDEX | KEY ) [ IF NOT EXISTS ] <name> '(' <index_col_list> ')'
              [ USING ( btree | vamana | bm25 ) ]
          | DROP ( INDEX | KEY ) [ IF EXISTS ] <name>
```

Each `ALTER TABLE` statement executes exactly one action; comma-separated multi-actions are not supported.

### `ALTER DATABASE SET`

```sql
ALTER DATABASE SET <dotted.key> '=' <expr>
```

## Evaluation Order and Mechanics

DDL updates the persistent catalog table `_dinky_catalog` atomically (except `TEMP`/`TEMPORARY` objects, which live in session memory only, and `ALTER DATABASE SET`, which is stored in memory only in `state.db_settings`).

`CREATE TABLE` accepts column definitions, table constraints, and inline index declarations in any order. Inline `KEY`/`INDEX`/`UNIQUE KEY` declarations inside `CREATE TABLE` register B+Tree indexes for the table automatically.

When `CREATE INDEX` builds a `vamana` index, `dinkydb-exec` builds two internal Vamana graphs (`l2_index` on raw vectors and `cosine_index` on L2-normalized vectors). When it builds a `bm25` index, it constructs `Bm25Index::with_options(1.2, 0.75, true)` with stopwords stripped.

When a table row is inserted, updated, or deleted, `BEFORE` triggers run first and can inspect `NEW.<col>`/`OLD.<col>`. Storage writes, constraint checks, and secondary index updates run next (with deferred foreign keys queued until `COMMIT` or `SET CONSTRAINTS ALL IMMEDIATE`). `AFTER` triggers run last. Both trigger cascades and foreign key cascades enforce a recursion ceiling of 16 (`MAX_TRIGGER_DEPTH = 16`, `MAX_FK_CASCADE_DEPTH = 16`).

## Clauses and Options

### Table and Column Options

| Clause / Option | Default | Behavior and Notes |
| :--- | :--- | :--- |
| `TEMP` / `TEMPORARY` | Persistent | Stores the table or view in session memory only. Disallowed with `LIVE VIEW`. |
| `STRICT` | `false` | Restricts implicit write coercions. See [[Data Types and Casting\|SQL-Data-Types-and-Casting]]. |
| `USING ROW \| COLUMNAR` | `ROW` | Selects row store or PAX columnar layout for compacted 1024-row blocks. |
| `AUTO_INCREMENT` | Off | `INT` columns only. SQLite `AUTOINCREMENT` (no underscore) is not recognized. Table option `AUTO_INCREMENT [=] N` seeds the counter. |
| `KEY` (column modifier) | Off | Synonym for `PRIMARY KEY` on a single column. |
| `GENERATED ALWAYS AS (e) [STORED \| VIRTUAL]` | `VIRTUAL` | Cannot be combined with `DEFAULT` or `PRIMARY KEY`. |
| `ON DELETE \| UPDATE <action>` | `RESTRICT` | Supports `RESTRICT`, `CASCADE`, `SET NULL`, and `NO ACTION`. `SET DEFAULT` is not supported. |
| `DEFERRABLE [INITIALLY DEFERRED \| IMMEDIATE]` | `NOT DEFERRABLE` | Defers FK validation until `COMMIT` or `SET CONSTRAINTS ALL IMMEDIATE`. |
| `COLLATE <name>` | `BINARY` | Sets column or index collation (`BINARY`, `NOCASE`, `RTRIM`, `UNICODE`, or charset-prefixed aliases). |
| `CHARACTER SET`, `CHARSET`, `COMMENT`, `ON UPDATE`, `UNSIGNED`, `SIGNED`, `ZEROFILL` | Ignored | Accepted for MySQL DDL compatibility as no-ops. |
| `ENGINE`, `DEFAULT CHARSET`, `ROW_FORMAT` | Ignored | Accepted as table-level MySQL compatibility no-ops. |
| Prefix length `col(64)` | Ignored | Accepted inside inline and standalone index column lists as a no-op. |

### Index Methods

| Method | `UNIQUE` Allowed | Columns | Constraints and Notes |
| :--- | :--- | :--- | :--- |
| `btree` (default) | Yes | 1 or more | Supports `ASC`/`DESC`, `COLLATE`, and partial `WHERE`. |
| `vamana` | No | Exactly 1 | Column must be `VECTOR(N)`, `BLOB`, or `TEXT`. Builds both L2 and cosine graphs. |
| `bm25` | No | Exactly 1 | Column must be `TEXT`. Uses `k1=1.2`, `b=0.75`, stopwords enabled. |

### `ALTER TABLE` Actions (All 7 Families)

| Action | Notes |
| :--- | :--- |
| `ADD [COLUMN] <col_def>` | Rejects `NOT NULL` without `DEFAULT` on non-empty tables. |
| `DROP [COLUMN] [IF EXISTS] <name>` | Cannot drop the last column or a `PRIMARY KEY` column. Drops indexes referencing the column. |
| `RENAME [TO \| AS] <new_name>` | Renames the table in the catalog. |
| `RENAME COLUMN <old> TO <new>` | Renames the column in schema and metadata. |
| `ALTER [COLUMN] <col> SET \| DROP DEFAULT` | Updates or removes the column's default expression. |
| `ADD [UNIQUE] INDEX \| KEY [IF NOT EXISTS] <name> (...) [USING ...]` | Has no `WHERE` clause; partial indexes require standalone `CREATE INDEX`. |
| `DROP INDEX \| KEY [IF EXISTS] <name>` | Drops the named index from the table. |

### `ALTER DATABASE SET` Keys

| Key | Default | Behavior and Notes |
| :--- | :--- | :--- |
| `work_mem_bytes` | `16777216` (16 MiB) | Integer `>= 1024`. Controls external sort and hash-join spill threshold. |
| Any dotted custom key | None | Stored in `state.db_settings` in memory only; not persisted to `_dinky_catalog`. |

## Behavior, NULLs, and Edge Cases

`CREATE TABLE` with an empty column list `()` parses cleanly, then fails schema validation because a table must have at least one column.

`CREATE VIRTUAL TABLE ... USING rtree(...)` supports only the `rtree` module and requires an odd number of bare or quoted identifier arguments `>= 5` (`id` as `INT PRIMARY KEY`, followed by pairs of `FLOAT NOT NULL` min/max coordinate columns).

`DROP INDEX [IF EXISTS] <name>` and `DROP TRIGGER [IF EXISTS] <name>` do not take an `ON <table>` clause.

`CREATE [LIVE] VIEW` has no `OR REPLACE` and no column alias list (`CREATE VIEW v(a, b) AS ...`). `CREATE LIVE VIEW` enforces strict DBSP query-shape rules: single base table, no joins, no `*` wildcard, `WHERE` limited to column-to-literal comparisons (`=`, `!=`, `<`, `<=`, `>`, `>=`, `AND`, `OR`), no `HAVING`, no `DISTINCT`, no `GROUP_CONCAT`, and projections limited to `GROUP BY` columns or `COUNT(*|col)`, `SUM(col)`, `AVG(col)`, `MIN(col)`, `MAX(col)`, and `SUM(CASE WHEN col = lit THEN 1 ELSE 0 END)`.

`CREATE TRIGGER` requires a non-empty `BEGIN ... END` body with semicolon-terminated statements. `INSTEAD OF`, `UPDATE OF <col>`, and `OR REPLACE` are not supported.

Reserved internal tables (`_dinky_catalog`, `_dinky_stats`, and `_dinky_idx_*`) cannot be modified with `ALTER TABLE`.

Unsupported DDL forms include `CREATE TABLE ... AS SELECT`, `CREATE TABLE ... LIKE`, expression indexes (`ON tbl ((LOWER(email)))`), `ALTER TABLE ... MODIFY COLUMN`, `CHANGE COLUMN`, `ALTER COLUMN TYPE`, `SET NOT NULL`/`DROP NOT NULL`, `ADD CONSTRAINT`, `DROP CONSTRAINT`, `CREATE SEQUENCE`, `CREATE TYPE`, `CREATE FUNCTION`, `CREATE PROCEDURE`, and `TRUNCATE TABLE`.

Wire-only database DDL (`CREATE DATABASE|SCHEMA [IF NOT EXISTS] <name>` and `DROP DATABASE|SCHEMA [IF EXISTS] <name>`) is handled in `dinkydb-server/src/wire_sql.rs`, validates names to 64 characters or fewer with path-traversal protection, and is not part of the `dinkydb-sql` core AST.

## Error Conditions

| Condition | Result / Error Class | Fix |
| :--- | :--- | :--- |
| `UNIQUE` index with `USING vamana` or `USING bm25` | `Unsupported` / schema error | Remove `UNIQUE` or use `btree`. |
| `vamana` or `bm25` index on multiple columns | Schema error | Index exactly one column. |
| `CREATE TEMPORARY LIVE VIEW` | `Unsupported` | Drop `TEMPORARY` or drop `LIVE`. |
| `ALTER TABLE ... ADD COLUMN x INT NOT NULL` on non-empty table | Constraint / schema error | Add a `DEFAULT` value. |
| `ALTER TABLE ... DROP COLUMN` on PK or last column | Schema error | Keep at least one column and do not drop the PK column. |
| `ALTER TABLE` with comma-separated multiple actions | Parse error | Split into separate `ALTER TABLE` statements. |
| `ALTER TABLE` on `_dinky_catalog` / `_dinky_stats` / `_dinky_idx_*` | Schema / permission error | Internal catalog tables are read-only via DDL. |
| `ALTER DATABASE SET work_mem_bytes = 512` | Validation error | Set `work_mem_bytes >= 1024`. |
| `rtree` virtual table with fewer than 5 or even arg count | Schema error | Provide `id` plus `(min, max)` pairs (odd count `>= 5`). |
| FK cascade or trigger recursion depth > 16 | Runtime error | Break the recursive trigger or cascade cycle. |
| `CREATE TRIGGER` with empty `BEGIN END` | Parse error | Include at least one `;`-terminated statement. |

## Indexes and Performance

Partial indexes (`CREATE INDEX ... WHERE <pred>`) are enforced on writes and `UNIQUE` checks, but the optimizer currently skips them for B+Tree, Vamana, and BM25 scan pushdown (`!idx.has_where_clause`). Do not expect a partial index to speed up `SELECT` scans in `v0.4.3`.

Inline index prefix lengths (`col(64)`) are ignored; full column values are indexed.

Vamana pushdown triggers on `ORDER BY VEC_COSINE(...) DESC`, `VEC_DISTANCE_COSINE(...) ASC`, `VEC_L2(...) ASC`, and `VEC_L2_SQ(...) ASC` with `LIMIT k` on a non-partial index. `VEC_DOT` is not pushed down.

BM25 pushdown triggers on `ORDER BY BM25_MATCH(col, q) DESC [LIMIT k]` on a non-partial index (without `LIMIT`, it requires `WHERE BM25_MATCH(col, q) > 0`).

`USING COLUMNAR` tables store compacted data in 1024-row PAX blocks enabling `PaxRangePred` and `PaxLikePred` pruning. Run `ANALYZE [<table>]` after bulk loads to refresh `_dinky_stats`.

## Dialect Differences

| Behavior | `dinkydb` | MySQL 8.4/9.x | SQLite 3 | PostgreSQL 17/18 |
| :--- | :--- | :--- | :--- | :--- |
| Auto-increment keyword | `AUTO_INCREMENT` (`INT` only) | `AUTO_INCREMENT` | `AUTOINCREMENT` | `SERIAL` / `GENERATED AS IDENTITY` |
| `USING <method>` on `CREATE INDEX` | Before or after `(cols)` | After `(cols)` | Not supported | Before `(cols)` |
| `DROP INDEX` syntax | `DROP INDEX [IF EXISTS] name` | `DROP INDEX name ON tbl` | `DROP INDEX [IF EXISTS] name` | `DROP INDEX [IF EXISTS] name` |
| Partial index scan pushdown | Enforced on write; skipped by optimizer | Not supported | Supported | Supported |
| `ALTER TABLE` multi-action | Single action per statement | Comma-separated allowed | Single action per statement | Comma-separated allowed |
| `GENERATED` default mode | `VIRTUAL` | `VIRTUAL` | `VIRTUAL` | `STORED` |
| Incremental views | `CREATE LIVE VIEW` (DBSP Z-set) | Not supported | Not supported | `MATERIALIZED VIEW` (manual refresh) |
| `ALTER DATABASE SET` persistence | In-memory only | `PERSIST` writes to `mysqld-auto.cnf` | N/A | Persisted in `pg_db_role_setting` |
| `CREATE TABLE ... AS SELECT` | Not supported | Supported | Supported | Supported |
| `DROP TRIGGER` syntax | `DROP TRIGGER [IF EXISTS] name` | `DROP TRIGGER [IF EXISTS] name` | `DROP TRIGGER [IF EXISTS] name` | `DROP TRIGGER name ON tbl` |

## See Also

- [[Data Types and Casting|SQL-Data-Types-and-Casting]]
- [[Native SQL Extensions|SQL-Native-Extensions]]
- [[Utility, Admin, and EXPLAIN|SQL-Utility-Admin-and-EXPLAIN]]
- [[Hybrid Search, JSONB, and Live Views|Hybrid-Search-JSONB-and-Live-Views]]
- [[SQL Dialect Compatibility Matrix|SQL-Dialect-Compatibility-Matrix]]
- [sql-ddl-dml.md](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/sql-ddl-dml.md)
