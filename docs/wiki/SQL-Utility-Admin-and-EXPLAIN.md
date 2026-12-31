# Utility, Admin, and EXPLAIN

This page covers `dinkydb` SQL maintenance, planning, database settings, attached files, internal catalog tables, and `dinkydb-server` metadata commands. Core statements are parsed in `dinkydb-sql` and executed in `dinkydb-exec`, while session, `SHOW`, `DESCRIBE`, and `INFORMATION_SCHEMA` commands are intercepted in `crates/dinkydb-server/src/wire_sql.rs`.

## Common Examples

Inspect a query plan and refresh table statistics for the cost-based optimizer:
```sql
EXPLAIN SELECT id, email FROM users WHERE tenant_id = 7 ORDER BY created_at DESC LIMIT 20;
ANALYZE users;
```

Raise the per-database sort and hash-join spill threshold in memory, then compact the database file:
```sql
ALTER DATABASE SET work_mem_bytes = 33554432;
VACUUM;
```

Attach a second local `.dinky` file in embedded mode and copy rows into a backup file:
```sql
ATTACH DATABASE 'archive.dinky' AS arch;
SELECT COUNT(*) FROM arch.events;
DETACH DATABASE arch;
VACUUM INTO 'snapshot.dinky';
```

Run MySQL-compatible metadata and session probes over `dinkydb-server` (port `3465` or Unix socket):
```sql
CREATE DATABASE IF NOT EXISTS app;
USE app;
SHOW FULL TABLES;
DESCRIBE users;
SHOW STATUS LIKE 'Buffer_pool%';
SELECT VERSION(), DATABASE(), LAST_INSERT_ID(), @@autocommit;
SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = 'app';
```

## Syntax

### Engine Utility Statements

```sql
EXPLAIN <statement>

ANALYZE [<table>]

VACUUM [INTO <path_expr>]

ALTER DATABASE SET <dotted.key> = <expr>

ATTACH [DATABASE] <path_expr> AS <alias>
DETACH [DATABASE] <alias>
```

### Wire-Server Database and Introspection Statements

```sql
USE <db>
CREATE DATABASE|SCHEMA [IF NOT EXISTS] <db>
DROP DATABASE|SCHEMA [IF EXISTS] <db>

SHOW DATABASES | SCHEMAS
SHOW [FULL] TABLES
SHOW [GLOBAL | SESSION] VARIABLES [LIKE '<pattern>']
SHOW [GLOBAL | SESSION] STATUS [LIKE '<pattern>']
SHOW WARNINGS
SHOW COLLATION
SHOW COLUMNS | FIELDS FROM | IN <table>
DESCRIBE | DESC <table>
```

## Evaluation Order and Mechanics

Utility commands split cleanly by runtime boundary. Embedded `QueryEngine` handles the six core AST statements (`EXPLAIN`, `ANALYZE`, `VACUUM`, `ALTER DATABASE SET`, `ATTACH`, `DETACH`) and also exposes `_dinky_catalog` and `_dinky_stats` as internal tables.

When a client connects to `dinkydb-server` (`dinky serve`), `wire_sql.rs` runs before SQL parsing. It intercepts all 12 MySQL-compatibility command groups (`USE`, general `SET`, `CREATE/DROP DATABASE|SCHEMA`, `SHOW`, `DESCRIBE`/`DESC`, `INFORMATION_SCHEMA.{TABLES,COLUMNS}`, 8 `SELECT` session probes, `@@<var>` lookups, and 4 transaction aliases). Unrecognized SQL passes through to `dinkydb-sql`.

`EXPLAIN <stmt>` builds and prints the physical plan without executing the statement. Queries print the full operator tree (including `[LiveView]` when a live view matches, or Vamana/BM25/R-Tree/PAX pushdowns). `INSERT`, `UPDATE`, and `DELETE` print a one-line summary; all other statements print `Statement(<Debug>)`.

`ANALYZE [<table>]` walks either one table or all user tables outside any active transaction. It computes row counts, null counts, HyperLogLog distinct counts (NDV), and min/max bounds, then writes them into `_dinky_stats`.

`VACUUM` compacts storage and clears in-memory `pax_segments` so stale columnar caches are rebuilt on demand. `VACUUM INTO <path_expr>` writes a compacted copy to a new file path. Both forms require no active transaction.

## Clauses and Options

| Statement / Option | Default | Behavior and Notes |
| :--- | :--- | :--- |
| `EXPLAIN <stmt>` | None | Prints physical plan only. No `EXPLAIN ANALYZE`, no `EXPLAIN QUERY PLAN`, no `FORMAT JSON`. |
| `ANALYZE [<table>]` | All user tables | Rebuilds `_dinky_stats` (row count, null count, HyperLogLog NDV, min/max). Disallowed inside an active transaction. |
| `VACUUM` | In-place | Compacts storage and clears in-memory `pax_segments`. Disallowed inside an active transaction. |
| `VACUUM INTO <path_expr>` | Disabled when `!allow_attach` | Writes compacted copy to `<path_expr>`. Gated by `state.allow_attach` (disabled on `dinky serve`) and rejects existing files. |
| `ALTER DATABASE SET <key> = <expr>` | `work_mem_bytes = 16777216` | Stores key in `state.db_settings` in memory only (not persisted to `_dinky_catalog`). `work_mem_bytes` must be an integer `>= 1024`. |
| `ATTACH [DATABASE] <path> AS <alias>` | Disabled when `!allow_attach` | Attaches a `.dinky` file in embedded mode. Disabled on `dinky serve`. Rejects empty path, `:memory:`, and aliases `main`/`temp`. |
| `DETACH [DATABASE] <alias>` | None | Releases a previously attached database alias. |

## Internal System Tables

Both internal tables live in the storage engine and are hidden from `SHOW TABLES`.

| Table | Purpose | Access / Tooling |
| :--- | :--- | :--- |
| `_dinky_catalog` | Stores persisted DDL statements, `O(log N)` sequence/rowid counters (`rowid:<table>`), triggers, live view definitions, and Vamana/BM25/R-Tree index metadata. | Read via SQL or `dinky inspect <file> --ai --deep`. Cannot be altered via `ALTER TABLE`. |
| `_dinky_stats` | Stores table and column statistics (`row_count`, null counts, HyperLogLog NDV, min/max) written by `ANALYZE`. | Updated by `ANALYZE [<table>]` or `dinky analyze <file>`. Cannot be altered via `ALTER TABLE`. |

Internal index backing tables (`_dinky_idx_*`) are also reserved and rejected by `ALTER TABLE`.

## Wire-Server Intercepts (`wire_sql.rs`)

`crates/dinkydb-server/src/wire_sql.rs` implements 12 intercept groups for MySQL client compatibility over port `3465` and `/run/dinkydb/dinkydb.sock`.

| # | Intercept Group | Exact Forms and Behavior |
| :---: | :--- | :--- |
| 1 | `USE` | `USE <db>` switches the session's active database. |
| 2 | General `SET ...` | Accepts any `SET` (`SET NAMES`, `SET CHARACTER SET`, `SET SESSION`, `SET GLOBAL`, `SET sql_mode`, `SET autocommit = ...`) and returns OK. Only `autocommit` mutates session state (substring check for `= 0`, `=0`, `= off`, `=off`, `= false`, `=false`). |
| 3 | `CREATE/DROP DATABASE\|SCHEMA` | Creates or deletes `.dinky` files under `datadir`. Supports `IF [NOT] EXISTS`. `validate_db_name` enforces max 64 chars and blocks path traversal. |
| 4 | `SHOW DATABASES \| SCHEMAS` | Lists databases present in `datadir`. |
| 5 | `SHOW [FULL] TABLES` | Lists user tables (hides `_dinky_*`). `FULL` adds `Table_type = 'BASE TABLE'`. |
| 6 | `SHOW [GLOBAL\|SESSION] VARIABLES [LIKE '<pat>']` | Returns 16 rows filtered with case-insensitive `sql_like_match_ci`: `version`, `version_comment`, `max_connections`, `buffer_pool_size`, `page_size`, `datadir`, `character_set_client`, `character_set_connection`, `character_set_results`, `character_set_server`, `collation_connection`, `collation_server`, `max_allowed_packet`, `autocommit`, `transaction_isolation`, `time_zone`. |
| 7 | `SHOW [GLOBAL\|SESSION] STATUS [LIKE '<pat>']` | Returns 16 live counters filtered with `sql_like_match_ci`: `Uptime`, `Threads_connected`, `Connections`, `Connection_errors_max_connections`, `Queries`, `Open_databases`, `Buffer_pool_pages_data`, `Buffer_pool_pages_total`, `Buffer_pool_pages_free`, `Buffer_pool_read_requests`, `Buffer_pool_reads`, `Buffer_pool_hits`, `Swizzled_btree_nodes`, `Swizzled_btree_nodes_max`, `Checkpoints_completed`, `Dinkydb_version`. |
| 8 | `SHOW WARNINGS` and `SHOW COLLATION` | `SHOW WARNINGS` returns 0 rows (`Level`, `Code`, `Message`). `SHOW COLLATION` returns 1 row (`utf8mb4_general_ci`, `utf8mb4`, `45`, `Yes`). |
| 9 | `SHOW COLUMNS\|FIELDS` and `DESCRIBE`/`DESC` | `SHOW COLUMNS\|FIELDS FROM\|IN <table>` and `DESCRIBE\|DESC <table>` return `(Field, Type, Null, Key, Default, Extra)`. |
| 10 | `INFORMATION_SCHEMA` | `INFORMATION_SCHEMA.TABLES` (10 cols: `TABLE_CATALOG`, `TABLE_SCHEMA`, `TABLE_NAME`, `TABLE_TYPE`, `ENGINE`, `VERSION`, `ROW_FORMAT`, `TABLE_ROWS`, `TABLE_COLLATION`, `TABLE_COMMENT`) and `INFORMATION_SCHEMA.COLUMNS` (17 cols: `TABLE_CATALOG`, `TABLE_SCHEMA`, `TABLE_NAME`, `COLUMN_NAME`, `ORDINAL_POSITION`, `COLUMN_DEFAULT`, `IS_NULLABLE`, `DATA_TYPE`, `CHARACTER_MAXIMUM_LENGTH`, `NUMERIC_PRECISION`, `NUMERIC_SCALE`, `CHARACTER_SET_NAME`, `COLLATION_NAME`, `COLUMN_TYPE`, `COLUMN_KEY`, `EXTRA`, `COLUMN_COMMENT`). Rewritten internally to `__dinky_is_tables` and `__dinky_is_columns`. |
| 11 | `SELECT` session probes and `@@<var>` | Only triggered when there is no `FROM` clause and every select item is a probe. Supports 8 functions: `VERSION()` (`8.4.0-dinkydb-0.4.3`), `DATABASE()`, `SCHEMA()`, `LAST_INSERT_ID()`, `ROW_COUNT()`, `CONNECTION_ID()`, `USER()`, `CURRENT_USER()`. Also matches 20 `@@[GLOBAL.\|SESSION.]<var>` keys below. |
| 12 | Transaction aliases | Normalizes `START TRANSACTION` to `BEGIN`, `BEGIN WORK` to `BEGIN`, `COMMIT WORK` to `COMMIT`, and `ROLLBACK WORK` to `ROLLBACK`. |

The 20 recognized `@@<var>` names (19 distinct variables plus `tx_isolation` alias) are: `version_comment`, `version`, `max_connections`, `datadir`, `max_allowed_packet`, `autocommit`, `transaction_isolation`, `tx_isolation`, `sql_mode` (`"STRICT_TRANS_TABLES"`), `character_set_client`, `character_set_connection`, `character_set_results`, `character_set_server`, `collation_connection`, `collation_server`, `time_zone` (`"UTC"`), `system_time_zone` (`"UTC"`), `lower_case_table_names` (`1`), `interactive_timeout` (`28800`), and `wait_timeout` (`28800`). Any unknown `@@<var>` returns `""` so client drivers do not abort during connect handshakes.

`LAST_INSERT_ID()` is also rewritten inside normal `SELECT` queries by `engine.rs` (even with `FROM`, CTEs, or subqueries), not only as a no-`FROM` wire probe.

## SQLite `PRAGMA` Replacement Table

`dinkydb` intentionally omits SQLite `PRAGMA` syntax. Executing any `PRAGMA` returns a SQL parse error. Move settings to `dinkydb.toml` (TOML v1.1), SQL session commands, or `dinky` CLI tools:

| SQLite `PRAGMA` | `dinkydb` Replacement |
| :--- | :--- |
| `PRAGMA journal_mode = WAL` | Always WAL with group commit (configure `durability.mode` in `dinkydb.toml`). |
| `PRAGMA synchronous = FULL\|NORMAL` | `durability.mode = "strict_fsync" \| "group_commit" \| "checkpoint_sync"`. |
| `PRAGMA foreign_keys = ON` | Always enforced; use `SET CONSTRAINTS ALL DEFERRED\|IMMEDIATE` for deferrable FKs. |
| `PRAGMA page_size = N` | `storage.page_size_bytes` in `dinkydb.toml` (superblock invariant after creation). |
| `PRAGMA cache_size = N` | `memory.buffer_pool_mib` in `dinkydb.toml`. |
| `PRAGMA temp_store` / sort memory | `memory.work_mem_mib` in `dinkydb.toml` or `ALTER DATABASE SET work_mem_bytes = <n>`. |
| `PRAGMA table_info(tbl)` | `DESCRIBE tbl`, `SHOW COLUMNS FROM tbl`, or `INFORMATION_SCHEMA.COLUMNS`. |
| `PRAGMA integrity_check` | `storage.verify_checksums_on_read = true` or `dinky inspect <file>` (`dinkycheck <file>`). |
| `PRAGMA optimize` | `ANALYZE [tbl]` or `dinky analyze <file>`. |
| `PRAGMA wal_checkpoint` | Automatic background checkpointing (`Checkpoints_completed` in `SHOW STATUS`). |

Minimal `dinkydb.toml` keys referenced above (see [[Configuration and Auto-Tune|Configuration-and-AutoTune]] for the full file schema):
```toml
[storage]
page_size_bytes = 16384
verify_checksums_on_read = true

[memory]
buffer_pool_mib = 64
work_mem_mib = 32

[durability]
mode = "group_commit"
```

## Behavior, NULLs, and Edge Cases

`ALTER DATABASE SET` updates only `state.db_settings` in memory. Closing and reopening the `.dinky` file resets `work_mem_bytes` to `memory.work_mem_mib` from `dinkydb.toml` (default `16777216` bytes / 16 MiB) and clears any custom keys.

On `dinkydb-server`, `state.allow_attach` is `false`. That disables both `ATTACH DATABASE` and `VACUUM INTO` so network clients cannot read or write arbitrary host paths. Run `dinkybackup` or `dinkyadmin` for server-side snapshots instead.

Wire-server `SET` intercepts return OK for unrecognized MySQL session variables such as `SET sql_mode = ...` or `SET NAMES utf8mb4` without altering execution semantics. Only `autocommit` changes session state.

SQL `PREPARE`, `EXECUTE`, and `DEALLOCATE` statements are not implemented. Over `dinkydb-server`, prepared statements use the binary MySQL wire commands (`COM_STMT_PREPARE`, `COM_STMT_EXECUTE`, `COM_STMT_SEND_LONG_DATA`, `COM_STMT_CLOSE`, `COM_STMT_RESET`).

`CHECKPOINT`, `SHOW PROCESSLIST`, and `KILL` are not SQL statements; they are RPC operations (`Request::Checkpoint`, `Request::ListSessions`, `Request::KillSession`) accessed through `dinkyadmin`.

## Error Conditions

| Condition | Result / Error Class | Fix |
| :--- | :--- | :--- |
| `PRAGMA ...` | SQL parse error | Use `dinkydb.toml`, `ALTER DATABASE SET`, `SET CONSTRAINTS`, or `DESCRIBE`. |
| `ALTER DATABASE SET work_mem_bytes = 512` | Validation error | Pass an integer `>= 1024`. |
| `ANALYZE`, `VACUUM`, or `ATTACH` inside active tx | Transaction state error | Run `COMMIT` or `ROLLBACK` first. |
| `ATTACH` or `VACUUM INTO` on `dinky serve` | Permission / disabled error | Run offline in embedded mode or use `dinkyadmin` / `dinkybackup`. |
| `VACUUM INTO` targeting an existing file | File exists error | Choose a new destination path. |
| `ATTACH ':memory:' AS x` or alias `main`/`temp` | Invalid path / alias error | Pass a real file path and a non-reserved alias. |
| `CREATE DATABASE` name > 64 chars or with `/` / `..` | `validate_db_name` error | Use a plain database name up to 64 characters. |
| `ALTER TABLE _dinky_catalog ...` | Reserved table error | Internal `_dinky_*` tables cannot be altered. |

## Indexes and Performance

Run `ANALYZE` after bulk loads or large deletes so `_dinky_stats` stays accurate. The optimizer uses those row counts, null counts, HyperLogLog NDV values, and min/max bounds to choose join order and scan paths.

`work_mem_bytes` (default `16 MiB`) controls when Grace hash joins and external merge sorts spill to temporary files (`MAX_MERGE_FANIN = 32` open FDs). Raising it with `ALTER DATABASE SET work_mem_bytes = ...` avoids disk spills for large analytical queries inside that session.

`SHOW VARIABLES` and `SHOW STATUS` filter with case-insensitive `sql_like_match_ci`, guaranteeing linear matching without regex backtracking.

## Dialect Differences

| Behavior | `dinkydb` | MySQL 8.4/9.x | SQLite 3 | PostgreSQL 17/18 |
| :--- | :--- | :--- | :--- | :--- |
| `EXPLAIN` | Physical plan tree only | `EXPLAIN [ANALYZE]`, `FORMAT=JSON` | `EXPLAIN`, `EXPLAIN QUERY PLAN` | `EXPLAIN [ANALYZE]`, `FORMAT JSON` |
| `PRAGMA` | Rejected (parse error) | Not supported | Supported | Not supported |
| `VACUUM` | `VACUUM [INTO <path>]` (no tx; `INTO` gated by `allow_attach`) | `OPTIMIZE TABLE` | `VACUUM [INTO <path>]` | `VACUUM [FULL\|ANALYZE]` |
| `ALTER DATABASE SET` | In-memory only (`work_mem_bytes >= 1024`) | Not supported (`SET PERSIST`) | Not supported | Persisted in catalog |
| `ATTACH` / `DETACH` | Embedded only (disabled on `dinky serve`) | Not supported | Supported (incl. `:memory:`) | Not supported (`postgres_fdw`) |
| `SHOW` / `DESCRIBE` | Wire server only (12 intercept groups) | Built-in | Not supported | Not supported (`\dt`, `\d`) |
| `INFORMATION_SCHEMA` | Wire server: `TABLES`, `COLUMNS` only | Broad schema set | Not supported | Broad schema set |
| SQL `PREPARE`/`EXECUTE` | Wire binary `COM_STMT_*` only | Supported | C API only | Supported |

## See Also

- [[SQL Syntax and Lexical Rules|SQL-Syntax-and-Lexical-Rules]]
- [[SQL Transactions, MVCC, and Locking|SQL-Transactions-MVCC-and-Locking]]
- [[Configuration and Auto-Tune|Configuration-and-AutoTune]]
- [[SQL Dialect Compatibility Matrix|SQL-Dialect-Compatibility-Matrix]]
- [sql-pragmas-settings.md](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/sql-pragmas-settings.md)
- [toml-config.md](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/toml-config.md)
