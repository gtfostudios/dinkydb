# sql-pragmas-settings

Reference for database settings, session commands, internal system tables, and wire-protocol introspection in `dinkydb` (which intentionally omits SQLite `PRAGMA` syntax).

- **Kind:** SQL
- **Status:** Built-in
- **AI Spec:** [docs/ai/reference/sql-pragmas-settings.txt](../ai/reference/sql-pragmas-settings.txt)

## Overview

`dinkydb` does **not** implement SQLite's `PRAGMA` statement. Storage invariants live in the `.dinky` superblock, runtime tuning lives in `dinkydb.toml` (TOML v1.1), per-database execution memory and custom settings use in-memory `ALTER DATABASE SET`, and deferrable constraint timing uses `SET CONSTRAINTS`. When running `dinkydb-server`, `crates/dinkydb-server/src/wire_sql.rs` intercepts MySQL-wire session and metadata commands (`USE`, `SET ...`, transaction aliases, `CREATE/DROP DATABASE|SCHEMA`, `SHOW ...`, `DESCRIBE`, `INFORMATION_SCHEMA`, and `SELECT` session probes).

## Summary Table

| Item | Syntax | Context / Scope | Default | TOML / CLI Key |
| :--- | :--- | :--- | :--- | :--- |
| `PRAGMA` | Unsupported (omitted by design) | SQL | N/A | `dinkydb.toml` / `ALTER DATABASE SET` |
| `ALTER DATABASE SET work_mem_bytes` | `ALTER DATABASE SET work_mem_bytes = <int>` | DB runtime (in-memory) | `16777216` (16 MiB) | `memory.work_mem_mib` |
| `ALTER DATABASE SET <custom_key>` | `ALTER DATABASE SET <key> = <expr>` | DB runtime (in-memory) | Unset | None |
| `SET CONSTRAINTS ALL DEFERRED` | `SET CONSTRAINTS ALL DEFERRED` | Tx / Session | `IMMEDIATE` | None |
| `SET CONSTRAINTS ALL IMMEDIATE` | `SET CONSTRAINTS ALL IMMEDIATE` | Tx / Session | `IMMEDIATE` | None |
| `SET ...` | `SET NAMES\|CHARACTER SET\|SESSION\|GLOBAL\|autocommit ...` | Wire SQL | OK (only `autocommit` mutates) | None |
| `START TRANSACTION` / `BEGIN\|COMMIT\|ROLLBACK WORK` | `START TRANSACTION`, `BEGIN WORK`, `COMMIT WORK`, `ROLLBACK WORK` | Wire SQL (tx aliases) | Normalized to `BEGIN`/`COMMIT`/`ROLLBACK` | None |
| `_dinky_catalog` | Internal table (DDL, counters, triggers, live views) | Storage engine | Always present | `dinky inspect --deep` |
| `_dinky_stats` | Internal table (`ANALYZE` table/column stats) | Storage engine | Created by `ANALYZE` | `dinky analyze` |
| `USE` | `USE <db>` | Wire SQL | `default` | `DINKY_DB` |
| `CREATE DATABASE` | `CREATE DATABASE [IF NOT EXISTS] <db>` | Wire SQL | None | None |
| `CREATE SCHEMA` | `CREATE SCHEMA [IF NOT EXISTS] <db>` | Wire SQL (alias) | None | None |
| `DROP DATABASE` | `DROP DATABASE [IF EXISTS] <db>` | Wire SQL | None | None |
| `DROP SCHEMA` | `DROP SCHEMA [IF EXISTS] <db>` | Wire SQL (alias) | None | None |
| `SHOW DATABASES` | `SHOW DATABASES` | Wire SQL | None | None |
| `SHOW SCHEMAS` | `SHOW SCHEMAS` | Wire SQL (alias) | None | None |
| `SHOW TABLES` | `SHOW TABLES` | Wire SQL | None | None |
| `SHOW FULL TABLES` | `SHOW FULL TABLES` | Wire SQL | None | None |
| `SHOW VARIABLES` | `SHOW [GLOBAL\|SESSION] VARIABLES [LIKE '<pat>']` | Wire SQL | 16 variables | None |
| `SHOW STATUS` | `SHOW [GLOBAL\|SESSION] STATUS [LIKE '<pat>']` | Wire SQL | 16 counters | None |
| `SHOW WARNINGS` | `SHOW WARNINGS` | Wire SQL | Empty set | None |
| `SHOW COLLATION` | `SHOW COLLATION` | Wire SQL | `utf8mb4_general_ci` | None |
| `SHOW COLUMNS FROM` | `SHOW COLUMNS FROM\|IN <table>` | Wire SQL | None | None |
| `SHOW FIELDS FROM` | `SHOW FIELDS FROM\|IN <table>` | Wire SQL (alias) | None | None |
| `DESCRIBE` | `DESCRIBE <table>` | Wire SQL | None | None |
| `DESC` | `DESC <table>` | Wire SQL (alias) | None | None |
| `INFORMATION_SCHEMA.TABLES` | `SELECT ... FROM INFORMATION_SCHEMA.TABLES` | Wire SQL | Virtual table | None |
| `INFORMATION_SCHEMA.COLUMNS` | `SELECT ... FROM INFORMATION_SCHEMA.COLUMNS` | Wire SQL | Virtual table | None |
| `VERSION()` | `SELECT VERSION()` | Wire probe | `8.4.0-dinkydb-<pkg>` | None |
| `DATABASE()` | `SELECT DATABASE()` | Wire probe | Active DB or `NULL` | None |
| `SCHEMA()` | `SELECT SCHEMA()` | Wire probe | Active DB or `NULL` | None |
| `LAST_INSERT_ID()` | `SELECT LAST_INSERT_ID()` | Wire probe | Session counter | None |
| `ROW_COUNT()` | `SELECT ROW_COUNT()` | Wire probe | Session affected rows | None |
| `CONNECTION_ID()` | `SELECT CONNECTION_ID()` | Wire probe | Session ID | None |
| `USER()` | `SELECT USER()` | Wire probe | `<user>@localhost` | None |
| `CURRENT_USER()` | `SELECT CURRENT_USER()` | Wire probe | `<user>@localhost` | None |
| `@@<var>` | `SELECT @@[GLOBAL.\|SESSION.]<var>` | Wire probe | See reference | None |

## Concise Examples

```sql
-- Per-database runtime setting and deferrable constraints
ALTER DATABASE SET work_mem_bytes = 33554432;
SET CONSTRAINTS ALL DEFERRED;

-- Wire-protocol database and metadata introspection
CREATE DATABASE IF NOT EXISTS app;
USE app;
SHOW FULL TABLES;
DESCRIBE events;
SHOW STATUS LIKE 'Buffer_pool%';
SELECT VERSION(), DATABASE(), LAST_INSERT_ID(), @@autocommit;
SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES;
```

Equivalent `dinkydb.toml` settings:

```toml
[storage]
page_size_bytes = 16384
verify_checksums_on_read = true

[memory]
buffer_pool_mib = 64
work_mem_mib = 32

[concurrency]
isolation = "si"

[durability]
mode = "group_commit"
```

## Item Reference

### `PRAGMA`
Intentionally omitted in `dinkydb-sql`. Attempting to execute `PRAGMA ...` returns a SQL parse error. See the replacement mapping in Section 8.

### `ALTER DATABASE SET work_mem_bytes`
Sets the spill threshold in bytes for Grace hash join and external merge sort on the current `QueryEngine`. Must be an integer greater than or equal to `1024`. Stored in `state.db_settings` in memory only and not persisted to `_dinky_catalog`.

### `ALTER DATABASE SET <custom_key>`
Stores an arbitrary key-value setting in `state.db_settings` in memory only for the active database handle (not persisted across reopen). Dotted keys (e.g. `app.feature_flag`) are accepted.

### `SET CONSTRAINTS ALL DEFERRED`
Defers validation of `DEFERRABLE` foreign key constraints until `COMMIT`.

### `SET CONSTRAINTS ALL IMMEDIATE`
Restores immediate per-statement checking of foreign key constraints.

### `SET ...`
Intercepted by `wire_sql.rs` for any `SET` statement (`SET NAMES`, `SET CHARACTER SET`, `SET SESSION`, `SET GLOBAL`, `SET sql_mode`, `SET autocommit = ...`). Always returns OK; only `autocommit` updates `session.autocommit` (substring check for `= 0`/`=0`/`= off`/`=off`/`= false`/`=false`).

### `START TRANSACTION` / `BEGIN|COMMIT|ROLLBACK WORK`
Wire-server transaction aliases normalized in `wire_sql.rs` to `BEGIN`, `COMMIT`, and `ROLLBACK`.

### `_dinky_catalog`
Reserved internal storage table holding persisted DDL statements, `O(log N)` sequence/rowid counters (`rowid:<table>`), triggers, live view definitions, and Vamana/BM25/R-Tree index metadata. Hidden from `SHOW TABLES`.

### `_dinky_stats`
Reserved internal storage table holding table and column statistics collected by `ANALYZE` for cost-based query optimization. Hidden from `SHOW TABLES`.

### `USE`
Switches the active database for the current `dinkydb-server` session.

### `CREATE DATABASE`
Creates a new `.dinky` database under the server's data directory. Supports `IF NOT EXISTS` and validates the database name length and characters.

### `CREATE SCHEMA`
Alias of `CREATE DATABASE`.

### `DROP DATABASE`
Deletes a `.dinky` database and clears the session handle if it was active. Supports `IF EXISTS`.

### `DROP SCHEMA`
Alias of `DROP DATABASE`.

### `SHOW DATABASES`
Lists all databases available in the server's data directory.

### `SHOW SCHEMAS`
Alias of `SHOW DATABASES`.

### `SHOW TABLES`
Lists user tables in the active database, excluding internal `_dinky_*` tables.

### `SHOW FULL TABLES`
Lists user tables with a second `Table_type` column set to `BASE TABLE`.

### `SHOW VARIABLES`
Returns 16 server/session variables (`version`, `version_comment`, `max_connections`, `buffer_pool_size`, `page_size`, `datadir`, `character_set_*`, `collation_*`, `max_allowed_packet`, `autocommit`, `transaction_isolation`, `time_zone`) with optional `LIKE` filtering.

### `SHOW STATUS`
Returns 16 live counters (`Uptime`, `Threads_connected`, `Connections`, `Connection_errors_max_connections`, `Queries`, `Open_databases`, `Buffer_pool_pages_*`, `Buffer_pool_read_requests`, `Buffer_pool_reads`, `Buffer_pool_hits`, `Swizzled_btree_nodes*`, `Checkpoints_completed`, `Dinkydb_version`) with optional `LIKE` filtering.

### `SHOW WARNINGS`
Returns an empty warnings result set (`Level`, `Code`, `Message`) for client compatibility.

### `SHOW COLLATION`
Returns the advertised default collation row (`utf8mb4_general_ci`, `utf8mb4`, `45`, `Yes`).

### `SHOW COLUMNS FROM`
Returns column metadata for a table in the active database (`FROM` or `IN` accepted).

### `SHOW FIELDS FROM`
Alias of `SHOW COLUMNS FROM`.

### `DESCRIBE`
Alias of `SHOW COLUMNS FROM`.

### `DESC`
Alias of `SHOW COLUMNS FROM`.

### `INFORMATION_SCHEMA.TABLES`
Virtual introspection query rewritten internally to `__dinky_is_tables` to report tables across authorized `.dinky` databases.

### `INFORMATION_SCHEMA.COLUMNS`
Virtual introspection query rewritten internally to `__dinky_is_columns` to report column definitions across authorized `.dinky` databases.

### `VERSION()`
Returns `DINKY_WIRE_HANDSHAKE_VERSION` (`8.4.0-dinkydb-<pkg_version>`).

### `DATABASE()`
Returns the active database name or `NULL` when none is selected.

### `SCHEMA()`
Alias of `DATABASE()`.

### `LAST_INSERT_ID()`
Returns the session's last auto-generated insert ID (including persisted `rowid:<table>` values for PK-less tables).

### `ROW_COUNT()`
Returns the number of rows affected by the previous statement in the session.

### `CONNECTION_ID()`
Returns the numeric connection identifier for the current session.

### `USER()`
Returns `<username>@localhost` for the authenticated session.

### `CURRENT_USER()`
Alias of `USER()`.

### `@@<var>`
Evaluates system variable probes (`@@version`, `@@version_comment`, `@@max_connections`, `@@datadir`, `@@max_allowed_packet`, `@@autocommit`, `@@transaction_isolation`, `@@tx_isolation`, `@@sql_mode`, `@@character_set_*`, `@@collation_*`, `@@time_zone`, `@@system_time_zone`, `@@lower_case_table_names`, `@@interactive_timeout`, `@@wait_timeout`). Unknown variable names return an empty string.

## Security, Performance, and Operational Notes

- `SHOW TABLES` hides internal `_dinky_*` tables so user clients do not accidentally scan or drop `_dinky_catalog` or `_dinky_stats`.
- Database names in `CREATE/DROP DATABASE` pass `validate_db_name` (maximum 64 characters) to prevent path traversal outside `datadir`.
- `ATTACH DATABASE` and `VACUUM INTO` are gated by `state.allow_attach` (disabled on `dinky serve`).
- `ALTER DATABASE SET` values reside in `state.db_settings` in memory only and do not persist to `_dinky_catalog`.
- `SHOW VARIABLES` and `SHOW STATUS` filter rows using case-insensitive `sql_like_match_ci`, avoiding regex backtracking.
- Unknown `@@var` probes return an empty string rather than failing client handshakes.

## Live Diagnostics and Introspection

- Run `SHOW STATUS` and `SHOW VARIABLES` on `dinkydb-server` for live buffer pool, swizzled B+Tree node, connection, and checkpoint metrics.
- Run `dinky inspect <file> --ai --deep` to inspect internal tables (`_dinky_catalog`, `_dinky_stats`), page counts, and superblock metadata offline.
- Run `dinky diff <a> <b> --ai` to compare two `.dinky` databases including catalog and statistics tables.

## Compatibility Deltas and See Also

SQLite `PRAGMA` replacement table:

| SQLite `PRAGMA` | `dinkydb` Replacement |
| :--- | :--- |
| `PRAGMA journal_mode = WAL` | Always WAL with group commit (configure `durability.mode` in `dinkydb.toml`) |
| `PRAGMA synchronous = FULL\|NORMAL` | `durability.mode = "strict_fsync" \| "group_commit" \| "checkpoint_sync"` |
| `PRAGMA foreign_keys = ON` | Always enforced; use `SET CONSTRAINTS ALL DEFERRED\|IMMEDIATE` for deferrable FKs |
| `PRAGMA page_size = N` | `storage.page_size_bytes` in `dinkydb.toml` (superblock invariant after creation) |
| `PRAGMA cache_size = N` | `memory.buffer_pool_mib` in `dinkydb.toml` |
| `PRAGMA temp_store` / sort memory | `memory.work_mem_mib` in `dinkydb.toml` or `ALTER DATABASE SET work_mem_bytes = <n>` |
| `PRAGMA table_info(tbl)` | `DESCRIBE tbl`, `SHOW COLUMNS FROM tbl`, or `INFORMATION_SCHEMA.COLUMNS` |
| `PRAGMA integrity_check` | `storage.verify_checksums_on_read = true` or `dinky inspect <file>` |
| `PRAGMA optimize` | `ANALYZE [tbl]` or `dinky analyze <file>` |
| `PRAGMA wal_checkpoint` | Automatic background checkpointing (`Checkpoints_completed` in `SHOW STATUS`) |

- See also: [sql-ddl-dml.md](sql-ddl-dml.md), [sql-functions.md](sql-functions.md), [README.md](../../README.md).
