# Migrating from SQLite

Use this walkthrough to move an embedded SQLite `.db` or `.sqlite3` file onto `dinkydb` v0.4.3's native `.dinky` format. It covers direct file conversion (when compiled with `--features legacy-file-import`), portable SQL dump replay for stock pure-Rust binaries, replacing SQLite `PRAGMA` statements with `dinkydb.toml` and superblock invariants, adapting to multi-writer MVCC, and mapping maintenance tools.

## Minimal Working Setup

If you built `dinky` with the optional SQLite file importer, convert and verify in one command:
```sh
cargo build -p dinky-cli --release --features legacy-file-import
./target/release/dinky convert --from-sqlite app.db app.dinky --profile htap-fast --verify
```

If you are using the stock pure-Rust `dinky` binary (no C dependencies, default features), export SQL from SQLite and replay it via `dinkyrestore` (or `dinky restore`):
```sh
sqlite3 app.db .dump > app.sql
dinky init app.dinky
dinkyrestore app.dinky app.sql
dinkycheck app.dinky
```

## How It Works

### 1. Choosing Between Direct Import and SQL Dump Replay

`dinkydb` uses a clean-slate native `.dinky` format with 16 KiB flash-aligned pages, mandatory BLAKE3 page tags, PAX columnar compression, and multi-writer MVCC. The default `dinky` package keeps zero C dependencies, so the SQLite file importer sits behind an opt-in Cargo feature gate.

| Method | Build Requirement | Best For |
| :--- | :--- | :--- |
| `dinky convert --from-sqlite` (alias `--from-legacy-file`) | `--features legacy-file-import` | Direct one-shot copy from `.db` to `.dinky` with optional `--verify` row-count check and `--profile edge-flash\|htap-fast`. |
| `dinky convert --to-sqlite` (alias `--to-legacy-file`) | `--features legacy-file-import` | Exporting a `.dinky` file back to SQLite for rollback or legacy tooling compatibility. |
| `sqlite3 .dump` + `dinkyrestore` | Default pure-Rust binary | Stock Debian/RPM/Windows packages where you also want to review or strip `PRAGMA` statements before import. |

Check the `--from-sqlite` options supported in `dinky-cli`:
```sh
dinky convert --from-sqlite <in.db> <out.dinky> [--profile edge-flash|htap-fast] [--verify] [--json | --ai]
```

Passing `--profile edge-flash` tunes defaults for small-RAM flash devices (such as single-board computers). Passing `--profile htap-fast` (the default) targets higher write throughput and analytical scans. Adding `--verify` re-opens the newly written `.dinky` file and confirms imported row counts match the source report.

When converting via `sqlite3 .dump`, strip SQLite-only statements (`PRAGMA foreign_keys=OFF;`, `sqlite_sequence` inserts, and `BEGIN TRANSACTION;` / `COMMIT;` wrappers if you want incremental batch commits) before passing the file to `dinkyrestore`. `dinkyrestore` also supports streaming CSV, TSV, and NDJSON table loads via `--format`.

### 2. Replacing SQLite `PRAGMA` Statements

`dinkydb` intentionally omits SQLite's `PRAGMA` syntax. Executing `PRAGMA ...` returns a SQL parse error. Move durable layout settings into `dinkydb.toml` (TOML v1.1), set per-database execution memory via `ALTER DATABASE SET`, and control deferrable foreign keys with `SET CONSTRAINTS`.

| SQLite `PRAGMA` | `dinkydb` Replacement |
| :--- | :--- |
| `PRAGMA journal_mode = WAL` | Always WAL with group commit. Configure `durability.mode` in `dinkydb.toml`. |
| `PRAGMA synchronous = FULL\|NORMAL` | `durability.mode = "strict_fsync" \| "group_commit" \| "checkpoint_sync"`. |
| `PRAGMA foreign_keys = ON` | Always enforced. Use `SET CONSTRAINTS ALL DEFERRED\|IMMEDIATE` for deferrable FKs. |
| `PRAGMA page_size = N` | `storage.page_size_bytes` in `dinkydb.toml` (fixed superblock invariant after creation). |
| `PRAGMA cache_size = N` | `memory.buffer_pool_mib` in `dinkydb.toml`. |
| `PRAGMA temp_store` / sort memory | `memory.work_mem_mib` in `dinkydb.toml` or `ALTER DATABASE SET work_mem_bytes = <n>`. |
| `PRAGMA table_info(tbl)` | `DESCRIBE tbl`, `SHOW COLUMNS FROM tbl`, or `INFORMATION_SCHEMA.COLUMNS`. |
| `PRAGMA integrity_check` | `storage.verify_checksums_on_read = true` or `dinkycheck <file>` (`dinky inspect <file>`). |
| `PRAGMA optimize` | `ANALYZE [tbl]` or `dinky analyze <file>`. |
| `PRAGMA wal_checkpoint` | Automatic background checkpointing (`Checkpoints_completed` in `SHOW STATUS`). |

Example `dinkydb.toml` baseline:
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

### 3. MVCC SI/SSI vs SQLite WAL Single-Writer Locking

SQLite WAL mode allows concurrent readers alongside one writer at a time. A second writer either blocks waiting for `busy_timeout` or fails with `SQLITE_BUSY`.

`dinkydb` uses multi-writer Multi-Version Concurrency Control (MVCC):
- Snapshot Isolation (`isolation = "si"`, the default) lets multiple writers commit concurrently on disjoint rows without global write locks. If two transactions update the same key concurrently, the second fails with a write conflict and should retry.
- Serializable Snapshot Isolation (`isolation = "ssi"`) adds read/write dependency tracking to prevent write skew anomalies when application logic reads a set of rows before writing based on them.
- Row-level locking syntax (`SELECT ... FOR UPDATE | FOR SHARE [NOWAIT | SKIP LOCKED]`) is available for queue-style and counter workflows.

Remove `SQLITE_BUSY` retry sleeps tied to global write contention and replace them with short bounded retries on MVCC conflict errors (`ConflictError` in PHP/Rust clients).

### 4. Command Parity Map (SQLite CLI to `dinkydb`)

`dinky` ships multi-call wrapper aliases (`dinkydump`, `dinkyrestore`, `dinkycheck`, `dinkybackup`, and others) backed by the single `dinky` binary.

| SQLite Workflow | `dinkydb` Equivalent |
| :--- | :--- |
| `sqlite3 app.db .dump > out.sql` | `dinkydump app.dinky -o out.sql` (supports `--compress zst\|gz`, `--schema-only`, `--data-only`, `--where`) |
| `sqlite3 new.db < out.sql` | `dinkyrestore new.dinky out.sql` |
| `sqlite3 app.db ".backup out.db"` | `dinkybackup app.dinky out.dinky` (consistent online snapshot) |
| `sqlite3 app.db "PRAGMA integrity_check;"` | `dinkycheck app.dinky` (or `dinky inspect app.dinky --deep`) |
| `sqlite3 app.db` interactive prompt | `dinky-client --file app.dinky` or `dinky exec app.dinky "<SQL>"` |
| `sqlite3 app.db "VACUUM;"` | `dinky vacuum app.dinky` (two-phase crash-safe `VACUUM [INTO]`) |

### 5. Post-Migration Validation Checklist

1. Run `dinkycheck app.dinky` to verify superblock headers, BLAKE3 page checksums, and B+Tree structure.
2. Run `dinky analyze app.dinky` so `_dinky_stats` is populated for cost-based query planning.
3. Compare table row counts and spot-check key rows between SQLite and `dinky exec app.dinky`.
4. Confirm foreign key constraints and `DEFERRABLE` timing behave as expected without `PRAGMA foreign_keys = ON`.
5. Keep the original `app.db` file untouched until application reads and writes soak cleanly on `app.dinky`.

## Common Pitfalls

Missing `legacy-file-import` feature error: running `dinky convert --from-sqlite` on a default build prints `convert error: legacy importers are optional compile-time features (--features legacy-file-import,legacy-wire-import)`. Either rebuild with `--features legacy-file-import` or use `sqlite3 .dump` + `dinkyrestore`.

`PRAGMA` lines inside `sqlite3 .dump`: stock SQLite dumps start with `PRAGMA foreign_keys=OFF;`. Strip all `PRAGMA` statements before running `dinkyrestore`, because `dinkydb-sql` rejects them as syntax errors.

Changing `page_size_bytes` on an existing database: `storage.page_size_bytes` is a superblock invariant locked at file creation. To change page size, initialize a new `.dinky` file with the target `dinkydb.toml` and reload via `dinkydump` and `dinkyrestore`.

Strict typing vs SQLite dynamic typing: `dinkydb` enforces declared column types (including exact `DECIMAL(p,s)` and `VECTOR(dim)`). Audit SQLite columns that mix strings and integers in the same column before importing.

## See Also

- [[Home]]
- [[SQL Dialect Compatibility Matrix|SQL-Dialect-Compatibility-Matrix]]
- [[Data Types and Casting|SQL-Data-Types-and-Casting]]
- [[dinky CLI|dinky-CLI]]
- [[Companion Wrappers|Companion-Wrappers]]
- [[Dump, Restore, and Export|Dump-Restore-and-Export]]
- [[Configuration and Auto-Tune|Configuration-and-AutoTune]]
- [[Troubleshooting and Diagnostics|Troubleshooting-and-Diagnostics]]
- [COMPATIBILITY.md](https://github.com/gtfostudios/dinkydb/blob/main/COMPATIBILITY.md)
- [sql-pragmas-settings.md](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/sql-pragmas-settings.md)
