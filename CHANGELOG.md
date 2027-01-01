# Changelog

All notable changes to `dinkydb` are documented in this file.
Versioning follows SemVer 2.0.0 (`0.MINOR.PATCH` pre-1.0).

## [Unreleased]

## [0.4.4] - 2027-01-01

### Added
- **Pure-Rust Desktop Web UI & Installable PWA (`crates/dinkydb-web`, `crates/dinky-cli`):**
  - Added `#![forbid(unsafe_code)]` embedded HTTP/1.1 + WebSocket desktop workbench (`dinkydb-web`) compiled directly into the `dinky` binary with zero Electron/Chromium runtime overhead, serving a GTFO Dark Zinc installable PWA (`manifest.webmanifest`, offline Service Worker shell cache, desktop Window Controls Overlay, and scalable SVG icons) on `127.0.0.1:7480` with optional TLS 1.3.
  - Added single-server embedded mode (`dinky serve --web [--web-listen <ADDR>] [--web-tls]`) and standalone multi-server studio hub mode (`dinky web [--listen <ADDR>] [--open] [--data-dir <DIR>] [--tls-self-signed | --tls-cert <PATH> --tls-key <PATH>]` / multi-call `dinky-web`) backed by embedded `hub_state.dinky` (`0o600`), managing remote `DNKY` v2 daemons (TLS 1.3 + SHA-256 TOFU pinning) alongside direct local `.dinky` files.
  - Shipped full desktop database workbench capabilities: persistent server/database/table/view/index sidebar, multi-tab SQL worksheets with schema-aware autocomplete/snippets/history and visual `EXPLAIN` plan inspection, paginated data grid with inline row/cell editing and full-value inspector, visual table/index/foreign-key DDL designer, streaming CSV/JSON/SQL import & export, Argon2id user & privilege matrix, live `PROCESSLIST`/`KILL` + WebSocket telemetry metrics dashboard, and pure-std RFC 6762 mDNS + bounded `/24` TCP LAN server auto-discovery.
- **Standalone `dinkydb-client`, Argon2id RBAC, TLS 1.3 TOFU, mDNS & Auto-Tune (`crates/dinkydb-client`, `crates/dinkydb-server`):**
  - Extracted thin `#![forbid(unsafe_code)]` `dinkydb-client` crate for remote `DNKY` v2 + TLS 1.3 TOFU clients, added server Argon2id RBAC with per-database grants and SQL admin sugar, RFC 6762 mDNS service advertisement (`--lan-discover`), and hardware-aware `--auto-tune`.
- **Linux & Windows `dinky-web` Packaging & Shell Completions (`packaging/`, `crates/dinky-cli`):**
  - Added `dinky-web -> dinky` multi-call symlink, FreeDesktop `dinky-web.desktop` launcher + scalable `dinkydb.svg` icon (`packaging/nfpm.yaml`, `packaging/install-linux.sh`, `packaging/postinstall.sh`), Windows `dinky-web.cmd` (`dinky.exe web --open` on bare launch, pass-through with flags) shim and Start Menu shortcut (`packaging/windows/install-windows.ps1`, `packaging/windows/dinkydb-installer.iss`), and updated `dinky completions` with `web` and `dinky-web`.

## [0.4.3] - 2026-12-31

### Added
- **Multi-Call Companion Wrappers (`crates/dinky-cli`, `packaging/`):** Added 13 zero-overhead `argv[0]` multi-call companion aliases sharing the single `dinky` binary (`dinkydump`, `dinkyrestore`, `dinkybackup`, `dinkyexport`, `dinkyadmin`, `dinkycheck`, `dinkytop`, `dinkybench`, `dinkydiff`, `dinkykb`, `dinkyd`, `dinkysync`, `dinkypax`) via Unix symlinks (`nfpm.yaml`, `install-linux.sh`) and Windows `.cmd` shims (`install-windows.ps1`, `dinkydb-installer.iss`), plus updated `dinky completions` for `bash`, `zsh`, `fish`, and `powershell`.
- **Streaming `dinkydump`, `dinky export`, `dinky config`, `dinky explain`, `dinky ready`, and 100% `--ai` Parity (`crates/dinkydb-sec`, `crates/dinky-cli`):**
  - Added streaming `Blake3Hasher` to `dinkydb-sec` and rewrote `dinky dump` around a 64 KiB streaming `DumpSink` with streaming `.zst`/`.gz` compression, atomic temp-file rename, BLAKE3 receipts, `--all-databases` (`-A`), `--exclude-table`, `--where`, `--drop-table`, `--if-not-exists`, `--compress`, `--dry-run`, and single-table index/trigger preservation.
  - Added `dinky export`, `dinky config <validate|autotune|show>`, `dinky explain [--analyze]`, and `dinky ready`, and brought `init`, `backup`, `restore`, `vacuum`, `kms`, and `convert` to 100% `--ai` / `--json` parity.
- **Remote Admin DB Lifecycle/Sessions, Online Backup, `schema`, `wal dump`, and BLAKE3 `recover` (`crates/dinkydb-core`, `crates/dinkydb-server`, `crates/dinky-cli`):**
  - Added `DNKY` v2 opcodes `CreateDb` (`20`), `DropDb` (`21`), `CloneDb` (`22`), `ListSessions` (`23`), and `KillSession` (`24`) with RAII session tracking across both `dnky-v2` and `sql-v10` loops.
  - Extended `dinky admin` with `create-db`, `drop-db`, `clone-db`, `backup-db`, `queries`, and `kill`; added online remote `dinky backup -h ... -D <DB> <dst.dinky>`, `dinky schema` (AST + BLAKE3 schema fingerprint), `dinky wal dump`, and `dinky recover` (`salvage_leaf_entries` + valid WAL replay).
- **DinkyDB-Native CLI Suite (`crates/dinkydb-pax`, `crates/dinkydb-sync`, `crates/dinky-cli`):**
  - Added persistent `BranchStore::save_to_engine` / `load_from_engine` (`_dinky_branch_meta` + `_dinky_branch_chunks`) and `PaxTableSegment::to_bytes` / `from_bytes` / `columns`.
  - Added `dinky patch <create|inspect|apply>` (`DKPATCH1`), `dinky sync` (`dinkysync`), `dinky pax <compact|inspect>` (`dinkypax`), `dinky branch <list|commit|create|log|diff|checkout|merge>`, `dinky search` (BM25/Vamana/Hybrid RRF), `dinky index <list|stats|rebuild>`, `dinky live <list|inspect|query>`, `dinky json <schema|stats>`, and `dinky migrate <status|up|verify>` (`_dinky_migrations` with BLAKE3 checksums).
- **Agent-Readable `--ai` Output (`crates/dinky-shell`, `crates/dinky-client`, `crates/dinky-cli`):** Added GTFO Agent-Readable CLI Output Standard v1.0 (`--ai` and `--top <N>`, default `25`, `0` = all) across `dinky` and `dinky-client` (`--format ai` / `--ai`), emitting `@<tool>` summary scalars, schema-once `#section[shown/total]` TSV tables, single-line ANSI-free sanitized cells with 60/40 middle truncation, `> omitted=` receipts, affirmative 1-line empty receipts, and `!err <tool>:` stderr diagnostics.
- **Cross-Platform Interactive Shell (`crates/dinky-shell`, `crates/dinky-client`):** Added `#![forbid(unsafe_code)]` VT100/ANSI SQL REPL core (`dinky-shell`) with runtime `gtfo-hw` SIMD cell sanitization, `gtfo-sec` secret scrubbing, `dinkydb-sql` syntax highlighting/Tab completion, native `_dinky_catalog` `describe_table()`, and TOML v1.1 profiles (`config/dinky-client.example.toml`).
- **4-Layer Docs, Wiki, Offline `dinky docs`, and Stdio `dinky mcp` (`docs/`):** Added 15 operator Wiki pages in `docs/wiki/` (including `Companion-Wrappers`, `Dump-Restore-and-Export`, and `Sync-Branching-and-HTAP-Tools`), full reference docs (`docs/reference/`), and synchronized embedded AI doc indexes (`docs/ai/`, 16 topics, 555 items).
- **Parameterized C ABI / PHP FFI & Multi-Arch Linux Packaging (`crates/dinkydb-ffi`, `packaging/`, `scripts/build_packages.sh`):**
  - Exported `dinky_exec_params_json()` in `dinkydb-ffi` (`libdinkydb_ffi.so`, `dinkydb.h`, and `DinkyDb::execParams()` in `bindings/php/DinkyDb.php`) binding typed JSON parameter arrays (`null`, bool, int, float, string, `{"blob_b64":"..."}`) directly via `QueryEngine::execute_sql_with_params()` with zero SQL string interpolation, and added `affected` + `last_auto_id` fields to the JSON execution envelope.
  - Updated `packaging/nfpm.yaml` and `packaging/postinstall.sh` to ship `/usr/lib/<multiarch>/libdinkydb_ffi.so` + `/usr/include/dinkydb.h`, run `ldconfig`, and clean up stale unmanaged `/usr/local/bin/dinky` binaries/symlinks on upgrade; added `php8.5-dinkydb` packaging (`packaging/nfpm-php85.yaml`, `packaging/dinkydb.ini`, `packaging/postinstall-php85.sh`, `packaging/preremove-php85.sh`) and `scripts/build_packages.sh` for `arm64` + `amd64` `.deb`/`.rpm` builds with `dist/packages/SHA256SUMS`.
- **Linux & Windows Packaging (`packaging/`):** Added `nfpm` `.deb`/`.rpm` manifests (`nfpm.yaml`, `nfpm-client.yaml`), hardened `dinkydb.service`, `install-linux.sh`, `packaging/windows/install-windows.ps1`, and Inno Setup `dinkydb-installer.iss`.

### Changed
- **Clean-Room Naming & Consistency Audit:** Renamed opt-in `legacy-sqlite-import` → `legacy-file-import` (`legacy_file_import.rs`, `convert_from_legacy_file` / `convert_to_legacy_file`, `MigrationReport::source_bytes`), unified native `DNKY` v2 `last_insert_id` → `last_auto_id`, renamed internal `dinkydb-exec` `*_rowids` helpers to `*_seq_ids` (preserving on-disk `_dinky_catalog` keys), removed dead `"pragma"` keyword highlighting and `Conflicts=mariadb.service mysql.service` from `dinkydb.service`, neutralized stray vendor comments, and added an automated clean-room naming check to `TODO.md`.

## [0.4.2] - 2026-12-29

### Added
- **Native Rust Zend PHP 8.5 NTS Extension (`crates/dinkydb-wire-client` + `crates/dinkydb-php` → `dinkydb.so`):**
  - Clean-room, 100% original `DinkyDb\*` PHP 8.5 (`API20250925,NTS`) object model (`DinkyDb\Client`, `Plan`, `Cursor`, `WriteReceipt`, `WorkerStats`, `Vector`, `Decimal`, `JsonDoc`, `Isolation`, `RowShape`, and typed `Error` subclasses) with zero `PDO`, `mysqlnd`, `mysqli`, or `libsqlite3` naming or dependencies.
  - `#![forbid(unsafe_code)]` worker session engine (`dinkydb-wire-client`) featuring a 256-slot `gtfo-math` `CountMinSketch` W-TinyLFU prepared-plan admission cache (`99.8%` hit rate), `BinaryFuse8` negative key lookup filters, `SplitMix64` decorrelated full-jitter MVCC conflict retries, `gtfo-net` outbound CIDR SSRF confinement (`17 ns/op`), `gtfo-sec` constant-time `BLAKE3` frame authentication & path confinement, `jarrah-json` SIMD RFC 6901 Pointer / RFC 9535 JSONPath / RFC 8785 JCS evaluation, and `OnlineStats` + `Log2Histogram` worker telemetry.
  - Shape-Cloned Zend `HashTable` row builder (`ShapeTemplate`), refcounted dictionary `zend_string` deduplication across `ColumnarMorsel` batches (`42.2%` lower PHP RAM on 1,000-row scans), Linux `memfd_create` + `F_ADD_SEALS` (`F_SEAL_WRITE`) + `SCM_RIGHTS` read-only `mmap` zero-copy bulk pages (`>= 64 KiB`), `std::panic::catch_unwind` FFI guards, and deterministic `RSHUTDOWN` uncommitted-transaction rollback (`Opcode::ResetSession`).
- **Fast-Path `DNKY` v2 Opcodes, Columnar Morsels, Bomb-Capped LZ4, & `--no-legacy-wire` (`dinkydb-server`, `dinky-cli`):**
  - Added `Opcode::QueryScalar` (`17`), `Opcode::ExecMorsel` (`18`, `ColumnarMorsel` with `AllNull`, `Int64`, `Float64`, `Bool`, `DictText` `<= 256` dictionary lanes, and `Cells`), `Opcode::ResetSession` (`19`), bomb-capped `FRAME_FLAG_LZ4` adaptive compression, `[SQLSTATE:<code>]` typed RPC error tags, RPC parameter-hint coercion, and `dinky serve --no-legacy-wire` retiring legacy v10 wire listeners in favor of 100% pure `DNKY` v2.

## [0.4.1] - 2026-12-29

### Added
- **Native `DNKY` v2 Multi-Database Typed SQL Wire & `DinkyPool` (`dinkydb-server`, `dinky-cli`):**
  - Extended `DNKY` BLAKE3-authenticated binary RPC (`crates/dinkydb-server/src/protocol.rs`, `wire_sql.rs`, `client.rs`) with typed multi-database SQL and fleet telemetry opcodes (`SelectDb`, `QuerySql`, `PrepareSql`, `ExecPrepared`, `CloseStmt`, `ListDatabases`, `ServerStatus`) sharing `DinkySqlServer`'s server-wide `FrameBudget`, per-DB `SharedCatalog`, and background WAL auto-checkpointer over `/run/dinkydb/dinkydb-rpc.sock` (`0o660`) and `127.0.0.1:3466`.
  - Added `DinkyPool`, `PooledDinkyClient`, `SqlRow` / `SqlRows` typed extractors, `ToDinkyParam`, and `dinky_params!` so Rust daemons and CLIs talk directly to `dinkydb.service` with zero 3rd-party `mysql` / `rusqlite` wire dependencies.
- **Selective Projected Row Decoder (`dinkydb_core::decode_row_projected`):** Skips unprojected `Text` (`LONGTEXT`) and `Blob` columns in `O(1)` via 4-byte length headers without heap allocation or UTF-8 validation.

### Fixed / Performance
- **Streaming 1024-Row `SeqScan` & Bounded Top-K `ORDER BY ... LIMIT` (`204.3 MiB` → `49.59 MiB` RSS, `0` Swap):**
  - Added stateless leaf-by-leaf chunked cursors (`BTree::scan_range_chunk` and `Transaction::scan_range_chunk`) that cap `BlobExtent` materialization to the chunk boundary, merge MVCC overlays and transaction `write_set` mutations per window, and skip completely tombstoned chunks without swizzled cache pollution.
  - Refactored `PhysicalPlan::SeqScan`, single-table `UPDATE`/`DELETE` scans, `LIMIT` pushdown, and `ORDER BY ... LIMIT k` (`<= 16,384` rows) in `dinkydb-exec` to stream 1024-row batches under a single consistent MVCC snapshot, cutting live `LONGTEXT` scan footprint on ARM64 from `158.9 MiB` RSS + `45.4 MiB` Swap down to **`49.59 MiB` RSS (`0` Swap)**.

## [0.4.0] - 2026-12-29

### Changed (Breaking Pre-1.0 Architecture & Brand Milestone)
- **Unified `dinky serve` Multi-DB SQL Daemon & Full Brand Ownership (`dinkydb-server`, `dinky-cli`):**
  - Replaced `dinky serve-mysql` with `dinky serve` (`--data-dir`, `--socket`, `--tcp`, `--buffer-pool-mib 64`, `--max-connections 64`, `--password`, `--password-file`, `--config`; moved single-file KV RPC to `dinky serve-rpc`) and moved default TCP port to `DEFAULT_DINKY_PORT = 3465`.
  - Renamed `mysql_wire` → `wire_sql` (`DinkySqlServer`, `SqlServerConfig`, `WireError`, `WIRE_TYPE_*`, `DINKY_WIRE_HANDSHAKE_VERSION`) and scrubbed borrowed external engine/academic branding (`Mysql*`, `Sqlite*`, `WiscKey` → `BlobExtent`, `[LiveView DBSP]` → `[LiveView]`, `Cascades`, `Hermitage`, `InnoDB`) across core, SQL, optimizer, and server crates.
  - Dropped default `rusqlite` / C `libsqlite3` linkage from `dinkydb-server` (`default = []`), gating one-shot legacy migration helpers behind opt-in `--features legacy-sqlite-import` and `--features legacy-wire-import` so `/usr/local/bin/dinky` is 100% pure Rust.

### Fixed
- **Multi-Database Concurrent Daemon OOM (`5.32 GiB` → `72.66 MiB` Peak `VmHWM`, `73.2×` Reduction):**
  - **Shared Per-DB Catalog & `O(log N)` Rowid Recovery (`dinkydb-exec`, `dinkydb-core`, `dinkydb`):** Eliminated per-connection full-database table scans in `recover_from_catalog()`. `Database` now recovers `SharedCatalog` once per `.dinky` file using zero-allocation ephemeral `BTree::rightmost_key` / `StorageEngine::max_key` probes (`O(tables * log N)`) and persisted `_dinky_stats`, while each client connection allocates a `< 1 KiB` session wrapper (`3.03 ms` 32-client warm handshake). Eliminated per-insert `_dinky_catalog` `rowid:` writes on integer-PK tables while preserving high-water `AUTO_INCREMENT` floors across `DELETE` + reopen.
  - **Server-Wide Shared `FrameBudget` & Global Swizzled-Node Cap (`dinkydb-io`, `dinkydb-core`, `dinkydb-server`):** Partitioned `--buffer-pool-mib` across both raw page frames and decoded swizzled B+Tree nodes (`FrameBudget::with_limits` + `SwizzledNodeCache` round-robin eviction of clean `LeafNode`s and `InnerNode`s), added unpinned/transient scan bypasses + zero-copy `scan_range_at` fast paths when MVCC overlays are empty, tuned Linux glibc `MALLOC_ARENA_MAX` to 1 arena per core on `dinky serve`, and capped worker thread stacks to `512 KiB`.
  - **Background Auto-Checkpoint & Connection Admission Cap (`dinkydb-server::wire_sql`):** Added background WAL/overlay checkpointing (`4 MiB` WAL threshold / `30s` max dirty age), atomic `--max-connections` admission guard (wire error `1040`), `SHOW [GLOBAL] STATUS` / `SHOW VARIABLES` server telemetry, and scoped `INFORMATION_SCHEMA` schema filtering.

### Added
- **Online Snapshot Backup CLI (`dinky backup <src.dinky> <dst.dinky>`):** Consistent read-only MVCC SI snapshot exporter writing 92%-packed B+Trees atomically via temp file + rename.
- **Fleet Daemon Benchmark (`server-fleet-bench`) & Native PHP 8.5 Extension Spec ([`docs/php-extension.md`](docs/php-extension.md)):** Added isolated 9-DB / 592-B+Tree / 32-client daemon benchmark enforcing `VmHWM < 96.0 MiB` on ARM64 Cortex-A76 (`72.66 MiB` measured) and documented the `dinkydb.so` (`DinkyDb\*`) native Rust Zend PHP 8.5 extension architecture.

## [0.3.10] - 2026-12-29

### Fixed
- **MariaDB/MySQL `VECTOR(dim)` & `BIT` Conversion (`dinkydb-server::mysql_convert`):** Mapped MariaDB 11.7+/MySQL 9+ `VECTOR(dim)` columns to native `DataType::Vector(dim)` (with raw `DataType::Blob` fallback for bare `VECTOR` and additional spatial types `MULTIPOINT`/`MULTILINESTRING`/`MULTIPOLYGON`/`GEOMETRYCOLLECTION`) and routed `DataType::Vector(dim)` directly to packed little-endian `f32` `Value::Blob` (`dim * 4` bytes) instead of decoding raw vector bytes as UTF-8 text. Also moved `BIT` raw big-endian byte decoding ahead of UTF-8 text parsing in `DataType::Int` so high-bit bytes (`>= 0x80`) and ASCII digits (`0x31`) decode accurately.
- **Multi-Page Table Catalog Overflow (`dinkydb-core::mvcc`):** Updated `StorageEngine` catalog persistence (`checkpoint()`, `bulk_load_sorted()`, `vacuum()`, `open()`, and `open_read_only()`) to keep single-page `RowBTreeLeaf` catalogs backward-compatible when they fit in one page, and spill seamlessly into a BLAKE3-verified `PageKind::BlobExtent` linked chain (`[next_pid: u64][chunk...]`) when a database's table + secondary index catalog exceeds one page (fixing `PageSizeMismatch` during `checkpoint()` on large schemas with 360+ tables and 800+ secondary indexes).

## [0.3.9] - 2026-12-28

### Added
- **Two-Phase Crash-Safe `VACUUM [INTO 'path']` (`dinkydb-io`, `dinkydb-core`, `dinkydb-exec`):** Added `StorageIo::truncate_pages` (implemented for `PosixFileIo`, `IoUringFileIo`, `EncryptedStorageIo`, and `SimStorageIo`), `BufferPool::reset_for_vacuum`, and `StorageEngine::vacuum()` rewriting 92%-packed B+Trees above the live epoch before switching the superblock and truncating trailing unused pages. Added `VACUUM INTO 'path'` for standalone compacted snapshots (rejecting active transactions, existing targets, and `set_allow_attach(false)`).
- **Persistent `ANALYZE [table]` & `_dinky_stats` (`dinkydb-exec`):** Added `ColumnStats` (`null_count`, `ndv`, `min_val`, `max_val`) persisted inside reserved internal table `_dinky_stats`, automatically merged on reopen in `recover_from_catalog`, and integrated into optimizer selectivity estimation (`IS NULL`/`IS NOT NULL`, min/max equality pruning, and linear numeric range interpolation for `BETWEEN`/`<`/`<=`/`>`/`>=`).
- **Spill-Safe External Merge Sort & Grace Hash Join (`dinkydb-exec::spill`):** Added `#![forbid(unsafe_code)]` self-cleaning temp spill files, `external_merge_sort` (K-way min-heap merge), and `grace_hash_join` (BLAKE3-partitioned build/probe buckets with NULL-key and `FULL OUTER JOIN` parity), configurable via `QueryEngine::set_work_mem_bytes()` or `ALTER DATABASE SET work_mem_bytes = ...` with telemetry via `QueryEngine::spill_stats()`.
- **Expanded Crash DST & SQLite Differential Fuzz Oracle (`dinkydb`):** Added `dst_sql_ddl_dml_vacuum_and_power_cuts` (32 seeds × 40 SQL steps with `VACUUM`, `SAVEPOINT`, `DECIMAL`, `NOCASE` index, torn WAL tail, and power cuts), `dst_bitrot_and_misdirect_detection` (BLAKE3 bitrot & misdirected-write proof), and `sqlite_diff_fuzz` (64 seeds × 17 randomized queries × normal & forced-spill modes verified against bundled SQLite).

### Fixed
- **Correlated Subquery Projection Pruning (`dinkydb-exec::optimizer`):** Disabled projection pruning when a `WHERE` filter or projection expression contains a subquery (`EXISTS`/`IN`/`scalar`), fixing a bug caught by `sqlite_diff_fuzz` where correlated outer columns (e.g., `t1.grp`) were pruned prior to subquery evaluation.

## [0.3.8] - 2026-12-28

### Added
- **Full SQL Window Functions & Frames (`dinkydb-sql`, `dinkydb-exec`):** Added `LAG`/`LEAD` (with optional offset and default), `FIRST_VALUE`/`LAST_VALUE`/`NTH_VALUE`, `NTILE`, `PERCENT_RANK`, and `CUME_DIST`, plus full `ROWS`, `RANGE`, and `GROUPS` frame evaluation (`UNBOUNDED PRECEDING`, `n PRECEDING`, `CURRENT ROW`, `n FOLLOWING`, `UNBOUNDED FOLLOWING`) with peer-group awareness and `DESC` sign reversal.
- **Collations & Opt-In ICU4X Locales (`dinkydb-exec::collation`, `--features locale-icu`):** Added built-in `BINARY`, `NOCASE`, `RTRIM`, and `UNICODE` collations, `QueryEngine::register_collation()` for custom thread-safe comparators, column-default and `ORDER BY`/expression `COLLATE` propagation, normalized B+Tree secondary index keys & lookups (with automatic fallback for non-normalizable collations and non-`BINARY` text primary keys), and optional pure-Rust ICU4X BCP-47 locale collation (`icu_collator = "2.4.1"`, kept off by default to avoid bundling locale tables).
- **Session-Local `CREATE [TEMP|TEMPORARY] TABLE|VIEW`:** Added in-memory `temp_catalog`/`temp_rows`/`temp_rowids` storage that shadows `main` tables/views, supports `BEGIN`/`SAVEPOINT`/`ROLLBACK`, never writes to `_dinky_catalog`, and vanishes cleanly on close/reopen.
- **Multi-Database `ATTACH` / `DETACH` (`dinkydb-sql`, `dinkydb-exec`, `dinkydb-server`):** Added `ATTACH [DATABASE] <path> AS <alias>` and `DETACH [DATABASE] <alias>` with cross-database `SELECT`/`JOIN`, delegated single-table `INSERT`/`UPDATE`/`DELETE` (including `INSERT INTO <alias>.<tbl> SELECT ... FROM main.<src>`), clean WAL checkpoint on `DETACH`, and `QueryEngine::set_allow_attach(false)` enforced across `dinky serve-mysql`.

## [0.3.7] - 2026-12-28

### Added
- **Exact Fixed-Point `DECIMAL(p,s)` (`Value::Decimal(i128, u8)`, tag `10`):** Added scale-safe `i128` fixed-point storage, parsing, formatting, rescaling, overflow checks, exact arithmetic (`+`/`-`/`*`/`/`/`%`/unary `-`/`ABS`/`ROUND`), `SUM`/`AVG`/`MIN`/`MAX` aggregates (SQL + DBSP live views), `CAST(... AS DECIMAL(p,s))`, scale-invariant 32-byte order-preserving B+Tree secondary index keys (`0x0A`), canonical `GROUP BY`/hash-join equality (`1.0 == 1.00`), lossless PAX compaction (`ColumnType::Decimal = 9`), FFI JSON formatting, and MySQL wire `MYSQL_TYPE_NEWDECIMAL` (`0xF6`) + `mysql_convert` support.
- **Pessimistic Row Locking (`SELECT ... FOR UPDATE | FOR SHARE [NOWAIT | SKIP LOCKED]`):** Added shared `StorageEngine` row-lock table with `Shared`/`Exclusive` modes, re-entrant upgrade, `Wait(timeout)` / `NoWait` / `SkipLocked`, automatic unlock on `commit()`/`rollback()`/`Drop`, lock-first `OFFSET`/`LIMIT` evaluation, and read-committed row refresh after blocking waits.
- **Foreign Key `ON UPDATE` Actions & `DEFERRABLE INITIALLY DEFERRED`:** Implemented `ON UPDATE CASCADE` (recursive up to depth 16 with secondary index maintenance), `ON UPDATE SET NULL` (nullable enforcement), `ON UPDATE RESTRICT`/`NO ACTION`, `[NOT] DEFERRABLE [INITIALLY DEFERRED | IMMEDIATE]` DDL persistence in `_dinky_catalog`, `SET CONSTRAINTS ALL DEFERRED | IMMEDIATE`, savepoint-safe queued checks, and commit-time validation for cyclic foreign key graphs.

## [0.3.6] - 2026-12-28

### Added
- **Cross-OS `dinkydb-io` Positioned File Shim (`crates/dinkydb-io/src/lib.rs`):** Replaced direct Unix-only `FileExt` imports with zero-`unsafe` `#[cfg(unix)]` / `#[cfg(windows)]` `read_at_portable` and `write_all_at_portable` helpers so `dinkydb-io` supports both POSIX `pread`/`pwrite` and Windows `seek_read`/`seek_write`.
- **Markdown Knowledge-Base Index Engine (`dinky kb`, `crates/dinky-cli/src/kb.rs`):** Added `#![forbid(unsafe_code)]` persistent `.dinky` KB engine (`EdgeFlash`, 8 MiB pool, `CheckpointSync`) with `kb_docs`, `kb_sections`, `kb_tags`, and `kb_cats` tables, fast `(mtime_secs, file_len)` + `gtfo_sec::blake3_bytes` incremental sync & prune (checkpointing only on changes), inverted tag/category/OS intersection, and `dinkydb_search::Bm25Index` Block-Max WAND search (`index`, `search`, `tags`, `peek`, `get [--section|--full]`, `refs`, `stale`, `status`).

## [0.3.5] - 2026-12-28

### Added
- **MariaDB/MySQL SQL Dialect Parity (`dinkydb-sql`, `dinkydb-exec`):**
  - DDL & types: `AUTO_INCREMENT` backed by durable `next_rowids` in `_dinky_catalog` + `LAST_INSERT_ID()`, `ENUM(...)` lowered to `TEXT` + implicit `CHECK`, InnoDB type/modifier aliases (`TINYINT`/`SMALLINT`/`MEDIUMINT`/`BIGINT`/`DOUBLE`/`DECIMAL`/`VARCHAR`/`LONGTEXT`/`LONGBLOB`/`DATETIME`/`JSON`, `CHARACTER SET`/`COLLATE`/`COMMENT`/`ENGINE`, inline `KEY`/`UNIQUE KEY`, backtick identifiers), persistent `ALTER TABLE` (`ADD`/`DROP`/`RENAME COLUMN`, `RENAME TO`, `ADD`/`DROP INDEX`), and transactional `FOREIGN KEY` enforcement with `RESTRICT`/`NO ACTION`/`ON DELETE CASCADE` (depth cap 16)/`ON DELETE SET NULL`.
  - DML & queries: `INSERT IGNORE`, `INSERT ... ON DUPLICATE KEY UPDATE` (`VALUES(col)` rewrite), `UPDATE ... JOIN`, `DELETE ... [ORDER BY ...] LIMIT n`, `UNION`/`UNION ALL`, correlated `EXISTS`/`NOT EXISTS`/`[NOT] IN (SELECT ...)`, MySQL `LIMIT offset, count`, `GROUP_CONCAT`, `NOW`/`UTC_TIMESTAMP`/`CURRENT_TIMESTAMP`/`UNIX_TIMESTAMP`/`FROM_UNIXTIME`, `DATE_ADD`/`DATE_SUB`/`INTERVAL`, `IF`/`IFNULL`/string/JSON helpers, `ROW_NUMBER() OVER (...)`, `VEC_FromText`/`VEC_DISTANCE_COSINE` (pushed down to `VamanaIndexScan`), and `MATCH ... AGAINST` (pushed down to `Bm25IndexScan`).
- **Offline MariaDB/MySQL → `.dinky` Converter (`dinkydb-server::mysql_convert`, `dinky convert --from-mysql`):**
  - Pure-Rust `#![forbid(unsafe_code)]` read-only MySQL v10 client (Unix socket & TCP, `mysql_native_password` + `unix_socket`/blank auth, checked `lenenc` bounds, bounded MVCC batches, `_dinky_catalog` `rowid` sync, exact per-table `COUNT(*)` parity verification) and CLI subcommand.
  - Added virtual `INFORMATION_SCHEMA.{TABLES,COLUMNS}`, `SHOW COLUMNS`/`DESCRIBE`, and `ALTER TABLE` `schema_epoch` sync in `dinkydb-server::mysql_wire` (verified live E2E against isolated `mariadbd` + `/usr/bin/mariadb` CLI).

### Fixed
- **Zero-Alloc UTF-8-Safe `INFORMATION_SCHEMA` Rewriting (`dinkydb-server::mysql_wire`):** Replaced per-byte `to_ascii_lowercase()` slicing in `rewrite_info_schema_ref` with `O(N)` zero-alloc `eq_ignore_ascii_case` + `is_char_boundary` checks across all 4 backtick quoting variants, eliminating multi-byte UTF-8 char-boundary panics outside quotes.

### Verified
- `cargo fmt --all -- --check`, `cargo clippy --workspace --all-features --all-targets -- -D warnings` (0 warnings), `cargo test --workspace --all-features --release` (**132/132 passed**), and `dobber dir --no-banner` (0 leaks).

## [0.3.4] - 2026-12-28

### Added
- **Clean-Room MySQL v10 Wire Protocol Server (`dinkydb-server::mysql_wire`, `dinky serve-mysql`):**
  - Implemented `#![forbid(unsafe_code)]` multi-database MySQL v10 wire server over Unix domain socket (`0660`) and optional loopback TCP with strict identifier confinement, `HandshakeV10` (`mysql_native_password` + constant-time `gtfo_sec::ct_eq_str` auth), `COM_PING`, `COM_QUIT`, `COM_INIT_DB` (`USE <db>`), `COM_QUERY` (stateful MVCC `BEGIN`/`COMMIT`/`ROLLBACK`/`SAVEPOINT`, `LAST_INSERT_ID()`, `SHOW DATABASES`, `SHOW TABLES`), and binary prepared statements (`COM_STMT_PREPARE`, `COM_STMT_EXECUTE`, `COM_STMT_SEND_LONG_DATA` with bounds caps, `COM_STMT_CLOSE`, `COM_STMT_RESET`).
  - Added `dinky serve-mysql --data-dir <DIR> [--socket <PATH>] [--tcp <HOST:PORT>] [--password <PW>]` CLI subcommand in `dinky-cli`.
  - Verified end-to-end (`9/9` `--release` tests, `0` clippy warnings, `0` leaks) against both real `/usr/bin/mariadb` CLI and real PHP `PDO("mysql:unix_socket=...")` clients over Unix socket.

## [0.3.3] - 2026-12-28

### Added
- **Configurable 2-Slot Envelope KMS & Pure-Rust Linux TPM 2.0 (`dinkydb-core`, `dinkydb-sync`, `dinkydb`, `dinkydb-ffi`):**
  - Added `EncryptionConfig` (`[encryption]` in TOML) with `Tpm2Mode::{Auto, Required, Off}`, PCR `0..=23` validation, `systemd_cred_name`, `key_file`, and `recovery_slot`.
  - Implemented `#![forbid(unsafe_code)]` TCG TPM 2.0 wire marshaller (`dinkydb-sync::tpm2`) over persistent `/dev/tpmrm0` `LinuxTpm2Transport` (with `PolicyPCR` sealing, transient handle flushing, and wire-accurate `MockTpm2Transport`) plus `"DKMS"` v1 2-slot `KeyEnvelope` (`0600` atomic write, trailing constant-time BLAKE3 tag, `KeyResolver` priority chain, and memory-hard Slot 1 recovery passphrase fallback).
  - Added `Database::open_encrypted_with_key`, `Database::open_with_kms`, `Database::open_encrypted`, crash-safe atomic `rekey_database` / `rekey_encrypted_file`, panic-safe C ABI `dinky_open_encrypted` / `dinky_rekey`, Android JNI `nativeOpenEncrypted` / `nativeRekey`, Kotlin `DinkyDb.openEncrypted` / `rekey`, and PHP FFI bindings with explicit DEK & plaintext buffer zeroization.
- **Persistent SQL Catalog, B+Tree Secondary Indexes & Native Vector/BM25 Pushdown (`dinkydb-sql`, `dinkydb-exec`):**
  - Persists tables, virtual tables, indexes, views, triggers, and `next_rowid` durably in `"_dinky_catalog"` with strictly read-only recovery on `QueryEngine::new()` (safe on `open_read_only` mounts).
  - Added `CREATE [UNIQUE] INDEX ... ON t (cols) [USING btree|vamana|bm25] [WHERE ...]` and `DROP INDEX [IF EXISTS]`, order-preserving prefix-free binary index keys (`ASC`/`DESC`, multi-NULL SQL uniqueness), transactional maintenance across `INSERT`/`UPSERT`/`UPDATE`/`DELETE`/`SAVEPOINT`/`ROLLBACK`, and `EXPLAIN [IndexScan]` / `[VamanaIndexScan]` / `[Bm25IndexScan]` optimizer pushdown.

### Changed
- **Bounded Clean-Leaf B+Tree Unswizzling (`dinkydb-core::btree`):** Caps swizzled `CachedNode` entries at `(capacity_pages / 8).clamp(64, 4096)` using lock-free `AtomicU64` access recency, `Weak` AHI pointers, and ~20% batch eviction of clean non-root leaves (never evicting `dirty` nodes before `flush_dirty()` or `root_page`, invalidating evicted leaf epochs under write lock before unswizzling) — cutting 100k-row cold-reopen steady-state RAM from `31.54 MiB` to **`16.35–17.60 MiB`** (`-44%` to `-47%` RSS; see `BENCHMARKS.md`).

### Fixed
- **FastLanes Delta Point-Read Tile Indexing (`dinkydb-json::codec`):** Fixed `adaptive_int_get` for `AdaptiveIntBlock::FastLanesDelta` to pass the full `b.len - 1` delta count to `fastlanes_get_u64` instead of `idx`, preserving 1024-element FastLanes tile transposition when `b.len - 1 >= 1024 && idx < 1024`.

## [0.3.2] - 2026-12-28

### Added
- **Strict Read-Only Snapshot Opens (`Database::open_read_only`, `PosixFileIo::open_read_only`, `PosixWalIo::open_read_only`):** Opens `.dinky` + sibling `.wal` with pure `O_RDONLY` (zero write/create/truncate syscalls), replaying committed WAL frames strictly in memory so sandboxed readers on read-only mounts (`ReadOnlyPaths=`, `0440`) can safely inspect live databases alongside an active writer.
- **Isolated 3-Way RAM & CPU Benchmark (`dinkydb-bench::ram-cpu-bench`):** Separate-process Linux `/proc` (`VmRSS`/`VmHWM`/`PSS`) and nanosecond `/proc/<pid>/task/*/schedstat` CPU comparison against `SQLite 3.55.0` and isolated `MariaDB/MySQL 11.8.6` InnoDB (`BENCHMARKS.md`).

## [0.3.1] - 2026-12-28

### Added
- **C ABI, PHP 8.2+ FFI & Android JNI (`crates/dinkydb-ffi`):** Panic-safe (`catch_unwind`) C ABI (`libdinkydb_ffi.so`, `1.8 MB` stripped release), self-contained C99 header (`include/dinkydb.h`), thread-safe opaque `DinkyHandle`, thread-local `dinky_last_error()`, PHP 8.2+ FFI wrapper (`bindings/php/DinkyDb.php`), Kotlin wrapper (`bindings/kotlin/DinkyDb.kt`), and optional Android JNI bridge (`--features jni`, 5 native entrypoints).
- **Parallel Vamana Graph Builder (`dinkydb-search`):** Pure `std::thread::scope` (`#![forbid(unsafe_code)]`) mini-batch wave builder (`VamanaIndex::insert_batch_parallel`, `HybridIndex::insert_docs_parallel`) with epoch-stamped `SearchScratch` reuse and batched reverse-edge pruning — cutting 1,500-doc 64-dim build time on ARM64 from `923.90 ms` to **`78.65 ms`** (**`11.75×` faster**) while preserving **`100%` recall@10** at `rf=8`.
- **Native Multi-Modal SQL Operators & Functions (`dinkydb-sql`, `dinkydb-exec`):** Added JSONB operators (`->`, `->>`, `@>`) and `json_extract` / `json_valid` via `jarrah-json`, vector similarity functions (`vec_cosine`, `vec_l2`, `vec_l2_sq`, `vec_dot`, `vec_dims`) over packed `BLOB` and `'[...]'` text vectors, and `bm25_match(text, query)` lexical scoring composable across `SELECT`, `WHERE`, `ORDER BY`, and hybrid weighted queries.
- **Public Sketch/Filter Re-Exports (`dinkydb`):** Re-exported `HyperLogLog`, `CountMinSketch`, `BinaryFuse8`, `GrafiteFilter`, `MementoFilter`, `PgmIndex`, and `RadixSpline` directly from the facade crate.

### Fixed
- **MVCC Read-Your-Own-Writes Linearizability Under Group Commit (`dinkydb-core::mvcc`):** Added a `Condvar` publish barrier so out-of-order group-commit followers wait for contiguous `visible_ts >= commit_ts` before `Transaction::commit()` returns, eliminating stale read-after-write races under high multi-client concurrency (verified across 5 consecutive 4-client Unix-socket RPC stress runs).
- **Full-Stack Verification:** `91/91` workspace tests passing in `--all-features --release` across all 15 crates with 0 clippy warnings and 0 gitleaks findings.

## [0.3.0] - 2026-12-28

### Added
- **Native Hybrid Search (`dinkydb-search`):** `#![forbid(unsafe_code)]` RaBitQ 1-bit quantized vector search (3-round Rademacher + normalized FWHT rotation, 4-bit query bit-planes + popcount) over a single-layer Vamana graph with `RobustPrune`, tombstone compaction, and `DVAM` binary persistence (`100%` recall@10 at `rf=8`, `64.7 us/query`), paired with rank-exact Block-Max WAND BM25 (`72.1 us/query`) and Reciprocal Rank Fusion (`HybridIndex`, `184.3 us/query`).
- **Auto-Shredded Subcolumnar JSONB (`dinkydb-json`):** Strict RFC 8259 parsing via `jarrah-json` with automatic schema inference promoting frequent typed JSON paths into `sqwsh::columnar` (`FastLanes`, `ALP`, `DICT-FSST+`, `RoaringBitmap`) subcolumns (`10.76×`–`15.40×` compression on 10k telemetry docs) and pushed-down `eq`, `range`, `LIKE`, and `@>` containment filters (`47–519 us`).
- **BLAKE3 Prolly Sync & Per-Page AEAD (`dinkydb-sync`):** Insertion-order-independent content-addressed `ProllyTree` delivering `27.0 us` `O(diff)` sync (`98.40%` entries skipped on 10k keys with 1% edit), Git-like `BranchStore` (`branch`, `checkout`, `commit`, `time-travel`, 3-way `merge` with conflict detection), and transparent `EncryptedStorageIo` / `EncryptedWalIo` wrappers using `gtfo-sec` XChaCha20-Poly1305 + HKDF-SHA256 (`204.7 MiB/s` seal, `242.2 MiB/s` open, anti-transplant `page_id` AAD, online `rekey_database`).
- **Linux `io_uring` `O_DIRECT` & Bottom-Up Bulk Load (`dinkydb-io`, `dinkydb-core`):** Optional `io-uring` feature (`#[allow(unsafe_code)]` strictly isolated to `crates/dinkydb-io/src/uring.rs` with audited `// SAFETY:` comments, `SQPOLL` off, 4 KiB-aligned `AlignedBuf`, `open_best_io` POSIX fallback, 64-page `read_pages_batch` at `652.5 MiB/s`) plus 92%-packed bottom-up `BTree::bulk_load_sorted` / `Database::bulk_insert_table` (`7.23 ms` / `2.77M rows/s` for 20k rows — `2.05×` faster than SQLite `3.55.0`).
- **Generated Columns, Triggers & Spatial R-Tree (`dinkydb-sql`, `dinkydb-exec`):** `GENERATED ALWAYS AS (...) [STORED|VIRTUAL]`, `CREATE/DROP TRIGGER` (`BEFORE`/`AFTER` `INSERT`/`UPDATE`/`DELETE` with `WHEN`, `NEW`/`OLD`, and `MAX_TRIGGER_DEPTH = 16` guard), and N-dimensional quadratic-split `RTreeIndex` (`CREATE VIRTUAL TABLE ... USING rtree`, `EXPLAIN [RTreeOverlap]` pushdown, `2.3 us` overlap, `6.3 us` 10-NN on 5,000 boxes).
- **Zero-Alloc Packed-Tile PAX `LIKE` Scan:** Paired with `sqwsh::columnar` zero-alloc FastLanes scanning, cutting 50k PAX `LIKE '%.ads.%'` latency from `13.60 ms` to **`1.51 ms`** (`6.13×` faster than SQLite `3.55.0`).
- **Full-Stack Verification:** 80/80 workspace tests passing in `--all-features --release` across all 14 crates with 0 clippy warnings and 0 gitleaks findings.

## [0.2.0] - 2026-12-28

### Added
- **Cold PAX Columnar Storage (`dinkydb-pax`):** 1024-row PAX segments built directly on `sqwsh::columnar` (`FastLanes`, `LeCo`, `ALP`/`ALPRD`, `DICT-FSST+`, `RoaringBitmap` NULL masks), `BrinIndex` min/max block zone maps, `gtfo-math` `GrafiteFilter` range filters, `PgmIndex`/`RadixSpline` cold learned indexes, `BufferPool` `PageKind::PaxColumnar` persistence, and `compact_table_to_pax`.
- **Clean-Room SQL Frontend (`dinkydb-sql`):** Zero-external-parser-dep lexer, Pratt expression + recursive-descent statement parser, full Core SQL AST (`CREATE TABLE STRICT`, `USING ROW | COLUMNAR`, `CREATE INDEX`, `CREATE LIVE VIEW`, `UPSERT ... RETURNING`, `INNER/LEFT/RIGHT/FULL/CROSS JOIN`, `WITH [RECURSIVE]` CTEs, window functions, `UNION/INTERSECT/EXCEPT`, `BEGIN SI|SSI`, `SAVEPOINT`, `EXPLAIN`), and strict schema catalog validator.
- **Embedded DBSP Incremental View Maintenance (`dinkydb-ivm`):** Signed-weight `ZSet<K>` algebra, Neumaier-compensated `SumFloat`/`AvgFloat`, multiset `MIN`/`MAX` retraction, bilinear `Δ(A ⋈ B)` `LiveJoinView`, and `LiveViewEngine` delivering `3.64 us` `CREATE LIVE VIEW` queries (`4,279×` faster than 50k full table scans).
- **Cascades/RPT Optimizer & Hybrid Executor (`dinkydb-exec`):** Constant folding, predicate pushdown into PAX BRIN/Grafite/FSST+, projection pruning, sub-10 µs `[OLTP FastPath]` `PointGet` bypass, `LiveViewScan` routing, `gtfo-math::HyperLogLog` cardinality estimates, Robust Predicate Transfer (`BinaryFuse8` semi-join pushdown), and 1024-row vectorized execution.
- **Multi-Process Unix-Socket Server & SQLite Converter (`dinkydb-server` + `dinky-cli`):** BLAKE3-authenticated framed Unix-socket RPC (`0o600` perms, 16 MiB frame cap), lossless `convert_from_sqlite` / `convert_to_sqlite` (232k rows/s), and `dinky exec`, `dinky convert`, `dinky serve` CLI commands.
- **Full-Stack Verification:** 52/52 workspace tests passing in `--release` across all 11 crates with 0 clippy warnings and 0 gitleaks findings.

## [0.1.0] - 2026-12-28

### Added
- **User-Space Buffer Pool (`dinkydb-io`):** Explicit zero-`mmap` page pool with CLOCK cooling eviction, zero-copy `Arc<Vec<u8>>` frames, 64-byte-aligned ARM64-safe `Acquire`/`Release` `OlcVersion`, and mandatory BLAKE3 `(page_id, epoch, payload)` page verification on every read/write.
- **Group-Committed BLAKE3 WAL (`dinkydb-core::wal`):** Leader-follower group commit coalescing concurrent writers into batched `fdatasync` calls, single-frame atomic `TxCommitBatch` encoding, and crash recovery with automatic torn-tail truncation (`WalIo::truncate_to`).
- **Modern Persistent B+Tree (`dinkydb-core::btree`):** Swizzled in-memory node cache (`Arc<RwLock<CachedNode>>`), 4-byte inline key heads, 16-entry hints, suffix-truncated separators, 90/10 rightmost-append splitting, WiscKey blob extents (`> 1024 B`), direct-pointer Adaptive Hash Index (AHI), and dynamic `MementoFilter` range pruning.
- **Multi-Writer MVCC (`dinkydb-core::mvcc`):** In-place latest committed version + per-key undo chains, Snapshot Isolation (SI) default + opt-in Serializable Snapshot Isolation (SSI) preventing write skew and phantom range skew, automatic active-snapshot undo GC, `run_tx` bounded conflict retry helper, and BLAKE3 Merkle-rooted checkpointing.
- **Typed Binary Row Codec (`dinkydb-core::record`):** Strictly typed `Value` enum (`Null`, `Bool`, `Int`, `Float`, `Text`, `Blob`, `Timestamp`, `Uuid`, `Ip`) + order-preserving `u64`/`i64` binary keys.
- **Hermitage & 1,000-Seed DST Verification (`tests/dst_and_hermitage.rs`):** Verified Dirty Read, Non-Repeatable Read, Lost Update, Write Skew (SI vs. SSI), Phantom Range Skew, 8-writer concurrency, and 1,000 deterministic power-cut + torn-WAL crash-recovery seeds with 100% oracle parity.
- **Live `v0.1.0` ARM64 Head-to-Head Benchmark (`v01-head-to-head`):** Measured `183,042 tx/s` (`9.37×` SQLite `3.55.0` on 8-writer durable `fdatasync`) and `1.56M ops/s` (`3.81×` SQLite on skewed point reads).

## [0.1.0-alpha.0] - 2026-12-28

### Added
- Initialized standalone `dinkydb` workspace (`dinkydb-io`, `dinkydb-core`, `dinkydb-sim`, `dinkydb`, `dinky-cli`, `dinkydb-bench`), dual-licensed `MIT OR Apache-2.0`.
- Implemented `StorageIo` trait, `PosixFileIo` (zero-`mmap`), domain-separated BLAKE3 `(page_id, epoch, payload)` page framing (`gtfo-sec`), and 64-byte-aligned ARM64-safe `Acquire`/`Release` `OlcVersion` headers.
- Implemented `dinkydb-sim` Deterministic Simulation Testing virtual disk injecting seeded power cuts, torn writes, misdirected writes, and latent sector bit flips.
- Implemented `.dinky` superblock (page 0) and hybrid TOML profile loader (`config/dinkydb.example.toml`: `edge-flash`, `htap-fast`, `strict-acid`, `ephemeral-cache`).
- Wired central GTFO primitives: `sqwsh::columnar` (`FastLanes`, `LeCo`, `ALP`/`ALPRD`, `DICT-FSST+`, `Roaring`), `gtfo-math` (`HyperLogLog`, `CountMinSketch`, `BinaryFuse8`, `GrafiteFilter`, `MementoFilter`, `RadixSpline`, `PgmIndex`), and `gtfo-sec` (`blake3`, Merkle digests, XChaCha20-Poly1305 AEAD).
- Added reproducible Phase 0 ARM64 baseline benchmark harness (`BENCHMARKS.md`).
