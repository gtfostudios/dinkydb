# Roadmap (`TODO.md`)

> **Current Version**: `0.4.4` (`main`, pure-Rust `/usr/local/bin/dinky` + `/usr/local/bin/dinky-client` + 14 multi-call companion wrappers incl. `dinky-web`, `DNKY` v2 RPC port `3466`, Desktop Web UI / PWA port `7480`, optional legacy wire port `3465`).
> **Native PHP 8.5 Extension Spec**: [`docs/php-extension.md`](docs/php-extension.md) (`dinkydb.so`, `DinkyDb\*` namespace over `DNKY` v2 binary wire).
> **Architecture Rule**: Keep `#![forbid(unsafe_code)]` across `dinkydb-core`, `dinkydb-sql`, `dinkydb-exec`, `dinkydb-server`, `dinkydb-wire-client`, `dinkydb-ivm`, `dinkydb-pax`, `dinkydb-search`, `dinkydb-json`, `dinkydb-sync`, `dinkydb-sim`, `dinky-shell`, and `dinky-cli` (only `dinkydb-io/src/uring.rs`, `dinkydb-ffi`, `dinkydb-php`, and `dinky-client/src/tty.rs` isolate audited `unsafe` behind `#![deny(unsafe_op_in_unsafe_fn)]`).

## Completed Milestones

### Phase 0 — Baseline & Central Primitives (Complete)
- [x] Central `gtfo-math` additions: `HyperLogLog`, `CountMinSketch`, `BinaryFuse8`, `GrafiteFilter`, `MementoFilter`, `RadixSpline`, `PgmIndex`
- [x] Central `gtfo-sec` additions: `blake3` (NEON), domain-separated page tags, Merkle tree helpers, XChaCha20-Poly1305 AEAD + HKDF
- [x] Central `sqwsh::columnar` additions: `FastLanes` (FOR/Delta/RLE/filter), `LeCo`, `ALP`/`ALPRD`, `FSST+`/`DICT-FSST` + compressed `LIKE`, `RoaringBitmap`
- [x] `dinkydb` workspace scaffold, `.dinky` superblock, `dinkydb-io` (`StorageIo`, BLAKE3 framing, ARM64-safe 64B OLC), `dinkydb-sim` DST harness, hybrid TOML config
- [x] Phase 0 ARM64 baseline benchmark harness (`BENCHMARKS.md`)

### v0.1 — Core Storage Engine + MVCC + DST Proof (Complete)
- [x] User-space zero-`mmap` buffer pool with CLOCK eviction, 64B ARM64-safe OLC & zero-copy `Arc<Vec<u8>>` frames (`dinkydb-io`)
- [x] Group-committed BLAKE3 WAL with torn-tail truncation & crash recovery proven across DST seeds (`dinkydb-core::wal`)
- [x] Persistent swizzled B+Tree with 4B key heads, 16-entry hints, suffix truncation, 90/10 rightmost split, WiscKey blob extents, direct-pointer AHI & dynamic `MementoFilter` (`dinkydb-core::btree`)
- [x] Multi-writer MVCC (in-place latest version + undo chains, SI default + opt-in SSI, Hermitage-verified write-skew & phantom-range prevention, bounded conflict retries, Merkle-rooted checkpoints)
- [x] Typed binary row codec + `Database` Rust API + `dinky` CLI (`about`, `init`, `inspect`) + `v01-head-to-head` benchmark (`BENCHMARKS.md`)

### v0.2 — Adaptive HTAP + Core SQL + Live Views (Complete)
- [x] Cold PAX compaction (`FastLanes`/`LeCo`/`ALP`/`DICT-FSST+`/`Roaring`) + BRIN + Grafite + RadixSpline/PGM cold indexes (`dinkydb-pax`)
- [x] `dinkydb-sql` clean-room lexer, Pratt parser, AST (`CREATE LIVE VIEW`, CTEs, joins, windows, `UPSERT ... RETURNING`), strict schema binder
- [x] `dinkydb-exec` Cascades + Robust Predicate Transfer (`BinaryFuse8`) + `HyperLogLog` sketches + sub-10 µs `[OLTP FastPath]` + 1024-row vectorized execution
- [x] `dinkydb-ivm` embedded DBSP Z-set incremental view maintenance (`CREATE LIVE VIEW`, `3.64 us` queries)
- [x] `dinkydb-server` (Unix-socket BLAKE3 binary RPC) + `dinky convert --from-sqlite` / `--to-sqlite` + `dinky exec` / `dinky serve`

### v0.3.0 — Feature Crates, Sync/AEAD, `io_uring`, Triggers & R-Tree (Complete)
- [x] `dinkydb-search`: RaBitQ 1-bit + Vamana vector graph + rank-exact Block-Max WAND BM25 + Reciprocal Rank Fusion (`HybridIndex`)
- [x] `dinkydb-json`: Auto-shredded subcolumnar JSONB (`jarrah-json` + `sqwsh::columnar`) with pushed-down `eq`/`range`/`LIKE`/`@>`
- [x] `dinkydb-sync`: BLAKE3 content-addressed `ProllyTree` (`O(diff)` sync), Git-like `BranchStore` (branch/time-travel/3-way merge), per-page & WAL XChaCha20-Poly1305 AEAD (`gtfo-sec`)
- [x] `dinkydb-io` (`io-uring` feature): Optional Linux `io_uring` `O_DIRECT` + 64-page `read_pages_batch` + `open_best_io` POSIX fallback
- [x] `dinkydb-core::bulk` & `sqwsh::columnar`: 92%-packed bottom-up bulk loader (`2.77M rows/s`) + zero-alloc packed-tile PAX `LIKE` (`1.51 ms`, `6.13×` faster than SQLite)
- [x] `dinkydb-sql` / `dinkydb-exec`: `GENERATED ALWAYS AS (...) [STORED|VIRTUAL]`, `CREATE/DROP TRIGGER` (`BEFORE`/`AFTER`, `NEW`/`OLD`, `WHEN`), N-D Spatial `RTreeIndex` (`CREATE VIRTUAL TABLE ... USING rtree`)

### 0.3.1–0.3.6 — Bindings, KMS/TPM2, Indexes, MySQL Wire, Dialect & Cross-OS KB (Complete)
- [x] **0.3.1**: `dinkydb-ffi` (C ABI, PHP 8.2+ FFI, Kotlin & Android JNI), parallel Vamana builder, native SQL JSONB/Vector/BM25, group-commit `Condvar` linearizability barrier
- [x] **0.3.2**: Strict read-only snapshot opens (`Database::open_read_only`), 3-way isolated RAM/CPU benchmark (`dinkydb-bench::ram-cpu-bench` in `BENCHMARKS.md`)
- [x] **0.3.3**: 2-slot `"DKMS"` envelope KMS + pure-Rust Linux TPM 2.0 (`/dev/tpmrm0`, `PolicyPCR`, `Tpm2Mode::{Auto,Required,Off}`), persistent `_dinky_catalog`, B+Tree secondary indexes, direct SQL `CREATE INDEX ... USING vamana | bm25` pushdown planner rules, bounded clean-leaf B+Tree unswizzling (`-44%` to `-47%` RSS)
- [x] **0.3.4**: Clean-room MySQL v10 wire server (`dinkydb-server::mysql_wire`, `dinky serve-mysql`, Unix socket & loopback TCP, prepared statements, verified against `mariadb` CLI & PHP `PDO`)
- [x] **0.3.5**: MariaDB/MySQL SQL dialect parity (`AUTO_INCREMENT`, `LAST_INSERT_ID()`, `ENUM`, InnoDB types/modifiers, `ALTER TABLE`, `FOREIGN KEY` `ON DELETE`, `INSERT IGNORE`, `ON DUPLICATE KEY UPDATE`, `UPDATE ... JOIN`, `DELETE ... ORDER BY ... LIMIT`, `UNION`, correlated subqueries, MySQL `LIMIT offset, count`, date/string/JSON helpers) + `dinky convert --from-mysql` + virtual `INFORMATION_SCHEMA`
- [x] **0.3.6**: Cross-OS `dinkydb-io` positioned file shim (`#[cfg(unix)]` / `#[cfg(windows)]` `FileExt`) + persistent `dinky kb` Markdown knowledge-base index engine (`crates/dinky-cli/src/kb.rs`)

### 0.3.7 — Parity Wave 1 (Complete, `f74b09c`)
- [x] Exact fixed-point `DECIMAL(p,s)` (`Value::Decimal(i128, u8)`, tag `10`, exact math/aggregates/`CAST`/32B order-preserving index keys, canonical `GROUP BY`/join equality, PAX `ColumnType::Decimal = 9`, FFI JSON, MySQL `MYSQL_TYPE_NEWDECIMAL`)
- [x] Pessimistic row locking (`SELECT ... FOR UPDATE | FOR SHARE [NOWAIT | SKIP LOCKED]`, lock-first `OFFSET`/`LIMIT`, read-committed refresh after blocking waits, auto-unlock on commit/rollback/`Drop`)
- [x] Foreign key `ON UPDATE CASCADE | SET NULL | RESTRICT | NO ACTION` (recursive depth cap 16) + `[NOT] DEFERRABLE [INITIALLY DEFERRED | IMMEDIATE]` persisted in `_dinky_catalog` + `SET CONSTRAINTS ALL` + cyclic FK validation

### 0.3.8 — Parity Wave 2 (Complete, `53721a7`)
- [x] Full SQL window functions (`LAG`/`LEAD` with offset & default, `FIRST_VALUE`/`LAST_VALUE`/`NTH_VALUE`, `NTILE`, `PERCENT_RANK`, `CUME_DIST`) + `ROWS`, `RANGE`, and `GROUPS` frames (peer-group aware, `DESC` sign reversal)
- [x] Collations (`BINARY`, `NOCASE`, `RTRIM`, `UNICODE`, `QueryEngine::register_collation()`, column/expression/`ORDER BY` propagation, normalized B+Tree secondary index keys & lookups, MySQL/MariaDB `*_ci` → `NOCASE` / `*_bin`,`*_cs` → `BINARY` aliases, opt-in `--features locale-icu` via pure-Rust ICU4X `icu_collator = "2.4.1"`)
- [x] Session-local `CREATE [TEMP|TEMPORARY] TABLE|VIEW` (in-memory `temp_catalog`/`temp_rows`/`temp_rowids`, shadows `main`, savepoint/rollback safe, zero `_dinky_catalog` writes)
- [x] Multi-database `ATTACH [DATABASE] <path> AS <alias>` / `DETACH [DATABASE] <alias>` (cross-DB `SELECT`/`JOIN`, delegated DML incl. `INSERT INTO db2.t SELECT ... FROM main.s`, clean WAL checkpoint on `DETACH`, `set_allow_attach(false)` enforced on `dinky serve-mysql`)

### 0.3.9 — Parity Wave 3 (Complete, `bffe729`)
- [x] Two-phase crash-safe `VACUUM [INTO 'path']` (`StorageIo::truncate_pages` on `PosixFileIo`, `IoUringFileIo`, `EncryptedStorageIo`, `SimStorageIo`; `BufferPool::reset_for_vacuum`; `StorageEngine::vacuum()` writing 92%-packed B+Trees above the live epoch before switching the superblock & truncating; `VACUUM INTO` standalone snapshot)
- [x] Persistent `ANALYZE [table]` & `_dinky_stats` (`ColumnStats`: `null_count`, `ndv`, `min_val`, `max_val`, reloaded in `recover_from_catalog`, integrated into optimizer `IS NULL`, min/max pruning, and linear numeric range selectivity)
- [x] Spill-safe external merge sort & Grace hash join (`crates/dinkydb-exec/src/spill.rs`, self-deleting temp spill files, `QueryEngine::set_work_mem_bytes()` / `ALTER DATABASE SET work_mem_bytes = ...`, `QueryEngine::spill_stats()`)
- [x] Expanded crash DST (`dst_sql_ddl_dml_vacuum_and_power_cuts`, `dst_bitrot_and_misdirect_detection`) + randomized differential fuzz oracle (`crates/dinkydb/tests/sqlite_diff_fuzz.rs`, 64 seeds × 17 queries × normal & forced-spill modes — caught & fixed correlated subquery projection-pruning bug in `optimizer.rs`)

### 0.4.0–0.4.2 — Native `DNKY` v2 Daemon, PHP 8.5 Extension, Shell/Client Suite & Installers (Complete)
- [x] **0.4.0**: Unified `dinky serve` multi-DB daemon (`72.66 MiB` peak `VmHWM` across 9 DBs / 592 B+Trees / 32 clients via shared `FrameBudget` + `SharedCatalog`), pure-Rust `dinky` binary (`0` C deps), `dinky backup`, and full clean-room naming ownership
- [x] **0.4.1**: Native `DNKY` v2 multi-DB typed SQL wire (`SelectDb`, `QuerySql`, `PrepareSql`, `ExecPrepared`, `ListDatabases`, `ServerStatus`), `DinkyPool`, selective projected row decoder, and streaming 1024-row `SeqScan` / bounded Top-K (`49.59 MiB` RSS, `0` Swap)
- [x] **0.4.2**: Native Rust Zend PHP 8.5 NTS extension (`dinkydb-wire-client` + `dinkydb-php` → `dinkydb.so`, `DinkyDb\*`), `ColumnarMorsel`, bomb-capped LZ4 frames, `--no-legacy-wire`
- [x] **Post-0.4.2 Suite & Tooling**:
  - Runtime `gtfo-hw` SIMD wiring, `io_uring` batching, hardware AES-256-GCM
  - Shared `#![forbid(unsafe_code)]` `dinky-shell` VT100/ANSI SQL REPL engine (reused by `lemmein` Stage 1 & 2 Workbench tabs) + cross-OS `dinky-client` CLI (Linux `x86_64`/`aarch64` + Windows `dinky-client.exe`)
  - Wave 1–3 operational CLI commands (`dinky admin`, `check`/`verify`, `dump`, `restore`/`load`, `vacuum`, `analyze`, `inspect --deep`, `kms`, `wal`, `diff`, `top`, `bench`, `completions`) + `\export`/`\import` + native `_dinky_catalog` `describe_table`
  - Linux (`.deb`/`.rpm` `nfpm`, `systemd`, `install-linux.sh`) & Windows (`install-windows.ps1`, Inno Setup `.iss`) installers + TOML v1.1 `dinky-client.example.toml`
  - Clean-room Tier 1–2 naming hygiene (`legacy-file-import`, `last_auto_id` across `DNKY` v2, internal `next_seq_ids`, zero stray vendor references in core crates)

---

## Remaining Work

### Desktop Web UI & Installable PWA (`dinky serve --web` / `dinky-web`)
First-class desktop database administration targeting GNOME/Ubuntu, KDE, Windows, and macOS as an installable Progressive Web App with zero Electron/Chromium runtime overhead:
- [x] **Embedded Dark Zinc Web UI + PWA shell**: Self-contained HTML/CSS/JS bundle compiled into Rust (`manifest.webmanifest`, Service Worker for offline shell caching, desktop window-controls overlay, adaptive SVG icons) styled in GTFO Dark Zinc (`crates/dinkydb-web/assets/`)
- [x] **Thin Rust HTTP/WebSocket bridge (`dinky serve --web`)**: Single-server web UI served directly from the `dinky` daemon over loopback/TLS with streaming query results, cancellation, and live telemetry frames over WebSocket (`crates/dinkydb-web/`)
- [x] **Lightweight multi-server hub (`dinky-web`)**: Optional local desktop hub backed by `dinkydb-client` (`DNKY` v2 + TLS 1.3 TOFU), pure-std RFC 6762 mDNS + `/24` TCP LAN auto-discovery, and embedded `dinkydb` (`hub_state.dinky`) for managing multiple remote daemons alongside direct local `.dinky` files
- [x] **Full desktop database workbench**:
  - Persistent server, database, table, view, and index tree sidebar
  - Multi-tab SQL worksheets with schema-aware autocomplete, query history, and visual `EXPLAIN` plan inspection
  - Paginated data grid with inline row/cell editing, column sorting/filtering, and full-value cell inspector
  - Visual table, index, and foreign-key designer (DDL preview + apply)
  - Streaming CSV, JSON, and SQL dump import & export
  - Argon2id user and privilege/grant management matrix
  - Live `PROCESSLIST` / `KILL` view and real-time server metrics dashboard (buffer pool, WAL, throughput, latency)

### Wave 4 — Open-Source Readiness & Dependency Decoupling (Deferred Until Pre-Publish)
Root `Cargo.toml` currently has 8 external sibling path dependencies:
- **Private (MUST decouple before open-sourcing)**:
  - `gtfo-config = { path = "../gtfo-config" }`
  - `gtfo-hw = { path = "../gtfo-hw" }`
  - `gtfo-math = { path = "../gtfo-services/crates/gtfo-math", default-features = false, ... }`
  - `gtfo-net = { path = "../gtfo-services/crates/gtfo-net", default-features = false, ... }`
  - `gtfo-sandbox = { path = "../gtfo-sandbox" }`
  - `gtfo-sec = { path = "../gtfo-services/crates/gtfo-sec", default-features = false, ... }`
- **Public-safe sibling repos (publish to crates.io or switch to versioned git deps)**:
  - `jarrah-json = { path = "../jarrah-json", default-features = false, features = ["tape", "pointer", "canonical"] }`
  - `sqwsh = { path = "../sqwsh", default-features = false, features = ["columnar", "lz4"] }`

Pre-publish checklist:
- [ ] Replace private `gtfo-*` path deps with either public crates or self-contained workspace crates (no private repo references)
- [ ] Switch `jarrah-json` & `sqwsh` from `../` path deps to published/git versioned deps
- [ ] Audit public docs/comments for private literals, run `dobber dir --no-banner` (0 leaks) and clean-room naming scan
- [ ] Confirm dual license headers (`LICENSE-MIT` / `LICENSE-APACHE`), `README.md`, `COMPATIBILITY.md`, and crates.io metadata

### Optional Future Additive Iterations (`0.4.x`)
- [ ] **macOS cross-builds (`osxcross` SDK — deferred)**: Provision `osxcross` + Apple SDK (or native macOS builder) to cut `aarch64-apple-darwin` (Apple Silicon) and `x86_64-apple-darwin` builds for `dinky-client`, `dinky`, and other GTFO CLI tools (`dinky-client` already uses POSIX `termios`/`TIOCGWINSZ` and requires zero code changes for macOS).
- [ ] Optional `pgwire` PostgreSQL wire-protocol adapter
- [ ] Optional Cranelift expression JIT compilation for analytical hot loops
- [ ] Production service integration rollout
- [ ] Push local commits (`cf24019..HEAD`) to `origin/main` when ready

### Intentional Design Decisions (Do Not Implement)
Approved pushbacks kept out of scope by design:
1. **No ICU tables in default binary** — keep `locale-icu` strictly opt-in (`--features locale-icu`).
2. **No legacy SQLite `PRAGMA` sprawl** — use explicit TOML config / `ALTER DATABASE SET ...`.
3. **Strict typing only** — no SQLite dynamic column affinity.
4. **No hidden `ROWID` / `WITHOUT ROWID` / `sqlite_sequence`** — use explicit `PRIMARY KEY` / `AUTO_INCREMENT`.
5. **No distributed 2PC across `ATTACH`ed files** — each `.dinky` file commits independently.
6. **No "large DB" sister engine** — single adaptive engine covers all target workloads (embedded, mobile, small web).

---

## Verification & Build Runbook (For Next Session)
```bash
cd /path/to/dinkydb

# Fast dev iteration (seconds)
cargo test -p dinkydb-sql -p dinkydb-exec
cargo test -p dinkydb-exec --features locale-icu -- wave2_
cargo test -p dinkydb --test sqlite_diff_fuzz

# Full release gate
cargo fmt --all -- --check
cargo clippy --workspace --all-features --all-targets -- -D warnings
cargo test --workspace --all-features --release
cargo test -p dinkydb-exec --features locale-icu --release
dobber dir --no-banner .
! rg -in 'peter|dinklage|gtfo-champ' crates/ CHANGELOG.md
! rg -in '(sqlite|mysql|mariadb|postgres|innodb|pdo_)' crates/ \
  --glob '!**/Cargo.toml' --glob '!**/tests/**' --glob '!**/dinkydb-bench/**' \
  --glob '!**/wire_sql.rs' --glob '!**/legacy_*_import.rs'

# Rebuild & install CLI binaries (NOTE: `cargo test` does NOT rebuild target/release/*)
cargo build --release -p dinky-cli -p dinky-client
sudo install -m 0755 -o root -g root target/release/dinky /usr/local/bin/dinky
sudo install -m 0755 -o root -g root target/release/dinky-client /usr/local/bin/dinky-client
/usr/local/bin/dinky about  # verify prints current version
```
- **Commit identity**: `git -c user.name="GTFO Studios" -c user.email="502205+gtfostudios@users.noreply.github.com" commit ...`
- **SQL keyword note**: `FOR`, `DATABASE`, `INTO` are `Keyword::*` tokens in `crates/dinkydb-sql/src/lexer.rs` (not contextual identifiers).
