# Compatibility & Migration Policy

`dinkydb` uses a **clean-slate native `.dinky` file format** rather than maintaining binary compatibility with legacy database file formats. This frees the storage layer to use 16 KiB flash-aligned pages, mandatory BLAKE3 page tags, PAX columnar compression blocks, BRIN summaries, and multi-writer MVCC natively.

## Planned SQL & Migration Surface

| Capability | Target Milestone | Notes |
| :--- | :---: | :--- |
| `.dinky` superblock + hybrid `dinkydb.toml` profiles | `v0.1` | Implemented (`format_version = 1`) |
| Typed zero-copy Rust API + multi-writer MVCC (SI / opt-in SSI) | `v0.1` | Implemented & DST verified |
| Core SQL (`CREATE/ALTER/DROP`, strict types, FK/CHECK/UNIQUE, composite & partial indexes, `UPSERT`, `RETURNING`, joins, CTEs, window functions, savepoints) | `v0.2` | Implemented (`dinkydb-sql` + `dinkydb-exec`) |
| Live incremental views (`CREATE LIVE VIEW`) | `v0.2` | Implemented (`dinkydb-ivm` DBSP Z-set engine) |
| Cold PAX columnar storage + BRIN + Grafite + PGM/RadixSpline | `v0.2` | Implemented (`dinkydb-pax` + `sqwsh::columnar`) |
| Offline migration CLI (`dinky convert --from-legacy-file` / `--to-legacy-file` / `--from-wire`) | `v0.2`–`0.4.0` | Implemented (opt-in `--features legacy-file-import,legacy-wire-import`) |
| Local Unix-socket multi-process server (`dinkydb-server`) | `v0.2` | Implemented (`dinky serve`, `0o600` perms, BLAKE3 framing) |
| Hybrid search (RaBitQ+Vamana vector + Block-Max WAND BM25 + RRF), auto-shredded JSONB, Generated Columns, Triggers & N-D Spatial R-Tree | `v0.3` | Implemented (`dinkydb-search`, `dinkydb-json`, `dinkydb-sql`, `dinkydb-exec`) |
| BLAKE3 Prolly branching, time-travel, `O(diff)` delta sync & per-page XChaCha20-Poly1305 AEAD encryption | `v0.3` | Implemented (`dinkydb-sync` + `gtfo-sec`) |
| Linux `io_uring` `O_DIRECT` backend & 92%-packed bottom-up bulk loader | `v0.3` | Implemented (`dinkydb-io` feature `io-uring` + `dinkydb-core::bulk`) |
| C ABI (`libdinkydb_ffi.so` / `dinkydb.h`), PHP 8.2+ FFI, Android JNI, parallel Vamana & native SQL JSONB/Vector/BM25 | `0.3.1` | Implemented (`dinkydb-ffi`, `dinkydb-search`, `dinkydb-sql`, `dinkydb-exec`) |
| Read-only snapshot opens, 2-slot envelope KMS + TPM 2.0, persistent `_dinky_catalog`, secondary B+Tree/Vamana/BM25 index pushdown, bounded clean-leaf unswizzling | `0.3.2`–`0.3.3` | Implemented (`dinkydb-core`, `dinkydb-sync`, `dinkydb-exec`) |
| Wire-compatible SQL server (`dinky serve`, port `3465`), extended SQL dialect parity, virtual `INFORMATION_SCHEMA` | `0.3.4`–`0.4.0` | Implemented (`dinkydb-server::wire_sql`, `dinkydb-sql`, `dinkydb-exec`) |
| Cross-OS `dinkydb-io` file shim & persistent `dinky kb` Markdown index engine | `0.3.6` | Implemented (`dinkydb-io`, `dinky-cli`) |
| Exact `DECIMAL(p,s)`, `SELECT ... FOR UPDATE \| FOR SHARE [NOWAIT \| SKIP LOCKED]`, FK `ON UPDATE` & `DEFERRABLE` | `0.3.7` | Implemented (Wave 1) |
| Full window functions & `ROWS`/`RANGE`/`GROUPS` frames, collations (+ opt-in `--features locale-icu`), `TEMP` tables/views, `ATTACH`/`DETACH` | `0.3.8` | Implemented (Wave 2; `ATTACH` disabled on `dinky serve`) |
| Two-phase crash-safe `VACUUM [INTO]`, `ANALYZE` (`_dinky_stats`), spill-safe external merge sort & Grace hash join, SQL crash DST & diff fuzz oracle | `0.3.9` | Implemented (Wave 3) |
| Shared `FrameBudget` + `SharedCatalog` (`< 96 MiB` multi-DB daemon RSS), pure-Rust `dinky` binary (`0` C deps), `dinky backup`, `server-fleet-bench` | `0.4.0` | Implemented (`72.66 MiB` peak `VmHWM` across 9 DBs / 592 B+Trees / 32 clients) |
| Native `DNKY` v2 SQL wire opcodes + Rust `dinkydb.so` PHP 8.5 Zend extension ([`docs/php-extension.md`](docs/php-extension.md)) | `0.4.1`–`0.4.2` | Implemented (`dinkydb-server`, `dinkydb-wire-client`, `dinkydb-php`) |
| Cross-OS `dinky-shell` / `dinky-client` REPL, Waves 1–3 operational CLI commands & Linux/Windows installers | `0.4.2+` | Implemented (`dinky-shell`, `dinky-client`, `dinky-cli`, `packaging/`) |
| Open-source decoupling of private `gtfo-*` path deps | Pre-publish | Deferred (see `TODO.md`) |
