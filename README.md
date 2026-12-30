# dinkydb

*That's what it does: it stores and it knows things.*

A compact, memory-safe, **adaptive HTAP embedded database engine** written from scratch in Rust — built around a single portable `.dinky` file format, multi-writer MVCC, zero-`mmap` direct I/O with always-on BLAKE3 page verification, declarative TOML + file-header configuration, and deterministic simulation testing (DST) from commit 1.

**Current status:** `v0.4.2` Multi-DB Bounded-Memory SQL Daemon (`< 96 MiB` RSS, `DNKY` v2 Port `3466`), Native PHP 8.5 Extension (`dinkydb.so`), Interactive `dinky-client` Shell, Hybrid Search, Shredded JSONB, Prolly Sync/AEAD/TPM2, `io_uring`, Multi-Modal SQL & C-ABI/FFI/JNI | **License:** Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE)

[Benchmarks](BENCHMARKS.md) | [Compatibility](COMPATIBILITY.md) | [PHP 8.5 Extension Spec](docs/php-extension.md) | [Testing](TESTING.md) | [Example Config](config/dinkydb.example.toml) | [Roadmap](TODO.md) | [Changelog](CHANGELOG.md)

---

## Why `dinkydb`?

Embedded databases shouldn't force a painful choice between single-writer OLTP locks, bloated uncompressed files, fragile per-connection `PRAGMA` strings, or `mmap` `SIGBUS` crashes.

`dinkydb` starts clean-slate in Rust with modern storage, compression, and concurrency foundations:

- **Single Portable `.dinky` File (+ transient `.wal`):** Easy backups and atomic copies with internal page extents for hot row B-trees, compressed PAX columnar segments, BRIN summaries, and separated blob extents.
- **No `mmap` Pitfalls:** Explicit user-space buffer management and positioned/async direct I/O (`StorageIo` trait), eliminating `SIGBUS` crashes, uncontrolled OS writeback, and page-cache lock contention.
- **Always-On BLAKE3 Page Integrity:** Every persisted page binds `(page_id, epoch, payload)` into a 128-bit BLAKE3 authentication tag (via `gtfo-sec`), catching silent bitrot, torn writes, and misdirected writes on every read.
- **ARM64-Safe 64-Byte Aligned OLC:** Optimistic Lock Coupling headers enforce explicit `Acquire`/`Release` (`LDAR`/`STLR`) ordering and 64-byte cache-line alignment so weak-memory-ordered ARM64 cores never observe torn reads.
- **Shared Central Primitives:** Reuses `#![forbid(unsafe_code)]` GTFO libraries directly — `sqwsh::columnar` (`FastLanes`, `LeCo`, `ALP`/`ALPRD`, `DICT-FSST+`, `Roaring`), `gtfo-math` (`HyperLogLog`, `CountMinSketch`, `BinaryFuse8`, `GrafiteFilter`, `MementoFilter`, `RadixSpline`, `PgmIndex`, `SplitMix64`), and `gtfo-sec` (`blake3`, Merkle trees, AEAD).
- **Deterministic Simulation Testing (`dinkydb-sim`):** Seeded virtual disk harness reproducing torn writes, latent bit flips, misdirected writes, and sudden power cuts deterministically from one integer seed.
- **Hybrid Configuration:** Portable database invariants live in the `.dinky` superblock header (`dinky inspect`), while host tuning profiles (`edge-flash`, `htap-fast`, `strict-acid`, `ephemeral-cache`) live in [`dinkydb.toml`](config/dinkydb.example.toml).

## Workspace Layout

| Crate | Safety | Role |
| :--- | :---: | :--- |
| `dinkydb-io` | `#![deny(unsafe_code)]` *(isolated audited `unsafe` only in optional `uring.rs`)* | `StorageIo` / `WalIo` traits, zero-`mmap` `BufferPool`, BLAKE3 page framing, 64B ARM64-safe `OlcVersion`, Linux `io_uring` `O_DIRECT` + `open_best_io` fallback |
| `dinkydb-core` | `#![forbid(unsafe_code)]` | `.dinky` superblock, hybrid TOML config, Group-Commit BLAKE3 WAL, swizzled Heads/Hints B+Tree + 92%-packed bottom-up bulk loader, Multi-Writer MVCC (SI/SSI), typed binary row codec |
| `dinkydb-pax` | `#![forbid(unsafe_code)]` | Cold 1024-row PAX columnar segments (`sqwsh::columnar`), BRIN zone maps, Grafite range filters, PGM/RadixSpline cold indexes, zero-alloc packed-tile `LIKE` |
| `dinkydb-sql` | `#![forbid(unsafe_code)]` | Clean-room zero-dep SQL lexer, Pratt parser, AST (`CREATE LIVE VIEW`, generated columns, triggers, virtual R-Tree tables, CTEs, joins, windows, `UPSERT ... RETURNING`), strict schema binder |
| `dinkydb-ivm` | `#![forbid(unsafe_code)]` | Embedded DBSP Z-set incremental view maintenance (`O(Δ)` commits, `<5 us` live KPI rollups, bilinear join views) |
| `dinkydb-exec` | `#![forbid(unsafe_code)]` | Cost/rule + RPT (`BinaryFuse8` + `HyperLogLog`) optimizer, sub-10 µs `[OLTP FastPath]`, 1024-row vectorized executor, triggers, generated columns, N-D spatial R-Tree |
| `dinkydb-search` | `#![forbid(unsafe_code)]` | Native hybrid search: RaBitQ 1-bit + Vamana vector graph, rank-exact Block-Max WAND BM25 full-text search, Reciprocal Rank Fusion (`HybridIndex`) |
| `dinkydb-json` | `#![forbid(unsafe_code)]` | Auto-shredded subcolumnar JSONB (`jarrah-json` + `sqwsh::columnar`) with pushed-down `eq`, `range`, `LIKE`, and `@>` containment filters |
| `dinkydb-sync` | `#![forbid(unsafe_code)]` | BLAKE3 content-addressed `ProllyTree` (`O(diff)` sync), Git-like `BranchStore` (branch/time-travel/3-way merge), per-page & WAL XChaCha20-Poly1305 AEAD (`gtfo-sec`) |
| `dinkydb-server` | `#![forbid(unsafe_code)]` | Native `DNKY` v2 BLAKE3-framed RPC server/client/pool (`0o660`/TCP `:3466`), optional legacy v10 SQL wire server (`:3465`), and opt-in offline legacy importers (`legacy-file-import`, `legacy-wire-import`) |
| `dinkydb-wire-client` | `#![forbid(unsafe_code)]` | Worker-persistent `DNKY` v2 typed client engine with W-TinyLFU plan cache, `BinaryFuse8` negative filters, SSRF confinement, and `ColumnarMorsel` streaming |
| `dinkydb-php` | `#![deny(unsafe_op_in_unsafe_fn)]` | Native Rust Zend PHP 8.5 NTS extension (`dinkydb.so`, `DinkyDb\*`) backed by `dinkydb-wire-client` |
| `dinkydb-sim` | `#![forbid(unsafe_code)]` | Deterministic Simulation Testing virtual disk & WAL fault injector (1,000+ power-cut & torn-write seeds) |
| `dinkydb` | `#![forbid(unsafe_code)]` | Unified public embedded Rust API (`Database`, `QueryEngine`, `HybridIndex`, `ShreddedJsonColumn`, `ProllyTree`, `BranchStore`, `RTreeIndex`, `HyperLogLog`, `DinkyConfig`) |
| `dinkydb-ffi` | `#![deny(unsafe_code)]` *(isolated audited `unsafe` only on C-ABI/JNI boundary)* | Panic-safe C ABI (`libdinkydb_ffi.so`, `include/dinkydb.h`), PHP 8.2+ FFI (`bindings/php/DinkyDb.php`), Kotlin & optional Android JNI (`--features jni`) |
| `dinky-shell` | `#![forbid(unsafe_code)]` | Shared VT100/ANSI interactive SQL REPL core, SIMD cell sanitization, syntax highlighting, Tab completion, and TOML v1.1 profiles (powers both `dinky-client` and `lemmein`) |
| `dinky-client` | `#![deny(unsafe_code)]` *(isolated audited `unsafe` only in `tty.rs`)* | Cross-platform interactive SQL terminal client (Linux, Windows, macOS, piped/CI batch mode) |
| `dinky-cli` | `#![forbid(unsafe_code)]` | `dinky` suite CLI (`about`, `init`, `inspect`, `exec`, `admin`, `check`, `backup`, `dump`, `restore`, `vacuum`, `analyze`, `kms`, `wal`, `diff`, `top`, `bench`, `completions`, `kb`, `convert`, `serve`, `serve-rpc`) |
| `dinkydb-bench` | `#![forbid(unsafe_code)]` | Reproducible benchmark harnesses (`phase0-baseline`, `v01-head-to-head`, `v02-htap-bench`, `v03-suite-bench`, `ram-cpu-bench`, `server-fleet-bench`) |

## Agent-Readable Output (`--ai`)

Both `dinky` and `dinky-client` support compact agent-readable output (`--ai` and `--top <N>`, default `25`, `0` for all) alongside default human formatting and `--json`. Output follows a strict 4-prefix wire grammar: `@<tool>` summary scalars with explicit units, schema-once `#section[shown/total]` TSV tables, single-line sanitized cells (`-` for empty or NULL, 60/40 middle truncation, zero ANSI), `> omitted=N next="..."` truncation receipts when clipped, and `!err <tool>:` single-line stderr errors.

- **`dinky`**: Supported on `inspect`, `check`, `analyze`, `wal` (`inspect`, `checkpoint`), `diff`, `top` (implies `--once` so agents never hang on live TUI), `bench`, `admin` (`ping`, `status`, `databases`, `stats`, `checkpoint`, `vacuum`, `analyze`), `kb` (`index`, `search`, `tags`, `stale`, `status`, `refs`, `peek`), and `exec`. Passing `--ai` together with `--json` is rejected with `!err dinky:`.
- **`dinky-client`**: Supported via `--format ai` or the `--ai` alias with `--top <N>` for non-interactive `-e`, `-f`, and piped SQL or meta-command execution. Existing `box`, `ascii`, `expanded`, `csv`, `tsv`, `json`, and `ndjson` modes remain unchanged.

```bash
dinky inspect app.dinky --deep --ai --top 10
dinky exec app.dinky "SELECT id, name FROM users ORDER BY id;" --ai --top 25
dinky-client --file app.dinky --ai --top 10 -e "SELECT * FROM users;"
```
