# dinkydb Wiki

`dinkydb` is an embedded and server-capable relational database written in Rust. It stores relational tables, columnar PAX segments, JSONB, full-text BM25, Vamana vector, and R-Tree spatial data in a single `.dinky` file with MVCC transactions, BLAKE3 page checksums, and an optional multi-database daemon (`dinky serve`).

This wiki covers the 12-page SQL Reference manual, the `dinky` CLI, the 13 multi-call [[Companion Wrappers|Companion-Wrappers]], and day-to-day operational guides. Use the sidebar to jump straight to any page, or start with [[Getting Started|Getting-Started]] to initialize a `.dinky` file and run your first query.

## Where to Start

- New to `dinkydb`? Follow [[Getting Started|Getting-Started]] to build or install the binary, and tune `dinkydb.toml` with [[Configuration and Auto-Tune|Configuration-and-AutoTune]].
- Looking up SQL syntax, types, functions, or dialect deltas? Start with [[SQL Syntax and Lexical Rules|SQL-Syntax-and-Lexical-Rules]], [[Data Types and Casting|SQL-Data-Types-and-Casting]], [[Scalar Functions|SQL-Scalar-Functions]], [[Native SQL Extensions|SQL-Native-Extensions]], and [[SQL Dialect Compatibility Matrix|SQL-Dialect-Compatibility-Matrix]].
- Querying interactively or scripting SQL? Use [[dinky-client|dinky-client]], or see [[dinky CLI|dinky-CLI]] and [[Companion Wrappers|Companion-Wrappers]] for the full command suite.
- Running backups, dumps, checks, or benchmarks? Jump to [[dinkydump]], [[dinkyadmin]], [[dinkycheck]], [[dinkybench]], [[Dump, Restore, and Export|Dump-Restore-and-Export]], and [[Running dinky serve|Running-dinky-serve]].
- Working with Prolly sync, PAX compaction, migrations, or local knowledge bases? See [[dinkysync]], [[dinkypax]], [[dinky migrate|dinky-migrate]], [[dinkykb]], and [[Sync, Branching, and HTAP Tools|Sync-Branching-and-HTAP-Tools]].
- Using BM25, vector search, RRF fusion, JSONB shredding, or Z-set live views? Read [[Hybrid Search, JSONB, and Live Views|Hybrid-Search-JSONB-and-Live-Views]].
- Encrypting data at rest or embedding from PHP, C, or Android? Check [[Encryption and KMS|Encryption-and-KMS]], [[PHP and FFI Bindings|PHP-and-FFI-Bindings]], and [[AI Docs and MCP|AI-Docs-and-MCP]].
- Moving an existing app? Follow [[Migrating from SQLite|Migrating-from-SQLite]] or [[Migrating from MySQL and MariaDB|Migrating-from-MySQL-and-MariaDB]].
- Stuck on an error or inspecting torn WAL tails? Check [[Troubleshooting and Diagnostics|Troubleshooting-and-Diagnostics]].
- Looking for exact syntax, compatibility notes, or benchmark numbers? Browse the [Reference Documentation Index](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/README.md), [AI Documentation Index (`docs/ai/llms.txt`)](https://github.com/gtfostudios/dinkydb/blob/main/docs/ai/llms.txt), [COMPATIBILITY.md](https://github.com/gtfostudios/dinkydb/blob/main/COMPATIBILITY.md), [BENCHMARKS.md](https://github.com/gtfostudios/dinkydb/blob/main/BENCHMARKS.md), [Native PHP 8.5 Extension Spec](https://github.com/gtfostudios/dinkydb/blob/main/docs/php-extension.md), and [CHANGELOG.md](https://github.com/gtfostudios/dinkydb/blob/main/CHANGELOG.md), or run `dinky docs` and `dinky mcp` offline.

## Quick Mental Model

`dinkydb` separates portable database invariants from host resource tuning. Page size, checksums, and isolation live inside the `.dinky` file header. Memory limits, I/O engines, and concurrency settings live in `dinkydb.toml` or CLI flags. SQLite `PRAGMA` syntax is intentionally omitted.

## Current Scope

`dinkydb` is pre-1.0 (`v0.4.3`). The single-file engine, `dinky serve` multi-database daemon, `DNKY` v2 RPC protocol, XChaCha20-Poly1305 encryption with TPM 2.0 KMS, Prolly delta sync and branching, cold PAX compaction, Block-Max WAND BM25, Vamana vector search, Z-set live views, PHP 8.5 extension, FFI/C99/Android JNI bindings, and the 13 multi-call companion wrappers run on Linux, with CLI and server TCP support on Windows. If you hit a bug or compatibility mismatch, open an issue in the [repository tracker](https://github.com/gtfostudios/dinkydb/issues).
