# dinkydb Reference Documentation

Master index of the 16 uniform 8-section reference pages for `dinkydb`.

## SQL & Query Engine

- [sql-ddl-dml.md](sql-ddl-dml.md): DDL/DML statements, data types, storage layouts, index methods, constraints, triggers, joins, isolation levels, and set operations.
- [sql-functions.md](sql-functions.md): Scalar, aggregate, window, vector, JSON, and date/time functions, operators, frame clauses, and collations.
- [sql-pragmas-settings.md](sql-pragmas-settings.md): `ALTER DATABASE` settings, `SET CONSTRAINTS`, system tables, wire `SHOW`/`DESCRIBE` statements, and compatibility probes.

## Configuration & Storage

- [toml-config.md](toml-config.md): `dinkydb.toml` keys, named profiles, auto-tune modes, storage classes, durability, encryption options, client config, and `DINKY_*` environment variables.
- [storage-engine.md](storage-engine.md): Buffer pool, page framing, POSIX and `io_uring` I/O, B+Tree, MVCC, group-commit WAL, bulk loading, spill execution, and optimizer.
- [pax-columnar.md](pax-columnar.md): PAX columnar segments, column encodings, BRIN and cold range indexes, and table compaction.

## Multi-Modal HTAP & Sync

- [hybrid-search.md](hybrid-search.md): BM25 inverted index, Vamana graph index, RaBitQ quantization, RRF fusion, and R-Tree spatial index.
- [jsonb-shredding.md](jsonb-shredding.md): JSONB binary codec, typed column shredding, and nesting depth limits.
- [live-views-ivm.md](live-views-ivm.md): Incremental view maintenance, Z-Sets, live aggregate and join views, and row filters.
- [sync-crypto-kms.md](sync-crypto-kms.md): Prolly trees, branching/merging, XChaCha20-Poly1305 AEAD storage and WAL encryption, 2-slot DKMS envelopes, and TPM 2.0 sealing.

## Server & Wire Protocol

- [server-wire.md](server-wire.md): `DNKY` v2 binary framing, opcodes, columnar morsels, server config, `DinkyClient`/`DinkyPool`, and legacy import helpers.
- [wire-client.md](wire-client.md): `dinkydb-wire-client` policy, compiled templates, plan cache, SIMD JSON tape, decimal/vector values, and security helpers.

## CLI & Interactive Shell

- [dinky-cli.md](dinky-cli.md): `dinky` subcommands, flags, maintenance/KMS/WAL/dump/restore commands, and `--ai`/`--json`/`--top` output modes.
- [dinky-shell-client.md](dinky-shell-client.md): `dinky-client` CLI flags, interactive meta-commands, output formats, completion, and history management.

## Language APIs & Bindings

- [rust-api.md](rust-api.md): Embedded Rust `Database` API, `QueryEngine`, `Transaction`, configuration types, subsystem re-exports, and Cargo features.
- [ffi-php-apis.md](ffi-php-apis.md): C99 ABI (`libdinkydb_ffi.so`), PHP 8.2+ FFI wrapper, Android/Kotlin JNI bridge, and native PHP 8.5 NTS Zend extension (`dinkydb.so`).

## AI Index & Companion Docs

- Machine-readable index: [docs/ai/llms.txt](../ai/llms.txt)
- Wiki home: [docs/wiki/Home.md](../wiki/Home.md)
- Native PHP 8.5 extension spec: [docs/php-extension.md](../php-extension.md)
- Offline CLI inspection: `dinky docs --ai` and `dinky mcp`
