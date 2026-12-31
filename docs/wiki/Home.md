# dinkydb Wiki

Operator guides, command pages, and deployment notes for `dinkydb` v0.4.3. It stores relational, columnar PAX, JSONB, full-text BM25, vector, and spatial data in a single `.dinky` file with MVCC transactions, BLAKE3 page checksums, and an optional multi-database server (`dinky serve`).

## Where to Start

| Goal | Wiki Page |
| :--- | :--- |
| Build or install `dinkydb`, initialize a `.dinky` file, and run your first query | [[Getting Started\|Getting-Started]] |
| Tune profiles, `dinkydb.toml`, and cgroup-aware `[auto_tune]` | [[Configuration and Auto-Tune\|Configuration-and-AutoTune]] |
| Run offline maintenance, schema inspection, recovery, diffs, and checks | [[dinky CLI\|dinky-CLI]] |
| Use classic companion commands (`dinkydump`, `dinkyadmin`, `dinkysync`, `dinkypax`, `dinkyd`) | [[Companion Wrappers\|Companion-Wrappers]] |
| Stream SQL dumps, restores, CSV/NDJSON exports, and online backups | [[Dump, Restore, and Export\|Dump-Restore-and-Export]] |
| Run Prolly sync/patches, PAX compaction, branches, hybrid search, live views, JSONB stats, and migrations | [[Sync, Branching, and HTAP Tools\|Sync-Branching-and-HTAP-Tools]] |
| Query interactively or script SQL with `dinky-client` | [[dinky-client\|dinky-client]] |
| Deploy the multi-database daemon under systemd | [[Running dinky serve\|Running-dinky-serve]] |
| Encrypt databases at rest with XChaCha20-Poly1305 and TPM 2.0 | [[Encryption and KMS\|Encryption-and-KMS]] |
| Embed from PHP 8.5, PHP 8.2+ FFI, C99, or Android JNI | [[PHP and FFI Bindings\|PHP-and-FFI-Bindings]] |
| Serve offline docs and read-only schema tools to AI agents | [[AI Docs and MCP\|AI-Docs-and-MCP]] |
| Diagnose torn WAL tails, slow queries, MVCC conflicts, and RSS growth | [[Troubleshooting and Diagnostics\|Troubleshooting-and-Diagnostics]] |

## Deep Reference

These wiki pages focus on operator workflows. For exact per-item syntax, defaults, and API signatures, see the main repository reference documentation:

- [Reference Documentation Index](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/README.md)
- [AI Documentation Index (`docs/ai/llms.txt`)](https://github.com/gtfostudios/dinkydb/blob/main/docs/ai/llms.txt)
- [Native PHP 8.5 Extension Spec](https://github.com/gtfostudios/dinkydb/blob/main/docs/php-extension.md)

## Quick Mental Model

`dinkydb` separates portable database invariants from host resource tuning. Page size, checksums, and isolation live inside the `.dinky` file header. Memory limits, I/O engines, and concurrency settings live in `dinkydb.toml` or CLI flags. SQLite `PRAGMA` syntax is intentionally omitted.

## See Also

- [[Getting Started|Getting-Started]]
- [[dinky CLI|dinky-CLI]]
- [[Running dinky serve|Running-dinky-serve]]
