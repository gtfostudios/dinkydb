# dinkydump

Streaming portable SQL DDL and data dump tool for `dinkydb` v0.4.3, invoked as either `dinkydump` (multicall wrapper) or `dinky dump`. It is the counterpart to `mysqldump`, `pg_dump`, and `sqlite3 .dump`, supporting local `.dinky` files and remote `DNKY` v2 servers with inline Zstd or Gzip compression and BLAKE3 output digests.

## Synopsis

```sh
dinkydump <path.dinky> [OPTIONS]
dinkydump (-h <HOST> [-P <PORT>] | -S <SOCK>) (-D <DB> | --all-databases) [OPTIONS]
dinky dump (<path.dinky> | -h <HOST> [-P <PORT>] (-D <DB> | --all-databases) | -S <SOCK> (-D <DB> | --all-databases)) [OPTIONS]
```

## Common Examples

Dump a local `.dinky` database file to a Zstd-compressed SQL file (compression is inferred from `.zst`):
```sh
dinkydump ./app.dinky -o ./backups/app.sql.zst
```

Dump a single remote database over TCP with `DROP TABLE` and `IF NOT EXISTS` guards:
```sh
dinkydump -h 127.0.0.1 -P 3466 -D prod --password-file /etc/dinkydb/pass --drop-table --if-not-exists -o prod.sql.gz
```

Dump all databases on a running server into one compressed `.sql.zst` file per database:
```sh
dinkydump -S /run/dinkydb/dinkydb-rpc.sock --all-databases --compress zst -o ./backups/
```

Export only schema DDL for two tables, excluding an audit log table:
```sh
dinkydump ./app.dinky --schema-only --table users --table orders --exclude-table audit_log -o schema.sql
```

Dry-run a filtered data dump and print compact `--ai` stats with table row counts and BLAKE3 hash:
```sh
dinkydump ./app.dinky --data-only --table events --where "created_at >= '2026-01-01'" --dry-run --ai
```

## Options

| Flag | Default | Notes |
| :--- | :--- | :--- |
| `<path.dinky>` | none | Local `.dinky` database file to dump. Cannot be combined with `--all-databases`. |
| `-h, --host <HOST>` | `127.0.0.1` | Remote `DNKY` v2 TCP host. Passing this enables remote mode. |
| `-P, --port <PORT>` | `3466` | Remote `DNKY` v2 TCP port. |
| `-S, --socket <PATH>` | none | Remote Unix domain socket path (e.g. `/run/dinkydb/dinkydb-rpc.sock`). |
| `-D, --database <DB>` | none | Database name to select on the remote server. Mutually exclusive with `--all-databases`. |
| `-A, --all-databases` | `false` | Dump every database returned by `list_databases()` on a remote server, sorted by name. |
| `-p, --password <PW>` | none | Inline password for remote authentication. |
| `--password-file <PATH>` | none | Read a trimmed password (trailing `\r` and `\n` stripped) from a file. |
| `--schema-only` | `false` | Emit DDL only and skip row data. Mutually exclusive with `--data-only`. |
| `--data-only` | `false` | Emit `INSERT` statements only and skip DDL. Mutually exclusive with `--schema-only`. |
| `-t, --table <NAME>` | all tables | Repeatable include filter restricting the dump to named tables. |
| `--exclude-table, --ignore-table <NAME>` | none | Repeatable exclude filter; takes precedence over `--table`. |
| `-w, --where <EXPR>` | none | SQL predicate expression applied when dumping table rows. |
| `--drop-table, --add-drop-table` | `false` | Emit `DROP TABLE` statements before `CREATE TABLE`. |
| `--if-not-exists` | `false` | Add `IF NOT EXISTS` to `CREATE TABLE` DDL. |
| `--batch-size <N>` | `250` | Rows batched per multi-row `INSERT`. Values below `1` are clamped to `1`. |
| `--compress <none\|zst\|gz>` | inferred from `-o` | Override stream compression (`plain` and `off` alias `none`; `zstd` aliases `zst`; `gzip` aliases `gz`). |
| `--dry-run` | `false` | Stream the full dump through a null sink to verify readability, row counts, byte sizes, and BLAKE3 digest without creating output files. |
| `-o, --output <PATH>` | stdout | Destination file path, or directory path (trailing `/` or existing directory) when used with `--all-databases`. |
| `--json` | `false` | Emit JSON metadata summary. Requires `-o <PATH>` or `--dry-run`. |
| `--ai` | `false` | Emit compact `@dinky cmd=dump` metadata and `#tables` TSV rows. Requires `-o <PATH>` or `--dry-run`. |
| `--top <N>` | `25` | Limit table stat rows emitted in `--ai` mode. |
| `--help` | `false` | Print usage text and exit `0`. |

## Behavior and Edge Cases

- Atomic file output: writing to `-o <PATH>` streams through a 64 KiB buffer into `<PATH>.tmp.<PID>` in the destination directory, flushes and closes the handle before renaming (required on Windows), and atomically replaces `<PATH>`. If an error occurs or the sink drops before finishing, the temporary file is removed.
- BLAKE3 digest: the printed `blake3` hash covers the encoded output stream bytes (compressed bytes when `--compress zst` or `gz` is active, raw SQL bytes when uncompressed). In `--all-databases` directory mode, each `<db>.sql[.zst|.gz]` file carries its own BLAKE3 hash in JSON output and `--ai` prints `blake3=per-db`.
- Directory vs single-file mode for `--all-databases`: if `-o` points to an existing directory or ends with `/` or `\`, `dinkydump` creates one `<db>.sql[.ext]` file per database (defaulting to no compression unless `--compress` is set). Otherwise it writes one combined stream separated by `-- Database: <name>` header comments.
- TCP to Unix socket fallback: when connecting to a loopback IP on the default RPC port `3466` without `-S`, if TCP fails and `/run/dinkydb/dinkydb-rpc.sock` exists on Unix, the client falls back to the Unix socket automatically.
- Structured output guard: `--ai` and `--json` fail with exit code `1` if `-o` and `--dry-run` are both omitted, preventing raw SQL stdout from mixing with structured metadata. `--ai` and `--json` are mutually exclusive.
- Exit codes: returns `0` on success (including `--help`), `1` on argument errors, connection/auth failures, or dump I/O errors.
- Companion commands: load SQL dumps back with `dinkyrestore` (`dinky restore`), or export query results to CSV/TSV/NDJSON with `dinkyexport` (`dinky export`).

## Differences from `mysqldump`, `pg_dump`, and `sqlite3 .dump`

- Built-in streaming compression: `--compress zst|gz` (and extension inference from `.sql.zst`/`.sql.gz`) runs inside the binary with no external `gzip` or `zstd` pipe required.
- Built-in integrity verification: `--dry-run` and BLAKE3 stream hashing verify dump completeness in a single pass.
- Single binary for local and remote targets: unlike `mysqldump` (server-only) and `sqlite3 .dump` (file-only), `dinkydump` handles both offline `.dinky` files and live `DNKY` v2 servers.
- No custom binary archive format: `dinkydump` emits plain portable SQL text (optionally compressed). For a physical page-level online backup of a remote database, use `dinkyadmin -D <DB> backup-db <DST.dinky>` or `dinkybackup`.
- No `--routines` or `--events` flags: `dinkydump` focuses on portable table DDL and row data rather than MySQL stored procedures or event schedulers.

## See Also

- [[Companion Wrappers|Companion-Wrappers]]
- [[dinky CLI|dinky-CLI]]
- [[Dump, Restore, and Export|Dump-Restore-and-Export]]
- [[dinkyadmin]]
