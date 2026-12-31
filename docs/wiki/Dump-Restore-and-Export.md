# Dump, Restore, and Export

This guide covers moving schemas and data into and out of `dinkydb` using `dinky dump` (`dinkydump`), `dinky restore` (`dinkyrestore`), `dinky export` (`dinkyexport`), and `dinky backup` (`dinkybackup`). All four commands work against local `.dinky` files and live remote `dinky serve` instances over `DNKY` v2, and all support Human, `--json`, and `--ai` output modes.

## Common Examples

Stream a compressed SQL dump of a local database with an agent-readable receipt:

```sh
dinkydump app.dinky -o backups/app.sql.zst --ai
```

Dump a single table with `DROP TABLE IF EXISTS`, `IF NOT EXISTS`, a row filter, and its indexes and triggers preserved:

```sh
dinkydump app.dinky --table orders --where "created_at >= '2026-01-01'" \
  --drop-table --if-not-exists -o orders-2026.sql.zst
```

Back up every database on a running `dinky serve` host into one `.sql.zst` file per database:

```sh
dinkydump -h 127.0.0.1 -P 3466 --all-databases --compress zst -o backups/all/ --ai
```

Replay a compressed dump or bulk-load CSV, TSV, or NDJSON into a database:

```sh
dinkyrestore fresh.dinky backups/app.sql.zst --ai
dinkyrestore app.dinky --format csv --table events events.csv.zst --ai
```

Export a table or custom SQL query as CSV, TSV, NDJSON, or batched SQL `INSERT` statements:

```sh
dinkyexport app.dinky users -o users.csv --ai
dinkyexport -h 127.0.0.1 -P 3466 -D app \
  --query "SELECT id, email FROM users WHERE active = TRUE;" \
  -o active-users.ndjson.zst --ai
```

Take a compacted binary `.dinky` snapshot locally or online from a running server:

```sh
dinkybackup app.dinky backups/app-snap.dinky --ai
dinkybackup -h 127.0.0.1 -P 3466 -D app backups/app-live.dinky --ai
```

## Choosing the Right Tool

| Tool | Output Format | Best For |
| :--- | :--- | :--- |
| `dinkydump` / `dinky dump` | Portable SQL DDL + batched `INSERT` (`.sql`, `.sql.zst`, `.sql.gz`) | Logical backups, migrations across versions, partial or filtered dumps, `--all-databases` |
| `dinkybackup` / `dinky backup` | Compacted native `.dinky` file | Fast binary snapshots (local MVCC SI read-only or live remote `DNKY` v2) ready to open immediately |
| `dinkyexport` / `dinky export` | CSV, TSV, NDJSON, or SQL `INSERT` (optionally `.zst` or `.gz`) | Analytics pipelines, spreadsheet exchange, query extracts |
| `dinkyrestore` / `dinky restore` | Reads SQL, CSV, TSV, or NDJSON (plain, `.zst`, `.gz`, or stdin `-`) | Replaying dumps and bulk-loading delimited or JSONL datasets |

## `dinky dump` / `dinkydump` Options

| Option | Default | Purpose |
| :--- | :--- | :--- |
| `<path.dinky>` | None | Local `.dinky` file opened read-only |
| `-h`, `--host <HOST>` | `127.0.0.1` | Remote `DNKY` v2 host |
| `-P`, `--port <PORT>` | `3466` | Remote `DNKY` v2 TCP port |
| `-S`, `--socket <PATH>` | None | Remote `DNKY` v2 Unix socket |
| `-D`, `--database <DB>` | None | Target database name on a remote server |
| `-A`, `--all-databases` | Off | Dump every database on a remote server |
| `-p`, `--password <PW>` / `--password-file <PATH>` | None | Authentication secret (prefer `--password-file`) |
| `--schema-only` / `--data-only` | Both | Emit only DDL or only `INSERT` statements (mutually exclusive) |
| `-t`, `--table <NAME>` | All tables | Include only specified table(s) along with their indexes and triggers (repeatable) |
| `--exclude-table <NAME>` | None | Skip named table(s) and their indexes and triggers (repeatable, alias `--ignore-table`) |
| `-w`, `--where <EXPR>` | None | Filter exported data rows with a SQL `WHERE` predicate |
| `--drop-table` | Off | Emit `DROP TABLE IF EXISTS` before each `CREATE TABLE` (alias `--add-drop-table`) |
| `--if-not-exists` | Off | Rewrite `CREATE TABLE` to `CREATE TABLE IF NOT EXISTS` |
| `--batch-size <N>` | `250` | Rows per multi-row `INSERT` statement |
| `--compress <none\|zst\|gz>` | Auto from `-o` | Override stream compression (useful with `--all-databases -o dir/`) |
| `--dry-run` | Off | Compute exact per-table row counts, byte sizes, and BLAKE3 digest without writing output |
| `-o`, `--output <PATH>` | `stdout` | Destination file (`.sql`, `.sql.zst`, `.sql.gz`) or directory (for `--all-databases`) |
| `--json` / `--ai` / `--top <N>` | Human | Structured JSON or compact agent TSV receipt (requires `-o` or `--dry-run`) |

## `dinky export` / `dinkyexport` Options

| Option | Default | Purpose |
| :--- | :--- | :--- |
| `<TABLE>` or `-q`, `--query "<SQL>"` | Required | Export a full table or an arbitrary `SELECT` statement |
| `--format <csv\|tsv\|ndjson\|sql>` | Inferred from `-o`, else `csv` | Output serialization format |
| `-t`, `--table <SQL_TABLE>` | `<TABLE>` | Target table name for `--format sql` when using `--query` |
| `--no-header` | Header included | Omit the header line in CSV and TSV exports |
| `--batch-size <N>` | `250` | Rows per `INSERT` batch in `--format sql` |
| `--compress <none\|zst\|gz>` | Auto from `-o` | Stream compression |
| `-o`, `--output <PATH>` | `stdout` | Destination file (required when using `--ai` or `--json`) |

## `dinky restore` / `dinkyrestore` Options

| Option | Default | Purpose |
| :--- | :--- | :--- |
| `<in_file \| ->` | Required | Input file (plain, `.zst`, or `.gz`) or `-` for stdin |
| `--format <sql\|csv\|tsv\|ndjson>` | Auto from extension | Override format detection (alias `jsonl` for `ndjson`) |
| `-t`, `--table <NAME>` | None | Destination table (required for CSV, TSV, and NDJSON) |
| `--no-header` | Header expected | Treat line 1 of CSV/TSV as data instead of column names |
| `--batch-size <N>` | `250` | Rows per batched `INSERT` transaction chunk |
| `--json` / `--ai` | Human | Emit structured summary receipt with statement count, rows, and rows/sec |

## Behavior and Edge Cases

`dinky dump` and `dinky export` stream output through a 64 KiB buffer and incremental `HttpEncoder` (`zstd` or `gzip`), computing an incremental BLAKE3 digest of the emitted bytes without holding the entire dump in RAM. When `-o <file>` is set, output is written to `<file>.tmp.<pid>` and atomically renamed on completion so failed runs never leave partial dump files behind.

Passing `--ai` or `--json` to `dinky dump` without `-o <path>` or `--dry-run` exits with code `1` and `!err dinky:` on stderr so raw SQL is never mixed with structured metadata on stdout. `dinky export` enforces the same rule (`--ai` and `--json` require `-o <path>`).

When using `dinky dump --all-databases`, passing an existing directory or a path ending with `/` (or `\` on Windows) writes one file per database (`<dir>/<db>.sql`, `.sql.zst`, or `.sql.gz`). Passing a single file path streams all databases sequentially with `-- Database: <name>` headers.

Online remote `dinky backup -h ... -D <db> <dst.dinky>` (and `dinky admin ... backup-db <dst.dinky>`) copies user tables along with `_dinky_catalog` and `_dinky_stats` into a freshly compacted local `.dinky` file and renames it atomically.

## See Also

- [[Companion Wrappers|Companion-Wrappers]]
- [[dinky CLI|dinky-CLI]]
- [[Running dinky serve|Running-dinky-serve]]
- [Full dinky CLI Reference](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/dinky-cli.md)
