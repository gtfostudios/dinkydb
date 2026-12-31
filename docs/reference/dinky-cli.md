# dinky-cli

Command-line database administration, query, migration, knowledge-base, server daemon, offline documentation, and MCP stdio server binary (`dinky`).

- **Kind:** CLI
- **Status:** Built-in
- **AI Spec:** [docs/ai/reference/dinky-cli.txt](../ai/reference/dinky-cli.txt)

## Overview

`dinky` is the single binary used to initialize, inspect, check, compact, query, back up, dump, restore, serve, benchmark, and administer `dinkydb` databases. Commands that inspect state or return structured output support `--ai` (GTFO Agent-Readable CLI Output Standard v1.0) and `--top <N>` (`0` disables capping), and most also support `--json`. Passing `--ai` and `--json` together is rejected with `!err dinky:` on stderr and a non-zero exit code.

The CLI uses zero external argument parser crates (`clap`-free hand-rolled parsing) and is compiled with `#![forbid(unsafe_code)]`. Optional offline importers (`convert --from-sqlite`, `--to-sqlite`, `--from-wire`) are gated behind Cargo features `legacy-file-import` and `legacy-wire-import`.

## Summary Table

| Item | Syntax | Context / Scope | Default | TOML / CLI Key |
| --- | --- | --- | --- | --- |
| `--version` | `dinky --version \| -V` | Print version | None | `-V`, `--version` |
| `about` | `dinky about \| --about` | Print version and tagline | None | `about` |
| `init` | `dinky init <path.dinky> [--config <toml>] [--json \| --ai]` | Create empty database | profile `htap-fast` | `--config`, `--ai`, `--json` |
| `inspect` | `dinky inspect <path.dinky> [--deep] [--json \| --ai] [--top <N>]` | Superblock, tables, pages | `--top 25` | `--deep`, `--ai`, `--json`, `--top` |
| `check` | `dinky check <path.dinky> [--json \| --ai] [--quiet] [--top <N>]` | Integrity verification | alias `verify` | `--quiet`, `--ai`, `--json`, `--top` |
| `vacuum` | `dinky vacuum <path.dinky> [--into <dst.dinky>] [--json \| --ai]` | Compact and rewrite DB | in-place | `--into`, `--ai`, `--json` |
| `analyze` | `dinky analyze <path.dinky> [table] [--json \| --ai]` | Recompute table stats | all tables | `--ai`, `--json` |
| `kms` | `dinky kms <tpm-status\|status\|init\|rekey> ... [--json \| --ai]` | Envelope KMS and TPM2 | PCRs `0,2,7` | `--key-file`, `--tpm2`, `--pcr`, `--ai` |
| `wal` | `dinky wal <inspect\|checkpoint\|dump> <path.dinky\|.wal> [--table <T>] [--from-lsn <N>] [--to-lsn <N>] [--json \| --ai] [--top <N>]` | WAL inspection, flush, decode | None | `--table`, `--from-lsn`, `--ai`, `--json` |
| `diff` | `dinky diff <left> <right> [--table <T>] [--json \| --ai] [--top <N>]` | Structural/row diff | `--top 25` | `--table`, `--ai`, `--json`, `--top` |
| `top` | `dinky top [-h] [-P] [-S] [-p \| --password-file] [--interval-ms] [--once] [--json \| --ai] [--top <N>]` | Live server monitor | port `3466` | `--interval-ms`, `--once` |
| `bench` | `dinky bench [--rows <N>] [--reads <N>] [--path <file>] [--json \| --ai]` | Local read/write benchmark | temp file | `--rows`, `--reads`, `--path` |
| `completions` | `dinky completions <bash\|zsh\|fish\|powershell>` | Shell completion script | None | None |
| `exec` | `dinky exec <path.dinky> "<SQL>" [--ai] [--top <N>]` | One-shot local SQL | `--top 25` | `--ai`, `--top` |
| `explain` | `dinky explain (<file> \| -h -D) "<SQL>" [--analyze] [--json \| --ai] [--top <N>]` | Physical query plan | `--top 25` | `--analyze`, `--ai`, `--json` |
| `schema` | `dinky schema (<file> \| -h -D) [TABLE] [--ddl] [--json \| --ai] [--top <N>]` | Schema AST + BLAKE3 hash | `--top 25` | `--ddl`, `--ai`, `--json` |
| `recover` | `dinky recover <damaged.dinky> <rescued.dinky> [--force] [--json \| --ai]` | BLAKE3 page salvage + WAL | safe copy | `--force`, `--ai`, `--json` |
| `patch` | `dinky patch <create\|inspect\|apply> ... [--json \| --ai] [--top <N>]` | Authenticated `DKPATCH1` delta | BLAKE3 verified | `--table`, `-o`, `--force`, `--dry-run`, `--ai` |
| `sync` | `dinky sync <src.dinky> <dst.dinky> [--table <T>] [--no-catalog] [--dry-run] [--json \| --ai] [--top <N>]` | O(diff) Prolly delta sync | all tables + catalog | `--table`, `--no-catalog`, `--dry-run`, `--ai` |
| `pax` | `dinky pax <compact\|inspect> <path.dinky> [TABLE] [--out <seg.pax>] [--live] [--json \| --ai] [--top <N>]` | Cold PAX compaction & inspect | `_dinky_pax` | `--out`, `--live`, `--ai`, `--json` |
| `branch` | `dinky branch <list\|commit\|create\|log\|diff\|checkout\|merge> <path.dinky> ... [--json \| --ai] [--top <N>]` | Persistent Prolly branching | `main` | `--table`, `--from`, `--into`, `--checkout`, `--ai` |
| `search` | `dinky search <path.dinky> <TABLE> [--bm25 <q>] [--vector "[...]"] [--top-k <K>] [--rrf-k <F>] [--json \| --ai] [--top <N>]` | BM25/Vamana/RRF hybrid search | `--top-k 10`, `--rrf-k 60` | `--bm25`, `--vector`, `--column`, `--vec-column`, `--ai` |
| `index` | `dinky index <list\|stats\|rebuild> <path.dinky> [name_or_table] [--json \| --ai] [--top <N>]` | Index inspection & rebuild | all indexes | `--ai`, `--json`, `--top` |
| `live` | `dinky live <list\|inspect\|query> <path.dinky> [view] [--json \| --ai] [--top <N>]` | Incremental Z-set live views | `--top 25` | `--ai`, `--json`, `--top` |
| `json` | `dinky json <schema\|stats> <path.dinky> <TABLE> <COL> [--min-presence <0..1>] [--max-paths <N>] [--json \| --ai] [--top <N>]` | Auto-shredded JSONB stats | `0.10`, `512` | `--min-presence`, `--max-paths`, `--ai`, `--json` |
| `migrate` | `dinky migrate <status\|up\|verify> (<file> \| -h -D) --dir <DIR> [--dry-run] [--json \| --ai] [--top <N>]` | BLAKE3 SQL migrations | `_dinky_migrations` | `--dir`, `--dry-run`, `--ai`, `--json` |
| `backup` | `dinky backup (<src.dinky> <dst.dinky> \| -h -D <dst.dinky>) [--json \| --ai]` | Local/remote SI snapshot | compacted | `--ai`, `--json` |
| `dump` | `dinky dump (<file> \| -h (-D \| --all-databases)) [--schema-only \| --data-only] [--table <T>] [--exclude-table <T>] [--where <E>] [--drop-table] [--if-not-exists] [--dry-run] [-o <out>] [--json \| --ai]` | Streaming SQL dump (`.zst`/`.gz`) | stdout | `--all-databases`, `--where`, `--dry-run`, `--ai` |
| `restore` | `dinky restore (<file> \| -h -P -D \| -S -D) [--format sql\|csv\|tsv\|ndjson] [--table <T>] [--no-header] [--batch-size <N>] [--json \| --ai] <in \| ->` | Import SQL/CSV/TSV/NDJSON | alias `load` | `--format`, `--no-header`, `--batch-size`, `--ai` |
| `export` | `dinky export (<file> \| -h -D) (<T> \| --query "<SQL>") [--format csv\|tsv\|ndjson\|sql] [-o <out>] [--json \| --ai]` | Streaming table/query export | CSV stdout | `--query`, `--format`, `-o`, `--ai` |
| `config` | `dinky config <validate\|autotune\|show> ... [--json \| --ai]` | TOML validate, autotune, show | mode `server` | `--mode`, `--write`, `--ai`, `--json` |
| `ready` | `dinky ready [-h] [-P] [-S] [-D] [--timeout <S>] [--interval-ms <MS>] [--quiet] [--json \| --ai]` | Readiness probe/wait loop | single probe | `--timeout`, `--interval-ms`, `--ai` |
| `admin` | `dinky admin [-h] [-P] [-S] [-D] [-p \| --password-file] [--timeout <S>] [--json \| --ai] [--top <N>] <cmd>` | Remote daemon ops & DB lifecycle | `ping\|status\|databases\|stats\|checkpoint\|vacuum\|analyze\|create-db\|drop-db\|clone-db\|backup-db\|queries\|kill` | `--timeout`, `--if-not-exists`, `--if-exists`, `--ai` |
| `serve` | `dinky serve --data-dir <DIR> [OPTIONS]` | Multi-DB daemon | TCP `3465` / RPC `3466` | `--no-legacy-wire`, `--auto-tune` |
| `serve-rpc` | `dinky serve-rpc <path.dinky> --socket <path.sock>` | Standalone `0o600` KV RPC | Unix only | `--socket` |
| `kb` | `dinky kb [--source <DIR>]... [--index <kb.dinky>] [--ai] [--top <N>] <cmd>` | Markdown BM25 KB engine | `index\|search\|tags\|peek\|get\|refs\|stale\|status` | `--source`, `--index`, `--ai` |
| `convert` | `dinky convert <--from-sqlite \| --to-sqlite \| --from-wire> ... [--json \| --ai]` | Opt-in legacy importers | feature-gated | `--profile`, `--verify`, `--batch-size`, `--ai` |
| `docs` | `dinky docs <list\|topic\|item\|search> [--kind <K>] [--ai \| --json] [--top <N>]` | Offline embedded reference | aliases `module`, `directive` | `--kind`, `--ai`, `--json`, `--top` |
| `mcp` | `dinky mcp` | Read-only stdio JSON-RPC 2.0 | 8 read-only tools | stdio only |
| `wrappers` | `dinkydump`, `dinkyrestore`, `dinkybackup`, `dinkyexport`, `dinkyadmin`, `dinkycheck`, `dinkytop`, `dinkybench`, `dinkydiff`, `dinkykb`, `dinkyd`, `dinkysync`, `dinkypax` | Multi-call `argv[0]` aliases | symlinks / `.cmd` shims | `argv[0]` |
| `--ai` | 4-prefix wire grammar (`@`, `#`, `>`, `!err`) | Agent-readable TSV output | `--top 25`, cell cap `96` | `--ai`, `--top` |

## Concise Examples

Initialize, run a query, and inspect a database in `--ai` mode:

```bash
dinky init app.dinky
dinky exec app.dinky "CREATE TABLE users (id INT PRIMARY KEY, name TEXT);"
dinky exec app.dinky "SELECT id, name FROM users;" --ai --top 10
dinky inspect app.dinky --deep --ai
```

Run a daemon and check fleet status remotely:

```bash
dinky serve --data-dir /var/lib/dinkydb --socket /run/dinkydb/dinkydb.sock --auto-tune server
dinky admin -S /run/dinkydb/dinkydb-rpc.sock status --ai
```

Dump and restore a table:

```bash
dinky dump app.dinky --table users -o users.sql.zst
dinky restore app.dinky --format sql users.sql.zst
```

Query offline reference docs or start the read-only MCP server:

```bash
dinky docs search autotune --ai --top 5
dinky docs item SqlServerConfig --json
dinky mcp
```

## Item Reference

### `--version`

`dinky --version` or `dinky -V`. Prints `dinkydb <CARGO_PKG_VERSION>` and exits `0`.

### `about`

`dinky about` or `dinky --about`. Prints version and tagline.

### `init`

`dinky init <path.dinky> [--config <dinkydb.toml>]`. Opens/initializes a new `.dinky` file (default profile `HtapFast` when `--config` is omitted) and prints format version, page size, and isolation mode.

### `inspect`

`dinky inspect <path.dinky> [--deep] [--json | --ai] [--top <N>]`. Reports superblock metadata, table counts, and optional deep B+Tree/page diagnostics (`--deep`).

### `check`

`dinky check <path.dinky> [--json | --ai] [--quiet] [--top <N>]` (alias: `verify`). Verifies page checksums, superblock integrity, and structural invariants.

### `vacuum`

`dinky vacuum <path.dinky> [--into <dst.dinky>] [--json]`. Compacts pages and reclaims dead MVCC space in place or writes a compacted copy to `--into`.

### `analyze`

`dinky analyze <path.dinky> [table] [--json | --ai]`. Recomputes optimizer statistics for one table or all tables.

### `kms`

`dinky kms <subcommand> ... [--json]`. Subcommands:

- `tpm-status [--device <PATH>]`: Checks TPM2 device availability and capabilities.
- `status <path.dinky> [--json]`: Shows envelope encryption status and key slot metadata.
- `init <path.dinky> [--key-file <PATH> | --tpm2] [--pcr 0,2,7] [--recovery-passphrase-file <PATH>]`: Creates an encryption key envelope.
- `rekey <path.dinky> --old-key-file <PATH> --new-key-file <PATH> [--page-size <N>]`: Rotates the database encryption key.

### `wal`

`dinky wal <inspect | checkpoint | dump> <path.dinky|.wal> [--table <T>] [--from-lsn <N>] [--to-lsn <N>] [--json | --ai] [--top <N>]`. Inspects WAL frame counts/bytes, forces a checkpoint flush, or decodes BLAKE3-verified WAL batches and row operations (`create_table`, `drop_table`, `put`, `delete`).

### `diff`

`dinky diff <left.dinky> <right.dinky> [--table <NAME>] [--json | --ai] [--top <N>]`. Compares schemas and row data between two `.dinky` files.

### `top`

`dinky top [-h <HOST>] [-P <PORT>] [-S <SOCK>] [-p <PW> | --password-file <PATH>] [--interval-ms <N>] [--once] [--json | --ai] [--top <N>]`. Displays live server fleet telemetry and per-database counters.

### `bench`

`dinky bench [--rows <N>] [--reads <N>] [--path <file.dinky>] [--json | --ai]`. Runs a local write and read micro-benchmark.

### `completions`

`dinky completions <bash | zsh | fish | powershell>`. Emits shell completion scripts to stdout.

### `exec`

`dinky exec <path.dinky> "<SQL>" [--ai] [--top <N>]`. Opens a local `.dinky` file with `HtapFast` profile and executes one SQL statement. Rejects `--json` (use `--ai` or `dinky-client --format json`).

### `schema`

`dinky schema (<path.dinky> | -h <HOST> [-P <PORT>] -D <DB> | -S <SOCK> -D <DB>) [-p <PW> | --password-file <PATH>] [TABLE] [--ddl] [--json | --ai] [--top <N>]`. Parses `_dinky_catalog` and DDL ASTs to inspect tables, columns, foreign keys, secondary indexes (`btree`, `vamana`, `bm25`), views, triggers, and a deterministic BLAKE3 schema fingerprint (`--ddl` prints executable SQL DDL).

### `recover`

`dinky recover <damaged.dinky> <rescued.dinky> [--force] [--json | --ai]`. Audits every page frame via BLAKE3, recovers intact tables cleanly or salvages raw `RowBTreeLeaf` pages when page 0 or inner pages are corrupt, replays valid sibling `.wal` batches while skipping torn tails, and atomically writes `<rescued.dinky>`.

### `patch`

`dinky patch <create <base.dinky> <target.dinky> --table <T> -o <out.dkpatch> | inspect <file.dkpatch> | apply <dst.dinky> --table <T> <file.dkpatch> [--force] [--dry-run]> [--json | --ai] [--top <N>]`. Creates, verifies, and applies BLAKE3-authenticated `DKPATCH1` Prolly delta patches with O(diff) subtree skipping.

### `sync`

`dinky sync <src.dinky> <dst.dinky> [--table <T>] [--include-catalog | --no-catalog] [--dry-run] [--json | --ai] [--top <N>]` (wrapper: `dinkysync`). Computes O(diff) Prolly deltas from `<src.dinky>` to `<dst.dinky>` across one table or all user tables plus `_dinky_catalog` and applies them atomically.

### `pax`

`dinky pax <compact <path.dinky> [TABLE] [--out <seg.pax>] | inspect (<path.dinky> [TABLE] | <seg.pax>) [--live]> [--json | --ai] [--top <N>]` (wrapper: `dinkypax`). Compacts SQL tables into 1024-row cold PAX columnar segments persisted in `_dinky_pax` (or standalone `.pax` files) and inspects per-column codecs (`AdaptiveInt`, `ALP`, `DICT-FSST`, `Bytes`), NULL bitmaps, BRIN ranges, Grafite filters, and PGM/RadixSpline learned indexes.

### `branch`

`dinky branch <list | commit | create | log | diff | checkout | merge> <path.dinky> ... [--json | --ai] [--top <N>]`. Persistent Git-like Prolly branching stored in `_dinky_branch_meta` and `_dinky_branch_chunks` with zero-copy structural sharing, O(diff) branch diffs, time-travel checkout, and 3-way merge conflict reporting.

### `search`

`dinky search <path.dinky> <TABLE> [--bm25 <query>] [--vector "[f32,...]"] [--column <col>] [--vec-column <col>] [--top-k <K>] [--rrf-k <F>] [--json | --ai] [--top <N>]`. Runs native Block-Max WAND BM25 lexical search, Vamana semantic vector search, or Reciprocal Rank Fusion hybrid search directly on a `.dinky` table.

### `index`

`dinky index <list | stats | rebuild> <path.dinky> [name_or_table] [--json | --ai] [--top <N>]`. Lists, profiles (`_dinky_idx_*` sizes, BM25 vocabulary/`avgdl`, Vamana dims, R-Tree counts), and rebuilds catalog indexes.

### `live`

`dinky live <list | inspect | query> <path.dinky> [view_name] [--json | --ai] [--top <N>]`. Inspects and queries incremental Z-set `CREATE LIVE VIEW` definitions directly through `QueryEngine`.

### `json`

`dinky json <schema | stats> <path.dinky> <TABLE> <COLUMN> [--min-presence <0..1>] [--max-paths <N>] [--json | --ai] [--top <N>]`. Discovers auto-promoted subcolumnar JSONB paths (`INT`, `FLOAT`, `BOOL`, `TEXT`) and measures compression ratios via `ShreddedJsonColumn`.

### `migrate`

`dinky migrate <status | up | verify> (<path.dinky> | -h <HOST> [-P <PORT>] -D <DB> | -S <SOCK> -D <DB>) [-p <PW>] --dir <migrations/> [--dry-run] [--json | --ai] [--top <N>]`. Applies and verifies lexicographically ordered `*.sql` migrations with BLAKE3-256 checksum drift detection in `_dinky_migrations`.

### `backup`

`dinky backup (<src.dinky> <dst.dinky> | -h <HOST> [-P <PORT>] -D <DB> [-p <PW> | --password-file <PATH>] <dst.dinky> | -S <SOCK> -D <DB> <dst.dinky>) [--json | --ai]` (wrapper: `dinkybackup`). Streams tables from a local MVCC `Si` read-only snapshot or a live remote `DNKY` v2 server into compacted B+Trees, checkpoints, and atomically renames to `<dst.dinky>`.

### `dump`

`dinky dump (<path.dinky> | -h <HOST> [-P <PORT>] (-D <DB> | --all-databases) | -S <SOCK> (-D <DB> | --all-databases)) [-p <PW> | --password-file <PATH>] [--schema-only | --data-only] [--table <NAME>]... [--exclude-table <NAME>]... [--where <EXPR>] [--drop-table] [--if-not-exists] [--batch-size <N>] [--compress none|zst|gz] [--dry-run] [-o <out.sql[.zst|.gz] | dir/>] [--json | --ai] [--top <N>]` (wrapper: `dinkydump`). Streams DDL and batched `INSERT` statements with optional streaming `.zst`/`.gz` compression, atomic output rename, and BLAKE3 digest receipts (`--ai`/`--json` require `-o` or `--dry-run`). Single-table dumps preserve indexes and triggers belonging to the selected table.

### `restore`

`dinky restore (<path.dinky> | -h <HOST> [-P <PORT>] -D <DB> | -S <SOCK> -D <DB>) [-p <PW> | --password-file <PATH>] [--format sql|csv|tsv|ndjson] [--table <NAME>] [--no-header] [--batch-size <N>] [--json | --ai] <in_file | ->` (aliases: `load`, `dinkyrestore`). Imports SQL dumps or delimited/NDJSON data from a file or stdin.

### `export`

`dinky export (<path.dinky> | -h <HOST> [-P <PORT>] -D <DB> | -S <SOCK> -D <DB>) [-p <PW> | --password-file <PATH>] (<TABLE> | --query "<SQL>") [--format csv|tsv|ndjson|sql] [--table <SQL_TABLE>] [--no-header] [--batch-size <N>] [--compress none|zst|gz] [-o <out[.zst|.gz]>] [--json | --ai]` (wrapper: `dinkyexport`). Streams table or query results to CSV, TSV, NDJSON, or SQL `INSERT` batches with optional streaming `.zst`/`.gz` compression (`--ai`/`--json` require `-o`).

### `config`

`dinky config <validate <dinkydb.toml> | autotune [--mode embedded|edge|server|dedicated] [--config <toml>] [--data-dir <DIR>] [--ram-mib <N>] [--cpus <N>] [--dbs <N>] [--storage nvme|ssd|hdd|unknown] [--write <out.toml>] | show <path.dinky> [--config <toml>]> [--json | --ai] [--top <N>]`. Validates TOML v1.1 configs with operational warnings, computes or writes host auto-tuning plans, or inspects merged superblock + host settings.

### `explain`

`dinky explain (<path.dinky> | -h <HOST> [-P <PORT>] -D <DB> | -S <SOCK> -D <DB>) [-p <PW> | --password-file <PATH>] "<SQL>" [--analyze] [--json | --ai] [--top <N>]`. Displays physical query plans and, with `--analyze`, runs the query to report actual rows, timing, and external-spill statistics.

### `ready`

`dinky ready [-h <HOST>] [-P <PORT>] [-S <SOCK>] [-D <DB>] [-p <PW> | --password-file <PATH>] [--timeout <SECS>] [--interval-ms <MS>] [--quiet] [--json | --ai]`. Probes `DNKY` v2 readiness once (`--timeout 0`) or polls until ready or timeout expires.

### `wrappers`

Multi-call `argv[0]` companion aliases sharing the single `dinky` binary via Unix symlinks or Windows `.cmd` shims: `dinkydump` (`dump`), `dinkyrestore` (`restore`), `dinkybackup` (`backup`), `dinkyexport` (`export`), `dinkyadmin` (`admin`), `dinkycheck` (`check`), `dinkytop` (`top`), `dinkybench` (`bench`), `dinkydiff` (`diff`), `dinkykb` (`kb`), `dinkyd` (`serve`), `dinkysync` (`sync`), and `dinkypax` (`pax`).

### `admin`

`dinky admin [-h <HOST>] [-P <PORT>] [-S <SOCK>] [-D <DB>] [-p <PW> | --password-file <PATH>] [--timeout <SECS>] [--json | --ai] [--top <N>] <ping|status|databases|stats|checkpoint|vacuum|analyze>`. Executes administrative RPCs against a running `dinky serve` instance.

### `serve`

`dinky serve --data-dir <DIR>` starts `DinkySqlServer`. Flags:

- `--socket <PATH>`: Primary Unix socket (`0o660`; legacy v10 SQL unless `--no-legacy-wire` is set).
- `--tcp <HOST:PORT>`: Legacy v10 SQL TCP address (defaults to `127.0.0.1:3465` when neither `--socket` nor `--tcp` is passed).
- `--rpc-socket <PATH>` \| `--no-rpc-socket`: Native `DNKY` v2 Unix socket override or disable.
- `--rpc-tcp <HOST:PORT>` \| `--no-rpc-tcp`: Native `DNKY` v2 TCP address override or disable (defaults to `127.0.0.1:3466` when `--tcp` uses `3465`).
- `--no-legacy-wire`: Disables v10 SQL wire listeners and serves pure `DNKY` v2 on `--socket`.
- `--auto-tune [off|embedded|edge|server|dedicated]`: Enables RAM/CPU/storage auto-tuning (bare flag defaults to `server`).
- `--buffer-pool-mib <MIB>`: Shared buffer pool ceiling (default `64`).
- `--max-connections <N>`: Max concurrent client connections (default `64`).
- `--max-open-dbs <N>`: Max simultaneously open `.dinky` handles before LRU eviction (default `64`).
- `--idle-timeout <SECS>`: Idle non-transaction connection timeout (`0` disables; default `300`).
- `--idle-tx-timeout <SECS>`: Idle-in-transaction rollback timeout (`0` disables; default `30`).
- `--password <PW>` \| `--password-file <PATH>`: Authentication secret (mutually exclusive).
- `--config <dinkydb.toml>`: Storage and auto-tune TOML configuration file.

### `serve-rpc`

`dinky serve-rpc <path.dinky> --socket <path.sock>`. Binds a standalone `0o600` Unix-domain KV RPC server (`DinkyServer`). On non-Unix platforms prints an error pointing to `dinky serve --rpc-tcp`.

### `kb`

`dinky kb [--source <DIR>]... [--index <kb.dinky>] [--ai] [--top <N>] <index|search|tags|peek|get|refs|stale|status>`. Persistent Markdown knowledge-base engine backed by `.dinky` (`EdgeFlash`) and `dinkydb_search::Bm25Index` (Block-Max WAND). Rejects `--json` (use `--ai`).

### `convert`

Feature-gated offline migration subcommand:

- `--from-sqlite <in.db> <out.dinky> [--profile edge-flash|htap-fast] [--verify]` (alias `--from-legacy-file`, requires `legacy-file-import`)
- `--to-sqlite <in.dinky> <out.db>` (alias `--to-legacy-file`, requires `legacy-file-import`)
- `--from-wire <db_name> [--socket <PATH> | --host <HOST:PORT>] [--user <USER>] [--password <PW>] [--batch-size <N>] [--config <toml>] --to <out.dinky>` (requires `legacy-wire-import`)

### `docs`

Offline embedded reference browser backed by `docs/ai/topics.tsv` and `docs/ai/items.tsv`:

- `dinky docs list [--kind <KIND>] [--ai | --json] [--top <N>]` (also `--list` or bare `dinky docs`)
- `dinky docs topic <name> [--ai | --json] [--top <N>]` (alias `module`)
- `dinky docs item <name> [--ai | --json]` (alias `directive`)
- `dinky docs search <query> [--ai | --json] [--top <N>]`

Exact case-insensitive match runs first; misses suggest up to 3 closest names with Levenshtein distance `<= 3`, emit `!err dinky: not_found: ...` on stderr in `--ai` mode, and exit non-zero.

### `mcp`

`dinky mcp`. Pure-Rust read-only stdio line-delimited JSON-RPC 2.0 server (`protocolVersion: "2024-11-05"`, zero diagnostics on stdout, stderr only). Supports `initialize`, `notifications/initialized`, `notifications/cancelled`, `ping`, `tools/list`, and `tools/call`. Exposes 8 strictly read-only tools with zero host filesystem reads, writes, network, or shell access:

1. `docs_list_topics` (`kind?`, `limit?`)
2. `docs_get_topic` (`name`, `limit?`)
3. `docs_get_item` (`name`)
4. `docs_search` (`query`, `limit?`)
5. `config_validate` (`toml`)
6. `config_autotune_plan` (`toml?`, `ram_mib?`, `cpus?`, `db_count?`, `storage_class?`)
7. `sql_parse` (`sql`)
8. `sql_explain` (`schema_sql?`, `query_sql`)

`sql_parse` and `sql_explain` execute strictly in memory and explicitly reject host-path statements (`ATTACH DATABASE`, `DETACH DATABASE`, `VACUUM INTO`).

### `--ai`

GTFO Agent-Readable CLI Output Standard v1.0 wire grammar using four line prefixes:

- `@dinky k=v ...`: Single-line summary header with explicit units and 2-decimal rounded floats (affirmative 1-line receipt when row count is `0`).
- `#<section>[shown/total]\tcol1\tcol2...`: Schema-once TSV header followed by sanitized single-line data rows (`-` for `NULL`/empty, 60/40 `head~tail` middle-truncation at `96` chars).
- `> omitted=<N> next="<hint>"`: Emitted strictly when `total > shown`.
- `!err dinky: <msg> [hint: <hint>]`: Single-line error on stderr.

Default row cap is `25` (`--top 0` disables capping). Exit codes: `ExitCode::SUCCESS` (`0`) on success, `ExitCode::FAILURE` (`1`) on command/SQL/lookup errors, and `ExitCode::from(2)` on `dinky kb` option errors.

## Security, Performance, and Operational Notes

- **Mutual exclusion:** `--ai` and `--json` cannot be combined on any subcommand.
- **Password handling:** Prefer `--password-file` over `--password` to avoid leaking secrets into process lists. `dinky serve` rejects passing both flags together.
- **Self-confinement:** `dinky serve` enables Landlock filesystem confinement and W^X seccomp filtering after binding sockets.
- **MCP sandbox:** `dinky mcp` performs zero disk I/O, zero network I/O, and rejects `ATTACH`, `DETACH`, and `VACUUM INTO` in `sql_parse` and `sql_explain`.

## Live Diagnostics and Introspection

- `dinky inspect <file> --deep --ai` inspects on-disk layout without modifying the file.
- `dinky check <file> --ai` verifies checksums and invariants.
- `dinky admin status --ai` and `dinky top --once --ai` monitor running daemons.
- `dinky kb status --ai` and `dinky kb stale --ai` report KB index health and expired entries.

## Compatibility Deltas and See Also

- `dinky exec` and `dinky kb` support `--ai` but reject `--json`.
- `dinky convert` flags return an error unless compiled with `--features legacy-file-import,legacy-wire-import`.
- See also: [server-wire.md](server-wire.md), [wire-client.md](wire-client.md), [dinky-shell-client.md](dinky-shell-client.md).
