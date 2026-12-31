# dinky

The `dinky` binary handles database initialization, offline integrity checks, BLAKE3 recovery, schema inspection, query explanation, streaming dumps/exports, backups, Prolly delta sync/branching, PAX compaction, hybrid search, live views, JSONB shredding inspection, SQL migrations, config validation, KMS management, diffing, benchmarking, and running the `dinky serve` daemon. Thirteen multi-call [[Companion Wrappers|Companion-Wrappers]] (`dinkydump`, `dinkyrestore`, `dinkybackup`, `dinkyexport`, `dinkyadmin`, `dinkycheck`, `dinkytop`, `dinkybench`, `dinkydiff`, `dinkykb`, `dinkyd`, `dinkysync`, `dinkypax`) share this same binary.

## Synopsis

```sh
dinky <subcommand> [OPTIONS] [ARGS]
```

## Common Examples

Initialize a database with a TOML config, inspect its schema, and run a query:

```sh
dinky init app.dinky --config config/dinkydb.example.toml --ai
dinky schema app.dinky --ai
dinky exec app.dinky "SELECT count(*) FROM notes;" --ai
```

Verify page checksums, superblock metadata, and WAL state (or decode WAL ops):

```sh
dinky check app.dinky --ai
dinky inspect app.dinky --deep --ai
dinky wal dump app.dinky --ai --top 20
```

Take a local or online remote snapshot backup, or stream a compressed SQL dump:

```sh
dinky backup app.dinky backups/app-2026.dinky --ai
dinky backup -h 127.0.0.1 -P 3466 -D app backups/app-live.dinky --ai
dinkydump app.dinky -o backups/app.sql.zst --ai
```

Wait for a server to accept connections and inspect active sessions:

```sh
dinky ready -h 127.0.0.1 -P 3466 --timeout 10 --ai
dinky admin -S /run/dinkydb/dinkydb-rpc.sock status --ai
dinky admin -S /run/dinkydb/dinkydb-rpc.sock queries --ai
```

Validate a TOML config or generate a host-tuned config plan:

```sh
dinky config autotune --mode server --write /etc/dinkydb/dinkydb.toml --ai
dinky config validate /etc/dinkydb/dinkydb.toml --ai
```

## Subcommands and Options

| Subcommand | Key Flags and Arguments | Purpose |
| :--- | :--- | :--- |
| `--version`, `-V` | None | Print `dinkydb` version |
| `about` | None | Print version and tagline |
| `init` | `<path.dinky> [--config <dinkydb.toml>] [--json \| --ai]` | Create a new `.dinky` database |
| `exec` | `<path.dinky> "<SQL>" [--ai] [--top <N>]` | Execute one SQL statement against a local file |
| `explain` | `(<path.dinky> \| -h <HOST> -D <DB>) "<SQL>" [--analyze] [--json \| --ai] [--top <N>]` | Inspect physical query plan and optional live execution/spill metrics |
| `schema` | `(<path.dinky> \| -h <HOST> -D <DB>) [TABLE] [--ddl] [--json \| --ai] [--top <N>]` | Inspect tables, columns, FKs, indexes, views, triggers, and BLAKE3 schema hash |
| `inspect` | `<path.dinky> [--deep] [--json \| --ai] [--top <N>]` | Show header metadata, sizes, and optional per-table scan |
| `check`, `verify` | `<path.dinky> [--json \| --ai] [--quiet] [--top <N>]` | Verify BLAKE3 page frames, superblock, WAL, and B+Trees |
| `recover` | `<damaged.dinky> <rescued.dinky> [--force] [--json \| --ai]` | Salvage intact tables or raw BLAKE3 leaf pages plus valid WAL batches |
| `patch` | `<create\|inspect\|apply> ... [--json \| --ai] [--top <N>]` | Create, inspect, and apply authenticated `DKPATCH1` Prolly delta patches |
| `sync` | `<src.dinky> <dst.dinky> [--table <T>] [--no-catalog] [--dry-run] [--json \| --ai] [--top <N>]` | O(diff) BLAKE3 Prolly table/database delta sync (wrapper: `dinkysync`) |
| `pax` | `<compact\|inspect> <path.dinky> [TABLE] [--out <seg.pax>] [--live] [--json \| --ai] [--top <N>]` | Compact SQL tables into cold PAX blocks and inspect codecs/indexes (wrapper: `dinkypax`) |
| `branch` | `<list\|commit\|create\|log\|diff\|checkout\|merge> <path.dinky> ... [--json \| --ai] [--top <N>]` | Persistent content-addressed Prolly branching, time-travel checkout, and 3-way merge |
| `search` | `<path.dinky> <TABLE> [--bm25 <q>] [--vector "[...]"] [--top-k <K>] [--rrf-k <F>] [--json \| --ai] [--top <N>]` | Native Block-Max WAND BM25, Vamana vector, and RRF hybrid search |
| `index` | `<list\|stats\|rebuild> <path.dinky> [name_or_table] [--json \| --ai] [--top <N>]` | Inspect and rebuild `BTREE`, `VAMANA`, `BM25`, and `RTREE` indexes |
| `live` | `<list\|inspect\|query> <path.dinky> [view] [--json \| --ai] [--top <N>]` | Inspect and query incremental Z-set `CREATE LIVE VIEW` definitions |
| `json` | `<schema\|stats> <path.dinky> <TABLE> <COL> [--min-presence <0..1>] [--max-paths <N>] [--json \| --ai] [--top <N>]` | Discover auto-shredded JSONB subcolumns and compression ratios |
| `migrate` | `<status\|up\|verify> (<path.dinky> \| -h <HOST> -D <DB>) --dir <DIR> [--dry-run] [--json \| --ai] [--top <N>]` | Run and verify BLAKE3-checksummed SQL migrations (`_dinky_migrations`) |
| `vacuum` | `<path.dinky> [--into <dst.dinky>] [--json \| --ai]` | Two-phase compaction or snapshot copy |
| `analyze` | `<path.dinky> [table] [--json \| --ai]` | Refresh `_dinky_stats` optimizer statistics |
| `kms` | `<tpm-status\|status\|init\|rekey> ... [--json \| --ai]` | Manage 2-slot DKMS envelopes, TPM 2.0, and DEK rekey |
| `wal` | `<inspect\|checkpoint\|dump> <path.dinky\|.wal> [--table <T>] [--from-lsn <N>] [--to-lsn <N>] [--json \| --ai] [--top <N>]` | Inspect WAL frames, force a checkpoint, or decode WAL ops |
| `diff` | `<left.dinky> <right.dinky> [--table <T>] [--json \| --ai] [--top <N>]` | Structural O(diff) table comparison |
| `top` | `[-h <HOST>] [-P <PORT>] [-S <SOCK>] [--once] [--json \| --ai] [--top <N>]` | Live server telemetry view |
| `bench` | `[--rows <N>] [--reads <N>] [--path <file.dinky>] [--json \| --ai]` | Built-in smoke benchmark |
| `backup` | `(<src.dinky> <dst.dinky> \| -h <HOST> -D <DB> <dst.dinky>) [--json \| --ai]` | Atomic local MVCC snapshot or live remote `DNKY` v2 backup |
| `dump` | `(<path.dinky> \| -h <HOST> (-D <DB> \| --all-databases)) [--schema-only\|--data-only] [--table <T>] [--exclude-table <T>] [--where <E>] [--drop-table] [--if-not-exists] [--compress none\|zst\|gz] [--dry-run] [-o <out>] [--json \| --ai]` | Stream portable SQL schema or data (`.sql`, `.zst`, `.gz`) |
| `restore`, `load` | `(<path.dinky> \| -h <HOST> -D <DB>) [--format sql\|csv\|tsv\|ndjson] [--table <T>] [--no-header] [--batch-size <N>] [--json \| --ai] <in_file \| ->` | Import SQL, CSV, TSV, or NDJSON |
| `export` | `(<path.dinky> \| -h <HOST> -D <DB>) (<TABLE> \| --query "<SQL>") [--format csv\|tsv\|ndjson\|sql] [-o <out>] [--json \| --ai]` | Stream table or query results to CSV, TSV, NDJSON, or SQL |
| `config` | `<validate <toml> \| autotune [--mode M] [--write out.toml] \| show <file.dinky>> [--json \| --ai]` | Validate TOML v1.1 configs, compute host auto-tune plans, or inspect effective settings |
| `ready` | `[-h <HOST>] [-P <PORT>] [-S <SOCK>] [-D <DB>] [--timeout <SECS>] [--interval-ms <MS>] [--quiet] [--json \| --ai]` | `pg_isready`-style readiness probe and wait loop over `DNKY` v2 |
| `admin` | `[-h <HOST>] [-P <PORT>] [-S <SOCK>] [-D <DB>] [-p <PW> \| --password-file <PATH>] [--timeout <SECS>] [--json \| --ai] [--top <N>] <ping\|status\|databases\|stats\|checkpoint\|vacuum\|analyze\|create-db\|drop-db\|clone-db\|backup-db\|queries\|kill>` | Remote server health, DB lifecycle, online backup, and session control |
| `serve` | `--data-dir <DIR> [--socket <PATH>] [--tcp <HOST:PORT>] [--rpc-socket <PATH> \| --no-rpc-socket] [--rpc-tcp <HOST:PORT> \| --no-rpc-tcp] [--no-legacy-wire] [--auto-tune <mode>] [--buffer-pool-mib <MIB>] [--max-connections <N>] [--max-open-dbs <N>] [--idle-timeout <SECS>] [--idle-tx-timeout <SECS>] [--password <PW>] [--password-file <PATH>] [--config <dinkydb.toml>]` | Start the multi-database daemon (wrapper: `dinkyd`) |
| `serve-rpc` | `<path.dinky> --socket <path.sock>` | Serve one database on a Unix socket |
| `kb` | `[--source <DIR>]... [--index <kb.dinky>] [--ai] [--top <N>] <index\|search\|tags\|peek\|get\|refs\|stale\|status>` | Local knowledge-base indexer and search |
| `completions` | `<bash\|zsh\|fish\|powershell>` | Generate shell completion scripts for `dinky`, `dinky-client`, and all 13 wrappers |
| `convert` | `--from-legacy-file\|--to-legacy-file\|--from-wire ... [--json \| --ai]` (aliases `--from-sqlite`, `--to-sqlite`) | Optional compile-time legacy importers |
| `docs` | `<list\|topic\|item\|search> [--kind <K>] [--ai \| --json] [--top <N>]` | Offline reference docs lookup embedded in binary |
| `mcp` | None (stdio JSON-RPC 2.0) | Read-only stdio MCP server with 8 docs/config/SQL tools |

## Behavior and Edge Cases

Most read and diagnostic subcommands exit with code `0` on success and `1` (`ExitCode::FAILURE`) on errors. `dinky wal inspect` exits `1` when `truncated_tail_bytes > 0`, and `dinky kms tpm-status` exits `1` when the TPM device is unavailable.

`--ai` and `--json` are mutually exclusive across all subcommands. On `dinky exec` and `dinky kb`, `--json` is not supported (use `--ai` or `dinky-client --format json`). On `dinky dump` and `dinky export`, `--ai` and `--json` require `-o <path>` (or `--dry-run` on `dump`) so raw output streams are never mixed with structured metadata on stdout.

`dinky backup` opens local sources read-only (or pulls remote tables including `_dinky_catalog` and `_dinky_stats` over `DNKY` v2), writes to `<dst.dinky>.tmp.<pid>`, checkpoints, removes temporary `.wal` files, and atomically renames onto `<dst.dinky>`.

On Linux, `dinky serve` re-execs itself once with `MALLOC_ARENA_MAX` clamped to `2..=8` and `MALLOC_TRIM_THRESHOLD_=131072` unless `MALLOC_ARENA_MAX` or `DINKY_NO_ARENA_TUNE` is already set. After binding sockets, it applies Landlock filesystem and seccomp self-confinement where supported.

`dinky serve-rpc` is Unix-only. On Windows, use `dinky serve --data-dir <DIR> --rpc-tcp 127.0.0.1:3466 --no-legacy-wire`.

## Differences from SQLite CLI

`dinky` splits administrative operations (`dinky check`, `dinky vacuum`, `dinky backup`, `dinky wal`) from interactive SQL querying, which lives in [[dinky-client|dinky-client]]. There are no `.mode` or `PRAGMA` commands inside `dinky exec`.

`dinky convert` requires compiling with `--features legacy-file-import` or `--features legacy-wire-import`; without those features it exits with an error message.

## See Also

- [[Companion Wrappers|Companion-Wrappers]]
- [[dinkydump]]
- [[dinkyadmin]]
- [[dinkycheck]]
- [[dinkybench]]
- [[dinkysync]]
- [[dinkypax]]
- [[dinky migrate|dinky-migrate]]
- [[dinkykb]]
- [[Dump, Restore, and Export|Dump-Restore-and-Export]]
- [[Sync, Branching, and HTAP Tools|Sync-Branching-and-HTAP-Tools]]
- [[Hybrid Search, JSONB, and Live Views|Hybrid-Search-JSONB-and-Live-Views]]
- [[Migrating from SQLite|Migrating-from-SQLite]]
- [[Migrating from MySQL and MariaDB|Migrating-from-MySQL-and-MariaDB]]
- [[dinky-client|dinky-client]]
- [[Running dinky serve|Running-dinky-serve]]
- [[AI Docs and MCP|AI-Docs-and-MCP]]
- [Full dinky CLI Reference](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/dinky-cli.md)
