# dinky

The `dinky` binary handles database initialization, offline integrity checks, backups, dumps, KMS management, diffing, benchmarking, and running the `dinky serve` daemon.

## Synopsis

```sh
dinky <subcommand> [OPTIONS] [ARGS]
```

## Common Examples

Initialize a database with a TOML config and run a query:

```sh
dinky init app.dinky --config config/dinkydb.example.toml
dinky exec app.dinky "SELECT count(*) FROM notes;"
```

Verify page checksums, superblock metadata, and WAL state:

```sh
dinky check app.dinky
dinky inspect app.dinky --deep
```

Take a consistent snapshot backup while the file is readable:

```sh
dinky backup app.dinky backups/app-2026.dinky
```

Inspect a running server from a script using compact agent output:

```sh
dinky admin -S /run/dinkydb/dinkydb-rpc.sock status --ai
```

Compare two `.dinky` files using BLAKE3 `ProllyTree` subtree skipping:

```sh
dinky diff left.dinky right.dinky --json
```

## Subcommands and Options

| Subcommand | Key Flags and Arguments | Purpose |
| :--- | :--- | :--- |
| `--version`, `-V` | None | Print `dinkydb` version |
| `about` | None | Print version and tagline |
| `init` | `<path.dinky> [--config <dinkydb.toml>]` | Create a new `.dinky` database |
| `exec` | `<path.dinky> "<SQL>" [--ai] [--top <N>]` | Execute one SQL statement against a local file |
| `inspect` | `<path.dinky> [--deep] [--json \| --ai] [--top <N>]` | Show header metadata, sizes, and optional per-table scan |
| `check`, `verify` | `<path.dinky> [--json \| --ai] [--quiet] [--top <N>]` | Verify BLAKE3 page frames, superblock, WAL, and B+Trees |
| `vacuum` | `<path.dinky> [--into <dst.dinky>] [--json]` | Two-phase compaction or snapshot copy |
| `analyze` | `<path.dinky> [table] [--json \| --ai]` | Refresh `_dinky_stats` optimizer statistics |
| `kms` | `<tpm-status\|status\|init\|rekey> ... [--json]` | Manage 2-slot DKMS envelopes, TPM 2.0, and DEK rekey |
| `wal` | `<inspect\|checkpoint> <path.dinky> [--json \| --ai]` | Inspect WAL frames or force a checkpoint |
| `diff` | `<left.dinky> <right.dinky> [--table <T>] [--json \| --ai] [--top <N>]` | Structural O(diff) table comparison |
| `top` | `[-h <HOST>] [-P <PORT>] [-S <SOCK>] [--once] [--json \| --ai] [--top <N>]` | Live server telemetry view |
| `bench` | `[--rows <N>] [--reads <N>] [--path <file.dinky>] [--json \| --ai]` | Built-in smoke benchmark |
| `backup` | `<src.dinky> <dst.dinky>` | Atomic snapshot copy from a single MVCC SI read view |
| `dump` | `(<path.dinky> \| -h <HOST> -D <DB>) [--schema-only\|--data-only] [--table <T>] [-o <file.sql[.zst]>]` | Export SQL schema or data |
| `restore`, `load` | `(<path.dinky> \| -h <HOST> -D <DB>) [--format sql\|csv\|tsv\|ndjson] [--table <T>] <in_file \| ->` | Import SQL, CSV, TSV, or NDJSON |
| `admin` | `[-h <HOST>] [-P <PORT>] [-S <SOCK>] [-D <DB>] [-p <PW> \| --password-file <PATH>] [--timeout <SECS>] [--json \| --ai] [--top <N>] <ping\|status\|databases\|stats\|checkpoint\|vacuum\|analyze>` | Remote server health and maintenance |
| `serve` | `--data-dir <DIR> [--socket <PATH>] [--tcp <HOST:PORT>] [--rpc-socket <PATH> \| --no-rpc-socket] [--rpc-tcp <HOST:PORT> \| --no-rpc-tcp] [--no-legacy-wire] [--auto-tune <mode>] [--buffer-pool-mib <MIB>] [--max-connections <N>] [--max-open-dbs <N>] [--idle-timeout <SECS>] [--idle-tx-timeout <SECS>] [--password <PW>] [--password-file <PATH>] [--config <dinkydb.toml>]` | Start the multi-database daemon |
| `serve-rpc` | `<path.dinky> --socket <path.sock>` | Serve one database on a Unix socket |
| `kb` | `[--source <DIR>]... [--index <kb.dinky>] [--ai] [--top <N>] <index\|search\|tags\|peek\|get\|refs\|stale\|status>` | Local knowledge-base indexer and search |
| `completions` | `<bash\|zsh\|fish\|powershell>` | Generate shell completion scripts |
| `convert` | `--from-legacy-file\|--to-legacy-file\|--from-wire ...` (aliases `--from-sqlite`, `--to-sqlite`) | Optional compile-time legacy importers |
| `docs` | `<list\|topic\|item\|search> [--kind <K>] [--ai \| --json] [--top <N>]` | Offline reference docs lookup embedded in binary |
| `mcp` | None (stdio JSON-RPC 2.0) | Read-only stdio MCP server with 8 docs/config/SQL tools |

## Behavior and Edge Cases

Most read and diagnostic subcommands exit with code `0` on success and `1` (`ExitCode::FAILURE`) on errors. `dinky wal inspect` exits `1` when `truncated_tail_bytes > 0`, and `dinky kms tpm-status` exits `1` when the TPM device is unavailable.

`--ai` and `--json` are mutually exclusive. On `dinky exec`, `--json` is not supported; use `--ai` or `dinky-client --format json`.

`dinky backup` opens the source read-only, writes to `<dst.dinky>.tmp.<pid>`, checkpoints, removes temporary `.wal` files, and atomically renames onto `<dst.dinky>`.

On Linux, `dinky serve` re-execs itself once with `MALLOC_ARENA_MAX` clamped to `2..=8` and `MALLOC_TRIM_THRESHOLD_=131072` unless `MALLOC_ARENA_MAX` or `DINKY_NO_ARENA_TUNE` is already set. After binding sockets, it applies Landlock filesystem and seccomp self-confinement where supported.

`dinky serve-rpc` is Unix-only. On Windows, use `dinky serve --data-dir <DIR> --rpc-tcp 127.0.0.1:3466 --no-legacy-wire`.

## Differences from SQLite CLI

`dinky` splits administrative operations (`dinky check`, `dinky vacuum`, `dinky backup`, `dinky wal`) from interactive SQL querying, which lives in [[dinky-client|dinky-client]]. There are no `.mode` or `PRAGMA` commands inside `dinky exec`.

`dinky convert` requires compiling with `--features legacy-file-import` or `--features legacy-wire-import`; without those features it exits with an error message.

## See Also

- [[dinky-client|dinky-client]]
- [[Running dinky serve|Running-dinky-serve]]
- [[AI Docs and MCP|AI-Docs-and-MCP]]
- [Full dinky CLI Reference](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/dinky-cli.md)
