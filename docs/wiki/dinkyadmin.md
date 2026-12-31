# dinkyadmin

Scriptable health, database lifecycle, maintenance, and live session control CLI for a running `dinkydb` v0.4.3 server over `DNKY` v2, invoked as either `dinkyadmin` (multicall wrapper) or `dinky admin`. It fills the role of `mysqladmin` and `pg_isready`/`psql` administrative commands, with structured `--json` and `--ai` output modes.

## Synopsis

```sh
dinkyadmin [CONN_OPTIONS] [--timeout <SECS>] [--json | --ai] [--top <N>] <SUBCOMMAND> [SUBCOMMAND_ARGS]
dinky admin [-h <HOST>] [-P <PORT>] [-S <SOCK>] [-D <DB>] [-p <PW> | --password-file <PATH>] [--timeout <SECS>] [--json | --ai] [--top <N>] <SUBCOMMAND> [SUBCOMMAND_ARGS]
```

## Common Examples

Check server reachability and round-trip latency with a compact `--ai` summary:
```sh
dinkyadmin -h 127.0.0.1 -P 3466 --ai ping
```

Inspect server version, uptime, active connections, buffer pool usage, and total queries:
```sh
dinkyadmin -S /run/dinkydb/dinkydb-rpc.sock status
```

Create a database idempotently and run an online compacted `.dinky` backup:
```sh
dinkyadmin -S /run/dinkydb/dinkydb-rpc.sock create-db billing --if-not-exists
dinkyadmin -S /run/dinkydb/dinkydb-rpc.sock -D billing backup-db /backups/billing.dinky
```

Force a checkpoint, `VACUUM`, and `ANALYZE` on a specific database:
```sh
dinkyadmin -D prod checkpoint
dinkyadmin -D prod vacuum
dinkyadmin -D prod analyze
```

List active client sessions and terminate a stuck query by connection ID:
```sh
dinkyadmin queries
dinkyadmin kill 42
```

## Options

| Flag | Default | Notes |
| :--- | :--- | :--- |
| `-h, --host <HOST>` | `127.0.0.1` | Remote `DNKY` v2 TCP host. |
| `-P, --port <PORT>` | `3466` | Remote `DNKY` v2 TCP port. |
| `-S, --socket <PATH>` | none | Unix domain socket path. When omitted on Unix, loopback connections on port `3466` fall back to `/run/dinkydb/dinkydb-rpc.sock` if TCP fails. |
| `-D, --database <DB>` | none | Target database name. Required for `stats`, `checkpoint`, `vacuum`, `analyze`, and `backup-db`. |
| `-p, --password <PW>` | none | Inline password for server authentication. |
| `--password-file <PATH>` | none | Read a trimmed password (trailing `\r` and `\n` stripped) from a file. |
| `--timeout <SECS>` | `15` | Connection and RPC timeout in seconds. Values below `1` are clamped to `1`. |
| `--if-not-exists` | `false` | Modifier for `create-db`: succeed if the database already exists. |
| `--if-exists` | `false` | Modifier for `drop-db`: succeed if the database does not exist. |
| `--json` | `false` | Emit JSON output. Mutually exclusive with `--ai`. |
| `--ai` | `false` | Emit compact `@dinky cmd=admin sub=...` output. Mutually exclusive with `--json`. |
| `--top <N>` | `25` | Limit table rows printed by `databases` and `queries` in `--ai` mode. |
| `--help` | `false` | Print usage text and exit `0`. |

## Subcommands

| Subcommand | Requires `-D` | Purpose |
| :--- | :--- | :--- |
| `ping` | no | Send a `DNKY` v2 ping and report round-trip latency (`rtt_ms`). |
| `status` | no | Report server version, uptime, open databases, connection counts (`active`, `max`, `total`, `rejected`), buffer pool pages/MiB, swizzled nodes, total queries, and checkpoints run. |
| `databases` (alias `dbs`) | no | List databases with open flag, table count, `.dinky` file size, WAL size, and epoch. |
| `stats` | yes | Report per-database epoch, table count, WAL frames/syncs/batches/bytes, and buffer pool hits/misses/hit rate/evictions/flushes. |
| `checkpoint` | yes | Flush dirty pages for the selected database and print `pages_flushed` and elapsed time. |
| `vacuum` | yes | Execute `VACUUM;` against the selected database. |
| `analyze` | yes | Execute `ANALYZE;` against the selected database. |
| `create-db <DB> [--if-not-exists]` | no | Create a new database on the server. |
| `drop-db <DB> [--if-exists]` | no | Drop a database on the server. |
| `clone-db <SRC> <DST>` | no | Clone a database server-side and report tables and entries copied. |
| `backup-db <DST.dinky>` | yes | Pull an online compacted `.dinky` backup to a local path and atomically rename it into place. |
| `queries` (aliases `sessions`, `processlist`) | no | List active sessions with `conn_id`, protocol, database, state, elapsed milliseconds, and current query. |
| `kill <CONN_ID>` | no | Mark a running session ID (`u32`) for termination. Exits `1` if the session is not found. |

## Behavior and Edge Cases

- Atomic online backup: `backup-db` scans all user tables plus internal `_dinky_catalog` and `_dinky_stats` tables (so SQL schema survives the backup), bulk-loads them into `<DST.dinky>.tmp.<PID>` with a 16 MiB buffer pool, checkpoints, deletes the temporary `.wal` and any existing `<DST.dinky>.wal`, and atomically renames the temporary file onto `<DST.dinky>`. Any failure cleans up the temporary files.
- Error formatting on connect failure: when `--json` is set and connection or `ping` fails, `dinkyadmin` still prints `{"ok": false, "error": "..."}` to stdout before exiting `1`. Other subcommands print errors to stderr (or `@dinky ... ok=false` with `--ai`).
- `kill` exit status: if the server returns `killed=false` (session ID does not exist or already disconnected), `dinkyadmin kill` exits with code `1` even though the RPC itself succeeded.
- Exit codes: returns `0` on success (including `--help`), `1` on argument errors, connection/auth failures, unknown subcommands, or `kill` targeting a missing session.
- Readiness probes and live monitoring: use `dinky ready` for Kubernetes/systemd readiness checks across TCP/Unix sockets, and `dinkytop` (`dinky top`) for live terminal monitoring of server counters.

## Differences from `mysqladmin` and `pg_isready`

- Unified lifecycle subcommands: `create-db`, `drop-db`, `clone-db`, `backup-db`, `vacuum`, `analyze`, `queries`, and `kill` all live under one `dinkyadmin` command instead of splitting across `mysqladmin`, `mysqldump`, and `mysql -e`.
- No `shutdown` or `reload` subcommand: process supervision stays with systemd or your service manager.
- Explicit `--password-file` instead of `MYSQL_PWD` or `.pgpass` lookup: keeps credential reading explicit in cron jobs and systemd units.
- Built-in `--ai` TSV format: avoids parsing fixed-width ASCII tables in automation scripts.

## See Also

- [[Companion Wrappers|Companion-Wrappers]]
- [[dinky CLI|dinky-CLI]]
- [[Running dinky-serve|Running-dinky-serve]]
- [[dinkycheck]]
