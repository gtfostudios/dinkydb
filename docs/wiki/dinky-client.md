# dinky-client

`dinky-client` is the cross-platform interactive SQL shell and non-interactive query runner for `dinkydb`. It works against remote `DNKY` v2 servers over Unix sockets or TCP, and against local `.dinky` files directly.

## Synopsis

```sh
dinky-client [@profile] [OPTIONS]
```

## Common Examples

Connect using a named profile from `dinky-client.toml`:

```sh
dinky-client @local
```

Run a single SQL query non-interactively and emit JSON:

```sh
dinky-client -h 127.0.0.1 -P 3466 -D app --format json -e "SELECT id, title FROM posts LIMIT 5;"
```

Run with compact agent TSV output capped to 10 rows:

```sh
dinky-client @local --ai --top 10 -e "SELECT * FROM events ORDER BY ts DESC;"
```

Open a local `.dinky` file directly in embedded mode:

```sh
dinky-client --file ./app.dinky
```

Pipe a SQL script file into a database:

```sh
dinky-client -h 127.0.0.1 -P 3466 -D app -f schema.sql
```

## Options

| Flag | Default | Notes |
| :--- | :--- | :--- |
| `@<profile>` | None | Select `[profiles.<name>]` from `dinky-client.toml` |
| `-h, --host <HOST[:PORT]>` | `127.0.0.1` | Remote `DNKY` v2 host (optional inline `:PORT`) |
| `-P, --port <PORT>` | `3466` | Remote `DNKY` v2 RPC port |
| `-S, --socket <PATH>` | None | Local Unix domain RPC socket (Unix/macOS) |
| `-D, --database, --db <DB>` | None | Database name to select on connect |
| `-p, --password <PW>` | None | Authentication password |
| `--password-file <PATH>` | None | Read password from file (`0600` recommended on Unix) |
| `--file <PATH.dinky>` | None | Open a local `.dinky` file in embedded mode |
| `--config <client.toml>` | Auto-discovered | Explicit TOML v1.1 config path |
| `-e, --execute <SQL>` | None | Run SQL or meta-command non-interactively and exit |
| `-f, --script <FILE.sql>` | None | Execute SQL script file and exit |
| `--format <MODE>` | `box` (TTY) or `tsv` (piped) | `box\|ascii\|expanded\|csv\|tsv\|json\|ndjson\|ai` |
| `--ai` | Off | Alias for `--format ai` (cannot mix with other formats) |
| `--top <N>` | `25` | Max rows shown in `--ai` mode (`0` means all) |
| `--no-color` | Off | Disable ANSI color (also honors `NO_COLOR`) |
| `--no-timing` | Off | Hide per-query timing footer |
| `-V, --version` | None | Print version and detected CPU SIMD tier |

Config discovery checks `--config`, `./dinky-client.toml`, `~/.config/dinky-client/dinky-client.toml` (`%APPDATA%\dinky-client\dinky-client.toml` on Windows), and `/etc/dinky-client/dinky-client.toml`. Environment variables (`DINKY_HOST`, `DINKY_PORT`, `DINKY_SOCKET`, `DINKY_DB`, `DINKY_PASSWORD`) and CLI flags override file values.

## Interactive Meta-Commands

| Command | Action |
| :--- | :--- |
| `\?`, `\h`, `\help` | Show meta-command help |
| `\l`, `\databases` | List databases |
| `\use <db>`, `\c <db>` | Switch active database |
| `\dt` | List tables in current database |
| `\d <table>` | Describe table schema |
| `\x` | Toggle expanded vertical record view (or end a query with `\G`) |
| `\format <mode>` | Switch output format |
| `\timing`, `\color` | Toggle timing footer or ANSI colors |
| `\status` | Show connection and server status |
| `\explain <SQL>` | Print query execution plan |
| `\i <file>`, `\o <file>` | Read SQL from file or redirect output |
| `\export`, `\import` | Export query results or import CSV/TSV/NDJSON |
| `\clear` | Clear terminal screen |
| `\q`, `quit`, `exit` | Exit shell |

## Behavior and Edge Cases

On Unix loopback defaults (`127.0.0.1:3466`), `dinky-client` checks `/run/dinkydb/dinkydb-rpc.sock` first when present and falls back to TCP if the socket connection fails.

In non-UTF-8 terminals, `box` format automatically downgrades to 7-bit `ascii`. In piped or non-TTY batch mode without an explicit `--format`, output defaults to `tsv` with color and timing disabled.

Untrusted text cells are scanned via SIMD helpers for ANSI escape sequences, control characters, and bidirectional Unicode overrides before printing.

Exit code is `0` on success and `1` on parse, config, connection, or SQL errors.

## Differences from mysql and psql

`dinky-client` speaks `DNKY` v2 instead of MySQL or PostgreSQL wire protocols. It supports 8 output formats in `dinky-shell` (`box`, `ascii`, `expanded`, `csv`, `tsv`, `json`, `ndjson`, `ai`) and omits legacy pager/shell-escape commands.

In gateway mode (embedded web UIs sharing `dinky-shell`), local file I/O meta-commands (`\i`, `\o`, `\export`, `\import`) are blocked by policy.

## See Also

- [[SQL Syntax and Lexical Rules|SQL-Syntax-and-Lexical-Rules]]
- [[SELECT and Queries|SQL-Queries-and-SELECT]]
- [[Utility, Admin, and EXPLAIN|SQL-Utility-Admin-and-EXPLAIN]]
- [[dinky CLI|dinky-CLI]]
- [[Configuration and Auto-Tune|Configuration-and-AutoTune]]
- [Full dinky-shell and dinky-client Reference](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/dinky-shell-client.md)
