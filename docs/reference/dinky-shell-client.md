# dinky-shell-client

Cross-platform `dinky-client` binary and shared `dinky-shell` VT100/ANSI SQL REPL engine supporting remote `DNKY` v2 servers, local `.dinky` files, TOML v1.1 profiles, backslash meta-commands, and 8 output formats.

- **Kind:** CLI
- **Status:** Built-in
- **AI Spec:** [docs/ai/reference/dinky-shell-client.txt](../ai/reference/dinky-shell-client.txt)

## Overview

`dinky-client` wraps `dinky-shell::ShellSession` with native raw TTY handling on Linux, Windows, and macOS plus non-interactive batch/pipe execution (`-e`, `-f`, or redirected stdin). It connects over Unix-domain `DNKY` v2 RPC sockets (auto-trying `/run/dinkydb/dinkydb-rpc.sock` on loopback defaults before falling back to TCP `127.0.0.1:3466`), remote TCP endpoints, or local `.dinky` files in embedded mode.

`dinky-shell` provides syntax highlighting, Tab completion, SIMD-sanitized cell rendering (`sanitize_terminal_cell` blocks ANSI escapes and Trojan-Source bidi controls), atomic history persistence with secret redaction, and `allow_file_io` gating so embedded gateway hosts can disable `\i`, `\o`, `\export`, and `\import`.

## Summary Table

| Item | Syntax | Context / Scope | Default | TOML / CLI Key |
| --- | --- | --- | --- | --- |
| `@profile` | `dinky-client @<name>` | Select `[profiles.<name>]` | none | `@profile` |
| `--host` | `-h, --host <HOST[:PORT]>` | Remote `DNKY` v2 host | `127.0.0.1` | `host`, `DINKY_HOST` |
| `--port` | `-P, --port <PORT>` | Remote `DNKY` v2 TCP port | `3466` | `port`, `DINKY_PORT` |
| `--socket` | `-S, --socket <PATH>` | Unix-domain RPC socket | auto-probe | `socket`, `DINKY_SOCKET` |
| `--database` | `-D, --database, --db <DB>` | Initial database | none | `database`, `DINKY_DB` |
| `--password` | `-p, --password <PW>` | Server password | none | `DINKY_PASSWORD` |
| `--password-file` | `--password-file <PATH>` | Read password from file | none | `password_file`, `DINKY_PASSWORD_FILE` |
| `--file` | `--file <PATH.dinky>` | Embedded local file mode | none | `profiles.<n>.file` |
| `--config` | `--config <client.toml>` | Explicit TOML v1.1 config | auto-discover | `--config` |
| `--execute` | `-e, --execute <SQL>` | Non-interactive SQL/meta | none | `-e`, `--execute` |
| `--script` | `-f, --script <FILE.sql>` | Non-interactive SQL script | none | `-f`, `--script` |
| `--format` | `--format <MODE>` | Output format selector | `box` (`tsv` piped) | `format`, `DINKY_FORMAT` |
| `--ai` | `--ai` | Alias for `--format ai` | off | `--ai` |
| `--top` | `--top <N>` | Row cap in `--ai` mode | `25` (`0` = all) | `--top` |
| `--no-color` | `--no-color` | Disable ANSI colors | honors `NO_COLOR` | `color` |
| `--no-timing` | `--no-timing` | Hide query timing footer | off | `timing` |
| `--version` | `-V, --version` | Print version and SIMD tier | None | `-V`, `--version` |
| `--help` | `--help` | Print CLI usage | None | `--help` |
| `dinky-client.toml` | 4-tier discovery | Config file | see Item Reference | `--config` |
| `DINKY_* env vars` | `DINKY_HOST`, `DINKY_PORT`, etc. | Environment overrides | None | env |
| `\?` | `\? \| \h \| \help` | Show meta-command help | None | REPL |
| `\l` | `\l \| \databases` | List databases | None | REPL |
| `\use` | `\use <db> \| \c <db>` | Switch active database | None | REPL |
| `\dt` | `\dt [pattern]` | List user tables | hides `_dinky_*` | REPL |
| `\d` | `\d <table>` | Describe table schema | None | REPL |
| `\x` | `\x` | Toggle expanded vertical mode | off | REPL |
| `\format` | `\format [mode]` | Show or change format | `box` | REPL |
| `\timing` | `\timing` | Toggle timing footer | on | REPL |
| `\color` | `\color [on\|off]` | Toggle ANSI colors | on (TTY) | REPL |
| `\status` | `\status` | Server, SIMD, latency stats | None | REPL |
| `\explain` | `\explain <sql>` | Show physical query plan | None | REPL |
| `\i` | `\i <file.sql>` | Execute SQL script file | blocked in gateway | REPL |
| `\o` | `\o [file]` | Tee query output atomically | blocked in gateway | REPL |
| `\export` | `\export <file> <SQL>` | Export CSV/TSV/JSON/NDJSON | blocked in gateway | REPL |
| `\import` | `\import <table> <file>` | Import CSV/TSV rows | blocked in gateway | REPL |
| `\clear` | `\clear` | Clear terminal screen | None | REPL |
| `\q` | `\q \| quit \| exit` | Exit REPL | None | REPL |
| `\G` | `<SQL>\G` | Vertical expanded suffix | None | REPL |
| `OutputFormat` | 8 variants | `box\|ascii\|expanded\|csv\|tsv\|json\|ndjson\|ai` | `box` | `--format`, `\format` |

## Concise Examples

Connect using a named profile from `dinky-client.toml`:

```bash
dinky-client @local
```

Run a one-shot query in compact `--ai` mode capped at 10 rows:

```bash
dinky-client -S /run/dinkydb/dinkydb-rpc.sock -D app --ai --top 10 -e "SELECT id, name FROM users;"
```

Open a local `.dinky` file directly without a daemon:

```bash
dinky-client --file ./app.dinky -e "SELECT COUNT(*) FROM events;" --format json
```

Interactive vertical query and export:

```sql
SELECT id, payload FROM events ORDER BY id DESC LIMIT 1\G
\export events.ndjson SELECT id, payload FROM events
```

## Item Reference

### `@profile`

Positional argument prefixed with `@` selecting `[profiles.<name>]` from `dinky-client.toml`. Profile fields (`host`, `port`, `socket`, `file`, `database`, `password_file`, `format`) sit below CLI flags and above global file defaults.

### `--host`

`-h, --host <HOST[:PORT]>`. Accepts IPv4, hostname, or bracketed IPv6 (`[::1]:3466`). Defaults to `127.0.0.1`. Overridden by CLI flag; falls back to `DINKY_HOST`.

### `--port`

`-P, --port <PORT>`. Remote `DNKY` v2 TCP port (validated range `1..=65535`). Defaults to `3466`.

### `--socket`

`-S, --socket <PATH>`. Local Unix-domain `DNKY` v2 RPC socket. When neither `--socket` nor `--file` is specified on Unix with default `127.0.0.1:3466`, `dinky-client` probes `/run/dinkydb/dinkydb-rpc.sock` first and falls back to TCP.

### `--database`

`-D, --database, --db <DB>`. Database name selected immediately after connecting. Positional non-flag arguments that do not end with `.dinky` are also treated as the database name.

### `--password`

`-p, --password <PW>`. Authentication password passed directly on the CLI. Prefer `--password-file` or `DINKY_PASSWORD` in scripts.

### `--password-file`

Reads password from a secret file (mode `0600` recommended on Unix). Also checks systemd credential `dinky_password` and `DINKY_PASSWORD` via `ClientConfig::resolve_password`.

### `--file`

`--file <PATH.dinky>` (or positional `*.dinky`). Opens a local database file directly inside `dinky-client` without requiring `dinky serve`.

### `--config`

Explicit path to a TOML v1.1 `dinky-client.toml` file.

### `--execute`

`-e, --execute <SQL>`. Runs SQL or meta-commands non-interactively and exits with status `0` on success or `1` on error.

### `--script`

`-f, --script <FILE.sql>`. Reads and executes a SQL script file in batch mode.

### `--format`

Sets output mode (`box`, `ascii`, `expanded`, `csv`, `tsv`, `json`, `ndjson`, `ai`). When stdout is not a TTY in batch mode, defaults to `tsv`.

### `--ai`

Alias for `--format ai`. Conflicts with any non-`ai` `--format` value (redundant `--ai --format ai` is accepted).

### `--top`

Maximum rows rendered in `--ai` mode (`DEFAULT_AI_TOP = 25`; `0` disables capping).

### `--no-color`

Disables ANSI colors. `NO_COLOR` environment variable is also honored.

### `--no-timing`

Suppresses the per-query elapsed time footer.

### `--version`

`-V, --version`. Prints `dinky-client <version> (SIMD: <cpu_caps>)`.

### `--help`

Prints usage text and exits `0`.

### `dinky-client.toml`

Discovered in 4-tier order (`CLI flags > DINKY_* env > TOML > defaults`):

1. `--config <PATH>`
2. `./dinky-client.toml`
3. `~/.config/dinky-client/dinky-client.toml` (Windows: `%APPDATA%\dinky-client\dinky-client.toml`)
4. `/etc/dinky-client/dinky-client.toml`

Top-level keys and defaults: `host = "127.0.0.1"`, `port = 3466`, `socket = None`, `database = None`, `password_file = None`, `format = "box"`, `color = true`, `timing = true`, `connect_timeout_ms = 3000` (`100..=120000`), `io_timeout_ms = 30000` (`500..=3600000`), `history_max_entries = 1000` (`0..=100000`), and `profiles` (`BTreeMap<String, ProfileConfig>`).

### `DINKY_* env vars`

Read by `ClientConfig::load` and `resolve_password`: `DINKY_HOST`, `DINKY_PORT`, `DINKY_SOCKET`, `DINKY_DB` (alias `DINKY_DATABASE`), `DINKY_PASSWORD`, `DINKY_PASSWORD_FILE`, `DINKY_FORMAT`, `DINKY_CONNECT_TIMEOUT_MS`, `DINKY_IO_TIMEOUT_MS`. Server-side variables such as `DINKY_RPC_PORT`, `DINKY_RPC_SOCKET`, and `DINKY_NO_ARENA_TUNE` are ignored without failing strict validation.

### `\?`

Aliases: `\h`, `\help`. Prints meta-commands (hiding `\i`, `\o`, `\export`, and `\import` when `allow_file_io = false`).

### `\l`

Alias: `\databases`. Lists databases with `open`, `tables`, `file_bytes`, `wal_bytes`, and `epoch`.

### `\use`

Alias: `\c <db>`. Switches the active database on remote servers. Rejected in embedded local `.dinky` mode.

### `\dt`

`\dt [pattern]`. Lists user tables (hiding internal `_dinky_*` tables) filtered by case-insensitive substring match when `pattern` is supplied.

### `\d`

`\d <table>`. Describes column names, canonical types, nullability, `PRI`/`UNI` keys, and `AUTO_INCREMENT` from `_dinky_catalog` (with `LIMIT 0` probe fallback for raw KV/virtual tables).

### `\x`

Toggles between `Expanded` vertical record cards and `Box` (or `Ascii` on non-UTF-8 terminals).

### `\format`

Displays or switches the active `OutputFormat`.

### `\timing`

Toggles per-query elapsed timing display.

### `\color`

`\color [on|off]`. Sets or toggles ANSI colors.

### `\status`

Displays endpoint label, active database, client SIMD tier, session query count, client `ewma`/`p50`/`p95` latency, and remote `FleetServerStatus` telemetry.

### `\explain`

`\explain <sql>`. Executes `EXPLAIN <sql>` and prints the query plan.

### `\i`

`\i <file.sql>`. Reads and runs a SQL script file. Blocked in gateway mode (`allow_file_io = false`).

### `\o`

`\o [file]`. Atomically writes query output to `file`, or disables tee output when called without an argument. Blocked in gateway mode.

### `\export`

`\export <file.csv|tsv|json|ndjson> <SQL>`. Exports query rows atomically using the format inferred from the file extension (defaults to CSV). Blocked in gateway mode.

### `\import`

`\import <table> <file.csv|tsv>`. Imports delimited rows (first line treated as header) into `table`. Blocked in gateway mode.

### `\clear`

Clears the VT100/ANSI terminal screen.

### `\q`

Aliases: `quit`, `exit`, `quit;`, `exit;`. Exits the REPL cleanly and persists scrubbed history atomically with mode `0o600`.

### `\G`

Appending `\G` instead of `;` renders that single statement in `Expanded` vertical format without toggling `\x`.

### `OutputFormat`

All 8 variants in `dinky-shell::format::OutputFormat`:

- `Box` (aliases `table`, `unicode`): Unicode box-drawing table.
- `Ascii` (alias `plain`): 7-bit ASCII table (`+---+`). Auto-selected on non-UTF-8 interactive terminals.
- `Expanded` (aliases `vertical`, `x`): Vertical record cards with pretty-printed JSON values.
- `Csv`: RFC 4180 comma-separated output with header row.
- `Tsv` (alias `tab`): Tab-separated values with `\N` for `NULL`.
- `Json`: Pretty JSON array of objects.
- `Ndjson` (alias `jsonl`): One JSON object per line.
- `Ai`: Compact agent TSV (`@dinky-client`, `#rows[shown/total]`, `> omitted=`, `!err dinky-client:`).

## Security, Performance, and Operational Notes

- **Terminal escape scrubbing:** `sanitize_terminal_cell` uses SIMD fast-path scans (`scan_byte` / `scan_any2`) to detect `ESC`, `CR`, `LF`, control bytes, and high bytes, escaping control sequences and stripping Trojan-Source bidi characters so malicious cell values cannot spoof terminal output.
- **Gateway mode isolation:** `ShellOptions::allow_file_io` defaults to `false`. Embedded gateway callers keep `\i`, `\o`, `\export`, and `\import` disabled while `dinky-client` enables `allow_file_io = true`.
- **History redaction:** `save_history_file` runs `redact_secrets` on every entry and writes atomically with mode `0o600`.
- **Ctrl+C handling:** Raw input byte `0x03` clears the current input line in the REPL or triggers remote query interruption via `DinkyCancelHandle` when exposed by `ShellBackend::cancel_handle()`.

## Live Diagnostics and Introspection

- `\status` displays live endpoint, SIMD tier, session latency (`ewma`/`p50`/`p95`), server uptime, buffer pool usage, connections, and open database count.
- `dinky-client -V` reports the detected CPU SIMD tier.
- `dinky-client --ai -e "\status"` outputs machine-readable status metrics.

## Compatibility Deltas and See Also

- `OutputFormat` has **8** variants (`Box`, `Ascii`, `Expanded`, `Csv`, `Tsv`, `Json`, `Ndjson`, `Ai`), not 9.
- The module comment at the top of `crates/dinky-shell/src/config.rs` references `~/.config/dinky/client.toml`, while `discover_config_file("dinky-client", ...)` and `config/dinky-client.example.toml` actually resolve `dinky-client.toml` under `~/.config/dinky-client/` and `/etc/dinky-client/`.
- See also: [server-wire.md](server-wire.md), [wire-client.md](wire-client.md), [dinky-cli.md](dinky-cli.md).
