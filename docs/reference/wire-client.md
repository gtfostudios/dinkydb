# wire-client

Persistent `DNKY` v2 wire client engine (`dinkydb-wire-client`) for worker pools and PHP-FPM, plus the synchronous Rust RPC client and connection pool (`dinkydb-server::client`).

- **Kind:** Server
- **Status:** Built-in
- **AI Spec:** [docs/ai/reference/wire-client.txt](../ai/reference/wire-client.txt)

## Overview

`dinkydb` provides two complementary Rust client layers over the `DNKY` v2 binary protocol:

- **`dinkydb-wire-client`** is a `#![forbid(unsafe_code)]` persistent worker session engine designed for long-lived worker processes (such as `dinkydb.so` under PHP-FPM). It includes W-TinyLFU prepared-plan caching (`CountMinSketch`), `BinaryFuse8` negative key filters, SSRF and Unix-socket path confinement (`ClientPolicy`), Trojan-Source bidi detection, deterministic `RSHUTDOWN` transaction reset, `ColumnarMorsel` streaming, and SIMD-backed `VectorF32`, `DecimalVal`, and `JsonTapeDoc` helpers.
- **`dinkydb-server::client`** provides the general-purpose synchronous Rust client (`DinkyClient`), cross-thread cancellation handle (`DinkyCancelHandle`), typed row extractors (`SqlRow`, `SqlRows`), and bounded idle connection pool (`DinkyPool`, `DinkyPoolConfig`, `PooledDinkyClient`) with transparent Unix-socket to loopback TCP fallback.

## Summary Table

| Item | Syntax | Context / Scope | Default | TOML / CLI Key |
| --- | --- | --- | --- | --- |
| `WorkerSession` | `WorkerSession::connect(endpoint, db, policy)` | `dinkydb-wire-client` | plan cache `256` | None |
| `ClientPolicy` | `ClientPolicy::from_ini(...)` | Socket/CIDR/SQL guard policy | `/run/dinkydb,/tmp`, loopback | None |
| `EndpointSpec` | `Unix { .. }` \| `Tcp { .. }` | Worker transport target | None | None |
| `compile_sql_template` | `fn(&str) -> CompiledSqlTemplate` | `:name` to `?` lexer | None | None |
| `bind_template_params` | `fn(&[ParamSlot], &[Value], &[(String, Value)])` | Positional + named binding | None | None |
| `CachedPlan` | struct with `sql_hash`, `stmt_id`, `last_tick` | W-TinyLFU cache entry | None | None |
| `MorselOutcome` | `Morsel(ColumnarMorsel)` \| `Affected(WriteOutcome)` | Result of `query_morsel` | None | None |
| `WriteOutcome` | `struct { affected, auto_id }` | Mutation receipt | None | None |
| `WorkerStatsSnapshot` | 13 latency/cache/wire counters | Per-worker telemetry | None | None |
| `WireClientError` | `struct { kind, sql_state, message }` | Typed error with SQLSTATE | None | None |
| `ErrorKind` | 6 variants (`Connection`..`General`) | Error classification | None | None |
| `redact_diagnostic` | `fn(&str) -> String` | Credential scrubber | None | None |
| `contains_trojan_bidi_sql` | `fn(&str) -> bool` | Bidi/zero-width SQL check | None | None |
| `VectorF32` | `VectorF32::from_vec` / `from_le_bytes` | Cosine / L2 vector math | None | None |
| `DecimalVal` | `DecimalVal::parse` | Fixed-point decimal ops | None | None |
| `JsonTapeDoc` | `JsonTapeDoc::parse` | Pointer / JSONPath / JCS | None | None |
| `DinkyClient` | `DinkyClient::connect` / `connect_tcp` | `dinkydb-server::client` | connect timeout `3s` | None |
| `DinkyCancelHandle` | `client.cancel_handle()` -> `handle.cancel()` | Instant remote query cancel | None | None |
| `DinkyPool` | `DinkyPool::new(DinkyPoolConfig)` | Bounded idle RPC pool | max idle `16` | None |
| `DinkyPoolConfig` | pool endpoint/timeout config struct | `dinkydb-server::client` | port `3466` | None |
| `PooledDinkyClient` | RAII guard returned by `DinkyPool` | Derefs to `DinkyClient` | None | None |
| `SqlRow` | typed column/index getters | Row wrapper | None | None |
| `SqlRows` | `columns: Arc<Vec<String>>`, `rows: Vec<SqlRow>` | Resultset wrapper | None | None |
| `SqlExecOutcome` | `struct { affected_rows, last_auto_id }` | Non-row SQL receipt | None | None |
| `ToDinkyParam` | trait converting Rust types to `Value` | Zero-interpolation bind | None | None |

## Concise Examples

Persistent worker session with W-TinyLFU plan caching and `RSHUTDOWN` reset (`dinkydb-wire-client`):

```rust
use dinkydb_wire_client::{ClientPolicy, EndpointSpec, MorselOutcome, WorkerSession};
use std::path::PathBuf;

let policy = ClientPolicy::default();
let endpoint = EndpointSpec::Unix {
    socket_path: PathBuf::from("/run/dinkydb/dinkydb-rpc.sock"),
    timeout_ms: 5_000,
};
let mut sess = WorkerSession::connect(endpoint, "app", policy)?;
sess.on_request_init();
match sess.query_morsel("SELECT id, name FROM users WHERE id = :id", &[], &[("id".into(), 42i64.into())])? {
    MorselOutcome::Morsel(morsel) => {
        let rows = morsel.to_rows()?;
        println!("rows={}", rows.len());
    }
    MorselOutcome::Affected(out) => println!("affected={}", out.affected),
}
sess.on_request_shutdown();
```

Synchronous `DinkyClient` with cross-thread cancellation (`dinkydb-server::client`):

```rust
use dinkydb_server::{DinkyClient, Value};

let mut client = DinkyClient::connect("/run/dinkydb/dinkydb-rpc.sock")?;
client.select_db("app", None)?;
let cancel = client.cancel_handle()?;
std::thread::spawn(move || {
    std::thread::sleep(std::time::Duration::from_secs(2));
    cancel.cancel();
});
let rows = client.query_sql("SELECT id FROM items WHERE active = ?", &[Value::Bool(true)])?;
for row in rows {
    println!("{:?}", row.col_i64("id"));
}
```

## Item Reference

### `WorkerSession`

Persistent per-worker `DNKY` v2 session. Maintains a single live `UnixStream` or `TcpStream`, a `512 x 4` `CountMinSketch` frequency estimator for W-TinyLFU plan caching, `BinaryFuse8` negative filters keyed by table/tag and epoch, a `SplitMix64` PRNG for decorrelated full-jitter MVCC conflict backoff (`next_conflict_backoff_us`), and lock-free `OnlineStats` + `Log2Histogram` latency telemetry. Key methods: `connect`, `use_database`, `prepare_cached`, `query_morsel`, `query_scalar`, `execute_write`, `begin`, `commit`, `rollback`, `on_request_init`, `on_request_shutdown`, `disconnect_if_idle`, `register_negative_filter`, `might_contain_key`, `server_status`, `list_databases`, and `stats_snapshot`. Auth tokens are zeroized on `Drop`.

### `ClientPolicy`

Security and resource policy enforced before opening sockets or executing SQL. Defaults: `allowed_socket_dirs = ["/run/dinkydb", "/tmp"]`, `allowed_cidrs = 127.0.0.0/8,::1/128`, `plan_cache_capacity = 256` (clamped to `16..=4096`), `max_queries_per_request = 0` (unlimited), `strict_trojan_sql_guard = true`. Methods: `validate_db_identifier` (`[a-zA-Z0-9_]+`, `1..=64` chars), `validate_socket_path` (blocks `..`, NUL bytes, and symlink escapes outside allowed roots), and `validate_tcp_ip` (SSRF guard allowing only loopback or `allowed_cidrs`).

### `EndpointSpec`

Endpoint union: `EndpointSpec::Unix { socket_path: PathBuf, timeout_ms: u64 }` or `EndpointSpec::Tcp { host: String, port: u16, token: Option<String>, timeout_ms: u64 }`.

### `compile_sql_template`

Single-pass `O(n)` SQL lexer that converts `:name` placeholders outside quotes and comments into positional `?` slots, preserving `'...'`, `"..."`, backticks, `--`, `#`, `/*...*/`, `::` casts, and `:=` assignments. Strips a single trailing semicolon and sets `is_single_preparable` for `SELECT`, `WITH`, `INSERT`, `REPLACE`, `UPDATE`, and `DELETE` statements.

### `bind_template_params`

Resolves both 0-indexed positional values, 1-indexed positional keys, and `:name` / `name` named parameters into the ordered `Vec<Value>` required by a `CompiledSqlTemplate`. Returns SQLSTATE `HY093` on missing or unexpected parameters.

### `CachedPlan`

Entry stored in the W-TinyLFU plan map: `sql_hash: u64`, `raw_sql: String`, `template: CompiledSqlTemplate`, `stmt_id: u32`, and `last_tick: u64`. One-hit scan queries rejected by the frequency filter fall back to ad-hoc `QuerySql` without evicting hot plans.

### `MorselOutcome`

Return enum from `WorkerSession::query_morsel`: `Morsel(ColumnarMorsel)` for row-returning queries or `Affected(WriteOutcome)` for DML.

### `WriteOutcome`

Mutation receipt returned by `WorkerSession::execute_write`: `affected: u64` and `auto_id: u64`.

### `WorkerStatsSnapshot`

Telemetry snapshot returned by `WorkerSession::stats_snapshot`: `queries`, `plan_hits`, `plan_misses`, `hit_ratio`, `mean_us`, `p50_us`, `p95_us`, `p99_us`, `max_us`, `bytes_sent`, `bytes_received`, `reconnects`, and `rshutdown_resets`.

### `WireClientError`

Error type carrying `kind: ErrorKind`, 5-character `sql_state: String`, and redacted `message: String`. Constructors: `new`, `from_remote` (parses `[SQLSTATE:XXXXX]` prefixes), and `from_server_err`.

### `ErrorKind`

Six semantic categories mapped to host exceptions: `Connection` (`08xxx`), `Syntax` (`42xxx`, `HY093`), `Constraint` (`23xxx`), `Conflict` (`40001`), `Limit` (`54xxx`), and `General` (`HY000`).

### `redact_diagnostic`

Scrubs `password=`, `token=`, `secret=`, and `bearer ` values in error strings before returning diagnostics to callers.

### `contains_trojan_bidi_sql`

Returns `true` if a raw SQL string contains Unicode bidirectional override characters (`U+202A..=U+202E`, `U+2066..=U+2069`), zero-width controls (`U+200B..=U+200F`), or BOM (`U+FEFF`).

### `VectorF32`

SIMD-friendly `f32` vector helper: `from_vec`, `from_le_bytes`, `dimension`, `as_slice`, `to_le_bytes`, `cosine_similarity`, and `l2_distance`.

### `DecimalVal`

Fixed-point decimal helper supporting `parse`, `checked_add`, `checked_sub`, `mul(other, round_scale)`, and `format_scaled(opt_scale)`.

### `JsonTapeDoc`

Tape-backed JSON helper supporting `parse`, `as_str`, `to_canonical_jcs` (RFC 8785), `at_pointer` (RFC 6901), `select_path` (JSONPath with result cap), and `to_tree`.

### `DinkyClient`

Synchronous `DNKY` v2 client in `dinkydb-server::client`. Constructors: `connect` (Unix socket), `connect_tcp`, `connect_tcp_timeout`, `connect_db`, and `connect_tcp_db`. Methods: `set_timeout`, `cancel_handle`, `active_db`, `ping`, `select_db`, `execute_sql_raw`, `query_sql`, `query_first`, `exec_sql`, `prepare_sql`, `exec_prepared`, `close_stmt`, `list_databases`, `server_status`, `create_table`, `list_tables`, `put`, `get`, `delete`, `scan_range`, `checkpoint`, and `stats`.

### `DinkyCancelHandle`

Thread-safe handle obtained via `DinkyClient::cancel_handle()`. Calling `cancel()` executes `shutdown(Shutdown::Both)` on the cloned socket descriptor, immediately unblocking any in-flight synchronous read or write on the paired client.

### `DinkyPool`

Bounded auto-reconnecting idle connection pool. Constructors: `new(DinkyPoolConfig)`, `local_db(database)`, `with_socket`, and `with_tcp`. Defaults to `/run/dinkydb/dinkydb-rpc.sock` with transparent fallback to `127.0.0.1:3466`. Max idle connections default to `16`.

### `DinkyPoolConfig`

Pool configuration struct specifying endpoint (Unix socket and/or TCP address), target database, optional password, connect timeout (`3s` default), and idle cap (`16`).

### `PooledDinkyClient`

RAII handle returned by `DinkyPool`. Derefs to `DinkyClient` and returns healthy connections to the pool on `Drop`.

### `SqlRow`

Typed row wrapper holding `Arc<Vec<String>>` column names and `Vec<Value>`. Index and case-insensitive name getters: `get_i64`, `get_i64_or`, `col_i64`, `get_u64`, `get_u64_or`, `col_u64`, `get_f64`, `get_f64_or`, `col_f64`, `get_bool`, `get_bool_or`, `col_bool`, `get_string`, `get_string_or_empty`, `col_string`, `get_bytes`, `col_bytes`, `get_timestamp_secs`, `col_timestamp_secs`, `is_null`, `val`, and `val_by_name`.

### `SqlRows`

Resultset wrapper implementing `IntoIterator<Item = SqlRow>` with `from_raw`, `len`, `is_empty`, and `into_first`.

### `SqlExecOutcome`

Receipt returned by `DinkyClient::exec_sql`: `affected_rows: u64` and `last_auto_id: u64`.

### `ToDinkyParam`

Trait implemented for primitive Rust types to bind directly into `Vec<Value>` without SQL string interpolation.

## Security, Performance, and Operational Notes

- **SSRF and socket confinement:** `ClientPolicy::validate_tcp_ip` blocks non-loopback outbound TCP addresses unless explicitly listed in `allowed_cidrs`. `validate_socket_path` verifies symlink-resolved paths remain under `allowed_socket_dirs`.
- **Negative lookup short-circuit:** `WorkerSession::register_negative_filter` attaches a `BinaryFuse8` filter tagged with a storage epoch; `might_contain_key` returns `false` only when the epoch matches and the key is guaranteed absent.
- **Anti-poisoning reset:** `WorkerSession::on_request_shutdown` clears `request_queries` and `savepoint_depth` and sends `Opcode::ResetSession` if `in_tx` is still true, rolling back leaked transactions while keeping compiled plans warm.
- **Safe cancellation:** After calling `DinkyCancelHandle::cancel()`, discard the cancelled `DinkyClient` and reconnect cleanly because the underlying stream is shut down.

## Live Diagnostics and Introspection

- Call `WorkerSession::stats_snapshot()` to inspect plan hit ratio, `p50`/`p95`/`p99` query latency in microseconds, wire bytes, reconnect counts, and `rshutdown_resets`.
- Call `DinkyClient::server_status()` or `WorkerSession::server_status()` for daemon-level `FleetServerStatus` metrics.
- Call `DinkyClient::stats()` for single-database `ServerStats` (WAL and buffer pool counters).

## Compatibility Deltas and See Also

- `dinkydb-server::client` exports `DinkyClient` and `DinkyPool` (not `DinkyRpcClient` or `DinkyRpcPool`).
- `dinkydb-wire-client` targets `DNKY` v2 (`dinky serve`) and does not speak legacy v10 SQL wire (`3465`).
- See also: [server-wire.md](server-wire.md), [dinky-cli.md](dinky-cli.md), [dinky-shell-client.md](dinky-shell-client.md).
