# server-wire

Multi-database wire SQL server, local Unix-domain RPC server, `DNKY` v2 binary framing protocol, columnar morsel lanes, and opt-in offline importers provided by `dinkydb-server`.

- **Kind:** Server
- **Status:** Built-in (optional features `legacy-file-import`, `legacy-wire-import`)
- **AI Spec:** [docs/ai/reference/server-wire.txt](../ai/reference/server-wire.txt)

## Overview

`dinkydb-server` owns all network and IPC transport for `dinkydb` while delegating storage durability and MVCC semantics to `dinkydb` and `dinkydb-core`. It exposes two server types: `DinkySqlServer` (multi-database daemon invoked by `dinky serve`) and `DinkyServer` (single-database `0o600` Unix-socket KV RPC server invoked by `dinky serve-rpc`).

By default, `DinkySqlServer` speaks both the native `DNKY` v2 binary RPC protocol (port `3466` loopback TCP and sibling `<stem>-rpc.sock` Unix socket) and the v10 SQL wire protocol (port `3465` loopback TCP and the primary Unix socket with mode `0o660`). Passing `--no-legacy-wire` disables the v10 SQL listeners and runs pure `DNKY` v2 RPC on the primary Unix socket. All open `.dinky` databases share one server-wide `FrameBudget`, a per-database `SharedCatalog`, a decoupled `QueryGate` semaphore, and an optional live RSS stabilizer driven by `AutoTuneConfig`.

## Summary Table

| Item | Syntax | Context / Scope | Default | TOML / CLI Key |
| --- | --- | --- | --- | --- |
| `DinkySqlServer` | `DinkySqlServer::start(SqlServerConfig)` | Multi-DB daemon (`dinky serve`) | None | `dinky serve` |
| `DinkyServer` | `DinkyServer::bind(socket_path, db)` | Single-DB `0o600` Unix KV RPC | max 128 conns, 300s idle | `dinky serve-rpc` |
| `SqlServerConfig` | struct with 20 fields | Daemon listener and memory config | see Item Reference | `dinky serve` flags |
| `DEFAULT_DINKY_PORT` | `pub const u16 = 3465` | Legacy v10 SQL wire TCP port | `3465` | `--tcp` |
| `DEFAULT_DINKY_RPC_PORT` | `pub const u16 = 3466` | Native `DNKY` v2 RPC TCP port | `3466` | `--rpc-tcp` |
| `DINKY_WIRE_HANDSHAKE_VERSION` | `pub const &str` | `HandshakeV10` and `VERSION()` string | `8.4.0-dinkydb-<ver>` | None |
| `derive_sibling_rpc_socket` | `fn(&Path) -> PathBuf` | Maps `<stem>.sock` to `<stem>-rpc.sock` | None | `--rpc-socket` |
| `compute_native_password_token` | `fn(&str, &[u8; 20]) -> [u8; 20]` | Challenge-response auth hash | None | `--password` |
| `FRAME_MAGIC` | `pub const &[u8; 4] = b"DNKY"` | Wire frame prefix bytes | `DNKY` | None |
| `FRAME_HEADER_LEN` | `pub const usize = 28` | Fixed little-endian header size | `28` bytes | None |
| `MAX_FRAME_BYTES` | `pub const usize = 16 * 1024 * 1024` | Hard payload allocation cap | `16 MiB` | None |
| `FRAME_FLAGS_NONE` | `pub const u8 = 0` | Uncompressed frame flag | `0` | None |
| `FRAME_FLAG_LZ4` | `pub const u8 = 0x01` | Bomb-capped LZ4 payload flag | threshold `4096` B | None |
| `Opcode` | `#[repr(u8)] pub enum` | 21 opcodes (`1..=19`, `128`, `129`) | None | None |
| `ColumnarMorsel` | `struct { columns, row_count, lanes }` | Column-oriented wire resultset | None | `Opcode::ExecMorsel` |
| `MorselColumn` | 6 typed lane variants (`0..=5`) | Per-column morsel encoding | None | None |
| `ServerStats` | 12 `u64` counters | Single-DB storage/WAL/pool snapshot | None | `Opcode::Stats` |
| `DatabaseInfo` | 6 metadata fields | Per-DB entry from `ListDatabases` | None | `Opcode::ListDatabases` |
| `FleetServerStatus` | 14 server health fields | Global daemon telemetry | None | `Opcode::ServerStatus` |
| `legacy-file-import` | `convert_from_legacy_file`, `convert_to_legacy_file` | Optional Cargo feature | off | `dinky convert --from-sqlite` |
| `legacy-wire-import` | `import_from_legacy_wire` | Optional Cargo feature | batch `512` rows | `dinky convert --from-wire` |

## Concise Examples

Start a multi-database daemon with both native `DNKY` v2 RPC and legacy v10 SQL wire sockets:

```bash
dinky serve \
  --data-dir /var/lib/dinkydb \
  --socket /run/dinkydb/dinkydb.sock \
  --tcp 127.0.0.1:3465 \
  --rpc-tcp 127.0.0.1:3466 \
  --auto-tune server \
  --password-file /etc/dinkydb/server.pass
```

Start a pure `DNKY` v2 daemon without legacy v10 SQL wire listeners:

```bash
dinky serve \
  --data-dir /var/lib/dinkydb \
  --socket /run/dinkydb/dinkydb-rpc.sock \
  --no-legacy-wire \
  --no-rpc-tcp
```

Start a standalone single-database KV RPC socket (`0o600` permissions):

```bash
dinky serve-rpc /var/lib/dinkydb/app.dinky --socket /run/dinkydb/app-rpc.sock
```

Frame layout and adaptive write in Rust:

```rust
use dinkydb_server::{read_frame, write_frame_adaptive, Opcode};

write_frame_adaptive(&mut stream, Opcode::QuerySql, &payload, true)?;
let (op, flags, body) = read_frame(&mut stream)?;
```

## Item Reference

### `DinkySqlServer`

Multi-database server started via `DinkySqlServer::start(config: SqlServerConfig)`. Accessors: `socket_path()`, `tcp_addr()`, `rpc_socket_path()`, `rpc_tcp_addr()`, `data_dir()`, `autotune_plan()`, `effective_buffer_pool_mib()`, `effective_max_connections()`, and `shutdown(self)`. Opens `<db_name>.dinky` files inside `data_dir` on demand, evicts least-recently-used idle handles above `max_open_dbs`, and runs a background auto-checkpoint loop when WAL bytes exceed `checkpoint_wal_bytes` or dirty age exceeds `checkpoint_interval`.

### `DinkyServer`

Single-database Unix-domain socket RPC server bound with `DinkyServer::bind(socket_path, Arc<Database>)`. Locks the socket file to `0o600` (owner read/write only), caps concurrent clients at `128`, closes idle connections after `300s`, and uses a `100ms` socket read/write timeout. Accepts only KV and maintenance opcodes (`Ping`, `CreateTable`, `ListTables`, `Get`, `Put`, `Delete`, `ScanRange`, `Checkpoint`, `Stats`); multi-database SQL opcodes return `ServerError::Remote`.

### `SqlServerConfig`

Configuration struct constructed via `SqlServerConfig::unix(data_dir, socket)` or `SqlServerConfig::tcp(data_dir, addr)`. All 20 fields and their defaults:

- `data_dir: PathBuf` (required; created automatically if missing)
- `unix_socket: Option<PathBuf>` (`Some(socket)` in `unix()`, `None` in `tcp()`, bound `0o660`)
- `tcp_addr: Option<SocketAddr>` (`None` in `unix()`, `Some(addr)` in `tcp()`)
- `rpc_unix_socket: Option<PathBuf>` (derived via `derive_sibling_rpc_socket` in `unix()`, `None` in `tcp()`, bound `0o660`)
- `rpc_tcp_addr: Option<SocketAddr>` (`127.0.0.1:3466` when `tcp_addr` uses port `3465`, else `None`)
- `password: Option<String>` (`None`, meaning local trust when unset)
- `db_config: DinkyConfig` (`DinkyConfig::for_profile(NamedProfile::HtapFast)`)
- `total_buffer_pool_mib: usize` (`64`)
- `max_connections: usize` (`64`)
- `checkpoint_wal_bytes: u64` (`4 MiB`)
- `checkpoint_interval: Duration` (`30s`)
- `enable_legacy_sql_wire: bool` (`true`; set `false` via `--no-legacy-wire`)
- `auto_tune: AutoTuneConfig` (`AutoTuneConfig::default()`, mode `Off`)
- `auto_tune_overrides: AutoTuneOverrides` (empty; CLI flags override auto-tuned values)
- `max_open_dbs: usize` (`64`; LRU eviction above limit)
- `max_active_queries: usize` (`16`; decoupled `QueryGate` semaphore)
- `query_mem_pool_bytes: usize` (`32 MiB`)
- `work_mem_bytes: usize` (`16 MiB`)
- `idle_connection_timeout: Duration` (`300s`; `Duration::ZERO` disables)
- `idle_in_tx_timeout: Duration` (`30s`; `Duration::ZERO` disables)

### `DEFAULT_DINKY_PORT`

`pub const DEFAULT_DINKY_PORT: u16 = 3465`. Default loopback TCP port for legacy v10 SQL wire connections on `dinky serve`.

### `DEFAULT_DINKY_RPC_PORT`

`pub const DEFAULT_DINKY_RPC_PORT: u16 = 3466`. Default loopback TCP port for native `DNKY` v2 binary RPC connections.

### `DINKY_WIRE_HANDSHAKE_VERSION`

`pub const DINKY_WIRE_HANDSHAKE_VERSION: &str` with format `8.4.0-dinkydb-<CARGO_PKG_VERSION>`. Keeps an `8.4.0-` prefix so v10 clients negotiate `utf8mb4` and binary prepared statements.

### `derive_sibling_rpc_socket`

`pub fn derive_sibling_rpc_socket(sql_socket: &Path) -> PathBuf`. Maps a SQL socket path such as `/run/dinkydb/dinkydb.sock` to `/run/dinkydb/dinkydb-rpc.sock`.

### `compute_native_password_token`

`pub fn compute_native_password_token(password: &str, scramble: &[u8; 20]) -> [u8; 20]`. Produces the challenge-response token verified in constant time by `DinkySqlServer` and reused by `legacy-wire-import`.

### `FRAME_MAGIC`

4-byte wire header prefix `b"DNKY"`. Frames with any other magic fail immediately with `ServerError::BadMagic` and close the connection.

### `FRAME_HEADER_LEN`

Fixed 28-byte little-endian header layout: `[magic: 4B "DNKY"][payload_len: u32][op: u8][flags: u8][reserved: u16][blake3_tag: 16B]`.

### `MAX_FRAME_BYTES`

Hard payload cap of `16 * 1024 * 1024` bytes (`16 MiB`). Checked against `payload_len` before buffer allocation and enforced as the decompression ceiling for LZ4 payloads.

### `FRAME_FLAGS_NONE`

Value `0`. Indicates an uncompressed payload.

### `FRAME_FLAG_LZ4`

Value `0x01`. Payload holds `[uncompressed_len: u32 LE][lz4_block...]`. `write_frame_adaptive` sets this flag only when `allow_lz4` is `true`, payload length is at least `4096` bytes (`ADAPTIVE_LZ4_MIN_BYTES`), and compression saves at least 12.5% of wire bytes.

### `Opcode`

`#[repr(u8)]` enum covering all 21 wire operations:

- `1` `Ping`, `2` `CreateTable`, `3` `ListTables`, `4` `Get`, `5` `Put`, `6` `Delete`, `7` `ScanRange`, `8` `Checkpoint`, `9` `Stats`
- `10` `SelectDb`, `11` `QuerySql`, `12` `PrepareSql`, `13` `ExecPrepared`, `14` `CloseStmt`, `15` `ListDatabases`, `16` `ServerStatus`
- `17` `QueryScalar`, `18` `ExecMorsel`, `19` `ResetSession`
- `128` `Ok`, `129` `Err`

`read_frame_into` verifies the truncated 16-byte BLAKE3 tag using constant-time comparison before decoding or decompressing. Helper functions: `frame_blake3_tag`, `write_frame`, `write_frame_adaptive`, `read_frame_into`, and `read_frame`.

### `ColumnarMorsel`

Column-oriented payload returned by `ExecMorsel` (`Response::SqlMorsel`). Stores `columns: Vec<String>`, `row_count: u32`, and `lanes: Vec<MorselColumn>`. Methods: `ColumnarMorsel::from_rows(columns, rows)` transposes row-major values into compact lanes, and `to_rows()` reconstructs row-major `Vec<Vec<Value>>`.

### `MorselColumn`

Six per-column wire lane encodings (internal lane tag bytes `0` to `5`):

- `LANE_ALL_NULL = 0` (`AllNull`): Entire column is `NULL` (`0` cell bytes).
- `LANE_INT64 = 1` (`Int64`): Little-endian `i64` slice plus optional validity bitmap.
- `LANE_FLOAT64 = 2` (`Float64`): Little-endian `f64` slice plus optional validity bitmap.
- `LANE_BOOL = 3` (`Bool`): Bitpacked boolean bytes plus optional validity bitmap.
- `LANE_DICT_TEXT = 4` (`DictText`): Dictionary-deduplicated UTF-8 strings (`<= 256` unique values, enabled when `non_null >= 4` and strings repeat) plus `u8` codes and optional validity bitmap.
- `LANE_CELLS = 5` (`Cells`): Fallback heterogeneous `Vec<Value>` lane.

### `ServerStats`

12 little-endian `u64` counters (`96` wire bytes) returned by `Request::Stats`: `epoch`, `table_count`, `wal_frames_written`, `wal_sync_calls`, `wal_group_batches`, `wal_bytes_written`, `pool_hits`, `pool_misses`, `pool_evictions`, `pool_flushes`, `pool_cached_pages`, and `pool_capacity_pages`.

### `DatabaseInfo`

Per-database entry returned by `Request::ListDatabases`: `name`, `is_open`, `file_bytes`, `wal_bytes`, `table_count`, and `epoch`.

### `FleetServerStatus`

Daemon-wide snapshot returned by `Request::ServerStatus`: `version`, `uptime_secs`, `buffer_pool_mib`, `cached_pages`, `capacity_pages`, `swizzled_nodes`, `max_swizzled_nodes`, `active_connections`, `max_connections`, `total_connections`, `rejected_connections`, `total_queries`, `checkpoints_run`, and `open_databases`.

### `legacy-file-import`

Optional Cargo feature providing `convert_from_legacy_file`, `convert_to_legacy_file`, and `MigrationReport` (`tables`, `total_rows`, `source_bytes`, `dinky_bytes`). Reads source tables in read-only mode in `512`-row MVCC batches and checkpoints the destination `.dinky` file. Export creates `(_rowid INTEGER PRIMARY KEY, row_data BLOB)` tables for exact `Value` roundtrips.

### `legacy-wire-import`

Optional Cargo feature providing `import_from_legacy_wire`, `LegacyWireImportConfig`, `LegacyWireImportReport`, and `DEFAULT_WIRE_IMPORT_BATCH_SIZE` (`512`). Connects read-only over v10 Unix socket or TCP, emits equivalent DDL and secondary indexes, advances persisted `rowid:<table>` counters in `_dinky_catalog`, verifies per-table `COUNT(*)` parity, and checkpoints the resulting `.dinky` file.

## Security, Performance, and Operational Notes

- **Socket permissions:** `DinkySqlServer` creates Unix sockets with mode `0o660`; standalone `DinkyServer` locks its socket to `0o600`. Stale socket files are removed before binding, and non-socket paths are rejected.
- **Database identifier confinement:** Names must match `[a-zA-Z0-9_]+` (`1..=64` chars) and pass relative-path and symlink confinement checks against `data_dir`.
- **Authentication:** `password` uses constant-time comparison over challenge-response tokens (`compute_native_password_token`). Empty/unset password allows local trust.
- **Frame integrity and DoS caps:** `read_frame_into` rejects bad magic, oversized lengths (`> 16 MiB`), and invalid opcodes before allocation, checks the 16-byte BLAKE3 tag in constant time before decompression, and enforces `MAX_FRAME_BYTES` on LZ4 output.
- **Live RSS stabilizer:** When `auto_tune.dynamic_stabilizer` is enabled and `rss_soft_limit_bytes > 0`, `DinkySqlServer` probes process RSS and tracks pressure levels `0` (normal), `1` (soft limit, flushes dirty overlays and sheds clean caches), and `2` (hard limit), clearing back to `0` below `90%` of the soft limit.
- **Cache-line padding and zero-alloc reads:** Hot server atomics (`rss_pressure_level`, counters) are wrapped in `#[repr(align(64))] struct CachePadded<T>` to avoid false sharing. `read_frame_into` reuses a per-connection scratch buffer and shrinks capacity back down when retained capacity exceeds `256 KiB` and a frame is `<= 64 KiB`.
- **Sandbox after bind:** `dinky serve` applies unprivileged Landlock filesystem confinement and W^X seccomp filtering after binding sockets.
- **Linux malloc arenas:** `dinky serve` re-execs in place with `MALLOC_ARENA_MAX` clamped to `cores.clamp(2, 8)` and `MALLOC_TRIM_THRESHOLD_=131072` unless `MALLOC_ARENA_MAX` or `DINKY_NO_ARENA_TUNE` is already set.

## Live Diagnostics and Introspection

- `dinky admin status --ai` queries `FleetServerStatus` over `DNKY` v2 (`Opcode::ServerStatus`).
- `dinky admin databases --ai` lists every database file with open state, table count, file/WAL bytes, and epoch (`Opcode::ListDatabases`).
- `dinky admin stats -D <db> --ai` returns `ServerStats` for one database (`Opcode::Stats`).
- `dinky top` polls `FleetServerStatus` and per-database stats continuously or with `--once --ai`.
- `dinky serve` prints resolved endpoints, effective buffer pool MiB, max connections, and the `AutoTunePlan` summary line to stdout at startup.

## Compatibility Deltas and See Also

- `ATTACH` / `DETACH` operations are not exposed for host filesystem mounting in the daemon wire server. Use `SelectDb` / `USE <db>` to switch between confined databases under `data_dir`.
- Legacy v10 SQL wire (`3465`) exists for wire compatibility and can be disabled with `--no-legacy-wire`.
- `dinky serve-rpc` uses `DinkyServer`, which does not handle multi-database SQL opcodes (`10..=19`); use `dinky serve` for SQL over `DNKY` v2.
- See also: [wire-client.md](wire-client.md), [dinky-cli.md](dinky-cli.md), [dinky-shell-client.md](dinky-shell-client.md).
