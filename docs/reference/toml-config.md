# toml-config

`dinkydb` stores portable per-database invariants inside the `.dinky` superblock on page 0 and reads host/runtime resource tuning from `dinkydb.toml` and `dinky-client.toml` (TOML v1.1).

- **Kind:** Config
- **Status:** Built-in
- **AI Spec:** [docs/ai/reference/toml-config.txt](../ai/reference/toml-config.txt)

## Overview

`DinkyConfig::from_toml_str` (`crates/dinkydb-core/src/lib.rs`) parses `dinkydb.toml` with `#[serde(deny_unknown_fields)]`, selects a base `NamedProfile` (defaulting to `htap-fast`), merges top-level sections, and then applies any matching `[profiles.<name>]` override table. Encryption settings are parsed from top-level `[encryption]` only (not per-profile overrides). When `auto_tune.mode` is not `off`, `compute_autotune_plan` (`crates/dinkydb-core/src/autotune.rs`) probes Linux `/proc/meminfo`, cgroup v2 (`memory.max`, `memory.high`, `memory.current`, `cpu.max`) with cgroup v1 fallbacks, `/proc/self/limits` (`RLIMIT_NOFILE`, `RLIMIT_MEMLOCK`), and `/proc/self/mountinfo` + `/sys/block/*/queue/rotational` to derive RAM, pool, concurrency, WAL, and I/O backend limits, while a live RSS stabilizer uses `probe_current_rss_bytes` (`VmRSS` preferred over cgroup `memory.current`) and soft/hard watermarks.

`ClientConfig::load` (`crates/dinky-shell/src/config.rs`) loads `dinky-client.toml` using 4-tier precedence: CLI flags, `DINKY_*` environment variables, TOML file values, and compiled defaults. File discovery (`discover_config_file("dinky-client", ...)`) checks `--config <PATH>`, `./dinky-client.toml`, `~/.config/dinky-client/dinky-client.toml` (Windows: `%APPDATA%\dinky-client\dinky-client.toml`), and `/etc/dinky-client/dinky-client.toml`.

## Summary Table

| Item | Syntax | Context / Scope | Default | TOML / CLI Key |
| --- | --- | --- | --- | --- |
| `profile` | `"edge-flash" \| "htap-fast" \| "strict-acid" \| "ephemeral-cache"` | `dinkydb.toml` top-level | `"htap-fast"` | `profile` |
| `storage.page_size_bytes` | `4096 \| 16384 \| 65536` | `dinkydb.toml` `[storage]` | `16384` | `storage.page_size_bytes` |
| `storage.io_engine` | `"auto" \| "posix" \| "io_uring_direct"` | `dinkydb.toml` `[storage]` | `"auto"` (`"posix"` on `ephemeral-cache`) | `storage.io_engine` |
| `storage.verify_checksums_on_read` | `bool` | `dinkydb.toml` `[storage]` | `true` | `storage.verify_checksums_on_read` |
| `storage.flash_nowa_packing` | `bool` | `dinkydb.toml` `[storage]` | `true` (`false` on `ephemeral-cache`) | `storage.flash_nowa_packing` |
| `memory.buffer_pool_mib` | `usize` (clamped `>= 4`) | `dinkydb.toml` `[memory]` | `256` (`htap-fast`) | `memory.buffer_pool_mib` |
| `memory.work_mem_mib` | `usize` (clamped `>= 1`, converted to bytes) | `dinkydb.toml` `[memory]` | `None` (exec default `16 MiB`) | `memory.work_mem_mib` |
| `memory.hot_record_tier_mib` | `usize` (reserved no-op) | `dinkydb.toml` `[memory]` | Ignored | `memory.hot_record_tier_mib` |
| `auto_tune.mode` | `"off" \| "embedded" \| "edge" \| "server" \| "dedicated"` | `dinkydb.toml` `[auto_tune]` | `"off"` (struct default) | `auto_tune.mode` |
| `auto_tune.max_ram_percent` | `u8` (`5..=80`) | `dinkydb.toml` `[auto_tune]` | `None` (mode default) | `auto_tune.max_ram_percent` |
| `auto_tune.dynamic_stabilizer` | `bool` | `dinkydb.toml` `[auto_tune]` | `true` | `auto_tune.dynamic_stabilizer` |
| `auto_tune.explain` | `bool` | `dinkydb.toml` `[auto_tune]` | `true` | `auto_tune.explain` |
| `concurrency.isolation` | `"si" \| "ssi"` | `dinkydb.toml` `[concurrency]` | `"si"` (`"ssi"` on `strict-acid`) | `concurrency.isolation` |
| `concurrency.conflict_retries` | `usize` (clamped `<= 64`) | `dinkydb.toml` `[concurrency]` | `4` (`6` `strict-acid`, `2` `ephemeral-cache`) | `concurrency.conflict_retries` |
| `concurrency.group_commit_window_us` | `u64` | `dinkydb.toml` `[concurrency]` | `1000` (`htap-fast`) | `concurrency.group_commit_window_us` |
| `concurrency.wal_max_mib` | `usize` (clamped `>= 1`) | `dinkydb.toml` `[concurrency]` | `64` (`htap-fast`) | `concurrency.wal_max_mib` |
| `durability.mode` | `"group_commit" \| "strict_fsync" \| "checkpoint_sync"` | `dinkydb.toml` `[durability]` | `"group_commit"` (`htap-fast`) | `durability.mode` |
| `encryption.enabled` | `bool` | `dinkydb.toml` `[encryption]` | `false` | `encryption.enabled` |
| `encryption.tpm2` | `"auto" \| "required" \| "off"` | `dinkydb.toml` `[encryption]` | `"auto"` | `encryption.tpm2` |
| `encryption.tpm2_pcrs` | `Vec<u8>` (each `0..=23`) | `dinkydb.toml` `[encryption]` | `[0, 2, 7]` | `encryption.tpm2_pcrs` |
| `encryption.systemd_cred_name` | `Option<String>` (empty becomes `None`) | `dinkydb.toml` `[encryption]` | `None` | `encryption.systemd_cred_name` |
| `encryption.key_file` | `Option<PathBuf>` (empty becomes `None`) | `dinkydb.toml` `[encryption]` | `None` | `encryption.key_file` |
| `encryption.recovery_slot` | `bool` | `dinkydb.toml` `[encryption]` | `true` | `encryption.recovery_slot` |
| `[profiles.<name>]` | Override tables for `storage`, `memory`, `concurrency`, `durability`, `auto_tune` | `dinkydb.toml` | None | `profiles.<name>.*` |
| `NamedProfile` | `EdgeFlash \| HtapFast \| StrictAcid \| EphemeralCache` | `dinkydb-core` enum | `HtapFast` | `profile` |
| `AutoTuneMode` | `Off \| Embedded \| Edge \| Server \| Dedicated` | `dinkydb-core::autotune` enum | `Off` | `auto_tune.mode` |
| `StorageClass` | `Nvme \| Ssd \| FlashSd \| Hdd \| Tmpfs \| NetworkFs \| Unknown` | `dinkydb-core::autotune` enum | Probed | Read-only |
| `IoEngineMode` | `Auto \| Posix \| IoUringDirect` | `dinkydb-core` enum | `Auto` | `storage.io_engine` |
| `IsolationMode` | `Si \| Ssi` | `dinkydb-core` enum | `Si` | `concurrency.isolation` |
| `DurabilityMode` | `GroupCommit \| StrictFsync \| CheckpointSync` | `dinkydb-core` enum | `GroupCommit` | `durability.mode` |
| `Tpm2Mode` | `Auto \| Required \| Off` | `dinkydb-core` enum | `Auto` | `encryption.tpm2` |
| `dinky-client.toml` | `host`, `port`, `socket`, `database`, `password_file`, `format`, `color`, `timing`, `connect_timeout_ms`, `io_timeout_ms`, `history_max_entries`, `[profiles.<name>]` | `dinky-shell` `ClientConfig` | `127.0.0.1:3466`, `format = "box"` | `--config <PATH>` |
| `DINKY_*` env vars | `DINKY_HOST`, `DINKY_PORT`, `DINKY_SOCKET`, `DINKY_DB`, `DINKY_PASSWORD`, `DINKY_RPC_PORT`, `DINKY_RPC_SOCKET`, `DINKY_NO_ARENA_TUNE` | Environment overrides | Unset | Env |

## Concise Examples

Minimal `dinkydb.toml` enabling server auto-tuning and strict durability override (adapted from `config/dinkydb.example.toml`):

```toml
profile = "htap-fast"

[storage]
page_size_bytes = 16384
io_engine = "auto"
verify_checksums_on_read = true
flash_nowa_packing = true

[memory]
buffer_pool_mib = 128
work_mem_mib = 16

[auto_tune]
mode = "server"
dynamic_stabilizer = true
explain = true

[concurrency]
isolation = "si"
conflict_retries = 4
group_commit_window_us = 1000
wal_max_mib = 64

[durability]
mode = "group_commit"

[profiles.strict-acid]
durability.mode = "strict_fsync"
concurrency.isolation = "ssi"
concurrency.group_commit_window_us = 0
```

Minimal `dinky-client.toml` with a named connection profile selectable via `dinky-client @local`:

```toml
host = "127.0.0.1"
port = 3466
format = "box"
color = true
timing = true
connect_timeout_ms = 3000
io_timeout_ms = 30000
history_max_entries = 1000

[profiles.local]
host = "127.0.0.1"
port = 3466
database = "default"
format = "box"
```

## Item Reference

### `profile`

Selects the base `NamedProfile` before merging top-level sections and the matching `[profiles.<name>]` override table. Valid values are `"edge-flash"`, `"htap-fast"`, `"strict-acid"`, and `"ephemeral-cache"`. Defaults to `"htap-fast"` when omitted.

### `storage.page_size_bytes`

Database page frame size in bytes. Validation accepts only `4096`, `16384`, or `65536`; any other value fails with `CoreError::Config`. Default across all 4 named profiles is `DEFAULT_PAGE_SIZE` (`16384`).

### `storage.io_engine`

Selects the page I/O backend preference (`IoEngineMode`). Valid values are `"auto"`, `"posix"`, and `"io_uring_direct"`. Under `auto`, `compute_autotune_plan` chooses `posix` when `mode == Server`, when `db_count > 6` or `max_open_dbs > 16`, when `RLIMIT_MEMLOCK < 64 MiB`, or when backing media is not `Nvme`, `Ssd`, or `Unknown`.

### `storage.verify_checksums_on_read`

Controls whether read paths verify the 128-bit BLAKE3 page frame tag. Defaults to `true` on all 4 named profiles.

### `storage.flash_nowa_packing`

Toggles out-of-place page bin-packing and lifetime grouping to reduce flash write amplification. Defaults to `true` on `edge-flash`, `htap-fast`, and `strict-acid`, and `false` on `ephemeral-cache`.

### `memory.buffer_pool_mib`

Hard user-space buffer pool cap in MiB (no OS `mmap`). Parsed values are clamped to at least `4` MiB. When `auto_tune.mode` is not `off`, `apply_embedded_autotune` overwrites `buffer_pool_mib` with `plan.buffer_pool_mib`.

### `memory.work_mem_mib`

Per-query external spill threshold in MiB. Parsed values are clamped to at least `1` MiB and converted to `work_mem_bytes` (`Some(wm_mib * 1024 * 1024)`). When unset, `dinkydb-exec::spill` uses `DEFAULT_WORK_MEM_BYTES` (`16 MiB`).

### `memory.hot_record_tier_mib`

Parsed in `RawMemory` (`crates/dinkydb-core/src/lib.rs`) for schema compatibility and currently ignored via `let _ = m.hot_record_tier_mib;`. Setting this key in `dinkydb.toml` has no runtime effect (reserved no-op).

### `auto_tune.mode`

High-level auto-tuning preset (`AutoTuneMode`). Struct default is `AutoTuneMode::Off`; `config/dinkydb.example.toml` sets `"server"`. `AutoTuneMode::parse_str` also accepts aliases such as `"false"`/`"0"`/`"none"` for `Off`, `"edge-flash"` for `Edge`, and `"auto"`/`"true"`/`"1"`/`"on"` for `Server`.

### `auto_tune.max_ram_percent`

Optional cap on effective RAM percentage (`min(host_ram, cgroup_ram_limit)`). Valid range is `5..=80`; values outside fail with `CoreError::Config`. When `None`, uses the `AutoTuneMode` default percent (`Embedded`: 15%, `Edge`: 25%, `Server`: 45%, `Dedicated`: 65%).

### `auto_tune.dynamic_stabilizer`

Enables the periodic live RSS, WAL, and snapshot stabilizer loop in `dinky serve`. Defaults to `true`. `compute_autotune_plan` derives `rss_soft_limit_bytes` (82% of `rss_ceiling`) and `rss_hard_limit_bytes` (94% of `rss_ceiling`), where `rss_ceiling` is 88% of `effective_ram_bytes` when cgroup-capped or 135% of `total_budget_mib` otherwise.

### `auto_tune.explain`

Emits a structured startup summary (`AutoTunePlan::summary_line`) showing effective RAM, cgroup status, CPU quota, detected storage class, DB footprint, pool split, query memory pool, concurrency limits, WAL threshold, and `io_uring` selection. Defaults to `true`.

### `concurrency.isolation`

Default MVCC transaction isolation level (`IsolationMode`). Valid values are `"si"` (Snapshot Isolation) and `"ssi"` (Serializable Snapshot Isolation). Defaults to `"si"` on `edge-flash`, `htap-fast`, and `ephemeral-cache`, and `"ssi"` on `strict-acid`.

### `concurrency.conflict_retries`

Maximum bounded automatic retries on retryable MVCC conflicts (`WriteConflict`, `SerializationFailure`, `LockConflict`). Clamped to `<= 64`. Defaults: `4` (`edge-flash`, `htap-fast`), `6` (`strict-acid`), `2` (`ephemeral-cache`).

### `concurrency.group_commit_window_us`

Coalescing window in microseconds for `GroupCommitWal`. `0` disables batching and forces immediate per-commit `fdatasync`. Defaults: `2000` (`edge-flash`), `1000` (`htap-fast`), `0` (`strict-acid`), `5000` (`ephemeral-cache`). Auto-tuning sets `0` for `StrictFsync`, `250` on `Nvme`/`Tmpfs`, `750` on `Ssd`, `2000` on `FlashSd`/`Hdd`, and `1000` on `NetworkFs`/`Unknown`.

### `concurrency.wal_max_mib`

Maximum WAL size in MiB before checkpointing triggers. Clamped to `>= 1`. Defaults: `16` (`edge-flash`), `64` (`htap-fast`), `32` (`strict-acid`, `ephemeral-cache`).

### `durability.mode`

WAL durability mode (`DurabilityMode`). Valid values are `"group_commit"`, `"strict_fsync"`, and `"checkpoint_sync"`. Defaults: `CheckpointSync` (`edge-flash`, `ephemeral-cache`), `GroupCommit` (`htap-fast`), `StrictFsync` (`strict-acid`).

### `encryption.enabled`

Enables at-rest AEAD encryption and 2-slot Envelope KMS key sealing. Defaults to `false`.

### `encryption.tpm2`

Controls hardware TPM 2.0 (`/dev/tpmrm0`) policy (`Tpm2Mode`). Valid values are `"auto"`, `"required"`, and `"off"`. Defaults to `"auto"`.

### `encryption.tpm2_pcrs`

List of TPM 2.0 PCR indices bound to the sealed key. Each index must be `0..=23`; values `>= 24` fail with `CoreError::Config`. Defaults to `[0, 2, 7]`.

### `encryption.systemd_cred_name`

Optional systemd credential name used for non-interactive key unlock. An empty string normalizes to `None`.

### `encryption.key_file`

Optional path to a master key file. An empty path normalizes to `None`.

### `encryption.recovery_slot`

Whether to maintain a secondary recovery key slot alongside the primary provider. Defaults to `true`.

### `[profiles.<name>]`

Per-profile override tables keyed by `"edge-flash"`, `"htap-fast"`, `"strict-acid"`, or `"ephemeral-cache"`. Each table accepts optional `storage`, `memory`, `concurrency`, `durability`, and `auto_tune` sub-tables. Only the table matching the selected `profile` is merged on top of top-level settings.

### `NamedProfile`

Exact defaults returned by `DinkyConfig::for_profile` (`crates/dinkydb-core/src/lib.rs`):

| Field | `edge-flash` | `htap-fast` | `strict-acid` | `ephemeral-cache` |
| --- | --- | --- | --- | --- |
| `page_size_bytes` | `16384` | `16384` | `16384` | `16384` |
| `io_engine` | `Auto` | `Auto` | `Auto` | `Posix` |
| `buffer_pool_mib` | `64` | `256` | `128` | `64` |
| `isolation` | `Si` | `Si` | `Ssi` | `Si` |
| `durability` | `CheckpointSync` | `GroupCommit` | `StrictFsync` | `CheckpointSync` |
| `conflict_retries` | `4` | `4` | `6` | `2` |
| `group_commit_window_us` | `2000` | `1000` | `0` | `5000` |
| `wal_max_mib` | `16` | `64` | `32` | `32` |
| `work_mem_bytes` | `None` | `None` | `None` | `None` |
| `verify_checksums_on_read` | `true` | `true` | `true` | `true` |
| `flash_nowa_packing` | `true` | `true` | `true` | `false` |

### `AutoTuneMode`

Enum with variants `Off` (0%), `Embedded` (15%), `Edge` (25%), `Server` (45%), and `Dedicated` (65%). Minimum reserved OS headroom scales by mode: `Dedicated` keeps `max(eff_ram / 5, 128 MiB)`, `Server` keeps `max(eff_ram / 3, 96 MiB)`, `Edge` keeps `max(eff_ram / 2, 64 MiB)`, and `Embedded`/`Off` keep `max(eff_ram * 3 / 5, 64 MiB)`.

### `StorageClass`

Enum classifying backing storage probed via `/proc/self/mountinfo` and `/sys/block/<dev>/queue/rotational`: `Nvme` (`nvme*`), `Ssd` (non-rotational `0`), `FlashSd` (`mmcblk*`), `Hdd` (rotational `1`), `Tmpfs` (`tmpfs`/`ramfs`), `NetworkFs` (`nfs`, `nfs4`, `cifs`, `smb3`, `fuse.sshfs`, `9p`), and `Unknown`.

### `IoEngineMode`

Enum with variants `Auto` (default), `Posix` (lockless `pread`/`pwrite`), and `IoUringDirect` (Linux `io_uring` with `O_DIRECT` and automatic buffered/POSIX fallback).

### `IsolationMode`

Enum with variants `Si` (Snapshot Isolation) and `Ssi` (Serializable Snapshot Isolation).

### `DurabilityMode`

Enum with variants `GroupCommit`, `StrictFsync`, and `CheckpointSync`.

### `Tpm2Mode`

Enum with variants `Auto` (default), `Required`, and `Off`.

### `dinky-client.toml`

`ClientConfig` fields and validated ranges (`ClientConfig::validate`):

- **Connection:** `host` (default `"127.0.0.1"`), `port` (`1..=65535`, default `3466` / `DEFAULT_DINKY_RPC_PORT`), `socket` (`Option<PathBuf>`), `database` (`Option<String>`), `password_file` (`Option<PathBuf>`).
- **Display & timeouts:** `format` (`box | ascii | expanded | csv | tsv | json | ndjson | ai`, default `"box"`), `color` (default `true`), `timing` (default `true`), `connect_timeout_ms` (`100..=120000`, default `3000`), `io_timeout_ms` (`500..=3600000`, default `30000`), `history_max_entries` (`0..=100000`, default `1000`).
- **Named profiles (`[profiles.<name>]`):** `ProfileConfig` accepts optional `host`, `port`, `socket`, `file` (local embedded `.dinky` path), `database`, `password_file`, and `format`. Selected via `@<name>` on the CLI.
- **Password resolution:** `ClientConfig::resolve_password` checks CLI `--password`, then systemd credential `dinky_password`, `password_file`, and `DINKY_PASSWORD`.

### `DINKY_*` env vars

Environment variables recognized across `dinky-client`, `dinky-shell`, and `dinky`:

- **`DINKY_HOST`:** Overrides `ClientConfig.host`.
- **`DINKY_PORT`:** Overrides `ClientConfig.port`.
- **`DINKY_SOCKET`:** Overrides `ClientConfig.socket`.
- **`DINKY_DB`:** Overrides `ClientConfig.database` (`EnvOverrides::get_string("db")` with fallback to `database`).
- **`DINKY_PASSWORD`:** Supplies client authentication password when `--password` is omitted.
- **`DINKY_RPC_PORT`:** Shared RPC port variable name (`DEFAULT_DINKY_RPC_PORT` is `3466`).
- **`DINKY_RPC_SOCKET`:** Shared RPC socket variable name (`DEFAULT_DINKY_RPC_SOCKET` is `"/run/dinkydb/dinkydb-rpc.sock"`).
- **`DINKY_NO_ARENA_TUNE`:** Set by `crates/dinky-cli/src/main.rs` (or user env) to skip automatic `MALLOC_ARENA_MAX` tuning on server startup; `ClientConfig::load` skips strict unknown-env errors so this shared var does not break CLI runs.

## Security, Performance, and Operational Notes

- **Fail-closed parsing:** `dinkydb.toml` uses `#[serde(deny_unknown_fields)]`, rejecting typos and stale keys immediately.
- **No `mmap`:** Memory caps are enforced strictly in user space through `buffer_pool_mib` and `FrameBudget`.
- **cgroup v1/v2 awareness:** `probe_cgroup_memory_limit` walks from `/proc/self/cgroup` (`0::` entry) up to `/sys/fs/cgroup`, taking the tightest finite `memory.max` or `memory.high`, with fallback to cgroup v1 `/sys/fs/cgroup/memory/memory.limit_in_bytes` (ignoring kernel sentinels `>= 2^60`). `probe_cgroup_cpu_quota` applies the same walk for `cpu.max` with cgroup v1 `cpu.cfs_quota_us` / `cpu.cfs_period_us` fallback.
- **Multi-DB `io_uring` heuristic:** In `Auto` mode, `compute_autotune_plan` prefers lockless `PosixFileIo` on multi-DB servers to avoid per-DB ring FD, memlock, and mutex contention.
- **Secret handling:** Prefer `password_file` (mode `0600` on Unix) or systemd credential `dinky_password` over passing `--password` on command lines.
- **Doc-vs-code note:** `crates/dinky-shell/src/config.rs` line 1 comment mentions `~/.config/dinky/client.toml`, while actual discovery calls `discover_config_file("dinky-client", ...)` matching `config/dinky-client.example.toml` (`~/.config/dinky-client/dinky-client.toml`).
- **Doc-vs-code note:** `crates/dinkydb-core/src/autotune.rs` doc comment on `buffer_pool_mib` says `5/7 raw + 2/7 swizzled`, while the implementation divides `buffer_pool_mib` into `5/8` raw page frames and `3/8` swizzled B+Tree nodes.

## Live Diagnostics and Introspection

- Run `dinky-client --help` or `dinky-client --version` to verify compiled RPC defaults and detected CPU SIMD tier (`dinkydb_hw::cpu_caps()`).
- Enable `auto_tune.explain = true` to log `AutoTunePlan::summary_line()` at startup, confirming `ram`, `cgroup`, `cpus`, `disk`, `pool`, `qpool`, `work_mem`, `conn`, `active_q`, `open_dbs`, `wal`, and `uring`.
- Run `dinky-client --ai -e "SHOW VARIABLES"` or `SHOW STATUS` against a running server to inspect live session/server state.

## Compatibility Deltas and See Also

- `memory.hot_record_tier_mib` is accepted in TOML for forward compatibility but is currently a no-op.
- `dinkydb.toml` `[profiles.<name>]` overrides do not support nested `[encryption]` blocks.
- See also [storage-engine.md](./storage-engine.md) for how `FrameBudget`, `IoEngineMode`, and `GroupCommitWal` execute these settings, and [pax-columnar.md](./pax-columnar.md) for cold segment compression.
