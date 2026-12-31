# Configuration and Auto-Tune

This guide explains how `dinkydb` splits portable database header settings from host runtime tuning in `dinkydb.toml`, how the four named profiles behave, and how `[auto_tune]` adapts memory to Linux cgroups.

## Minimal Working Setup

Copy `config/dinkydb.example.toml` and pass it to `dinky init` or `dinky serve`:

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
```

Start the server with this file, or validate and generate a host-tuned config directly from the CLI:

```sh
dinky config validate /etc/dinkydb/dinkydb.toml --ai
dinky config autotune --mode server --data-dir /var/lib/dinkydb --write /etc/dinkydb/dinkydb.toml --ai
dinky config show /var/lib/dinkydb/app.dinky --config /etc/dinkydb/dinkydb.toml --ai
dinky serve --data-dir /var/lib/dinkydb --config /etc/dinkydb/dinkydb.toml
```

Use `--ram-mib`, `--cpus`, `--dbs`, and `--storage <nvme|ssd|hdd|unknown>` with `dinky config autotune` to model target hardware before deploying to another machine.

## How It Works

Portable invariants such as `page_size_bytes`, `format_version`, BLAKE3 checksum enforcement, and default MVCC isolation live inside the `.dinky` file superblock. Moving a `.dinky` file to another host preserves those invariants without extra startup flags.

Host resource knobs live in `dinkydb.toml`. The four built-in named profiles set sensible starting baselines:

| Profile | Durability Mode | Isolation | Notable Defaults |
| :--- | :--- | :--- | :--- |
| `edge-flash` | `checkpoint_sync` | `si` | `flash_nowa_packing = true`, `buffer_pool_mib = 64` |
| `htap-fast` | `group_commit` | `si` | `buffer_pool_mib = 256`, `page_size_bytes = 16384` |
| `strict-acid` | `strict_fsync` | `ssi` | `group_commit_window_us = 0` |
| `ephemeral-cache` | `checkpoint_sync` | `si` | `buffer_pool_mib = 64` |

When `[auto_tune].mode` is set to `embedded`, `edge`, `server`, or `dedicated` (instead of `off`), `dinkydb` probes host RAM, Linux cgroup v1/v2 `MemoryHigh` and `MemoryMax` limits, CPU core count, and storage class (`Nvme`, `Ssd`, `FlashSd`, `Hdd`, `Tmpfs`, `NetworkFs`). It computes a bounded buffer pool, per-query spill threshold (`work_mem_mib`), and connection cap. Setting `max_ram_percent` caps effective RAM usage between 5% and 80%.

With `dynamic_stabilizer = true`, `dinky serve` periodically samples live RSS, WAL size, and open snapshots to trim buffers before hitting container OOM limits. Setting `explain = true` prints the resolved tuning summary line on startup.

## What Replaces SQLite PRAGMA

`dinkydb` intentionally omits SQLite `PRAGMA` syntax. Use these equivalents instead:

| SQLite Pattern | dinkydb Replacement |
| :--- | :--- |
| `PRAGMA journal_mode = WAL` | Always-on WAL configured via `durability.mode` |
| `PRAGMA synchronous = FULL\|NORMAL` | `durability.mode = "strict_fsync"\|"group_commit"\|"checkpoint_sync"` |
| `PRAGMA cache_size` | `memory.buffer_pool_mib` or `[auto_tune]` |
| `PRAGMA page_size` | `storage.page_size_bytes` at `dinky init` |
| `PRAGMA foreign_keys = ON` | Enforced by default; defer with `SET CONSTRAINTS` |
| `PRAGMA integrity_check` | `dinky check <path.dinky>` |
| `PRAGMA table_info(t)` | `DESCRIBE t` or `\d t` in `dinky-client` |

Per-database execution settings such as `work_mem_bytes` can be changed in SQL with `ALTER DATABASE SET work_mem_bytes = ...;`.

## Common Pitfalls

`memory.hot_record_tier_mib` appears in `config/dinkydb.example.toml` and parses cleanly, but it is currently a reserved no-op in `dinkydb-core` and ignored at runtime.

Explicit CLI flags on `dinky serve` (such as `--buffer-pool-mib` or `--auto-tune`) override values loaded from `--config`.

## See Also

- [[Getting Started|Getting-Started]]
- [[Running dinky serve|Running-dinky-serve]]
- [[Encryption and KMS|Encryption-and-KMS]]
- [TOML Configuration Reference](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/toml-config.md)
- [SQL Settings and PRAGMA Replacements](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/sql-pragmas-settings.md)
