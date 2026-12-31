# Troubleshooting and Diagnostics

This guide covers verifying `.dinky` file integrity, inspecting WAL tails, reading query plans with `EXPLAIN`, handling MVCC write conflicts, and diagnosing RSS memory growth in `dinky serve`.

## Minimal Working Setup

Run these read-only checks first when investigating an unhealthy database or daemon:

```sh
dinky check app.dinky
dinky inspect app.dinky --deep
dinky wal inspect app.dinky
dinky admin -S /run/dinkydb/dinkydb.sock status
```

Add `--json` or `--ai` to any of those commands for structured automation output.

## How It Works

Integrity checks validate superblock headers, 128-bit BLAKE3 page frame checksums, WAL framing, and B+Tree structure. If `dinky wal inspect` reports `truncated_tail_bytes > 0`, a previous process exited mid-append; it exits with code `1` so scripts catch it immediately. Opening the database normally recovers up to `valid_end_offset` and you can flush clean state with:

```sh
dinky wal checkpoint app.dinky
```

For slow queries, refresh optimizer statistics and inspect the physical plan:

```sh
dinky analyze app.dinky
dinky exec app.dinky "EXPLAIN SELECT id, body FROM notes WHERE id > 100;"
```

Under concurrent writes, Snapshot Isolation (`si`) and Serializable Snapshot Isolation (`ssi`) detect write-write conflicts and retry up to `concurrency.conflict_retries` (default `4` in `config/dinkydb.example.toml`). If conflicts remain frequent, shorten transactions, batch inserts, or inspect lock contention with `dinky top`.

For high memory usage under `dinky serve`, compare `buffer_pool_mib` and `cached_pages / capacity_pages` in `dinky admin status` against your systemd `MemoryHigh` / `MemoryMax` or container cgroup limit.

## Common Pitfalls

| Symptom | Likely Cause | Next Step |
| :--- | :--- | :--- |
| `dinky wal inspect` exits `1` | Torn WAL tail after crash | Run `dinky check`, back up, then `dinky wal checkpoint` |
| Sudden RSS climb with 32+ clients | Glibc arena fragmentation | Ensure `MALLOC_ARENA_MAX=4` and `DINKY_NO_ARENA_TUNE` is unset |
| Repeated MVCC conflict errors | Long-running overlapping write transactions | Keep transactions short or raise `concurrency.conflict_retries` |
| Full table scan in `EXPLAIN` | Stale or missing `_dinky_stats` | Run `dinky analyze <path.dinky>` |
| `dinky backup` or `open` fails on locked file | Daemon already holds the `.dinky` file | Use `dinky admin` or `dinky-client` while `dinky serve` is running |

## See Also

- [[Running dinky serve|Running-dinky-serve]]
- [[Configuration and Auto-Tune|Configuration-and-AutoTune]]
- [[dinky CLI|dinky-CLI]]
- [Storage Engine Reference](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/storage-engine.md)
