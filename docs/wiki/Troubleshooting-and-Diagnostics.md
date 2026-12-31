# Troubleshooting and Diagnostics

This guide covers verifying `.dinky` file integrity, inspecting WAL tails, reading query plans with `EXPLAIN`, handling MVCC write conflicts, and diagnosing RSS memory growth in `dinky serve`.

## Minimal Working Setup

Run these read-only checks first when investigating an unhealthy database or daemon:

```sh
dinky check app.dinky --ai
dinky inspect app.dinky --deep --ai
dinky schema app.dinky --ai
dinky wal inspect app.dinky --ai
dinky wal dump app.dinky --top 20 --ai
dinkyadmin -S /run/dinkydb/dinkydb.sock status --ai
dinkyadmin -S /run/dinkydb/dinkydb.sock queries --ai
```

All diagnostic commands support Human output, `--json`, and `--ai`.

## How It Works

Integrity checks validate superblock headers, 128-bit BLAKE3 page frame checksums, WAL framing, and B+Tree structure. If `dinky wal inspect` reports `truncated_tail_bytes > 0`, a previous process exited mid-append; it exits with code `1` so scripts catch it immediately. Opening the database normally recovers up to `valid_end_offset` and you can flush clean state with:

```sh
dinky wal checkpoint app.dinky --ai
```

To inspect individual WAL operations before checkpointing (filtered by table or LSN range):

```sh
dinky wal dump app.dinky --table orders --from-lsn 10 --to-lsn 50 --ai
```

If `dinky check` reports corrupt BLAKE3 pages (including a damaged page 0 superblock), run offline salvage into a fresh file:

```sh
dinky recover damaged.dinky rescued.dinky --ai
```

`dinky recover` audits every page frame via BLAKE3, recovers intact tables cleanly when possible, falls back to raw `RowBTreeLeaf` salvage (`_salvaged_raw`) when the superblock or internal B+Tree pages are damaged, replays valid sibling `.wal` batches while skipping torn tails, and writes `<rescued.dinky>` atomically without modifying `<damaged.dinky>`.

For slow queries, refresh optimizer statistics and run `dinky explain --analyze` to inspect the physical plan alongside real row counts, execution time, and external sort/hash spill counts:

```sh
dinky analyze app.dinky --ai
dinky explain app.dinky "SELECT id, body FROM notes WHERE id > 100;" --analyze --ai
```

Compare schema fingerprints across environments with `dinky schema`:

```sh
dinky schema app.dinky --ai
dinky schema -h 127.0.0.1 -P 3466 -D app --ai
```

Under concurrent writes, Snapshot Isolation (`si`) and Serializable Snapshot Isolation (`ssi`) detect write-write conflicts and retry up to `concurrency.conflict_retries` (default `4` in `config/dinkydb.example.toml`). If conflicts or stuck clients persist on a live server, inspect active sessions with `dinkyadmin queries` and terminate a stuck session by ID with `dinkyadmin kill <conn_id>`.

For high memory usage under `dinky serve`, compare `buffer_pool_mib` and `cached_pages / capacity_pages` in `dinky admin status` against your systemd `MemoryHigh` / `MemoryMax` or container cgroup limit.

## Common Pitfalls

| Symptom | Likely Cause | Next Step |
| :--- | :--- | :--- |
| `dinky wal inspect` exits `1` | Torn WAL tail after crash | Run `dinky check`, back up, then `dinky wal checkpoint` |
| Sudden RSS climb with 32+ clients | Glibc arena fragmentation | Ensure `MALLOC_ARENA_MAX=4` and `DINKY_NO_ARENA_TUNE` is unset |
| Repeated MVCC conflict errors | Long-running overlapping write transactions | Keep transactions short or raise `concurrency.conflict_retries` |
| Full table scan in `EXPLAIN` | Stale or missing `_dinky_stats` | Run `dinky analyze <path.dinky>` |
| Corrupt BLAKE3 page reported by `dinky check` | Storage bitrot or hardware fault | Run `dinky recover damaged.dinky rescued.dinky --ai` to salvage intact pages and valid WAL frames |
| Stuck client holding a transaction on `dinky serve` | Idle or runaway session | Run `dinkyadmin queries --ai` then `dinkyadmin kill <conn_id>` |
| `dinky backup` or `open` fails on locked file | Daemon already holds the `.dinky` file | Use online `dinkybackup -h <HOST> -D <DB> <dst.dinky>` or `dinkyadmin` while `dinky serve` is running |

## See Also

- [[Running dinky serve|Running-dinky-serve]]
- [[Configuration and Auto-Tune|Configuration-and-AutoTune]]
- [[dinky CLI|dinky-CLI]]
- [Storage Engine Reference](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/storage-engine.md)
