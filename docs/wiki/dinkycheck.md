# dinkycheck

Offline integrity verifier for `.dinky` database files in `dinkydb` v0.4.3, invoked as either `dinkycheck` (multicall wrapper) or `dinky check`. It fills the role of SQLite's `PRAGMA integrity_check` and `pg_checksums`, validating the BLAKE3-authenticated superblock, every page frame, the sibling `.wal` file, and a read-only snapshot scan of every B+Tree table.

## Synopsis

```sh
dinkycheck <path.dinky> [--json | --ai] [--quiet] [--top <N>]
dinky check <path.dinky> [--json | --ai] [--quiet] [--top <N>]
```

## Common Examples

Verify a database file and print a human-readable summary:
```sh
dinkycheck ./app.dinky
```

Run a silent check in a cron job or backup verification script (only prints on failure):
```sh
dinkycheck --quiet /backups/app.dinky
```

Emit full JSON output for CI or monitoring pipelines:
```sh
dinkycheck --json ./app.dinky
```

Run a compact `--ai` audit and cap reported corrupt pages and errors to 10 rows:
```sh
dinkycheck --ai --top 10 ./app.dinky
```

## Options

| Flag | Default | Notes |
| :--- | :--- | :--- |
| `<path.dinky>` | required | Path to the offline `.dinky` database file to inspect. |
| `-q, --quiet` | `false` | Suppress normal output when the file passes (`ok=true`). Still prints diagnostics and errors when corruption is found. |
| `--json` | `false` | Emit pretty-printed JSON containing the full `CheckReport`. Mutually exclusive with `--ai`. |
| `--ai` | `false` | Emit compact `@dinky cmd=check` summary plus optional `#corrupt` and `#errors` TSV sections. Mutually exclusive with `--json`. |
| `--top <N>` | `25` | Limit `#corrupt` and `#errors` rows emitted in `--ai` mode. |
| `-h, --help` | `false` | Print usage text and exit `0`. |

## Behavior and Edge Cases

- Four verification stages run in sequence:
  1. Read up to the first 32 KiB to detect the page size (`4096` or `16384` bytes) and locate the highest-epoch valid BLAKE3-authenticated superblock at page 0 or page 1. If none is found (encrypted, corrupt, or non-`.dinky` file), verification stops immediately and fails.
  2. Stream every page in the file and check its 128-bit BLAKE3 header tag and `page_id` binding. All-zero pages are counted as `zero_pages` (blank/unwritten) rather than corrupt. Verified pages are tallied by kind (`Superblock`, `RowBTreeLeaf`, `RowBTreeInner`, `PaxColumnar`, `BlobExtent`, `BrinSummary`, `FreeList`).
  3. If a sibling `<path.dinky>.wal` exists, read and validate its WAL frames, recording `wal_valid_frames`, `wal_last_lsn`, and `wal_torn_tail_bytes`. Any non-zero `wal_torn_tail_bytes` is appended to `errors` and fails the check.
  4. Open the file read-only (`Database::open_read_only`) with snapshot isolation (`IsolationMode::Si`) and scan every B+Tree table to confirm traversability and count total KV entries.
- File size alignment: if `file_bytes % page_size != 0`, an error is recorded even if all complete pages pass checksum verification.
- Encrypted databases: `dinkycheck` does not accept encryption keys; an encrypted `.dinky` file reports no valid superblock found and exits `1`.
- Exit codes: returns `0` only when `corrupt_pages` and `errors` are both empty (or when `--help` is passed). Returns `1` on corruption, torn WAL tail bytes, unreadable files, or invalid arguments.
- Repair and WAL inspection: if `dinkycheck` reports a corrupt superblock or damaged pages, use `dinky recover` to salvage readable records into a fresh file. To inspect individual WAL frames and LSNs, use `dinky wal`.

## Differences from `PRAGMA integrity_check` and `pg_checksums`

- Combines page checksums, WAL tail checks, and B+Tree scans in one offline pass: `pg_checksums` only checks data page checksums and skips WAL and index structure, while SQLite has no built-in per-page cryptographic checksums.
- Uses 128-bit BLAKE3 tags bound to `page_id`: catches both bit flips and misplaced/swapped pages.
- Strict read-only: `dinkycheck` never modifies the database file or truncates the sibling WAL.
- Always checks the sibling WAL automatically: torn tail bytes from an interrupted write fail the check so operators notice before archiving a backup.

## See Also

- [[Companion Wrappers|Companion-Wrappers]]
- [[dinky CLI|dinky-CLI]]
- [[Troubleshooting and Diagnostics|Troubleshooting-and-Diagnostics]]
- [[dinkyadmin]]
