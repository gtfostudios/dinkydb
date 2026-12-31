# Sync, Branching, and HTAP Tools

`dinkydb` exposes its Prolly-tree delta sync, Git-style branching, cold PAX columnar compaction, hybrid BM25/Vamana search, incremental live views, auto-shredded JSONB inspection, and BLAKE3-verified SQL migrations directly through `dinky` (plus the `dinkysync` and `dinkypax` [[Companion Wrappers|Companion-Wrappers]]). Every command supports human output, `--json`, and `--ai` with `--top <N>`.

## Common Examples

Sync changed rows between two databases with O(diff) BLAKE3 subtree skipping, or create and apply a signed `DKPATCH1` delta file:

```sh
dinkysync prod.dinky replica.dinky --ai
dinky patch create base.dinky target.dinky --table items -o items.dkpatch --ai
dinky patch inspect items.dkpatch --ai
dinky patch apply replica.dinky --table items items.dkpatch --ai
```

Compact a SQL table into cold PAX columnar storage and inspect codecs, BRIN bounds, Grafite filters, and learned indexes:

```sh
dinkypax compact analytics.dinky events --out events.pax --ai
dinkypax inspect analytics.dinky events --ai
dinkypax inspect events.pax --ai
```

Create persistent zero-copy Prolly branches inside a `.dinky` file, diff two branches, and run a 3-way merge:

```sh
dinky branch commit app.dinky main -m "baseline" --ai
dinky branch create app.dinky experiment --from main --ai
dinky branch diff app.dinky main experiment --table items --ai
dinky branch merge app.dinky experiment --into main --table items --checkout --ai
```

Run native BM25, Vamana vector, or Reciprocal Rank Fusion hybrid search, inspect indexes and live views, and check auto-shredded JSONB paths:

```sh
dinky search app.dinky docs --bm25 "rust hybrid" --vector "[0.9, 0.1, 0.0]" --ai
dinky index stats app.dinky --ai
dinky live query app.dinky event_totals --ai
dinky json schema app.dinky docs payload --ai
```

Apply and verify BLAKE3-checksummed SQL migrations against a local file or a running server:

```sh
dinky migrate status app.dinky --dir migrations/ --ai
dinky migrate up app.dinky --dir migrations/ --ai
dinky migrate verify -h 127.0.0.1 -P 3466 -D app --dir migrations/ --ai
```

## Command Reference

### Prolly Delta Patches (`dinky patch`)

| Subcommand | Syntax | Purpose |
| :--- | :--- | :--- |
| `create` | `dinky patch create <base.dinky> <target.dinky> --table <T> -o <out.dkpatch> [--json \| --ai]` | Build Prolly trees for `<T>`, skip identical subtrees, and write an authenticated `DKPATCH1` file atomically |
| `inspect` | `dinky patch inspect <file.dkpatch> [--json \| --ai] [--top <N>]` | Verify trailing BLAKE3 digest and display base/target roots plus sample insert, update, and delete ops |
| `apply` | `dinky patch apply <dst.dinky> --table <T> <file.dkpatch> [--force] [--dry-run] [--json \| --ai]` | Verify `base_root` matches `<dst.dinky>`, apply ops, check `target_root`, and checkpoint |

Passing `--dry-run` opens `<dst.dinky>` read-only and verifies the patch without writing. Passing `--force` skips the `base_root` and `target_root` equality check and applies ops onto the current table state.

### O(diff) Delta Sync (`dinky sync` / `dinkysync`)

```sh
dinkysync <src.dinky> <dst.dinky> [--table <T>] [--include-catalog | --no-catalog] [--dry-run] [--json | --ai] [--top <N>]
```

When `--table` is omitted, `dinky sync` synchronizes all user tables plus `_dinky_catalog` (pass `--no-catalog` to skip `_dinky_catalog`). When `--table <T>` is specified, only `<T>` is synced unless `--include-catalog` is also passed. Unchanged tables report `status=unchanged` with `patch_bytes=0`.

### Cold PAX Columnar Segments (`dinky pax` / `dinkypax`)

| Subcommand | Syntax | Purpose |
| :--- | :--- | :--- |
| `compact` | `dinkypax compact <path.dinky> [TABLE] [--out <seg.pax>] [--json \| --ai] [--top <N>]` | Compact one or all SQL tables into 1024-row PAX blocks and persist in `_dinky_pax` (optional standalone `--out <seg.pax>`) |
| `inspect` | `dinkypax inspect (<path.dinky> [TABLE] \| <seg.pax>) [--live] [--json \| --ai] [--top <N>]` | Show raw vs wire bytes, compression ratio, per-column codecs (`AdaptiveInt`, `ALP`, `DICT-FSST`, `Bytes`), NULL bitmap counts, BRIN ranges, Grafite filters, and PGM/RadixSpline flags |

PAX compaction requires typed SQL schemas in `_dinky_catalog`. Passing `--live` to `inspect` builds an in-memory PAX preview read-only without modifying `_dinky_pax`.

### Persistent Git-Style Branching (`dinky branch`)

Branches, commits, and deduplicated content-addressed Prolly chunks live inside internal `_dinky_branch_meta` and `_dinky_branch_chunks` tables in the `.dinky` file, so branch history travels with backups and survives encryption and vacuuming.

| Subcommand | Syntax | Purpose |
| :--- | :--- | :--- |
| `list` | `dinky branch list <path.dinky> [--json \| --ai] [--top <N>]` | List all branches, HEAD commit hashes, table counts, timestamps, and messages |
| `commit` | `dinky branch commit <path.dinky> <branch> [--table <T>] [-m <msg>] [--json \| --ai]` | Snapshot one table or all user tables atomically onto `<branch>` |
| `create` | `dinky branch create <path.dinky> <new_branch> [--from <src>] [--json \| --ai]` | Create a zero-copy branch pointing at `<src>` (default `main`) |
| `log` | `dinky branch log <path.dinky> [ref] [--json \| --ai] [--top <N>]` | Walk first-parent commit history from `<ref>` (default `main`) |
| `diff` | `dinky branch diff <path.dinky> <ref_a> <ref_b> --table <T> [--json \| --ai] [--top <N>]` | Compute O(diff) key changes and skipped subtrees between two branches or commit IDs |
| `checkout` | `dinky branch checkout <path.dinky> <ref> [--table <T>] [--json \| --ai]` | Restore table(s) at `<ref>` into the live MVCC tables and checkpoint |
| `merge` | `dinky branch merge <path.dinky> <source> [--into <target>] --table <T> [--checkout] [--json \| --ai] [--top <N>]` | Run a 3-way Prolly merge into `<target>` (default `main`); optional `--checkout` updates live table rows |

When both branches modify the same key to different values, `dinky branch merge` leaves `<target>` untouched, prints a structured conflict list (`key`, `base_bytes`, `ours_bytes`, `theirs_bytes`), and exits `1`.

### Hybrid Search (`dinky search`)

```sh
dinky search <path.dinky> <TABLE> [--bm25 <query>] [--vector "[f32,...]"] [--column <col>] [--vec-column <col>] [--top-k <K>] [--rrf-k <F>] [--json | --ai] [--top <N>]
```

Pass `--bm25` for Block-Max WAND lexical search, `--vector` for Vamana vector search, or both for Reciprocal Rank Fusion (`--rrf-k` defaults to `60.0`, `--top-k` defaults to `10`). If `--column` or `--vec-column` is omitted, `dinky search` inspects `_dinky_catalog` for `USING bm25` / `USING vamana` indexes or falls back to the first `TEXT` or `VECTOR`/`BLOB` column.

### Secondary and Search Indexes (`dinky index`)

| Subcommand | Syntax | Purpose |
| :--- | :--- | :--- |
| `list` | `dinky index list <path.dinky> [name_or_table] [--json \| --ai] [--top <N>]` | List all `BTREE`, `VAMANA`, `BM25`, and `RTREE` indexes from `_dinky_catalog` |
| `stats` | `dinky index stats <path.dinky> [name_or_table] [--json \| --ai] [--top <N>]` | Measure backing `_dinky_idx_*` entries/bytes, BM25 vocabulary and `avgdl`, Vamana dimensions, or R-Tree row counts |
| `rebuild` | `dinky index rebuild <path.dinky> [name_or_table] [--json \| --ai]` | Drop and recreate non-R-Tree indexes from their catalog DDL and checkpoint |

### Incremental Live Views (`dinky live`)

| Subcommand | Syntax | Purpose |
| :--- | :--- | :--- |
| `list` | `dinky live list <path.dinky> [--json \| --ai] [--top <N>]` | List all `CREATE LIVE VIEW` definitions with output columns and current row counts |
| `inspect` | `dinky live inspect <path.dinky> <view> [--json \| --ai] [--top <N>]` | Show live view DDL, columns, and sample materialized rows |
| `query` | `dinky live query <path.dinky> <view> [--json \| --ai] [--top <N>]` | Query materialized Z-set rows directly |

### Auto-Shredded JSONB Diagnostics (`dinky json`)

```sh
dinky json <schema|stats> <path.dinky> <TABLE> <COLUMN> [--min-presence <0..1>] [--max-paths <N>] [--json | --ai] [--top <N>]
```

Scans `<TABLE>.<COLUMN>` read-only through `ShreddedJsonColumn` (defaults: `--min-presence 0.10`, `--max-paths 512`), reporting discovered typed subcolumns (`INT`, `FLOAT`, `BOOL`, `TEXT`), NULL and non-JSON counts, raw vs encoded bytes, and compression ratio.

### SQL Migrations (`dinky migrate`)

```sh
dinky migrate <status|up|verify> (<path.dinky> | -h <HOST> [-P <PORT>] -D <DB> | -S <SOCK> -D <DB>) [-p <PW>] --dir <migrations/> [--dry-run] [--json | --ai] [--top <N>]
```

Reads `*.sql` files in `--dir` sorted lexicographically (splitting `001_init.sql` into version `001` and name `init`) and tracks applied versions with BLAKE3-256 checksums in `_dinky_migrations`. `up` refuses to apply pending migrations if any previously applied file has checksum drift or is missing. `verify` exits `1` whenever `drift > 0`.

## Behavior and Edge Cases

All internal storage tables introduced by these tools (`_dinky_pax`, `_dinky_branch_meta`, `_dinky_branch_chunks`, `_dinky_migrations`) use the `_dinky_` prefix and are automatically excluded from user table listings and `dinkydump` user-table exports.

In SQL statements (including migration scripts), `VECTOR(N)` columns expect little-endian 32-bit float binary blobs (for example `X'0000803f0000000000000000'` for `[1.0, 0.0, 0.0]`) or bound `encode_vector_value` parameters.

## See Also

- [[dinky CLI|dinky-CLI]]
- [[Companion Wrappers|Companion-Wrappers]]
- [[Dump, Restore, and Export|Dump-Restore-and-Export]]
- [Full dinky CLI Reference](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/dinky-cli.md)
