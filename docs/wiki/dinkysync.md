# dinkysync

Synchronizes tables and databases via O(diff) BLAKE3 Prolly tree deltas (`dinky sync`), creates and applies authenticated `DKPATCH1` delta patches (`dinky patch`), and manages persistent Git-like table snapshots and branches (`dinky branch`). `dinkysync` is the multi-call wrapper for `dinky sync` in `dinkydb` v0.4.3.

## Synopsis

```sh
dinkysync <src.dinky> <dst.dinky> [OPTIONS]
dinky sync <src.dinky> <dst.dinky> [OPTIONS]
dinky patch <create | inspect | apply> [OPTIONS]
dinky branch <list | commit | create | log | diff | checkout | merge> [OPTIONS]
```

## Common Examples

Preview delta operations between two local databases without modifying the destination:
```sh
dinkysync source.dinky replica.dinky --dry-run
```

Synchronize one table only (skipping `_dinky_catalog`) and emit structured AI output:
```sh
dinky sync source.dinky replica.dinky --table events --ai
```

Create an authenticated `DKPATCH1` patch file for a single table, verify its BLAKE3 contents, and dry-run apply it:
```sh
dinky patch create base.dinky target.dinky --table orders -o orders.dkpatch
dinky patch inspect orders.dkpatch
dinky patch apply replica.dinky --table orders orders.dkpatch --dry-run
```

Commit a snapshot to `main`, fork a zero-copy branch, and inspect differences between branches:
```sh
dinky branch commit app.dinky main -m "baseline"
dinky branch create app.dinky feature --from main
dinky branch diff app.dinky main feature --table orders
```

Merge a feature branch into `main` for one table and materialize the merged rows into the live table:
```sh
dinky branch merge app.dinky feature --into main --table orders --checkout
```

## Options

### `dinky sync` (`dinkysync`)

Compares canonical Prolly trees built from each table in `<src.dinky>` and `<dst.dinky>`, skips unchanged subtrees, and restores differing tables into `<dst.dinky>`.

| Flag | Default | Notes |
| :--- | :--- | :--- |
| `-t, --table <T>` | all user tables | Restrict sync to one table. Implicitly sets `--no-catalog`. |
| `--include-catalog` | `true` (unless `--table` is set) | Include `_dinky_catalog` ahead of user tables when present in the source DB. |
| `--no-catalog` | `false` | Skip `_dinky_catalog` during sync. |
| `--dry-run` | `false` | Open `<dst.dinky>` read-only (or treat a missing destination as empty) and report planned operations without writing. |
| `--json` | `false` | Emit JSON summary and per-table roots, counts, and skip ratios. Cannot be combined with `--ai`. |
| `--ai` | `false` | Emit compact `@dinky` header and TSV `#tables` rows. Cannot be combined with `--json`. |
| `--top <N>` | `25` | Limit displayed table rows in human, JSON, or AI output. |

### `dinky patch <create|inspect|apply>`

Produces and applies standalone binary `DKPATCH1` delta files authenticated with BLAKE3 base and target root hashes.

| Subcommand | Required Arguments | Flags and Defaults |
| :--- | :--- | :--- |
| `create` | `<base.dinky> <target.dinky> --table <T> -o <out.dkpatch>` | `-t, --table <T>`, `-o, --out <PATH>`, `--json`, `--ai`. |
| `inspect` | `<file.dkpatch>` | `--top <N>` (default `25`), `--json`, `--ai`. |
| `apply` | `<dst.dinky> --table <T> <file.dkpatch>` | `-t, --table <T>`, `--force` (default `false`), `--dry-run` (default `false`), `--json`, `--ai`. |

### `dinky branch <list|commit|create|log|diff|checkout|merge>`

Persists content-addressed commits, branch refs, and shared Prolly chunks inside the same `.dinky` file via `BranchStore`. `ls` is accepted as an alias for `list`.

| Subcommand | Positional Arguments | Flags and Defaults |
| :--- | :--- | :--- |
| `list` (`ls`) | `<path.dinky>` | `--top <N>` (default `25`), `--json`, `--ai`. |
| `commit` | `<path.dinky> <branch>` | `-t, --table <T>` (all user tables when omitted), `-m, --message <MSG>` (default `snapshot`), `--json`, `--ai`. |
| `create` | `<path.dinky> <new_branch>` | `--from <SRC>` (default `main`), `--json`, `--ai`. |
| `log` | `<path.dinky> [branch_or_commit]` | Target ref defaults to `main`. `--top <N>` (default `25`), `--json`, `--ai`. |
| `diff` | `<path.dinky> <ref_a> <ref_b>` | `-t, --table <T>` (required), `--top <N>` (default `25`), `--json`, `--ai`. |
| `checkout` | `<path.dinky> <branch_or_commit>` | `-t, --table <T>` (all tables in commit when omitted), `--json`, `--ai`. |
| `merge` | `<path.dinky> <source_branch>` | `--into <TARGET>` (default `main`), `-t, --table <T>` (required), `--checkout` (default `false`), `--top <N>` (default `25`), `--json`, `--ai`. |

## Behavior and Edge Cases

- **Read-only vs write access:** `dinky sync --dry-run`, `dinky patch create`, `dinky patch inspect`, `dinky patch apply --dry-run`, `dinky branch list`, `dinky branch log`, and `dinky branch diff` open databases read-only using the `EdgeFlash` profile. Mutating commands checkpoint immediately after writing.
- **Atomic patch writes:** `dinky patch create` writes to a PID- and timestamp-qualified temporary file and renames it into place so partial `.dkpatch` files are never left at the destination path.
- **Base-root verification on apply:** `dinky patch apply` rejects the patch when the destination table's current Prolly root does not match the patch base root. Pass `--force` to apply raw diff ops without matching the base root.
- **Internal table exclusion:** `dinky sync` and `dinky branch commit` skip `_dinky_*` internal tables by default. `dinky sync` prepends `_dinky_catalog` when `--include-catalog` is active (the default without `--table`).
- **Missing tables treated as empty:** When a table does not exist in `<base.dinky>` or `<target.dinky>`, `patch create`, `patch apply`, `sync`, and `branch commit` treat it as an empty entry list rather than failing immediately.
- **Merge conflicts and exit codes:** All commands exit `0` on success and `1` on usage errors, missing files, invalid `DKPATCH1` data, base root mismatch, or three-way merge conflicts. On `SyncError::MergeConflict`, `dinky branch merge` prints conflicting keys with base/ours/theirs byte lengths (or `conflict: true` in JSON/AI output) and returns exit code `1`.
- **Conflict between `--ai` and `--json`:** Passing both flags fails immediately before opening any database.

## Differences from Classic DB Tools

- **No full-file copy like `rsync` or `sqlite3 .backup`:** `dinky sync` and `dinky patch` compare BLAKE3-hashed Prolly tree chunks so unchanged subtrees are skipped and delta payloads scale with the difference rather than total table size.
- **No external Git repo required:** `dinky branch` stores commit history, branch heads, and deduplicated chunks directly inside the `.dinky` file instead of dumping text SQL into a separate repository.
- **Authenticated patches instead of plain SQL diffs:** `DKPATCH1` patches carry 32-byte BLAKE3 base and target roots, preventing silent drift when applying deltas to out-of-sync replicas.
- **No remote network transport in `dinkysync`:** Unlike `mysqldump` or PostgreSQL logical replication, `dinky sync` operates on two local `.dinky` paths. Transfer `.dkpatch` files over your preferred transport for air-gapped or WAN sync.

## See Also

- [[Sync, Branching, and HTAP Tools|Sync-Branching-and-HTAP-Tools]]
- [[Companion Wrappers|Companion-Wrappers]]
- [[dinky CLI|dinky-CLI]]
- [[Dump, Restore, and Export|Dump-Restore-and-Export]]
- [[dinkypax]]
