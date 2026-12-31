# dinkykb

Indexes Markdown knowledge-base directories into a disposable `kb.dinky` database with BLAKE3 incremental sync and queries them via Block-Max WAND BM25 plus inverted tag and category sets. `dinkykb` is the multi-call wrapper for `dinky kb` in `dinkydb` v0.4.3.

## Synopsis

```sh
dinkykb [GLOBAL OPTIONS] <index | search | tags | peek | get | refs | stale | status> [ARGS]
dinky kb [GLOBAL OPTIONS] <index | search | tags | peek | get | refs | stale | status> [ARGS]
```

## Common Examples

Incrementally index one or more Markdown directories into a `.dinky` file:
```sh
dinkykb --source ./docs/kb --index ~/.cache/zing/kb.dinky index
```

Search documents with category and tag filters and compact AI output:
```sh
dinkykb --index ~/.cache/zing/kb.dinky --ai search --cat standards --tag rust "simd"
```

Inspect a document's Level-0 card (summary, freshness badge, and section line ranges):
```sh
dinky kb peek standards/toml
```

Read a single heading section instead of loading a long document:
```sh
dinky kb get standards/toml --section "Arrays"
```

List documents that are unverified or older than 90 days:
```sh
dinky kb stale --days 90
```

## Options

### Global Flags

Flags may appear before or after the subcommand. Values fall back to environment variables (`ZING_KB_SOURCES`, `ZING_KB_INDEX`, `ZING_KB_CONFIG`, `ZING_CONFIG_DIR`, `ZING_CACHE_DIR`) and `kb.toml` (`sources`/`source`, `index_path`, `default_ttl_days`) when unset.

| Flag | Default | Notes |
| :--- | :--- | :--- |
| `--source, --sources <DIR>` | `ZING_KB_SOURCES` or `kb.toml` | Markdown root directory to scan. Repeat for multiple roots. |
| `--index <kb.dinky>` | `ZING_KB_INDEX`, `kb.toml`, or `~/.cache/zing/kb.dinky` (`%LOCALAPPDATA%\zing\cache\kb.dinky` on Windows, `~/Library/Caches/zing/kb.dinky` on macOS) | Path to the compiled `.dinky` index. |
| `--config <kb.toml>` | `ZING_KB_CONFIG` or XDG/OS config `zing/kb.toml` | TOML config file supplying default sources, index path, and TTL. |
| `--ai` | `false` | Emit `@dinky cmd=kb` header and TSV rows for supported subcommands. |
| `--top <N>` | `25` | Limit row count in `--ai` output. |
| `--json` | unsupported | Rejected with exit code `2`; use `--ai` for machine-readable output. |

### Subcommands

| Subcommand | Arguments and Flags | Behavior |
| :--- | :--- | :--- |
| `index` | none | Stat all `.md` files (skipping `README.md`, `.git`, `target`, `node_modules`, `.hg`), re-parse only when `(mtime_secs, file_len, path)` changed and BLAKE3 differs, prune deleted docs, and checkpoint only when dirty. |
| `search` | `[--tag <t>] [--cat <c>] [--os <o>] [--limit <N>] [--stale-only] <query...>` | Intersect inverted `kb_tags` and `kb_cats` sets, filter by OS and staleness, then rank with Block-Max WAND BM25 (`k1=1.2`, `b=0.75`) plus title/id/tag boosts. Human default limit is `10`. |
| `tags` | none | List all categories and tags sorted by document count descending. |
| `peek` | `<id>` | Print Level-0 metadata card with freshness badge, token estimate, summary, refs, and H2/H3 section line ranges. |
| `get` | `<id> [--section <name> \| --full]` | Print matching section slices, or the full document when `--full` is passed or `est_tokens <= 400`. Larger documents print the Level-0 card with a hint. |
| `refs` | `<id>` | List frontmatter `refs` and local Markdown links and check whether each target exists on disk (`ok` or `missing`). |
| `stale` | `[--days <N>]` | List unverified docs or docs whose age exceeds `freshness_days` (default TTL `180` days) or `--days <N>`. |
| `status` | none | Print index mode, file size, path, configured sources, and document/section counts. |

## Behavior and Edge Cases

- **Source of truth stays on disk:** `kb.dinky` is a disposable compiled index (`EdgeFlash`, 8 MiB buffer pool, `CheckpointSync` durability) with four tables: `kb_docs`, `kb_sections`, `kb_tags`, and `kb_cats`.
- **Auto-population on read commands:** `tags`, `search`, `peek`, `get`, `refs`, and `stale` run `index` automatically if `kb_docs` is empty and at least one `--source` directory is configured.
- **No accidental pruning when sources are offline:** `index` only prunes missing document IDs when at least one configured source directory exists on disk.
- **Zero-write clean re-sync:** If no file was added, modified, or pruned, `index` skips the MVCC transaction and checkpoint (`checkpointed=false`).
- **Frontmatter and section parsing:** Supports YAML-style `title`, `category`, `tags`, `os`, `verified_at` (`YYYY-MM-DD`), `freshness_days`, `summary`, and `refs`. Headings inside fenced code blocks (` ``` ` or `~~~`) are ignored when building H2/H3 section slices.
- **Exit codes:** Returns `0` on success, `2` on invalid CLI flags, missing subcommand, missing index path, or `--json`, and `1` on database open failures, missing docs or sections, or sync errors.
- **Note on `--ai` coverage:** `get` always prints human-formatted text/Markdown slices even if `--ai` is passed.

## Differences from Classic DB Tools and General Search

- **Markdown knowledge bases vs SQL tables:** `dinky kb` compiles frontmatter, section line ranges, and freshness TTLs directly from Markdown files. To run BM25, Vamana vector, or RRF hybrid search against rows in a regular SQL table, use `dinky search` instead, and use `dinky index` (`list`, `stats`, `rebuild`) to inspect or rebuild table B-Tree, BM25, Vamana, and R-Tree indexes.
- **No `grep`/`ripgrep` noise:** Section-level `peek` and `get --section` return bounded line slices and token estimates so operators and agents avoid dumping entire multi-kilobyte manuals.
- **Built-in staleness tracking:** Tracks `verified_at` dates and TTLs natively without external link checkers or spreadsheets.

## See Also

- [[Companion Wrappers|Companion-Wrappers]]
- [[dinky CLI|dinky-CLI]]
- [[Sync, Branching, and HTAP Tools|Sync-Branching-and-HTAP-Tools]]
- [[AI Docs and MCP|AI-Docs-and-MCP]]
