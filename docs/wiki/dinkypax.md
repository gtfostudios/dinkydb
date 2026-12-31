# dinkypax

Compacts typed SQL tables into cold columnar PAX segments stored in `_dinky_pax` or standalone `.pax` files, and inspects per-column codecs (`AdaptiveInt`, `ALP`, `DICT-FSST`), null masks, BRIN bounds, Grafite range filters, and learned indexes (`PGM`, `RadixSpline`). `dinkypax` is the multi-call wrapper for `dinky pax` in `dinkydb` v0.4.3.

## Synopsis

```sh
dinkypax compact <path.dinky> [TABLE] [OPTIONS]
dinkypax inspect (<path.dinky> [TABLE] | <seg.pax>) [OPTIONS]
dinky pax <compact | inspect> [OPTIONS]
```

## Common Examples

Compact every SQL user table in a database into persisted cold PAX segments inside `_dinky_pax`:
```sh
dinkypax compact analytics.dinky
```

Compact a single table and also write a standalone `.pax` segment file:
```sh
dinky pax compact analytics.dinky events --out events.pax
```

Inspect persisted PAX segments from a database with JSON output for capacity tracking:
```sh
dinkypax inspect analytics.dinky --json
```

Inspect a standalone `.pax` file or compute live in-memory PAX statistics without modifying the database:
```sh
dinky pax inspect events.pax
dinky pax inspect analytics.dinky events --live --ai
```

## Options

### `dinky pax compact`

Reads SQL schemas from `_dinky_catalog`, encodes each selected table into a `PaxTableSegment`, persists wire bytes under key `seg:<table_lower>` inside `_dinky_pax`, and checkpoints the database.

| Flag | Default | Notes |
| :--- | :--- | :--- |
| `-o, --out <seg.pax>` | none | Write the encoded segment atomically to a standalone `.pax` file. Requires a single `[TABLE]` argument. |
| `--json` | `false` | Emit JSON summary with per-table rows, blocks, byte counts, compression ratio, and index counts. Cannot be combined with `--ai`. |
| `--ai` | `false` | Emit `@dinky cmd=pax action=compact` header and TSV `#tables` rows. Cannot be combined with `--json`. |
| `--top <N>` | `25` | Limit displayed table rows. |

### `dinky pax inspect`

Reads persisted segments from `_dinky_pax`, decodes a standalone `.pax` file (when the target ends in `.pax`), or builds segments on the fly with `--live`.

| Flag | Default | Notes |
| :--- | :--- | :--- |
| `--live` | `false` | Open the `.dinky` file read-only and compute fresh PAX segments in memory instead of reading `_dinky_pax`. |
| `--json` | `false` | Emit JSON with segment summaries and per-column codec, null count, BRIN min/max, and index flags. Cannot be combined with `--ai`. |
| `--ai` | `false` | Emit `@dinky cmd=pax action=inspect` header and TSV `#columns` rows. Cannot be combined with `--json`. |
| `--top <N>` | `25` | Limit displayed column rows. |

## Codecs and Cold Indexes

`dinky pax inspect` reports the first-block codec and attached cold index structures for each column:

| Type / Feature | Output Label | Notes |
| :--- | :--- | :--- |
| Integer-family columns | `AdaptiveInt` | Used for `ColumnBlock::Int` blocks. |
| Floating-point columns | `ALP` | Used for `ColumnBlock::Float` blocks. |
| Text columns | `DICT-FSST` | Dictionary plus FSST compression for `ColumnBlock::Text`. |
| Blob / vector columns | `Bytes:DictFsst` or `Bytes:Raw` | Depends on whether the block uses dictionary/FSST or raw byte encoding. |
| Zone maps | `brin` (`[min..max]`) | Per-column global min/max bounds from BRIN metadata. |
| Range filter | `grafite` | Present when a Grafite range filter is attached to the column. |
| Learned indexes | `pgm`, `rs` (`radix_spline`) | Indicates PGM-index or RadixSpline availability; `compact` counts either under `learned`. |
| Sort order | `sorted` | True when the column values are monotonically sorted in the segment. |

## Behavior and Edge Cases

- **Typed SQL schema required:** `compact` and `inspect --live` require the target table to exist in `_dinky_catalog`. Raw KV tables without SQL column definitions fail with an error.
- **JSONB representation detection:** Before building the PAX schema, `compact` scans rows to see whether a `JSONB` column stores `Value::Text` or binary `Value::Blob`, mapping it to `PaxColumnType::Text` or `PaxColumnType::Blob` accordingly.
- **Single-table requirement for `--out`:** Passing `--out <seg.pax>` without specifying `[TABLE]` (or when more than one table is targeted) fails immediately before writing.
- **Standalone `.pax` detection:** `inspect` switches to standalone file mode when the path extension matches `.pax` case-insensitively.
- **Atomic writes and persistence:** Standalone `.pax` files are written via temporary file plus rename. Inside the database, all segments are written in a single MVCC transaction to `_dinky_pax` (`seg:<table_lower>`) followed by a checkpoint.
- **Empty inspection:** If `_dinky_pax` does not exist or contains no matching segments, `inspect` prints a hint to run `dinky pax compact` or pass `--live` and exits `0`.
- **Exit codes:** Returns `0` on success and `1` on missing files, unknown flags, invalid `--ai`/`--json` combinations, missing SQL schemas, or corrupt segment bytes.

## Differences from Classic DB Tools

- **No separate Parquet/ORC export step:** Classic workflows export rows from SQLite or PostgreSQL into external Parquet files for analytical scans. `dinkypax` stores columnar PAX segments directly alongside row tables inside `_dinky_pax` and also supports standalone `.pax` files.
- **Built-in learned indexes and Grafite filters:** Alongside BRIN min/max bounds, segments can carry Grafite range filters, PGM indexes, and RadixSpline predictors, all surfaced directly in `inspect` output.

## See Also

- [[Sync, Branching, and HTAP Tools|Sync-Branching-and-HTAP-Tools]]
- [[Companion Wrappers|Companion-Wrappers]]
- [[dinky CLI|dinky-CLI]]
- [[dinkysync]]
