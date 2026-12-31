# pax-columnar

`dinkydb-pax` (`#![forbid(unsafe_code)]`) provides immutable cold PAX columnar segments aligned to 1024-row blocks, adaptive codecs via `dinkydb-codec::columnar`, BRIN zone maps, Grafite/Memento/BinaryFuse8 filters, PGM/RadixSpline learned indexes, and compressed-domain SQL `LIKE` pushdown.

- **Kind:** HTAP
- **Status:** Built-in
- **AI Spec:** [docs/ai/reference/pax-columnar.txt](../ai/reference/pax-columnar.txt)

## Overview

Hot OLTP mutations execute inside the MVCC B+Tree (`dinkydb-core`). For analytical scans, `compact_table_to_pax` snapshots a table at `IsolationMode::Si`, decodes rows, and transposes them into a `PaxTableSegment` partitioned into `PAX_BLOCK_ROWS = 1024` row blocks. Each column picks an adaptive codec per block (`AdaptiveIntBlock` for `Int`/`Timestamp`/`Bool`, `AlpBlock` for `Float`, `DictFsstBlock` for `Text`, and `BytesColumn` choosing raw offsets or `DictFsstBlock` for `Blob`/`Uuid`/`Ip`/`Decimal`) and stores NULL row IDs in a run-optimized `RoaringBitmap`.

Segments persist across linked `PageKind::PaxColumnar` pages in `BufferPool` (`PAX1` 16-byte chain header) carrying a deterministic binary payload (`PAXS` version `2`, capped at `MAX_SEGMENT_BYTES = 256 MiB`). On `Int` and `Timestamp` columns, BRIN bounds are persisted directly while Grafite range filters and PGM/RadixSpline learned indexes are rebuilt cleanly on load.

## Summary Table

| Item | Syntax | Context / Scope | Default | TOML / CLI Key |
| --- | --- | --- | --- | --- |
| `PaxTableSegment` | `from_rows`, `scan_column_i64`, `filter_range_i64`, `filter_range_i64_with_stats`, `lookup_sorted_i64`, `filter_like_text`, `materialize_rows`, `write_to_pool`, `read_from_pool` | `dinkydb-pax::segment` | `PAX_BLOCK_ROWS = 1024`, `MAX_SEGMENT_BYTES = 256 MiB` | None |
| `compact_table_to_pax` | `(engine, table, schema) -> Result<PaxTableSegment, PaxError>` | `dinkydb-pax::segment` | Uses `IsolationMode::Si` snapshot | None |
| `ColumnSchema` | `{ name: String, col_type: ColumnType }` | `dinkydb-pax` | None | None |
| `ColumnType` | `Int=1`, `Float=2`, `Bool=3`, `Text=4`, `Blob=5`, `Timestamp=6`, `Uuid=7`, `Ip=8`, `Decimal=9` | `dinkydb-pax` | None | None |
| `PaxColumn` / `ColumnBlock` / `BytesColumn` | Per-column blocks, `null_mask`, `brin`, `cold_index` | `dinkydb-pax::column` | `DictFsst` tried when `items.len() >= 16` | None |
| `codec_wire` (`PAXS`) | Binary wire format v2 (reads v1 and v2) | `dinkydb-pax::codec_wire` | `SEG_VERSION = 2` | None |
| `FastLanes` | `AdaptiveIntBlock::FastLanesFor`, `FastLanesDelta`, `Rle` | `dinkydb-codec::columnar::fastlanes` | 1024-lane blocks | None |
| `LeCo` | `AdaptiveIntBlock::LeCo` (linear model + packed residuals) | `dinkydb-codec::columnar::leco` | Persisted directly in v2 | None |
| `ALP` / `ALPRD` | `AlpBlock::Decimal`, `AlpBlock::Rd` (bit-exact `f64`) | `dinkydb-codec::columnar::alp` | Lossless IEEE-754 | None |
| `DICT-FSST+` | `DictFsstBlock` (dictionary + FSST symbol compression) | `dinkydb-codec::columnar::fsst` | Used for `Text` and compact `BytesColumn` | None |
| `Roaring` | `RoaringBitmap` (run-optimized NULL bitmask) | `dinkydb-codec::columnar::roaring` | Empty = 0 B | None |
| `BrinIndex` | `BrinBlockBound { min_i64, max_i64 }`, `global_min`, `global_max` | `dinkydb-pax::index` | Populated for `Int`/`Timestamp` | None |
| `GrafiteFilter` | Static range filter (`DEFAULT_GRAFITE_BPK = 16`) | `dinkydb-math` via `ColdRangeIndex` | Built on non-null `Int`/`Timestamp` | None |
| `MementoFilter` | Dynamic range filter (hot B+Tree companion) | `dinkydb-math` via `dinkydb-core::btree` | Lazy on 8B `u64` keys | None |
| `BinaryFuse8` | Static 8-bit fingerprint filter (RPT join pushdown) | `dinkydb-math` via `dinkydb-exec::optimizer` | Enabled on inner `HashJoin` | None |
| `PgmIndex` | Learned index (`DEFAULT_LEARNED_EPSILON = 16`) | `dinkydb-math` via `ColdRangeIndex` | Dense sorted, `>= 16` rows | None |
| `RadixSpline` | Learned spline (`DEFAULT_RADIX_BITS = 10`, `epsilon = 16`) | `dinkydb-math` via `ColdRangeIndex` | Dense sorted, `>= 16` rows | None |
| Packed-tile `LIKE` pushdown | `filter_like_text(col_idx, pattern)` / `DictFsstBlock::filter_like` | `dinkydb-pax` / `dinkydb-codec` | `%` and `_` wildcards | None |

## Concise Examples

Compacting a hot MVCC table into a cold PAX segment, querying a range with skip counters, and running a compressed-domain `LIKE` filter:

```rust
use dinkydb_pax::{compact_table_to_pax, ColumnSchema, ColumnType};

let schema = vec![
    ColumnSchema::new("ts", ColumnType::Timestamp),
    ColumnSchema::new("path", ColumnType::Text),
];
let seg = compact_table_to_pax(&engine, "events", schema)?;
let range = seg.filter_range_i64_with_stats(0, 1_700_000_000, 1_700_003_600)?;
let hits = seg.filter_like_text(1, "%/api/v2/%")?;
let rows = seg.materialize_rows(&hits)?;
```

Persisting and reloading a segment through `BufferPool`:

```rust
let start_page = seg.write_to_pool(&pool, 1)?;
let loaded = dinkydb_pax::PaxTableSegment::read_from_pool(&pool, start_page)?;
```

## Item Reference

### `PaxTableSegment`

Immutable cold columnar container holding `schema`, `row_count`, `raw_size_bytes`, and `columns`. Supports `block_count()`, `encoded_size_bytes()`, `encoded_data_bytes()`, `compression_ratio()`, `is_sorted_column(col_idx)`, `scan_column_i64`, `filter_range_i64`, `filter_range_i64_with_stats` (returning `RangeFilterResult` with `blocks_scanned`, `blocks_skipped_brin`, and `skipped_by_grafite`), `lookup_sorted_i64`, `filter_like_text`, and `materialize_rows` (decodes only touched 1024-row blocks).

### `compact_table_to_pax`

Opens a consistent read snapshot via `engine.begin(IsolationMode::Si)`, scans all live key-value pairs in `table`, decodes each row with `dinkydb_core::decode_row`, rolls back the snapshot transaction, and encodes the resulting `PaxTableSegment`.

### `ColumnSchema`

Pairs a column `name: String` with its `ColumnType`. An empty schema fails with `PaxError::EmptySchema`.

### `ColumnType`

`#[repr(u8)]` logical type tag: `Int = 1`, `Float = 2`, `Bool = 3`, `Text = 4`, `Blob = 5`, `Timestamp = 6`, `Uuid = 7`, `Ip = 8`, `Decimal = 9`. `Int` and `Timestamp` are treated as sign-flipped order-preserving `u64` (`encode_i64_ord` / `decode_i64_ord`) so unsigned codecs preserve signed ordering. `Decimal` encodes as 17 bytes (`[scale: u8][mantissa: i128 LE]`). `Ip` encodes as 4 bytes (IPv4) or 16 bytes (IPv6).

### `PaxColumn` / `ColumnBlock` / `BytesColumn`

`PaxColumn` groups a column's 1024-row `ColumnBlock` vector, run-optimized `RoaringBitmap` `null_mask`, optional `BrinIndex`, and optional `ColdRangeIndex`. `BytesColumn::encode` stores raw length-prefixed offsets (`offsets.len() == row_count + 1`) unless `items.len() >= 16` and `DictFsstBlock::encode` yields fewer bytes.

### `codec_wire` (`PAXS`)

Deterministic binary serialization for `PaxTableSegment` inside chained `PageKind::PaxColumnar` pages (each page prefixed by `CHAIN_MAGIC = b"PAX1"`, `next_page: u64 LE`, `chunk_len: u32 LE`). Payload header uses `SEG_MAGIC = b"PAXS"` and `SEG_VERSION = 2` (v1 tag `4` for LeCo re-encoding remains decodable). Rejects cyclic chains and segments exceeding `MAX_SEGMENT_BYTES` (`256 MiB`).

### `FastLanes`

Bit-packed 1024-lane integer codecs inside `AdaptiveIntBlock`: `FastLanesFor` (Frame-of-Reference), `FastLanesDelta` (delta + FOR), and `Rle` (run-length encoding). NULL slots reuse the neighbor value so NULLs do not break runs or monotonicity.

### `LeCo`

Learned compression (`AdaptiveIntBlock::LeCo`) fitting a linear model with bit-packed residuals. Wire format v2 persists `LeCoBlock` directly via `INT_TAG_LECO_WIRE = 5` without OLS refitting on decode.

### `ALP` / `ALPRD`

Lossless IEEE-754 `f64` compression (`AlpBlock::Decimal` for decimal-like floats with exception lists, `AlpBlock::Rd` for general floats using dictionary-coded high bits and packed low bits).

### `DICT-FSST+`

`DictFsstBlock` combines dictionary encoding with FSST symbol-table string compression for `Text` columns and repetitive `BytesColumn` blocks.

### `Roaring`

`RoaringBitmap` tracks **NULL** row IDs per column and calls `run_optimize()` after encoding. When a column has zero NULLs, `encoded_size_bytes` accounts `0` bytes for the bitmap.

### `BrinIndex`

Stores per-1024-row-block `Option<BrinBlockBound>` (`min_i64`, `max_i64`; `None` for all-NULL blocks) plus segment-level `global_min` / `global_max`. Persisted directly in `PAXS` wire bytes so cold block skipping works immediately after reload without scanning payloads.

### `GrafiteFilter`

Static range filter (`dinkydb_math::GrafiteFilter`) built over non-null sign-flipped `u64` keys with `DEFAULT_GRAFITE_BPK = 16` bits per unique key. Short-circuits empty inclusive ranges `[lo, hi]` before inspecting any block (`skipped_by_grafite = true`).

### `MementoFilter`

Dynamic range filter (`dinkydb_math::MementoFilter`) used in the hot B+Tree (`dinkydb-core::btree`) rather than cold PAX segments to prune empty `u64`-key range scans over mutable tables.

### `BinaryFuse8`

Static 8-bit fingerprint filter (`dinkydb_math::BinaryFuse8`) used by the optimizer (`dinkydb-exec::optimizer`) for Robust Predicate Transfer (RPT) semi-join pushdown across inner `HashJoin` plans.

### `PgmIndex`

Piecewise Geometric Model learned index (`dinkydb_math::PgmIndex`) built with `DEFAULT_LEARNED_EPSILON = 16` only when a column is zero-NULL (`!has_nulls`), monotonically non-decreasing, and has at least `MIN_LEARNED_ROWS = 16` rows. Enables `O(log eps)` point lookup directly over compressed blocks via `AdaptiveIntBlock::get` without full-column decompression.

### `RadixSpline`

Single-pass spline learned index (`dinkydb_math::RadixSpline`) built alongside `PgmIndex` with `DEFAULT_LEARNED_EPSILON = 16` and `DEFAULT_RADIX_BITS = 10` under the same dense-sorted `>= 16`-row precondition. Used as a fallback predictor in `ColdRangeIndex::predict_range_i64` and `lookup_sorted_i64`.

### Packed-tile `LIKE` pushdown

`PaxTableSegment::filter_like_text` evaluates SQL `LIKE` (`%` and `_` wildcards) directly against each block's `DictFsstBlock::filter_like(pattern)`, matching dictionary entries once instead of decompressing every row string, then filtering out NULL row IDs via `null_mask`.

## Security, Performance, and Operational Notes

- **Zero `unsafe`:** `dinkydb-pax` enforces `#![forbid(unsafe_code)]`.
- **Memory safety on decode:** `read_from_pool` enforces a cycle check (`HashSet` of visited page IDs) and caps assembled payload size at `MAX_SEGMENT_BYTES` (`256 MiB`).
- **Scan hygiene:** `read_from_pool` reads via `BufferPool::fetch_page_unpinned` so cold segment loads do not evict hot OLTP B+Tree pages.
- **Selective materialization:** `materialize_rows` buckets requested `row_id`s by `row_id / 1024` and decodes only touched blocks once per column.
- **Active transaction isolation:** Optimizer sets `in_active_tx = true` during explicit uncommitted MVCC transactions to route reads through hot MVCC state instead of stale cold PAX segments.

## Live Diagnostics and Introspection

- Call `PaxTableSegment::filter_range_i64_with_stats` to observe `blocks_scanned`, `blocks_skipped_brin`, and `skipped_by_grafite`.
- Call `PaxTableSegment::raw_size_bytes()`, `encoded_size_bytes()`, `encoded_data_bytes()`, and `compression_ratio()` to measure compression effectiveness.
- Run `EXPLAIN <SQL>` to confirm `PaxRangePred` and `PaxLikePred` pushdown on PAX-backed tables.

## Compatibility Deltas and See Also

- `PAXS` wire v2 reads legacy v1 (`INT_TAG_LECO_REENCODE = 4`) segments, while newly written segments emit v2 (`INT_TAG_LECO_WIRE = 5` and `DictFsstBlock::encode_wire`).
- Learned indexes (`PgmIndex`, `RadixSpline`) are intentionally skipped when a column contains NULLs or is unsorted; BRIN and Grafite remain active.
- See also [storage-engine.md](./storage-engine.md) for `BufferPool`, `PageKind::PaxColumnar`, and `optimizer` integration, and [toml-config.md](./toml-config.md) for runtime profiles.
