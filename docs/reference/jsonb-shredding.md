# jsonb-shredding

Auto-shredded subcolumnar JSONB storage backed by the zero-copy RFC 8259 tape parser (`dinkydb-json-tape`) and compressed columnar blocks (`dinkydb-codec::columnar`), with pushed-down equality, range, `LIKE`, and `@>` containment filters.

- **Kind:** HTAP
- **Status:** Built-in
- **AI Spec:** [docs/ai/reference/jsonb-shredding.txt](../ai/reference/jsonb-shredding.txt)

## Overview

`dinkydb-json` shreds JSON documents into typed compressed subcolumns (`ShredType::{Int, Float, Bool, Text}`) while preserving irregular, rare, or non-object values inside a compact sparse overflow store. Document parsing and JCS canonical number formatting delegate to `dinkydb-json-tape` (zero-copy RFC 8259 tape parser).

Promoted subcolumns are chunked into 1024-row blocks aligned with FastLanes tiles (`SUBCOL_BLOCK_ROWS = FL_TILE_LEN`) and compressed via `AdaptiveIntBlock` (FastLanes FOR, FastLanes Delta, LeCo, RLE), `AlpBlock` (ALP decimal and ALPRD), `DictFsstBlock`, and run-optimized `RoaringBitmap` presence masks with `O(1)` rank lookup (`PresenceIndex`).

## Summary Table

| Item | Syntax | Context / Scope | Default | TOML / CLI Key |
| --- | --- | --- | --- | --- |
| `ShreddedJsonColumn` | `ShreddedJsonColumn::from_json_docs(docs, config)` | `dinkydb_json` | None | None |
| `ShredConfig` | `pub struct ShredConfig { min_presence_ratio, max_depth, max_shredded_paths }` | `dinkydb_json` | `0.10`, `64`, `512` | None |
| `ShredType` | `pub enum ShredType { Int, Float, Bool, Text }` | `dinkydb_json` | None | None |
| `MAX_DEPTH` | `pub const MAX_DEPTH: usize = 64` | `dinkydb_json` | `64` | None |
| `JsonError` | `pub enum JsonError { Parse, MaxDepthExceeded, InvalidConfig }` | `dinkydb_json` | None | None |
| `filter_path_eq_text` | `col.filter_path_eq_text(path, target) -> Vec<u32>` | `ShreddedJsonColumn` | None | None |
| `filter_path_range_i64` | `col.filter_path_range_i64(path, lo, hi) -> Vec<u32>` | `ShreddedJsonColumn` | None | None |
| `filter_path_like_text` | `col.filter_path_like_text(path, pattern) -> Vec<u32>` | `ShreddedJsonColumn` | None | None |
| `filter_contains` | `col.filter_contains(probe_json) -> Result<Vec<u32>, JsonError>` | `ShreddedJsonColumn` | None | None |
| `extract_path` | `col.extract_path(row_id, path) -> Option<Value>` | `ShreddedJsonColumn` | None | None |
| `reconstruct_doc` | `col.reconstruct_doc(row_id) -> String` | `ShreddedJsonColumn` | None | None |
| `AdaptiveIntBlock codec` | `encode_int_chunks` / `adaptive_int_get` / `adaptive_int_filter_range` | `dinkydb_json::codec` | `SUBCOL_BLOCK_ROWS=1024` | None |
| `AlpBlock codec` | `encode_float_chunks` / `alp_get` | `dinkydb_json::codec` | `SUBCOL_BLOCK_ROWS=1024` | None |
| `CachedDictFsst codec` | `CachedDictFsst::encode` / `filter_like` / `filter_eq` | `dinkydb_json::codec` | 1-chunk read buffer | None |
| `PresenceIndex` | `PresenceIndex::from_bitmap(total_rows, present)` | `dinkydb_json::codec` | None | None |
| `dinkydb-json-tape` | `Document`, `ParseOptions`, `ParsedNumber`, `TapeBuf`, `format_jcs_number` | Workspace crate | None | None |
| `JSONB column type` | `CREATE TABLE t (payload JSONB);` | SQL DDL (`dinkydb-sql`) | None | None |
| `JSON_EXTRACT` | `JSON_EXTRACT(doc, path)` | SQL scalar (`dinkydb-exec`) | None | None |
| `JSON_UNQUOTE` | `JSON_UNQUOTE(json_val)` | SQL scalar (`dinkydb-exec`) | None | None |
| `JSON_CONTAINS` | `JSON_CONTAINS(doc, probe)` | SQL scalar (`dinkydb-exec`) | None | None |
| `JSON_VALID` | `JSON_VALID(text)` | SQL scalar (`dinkydb-exec`) | None | None |
| `-> JSON get operator` | `doc -> '$.user'` | SQL binary op (`JsonGet`) | None | None |
| `->> JSON get text operator` | `doc ->> '$.user'` | SQL binary op (`JsonGetText`) | None | None |
| `@> containment operator` | `doc @> '{"tier":"pro"}'` | SQL binary op (`JsonContains`) | None | None |

## Concise Examples

```rust
use dinkydb_json::{ShredConfig, ShreddedJsonColumn};

let docs = [
    r#"{"user":"ada","age":36,"plan":"pro"}"#,
    r#"{"user":"grace","age":41,"plan":"free"}"#,
];
let col = ShreddedJsonColumn::from_json_docs(&docs, ShredConfig::default())?;
let pros = col.filter_path_eq_text("plan", "pro");
let thirties = col.filter_path_range_i64("age", 30, 39);
let like_a = col.filter_path_like_text("user", "a%");
let matches = col.filter_contains(r#"{"plan":"pro"}"#)?;
```

```sql
CREATE TABLE events (id INT PRIMARY KEY, body JSONB);
SELECT id, JSON_UNQUOTE(JSON_EXTRACT(body, '$.user')) AS user_name
FROM events
WHERE JSON_VALID(body) AND body @> '{"plan":"pro"}';
```

## Item Reference

### `ShreddedJsonColumn`
Columnar container holding auto-promoted typed subcolumns alongside a sparse variant overflow store. Constructors and introspection methods include `from_json_docs`, `row_count`, `shredded_paths`, `raw_bytes`, `encoded_bytes`, and `compression_ratio`.

### `ShredConfig`
Controls auto-shredding promotion and parsing safety limits. Fields are `min_presence_ratio: f64` (default `0.10`), `max_depth: usize` (default `MAX_DEPTH`, clamped to `64`), and `max_shredded_paths: usize` (default `512`).

### `ShredType`
Logical scalar type assigned to an auto-promoted subcolumn: `Int`, `Float`, `Bool`, or `Text`.

### `MAX_DEPTH`
Constant equal to `64`, the hard nesting depth limit enforced during both JSON parsing and path extraction.

### `JsonError`
Error enum returned by `dinkydb-json`: `Parse(dinkydb_json_tape::JsonError)`, `MaxDepthExceeded { max_depth }`, and `InvalidConfig(&'static str)`.

### `filter_path_eq_text`
Evaluates exact string equality on `path`, returning matching logical row IDs (`Vec<u32>`). On promoted `Text` subcolumns, dispatches through `CachedDictFsst::filter_eq` with wildcard-safe pre-filtering when the target contains literal `%` or `_`.

### `filter_path_range_i64`
Evaluates inclusive signed integer range `lo <= v <= hi` on `path`, using order-preserving sign-flip encoding (`encode_i64_flipped`) directly over compressed `AdaptiveIntBlock` chunks.

### `filter_path_like_text`
Evaluates SQL `LIKE` pattern matching directly over compressed `DictFsstBlock` chunks via `CachedDictFsst::filter_like`.

### `filter_contains`
Evaluates JSON containment (`@>` semantics) for a `probe_json` document across both promoted subcolumns and sparse overflow entries, returning matching logical row IDs or `JsonError`.

### `extract_path`
Extracts a single scalar or JSON value at `path` for `row_id` as `Option<dinkydb_core::Value>`, using `PresenceIndex::rank_of` for `O(1)` dense lookup on shredded paths and falling back to the sparse store otherwise.

### `reconstruct_doc`
Reconstructs the canonical RFC 8259 JSON string for `row_id` from typed subcolumns and the sparse overflow store. Numbers are formatted canonically via `dinkydb_json_tape::format_jcs_number`.

### `AdaptiveIntBlock codec`
Internal codec adapter in `dinkydb_json::codec` wrapping `dinkydb_codec::columnar::AdaptiveIntBlock` (`FastLanesFor`, `FastLanesDelta`, `LeCo`, `Rle`). Performs `O(1)` point reads on FOR and LeCo blocks and compressed-domain range filtering without full block materialization.

### `AlpBlock codec`
Internal codec adapter wrapping `dinkydb_codec::columnar::alp::AlpBlock` (`Decimal` and `Rd`). Provides bit-exact `O(1)` point reads with `O(log e)` binary search over exception lists.

### `CachedDictFsst codec`
Chunked `DICT-FSST` string column holding a bounded 1-chunk read buffer (`Mutex<Option<(usize, Vec<String>)>>`) for sequential point reads. `size_bytes()` reports compressed columnar storage excluding the transient buffer.

### `PresenceIndex`
Pairs a run-optimized `RoaringBitmap` with a 1024-row block prefix array (`block_prefix: Vec<u32>`) to map `row_id <-> dense_idx` in `O(1)` time (at most 15 popcounts via `dinkydb_hw::popcnt_u64_slice`). Skips storing `row_words` when all rows are present.

### `dinkydb-json-tape`
Workspace crate providing hardened zero-copy RFC 8259 tape parsing (`Document`, `ParseOptions`, `ParsedNumber`, `TapeBuf`, `ValueKind`, `ValueRef`) and canonical JCS float formatting (`format_jcs_number`).

### `JSONB column type`
SQL column data type (`DataType::Jsonb`) storing validated JSON payloads compatible with JSON scalar functions and `@>` containment.

### `JSON_EXTRACT`
Two-argument SQL scalar function `JSON_EXTRACT(doc, path)` returning the extracted JSON value at `path`.

### `JSON_UNQUOTE`
One-argument SQL scalar function `JSON_UNQUOTE(json_val)` removing surrounding JSON quotes and unescaping string literals.

### `JSON_CONTAINS`
Two-argument SQL scalar function `JSON_CONTAINS(doc, probe)` returning whether `doc` structurally contains `probe`.

### `JSON_VALID`
One-argument SQL scalar function `JSON_VALID(text)` returning true when `text` is syntactically valid RFC 8259 JSON (enforcing `MAX_DEPTH = 64` via `dinkydb-json-tape`).

### `-> JSON get operator`
SQL binary operator (`BinaryOp::JsonGet`) extracting the value at a JSON path as compact JSON text.

### `->> JSON get text operator`
SQL binary operator (`BinaryOp::JsonGetText`) extracting the value at a JSON path as an unquoted SQL scalar (matching `JSON_EXTRACT`).

### `@> containment operator`
SQL binary operator (`BinaryOp::JsonContains`) checking whether the left JSON operand contains the right probe document.

## Security, Performance, and Operational Notes

- **Memory safety:** `dinkydb-json` compiles with `#![forbid(unsafe_code)]`.
- **Depth limit:** Both parsing and path extraction enforce `MAX_DEPTH = 64` to bound recursion and prevent stack exhaustion on adversarial inputs.
- **Wildcard safety:** In `CachedDictFsst::filter_eq`, targets containing literal `%` or `_` run a superset pattern followed by exact verification so wildcards never yield false positives. Non-ASCII bytes around wildcards are replaced with `_` in the pre-filter to account for byte-level matching in `DictFsstBlock::filter_like`.
- **Compressed-domain execution:** Integer range filters and string `LIKE` filters operate directly on compressed FastLanes/RLE/DICT-FSST blocks before mapping dense hits back to logical row IDs.

## Live Diagnostics and Introspection

- Call `ShreddedJsonColumn::shredded_paths()` to inspect which paths were promoted and their inferred `ShredType`.
- Call `row_count()`, `raw_bytes()`, `encoded_bytes()`, and `compression_ratio()` to measure shredding effectiveness.
- Use `JSON_VALID(col)` in SQL queries to audit raw text inputs prior to ingestion.

## Compatibility Deltas and See Also

- Compiled dependencies in `crates/dinkydb-json/Cargo.toml` use the vendored workspace crate `dinkydb_json_tape` for RFC 8259 parsing and JCS formatting.
- Arrays, empty objects `{}`, and non-object root values are stored in the sparse overflow store as canonical `RawJson` strings rather than promoted to typed subcolumns.
- See also: [pax-columnar.md](pax-columnar.md), [sql-ddl-dml.md](sql-ddl-dml.md), [sql-functions.md](sql-functions.md), [README.md](../../README.md).
