# hybrid-search

Native hybrid search combining RaBitQ 1-bit vector quantization, a single-layer Vamana proximity graph, rank-exact Block-Max WAND BM25 full-text search, Reciprocal Rank Fusion (RRF), SQL `VEC_*` pushdown, and N-dimensional spatial R-Tree virtual tables.

- **Kind:** Search
- **Status:** Built-in
- **AI Spec:** [docs/ai/reference/hybrid-search.txt](../ai/reference/hybrid-search.txt)

## Overview

`dinkydb-search` implements vector, lexical, and fused hybrid retrieval in pure Rust (`#![forbid(unsafe_code)]`) with runtime SIMD dispatch through `dinkydb_hw`. Vector embeddings are quantized via `RaBitQCodebook` using 3 rounds of Rademacher sign flips and a normalized Fast Walsh-Hadamard Transform, then indexed inside `VamanaIndex` with greedy beam search and exact `f32` L2 squared reranking. At the SQL execution layer (`dinkydb-exec`), `VamanaIndexMeta` maintains two `VamanaIndex` graphs per index (`l2_index` on raw vectors and `cosine_index` on L2-normalized vectors) so the optimizer pushes down `VEC_COSINE`, `VEC_DISTANCE_COSINE`, `VEC_L2`, and `VEC_L2_SQ` (`VEC_DOT` is not pushed down). Lexical fields are indexed by `Bm25Index` into `BLOCK_SIZE = 64` skip blocks evaluated with rank-safe Block-Max WAND pruning. `HybridIndex` merges vector and BM25 rankings using Reciprocal Rank Fusion (RRF) with smoothing constant `DEFAULT_RRF_K = 60.0`.

Spatial bounding-box queries are backed by `RTreeIndex` and `BBox`, re-exported into `dinkydb-exec::rtree` from `dinkydb_math::spatial` (`MAX_ENTRIES = 16`, `MIN_ENTRIES = 6`). SQL tables expose these engines through `CREATE INDEX ... USING vamana`, `CREATE INDEX ... USING bm25`, `CREATE VIRTUAL TABLE ... USING rtree(...)`, `BM25_MATCH`, and the `VEC_*` scalar functions.

## Summary Table

| Item | Syntax | Context / Scope | Default | TOML / CLI Key |
| --- | --- | --- | --- | --- |
| `RaBitQCodebook` | `RaBitQCodebook::new(dim: usize, seed: u64)` | `dinkydb_search::rabitq` | `FWHT_ROUNDS=3`, `QUERY_BIT_PLANES=4` | None |
| `RaBitQCode` | `pub struct RaBitQCode { bits, norm, dot_q_bar, pop_b }` | `dinkydb_search::rabitq` | None | None |
| `RotatedQuery` | `pub struct RotatedQuery { rotated, norm, ... }` | `dinkydb_search::rabitq` | None | None |
| `exact_l2_sq` | `exact_l2_sq(a: &[f32], b: &[f32]) -> f32` | `dinkydb_search::rabitq` | None | None |
| `exact_cosine` | `exact_cosine(a: &[f32], b: &[f32]) -> f32` | `dinkydb_search::rabitq` | None | None |
| `VamanaIndex` | `VamanaIndex::new(dim, max_degree_r, search_list_l, alpha)` | `dinkydb_search::vamana` | `R=32`, `L=64`, `alpha=1.2` | None |
| `CREATE INDEX ... USING vamana` | `CREATE INDEX idx ON tbl (col) USING vamana;` | SQL DDL (`dinkydb-sql`, `dinkydb-exec`) | `R=32`, `L=64`, `alpha=1.2` | None |
| `Bm25Index` | `Bm25Index::with_options(k1, b, skip_stopwords)` | `dinkydb_search::bm25` | `k1=1.2`, `b=0.75`, `skip_stopwords=false` | None |
| `BLOCK_SIZE` | `pub const BLOCK_SIZE: usize = 64` | `dinkydb_search::bm25` | `64` | None |
| `DEFAULT_K1` | `pub const DEFAULT_K1: f32 = 1.2` | `dinkydb_search::bm25` | `1.2` | None |
| `DEFAULT_B` | `pub const DEFAULT_B: f32 = 0.75` | `dinkydb_search::bm25` | `0.75` | None |
| `tokenize` | `tokenize(text: &str, skip_stopwords: bool) -> Vec<String>` | `dinkydb_search::bm25` | None | None |
| `Posting` | `pub struct Posting { doc_id: u64, tf: u32 }` | `dinkydb_search::bm25` | None | None |
| `PostingBlock` | `pub struct PostingBlock { max_doc_id, block_max_bm25_score, ... }` | `dinkydb_search::bm25` | None | None |
| `Bm25SearchStats` | `pub struct Bm25SearchStats { docs_evaluated, blocks_skipped, blocks_visited, total_query_blocks }` | `dinkydb_search::bm25` | None | None |
| `CREATE INDEX ... USING bm25` | `CREATE INDEX idx ON tbl (col) USING bm25;` | SQL DDL (`dinkydb-sql`, `dinkydb-exec`) | `k1=1.2`, `b=0.75`, `skip_stopwords=true` | None |
| `BM25_MATCH` | `BM25_MATCH(col, query_text)` | SQL function (`dinkydb-exec`) | `k1=1.2`, `b=0.75`, `avgdl=20.0`, `skip_stopwords=true` | None |
| `MATCH ... AGAINST` | `MATCH(col) AGAINST(query [IN NATURAL LANGUAGE MODE \| IN BOOLEAN MODE])` | SQL syntax lowering (`dinkydb-sql`) | Lowers to `BM25_MATCH(col, query)` | None |
| `HybridIndex` | `HybridIndex::new(dim: usize)` | `dinkydb_search` | `rrf_k=60.0`, `rerank_factor=8` | None |
| `DEFAULT_RRF_K` | `pub const DEFAULT_RRF_K: f32 = 60.0` | `dinkydb_search` | `60.0` | None |
| `DEFAULT_VAMANA_R` | `pub const DEFAULT_VAMANA_R: usize = 32` | `dinkydb_search` | `32` | None |
| `DEFAULT_VAMANA_L` | `pub const DEFAULT_VAMANA_L: usize = 64` | `dinkydb_search` | `64` | None |
| `DEFAULT_VAMANA_ALPHA` | `pub const DEFAULT_VAMANA_ALPHA: f32 = 1.2` | `dinkydb_search` | `1.2` | None |
| `DEFAULT_RERANK_FACTOR` | `pub const DEFAULT_RERANK_FACTOR: usize = 8` | `dinkydb_search` | `8` | None |
| `ScoredDoc` | `pub struct ScoredDoc { doc_id: u64, score: f32 }` | `dinkydb_search` | None | None |
| `SearchError` | `pub enum SearchError` | `dinkydb_search` | None | None |
| `encode_vector_value` | `encode_vector_value(vec: &[f32]) -> Value` | `dinkydb_search` | None | None |
| `decode_vector_value` | `decode_vector_value(value: &Value) -> Result<Vec<f32>, SearchError>` | `dinkydb_search` | None | None |
| `VEC_FROMTEXT` | `VEC_FROMTEXT(text)` | SQL scalar (`dinkydb-exec`) | None | None |
| `VEC_COSINE` | `VEC_COSINE(vec_a, vec_b)` | SQL scalar (`dinkydb-exec`) | None | None |
| `VEC_DISTANCE_COSINE` | `VEC_DISTANCE_COSINE(vec_a, vec_b)` | SQL scalar (`dinkydb-exec`) | None | None |
| `VEC_L2` | `VEC_L2(vec_a, vec_b)` | SQL scalar (`dinkydb-exec`) | None | None |
| `VEC_L2_SQ` | `VEC_L2_SQ(vec_a, vec_b)` | SQL scalar (`dinkydb-exec`) | None | None |
| `VEC_DOT` | `VEC_DOT(vec_a, vec_b)` | SQL scalar (`dinkydb-exec`) | None | None |
| `VEC_DIMS` | `VEC_DIMS(vec)` | SQL scalar (`dinkydb-exec`) | None | None |
| `RTreeIndex` | `RTreeIndex::new(dims: usize)` | `dinkydb_exec::rtree` / `dinkydb_math::spatial` | `MAX_ENTRIES=16`, `MIN_ENTRIES=6` | None |
| `BBox` | `BBox::new(min: Vec<f64>, max: Vec<f64>)` | `dinkydb_exec::rtree` / `dinkydb_math::spatial` | None | None |
| `SpatialError` | `pub enum SpatialError` | `dinkydb_exec::rtree` / `dinkydb_math::spatial` | None | None |
| `CREATE VIRTUAL TABLE ... USING rtree` | `CREATE VIRTUAL TABLE t USING rtree(id, minX, maxX, minY, maxY);` | SQL DDL (`dinkydb-sql`, `dinkydb-exec`) | None | None |

## Concise Examples

```sql
-- Vector index with Vamana graph
CREATE TABLE docs (
  id INT PRIMARY KEY,
  body TEXT,
  embedding VECTOR(384)
);
CREATE INDEX idx_docs_emb ON docs (embedding) USING vamana;
CREATE INDEX idx_docs_body ON docs (body) USING bm25;

-- Exact vector distance ordering and BM25 scoring
SELECT id, VEC_L2_SQ(embedding, VEC_FROMTEXT('[0.1, 0.2, ...]')) AS dist
FROM docs
ORDER BY dist ASC
LIMIT 10;

SELECT id, BM25_MATCH(body, 'acid mvcc storage') AS score
FROM docs
ORDER BY score DESC
LIMIT 10;

-- N-dimensional spatial R-Tree virtual table
CREATE VIRTUAL TABLE regions USING rtree(id, minX, maxX, minY, maxY);
```

```rust
use dinkydb_search::HybridIndex;

let mut idx = HybridIndex::new(384);
idx.insert_docs_parallel(&[(1, "rust embedded database", &vec1)], 0)?;
let hits = idx.search_hybrid_rrf("embedded database", &query_vec, 10)?;
```

```rust
use dinkydb_exec::rtree::{BBox, RTreeIndex};

let mut rt = RTreeIndex::new(2);
rt.insert(1, BBox::new_2d(0.0, 10.0, 0.0, 10.0)?);
let ids = rt.search_overlap(&BBox::new_2d(5.0, 15.0, 5.0, 15.0)?);
let nearest = rt.nearest_k(&[3.0, 4.0], 5);
```

## Item Reference

### `RaBitQCodebook`
Deterministic orthogonal projection codebook for RaBitQ 1-bit quantization. Uses 3 rounds of Rademacher sign flips (`dinkydb_math::SplitMix64`) followed by a normalized Fast Walsh-Hadamard Transform padded to the next power of two, preserving Euclidean norms and inner products in `O(d log d)` time. Provides `rotate`, `quantize`, `try_quantize`, `prepare_query`, `approx_dot_unit`, `approx_dot`, `approx_cosine`, and `approx_l2_sq`.

### `RaBitQCode`
Packed 1-bit binary sign representation for a single rotated vector. Stores `bits: Vec<u64>`, original L2 `norm: f32`, exact inner product `dot_q_bar: f32` between the unit rotated vector and its binary sign vector, and precomputed `pop_b: u32`. `byte_size()` returns packed bit payload plus metadata size.

### `RotatedQuery`
Pre-rotated and 4-plane uniformly quantized query vector for repeated popcount scoring. Exposes `rotated: Vec<f32>`, `norm: f32`, and `norm()`.

### `exact_l2_sq`
Computes exact squared Euclidean distance between two equal-length `f32` slices via runtime SIMD dispatch in `dinkydb_hw::l2_sq_f32`.

### `exact_cosine`
Computes exact cosine similarity between two equal-length `f32` slices via runtime SIMD dispatch in `dinkydb_hw::cosine_f32`.

### `VamanaIndex`
Single-layer navigable Vamana proximity graph using RaBitQ 1-bit routing and exact `f32` L2 squared reranking. Supports `insert`, `insert_batch_parallel` (passing `threads == 0` uses all CPU cores), `insert_batch_parallel_owned`, tombstone `delete`, lazy `compact`, `recompute_medoid`, `search(query, k, rerank_factor)`, `to_bytes`, and `from_bytes` (`DVAM` v1 binary format). Results are sorted ascending by exact squared L2 distance.

### `CREATE INDEX ... USING vamana`
SQL DDL creating an incrementally maintained Vamana vector index on a single `VECTOR`, `BLOB`, or `TEXT` column. Both `ON tbl (col) USING vamana` and `ON tbl USING vamana (col)` syntax forms are accepted. `UNIQUE` is rejected with `USING vamana`. In `dinkydb-exec`, `VamanaIndexMeta` maintains dual `VamanaIndex` graphs (`l2_index` on raw vectors and `cosine_index` on L2-normalized vectors), allowing the optimizer to push down `VEC_COSINE DESC`, `VEC_DISTANCE_COSINE ASC`, `VEC_L2 ASC`, and `VEC_L2_SQ ASC` when `LIMIT k` is present on a non-partial index. `VEC_DOT` is not pushed down to Vamana.

### `Bm25Index`
Incremental BM25 full-text index partitioned into `BLOCK_SIZE = 64` skip blocks. Supports `new`, `with_options(k1, b, skip_stopwords)`, `index_doc`, `remove_doc`, `refresh_block_scores`, `search_bm25`, `search_bm25_with_stats`, `block_count_for_term`, and `term_block_summaries`. Tracks `avgdl_ref` and scales upper bounds by `max(1.0, avgdl / avgdl_ref)` so block skipping stays rank-safe across incremental inserts.

### `BLOCK_SIZE`
Constant equal to `64`, defining the number of postings per skip block in `Bm25Index`.

### `DEFAULT_K1`
Constant equal to `1.2`, the default BM25 term-frequency saturation parameter.

### `DEFAULT_B`
Constant equal to `0.75`, the default BM25 document-length normalization parameter.

### `tokenize`
Splits text into lowercased Unicode alphanumeric tokens with optional English stopword removal. Uses a SIMD ASCII lowercase fast path (`dinkydb_hw::ascii_to_lowercase_in_place`) for pure-ASCII strings.

### `Posting`
Single document-term entry holding `doc_id: u64` and term frequency `tf: u32`.

### `PostingBlock`
Fixed-capacity posting block carrying `max_doc_id: u64` and `block_max_bm25_score: f32` skip metadata for Block-Max WAND pruning.

### `Bm25SearchStats`
Diagnostics struct returned by `Bm25Index::search_bm25_with_stats` with `docs_evaluated`, `blocks_skipped`, `blocks_visited`, `total_query_blocks`, and `block_skip_ratio() -> f64`.

### `CREATE INDEX ... USING bm25`
SQL DDL creating an incrementally maintained Block-Max WAND BM25 index on a single `TEXT` column. `UNIQUE` is rejected with `USING bm25`. In `dinkydb-exec`, `Bm25IndexMeta` constructs `Bm25Index::with_options(DEFAULT_K1, DEFAULT_B, true)` (`skip_stopwords = true`) so index positive-hit sets match `eval_bm25_match` stopword filtering.

### `BM25_MATCH`
Two-argument SQL function `BM25_MATCH(col, query_text)` returning a relevance score for a `TEXT` column. Arg 2 must be `TEXT`. Scalar evaluation calls `tokenize(text, true)` (stopwords stripped) and computes BM25 TF plus length normalization with `k1 = 1.2`, `b = 0.75`, and a fixed `avgdl = 20.0` (`BM25_AVGDL`), without corpus IDF.

### `MATCH ... AGAINST`
MySQL-style full-text syntax `MATCH(col) AGAINST(query [IN NATURAL LANGUAGE MODE | IN BOOLEAN MODE])` lowered by the parser (`dinkydb-sql`) to `BM25_MATCH(col, query)`.

### `HybridIndex`
Unified hybrid search engine combining `VamanaIndex` and `Bm25Index` via Reciprocal Rank Fusion (`score = sum(1 / (rrf_k + rank))`, 1-based rank). Provides `new`, `with_config`, `with_components`, `insert_doc`, `insert_docs_parallel`, `insert_doc_values`, `delete_doc`, `search_vector`, `search_bm25`, `search_hybrid_rrf`, and `search_hybrid_rrf_with_k`. Validates and inserts into Vamana before BM25 so bad vectors cannot cause index divergence.

### `DEFAULT_RRF_K`
Constant equal to `60.0`, the default Reciprocal Rank Fusion smoothing constant.

### `DEFAULT_VAMANA_R`
Constant equal to `32`, the default Vamana maximum graph degree (`R`).

### `DEFAULT_VAMANA_L`
Constant equal to `64`, the default Vamana greedy search beam width (`L`).

### `DEFAULT_VAMANA_ALPHA`
Constant equal to `1.2`, the default Vamana occlusion pruning factor (`alpha`).

### `DEFAULT_RERANK_FACTOR`
Constant equal to `8`, the default exact reranking multiplier for Vamana queries (`top k * rerank_factor` reranked exactly).

### `ScoredDoc`
Copyable search result holding `doc_id: u64` and `score: f32`. For vector search, smaller L2 squared distance ranks first; for BM25 and hybrid RRF, larger score ranks first.

### `SearchError`
Error enum returned by `dinkydb-search`: `DimensionMismatch`, `InvalidParameter`, `Serialization`, and `UnsupportedValue`.

### `encode_vector_value`
Encodes an `f32` slice as a little-endian `dinkydb_core::Value::Blob`.

### `decode_vector_value`
Decodes a little-endian `Value::Blob` into `Vec<f32>`, returning `SearchError::UnsupportedValue` or `SearchError::Serialization` on malformed inputs.

### `VEC_FROMTEXT`
One-argument SQL function parsing a textual vector literal into a binary vector value.

### `VEC_COSINE`
Two-argument SQL function returning cosine similarity between two vectors.

### `VEC_DISTANCE_COSINE`
Two-argument SQL function returning cosine distance between two vectors.

### `VEC_L2`
Two-argument SQL function returning Euclidean (L2) distance between two vectors.

### `VEC_L2_SQ`
Two-argument SQL function returning squared Euclidean distance between two vectors.

### `VEC_DOT`
Two-argument SQL function returning the inner (dot) product of two vectors.

### `VEC_DIMS`
One-argument SQL function returning the dimension count of a vector value.

### `RTreeIndex`
N-dimensional bounding-box R-Tree spatial index (`MAX_ENTRIES = 16`, `MIN_ENTRIES = 6`) with quadratic node splits. Exposes `new(dims)`, `dims`, `len`, `is_empty`, `get(id)`, `insert(id, bbox)`, `delete(id)`, `search_overlap(query_bbox)`, `search_contained(query_bbox)`, and min-heap branch-and-bound `nearest_k(point, k)`.

### `BBox`
N-dimensional axis-aligned minimum bounding rectangle with `min: Vec<f64>` and `max: Vec<f64>`. Constructors are `new`, `new_query` (allows `-inf`/`+inf`), `new_2d`, and `new_3d`. Methods include `dims`, `overlaps`, `contains`, `union`, `volume`, `enlargement_needed`, and `min_dist_sq`.

### `SpatialError`
Error enum returned by `BBox` validation: `InvalidDimensions`, `NonFiniteCoordinate`, and `InvertedBounds`.

### `CREATE VIRTUAL TABLE ... USING rtree`
SQL DDL creating an incrementally maintained N-dimensional R-Tree spatial table backed by `RTreeIndex`. Insert, update, and delete statements validate and synchronize bounding boxes with the in-memory spatial index.

## Security, Performance, and Operational Notes

- **Memory safety:** `dinkydb-search` and `dinkydb_math::spatial` compile with `#![forbid(unsafe_code)]`.
- **SIMD dispatch:** `RaBitQCodebook::approx_dot_unit` uses runtime-dispatched hardware `POPCNT` / `NEON vcntq_u8` via `dinkydb_hw::rabitq_dot_4plane`, and `tokenize` uses `dinkydb_hw::ascii_to_lowercase_in_place` for ASCII text.
- **Parallel build:** `VamanaIndex::insert_batch_parallel` seeds the initial prefix sequentially, then processes mini-batch waves (`PARALLEL_BATCH_SIZE = 128`) with a degree slack (`WAVE_DEGREE_SLACK = 8`) before enforcing strict `max_degree_r` bounds.
- **Rank-exact pruning:** `Bm25Index` pads upper bounds with `SCORE_EPS_REL = 1e-5` and `SCORE_EPS_ABS = 1e-6` to prevent IEEE-754 rounding from causing false block skips.

## Live Diagnostics and Introspection

- Call `Bm25Index::search_bm25_with_stats` to inspect `docs_evaluated`, `blocks_skipped`, `blocks_visited`, `total_query_blocks`, and `block_skip_ratio()`.
- Call `Bm25Index::block_count_for_term` and `Bm25Index::term_block_summaries` to inspect per-term block bounds `(max_doc_id, block_max_bm25_score, len)`.
- Call `VamanaIndex::tombstone_count` to monitor deleted nodes awaiting lazy compaction, and `VamanaIndex::len` for live vector count.
- Use `EXPLAIN` on SQL queries to confirm index routing on `USING vamana`, `USING bm25`, and `USING rtree` tables.

## Compatibility Deltas and See Also

- `VamanaIndex::search` in `dinkydb-search` reranks by exact `f32` squared L2 distance. In `dinkydb-exec`, `VamanaIndexMeta` maintains dual `l2_index` (raw vectors) and `cosine_index` (L2-normalized vectors) graphs so `VEC_COSINE`, `VEC_DISTANCE_COSINE`, `VEC_L2`, and `VEC_L2_SQ` are all pushed down to Vamana (with `LIMIT k` on non-partial indexes); `VEC_DOT` is evaluated only as a scalar function and is not pushed down.
- `Bm25Index::with_options` defaults to `skip_stopwords = false` in `dinkydb-search`, whereas `dinkydb-exec`'s `Bm25IndexMeta` runs with `skip_stopwords = true` to match scalar `BM25_MATCH` (which uses fixed `avgdl = 20.0` without corpus IDF).
- `MATCH(col) AGAINST(query [IN NATURAL LANGUAGE MODE | IN BOOLEAN MODE])` lowers to `BM25_MATCH(col, query)`.
- Compiled SIMD dispatch in `crates/dinkydb-search` uses the vendored workspace crate `dinkydb_hw`.
- See also: [sql-ddl-dml.md](sql-ddl-dml.md), [sql-functions.md](sql-functions.md), [storage-engine.md](storage-engine.md), [README.md](../../README.md).
