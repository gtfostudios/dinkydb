# Native SQL Extensions

This page documents the SQL syntax and execution rules for `dinkydb` features that go beyond standard MySQL, SQLite, and PostgreSQL single-file engines: `JSONB`, Block-Max WAND BM25 full-text search, Vamana vector search, N-dimensional R-Tree spatial tables, incremental DBSP live views, and PAX columnar storage hints. For `dinky search`, `dinky index`, `dinky live`, and `dinky json` CLI workflows, see [[Hybrid Search, JSONB, and Live Views|Hybrid-Search-JSONB-and-Live-Views]].

## Common Examples

Store JSONB documents, extract fields, and filter by recursive containment:
```sql
CREATE TABLE docs (
  id INT PRIMARY KEY,
  meta JSONB,
  body TEXT,
  embedding VECTOR(384)
);

SELECT id, meta->>'$.title' AS title
FROM docs
WHERE meta @> '{"env":"prod","tags":["rust"]}';
```

Create a BM25 full-text index and query it with either `BM25_MATCH` or MySQL `MATCH ... AGAINST`:
```sql
CREATE INDEX idx_docs_body ON docs (body) USING bm25;

SELECT id, BM25_MATCH(body, 'mvcc snapshot isolation') AS score
FROM docs
ORDER BY score DESC
LIMIT 10;

SELECT id, MATCH(body) AGAINST('mvcc snapshot' IN NATURAL LANGUAGE MODE) AS score
FROM docs
ORDER BY score DESC
LIMIT 10;
```

Create a Vamana vector index and run top-K cosine similarity search:
```sql
CREATE INDEX idx_docs_vec ON docs (embedding) USING vamana;

SELECT id, VEC_COSINE(embedding, VEC_FROMTEXT('[0.12, -0.04, 0.91]')) AS sim
FROM docs
ORDER BY sim DESC
LIMIT 10;
```

Create an N-dimensional R-Tree spatial table and query overlapping bounding boxes:
```sql
CREATE VIRTUAL TABLE geo_boxes USING rtree(id, min_x, max_x, min_y, max_y);

SELECT id FROM geo_boxes
WHERE max_x >= -122.5 AND min_x <= -122.3
  AND max_y >= 37.7 AND min_y <= 37.8;
```

Create a single-table incremental live view and a PAX columnar table:
```sql
CREATE TABLE events (
  id INT PRIMARY KEY,
  tenant_id INT NOT NULL,
  kind TEXT NOT NULL,
  amount INT NOT NULL
) USING COLUMNAR;

CREATE LIVE VIEW lv_tenant_totals AS
SELECT tenant_id, COUNT(*) AS n, SUM(amount) AS total
FROM events
WHERE kind = 'charge'
GROUP BY tenant_id;
```

## JSONB (`dinkydb-json`, `dinkydb-json-tape`)

`JSONB` (alias `JSON`) accepts `Value::Blob` and `Value::Text` in both default and `STRICT` tables. Hard nesting depth is `MAX_DEPTH = 64`, validated strictly against RFC 8259 by `dinkydb-json-tape`.

| Operator / Function | Signature | Return Type | Behavior and Notes |
| :--- | :--- | :--- | :--- |
| `->` | `doc -> path` | `TEXT` | JSON get (compact JSON text). Binding power 75. |
| `->>` | `doc ->> path` | SQL scalar or `TEXT` | JSON get text (unquoted scalar for string/number/bool/null, compact JSON for object/array). |
| `@>` | `doc @> probe` | `BOOL` | Recursive object subset, array containment, or primitive equality. Binding power 40. |
| `JSON_EXTRACT` | `JSON_EXTRACT(doc, path)` | SQL scalar or `TEXT` | Same unquoted scalar or compact JSON behavior as `->>`. |
| `JSON_UNQUOTE` | `JSON_UNQUOTE(val)` | `TEXT` | Unescapes a quoted JSON string literal; otherwise stringifies `val`. |
| `JSON_CONTAINS` | `JSON_CONTAINS(doc, probe)` | `BOOL` | Same recursive containment check as `@>`. |
| `JSON_VALID` | `JSON_VALID(val)` | `BOOL` | Strict RFC 8259 validation with `MAX_DEPTH = 64`. |

Note that `CAST(x AS JSONB)` does not validate JSON syntax. Call `JSON_VALID(x)` when validating untrusted strings.

JSONB auto-shredding is handled inside the Rust columnar layer (`dinkydb-json`, `ShredConfig`: `min_presence_ratio = 0.10`, `max_depth = 64`, `max_shredded_paths = 512`), not through SQL DDL clauses.

Missing JSONB syntax compared to PostgreSQL and MySQL: `?`, `?|`, `?&`, `#>`, `#>>`, JSON merge `||`, `JSON_SET`, `JSON_INSERT`, `JSON_REPLACE`, `JSON_REMOVE`, `JSON_OBJECT`, `JSON_ARRAY`, `JSON_KEYS`, `JSON_LENGTH`, `JSON_TYPE`, `json_each`, and `json_tree`.

## BM25 Full-Text Search (`dinkydb-search`)

```sql
CREATE INDEX <name> ON <table> (<text_col>) USING bm25;
CREATE INDEX <name> ON <table> USING bm25 (<text_col>);
```

`bm25` indexes are non-`UNIQUE` only and accept exactly one `TEXT` column. In `dinkydb-exec`, `Bm25IndexMeta` builds a Block-Max WAND index with `k1 = 1.2`, `b = 0.75`, `BLOCK_SIZE = 64`, and `skip_stopwords = true`.

| Function / Syntax | Return Type | Notes |
| :--- | :--- | :--- |
| `BM25_MATCH(text, query)` | `FLOAT` | Evaluates TF and length normalization with `k1 = 1.2`, `b = 0.75`, `skip_stopwords = true`, and fixed `avgdl = 20.0` (no IDF term when evaluated as a scalar row function). |
| `MATCH(col) AGAINST(query [IN NATURAL LANGUAGE MODE \| IN BOOLEAN MODE])` | `FLOAT` | Parser lowers this MySQL syntax directly to `BM25_MATCH(col, query)`. |

When a non-partial `bm25` index exists, the optimizer pushes down `ORDER BY BM25_MATCH(col, q) DESC [LIMIT k]`. Without `LIMIT`, pushdown requires `WHERE BM25_MATCH(col, q) > 0`.

Hybrid Reciprocal Rank Fusion (RRF, `DEFAULT_RRF_K = 60.0`) is available in the Rust `HybridIndex` API and `dinky search` CLI; there is no dedicated SQL `RRF()` function.

## Vamana Vector Search (`dinkydb-search`)

```sql
CREATE INDEX <name> ON <table> (<vec_col>) USING vamana;
CREATE INDEX <name> ON <table> USING vamana (<vec_col>);
```

`VECTOR(N)` stores packed little-endian `f32` bytes (`N * 4` bytes exactly, `N > 0`). `vamana` indexes are non-`UNIQUE` only and accept exactly one column of type `VECTOR(N)`, `BLOB`, or `TEXT`.

Graph build defaults in `dinkydb-search` are `DEFAULT_VAMANA_R = 32`, `DEFAULT_VAMANA_L = 64`, `DEFAULT_VAMANA_ALPHA = 1.2`, and `DEFAULT_RERANK_FACTOR = 8`.

| Function | Signature | Return Type | Vamana Index Pushdown |
| :--- | :--- | :--- | :--- |
| `VEC_FROMTEXT` | `VEC_FROMTEXT(json_array_str)` | `BLOB` | Parses JSON array text into packed LE `f32` bytes. |
| `VEC_DIMS` | `VEC_DIMS(v)` | `INT` | Returns vector dimension count. |
| `VEC_DOT` | `VEC_DOT(a, b)` | `FLOAT` | Not pushed down (exact SIMD scan via `dinkydb_hw::dot_f32`). |
| `VEC_L2` | `VEC_L2(a, b)` | `FLOAT` | Pushed down to `l2_index` (`ORDER BY ... ASC LIMIT k`). |
| `VEC_L2_SQ` | `VEC_L2_SQ(a, b)` | `FLOAT` | Pushed down to `l2_index` (`ORDER BY ... ASC LIMIT k`). |
| `VEC_COSINE` | `VEC_COSINE(a, b)` | `FLOAT` | Pushed down to normalized `cosine_index` (`ORDER BY ... DESC LIMIT k`). |
| `VEC_DISTANCE_COSINE` | `VEC_DISTANCE_COSINE(a, b)` | `FLOAT` | Pushed down to normalized `cosine_index` (`ORDER BY ... ASC LIMIT k`). Returns `1.0-cosine_similarity`. |

`VamanaIndexMeta` maintains two separate `VamanaIndex` graphs per indexed column: `l2_index` on raw vectors and `cosine_index` on L2-normalized vectors. Pushdown requires a non-partial index and a `LIMIT k` clause.

Inserting raw JSON array text directly into a `VECTOR(N)` column fails strict length validation; wrap it in `VEC_FROMTEXT('[...]')` or bind packed LE `f32` bytes.

## N-Dimensional Spatial R-Tree (`dinkydb-math::spatial`)

```sql
CREATE VIRTUAL TABLE [IF NOT EXISTS] <name>
USING rtree (<id_col>, <min_x>, <max_x>, <min_y>, <max_y> [, <min_d>, <max_d> ...]);
```

Only the `rtree` virtual table module is supported. It requires an odd identifier count of at least 5: `id_col` (`INT PRIMARY KEY`) followed by one or more `(min, max)` coordinate pairs (`FLOAT NOT NULL`). Internal node bounds are `MAX_ENTRIES = 16` and `MIN_ENTRIES = 6`.

The optimizer pushes down conjunctive coordinate range predicates (`max_col >= qMin`, `min_col <= qMax`, strict `<` and `>`, and containment bounds with residual filtering). `ST_*`, `GEOMETRY`, `POINT`, `BOX`, and WKT SQL functions are not implemented.

## Incremental Live Views (`dinkydb-ivm`)

```sql
CREATE LIVE VIEW [IF NOT EXISTS] <name> AS <select_stmt>;
DROP LIVE VIEW [IF EXISTS] <name>;
```

Live views use a DBSP Z-set engine that maintains materialized results incrementally in `O(Delta)` work per commit instead of re-scanning the base table on read. When a query matches a live view, `EXPLAIN` marks it with `[LiveView]`.

`compile_live_view` in `crates/dinkydb-exec/src/engine.rs` enforces strict SQL query-shape limits:

| Constraint | Rule |
| :--- | :--- |
| Base tables | Exactly one base table. Joins are rejected in SQL (two-table `LiveJoinView` is Rust API only). |
| Wildcards | `SELECT *` and `table.*` are rejected. |
| `WHERE` predicates | Column-to-literal comparisons only (`=`, `!=`, `<`, `<=`, `>`, `>=`, `AND`, `OR`). |
| Projections | `GROUP BY` columns, or aggregates `COUNT(*\|col)`, `SUM(col)`, `AVG(col)`, `MIN(col)`, `MAX(col)`, and `SUM(CASE WHEN col = lit THEN 1 ELSE 0 END)`. |
| Disallowed clauses | `HAVING`, `DISTINCT`, `GROUP_CONCAT`, and `TEMPORARY LIVE VIEW` are rejected. |

## PAX Columnar Storage Hint (`dinkydb-pax`)

```sql
CREATE TABLE [IF NOT EXISTS] <name> (<columns>) USING ROW | COLUMNAR;
```

Tables default to `USING ROW`. Setting `USING COLUMNAR` enables PAX columnar block layout (`1024`-row compacted blocks) with optimizer pushdown for `PaxRangePred` and `PaxLikePred`.

Branching, delta sync, and time-travel snapshots are implemented in `dinkydb-sync` and exposed through `dinky` CLI tools rather than SQL `BRANCH`, `SYNC`, `COMPACT`, or `AS OF` syntax. See [[Sync, Branching, and HTAP Tools|Sync-Branching-and-HTAP-Tools]] for those commands.

## Error Conditions

| Condition | Result / Error Class | Fix |
| :--- | :--- | :--- |
| `CREATE UNIQUE INDEX ... USING bm25\|vamana` | Unsupported / DDL error | Drop `UNIQUE`; `bm25` and `vamana` are non-unique only. |
| `CREATE INDEX` partial `WHERE` with `bm25`/`vamana` | Optimizer skips pushdown | Remove `WHERE` from the index definition to enable scan pushdown. |
| `VECTOR(0)` or wrong byte length on insert | Schema / type error | Use positive `N` and `N * 4` LE `f32` bytes (or `VEC_FROMTEXT`). |
| `JSON_VALID` depth > 64 | Returns `false` / depth error | Keep JSONB nesting depth at or below `MAX_DEPTH = 64`. |
| `CREATE VIRTUAL TABLE ... USING rtree` with even or `< 5` cols | DDL error | Provide `id` plus pairs of `(min, max)` columns (`>= 5` total). |
| `CREATE TEMPORARY LIVE VIEW` | `Unsupported` error | Omit `TEMPORARY`; live views are persistent only. |
| `CREATE LIVE VIEW` with `JOIN`, `*`, `HAVING`, `DISTINCT`, or `GROUP_CONCAT` | `compile_live_view` error | Simplify to one base table with explicit `GROUP BY` / supported aggregates, or use Rust `LiveJoinView`. |

## Indexes and Performance

Always omit partial `WHERE` clauses on `bm25`, `vamana`, and `btree` indexes that you expect the optimizer to use for scan pushdown, because the optimizer checks `!idx.has_where_clause`.

Scalar `BM25_MATCH` without a `bm25` index computes TF and length normalization with fixed `avgdl = 20.0` and no IDF term. Add a `USING bm25` index and `ORDER BY ... DESC LIMIT k` for corpus-wide Block-Max WAND scoring.

`VEC_DOT` is not indexed in `VamanaIndexMeta` and always scans rows with SIMD `dinkydb_hw::dot_f32`. Normalize vectors and query with `VEC_COSINE` or `VEC_DISTANCE_COSINE` when you need approximate nearest-neighbor graph search.

## Dialect Differences

| Capability | `dinkydb` | MySQL 8.4/9.x | SQLite 3 | PostgreSQL 17/18 |
| :--- | :--- | :--- | :--- | :--- |
| `JSONB` + `@>` containment | Built-in (`MAX_DEPTH = 64`) | `JSON` + `JSON_CONTAINS` (no `@>`) | JSON1 text funcs (no binary `@>`) | Built-in `jsonb` + `@>` |
| BM25 full-text search | Built-in `USING bm25` (Block-Max WAND) | `FULLTEXT` (not BM25) | FTS5 extension (BM25) | `tsvector`/GIN (no native BM25) |
| Vector ANN index | Built-in `USING vamana` (`l2` + `cosine`) | 9.x `VECTOR` (no ANN index in 8.4) | Extension (`sqlite-vec`) | Extension (`pgvector`) |
| N-D Spatial R-Tree | Built-in `USING rtree` | `SPATIAL INDEX` (2D) | R*Tree module | GiST / PostGIS |
| Incremental live views | Built-in `CREATE LIVE VIEW` (DBSP Z-set) | No | No | `MATERIALIZED VIEW` (manual refresh) |
| Columnar storage hint | Built-in `USING COLUMNAR` (PAX) | Row-oriented InnoDB | Row-oriented B-Tree | Row heap (extensions for columnar) |

## See Also

- [[Hybrid Search, JSONB, and Live Views|Hybrid-Search-JSONB-and-Live-Views]]
- [[Sync, Branching, and HTAP Tools|Sync-Branching-and-HTAP-Tools]]
- [[SQL DDL: Tables, Indexes, and Objects|SQL-DDL-Tables-Indexes-and-Objects]]
- [[SQL Scalar Functions|SQL-Scalar-Functions]]
- [[SQL Dialect Compatibility Matrix|SQL-Dialect-Compatibility-Matrix]]
- [hybrid-search.md](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/hybrid-search.md)
- [jsonb-shredding.md](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/jsonb-shredding.md)
- [live-views-ivm.md](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/live-views-ivm.md)
- [pax-columnar.md](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/pax-columnar.md)
