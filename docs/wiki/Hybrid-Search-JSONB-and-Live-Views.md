# Hybrid Search, JSONB, and Live Views

Use this guide when operating full-text BM25 search, RaBitQ+Vamana vector search, Reciprocal Rank Fusion (RRF) hybrid queries, auto-shredded `JSONB` columns, and incremental `CREATE LIVE VIEW` Z-set views in `dinkydb` v0.4.3. It covers the read-only and rebuild CLI tools (`dinky search`, `dinky index`, `dinky live`, and `dinky json`) alongside their backing SQL DDL and operational trade-offs.

## Minimal Working Setup

Create a table with text, vector, and `JSONB` columns, attach search indexes, and define an incremental live view:
```sql
CREATE TABLE docs (
  id INT PRIMARY KEY,
  tenant_id INT,
  body TEXT,
  embedding VECTOR(384),
  meta JSONB
);

CREATE INDEX idx_docs_body ON docs (body) USING bm25;
CREATE INDEX idx_docs_emb ON docs (embedding) USING vamana;

CREATE LIVE VIEW tenant_doc_counts AS
SELECT tenant_id, COUNT(*) AS cnt
FROM docs
GROUP BY tenant_id;
```

Inspect indexes, run a hybrid RRF search, check `JSONB` subcolumn promotion, and query the live view from the CLI:
```sh
dinky index list app.dinky
dinky index stats app.dinky --ai
dinky search app.dinky docs --bm25 "acid mvcc" --vector "[0.12, -0.04, 0.31]" --top-k 5
dinky json stats app.dinky docs meta --min-presence 0.10
dinky live list app.dinky
dinky live query app.dinky tenant_doc_counts --top 20
```

## How It Works

### 1. Hybrid Search (`dinky search`)

`dinky search` opens the database read-only and evaluates lexical BM25, vector Vamana, or fused RRF retrieval against a SQL table.

```sh
dinky search <path.dinky> <table> [--bm25 <query>] [--vector "[f32,...]"] [--column <col>] [--vec-column <col>] [--top-k <K>] [--rrf-k <F>] [--json | --ai] [--top <N>]
```

| Mode | Flags Required | Scoring and Ranking |
| :--- | :--- | :--- |
| Lexical BM25 | `--bm25 <query>` (aliases: `--text`, `-q`) | Block-Max WAND over `BLOCK_SIZE = 64` skip blocks (`k1 = 1.2`, `b = 0.75`, English stopwords skipped). Higher score ranks first. |
| Vector Vamana | `--vector "[f32,...]"` (alias: `--vec`) | Single-layer Vamana graph (`R = 32`, `L = 64`, `alpha = 1.2`) routed by 1-bit RaBitQ codes and reranked by exact `f32` squared L2 distance (`rerank_factor = 8`). Lower distance ranks first. |
| Hybrid RRF | Both `--bm25` and `--vector` | Reciprocal Rank Fusion: `sum(1 / (rrf_k + rank))` with 1-based ranks and default `--rrf-k 60.0` (must be finite and `>= 1.0`). Higher score ranks first. |

When you omit `--column` (alias `--text-column`) or `--vec-column` (alias `--vector-column`), `dinky search` checks `_dinky_catalog` for existing `USING bm25` or `USING vamana` indexes on the table first. If none exist, it falls back to the first `TEXT` column for BM25 and the first `VECTOR` or `BLOB` column for Vamana.

Note that `dinky search` builds its in-memory `Bm25Index`, `VamanaIndex`, or `HybridIndex` by scanning the table once from a read-only SI snapshot. It works even before you create a secondary index, though runtime scales with table size. For production serving, create persistent `USING bm25` and `USING vamana` indexes and query through `BM25_MATCH(col, query)` or `VEC_L2_SQ(col, VEC_FROMTEXT(...))`.

### 2. Index Inspection and Rebuild (`dinky index`)

`dinky index` covers all four index types registered in `_dinky_catalog`: `BTREE`, `VAMANA`, `BM25`, and spatial `RTREE` virtual tables.

```sh
dinky index list app.dinky
dinky index list app.dinky docs --json
dinky index stats app.dinky docs --ai
dinky index rebuild app.dinky
dinky index rebuild app.dinky idx_docs_emb
```

`list` (alias `ls`) reads metadata only from `_dinky_catalog`: index name, table, kind, `unique`, `partial` (whether a `WHERE` clause exists), and columns. Pass an optional `[name_or_table]` positional filter to narrow output.

`stats` adds entry counts and per-kind diagnostics:

| Kind | Backing / Source | Reported Detail |
| :--- | :--- | :--- |
| `BTREE` | `_dinky_idx_<name>` internal table | `backing=<name> bytes=<key_plus_val_bytes>` |
| `BM25` | Table text column scan (`k1=1.2`, `b=0.75`, stopwords on) | `terms=<count> avgdl=<mean_tokens>` |
| `VAMANA` | Table vector/blob column scan (`R=32`, `L=64`) | `dim=<d> R=32 L=64` |
| `RTREE` | Virtual table scan (`CREATE VIRTUAL TABLE ... USING rtree`) | `module=rtree` |

`rebuild` opens the database read-write, drops and recreates each matching index from its stored DDL in `_dinky_catalog`, and runs a checkpoint before exiting. It explicitly skips `RTREE` virtual tables because dropping a virtual table would discard its stored bounding-box rows.

### 3. Incremental Live Views (`dinky live`)

`CREATE LIVE VIEW` registers a signed-weight multiset (Z-set) view maintained incrementally in `O(Delta)` per commit by `dinkydb-ivm`. Integer sums accumulate in `i128`, float sums and averages use Neumaier compensated summation, and `MIN`/`MAX` track sorted multiplicity maps for exact retractions.

```sh
dinky live list app.dinky
dinky live inspect app.dinky tenant_doc_counts
dinky live query app.dinky tenant_doc_counts --json
dinky live query app.dinky tenant_doc_counts --ai --top 50
```

| Subcommand | Output |
| :--- | :--- |
| `list` (alias `ls`) | Lists all `CREATE LIVE VIEW` definitions with materialized row counts and column names. |
| `inspect` | Prints the stored `CREATE LIVE VIEW` DDL, execution time, and materialized rows up to `--top <N>`. |
| `query` | Prints only the column header and materialized rows up to `--top <N>` (omits the DDL header in text mode). |

In SQL, run `EXPLAIN SELECT * FROM tenant_doc_counts;` to confirm the planner routes reads through `[LiveView]`. Single-table live views are integrated into SQL DDL; two-table bilinear equi-joins (`LiveJoinView`) are exposed through the Rust `dinkydb-ivm` API.

### 4. Auto-Shredded JSONB Subcolumns (`dinky json`)

`dinkydb-json` shreds RFC 8259 JSON documents into typed compressed subcolumns (`int`, `float`, `bool`, `text`) using 1024-row FastLanes tiles, `AdaptiveIntBlock` (FOR, Delta, LeCo, RLE), `AlpBlock` for floats, `CachedDictFsst` for text, and run-optimized `RoaringBitmap` presence masks. Rare keys, mixed types, arrays, empty objects `{}`, and non-object roots stay in a sparse overflow store.

```sh
dinky json schema app.dinky docs meta
dinky json stats app.dinky docs meta --min-presence 0.25 --max-paths 128
dinky json stats app.dinky docs meta --ai --top 30
```

| Flag | Default | Notes |
| :--- | :--- | :--- |
| `--min-presence <0..1>` | `0.10` | Minimum fraction of documents containing a path before it is promoted to a typed subcolumn. |
| `--max-paths <N>` | `512` | Maximum number of promoted subcolumns (must be `>= 1`). |
| `--top <N>` | CLI default | Limits displayed promoted paths in `list`/`schema`/`stats` output. |
| `--json` / `--ai` | Plain text | Mutually exclusive structured output modes. |

Both `schema` and `stats` open the database read-only, scan the target column, run `ShreddedJsonColumn::from_json_docs` with your chosen thresholds, and report total documents, `null` rows, promoted subcolumn count, `raw_bytes`, `encoded_bytes`, `compression_ratio`, and each promoted path with its inferred type.

SQL queries evaluate JSON paths with `JSON_EXTRACT(doc, '$.path')`, `JSON_UNQUOTE(...)`, `JSON_CONTAINS(doc, probe)`, `JSON_VALID(text)`, and the `@>` containment operator. Hard nesting depth is capped at `MAX_DEPTH = 64`.

## Common Pitfalls

Vector dimension mismatch in `dinky search`: rows whose stored vector length differs from the `--vector` query dimension are skipped during the CLI scan. Verify consistent dimensions with `dinky index stats` or `SELECT VEC_DIMS(embedding) FROM docs;`.

`UNIQUE` rejected on search indexes: `CREATE UNIQUE INDEX ... USING bm25` and `USING vamana` are rejected by the SQL engine. Use standard B+Tree indexes for uniqueness constraints.

`dinky index rebuild` skips `RTREE` virtual tables: this is intentional so stored spatial bounding boxes are never dropped. Recreate and repopulate spatial tables manually only if changing their schema.

`dinky json` on non-object JSON arrays or binary blobs: non-UTF-8 `BLOB` values are counted under `non_json_rows` and skipped. Arrays and empty `{}` objects go to the sparse overflow store rather than promoted subcolumns, so low compression ratios on array-heavy payloads are expected.

`--ai` and `--json` conflict: passing both flags together fails immediately with an error. Pick one structured format per invocation.

Live view missing rows on empty base table: empty base tables produce zero materialized groups. Ungrouped rollups appear with an empty key once at least one row arrives and disappear when the last row retracts.

## See Also

- [[Home]]
- [[Native SQL Extensions|SQL-Native-Extensions]]
- [[dinky CLI|dinky-CLI]]
- [[Sync, Branching, and HTAP Tools|Sync-Branching-and-HTAP-Tools]]
- [[Configuration and Auto-Tune|Configuration-and-AutoTune]]
- [[Troubleshooting and Diagnostics|Troubleshooting-and-Diagnostics]]
- [hybrid-search.md](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/hybrid-search.md)
- [jsonb-shredding.md](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/jsonb-shredding.md)
- [live-views-ivm.md](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/live-views-ivm.md)
