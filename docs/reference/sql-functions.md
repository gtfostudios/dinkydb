# sql-functions

Reference for every scalar function, aggregate function, window function, window frame clause, operator, and collation implemented in `dinkydb-exec` and `dinkydb-sql`.

- **Kind:** SQL
- **Status:** Built-in (optional feature `locale-icu`)
- **AI Spec:** [docs/ai/reference/sql-functions.txt](../ai/reference/sql-functions.txt)

## Overview

Scalar functions are dispatched case-insensitively in `crates/dinkydb-exec/src/expr.rs`. Aggregate functions (6) and window-callable functions (16: 11 dedicated window functions plus 5 aggregates; `GROUP_CONCAT` is not window-callable) are executed in `crates/dinkydb-exec/src/engine.rs` with support for `ROWS`, `RANGE`, and `GROUPS` frames. Collations are resolved in `crates/dinkydb-exec/src/collation.rs` via a zero-allocation fast path for built-in collations, caller-registered custom comparators in `CollationRegistry`, and optional ICU4X BCP-47 locale collation behind `--features locale-icu`.

## Summary Table

| Item | Syntax | Context / Scope | Default | TOML / CLI Key |
| :--- | :--- | :--- | :--- | :--- |
| `ABS` | `ABS(x)` | Scalar | None | None |
| `BM25_MATCH` | `BM25_MATCH(text, query)` | Scalar | None | None |
| `CEIL` | `CEIL(x)` | Scalar | None | None |
| `CEILING` | `CEILING(x)` | Scalar (alias of `CEIL`) | None | None |
| `CHAR_LENGTH` | `CHAR_LENGTH(s)` | Scalar (alias of `LENGTH`) | None | None |
| `CHARACTER_LENGTH` | `CHARACTER_LENGTH(s)` | Scalar (alias of `LENGTH`) | None | None |
| `COALESCE` | `COALESCE(a, b, ...)` | Scalar | None | None |
| `CONCAT` | `CONCAT(a, b, ...)` | Scalar | None | None |
| `CRC32` | `CRC32(x)` | Scalar | None | None |
| `CURDATE` | `CURDATE()` | Scalar | UTC date | None |
| `CURRENT_DATE` | `CURRENT_DATE()` | Scalar (alias of `CURDATE`) | UTC date | None |
| `CURRENT_TIMESTAMP` | `CURRENT_TIMESTAMP()` | Scalar (alias of `NOW`) | UTC epoch | None |
| `DATE` | `DATE(ts)` | Scalar | None | None |
| `DATE_ADD` | `DATE_ADD(ts, interval)` | Scalar | None | None |
| `DATE_FORMAT` | `DATE_FORMAT(ts, fmt)` | Scalar | None | None |
| `DATE_SUB` | `DATE_SUB(ts, interval)` | Scalar | None | None |
| `DATEDIFF` | `DATEDIFF(a, b)` | Scalar | None | None |
| `DAY` | `DAY(ts)` | Scalar | None | None |
| `DAYOFMONTH` | `DAYOFMONTH(ts)` | Scalar (alias of `DAY`) | None | None |
| `DAYOFWEEK` | `DAYOFWEEK(ts)` | Scalar | None | None |
| `FIELD` | `FIELD(val, v1, v2, ...)` | Scalar | None | None |
| `FIND_IN_SET` | `FIND_IN_SET(needle, csv)` | Scalar | None | None |
| `FLOOR` | `FLOOR(x)` | Scalar | None | None |
| `FROM_UNIXTIME` | `FROM_UNIXTIME(secs)` | Scalar | None | None |
| `GREATEST` | `GREATEST(a, b, ...)` | Scalar | None | None |
| `HEX` | `HEX(x)` | Scalar | None | None |
| `HOUR` | `HOUR(ts)` | Scalar | None | None |
| `IF` | `IF(cond, then_val, else_val)` | Scalar | None | None |
| `IFNULL` | `IFNULL(a, b, ...)` | Scalar (alias of `COALESCE`) | None | None |
| `INSTR` | `INSTR(haystack, needle)` | Scalar | None | None |
| `JSON_CONTAINS` | `JSON_CONTAINS(doc, candidate)` | Scalar | None | None |
| `JSON_EXTRACT` | `JSON_EXTRACT(doc, path)` | Scalar | None | None |
| `JSON_UNQUOTE` | `JSON_UNQUOTE(val)` | Scalar | None | None |
| `JSON_VALID` | `JSON_VALID(val)` | Scalar | None | None |
| `LEAST` | `LEAST(a, b, ...)` | Scalar | None | None |
| `LEFT` | `LEFT(s, n)` | Scalar | None | None |
| `LENGTH` | `LENGTH(x)` | Scalar | None | None |
| `LOCATE` | `LOCATE(needle, haystack [, pos])` | Scalar | `pos = 1` | None |
| `LOWER` | `LOWER(s)` | Scalar | None | None |
| `LPAD` | `LPAD(s, len, pad)` | Scalar | None | None |
| `MD5` | `MD5(x)` | Scalar | None | None |
| `MINUTE` | `MINUTE(ts)` | Scalar | None | None |
| `MONTH` | `MONTH(ts)` | Scalar | None | None |
| `NOW` | `NOW()` | Scalar | UTC epoch | None |
| `NULLIF` | `NULLIF(a, b)` | Scalar | None | None |
| `OCTET_LENGTH` | `OCTET_LENGTH(x)` | Scalar | None | None |
| `REPLACE` | `REPLACE(s, from, to)` | Scalar | None | None |
| `RIGHT` | `RIGHT(s, n)` | Scalar | None | None |
| `ROUND` | `ROUND(x [, digits])` | Scalar | `digits = 0` | None |
| `RPAD` | `RPAD(s, len, pad)` | Scalar | None | None |
| `SECOND` | `SECOND(ts)` | Scalar | None | None |
| `SUBSTR` | `SUBSTR(s, start [, len])` | Scalar | To end | None |
| `SUBSTRING` | `SUBSTRING(s, start [, len])` | Scalar (alias of `SUBSTR`) | To end | None |
| `SUBSTRING_INDEX` | `SUBSTRING_INDEX(s, delim, count)` | Scalar | None | None |
| `TIMESTAMPADD` | `TIMESTAMPADD(unit, n, ts)` | Scalar | None | None |
| `TIMESTAMPDIFF` | `TIMESTAMPDIFF(unit, a, b)` | Scalar | None | None |
| `TRIM` | `TRIM(s)` | Scalar | None | None |
| `TYPEOF` | `TYPEOF(x)` | Scalar | None | None |
| `UNHEX` | `UNHEX(s)` | Scalar | None | None |
| `UNIX_TIMESTAMP` | `UNIX_TIMESTAMP([ts])` | Scalar | Now | None |
| `UPPER` | `UPPER(s)` | Scalar | None | None |
| `UTC_DATE` | `UTC_DATE()` | Scalar (alias of `CURDATE`) | UTC date | None |
| `UTC_TIMESTAMP` | `UTC_TIMESTAMP()` | Scalar (alias of `NOW`) | UTC epoch | None |
| `VEC_COSINE` | `VEC_COSINE(a, b)` | Scalar | None | None |
| `VEC_DIMS` | `VEC_DIMS(v)` | Scalar | None | None |
| `VEC_DISTANCE_COSINE` | `VEC_DISTANCE_COSINE(a, b)` | Scalar | None | None |
| `VEC_DOT` | `VEC_DOT(a, b)` | Scalar | None | None |
| `VEC_FROMTEXT` | `VEC_FROMTEXT(s)` | Scalar | None | None |
| `VEC_L2` | `VEC_L2(a, b)` | Scalar | None | None |
| `VEC_L2_SQ` | `VEC_L2_SQ(a, b)` | Scalar | None | None |
| `YEAR` | `YEAR(ts)` | Scalar | None | None |
| `COUNT` | `COUNT(* \| expr) [OVER (...)]` | Aggregate / Window | None | None |
| `SUM` | `SUM(expr) [OVER (...)]` | Aggregate / Window | None | None |
| `AVG` | `AVG(expr) [OVER (...)]` | Aggregate / Window | None | None |
| `MIN` | `MIN(expr) [OVER (...)]` | Aggregate / Window | None | None |
| `MAX` | `MAX(expr) [OVER (...)]` | Aggregate / Window | None | None |
| `GROUP_CONCAT` | `GROUP_CONCAT([DISTINCT] expr [, sep] \| SEPARATOR 'sep')` | Aggregate only (not windowed) | `sep = ','` | None |
| `ROW_NUMBER` | `ROW_NUMBER() OVER (...)` | Window | None | None |
| `RANK` | `RANK() OVER (...)` | Window | None | None |
| `DENSE_RANK` | `DENSE_RANK() OVER (...)` | Window | None | None |
| `NTILE` | `NTILE(n) OVER (...)` | Window | None | None |
| `PERCENT_RANK` | `PERCENT_RANK() OVER (...)` | Window | None | None |
| `CUME_DIST` | `CUME_DIST() OVER (...)` | Window | None | None |
| `FIRST_VALUE` | `FIRST_VALUE(expr) OVER (...)` | Window | None | None |
| `LAST_VALUE` | `LAST_VALUE(expr) OVER (...)` | Window | None | None |
| `NTH_VALUE` | `NTH_VALUE(expr, n) OVER (...)` | Window | None | None |
| `LAG` | `LAG(expr [, offset [, default]]) OVER (...)` | Window | `offset = 1`, `NULL` | None |
| `LEAD` | `LEAD(expr [, offset [, default]]) OVER (...)` | Window | `offset = 1`, `NULL` | None |
| `ROWS\|RANGE\|GROUPS` | `<unit> BETWEEN <start> AND <end>` | Window frame | `RANGE UNBOUNDED PRECEDING TO CURRENT ROW` when ordered | None |
| `OR` / `AND` / `NOT` | `a OR b`, `a AND b`, `NOT a` | Logical ops | None | None |
| `=` / `!=` / `<` / `<=` / `>` / `>=` | `a = b`, `a <> b`, `a < b`, ... | Comparison ops | None | None |
| `+` / `-` / `*` / `/` / `%` | `a + b`, `-a`, `+a`, `a % b` | Arithmetic ops | None | None |
| `\|\|` | `a \|\| b` | String concat op | None | None |
| `->` / `->>` / `@>` | `doc->'k'`, `doc->>'k'`, `doc @> sub` | JSONB ops | None | None |
| `LIKE` | `s LIKE pattern` | Pattern op (case-sensitive) | No `ESCAPE` | None |
| `BINARY` | `COLLATE BINARY` | Collation | Default | None |
| `NOCASE` | `COLLATE NOCASE` | Collation | None | None |
| `RTRIM` | `COLLATE RTRIM` | Collation | None | None |
| `UNICODE` | `COLLATE UNICODE` | Collation | Lowercase without `locale-icu`; UCA `und` with `locale-icu` | `--features locale-icu` |
| `UTF8MB4_*` / `LATIN1_*` / `ASCII_*` | `COLLATE utf8mb4_general_ci` | Collation alias | Maps `_BIN`/`_CS` to `BINARY`, `_CI` to `NOCASE` | None |
| `CollationRegistry` | `engine.register_collation(name, fn)` | Custom / ICU4X | None | `--features locale-icu` |

## Concise Examples

```sql
SELECT
    UPPER(TRIM(name)) AS clean_name,
    JSON_UNQUOTE(payload->'role') AS role,
    VEC_COSINE(embedding, VEC_FROMTEXT('[0.1, 0.2, 0.3, 0.4]')) AS sim,
    BM25_MATCH(body, 'acid mvcc') AS score,
    SUM(amount) OVER (
        PARTITION BY tenant_id
        ORDER BY created_at
        ROWS BETWEEN 2 PRECEDING AND CURRENT ROW
    ) AS rolling_total
FROM items
WHERE payload @> '{"active":true}'
  AND LOWER(name) LIKE 'alpha%';
```

Enabling full ICU4X locale collation in Cargo:

```toml
[dependencies]
dinkydb-exec = { version = "0.1", features = ["locale-icu"] }
```

## Item Reference

### `ABS`
Returns the absolute value of `INT`, `FLOAT`, or `DECIMAL`, returning an error on signed integer overflow.

### `BM25_MATCH`
Scores text relevance for a query string against a text value using BM25 tokenization (stopwords stripped, `k1=1.2`, `b=0.75`, fixed `avgdl=20.0`, no IDF term). MySQL-style `MATCH(col) AGAINST(query [IN NATURAL LANGUAGE MODE | IN BOOLEAN MODE])` lowers to `bm25_match(col, query)` in `parser.rs`.

### `CEIL`
Returns the smallest integer value not less than the `INT` or `FLOAT` argument. Rejects `DECIMAL` with a `TypeError`.

### `CEILING`
Alias of `CEIL`.

### `CHAR_LENGTH`
Alias of `LENGTH`, returning UTF-8 character count for `TEXT`.

### `CHARACTER_LENGTH`
Alias of `LENGTH`, returning UTF-8 character count for `TEXT`.

### `COALESCE`
Returns the first non-`NULL` argument from left to right, or `NULL` if all arguments are `NULL`.

### `CONCAT`
Concatenates one or more values into `TEXT`, returning `NULL` if any argument is `NULL`.

### `CRC32`
Computes the CRC-32 checksum of the input value.

### `CURDATE`
Returns the current UTC date formatted as `YYYY-MM-DD`.

### `CURRENT_DATE`
Alias of `CURDATE`.

### `CURRENT_TIMESTAMP`
Alias of `NOW`, returning the current UTC Unix timestamp in seconds.

### `DATE`
Extracts the UTC date string (`YYYY-MM-DD`) from a timestamp or date value.

### `DATE_ADD`
Adds a time interval (seconds or internal `__INTERVAL_MONTHS` month/year marker) to a timestamp value. In `parser.rs`, `expr+INTERVAL qty UNIT` lowers to `DATE_ADD`.

### `DATE_FORMAT`
Formats a timestamp using format specifiers.

### `DATE_SUB`
Subtracts a time interval (seconds or internal `__INTERVAL_MONTHS` month/year marker) from a timestamp value. In `parser.rs`, `expr-INTERVAL qty UNIT` lowers to `DATE_SUB`.

### `DATEDIFF`
Returns the integer day difference between two date or timestamp values.

### `DAY`
Extracts the day of month (`1..=31`) from a date or timestamp value.

### `DAYOFMONTH`
Alias of `DAY`.

### `DAYOFWEEK`
Extracts the day-of-week index from a date or timestamp value.

### `FIELD`
Returns the 1-based position of the first argument in the remaining argument list, or `0` if not found or `NULL`.

### `FIND_IN_SET`
Returns the 1-based position of `needle` inside a comma-separated string, or `0` if absent.

### `FLOOR`
Returns the largest integer value not greater than the `INT` or `FLOAT` argument. Rejects `DECIMAL` with a `TypeError`.

### `FROM_UNIXTIME`
Converts a Unix timestamp in seconds to a formatted UTC timestamp value.

### `GREATEST`
Returns the largest argument using SQL comparison ordering, or `NULL` if any argument is `NULL`.

### `HEX`
Encodes an integer, blob, or text value as uppercase hexadecimal `TEXT`.

### `HOUR`
Extracts the hour (`0..=23`) from a timestamp value.

### `IF`
Evaluates `then_val` when `cond` is truthy, otherwise evaluates `else_val`. Short-circuits the untaken branch.

### `IFNULL`
Alias of `COALESCE` in `expr.rs`.

### `INSTR`
Returns the 1-based character position of `needle` inside `haystack`, or `0` if not found.

### `JSON_CONTAINS`
Returns whether the JSON document contains the candidate JSON value.

### `JSON_EXTRACT`
Extracts a value from a `JSONB` or JSON `TEXT` value at the given JSON path.

### `JSON_UNQUOTE`
Removes surrounding JSON quotes from a JSON string value.

### `JSON_VALID`
Returns whether the argument is valid JSON.

### `LEAST`
Returns the smallest argument using SQL comparison ordering, or `NULL` if any argument is `NULL`.

### `LEFT`
Returns the first `n` characters of a string.

### `LENGTH`
Returns character count for `TEXT` and byte length for `BLOB`.

### `LOCATE`
Returns the 1-based character position of `needle` in `haystack`, optionally starting at `pos`.

### `LOWER`
Converts `TEXT` to lowercase.

### `LPAD`
Left-pads a string to `len` characters using repeating `pad` characters; truncates if already longer.

### `MD5`
Returns the MD5 hex digest of the argument.

### `MINUTE`
Extracts the minute (`0..=59`) from a timestamp value.

### `MONTH`
Extracts the month (`1..=12`) from a date or timestamp value.

### `NOW`
Returns the current UTC Unix timestamp as `Value::Timestamp`.

### `NULLIF`
Returns `NULL` when both arguments compare equal; otherwise returns the first argument.

### `OCTET_LENGTH`
Returns byte length for `TEXT`, `BLOB`, or stringified values.

### `REPLACE`
Replaces all occurrences of `from` with `to` in `s`.

### `RIGHT`
Returns the last `n` characters of a string.

### `ROUND`
Rounds `DECIMAL` (clamping negative `digits` to `0`, up to `MAX_DECIMAL_SCALE` = `28`) or `FLOAT` (rounding to powers of 10 for negative `digits`) to `digits` decimal places.

### `RPAD`
Right-pads a string to `len` characters using repeating `pad` characters; truncates if already longer.

### `SECOND`
Extracts the second (`0..=59`) from a timestamp value.

### `SUBSTR`
Returns a 1-based character substring of length `len` (or to the end of the string when omitted).

### `SUBSTRING`
Alias of `SUBSTR`.

### `SUBSTRING_INDEX`
Returns the substring before the `count`-th occurrence of `delim` (or after when `count` is negative).

### `TIMESTAMPADD`
Adds `n` units (`unit`) to a timestamp value.

### `TIMESTAMPDIFF`
Returns the difference between two timestamps expressed in `unit`.

### `TRIM`
Removes leading and trailing whitespace from `TEXT`. Accepts strictly 1 argument; `TRIM(LEADING|TRAILING|BOTH ch FROM s)` is not supported.

### `TYPEOF`
Returns the lowercase runtime type name of a value (e.g. `int`, `text`, `null`).

### `UNHEX`
Decodes hexadecimal `TEXT` into a `BLOB`, left-padding odd-length input with `0` and returning `NULL` on invalid hex digits.

### `UNIX_TIMESTAMP`
Returns the current Unix timestamp in seconds when called with 0 arguments, or converts the argument to Unix seconds.

### `UPPER`
Converts `TEXT` to uppercase.

### `UTC_DATE`
Alias of `CURDATE`.

### `UTC_TIMESTAMP`
Alias of `NOW`.

### `VEC_COSINE`
Computes cosine similarity between two `VECTOR` values.

### `VEC_DIMS`
Returns the element dimension count of a `VECTOR` blob.

### `VEC_DISTANCE_COSINE`
Computes cosine distance (`1.0` minus cosine similarity) between two `VECTOR` values.

### `VEC_DOT`
Computes the dot product of two `VECTOR` values.

### `VEC_FROMTEXT`
Parses a JSON-style float array string (e.g. `'[0.1, 0.2]'`) into a packed `VECTOR` blob.

### `VEC_L2`
Computes Euclidean (`L2`) distance between two `VECTOR` values.

### `VEC_L2_SQ`
Computes squared Euclidean (`L2^2`) distance between two `VECTOR` values.

### `YEAR`
Extracts the 4-digit year from a date or timestamp value.

### `COUNT`
Counts rows (`COUNT(*)`) or non-`NULL` values (`COUNT([DISTINCT] expr)`), as an aggregate or window function. `DISTINCT` is ignored in windowed evaluation (`compute_slice_agg`).

### `SUM`
Sums numeric values (`SUM([DISTINCT] expr)`), as an aggregate or window function. `DISTINCT` is ignored in windowed evaluation.

### `AVG`
Computes the arithmetic mean of numeric values (`AVG([DISTINCT] expr)`), as an aggregate or window function. `DISTINCT` is ignored in windowed evaluation.

### `MIN`
Returns the minimum non-`NULL` value, as an aggregate or window function. `DISTINCT` is accepted by the parser and ignored.

### `MAX`
Returns the maximum non-`NULL` value, as an aggregate or window function. `DISTINCT` is accepted by the parser and ignored.

### `GROUP_CONCAT`
Concatenates non-`NULL` values in a group with optional `DISTINCT` and an optional literal separator (defaults to `","`). `parser.rs` accepts both `GROUP_CONCAT(x, sep)` and MySQL `GROUP_CONCAT([DISTINCT] x SEPARATOR 'sep')`. `GROUP_CONCAT` is not window-callable (`OVER (...)` returns `Unsupported`) and does not support `ORDER BY` inside the call.

### `ROW_NUMBER`
Assigns a unique sequential 1-based integer within each window partition.

### `RANK`
Assigns 1-based rank with gaps for peer ties inside a window partition.

### `DENSE_RANK`
Assigns 1-based rank without gaps for peer ties inside a window partition.

### `NTILE`
Distributes partition rows into `n` buckets numbered `1..=n`.

### `PERCENT_RANK`
Computes `(rank-1) / (partition_size-1)` within a window partition (`0.0` for single-row partitions).

### `CUME_DIST`
Computes the fraction of partition rows less than or equal to the current row's peer group.

### `FIRST_VALUE`
Returns the first value in the active window frame.

### `LAST_VALUE`
Returns the last value in the active window frame.

### `NTH_VALUE`
Returns the 1-based `n`-th value in the active window frame, or `NULL` if out of range.

### `LAG`
Returns the value from `offset` rows before the current row (default `1`), or `default` (`NULL`) if out of bounds.

### `LEAD`
Returns the value from `offset` rows after the current row (default `1`), or `default` (`NULL`) if out of bounds.

### `ROWS|RANGE|GROUPS`
Defines the window frame using units `ROWS`, `RANGE`, or `GROUPS` and bounds `UNBOUNDED PRECEDING`, `<n> PRECEDING`, `CURRENT ROW`, `<n> FOLLOWING`, or `UNBOUNDED FOLLOWING`. Without an explicit frame, ordered windows default to `RANGE BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW` (peer group end) and unordered windows cover the full partition.

### `OR` / `AND` / `NOT`
Three-valued SQL boolean logic operators (`BinaryOp::Or`, `BinaryOp::And`, `UnaryOp::Not`).

### `=` / `!=` / `<` / `<=` / `>` / `>=`
Standard comparison operators (`BinaryOp::Eq`, `NotEq`, `Lt`, `LtEq`, `Gt`, `GtEq`).

### `+` / `-` / `*` / `/` / `%`
Arithmetic binary operators (`Add`, `Sub`, `Mul`, `Div`, `Mod`) and unary sign operators (`UnaryOp::Neg`, `UnaryOp::Pos`).

### `||`
String concatenation operator (`BinaryOp::Concat`).

### `->` / `->>` / `@>`
JSONB operators for member/path lookup (`BinaryOp::JsonGet`), unquoted text extraction (`BinaryOp::JsonGetText`), and JSON containment (`BinaryOp::JsonContains`).

### `LIKE`
Linear-time `O(n * m)` pattern matcher supporting `%` (0 or more chars) and `_` (1 char) with SIMD ASCII fast paths. Case-sensitive and ignores `COLLATE` (`eval_expr_row_collated` does not pass collation to `sql_like_match`). `ESCAPE` and `ILIKE` are not supported.

### `BINARY`
Byte/code-point order string collation.

### `NOCASE`
Case-insensitive ASCII/Unicode lowercase folding collation. Supports B+Tree secondary index key normalization.

### `RTRIM`
Compares strings ignoring trailing ASCII space (`' '`) characters. Supports B+Tree secondary index key normalization.

### `UNICODE`
Uses lowercase Unicode comparison without `locale-icu`, and full ICU4X UCA root (`und`) collation when compiled with `--features locale-icu`.

### `UTF8MB4_*` / `LATIN1_*` / `ASCII_*`
Charset-prefixed collation aliases (`UTF8MB4_*`, `UTF8MB3_*`, `UTF8_*`, `LATIN1_*`, `ASCII_*`). Suffixes `_BIN` and `_CS` map to `BINARY`; suffix `_CI` maps to `NOCASE`.

### `CollationRegistry`
Thread-safe registry accepting custom comparators via `QueryEngine::register_collation(name, cmp)` and caching compiled ICU4X BCP-47 collators when `--features locale-icu` is enabled.

## Security, Performance, and Operational Notes

- `sql_like_match` runs in guaranteed `O(n * m)` time with zero exponential backtracking, protecting against ReDoS-style wildcard queries.
- Built-in collations take a lock-free, zero-allocation fast path whenever no custom collator is registered.
- Under `--features locale-icu`, `UNICODE` skips secondary B+Tree prefix normalization so full UCA ordering is never corrupted by index pushdown.
- `__INTERVAL_MONTHS` is an internal parser sentinel emitted for `DATE_ADD` / `DATE_SUB` month/year intervals, not a user-facing SQL function.
- `LAST_INSERT_ID()` is rewritten inside `engine.rs` within any `SELECT` query (including queries with `FROM`, CTEs, or subqueries) to the engine's last insert ID literal.
- `VALUES(col)` inside `ON DUPLICATE KEY UPDATE` is rewritten by `parser.rs` to `excluded.col`.
- `MATCH(col) AGAINST(query [IN NATURAL LANGUAGE MODE | IN BOOLEAN MODE])` is lowered by `parser.rs` to `bm25_match(col, query)`.

## Live Diagnostics and Introspection

- Use `SHOW COLLATION` over the `dinkydb-server` wire protocol to confirm the default advertised collation (`utf8mb4_general_ci`).
- Use `EXPLAIN <query>` to verify whether collation normalization enables a secondary B+Tree index scan.

## Compatibility Deltas and See Also

- `ILIKE` and `LIKE ... ESCAPE` are not implemented in `dinkydb-sql` or `dinkydb-exec`, and `LIKE` ignores `COLLATE`; use `LOWER(col) LIKE LOWER('pat')` for case-insensitive matching.
- `IFNULL` accepts 1 or more arguments as an alias of `COALESCE` rather than strictly 2.
- `GROUP_CONCAT` supports both `GROUP_CONCAT(x, sep)` and `GROUP_CONCAT([DISTINCT] x SEPARATOR 'sep')`, but is not window-callable and omits inner `ORDER BY`.
- `CEIL`/`CEILING` and `FLOOR` reject `DECIMAL`; `ROUND` clamps negative `DECIMAL` `digits` to `0`.
- Window functions total 16 callable names (11 dedicated functions plus `COUNT`, `SUM`, `AVG`, `MIN`, `MAX`). `DISTINCT` is supported on `COUNT`/`SUM`/`AVG`/`GROUP_CONCAT` aggregates and ignored on `MIN`/`MAX` and windowed aggregates.
- See also: [sql-ddl-dml.md](sql-ddl-dml.md), [sql-pragmas-settings.md](sql-pragmas-settings.md), [README.md](../../README.md).
