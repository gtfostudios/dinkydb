# Scalar Functions

`dinkydb` provides 71 user-facing scalar function names (including aliases) dispatched case-insensitively in `crates/dinkydb-exec/src/expr.rs` (`eval_scalar_function`) and `crates/dinkydb-exec/src/multimodal.rs`, plus three parser/engine rewrites (`LAST_INSERT_ID()`, `VALUES(col)`, and `MATCH ... AGAINST`). This page documents every numeric, string, date/time, conditional, type, encoding, and checksum function, and summarizes the JSONB, vector, and BM25 functions covered in detail on [[Native SQL Extensions|SQL-Native-Extensions]].

## Common Examples

Normalize text fields and extract structured substrings:

```sql
SELECT
  id,
  LOWER(TRIM(email)) AS normalized_email,
  SUBSTRING_INDEX(email, '@', -1) AS domain,
  LPAD(CAST(id AS TEXT), 6, '0') AS code
FROM users;
```

Shift timestamps, measure date differences, and format UTC output:

```sql
SELECT
  id,
  DATE_FORMAT(created_at, '%Y-%m-%d %H:%i:%s') AS formatted_utc,
  DATEDIFF(CURRENT_TIMESTAMP, created_at) AS age_days,
  TIMESTAMPADD(DAY, 30, created_at) AS expires_at
FROM sessions
WHERE created_at >= DATE_SUB(NOW(), INTERVAL 7 DAY);
```

Handle `NULL` fallbacks, short-circuit branching, and checksums:

```sql
SELECT
  id,
  COALESCE(display_name, username, 'anonymous') AS label,
  IF(active, balance, 0) AS active_balance,
  NULLIF(retry_count, 0) AS nonzero_retries,
  MD5(email) AS email_hash,
  CRC32(CAST(id AS TEXT)) AS bucket
FROM accounts;
```

Inspect runtime types and convert hex payloads:

```sql
SELECT
  TYPEOF(payload) AS payload_type,
  HEX(raw_key) AS key_hex,
  LENGTH(UNHEX('ABC')) AS decoded_bytes
FROM items;
```

## Evaluation and NULL Rules

Function names are matched case-insensitively (`lower(...)` and `LOWER(...)` are identical). `LEFT`, `RIGHT`, `IF`, and `VALUES` are specially permitted in function call position despite being lexer keywords.

Most scalar functions propagate `NULL`: if a required argument is `NULL`, the result is `NULL`. Notable exceptions are `COALESCE`, `IFNULL`, `IF`, `NULLIF`, `FIELD`, and `TYPEOF`.

`CONCAT(a, ...)` matches MySQL semantics and returns `NULL` if any argument is `NULL`. `GREATEST` and `LEAST` also return `NULL` if any argument is `NULL`.

`IF(cond, then_val, else_val)` short-circuits and evaluates only the selected branch. This makes expressions like `IF(d = 0, 0, n / d)` safe from division by zero.

## Numeric and Math Functions (5)

| Function | Signature | Return Type | Default / NULL Behavior | Notes and Aliases |
| :--- | :--- | :--- | :--- | :--- |
| `ABS` | `ABS(x)` | `INT`, `FLOAT`, or `DECIMAL` | `NULL` on `NULL` | Checked overflow on `INT` (`i64::MIN`) and `DECIMAL`. |
| `ROUND` | `ROUND(x [, digits])` | `FLOAT` or `DECIMAL` | Default `digits = 0`; `NULL` on `NULL` | For `DECIMAL`, negative `digits` clamp to `0` (`digits.clamp(0, 28)`). For `FLOAT`, negative `digits` round to powers of 10. |
| `CEIL` | `CEIL(x)` | `INT` or `FLOAT` | `NULL` on `NULL` | Accepts `INT` and `FLOAT` only. Rejects `DECIMAL` with `TypeError`. |
| `CEILING` | `CEILING(x)` | `INT` or `FLOAT` | `NULL` on `NULL` | Alias for `CEIL`. Rejects `DECIMAL`. |
| `FLOOR` | `FLOOR(x)` | `INT` or `FLOAT` | `NULL` on `NULL` | Accepts `INT` and `FLOAT` only. Rejects `DECIMAL` with `TypeError`. |

## String Functions (19)

| Function | Signature | Return Type | Default / NULL Behavior | Notes and Aliases |
| :--- | :--- | :--- | :--- | :--- |
| `LOWER` | `LOWER(s)` | `TEXT` | `NULL` on `NULL` | Requires `TEXT` operand. |
| `UPPER` | `UPPER(s)` | `TEXT` | `NULL` on `NULL` | Requires `TEXT` operand. |
| `LENGTH` | `LENGTH(x)` | `INT` | `NULL` on `NULL` | Character count for `TEXT`, byte length for `BLOB`, stringified character count otherwise. |
| `CHAR_LENGTH` | `CHAR_LENGTH(x)` | `INT` | `NULL` on `NULL` | Alias for `LENGTH`. |
| `CHARACTER_LENGTH` | `CHARACTER_LENGTH(x)` | `INT` | `NULL` on `NULL` | Alias for `LENGTH`. |
| `OCTET_LENGTH` | `OCTET_LENGTH(x)` | `INT` | `NULL` on `NULL` | UTF-8 byte length (matches `BLOB` byte length). |
| `TRIM` | `TRIM(s)` | `TEXT` | `NULL` on `NULL` | Strictly 1 argument; trims whitespace only. `LEADING`/`TRAILING`/`BOTH ... FROM` and `LTRIM`/`RTRIM`/`BTRIM` are not supported. |
| `SUBSTR` | `SUBSTR(s, start [, len])` | `TEXT` | `NULL` on `NULL` | 1-based `start`. `start <= 1` clamps to offset `0`. Negative `len` clamps to `0`. |
| `SUBSTRING` | `SUBSTRING(s, start [, len])` | `TEXT` | `NULL` on `NULL` | Alias for `SUBSTR`. `SUBSTRING(s FROM i FOR n)` syntax is not supported. |
| `SUBSTRING_INDEX` | `SUBSTRING_INDEX(s, delim, count)` | `TEXT` | `NULL` on `NULL` | Positive `count` returns text before the Nth delimiter; negative `count` returns text after the Nth delimiter from the right. |
| `CONCAT` | `CONCAT(a, ...)` | `TEXT` | `NULL` if any arg is `NULL` | Accepts 1 or more arguments (MySQL `NULL` propagation rule). |
| `REPLACE` | `REPLACE(s, from, to)` | `TEXT` | `NULL` on `NULL` | Requires 3 `TEXT` arguments. |
| `LEFT` | `LEFT(s, n)` | `TEXT` | `NULL` on `NULL` | Returns the first `n` characters. |
| `RIGHT` | `RIGHT(s, n)` | `TEXT` | `NULL` on `NULL` | Returns the last `n` characters. |
| `LOCATE` | `LOCATE(needle, hay [, pos])` | `INT` | `NULL` on `NULL`; `0` if absent | 1-based character index. Optional 1-based starting position `pos`. |
| `INSTR` | `INSTR(hay, needle)` | `INT` | `NULL` on `NULL`; `0` if absent | 1-based character index. Argument order is swapped relative to `LOCATE`. |
| `LPAD` | `LPAD(s, len, pad)` | `TEXT` | `NULL` on `NULL` or negative `len` | Truncates `s` if longer than `len`. |
| `RPAD` | `RPAD(s, len, pad)` | `TEXT` | `NULL` on `NULL` or negative `len` | Truncates `s` if longer than `len`. |
| `FIND_IN_SET` | `FIND_IN_SET(needle, csv)` | `INT` | `NULL` on `NULL`; `0` if absent | 1-based position in a comma-separated string. |

## Date and Time Functions (23)

All timestamps in `dinkydb` are UTC Unix seconds.

| Function | Signature | Return Type | Default / NULL Behavior | Notes and Aliases |
| :--- | :--- | :--- | :--- | :--- |
| `NOW` | `NOW()` | `TIMESTAMP` | Never `NULL` | Current UTC Unix timestamp in seconds. |
| `UTC_TIMESTAMP` | `UTC_TIMESTAMP()` | `TIMESTAMP` | Never `NULL` | Alias for `NOW`. |
| `CURRENT_TIMESTAMP` | `CURRENT_TIMESTAMP()` or `CURRENT_TIMESTAMP` | `TIMESTAMP` | Never `NULL` | Alias for `NOW`. Bare identifier without parentheses is lowered automatically. |
| `CURDATE` | `CURDATE()` | `TEXT` | Never `NULL` | Current UTC date as `YYYY-MM-DD`. |
| `CURRENT_DATE` | `CURRENT_DATE()` | `TEXT` | Never `NULL` | Alias for `CURDATE`. |
| `UTC_DATE` | `UTC_DATE()` | `TEXT` | Never `NULL` | Alias for `CURDATE`. |
| `DATE` | `DATE(dt)` | `TEXT` | `NULL` on `NULL` | Formats `dt` as UTC `YYYY-MM-DD`. |
| `YEAR` | `YEAR(dt)` | `INT` | `NULL` on `NULL` | 4-digit UTC year. |
| `MONTH` | `MONTH(dt)` | `INT` | `NULL` on `NULL` | Month number `1..12`. |
| `DAY` | `DAY(dt)` | `INT` | `NULL` on `NULL` | Day of month `1..31`. |
| `DAYOFMONTH` | `DAYOFMONTH(dt)` | `INT` | `NULL` on `NULL` | Alias for `DAY`. |
| `HOUR` | `HOUR(dt)` | `INT` | `NULL` on `NULL` | UTC hour `0..23`. |
| `MINUTE` | `MINUTE(dt)` | `INT` | `NULL` on `NULL` | UTC minute `0..59`. |
| `SECOND` | `SECOND(dt)` | `INT` | `NULL` on `NULL` | UTC second `0..59`. |
| `DAYOFWEEK` | `DAYOFWEEK(dt)` | `INT` | `NULL` on `NULL` | MySQL convention: `1` = Sunday through `7` = Saturday. |
| `UNIX_TIMESTAMP` | `UNIX_TIMESTAMP([dt])` | `INT` | 0 args returns current time; `NULL` on `NULL` | Accepts `TIMESTAMP`, `INT`, `FLOAT`, or ISO-8601 `TEXT`. |
| `FROM_UNIXTIME` | `FROM_UNIXTIME(secs)` | `TEXT` | `NULL` on `NULL` | Formats Unix seconds as UTC `YYYY-MM-DD HH:MM:SS`. |
| `DATE_ADD` | `DATE_ADD(dt, delta)` | Same as `dt` (`TIMESTAMP`, `INT`, or `TEXT`) | `NULL` on `NULL` | Accepts integer seconds or `INTERVAL qty UNIT` (`SECOND[S]`, `MINUTE[S]`, `HOUR[S]`, `DAY[S]`, `WEEK[S]`, `MONTH[S]`, `YEAR[S]`). `MONTH`/`YEAR` emit internal `__INTERVAL_MONTHS`. |
| `DATE_SUB` | `DATE_SUB(dt, delta)` | Same as `dt` (`TIMESTAMP`, `INT`, or `TEXT`) | `NULL` on `NULL` | Same units and behavior as `DATE_ADD`. |
| `DATEDIFF` | `DATEDIFF(dt1, dt2)` | `INT` | `NULL` on `NULL` | Returns `civil_days(dt1)` minus `civil_days(dt2)`. |
| `TIMESTAMPDIFF` | `TIMESTAMPDIFF(unit, start, end)` | `INT` | `NULL` on `NULL` | `unit` is a bare identifier or string: `MICROSECOND[S]`, `SECOND[S]`, `MINUTE[S]`, `HOUR[S]`, `DAY[S]`, `WEEK[S]`, `MONTH[S]`, `YEAR[S]`. |
| `TIMESTAMPADD` | `TIMESTAMPADD(unit, delta, dt)` | Same as `dt` | `NULL` on `NULL` | Same units as `TIMESTAMPDIFF` except no `MICROSECOND`. |
| `DATE_FORMAT` | `DATE_FORMAT(dt, fmt)` | `TEXT` | `NULL` on `NULL` | Supported specifiers: `%Y %y %m %c %M %b %d %e %H %k %h %I %l %i %s %S %p %T %r %W %a %w %%`. |

## Conditional and Type Functions (8)

| Function | Signature | Return Type | Default / NULL Behavior | Notes and Aliases |
| :--- | :--- | :--- | :--- | :--- |
| `COALESCE` | `COALESCE(a, ...)` | Type of first non-`NULL` | `NULL` if all args are `NULL` | Accepts 1 or more arguments. |
| `IFNULL` | `IFNULL(a, ...)` | Type of first non-`NULL` | `NULL` if all args are `NULL` | Alias for `COALESCE`; accepts 1 or more arguments (unlike MySQL/SQLite strict 2-arg `IFNULL`). |
| `NULLIF` | `NULLIF(a, b)` | Type of `a` or `NULL` | Returns `NULL` when `a = b`, else `a` | Standard SQL nullification helper. |
| `IF` | `IF(cond, then_val, else_val)` | Type of chosen branch | `NULL` cond takes `else_val` | Short-circuits: only the chosen branch is evaluated. |
| `FIELD` | `FIELD(val, v1, v2, ...)` | `INT` | `0` if `val` is `NULL` or absent | Returns 1-based index of the first matching value. |
| `GREATEST` | `GREATEST(a, ...)` | Max arg type | `NULL` if any arg is `NULL` | Compares values across 1 or more arguments. |
| `LEAST` | `LEAST(a, ...)` | Min arg type | `NULL` if any arg is `NULL` | Compares values across 1 or more arguments. |
| `TYPEOF` | `TYPEOF(x)` | `TEXT` | Returns `'null'` for `NULL` | Lowercase names: `null`, `bool`, `int`, `float`, `decimal`, `text`, `blob`, `timestamp`, `uuid`, `ip`. |

## Encoding and Checksum Functions (4)

| Function | Signature | Return Type | Default / NULL Behavior | Notes and Aliases |
| :--- | :--- | :--- | :--- | :--- |
| `MD5` | `MD5(x)` | `TEXT` | `NULL` on `NULL` | 32-character lowercase hex digest (RFC 1321). |
| `CRC32` | `CRC32(x)` | `INT` | `NULL` on `NULL` | Unsigned IEEE 802.3 CRC-32 widened to `i64`. |
| `HEX` | `HEX(x)` | `TEXT` | `NULL` on `NULL` | Uppercase hex string. `INT` values are formatted as unsigned 64-bit (`u64`) hex. |
| `UNHEX` | `UNHEX(s)` | `BLOB` | `NULL` on `NULL` or invalid hex | Odd-length hex strings are left-padded with `'0'` (e.g. `'ABC'` becomes `'0ABC'`). |

## Native Extension Scalar Functions (12)

These 12 functions are part of the 71 scalar names in `dinkydb-exec` and are documented in full on [[Native SQL Extensions|SQL-Native-Extensions]]:

- JSONB (4): `JSON_EXTRACT(doc, path)`, `JSON_UNQUOTE(val)`, `JSON_CONTAINS(doc, probe)`, `JSON_VALID(val)`
- Vector (7): `VEC_FROMTEXT(json_array_str)`, `VEC_DISTANCE_COSINE(a, b)`, `VEC_COSINE(a, b)`, `VEC_L2(a, b)`, `VEC_L2_SQ(a, b)`, `VEC_DOT(a, b)`, `VEC_DIMS(v)`
- Full-text BM25 (1): `BM25_MATCH(text, query)`

## Special Rewrites

Three function-like forms are handled outside `eval_scalar_function`:

- `LAST_INSERT_ID()` is rewritten inside any `SELECT` query (`crates/dinkydb-exec/src/engine.rs`) to the engine's last inserted ID literal, and is also handled as a wire-server session probe when no `FROM` clause is present.
- `VALUES(col)` is rewritten by the parser inside `ON DUPLICATE KEY UPDATE` to `excluded.col`.
- `MATCH(col) AGAINST(query [IN NATURAL LANGUAGE MODE | IN BOOLEAN MODE])` is lowered by the parser to `bm25_match(col, query)`.

## Edge Cases and Error Conditions

`CEIL`, `CEILING`, and `FLOOR` accept `INT` and `FLOAT` only. Passing a `DECIMAL` column or literal raises `ExecError::TypeError`; cast to `FLOAT` first or use `ROUND(x, 0)`.

`ROUND(x, digits)` clamps negative `digits` to `0` on `DECIMAL` values (`digits.clamp(0, 28)`), while `FLOAT` values honor negative digits by rounding to tens, hundreds, and higher powers of 10.

`IFNULL` accepts 1 or more arguments because it shares the `COALESCE` handler. Queries written for MySQL or SQLite that expect `IFNULL` to reject 1 or 3+ arguments will instead execute.

`UNHEX` does not fail on odd-length valid hex strings; it prepends `'0'`. Invalid hex characters return `NULL` instead of raising an error.

`ABS(i64::MIN)` raises an integer overflow error.

`TRIM` accepts exactly 1 argument. Passing trim characters or `LEADING`/`TRAILING`/`BOTH ... FROM` fails to parse or raises an argument-count error.

`CONCAT` returns `NULL` if any argument is `NULL`. Wrap nullable columns in `COALESCE(col, '')` when you want empty-string concatenation.

`DATE_ADD` and `DATE_SUB` use an internal sentinel function (`__INTERVAL_MONTHS`) when lowered from `INTERVAL n MONTH` or `INTERVAL n YEAR`. Do not call `__INTERVAL_MONTHS` directly in application SQL.

## Performance and Index Notes

Scalar functions wrapped around indexed columns (for example `LOWER(email) = 'a@b.com'`) prevent B+Tree range pushdown because `dinkydb` does not support expression indexes. Store normalized values or define the column and index with `COLLATE NOCASE` for equality and range scans.

`VEC_COSINE`, `VEC_DISTANCE_COSINE`, `VEC_L2`, and `VEC_L2_SQ` push down to `VamanaIndex` graphs when paired with `ORDER BY ... LIMIT k` on a non-partial `vamana` index. `VEC_DOT` uses SIMD `dot_f32` per row and is not pushed down. `BM25_MATCH` pushes down to non-partial `bm25` indexes.

## Dialect Differences

| Behavior | `dinkydb` | MySQL 8.4/9.x | SQLite 3 | PostgreSQL 17/18 |
| :--- | :--- | :--- | :--- | :--- |
| `IFNULL` arity | 1+ args (alias for `COALESCE`) | Strictly 2 args | Strictly 2 args | Not supported (use `COALESCE`) |
| `CEIL` / `FLOOR` on `DECIMAL` | Raises `TypeError` | Supported | N/A (dynamic REAL/INT) | Supported (`numeric`) |
| `ROUND` negative digits on `DECIMAL` | Clamped to `0` | Rounds to powers of 10 | Rounds to powers of 10 (float) | Rounds to powers of 10 (`numeric`) |
| `TRIM` | 1 arg, whitespace only | Supports `LEADING`/`TRAILING`/`BOTH` | Optional chars 2nd arg | Supports `LEADING`/`TRAILING`/`BOTH` |
| `CONCAT` with `NULL` | Returns `NULL` | Returns `NULL` | Ignores `NULL` (SQLite 3.44+) | Ignores `NULL` |
| `UNHEX` odd length | Left-pads with `'0'` | Left-pads with `'0'` | N/A (`unhex` returns `NULL` on invalid) | N/A (`decode(..., 'hex')`) |
| `DATE_FORMAT` / `strftime` | MySQL `DATE_FORMAT` | `DATE_FORMAT` | `strftime` | `to_char` |
| `MD5` / `CRC32` | Built-in | Built-in | Not built-in | `md5` built-in; no `crc32` |
| Missing common math/hash functions | No `SHA1`, `SHA2`, `RAND`, `POW`, `SQRT`, `MOD`, `TRUNCATE`, `SIGN`, `UUID()` | Built-in | Math subset when compiled with `-DSQLITE_ENABLE_MATH_FUNCTIONS` | `pow`, `sqrt`, `mod`, `trunc`, `sign`, `random`, `gen_random_uuid` |

## See Also

- [[SQL Expressions and Operators|SQL-Expressions-and-Operators]]
- [[Aggregate and Window Functions|SQL-Aggregate-and-Window-Functions]]
- [[Native SQL Extensions|SQL-Native-Extensions]]
- [[SQL Dialect Compatibility Matrix|SQL-Dialect-Compatibility-Matrix]]
- [sql-functions.md](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/sql-functions.md)
