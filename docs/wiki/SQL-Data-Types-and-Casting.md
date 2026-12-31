# SQL Data Types and Casting

This page documents all 11 canonical `DataType` variants in `dinkydb-sql`, the 27 dialect aliases accepted during DDL parsing, the difference between default non-`STRICT` coercion and `STRICT` tables, and `CAST(expr AS type)` rules implemented in `crates/dinkydb-exec/src/expr.rs`.

## Common Examples

Create a table using canonical types including exact `DECIMAL(12, 2)`, `UUID`, `IP`, `JSONB`, and fixed-dimension `VECTOR(3)`:
```sql
CREATE TABLE events (
  id UUID PRIMARY KEY,
  tenant_id INT NOT NULL,
  client_ip IP,
  amount DECIMAL(12, 2) NOT NULL DEFAULT 0.00,
  occurred_at TIMESTAMP NOT NULL,
  payload JSONB,
  embedding VECTOR(3)
) STRICT;
```

Insert typed values directly from text or via `VEC_FROMTEXT`, which packs a JSON array into little-endian `f32` bytes:
```sql
INSERT INTO events (id, tenant_id, client_ip, amount, occurred_at, payload, embedding)
VALUES (
  '550e8400-e29b-41d4-a716-446655440000',
  42,
  '192.0.2.10',
  19.95,
  '2026-04-01 12:30:00',
  '{"action":"purchase","sku":"pro"}',
  VEC_FROMTEXT('[0.1, 0.2, 0.3]')
);
```

MySQL and PostgreSQL-style aliases map automatically to canonical types, and `ENUM(...)` lowers to `TEXT` with a synthetic `CHECK` constraint:
```sql
CREATE TABLE users (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  email VARCHAR(255) NOT NULL UNIQUE,
  status ENUM('active', 'invited', 'disabled') NOT NULL DEFAULT 'active',
  score DOUBLE PRECISION,
  meta JSON
);
```

Use ANSI `CAST(expr AS type)` for explicit conversions (PostgreSQL `::` is not supported) and `TYPEOF(x)` to inspect the runtime tag:
```sql
SELECT
  CAST('42' AS INT) AS n,
  CAST(19.95 AS DECIMAL(10, 2)) AS price,
  CAST(1 AS BOOL) AS flag,
  TYPEOF(amount) AS amount_type
FROM events;
```

## Syntax

```sql
<data_type> := INT | INTEGER | TINYINT | SMALLINT | MEDIUMINT | BIGINT [ '(' <n> ')' ]
             | FLOAT | REAL | DOUBLE [ PRECISION ] [ '(' <p> [ ',' <s> ] ')' ]
             | ( DECIMAL | NUMERIC | DEC | FIXED ) [ '(' <p> [ ',' <s> ] ')' ]
             | ( TEXT | VARCHAR | CHAR | TINYTEXT | MEDIUMTEXT | LONGTEXT | NVARCHAR | NCHAR ) [ '(' <n> ')' ]
             | ENUM '(' <string_lit> ( ',' <string_lit> )* ')'
             | ( BLOB | TINYBLOB | MEDIUMBLOB | LONGBLOB | VARBINARY | BINARY ) [ '(' <n> ')' ]
             | BOOL | BOOLEAN
             | ( TIMESTAMP | DATETIME | DATE ) [ '(' <n> ')' ]
             | UUID
             | IP
             | JSONB | JSON
             | VECTOR '(' <positive_int> ')'

<cast_expr> := CAST '(' <expr> AS <data_type> ')'
```

Optional parenthesized lengths on `INT`, `FLOAT`, `TEXT`, `BLOB`, and `TIMESTAMP` families are parsed for compatibility with MySQL and PostgreSQL DDL and then ignored. `DECIMAL` and `VECTOR` actually enforce their parameters.

## Type Representation and Rules

### Canonical Data Types (11) and Aliases (27)

| Canonical Type | Runtime `Value` | Parameters and Bounds | Accepted Aliases |
| :--- | :--- | :--- | :--- |
| `INT` | `Value::Int(i64)` | Optional `(n)` ignored | `INTEGER`, `TINYINT`, `SMALLINT`, `MEDIUMINT`, `BIGINT` |
| `FLOAT` | `Value::Float(f64)` | Optional `(p)` or `(p, s)` ignored | `REAL`, `DOUBLE`, `DOUBLE PRECISION` |
| `DECIMAL(p, s)` | `Value::Decimal(i128, u8)` | `p` in `1..=38`, `s` in `0..=min(p, 28)`. No parens defaults to `DECIMAL(18, 4)`. `(p)` sets `s = 0`. | `NUMERIC`, `DEC`, `FIXED` |
| `TEXT` | `Value::Text(String)` | Optional `(n)` ignored | `VARCHAR`, `CHAR`, `TINYTEXT`, `MEDIUMTEXT`, `LONGTEXT`, `NVARCHAR`, `NCHAR`, `ENUM(...)` |
| `BLOB` | `Value::Blob(Vec<u8>)` | Optional `(n)` ignored | `TINYBLOB`, `MEDIUMBLOB`, `LONGBLOB`, `VARBINARY`, `BINARY` |
| `BOOL` | `Value::Bool(bool)` | No parens accepted | `BOOLEAN` |
| `TIMESTAMP` | `Value::Timestamp(i64)` | UTC Unix seconds; optional `(n)` ignored | `DATETIME`, `DATE` |
| `UUID` | `Value::Uuid([u8; 16])` | 16 raw bytes; no parens accepted | None |
| `IP` | `Value::Ip(IpAddr)` | IPv4 or IPv6; no parens accepted | None |
| `JSONB` | `Value::Blob` or `Value::Text` | No parens accepted | `JSON` |
| `VECTOR(N)` | `Value::Blob` (`N*4` LE `f32` bytes) | Required positive integer `N > 0` | None |

`ENUM('a', 'b', ...)` is not a distinct runtime type. The parser rewrites it to `TEXT` and attaches a synthetic `CHECK (col IN ('a', 'b', ...))` constraint to the column.

### Binary Format for `VECTOR(N)`

A `VECTOR(N)` column stores a packed IEEE 754 `f32` array in little-endian byte order with exact length `N * 4` bytes. For example, `VECTOR(384)` requires exactly `1536` bytes. Inserting a JSON string like `'[0.1, 0.2, 0.3]'` directly into a `VECTOR(N)` column fails type validation; wrap it with `VEC_FROMTEXT('[0.1, 0.2, 0.3]')` first.

### Unsupported Type Names

These type names are not recognized by the parser: `SERIAL`, `BIGSERIAL`, `BYTEA`, `JSONPATH`, `ARRAY`, `T[]`, `TIME`, `INTERVAL`, `GEOMETRY`, `POINT`, `BOX`, `INET`, `CIDR`, `MACADDR`, `SET(...)`, `BIT`, `YEAR`, `FLOAT4`, `FLOAT8`, `INT2`, `INT4`, `INT8`, and `NVARCHAR(MAX)`.

## Clauses and Options

### `STRICT` vs Default (Non-`STRICT`) Table Coercion

`CREATE TABLE ...` defaults to `strict = false`. Adding the `STRICT` table option sets `strict = true` and disables broad string/numeric coercions during writes (`coerce_for_column` in `crates/dinkydb-exec/src/engine.rs`).

| Conversion | Default (Non-`STRICT`) | `STRICT` Table | Exact Rule |
| :--- | :--- | :--- | :--- |
| `NULL` to any column | Allowed | Allowed | Stays `NULL` (subject to `NOT NULL`). |
| Exact runtime match | Allowed | Allowed | No conversion. |
| `INT` to `TIMESTAMP` | Coerced | Coerced | Interpreted as UTC Unix seconds. |
| `TEXT` to `TIMESTAMP` | Coerced | Coerced | ISO-8601 string or integer seconds string. |
| `TEXT` to `UUID` | Coerced | Coerced | 32 hex chars or 36 hyphenated chars. |
| `TEXT` to `IP` | Coerced | Coerced | Parsed as IPv4 or IPv6 via `IpAddr`. |
| `DECIMAL` to `DECIMAL(p, s)` | Rescaled | Rescaled | Checked against target precision `p` and scale `s`. |
| `JSONB` from `TEXT` or `BLOB` | Allowed | Allowed | Both runtime tags are accepted. |
| `VECTOR(N)` from `BLOB` | Exact `N*4` bytes | Exact `N*4` bytes | No auto-parse from JSON text. |
| `TEXT` to `INT` | Coerced | Rejected | Trimmed `i64` parse. |
| `BOOL` to `INT` | Coerced | Rejected | `false` to `0`, `true` to `1`. |
| `INT` to `FLOAT` | Coerced | Rejected | Cast to `f64`. |
| `TEXT` to `FLOAT` | Coerced | Rejected | Finite `f64` parse only (`NaN`/`Inf` rejected). |
| `INT` to `BOOL` | Coerced | Rejected | `0` is `false`, non-zero is `true`. |
| `TEXT` to `BOOL` | Coerced | Rejected | `true`/`1`/`t`/`yes` vs `false`/`0`/`f`/`no`. |
| `INT`/`FLOAT`/`BOOL`/`DECIMAL`/`TIMESTAMP` to `TEXT` | Coerced | Rejected | `BOOL` becomes `"1"`/`"0"`; `TIMESTAMP` becomes UTC `"YYYY-MM-DD HH:MM:SS"`. |
| `INT`/`FLOAT`/`TEXT` to `DECIMAL(p, s)` | Coerced | Rejected | Finite floats only; checked against `(p, s)`. |

Note that `validate_col_value` in `crates/dinkydb-sql/src/schema.rs` also allows `FLOAT <- INT`, `TIMESTAMP <- INT|TEXT`, and `DECIMAL <- INT|FLOAT|TEXT` directly when `strict = false`.

### `CAST(expr AS type)` Matrix

`eval_cast` in `crates/dinkydb-exec/src/expr.rs` implements explicit casting. `CAST(NULL AS <any>)` always returns `NULL`.

| Target Type | Accepted Source Types | Conversion Details |
| :--- | :--- | :--- |
| `INT` | `INT`, `FLOAT`, `DECIMAL`, `BOOL`, `TIMESTAMP`, `TEXT` | `FLOAT` truncates toward zero. `DECIMAL` rescales to scale `0` with range check. `BOOL` maps to `0`/`1`. `TEXT` trims and parses `i64`. |
| `FLOAT` | `FLOAT`, `INT`, `DECIMAL`, `BOOL`, `TEXT` | `BOOL` maps to `1.0`/`0.0`. `TEXT` trims and parses `f64`. |
| `DECIMAL(p, s)` | `DECIMAL`, `INT`, `BOOL`, `FLOAT`, `TEXT` | `FLOAT` must be finite. Enforces precision `p` and scale `s`. |
| `TEXT` | Any value | Uses `value_to_string`: `BLOB` becomes `0x...` hex, `BOOL` becomes `"true"`/`"false"`, `TIMESTAMP` becomes integer epoch string, `UUID` becomes lowercase hyphenated, `IP` uses standard Display formatting. |
| `BOOL` | `BOOL`, `INT`, `TEXT` | `INT` uses `!= 0`. `TEXT` matches `true`/`1`/`t`/`yes` or `false`/`0`/`f`/`no`. |
| `BLOB` | `BLOB`, `TEXT` | `TEXT` converts to raw UTF-8 bytes. |
| `TIMESTAMP` | `TIMESTAMP`, `INT`, `TEXT` | Accepts ISO-8601 or integer seconds string. |
| `UUID` | `UUID`, `TEXT` | 32 hex chars or 36 hyphenated chars. |
| `IP` | `IP`, `TEXT` | IPv4 or IPv6 text. |
| `JSONB` | Any value | `BLOB`/`TEXT` pass through; other types stringify via `value_to_string`. Does not validate JSON syntax. |
| `VECTOR(N)` | `BLOB` | Requires exact byte length `N * 4`. Use `VEC_FROMTEXT` for JSON arrays. |

## Behavior, NULLs, and Edge Cases

Column coercion and `CAST(... AS TEXT)` format `BOOL` and `TIMESTAMP` differently. On non-`STRICT` insert into a `TEXT` column, `BOOL` becomes `"1"`/`"0"` and `TIMESTAMP` becomes `"YYYY-MM-DD HH:MM:SS"`. With explicit `CAST(x AS TEXT)`, `BOOL` becomes `"true"`/`"false"` and `TIMESTAMP` becomes the integer Unix epoch string.

`CAST(expr AS JSONB)` does not parse or validate RFC 8259 syntax. To validate JSON content before storing or querying, call `JSON_VALID(expr)`.

`DECIMAL` scale is capped at `MAX_DECIMAL_SCALE = 28`, and precision must be in `1..=38` with `s <= p`. Writing a value that overflows the declared precision or scale fails with a type/range error.

`TYPEOF(x)` returns lowercase type tags: `null`, `bool`, `int`, `float`, `decimal`, `text`, `blob`, `timestamp`, `uuid`, and `ip`. Because `JSONB` and `VECTOR(N)` share `Value::Blob`/`Value::Text` at runtime, `TYPEOF` reports `blob` or `text` for them.

## Error Conditions

| Condition | Result / Error Class | Fix |
| :--- | :--- | :--- |
| `DECIMAL(0, 0)`, `DECIMAL(39, 2)`, or `DECIMAL(5, 6)` | Parse / schema error | Keep `p` in `1..=38` and `s` in `0..=min(p, 28)`. |
| `VECTOR()` or `VECTOR(0)` | Parse error | Specify a positive integer dimension, for example `VECTOR(384)`. |
| Inserting JSON text directly into `VECTOR(N)` | `SqlError::Type` | Wrap the text in `VEC_FROMTEXT('[...]')`. |
| Inserting wrong byte length `BLOB` into `VECTOR(N)` | `SqlError::Type` | Supply exactly `N * 4` little-endian `f32` bytes. |
| Inserting `'abc'` into `INT` on `STRICT` or non-`STRICT` | `SqlError::Type` | Pass a valid integer or numeric string. |
| Inserting `'123'` into `INT` on a `STRICT` table | `SqlError::Type` | Pass an integer literal or remove `STRICT` if implicit coercion is wanted. |
| PostgreSQL `expr::INT` syntax | Parse error | Use `CAST(expr AS INT)`. |
| `NaN` or `Infinity` coerced to `FLOAT` or `DECIMAL` | `SqlError::Type` | Supply a finite number. |

## Indexes and Performance

`INT`, `FLOAT`, `BOOL`, `TIMESTAMP`, `UUID`, and `IP` compare directly as compact fixed-width values inside B+Tree keys and PAX columnar segments.

`DECIMAL(p, s)` stores an exact 128-bit integer (`i128`) plus scale byte (`u8`) with no binary floating-point rounding drift.

`VECTOR(N)` stores contiguous `f32` bytes (`N * 4`) so SIMD dot/L2/cosine kernels and Vamana graphs can read slices directly without JSON parsing at query time.

`TEXT` column lengths (`VARCHAR(n)`, `CHAR(n)`) are ignored at runtime and do not truncate or pad values.

## Dialect Differences

| Behavior | `dinkydb` | MySQL 8.4/9.x | SQLite 3 | PostgreSQL 17/18 |
| :--- | :--- | :--- | :--- | :--- |
| Typing model | Static schema; opt-in `STRICT` disables broad coercions | Strict mode by default (`STRICT_TRANS_TABLES`) | Dynamic manifest typing; opt-in `STRICT` tables | Always strict |
| `DECIMAL` bounds | `p` 1..=38, `s` 0..=min(`p`, 28), default `(18, 4)` | `p` 1..=65, `s` 0..=30, default `(10, 0)` | No native decimal (`NUMERIC` affinity uses int/real) | Up to 131072 digits before decimal |
| `ENUM(...)` | Lowered to `TEXT` + `CHECK (col IN (...))` | Dedicated compact integer enum type | Not supported | Standalone `CREATE TYPE ... AS ENUM` |
| `UUID` and `IP` | Native `UUID` (16B) and `IP` (v4/v6) | No native type (use `BINARY(16)` / `VARCHAR`) | No native type | Native `uuid` and `inet`/`cidr` |
| `VECTOR(N)` | Native, LE `f32` bytes, `VEC_FROMTEXT`, Vamana index | MySQL 9.x only (`N <= 16383`, no keys, no `CAST`) | Extension only (`sqlite-vec`) | Extension only (`pgvector`) |
| Cast syntax | `CAST(expr AS type)` only | `CAST` and `CONVERT` | `CAST` only | `CAST` and `::` |
| `BOOL` to `TEXT` | Non-`STRICT` insert: `"1"`/`"0"`; `CAST`: `"true"`/`"false"` | `"1"`/`"0"` (`TINYINT(1)`) | `"1"`/`"0"` | `"true"`/`"false"` |

## See Also

- [[SQL Syntax and Lexical Rules|SQL-Syntax-and-Lexical-Rules]]
- [[DDL: Tables, Indexes, and Objects|SQL-DDL-Tables-Indexes-and-Objects]]
- [[Native SQL Extensions|SQL-Native-Extensions]]
- [[SQL Dialect Compatibility Matrix|SQL-Dialect-Compatibility-Matrix]]
- [sql-ddl-dml.md](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/sql-ddl-dml.md)
