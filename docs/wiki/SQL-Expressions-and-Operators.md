# Expressions and Operators

SQL expressions combine column references, literals, parameters, operators, subqueries, and function calls to compute values in `SELECT`, `WHERE`, `ON`, `HAVING`, `ORDER BY`, `SET`, `CHECK`, and `DEFAULT` clauses. Parsing uses a Pratt precedence parser in `crates/dinkydb-sql/src/parser.rs`, and runtime evaluation runs in `crates/dinkydb-exec/src/expr.rs` and `collation.rs`.

## Common Examples

Filter active rows with precedence, three-valued `NULL` checks, and `BETWEEN`:

```sql
SELECT id, email, balance
FROM users
WHERE deleted_at IS NULL
  AND status IN ('active', 'trial')
  AND balance BETWEEN 10.00 AND 500.00
  AND (role = 'admin' OR failed_logins < 3);
```

Compute net prices without spaced subtraction, concatenate labels, and classify rows with `CASE`:

```sql
SELECT
  id,
  name || ' (' || tier || ')' AS label,
  gross_price-discount AS net_price,
  CASE
    WHEN gross_price-discount <= 0 THEN 'free'
    WHEN gross_price-discount < 50 THEN 'low'
    ELSE 'standard'
  END AS price_band
FROM orders
WHERE CAST(external_id AS INT) > 100;
```

Query JSONB payloads, apply collation to equality, and run `LIKE` pattern matching:

```sql
SELECT
  id,
  payload->>'region' AS region,
  payload->'flags' AS flags
FROM events
WHERE payload @> '{"env":"prod"}'
  AND email COLLATE NOCASE = 'alice@example.com'
  AND LOWER(path) LIKE '/api/v1/%';
```

Use date interval arithmetic, `EXISTS`, and full-text `MATCH ... AGAINST` lowering:

```sql
SELECT id, title
FROM docs
WHERE created_at >= DATE_SUB(CURRENT_TIMESTAMP, INTERVAL 7 DAY)
  AND MATCH(body) AGAINST('snapshot isolation' IN NATURAL LANGUAGE MODE)
  AND EXISTS (
    SELECT 1 FROM users WHERE users.id = docs.owner_id
  );
```

## Syntax

```sql
<expr> ::=
    <literal>
  | <column_ref>
  | <param_ref>                                     -- ?, $1, ?1
  | (<expr>)
  | (<select_stmt>)                                 -- scalar subquery
  | <unary_op> <expr>                               -- +, `-`, NOT
  | <expr> <binary_op> <expr>
  | <expr> COLLATE <collation_name_or_string>
  | <expr> IS [NOT] NULL
  | <expr> [NOT] IN (<expr_list> | <select_stmt>)
  | <expr> [NOT] BETWEEN <low_expr> AND <high_expr>
  | <expr> [NOT] LIKE <pattern_expr>
  | [NOT] EXISTS (<select_stmt>)
  | CASE [<operand>] WHEN <expr> THEN <expr> [...] [ELSE <expr>] END
  | CAST(<expr> AS <data_type>)
  | MATCH(<col>) AGAINST(<query> [IN NATURAL LANGUAGE MODE | IN BOOLEAN MODE])
  | <func_name>([<args>])
  | CURRENT_TIMESTAMP
```

## Operator Precedence

`dinkydb-sql` uses a Pratt parser with explicit numeric binding powers (BP). Higher numbers bind tighter. There are 17 binary operators and 3 unary prefix operators, plus postfix comparison and collation forms.

| BP | Operators | Kind | Associativity / Notes |
| :---: | :--- | :--- | :--- |
| 90 | `COLLATE <name>` | Postfix | Binds tightest so `col COLLATE NOCASE = 'a'` attaches `COLLATE` to `col`, not the comparison result. |
| 80 | unary `-`, unary `+` | Prefix | Numeric (`INT`, `FLOAT`, `DECIMAL`). |
| 75 | `->`, `->>` | Binary | JSONB field extraction (`->` returns compact JSON text; `->>` returns unquoted SQL scalar). |
| 70 | `*`, `/`, `%` | Binary | Left-associative. Integer `/` truncates toward zero. Division or modulo by zero raises `DivisionByZero`. |
| 60 | `+`, `-` | Binary | Left-associative. Numeric and `DECIMAL` arithmetic. `expr+INTERVAL qty UNIT` and `expr-INTERVAL qty UNIT` lower to `DATE_ADD`/`DATE_SUB`. |
| 50 | `\|\|` | Binary | Left-associative string concatenation. `NULL` propagates. |
| 40 | `=`, `!=`, `<>`, `<`, `<=`, `>`, `>=`, `@>` | Binary | Comparison and JSONB containment (`@>`). |
| 40 | `IS [NOT] NULL`, `[NOT] IN`, `[NOT] BETWEEN`, `[NOT] LIKE` | Postfix / Special | Standard SQL predicates at comparison precedence. |
| 30 | `NOT`, `[NOT] EXISTS` | Prefix | Three-valued logical negation and subquery existence test. |
| 20 | `AND` | Binary | Three-valued logic, short-circuits on `FALSE`. |
| 10 | `OR` | Binary | Three-valued logic, short-circuits on `TRUE`. |

All 17 binary operators are: `OR`, `AND`, `=`, `!=`, `<>`, `<`, `<=`, `>`, `>=`, `@>`, `||`, `+`, `-`, `*`, `/`, `%`, `->`, and `->>` (counting `!=` and `<>` as one equality operator pair, plus the postfix predicate forms). The 3 unary prefix operators are `+`, `-`, and `NOT`.

## Three-Valued NULL Truth Table

SQL comparisons and logical operators use three-valued logic (`TRUE`, `FALSE`, `NULL`). `AND` and `OR` evaluate left to right and short-circuit when the left operand already determines the result.

| `A` | `B` | `A AND B` | `A OR B` | `NOT A` |
| :--- | :--- | :--- | :--- | :--- |
| `TRUE` | `TRUE` | `TRUE` | `TRUE` | `FALSE` |
| `TRUE` | `FALSE` | `FALSE` | `TRUE` | `FALSE` |
| `TRUE` | `NULL` | `NULL` | `TRUE` | `FALSE` |
| `FALSE` | `TRUE` | `FALSE` | `TRUE` | `TRUE` |
| `FALSE` | `FALSE` | `FALSE` | `FALSE` | `TRUE` |
| `FALSE` | `NULL` | `FALSE` | `NULL` | `TRUE` |
| `NULL` | `TRUE` | `NULL` | `TRUE` | `NULL` |
| `NULL` | `FALSE` | `FALSE` | `NULL` | `NULL` |
| `NULL` | `NULL` | `NULL` | `NULL` | `NULL` |

Use `IS NULL` or `IS NOT NULL` to test for `NULL`. Standard `=` and `!=` comparisons against `NULL` always return `NULL`, which `WHERE` and `HAVING` treat as false.

## Expression Forms

### `BETWEEN`, `IN`, and `EXISTS`

`x BETWEEN lo AND hi` is equivalent to `x >= lo AND x <= hi` (inclusive endpoints). `x NOT BETWEEN lo AND hi` negates the result.

`x IN (v1, v2, ...)` returns `TRUE` if `x` equals any non-`NULL` list item, `NULL` if no item matches and at least one item (or `x`) is `NULL`, and `FALSE` otherwise. `NOT IN` follows three-valued logic: if the list or subquery yields any `NULL` and no match is found, `NOT IN` returns `NULL`, not `TRUE`.

`EXISTS (<query>)` returns `TRUE` if the subquery yields at least one row, and `FALSE` if empty. `NOT EXISTS (<query>)` returns the opposite. Both support correlated references to outer tables.

### `CASE` and `CAST`

`CASE` supports both simple and searched forms and short-circuits on the first matching `WHEN` branch. If no branch matches and `ELSE` is omitted, `CASE` returns `NULL`.

```sql
-- Simple CASE
SELECT CASE status
  WHEN 'new' THEN 1
  WHEN 'open' THEN 2
  ELSE 0
END FROM tickets;

-- Searched CASE
SELECT CASE
  WHEN score >= 90 THEN 'A'
  WHEN score >= 80 THEN 'B'
  ELSE 'C'
END FROM grades;
```

`CAST(<expr> AS <data_type>)` converts values across the 11 strict `dinkydb` types. PostgreSQL `::` cast syntax is rejected. See [[Data Types and Casting|SQL-Data-Types-and-Casting]] for exact conversion rules and failure cases.

### `LIKE` Pattern Matching

`<expr> [NOT] LIKE <pattern>` matches `TEXT` values using two wildcards: `%` matches zero or more characters and `_` matches exactly one character.

The runtime implementation (`sql_like_match` in `crates/dinkydb-exec/src/expr.rs`) runs in guaranteed `O(n*m)` time with no catastrophic backtracking, using a SIMD-accelerated ASCII byte fast path when both strings are ASCII.

Three real constraints apply in `dinkydb` v0.4.3:
- `LIKE` is always case-sensitive. In `eval_expr_row_collated`, the active collation is not passed to `sql_like_match`, so `col COLLATE NOCASE LIKE 'a%'` does not perform case-insensitive matching. Use `LOWER(col) LIKE LOWER('a%')` instead.
- There is no `ESCAPE` clause. Literal `%` and `_` cannot be escaped inside a `LIKE` pattern.
- `ILIKE`, `GLOB`, `SIMILAR TO`, and `REGEXP`/`RLIKE` are not supported.

### Interval Arithmetic and `MATCH ... AGAINST`

The parser lowers two SQL syntactic sugar forms directly into scalar function calls:

| Syntax | Lowered Call | Notes |
| :--- | :--- | :--- |
| `<expr>+INTERVAL <qty> <UNIT>` | `DATE_ADD(<expr>, ...)` | Supports `SECOND[S]`, `MINUTE[S]`, `HOUR[S]`, `DAY[S]`, `WEEK[S]`, `MONTH[S]`, `YEAR[S]`. Month and year emit an internal `__INTERVAL_MONTHS` sentinel. |
| `<expr>-INTERVAL <qty> <UNIT>` | `DATE_SUB(<expr>, ...)` | Same units as `+ INTERVAL`. |
| `MATCH(<col>) AGAINST(<query> [IN NATURAL LANGUAGE MODE \| IN BOOLEAN MODE])` | `bm25_match(<col>, <query>)` | Mode modifier is accepted and ignored by the lowering pass. |

### JSONB Operators

| Operator | Left / Right | Result | Behavior |
| :--- | :--- | :--- | :--- |
| `->` | JSONB / key or path | `TEXT` | Returns compact JSON representation of the extracted value, or `NULL` if missing. |
| `->>` | JSONB / key or path | Scalar / `TEXT` | Returns unquoted SQL scalar (`TEXT`, `INT`, `FLOAT`, `BOOL`, `NULL`) or compact JSON for objects and arrays. Equivalent to `JSON_EXTRACT`. |
| `@>` | JSONB / JSONB probe | `BOOL` | Recursive object subset match, array containment, or primitive equality. |

See [[Native SQL Extensions|SQL-Native-Extensions]] for `MAX_DEPTH = 64`, `JSON_CONTAINS`, `JSON_VALID`, and columnar shredding details.

## Collations

Collations control text equality, ordering (`ORDER BY`, `MIN`, `MAX`), `UNIQUE` enforcement, and B+Tree secondary index normalization. Specify a collation on a column definition, index column, `ORDER BY` term, or inline with postfix `COLLATE`.

### Built-in Collations

| Collation | Behavior | B+Tree Index Pushdown |
| :--- | :--- | :--- |
| `BINARY` | Exact UTF-8 byte order (default). | Always normalized (identity). |
| `NOCASE` | ASCII fast-path case-insensitive compare; Unicode lowercase fallback for non-ASCII. | Supported via lowercase key normalization. |
| `RTRIM` | Ignores trailing ASCII spaces (`' '`). | Supported via `trim_end_matches(' ')`. |
| `UNICODE` | Lowercase folding in default builds; full ICU4X UCA (`und`) ordering when compiled with `--features locale-icu`. | Supported in default builds; skipped under `--features locale-icu`. |

### Charset-Prefixed Aliases

To preserve intent from imported MySQL and MariaDB schemas, `canonical_collation_name` in `crates/dinkydb-exec/src/collation.rs` maps any collation name starting with `UTF8MB4_`, `UTF8MB3_`, `UTF8_`, `LATIN1_`, or `ASCII_` to a built-in collation by suffix:
- Names ending in `_BIN` or `_CS` map to `BINARY`.
- Names ending in `_CI` map to `NOCASE`.

Applications embedding `dinkydb` in Rust can also register custom comparators via `QueryEngine::register_collation`.

## Behavior, NULLs, and Edge Cases

Arithmetic operators (`+`, `-`, `*`, `/`, `%`) propagate `NULL` if either operand is `NULL`. Integer division truncates toward zero. Mixed `INT` and `FLOAT` arithmetic promotes to `FLOAT`; `DECIMAL` arithmetic preserves fixed-point scaling with checked overflow.

A scalar subquery `(<query>)` must return at most one row. Zero rows evaluate to `NULL`. More than one row raises a runtime error.

Bare `CURRENT_TIMESTAMP` (without parentheses) is accepted and lowered to `CURRENT_TIMESTAMP()`.

`LEFT`, `RIGHT`, `IF`, and `VALUES` are lexer keywords, yet the parser allows them in function call position (`LEFT(s, 2)`, `RIGHT(s, 2)`, `IF(c, a, b)`, and `VALUES(col)` inside `ON DUPLICATE KEY UPDATE`).

### Explicitly Unsupported Operators

The following operators from other SQL dialects are rejected at parse time: `::` (PostgreSQL cast), `ILIKE`, `SIMILAR TO`, `GLOB`, `REGEXP`, `RLIKE`, `~`, `~*`, `IS [NOT] DISTINCT FROM`, `<=>`, `IS [NOT] TRUE`/`FALSE`, `ANY`/`SOME`/`ALL` subquery quantifiers, `XOR`, `&&`, bitwise operators (`&`, `|`, `^`, `~`, `<<`, `>>`), `DIV`, `MOD` keyword, JSON `?`/`?|`/`?&`/`#>`/`#>>` and object merge `||`, `ESCAPE` on `LIKE`, `AT TIME ZONE`, `EXTRACT(field FROM ts)`, `POSITION(a IN b)`, `SUBSTRING(s FROM i FOR n)`, `TRIM(LEADING|TRAILING|BOTH c FROM s)`, array subscripts `arr[1]`, and row constructors `(a, b) = (1, 2)`.

## Error Conditions

| Condition | Result / Error Class | Fix |
| :--- | :--- | :--- |
| Division or modulo by `0` | `DivisionByZero` | Guard denominator with `NULLIF(d, 0)` or `CASE`. |
| Integer or `DECIMAL` arithmetic overflow | Arithmetic overflow error | Cast operand to `FLOAT` or wider `DECIMAL(p, s)`. |
| Non-`TEXT` operand passed to `LIKE` | `ExecError::TypeError` | Cast operands with `CAST(col AS TEXT)`. |
| Scalar subquery returns > 1 row | Runtime cardinality error | Add `LIMIT 1`, aggregate, or rewrite as `IN`/`EXISTS`. |
| `LIKE ... ESCAPE '\'` or `ILIKE` | Parse error | Remove `ESCAPE`; use `LOWER(col) LIKE LOWER(pat)` for case-insensitive match. |
| PostgreSQL `expr::INT` cast | Parse error | Use `CAST(expr AS INT)`. |
| Unknown collation name | Runtime collation error | Use `BINARY`, `NOCASE`, `RTRIM`, `UNICODE`, a charset alias, or register via `register_collation`. |

## Indexes and Performance

For `BINARY`, `NOCASE`, and `RTRIM`, `normalize_index_text` maps text keys into a prefix-order-preserving form so B+Tree range scans and prefix equality checks push down cleanly. Under `--features locale-icu`, `UNICODE` uses full ICU4X UCA ordering rather than simple lowercase folding, so `supports_index_normalization` returns `false` and the planner skips B+Tree pushdown for `UNICODE` collations to keep ordering exact.

`sql_like_match` avoids regex backtracking completely (`O(n*m)` worst case) and uses SIMD scanning for pure ASCII strings. On `COLUMNAR` (PAX) tables, simple range and `LIKE` predicates push down into 1024-row PAX blocks (`PaxRangePred`, `PaxLikePred`).

Confirm pushed predicates and index scans using `EXPLAIN <query>`. See [[Utility, Admin, and EXPLAIN|SQL-Utility-Admin-and-EXPLAIN]].

## Dialect Differences

| Behavior | `dinkydb` | MySQL 8.4/9.x | SQLite 3 | PostgreSQL 17/18 |
| :--- | :--- | :--- | :--- | :--- |
| Cast syntax | `CAST(x AS T)` only | `CAST(x AS T)` | `CAST(x AS T)` | `CAST(x AS T)` and `x::T` |
| `LIKE` case sensitivity | Case-sensitive; ignores `COLLATE` | Collation-dependent (`utf8mb4_*_ci` is CI) | Case-insensitive for ASCII by default | Case-sensitive (`ILIKE` for CI) |
| `LIKE ... ESCAPE` | Not supported | Supported (`\` default) | Supported | Supported (`\` default) |
| `ILIKE` | Not supported | Not supported | Not supported | Supported |
| Null-safe equality | Not supported | `<=>` | `IS` / `IS NOT` | `IS [NOT] DISTINCT FROM` |
| String concat | `\|\|` (`NULL` propagates) | `CONCAT()` (`\|\|` is OR unless `PIPES_AS_CONCAT`) | `\|\|` | `\|\|` |
| JSON extraction | `->`, `->>`, `@>` | `->`, `->>` | `->`, `->>` | `->`, `->>`, `@>`, `#>`, `#>>` |
| `MATCH ... AGAINST` | Lowers to `bm25_match(col, query)` | Native FULLTEXT | Not supported (`fts5` `MATCH`) | Not supported (`@@`) |
| Built-in collations | `BINARY`, `NOCASE`, `RTRIM`, `UNICODE` + charset aliases | Large charset/collation matrix | `BINARY`, `NOCASE`, `RTRIM` | OS / ICU locale collations |

## See Also

- [[SQL Syntax and Lexical Rules|SQL-Syntax-and-Lexical-Rules]]
- [[Data Types and Casting|SQL-Data-Types-and-Casting]]
- [[Scalar Functions|SQL-Scalar-Functions]]
- [[Native SQL Extensions|SQL-Native-Extensions]]
- [[SQL Dialect Compatibility Matrix|SQL-Dialect-Compatibility-Matrix]]
- [sql-functions.md](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/sql-functions.md)
