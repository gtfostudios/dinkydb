# SQL Syntax and Lexical Rules

This page defines the lexical grammar, identifier rules, literals, comments, parameter placeholders, and statement structure implemented by `dinkydb-sql` (`crates/dinkydb-sql/src/lexer.rs` and `parser.rs`). It also serves as the hub for the rest of the SQL reference manual.

## Common Examples

Double-quoted ANSI identifiers and backtick MySQL identifiers both quote reserved words and mixed-case names, while single quotes denote string literals:
```sql
CREATE TABLE "tenants" (
  `id` INT PRIMARY KEY AUTO_INCREMENT,
  "name" TEXT NOT NULL,
  `plan` TEXT DEFAULT 'starter'
) STRICT;
```

Single quotes escape a literal apostrophe by doubling it (`''`), and hex blobs use `X'...'` or `x'...'`:
```sql
INSERT INTO docs (title, body, raw_header)
VALUES ('O''Reilly''s Field Guide', 'Line 1
Line 2', X'8950 4E47');
```

Line comments (`--`) and non-nested block comments (`/* ... */`) can appear between any tokens, and semicolons separate multiple statements:
```sql
-- Create an indexed document table
CREATE TABLE docs (
  id INT PRIMARY KEY AUTO_INCREMENT,
  tenant_id INT NOT NULL,
  title TEXT NOT NULL /* short heading */,
  embedding VECTOR(3)
);
CREATE INDEX idx_docs_tenant ON docs (tenant_id);
```

Prepared queries accept anonymous `?` placeholders or 1-based indexed `$1`/`?1` placeholders:
```sql
SELECT id, title
FROM docs
WHERE tenant_id = ? AND title LIKE ?;

SELECT id, title
FROM docs
WHERE tenant_id = $1 AND id >= $2;
```

Contextual keywords such as `key`, `row`, `first`, `last`, and `index` remain usable as bare column names or aliases:
```sql
SELECT id, name AS label, plan AS key
FROM tenants
WHERE id = ?1;
```

## Syntax

```sql
<script>    := [ <statement> ] ( ';' [ <statement> ] )*
<statement> := <ddl_stmt> | <dml_stmt> | <query_stmt> | <tx_stmt> | <utility_stmt>

<ident>     := <bare_ident> | '"' <any_char_or_ddquote>* '"' | '`' <any_char_or_dbacktick>* '`'
<bare_ident>:= [A-Za-z_][A-Za-z0-9_]*

<literal>   := <string_lit> | <int_lit> | <float_lit> | <blob_lit> | TRUE | FALSE | NULL
<string_lit>:= "'" ( <char> | "''" )* "'"
<int_lit>   := [0-9]+
<float_lit> := [0-9]* '.' [0-9]+ ( [eE] [+-]? [0-9]+ )?
             | [0-9]+ [eE] [+-]? [0-9]+
<blob_lit>  := ( 'X' | 'x' ) "'" ( [0-9A-Fa-f] | <ascii_ws> )* "'"

<param>     := '?' | '?' [1-9][0-9]* | '$' [1-9][0-9]*
```

The `dinkydb-sql` AST defines 26 core `Statement` variants covering DDL, queries, DML, transactions, and database utility commands. Wire clients connecting to `dinkydb-server` (port `3465` or Unix socket) also have 12 wire-only intercept groups (`USE`, `SET`, `CREATE`/`DROP DATABASE|SCHEMA`, `SHOW`, `DESCRIBE`/`DESC`, `INFORMATION_SCHEMA.{TABLES,COLUMNS}`, session probes, and transaction aliases) documented in [[Utility, Admin, and EXPLAIN|SQL-Utility-Admin-and-EXPLAIN]].

## Evaluation Order and Mechanics

Every SQL string passes through four stages before execution:

1. Lexing (`dinkydb-sql/src/lexer.rs`): scans ASCII whitespace, `--` line comments (accelerated via `dinkydb_hw::scan_byte`), `/* ... */` block comments, tokens, literals, identifiers, and parameter refs while attaching byte `Span` offsets to every token for error reporting.
2. Parsing (`dinkydb-sql/src/parser.rs`): builds a typed AST of 26 `Statement` variants using recursive descent for statements and Pratt precedence parsing for expressions. Multiple statements are split on `;`; empty statements between consecutive `;;` are skipped.
3. Parameter binding (`bind_statement_params`): converts anonymous `?` tokens sequentially into 1-based positional indices and binds `$N`/`?N` indices directly.
4. Execution (`dinkydb-exec`): resolves identifiers case-insensitively against the catalog, validates schema types and constraints, optimizes, and runs the physical plan.

Unlike SQLite or MySQL wire hacks, `dinkydb-sql` keeps the core AST compact and strict. Wire-level MySQL compatibility statements are intercepted before reaching the core parser in `crates/dinkydb-server/src/wire_sql.rs`.

## Clauses and Options

### Lexical Elements

| Element | Default / Rule | Behavior and Notes |
| :--- | :--- | :--- |
| Whitespace | ASCII only | Space (`0x20`), tab (`\t`), carriage return (`\r`), and newline (`\n`). |
| Line comment | `--` to `\n` | SIMD-accelerated scan to end of line. MySQL `#` comments are rejected. |
| Block comment | `/* ... */` | Non-nested. Unterminated block comments raise a lex error. MySQL conditional comments `/*!...*/` are skipped as ordinary block comments. |
| Bare identifier | `[A-Za-z_][A-Za-z0-9_]*` | Original casing is stored in metadata; lookups are case-insensitive ASCII across tables, columns, indexes, views, triggers, aliases, and functions. |
| Double-quoted identifier | `"..."` | ANSI/SQLite/PostgreSQL style. Escape literal quote as `""`. Never interpreted as a string literal. Empty `""` is a lex error. |
| Backtick identifier | `` `...` `` | MySQL style. Escape literal backtick as `` `` ``. Empty `` `` `` is a lex error. |
| String literal | `'...'` | Single quotes only. Escape literal apostrophe as `''`. Backslash escapes (`\'`, `\n`, `\\`) are not interpreted; backslashes stay literal. |
| Integer literal | `[0-9]+` | Parsed as signed `i64`. Trailing `[A-Za-z_]` suffix is a lex error. Hex `0x...` integers and underscore separators are rejected. |
| Float literal | Decimal / exponent | `12.34`, `.5`, `1e5`, `1.5E-3` parsed as `f64`. A trailing dot with no fractional digit (`12.`) is not lexed as a float. |
| Blob literal | `X'...'` or `x'...'` | ASCII whitespace allowed inside quotes. Odd hex digit counts raise a lex error. `0x...` blob literals are rejected. |
| Booleans and NULL | `TRUE`, `FALSE`, `NULL` | Case-insensitive keywords. |
| Statement terminator | `;` | Separates statements. Trailing `;` is optional; repeated `;;` empty statements are skipped. |

### Parameter Placeholders

| Placeholder | AST Variant | Behavior and Notes |
| :--- | :--- | :--- |
| `?` | `ParamRef::Positional` | Anonymous positional placeholder, assigned 1-based indexes sequentially in source order. |
| `$1`, `$2`, ... | `ParamRef::Indexed(usize)` | PostgreSQL-style 1-based indexed placeholder. `$0` is a lex error. |
| `?1`, `?2`, ... | `ParamRef::Indexed(usize)` | SQLite-style 1-based indexed placeholder. `?0` is a lex error. |

Named parameters (`:name`, `@name`, `$name`) are not supported.

### Contextual Keywords Allowed as Bare Identifiers

The lexer defines 114 `Keyword` variants. Of those, 47 are marked contextual (`Keyword::is_contextual_ident`) and may be used unquoted as column names, table names, or aliases:

| Category | Allowed Bare Identifiers |
| :--- | :--- |
| Types | `INT`, `INTEGER`, `FLOAT`, `REAL`, `DOUBLE`, `TEXT`, `VARCHAR`, `BLOB`, `BOOL`, `BOOLEAN`, `TIMESTAMP`, `UUID`, `IP`, `JSONB`, `VECTOR` |
| DDL and objects | `DATABASE`, `LIVE`, `VIRTUAL`, `TRIGGER`, `BEFORE`, `AFTER`, `FOR`, `EACH`, `GENERATED`, `ALWAYS`, `STORED`, `VIEW`, `INDEX`, `STRICT`, `ROW`, `COLUMNAR`, `KEY` |
| Queries and DML | `CONFLICT`, `DO`, `NOTHING`, `FIRST`, `LAST`, `NULLS`, `PARTITION`, `RECURSIVE`, `RETURNING` |
| Transactions and utility | `SI`, `SSI`, `TRANSACTION`, `SAVEPOINT`, `RELEASE`, `EXPLAIN` |

All other keywords (for example `SELECT`, `FROM`, `ORDER`, `GROUP`, `USER` when reserved, or `LIMIT`) must be quoted with `"..."` or `` `...` `` if used as an identifier.

### SQL Reference Map

| Area | Page |
| :--- | :--- |
| Types, strictness, and `CAST` | [[Data Types and Casting|SQL-Data-Types-and-Casting]] |
| Tables, indexes, views, triggers, `ALTER TABLE` | [[DDL: Tables, Indexes, and Objects|SQL-DDL-Tables-Indexes-and-Objects]] |
| `SELECT`, CTEs, joins, set ops, `ORDER BY`, `LIMIT` | [[SELECT and Queries|SQL-Queries-and-SELECT]] |
| `INSERT`, `UPDATE`, `DELETE`, upsert, `RETURNING` | [[DML: INSERT, UPDATE, DELETE|SQL-DML-INSERT-UPDATE-DELETE]] |
| `BEGIN SI\|SSI`, savepoints, row locks | [[Transactions, MVCC, and Locking|SQL-Transactions-MVCC-and-Locking]] |
| `EXPLAIN`, `ANALYZE`, `VACUUM`, `ATTACH`, wire `SHOW` | [[Utility, Admin, and EXPLAIN|SQL-Utility-Admin-and-EXPLAIN]] |
| Precedence, `CASE`, `LIKE`, collations | [[Expressions and Operators|SQL-Expressions-and-Operators]] |
| String, math, date, conditional, hash functions | [[Scalar Functions|SQL-Scalar-Functions]] |
| Aggregates, window functions, frame bounds | [[Aggregate and Window Functions|SQL-Aggregate-and-Window-Functions]] |
| `JSONB`, `VECTOR`, `BM25`, `rtree`, `LIVE VIEW`, `COLUMNAR` | [[Native SQL Extensions|SQL-Native-Extensions]] |
| Side-by-side dialect parity | [[SQL Dialect Compatibility Matrix|SQL-Dialect-Compatibility-Matrix]] |

## Behavior, NULLs, and Edge Cases

Case preservation and matching follow a single rule: identifiers preserve the case written in `CREATE TABLE` when displayed in headers or catalog rows, while matching is case-insensitive. Function names are also matched case-insensitively. Keywords `LEFT`, `RIGHT`, `IF`, and `VALUES` are explicitly permitted as function calls (`LEFT(s, 3)`, `IF(cond, a, b)`, `VALUES(col)` in `ON DUPLICATE KEY UPDATE`).

Backslash escapes do not exist in string literals. Writing `'C:\new\file'` stores the literal backslashes; writing `'it\'s'` terminates the string at `\'` and triggers a parse error. Always double single quotes (`'it''s'`).

Double quotes never produce string literals. Queries migrated from permissive SQLite setups such as `WHERE status = "active"` treat `"active"` as a column reference, not text.

Square-bracket identifiers (`[order]`), `E'...'` escape strings, `$$...$$` dollar-quoted strings, `B'...'` bit literals, `N'...'` national strings, and typed literal prefixes (`DATE '2026-01-01'`, `TIMESTAMP '...'`) are not supported. `INTERVAL '...'` is accepted only in `expr+INTERVAL qty UNIT` or `expr-INTERVAL qty UNIT` expressions, which the parser lowers to `DATE_ADD`/`DATE_SUB`.

Bare `CURRENT_TIMESTAMP` (with no parentheses) is accepted and lowered to `CURRENT_TIMESTAMP()`.

Wire-level prepared statements use the binary MySQL protocol (`COM_STMT_PREPARE`, `COM_STMT_EXECUTE`, `COM_STMT_SEND_LONG_DATA`, `COM_STMT_CLOSE`, `COM_STMT_RESET`). SQL text statements `PREPARE`, `EXECUTE`, and `DEALLOCATE` are not implemented.

## Error Conditions

| Condition | Result / Error Class | Fix |
| :--- | :--- | :--- |
| Unterminated `/* ...` block comment or `'...` string | `SqlError::lex` | Close the comment with `*/` or the string with `'`. |
| Empty quoted identifier `""` or `` `` `` | `SqlError::lex` | Provide at least one character inside quotes. |
| Odd number of hex digits in `X'abc'` | `SqlError::lex` | Pad to an even digit count (for example `X'0abc'`). |
| Trailing letters on integer (`123abc`) | `SqlError::lex` | Separate tokens or quote as a string literal. |
| `$0` or `?0` parameter placeholder | `SqlError::lex` | Use 1-based indexes (`$1`, `?1`). |
| `#` comment or `[ident]` brackets or `0x...` hex literal | `SqlError::lex` | Use `--` comments, `"ident"` / `` `ident` ``, and `X'...'`. |
| Named parameter (`:id`, `@id`) | `SqlError::lex` / parse error | Switch to `?`, `$1`, or `?1`. |
| Trailing dot float (`12.`) | Parse error | Write `12.0` or `12`. |
| Escaped quote using backslash (`'it\'s'`) | Parse error | Double the single quote (`'it''s'`). |

## Indexes and Performance

Comment scanning uses SIMD byte search (`dinkydb_hw::scan_byte`) to skip `--` line comments without byte-by-byte branching.

Every token carries its exact byte `Span`, so syntax errors report locations without re-scanning the query string.

Because identifiers are matched case-insensitively and normalized internally, quoting an identifier with `"..."` or `` `...` `` adds no runtime overhead beyond lexing.

## Dialect Differences

| Behavior | `dinkydb` | MySQL 8.4/9.x | SQLite 3 | PostgreSQL 17/18 |
| :--- | :--- | :--- | :--- | :--- |
| Identifier quoting | `"..."` and `` `...` `` | `` `...` `` (`"..."` only in `ANSI_QUOTES`) | `"..."`, `` `...` ``, `[...]` | `"..."` only |
| Double quotes in expressions | Always identifier | String literal unless `ANSI_QUOTES` | Identifier (fallback to string in legacy builds) | Always identifier |
| Line comments | `--` only | `-- ` and `#` | `--` only | `--` only |
| Block comments | Non-nested `/* ... */` | Non-nested `/* ... */` plus `/*!...*/` | Non-nested `/* ... */` | Nested `/* ... */` |
| String escapes | `''` only (no `\`) | `''` and `\` (unless `NO_BACKSLASH_ESCAPES`) | `''` only | `''` only (`E'...'` for `\`) |
| Blob / hex literals | `X'...'` / `x'...'` | `X'...'` and `0x...` | `X'...'` / `x'...'` | `'\x...'::bytea` |
| Parameter placeholders | `?`, `$1`, `?1` | `?` | `?`, `?N`, `:name`, `@name`, `$name` | `$1` |
| Named dollar-quoting | No | No | No | Yes (`$$...$$`) |

## See Also

- [[Data Types and Casting|SQL-Data-Types-and-Casting]]
- [[DDL: Tables, Indexes, and Objects|SQL-DDL-Tables-Indexes-and-Objects]]
- [[Expressions and Operators|SQL-Expressions-and-Operators]]
- [[SQL Dialect Compatibility Matrix|SQL-Dialect-Compatibility-Matrix]]
- [sql-ddl-dml.md](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/sql-ddl-dml.md)
