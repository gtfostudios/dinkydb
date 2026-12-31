//! Pure-Rust SQL pre-flight safety classifier (`#![forbid(unsafe_code)]`) for 3-tier UI
//! guardrails and server-side read-only RBAC enforcement.
//!
//! Lexes comments (`--`, `#`, `/* ... */`), string literals (`'...'`, `"..."`, `` `...` ``),
//! parenthesis depth, and top-level statement boundaries (`;`) so keywords hidden inside strings,
//! comments, or nested subqueries never spoof classification.

/// 3-tier safety classification ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SqlSafetyClass {
    /// Non-mutating reads and metadata/session inspection (`SELECT`, `SHOW`, `DESCRIBE`, `EXPLAIN`, `USE`).
    ReadOnly,
    /// Scoped or additive mutations (`INSERT`, `CREATE`, `UPDATE ... WHERE`, `DELETE ... WHERE`, `GRANT`, `SET PASSWORD`).
    SafeWrite,
    /// Schema/data destruction or unscoped mass mutations (`DROP`, `TRUNCATE`, `ALTER`, `DELETE`/`UPDATE` missing top-level `WHERE`, `KILL`, `REVOKE`).
    Destructive,
}

/// Detailed pre-flight classification report including statement count and human-readable reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SqlSafetyReport {
    pub class: SqlSafetyClass,
    pub statement_count: usize,
    pub reason: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(String),
    LParen,
    RParen,
    Semicolon,
    Other,
}

/// Classifies one or more `;`-separated SQL statements, returning the highest severity class.
pub fn classify_sql(sql: &str) -> SqlSafetyClass {
    classify_sql_report(sql).class
}

/// Classifies SQL and returns a structured [`SqlSafetyReport`].
pub fn classify_sql_report(sql: &str) -> SqlSafetyReport {
    let tokens = tokenize_sql(sql);
    let mut worst = SqlSafetyClass::ReadOnly;
    let mut worst_reason: &'static str = "read-only query";
    let mut stmt_count = 0usize;

    for slice in tokens.split(|t| matches!(t, Token::Semicolon)) {
        if slice.is_empty() {
            continue;
        }
        stmt_count += 1;
        let (class, reason) = classify_single_statement(slice);
        if class > worst || (stmt_count == 1 && class == worst) {
            worst = class;
            worst_reason = reason;
        }
    }

    if stmt_count == 0 {
        return SqlSafetyReport {
            class: SqlSafetyClass::ReadOnly,
            statement_count: 0,
            reason: "empty statement",
        };
    }

    SqlSafetyReport {
        class: worst,
        statement_count: stmt_count,
        reason: worst_reason,
    }
}

fn classify_single_statement(tokens: &[Token]) -> (SqlSafetyClass, &'static str) {
    // 1. Collect top-level words (parenthesis depth == 0) along with their token indices.
    let mut top_words: Vec<(usize, &str)> = Vec::new();
    let mut depth = 0usize;
    for (idx, tok) in tokens.iter().enumerate() {
        match tok {
            Token::LParen => depth = depth.saturating_add(1),
            Token::RParen => depth = depth.saturating_sub(1),
            Token::Word(w) if depth == 0 => top_words.push((idx, w.as_str())),
            _ => {}
        }
    }

    let Some(&(_, first)) = top_words.first() else {
        return (SqlSafetyClass::ReadOnly, "empty statement");
    };

    // 2. Unwrap leading CTE (`WITH [RECURSIVE] cte AS (...), cte2 AS (...) <main_verb>`).
    let (main_verb, verb_pos_in_top) = if first == "WITH" {
        find_cte_main_verb(&top_words)
    } else {
        (first, 0usize)
    };

    let second = top_words.get(verb_pos_in_top + 1).map(|&(_, w)| w);

    // 3. Classify based on normalized main statement verb and top-level clauses.
    match main_verb {
        "SELECT" | "SHOW" | "DESCRIBE" | "DESC" | "EXPLAIN" | "VALUES" | "USE" | "PRAGMA"
        | "BEGIN" | "START" | "COMMIT" | "ROLLBACK" | "SAVEPOINT" | "RELEASE" | "HELP" => {
            (SqlSafetyClass::ReadOnly, "read-only or session control")
        }
        "SET" => {
            if second == Some("PASSWORD") {
                (SqlSafetyClass::SafeWrite, "password update")
            } else {
                (SqlSafetyClass::ReadOnly, "session variable update")
            }
        }
        "DROP" => (SqlSafetyClass::Destructive, "DROP statement"),
        "TRUNCATE" => (SqlSafetyClass::Destructive, "TRUNCATE statement"),
        "ALTER" => (SqlSafetyClass::Destructive, "ALTER statement"),
        "KILL" => (SqlSafetyClass::Destructive, "KILL session"),
        "REVOKE" => (SqlSafetyClass::Destructive, "REVOKE privileges"),
        "DELETE" => {
            let has_top_where = top_words[verb_pos_in_top + 1..]
                .iter()
                .any(|&(_, w)| w == "WHERE");
            if has_top_where {
                (SqlSafetyClass::SafeWrite, "scoped DELETE with WHERE")
            } else {
                (SqlSafetyClass::Destructive, "unscoped DELETE missing WHERE")
            }
        }
        "UPDATE" => {
            let has_top_where = top_words[verb_pos_in_top + 1..]
                .iter()
                .any(|&(_, w)| w == "WHERE");
            if has_top_where {
                (SqlSafetyClass::SafeWrite, "scoped UPDATE with WHERE")
            } else {
                (SqlSafetyClass::Destructive, "unscoped UPDATE missing WHERE")
            }
        }
        "INSERT" | "REPLACE" | "UPSERT" | "MERGE" | "CREATE" | "GRANT" | "VACUUM" | "ANALYZE"
        | "REINDEX" | "CHECKPOINT" | "ATTACH" | "DETACH" => {
            (SqlSafetyClass::SafeWrite, "scoped or additive write")
        }
        _ => (SqlSafetyClass::SafeWrite, "unrecognized statement"),
    }
}

/// Scans top-level words after `WITH` to find the main DML/query verb following CTE definitions.
fn find_cte_main_verb<'a>(top_words: &[(usize, &'a str)]) -> (&'a str, usize) {
    for (pos, &(_, w)) in top_words.iter().enumerate().skip(1) {
        if matches!(
            w,
            "SELECT"
                | "INSERT"
                | "UPDATE"
                | "DELETE"
                | "REPLACE"
                | "MERGE"
                | "VALUES"
                | "CREATE"
                | "DROP"
                | "ALTER"
                | "TRUNCATE"
        ) {
            return (w, pos);
        }
    }
    ("SELECT", 0)
}

/// Strips comments & string/quoted identifiers into a flat token stream of uppercase SQL words
/// and structural delimiters (`(`, `)`, `;`).
fn tokenize_sql(sql: &str) -> Vec<Token> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut out = Vec::new();

    while i < len {
        let b = bytes[i];
        // Skip ASCII whitespace.
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comments: `-- ...` or `# ...`
        if (b == b'-' && i + 1 < len && bytes[i + 1] == b'-') || b == b'#' {
            i += if b == b'-' { 2 } else { 1 };
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comments: `/* ... */` (supports nested block comments safely).
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut nest = 1usize;
            while i < len && nest > 0 {
                if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    nest += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    nest -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        // Single-quoted string literal (`''` and `\'` escapes).
        if b == b'\'' {
            i += 1;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\'' {
                    i += 1;
                    if i < len && bytes[i] == b'\'' {
                        i += 1;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            out.push(Token::Other);
            continue;
        }
        // Double-quoted identifier/literal (`""` and `\"` escapes) or backtick identifier.
        if b == b'"' || b == b'`' {
            let quote = b;
            i += 1;
            while i < len {
                if bytes[i] == b'\\' && quote == b'"' && i + 1 < len {
                    i += 2;
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    if i < len && bytes[i] == quote {
                        i += 1;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            out.push(Token::Other);
            continue;
        }
        match b {
            b'(' => {
                out.push(Token::LParen);
                i += 1;
            }
            b')' => {
                out.push(Token::RParen);
                i += 1;
            }
            b';' => {
                out.push(Token::Semicolon);
                i += 1;
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                i += 1;
                while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                out.push(Token::Word(sql[start..i].to_ascii_uppercase()));
            }
            _ => {
                out.push(Token::Other);
                i += 1;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_readonly_queries_and_comments() {
        assert_eq!(classify_sql(""), SqlSafetyClass::ReadOnly);
        assert_eq!(
            classify_sql("   -- leading comment\n/* block */ SELECT * FROM users"),
            SqlSafetyClass::ReadOnly
        );
        assert_eq!(
            classify_sql("SELECT 'DROP TABLE users; DELETE FROM orders' AS msg"),
            SqlSafetyClass::ReadOnly
        );
        assert_eq!(classify_sql("SHOW TABLES"), SqlSafetyClass::ReadOnly);
        assert_eq!(classify_sql("DESCRIBE users"), SqlSafetyClass::ReadOnly);
        assert_eq!(
            classify_sql("EXPLAIN SELECT * FROM t"),
            SqlSafetyClass::ReadOnly
        );
        assert_eq!(classify_sql("USE appdb"), SqlSafetyClass::ReadOnly);
        assert_eq!(
            classify_sql("WITH cte AS (SELECT 1) SELECT * FROM cte"),
            SqlSafetyClass::ReadOnly
        );
    }

    #[test]
    fn classifies_safe_writes() {
        assert_eq!(
            classify_sql("INSERT INTO users (name) VALUES ('alice')"),
            SqlSafetyClass::SafeWrite
        );
        assert_eq!(
            classify_sql("UPDATE users SET active = 1 WHERE id = 42"),
            SqlSafetyClass::SafeWrite
        );
        assert_eq!(
            classify_sql("DELETE FROM sessions WHERE expired_at < 1000"),
            SqlSafetyClass::SafeWrite
        );
        assert_eq!(
            classify_sql("CREATE TABLE logs (id INT PRIMARY KEY, body TEXT)"),
            SqlSafetyClass::SafeWrite
        );
        assert_eq!(
            classify_sql("SET PASSWORD FOR alice = 'newsecret'"),
            SqlSafetyClass::SafeWrite
        );
        assert_eq!(
            classify_sql("WITH doomed AS (SELECT id FROM t WHERE x = 1) DELETE FROM t WHERE id IN (SELECT id FROM doomed)"),
            SqlSafetyClass::SafeWrite
        );
    }

    #[test]
    fn classifies_destructive_and_resists_spoofing() {
        assert_eq!(
            classify_sql("DROP TABLE users"),
            SqlSafetyClass::Destructive
        );
        assert_eq!(
            classify_sql("TRUNCATE TABLE audit_log"),
            SqlSafetyClass::Destructive
        );
        assert_eq!(
            classify_sql("ALTER TABLE users ADD COLUMN role TEXT"),
            SqlSafetyClass::Destructive
        );
        assert_eq!(
            classify_sql("DELETE FROM users"),
            SqlSafetyClass::Destructive
        );
        assert_eq!(
            classify_sql("UPDATE users SET role = 'admin'"),
            SqlSafetyClass::Destructive
        );
        // `WHERE` hidden inside a comment or string literal must NOT downgrade DELETE/UPDATE!
        assert_eq!(
            classify_sql("DELETE FROM users -- WHERE id = 1"),
            SqlSafetyClass::Destructive
        );
        assert_eq!(
            classify_sql("UPDATE users SET note = 'WHERE id = 1'"),
            SqlSafetyClass::Destructive
        );
        // `WHERE` hidden inside a parenthesized subquery in SET clause must NOT downgrade UPDATE!
        assert_eq!(
            classify_sql("UPDATE users SET cnt = (SELECT COUNT(*) FROM orders WHERE active = 1)"),
            SqlSafetyClass::Destructive
        );
        // Multi-statement returns worst severity.
        assert_eq!(
            classify_sql("SELECT 1; INSERT INTO t VALUES (1); DROP TABLE t"),
            SqlSafetyClass::Destructive
        );
        assert_eq!(
            classify_sql("SELECT 1; INSERT INTO t VALUES (1)"),
            SqlSafetyClass::SafeWrite
        );
        // CTE wrapping an unscoped DELETE is still Destructive.
        assert_eq!(
            classify_sql("WITH cte AS (SELECT id FROM t WHERE active = 0) DELETE FROM t"),
            SqlSafetyClass::Destructive
        );
    }
}
