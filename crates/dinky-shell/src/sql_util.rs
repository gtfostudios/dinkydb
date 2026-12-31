//! SQL statement splitting (`;` and `\G`), live ANSI syntax highlighting backed by
//! `dinkydb-sql`'s clean-room keyword table, and context-aware Tab completion.

use dinkydb_sql::Keyword;

/// One extracted statement ready for execution (with optional `\G` vertical override).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedStatement {
    pub sql: String,
    pub expanded: bool,
}

/// Result of inspecting a multi-line SQL input buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitResult {
    pub complete: Vec<ParsedStatement>,
    pub remainder: String,
}

/// Splits `input` into complete top-level SQL statements terminated by `;` or `\G`,
/// preserving string literals (`'...'`, `"..."`, `` `...` ``) and comments (`--`, `/* */`).
pub fn split_statements(input: &str) -> SplitResult {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut stmt_start = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    let mut complete = Vec::new();

    while i < len {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if in_block_comment {
            if b == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                in_block_comment = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if in_single {
            if b == b'\'' {
                if i + 1 < len && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            } else if b == b'\\' && i + 1 < len {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'"' {
                if i + 1 < len && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_backtick {
            if b == b'`' {
                if i + 1 < len && bytes[i + 1] == b'`' {
                    i += 2;
                    continue;
                }
                in_backtick = false;
            }
            i += 1;
            continue;
        }

        match b {
            b'\'' => {
                in_single = true;
                i += 1;
            }
            b'"' => {
                in_double = true;
                i += 1;
            }
            b'`' => {
                in_backtick = true;
                i += 1;
            }
            b'-' if i + 1 < len && bytes[i + 1] == b'-' => {
                in_line_comment = true;
                i += 2;
            }
            b'/' if i + 1 < len && bytes[i + 1] == b'*' => {
                in_block_comment = true;
                i += 2;
            }
            b';' => {
                let slice = input[stmt_start..i].trim();
                if !slice.is_empty() {
                    complete.push(ParsedStatement {
                        sql: slice.to_string(),
                        expanded: false,
                    });
                }
                i += 1;
                stmt_start = i;
            }
            b'\\' if i + 1 < len && (bytes[i + 1] == b'G' || bytes[i + 1] == b'g') => {
                let slice = input[stmt_start..i].trim();
                if !slice.is_empty() {
                    complete.push(ParsedStatement {
                        sql: slice.to_string(),
                        expanded: bytes[i + 1] == b'G',
                    });
                }
                i += 2;
                stmt_start = i;
            }
            _ => i += 1,
        }
    }

    let remainder = input[stmt_start..].to_string();
    SplitResult {
        complete,
        remainder,
    }
}

/// Applies ANSI SQL syntax highlighting to an interactive input line (returns `line` unchanged when `!use_color`).
pub fn highlight_sql_line(line: &str, use_color: bool) -> String {
    if !use_color || line.is_empty() {
        return line.to_string();
    }
    let trimmed = line.trim_start();
    if trimmed.starts_with('\\') {
        let lead = line.len() - trimmed.len();
        let cmd_end = trimmed
            .find(char::is_whitespace)
            .map(|k| lead + k)
            .unwrap_or(line.len());
        let mut out = String::with_capacity(line.len() + 16);
        out.push_str(&line[..lead]);
        out.push_str("\x1b[1;35m");
        out.push_str(&line[lead..cmd_end]);
        out.push_str("\x1b[0m");
        out.push_str(&line[cmd_end..]);
        return out;
    }

    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut out = String::with_capacity(line.len() + 32);

    while i < len {
        let b = bytes[i];
        // Line comment `-- ...`
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            out.push_str("\x1b[90m");
            out.push_str(&line[i..]);
            out.push_str("\x1b[0m");
            break;
        }
        // Single-quoted string literal
        if b == b'\'' {
            let start = i;
            i += 1;
            while i < len {
                if bytes[i] == b'\'' {
                    i += 1;
                    if i < len && bytes[i] == b'\'' {
                        i += 1;
                        continue;
                    }
                    break;
                }
                if bytes[i] == b'\\' && i + 1 < len {
                    i += 2;
                    continue;
                }
                i += 1;
            }
            out.push_str("\x1b[32m");
            out.push_str(&line[start..i]);
            out.push_str("\x1b[0m");
            continue;
        }
        // Quoted identifier `"..."` or `` `...` ``
        if b == b'"' || b == b'`' {
            let quote = b;
            let start = i;
            i += 1;
            while i < len {
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push_str("\x1b[36m");
            out.push_str(&line[start..i]);
            out.push_str("\x1b[0m");
            continue;
        }
        // Numeric literal
        if b.is_ascii_digit() {
            let start = i;
            while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            out.push_str("\x1b[33m");
            out.push_str(&line[start..i]);
            out.push_str("\x1b[0m");
            continue;
        }
        // Identifier or SQL keyword (uses dinkydb-sql's canonical Keyword::from_ident)
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &line[start..i];
            if Keyword::from_ident(word).is_some() || is_extra_sql_keyword(word) {
                out.push_str("\x1b[1;34m");
                out.push_str(word);
                out.push_str("\x1b[0m");
            } else {
                out.push_str(word);
            }
            continue;
        }
        // Single UTF-8 char passthrough
        let ch = line[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_extra_sql_keyword(w: &str) -> bool {
    matches!(
        w.to_ascii_lowercase().as_str(),
        "show"
            | "describe"
            | "desc"
            | "use"
            | "tables"
            | "databases"
            | "vacuum"
            | "analyze"
            | "attach"
            | "detach"
            | "decimal"
            | "count"
            | "sum"
            | "avg"
            | "min"
            | "max"
            | "coalesce"
            | "now"
    )
}

const META_COMMANDS: &[&str] = &[
    "\\?",
    "\\help",
    "\\l",
    "\\databases",
    "\\use",
    "\\c",
    "\\dt",
    "\\d",
    "\\x",
    "\\format",
    "\\timing",
    "\\color",
    "\\status",
    "\\explain",
    "\\clear",
    "\\i",
    "\\o",
    "\\q",
];

const COMPLETION_KEYWORDS: &[&str] = &[
    "SELECT",
    "FROM",
    "WHERE",
    "INSERT",
    "INTO",
    "VALUES",
    "UPDATE",
    "SET",
    "DELETE",
    "CREATE",
    "TABLE",
    "INDEX",
    "VIEW",
    "LIVE",
    "DROP",
    "ALTER",
    "ORDER BY",
    "GROUP BY",
    "HAVING",
    "LIMIT",
    "OFFSET",
    "JOIN",
    "LEFT JOIN",
    "INNER JOIN",
    "DISTINCT",
    "RETURNING",
    "EXPLAIN",
    "BEGIN",
    "COMMIT",
    "ROLLBACK",
    "VACUUM",
    "ANALYZE",
    "SHOW TABLES",
    "SHOW DATABASES",
    "DESCRIBE",
];

/// Returns matching Tab-completion candidates for the token ending at byte offset `cursor`.
pub fn complete_token(
    line: &str,
    cursor: usize,
    tables: &[String],
    databases: &[String],
) -> (usize, Vec<String>) {
    let prefix = &line[..cursor.min(line.len())];
    let tok_start = prefix
        .rfind(|c: char| c.is_whitespace() || matches!(c, '(' | ',' | ';' | '.'))
        .map(|i| i + 1)
        .unwrap_or(0);
    let needle = &prefix[tok_start..];
    if needle.is_empty() {
        return (tok_start, Vec::new());
    }

    let mut matches = Vec::new();
    let trimmed_before = prefix[..tok_start].trim();

    if needle.starts_with('\\') {
        for &cmd in META_COMMANDS {
            if cmd.starts_with(needle) {
                matches.push(cmd.to_string());
            }
        }
        return (tok_start, matches);
    }

    // After `\use` / `\c` / `USE`, complete database names.
    let lower_before = trimmed_before.to_ascii_lowercase();
    if lower_before == "\\use" || lower_before == "\\c" || lower_before == "use" {
        let low = needle.to_ascii_lowercase();
        for db in databases {
            if db.to_ascii_lowercase().starts_with(&low) {
                matches.push(db.clone());
            }
        }
        return (tok_start, matches);
    }

    // Tables + SQL keywords.
    let low = needle.to_ascii_lowercase();
    for tbl in tables {
        if tbl.to_ascii_lowercase().starts_with(&low) {
            matches.push(tbl.clone());
        }
    }
    let up = needle.to_ascii_uppercase();
    for &kw in COMPLETION_KEYWORDS {
        if kw.starts_with(&up) {
            matches.push(kw.to_string());
        }
    }
    matches.sort();
    matches.dedup();
    (tok_start, matches)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_semicolons_and_vertical_g_ignoring_quotes() {
        let r = split_statements("SELECT 'a;b' FROM t; SELECT 1\\G SELECT 2");
        assert_eq!(r.complete.len(), 2);
        assert_eq!(r.complete[0].sql, "SELECT 'a;b' FROM t");
        assert!(!r.complete[0].expanded);
        assert_eq!(r.complete[1].sql, "SELECT 1");
        assert!(r.complete[1].expanded);
        assert_eq!(r.remainder.trim(), "SELECT 2");
    }

    #[test]
    fn completes_meta_and_tables() {
        let tables = vec!["users".into(), "user_sessions".into()];
        let (start, cands) = complete_token("SELECT * FROM us", 16, &tables, &[]);
        assert_eq!(start, 14);
        assert!(cands.iter().any(|c| c == "users"));
        assert!(cands.iter().any(|c| c == "user_sessions"));
    }
}
