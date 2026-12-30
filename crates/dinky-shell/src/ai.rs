#![forbid(unsafe_code)]
//! GTFO Agent-Readable CLI Output Standard (`--ai`, v1.0) formatter and sanitizer primitives.
//!
//! Shared across `dinky-shell`, `dinky-client`, and `dinky-cli` so every CLI enforces the same
//! six invariants: bounded defaults with 60/40 middle-truncation, explicit `[shown/total]` and
//! `> omitted=` receipts, single-line sanitization (zero tabs/newlines/control bytes/ANSI),
//! explicit header units with rounded floats, affirmative 1-line 0-item receipts, and
//! `!err <tool>:` single-line stderr errors.

use std::fmt::Write as _;

use dinkydb::{format_decimal, format_unix_utc, Value};

/// Default row/item cap for `--ai` tables (`--top 0` disables capping).
pub const DEFAULT_AI_TOP: usize = 25;

/// Default maximum character width for a single TSV cell before 60/40 middle-truncation.
pub const DEFAULT_AI_CELL_CAP: usize = 96;

/// Default maximum character width for path scalars/cells.
pub const DEFAULT_AI_PATH_CAP: usize = 96;

/// Computes how many rows/items to display given `--top` (`0` = all).
#[inline]
pub fn effective_limit(top: usize, total: usize) -> usize {
    if top == 0 {
        total
    } else {
        top.min(total)
    }
}

/// Strips ANSI CSI/OSC escape sequences and collapses every `\t`, `\r`, `\n`, and control byte
/// to a single ASCII space, trimming outer whitespace.
pub fn sanitize_single_line(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    let mut prev_was_ctrl_space = false;

    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                    continue;
                }
                Some(']') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                    continue;
                }
                _ => {
                    if !prev_was_ctrl_space && !out.ends_with(' ') {
                        out.push(' ');
                    }
                    prev_was_ctrl_space = true;
                    continue;
                }
            }
        }
        if ch == '\t' || ch == '\r' || ch == '\n' || ch.is_control() {
            if !prev_was_ctrl_space && !out.ends_with(' ') {
                out.push(' ');
            }
            prev_was_ctrl_space = true;
        } else {
            if ch == ' ' && prev_was_ctrl_space {
                continue;
            }
            prev_was_ctrl_space = false;
            out.push(ch);
        }
    }
    out.trim().to_string()
}

/// Applies 60/40 middle-truncation (`head~tail`) when `s` exceeds `max_chars` (`0` = uncapped).
pub fn middle_truncate(s: &str, max_chars: usize) -> String {
    let total = s.chars().count();
    if max_chars == 0 || total <= max_chars {
        return s.to_string();
    }
    if max_chars == 1 {
        return "~".to_string();
    }
    let budget = max_chars - 1;
    let head_len = (budget * 6) / 10;
    let tail_len = budget - head_len;
    let skip_len = total - head_len - tail_len;

    let mut out = String::with_capacity(max_chars);
    let mut iter = s.chars();
    for _ in 0..head_len {
        if let Some(ch) = iter.next() {
            out.push(ch);
        }
    }
    out.push('~');
    for ch in iter.skip(skip_len) {
        out.push(ch);
    }
    out
}

/// Sanitizes an untrusted TSV cell for single-line safety, returning `-` when empty and
/// applying 60/40 middle-truncation when longer than `max_chars`.
pub fn sanitize_ai_cell(raw: &str, max_chars: usize) -> String {
    let cleaned = sanitize_single_line(raw);
    if cleaned.is_empty() {
        return "-".to_string();
    }
    middle_truncate(&cleaned, max_chars)
}

/// Sanitizes a filesystem path, compacting overlong `/a/b/.../leaf` prefixes before 60/40
/// middle-truncation.
pub fn sanitize_ai_path(raw: &str, max_chars: usize) -> String {
    let cleaned = sanitize_single_line(raw);
    if cleaned.is_empty() {
        return "-".to_string();
    }
    if max_chars > 0 && cleaned.chars().count() > max_chars && cleaned.starts_with('/') {
        if let Some(slash) = cleaned.rfind('/') {
            if slash > 12 && slash + 1 < cleaned.len() {
                let compacted = format!(".../{}", &cleaned[slash + 1..]);
                return middle_truncate(&compacted, max_chars);
            }
        }
    }
    middle_truncate(&cleaned, max_chars)
}

/// Formats a scalar value for an `@<tool> k=v` header line (quoting only if spaces are present).
pub fn sanitize_ai_scalar(raw: &str, max_chars: usize) -> String {
    let cell = sanitize_ai_cell(raw, max_chars);
    if cell.contains(' ') || cell.contains('"') {
        format!("\"{}\"", cell.replace('"', "'"))
    } else {
        cell
    }
}

/// Formats a path scalar for an `@<tool> k=v` header line.
pub fn sanitize_ai_path_scalar(raw: &str, max_chars: usize) -> String {
    let p = sanitize_ai_path(raw, max_chars);
    if p.contains(' ') || p.contains('"') {
        format!("\"{}\"", p.replace('"', "'"))
    } else {
        p
    }
}

/// Formats a byte count in KiB rounded to 1 decimal place (unit lives in header/key name).
#[inline]
pub fn format_kib_1(bytes: u64) -> String {
    format!("{:.1}", bytes as f64 / 1024.0)
}

/// Formats a finite `f64` rounded to 2 decimals (non-finite values become `0.00`).
#[inline]
pub fn format_f64_2(v: f64) -> String {
    if v.is_finite() {
        format!("{v:.2}")
    } else {
        "0.00".to_string()
    }
}

/// Formats a typed [`dinkydb::Value`] into a single-line, ANSI-free, bounded `--ai` TSV cell.
pub fn format_ai_value(v: &Value, max_chars: usize) -> String {
    match v {
        Value::Null => "-".to_string(),
        Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Value::Int(i) => i.to_string(),
        Value::Float(f) => {
            if !f.is_finite() {
                "-".to_string()
            } else if *f != 0.0 && f.abs() < 0.01 {
                format!("{f:.4}")
            } else {
                format!("{f:.2}")
            }
        }
        Value::Decimal(mantissa, scale) => format_decimal(*mantissa, *scale),
        Value::Text(s) => sanitize_ai_cell(s, max_chars),
        Value::Blob(bytes) => {
            const MAX_HEX_BYTES: usize = 24;
            let shown = bytes.len().min(MAX_HEX_BYTES);
            let mut hex = String::with_capacity(2 + shown * 2 + 12);
            hex.push_str("0x");
            for &b in &bytes[..shown] {
                let _ = write!(hex, "{b:02x}");
            }
            if bytes.len() > MAX_HEX_BYTES {
                let _ = write!(hex, "~{}B", bytes.len());
            }
            middle_truncate(&hex, max_chars)
        }
        Value::Timestamp(secs) => format_unix_utc(*secs, true),
        Value::Uuid(u) => format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
            u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
        ),
        Value::Ip(ip) => ip.to_string(),
    }
}

/// Appends `> omitted=<N> next="<hint>"\n` strictly when `total > shown`.
pub fn emit_omitted(out: &mut String, shown: usize, total: usize, next_hint: &str) {
    let omitted = total.saturating_sub(shown);
    if omitted > 0 {
        let safe_hint = sanitize_single_line(next_hint).replace('"', "'");
        let _ = writeln!(out, "> omitted={omitted} next=\"{safe_hint}\"");
    }
}

/// Formats a single-line stderr error per Agent CLI Output Standard (`!err <tool>: <msg>`).
pub fn format_ai_err(tool: &str, msg: &str, hint: Option<&str>) -> String {
    let clean_msg = sanitize_ai_cell(msg, 240);
    match hint {
        Some(h) => {
            let clean_hint = sanitize_ai_cell(h, 120);
            format!("!err {tool}: {clean_msg} [hint: {clean_hint}]")
        }
        None => format!("!err {tool}: {clean_msg}"),
    }
}

/// Renders tabular SQL query rows in `--ai` format:
/// - `@<tool> rows=<N> cols=<M> ms=<t>` (affirmative 1-line receipt when `rows == 0`)
/// - `#rows[shown/total]\tc1\tc2...` schema-once TSV + data rows (when `rows > 0`)
/// - `> omitted=<K> next="--top <N>"` (only when `shown < total`)
pub fn render_ai_rows(
    tool: &str,
    columns: &[String],
    rows: &[Vec<Value>],
    top: usize,
    elapsed_ms: Option<f64>,
) -> String {
    let total = rows.len();
    let cols = columns.len();
    let shown = effective_limit(top, total);
    let ms = format_f64_2(elapsed_ms.unwrap_or(0.0));

    let mut out = String::with_capacity(64 + shown * 48);
    let _ = writeln!(out, "@{tool} rows={total} cols={cols} ms={ms}");
    if total == 0 || cols == 0 {
        return out;
    }

    let _ = write!(out, "#rows[{shown}/{total}]");
    for col in columns {
        out.push('\t');
        out.push_str(&sanitize_ai_cell(col, 64));
    }
    out.push('\n');

    for row in rows.iter().take(shown) {
        for c in 0..cols {
            if c > 0 {
                out.push('\t');
            }
            let val = row.get(c).unwrap_or(&Value::Null);
            out.push_str(&format_ai_value(val, DEFAULT_AI_CELL_CAP));
        }
        out.push('\n');
    }

    emit_omitted(&mut out, shown, total, &format!("--top {total}"));
    out
}

/// Renders an affected-row DML receipt in `--ai` format.
pub fn render_ai_affected(tool: &str, count: u64, last_auto_id: u64, elapsed_ms: f64) -> String {
    let ms = format_f64_2(elapsed_ms);
    if last_auto_id > 0 {
        format!("@{tool} affected={count} last_auto_id={last_auto_id} ms={ms}\n")
    } else {
        format!("@{tool} affected={count} ms={ms}\n")
    }
}

/// Renders a SQL engine text/EXPLAIN message in `--ai` format.
pub fn render_ai_message(tool: &str, msg: &str, elapsed_ms: f64, top: usize) -> String {
    let ms = format_f64_2(elapsed_ms);
    let lines: Vec<&str> = msg.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.len() <= 1 {
        let scalar = sanitize_ai_scalar(lines.first().copied().unwrap_or(""), DEFAULT_AI_CELL_CAP);
        return format!("@{tool} ok=true msg={scalar} ms={ms}\n");
    }
    let total = lines.len();
    let shown = effective_limit(top, total);
    let mut out = String::with_capacity(64 + shown * 48);
    let _ = writeln!(out, "@{tool} ok=true lines={total} ms={ms}");
    let _ = writeln!(out, "#lines[{shown}/{total}]\tline");
    for line in lines.iter().take(shown) {
        let _ = writeln!(out, "{}", sanitize_ai_cell(line, DEFAULT_AI_CELL_CAP));
    }
    emit_omitted(&mut out, shown, total, &format!("--top {total}"));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_ansi_and_collapses_controls_and_empty() {
        assert_eq!(sanitize_ai_cell("", 96), "-");
        assert_eq!(sanitize_ai_cell("   \t\r\n  ", 96), "-");
        assert_eq!(
            sanitize_ai_cell("hello\tworld\r\nfoo\x07bar", 96),
            "hello world foo bar"
        );
        assert_eq!(
            sanitize_ai_cell("\x1b[1;31mERROR\x1b[0m\ttext", 96),
            "ERROR text"
        );
        assert_eq!(sanitize_ai_cell("a\x1b]0;title\x07b", 96), "ab");
    }

    #[test]
    fn middle_truncation_preserves_60_40_head_and_tail() {
        let input = "0123456789abcdefghij"; // 20 chars
        let trunc = middle_truncate(input, 11); // budget=10 => head=6, tail=4
        assert_eq!(trunc.chars().count(), 11);
        assert_eq!(trunc, "012345~ghij");
        assert_eq!(middle_truncate("short", 10), "short");
        assert_eq!(middle_truncate("anything", 0), "anything");
    }

    #[test]
    fn path_compaction_shortens_deep_unix_paths() {
        let deep = "/very/long/nested/directory/structure/for/testing/databases/prod.dinky";
        let compact = sanitize_ai_path(deep, 32);
        assert!(compact.starts_with(".../prod.dinky"));
        assert!(compact.chars().count() <= 32);
    }

    #[test]
    fn render_ai_rows_emits_zero_row_receipt_and_omission_receipt() {
        let cols = vec!["id".into(), "name".into()];
        let empty = render_ai_rows("dinky-client", &cols, &[], 25, Some(1.234));
        assert_eq!(empty, "@dinky-client rows=0 cols=2 ms=1.23\n");

        let rows = vec![
            vec![
                Value::Int(1),
                Value::Text("alice\t\x1b[32mhi\x1b[0m".into()),
            ],
            vec![Value::Int(2), Value::Null],
            vec![Value::Int(3), Value::Text("".into())],
        ];
        let capped = render_ai_rows("dinky-client", &cols, &rows, 2, Some(2.5));
        let lines: Vec<&str> = capped.lines().collect();
        assert_eq!(lines[0], "@dinky-client rows=3 cols=2 ms=2.50");
        assert_eq!(lines[1], "#rows[2/3]\tid\tname");
        assert_eq!(lines[2], "1\talice hi");
        assert_eq!(lines[3], "2\t-");
        assert_eq!(lines[4], "> omitted=1 next=\"--top 3\"");
        assert!(!capped.contains('\x1b'));

        // `--top 0` returns all rows with zero omitted receipt.
        let all = render_ai_rows("dinky-client", &cols, &rows, 0, Some(0.5));
        assert!(!all.contains("> omitted="));
        assert!(all.contains("#rows[3/3]\tid\tname"));
        assert!(all.contains("3\t-"));
    }

    #[test]
    fn format_ai_err_is_single_line_and_ansi_free() {
        let err = format_ai_err(
            "dinky-client",
            "bad\nquery\x1b[31m!\x1b[0m",
            Some("check\tsyntax"),
        );
        assert_eq!(err, "!err dinky-client: bad query! [hint: check syntax]");
    }
}
