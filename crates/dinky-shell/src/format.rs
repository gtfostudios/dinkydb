//! Result table & value formatters with runtime SIMD (`gtfo-hw`) control-byte scanning,
//! `gtfo-sec` Trojan-Source/ANSI escape scrubbing, and `jarrah-json` JSONB pretty formatting.

use std::fmt::Write as _;

use dinkydb::{format_decimal, format_unix_utc, Value};
use dinkydb_hw::{scan_any2, scan_byte};
use dinkydb_sec::scrub_untrusted_text;

/// Output display format selectable via `\format <mode>` or `--format <mode>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutputFormat {
    /// Clean Unicode box-drawing table (`┌─┬─┐`).
    #[default]
    Box,
    /// Pure 7-bit ASCII table (`+---+---+`) for legacy `cmd.exe` / non-UTF-8 terminals.
    Ascii,
    /// Vertical key/value record cards (`-[ RECORD 1 ]---`, toggled via `\x` or `\G`).
    Expanded,
    /// RFC 4180 CSV with header row.
    Csv,
    /// Tab-separated values (ideal for Unix pipes and scripts).
    Tsv,
    /// JSON array of objects.
    Json,
    /// Newline-delimited JSON objects (NDJSON, streaming-friendly).
    Ndjson,
    /// GTFO Agent-Readable Compact TSV (`@dinky-client` + `#rows[shown/total]` + `> omitted=`).
    Ai,
}

impl OutputFormat {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "box" | "table" | "unicode" => Some(Self::Box),
            "ascii" | "plain" => Some(Self::Ascii),
            "expanded" | "vertical" | "x" => Some(Self::Expanded),
            "csv" => Some(Self::Csv),
            "tsv" | "tab" => Some(Self::Tsv),
            "json" => Some(Self::Json),
            "ndjson" | "jsonl" => Some(Self::Ndjson),
            "ai" => Some(Self::Ai),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Box => "box",
            Self::Ascii => "ascii",
            Self::Expanded => "expanded",
            Self::Csv => "csv",
            Self::Tsv => "tsv",
            Self::Json => "json",
            Self::Ndjson => "ndjson",
            Self::Ai => "ai",
        }
    }
}

/// Sanitizes untrusted DB text for terminal display using SIMD fast-path (`gtfo-hw::scan_byte` / `scan_any2`)
/// + `gtfo-sec::scrub_untrusted_text` to block ANSI escape injection and bidi/ZW attacks.
pub fn sanitize_terminal_cell(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let len = bytes.len();
    // Fast path: SIMD scan checks for ESC (0x1b), CR/LF, or any remaining control/high bytes.
    let has_esc = scan_byte(bytes, 0x1b, 0) < len;
    let has_nl = scan_any2(bytes, b'\n', b'\r', 0) < len;
    let has_other_ctrl_or_high =
        !has_esc && !has_nl && bytes.iter().any(|&b| !(0x20..0x7f).contains(&b));
    if !has_esc && !has_nl && !has_other_ctrl_or_high {
        return raw.to_string();
    }

    // 1. Strip bidi/invisible Trojan-Source characters first if non-ASCII is present.
    let has_high = bytes.iter().any(|&b| b >= 0x80);
    let scrubbed = if has_high {
        scrub_untrusted_text(raw, raw.len().saturating_add(64))
    } else {
        raw.to_string()
    };

    // 2. Replace control characters (including ESC 0x1B) with safe visible glyphs so malicious
    //    cell content can never spoof terminal prompts, titles, or ANSI sequences.
    let mut out = String::with_capacity(scrubbed.len());
    for ch in scrubbed.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("  "),
            c if c.is_control() => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Formats a typed [`dinkydb::Value`] into a human-readable display string.
pub fn format_value(v: &Value, pretty_json: bool) -> String {
    match v {
        Value::Null => "NULL".to_string(),
        Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Value::Int(i) => i.to_string(),
        Value::Float(f) => {
            if f.is_nan() {
                "NaN".to_string()
            } else if f.is_infinite() {
                if f.is_sign_positive() { "Infinity" } else { "-Infinity" }.to_string()
            } else {
                f.to_string()
            }
        }
        Value::Decimal(mantissa, scale) => format_decimal(*mantissa, *scale),
        Value::Text(s) => {
            if pretty_json && looks_like_json(s) && dinkydb_json_tape::LazyDocument::parse(s).is_ok() {
                return sanitize_multiline_keep_lf(&pretty_print_valid_json(s));
            }
            sanitize_terminal_cell(s)
        }
        Value::Blob(bytes) => format_blob_preview(bytes),
        Value::Timestamp(secs) => format_unix_utc(*secs, true),
        Value::Uuid(u) => format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
            u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
        ),
        Value::Ip(ip) => ip.to_string(),
    }
}

fn looks_like_json(s: &str) -> bool {
    let t = s.trim();
    (t.starts_with('{') && t.ends_with('}')) || (t.starts_with('[') && t.ends_with(']'))
}

fn sanitize_multiline_keep_lf(raw: &str) -> String {
    let scrubbed = scrub_untrusted_text(raw, raw.len().saturating_add(64));
    let mut out = String::with_capacity(scrubbed.len());
    for ch in scrubbed.chars() {
        if ch == '\n' {
            out.push('\n');
        } else if ch.is_control() {
            let _ = write!(out, "\\x{:02x}", ch as u32);
        } else {
            out.push(ch);
        }
    }
    out
}

/// Indents already-validated (`jarrah-json`) JSON text cleanly for `\x` expanded display.
fn pretty_print_valid_json(src: &str) -> String {
    let mut out = String::with_capacity(src.len() + 32);
    let mut indent = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    for ch in src.chars() {
        if in_str {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_str = true;
                out.push(ch);
            }
            '{' | '[' => {
                out.push(ch);
                indent += 2;
                out.push('\n');
                for _ in 0..indent {
                    out.push(' ');
                }
            }
            '}' | ']' => {
                indent = indent.saturating_sub(2);
                out.push('\n');
                for _ in 0..indent {
                    out.push(' ');
                }
                out.push(ch);
            }
            ',' => {
                out.push(',');
                out.push('\n');
                for _ in 0..indent {
                    out.push(' ');
                }
            }
            ':' => out.push_str(": "),
            c if c.is_whitespace() => {}
            c => out.push(c),
        }
    }
    out
}

fn format_blob_preview(bytes: &[u8]) -> String {
    const MAX_PREVIEW: usize = 32;
    let shown = bytes.len().min(MAX_PREVIEW);
    let mut out = String::with_capacity(4 + shown * 2 + 16);
    out.push_str("0x");
    for &b in &bytes[..shown] {
        let _ = write!(out, "{b:02x}");
    }
    if bytes.len() > MAX_PREVIEW {
        let _ = write!(out, "... ({} B)", bytes.len());
    }
    out
}

/// Renders rows in the selected [`OutputFormat`].
pub fn render_result_rows(
    columns: &[String],
    rows: &[Vec<Value>],
    format: OutputFormat,
    use_color: bool,
    term_cols: usize,
) -> String {
    match format {
        OutputFormat::Box => render_grid(columns, rows, true, use_color, term_cols),
        OutputFormat::Ascii => render_grid(columns, rows, false, use_color, term_cols),
        OutputFormat::Expanded => render_expanded(columns, rows, use_color),
        OutputFormat::Csv => render_delimited(columns, rows, ','),
        OutputFormat::Tsv => render_delimited(columns, rows, '\t'),
        OutputFormat::Json => render_json(columns, rows, false),
        OutputFormat::Ndjson => render_json(columns, rows, true),
        OutputFormat::Ai => crate::ai::render_ai_rows(
            "dinky-client",
            columns,
            rows,
            crate::ai::DEFAULT_AI_TOP,
            None,
        ),
    }
}

fn display_width(s: &str) -> usize {
    s.chars().count()
}

fn is_numeric_value(v: &Value) -> bool {
    matches!(v, Value::Int(_) | Value::Float(_) | Value::Decimal(_, _))
}

fn render_grid(
    columns: &[String],
    rows: &[Vec<Value>],
    unicode: bool,
    use_color: bool,
    term_cols: usize,
) -> String {
    if columns.is_empty() {
        return String::new();
    }
    let col_count = columns.len();
    let headers: Vec<String> = columns.iter().map(|c| sanitize_terminal_cell(c)).collect();
    let mut widths: Vec<usize> = headers.iter().map(|h| display_width(h)).collect();
    let mut rendered_rows: Vec<Vec<(String, bool, bool)>> = Vec::with_capacity(rows.len());

    // 1. Pre-format cells and compute column widths + right-align flags.
    for row in rows {
        let mut r_cells = Vec::with_capacity(col_count);
        for (c, width) in widths.iter_mut().enumerate() {
            let val = row.get(c).unwrap_or(&Value::Null);
            let is_null = matches!(val, Value::Null);
            let is_num = is_numeric_value(val);
            let txt = format_value(val, false);
            let w = display_width(&txt);
            if w > *width {
                *width = w;
            }
            r_cells.push((txt, is_null, is_num));
        }
        rendered_rows.push(r_cells);
    }

    // 2. Cap very wide text columns gently if the table wildly overflows terminal width.
    let max_table_w = term_cols.max(80);
    let overhead = col_count * 3 + 1;
    let total_w: usize = widths.iter().sum::<usize>() + overhead;
    if total_w > max_table_w && col_count > 0 {
        let max_col = ((max_table_w.saturating_sub(overhead)) / col_count).max(16);
        for w in &mut widths {
            if *w > max_col {
                *w = max_col;
            }
        }
    }

    let (tl, tm, tr, h, v, ml, mm, mr, bl, bm, br) = if unicode {
        ("┌", "┬", "┐", "─", "│", "├", "┼", "┤", "└", "┴", "┘")
    } else {
        ("+", "+", "+", "-", "|", "+", "+", "+", "+", "+", "+")
    };

    let mut out = String::with_capacity(256 + rows.len() * 64);
    let dim_border = if use_color { "\x1b[90m" } else { "" };
    let hdr_style = if use_color { "\x1b[1;36m" } else { "" };
    let null_style = if use_color { "\x1b[2;3m" } else { "" };
    let num_style = if use_color { "\x1b[33m" } else { "" };
    let reset = if use_color { "\x1b[0m" } else { "" };

    let write_rule = |buf: &mut String, left: &str, mid: &str, right: &str| {
        buf.push_str(dim_border);
        buf.push_str(left);
        for (i, &w) in widths.iter().enumerate() {
            for _ in 0..(w + 2) {
                buf.push_str(h);
            }
            if i + 1 < widths.len() {
                buf.push_str(mid);
            }
        }
        buf.push_str(right);
        buf.push_str(reset);
        buf.push('\n');
    };

    // 3. Emit header rule, column names, separator, rows, and bottom rule.
    write_rule(&mut out, tl, tm, tr);
    out.push_str(dim_border);
    out.push_str(v);
    out.push_str(reset);
    for (i, hdr) in headers.iter().enumerate() {
        let cell = truncate_cell(hdr, widths[i]);
        let pad = widths[i].saturating_sub(display_width(&cell));
        out.push(' ');
        out.push_str(hdr_style);
        out.push_str(&cell);
        out.push_str(reset);
        for _ in 0..pad {
            out.push(' ');
        }
        out.push(' ');
        out.push_str(dim_border);
        out.push_str(v);
        out.push_str(reset);
    }
    out.push('\n');
    write_rule(&mut out, ml, mm, mr);

    for r_cells in &rendered_rows {
        out.push_str(dim_border);
        out.push_str(v);
        out.push_str(reset);
        for (i, (txt, is_null, is_num)) in r_cells.iter().enumerate() {
            let cell = truncate_cell(txt, widths[i]);
            let pad = widths[i].saturating_sub(display_width(&cell));
            out.push(' ');
            if *is_num {
                for _ in 0..pad {
                    out.push(' ');
                }
            }
            if *is_null {
                out.push_str(null_style);
                out.push_str(&cell);
                out.push_str(reset);
            } else if *is_num {
                out.push_str(num_style);
                out.push_str(&cell);
                out.push_str(reset);
            } else {
                out.push_str(&cell);
            }
            if !*is_num {
                for _ in 0..pad {
                    out.push(' ');
                }
            }
            out.push(' ');
            out.push_str(dim_border);
            out.push_str(v);
            out.push_str(reset);
        }
        out.push('\n');
    }
    write_rule(&mut out, bl, bm, br);
    out
}

fn truncate_cell(s: &str, max_w: usize) -> String {
    if display_width(s) <= max_w {
        return s.to_string();
    }
    if max_w <= 1 {
        return "…".to_string();
    }
    let mut out = String::with_capacity(max_w + 3);
    for ch in s.chars().take(max_w - 1) {
        out.push(ch);
    }
    out.push('…');
    out
}

fn render_expanded(columns: &[String], rows: &[Vec<Value>], use_color: bool) -> String {
    let headers: Vec<String> = columns.iter().map(|c| sanitize_terminal_cell(c)).collect();
    let key_w = headers.iter().map(|h| display_width(h)).max().unwrap_or(0);
    let mut out = String::new();
    let dim = if use_color { "\x1b[90m" } else { "" };
    let key_c = if use_color { "\x1b[1;36m" } else { "" };
    let null_c = if use_color { "\x1b[2;3m" } else { "" };
    let reset = if use_color { "\x1b[0m" } else { "" };

    for (idx, row) in rows.iter().enumerate() {
        let _ = writeln!(
            out,
            "{dim}─[ RECORD {} ]────────────────────{reset}",
            idx + 1
        );
        for (c, hdr) in headers.iter().enumerate() {
            let val = row.get(c).unwrap_or(&Value::Null);
            let formatted = format_value(val, true);
            let pad = key_w.saturating_sub(display_width(hdr));
            let mut lines = formatted.lines();
            let first = lines.next().unwrap_or("");
            for _ in 0..pad {
                out.push(' ');
            }
            if matches!(val, Value::Null) {
                let _ = writeln!(
                    out,
                    "{key_c}{hdr}{reset} {dim}│{reset} {null_c}{first}{reset}"
                );
            } else {
                let _ = writeln!(out, "{key_c}{hdr}{reset} {dim}│{reset} {first}");
            }
            for cont in lines {
                for _ in 0..key_w {
                    out.push(' ');
                }
                let _ = writeln!(out, " {dim}│{reset} {cont}");
            }
        }
    }
    out
}

fn render_delimited(columns: &[String], rows: &[Vec<Value>], sep: char) -> String {
    let mut out = String::new();
    for (i, col) in columns.iter().enumerate() {
        if i > 0 {
            out.push(sep);
        }
        write_delimited_field(&mut out, col, sep);
    }
    out.push('\n');
    for row in rows {
        for i in 0..columns.len() {
            if i > 0 {
                out.push(sep);
            }
            let val = row.get(i).unwrap_or(&Value::Null);
            if matches!(val, Value::Null) {
                if sep == '\t' {
                    out.push_str("\\N");
                }
            } else {
                let txt = format_value(val, false);
                write_delimited_field(&mut out, &txt, sep);
            }
        }
        out.push('\n');
    }
    out
}

fn write_delimited_field(out: &mut String, field: &str, sep: char) {
    if sep == '\t' {
        for ch in field.chars() {
            match ch {
                '\t' => out.push_str("\\t"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                _ => out.push(ch),
            }
        }
        return;
    }
    let needs_quote =
        field.contains(sep) || field.contains('"') || field.contains('\n') || field.contains('\r');
    if !needs_quote {
        out.push_str(field);
        return;
    }
    out.push('"');
    for ch in field.chars() {
        if ch == '"' {
            out.push_str("\"\"");
        } else {
            out.push(ch);
        }
    }
    out.push('"');
}

fn render_json(columns: &[String], rows: &[Vec<Value>], ndjson: bool) -> String {
    let mut out = String::new();
    if !ndjson {
        out.push('[');
        if !rows.is_empty() {
            out.push('\n');
        }
    }
    for (r_idx, row) in rows.iter().enumerate() {
        if !ndjson {
            out.push_str("  ");
        }
        out.push('{');
        for (c_idx, col) in columns.iter().enumerate() {
            if c_idx > 0 {
                out.push_str(", ");
            }
            write_json_string(&mut out, col);
            out.push_str(": ");
            let val = row.get(c_idx).unwrap_or(&Value::Null);
            write_json_value(&mut out, val);
        }
        out.push('}');
        if !ndjson && r_idx + 1 < rows.len() {
            out.push(',');
        }
        out.push('\n');
    }
    if !ndjson {
        out.push_str("]\n");
    }
    out
}

fn write_json_value(out: &mut String, v: &Value) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Int(i) => {
            let _ = write!(out, "{i}");
        }
        Value::Float(f) if f.is_finite() => {
            let _ = write!(out, "{f}");
        }
        Value::Float(_) => out.push_str("null"),
        Value::Decimal(m, s) => write_json_string(out, &format_decimal(*m, *s)),
        Value::Text(t) => write_json_string(out, t),
        Value::Blob(b) => write_json_string(out, &format_blob_preview(b)),
        Value::Timestamp(ts) => write_json_string(out, &format_unix_utc(*ts, true)),
        Value::Uuid(_) | Value::Ip(_) => write_json_string(out, &format_value(v, false)),
    }
}

fn write_json_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_blocks_ansi_and_bidi_injection() {
        let evil = "ok\x1b[31mRED\x1b[0m\u{202E}txt";
        let clean = sanitize_terminal_cell(evil);
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\u{202E}'));
        assert!(clean.contains("ok"));
    }

    #[test]
    fn renders_box_and_ascii_and_json() {
        let cols = vec!["id".into(), "name".into(), "amount".into()];
        let rows = vec![vec![
            Value::Int(1),
            Value::Text("alice".into()),
            Value::Decimal(12345, 2),
        ]];
        let b = render_result_rows(&cols, &rows, OutputFormat::Box, false, 120);
        assert!(b.contains("┌"));
        assert!(b.contains("123.45"));
        let a = render_result_rows(&cols, &rows, OutputFormat::Ascii, false, 120);
        assert!(a.contains("+----"));
        let j = render_result_rows(&cols, &rows, OutputFormat::Ndjson, false, 120);
        assert!(j.contains("\"name\": \"alice\""));
    }
}
