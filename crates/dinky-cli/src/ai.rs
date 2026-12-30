#![forbid(unsafe_code)]
//! `dinky` CLI `--ai` (GTFO Agent-Readable CLI Output Standard v1.0) formatting helpers.

use std::fmt::Write as _;
use std::process::ExitCode;

use dinkydb::Value;

pub use dinky_shell::ai::{
    emit_omitted, format_ai_err, format_ai_value, format_f64_2, format_kib_1, sanitize_ai_cell,
    sanitize_ai_path, sanitize_ai_path_scalar, sanitize_ai_scalar, DEFAULT_AI_CELL_CAP,
    DEFAULT_AI_PATH_CAP, DEFAULT_AI_TOP,
};

/// Default row cap for `dinky --ai` tables (`--top 0` shows all).
pub const DEFAULT_TOP: usize = DEFAULT_AI_TOP;

/// Computes how many rows to show given `--top` (`0` = all).
#[inline]
pub fn effective_limit(top: usize, total: usize) -> usize {
    dinky_shell::ai::effective_limit(top, total)
}

/// Prints a single-line standard `!err dinky: ...` diagnostic to stderr.
pub fn print_err(msg: &str, hint: Option<&str>) {
    eprintln!("{}", format_ai_err("dinky", msg, hint));
}

/// Rejects mutually exclusive `--ai` and `--json` flags with `!err dinky:` on stderr.
pub fn check_ai_json_conflict(ai_out: bool, json_out: bool) -> Result<(), ExitCode> {
    if ai_out && json_out {
        print_err(
            "--ai and --json are mutually exclusive",
            Some("pass either --ai or --json"),
        );
        return Err(ExitCode::FAILURE);
    }
    Ok(())
}

/// Parses `--top <N>` (`0` = all, `> 0` = row cap).
pub fn parse_top_arg(val: Option<&String>) -> Result<usize, String> {
    let raw = val.ok_or_else(|| "--top requires a non-negative integer (0 = all)".to_string())?;
    raw.parse::<usize>()
        .map_err(|_| format!("invalid --top '{raw}' (expected non-negative integer, 0 = all)"))
}

/// Renders `dinky exec --ai` tabular rows (`@dinky cmd=exec ...` + `#rows[shown/total]` TSV).
pub fn render_exec_rows(
    columns: &[String],
    rows: &[Vec<Value>],
    top: usize,
    elapsed_ms: f64,
) -> String {
    let total = rows.len();
    let cols = columns.len();
    let shown = effective_limit(top, total);
    let ms = format_f64_2(elapsed_ms);

    let mut out = String::with_capacity(64 + shown * 48);
    let _ = writeln!(out, "@dinky cmd=exec rows={total} cols={cols} ms={ms}");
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

/// Renders `dinky exec --ai` DML affected receipt (with optional `RETURNING` rows).
pub fn render_exec_affected(
    count: usize,
    returning: Option<&(Vec<String>, Vec<Vec<Value>>)>,
    top: usize,
    elapsed_ms: f64,
) -> String {
    let ms = format_f64_2(elapsed_ms);
    let Some((cols, rows)) = returning else {
        return format!("@dinky cmd=exec affected={count} ms={ms}\n");
    };

    let total = rows.len();
    let shown = effective_limit(top, total);
    let mut out = String::with_capacity(64 + shown * 48);
    let _ = writeln!(
        out,
        "@dinky cmd=exec affected={count} rows={total} cols={} ms={ms}",
        cols.len()
    );
    if total == 0 || cols.is_empty() {
        return out;
    }

    let _ = write!(out, "#rows[{shown}/{total}]");
    for col in cols {
        out.push('\t');
        out.push_str(&sanitize_ai_cell(col, 64));
    }
    out.push('\n');

    for row in rows.iter().take(shown) {
        for c in 0..cols.len() {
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

/// Renders `dinky exec --ai` `EXPLAIN` output.
pub fn render_exec_explain(plan: &str, top: usize, elapsed_ms: f64) -> String {
    let ms = format_f64_2(elapsed_ms);
    let lines: Vec<&str> = plan.lines().filter(|l| !l.trim().is_empty()).collect();
    let total = lines.len();
    let shown = effective_limit(top, total);
    let mut out = String::with_capacity(64 + shown * 48);
    let _ = writeln!(out, "@dinky cmd=exec kind=explain lines={total} ms={ms}");
    if total == 0 {
        return out;
    }
    let _ = writeln!(out, "#plan[{shown}/{total}]\tline");
    for line in lines.iter().take(shown) {
        let _ = writeln!(out, "{}", sanitize_ai_cell(line, DEFAULT_AI_CELL_CAP));
    }
    emit_omitted(&mut out, shown, total, &format!("--top {total}"));
    out
}

/// Renders `dinky exec --ai` status/DDL receipt.
pub fn render_exec_ok(msg: &str, elapsed_ms: f64) -> String {
    let ms = format_f64_2(elapsed_ms);
    let scalar = sanitize_ai_scalar(msg, DEFAULT_AI_CELL_CAP);
    format!("@dinky cmd=exec ok=true msg={scalar} ms={ms}\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ai_json_mutual_exclusion_returns_err() {
        assert!(check_ai_json_conflict(false, false).is_ok());
        assert!(check_ai_json_conflict(true, false).is_ok());
        assert!(check_ai_json_conflict(false, true).is_ok());
        assert!(check_ai_json_conflict(true, true).is_err());
    }

    #[test]
    fn parse_top_accepts_zero_and_positive_and_rejects_bad() {
        assert_eq!(parse_top_arg(Some(&"0".to_string())).unwrap(), 0);
        assert_eq!(parse_top_arg(Some(&"15".to_string())).unwrap(), 15);
        assert!(parse_top_arg(Some(&"-1".to_string())).is_err());
        assert!(parse_top_arg(None).is_err());
    }

    #[test]
    fn render_exec_rows_handles_zero_capped_and_uncapped() {
        let cols = vec!["id".to_string(), "note".to_string()];
        let zero = render_exec_rows(&cols, &[], 25, 0.42);
        assert_eq!(zero, "@dinky cmd=exec rows=0 cols=2 ms=0.42\n");

        let rows = vec![
            vec![Value::Int(1), Value::Text("line1\nline2\ttab".to_string())],
            vec![Value::Int(2), Value::Null],
            vec![Value::Int(3), Value::Text("third".to_string())],
        ];
        let capped = render_exec_rows(&cols, &rows, 2, 1.5);
        let lines: Vec<&str> = capped.lines().collect();
        assert_eq!(lines[0], "@dinky cmd=exec rows=3 cols=2 ms=1.50");
        assert_eq!(lines[1], "#rows[2/3]\tid\tnote");
        assert_eq!(lines[2], "1\tline1 line2 tab");
        assert_eq!(lines[3], "2\t-");
        assert_eq!(lines[4], "> omitted=1 next=\"--top 3\"");

        let all = render_exec_rows(&cols, &rows, 0, 1.5);
        assert!(all.contains("#rows[3/3]\tid\tnote"));
        assert!(!all.contains("> omitted="));
    }

    #[test]
    fn render_exec_affected_and_explain_receipts() {
        let aff = render_exec_affected(4, None, 25, 0.8);
        assert_eq!(aff, "@dinky cmd=exec affected=4 ms=0.80\n");

        let ret_cols = vec!["id".to_string()];
        let ret_rows = vec![vec![Value::Int(10)], vec![Value::Int(11)]];
        let aff_ret = render_exec_affected(2, Some(&(ret_cols, ret_rows)), 1, 1.2);
        assert!(aff_ret.contains("@dinky cmd=exec affected=2 rows=2 cols=1 ms=1.20"));
        assert!(aff_ret.contains("#rows[1/2]\tid"));
        assert!(aff_ret.contains("> omitted=1 next=\"--top 2\""));

        let exp = render_exec_explain("SeqScan t\nFilter a = 1\nProject a", 2, 0.3);
        assert!(exp.contains("@dinky cmd=exec kind=explain lines=3 ms=0.30"));
        assert!(exp.contains("#plan[2/3]\tline"));
        assert!(exp.contains("> omitted=1 next=\"--top 3\""));
    }
}
