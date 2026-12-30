//! `#![forbid(unsafe_code)]` VT100/ANSI interactive SQL shell engine (`ShellSession`).
//!
//! Used identically by:
//! - `lemmein-web` over `LMI1` WebSocket `KIND_TERM` / `KIND_RESIZE` frames (`allow_file_io = false`)
//! - `dinky-client` native Linux/Windows/macOS CLI (`allow_file_io = true`)

use std::fmt::Write as _;
use std::path::PathBuf;
use std::time::Instant;

use dinkydb::Value;
use dinkydb_hw::cpu_caps;
use dinkydb_math::{round2, Ewma, Log2Histogram};
use dinkydb_sec::{atomic_write_file, redact_secrets};

use crate::ai::{render_ai_affected, render_ai_message, render_ai_rows, DEFAULT_AI_TOP};
use crate::format::{render_result_rows, OutputFormat};
use crate::sql_util::{complete_token, highlight_sql_line, split_statements, ParsedStatement};
use crate::{QueryOutcome, ShellBackend, ShellError};

/// Runtime options controlling [`ShellSession`] presentation and security boundaries.
#[derive(Debug, Clone)]
pub struct ShellOptions {
    pub format: OutputFormat,
    pub use_color: bool,
    pub unicode_box: bool,
    pub show_timing: bool,
    pub term_cols: usize,
    pub term_rows: usize,
    /// Must be `false` inside network gateways (`lemmein`) so browser tabs cannot read/write gateway files.
    pub allow_file_io: bool,
    pub history_max_entries: usize,
}

impl Default for ShellOptions {
    fn default() -> Self {
        Self {
            format: OutputFormat::Box,
            use_color: true,
            unicode_box: true,
            show_timing: true,
            term_cols: 100,
            term_rows: 30,
            allow_file_io: false,
            history_max_entries: 1_000,
        }
    }
}

/// Result returned by [`ShellSession::feed_input`] after processing a chunk of terminal bytes.
#[derive(Debug, Default)]
pub struct ShellTick {
    /// UTF-8 / VT100 ANSI bytes to emit to the browser or terminal stdout.
    pub output: Vec<u8>,
    /// `true` once the user exited (`\q`, `exit`, `quit`, or Ctrl+D on empty line).
    pub should_exit: bool,
    /// Optional OSC window/tab title update when switching databases.
    pub title: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EscState {
    Ground,
    Esc,
    Csi,
    Ss3,
}

/// Stateful interactive SQL REPL + VT100 line editor.
pub struct ShellSession {
    backend: ShellBackend,
    opts: ShellOptions,
    /// Current editable line buffer (UTF-8).
    line: String,
    /// Byte index into `line` (always on a valid UTF-8 char boundary).
    cursor: usize,
    /// Pending multi-line SQL accumulator (before `;` or `\G`).
    pending_sql: String,
    /// Command history (newest at back, secrets scrubbed).
    history: Vec<String>,
    history_pos: Option<usize>,
    saved_draft: String,
    /// Esc/CSI input decoder state.
    esc_state: EscState,
    esc_buf: String,
    in_bracketed_paste: bool,
    /// Cached schema names for Tab completion.
    cached_tables: Vec<String>,
    cached_dbs: Vec<String>,
    /// Optional output tee file (`\o <file>`, CLI-only).
    tee_path: Option<PathBuf>,
    /// Live query latency telemetry (`gtfo-math`, O(1) memory).
    latency_hist: Log2Histogram,
    latency_ewma: Ewma,
    query_count: u64,
    /// Last rendered visual line length (for clean `\r\x1b[K` redraws).
    last_render_cols: usize,
    /// Row cap applied in `OutputFormat::Ai` mode (`0` = all rows).
    ai_top: usize,
}

impl ShellSession {
    /// Creates a new interactive shell session attached to `backend`.
    pub fn new(mut backend: ShellBackend, mut opts: ShellOptions) -> Self {
        if !opts.unicode_box && opts.format == OutputFormat::Box {
            opts.format = OutputFormat::Ascii;
        }
        let cached_dbs = backend
            .list_databases()
            .map(|v| v.into_iter().map(|d| d.name).collect())
            .unwrap_or_default();
        let cached_tables = backend.list_tables().unwrap_or_default();
        Self {
            backend,
            opts,
            line: String::new(),
            cursor: 0,
            pending_sql: String::new(),
            history: Vec::new(),
            history_pos: None,
            saved_draft: String::new(),
            esc_state: EscState::Ground,
            esc_buf: String::new(),
            in_bracketed_paste: false,
            cached_tables,
            cached_dbs,
            tee_path: None,
            latency_hist: Log2Histogram::new(),
            latency_ewma: Ewma::new(0.25),
            query_count: 0,
            last_render_cols: 0,
            ai_top: DEFAULT_AI_TOP,
        }
    }

    /// Configures the row cap used when rendering [`OutputFormat::Ai`] (`0` = all rows).
    pub fn with_ai_top(mut self, top: usize) -> Self {
        self.ai_top = top;
        self
    }

    /// Updates the row cap used when rendering [`OutputFormat::Ai`] (`0` = all rows).
    pub fn set_ai_top(&mut self, top: usize) {
        self.ai_top = top;
    }

    /// Seeds initial command history (loaded from disk by `dinky-client`).
    pub fn seed_history(&mut self, entries: Vec<String>) {
        self.history = entries;
        if self.history.len() > self.opts.history_max_entries {
            let drop_n = self.history.len() - self.opts.history_max_entries;
            self.history.drain(..drop_n);
        }
    }

    /// Exposes current scrubbed command history for persistence on exit.
    pub fn history(&self) -> &[String] {
        &self.history
    }

    /// Borrows the underlying SQL execution backend (for structured workbench queries).
    pub fn backend(&self) -> &ShellBackend {
        &self.backend
    }

    /// Mutably borrows the underlying SQL execution backend (for structured workbench queries).
    pub fn backend_mut(&mut self) -> &mut ShellBackend {
        &mut self.backend
    }

    /// Refreshes cached database & table names used by interactive Tab completion.
    pub fn sync_schema_cache(&mut self) {
        if let Ok(dbs) = self.backend.list_databases() {
            self.cached_dbs = dbs.into_iter().map(|d| d.name).collect();
        }
        self.cached_tables = self.backend.list_tables().unwrap_or_default();
    }

    /// Emits a clean terminal notice + refreshed prompt (used when an external UI switches DBs).
    pub fn prompt_redraw_notice(&mut self, notice: &str) -> Vec<u8> {
        let mut out = String::new();
        let dim = if self.opts.use_color { "\x1b[90m" } else { "" };
        let reset = if self.opts.use_color { "\x1b[0m" } else { "" };
        let db_str = self.backend.active_db().unwrap_or("(no db selected)");
        let endpoint = self.backend.endpoint_label();
        let _ = write!(
            out,
            "\x1b]0;dinky: {endpoint}/{db_str}\x07\r\n{dim}{notice}{reset}\r\n"
        );
        self.last_render_cols = 0;
        self.append_prompt_and_line(&mut out);
        out.into_bytes()
    }

    /// Updates terminal geometry (`KIND_RESIZE` / `SIGWINCH`).
    pub fn resize(&mut self, cols: usize, rows: usize) {
        self.opts.term_cols = cols.max(40);
        self.opts.term_rows = rows.max(10);
    }

    /// Returns the startup banner + initial prompt bytes (with CRLF for raw VT100 terminals).
    pub fn banner(&mut self) -> Vec<u8> {
        let mut out = String::new();
        let accent = if self.opts.use_color {
            "\x1b[1;36m"
        } else {
            ""
        };
        let dim = if self.opts.use_color { "\x1b[90m" } else { "" };
        let ok = if self.opts.use_color { "\x1b[32m" } else { "" };
        let reset = if self.opts.use_color { "\x1b[0m" } else { "" };

        let caps = cpu_caps();
        let db_str = self.backend.active_db().unwrap_or("(no db selected)");
        let endpoint = self.backend.endpoint_label();

        // Set OSC 0 title + enable bracketed paste mode.
        let _ = write!(out, "\x1b]0;dinky: {endpoint}/{db_str}\x07\x1b[?2004h");
        let _ = write!(
            out,
            "{accent}dinky-client{reset} v{} {dim}· SIMD: {caps} · format: {}{reset}\r\n",
            env!("CARGO_PKG_VERSION"),
            self.opts.format.as_str()
        );
        let _ = write!(
            out,
            "{ok}Connected{reset} to {accent}{endpoint}{reset} · database: {accent}{db_str}{reset}\r\n"
        );
        let _ = write!(
            out,
            "{dim}Type SQL ending with ';' (or '\\G' for vertical), '\\?' for help, '\\q' to quit.{reset}\r\n\r\n"
        );
        self.append_prompt_and_line(&mut out);
        out.into_bytes()
    }

    /// Executes a non-interactive SQL/meta script (`-e`, `-f`, or piped stdin) and returns plain output.
    pub fn execute_batch(&mut self, script: &str) -> Result<String, ShellError> {
        let mut out = String::new();
        let trimmed = script.trim();
        if trimmed.is_empty() {
            return Ok(out);
        }
        // Single meta-command line in batch mode (e.g. `-e "\dt"` or `-e "\l"`).
        if trimmed.starts_with('\\') {
            if let Err(err_msg) = self.run_meta_command_checked(trimmed, &mut out, false) {
                if self.opts.format == OutputFormat::Ai {
                    return Err(ShellError::Sql(err_msg));
                }
                let _ = writeln!(out, "ERROR: {err_msg}");
            }
            return Ok(out);
        }
        let split = split_statements(script);
        let mut stmts = split.complete;
        let rem = split.remainder.trim();
        if !rem.is_empty() {
            stmts.push(ParsedStatement {
                sql: rem.to_string(),
                expanded: false,
            });
        }
        for stmt in stmts {
            self.execute_statement(&stmt, &mut out, false)?;
        }
        Ok(out)
    }

    /// Feeds raw keystroke / VT100 bytes from `lemmein` WebSocket or raw OS TTY and returns ANSI output.
    pub fn feed_input(&mut self, bytes: &[u8]) -> ShellTick {
        let mut tick = ShellTick::default();
        let mut out = String::new();
        let mut needs_redraw = false;

        // Decode UTF-8 lossily for printable characters while parsing VT100 escape sequences byte-by-byte.
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            match self.esc_state {
                EscState::Ground => {
                    match b {
                        0x1b => {
                            self.esc_state = EscState::Esc;
                            self.esc_buf.clear();
                        }
                        b'\r' | b'\n' => {
                            // Inside bracketed paste, treat CR/LF as newline space or submit per line.
                            if self.in_bracketed_paste {
                                if b == b'\r' {
                                    self.insert_char(' ');
                                    needs_redraw = true;
                                }
                            } else {
                                out.push_str("\r\n");
                                let submitted = std::mem::take(&mut self.line);
                                self.cursor = 0;
                                self.history_pos = None;
                                self.last_render_cols = 0;
                                if self.handle_submitted_line(&submitted, &mut out, &mut tick) {
                                    tick.should_exit = true;
                                    // Disable bracketed paste on exit.
                                    out.push_str("\x1b[?2004l");
                                    tick.output = out.into_bytes();
                                    return tick;
                                }
                                self.append_prompt_and_line(&mut out);
                                needs_redraw = false;
                            }
                            // Consume paired `\r\n`.
                            if b == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                                i += 1;
                            }
                        }
                        0x03 => {
                            // Ctrl+C: cancel current line + pending multi-line SQL buffer.
                            self.line.clear();
                            self.cursor = 0;
                            self.pending_sql.clear();
                            self.history_pos = None;
                            out.push_str("^C\r\n");
                            self.append_prompt_and_line(&mut out);
                            needs_redraw = false;
                        }
                        0x04 => {
                            // Ctrl+D: delete char under cursor, or exit on empty line.
                            if self.line.is_empty() && self.pending_sql.is_empty() {
                                out.push_str("\r\nBye.\r\n\x1b[?2004l");
                                tick.should_exit = true;
                                tick.output = out.into_bytes();
                                return tick;
                            }
                            if self.delete_at_cursor() {
                                needs_redraw = true;
                            }
                        }
                        0x01 => {
                            // Ctrl+A: Home
                            if self.cursor != 0 {
                                self.cursor = 0;
                                needs_redraw = true;
                            }
                        }
                        0x05 => {
                            // Ctrl+E: End
                            if self.cursor != self.line.len() {
                                self.cursor = self.line.len();
                                needs_redraw = true;
                            }
                        }
                        0x0b => {
                            // Ctrl+K: kill to end of line
                            if self.cursor < self.line.len() {
                                self.line.truncate(self.cursor);
                                needs_redraw = true;
                            }
                        }
                        0x15 => {
                            // Ctrl+U: kill to start of line
                            if self.cursor > 0 {
                                self.line.drain(..self.cursor);
                                self.cursor = 0;
                                needs_redraw = true;
                            }
                        }
                        0x17 => {
                            // Ctrl+W: delete previous word
                            if self.delete_prev_word() {
                                needs_redraw = true;
                            }
                        }
                        0x0c => {
                            // Ctrl+L: clear screen
                            out.push_str("\x1b[2J\x1b[H");
                            self.append_prompt_and_line(&mut out);
                            needs_redraw = false;
                        }
                        0x7f | 0x08 => {
                            // Backspace
                            if self.backspace() {
                                needs_redraw = true;
                            }
                        }
                        b'\t' => {
                            if self.handle_tab(&mut out) {
                                needs_redraw = true;
                            }
                        }
                        b if b >= 0x20 => {
                            // Decode a full UTF-8 scalar if multi-byte.
                            let rest = &bytes[i..];
                            let s = std::str::from_utf8(rest)
                                .ok()
                                .and_then(|u| u.chars().next());
                            if let Some(ch) = s {
                                self.insert_char(ch);
                                i += ch.len_utf8() - 1;
                                needs_redraw = true;
                            } else if b < 0x80 {
                                self.insert_char(b as char);
                                needs_redraw = true;
                            }
                        }
                        _ => {}
                    }
                }
                EscState::Esc => {
                    if b == b'[' {
                        self.esc_state = EscState::Csi;
                        self.esc_buf.clear();
                    } else if b == b'O' {
                        self.esc_state = EscState::Ss3;
                        self.esc_buf.clear();
                    } else {
                        self.esc_state = EscState::Ground;
                    }
                }
                EscState::Ss3 => {
                    self.esc_state = EscState::Ground;
                    if self.handle_csi_key(b as char, "") {
                        needs_redraw = true;
                    }
                }
                EscState::Csi => {
                    if (0x40..=0x7e).contains(&b) {
                        let params = std::mem::take(&mut self.esc_buf);
                        self.esc_state = EscState::Ground;
                        if b == b'~' && params == "200" {
                            self.in_bracketed_paste = true;
                        } else if b == b'~' && params == "201" {
                            self.in_bracketed_paste = false;
                        } else if self.handle_csi_key(b as char, &params) {
                            needs_redraw = true;
                        }
                    } else if self.esc_buf.len() < 16 {
                        self.esc_buf.push(b as char);
                    }
                }
            }
            i += 1;
        }

        if needs_redraw {
            self.redraw_line(&mut out);
        }
        tick.output = out.into_bytes();
        tick
    }

    fn handle_csi_key(&mut self, final_ch: char, params: &str) -> bool {
        match final_ch {
            'A' => self.history_prev(),
            'B' => self.history_next(),
            'C' => self.move_right(),
            'D' => self.move_left(),
            'H' => {
                let changed = self.cursor != 0;
                self.cursor = 0;
                changed
            }
            'F' => {
                let changed = self.cursor != self.line.len();
                self.cursor = self.line.len();
                changed
            }
            '~' => match params {
                "1" | "7" => {
                    let changed = self.cursor != 0;
                    self.cursor = 0;
                    changed
                }
                "4" | "8" => {
                    let changed = self.cursor != self.line.len();
                    self.cursor = self.line.len();
                    changed
                }
                "3" => self.delete_at_cursor(),
                _ => false,
            },
            _ => false,
        }
    }

    fn insert_char(&mut self, ch: char) {
        self.line.insert(self.cursor, ch);
        self.cursor += ch.len_utf8();
    }

    fn move_left(&mut self) -> bool {
        if self.cursor == 0 {
            return false;
        }
        if let Some(prev) = self.line[..self.cursor].chars().next_back() {
            self.cursor -= prev.len_utf8();
            return true;
        }
        false
    }

    fn move_right(&mut self) -> bool {
        if self.cursor >= self.line.len() {
            return false;
        }
        if let Some(next) = self.line[self.cursor..].chars().next() {
            self.cursor += next.len_utf8();
            return true;
        }
        false
    }

    fn backspace(&mut self) -> bool {
        if self.cursor == 0 {
            return false;
        }
        if let Some(prev) = self.line[..self.cursor].chars().next_back() {
            let new_pos = self.cursor - prev.len_utf8();
            self.line.drain(new_pos..self.cursor);
            self.cursor = new_pos;
            return true;
        }
        false
    }

    fn delete_at_cursor(&mut self) -> bool {
        if self.cursor >= self.line.len() {
            return false;
        }
        if let Some(next) = self.line[self.cursor..].chars().next() {
            self.line.drain(self.cursor..self.cursor + next.len_utf8());
            return true;
        }
        false
    }

    fn delete_prev_word(&mut self) -> bool {
        if self.cursor == 0 {
            return false;
        }
        let mut pos = self.cursor;
        while pos > 0 {
            let Some(ch) = self.line[..pos].chars().next_back() else {
                break;
            };
            if !ch.is_whitespace() {
                break;
            }
            pos -= ch.len_utf8();
        }
        while pos > 0 {
            let Some(ch) = self.line[..pos].chars().next_back() else {
                break;
            };
            if ch.is_whitespace() {
                break;
            }
            pos -= ch.len_utf8();
        }
        if pos == self.cursor {
            return false;
        }
        self.line.drain(pos..self.cursor);
        self.cursor = pos;
        true
    }

    fn history_prev(&mut self) -> bool {
        if self.history.is_empty() {
            return false;
        }
        match self.history_pos {
            None => {
                self.saved_draft = self.line.clone();
                self.history_pos = Some(self.history.len() - 1);
            }
            Some(0) => return false,
            Some(p) => self.history_pos = Some(p - 1),
        }
        if let Some(p) = self.history_pos {
            self.line = self.history[p].clone();
            self.cursor = self.line.len();
            return true;
        }
        false
    }

    fn history_next(&mut self) -> bool {
        let Some(p) = self.history_pos else {
            return false;
        };
        if p + 1 < self.history.len() {
            self.history_pos = Some(p + 1);
            self.line = self.history[p + 1].clone();
        } else {
            self.history_pos = None;
            self.line = std::mem::take(&mut self.saved_draft);
        }
        self.cursor = self.line.len();
        true
    }

    fn handle_tab(&mut self, out: &mut String) -> bool {
        let (tok_start, cands) = complete_token(
            &self.line,
            self.cursor,
            &self.cached_tables,
            &self.cached_dbs,
        );
        if cands.is_empty() {
            return false;
        }
        if cands.len() == 1 {
            let replacement = &cands[0];
            self.line.replace_range(tok_start..self.cursor, replacement);
            self.cursor = tok_start + replacement.len();
            return true;
        }
        // Fill longest common prefix; if already at LCP, print candidate list neatly.
        let lcp = longest_common_prefix(&cands);
        if lcp.len() > (self.cursor - tok_start) {
            self.line.replace_range(tok_start..self.cursor, &lcp);
            self.cursor = tok_start + lcp.len();
            return true;
        }
        out.push_str("\r\n");
        let dim = if self.opts.use_color { "\x1b[90m" } else { "" };
        let reset = if self.opts.use_color { "\x1b[0m" } else { "" };
        let _ = write!(out, "{dim}{}{reset}\r\n", cands.join("  "));
        self.append_prompt_and_line(out);
        false
    }

    fn prompt_text(&self) -> (String, usize) {
        let db = self.backend.active_db().unwrap_or("none");
        let plain = if self.pending_sql.is_empty() {
            format!("dinky({db})> ")
        } else {
            let pad = " ".repeat(db.len().saturating_add(5));
            format!("{pad}-> ")
        };
        let visible_len = plain.chars().count();
        if !self.opts.use_color {
            return (plain, visible_len);
        }
        let colored = if self.pending_sql.is_empty() {
            format!("\x1b[1;36mdinky\x1b[0m(\x1b[32m{db}\x1b[0m)\x1b[1;36m>\x1b[0m ")
        } else {
            let pad = " ".repeat(db.len().saturating_add(5));
            format!("{pad}\x1b[90m->\x1b[0m ")
        };
        (colored, visible_len)
    }

    fn append_prompt_and_line(&mut self, out: &mut String) {
        let (prompt, prompt_cols) = self.prompt_text();
        let rendered = highlight_sql_line(&self.line, self.opts.use_color);
        out.push_str(&prompt);
        out.push_str(&rendered);
        let line_cols = self.line.chars().count();
        let cursor_cols = self.line[..self.cursor].chars().count();
        let back = line_cols.saturating_sub(cursor_cols);
        if back > 0 {
            let _ = write!(out, "\x1b[{back}D");
        }
        self.last_render_cols = prompt_cols + line_cols;
    }

    fn redraw_line(&mut self, out: &mut String) {
        out.push_str("\r\x1b[K");
        self.append_prompt_and_line(out);
    }

    fn push_history(&mut self, raw: &str) {
        let trimmed = raw.trim();
        if trimmed.is_empty() || self.opts.history_max_entries == 0 {
            return;
        }
        let safe = redact_secrets(trimmed);
        if self.history.last().map(String::as_str) == Some(safe.as_str()) {
            return;
        }
        self.history.push(safe);
        if self.history.len() > self.opts.history_max_entries {
            self.history.remove(0);
        }
    }

    /// Returns `true` when the session should terminate.
    fn handle_submitted_line(
        &mut self,
        submitted: &str,
        out: &mut String,
        tick: &mut ShellTick,
    ) -> bool {
        let trimmed = submitted.trim();

        // 1. Bare quit / exit / meta-command when not mid-SQL.
        if self.pending_sql.is_empty() {
            if trimmed.is_empty() {
                return false;
            }
            let lower = trimmed.to_ascii_lowercase();
            if matches!(lower.as_str(), "\\q" | "quit" | "exit" | "quit;" | "exit;") {
                out.push_str("Bye.\r\n");
                return true;
            }
            if trimmed.starts_with('\\') {
                self.push_history(trimmed);
                let mut plain = String::new();
                let title_changed = self.run_meta_command(trimmed, &mut plain, true);
                emit_crlf(out, &plain);
                if title_changed {
                    let db = self.backend.active_db().unwrap_or("none");
                    let title = format!("dinky: {}/{db}", self.backend.endpoint_label());
                    let _ = write!(out, "\x1b]0;{title}\x07");
                    tick.title = Some(title);
                }
                return false;
            }
            // Ergonomic SQL `USE <db>` (with or without `;`)
            if let Some(rest) = strip_use_db(trimmed) {
                self.push_history(trimmed);
                let mut plain = String::new();
                if self.switch_database(rest, &mut plain) {
                    let db = self.backend.active_db().unwrap_or("none");
                    let title = format!("dinky: {}/{db}", self.backend.endpoint_label());
                    let _ = write!(out, "\x1b]0;{title}\x07");
                    tick.title = Some(title);
                }
                emit_crlf(out, &plain);
                return false;
            }
        }

        // 2. Accumulate multi-line SQL until `;` or `\G` completes one or more statements.
        if !self.pending_sql.is_empty() {
            self.pending_sql.push('\n');
        }
        self.pending_sql.push_str(submitted);
        let split = split_statements(&self.pending_sql);
        if split.complete.is_empty() {
            return false;
        }
        let full_cmd = self.pending_sql.trim().to_string();
        self.push_history(&full_cmd);
        self.pending_sql = split.remainder.trim().to_string();

        for stmt in split.complete {
            let mut plain = String::new();
            if let Err(e) = self.execute_statement(&stmt, &mut plain, true) {
                let err_c = if self.opts.use_color {
                    "\x1b[1;31m"
                } else {
                    ""
                };
                let reset = if self.opts.use_color { "\x1b[0m" } else { "" };
                let _ = writeln!(plain, "{err_c}ERROR:{reset} {e}");
            }
            emit_crlf(out, &plain);
        }
        false
    }

    fn switch_database(&mut self, db_name: &str, out: &mut String) -> bool {
        let clean = db_name
            .trim()
            .trim_end_matches(';')
            .trim_matches(|c| matches!(c, '`' | '"' | '\''));
        if clean.is_empty() {
            let _ = writeln!(out, "Usage: \\use <database>");
            return false;
        }
        match self.backend.select_db(clean) {
            Ok(()) => {
                self.cached_tables = self.backend.list_tables().unwrap_or_default();
                let ok = if self.opts.use_color { "\x1b[32m" } else { "" };
                let reset = if self.opts.use_color { "\x1b[0m" } else { "" };
                let _ = writeln!(out, "{ok}Using database '{clean}'{reset}");
                true
            }
            Err(e) => {
                let err = if self.opts.use_color {
                    "\x1b[1;31m"
                } else {
                    ""
                };
                let reset = if self.opts.use_color { "\x1b[0m" } else { "" };
                let _ = writeln!(out, "{err}ERROR:{reset} {e}");
                false
            }
        }
    }

    fn execute_statement(
        &mut self,
        stmt: &ParsedStatement,
        out: &mut String,
        interactive: bool,
    ) -> Result<(), ShellError> {
        let started = Instant::now();
        let outcome = self.backend.execute_sql(&stmt.sql)?;
        let elapsed = started.elapsed();
        let elapsed_us = elapsed.as_micros() as u64;
        self.latency_hist.record(elapsed_us);
        self.latency_ewma.update(elapsed_us as f64 / 1000.0);
        self.query_count += 1;

        let fmt = if stmt.expanded {
            OutputFormat::Expanded
        } else {
            self.opts.format
        };

        let dim = if self.opts.use_color && interactive {
            "\x1b[90m"
        } else {
            ""
        };
        let reset = if self.opts.use_color && interactive {
            "\x1b[0m"
        } else {
            ""
        };
        let elapsed_ms = elapsed.as_secs_f64() * 1000.0;

        match outcome {
            QueryOutcome::Rows { columns, rows } => {
                if fmt == OutputFormat::Ai {
                    out.push_str(&render_ai_rows(
                        "dinky-client",
                        &columns,
                        &rows,
                        self.ai_top,
                        Some(elapsed_ms),
                    ));
                } else {
                    let n = rows.len();
                    let rendered = render_result_rows(
                        &columns,
                        &rows,
                        fmt,
                        self.opts.use_color && interactive,
                        self.opts.term_cols,
                    );
                    out.push_str(&rendered);
                    if interactive && self.opts.show_timing {
                        let _ = writeln!(
                            out,
                            "{dim}({n} {} in {elapsed_ms:.2} ms){reset}",
                            if n == 1 { "row" } else { "rows" },
                        );
                    }
                }
            }
            QueryOutcome::Affected {
                count,
                last_auto_id,
            } => {
                if fmt == OutputFormat::Ai {
                    out.push_str(&render_ai_affected(
                        "dinky-client",
                        count,
                        last_auto_id,
                        elapsed_ms,
                    ));
                } else if interactive
                    || matches!(
                        fmt,
                        OutputFormat::Box | OutputFormat::Ascii | OutputFormat::Expanded
                    )
                {
                    let mut summary = format!(
                        "OK, {count} {} affected",
                        if count == 1 { "row" } else { "rows" }
                    );
                    if last_auto_id > 0 {
                        let _ = write!(summary, " (last_auto_id={last_auto_id})");
                    }
                    if self.opts.show_timing {
                        let _ = write!(summary, " ({elapsed_ms:.2} ms)");
                    }
                    let _ = writeln!(out, "{dim}{summary}{reset}");
                }
                // Refresh cached table list after DDL (`CREATE` / `DROP` / `ALTER`).
                let head = stmt.sql.trim_start();
                if head.len() >= 4
                    && (head[..4].eq_ignore_ascii_case("crea")
                        || head[..4].eq_ignore_ascii_case("drop")
                        || head[..4].eq_ignore_ascii_case("alte"))
                {
                    self.cached_tables = self.backend.list_tables().unwrap_or_default();
                }
            }
            QueryOutcome::Message(msg) => {
                if fmt == OutputFormat::Ai {
                    out.push_str(&render_ai_message(
                        "dinky-client",
                        &msg,
                        elapsed_ms,
                        self.ai_top,
                    ));
                } else {
                    let _ = writeln!(out, "{msg}");
                    if interactive && self.opts.show_timing {
                        let _ = writeln!(out, "{dim}({elapsed_ms:.2} ms){reset}");
                    }
                }
            }
        }

        // Optional tee export (`\o <file>`) — strictly gated behind `allow_file_io`.
        if self.opts.allow_file_io {
            if let Some(ref path) = self.tee_path {
                atomic_write_file(path, out.as_bytes(), 0o600)?;
            }
        }
        Ok(())
    }

    fn render_table_rows(
        &self,
        columns: &[String],
        rows: &[Vec<Value>],
        interactive: bool,
        elapsed_ms: f64,
    ) -> String {
        if self.opts.format == OutputFormat::Ai {
            render_ai_rows("dinky-client", columns, rows, self.ai_top, Some(elapsed_ms))
        } else {
            render_result_rows(
                columns,
                rows,
                self.opts.format,
                self.opts.use_color && interactive,
                self.opts.term_cols,
            )
        }
    }

    /// Runs a backslash meta-command. Returns `true` if the active database/title changed.
    fn run_meta_command(&mut self, cmd_line: &str, out: &mut String, interactive: bool) -> bool {
        match self.run_meta_command_checked(cmd_line, out, interactive) {
            Ok(changed) => changed,
            Err(err_msg) => {
                let _ = writeln!(out, "ERROR: {err_msg}");
                false
            }
        }
    }

    /// Runs a backslash meta-command, surfacing errors explicitly for `--ai` batch callers.
    fn run_meta_command_checked(
        &mut self,
        cmd_line: &str,
        out: &mut String,
        interactive: bool,
    ) -> Result<bool, String> {
        let started = Instant::now();
        let mut parts = cmd_line.splitn(2, char::is_whitespace);
        let cmd = parts.next().unwrap_or("").to_ascii_lowercase();
        let arg = parts.next().map(str::trim).unwrap_or("");

        match cmd.as_str() {
            "\\?" | "\\h" | "\\help" => {
                let _ = writeln!(out, "Meta-commands:");
                let _ = writeln!(out, "  \\l, \\databases        List databases on server");
                let _ = writeln!(out, "  \\use <db>, \\c <db>    Switch active database");
                let _ = writeln!(
                    out,
                    "  \\dt [pattern]         List tables in active database"
                );
                let _ = writeln!(
                    out,
                    "  \\d <table>            Describe table columns & schema"
                );
                let _ = writeln!(
                    out,
                    "  \\x                    Toggle expanded vertical output"
                );
                let _ = writeln!(out, "  \\format <mode>        Set output: box|ascii|expanded|csv|tsv|json|ndjson|ai");
                let _ = writeln!(out, "  \\timing               Toggle query timing");
                let _ = writeln!(out, "  \\color [on|off]       Toggle ANSI colors");
                let _ = writeln!(
                    out,
                    "  \\status               Server fleet telemetry + SIMD tier + session latency"
                );
                let _ = writeln!(out, "  \\explain <sql>        Show query plan");
                if self.opts.allow_file_io {
                    let _ = writeln!(out, "  \\i <file.sql>         Execute SQL script file");
                    let _ = writeln!(
                        out,
                        "  \\o [file]             Write query output to file (empty to stop)"
                    );
                    let _ = writeln!(
                        out,
                        "  \\export <file> <SQL>  Export query rows to .csv/.tsv/.json/.ndjson"
                    );
                    let _ = writeln!(
                        out,
                        "  \\import <tbl> <file>  Import CSV/TSV rows into a table"
                    );
                }
                let _ = writeln!(out, "  \\clear                Clear screen");
                let _ = writeln!(out, "  \\q                    Quit");
                Ok(false)
            }
            "\\l" | "\\databases" => match self.backend.list_databases() {
                Ok(dbs) => {
                    self.cached_dbs = dbs.iter().map(|d| d.name.clone()).collect();
                    let cols = vec![
                        "database".into(),
                        "open".into(),
                        "tables".into(),
                        "file_bytes".into(),
                        "wal_bytes".into(),
                        "epoch".into(),
                    ];
                    let rows: Vec<Vec<Value>> = dbs
                        .into_iter()
                        .map(|d| {
                            vec![
                                Value::Text(d.name),
                                Value::Bool(d.is_open),
                                Value::Int(d.table_count as i64),
                                Value::Int(d.file_bytes as i64),
                                Value::Int(d.wal_bytes as i64),
                                Value::Int(d.epoch as i64),
                            ]
                        })
                        .collect();
                    out.push_str(&self.render_table_rows(
                        &cols,
                        &rows,
                        interactive,
                        started.elapsed().as_secs_f64() * 1000.0,
                    ));
                    Ok(false)
                }
                Err(e) => Err(e.to_string()),
            },
            "\\use" | "\\c" => Ok(self.switch_database(arg, out)),
            "\\dt" => match self.backend.list_tables() {
                Ok(mut tables) => {
                    self.cached_tables = tables.clone();
                    if !arg.is_empty() {
                        let pat = arg.to_ascii_lowercase();
                        tables.retain(|t| t.to_ascii_lowercase().contains(&pat));
                    }
                    let cols = vec!["table".into()];
                    let rows: Vec<Vec<Value>> =
                        tables.into_iter().map(|t| vec![Value::Text(t)]).collect();
                    out.push_str(&self.render_table_rows(
                        &cols,
                        &rows,
                        interactive,
                        started.elapsed().as_secs_f64() * 1000.0,
                    ));
                    Ok(false)
                }
                Err(e) => Err(e.to_string()),
            },
            "\\d" => {
                if arg.is_empty() {
                    if self.opts.format == OutputFormat::Ai {
                        return Err("usage: \\d <table>".to_string());
                    }
                    let _ = writeln!(out, "Usage: \\d <table>");
                    return Ok(false);
                }
                match self.backend.describe_table(arg) {
                    Ok(info) => {
                        let cols = vec![
                            "column".into(),
                            "type".into(),
                            "null".into(),
                            "key".into(),
                            "extra".into(),
                        ];
                        let rows: Vec<Vec<Value>> = info
                            .columns
                            .into_iter()
                            .map(|c| {
                                let key = if c.primary_key {
                                    "PRI"
                                } else if c.unique {
                                    "UNI"
                                } else {
                                    ""
                                };
                                let extra = if c.auto_increment {
                                    "AUTO_INCREMENT"
                                } else {
                                    ""
                                };
                                vec![
                                    Value::Text(c.name),
                                    Value::Text(c.data_type),
                                    Value::Text(if c.not_null { "NO" } else { "YES" }.into()),
                                    Value::Text(key.into()),
                                    Value::Text(extra.into()),
                                ]
                            })
                            .collect();
                        out.push_str(&self.render_table_rows(
                            &cols,
                            &rows,
                            interactive,
                            started.elapsed().as_secs_f64() * 1000.0,
                        ));
                        Ok(false)
                    }
                    Err(e) => Err(e.to_string()),
                }
            }
            "\\x" => {
                self.opts.format = if self.opts.format == OutputFormat::Expanded {
                    if self.opts.unicode_box {
                        OutputFormat::Box
                    } else {
                        OutputFormat::Ascii
                    }
                } else {
                    OutputFormat::Expanded
                };
                let _ = writeln!(
                    out,
                    "Expanded display is {} (format: {}).",
                    if self.opts.format == OutputFormat::Expanded {
                        "on"
                    } else {
                        "off"
                    },
                    self.opts.format.as_str()
                );
                Ok(false)
            }
            "\\format" => {
                if arg.is_empty() {
                    let _ = writeln!(out, "Current format: {}", self.opts.format.as_str());
                } else if let Some(fmt) = OutputFormat::parse(arg) {
                    self.opts.format = fmt;
                    let _ = writeln!(out, "Output format set to '{}'.", fmt.as_str());
                } else {
                    let _ = writeln!(
                        out,
                        "Unknown format '{arg}'. Choose: box|ascii|expanded|csv|tsv|json|ndjson|ai"
                    );
                }
                Ok(false)
            }
            "\\timing" => {
                self.opts.show_timing = !self.opts.show_timing;
                let _ = writeln!(
                    out,
                    "Timing is {}.",
                    if self.opts.show_timing { "on" } else { "off" }
                );
                Ok(false)
            }
            "\\color" => {
                self.opts.use_color = match arg.to_ascii_lowercase().as_str() {
                    "on" | "1" | "true" => true,
                    "off" | "0" | "false" => false,
                    "" => !self.opts.use_color,
                    _ => {
                        let _ = writeln!(out, "Usage: \\color [on|off]");
                        return Ok(false);
                    }
                };
                let _ = writeln!(
                    out,
                    "ANSI color is {}.",
                    if self.opts.use_color { "on" } else { "off" }
                );
                Ok(false)
            }
            "\\status" => {
                let mut rows: Vec<Vec<Value>> = vec![
                    vec![
                        Value::Text("endpoint".into()),
                        Value::Text(self.backend.endpoint_label()),
                    ],
                    vec![
                        Value::Text("active_db".into()),
                        Value::Text(self.backend.active_db().unwrap_or("(none)").to_string()),
                    ],
                    vec![
                        Value::Text("client_simd".into()),
                        Value::Text(cpu_caps().to_string()),
                    ],
                    vec![
                        Value::Text("session_queries".into()),
                        Value::Int(self.query_count as i64),
                    ],
                ];
                if self.query_count > 0 {
                    let p50_us = self.latency_hist.percentile_upper(0.50);
                    let p95_us = self.latency_hist.percentile_upper(0.95);
                    rows.push(vec![
                        Value::Text("latency_ms (ewma / p50 / p95)".into()),
                        Value::Text(format!(
                            "{} / {} / {}",
                            round2(self.latency_ewma.value().unwrap_or(0.0)),
                            round2(p50_us as f64 / 1000.0),
                            round2(p95_us as f64 / 1000.0),
                        )),
                    ]);
                }
                match self.backend.server_status() {
                    Ok(Some(st)) => {
                        rows.push(vec![
                            Value::Text("server_version".into()),
                            Value::Text(st.version),
                        ]);
                        rows.push(vec![
                            Value::Text("uptime_secs".into()),
                            Value::Int(st.uptime_secs as i64),
                        ]);
                        rows.push(vec![
                            Value::Text("buffer_pool".into()),
                            Value::Text(format!(
                                "{} MiB ({}/{} pages)",
                                st.buffer_pool_mib, st.cached_pages, st.capacity_pages
                            )),
                        ]);
                        rows.push(vec![
                            Value::Text("connections".into()),
                            Value::Text(format!(
                                "{}/{} active ({} total, {} rejected)",
                                st.active_connections,
                                st.max_connections,
                                st.total_connections,
                                st.rejected_connections
                            )),
                        ]);
                        rows.push(vec![
                            Value::Text("open_databases".into()),
                            Value::Int(st.open_databases as i64),
                        ]);
                        rows.push(vec![
                            Value::Text("server_queries".into()),
                            Value::Int(st.total_queries as i64),
                        ]);
                    }
                    Ok(None) => {
                        rows.push(vec![
                            Value::Text("mode".into()),
                            Value::Text("embedded local .dinky file".into()),
                        ]);
                    }
                    Err(e) => {
                        rows.push(vec![
                            Value::Text("server_status_err".into()),
                            Value::Text(e.to_string()),
                        ]);
                    }
                }
                let cols = vec!["metric".into(), "value".into()];
                out.push_str(&self.render_table_rows(
                    &cols,
                    &rows,
                    interactive,
                    started.elapsed().as_secs_f64() * 1000.0,
                ));
                Ok(false)
            }
            "\\explain" => {
                if arg.is_empty() {
                    if self.opts.format == OutputFormat::Ai {
                        return Err("usage: \\explain <SELECT ...>".to_string());
                    }
                    let _ = writeln!(out, "Usage: \\explain <SELECT ...>");
                    return Ok(false);
                }
                let stmt = ParsedStatement {
                    sql: format!("EXPLAIN {arg}"),
                    expanded: false,
                };
                self.execute_statement(&stmt, out, interactive)
                    .map_err(|e| e.to_string())?;
                Ok(false)
            }
            "\\i" => {
                if !self.opts.allow_file_io {
                    return Err("\\i file input is disabled in gateway mode.".to_string());
                }
                if arg.is_empty() {
                    if self.opts.format == OutputFormat::Ai {
                        return Err("usage: \\i <script.sql>".to_string());
                    }
                    let _ = writeln!(out, "Usage: \\i <script.sql>");
                    return Ok(false);
                }
                match std::fs::read_to_string(arg) {
                    Ok(script) => match self.execute_batch(&script) {
                        Ok(res) => out.push_str(&res),
                        Err(e) => return Err(e.to_string()),
                    },
                    Err(e) => return Err(format!("reading '{arg}': {e}")),
                }
                Ok(false)
            }
            "\\o" => {
                if !self.opts.allow_file_io {
                    return Err("\\o file output is disabled in gateway mode.".to_string());
                }
                if arg.is_empty() {
                    self.tee_path = None;
                    let _ = writeln!(out, "Output file disabled.");
                } else {
                    self.tee_path = Some(PathBuf::from(arg));
                    let _ = writeln!(out, "Writing query output atomically to '{arg}'.");
                }
                Ok(false)
            }
            "\\export" => {
                if !self.opts.allow_file_io {
                    return Err("\\export file output is disabled in gateway mode.".to_string());
                }
                let mut parts = arg.splitn(2, char::is_whitespace);
                let path_str = parts.next().unwrap_or("").trim();
                let sql = parts.next().unwrap_or("").trim();
                if path_str.is_empty() || sql.is_empty() {
                    if self.opts.format == OutputFormat::Ai {
                        return Err(
                            "usage: \\export <file.csv|tsv|json|ndjson> <SELECT ...>".to_string()
                        );
                    }
                    let _ = writeln!(
                        out,
                        "Usage: \\export <file.csv|tsv|json|ndjson> <SELECT ...>"
                    );
                    return Ok(false);
                }
                let path = PathBuf::from(path_str);
                let fmt = match path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.to_ascii_lowercase())
                    .as_deref()
                {
                    Some("tsv") => OutputFormat::Tsv,
                    Some("json") => OutputFormat::Json,
                    Some("ndjson") | Some("jsonl") => OutputFormat::Ndjson,
                    _ => OutputFormat::Csv,
                };
                match self.backend.execute_sql(sql) {
                    Ok(QueryOutcome::Rows { columns, rows }) => {
                        let rendered =
                            render_result_rows(&columns, &rows, fmt, false, self.opts.term_cols);
                        let row_count = rows.len();
                        match dinkydb_sec::atomic_write_file(&path, rendered.as_bytes(), 0o644) {
                            Ok(()) => {
                                let _ = writeln!(
                                    out,
                                    "Exported {row_count} row(s) ({}) -> {}",
                                    fmt.as_str(),
                                    path.display()
                                );
                            }
                            Err(e) => return Err(format!("writing '{}': {e}", path.display())),
                        }
                    }
                    Ok(_) => return Err("\\export requires a query returning rows.".to_string()),
                    Err(e) => return Err(e.to_string()),
                }
                Ok(false)
            }
            "\\import" => {
                if !self.opts.allow_file_io {
                    return Err("\\import file input is disabled in gateway mode.".to_string());
                }
                let mut parts = arg.splitn(2, char::is_whitespace);
                let table = parts.next().unwrap_or("").trim();
                let path_str = parts.next().unwrap_or("").trim();
                if table.is_empty() || path_str.is_empty() {
                    if self.opts.format == OutputFormat::Ai {
                        return Err("usage: \\import <table> <file.csv|tsv>".to_string());
                    }
                    let _ = writeln!(out, "Usage: \\import <table> <file.csv|tsv>");
                    return Ok(false);
                }
                let delim = if path_str.to_ascii_lowercase().ends_with(".tsv") {
                    b'\t'
                } else {
                    b','
                };
                match std::fs::read_to_string(path_str) {
                    Ok(raw) => {
                        let mut lines = raw.lines().filter(|l| !l.trim().is_empty());
                        let Some(header) = lines.next() else {
                            return Err(format!("'{path_str}' is empty."));
                        };
                        let cols = split_delimited_line(header, delim);
                        let q_tbl = format!("\"{}\"", table.replace('"', "\"\""));
                        let col_list = cols
                            .iter()
                            .map(|c| format!("\"{}\"", c.trim().replace('"', "\"\"")))
                            .collect::<Vec<_>>()
                            .join(", ");
                        let mut imported = 0u64;
                        let mut batch = Vec::<Vec<String>>::new();
                        let _ = self.backend.execute_sql("BEGIN;");
                        for line in lines {
                            batch.push(split_delimited_line(line, delim));
                            if batch.len() >= 100 {
                                match exec_import_batch(
                                    &mut self.backend,
                                    &q_tbl,
                                    &col_list,
                                    &batch,
                                ) {
                                    Ok(n) => imported += n,
                                    Err(e) => {
                                        let _ = self.backend.execute_sql("ROLLBACK;");
                                        return Err(format!("importing '{path_str}': {e}"));
                                    }
                                }
                                batch.clear();
                            }
                        }
                        if !batch.is_empty() {
                            match exec_import_batch(&mut self.backend, &q_tbl, &col_list, &batch) {
                                Ok(n) => imported += n,
                                Err(e) => {
                                    let _ = self.backend.execute_sql("ROLLBACK;");
                                    return Err(format!("importing '{path_str}': {e}"));
                                }
                            }
                        }
                        if let Err(e) = self.backend.execute_sql("COMMIT;") {
                            return Err(format!("committing import: {e}"));
                        }
                        let _ = writeln!(out, "Imported {imported} row(s) into {table}.");
                    }
                    Err(e) => return Err(format!("reading '{path_str}': {e}")),
                }
                Ok(false)
            }
            "\\clear" => {
                if interactive {
                    out.push_str("\x1b[2J\x1b[H");
                }
                Ok(false)
            }
            _ => {
                if self.opts.format == OutputFormat::Ai {
                    return Err(format!("unknown meta-command '{cmd}'"));
                }
                let _ = writeln!(out, "Unknown command '{cmd}'. Type '\\?' for help.");
                Ok(false)
            }
        }
    }
}

fn split_delimited_line(line: &str, delim: u8) -> Vec<String> {
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut field = String::new();
    let mut in_quotes = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_quotes {
            if b == b'"' {
                if bytes.get(i + 1) == Some(&b'"') {
                    field.push('"');
                    i += 2;
                } else {
                    in_quotes = false;
                    i += 1;
                }
            } else {
                let ch = line[i..].chars().next().unwrap();
                field.push(ch);
                i += ch.len_utf8();
            }
        } else if b == b'"' && field.is_empty() {
            in_quotes = true;
            i += 1;
        } else if b == delim {
            out.push(std::mem::take(&mut field));
            i += 1;
        } else if b == b'\r' {
            i += 1;
        } else {
            let ch = line[i..].chars().next().unwrap();
            field.push(ch);
            i += ch.len_utf8();
        }
    }
    out.push(field);
    out
}

fn exec_import_batch(
    backend: &mut ShellBackend,
    q_tbl: &str,
    col_list: &str,
    batch: &[Vec<String>],
) -> Result<u64, ShellError> {
    let mut sql = String::with_capacity(batch.len() * 64);
    sql.push_str("INSERT INTO ");
    sql.push_str(q_tbl);
    sql.push_str(" (");
    sql.push_str(col_list);
    sql.push_str(") VALUES ");
    for (ri, row) in batch.iter().enumerate() {
        if ri > 0 {
            sql.push_str(", ");
        }
        sql.push('(');
        for (ci, f) in row.iter().enumerate() {
            if ci > 0 {
                sql.push_str(", ");
            }
            let t = f.trim();
            if t.is_empty() || t.eq_ignore_ascii_case("NULL") || t == "\\N" {
                sql.push_str("NULL");
            } else if t.eq_ignore_ascii_case("true") {
                sql.push_str("TRUE");
            } else if t.eq_ignore_ascii_case("false") {
                sql.push_str("FALSE");
            } else if t.parse::<i64>().is_ok()
                || (t.parse::<f64>().is_ok()
                    && !t.eq_ignore_ascii_case("nan")
                    && !t.eq_ignore_ascii_case("inf"))
            {
                sql.push_str(t);
            } else {
                sql.push('\'');
                sql.push_str(&f.replace('\'', "''"));
                sql.push('\'');
            }
        }
        sql.push(')');
    }
    sql.push(';');
    match backend.execute_sql(&sql)? {
        QueryOutcome::Affected { count, .. } => Ok(count),
        _ => Ok(batch.len() as u64),
    }
}

fn strip_use_db(trimmed: &str) -> Option<&str> {
    let mut it = trimmed.splitn(2, char::is_whitespace);
    let head = it.next()?;
    if head.eq_ignore_ascii_case("use") {
        let rest = it.next()?.trim();
        if !rest.is_empty() {
            return Some(rest);
        }
    }
    None
}

fn emit_crlf(dst: &mut String, src: &str) {
    for line in src.split('\n') {
        dst.push_str(line.trim_end_matches('\r'));
        dst.push_str("\r\n");
    }
    // Remove extra trailing CRLF added when `src` ended with `\n`.
    if src.ends_with('\n') && dst.ends_with("\r\n\r\n") {
        dst.truncate(dst.len() - 2);
    }
}

fn longest_common_prefix(items: &[String]) -> String {
    let Some(first) = items.first() else {
        return String::new();
    };
    let mut prefix: Vec<char> = first.chars().collect();
    for item in &items[1..] {
        let mut keep = 0usize;
        for (a, b) in prefix.iter().zip(item.chars()) {
            if a.eq_ignore_ascii_case(&b) {
                keep += 1;
            } else {
                break;
            }
        }
        prefix.truncate(keep);
        if prefix.is_empty() {
            break;
        }
    }
    prefix.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ConnectTarget;

    #[test]
    fn interactive_session_runs_sql_and_meta_on_local_db() {
        let tmp =
            std::env::temp_dir().join(format!("dinky_shell_test_{}.dinky", std::process::id()));
        let _ = std::fs::remove_file(&tmp);
        let backend = ShellBackend::connect(&ConnectTarget::LocalFile { path: tmp.clone() })
            .expect("open local dinky");
        let mut shell = ShellSession::new(
            backend,
            ShellOptions {
                use_color: false,
                ..ShellOptions::default()
            },
        );
        let banner = String::from_utf8(shell.banner()).unwrap();
        assert!(banner.contains("dinky-client"));

        let tick1 = shell.feed_input(b"CREATE TABLE t (id INT PRIMARY KEY, name TEXT);\r");
        let out1 = String::from_utf8(tick1.output).unwrap();
        assert!(out1.contains("OK") || out1.contains("t"), "got: {out1}");

        let tick2 = shell.feed_input(b"INSERT INTO t VALUES (1, 'alice');\r");
        let out2 = String::from_utf8(tick2.output).unwrap();
        assert!(out2.contains("1 row affected"), "got: {out2}");

        let tick3 = shell.feed_input(b"SELECT id, name FROM t;\r");
        let out3 = String::from_utf8(tick3.output).unwrap();
        assert!(out3.contains("alice"), "got: {out3}");

        let tick4 = shell.feed_input(b"\\dt\r");
        let out4 = String::from_utf8(tick4.output).unwrap();
        assert!(out4.contains("t"), "got: {out4}");

        let tick5 = shell.feed_input(b"\\q\r");
        assert!(tick5.should_exit);

        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(tmp.with_extension("dinky.wal"));
    }

    #[test]
    fn batch_ai_format_emits_header_tsv_omitted_and_zero_row_receipts() {
        let tmp =
            std::env::temp_dir().join(format!("dinky_shell_ai_test_{}.dinky", std::process::id()));
        let _ = std::fs::remove_file(&tmp);
        let backend = ShellBackend::connect(&ConnectTarget::LocalFile { path: tmp.clone() })
            .expect("open local dinky");
        let mut shell = ShellSession::new(
            backend,
            ShellOptions {
                format: OutputFormat::Ai,
                use_color: false,
                show_timing: false,
                ..ShellOptions::default()
            },
        )
        .with_ai_top(2);

        let ddl = shell
            .execute_batch("CREATE TABLE items (id INT PRIMARY KEY, label TEXT);")
            .unwrap();
        assert!(ddl.starts_with("@dinky-client "), "got: {ddl}");

        let empty = shell.execute_batch("SELECT id, label FROM items;").unwrap();
        assert!(
            empty.starts_with("@dinky-client rows=0 cols=2 ms="),
            "got: {empty}"
        );
        assert_eq!(empty.lines().count(), 1);

        let ins = shell
            .execute_batch("INSERT INTO items VALUES (1, 'a\tb\nc'), (2, NULL), (3, 'third');")
            .unwrap();
        assert!(ins.starts_with("@dinky-client affected=3 "), "got: {ins}");

        let sel = shell
            .execute_batch("SELECT id, label FROM items ORDER BY id;")
            .unwrap();
        let lines: Vec<&str> = sel.lines().collect();
        assert!(lines[0].starts_with("@dinky-client rows=3 cols=2 ms="));
        assert_eq!(lines[1], "#rows[2/3]\tid\tlabel");
        assert_eq!(lines[2], "1\ta b c");
        assert_eq!(lines[3], "2\t-");
        assert_eq!(lines[4], "> omitted=1 next=\"--top 3\"");
        assert!(!sel.contains('\x1b'));

        // Meta-command `\dt` also emits `--ai` TSV format.
        let dt = shell.execute_batch("\\dt").unwrap();
        assert!(dt.starts_with("@dinky-client rows=1 cols=1 ms="));
        assert!(dt.contains("#rows[1/1]\ttable\nitems\n"));

        // `--top 0` disables capping.
        shell.set_ai_top(0);
        let all = shell
            .execute_batch("SELECT id, label FROM items ORDER BY id;")
            .unwrap();
        assert!(all.contains("#rows[3/3]\tid\tlabel"));
        assert!(!all.contains("> omitted="));

        // Unknown meta-command fails cleanly in `--ai` mode.
        assert!(shell.execute_batch("\\bogus").is_err());

        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(tmp.with_extension("dinky.wal"));
    }
}
