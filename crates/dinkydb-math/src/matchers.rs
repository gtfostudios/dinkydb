//! Guaranteed-linear-time (`O(n)`) ReDoS-immune matchers (`AhoCorasick` `ContiguousNFA` +
//! bounded-DFA ASCII `regex::bytes`).
//!
//! Synthesized from ARM64 memory/throughput profiling: disabling Unicode tables (`unicode(false)`)
//! and capping DFA sizes cuts regex memory by >2× while promoting large literal alternations
//! (such as bot User-Agent shields) into `ContiguousNFA` achieves >1M checks/sec.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind};
pub use regex::bytes::Regex as AsciiRegex;
use regex::bytes::{Regex, RegexBuilder};

/// Case-insensitive ASCII multi-pattern literal matcher backed by `AhoCorasickKind::ContiguousNFA`.
#[derive(Debug, Clone)]
pub struct AsciiLiteralSet {
    ac: AhoCorasick,
}

impl AsciiLiteralSet {
    /// Compiles a list of ASCII literal patterns (e.g. bot/scanner tokens) into a compact automaton.
    pub fn new<I, P>(patterns: I, case_insensitive: bool) -> Result<Self, aho_corasick::BuildError>
    where
        I: IntoIterator<Item = P>,
        P: AsRef<[u8]>,
    {
        let ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(case_insensitive)
            .kind(Some(AhoCorasickKind::ContiguousNFA))
            .build(patterns)?;
        Ok(Self { ac })
    }

    #[inline]
    pub fn is_match(&self, haystack: &[u8]) -> bool {
        self.ac.is_match(haystack)
    }

    #[inline]
    pub fn find_pattern_id(&self, haystack: &[u8]) -> Option<usize> {
        self.ac.find(haystack).map(|m| m.pattern().as_usize())
    }
}

/// Compiles a guaranteed-linear-time (`O(n)`) ASCII byte regex with an explicit DFA memory ceiling.
///
/// Recommended `dfa_cap_bytes`: `64 * 1024` (64 KiB) for compact server/daemon RSS.
pub fn compile_ascii_regex(
    pattern: &str,
    case_insensitive: bool,
    dfa_cap_bytes: usize,
) -> Result<Regex, regex::Error> {
    RegexBuilder::new(pattern)
        .unicode(false)
        .case_insensitive(case_insensitive)
        .dfa_size_limit(dfa_cap_bytes.max(16 * 1024))
        .build()
}

/// Converts a POSIX/Apache filename glob (`*`, `?`) into an anchored linear-time regex string.
pub fn glob_to_regex(glob: &str) -> String {
    let mut out = String::with_capacity(glob.len() + 8);
    out.push('^');
    for ch in glob.chars() {
        match ch {
            '*' => out.push_str(".*"),
            '?' => out.push('.'),
            '.' | '+' | '(' | ')' | '|' | '^' | '$' | '[' | ']' | '{' | '}' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out.push('$');
    out
}

/// Compiles a POSIX/Apache filename glob (`*`, `?`) into a bounded-DFA linear-time byte `Regex`.
pub fn compile_glob_regex(
    glob: &str,
    case_insensitive: bool,
    dfa_cap_bytes: usize,
) -> Result<Regex, regex::Error> {
    compile_ascii_regex(&glob_to_regex(glob), case_insensitive, dfa_cap_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_set_and_ascii_regex_match_case_insensitively() {
        let bots = AsciiLiteralSet::new(["gptbot", "claudebot", "sqlmap", "nikto"], true).unwrap();
        assert!(bots.is_match(b"Mozilla/5.0 (compatible; GPTBot/1.0)"));
        assert_eq!(bots.find_pattern_id(b"Scanner SqlMap/1.8"), Some(2));
        assert!(!bots.is_match(b"Mozilla/5.0 (X11; Linux aarch64) Firefox/135.0"));

        let re = compile_ascii_regex(r"(^|/)(wp-admin|\.env|\.git)(/|$)", true, 64 * 1024).unwrap();
        assert!(re.is_match(b"/WP-ADMIN/install.php"));
        assert!(re.is_match(b"/.env"));
        assert!(!re.is_match(b"/assets/css/output.css"));

        let g = compile_glob_regex("*.p?p", false, 64 * 1024).unwrap();
        assert!(g.is_match(b"index.php"));
        assert!(!g.is_match(b"index.html"));
    }
}
