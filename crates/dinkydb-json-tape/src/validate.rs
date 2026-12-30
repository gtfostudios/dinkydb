//! Iterative, constant-memory RFC 8259 / JSON5 validator (`validate_with_options`).
//!
//! Never builds a tape or DOM tree and never recurses, so 2,000-deep nesting and multi-MB
//! inputs validate in O(depth) memory.

use crate::error::{ErrorKind, JsonError};
use crate::number::{scan_and_parse_number_json5, scan_number_strict};
use crate::options::ParseOptions;
use crate::string::{scan_string_json5, scan_string_strict};

/// Summary statistics returned by `validate_with_options`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ValidateStats {
    pub values: usize,
    pub objects: usize,
    pub arrays: usize,
    pub strings: usize,
    pub numbers: usize,
    pub max_depth: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FrameKind {
    Object { expect: ObjState, keys: usize },
    Array { expect: ArrState },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObjState {
    FirstKeyOrEnd,
    KeyOrEnd, // only reachable after trailing comma in JSON5
    Key,
    Colon,
    Value,
    CommaOrEnd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArrState {
    FirstValOrEnd,
    Value,
    CommaOrEnd,
}

/// Skip RFC 8259 whitespace (` `, `\t`, `\n`, `\r`) — fast inline loop.
#[inline]
pub(crate) fn skip_ws_strict(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\t' | b'\n' | b'\r' => i += 1,
            _ => break,
        }
    }
    i
}

const LINEAR_DUP_KEY_THRESHOLD: usize = 16;

enum ValKey {
    Borrowed { start: usize, end: usize },
    Owned(usize),
}

impl ValKey {
    #[inline]
    fn resolve<'a>(&self, source: &'a str, owned: &'a [String]) -> &'a str {
        match *self {
            ValKey::Borrowed { start, end } => &source[start..end],
            ValKey::Owned(idx) => &owned[idx],
        }
    }
}

struct DupFrame {
    linear_start: usize,
    owned_start: usize,
    set_idx: Option<usize>,
}

/// Skip JSON5 whitespace (all Unicode Zs, U+2028/U+2029, BOM) and `//` or `/* ... */` comments.
pub(crate) fn skip_ws_json5(input: &str, mut i: usize) -> Result<usize, JsonError> {
    let bytes = input.as_bytes();
    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C => i += 1,
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                i += 2;
                while i < bytes.len() {
                    match bytes[i] {
                        b'\n' | b'\r' => {
                            i += 1;
                            break;
                        }
                        0xE2 if bytes.get(i + 1) == Some(&0x80)
                            && matches!(bytes.get(i + 2), Some(0xA8 | 0xA9)) =>
                        {
                            i += 3;
                            break;
                        }
                        _ => i += 1,
                    }
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                let start = i;
                i += 2;
                let mut closed = false;
                while let Some(rel) = memchr::memchr(b'*', &bytes[i..]) {
                    let pos = i + rel;
                    if bytes.get(pos + 1) == Some(&b'/') {
                        i = pos + 2;
                        closed = true;
                        break;
                    }
                    i = pos + 1;
                }
                if !closed {
                    return Err(JsonError::at(
                        ErrorKind::UnexpectedEof,
                        input,
                        start,
                        "unterminated JSON5 block comment",
                    ));
                }
            }
            0xC2 if bytes.get(i + 1) == Some(&0xA0) => i += 2, // U+00A0 NBSP
            0xE1 if bytes.get(i + 1) == Some(&0x9A) && bytes.get(i + 2) == Some(&0x80) => {
                i += 3; // U+1680 Ogham Space Mark
            }
            0xE2 if bytes.get(i + 1) == Some(&0x80)
                && matches!(bytes.get(i + 2), Some(0x80..=0x8A | 0xA8 | 0xA9 | 0xAF)) =>
            {
                i += 3; // U+2000..=U+200A, U+2028 (LS), U+2029 (PS), U+202F (NNBSP)
            }
            0xE2 if bytes.get(i + 1) == Some(&0x81) && bytes.get(i + 2) == Some(&0x9F) => {
                i += 3; // U+205F Medium Mathematical Space
            }
            0xE3 if bytes.get(i + 1) == Some(&0x80) && bytes.get(i + 2) == Some(&0x80) => {
                i += 3; // U+3000 Ideographic Space
            }
            0xEF if bytes.get(i + 1) == Some(&0xBB) && bytes.get(i + 2) == Some(&0xBF) => {
                i += 3; // U+FEFF BOM
            }
            _ => break,
        }
    }
    Ok(i)
}

/// Scan an unquoted JSON5 identifier key (ASCII fast path + Unicode alphanumeric).
pub(crate) fn scan_json5_ident(input: &str, start: usize) -> Result<usize, JsonError> {
    let mut chars = input[start..].char_indices();
    let Some((_, first)) = chars.next() else {
        return Err(JsonError::at(
            ErrorKind::Syntax,
            input,
            start,
            "expected JSON5 identifier key",
        ));
    };
    if !(first == '_' || first == '$' || first.is_alphabetic()) {
        return Err(JsonError::at(
            ErrorKind::Syntax,
            input,
            start,
            format!("invalid JSON5 key start character '{first}'"),
        ));
    }
    for (rel, ch) in chars {
        if !(ch == '_' || ch == '$' || ch.is_alphanumeric()) {
            return Ok(start + rel);
        }
    }
    Ok(input.len())
}

/// Validate a JSON or JSON5 document iteratively without building a tape.
pub fn validate_with_options(source: &str, opts: ParseOptions) -> Result<ValidateStats, JsonError> {
    let bytes = source.as_bytes();
    if bytes.len() > opts.limits.max_bytes {
        return Err(JsonError::simple(
            ErrorKind::MaxBytesExceeded,
            bytes.len(),
            format!(
                "input size {} bytes exceeds limit {}",
                bytes.len(),
                opts.limits.max_bytes
            ),
        ));
    }
    let json5 = opts.is_json5();
    let reject_dup = opts.limits.reject_duplicate_keys;
    let mut dup_linear: Vec<ValKey> = Vec::new();
    let mut dup_owned: Vec<String> = Vec::new();
    let mut dup_sets: Vec<std::collections::HashSet<String>> = Vec::new();
    let mut dup_frames: Vec<DupFrame> = Vec::new();
    let mut stats = ValidateStats::default();
    let mut stack: Vec<FrameKind> = Vec::with_capacity(16);
    let mut i = if json5 {
        skip_ws_json5(source, 0)?
    } else {
        skip_ws_strict(bytes, 0)
    };
    if i >= bytes.len() {
        return Err(JsonError::at(
            ErrorKind::UnexpectedEof,
            source,
            i,
            "empty JSON input",
        ));
    }

    // Reject UTF-8 BOM in strict RFC 8259 mode
    if !json5 && bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(JsonError::at(
            ErrorKind::Syntax,
            source,
            0,
            "UTF-8 BOM is forbidden in strict RFC 8259 JSON",
        ));
    }

    let mut root_done = false;
    loop {
        i = if json5 {
            skip_ws_json5(source, i)?
        } else {
            skip_ws_strict(bytes, i)
        };

        // 1. Handle object/array structural transitions before expecting a value
        if let Some(top) = stack.last_mut() {
            match top {
                FrameKind::Object { expect, keys } => match *expect {
                    ObjState::FirstKeyOrEnd | ObjState::KeyOrEnd => {
                        if bytes.get(i) == Some(&b'}') {
                            if *expect == ObjState::KeyOrEnd && !json5 {
                                return Err(JsonError::at(
                                    ErrorKind::Syntax,
                                    source,
                                    i,
                                    "trailing comma before '}'",
                                ));
                            }
                            i += 1;
                            if reject_dup {
                                if let Some(df) = dup_frames.pop() {
                                    dup_linear.truncate(df.linear_start);
                                    dup_owned.truncate(df.owned_start);
                                    if let Some(idx) = df.set_idx {
                                        dup_sets.truncate(idx);
                                    }
                                }
                            }
                            stack.pop();
                            advance_parent(&mut stack, &mut root_done);
                            continue;
                        }
                        *expect = ObjState::Key;
                        continue;
                    }
                    ObjState::Key => {
                        let Some(&b) = bytes.get(i) else {
                            return Err(JsonError::at(
                                ErrorKind::UnexpectedEof,
                                source,
                                i,
                                "expected object key",
                            ));
                        };
                        let key_ref = if b == b'"' {
                            let start = i + 1;
                            let (end, esc) = if json5 {
                                scan_string_json5(source, start, b'"')?
                            } else {
                                scan_string_strict(source, start)?
                            };
                            i = end + 1;
                            if reject_dup {
                                if esc {
                                    let decoded = crate::string::unescape_json_string(
                                        &source[start..end],
                                        source,
                                        start,
                                        json5,
                                    )?;
                                    let idx = dup_owned.len();
                                    dup_owned.push(decoded);
                                    Some(ValKey::Owned(idx))
                                } else {
                                    Some(ValKey::Borrowed { start, end })
                                }
                            } else {
                                None
                            }
                        } else if json5 && b == b'\'' {
                            let start = i + 1;
                            let (end, esc) = scan_string_json5(source, start, b'\'')?;
                            i = end + 1;
                            if reject_dup {
                                if esc {
                                    let decoded = crate::string::unescape_json_string(
                                        &source[start..end],
                                        source,
                                        start,
                                        true,
                                    )?;
                                    let idx = dup_owned.len();
                                    dup_owned.push(decoded);
                                    Some(ValKey::Owned(idx))
                                } else {
                                    Some(ValKey::Borrowed { start, end })
                                }
                            } else {
                                None
                            }
                        } else if json5 {
                            let start = i;
                            let end = scan_json5_ident(source, i)?;
                            i = end;
                            reject_dup.then_some(ValKey::Borrowed { start, end })
                        } else {
                            return Err(JsonError::at(
                                ErrorKind::Syntax,
                                source,
                                i,
                                "object key must be a double-quoted string",
                            ));
                        };
                        *keys += 1;
                        if *keys > opts.limits.max_keys_per_object {
                            return Err(JsonError::at(
                                ErrorKind::MaxKeysExceeded,
                                source,
                                i,
                                format!(
                                    "object exceeds max keys limit {}",
                                    opts.limits.max_keys_per_object
                                ),
                            ));
                        }
                        if let Some(kref) = key_ref {
                            let df = dup_frames.last_mut().expect("dup frame");
                            let key_str = kref.resolve(source, &dup_owned);
                            if *keys <= LINEAR_DUP_KEY_THRESHOLD {
                                if dup_linear[df.linear_start..]
                                    .iter()
                                    .any(|prev| prev.resolve(source, &dup_owned) == key_str)
                                {
                                    return Err(JsonError::at(
                                        ErrorKind::DuplicateKey,
                                        source,
                                        i,
                                        format!("duplicate object key '{key_str}'"),
                                    ));
                                }
                                dup_linear.push(kref);
                            } else {
                                let set_idx = match df.set_idx {
                                    Some(idx) => idx,
                                    None => {
                                        let idx = dup_sets.len();
                                        let mut set =
                                            std::collections::HashSet::with_capacity(*keys * 2);
                                        for prev in &dup_linear[df.linear_start..] {
                                            set.insert(prev.resolve(source, &dup_owned).to_owned());
                                        }
                                        dup_sets.push(set);
                                        df.set_idx = Some(idx);
                                        idx
                                    }
                                };
                                if !dup_sets[set_idx].insert(key_str.to_owned()) {
                                    return Err(JsonError::at(
                                        ErrorKind::DuplicateKey,
                                        source,
                                        i,
                                        format!("duplicate object key '{key_str}'"),
                                    ));
                                }
                            }
                        }
                        stats.strings += 1;
                        *expect = ObjState::Colon;
                        continue;
                    }
                    ObjState::Colon => {
                        if bytes.get(i) != Some(&b':') {
                            return Err(JsonError::at(
                                ErrorKind::Syntax,
                                source,
                                i,
                                "expected ':' after object key",
                            ));
                        }
                        i += 1;
                        *expect = ObjState::Value;
                        continue;
                    }
                    ObjState::CommaOrEnd => match bytes.get(i) {
                        Some(b',') => {
                            i += 1;
                            *expect = if json5 {
                                ObjState::KeyOrEnd
                            } else {
                                ObjState::Key
                            };
                            continue;
                        }
                        Some(b'}') => {
                            i += 1;
                            if reject_dup {
                                if let Some(df) = dup_frames.pop() {
                                    dup_linear.truncate(df.linear_start);
                                    dup_owned.truncate(df.owned_start);
                                    if let Some(idx) = df.set_idx {
                                        dup_sets.truncate(idx);
                                    }
                                }
                            }
                            stack.pop();
                            advance_parent(&mut stack, &mut root_done);
                            continue;
                        }
                        _ => {
                            return Err(JsonError::at(
                                ErrorKind::Syntax,
                                source,
                                i,
                                "expected ',' or '}' in object",
                            ));
                        }
                    },
                    ObjState::Value => {}
                },
                FrameKind::Array { expect } => match *expect {
                    ArrState::FirstValOrEnd => {
                        if bytes.get(i) == Some(&b']') {
                            i += 1;
                            stack.pop();
                            advance_parent(&mut stack, &mut root_done);
                            continue;
                        }
                        *expect = ArrState::Value;
                        continue;
                    }
                    ArrState::CommaOrEnd => match bytes.get(i) {
                        Some(b',') => {
                            i += 1;
                            *expect = if json5 {
                                ArrState::FirstValOrEnd
                            } else {
                                ArrState::Value
                            };
                            continue;
                        }
                        Some(b']') => {
                            i += 1;
                            stack.pop();
                            advance_parent(&mut stack, &mut root_done);
                            continue;
                        }
                        _ => {
                            return Err(JsonError::at(
                                ErrorKind::Syntax,
                                source,
                                i,
                                "expected ',' or ']' in array",
                            ));
                        }
                    },
                    ArrState::Value => {}
                },
            }
        } else if root_done {
            if i != bytes.len() {
                return Err(JsonError::at(
                    ErrorKind::TrailingData,
                    source,
                    i,
                    "unexpected trailing data after JSON value",
                ));
            }
            return Ok(stats);
        }

        // 2. Parse a single JSON value
        let Some(&b) = bytes.get(i) else {
            return Err(JsonError::at(
                ErrorKind::UnexpectedEof,
                source,
                i,
                "unexpected end of JSON input",
            ));
        };
        stats.values += 1;
        if stats.values > opts.limits.max_values {
            return Err(JsonError::at(
                ErrorKind::MaxValuesExceeded,
                source,
                i,
                format!("JSON value count exceeds limit {}", opts.limits.max_values),
            ));
        }

        match b {
            b'{' => {
                if stack.len() + 1 > opts.limits.max_depth {
                    return Err(JsonError::at(
                        ErrorKind::MaxDepthExceeded,
                        source,
                        i,
                        format!("nesting depth exceeds limit {}", opts.limits.max_depth),
                    ));
                }
                stats.objects += 1;
                if reject_dup {
                    dup_frames.push(DupFrame {
                        linear_start: dup_linear.len(),
                        owned_start: dup_owned.len(),
                        set_idx: None,
                    });
                }
                stack.push(FrameKind::Object {
                    expect: ObjState::FirstKeyOrEnd,
                    keys: 0,
                });
                if stack.len() > stats.max_depth {
                    stats.max_depth = stack.len();
                }
                i += 1;
                continue;
            }
            b'[' => {
                if stack.len() + 1 > opts.limits.max_depth {
                    return Err(JsonError::at(
                        ErrorKind::MaxDepthExceeded,
                        source,
                        i,
                        format!("nesting depth exceeds limit {}", opts.limits.max_depth),
                    ));
                }
                stats.arrays += 1;
                stack.push(FrameKind::Array {
                    expect: ArrState::FirstValOrEnd,
                });
                if stack.len() > stats.max_depth {
                    stats.max_depth = stack.len();
                }
                i += 1;
                continue;
            }
            b'"' => {
                let (end, _) = if json5 {
                    scan_string_json5(source, i + 1, b'"')?
                } else {
                    scan_string_strict(source, i + 1)?
                };
                stats.strings += 1;
                i = end + 1;
            }
            b'\'' if json5 => {
                let (end, _) = scan_string_json5(source, i + 1, b'\'')?;
                stats.strings += 1;
                i = end + 1;
            }
            b't' if bytes[i..].starts_with(b"true") => i += 4,
            b'f' if bytes[i..].starts_with(b"false") => i += 5,
            b'n' if bytes[i..].starts_with(b"null") => i += 4,
            b'-' | b'0'..=b'9' => {
                i = if json5 {
                    scan_and_parse_number_json5(source, i)?.1
                } else {
                    scan_number_strict(source, i)?
                };
                stats.numbers += 1;
            }
            b'+' | b'.' | b'I' | b'N' if json5 => {
                i = scan_and_parse_number_json5(source, i)?.1;
                stats.numbers += 1;
            }
            _ => {
                return Err(JsonError::at(
                    ErrorKind::Syntax,
                    source,
                    i,
                    format!("unexpected character '{}' while parsing value", b as char),
                ));
            }
        }

        advance_parent(&mut stack, &mut root_done);
    }
}

#[inline]
fn advance_parent(stack: &mut [FrameKind], root_done: &mut bool) {
    if let Some(parent) = stack.last_mut() {
        match parent {
            FrameKind::Object { expect, .. } => *expect = ObjState::CommaOrEnd,
            FrameKind::Array { expect } => *expect = ArrState::CommaOrEnd,
        }
    } else {
        *root_done = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_validate_works_without_tape() {
        let st =
            validate_with_options(r#"{"a":[1,2,true,null,"ok"]}"#, ParseOptions::strict()).unwrap();
        assert_eq!(st.objects, 1);
        assert_eq!(st.arrays, 1);
        assert_eq!(st.numbers, 2);
        assert_eq!(st.strings, 2);
        assert_eq!(st.max_depth, 2);
        assert!(validate_with_options(r#"{"a":1,}"#, ParseOptions::strict()).is_err());
    }
}
