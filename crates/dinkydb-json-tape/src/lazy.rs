//! On-demand lazy JSON cursor (`LazyDocument<'a>`, `LazyValue<'a>`).
//!
//! Uses bit-parallel SIMD/SWAR structural skipping (`simd::scan_structural_block64`) to jump
//! over untouched objects and arrays without building a tape, parsing numbers, or unescaping
//! strings in skipped subtrees.

use std::borrow::Cow;

use crate::error::{ErrorKind, JsonError};
use crate::number::{
    scan_and_parse_number, scan_and_parse_number_json5, scan_number_strict, ParsedNumber,
};
use crate::options::ParseOptions;
use crate::simd::{compute_escaped_mask, prefix_xor, scan_structural_block64};
use crate::string::{scan_string_json5, scan_string_strict, unescape_json_string};
use crate::tape::ValueKind;
use crate::validate::{scan_json5_ident, skip_ws_json5, skip_ws_strict};

/// Lazy zero-allocation JSON document handle.
///
/// Unlike [`crate::tape::Document`], constructing a `LazyDocument` does not parse or allocate a
/// tape for the whole document; callers extract only the paths they need on demand.
#[derive(Debug, Clone, Copy)]
pub struct LazyDocument<'a> {
    source: &'a str,
    root_start: usize,
    opts: ParseOptions,
}

impl<'a> LazyDocument<'a> {
    /// Open a strict RFC 8259 document for lazy on-demand access.
    pub fn parse(source: &'a str) -> Result<Self, JsonError> {
        Self::parse_with_options(source, ParseOptions::strict())
    }

    /// Open a document with explicit grammar mode and security limits for lazy access.
    pub fn parse_with_options(source: &'a str, opts: ParseOptions) -> Result<Self, JsonError> {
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
        if !json5 && bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
            return Err(JsonError::at(
                ErrorKind::Syntax,
                source,
                0,
                "UTF-8 BOM is forbidden in strict RFC 8259 JSON",
            ));
        }
        let root_start = if json5 {
            skip_ws_json5(source, 0)?
        } else {
            skip_ws_strict(bytes, 0)
        };
        if root_start >= bytes.len() {
            return Err(JsonError::at(
                ErrorKind::UnexpectedEof,
                source,
                root_start,
                "empty JSON input",
            ));
        }
        Ok(Self {
            source,
            root_start,
            opts,
        })
    }

    /// Return a lazy cursor pointing to the root value.
    #[inline]
    pub fn root(&self) -> LazyValue<'a> {
        LazyValue {
            source: self.source,
            pos: self.root_start,
            opts: self.opts,
        }
    }
}

/// Lazy cursor positioned at the first byte of a single JSON value inside `source`.
#[derive(Debug, Clone, Copy)]
pub struct LazyValue<'a> {
    source: &'a str,
    pos: usize,
    opts: ParseOptions,
}

impl<'a> LazyValue<'a> {
    /// Classify this value from its leading byte without scanning its contents.
    #[inline]
    pub fn kind(&self) -> Result<ValueKind, JsonError> {
        let Some(&b) = self.source.as_bytes().get(self.pos) else {
            return Err(JsonError::at(
                ErrorKind::UnexpectedEof,
                self.source,
                self.pos,
                "unexpected end of JSON input",
            ));
        };
        match b {
            b'{' => Ok(ValueKind::Object),
            b'[' => Ok(ValueKind::Array),
            b'"' => Ok(ValueKind::String),
            b'\'' if self.opts.is_json5() => Ok(ValueKind::String),
            b't' | b'f' => Ok(ValueKind::Bool),
            b'n' => Ok(ValueKind::Null),
            b'-' | b'0'..=b'9' => Ok(ValueKind::Number),
            b'+' | b'.' | b'I' | b'N' if self.opts.is_json5() => Ok(ValueKind::Number),
            _ => Err(JsonError::at(
                ErrorKind::Syntax,
                self.source,
                self.pos,
                format!("unexpected character '{}'", b as char),
            )),
        }
    }

    /// Return the byte offset of this value inside the original document.
    #[inline]
    pub fn byte_offset(&self) -> usize {
        self.pos
    }

    /// Return the raw JSON source slice for this value using bit-parallel structural skipping.
    pub fn raw(&self) -> Result<&'a str, JsonError> {
        let end = skip_value_at(self.source, self.pos, self.opts)?;
        Ok(&self.source[self.pos..end])
    }

    #[inline]
    pub fn is_null(&self) -> Result<bool, JsonError> {
        if self.source.as_bytes()[self.pos..].starts_with(b"null") {
            Ok(true)
        } else {
            let _ = self.kind()?;
            Ok(false)
        }
    }

    pub fn as_bool(&self) -> Result<Option<bool>, JsonError> {
        let tail = &self.source.as_bytes()[self.pos..];
        if tail.starts_with(b"true") {
            Ok(Some(true))
        } else if tail.starts_with(b"false") {
            Ok(Some(false))
        } else {
            let _ = self.kind()?;
            Ok(None)
        }
    }

    pub fn as_number(&self) -> Result<Option<ParsedNumber>, JsonError> {
        if self.kind()? != ValueKind::Number {
            return Ok(None);
        }
        let (n, _) = if self.opts.is_json5() {
            scan_and_parse_number_json5(self.source, self.pos)?
        } else {
            scan_and_parse_number(self.source, self.pos)?
        };
        Ok(Some(n))
    }

    pub fn as_i64(&self) -> Result<Option<i64>, JsonError> {
        Ok(match self.as_number()? {
            Some(ParsedNumber::Int(v)) => Some(v),
            Some(ParsedNumber::Uint(v)) => i64::try_from(v).ok(),
            _ => None,
        })
    }

    pub fn as_u64(&self) -> Result<Option<u64>, JsonError> {
        Ok(match self.as_number()? {
            Some(ParsedNumber::Uint(v)) => Some(v),
            Some(ParsedNumber::Int(v)) => u64::try_from(v).ok(),
            _ => None,
        })
    }

    pub fn as_f64(&self) -> Result<Option<f64>, JsonError> {
        Ok(self.as_number()?.map(ParsedNumber::as_f64))
    }

    /// Decode this string value, borrowing zero-copy when no escape sequences are present.
    pub fn as_str(&self) -> Result<Option<Cow<'a, str>>, JsonError> {
        let bytes = self.source.as_bytes();
        let Some(&quote) = bytes.get(self.pos) else {
            return Err(JsonError::at(
                ErrorKind::UnexpectedEof,
                self.source,
                self.pos,
                "unexpected end of JSON input",
            ));
        };
        let json5 = self.opts.is_json5();
        if quote != b'"' && !(json5 && quote == b'\'') {
            let _ = self.kind()?;
            return Ok(None);
        }
        let start = self.pos + 1;
        let (end, has_esc) = if json5 {
            scan_string_json5(self.source, start, quote)?
        } else {
            scan_string_strict(self.source, start)?
        };
        if !has_esc {
            Ok(Some(Cow::Borrowed(&self.source[start..end])))
        } else {
            Ok(Some(Cow::Owned(unescape_json_string(
                &self.source[start..end],
                self.source,
                start,
                json5,
            )?)))
        }
    }

    /// Look up an object property by key, skipping non-matching sibling values via bit-parallel
    /// structural scanning.
    pub fn get(&self, key: &str) -> Result<Option<LazyValue<'a>>, JsonError> {
        let bytes = self.source.as_bytes();
        if bytes.get(self.pos) != Some(&b'{') {
            return Ok(None);
        }
        let json5 = self.opts.is_json5();
        let mut i = self.pos + 1;
        let mut first = true;

        loop {
            i = skip_ws(self.source, i, json5)?;
            match bytes.get(i) {
                Some(b'}') => return Ok(None),
                Some(b',') if !first => {
                    i = skip_ws(self.source, i + 1, json5)?;
                    if json5 && bytes.get(i) == Some(&b'}') {
                        return Ok(None);
                    }
                }
                _ if !first => {
                    return Err(JsonError::at(
                        ErrorKind::Syntax,
                        self.source,
                        i,
                        "expected ',' or '}' in object",
                    ));
                }
                None => {
                    return Err(JsonError::at(
                        ErrorKind::UnexpectedEof,
                        self.source,
                        i,
                        "unterminated object",
                    ));
                }
                _ => {}
            }
            first = false;

            let Some(&kb) = bytes.get(i) else {
                return Err(JsonError::at(
                    ErrorKind::UnexpectedEof,
                    self.source,
                    i,
                    "expected object key",
                ));
            };
            let matched = if kb == b'"' || (json5 && kb == b'\'') {
                let start = i + 1;
                let (end, has_esc) = if json5 {
                    scan_string_json5(self.source, start, kb)?
                } else {
                    scan_string_strict(self.source, start)?
                };
                i = end + 1;
                if !has_esc {
                    &self.source[start..end] == key
                } else {
                    unescape_json_string(&self.source[start..end], self.source, start, json5)?
                        == key
                }
            } else if json5 {
                let end = scan_json5_ident(self.source, i)?;
                let eq = &self.source[i..end] == key;
                i = end;
                eq
            } else {
                return Err(JsonError::at(
                    ErrorKind::Syntax,
                    self.source,
                    i,
                    "object key must be a double-quoted string",
                ));
            };

            i = skip_ws(self.source, i, json5)?;
            if bytes.get(i) != Some(&b':') {
                return Err(JsonError::at(
                    ErrorKind::Syntax,
                    self.source,
                    i,
                    "expected ':' after object key",
                ));
            }
            let val_pos = skip_ws(self.source, i + 1, json5)?;
            if matched {
                return Ok(Some(LazyValue {
                    source: self.source,
                    pos: val_pos,
                    opts: self.opts,
                }));
            }
            i = skip_value_at(self.source, val_pos, self.opts)?;
        }
    }

    /// Look up an array element by 0-based index, skipping earlier elements without parsing them.
    pub fn index(&self, target: usize) -> Result<Option<LazyValue<'a>>, JsonError> {
        let bytes = self.source.as_bytes();
        if bytes.get(self.pos) != Some(&b'[') {
            return Ok(None);
        }
        let json5 = self.opts.is_json5();
        let mut i = self.pos + 1;
        let mut cur = 0usize;
        let mut first = true;

        loop {
            i = skip_ws(self.source, i, json5)?;
            match bytes.get(i) {
                Some(b']') => return Ok(None),
                Some(b',') if !first => {
                    i = skip_ws(self.source, i + 1, json5)?;
                    if json5 && bytes.get(i) == Some(&b']') {
                        return Ok(None);
                    }
                }
                _ if !first => {
                    return Err(JsonError::at(
                        ErrorKind::Syntax,
                        self.source,
                        i,
                        "expected ',' or ']' in array",
                    ));
                }
                None => {
                    return Err(JsonError::at(
                        ErrorKind::UnexpectedEof,
                        self.source,
                        i,
                        "unterminated array",
                    ));
                }
                _ => {}
            }
            first = false;

            if cur == target {
                return Ok(Some(LazyValue {
                    source: self.source,
                    pos: i,
                    opts: self.opts,
                }));
            }
            i = skip_value_at(self.source, i, self.opts)?;
            cur += 1;
        }
    }

    /// Traverse an RFC 6901 JSON Pointer (`""`, `"/a/0/b~1c"`) lazily without building a tape.
    #[cfg(feature = "pointer")]
    pub fn pointer(&self, pointer: &str) -> Result<Option<LazyValue<'a>>, JsonError> {
        if pointer.is_empty() {
            return Ok(Some(*self));
        }
        if !pointer.starts_with('/') {
            return Err(JsonError::simple(
                ErrorKind::PointerSyntax,
                0,
                format!("RFC 6901 JSON Pointer must be empty or start with '/', got '{pointer}'"),
            ));
        }
        let mut cur = *self;
        for raw_seg in pointer[1..].split('/') {
            let seg = crate::pointer::unescape_pointer_token(raw_seg)?;
            match cur.kind()? {
                ValueKind::Object => {
                    let Some(next) = cur.get(&seg)? else {
                        return Ok(None);
                    };
                    cur = next;
                }
                ValueKind::Array => {
                    let Some(idx) = crate::pointer::parse_rfc6901_index(&seg) else {
                        return Ok(None);
                    };
                    let Some(next) = cur.index(idx)? else {
                        return Ok(None);
                    };
                    cur = next;
                }
                _ => return Ok(None),
            }
        }
        Ok(Some(cur))
    }
}

#[inline]
fn skip_ws(source: &str, i: usize, json5: bool) -> Result<usize, JsonError> {
    if json5 {
        skip_ws_json5(source, i)
    } else {
        Ok(skip_ws_strict(source.as_bytes(), i))
    }
}

/// Skip any JSON value starting at `pos`, returning the byte offset immediately after it.
fn skip_value_at(source: &str, pos: usize, opts: ParseOptions) -> Result<usize, JsonError> {
    let bytes = source.as_bytes();
    let Some(&b) = bytes.get(pos) else {
        return Err(JsonError::at(
            ErrorKind::UnexpectedEof,
            source,
            pos,
            "unexpected end of JSON input",
        ));
    };
    let json5 = opts.is_json5();
    match b {
        b'{' | b'[' => {
            if json5 {
                skip_container_json5(source, pos, opts.limits.max_depth)
            } else {
                skip_container_bitparallel(bytes, pos, source, opts.limits.max_depth)
            }
        }
        b'"' => {
            let (end, _) = if json5 {
                scan_string_json5(source, pos + 1, b'"')?
            } else {
                scan_string_strict(source, pos + 1)?
            };
            Ok(end + 1)
        }
        b'\'' if json5 => {
            let (end, _) = scan_string_json5(source, pos + 1, b'\'')?;
            Ok(end + 1)
        }
        b't' if bytes[pos..].starts_with(b"true") => Ok(pos + 4),
        b'f' if bytes[pos..].starts_with(b"false") => Ok(pos + 5),
        b'n' if bytes[pos..].starts_with(b"null") => Ok(pos + 4),
        b'-' | b'0'..=b'9' => {
            if json5 {
                Ok(scan_and_parse_number_json5(source, pos)?.1)
            } else {
                scan_number_strict(source, pos)
            }
        }
        b'+' | b'.' | b'I' | b'N' if json5 => Ok(scan_and_parse_number_json5(source, pos)?.1),
        _ => Err(JsonError::at(
            ErrorKind::Syntax,
            source,
            pos,
            format!("unexpected character '{}'", b as char),
        )),
    }
}

/// Bit-parallel 64-byte SIMD/SWAR skipper for strict RFC 8259 objects and arrays.
fn skip_container_bitparallel(
    bytes: &[u8],
    open_pos: usize,
    source: &str,
    max_depth: usize,
) -> Result<usize, JsonError> {
    let mut stack = Vec::with_capacity(16);
    stack.push(if bytes[open_pos] == b'{' { b'}' } else { b']' });
    if stack.len() > max_depth {
        return Err(JsonError::at(
            ErrorKind::MaxDepthExceeded,
            source,
            open_pos,
            format!("nesting depth exceeds limit {max_depth}"),
        ));
    }

    let mut block_off = open_pos + 1;
    let mut prev_esc = 0u64;
    let mut prev_in_str = 0u64;

    while block_off < bytes.len() {
        let blk = scan_structural_block64(bytes, block_off);
        let (escaped, next_esc) = compute_escaped_mask(blk.backslashes, prev_esc);
        let unescaped_quotes = blk.quotes & !escaped;
        let in_str = prefix_xor(unescaped_quotes) ^ prev_in_str;
        let next_in_str = ((in_str as i64) >> 63) as u64;

        let mut active = blk.structural & !in_str;
        while active != 0 {
            let bit = active.trailing_zeros() as usize;
            active &= active - 1;
            let idx = block_off + bit;
            match bytes[idx] {
                b'{' => {
                    if stack.len() + 1 > max_depth {
                        return Err(JsonError::at(
                            ErrorKind::MaxDepthExceeded,
                            source,
                            idx,
                            format!("nesting depth exceeds limit {max_depth}"),
                        ));
                    }
                    stack.push(b'}');
                }
                b'[' => {
                    if stack.len() + 1 > max_depth {
                        return Err(JsonError::at(
                            ErrorKind::MaxDepthExceeded,
                            source,
                            idx,
                            format!("nesting depth exceeds limit {max_depth}"),
                        ));
                    }
                    stack.push(b']');
                }
                b'}' | b']' => {
                    let expected = stack.pop().expect("non-empty stack");
                    if bytes[idx] != expected {
                        return Err(JsonError::at(
                            ErrorKind::Syntax,
                            source,
                            idx,
                            format!(
                                "mismatched closing delimiter '{}', expected '{}'",
                                bytes[idx] as char, expected as char
                            ),
                        ));
                    }
                    if stack.is_empty() {
                        return Ok(idx + 1);
                    }
                }
                _ => {}
            }
        }

        prev_esc = next_esc;
        prev_in_str = next_in_str;
        block_off += 64;
    }

    Err(JsonError::at(
        ErrorKind::UnexpectedEof,
        source,
        open_pos,
        "unterminated JSON container",
    ))
}

/// Comment- and single-quote-aware container skipper for JSON5 mode.
fn skip_container_json5(
    source: &str,
    open_pos: usize,
    max_depth: usize,
) -> Result<usize, JsonError> {
    let bytes = source.as_bytes();
    let mut stack = Vec::with_capacity(16);
    stack.push(if bytes[open_pos] == b'{' { b'}' } else { b']' });
    let mut i = open_pos + 1;

    while i < bytes.len() {
        i = skip_ws_json5(source, i)?;
        let Some(&b) = bytes.get(i) else {
            break;
        };
        match b {
            b'"' | b'\'' => {
                let (end, _) = scan_string_json5(source, i + 1, b)?;
                i = end + 1;
            }
            b'{' | b'[' => {
                if stack.len() + 1 > max_depth {
                    return Err(JsonError::at(
                        ErrorKind::MaxDepthExceeded,
                        source,
                        i,
                        format!("nesting depth exceeds limit {max_depth}"),
                    ));
                }
                stack.push(if b == b'{' { b'}' } else { b']' });
                i += 1;
            }
            b'}' | b']' => {
                let expected = stack.pop().expect("non-empty stack");
                if b != expected {
                    return Err(JsonError::at(
                        ErrorKind::Syntax,
                        source,
                        i,
                        format!(
                            "mismatched closing delimiter '{}', expected '{}'",
                            b as char, expected as char
                        ),
                    ));
                }
                i += 1;
                if stack.is_empty() {
                    return Ok(i);
                }
            }
            _ => i += 1,
        }
    }

    Err(JsonError::at(
        ErrorKind::UnexpectedEof,
        source,
        open_pos,
        "unterminated JSON5 container",
    ))
}
