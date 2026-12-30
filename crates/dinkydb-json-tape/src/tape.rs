//! Flat zero-copy structural JSON tape (`Document<'a>`, `TapeBuf`, `ValueRef<'a, 'doc>`).
//!
//! Clean unescaped strings borrow straight from `source: &'a str` (`StrRef::Borrowed`).
//! `TapeBuf` can be cleared and reused across thousands of NDJSON lines without reallocating.
//! Serialization (`write_json`) and traversal are strictly iterative.

use std::collections::HashSet;
use std::fmt::Write as _;

use crate::error::{ErrorKind, JsonError};
use crate::number::{
    format_parsed_number, scan_and_parse_number, scan_and_parse_number_json5, ParsedNumber,
};
use crate::options::ParseOptions;
use crate::string::{scan_string_json5, scan_string_strict, unescape_json_string, write_json_str};
use crate::validate::{scan_json5_ident, skip_ws_json5, skip_ws_strict};

const LINEAR_DUP_KEY_THRESHOLD: usize = 16;

/// JSON value category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueKind {
    Null,
    Bool,
    Number,
    String,
    Array,
    Object,
}

#[derive(Debug, Clone, Copy)]
enum StrRef {
    Empty,
    Borrowed { start: u32, len: u32 },
    Owned(u32),
}

#[derive(Debug, Clone, Copy)]
enum TapeNode {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    Str(StrRef),
    ObjectStart { close_idx: u32, len: u32 },
    ObjectEnd,
    ArrayStart { close_idx: u32, len: u32 },
    ArrayEnd,
}

#[derive(Debug, Clone, Copy)]
enum Frame {
    Object {
        open_idx: u32,
        len: u32,
        expect: ObjExpect,
        dup_start: usize,
    },
    Array {
        open_idx: u32,
        len: u32,
        expect: ArrExpect,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObjExpect {
    FirstKeyOrEnd,
    KeyOrEnd,
    Key,
    Colon,
    Value,
    CommaOrEnd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArrExpect {
    FirstValOrEnd,
    Value,
    CommaOrEnd,
}

/// Reusable scratch storage for streaming NDJSON parsing without per-line Vec churn.
#[derive(Default)]
pub struct TapeBuf {
    nodes: Vec<TapeNode>,
    owned: Vec<String>,
    frames: Vec<Frame>,
    dup_linear: Vec<StrRef>,
    dup_sets: Vec<HashSet<String>>,
}

impl TapeBuf {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_capacity(nodes: usize) -> Self {
        Self {
            nodes: Vec::with_capacity(nodes),
            owned: Vec::new(),
            frames: Vec::with_capacity(16),
            dup_linear: Vec::new(),
            dup_sets: Vec::new(),
        }
    }

    /// Parse `source` into this reusable buffer and return a borrowed `ValueRef`.
    pub fn parse_into<'a, 'b>(
        &'b mut self,
        source: &'a str,
        opts: ParseOptions,
    ) -> Result<ValueRef<'a, 'b>, JsonError> {
        self.nodes.clear();
        self.owned.clear();
        self.frames.clear();
        self.dup_linear.clear();
        self.dup_sets.clear();
        parse_into_parts(
            source,
            opts,
            &mut self.nodes,
            &mut self.owned,
            &mut self.frames,
            &mut self.dup_linear,
            &mut self.dup_sets,
        )?;
        Ok(ValueRef {
            source,
            nodes: &self.nodes,
            owned: &self.owned,
            idx: 0,
        })
    }

    /// Number of strings that had to be heap-allocated due to escape sequences.
    #[inline]
    pub fn owned_string_count(&self) -> usize {
        self.owned.len()
    }
}

/// Owned tape parsed from a single JSON `&'a str` document.
pub struct Document<'a> {
    source: &'a str,
    nodes: Vec<TapeNode>,
    owned: Vec<String>,
}

impl<'a> Document<'a> {
    /// Parse strictly per RFC 8259.
    pub fn parse(source: &'a str) -> Result<Self, JsonError> {
        Self::parse_with_options(source, ParseOptions::strict())
    }

    /// Parse with explicit grammar mode and security limits.
    pub fn parse_with_options(source: &'a str, opts: ParseOptions) -> Result<Self, JsonError> {
        let est = (source.len() / 16).clamp(16, 500_000);
        let mut nodes = Vec::with_capacity(est);
        let mut owned = Vec::new();
        let mut frames = Vec::with_capacity(16);
        let mut dup_linear = Vec::new();
        let mut dup_sets = Vec::new();
        parse_into_parts(
            source,
            opts,
            &mut nodes,
            &mut owned,
            &mut frames,
            &mut dup_linear,
            &mut dup_sets,
        )?;
        Ok(Self {
            source,
            nodes,
            owned,
        })
    }

    /// Access the root JSON value.
    #[inline]
    pub fn root(&self) -> ValueRef<'a, '_> {
        ValueRef {
            source: self.source,
            nodes: &self.nodes,
            owned: &self.owned,
            idx: 0,
        }
    }

    /// Total tape node count (including start/end container markers).
    #[inline]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Number of strings that allocated because of escape sequences.
    #[inline]
    pub fn owned_string_count(&self) -> usize {
        self.owned.len()
    }
}

fn parse_into_parts(
    source: &str,
    opts: ParseOptions,
    nodes: &mut Vec<TapeNode>,
    owned: &mut Vec<String>,
    frames: &mut Vec<Frame>,
    dup_linear: &mut Vec<StrRef>,
    dup_sets: &mut Vec<HashSet<String>>,
) -> Result<(), JsonError> {
    let bytes = source.as_bytes();
    if bytes.len() > opts.limits.max_bytes || bytes.len() > u32::MAX as usize {
        return Err(JsonError::simple(
            ErrorKind::MaxBytesExceeded,
            bytes.len(),
            format!(
                "input size {} bytes exceeds limit {}",
                bytes.len(),
                opts.limits.max_bytes.min(u32::MAX as usize)
            ),
        ));
    }

    let json5 = opts.is_json5();
    let reject_dup = opts.limits.reject_duplicate_keys;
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
    if !json5 && bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(JsonError::at(
            ErrorKind::Syntax,
            source,
            0,
            "UTF-8 BOM is forbidden in strict RFC 8259 JSON",
        ));
    }

    let mut values_seen = 0usize;
    let mut root_done = false;
    let mut obj_dup_sets: Vec<Option<usize>> = Vec::new();

    loop {
        i = if json5 {
            skip_ws_json5(source, i)?
        } else {
            skip_ws_strict(bytes, i)
        };

        if let Some(top) = frames.last_mut() {
            match top {
                Frame::Object {
                    open_idx,
                    len,
                    expect,
                    dup_start,
                } => match *expect {
                    ObjExpect::FirstKeyOrEnd | ObjExpect::KeyOrEnd => {
                        if bytes.get(i) == Some(&b'}') {
                            if *expect == ObjExpect::KeyOrEnd && !json5 {
                                return Err(JsonError::at(
                                    ErrorKind::Syntax,
                                    source,
                                    i,
                                    "trailing comma before '}'",
                                ));
                            }
                            let open = *open_idx as usize;
                            let count = *len;
                            let dstart = *dup_start;
                            let close = nodes.len() as u32;
                            nodes.push(TapeNode::ObjectEnd);
                            nodes[open] = TapeNode::ObjectStart {
                                close_idx: close,
                                len: count,
                            };
                            if reject_dup {
                                dup_linear.truncate(dstart);
                                if let Some(Some(idx)) = obj_dup_sets.pop() {
                                    dup_sets.truncate(idx);
                                }
                            }
                            frames.pop();
                            advance_parent(frames, &mut root_done);
                            i += 1;
                            continue;
                        }
                        *expect = ObjExpect::Key;
                        continue;
                    }
                    ObjExpect::Key => {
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
                            intern_str(source, owned, start, end, esc, json5)?
                        } else if json5 && b == b'\'' {
                            let start = i + 1;
                            let (end, esc) = scan_string_json5(source, start, b'\'')?;
                            i = end + 1;
                            intern_str(source, owned, start, end, esc, true)?
                        } else if json5 {
                            let end = scan_json5_ident(source, i)?;
                            let r = intern_borrowed(i, end);
                            i = end;
                            r
                        } else {
                            return Err(JsonError::at(
                                ErrorKind::Syntax,
                                source,
                                i,
                                "object key must be a double-quoted string",
                            ));
                        };
                        *len += 1;
                        if (*len as usize) > opts.limits.max_keys_per_object {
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
                        if reject_dup {
                            let key_str = resolve_str(source, owned, key_ref);
                            let cur_len = *len as usize;
                            let set_slot = obj_dup_sets.last_mut().expect("dup set slot");
                            if cur_len <= LINEAR_DUP_KEY_THRESHOLD {
                                if dup_linear[*dup_start..]
                                    .iter()
                                    .any(|&prev| resolve_str(source, owned, prev) == key_str)
                                {
                                    return Err(JsonError::at(
                                        ErrorKind::DuplicateKey,
                                        source,
                                        i,
                                        format!("duplicate object key '{key_str}'"),
                                    ));
                                }
                                dup_linear.push(key_ref);
                            } else {
                                let set_idx = match *set_slot {
                                    Some(idx) => idx,
                                    None => {
                                        let idx = dup_sets.len();
                                        let mut set = HashSet::with_capacity(cur_len * 2);
                                        for &prev in &dup_linear[*dup_start..] {
                                            set.insert(resolve_str(source, owned, prev).to_owned());
                                        }
                                        dup_sets.push(set);
                                        *set_slot = Some(idx);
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
                        nodes.push(TapeNode::Str(key_ref));
                        *expect = ObjExpect::Colon;
                        continue;
                    }
                    ObjExpect::Colon => {
                        if bytes.get(i) != Some(&b':') {
                            return Err(JsonError::at(
                                ErrorKind::Syntax,
                                source,
                                i,
                                "expected ':' after object key",
                            ));
                        }
                        i += 1;
                        *expect = ObjExpect::Value;
                        continue;
                    }
                    ObjExpect::CommaOrEnd => match bytes.get(i) {
                        Some(b',') => {
                            i += 1;
                            *expect = if json5 {
                                ObjExpect::KeyOrEnd
                            } else {
                                ObjExpect::Key
                            };
                            continue;
                        }
                        Some(b'}') => {
                            let open = *open_idx as usize;
                            let count = *len;
                            let dstart = *dup_start;
                            let close = nodes.len() as u32;
                            nodes.push(TapeNode::ObjectEnd);
                            nodes[open] = TapeNode::ObjectStart {
                                close_idx: close,
                                len: count,
                            };
                            if reject_dup {
                                dup_linear.truncate(dstart);
                                if let Some(Some(idx)) = obj_dup_sets.pop() {
                                    dup_sets.truncate(idx);
                                }
                            }
                            frames.pop();
                            advance_parent(frames, &mut root_done);
                            i += 1;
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
                    ObjExpect::Value => {}
                },
                Frame::Array {
                    open_idx,
                    len,
                    expect,
                } => match *expect {
                    ArrExpect::FirstValOrEnd => {
                        if bytes.get(i) == Some(&b']') {
                            let open = *open_idx as usize;
                            let count = *len;
                            let close = nodes.len() as u32;
                            nodes.push(TapeNode::ArrayEnd);
                            nodes[open] = TapeNode::ArrayStart {
                                close_idx: close,
                                len: count,
                            };
                            frames.pop();
                            advance_parent(frames, &mut root_done);
                            i += 1;
                            continue;
                        }
                        *expect = ArrExpect::Value;
                        continue;
                    }
                    ArrExpect::CommaOrEnd => match bytes.get(i) {
                        Some(b',') => {
                            i += 1;
                            *expect = if json5 {
                                ArrExpect::FirstValOrEnd
                            } else {
                                ArrExpect::Value
                            };
                            continue;
                        }
                        Some(b']') => {
                            let open = *open_idx as usize;
                            let count = *len;
                            let close = nodes.len() as u32;
                            nodes.push(TapeNode::ArrayEnd);
                            nodes[open] = TapeNode::ArrayStart {
                                close_idx: close,
                                len: count,
                            };
                            frames.pop();
                            advance_parent(frames, &mut root_done);
                            i += 1;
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
                    ArrExpect::Value => {}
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
            return Ok(());
        }

        // Parse a value node
        let Some(&b) = bytes.get(i) else {
            return Err(JsonError::at(
                ErrorKind::UnexpectedEof,
                source,
                i,
                "unexpected end of JSON input",
            ));
        };
        values_seen += 1;
        if values_seen > opts.limits.max_values {
            return Err(JsonError::at(
                ErrorKind::MaxValuesExceeded,
                source,
                i,
                format!("JSON value count exceeds limit {}", opts.limits.max_values),
            ));
        }

        if let Some(Frame::Array { len, .. }) = frames.last_mut() {
            *len += 1;
        }

        if matches!(b, b'{' | b'[') && nodes.len() >= (u32::MAX - 1) as usize {
            return Err(JsonError::at(
                ErrorKind::MaxValuesExceeded,
                source,
                i,
                "tape node index exceeds u32 capacity",
            ));
        }
        match b {
            b'{' => {
                if frames.len() + 1 > opts.limits.max_depth {
                    return Err(JsonError::at(
                        ErrorKind::MaxDepthExceeded,
                        source,
                        i,
                        format!("nesting depth exceeds limit {}", opts.limits.max_depth),
                    ));
                }
                let open_idx = nodes.len() as u32;
                nodes.push(TapeNode::ObjectStart {
                    close_idx: open_idx,
                    len: 0,
                });
                let dstart = dup_linear.len();
                if reject_dup {
                    obj_dup_sets.push(None);
                }
                frames.push(Frame::Object {
                    open_idx,
                    len: 0,
                    expect: ObjExpect::FirstKeyOrEnd,
                    dup_start: dstart,
                });
                i += 1;
                continue;
            }
            b'[' => {
                if frames.len() + 1 > opts.limits.max_depth {
                    return Err(JsonError::at(
                        ErrorKind::MaxDepthExceeded,
                        source,
                        i,
                        format!("nesting depth exceeds limit {}", opts.limits.max_depth),
                    ));
                }
                let open_idx = nodes.len() as u32;
                nodes.push(TapeNode::ArrayStart {
                    close_idx: open_idx,
                    len: 0,
                });
                frames.push(Frame::Array {
                    open_idx,
                    len: 0,
                    expect: ArrExpect::FirstValOrEnd,
                });
                i += 1;
                continue;
            }
            b'"' => {
                let start = i + 1;
                let (end, esc) = if json5 {
                    scan_string_json5(source, start, b'"')?
                } else {
                    scan_string_strict(source, start)?
                };
                let sref = intern_str(source, owned, start, end, esc, json5)?;
                nodes.push(TapeNode::Str(sref));
                i = end + 1;
            }
            b'\'' if json5 => {
                let start = i + 1;
                let (end, esc) = scan_string_json5(source, start, b'\'')?;
                let sref = intern_str(source, owned, start, end, esc, true)?;
                nodes.push(TapeNode::Str(sref));
                i = end + 1;
            }
            b't' if bytes[i..].starts_with(b"true") => {
                nodes.push(TapeNode::Bool(true));
                i += 4;
            }
            b'f' if bytes[i..].starts_with(b"false") => {
                nodes.push(TapeNode::Bool(false));
                i += 5;
            }
            b'n' if bytes[i..].starts_with(b"null") => {
                nodes.push(TapeNode::Null);
                i += 4;
            }
            b'-' | b'0'..=b'9' => {
                let (num, end) = if json5 {
                    scan_and_parse_number_json5(source, i)?
                } else {
                    scan_and_parse_number(source, i)?
                };
                nodes.push(match num {
                    ParsedNumber::Int(v) => TapeNode::Int(v),
                    ParsedNumber::Uint(v) => TapeNode::Uint(v),
                    ParsedNumber::Float(v) => TapeNode::Float(v),
                });
                i = end;
            }
            b'+' | b'.' | b'I' | b'N' if json5 => {
                let (num, end) = scan_and_parse_number_json5(source, i)?;
                nodes.push(match num {
                    ParsedNumber::Int(v) => TapeNode::Int(v),
                    ParsedNumber::Uint(v) => TapeNode::Uint(v),
                    ParsedNumber::Float(v) => TapeNode::Float(v),
                });
                i = end;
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

        advance_parent(frames, &mut root_done);
    }
}

#[inline]
fn advance_parent(frames: &mut [Frame], root_done: &mut bool) {
    if let Some(parent) = frames.last_mut() {
        match parent {
            Frame::Object { expect, .. } => *expect = ObjExpect::CommaOrEnd,
            Frame::Array { expect, .. } => *expect = ArrExpect::CommaOrEnd,
        }
    } else {
        *root_done = true;
    }
}

#[inline]
fn intern_borrowed(start: usize, end: usize) -> StrRef {
    if start == end {
        StrRef::Empty
    } else {
        StrRef::Borrowed {
            start: start as u32,
            len: (end - start) as u32,
        }
    }
}

#[inline]
fn intern_str(
    source: &str,
    owned: &mut Vec<String>,
    start: usize,
    end: usize,
    has_escape: bool,
    json5: bool,
) -> Result<StrRef, JsonError> {
    if !has_escape {
        return Ok(intern_borrowed(start, end));
    }
    let decoded = unescape_json_string(&source[start..end], source, start, json5)?;
    if decoded.is_empty() {
        return Ok(StrRef::Empty);
    }
    let idx = owned.len() as u32;
    owned.push(decoded);
    Ok(StrRef::Owned(idx))
}

#[inline]
fn resolve_str<'a, 'b>(source: &'a str, owned: &'b [String], r: StrRef) -> &'b str
where
    'a: 'b,
{
    match r {
        StrRef::Empty => "",
        StrRef::Borrowed { start, len } => {
            let s = start as usize;
            let e = s + len as usize;
            &source[s..e]
        }
        StrRef::Owned(idx) => &owned[idx as usize],
    }
}

/// Lightweight read-only view over a node inside a flat tape.
#[derive(Clone, Copy)]
pub struct ValueRef<'a, 'doc> {
    source: &'a str,
    nodes: &'doc [TapeNode],
    owned: &'doc [String],
    idx: usize,
}

impl<'a, 'doc> ValueRef<'a, 'doc>
where
    'a: 'doc,
{
    #[inline]
    pub fn kind(&self) -> ValueKind {
        match self.nodes[self.idx] {
            TapeNode::Null => ValueKind::Null,
            TapeNode::Bool(_) => ValueKind::Bool,
            TapeNode::Int(_) | TapeNode::Uint(_) | TapeNode::Float(_) => ValueKind::Number,
            TapeNode::Str(_) => ValueKind::String,
            TapeNode::ArrayStart { .. } | TapeNode::ArrayEnd => ValueKind::Array,
            TapeNode::ObjectStart { .. } | TapeNode::ObjectEnd => ValueKind::Object,
        }
    }

    #[inline]
    pub fn is_null(&self) -> bool {
        matches!(self.nodes[self.idx], TapeNode::Null)
    }

    #[inline]
    pub fn as_bool(&self) -> Option<bool> {
        match self.nodes[self.idx] {
            TapeNode::Bool(b) => Some(b),
            _ => None,
        }
    }

    #[inline]
    pub fn as_i64(&self) -> Option<i64> {
        match self.nodes[self.idx] {
            TapeNode::Int(v) => Some(v),
            TapeNode::Uint(v) => i64::try_from(v).ok(),
            _ => None,
        }
    }

    #[inline]
    pub fn as_u64(&self) -> Option<u64> {
        match self.nodes[self.idx] {
            TapeNode::Uint(v) => Some(v),
            TapeNode::Int(v) => u64::try_from(v).ok(),
            _ => None,
        }
    }

    #[inline]
    pub fn as_f64(&self) -> Option<f64> {
        match self.nodes[self.idx] {
            TapeNode::Int(v) => Some(v as f64),
            TapeNode::Uint(v) => Some(v as f64),
            TapeNode::Float(v) => Some(v),
            _ => None,
        }
    }

    #[inline]
    pub fn as_number(&self) -> Option<ParsedNumber> {
        match self.nodes[self.idx] {
            TapeNode::Int(v) => Some(ParsedNumber::Int(v)),
            TapeNode::Uint(v) => Some(ParsedNumber::Uint(v)),
            TapeNode::Float(v) => Some(ParsedNumber::Float(v)),
            _ => None,
        }
    }

    #[inline]
    pub fn as_str(&self) -> Option<&'doc str> {
        match self.nodes[self.idx] {
            TapeNode::Str(r) => Some(resolve_str(self.source, self.owned, r)),
            _ => None,
        }
    }

    /// Number of entries in an object or elements in an array (`0` for scalars).
    #[inline]
    pub fn len(&self) -> usize {
        match self.nodes[self.idx] {
            TapeNode::ObjectStart { len, .. } | TapeNode::ArrayStart { len, .. } => len as usize,
            _ => 0,
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Look up an object property by key, skipping non-matching subtrees in O(1) via `close_idx`.
    pub fn get(&self, key: &str) -> Option<ValueRef<'a, 'doc>> {
        let TapeNode::ObjectStart { close_idx, .. } = self.nodes[self.idx] else {
            return None;
        };
        let end = close_idx as usize;
        let mut p = self.idx + 1;
        while p < end {
            let TapeNode::Str(kref) = self.nodes[p] else {
                break;
            };
            let val_idx = p + 1;
            if resolve_str(self.source, self.owned, kref) == key {
                return Some(self.at(val_idx));
            }
            p = self.skip_subtree(val_idx);
        }
        None
    }

    /// Look up an array element by 0-based index, skipping earlier subtrees in O(1) via `close_idx`.
    pub fn index(&self, target: usize) -> Option<ValueRef<'a, 'doc>> {
        let TapeNode::ArrayStart { close_idx, len } = self.nodes[self.idx] else {
            return None;
        };
        if target >= len as usize {
            return None;
        }
        let end = close_idx as usize;
        let mut p = self.idx + 1;
        let mut cur = 0usize;
        while p < end {
            if cur == target {
                return Some(self.at(p));
            }
            p = self.skip_subtree(p);
            cur += 1;
        }
        None
    }

    /// Iterate over `(key, value)` pairs of an object.
    pub fn entries(&self) -> ObjIter<'a, 'doc> {
        let (p, end) = match self.nodes[self.idx] {
            TapeNode::ObjectStart { close_idx, .. } => (self.idx + 1, close_idx as usize),
            _ => (0, 0),
        };
        ObjIter {
            source: self.source,
            nodes: self.nodes,
            owned: self.owned,
            pos: p,
            end,
        }
    }

    /// Iterate over elements of an array.
    pub fn elements(&self) -> ArrIter<'a, 'doc> {
        let (p, end) = match self.nodes[self.idx] {
            TapeNode::ArrayStart { close_idx, .. } => (self.idx + 1, close_idx as usize),
            _ => (0, 0),
        };
        ArrIter {
            source: self.source,
            nodes: self.nodes,
            owned: self.owned,
            pos: p,
            end,
        }
    }

    /// Serialize this value to compact or pretty RFC 8259 JSON iteratively.
    pub fn to_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(64);
        self.write_json(&mut out, pretty);
        out
    }

    /// Append this value as compact or pretty RFC 8259 JSON into `out` iteratively.
    pub fn write_json(&self, out: &mut String, pretty: bool) {
        enum Emit {
            Val(usize),
            ObjNext(usize, usize, bool), // (pos, end, first)
            ArrNext(usize, usize, bool), // (pos, end, first)
        }
        let mut stack: Vec<Emit> = Vec::with_capacity(16);
        stack.push(Emit::Val(self.idx));
        let mut depth = 0usize;

        while let Some(item) = stack.pop() {
            match item {
                Emit::Val(idx) => match self.nodes[idx] {
                    TapeNode::Null => out.push_str("null"),
                    TapeNode::Bool(b) => out.push_str(if b { "true" } else { "false" }),
                    TapeNode::Int(v) => {
                        let _ = write!(out, "{v}");
                    }
                    TapeNode::Uint(v) => {
                        let _ = write!(out, "{v}");
                    }
                    TapeNode::Float(v) => format_parsed_number(ParsedNumber::Float(v), out),
                    TapeNode::Str(r) => {
                        write_json_str(out, resolve_str(self.source, self.owned, r))
                    }
                    TapeNode::ObjectStart { close_idx, len } => {
                        if len == 0 {
                            out.push_str("{}");
                        } else {
                            out.push('{');
                            depth += 1;
                            stack.push(Emit::ObjNext(idx + 1, close_idx as usize, true));
                        }
                    }
                    TapeNode::ArrayStart { close_idx, len } => {
                        if len == 0 {
                            out.push_str("[]");
                        } else {
                            out.push('[');
                            depth += 1;
                            stack.push(Emit::ArrNext(idx + 1, close_idx as usize, true));
                        }
                    }
                    TapeNode::ObjectEnd | TapeNode::ArrayEnd => {}
                },
                Emit::ObjNext(pos, end, first) => {
                    if pos >= end {
                        depth = depth.saturating_sub(1);
                        if pretty {
                            out.push('\n');
                            for _ in 0..depth {
                                out.push_str("  ");
                            }
                        }
                        out.push('}');
                        continue;
                    }
                    if !first {
                        out.push(',');
                    }
                    if pretty {
                        out.push('\n');
                        for _ in 0..depth {
                            out.push_str("  ");
                        }
                    }
                    let TapeNode::Str(kref) = self.nodes[pos] else {
                        continue;
                    };
                    write_json_str(out, resolve_str(self.source, self.owned, kref));
                    out.push_str(if pretty { ": " } else { ":" });
                    let val_idx = pos + 1;
                    let next_pos = skip_subtree_at(self.nodes, val_idx);
                    stack.push(Emit::ObjNext(next_pos, end, false));
                    stack.push(Emit::Val(val_idx));
                }
                Emit::ArrNext(pos, end, first) => {
                    if pos >= end {
                        depth = depth.saturating_sub(1);
                        if pretty {
                            out.push('\n');
                            for _ in 0..depth {
                                out.push_str("  ");
                            }
                        }
                        out.push(']');
                        continue;
                    }
                    if !first {
                        out.push(',');
                    }
                    if pretty {
                        out.push('\n');
                        for _ in 0..depth {
                            out.push_str("  ");
                        }
                    }
                    let next_pos = skip_subtree_at(self.nodes, pos);
                    stack.push(Emit::ArrNext(next_pos, end, false));
                    stack.push(Emit::Val(pos));
                }
            }
        }
    }

    /// Structural JSON equality (ignoring object key order and exact int/float representation).
    /// Iterative to prevent call-stack overflow on deeply nested inputs.
    pub fn structural_eq(&self, other: &ValueRef<'_, '_>) -> bool {
        let mut stack: Vec<(ValueRef<'_, '_>, ValueRef<'_, '_>)> = vec![(*self, *other)];
        while let Some((lhs, rhs)) = stack.pop() {
            if lhs.kind() != rhs.kind() {
                return false;
            }
            match lhs.kind() {
                ValueKind::Null => {}
                ValueKind::Bool => {
                    if lhs.as_bool() != rhs.as_bool() {
                        return false;
                    }
                }
                ValueKind::String => {
                    if lhs.as_str() != rhs.as_str() {
                        return false;
                    }
                }
                ValueKind::Number => match (lhs.as_number(), rhs.as_number()) {
                    (Some(a), Some(b)) => {
                        if !numbers_eq(a, b) {
                            return false;
                        }
                    }
                    _ => return false,
                },
                ValueKind::Array => {
                    if lhs.len() != rhs.len() {
                        return false;
                    }
                    for (a, b) in lhs.elements().zip(rhs.elements()) {
                        stack.push((a, b));
                    }
                }
                ValueKind::Object => {
                    if lhs.len() != rhs.len() {
                        return false;
                    }
                    let mut l_pairs: Vec<(&str, ValueRef<'_, '_>)> = lhs.entries().collect();
                    let mut r_pairs: Vec<(&str, ValueRef<'_, '_>)> = rhs.entries().collect();
                    l_pairs.sort_by(|a, b| a.0.cmp(b.0));
                    r_pairs.sort_by(|a, b| a.0.cmp(b.0));
                    for ((lk, lv), (rk, rv)) in l_pairs.into_iter().zip(r_pairs) {
                        if lk != rk {
                            return false;
                        }
                        stack.push((lv, rv));
                    }
                }
            }
        }
        true
    }

    #[inline]
    fn at(&self, idx: usize) -> ValueRef<'a, 'doc> {
        ValueRef {
            source: self.source,
            nodes: self.nodes,
            owned: self.owned,
            idx,
        }
    }

    #[inline]
    fn skip_subtree(&self, idx: usize) -> usize {
        skip_subtree_at(self.nodes, idx)
    }
}

#[inline]
fn numbers_eq(a: ParsedNumber, b: ParsedNumber) -> bool {
    match (a, b) {
        (ParsedNumber::Int(x), ParsedNumber::Int(y)) => x == y,
        (ParsedNumber::Uint(x), ParsedNumber::Uint(y)) => x == y,
        (ParsedNumber::Int(x), ParsedNumber::Uint(y)) => x >= 0 && (x as u64) == y,
        (ParsedNumber::Uint(x), ParsedNumber::Int(y)) => y >= 0 && x == (y as u64),
        (ParsedNumber::Float(x), ParsedNumber::Float(y)) => x == y,
        (ParsedNumber::Uint(x), ParsedNumber::Float(y))
        | (ParsedNumber::Float(y), ParsedNumber::Uint(x)) => {
            y.is_finite()
                && y >= 0.0
                && y.fract() == 0.0
                && y < 18446744073709551616.0
                && (y as u64) == x
        }
        (ParsedNumber::Int(x), ParsedNumber::Float(y))
        | (ParsedNumber::Float(y), ParsedNumber::Int(x)) => {
            y.is_finite()
                && y.fract() == 0.0
                && y >= (i64::MIN as f64)
                && y < 9223372036854775808.0
                && (y as i64) == x
        }
    }
}

#[inline]
fn skip_subtree_at(nodes: &[TapeNode], idx: usize) -> usize {
    match nodes[idx] {
        TapeNode::ObjectStart { close_idx, .. } | TapeNode::ArrayStart { close_idx, .. } => {
            close_idx as usize + 1
        }
        _ => idx + 1,
    }
}

pub struct ObjIter<'a, 'doc> {
    source: &'a str,
    nodes: &'doc [TapeNode],
    owned: &'doc [String],
    pos: usize,
    end: usize,
}

impl<'a, 'doc> Iterator for ObjIter<'a, 'doc>
where
    'a: 'doc,
{
    type Item = (&'doc str, ValueRef<'a, 'doc>);

    fn next(&mut self) -> Option<Self::Item> {
        if self.pos >= self.end {
            return None;
        }
        let TapeNode::Str(kref) = self.nodes[self.pos] else {
            return None;
        };
        let key = resolve_str(self.source, self.owned, kref);
        let val_idx = self.pos + 1;
        self.pos = skip_subtree_at(self.nodes, val_idx);
        Some((
            key,
            ValueRef {
                source: self.source,
                nodes: self.nodes,
                owned: self.owned,
                idx: val_idx,
            },
        ))
    }
}

pub struct ArrIter<'a, 'doc> {
    source: &'a str,
    nodes: &'doc [TapeNode],
    owned: &'doc [String],
    pos: usize,
    end: usize,
}

impl<'a, 'doc> Iterator for ArrIter<'a, 'doc> {
    type Item = ValueRef<'a, 'doc>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.pos >= self.end {
            return None;
        }
        let val_idx = self.pos;
        self.pos = skip_subtree_at(self.nodes, val_idx);
        Some(ValueRef {
            source: self.source,
            nodes: self.nodes,
            owned: self.owned,
            idx: val_idx,
        })
    }
}
