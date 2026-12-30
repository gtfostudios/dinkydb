//! RFC 6901 JSON Pointer, RFC 9535 JSONPath core, and constant-memory streaming NDJSON
//! projection (`project_ndjson`, `project_ndjson_reader`).

use std::cmp::Ordering;
use std::io::{BufRead, Cursor, Read, Write};

use crate::error::{ErrorKind, JsonError};
use crate::number::ParsedNumber;
use crate::options::ParseOptions;
use crate::string::write_json_str;
use crate::tape::{TapeBuf, ValueKind, ValueRef};

/// Default upper bound on matches returned by [`eval_jsonpath`] / [`eval_path`].
pub const DEFAULT_JSONPATH_MAX_RESULTS: usize = 65_536;

/// Maximum nesting depth permitted in JSONPath filter expressions and descent.
const MAX_FILTER_DEPTH: usize = 64;

/// Equality filter parsed from `field=value` (supports dotted nested paths).
#[derive(Debug, Clone)]
pub struct WhereFilter {
    pub segments: Vec<String>,
    pub expected: String,
}

impl WhereFilter {
    /// Parse `"field=value"` into a reusable filter.
    pub fn parse(expr: &str) -> Result<Self, JsonError> {
        let (lhs, rhs) = expr.split_once('=').ok_or_else(|| {
            JsonError::simple(
                ErrorKind::PointerSyntax,
                0,
                format!("expected 'field=value' filter, got '{expr}'"),
            )
        })?;
        let key = lhs.trim();
        if key.is_empty() {
            return Err(JsonError::simple(
                ErrorKind::PointerSyntax,
                0,
                "empty field name in --where filter",
            ));
        }
        let segments: Vec<String> = key.split('.').map(str::to_string).collect();
        Ok(Self {
            segments,
            expected: rhs.to_string(),
        })
    }

    /// Return true if `root` satisfies this equality predicate.
    pub fn matches(&self, root: ValueRef<'_, '_>) -> bool {
        let mut cur = root;
        for seg in &self.segments {
            let Some(next) = cur.get(seg) else {
                return false;
            };
            cur = next;
        }
        match cur.kind() {
            ValueKind::String => cur.as_str() == Some(self.expected.as_str()),
            ValueKind::Bool => cur.as_bool().map(|b| b.to_string()) == Some(self.expected.clone()),
            ValueKind::Null => self.expected == "null",
            ValueKind::Number => {
                if let Some(i) = cur.as_i64() {
                    self.expected.parse::<i64>().ok() == Some(i)
                } else if let Some(u) = cur.as_u64() {
                    self.expected.parse::<u64>().ok() == Some(u)
                } else if let Some(f) = cur.as_f64() {
                    self.expected.parse::<f64>().ok() == Some(f)
                } else {
                    false
                }
            }
            ValueKind::Array | ValueKind::Object => false,
        }
    }
}

/// Evaluate an **RFC 6901 JSON Pointer** (`""`, `"/a/0/b~1c"`).
pub fn eval_pointer<'a, 'doc>(
    root: ValueRef<'a, 'doc>,
    pointer: &str,
) -> Result<Option<ValueRef<'a, 'doc>>, JsonError>
where
    'a: 'doc,
{
    if pointer.is_empty() {
        return Ok(Some(root));
    }
    if !pointer.starts_with('/') {
        return Err(JsonError::simple(
            ErrorKind::PointerSyntax,
            0,
            format!("RFC 6901 JSON Pointer must be empty or start with '/', got '{pointer}'"),
        ));
    }

    let mut cur = root;
    for raw_seg in pointer[1..].split('/') {
        let seg = unescape_pointer_token(raw_seg)?;
        match cur.kind() {
            ValueKind::Object => {
                let Some(next) = cur.get(&seg) else {
                    return Ok(None);
                };
                cur = next;
            }
            ValueKind::Array => {
                let Some(idx) = parse_rfc6901_index(&seg) else {
                    return Ok(None);
                };
                let Some(next) = cur.index(idx) else {
                    return Ok(None);
                };
                cur = next;
            }
            _ => return Ok(None),
        }
    }
    Ok(Some(cur))
}

/// Evaluate either an RFC 6901 JSON Pointer (leading `/`) or an RFC 9535 JSONPath expression
/// (e.g. `$.records[*].name`, `items[0].title`, `$..price`, `$.items[?@.a < 10 && @.b == "x"]`).
pub fn eval_path<'a, 'doc>(
    root: ValueRef<'a, 'doc>,
    expr: &str,
) -> Result<Vec<ValueRef<'a, 'doc>>, JsonError>
where
    'a: 'doc,
{
    let trimmed = expr.trim();
    if trimmed.is_empty() || trimmed == "$" {
        return Ok(vec![root]);
    }
    if trimmed.starts_with('/') {
        return Ok(eval_pointer(root, trimmed)?.into_iter().collect());
    }
    eval_jsonpath_with_limit(root, trimmed, DEFAULT_JSONPATH_MAX_RESULTS)
}

/// Evaluate an **RFC 9535 JSONPath** expression using [`DEFAULT_JSONPATH_MAX_RESULTS`].
pub fn eval_jsonpath<'a, 'doc>(
    root: ValueRef<'a, 'doc>,
    expr: &str,
) -> Result<Vec<ValueRef<'a, 'doc>>, JsonError>
where
    'a: 'doc,
{
    eval_jsonpath_with_limit(root, expr, DEFAULT_JSONPATH_MAX_RESULTS)
}

/// Evaluate an **RFC 9535 JSONPath** expression with an explicit result-count cap.
///
/// Supports `$`, `.name` / `['name']` / `["name"]`, `[idx]` (including negative),
/// `[start:end:step]` slices, `[*]`, `..` recursive descent, comma-separated selectors,
/// and logical filter predicates `[?@.a < 10 && @.b == "x"]`.
pub fn eval_jsonpath_with_limit<'a, 'doc>(
    root: ValueRef<'a, 'doc>,
    expr: &str,
    max_results: usize,
) -> Result<Vec<ValueRef<'a, 'doc>>, JsonError>
where
    'a: 'doc,
{
    let trimmed = expr.trim();
    if trimmed.is_empty() || trimmed == "$" {
        return Ok(vec![root]);
    }
    let query = parse_jsonpath(trimmed, true)?;
    let mut ctx = EvalCtx {
        root,
        max_results,
        steps: 0,
        max_steps: max_results.saturating_mul(64).max(250_000),
    };
    ctx.eval_query(root, &query)
}

/// Project a comma-separated list of dot paths from a single object into compact JSON.
pub fn project_value(root: ValueRef<'_, '_>, fields: &[Vec<String>], out: &mut String) {
    out.push('{');
    for (i, segs) in fields.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let key = segs.last().map(String::as_str).unwrap_or("");
        write_json_str(out, key);
        out.push(':');
        let mut cur = Some(root);
        for seg in segs {
            cur = cur.and_then(|v| v.get(seg));
        }
        match cur {
            Some(v) => v.write_json(out, false),
            None => out.push_str("null"),
        }
    }
    out.push('}');
}

/// Parse comma-separated projection fields (`"id,service,meta.retry"`).
pub fn parse_projection_fields(fields_csv: &str) -> Result<Vec<Vec<String>>, JsonError> {
    let mut out = Vec::new();
    for raw in fields_csv.split(',') {
        let f = raw.trim();
        if f.is_empty() {
            continue;
        }
        out.push(f.split('.').map(str::to_string).collect());
    }
    if out.is_empty() {
        return Err(JsonError::simple(
            ErrorKind::PointerSyntax,
            0,
            "projection field list is empty",
        ));
    }
    Ok(out)
}

/// Stream-project an NDJSON string buffer line by line reusing a single `TapeBuf`.
/// Returns `(matched_rows, total_lines)`.
pub fn project_ndjson<W: Write>(
    input: &str,
    fields_csv: &str,
    where_filter: Option<&WhereFilter>,
    opts: ParseOptions,
    out: &mut W,
) -> Result<(usize, usize), JsonError> {
    project_ndjson_reader(
        Cursor::new(input.as_bytes()),
        fields_csv,
        where_filter,
        opts,
        out,
    )
}

/// Stream-project an NDJSON stream from any [`BufRead`] reader reusing a single `TapeBuf`
/// and line buffer. Enforces `opts.limits.max_bytes` across the total bytes read.
/// Returns `(matched_rows, total_lines)`.
pub fn project_ndjson_reader<R: BufRead, W: Write>(
    mut reader: R,
    fields_csv: &str,
    where_filter: Option<&WhereFilter>,
    opts: ParseOptions,
    out: &mut W,
) -> Result<(usize, usize), JsonError> {
    let fields = parse_projection_fields(fields_csv)?;
    let mut tape = TapeBuf::with_capacity(64);
    let mut line_buf = String::with_capacity(256);
    let mut line_out = String::with_capacity(256);
    let mut matched = 0usize;
    let mut lines = 0usize;
    let mut total_bytes = 0usize;

    loop {
        line_buf.clear();
        let remaining = opts.limits.max_bytes.saturating_sub(total_bytes);
        let limit = (remaining as u64).saturating_add(1);
        let n = reader.by_ref().take(limit).read_line(&mut line_buf)?;
        if n == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(n);
        if total_bytes > opts.limits.max_bytes {
            return Err(JsonError::simple(
                ErrorKind::MaxBytesExceeded,
                total_bytes,
                format!(
                    "NDJSON input size exceeds limit {} bytes",
                    opts.limits.max_bytes
                ),
            ));
        }

        let line = line_buf.trim();
        if line.is_empty() {
            continue;
        }
        lines += 1;
        let root = tape.parse_into(line, opts)?;
        if let Some(f) = where_filter {
            if !f.matches(root) {
                continue;
            }
        }
        line_out.clear();
        project_value(root, &fields, &mut line_out);
        line_out.push('\n');
        out.write_all(line_out.as_bytes())?;
        matched += 1;
    }

    Ok((matched, lines))
}

pub(crate) fn unescape_pointer_token(raw: &str) -> Result<String, JsonError> {
    if !raw.contains('~') {
        return Ok(raw.to_string());
    }
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'~' {
            match bytes.get(i + 1) {
                Some(b'0') => {
                    out.push('~');
                    i += 2;
                }
                Some(b'1') => {
                    out.push('/');
                    i += 2;
                }
                _ => {
                    return Err(JsonError::simple(
                        ErrorKind::PointerSyntax,
                        i,
                        format!("invalid RFC 6901 escape in token '{raw}'"),
                    ));
                }
            }
        } else {
            let ch = raw[i..].chars().next().expect("char");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    Ok(out)
}

pub(crate) fn parse_rfc6901_index(seg: &str) -> Option<usize> {
    if seg.is_empty() {
        return None;
    }
    if seg == "0" {
        return Some(0);
    }
    if seg.starts_with('0') || !seg.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    seg.parse::<usize>().ok()
}

// ---------------------------------------------------------------------------
// RFC 9535 JSONPath Core AST, Parser, and Evaluator
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Query {
    from_root: bool,
    segments: Vec<Segment>,
}

#[derive(Debug, Clone)]
struct Segment {
    descendant: bool,
    selectors: Vec<Selector>,
}

#[derive(Debug, Clone)]
enum Selector {
    Name(String),
    Index(i64),
    Slice {
        start: Option<i64>,
        end: Option<i64>,
        step: i64,
    },
    Wildcard,
    Filter(LogicalExpr),
}

#[derive(Debug, Clone)]
enum LogicalExpr {
    Or(Vec<LogicalExpr>),
    And(Vec<LogicalExpr>),
    Not(Box<LogicalExpr>),
    Exists(Query),
    Compare {
        lhs: Comparable,
        op: CmpOp,
        rhs: Comparable,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Debug, Clone)]
enum Comparable {
    Query(Query),
    Str(String),
    Number(ParsedNumber),
    Bool(bool),
    Null,
}

#[derive(Clone, Copy)]
enum CmpVal<'a, 'doc, 'q> {
    Nothing,
    Null,
    Bool(bool),
    Number(ParsedNumber),
    Str(&'q str),
    Node(ValueRef<'a, 'doc>),
}

impl Query {
    fn is_singular(&self) -> bool {
        self.segments.iter().all(|seg| {
            !seg.descendant
                && seg.selectors.len() == 1
                && matches!(seg.selectors[0], Selector::Name(_) | Selector::Index(_))
        })
    }
}

struct EvalCtx<'a, 'doc> {
    root: ValueRef<'a, 'doc>,
    max_results: usize,
    steps: usize,
    max_steps: usize,
}

impl<'a, 'doc> EvalCtx<'a, 'doc>
where
    'a: 'doc,
{
    fn tick(&mut self) -> Result<(), JsonError> {
        self.steps += 1;
        if self.steps > self.max_steps {
            return Err(JsonError::simple(
                ErrorKind::MaxValuesExceeded,
                0,
                "JSONPath evaluation step budget exceeded",
            ));
        }
        Ok(())
    }

    fn push_result(
        &self,
        out: &mut Vec<ValueRef<'a, 'doc>>,
        val: ValueRef<'a, 'doc>,
    ) -> Result<(), JsonError> {
        if out.len() >= self.max_results {
            return Err(JsonError::simple(
                ErrorKind::MaxValuesExceeded,
                0,
                format!("JSONPath result count exceeds limit {}", self.max_results),
            ));
        }
        out.push(val);
        Ok(())
    }

    fn eval_query(
        &mut self,
        current: ValueRef<'a, 'doc>,
        query: &Query,
    ) -> Result<Vec<ValueRef<'a, 'doc>>, JsonError> {
        let start = if query.from_root { self.root } else { current };
        let mut nodes = vec![start];
        for seg in &query.segments {
            let mut next = Vec::new();
            for node in nodes {
                if seg.descendant {
                    self.eval_descendant(node, &seg.selectors, &mut next)?;
                } else {
                    self.apply_selectors(node, &seg.selectors, &mut next)?;
                }
            }
            nodes = next;
            if nodes.is_empty() {
                break;
            }
        }
        Ok(nodes)
    }

    fn eval_descendant(
        &mut self,
        start: ValueRef<'a, 'doc>,
        selectors: &[Selector],
        out: &mut Vec<ValueRef<'a, 'doc>>,
    ) -> Result<(), JsonError> {
        // Iterative pre-order traversal to avoid Rust call-stack overflow on deep inputs.
        let mut stack = vec![start];
        while let Some(node) = stack.pop() {
            self.tick()?;
            self.apply_selectors(node, selectors, out)?;
            match node.kind() {
                ValueKind::Array => {
                    let elems: Vec<_> = node.elements().collect();
                    for elem in elems.into_iter().rev() {
                        stack.push(elem);
                    }
                }
                ValueKind::Object => {
                    let vals: Vec<_> = node.entries().map(|(_, v)| v).collect();
                    for val in vals.into_iter().rev() {
                        stack.push(val);
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn apply_selectors(
        &mut self,
        node: ValueRef<'a, 'doc>,
        selectors: &[Selector],
        out: &mut Vec<ValueRef<'a, 'doc>>,
    ) -> Result<(), JsonError> {
        for sel in selectors {
            match sel {
                Selector::Name(name) => {
                    if let Some(child) = node.get(name) {
                        self.push_result(out, child)?;
                    }
                }
                Selector::Index(idx) => {
                    if node.kind() == ValueKind::Array {
                        if let Some(pos) = normalize_array_index(node.len(), *idx) {
                            if let Some(child) = node.index(pos) {
                                self.push_result(out, child)?;
                            }
                        }
                    }
                }
                Selector::Slice { start, end, step } => {
                    if node.kind() == ValueKind::Array {
                        let len = node.len();
                        let indices = eval_slice_indices(len, *start, *end, *step);
                        if !indices.is_empty() {
                            let elems: Vec<_> = node.elements().collect();
                            for idx in indices {
                                self.push_result(out, elems[idx])?;
                            }
                        }
                    }
                }
                Selector::Wildcard => match node.kind() {
                    ValueKind::Array => {
                        for elem in node.elements() {
                            self.push_result(out, elem)?;
                        }
                    }
                    ValueKind::Object => {
                        for (_, val) in node.entries() {
                            self.push_result(out, val)?;
                        }
                    }
                    _ => {}
                },
                Selector::Filter(expr) => match node.kind() {
                    ValueKind::Array => {
                        for elem in node.elements() {
                            self.tick()?;
                            if self.eval_logical(elem, expr)? {
                                self.push_result(out, elem)?;
                            }
                        }
                    }
                    ValueKind::Object => {
                        for (_, val) in node.entries() {
                            self.tick()?;
                            if self.eval_logical(val, expr)? {
                                self.push_result(out, val)?;
                            }
                        }
                    }
                    _ => {}
                },
            }
        }
        Ok(())
    }

    fn eval_logical(
        &mut self,
        current: ValueRef<'a, 'doc>,
        expr: &LogicalExpr,
    ) -> Result<bool, JsonError> {
        match expr {
            LogicalExpr::Or(items) => {
                for item in items {
                    if self.eval_logical(current, item)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            LogicalExpr::And(items) => {
                for item in items {
                    if !self.eval_logical(current, item)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            LogicalExpr::Not(inner) => Ok(!self.eval_logical(current, inner)?),
            LogicalExpr::Exists(q) => Ok(!self.eval_query(current, q)?.is_empty()),
            LogicalExpr::Compare { lhs, op, rhs } => {
                let l = self.eval_comparable(current, lhs)?;
                let r = self.eval_comparable(current, rhs)?;
                Ok(compare_values(l, *op, r))
            }
        }
    }

    fn eval_comparable<'q>(
        &mut self,
        current: ValueRef<'a, 'doc>,
        cmp: &'q Comparable,
    ) -> Result<CmpVal<'a, 'doc, 'q>, JsonError>
    where
        'doc: 'q,
    {
        Ok(match cmp {
            Comparable::Null => CmpVal::Null,
            Comparable::Bool(b) => CmpVal::Bool(*b),
            Comparable::Number(n) => CmpVal::Number(*n),
            Comparable::Str(s) => CmpVal::Str(s.as_str()),
            Comparable::Query(q) => {
                let list = self.eval_query(current, q)?;
                match list.first() {
                    None => CmpVal::Nothing,
                    Some(&v) => val_to_cmp(v),
                }
            }
        })
    }
}

fn val_to_cmp<'a, 'doc, 'q>(v: ValueRef<'a, 'doc>) -> CmpVal<'a, 'doc, 'q>
where
    'a: 'doc,
    'doc: 'q,
{
    match v.kind() {
        ValueKind::Null => CmpVal::Null,
        ValueKind::Bool => CmpVal::Bool(v.as_bool().unwrap_or(false)),
        ValueKind::Number => match v.as_number() {
            Some(n) => CmpVal::Number(n),
            None => CmpVal::Nothing,
        },
        ValueKind::String => CmpVal::Str(v.as_str().unwrap_or("")),
        ValueKind::Array | ValueKind::Object => CmpVal::Node(v),
    }
}

fn cmp_values_eq(a: CmpVal<'_, '_, '_>, b: CmpVal<'_, '_, '_>) -> bool {
    match (a, b) {
        (CmpVal::Nothing, CmpVal::Nothing) => true,
        (CmpVal::Null, CmpVal::Null) => true,
        (CmpVal::Bool(x), CmpVal::Bool(y)) => x == y,
        (CmpVal::Str(x), CmpVal::Str(y)) => x == y,
        (CmpVal::Number(x), CmpVal::Number(y)) => parsed_numbers_cmp(x, y) == Some(Ordering::Equal),
        (CmpVal::Node(x), CmpVal::Node(y)) => x.structural_eq(&y),
        _ => false,
    }
}

fn cmp_values_lt(a: CmpVal<'_, '_, '_>, b: CmpVal<'_, '_, '_>) -> bool {
    match (a, b) {
        (CmpVal::Number(x), CmpVal::Number(y)) => parsed_numbers_cmp(x, y) == Some(Ordering::Less),
        (CmpVal::Str(x), CmpVal::Str(y)) => x < y,
        _ => false,
    }
}

fn compare_values(a: CmpVal<'_, '_, '_>, op: CmpOp, b: CmpVal<'_, '_, '_>) -> bool {
    match op {
        CmpOp::Eq => cmp_values_eq(a, b),
        CmpOp::Ne => !cmp_values_eq(a, b),
        CmpOp::Lt => cmp_values_lt(a, b),
        CmpOp::Le => cmp_values_lt(a, b) || cmp_values_eq(a, b),
        CmpOp::Gt => cmp_values_lt(b, a),
        CmpOp::Ge => cmp_values_lt(b, a) || cmp_values_eq(a, b),
    }
}

/// Exact ordering across `i64`, `u64`, and finite `f64`.
fn parsed_numbers_cmp(a: ParsedNumber, b: ParsedNumber) -> Option<Ordering> {
    match (a, b) {
        (ParsedNumber::Int(x), ParsedNumber::Int(y)) => Some(x.cmp(&y)),
        (ParsedNumber::Uint(x), ParsedNumber::Uint(y)) => Some(x.cmp(&y)),
        (ParsedNumber::Int(x), ParsedNumber::Uint(y)) => {
            if x < 0 {
                Some(Ordering::Less)
            } else {
                Some((x as u64).cmp(&y))
            }
        }
        (ParsedNumber::Uint(x), ParsedNumber::Int(y)) => {
            if y < 0 {
                Some(Ordering::Greater)
            } else {
                Some(x.cmp(&(y as u64)))
            }
        }
        (ParsedNumber::Float(x), ParsedNumber::Float(y)) => x.partial_cmp(&y),
        (ParsedNumber::Int(x), ParsedNumber::Float(y)) => cmp_i64_f64(x, y),
        (ParsedNumber::Float(x), ParsedNumber::Int(y)) => cmp_i64_f64(y, x).map(Ordering::reverse),
        (ParsedNumber::Uint(x), ParsedNumber::Float(y)) => cmp_u64_f64(x, y),
        (ParsedNumber::Float(x), ParsedNumber::Uint(y)) => cmp_u64_f64(y, x).map(Ordering::reverse),
    }
}

fn cmp_i64_f64(i: i64, f: f64) -> Option<Ordering> {
    if f.is_nan() {
        return None;
    }
    if f < (i64::MIN as f64) {
        return Some(Ordering::Greater);
    }
    if f >= 9223372036854775808.0 {
        return Some(Ordering::Less);
    }
    let trunc = f.trunc() as i64;
    match i.cmp(&trunc) {
        Ordering::Equal => {
            let frac = f.fract();
            if frac > 0.0 {
                Some(Ordering::Less)
            } else if frac < 0.0 {
                Some(Ordering::Greater)
            } else {
                Some(Ordering::Equal)
            }
        }
        ord => Some(ord),
    }
}

fn cmp_u64_f64(u: u64, f: f64) -> Option<Ordering> {
    if f.is_nan() {
        return None;
    }
    if f < 0.0 {
        return Some(Ordering::Greater);
    }
    if f >= 18446744073709551616.0 {
        return Some(Ordering::Less);
    }
    let trunc = f.trunc() as u64;
    match u.cmp(&trunc) {
        Ordering::Equal => {
            if f.fract() > 0.0 {
                Some(Ordering::Less)
            } else {
                Some(Ordering::Equal)
            }
        }
        ord => Some(ord),
    }
}

#[inline]
fn normalize_array_index(len: usize, idx: i64) -> Option<usize> {
    let n = if idx >= 0 {
        idx
    } else {
        (len as i64).checked_add(idx)?
    };
    if n >= 0 && (n as usize) < len {
        Some(n as usize)
    } else {
        None
    }
}

/// Compute slice indices strictly per **RFC 9535 §2.3.4.2.2**.
fn eval_slice_indices(len: usize, start: Option<i64>, end: Option<i64>, step: i64) -> Vec<usize> {
    if len == 0 || step == 0 {
        return Vec::new();
    }
    let len_i = len as i64;
    let n_start = match start {
        Some(s) if s >= 0 => s,
        Some(s) => len_i.saturating_add(s),
        None if step > 0 => 0,
        None => len_i - 1,
    };
    let n_end = match end {
        Some(e) if e >= 0 => e,
        Some(e) => len_i.saturating_add(e),
        None if step > 0 => len_i,
        None => -1,
    };

    let mut out = Vec::new();
    if step > 0 {
        let lower = n_start.clamp(0, len_i);
        let upper = n_end.clamp(0, len_i);
        let mut i = lower;
        while i < upper {
            out.push(i as usize);
            match i.checked_add(step) {
                Some(next) => i = next,
                None => break,
            }
        }
    } else {
        let upper = n_start.clamp(-1, len_i - 1);
        let lower = n_end.clamp(-1, len_i - 1);
        let mut i = upper;
        while i > lower {
            out.push(i as usize);
            match i.checked_add(step) {
                Some(next) => i = next,
                None => break,
            }
        }
    }
    out
}

fn parse_jsonpath(input: &str, allow_implicit_root: bool) -> Result<Query, JsonError> {
    let mut p = Parser {
        src: input,
        bytes: input.as_bytes(),
        pos: 0,
    };
    let q = p.parse_query(allow_implicit_root, 0)?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(JsonError::simple(
            ErrorKind::PointerSyntax,
            p.pos,
            format!("unexpected trailing syntax '{}'", &input[p.pos..]),
        ));
    }
    Ok(q)
}

struct Parser<'s> {
    src: &'s str,
    bytes: &'s [u8],
    pos: usize,
}

impl<'s> Parser<'s> {
    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_query(&mut self, allow_implicit_root: bool, depth: usize) -> Result<Query, JsonError> {
        if depth > MAX_FILTER_DEPTH {
            return Err(JsonError::simple(
                ErrorKind::MaxDepthExceeded,
                self.pos,
                "JSONPath filter nesting depth exceeded",
            ));
        }
        let from_root = match self.peek() {
            Some(b'$') => {
                self.pos += 1;
                true
            }
            Some(b'@') if !allow_implicit_root => {
                self.pos += 1;
                false
            }
            _ if allow_implicit_root => true,
            _ => {
                return Err(JsonError::simple(
                    ErrorKind::PointerSyntax,
                    self.pos,
                    "expected '$' or '@' to start JSONPath query",
                ));
            }
        };

        let mut segments = Vec::new();
        let mut implicit_first = allow_implicit_root
            && !matches!(self.bytes.get(self.pos.wrapping_sub(1)), Some(b'$' | b'@'));
        loop {
            let saved = self.pos;
            self.skip_ws();
            match self.peek() {
                Some(b'.') if self.bytes.get(self.pos + 1) == Some(&b'.') => {
                    implicit_first = false;
                    self.pos += 2;
                    let selectors = match self.peek() {
                        Some(b'[') => self.parse_bracket_selectors(depth)?,
                        Some(b'*') => {
                            self.pos += 1;
                            vec![Selector::Wildcard]
                        }
                        _ => vec![Selector::Name(self.parse_member_name_shorthand()?)],
                    };
                    segments.push(Segment {
                        descendant: true,
                        selectors,
                    });
                }
                Some(b'.') => {
                    implicit_first = false;
                    self.pos += 1;
                    let sel = if self.peek() == Some(b'*') {
                        self.pos += 1;
                        Selector::Wildcard
                    } else {
                        Selector::Name(self.parse_member_name_shorthand()?)
                    };
                    segments.push(Segment {
                        descendant: false,
                        selectors: vec![sel],
                    });
                }
                Some(b'[') => {
                    implicit_first = false;
                    let selectors = self.parse_bracket_selectors(depth)?;
                    segments.push(Segment {
                        descendant: false,
                        selectors,
                    });
                }
                Some(b'*') if implicit_first => {
                    implicit_first = false;
                    self.pos += 1;
                    segments.push(Segment {
                        descendant: false,
                        selectors: vec![Selector::Wildcard],
                    });
                }
                Some(_) if implicit_first => {
                    implicit_first = false;
                    let name = self.parse_member_name_shorthand()?;
                    segments.push(Segment {
                        descendant: false,
                        selectors: vec![Selector::Name(name)],
                    });
                }
                _ => {
                    self.pos = saved;
                    break;
                }
            }
        }
        Ok(Query {
            from_root,
            segments,
        })
    }

    fn parse_member_name_shorthand(&mut self) -> Result<String, JsonError> {
        let start = self.pos;
        let mut chars = self.src[start..].char_indices();
        let Some((_, first)) = chars.next() else {
            return Err(JsonError::simple(
                ErrorKind::PointerSyntax,
                start,
                "expected member name after '.'",
            ));
        };
        if !(first.is_ascii_alphabetic() || first == '_' || first == '-' || !first.is_ascii()) {
            return Err(JsonError::simple(
                ErrorKind::PointerSyntax,
                start,
                format!("invalid member name start character '{first}'"),
            ));
        }
        let mut end = start + first.len_utf8();
        for (rel, ch) in chars {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || !ch.is_ascii() {
                end = start + rel + ch.len_utf8();
            } else {
                break;
            }
        }
        self.pos = end;
        Ok(self.src[start..end].to_string())
    }

    fn parse_bracket_selectors(&mut self, depth: usize) -> Result<Vec<Selector>, JsonError> {
        if self.peek() != Some(b'[') {
            return Err(JsonError::simple(
                ErrorKind::PointerSyntax,
                self.pos,
                "expected '['",
            ));
        }
        self.pos += 1;
        let mut selectors = Vec::new();
        loop {
            self.skip_ws();
            let sel = match self.peek() {
                Some(b'*') => {
                    self.pos += 1;
                    Selector::Wildcard
                }
                Some(b'\'' | b'"') => Selector::Name(self.parse_string_literal()?),
                Some(b'?') => {
                    self.pos += 1;
                    self.skip_ws();
                    Selector::Filter(self.parse_logical_or(depth + 1)?)
                }
                Some(b'-' | b'0'..=b'9' | b':') => self.parse_index_or_slice()?,
                _ => {
                    return Err(JsonError::simple(
                        ErrorKind::PointerSyntax,
                        self.pos,
                        "expected selector inside '[...]'",
                    ));
                }
            };
            selectors.push(sel);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(selectors);
                }
                _ => {
                    return Err(JsonError::simple(
                        ErrorKind::PointerSyntax,
                        self.pos,
                        "expected ',' or ']' in bracket segment",
                    ));
                }
            }
        }
    }

    fn parse_index_or_slice(&mut self) -> Result<Selector, JsonError> {
        let start_val = if self.peek() == Some(b':') {
            None
        } else {
            Some(self.parse_strict_i64()?)
        };
        self.skip_ws();
        if self.peek() != Some(b':') {
            let idx = start_val.expect("index value");
            return Ok(Selector::Index(idx));
        }
        self.pos += 1; // first ':'
        self.skip_ws();
        let end_val = if matches!(self.peek(), Some(b':' | b',' | b']')) {
            None
        } else {
            Some(self.parse_strict_i64()?)
        };
        self.skip_ws();
        let step_val = if self.peek() == Some(b':') {
            self.pos += 1;
            self.skip_ws();
            if matches!(self.peek(), Some(b',' | b']')) {
                1
            } else {
                self.parse_strict_i64()?
            }
        } else {
            1
        };
        Ok(Selector::Slice {
            start: start_val,
            end: end_val,
            step: step_val,
        })
    }

    fn parse_strict_i64(&mut self) -> Result<i64, JsonError> {
        let start = self.pos;
        let neg = if self.peek() == Some(b'-') {
            self.pos += 1;
            true
        } else {
            false
        };
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    return Err(JsonError::simple(
                        ErrorKind::PointerSyntax,
                        start,
                        "leading zeros are not allowed in JSONPath integers",
                    ));
                }
                if neg {
                    return Err(JsonError::simple(
                        ErrorKind::PointerSyntax,
                        start,
                        "'-0' is not allowed as JSONPath index/slice integer",
                    ));
                }
                return Ok(0);
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(JsonError::simple(
                    ErrorKind::PointerSyntax,
                    start,
                    "expected integer in JSONPath bracket segment",
                ));
            }
        }
        let val = self.src[start..self.pos].parse::<i64>().map_err(|_| {
            JsonError::simple(
                ErrorKind::PointerSyntax,
                start,
                "JSONPath integer out of i64 range",
            )
        })?;
        // RFC 9535 §2.1: safe IEEE-754 integer range [-(2^53)+1, 2^53-1]
        const MAX_SAFE: i64 = (1i64 << 53) - 1;
        if !(-MAX_SAFE..=MAX_SAFE).contains(&val) {
            return Err(JsonError::simple(
                ErrorKind::PointerSyntax,
                start,
                "JSONPath integer exceeds RFC 9535 exact range",
            ));
        }
        Ok(val)
    }

    fn parse_string_literal(&mut self) -> Result<String, JsonError> {
        let quote = self.peek().ok_or_else(|| {
            JsonError::simple(ErrorKind::PointerSyntax, self.pos, "expected string quote")
        })?;
        if quote != b'\'' && quote != b'"' {
            return Err(JsonError::simple(
                ErrorKind::PointerSyntax,
                self.pos,
                "expected quoted string literal",
            ));
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            if b == quote {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self.bytes.get(self.pos).ok_or_else(|| {
                    JsonError::simple(
                        ErrorKind::PointerSyntax,
                        self.pos,
                        "unterminated escape in JSONPath string",
                    )
                })?;
                self.pos += 1;
                match esc {
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'"' if quote == b'"' => out.push('"'),
                    b'\'' if quote == b'\'' => out.push('\''),
                    b'u' => {
                        let hi = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&hi) {
                            if self.bytes.get(self.pos) != Some(&b'\\')
                                || self.bytes.get(self.pos + 1) != Some(&b'u')
                            {
                                return Err(JsonError::simple(
                                    ErrorKind::PointerSyntax,
                                    self.pos,
                                    "unpaired UTF-16 high surrogate in JSONPath string",
                                ));
                            }
                            self.pos += 2;
                            let lo = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&lo) {
                                return Err(JsonError::simple(
                                    ErrorKind::PointerSyntax,
                                    self.pos,
                                    "invalid UTF-16 low surrogate in JSONPath string",
                                ));
                            }
                            let cp =
                                0x10000 + (((hi - 0xD800) as u32) << 10) + ((lo - 0xDC00) as u32);
                            out.push(char::from_u32(cp).ok_or_else(|| {
                                JsonError::simple(
                                    ErrorKind::PointerSyntax,
                                    self.pos,
                                    "invalid unicode scalar in JSONPath string",
                                )
                            })?);
                        } else if (0xDC00..=0xDFFF).contains(&hi) {
                            return Err(JsonError::simple(
                                ErrorKind::PointerSyntax,
                                self.pos,
                                "unpaired UTF-16 low surrogate in JSONPath string",
                            ));
                        } else {
                            out.push(char::from_u32(hi as u32).ok_or_else(|| {
                                JsonError::simple(
                                    ErrorKind::PointerSyntax,
                                    self.pos,
                                    "invalid unicode scalar in JSONPath string",
                                )
                            })?);
                        }
                    }
                    _ => {
                        return Err(JsonError::simple(
                            ErrorKind::PointerSyntax,
                            self.pos,
                            format!("invalid escape '\\{}' in JSONPath string", esc as char),
                        ));
                    }
                }
            } else {
                let ch = self.src[self.pos..].chars().next().expect("utf8 char");
                if (ch as u32) < 0x20 {
                    return Err(JsonError::simple(
                        ErrorKind::PointerSyntax,
                        self.pos,
                        "unescaped control character in JSONPath string",
                    ));
                }
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(JsonError::simple(
            ErrorKind::PointerSyntax,
            self.pos,
            "unterminated string literal in JSONPath",
        ))
    }

    fn parse_hex4(&mut self) -> Result<u16, JsonError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(JsonError::simple(
                ErrorKind::PointerSyntax,
                self.pos,
                "truncated \\uXXXX in JSONPath string",
            ));
        }
        let s = &self.src[self.pos..self.pos + 4];
        self.pos += 4;
        u16::from_str_radix(s, 16).map_err(|_| {
            JsonError::simple(
                ErrorKind::PointerSyntax,
                self.pos - 4,
                "invalid hex digits in \\uXXXX",
            )
        })
    }

    fn parse_logical_or(&mut self, depth: usize) -> Result<LogicalExpr, JsonError> {
        if depth > MAX_FILTER_DEPTH {
            return Err(JsonError::simple(
                ErrorKind::MaxDepthExceeded,
                self.pos,
                "JSONPath filter nesting depth exceeded",
            ));
        }
        let mut items = vec![self.parse_logical_and(depth)?];
        loop {
            self.skip_ws();
            if self.bytes[self.pos..].starts_with(b"||") {
                self.pos += 2;
                self.skip_ws();
                items.push(self.parse_logical_and(depth)?);
            } else {
                break;
            }
        }
        Ok(if items.len() == 1 {
            items.pop().expect("one item")
        } else {
            LogicalExpr::Or(items)
        })
    }

    fn parse_logical_and(&mut self, depth: usize) -> Result<LogicalExpr, JsonError> {
        let mut items = vec![self.parse_basic_expr(depth)?];
        loop {
            self.skip_ws();
            if self.bytes[self.pos..].starts_with(b"&&") {
                self.pos += 2;
                self.skip_ws();
                items.push(self.parse_basic_expr(depth)?);
            } else {
                break;
            }
        }
        Ok(if items.len() == 1 {
            items.pop().expect("one item")
        } else {
            LogicalExpr::And(items)
        })
    }

    fn parse_basic_expr(&mut self, depth: usize) -> Result<LogicalExpr, JsonError> {
        self.skip_ws();
        match self.peek() {
            Some(b'!') => {
                self.pos += 1;
                self.skip_ws();
                let inner = if self.peek() == Some(b'(') {
                    self.pos += 1;
                    let e = self.parse_logical_or(depth + 1)?;
                    self.skip_ws();
                    if self.peek() != Some(b')') {
                        return Err(JsonError::simple(
                            ErrorKind::PointerSyntax,
                            self.pos,
                            "expected ')' in JSONPath filter",
                        ));
                    }
                    self.pos += 1;
                    e
                } else {
                    LogicalExpr::Exists(self.parse_query(false, depth + 1)?)
                };
                Ok(LogicalExpr::Not(Box::new(inner)))
            }
            Some(b'(') => {
                self.pos += 1;
                let e = self.parse_logical_or(depth + 1)?;
                self.skip_ws();
                if self.peek() != Some(b')') {
                    return Err(JsonError::simple(
                        ErrorKind::PointerSyntax,
                        self.pos,
                        "expected ')' in JSONPath filter",
                    ));
                }
                self.pos += 1;
                Ok(e)
            }
            Some(b'@' | b'$') => {
                let lhs_q = self.parse_query(false, depth + 1)?;
                self.skip_ws();
                if let Some(op) = self.try_parse_cmp_op() {
                    if !lhs_q.is_singular() {
                        return Err(JsonError::simple(
                            ErrorKind::PointerSyntax,
                            self.pos,
                            "non-singular query is not allowed in JSONPath comparison",
                        ));
                    }
                    self.skip_ws();
                    let rhs = self.parse_comparable(depth + 1)?;
                    Ok(LogicalExpr::Compare {
                        lhs: Comparable::Query(lhs_q),
                        op,
                        rhs,
                    })
                } else {
                    Ok(LogicalExpr::Exists(lhs_q))
                }
            }
            _ => {
                let lhs = self.parse_comparable(depth + 1)?;
                self.skip_ws();
                let op = self.try_parse_cmp_op().ok_or_else(|| {
                    JsonError::simple(
                        ErrorKind::PointerSyntax,
                        self.pos,
                        "expected comparison operator in JSONPath filter",
                    )
                })?;
                self.skip_ws();
                let rhs = self.parse_comparable(depth + 1)?;
                Ok(LogicalExpr::Compare { lhs, op, rhs })
            }
        }
    }

    fn try_parse_cmp_op(&mut self) -> Option<CmpOp> {
        let rest = &self.bytes[self.pos..];
        let (op, n) = if rest.starts_with(b"==") {
            (CmpOp::Eq, 2)
        } else if rest.starts_with(b"!=") {
            (CmpOp::Ne, 2)
        } else if rest.starts_with(b"<=") {
            (CmpOp::Le, 2)
        } else if rest.starts_with(b">=") {
            (CmpOp::Ge, 2)
        } else if rest.starts_with(b"<") {
            (CmpOp::Lt, 1)
        } else if rest.starts_with(b">") {
            (CmpOp::Gt, 1)
        } else {
            return None;
        };
        self.pos += n;
        Some(op)
    }

    fn parse_comparable(&mut self, depth: usize) -> Result<Comparable, JsonError> {
        match self.peek() {
            Some(b'@' | b'$') => {
                let q = self.parse_query(false, depth)?;
                if !q.is_singular() {
                    return Err(JsonError::simple(
                        ErrorKind::PointerSyntax,
                        self.pos,
                        "non-singular query is not allowed in JSONPath comparison",
                    ));
                }
                Ok(Comparable::Query(q))
            }
            Some(b'\'' | b'"') => Ok(Comparable::Str(self.parse_string_literal()?)),
            Some(b'-' | b'0'..=b'9') => {
                let (num, end) = crate::number::scan_and_parse_number(self.src, self.pos)?;
                self.pos = end;
                Ok(Comparable::Number(num))
            }
            _ if self.bytes[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok(Comparable::Bool(true))
            }
            _ if self.bytes[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok(Comparable::Bool(false))
            }
            _ if self.bytes[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok(Comparable::Null)
            }
            _ => Err(JsonError::simple(
                ErrorKind::PointerSyntax,
                self.pos,
                "expected comparable literal or singular query in JSONPath filter",
            )),
        }
    }
}
