//! RFC 8785 (JSON Canonicalization Scheme, JCS) deterministic serializer.
//!
//! Sorts object keys by UTF-16 code unit order (ASCII fast path), serializes numbers via
//! ECMAScript `Number::toString` (`format_jcs_number`), and emits minimal UTF-8 string escapes.

use std::cmp::Ordering;
use std::fmt::Write as _;

use crate::error::JsonError;
use crate::number::{format_jcs_number, ParsedNumber};
use crate::string::write_json_str;
use crate::tape::{ValueKind, ValueRef};

/// Serialize `root` as canonical deterministic RFC 8785 (JCS) JSON iteratively.
pub fn to_canonical_jcs(root: ValueRef<'_, '_>) -> Result<String, JsonError> {
    enum Emit<'a, 'doc> {
        Val(ValueRef<'a, 'doc>),
        Raw(&'static str),
        ObjKey(String, ValueRef<'a, 'doc>, bool),
    }
    let mut out = String::with_capacity(64);
    let mut stack: Vec<Emit<'_, '_>> = Vec::with_capacity(16);
    stack.push(Emit::Val(root));

    while let Some(item) = stack.pop() {
        match item {
            Emit::Raw(s) => out.push_str(s),
            Emit::ObjKey(key, val, add_comma) => {
                if add_comma {
                    out.push(',');
                }
                write_json_str(&mut out, &key);
                out.push(':');
                stack.push(Emit::Val(val));
            }
            Emit::Val(v) => match v.kind() {
                ValueKind::Null => out.push_str("null"),
                ValueKind::Bool => out.push_str(if v.as_bool() == Some(true) {
                    "true"
                } else {
                    "false"
                }),
                ValueKind::String => write_json_str(&mut out, v.as_str().unwrap_or("")),
                ValueKind::Number => match v.as_number() {
                    Some(ParsedNumber::Int(i)) if i.unsigned_abs() <= (1u64 << 53) => {
                        let _ = write!(out, "{i}");
                    }
                    Some(ParsedNumber::Uint(u)) if u <= (1u64 << 53) => {
                        let _ = write!(out, "{u}");
                    }
                    Some(n) => format_jcs_number(n.as_f64(), &mut out)?,
                    None => out.push_str("null"),
                },
                ValueKind::Array => {
                    out.push('[');
                    let elems: Vec<_> = v.elements().collect();
                    stack.push(Emit::Raw("]"));
                    for (idx, elem) in elems.into_iter().enumerate().rev() {
                        stack.push(Emit::Val(elem));
                        if idx > 0 {
                            stack.push(Emit::Raw(","));
                        }
                    }
                }
                ValueKind::Object => {
                    out.push('{');
                    let mut pairs: Vec<(&str, ValueRef<'_, '_>)> = v.entries().collect();
                    pairs.sort_by(|(a, _), (b, _)| cmp_utf16(a, b));
                    // RFC 8785 §3.2.3 forbids duplicate object member names
                    if pairs.windows(2).any(|w| w[0].0 == w[1].0) {
                        return Err(JsonError::simple(
                            crate::error::ErrorKind::DuplicateKey,
                            0,
                            "RFC 8785 canonical JSON forbids duplicate object keys",
                        ));
                    }
                    stack.push(Emit::Raw("}"));
                    for (idx, (k, val)) in pairs.into_iter().enumerate().rev() {
                        stack.push(Emit::ObjKey(k.to_string(), val, idx > 0));
                    }
                }
            },
        }
    }
    Ok(out)
}

/// Compare two UTF-8 strings by their UTF-16 code unit sequences per RFC 8785 §3.2.3.
#[inline]
pub fn cmp_utf16(a: &str, b: &str) -> Ordering {
    if a.is_ascii() && b.is_ascii() {
        return a.as_bytes().cmp(b.as_bytes());
    }
    let mut ia = a.encode_utf16();
    let mut ib = b.encode_utf16();
    loop {
        match (ia.next(), ib.next()) {
            (Some(x), Some(y)) => match x.cmp(&y) {
                Ordering::Equal => continue,
                ord => return ord,
            },
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
        }
    }
}
