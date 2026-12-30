//! Zero-dependency JSON Schema (Draft 2020-12 / Draft-07 core keywords) validator.

use std::collections::HashSet;
use std::fmt::Write as _;

use crate::error::{ErrorKind, JsonError};
use crate::number::ParsedNumber;
use crate::pointer::eval_pointer;
use crate::tape::{ValueKind, ValueRef};

const MAX_SCHEMA_DEPTH: usize = 64;
const MAX_SCHEMA_STEPS: usize = 100_000;

/// A single schema validation failure with instance JSON Pointer path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaViolation {
    pub path: String,
    pub message: String,
}

/// Validate `instance` against `schema`, returning all collected violations (empty = valid).
pub fn validate_schema(
    schema: ValueRef<'_, '_>,
    instance: ValueRef<'_, '_>,
) -> Result<Vec<SchemaViolation>, JsonError> {
    let mut violations = Vec::new();
    let mut steps = 0usize;
    validate_node(schema, schema, instance, "", 0, &mut steps, &mut violations)?;
    Ok(violations)
}

fn validate_node(
    root_schema: ValueRef<'_, '_>,
    schema: ValueRef<'_, '_>,
    instance: ValueRef<'_, '_>,
    path: &str,
    depth: usize,
    steps: &mut usize,
    out: &mut Vec<SchemaViolation>,
) -> Result<(), JsonError> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err(JsonError::simple(
            ErrorKind::MaxDepthExceeded,
            0,
            format!("schema recursion/$ref depth exceeds limit {MAX_SCHEMA_DEPTH}"),
        ));
    }
    *steps += 1;
    if *steps > MAX_SCHEMA_STEPS {
        return Err(JsonError::simple(
            ErrorKind::MaxDepthExceeded,
            0,
            format!("schema evaluation step budget ({MAX_SCHEMA_STEPS}) exceeded"),
        ));
    }

    match schema.kind() {
        ValueKind::Bool => {
            if schema.as_bool() == Some(false) {
                out.push(SchemaViolation {
                    path: display_path(path),
                    message: "value rejected by boolean schema `false`".to_string(),
                });
            }
            return Ok(());
        }
        ValueKind::Object => {}
        _ => {
            return Err(JsonError::simple(
                ErrorKind::SchemaError,
                0,
                "schema must be an object or boolean",
            ));
        }
    }

    // 1. Local `$ref` resolution (`#/...`) with URI percent-decoding
    if let Some(ref_val) = schema.get("$ref").and_then(|v| v.as_str()) {
        let raw_ptr = ref_val.strip_prefix('#').ok_or_else(|| {
            JsonError::simple(
                ErrorKind::SchemaError,
                0,
                format!("only local '#...' $ref targets are supported, got '{ref_val}'"),
            )
        })?;
        let ptr = percent_decode_utf8(raw_ptr);
        let target = eval_pointer(root_schema, &ptr)?.ok_or_else(|| {
            JsonError::simple(
                ErrorKind::SchemaError,
                0,
                format!("unresolved $ref '{ref_val}'"),
            )
        })?;
        validate_node(root_schema, target, instance, path, depth + 1, steps, out)?;
    }

    // 2. `type` (string or array of strings)
    if let Some(t) = schema.get("type") {
        let ok = match t.kind() {
            ValueKind::String => matches_type(instance, t.as_str().unwrap_or("")),
            ValueKind::Array => t
                .elements()
                .any(|e| matches_type(instance, e.as_str().unwrap_or(""))),
            _ => false,
        };
        if !ok {
            out.push(SchemaViolation {
                path: display_path(path),
                message: format!("type mismatch (got {:?})", instance.kind()),
            });
        }
    }

    // 3. `const` and `enum`
    if let Some(c) = schema.get("const") {
        if !instance.structural_eq(&c) {
            out.push(SchemaViolation {
                path: display_path(path),
                message: "value does not match `const`".to_string(),
            });
        }
    }
    if let Some(en) = schema.get("enum") {
        if en.kind() == ValueKind::Array && !en.elements().any(|e| instance.structural_eq(&e)) {
            out.push(SchemaViolation {
                path: display_path(path),
                message: "value is not in `enum`".to_string(),
            });
        }
    }

    // 4. String keywords (`minLength`, `maxLength` count Unicode scalar values per spec)
    if let Some(s) = instance.as_str() {
        let char_len = s.chars().count();
        if let Some(min) = schema.get("minLength").and_then(as_schema_u64) {
            if (char_len as u64) < min {
                out.push(SchemaViolation {
                    path: display_path(path),
                    message: format!("string length {char_len} is less than minLength {min}"),
                });
            }
        }
        if let Some(max) = schema.get("maxLength").and_then(as_schema_u64) {
            if (char_len as u64) > max {
                out.push(SchemaViolation {
                    path: display_path(path),
                    message: format!("string length {char_len} exceeds maxLength {max}"),
                });
            }
        }
    }

    // 5. Numeric keywords (exact integer comparison where possible; reject NaN)
    if let Some(inst_num) = instance.as_number() {
        let inst_f = inst_num.as_f64();
        if let Some(min_v) = schema.get("minimum").and_then(|v| v.as_number()) {
            if inst_f.is_nan() || cmp_num_exact(inst_num, min_v) == Some(std::cmp::Ordering::Less) {
                out.push(SchemaViolation {
                    path: display_path(path),
                    message: format!("number {inst_f} is less than minimum {}", min_v.as_f64()),
                });
            }
        }
        if let Some(max_v) = schema.get("maximum").and_then(|v| v.as_number()) {
            if inst_f.is_nan()
                || cmp_num_exact(inst_num, max_v) == Some(std::cmp::Ordering::Greater)
            {
                out.push(SchemaViolation {
                    path: display_path(path),
                    message: format!("number {inst_f} exceeds maximum {}", max_v.as_f64()),
                });
            }
        }
        if let Some(emin_v) = schema.get("exclusiveMinimum").and_then(|v| v.as_number()) {
            if inst_f.is_nan()
                || matches!(
                    cmp_num_exact(inst_num, emin_v),
                    Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal) | None
                )
            {
                out.push(SchemaViolation {
                    path: display_path(path),
                    message: format!(
                        "number {inst_f} must be > exclusiveMinimum {}",
                        emin_v.as_f64()
                    ),
                });
            }
        }
        if let Some(emax_v) = schema.get("exclusiveMaximum").and_then(|v| v.as_number()) {
            if inst_f.is_nan()
                || matches!(
                    cmp_num_exact(inst_num, emax_v),
                    Some(std::cmp::Ordering::Greater | std::cmp::Ordering::Equal) | None
                )
            {
                out.push(SchemaViolation {
                    path: display_path(path),
                    message: format!(
                        "number {inst_f} must be < exclusiveMaximum {}",
                        emax_v.as_f64()
                    ),
                });
            }
        }
        if let Some(mult) = schema.get("multipleOf").and_then(|v| v.as_f64()) {
            if mult > 0.0 && mult.is_finite() {
                let q = inst_f / mult;
                let ok = q.is_finite() && (q - q.round()).abs() <= 1e-12 * q.abs().max(1.0);
                if !ok {
                    out.push(SchemaViolation {
                        path: display_path(path),
                        message: format!("number {inst_f} is not a multiple of {mult}"),
                    });
                }
            }
        }
    }

    // 6. Array keywords (`minItems`, `maxItems`, `uniqueItems`, `prefixItems`, `items`)
    if instance.kind() == ValueKind::Array {
        let count = instance.len();
        if let Some(min) = schema.get("minItems").and_then(as_schema_u64) {
            if (count as u64) < min {
                out.push(SchemaViolation {
                    path: display_path(path),
                    message: format!("array length {count} is less than minItems {min}"),
                });
            }
        }
        if let Some(max) = schema.get("maxItems").and_then(as_schema_u64) {
            if (count as u64) > max {
                out.push(SchemaViolation {
                    path: display_path(path),
                    message: format!("array length {count} exceeds maxItems {max}"),
                });
            }
        }
        if schema.get("uniqueItems").and_then(|v| v.as_bool()) == Some(true) {
            let mut seen: HashSet<String> = HashSet::with_capacity(count);
            for (i, elem) in instance.elements().enumerate() {
                let key = canonical_dedup_key(elem);
                if !seen.insert(key) {
                    out.push(SchemaViolation {
                        path: display_path(path),
                        message: format!("duplicate array item at index {i}"),
                    });
                    break;
                }
            }
        }
        let mut prefix_len = 0usize;
        if let Some(prefix) = schema.get("prefixItems") {
            if prefix.kind() == ValueKind::Array {
                for (i, sub) in prefix.elements().enumerate() {
                    if let Some(elem) = instance.index(i) {
                        let cp = format!("{path}/{i}");
                        validate_node(root_schema, sub, elem, &cp, depth + 1, steps, out)?;
                    }
                    prefix_len += 1;
                }
            }
        }
        if let Some(items_schema) = schema.get("items") {
            if items_schema.kind() == ValueKind::Array {
                for (i, sub) in items_schema.elements().enumerate().skip(prefix_len) {
                    if let Some(elem) = instance.index(i) {
                        let cp = format!("{path}/{i}");
                        validate_node(root_schema, sub, elem, &cp, depth + 1, steps, out)?;
                    }
                }
            } else {
                for (i, elem) in instance.elements().enumerate().skip(prefix_len) {
                    let cp = format!("{path}/{i}");
                    validate_node(root_schema, items_schema, elem, &cp, depth + 1, steps, out)?;
                }
            }
        }
    }

    // 7. Object keywords (`required`, `minProperties`, `maxProperties`, `properties`, `additionalProperties`)
    if instance.kind() == ValueKind::Object {
        let count = instance.len();
        if let Some(min) = schema.get("minProperties").and_then(as_schema_u64) {
            if (count as u64) < min {
                out.push(SchemaViolation {
                    path: display_path(path),
                    message: format!(
                        "object has {count} properties, less than minProperties {min}"
                    ),
                });
            }
        }
        if let Some(max) = schema.get("maxProperties").and_then(as_schema_u64) {
            if (count as u64) > max {
                out.push(SchemaViolation {
                    path: display_path(path),
                    message: format!("object has {count} properties, exceeds maxProperties {max}"),
                });
            }
        }
        if let Some(req) = schema.get("required") {
            if req.kind() == ValueKind::Array {
                for item in req.elements() {
                    if let Some(name) = item.as_str() {
                        if instance.get(name).is_none() {
                            out.push(SchemaViolation {
                                path: display_path(path),
                                message: format!("missing required property '{name}'"),
                            });
                        }
                    }
                }
            }
        }
        let props = schema.get("properties");
        let addl = schema.get("additionalProperties");
        for (k, v) in instance.entries() {
            let escaped = k.replace('~', "~0").replace('/', "~1");
            let cp = format!("{path}/{escaped}");
            if let Some(sub) = props.and_then(|p| p.get(k)) {
                validate_node(root_schema, sub, v, &cp, depth + 1, steps, out)?;
            } else if let Some(addl_schema) = addl {
                validate_node(root_schema, addl_schema, v, &cp, depth + 1, steps, out)?;
            }
        }
    }

    // 8. Combinators (`allOf`, `anyOf`, `oneOf`, `not`)
    if let Some(all_of) = schema.get("allOf") {
        if all_of.kind() == ValueKind::Array {
            for sub in all_of.elements() {
                validate_node(root_schema, sub, instance, path, depth + 1, steps, out)?;
            }
        }
    }
    if let Some(any_of) = schema.get("anyOf") {
        if any_of.kind() == ValueKind::Array {
            let mut matched = false;
            for sub in any_of.elements() {
                let mut tmp = Vec::new();
                validate_node(root_schema, sub, instance, path, depth + 1, steps, &mut tmp)?;
                if tmp.is_empty() {
                    matched = true;
                    break;
                }
            }
            if !matched {
                out.push(SchemaViolation {
                    path: display_path(path),
                    message: "value did not satisfy any `anyOf` subschema".to_string(),
                });
            }
        }
    }
    if let Some(one_of) = schema.get("oneOf") {
        if one_of.kind() == ValueKind::Array {
            let mut matches = 0usize;
            for sub in one_of.elements() {
                let mut tmp = Vec::new();
                validate_node(root_schema, sub, instance, path, depth + 1, steps, &mut tmp)?;
                if tmp.is_empty() {
                    matches += 1;
                }
            }
            if matches != 1 {
                out.push(SchemaViolation {
                    path: display_path(path),
                    message: format!("value matched {matches} `oneOf` subschemas (expected 1)"),
                });
            }
        }
    }
    if let Some(not_schema) = schema.get("not") {
        let mut tmp = Vec::new();
        validate_node(
            root_schema,
            not_schema,
            instance,
            path,
            depth + 1,
            steps,
            &mut tmp,
        )?;
        if tmp.is_empty() {
            out.push(SchemaViolation {
                path: display_path(path),
                message: "value must not match `not` subschema".to_string(),
            });
        }
    }

    Ok(())
}

fn as_schema_u64(v: ValueRef<'_, '_>) -> Option<u64> {
    if let Some(u) = v.as_u64() {
        return Some(u);
    }
    if let Some(i) = v.as_i64() {
        return (i >= 0).then_some(i as u64);
    }
    v.as_f64().and_then(|f| {
        if f.is_finite() && f >= 0.0 && f.fract() == 0.0 && f <= (u64::MAX as f64) {
            Some(f as u64)
        } else {
            None
        }
    })
}

fn cmp_num_exact(a: ParsedNumber, b: ParsedNumber) -> Option<std::cmp::Ordering> {
    match (a, b) {
        (ParsedNumber::Int(x), ParsedNumber::Int(y)) => Some(x.cmp(&y)),
        (ParsedNumber::Uint(x), ParsedNumber::Uint(y)) => Some(x.cmp(&y)),
        (ParsedNumber::Int(x), ParsedNumber::Uint(y)) => {
            if x < 0 {
                Some(std::cmp::Ordering::Less)
            } else {
                Some((x as u64).cmp(&y))
            }
        }
        (ParsedNumber::Uint(x), ParsedNumber::Int(y)) => {
            if y < 0 {
                Some(std::cmp::Ordering::Greater)
            } else {
                Some(x.cmp(&(y as u64)))
            }
        }
        _ => {
            let af = a.as_f64();
            let bf = b.as_f64();
            if af.is_nan() || bf.is_nan() {
                return None;
            }
            if af == bf {
                // Refine when one operand is a >2^53 integer and the other is an f64
                match (a, b) {
                    (ParsedNumber::Uint(x), ParsedNumber::Float(y))
                        if y >= 0.0 && y.fract() == 0.0 =>
                    {
                        return Some(x.cmp(&(y as u64)));
                    }
                    (ParsedNumber::Float(x), ParsedNumber::Uint(y))
                        if x >= 0.0 && x.fract() == 0.0 =>
                    {
                        return Some((x as u64).cmp(&y));
                    }
                    (ParsedNumber::Int(x), ParsedNumber::Float(y))
                        if y.fract() == 0.0 && y >= (i64::MIN as f64) && y < (i64::MAX as f64) =>
                    {
                        return Some(x.cmp(&(y as i64)));
                    }
                    (ParsedNumber::Float(x), ParsedNumber::Int(y))
                        if x.fract() == 0.0 && x >= (i64::MIN as f64) && x < (i64::MAX as f64) =>
                    {
                        return Some((x as i64).cmp(&y));
                    }
                    _ => {}
                }
            }
            af.partial_cmp(&bf)
        }
    }
}

fn percent_decode_utf8(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(v) = u8::from_str_radix(hex, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn canonical_dedup_key(root: ValueRef<'_, '_>) -> String {
    enum Item<'a, 'doc> {
        Val(ValueRef<'a, 'doc>),
        Lit(&'static str),
        Key(String, ValueRef<'a, 'doc>, bool),
    }
    let mut out = String::new();
    let mut stack = vec![Item::Val(root)];
    while let Some(it) = stack.pop() {
        match it {
            Item::Lit(s) => out.push_str(s),
            Item::Key(k, v, comma) => {
                if comma {
                    out.push(',');
                }
                let _ = write!(out, "{}:", k.len());
                out.push_str(&k);
                out.push('=');
                stack.push(Item::Val(v));
            }
            Item::Val(v) => match v.kind() {
                ValueKind::Null => out.push('N'),
                ValueKind::Bool => out.push(if v.as_bool() == Some(true) { 'T' } else { 'F' }),
                ValueKind::String => {
                    let s = v.as_str().unwrap_or("");
                    let _ = write!(out, "S{}:", s.len());
                    out.push_str(s);
                }
                ValueKind::Number => match v.as_number() {
                    Some(ParsedNumber::Int(i)) => {
                        let _ = write!(out, "I{i}");
                    }
                    Some(ParsedNumber::Uint(u)) => {
                        let _ = write!(out, "U{u}");
                    }
                    Some(ParsedNumber::Float(f)) => {
                        let norm = if f == 0.0 { 0.0 } else { f };
                        if norm.is_finite()
                            && norm.fract() == 0.0
                            && norm >= (i64::MIN as f64)
                            && norm <= (i64::MAX as f64)
                        {
                            let i = norm as i64;
                            if i >= 0 {
                                let _ = write!(out, "U{i}");
                            } else {
                                let _ = write!(out, "I{i}");
                            }
                        } else {
                            let _ = write!(out, "D{:x}", norm.to_bits());
                        }
                    }
                    None => out.push('N'),
                },
                ValueKind::Array => {
                    out.push('[');
                    let elems: Vec<_> = v.elements().collect();
                    stack.push(Item::Lit("]"));
                    for (idx, e) in elems.into_iter().enumerate().rev() {
                        stack.push(Item::Val(e));
                        if idx > 0 {
                            stack.push(Item::Lit(","));
                        }
                    }
                }
                ValueKind::Object => {
                    out.push('{');
                    let mut pairs: Vec<(&str, ValueRef<'_, '_>)> = v.entries().collect();
                    pairs.sort_by(|a, b| a.0.cmp(b.0));
                    stack.push(Item::Lit("}"));
                    for (idx, (k, val)) in pairs.into_iter().enumerate().rev() {
                        stack.push(Item::Key(k.to_string(), val, idx > 0));
                    }
                }
            },
        }
    }
    out
}

fn matches_type(instance: ValueRef<'_, '_>, name: &str) -> bool {
    match name {
        "null" => instance.kind() == ValueKind::Null,
        "boolean" => instance.kind() == ValueKind::Bool,
        "string" => instance.kind() == ValueKind::String,
        "array" => instance.kind() == ValueKind::Array,
        "object" => instance.kind() == ValueKind::Object,
        "number" => instance.kind() == ValueKind::Number,
        "integer" => {
            instance.as_i64().is_some()
                || instance.as_u64().is_some()
                || instance
                    .as_f64()
                    .is_some_and(|f| f.is_finite() && f.fract() == 0.0)
        }
        _ => false,
    }
}

#[inline]
fn display_path(p: &str) -> String {
    if p.is_empty() {
        "/".to_string()
    } else {
        p.to_string()
    }
}
