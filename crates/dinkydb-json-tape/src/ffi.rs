//! C-ABI FFI surface (`include/jarrah_json.h`, ABI v1).
//!
//! Safety invariants:
//! - Every `extern "C"` entrypoint wraps execution in `std::panic::catch_unwind`.
//! - Every returned non-empty buffer MUST be released via `jarrah_json_free(ptr, len)`.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::slice;

use crate::canonical::to_canonical_jcs;
use crate::error::{ErrorKind, JsonError};
use crate::options::ParseOptions;
use crate::pointer::{eval_path, project_ndjson, WhereFilter};
use crate::schema::validate_schema;
use crate::string::write_json_str;
use crate::tape::Document;
use crate::validate::validate_with_options;
use crate::JARRAH_JSON_ABI_VERSION;

pub const JARRAH_JSON_OK: u32 = 0;
pub const JARRAH_JSON_ERR_INVALID_ARGS: u32 = 1;
pub const JARRAH_JSON_ERR_PARSE: u32 = 2;
pub const JARRAH_JSON_ERR_LIMIT: u32 = 3;
pub const JARRAH_JSON_ERR_POINTER: u32 = 4;
pub const JARRAH_JSON_ERR_SCHEMA: u32 = 5;
pub const JARRAH_JSON_ERR_PANIC: u32 = 6;
pub const JARRAH_JSON_ERR_UTF8: u32 = 7;

pub const JARRAH_JSON_FLAG_JSON5: u32 = 1;
pub const JARRAH_JSON_FLAG_PRETTY: u32 = 2;
pub const JARRAH_JSON_FLAG_REJECT_DUP_KEYS: u32 = 4;

#[repr(C)]
pub struct JarrahJsonResult {
    pub ptr: *mut u8,
    pub len: usize,
    pub err: u32,
}

impl JarrahJsonResult {
    fn from_bytes(bytes: Vec<u8>, err: u32) -> Self {
        if bytes.is_empty() {
            return Self {
                ptr: std::ptr::null_mut(),
                len: 0,
                err,
            };
        }
        let mut boxed = bytes.into_boxed_slice();
        let len = boxed.len();
        let ptr = boxed.as_mut_ptr();
        std::mem::forget(boxed);
        Self { ptr, len, err }
    }

    const fn static_err(code: u32) -> Self {
        Self {
            ptr: std::ptr::null_mut(),
            len: 0,
            err: code,
        }
    }

    fn ok(bytes: Vec<u8>) -> Self {
        Self::from_bytes(bytes, JARRAH_JSON_OK)
    }

    fn err(code: u32, msg: &str) -> Self {
        Self::from_bytes(msg.as_bytes().to_vec(), code)
    }

    fn from_json_err(e: &JsonError) -> Self {
        let code = if e.is_limit() {
            JARRAH_JSON_ERR_LIMIT
        } else if e.kind == ErrorKind::PointerSyntax {
            JARRAH_JSON_ERR_POINTER
        } else if e.kind == ErrorKind::SchemaError {
            JARRAH_JSON_ERR_SCHEMA
        } else {
            JARRAH_JSON_ERR_PARSE
        };
        Self::err(code, &e.to_string())
    }
}

fn options_from_flags(flags: u32) -> ParseOptions {
    let mut opts = if (flags & JARRAH_JSON_FLAG_JSON5) != 0 {
        ParseOptions::json5()
    } else {
        ParseOptions::strict()
    };
    if (flags & JARRAH_JSON_FLAG_REJECT_DUP_KEYS) != 0 {
        opts.limits.reject_duplicate_keys = true;
    }
    opts
}

unsafe fn read_utf8_arg<'a>(
    ptr: *const u8,
    len: usize,
    max_bytes: usize,
) -> Result<&'a str, JarrahJsonResult> {
    if len == 0 {
        return Ok("");
    }
    if ptr.is_null() {
        return Err(JarrahJsonResult::err(
            JARRAH_JSON_ERR_INVALID_ARGS,
            "null pointer argument",
        ));
    }
    if len > max_bytes || len > isize::MAX as usize {
        return Err(JarrahJsonResult::err(
            JARRAH_JSON_ERR_LIMIT,
            "input length exceeds max_bytes limit",
        ));
    }
    // SAFETY: validated non-null and <= isize::MAX / max_bytes.
    let bytes = unsafe { slice::from_raw_parts(ptr, len) };
    std::str::from_utf8(bytes)
        .map_err(|_| JarrahJsonResult::err(JARRAH_JSON_ERR_UTF8, "input must be valid UTF-8"))
}

#[no_mangle]
pub extern "C" fn jarrah_json_abi_version() -> u32 {
    JARRAH_JSON_ABI_VERSION
}

/// Validate JSON (or JSON5 when `JARRAH_JSON_FLAG_JSON5` is set) in O(depth) memory.
///
/// # Safety
/// `input` must be readable for `input_len` bytes (or null when `input_len == 0`).
#[no_mangle]
pub unsafe extern "C" fn jarrah_json_validate(
    input: *const u8,
    input_len: usize,
    flags: u32,
) -> JarrahJsonResult {
    catch_unwind(AssertUnwindSafe(|| {
        let opts = options_from_flags(flags);
        let s = match unsafe { read_utf8_arg(input, input_len, opts.limits.max_bytes) } {
            Ok(s) => s,
            Err(r) => return r,
        };
        match validate_with_options(s, opts) {
            Ok(st) => JarrahJsonResult::ok(
                format!(
                    "{{\"ok\":true,\"values\":{},\"objects\":{},\"arrays\":{}}}",
                    st.values, st.objects, st.arrays
                )
                .into_bytes(),
            ),
            Err(e) => JarrahJsonResult::from_json_err(&e),
        }
    }))
    .unwrap_or(JarrahJsonResult::static_err(JARRAH_JSON_ERR_PANIC))
}

/// Evaluate an RFC 6901 pointer or dot/bracket wildcard path, returning JSON.
///
/// # Safety
/// `input` and `path` must be readable for their given lengths.
#[no_mangle]
pub unsafe extern "C" fn jarrah_json_get(
    input: *const u8,
    input_len: usize,
    path: *const u8,
    path_len: usize,
    flags: u32,
) -> JarrahJsonResult {
    catch_unwind(AssertUnwindSafe(|| {
        let opts = options_from_flags(flags);
        let s = match unsafe { read_utf8_arg(input, input_len, opts.limits.max_bytes) } {
            Ok(s) => s,
            Err(r) => return r,
        };
        let expr = match unsafe { read_utf8_arg(path, path_len, 65_536) } {
            Ok(s) => s,
            Err(r) => return r,
        };
        let doc = match Document::parse_with_options(s, opts) {
            Ok(d) => d,
            Err(e) => return JarrahJsonResult::from_json_err(&e),
        };
        let matches = match eval_path(doc.root(), expr) {
            Ok(m) => m,
            Err(e) => return JarrahJsonResult::from_json_err(&e),
        };
        let pretty = (flags & JARRAH_JSON_FLAG_PRETTY) != 0;
        let out = if expr.trim().starts_with('/') || expr.trim().is_empty() || expr.trim() == "$" {
            matches
                .first()
                .map(|v| v.to_json(pretty))
                .unwrap_or_else(|| "null".to_string())
        } else {
            let mut buf = String::from("[");
            for (i, v) in matches.iter().enumerate() {
                if i > 0 {
                    buf.push(',');
                }
                v.write_json(&mut buf, pretty);
            }
            buf.push(']');
            buf
        };
        JarrahJsonResult::ok(out.into_bytes())
    }))
    .unwrap_or(JarrahJsonResult::static_err(JARRAH_JSON_ERR_PANIC))
}

/// Stream-project NDJSON lines using reusable tape memory and optional `field=val` filter.
///
/// # Safety
/// All non-empty pointer arguments must be readable for their given lengths.
#[no_mangle]
pub unsafe extern "C" fn jarrah_json_project_ndjson(
    input: *const u8,
    input_len: usize,
    fields: *const u8,
    fields_len: usize,
    where_expr: *const u8,
    where_len: usize,
    flags: u32,
) -> JarrahJsonResult {
    catch_unwind(AssertUnwindSafe(|| {
        let opts = options_from_flags(flags);
        let s = match unsafe { read_utf8_arg(input, input_len, opts.limits.max_bytes) } {
            Ok(s) => s,
            Err(r) => return r,
        };
        let fields_str = match unsafe { read_utf8_arg(fields, fields_len, 65_536) } {
            Ok(s) => s,
            Err(r) => return r,
        };
        let where_str = match unsafe { read_utf8_arg(where_expr, where_len, 65_536) } {
            Ok(s) => s,
            Err(r) => return r,
        };
        let filter = if where_str.is_empty() {
            None
        } else {
            match WhereFilter::parse(where_str) {
                Ok(f) => Some(f),
                Err(e) => return JarrahJsonResult::from_json_err(&e),
            }
        };
        let mut buf = Vec::with_capacity((s.len() / 8).max(64));
        match project_ndjson(s, fields_str, filter.as_ref(), opts, &mut buf) {
            Ok(_) => JarrahJsonResult::ok(buf),
            Err(e) => JarrahJsonResult::from_json_err(&e),
        }
    }))
    .unwrap_or(JarrahJsonResult::static_err(JARRAH_JSON_ERR_PANIC))
}

/// Validate JSON instance against a JSON Schema Draft 2020-12 / Draft-07 core schema.
///
/// # Safety
/// `schema` and `input` must be readable for their given lengths.
#[no_mangle]
pub unsafe extern "C" fn jarrah_json_schema_validate(
    schema: *const u8,
    schema_len: usize,
    input: *const u8,
    input_len: usize,
    flags: u32,
) -> JarrahJsonResult {
    catch_unwind(AssertUnwindSafe(|| {
        let opts = options_from_flags(flags);
        let s_raw = match unsafe { read_utf8_arg(schema, schema_len, opts.limits.max_bytes) } {
            Ok(s) => s,
            Err(r) => return r,
        };
        let i_raw = match unsafe { read_utf8_arg(input, input_len, opts.limits.max_bytes) } {
            Ok(s) => s,
            Err(r) => return r,
        };
        let s_doc = match Document::parse_with_options(s_raw, ParseOptions::strict()) {
            Ok(d) => d,
            Err(e) => return JarrahJsonResult::from_json_err(&e),
        };
        let i_doc = match Document::parse_with_options(i_raw, opts) {
            Ok(d) => d,
            Err(e) => return JarrahJsonResult::from_json_err(&e),
        };
        match validate_schema(s_doc.root(), i_doc.root()) {
            Ok(viols) if viols.is_empty() => {
                JarrahJsonResult::ok(br#"{"ok":true,"errors":[]}"#.to_vec())
            }
            Ok(viols) => {
                let mut out = String::from("{\"ok\":false,\"errors\":[");
                for (idx, v) in viols.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    out.push_str("{\"path\":");
                    write_json_str(&mut out, &v.path);
                    out.push_str(",\"message\":");
                    write_json_str(&mut out, &v.message);
                    out.push('}');
                }
                out.push_str("]}");
                JarrahJsonResult::from_bytes(out.into_bytes(), JARRAH_JSON_ERR_SCHEMA)
            }
            Err(e) => JarrahJsonResult::from_json_err(&e),
        }
    }))
    .unwrap_or(JarrahJsonResult::static_err(JARRAH_JSON_ERR_PANIC))
}

/// Emit canonical deterministic RFC 8785 (JCS) JSON.
///
/// # Safety
/// `input` must be readable for `input_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn jarrah_json_canonical(
    input: *const u8,
    input_len: usize,
    flags: u32,
) -> JarrahJsonResult {
    catch_unwind(AssertUnwindSafe(|| {
        let mut opts = options_from_flags(flags);
        opts.limits.reject_duplicate_keys = true;
        let s = match unsafe { read_utf8_arg(input, input_len, opts.limits.max_bytes) } {
            Ok(s) => s,
            Err(r) => return r,
        };
        let doc = match Document::parse_with_options(s, opts) {
            Ok(d) => d,
            Err(e) => return JarrahJsonResult::from_json_err(&e),
        };
        match to_canonical_jcs(doc.root()) {
            Ok(jcs) => JarrahJsonResult::ok(jcs.into_bytes()),
            Err(e) => JarrahJsonResult::from_json_err(&e),
        }
    }))
    .unwrap_or(JarrahJsonResult::static_err(JARRAH_JSON_ERR_PANIC))
}

/// Convert JSON5 / JSONC input to strict RFC 8259 JSON.
///
/// # Safety
/// `input` must be readable for `input_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn jarrah_json_from_json5(
    input: *const u8,
    input_len: usize,
    flags: u32,
) -> JarrahJsonResult {
    catch_unwind(AssertUnwindSafe(|| {
        let mut opts = ParseOptions::json5();
        if (flags & JARRAH_JSON_FLAG_REJECT_DUP_KEYS) != 0 {
            opts.limits.reject_duplicate_keys = true;
        }
        let s = match unsafe { read_utf8_arg(input, input_len, opts.limits.max_bytes) } {
            Ok(s) => s,
            Err(r) => return r,
        };
        let doc = match Document::parse_with_options(s, opts) {
            Ok(d) => d,
            Err(e) => return JarrahJsonResult::from_json_err(&e),
        };
        let pretty = (flags & JARRAH_JSON_FLAG_PRETTY) != 0;
        JarrahJsonResult::ok(doc.root().to_json(pretty).into_bytes())
    }))
    .unwrap_or(JarrahJsonResult::static_err(JARRAH_JSON_ERR_PANIC))
}

/// Format JSON compact or pretty.
///
/// # Safety
/// `input` must be readable for `input_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn jarrah_json_format(
    input: *const u8,
    input_len: usize,
    flags: u32,
) -> JarrahJsonResult {
    catch_unwind(AssertUnwindSafe(|| {
        let opts = options_from_flags(flags);
        let s = match unsafe { read_utf8_arg(input, input_len, opts.limits.max_bytes) } {
            Ok(s) => s,
            Err(r) => return r,
        };
        let doc = match Document::parse_with_options(s, opts) {
            Ok(d) => d,
            Err(e) => return JarrahJsonResult::from_json_err(&e),
        };
        let pretty = (flags & JARRAH_JSON_FLAG_PRETTY) != 0;
        JarrahJsonResult::ok(doc.root().to_json(pretty).into_bytes())
    }))
    .unwrap_or(JarrahJsonResult::static_err(JARRAH_JSON_ERR_PANIC))
}

/// Release a buffer returned by any `jarrah_json_*` entrypoint.
///
/// # Safety
/// `(ptr, len)` must come verbatim from a `JarrahJsonResult` returned by this library, called once.
#[no_mangle]
pub unsafe extern "C" fn jarrah_json_free(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 && len <= isize::MAX as usize {
        // SAFETY: reconstructed from `Box<[u8]>` leaked in `JarrahJsonResult::from_bytes`.
        let _ = unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)) };
    }
}
