//! C ABI (`libdinkydb_ffi.so`), PHP 8.2+ FFI, and optional Android JNI bindings for `dinkydb`.
//!
//! All `unsafe` code in this crate is strictly isolated to the `extern "C"` and JNI boundary
//! functions and guarded by `std::panic::catch_unwind` so Rust panics never unwind across FFI.

#![deny(unsafe_code)]

use std::any::Any;
use std::cell::RefCell;
use std::ffi::{c_char, CStr, CString};
use std::fs::OpenOptions;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::ptr;
use std::slice;
use std::sync::Mutex;

use dinkydb::{
    format_decimal, rekey_encrypted_file, Database, DinkyConfig, ExecResult, NamedProfile,
    QueryEngine, Value,
};
use serde_json::{json, Map, Number, Value as JsonValue};
use zeroize::Zeroize;

#[cfg(feature = "jni")]
pub mod jni_bridge;

/// Static crate version string exposed to JNI bindings.
#[cfg(feature = "jni")]
pub(crate) const VERSION_STR: &str = env!("CARGO_PKG_VERSION");
const VERSION_CSTR: &str = concat!(env!("CARGO_PKG_VERSION"), "\0");
const EMPTY_CSTR: &str = "\0";

thread_local! {
    static LAST_ERROR: RefCell<CString> = RefCell::new(CString::new("").unwrap());
}

struct InnerState {
    db: Database,
    engine: QueryEngine,
    path: PathBuf,
    config: DinkyConfig,
    encrypted: bool,
}

/// Opaque, thread-safe handle to an open `dinkydb` database and SQL query engine.
pub struct DinkyHandle {
    inner: Mutex<InnerState>,
}

pub(crate) fn set_last_error(msg: impl Into<String>) {
    let raw = msg.into();
    let sanitized = if raw.contains('\0') {
        raw.replace('\0', " ")
    } else {
        raw
    };
    let cstr = CString::new(sanitized).unwrap_or_else(|_| CString::new("unknown error").unwrap());
    LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = cstr;
    });
}

pub(crate) fn clear_last_error() {
    LAST_ERROR.with(|slot| {
        if !slot.borrow().as_bytes().is_empty() {
            *slot.borrow_mut() = CString::new("").unwrap();
        }
    });
}

pub(crate) fn panic_message(payload: Box<dyn Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unexpected panic inside dinkydb".to_string()
    }
}

pub(crate) fn parse_profile(name: &str) -> Result<NamedProfile, String> {
    match name {
        "edge-flash" => Ok(NamedProfile::EdgeFlash),
        "htap-fast" => Ok(NamedProfile::HtapFast),
        "strict-acid" => Ok(NamedProfile::StrictAcid),
        "ephemeral-cache" => Ok(NamedProfile::EphemeralCache),
        other => Err(format!(
            "invalid profile '{other}': expected edge-flash, htap-fast, strict-acid, or ephemeral-cache"
        )),
    }
}

pub(crate) fn open_handle(path: &str, profile: Option<&str>) -> Result<DinkyHandle, String> {
    if path.is_empty() {
        return Err("database path must not be empty".to_string());
    }
    let named = match profile {
        Some(p) if !p.is_empty() => parse_profile(p)?,
        _ => NamedProfile::HtapFast,
    };
    let config = DinkyConfig::for_profile(named);
    let db = Database::open(path, config.clone())
        .map_err(|e| format!("failed to open database: {e}"))?;
    let engine = db.query_engine();
    Ok(DinkyHandle {
        inner: Mutex::new(InnerState {
            db,
            engine,
            path: PathBuf::from(path),
            config,
            encrypted: false,
        }),
    })
}

pub(crate) fn open_encrypted_handle(
    path: &str,
    key32: &mut [u8; 32],
) -> Result<DinkyHandle, String> {
    if path.is_empty() {
        key32.zeroize();
        return Err("database path must not be empty".to_string());
    }
    let config = DinkyConfig::for_profile(NamedProfile::HtapFast);
    let mut key_copy = *key32;
    key32.zeroize();
    let db_res = Database::open_encrypted_with_key(path, config.clone(), key_copy);
    key_copy.zeroize();
    let db = db_res.map_err(|e| format!("failed to open encrypted database: {e}"))?;
    let engine = db.query_engine();
    Ok(DinkyHandle {
        inner: Mutex::new(InnerState {
            db,
            engine,
            path: PathBuf::from(path),
            config,
            encrypted: true,
        }),
    })
}

pub(crate) fn rekey_handle(
    handle: &DinkyHandle,
    old_key32: &mut [u8; 32],
    new_key32: &mut [u8; 32],
) -> Result<i64, String> {
    let res = (|| -> Result<i64, String> {
        let mut guard = handle
            .inner
            .lock()
            .map_err(|_| "database handle lock is poisoned".to_string())?;
        if !guard.encrypted {
            return Err("cannot rekey a database handle that was not opened encrypted".to_string());
        }

        // 1. Flush all committed MVCC state into the main .dinky file and truncate WAL cleanly.
        guard
            .db
            .checkpoint()
            .map_err(|e| format!("pre-rekey checkpoint failed: {e}"))?;

        // 2. Crash-safely re-encrypt all pages into a sibling temp file and atomically swap.
        let pages = rekey_encrypted_file(
            &guard.path,
            guard.config.page_size_bytes,
            old_key32,
            new_key32,
        )
        .map_err(|e| format!("rekey failed: {e}"))?;

        // 3. Ensure sibling WAL file starts clean under the new key before reopening.
        let wal_path = wal_path_for(&guard.path);
        if wal_path.exists() {
            if let Ok(f) = OpenOptions::new().write(true).open(&wal_path) {
                let _ = f.set_len(0);
                let _ = f.sync_data();
            }
        }

        // 4. Reopen the handle on the rekeyed file with the new DEK.
        let mut new_copy = *new_key32;
        let reopen_res =
            Database::open_encrypted_with_key(&guard.path, guard.config.clone(), new_copy);
        new_copy.zeroize();
        let new_db =
            reopen_res.map_err(|e| format!("failed to reopen database after rekey: {e}"))?;
        let new_engine = new_db.query_engine();
        guard.db = new_db;
        guard.engine = new_engine;

        i64::try_from(pages).map_err(|_| "rekeyed page count overflow".to_string())
    })();

    old_key32.zeroize();
    new_key32.zeroize();
    res
}

fn wal_path_for(db_path: &Path) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(".wal");
    PathBuf::from(os)
}

pub(crate) fn exec_handle_json(handle: &DinkyHandle, sql: &str) -> String {
    exec_handle_params_json(handle, sql, &[])
}

pub(crate) fn exec_handle_params_json(
    handle: &DinkyHandle,
    sql: &str,
    params: &[Value],
) -> String {
    let guard = match handle.inner.lock() {
        Ok(g) => g,
        Err(_) => {
            let msg = "database handle lock is poisoned";
            set_last_error(msg);
            return error_json(msg);
        }
    };
    match guard.engine.execute_sql_with_params(sql, params) {
        Ok(res) => {
            let last_auto_id = guard.engine.last_insert_id();
            clear_last_error();
            exec_result_to_json(&res, last_auto_id)
        }
        Err(err) => {
            let msg = err.to_string();
            set_last_error(&msg);
            error_json(&msg)
        }
    }
}

pub(crate) fn parse_params_json(params_json: &str) -> Result<Vec<Value>, String> {
    let parsed: JsonValue = serde_json::from_str(params_json)
        .map_err(|e| format!("invalid params JSON: {e}"))?;
    let JsonValue::Array(items) = parsed else {
        return Err("params_json must be a JSON array".to_string());
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.into_iter().enumerate() {
        let val = json_to_value(item).map_err(|e| format!("param[{idx}]: {e}"))?;
        out.push(val);
    }
    Ok(out)
}

fn json_to_value(val: JsonValue) -> Result<Value, String> {
    match val {
        JsonValue::Null => Ok(Value::Null),
        JsonValue::Bool(b) => Ok(Value::Bool(b)),
        JsonValue::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(Value::Int(i))
            } else if n.is_u64() {
                Err("integer parameter exceeds signed 64-bit range".to_string())
            } else if let Some(f) = n.as_f64() {
                Ok(Value::Float(f))
            } else {
                Err("unsupported numeric parameter".to_string())
            }
        }
        JsonValue::String(s) => Ok(Value::Text(s)),
        JsonValue::Object(map) => {
            if map.len() == 1 {
                if let Some(JsonValue::String(b64)) = map.get("blob_b64") {
                    return decode_base64(b64).map(Value::Blob);
                }
            }
            Err("unsupported object parameter: expected {\"blob_b64\": \"...\"}".to_string())
        }
        JsonValue::Array(_) => {
            Err("nested JSON arrays are not supported as scalar SQL parameters".to_string())
        }
    }
}

/// Decodes standard RFC 4648 base64 (with optional `=` padding) into raw bytes.
fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let bytes: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.len() % 4 == 1 {
        return Err("invalid base64 length".to_string());
    }

    let mut out = Vec::with_capacity((bytes.len() / 4) * 3 + 3);
    let mut quad = [0u8; 4];
    let mut qlen = 0usize;

    for (i, &b) in bytes.iter().enumerate() {
        if b == b'=' {
            if qlen < 2 {
                return Err(format!("unexpected base64 padding at offset {i}"));
            }
            // Only trailing '=' padding is permitted (at most 2 chars completing a 4-char quantum).
            let remaining = bytes.len() - i;
            if remaining > 4 - qlen || !bytes[i..].iter().all(|&c| c == b'=') {
                return Err(format!("invalid base64 padding at offset {i}"));
            }
            break;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(format!("invalid base64 byte 0x{b:02x} at offset {i}")),
        };
        quad[qlen] = v;
        qlen += 1;
        if qlen == 4 {
            out.push((quad[0] << 2) | (quad[1] >> 4));
            out.push((quad[1] << 4) | (quad[2] >> 2));
            out.push((quad[2] << 6) | quad[3]);
            qlen = 0;
        }
    }

    match qlen {
        0 => {}
        2 => {
            out.push((quad[0] << 2) | (quad[1] >> 4));
        }
        3 => {
            out.push((quad[0] << 2) | (quad[1] >> 4));
            out.push((quad[1] << 4) | (quad[2] >> 2));
        }
        _ => return Err("invalid base64 trailing quantum".to_string()),
    }

    Ok(out)
}

pub(crate) fn checkpoint_handle(handle: &DinkyHandle) -> Result<i64, String> {
    let guard = handle
        .inner
        .lock()
        .map_err(|_| "database handle lock is poisoned".to_string())?;
    let flushed = guard
        .db
        .checkpoint()
        .map_err(|e| format!("checkpoint failed: {e}"))?;
    i64::try_from(flushed).map_err(|_| "checkpoint page count overflow".to_string())
}

pub(crate) fn error_json(message: &str) -> String {
    json!({
        "ok": false,
        "error": message,
    })
    .to_string()
}

fn exec_result_to_json(result: &ExecResult, last_auto_id: u64) -> String {
    let mut map = Map::with_capacity(7);
    map.insert("ok".to_string(), JsonValue::Bool(true));

    match result {
        ExecResult::Rows { columns, rows } => {
            map.insert(
                "columns".to_string(),
                JsonValue::Array(columns.iter().cloned().map(JsonValue::String).collect()),
            );
            map.insert("rows".to_string(), rows_to_json(rows));
            map.insert("rows_affected".to_string(), JsonValue::Number(0.into()));
            map.insert("affected".to_string(), JsonValue::Number(0.into()));
            map.insert("last_auto_id".to_string(), JsonValue::Number(0.into()));
            map.insert("explain".to_string(), JsonValue::String(String::new()));
        }
        ExecResult::Affected { count, returning } => {
            if let Some((columns, rows)) = returning {
                map.insert(
                    "columns".to_string(),
                    JsonValue::Array(columns.iter().cloned().map(JsonValue::String).collect()),
                );
                map.insert("rows".to_string(), rows_to_json(rows));
            } else {
                map.insert("columns".to_string(), JsonValue::Array(Vec::new()));
                map.insert("rows".to_string(), JsonValue::Array(Vec::new()));
            }
            let affected_num = *count as u64;
            map.insert(
                "rows_affected".to_string(),
                JsonValue::Number(affected_num.into()),
            );
            map.insert(
                "affected".to_string(),
                JsonValue::Number(affected_num.into()),
            );
            map.insert(
                "last_auto_id".to_string(),
                JsonValue::Number(last_auto_id.into()),
            );
            map.insert("explain".to_string(), JsonValue::String(String::new()));
        }
        ExecResult::Explain(text) => {
            map.insert("columns".to_string(), JsonValue::Array(Vec::new()));
            map.insert("rows".to_string(), JsonValue::Array(Vec::new()));
            map.insert("rows_affected".to_string(), JsonValue::Number(0.into()));
            map.insert("affected".to_string(), JsonValue::Number(0.into()));
            map.insert("last_auto_id".to_string(), JsonValue::Number(0.into()));
            map.insert("explain".to_string(), JsonValue::String(text.clone()));
        }
        ExecResult::Ok(msg) => {
            map.insert("columns".to_string(), JsonValue::Array(Vec::new()));
            map.insert("rows".to_string(), JsonValue::Array(Vec::new()));
            map.insert("rows_affected".to_string(), JsonValue::Number(0.into()));
            map.insert("affected".to_string(), JsonValue::Number(0.into()));
            map.insert("last_auto_id".to_string(), JsonValue::Number(0.into()));
            map.insert("explain".to_string(), JsonValue::String(msg.clone()));
        }
    }

    JsonValue::Object(map).to_string()
}

fn rows_to_json(rows: &[Vec<Value>]) -> JsonValue {
    JsonValue::Array(
        rows.iter()
            .map(|row| JsonValue::Array(row.iter().map(value_to_json).collect()))
            .collect(),
    )
}

fn value_to_json(val: &Value) -> JsonValue {
    match val {
        Value::Null => JsonValue::Null,
        Value::Bool(b) => JsonValue::Bool(*b),
        Value::Int(i) => JsonValue::Number((*i).into()),
        // JSON has no representation for NaN or Infinity; degrade safely to null.
        Value::Float(f) => Number::from_f64(*f)
            .map(JsonValue::Number)
            .unwrap_or(JsonValue::Null),
        Value::Decimal(m, s) => JsonValue::String(format_decimal(*m, *s)),
        Value::Text(s) => JsonValue::String(s.clone()),
        Value::Blob(bytes) => JsonValue::String(format_hex(bytes)),
        Value::Timestamp(ts) => JsonValue::Number((*ts).into()),
        Value::Uuid(u) => JsonValue::String(format_uuid(u)),
        Value::Ip(ip) => JsonValue::String(ip.to_string()),
    }
}

fn format_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn format_uuid(u: &[u8; 16]) -> String {
    let hex = format_hex(u);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

fn string_into_raw(s: String) -> *mut c_char {
    let sanitized = if s.contains('\0') {
        s.replace('\0', " ")
    } else {
        s
    };
    match CString::new(sanitized) {
        Ok(c) => c.into_raw(),
        Err(_) => CString::new(r#"{"ok":false,"error":"string encoding error"}"#)
            .expect("static JSON contains no NUL")
            .into_raw(),
    }
}

#[allow(unsafe_code)]
fn cstr_ptr_to_str<'a>(ptr: *const c_char, label: &str) -> Result<&'a str, String> {
    if ptr.is_null() {
        return Err(format!("{label} pointer is null"));
    }
    // SAFETY: Caller must provide a valid, NUL-terminated C string pointer for the call duration.
    let cstr = unsafe { CStr::from_ptr(ptr) };
    cstr.to_str()
        .map_err(|e| format!("{label} is not valid UTF-8: {e}"))
}

#[allow(unsafe_code)]
fn copy_key32_ptr(ptr: *const u8, len: usize, label: &str) -> Result<[u8; 32], String> {
    if ptr.is_null() {
        return Err(format!("{label} pointer is null"));
    }
    if len != 32 {
        return Err(format!(
            "{label} must be exactly 32 bytes (got {len} bytes)"
        ));
    }
    // SAFETY: Caller guarantees `ptr` points to at least `len` (32) readable bytes for the call duration.
    let bytes = unsafe { slice::from_raw_parts(ptr, 32) };
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes);
    Ok(out)
}

/// Returns a static NUL-terminated UTF-8 string containing the `dinkydb` version.
///
/// The returned pointer is valid for the lifetime of the process and MUST NOT be freed.
///
/// # Safety
/// No pointer preconditions. Safe to call from any thread.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn dinky_version() -> *const c_char {
    let res = catch_unwind(|| VERSION_CSTR.as_ptr().cast::<c_char>());
    res.unwrap_or_else(|_| EMPTY_CSTR.as_ptr().cast::<c_char>())
}

/// Opens or creates a `.dinky` database at `path_utf8` using `profile_utf8`.
///
/// Passing `NULL` for `profile_utf8` selects `"htap-fast"`. Supported profiles are
/// `"edge-flash"`, `"htap-fast"`, `"strict-acid"`, and `"ephemeral-cache"`.
///
/// Returns an opaque handle that must be closed with [`dinky_close`], or `NULL` on failure
/// (inspect [`dinky_last_error`] for details).
///
/// # Safety
/// - `path_utf8` must be a valid NUL-terminated UTF-8 string (or `NULL`, which returns an error).
/// - `profile_utf8` must be `NULL` or a valid NUL-terminated UTF-8 string.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn dinky_open(
    path_utf8: *const c_char,
    profile_utf8: *const c_char,
) -> *mut DinkyHandle {
    let res = catch_unwind(AssertUnwindSafe(|| {
        clear_last_error();
        let path = match cstr_ptr_to_str(path_utf8, "path") {
            Ok(s) => s,
            Err(msg) => {
                set_last_error(msg);
                return ptr::null_mut();
            }
        };
        let profile = if profile_utf8.is_null() {
            None
        } else {
            match cstr_ptr_to_str(profile_utf8, "profile") {
                Ok(s) => Some(s),
                Err(msg) => {
                    set_last_error(msg);
                    return ptr::null_mut();
                }
            }
        };
        match open_handle(path, profile) {
            Ok(handle) => Box::into_raw(Box::new(handle)),
            Err(msg) => {
                set_last_error(msg);
                ptr::null_mut()
            }
        }
    }));

    match res {
        Ok(ptr) => ptr,
        Err(payload) => {
            set_last_error(panic_message(payload));
            ptr::null_mut()
        }
    }
}

/// Opens or creates an AEAD-encrypted `.dinky` database at `path_utf8` using a 32-byte raw DEK.
///
/// Copies the 32-byte key into a stack buffer and zeroizes the copy immediately after initializing
/// the encrypted storage and WAL wrappers. Returns `NULL` on failure (inspect [`dinky_last_error`]).
///
/// # Safety
/// - `path_utf8` must be a valid NUL-terminated UTF-8 string (or `NULL`, which returns an error).
/// - `key_ptr` must be non-null and valid for reading `key_len` bytes (`key_len` must be `32`).
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn dinky_open_encrypted(
    path_utf8: *const c_char,
    key_ptr: *const u8,
    key_len: usize,
) -> *mut DinkyHandle {
    let res = catch_unwind(AssertUnwindSafe(|| {
        clear_last_error();
        let path = match cstr_ptr_to_str(path_utf8, "path") {
            Ok(s) => s,
            Err(msg) => {
                set_last_error(msg);
                return ptr::null_mut();
            }
        };
        let mut key_copy = match copy_key32_ptr(key_ptr, key_len, "encryption key") {
            Ok(k) => k,
            Err(msg) => {
                set_last_error(msg);
                return ptr::null_mut();
            }
        };
        let open_res = open_encrypted_handle(path, &mut key_copy);
        key_copy.zeroize();
        match open_res {
            Ok(handle) => Box::into_raw(Box::new(handle)),
            Err(msg) => {
                set_last_error(msg);
                ptr::null_mut()
            }
        }
    }));

    match res {
        Ok(ptr) => ptr,
        Err(payload) => {
            set_last_error(panic_message(payload));
            ptr::null_mut()
        }
    }
}

/// Crash-safely rotates an encrypted database handle's 32-byte DEK from `old_key` to `new_key`.
///
/// Checkpoints committed MVCC state, re-encrypts every page with fresh 24-byte random nonces into
/// a sibling temp file, atomically replaces the `.dinky` file, and reopens the live handle under
/// `new_key`. Zeroizes all temporary key copies on both success and failure.
///
/// Returns the number of rekeyed pages (`>= 0`) on success, or `-1` on error
/// (inspect [`dinky_last_error`] for details).
///
/// # Safety
/// - `handle` must be `NULL` or a valid live pointer from [`dinky_open_encrypted`].
/// - `old_key_ptr` and `new_key_ptr` must be valid for reading `old_key_len` / `new_key_len` bytes
///   (both must equal `32`).
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn dinky_rekey(
    handle: *mut DinkyHandle,
    old_key_ptr: *const u8,
    old_key_len: usize,
    new_key_ptr: *const u8,
    new_key_len: usize,
) -> i64 {
    let res = catch_unwind(AssertUnwindSafe(|| {
        clear_last_error();
        if handle.is_null() {
            set_last_error("database handle is null");
            return -1;
        }
        let mut old_key = match copy_key32_ptr(old_key_ptr, old_key_len, "old encryption key") {
            Ok(k) => k,
            Err(msg) => {
                set_last_error(msg);
                return -1;
            }
        };
        let mut new_key = match copy_key32_ptr(new_key_ptr, new_key_len, "new encryption key") {
            Ok(k) => k,
            Err(msg) => {
                old_key.zeroize();
                set_last_error(msg);
                return -1;
            }
        };
        // SAFETY: Caller guarantees `handle` is valid and live for the duration of this call.
        let handle_ref = unsafe { &*handle };
        let rekey_res = rekey_handle(handle_ref, &mut old_key, &mut new_key);
        old_key.zeroize();
        new_key.zeroize();
        match rekey_res {
            Ok(pages) => pages,
            Err(msg) => {
                set_last_error(msg);
                -1
            }
        }
    }));

    match res {
        Ok(pages) => pages,
        Err(payload) => {
            set_last_error(panic_message(payload));
            -1
        }
    }
}

/// Closes and frees a handle previously returned by [`dinky_open`].
///
/// Passing `NULL` is a safe no-op.
///
/// # Safety
/// - `handle` must be `NULL` or a unique pointer returned by [`dinky_open`] that has not already
///   been passed to [`dinky_close`].
/// - No other thread may use `handle` concurrently while closing.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn dinky_close(handle: *mut DinkyHandle) {
    if handle.is_null() {
        return;
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Caller guarantees `handle` came from `Box::into_raw` in `dinky_open` and is unique.
        unsafe {
            drop(Box::from_raw(handle));
        }
    }));
    if let Err(payload) = res {
        set_last_error(panic_message(payload));
    }
}

/// Executes one or more semicolon-separated SQL statements and returns a newly allocated
/// NUL-terminated UTF-8 JSON string.
///
/// Success payload:
/// `{"ok":true,"columns":[...],"rows":[...],"rows_affected":N,"affected":N,"last_auto_id":N,"explain":"..."}`
/// Error payload:
/// `{"ok":false,"error":"..."}`
///
/// The caller MUST release the returned pointer using [`dinky_free_string`].
///
/// # Safety
/// - `handle` must be `NULL` or a valid live pointer from [`dinky_open`].
/// - `sql_utf8` must be `NULL` or a valid NUL-terminated UTF-8 string.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn dinky_exec_json(
    handle: *mut DinkyHandle,
    sql_utf8: *const c_char,
) -> *mut c_char {
    let res = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            let msg = "database handle is null";
            set_last_error(msg);
            return string_into_raw(error_json(msg));
        }
        let sql = match cstr_ptr_to_str(sql_utf8, "sql") {
            Ok(s) => s,
            Err(msg) => {
                set_last_error(&msg);
                return string_into_raw(error_json(&msg));
            }
        };
        // SAFETY: Caller guarantees `handle` is valid and live for the duration of this call.
        let handle_ref = unsafe { &*handle };
        let json = exec_handle_json(handle_ref, sql);
        string_into_raw(json)
    }));

    match res {
        Ok(ptr) => ptr,
        Err(payload) => {
            let msg = panic_message(payload);
            set_last_error(&msg);
            string_into_raw(error_json(&msg))
        }
    }
}

/// Executes SQL with strictly bound positional (`?`) or indexed (`$1`) parameters passed as a
/// UTF-8 JSON array (`null`, bool, int, float, string, or `{"blob_b64":"..."}`).
///
/// Parameters are bound directly inside `QueryEngine::execute_sql_with_params` with zero SQL
/// string interpolation. Passing `NULL` for `params_json_utf8` binds an empty parameter slice.
///
/// Success payload:
/// `{"ok":true,"columns":[...],"rows":[...],"rows_affected":N,"affected":N,"last_auto_id":N,"explain":"..."}`
/// Error payload:
/// `{"ok":false,"error":"..."}`
///
/// The caller MUST release the returned pointer using [`dinky_free_string`].
///
/// # Safety
/// - `handle` must be `NULL` or a valid live pointer from [`dinky_open`].
/// - `sql_utf8` must be `NULL` or a valid NUL-terminated UTF-8 string.
/// - `params_json_utf8` must be `NULL` or a valid NUL-terminated UTF-8 JSON array string.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn dinky_exec_params_json(
    handle: *mut DinkyHandle,
    sql_utf8: *const c_char,
    params_json_utf8: *const c_char,
) -> *mut c_char {
    let res = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            let msg = "database handle is null";
            set_last_error(msg);
            return string_into_raw(error_json(msg));
        }
        let sql = match cstr_ptr_to_str(sql_utf8, "sql") {
            Ok(s) => s,
            Err(msg) => {
                set_last_error(&msg);
                return string_into_raw(error_json(&msg));
            }
        };
        let params = if params_json_utf8.is_null() {
            Vec::new()
        } else {
            let params_str = match cstr_ptr_to_str(params_json_utf8, "params_json") {
                Ok(s) => s,
                Err(msg) => {
                    set_last_error(&msg);
                    return string_into_raw(error_json(&msg));
                }
            };
            match parse_params_json(params_str) {
                Ok(v) => v,
                Err(msg) => {
                    set_last_error(&msg);
                    return string_into_raw(error_json(&msg));
                }
            }
        };
        // SAFETY: Caller guarantees `handle` is valid and live for the duration of this call.
        let handle_ref = unsafe { &*handle };
        let json = exec_handle_params_json(handle_ref, sql, &params);
        string_into_raw(json)
    }));

    match res {
        Ok(ptr) => ptr,
        Err(payload) => {
            let msg = panic_message(payload);
            set_last_error(&msg);
            string_into_raw(error_json(&msg))
        }
    }
}

/// Flushes committed MVCC state into the main `.dinky` file and truncates the WAL cleanly.
///
/// Returns the number of flushed pages (`>= 0`) on success, or `-1` on error
/// (inspect [`dinky_last_error`] for details).
///
/// # Safety
/// - `handle` must be `NULL` or a valid live pointer from [`dinky_open`].
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn dinky_checkpoint(handle: *mut DinkyHandle) -> i64 {
    let res = catch_unwind(AssertUnwindSafe(|| {
        clear_last_error();
        if handle.is_null() {
            set_last_error("database handle is null");
            return -1;
        }
        // SAFETY: Caller guarantees `handle` is valid and live for the duration of this call.
        let handle_ref = unsafe { &*handle };
        match checkpoint_handle(handle_ref) {
            Ok(pages) => pages,
            Err(msg) => {
                set_last_error(msg);
                -1
            }
        }
    }));

    match res {
        Ok(pages) => pages,
        Err(payload) => {
            set_last_error(panic_message(payload));
            -1
        }
    }
}

/// Returns a pointer to this thread's last error message as a NUL-terminated UTF-8 string,
/// or an empty string `""` if no error is recorded.
///
/// The pointer remains valid until the next `dinkydb` FFI call on the same thread and MUST NOT
/// be freed by the caller.
///
/// # Safety
/// No pointer preconditions. Returned pointer is borrowed from thread-local storage.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn dinky_last_error() -> *const c_char {
    let res = catch_unwind(|| LAST_ERROR.with(|slot| slot.borrow().as_ptr()));
    res.unwrap_or_else(|_| EMPTY_CSTR.as_ptr().cast::<c_char>())
}

/// Releases a NUL-terminated string previously allocated by [`dinky_exec_json`] or
/// [`dinky_exec_params_json`].
///
/// Passing `NULL` is a safe no-op.
///
/// # Safety
/// - `ptr` must be `NULL` or a unique pointer returned by [`dinky_exec_json`] or
///   [`dinky_exec_params_json`] that has not already been freed.
/// - Never pass pointers returned by [`dinky_version`] or [`dinky_last_error`].
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn dinky_free_string(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Caller guarantees `ptr` came from `CString::into_raw` in `dinky_exec*_json`.
        unsafe {
            drop(CString::from_raw(ptr));
        }
    }));
    if let Err(payload) = res {
        set_last_error(panic_message(payload));
    }
}
